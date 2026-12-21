//! A block of a mebibyte over a slow link keeps both ends connected.
//!
//! In the 30-hour load test of 0.6.4 (December 2026) a home hub and two entry
//! points dropped each other over and over while full blocks were relayed: a
//! peer was judged alive only when a whole frame had been read, so a block
//! arriving over a slow link for longer than the silence limit made its
//! honest sender "silent" in the middle of the transfer, and the body still
//! arriving was charged as withheld from the only peer that could send it.
//! The network split for two hours.
//!
//! Here two nodes are linked through a relay that passes 64 KiB a second
//! toward the node catching up; the silence and body timeouts are shortened
//! (audit hook) so that the block takes several times the silence limit.
//! Both nodes run their maintenance as the node's loop does. Nobody may be
//! dropped, and the block must arrive.
//!
//! The timeouts are process-wide: this test lives alone in its binary.

#![cfg(feature = "audit")]

use q21_core::amount::Amount;
use q21_core::chain::{genesis_block, Chain, GENESIS_TIME};
use q21_core::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS};
use q21_core::net::Node;
use q21_core::wallet::Wallet;
use q21_core::Network;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const NETWORK: Network = Network::Regtest;

/// What the relay lets through toward the node catching up.
const RATE: u64 = 64 * 1024;

const PING_AFTER: Duration = Duration::from_millis(1000);
const MAX_SILENCE: Duration = Duration::from_millis(3000);
/// The body is overdue long before it has arrived (about sixteen seconds),
/// and its frame still arrives within the three body timeouts that exempt
/// its sender.
const BODY_TIMEOUT: Duration = Duration::from_millis(6000);

/// Copies `from` into `to`, at most `rate` bytes a second (0: no limit),
/// until either side closes.
fn pump(mut from: TcpStream, mut to: TcpStream, rate: u64) {
    let start = Instant::now();
    let mut sent: u64 = 0;
    let mut buf = [0u8; 4096];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
        sent += n as u64;
        if let Some(ms) = (sent * 1000).checked_div(rate) {
            if let Some(wait) = Duration::from_millis(ms).checked_sub(start.elapsed()) {
                std::thread::sleep(wait);
            }
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

/// A relay to `target` whose answers are throttled to [`RATE`]: what the
/// caller sends goes through at once, what comes back at 64 KiB a second.
fn slow_relay(target: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for caller in listener.incoming() {
            let Ok(caller) = caller else { break };
            let Ok(server) = TcpStream::connect(target) else {
                break;
            };
            let (c2, s2) = (caller.try_clone().unwrap(), server.try_clone().unwrap());
            std::thread::spawn(move || pump(caller, server, 0));
            std::thread::spawn(move || pump(s2, c2, RATE));
        }
    });
    addr
}

/// Two chains sharing every block, mature coinbases paying a wallet; then,
/// on the first only, a block of about a mebibyte: one transaction spending
/// forty-four of those coinbases, each input with its one-time signature.
fn chains() -> (Chain, Chain, u64) {
    let mut w = Wallet::from_seed([0x51; 32], NETWORK);
    let mut a = Chain::new(NETWORK, genesis_block(NETWORK));
    let mut b = Chain::new(NETWORK, genesis_block(NETWORK));
    let mut t = GENESIS_TIME;
    for _ in 0..(COINBASE_MATURITY + 50) {
        let to = w.new_address();
        t += TARGET_BLOCK_SECS;
        let blk = a
            .mine_block(to.hash, to.scheme, &[], t, 5_000_000)
            .expect("mining");
        a.connect(&blk, t + 1).expect("connect");
        b.connect(&blk, t + 1).expect("connect");
    }
    // More than the forty-three largest mature coins: forty-four inputs at
    // least.
    let mut coins: Vec<u64> = w
        .spendable(&a.utxo, a.height())
        .iter()
        .map(|(_, out, _)| out.value.units())
        .collect();
    coins.sort_unstable_by(|x, y| y.cmp(x));
    assert!(coins.len() > 44, "{} mature coins", coins.len());
    let amount: u64 = coins[..43].iter().sum::<u64>() + 1;
    let to = w.new_address();
    let tx = w
        .create_transaction(
            &a.utxo,
            a.height(),
            &to,
            Amount::from_units(amount),
            Amount::from_units(100_000),
        )
        .expect("a spend of forty-four coins");
    t += TARGET_BLOCK_SECS;
    let big = a
        .mine_block(to.hash, to.scheme, &[tx], t, 5_000_000)
        .expect("mining");
    let size = big.encode().len();
    assert!(size > 900 * 1024, "a block of {size} bytes");
    a.connect(&big, t + 1).expect("connect");
    let height = a.height();
    (a, b, height)
}

#[test]
fn a_big_block_over_a_slow_link_drops_nobody() {
    q21_core::net::audit_set_timeouts(PING_AFTER, MAX_SILENCE, BODY_TIMEOUT);
    let (ca, cb, target) = chains();
    let a = Node::new(NETWORK, ca);
    let b = Node::new(NETWORK, cb);
    let listen = a.listen("127.0.0.1:0").expect("listen");
    b.connect(slow_relay(listen)).expect("connect");

    let start = Instant::now();
    let mut dropped = 0;
    while b.height() < target && start.elapsed() < Duration::from_secs(90) {
        std::thread::sleep(Duration::from_millis(250));
        dropped += a.maintain_peers() + b.maintain_peers();
    }
    let took = start.elapsed();
    assert_eq!(dropped, 0, "peers dropped over a slow link, in {took:?}");
    assert_eq!(b.height(), target, "the block did not arrive in {took:?}");
    assert!(
        took > 2 * MAX_SILENCE,
        "the transfer ({took:?}) must outlast the silence limit"
    );
    assert_eq!((a.peer_count(), b.peer_count()), (1, 1));
    a.shutdown();
    b.shutdown();
}
