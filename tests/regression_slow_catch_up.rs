//! A node catching up over two slow links keeps both serving peers.
//!
//! On the lab bench of 0.6.5 a home hub sixty full blocks behind caught up
//! through two entry points over links of 16 KiB a second, one block every
//! two minutes on each, and dropped both entry points at once as withholding
//! ("16 bodies overdue, nothing delivered for 295 s") while they delivered.
//! A body past its deadline freed its in-flight slot, the slot was refilled
//! from the same peer, so a slow peer got sixteen more requests at every
//! deadline; the list of late bodies then forgot those it was still sending,
//! and their arrival counted as no delivery.
//!
//! Here a node sixty-four blocks behind, each block carrying a transaction
//! of about twenty kilobytes, catches up from two nodes through relays that
//! pass about ten KiB a second toward it: each block takes about twice the body
//! timeout, which is shortened with the silence timeouts (audit hook). All
//! three nodes run their maintenance as the node's loop does. Nobody may be
//! dropped, and every block must arrive.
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

/// What each relay lets through toward the node catching up.
const RATE: u64 = 48 * 1024 / 5;

/// Blocks the node catching up is behind: four times the sixteen bodies in
/// flight per peer, so that it asks for whole blocks, sixteen at a time, and
/// that several batches go past their deadline.
const BEHIND: u64 = 64;

/// Far more than a ping takes to come out of the socket buffers a relay
/// keeps full: the silence rules are not what this test is about. Once every
/// block is asked for, a serving node hears nothing until its ping gets
/// through, which takes as long as the buffers hold bytes at [`RATE`].
const PING_AFTER: Duration = Duration::from_millis(15_000);
const MAX_SILENCE: Duration = Duration::from_millis(300_000);
/// About half the time one block takes through a relay: every body is
/// overdue long before it arrives, and each still arrives within the three
/// body timeouts that exempt its sender while it is arriving.
///
/// What is under test is the proportion of the two. Their length is what a
/// machine may stand still without a peer looking silent: three timeouts.
/// They were of 230 ms, and macOS runners stood still for a second.
const BODY_TIMEOUT: Duration = Duration::from_millis(1_150);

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

/// A relay to `target` whose answers are throttled to [`RATE`].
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

/// Three chains sharing mature coinbases paying a wallet; then, on the first
/// two only, [`BEHIND`] blocks each carrying one spend of one of those coins,
/// its one-time key and signature about twenty kilobytes.
fn chains() -> (Chain, Chain, Chain, u64) {
    let mut w = Wallet::from_seed([0x52; 32], NETWORK);
    let mut s1 = Chain::new(NETWORK, genesis_block(NETWORK));
    let mut s2 = Chain::new(NETWORK, genesis_block(NETWORK));
    let mut h = Chain::new(NETWORK, genesis_block(NETWORK));
    let mut t = GENESIS_TIME;
    for _ in 0..(COINBASE_MATURITY + BEHIND + 10) {
        let to = w.new_address();
        t += TARGET_BLOCK_SECS;
        let blk = s1
            .mine_block(to.hash, to.scheme, &[], t, 5_000_000)
            .expect("mining");
        for c in [&mut s1, &mut s2, &mut h] {
            c.connect(&blk, t + 1).expect("connect");
        }
    }
    let unit = s1.block_at(1).unwrap().transactions[0].outputs[0]
        .value
        .units();
    for _ in 0..BEHIND {
        let to = w.new_address();
        let tx = w
            .create_transaction(
                &s1.utxo,
                s1.height(),
                &to,
                Amount::from_units(unit / 2),
                Amount::from_units(100_000),
            )
            .expect("a spend");
        t += TARGET_BLOCK_SECS;
        let blk = s1
            .mine_block(to.hash, to.scheme, &[tx], t, 5_000_000)
            .expect("mining");
        let size = blk.encode().len();
        assert!(size > 16 * 1024, "a block of {size} bytes");
        s1.connect(&blk, t + 1).expect("connect");
        s2.connect(&blk, t + 1).expect("connect");
    }
    let height = s1.height();
    (s1, s2, h, height)
}

#[test]
fn a_slow_catch_up_from_two_peers_drops_nobody() {
    q21_core::net::audit_set_timeouts(PING_AFTER, MAX_SILENCE, BODY_TIMEOUT);
    let (c1, c2, ch, target) = chains();
    let s1 = Node::new(NETWORK, c1);
    let s2 = Node::new(NETWORK, c2);
    let h = Node::new(NETWORK, ch);
    for s in [&s1, &s2] {
        let listen = s.listen("127.0.0.1:0").expect("listen");
        h.connect(slow_relay(listen)).expect("connect");
    }

    let start = Instant::now();
    let mut dropped = 0;
    while h.height() < target && start.elapsed() < Duration::from_secs(600) {
        std::thread::sleep(Duration::from_millis(50));
        dropped += h.maintain_peers() + s1.maintain_peers() + s2.maintain_peers();
        assert_eq!(dropped, 0, "a peer dropped at height {}", h.height());
    }
    let took = start.elapsed();
    assert_eq!(h.height(), target, "caught up in {took:?}");
    assert!(
        took > BODY_TIMEOUT * BEHIND as u32,
        "the blocks ({took:?}) must outlast their deadlines"
    );
    assert_eq!(h.peer_count(), 2);
    for n in [&s1, &s2, &h] {
        n.shutdown();
    }
}
