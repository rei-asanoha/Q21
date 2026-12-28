//! A fresh node syncing from a single peer reaches its tip, through several
//! batches of headers, and never says it is synced while behind.
//!
//! In the lab of 0.6.5, fresh wallet clients whose only peer was a hub
//! stopped at exactly 2 000, 4 000 or 6 000 blocks, the ends of batches of
//! headers, some of them reporting themselves synced with the hub's height
//! taken for their own.

use q21_core::block::Block;
use q21_core::chain::{genesis_block, BodySource, Chain, GENESIS_TIME};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::hash::Hash256;
use q21_core::net::Node;
use q21_core::sig::SchemeId;
use q21_core::Network;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NETWORK: Network = Network::Regtest;

/// Blocks of the peer: more than two batches of headers (2 000 each).
const BLOCKS: u64 = 4_600;

/// What the link passes toward the fresh node: below the thousand frames a
/// second a peer may send, which a sync on the loopback exceeds.
const RATE: u64 = 64 * 1024;

/// Copies `from` into `to`, at most `rate` bytes a second (0: no limit).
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

/// A relay to `target` whose answers pass at [`RATE`].
fn relay(target: SocketAddr) -> SocketAddr {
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

/// The block file of the hub, in memory: a chain keeps only its recent
/// bodies, and reads the others from its file.
#[derive(Default)]
struct Archive(Mutex<HashMap<Hash256, Block>>);

impl BodySource for Archive {
    fn body(&self, id: &Hash256) -> Option<Block> {
        self.0.lock().unwrap().get(id).cloned()
    }
}

fn chain_of(blocks: u64) -> Chain {
    let archive = Arc::new(Archive::default());
    let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
    c.set_body_source(archive.clone());
    let mut t = GENESIS_TIME;
    for _ in 0..blocks {
        t += TARGET_BLOCK_SECS;
        let b = c
            .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
            .expect("mining");
        c.connect(&b, t + 1).expect("connect");
        archive.0.lock().unwrap().insert(b.header.block_id(), b);
    }
    c
}

/// How far below the height the hub announced at the handshake a node may
/// say it is synced.
const BEHIND_SYNCED: u64 = 10;

/// How long a node may say it is synced while more than [`BEHIND_SYNCED`]
/// behind the hub, at a stretch.
///
/// The height a node goes by is the one its peer announced at the handshake:
/// the blocks the hub mines during the sync are not part of it. Reaching that
/// height, the node says it is synced, and fetches those blocks just after.
/// On the loopback, for some sixty milliseconds; a busy test runner sampling
/// four times a second once saw it there, fourteen blocks behind. What must
/// not happen is staying there.
const BEHIND_SYNCED_FOR: Duration = Duration::from_secs(10);

/// Mines one block on `hub`'s tip and announces it, as a hub's miner does.
fn mine_and_announce(hub: &Node) {
    let b = hub
        .with_chain(|c| {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            c.mine_block(Hash256([3u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
        })
        .expect("mining");
    hub.with_chain(|c| c.connect(&b, b.header.time + 1))
        .expect("connect");
    hub.announce_block(&b);
}

#[test]
fn a_fresh_node_syncs_every_batch_from_its_only_peer() {
    let hub = Node::new(NETWORK, chain_of(BLOCKS));
    let addr = hub.listen("127.0.0.1:0").expect("listen");
    for round in 0..2 {
        let fresh = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        // The hub mines nothing before its first two seconds below: this is
        // the height it announces at the handshake.
        let told = hub.height();
        fresh.connect(relay(addr)).expect("connect");
        let start = Instant::now();
        let mut mined = Instant::now();
        let mut behind_since: Option<Instant> = None;
        while fresh.height() < hub.height() && start.elapsed() < Duration::from_secs(150) {
            std::thread::sleep(Duration::from_millis(250));
            // The hub keeps mining while the fresh node catches up: what it
            // announces lies far above what the fresh node has.
            if mined.elapsed() >= Duration::from_secs(2) {
                mine_and_announce(&hub);
                mined = Instant::now();
            }
            hub.maintain_peers();
            fresh.maintain_peers();
            let (height, network) = (fresh.height(), fresh.max_announced_height());
            let synced = fresh.peer_count_established() > 0 && network <= height;
            assert!(
                !synced || height + BEHIND_SYNCED >= told,
                "round {round}: synced at {height}, below the {told} announced, after {:?}",
                start.elapsed()
            );
            if synced && height + BEHIND_SYNCED < hub.height() {
                let since = *behind_since.get_or_insert_with(Instant::now);
                assert!(
                    since.elapsed() <= BEHIND_SYNCED_FOR,
                    "round {round}: synced at {height} of {} for {:?}, after {:?}",
                    hub.height(),
                    since.elapsed(),
                    start.elapsed()
                );
            } else {
                behind_since = None;
            }
        }
        assert!(
            fresh.height() + 2 >= hub.height(),
            "round {round}: stopped at {} of {} after {:?}",
            fresh.height(),
            hub.height(),
            start.elapsed()
        );
        fresh.shutdown();
        let gone = Instant::now();
        while hub.peer_count() > 0 && gone.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    hub.shutdown();
}
