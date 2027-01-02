//! A peer that answers with a body which is not the one of its header does
//! not hold the block back: its slot is free at once, and another peer is
//! asked, whether the chain is caught up or a first synchronization, and
//! whether one peer lies or several in a row.

use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::hash::Hash256;
use q21_core::net::{magic_for, Node, BODY_TIMEOUT};
use q21_core::sig::SchemeId;
use q21_core::wire::{InvItem, InvKind, Message, WireError, PROTOCOL_VERSION};
use q21_core::Network;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NETWORK: Network = Network::Regtest;

fn mined(n: u64) -> Vec<Block> {
    let mut chain = Chain::new(NETWORK, genesis_block(NETWORK));
    (0..n)
        .map(|_| {
            let t = chain.tip().time + TARGET_BLOCK_SECS;
            let b = chain
                .mine_block(Hash256([2; 32]), SchemeId::LamportOts, &[], t, 50_000_000)
                .expect("mining");
            chain.connect(&b, t + 1).expect("connect");
            b
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Body {
    /// Another body under the same header.
    Forged,
    Right,
}

/// What a played peer was asked, and answered.
#[derive(Default)]
struct Told {
    bodies_asked: AtomicU64,
    closed: AtomicU64,
}

fn forged(b: &Block) -> Block {
    let mut bad = b.clone();
    bad.transactions.push(bad.transactions[0].clone());
    assert!(!bad.is_of_its_header());
    bad
}

/// A peer on a real socket that holds `blocks`. `announces`: the height it
/// claims, and the headers it gives, are those of its chain; otherwise it
/// says it is at the start, and serves only what it is asked for.
fn peer(addr: SocketAddr, blocks: &[Block], body: Body, announces: bool) -> (TcpStream, Arc<Told>) {
    let magic = magic_for(NETWORK);
    let mut s = TcpStream::connect(addr).expect("connection");
    let nonce = u64::from(s.local_addr().unwrap().port());
    let hello = Message::Version {
        version: PROTOCOL_VERSION,
        timestamp: 0,
        nonce,
        user_agent: "test".into(),
        start_height: if announces { blocks.len() as u64 } else { 0 },
    };
    s.write_all(&hello.frame(magic)).unwrap();
    s.write_all(&Message::VerAck.frame(magic)).unwrap();
    let told = Arc::new(Told::default());
    let (ours, mut rx, notes) = (s.try_clone().unwrap(), s, told.clone());
    let blocks = blocks.to_vec();
    std::thread::spawn(move || {
        let (mut buf, mut chunk) = (Vec::new(), [0u8; 65536]);
        loop {
            match Message::parse(&buf, magic) {
                Ok((m, used)) => {
                    buf.drain(..used);
                    for reply in answer(&m, &blocks, body, announces, &notes) {
                        let _ = rx.write_all(&reply.frame(magic));
                    }
                }
                Err(WireError::Incomplete) => match rx.read(&mut chunk) {
                    Ok(k) if k > 0 => buf.extend_from_slice(&chunk[..k]),
                    _ => break,
                },
                Err(e) => panic!("{e:?}"),
            }
        }
        notes.closed.store(1, Ordering::SeqCst);
    });
    (ours, told)
}

fn answer(m: &Message, blocks: &[Block], body: Body, announces: bool, told: &Told) -> Vec<Message> {
    match m {
        Message::GetHeaders { locator, .. } if announces => {
            let known = |b: &Block| locator.contains(&b.header.block_id());
            let from = blocks.iter().rposition(known).map_or(0, |i| i + 1);
            vec![Message::Headers(
                blocks[from..].iter().map(|b| b.header).collect(),
            )]
        }
        Message::GetData(v) => v
            .iter()
            .filter(|i| i.kind != InvKind::Tx)
            .filter_map(|i| blocks.iter().find(|b| b.header.block_id() == i.hash))
            .map(|b| {
                told.bodies_asked.fetch_add(1, Ordering::SeqCst);
                Message::Block(Box::new(match body {
                    Body::Right => b.clone(),
                    Body::Forged => forged(b),
                }))
            })
            .collect(),
        Message::Ping(n) => vec![Message::Pong(*n)],
        _ => Vec::new(),
    }
}

fn node() -> (Node, SocketAddr) {
    let node = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
    let addr = node.listen("127.0.0.1:0").expect("listen");
    (node, addr)
}

fn until(limit: Duration, mut met: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while !met() {
        if start.elapsed() > limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

fn announce(s: &mut TcpStream, b: &Block) {
    let inv = Message::Inv(vec![InvItem {
        kind: InvKind::CompactBlock,
        hash: b.header.block_id(),
    }]);
    s.write_all(&inv.frame(magic_for(NETWORK))).unwrap();
}

/// Well under the deadline of a body.
const SOON: Duration = Duration::from_secs(BODY_TIMEOUT.as_secs() / 3);

#[test]
fn a_forged_body_lets_another_peer_be_asked_at_once() {
    for liars in [1usize, 3] {
        let blocks = mined(1);
        let (node, addr) = node();
        // The liars connect first: those asked before the honest one.
        let mut lying = Vec::new();
        for i in 0..liars {
            lying.push(peer(addr, &blocks, Body::Forged, false));
            assert!(until(SOON, || node.peer_count_established() == i + 1));
        }
        let (_honest, asked) = peer(addr, &blocks, Body::Right, false);
        assert!(until(SOON, || node.peer_count_established() == liars + 1));
        announce(&mut lying[0].0, &blocks[0]);
        assert!(
            until(SOON, || node.height() == 1),
            "{liars} lying: the block waits for the deadline"
        );
        // Each was asked once, and so was the honest one: no more traffic
        // than one body for each forged, and nobody cut for one lie.
        for (_, told) in &lying {
            assert_eq!(told.bodies_asked.load(Ordering::SeqCst), 1);
            assert_eq!(told.closed.load(Ordering::SeqCst), 0);
        }
        assert_eq!(asked.bodies_asked.load(Ordering::SeqCst), 1);
        assert_eq!(
            node.stats.invalid_blocks.load(Ordering::Relaxed),
            liars as u64
        );
    }
}

/// The body asked elsewhere is asked of one peer at a time, and a forger has
/// no more of it than its two lies.
#[test]
fn a_forger_makes_nobody_send_more_than_it_pays_for() {
    let blocks = mined(1);
    let (node, addr) = node();
    let (_honest, asked) = peer(addr, &blocks, Body::Right, false);
    let (mut s, told) = peer(addr, &blocks, Body::Forged, false);
    assert!(until(SOON, || node.peer_count_established() == 2));
    // Pushed without having been asked: nobody else is asked for it.
    let bad = Message::Block(Box::new(forged(&blocks[0]))).frame(magic_for(NETWORK));
    s.write_all(&bad).unwrap();
    assert!(until(SOON, || {
        node.stats.invalid_blocks.load(Ordering::Relaxed) == 1
    }));
    assert_eq!(asked.bodies_asked.load(Ordering::SeqCst), 0);
    s.write_all(&bad).unwrap();
    assert!(until(SOON, || told.closed.load(Ordering::SeqCst) == 1));
    assert_eq!(asked.bodies_asked.load(Ordering::SeqCst), 0);
    assert_eq!(node.height(), 0);
}

#[test]
fn a_first_synchronization_goes_on_past_forged_bodies() {
    let blocks = mined(40);
    let (node, addr) = node();
    let liars: Vec<_> = (0..2)
        .map(|_| peer(addr, &blocks, Body::Forged, true))
        .collect();
    assert!(until(SOON, || liars
        .iter()
        .all(|(_, t)| t.bodies_asked.load(Ordering::SeqCst) > 0)));
    let (_honest, _) = peer(addr, &blocks, Body::Right, true);
    assert!(
        until(SOON, || node.height() == 40),
        "stopped at {}",
        node.height()
    );
}
