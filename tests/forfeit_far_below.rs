//! A node that joins long after the height of `Forfeit`: it syncs from its
//! first blocks while its peers, honest and far ahead, announce penalties
//! that its own next block cannot carry for two thousand blocks yet.
//!
//! It asks for them, as for anything announced. Refused, they must cost
//! their senders nothing: five "invalid transactions" cut a link, and every
//! new node would have cut the peers it syncs from, for as long as the
//! network lives. Pushed at it unasked, they cost what they always did.
//!
//! In a file of its own: the height is this process's (audit builds only),
//! once, before anything reads it.

#![cfg(all(feature = "audit", feature = "mldsa"))]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, BodySource, Chain};
use q21_core::consensus::{POLICY_ACTIVATION_NOTICE, TARGET_BLOCK_SECS};
use q21_core::forfeit;
use q21_core::hash::Hash256;
use q21_core::net::{magic_for, Node};
use q21_core::policy::{self, Policy, Satisfaction};
use q21_core::sha256::sha256;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction, TxIn, TxOut};
use q21_core::utxo::UtxoEntry;
use q21_core::wire::{InvItem, InvKind, Message, WireError, FORFEIT_VERSION};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NET: Network = Network::Regtest;
/// Where the new node stands when its peers announce the penalties.
const TIP: u64 = 3;
/// The height of the rule: further than the last two days, in which even a
/// penalty nobody asked for is excused.
const H: u64 = TIP + 2_002;
const _: () = assert!(TIP + 1 + POLICY_ACTIVATION_NOTICE < H);
const V: u64 = 1_000_000;
const SECRET: [u8; 32] = [0x5e; 32];
const VICTIM: Hash256 = Hash256([3; 32]);

fn revocable() -> Policy {
    Policy::Any(vec![
        Policy::Forfeit {
            rev: Hash256(sha256(&SECRET)),
            to: VICTIM,
        },
        Policy::Key {
            scheme: SchemeId::MlDsa87,
            pubkey_hash: Hash256([4; 32]),
        },
    ])
}

/// The penalty of `op` that pays `fee`: another id for each fee.
fn penalty(op: OutPoint, fee: u64) -> Transaction {
    let s = Satisfaction::Any {
        index: 0,
        branch: Box::new(Satisfaction::Forfeit(SECRET)),
    };
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prev_out: op,
            witness: policy::witness(&revocable(), &s),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOut {
            value: Amount::from_units(V - fee),
            scheme: SchemeId::MlDsa87,
            pubkey_hash: VICTIM,
        }],
        lock_time: 0,
    }
}

/// The outputs of an old balance, put straight into the unspent outputs of
/// every chain of this test, at the same block.
fn made(n: u8) -> OutPoint {
    OutPoint {
        txid: Hash256([n; 32]),
        index: 0,
    }
}

/// The blocks of the node ahead: a chain keeps only its recent bodies, and
/// reads the others from its file.
struct Archive(HashMap<Hash256, Block>);

impl BodySource for Archive {
    fn body(&self, id: &Hash256) -> Option<Block> {
        self.0.get(id).cloned()
    }
}

/// `blocks` from the first, the outputs `made(1..=8)` put in at [`TIP`].
fn chain(blocks: &[Block]) -> Chain {
    let mut c = Chain::new(NET, genesis_block(NET));
    for b in blocks {
        c.connect(b, b.header.time + 1).expect("the shared chain");
        if c.height() == TIP {
            plant(&mut c);
        }
    }
    c
}

fn plant(c: &mut Chain) {
    for n in 1..=8 {
        c.utxo.insert(
            made(n),
            UtxoEntry {
                output: revocable().output(Amount::from_units(V)),
                height: 1,
                is_coinbase: false,
            },
        );
    }
}

/// Waits for a condition, with a limit no machine comes near.
fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(300), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A raw connection, and what was read of it and not yet understood.
struct Peer {
    link: TcpStream,
    unread: Vec<u8>,
}

impl Peer {
    fn send(&mut self, m: &Message) {
        // A write the node may refuse by cutting the link.
        let _ = self.link.write_all(&m.frame(magic_for(NET)));
    }
}

/// An honest peer of protocol 7, far ahead, that completed the handshake.
fn peer(node: &Node, addr: SocketAddr, nonce: u64) -> Peer {
    peer_of(node, addr, nonce, FORFEIT_VERSION)
}

fn peer_of(node: &Node, addr: SocketAddr, nonce: u64, version: u32) -> Peer {
    let before = node.peer_count_established();
    let link = TcpStream::connect(addr).expect("connect");
    let _ = link.set_read_timeout(Some(Duration::from_millis(200)));
    let mut s = Peer {
        link,
        unread: Vec::new(),
    };
    let hello = Message::Version {
        version,
        timestamp: 0,
        nonce,
        user_agent: "q21:test".into(),
        start_height: H,
    };
    s.send(&hello);
    s.send(&Message::VerAck);
    wait("handshake", || node.peer_count_established() > before);
    s
}

/// Reads until `done` has seen enough of what the node sends.
fn read_until(s: &mut Peer, mut done: impl FnMut(&Message) -> bool) {
    let mut chunk = [0u8; 64 * 1024];
    let t = Instant::now();
    loop {
        assert!(t.elapsed() < Duration::from_secs(300), "nothing more came");
        match s.link.read(&mut chunk) {
            Ok(0) => panic!("the node cut an honest peer"),
            Ok(n) => s.unread.extend_from_slice(&chunk[..n]),
            Err(_) => {}
        }
        loop {
            match Message::parse(&s.unread, magic_for(NET)) {
                Ok((m, used)) => {
                    s.unread.drain(..used);
                    if done(&m) {
                        return;
                    }
                }
                Err(WireError::Incomplete) => break,
                Err(e) => panic!("unreadable frame: {e:?}"),
            }
        }
    }
}

/// Announces `txs`, and gives each one the node asks for, as an honest node.
fn relay(s: &mut Peer, txs: &[Transaction]) {
    let items = txs.iter().map(|t| InvItem {
        kind: InvKind::Tx,
        hash: t.txid(),
    });
    s.send(&Message::Inv(items.collect()));
    let mut asked: Vec<Hash256> = Vec::new();
    read_until(s, |m| {
        if let Message::GetData(items) = m {
            asked.extend(items.iter().map(|i| i.hash));
        }
        txs.iter().all(|t| asked.contains(&t.txid()))
    });
    for t in txs {
        s.send(&Message::Tx(Box::new(t.clone())));
    }
    s.send(&Message::Ping(77));
    read_until(s, |m| *m == Message::Pong(77));
}

#[test]
fn a_new_node_keeps_the_honest_peers_that_relay_penalties_far_above_it() {
    forfeit::audit_set_activation_height(NET, H);
    let mut c = chain(&[]);
    let blocks: Vec<Block> = (1..H)
        .map(|_| {
            let time = c.tip().time + TARGET_BLOCK_SECS;
            let miner = Hash256([0xaa; 32]);
            let b = c
                .mine_block(miner, SchemeId::MlDsa87, &[], time, 5_000_000)
                .expect("mining");
            c.connect(&b, b.header.time + 1).unwrap();
            if c.height() == TIP {
                plant(&mut c);
            }
            b
        })
        .collect();

    let new = Node::new(NET, chain(&blocks[..TIP as usize]));
    let addr = new.listen("127.0.0.1:0").expect("listen");

    // A peer that does not know the rule: counted for whoever asks, not
    // named in the log so long before.
    let old = peer_of(&new, addr, 9, FORFEIT_VERSION - 1);
    assert_eq!(new.peers_predating_forfeit(), 1);
    assert_eq!(new.warn_peers_predating_forfeit(), 0);
    drop(old);
    wait("the old peer gone", || new.peer_count() == 0);

    // Three honest peers, ten penalties each: twice what cuts a link.
    let mut honest: Vec<Peer> = (1..=3).map(|n| peer(&new, addr, n)).collect();
    for (s, n) in honest.iter_mut().zip(1u8..) {
        let txs: Vec<Transaction> = (0..10).map(|i| penalty(made(n), 5_000 + i)).collect();
        relay(s, &txs);
    }
    assert_eq!(new.peer_count_established(), 3, "an honest peer was cut");
    assert_eq!(new.mempool_len(), 0, "nothing of it can be mined yet");

    // Nobody asked for these: no node could honestly push them so early.
    let mut pushy = peer(&new, addr, 4);
    for i in 0..5 {
        pushy.send(&Message::Tx(Box::new(penalty(made(4), 5_000 + i))));
    }
    wait("what is pushed unasked still costs the link", || {
        new.peer_count_established() == 3
    });
    drop(honest);
    wait("the raw peers gone", || new.peer_count() == 0);

    // Synced from a real node across the whole range, it takes the same
    // penalties: now its next block can carry them.
    let bodies = blocks.iter().map(|b| (b.header.block_id(), b.clone()));
    c.set_body_source(Arc::new(Archive(bodies.collect())));
    let ahead = Node::new(NET, c);
    let hub = ahead.listen("127.0.0.1:0").expect("listen");
    new.connect(hub).expect("connect");
    wait("synced across the range", || {
        new.with_chain(|c| c.height()) == H - 1
    });
    let mut honest = peer(&new, addr, 5);
    let txs: Vec<Transaction> = (1..=8).map(|n| penalty(made(n), 5_000)).collect();
    relay(&mut honest, &txs);
    wait("the penalties in its pool", || {
        new.with_mempool(|m| txs.iter().all(|t| m.contains(&t.txid())))
    });
    assert_eq!(new.peer_count_established(), 2, "nobody was cut");
}
