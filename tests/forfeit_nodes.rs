//! Penalties by `Forfeit` between nodes that talk to each other: the one
//! exception of the pools, and the blocks of a miner that wrote his own.
//!
//! Two real nodes on local sockets, on regtest, where the rule holds from
//! block 1. The rule itself is attacked in `tests/forfeit.rs`.

#![cfg(feature = "mldsa")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::forfeit;
use q21_core::hash::Hash256;
use q21_core::mempool::{forfeit_replace_step, FORFEIT_FREE_REPLACEMENTS, OUTBID_MAX};
use q21_core::net::{magic_for, Node};
use q21_core::policy::{self, Policy, Satisfaction};
use q21_core::sha256::sha256;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction, TxIn, TxOut};
use q21_core::utxo::{UtxoEntry, UtxoView};
use q21_core::wire::{InvItem, InvKind, Message, WireError, PROTOCOL_VERSION};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const NET: Network = Network::Regtest;
const V: u64 = 1_000_000;
const SECRET: [u8; 32] = [0x5e; 32];
const VICTIM: Hash256 = Hash256([3; 32]);

fn revocable() -> Policy {
    Policy::Any(vec![
        Policy::Forfeit {
            rev: Hash256(sha256(&SECRET)),
            to: VICTIM,
        },
        Policy::All(vec![
            Policy::Key {
                scheme: SchemeId::MlDsa87,
                pubkey_hash: Hash256([2; 32]),
            },
            Policy::Older(5),
        ]),
    ])
}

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

/// The outputs of an old balance, on every chain of these tests: put straight
/// into the unspent outputs, no block being needed to make them.
fn made(n: u8) -> OutPoint {
    OutPoint {
        txid: Hash256([n; 32]),
        index: 0,
    }
}

/// A node on `blocks`, holding the outputs `made(1..=3)`.
fn node(blocks: &[Block]) -> Node {
    node_with(blocks, 3)
}

/// A node on `blocks`, holding the outputs `made(1..=count)`.
fn node_with(blocks: &[Block], count: u8) -> Node {
    let mut c = Chain::new(NET, genesis_block(NET));
    for b in blocks {
        c.connect(b, b.header.time + 1).expect("the shared chain");
    }
    for n in 1..=count {
        c.utxo.insert(
            made(n),
            UtxoEntry {
                output: revocable().output(Amount::from_units(V)),
                height: 1,
                is_coinbase: false,
            },
        );
    }
    Node::new(NET, c)
}

/// The blocks everybody starts from: a node with none believes it is behind.
fn shared() -> Vec<Block> {
    let mut c = Chain::new(NET, genesis_block(NET));
    (0..3)
        .map(|_| {
            let b = candidate(&c, &[]);
            c.connect(&b, b.header.time + 1).unwrap();
            b
        })
        .collect()
}

fn candidate(c: &Chain, txs: &[Transaction]) -> Block {
    let t = c.tip().time + TARGET_BLOCK_SECS;
    c.mine_block(Hash256([0xaa; 32]), SchemeId::MlDsa87, txs, t, 5_000_000)
        .expect("mining")
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Two linked nodes on one chain.
fn pair() -> (Node, Node) {
    let blocks = shared();
    let (a, b) = (node(&blocks), node(&blocks));
    let addr = a.listen("127.0.0.1:0").expect("listen");
    b.connect(addr).expect("connect");
    wait("both sides established", || {
        a.peer_count_established() == 1 && b.peer_count_established() == 1
    });
    (a, b)
}

/// `n`'s own wallet or a stranger behind it publishes `t`.
fn publish(n: &Node, t: &Transaction) {
    n.with_chain_and_mempool(|c, m| m.accept(t, &c.utxo, NET, c.height()))
        .expect("accepted");
    n.announce_tx(t.txid());
}

fn holds(n: &Node, t: &Transaction) -> bool {
    n.with_mempool(|m| m.contains(&t.txid()))
}

fn paid(n: &Node, t: &Transaction) -> bool {
    let op = OutPoint {
        txid: t.txid(),
        index: 0,
    };
    n.with_chain(|c| c.utxo.lookup(&op).is_some())
}

/// A better penalty crosses the network and takes the place of the poorer in
/// each pool, whichever side it comes from: twice between two blocks, and
/// then the best one.
#[test]
fn a_better_penalty_takes_the_place_in_every_pool() {
    let (a, b) = pair();
    let mut fee = 100;
    let mut held = penalty(made(1), fee);
    publish(&a, &held);
    wait("the first penalty at B", || holds(&b, &held));
    for turn in 0..=FORFEIT_FREE_REPLACEMENTS {
        fee = if turn < FORFEIT_FREE_REPLACEMENTS {
            fee + forfeit_replace_step(fee)
        } else {
            forfeit::most_fee(V)
        };
        let next = penalty(made(1), fee);
        let (from, to) = if turn % 2 == 0 { (&b, &a) } else { (&a, &b) };
        publish(from, &next);
        wait("the better one on the other side", || holds(to, &next));
        for n in [&a, &b] {
            assert!(!holds(n, &held));
            assert_eq!(n.mempool_len(), 1);
        }
        held = next;
    }
    assert_eq!((a.peer_count(), b.peer_count()), (1, 1), "nobody was cut");
    a.shutdown();
    b.shutdown();
}

/// Two penalties too close for one to replace the other: each node keeps the
/// one it saw first and relays the rest, and a block settles it.
#[test]
fn two_pools_may_hold_two_penalties_and_a_block_settles_it() {
    let (a, b) = pair();
    let (at_a, at_b) = (penalty(made(1), 5_000), penalty(made(1), 5_400));
    // In both pools before either is announced.
    for (n, t) in [(&a, &at_a), (&b, &at_b)] {
        n.with_chain_and_mempool(|c, m| m.accept(t, &c.utxo, NET, c.height()))
            .unwrap();
    }
    a.announce_tx(at_a.txid());
    b.announce_tx(at_b.txid());
    // Another one, announced after, crosses: what came before has been read.
    let other = penalty(made(2), 1_000);
    publish(&a, &other);
    wait("the other penalty at B", || holds(&b, &other));
    let back = penalty(made(3), 1_000);
    publish(&b, &back);
    wait("and one the other way", || holds(&a, &back));
    assert!(holds(&a, &at_a) && !holds(&a, &at_b));
    assert!(holds(&b, &at_b) && !holds(&b, &at_a));

    // B mines what it holds; A holds another for that output.
    let block = b.with_chain_and_mempool(|c, m| {
        let block = candidate(c, &m.select_for_block(u64::MAX));
        c.connect(&block, block.header.time + 1).unwrap();
        m.on_own_block_connected(&block, &c.utxo, NET, c.height());
        block
    });
    b.announce_block(&block);
    wait("A on the block of B", || {
        a.tip_id() == block.header.block_id()
    });
    assert!(paid(&a, &at_b) && paid(&a, &other) && paid(&a, &back));
    wait("A's pool emptied", || a.mempool_len() == 0);
    assert_eq!((a.peer_count(), b.peer_count()), (1, 1));
    a.shutdown();
    b.shutdown();
}

/// The miner writes the penalty again to keep the whole fee: his block is
/// announced by the ids of its transactions, one of which nobody else has
/// ever seen. The other node asks for that one, connects the block, and lets
/// its own go.
#[test]
fn a_block_with_a_rewritten_penalty_is_rebuilt_from_its_announcement() {
    let (a, b) = pair();
    let (seen, known) = (penalty(made(1), 3_000), penalty(made(2), 3_000));
    for t in [&seen, &known] {
        publish(&a, t);
        wait("at B", || holds(&b, t));
    }
    let rewritten = penalty(made(1), 20_000);
    let asked = |n: &Node| {
        let s = &n.stats;
        (
            s.compacts_received.load(Ordering::Relaxed),
            s.compacts_without_round_trip.load(Ordering::Relaxed),
            s.compacts_reconstructed.load(Ordering::Relaxed),
            s.compacts_rejected.load(Ordering::Relaxed),
        )
    };
    let before = asked(&a);
    let block = b.with_chain_and_mempool(|c, m| {
        // His own pool still holds the one everybody has.
        let block = candidate(c, &[rewritten.clone(), known.clone()]);
        c.connect(&block, block.header.time + 1).unwrap();
        m.on_own_block_connected(&block, &c.utxo, NET, c.height());
        block
    });
    assert_eq!(b.mempool_len(), 0, "his pool let the other one go");
    b.announce_block(&block);
    wait("A on the block of B", || {
        a.tip_id() == block.header.block_id()
    });
    let after = asked(&a);
    assert_eq!(after.0, before.0 + 1, "it came as a compact block");
    assert_eq!(after.1, before.1, "with something to ask for");
    assert_eq!(after.3, before.3, "and was not refused");
    assert!(paid(&a, &rewritten) && !paid(&a, &seen) && paid(&a, &known));
    wait("A's pool emptied", || a.mempool_len() == 0);
    assert_eq!((a.peer_count(), b.peer_count()), (1, 1));
    a.shutdown();
    b.shutdown();
}

/// A raw connection, and what was read of it and not yet understood.
struct Raw {
    link: TcpStream,
    unread: Vec<u8>,
}

impl Raw {
    /// Connects to `node` and completes the handshake.
    fn to(node: &Node, addr: SocketAddr, nonce: u64) -> Raw {
        let before = node.peer_count_established();
        let link = TcpStream::connect(addr).expect("connect");
        let _ = link.set_read_timeout(Some(Duration::from_millis(200)));
        let mut raw = Raw {
            link,
            unread: Vec::new(),
        };
        raw.send(&Message::Version {
            version: PROTOCOL_VERSION,
            timestamp: 0,
            nonce,
            user_agent: "q21:test".into(),
            start_height: 3,
        });
        raw.send(&Message::VerAck);
        wait("handshake", || node.peer_count_established() > before);
        raw
    }

    fn send(&mut self, m: &Message) {
        self.link
            .write_all(&m.frame(magic_for(NET)))
            .expect("the node cut the link");
    }

    /// Hands each message of the node to `done`, until it says it is enough.
    fn read_until(&mut self, mut done: impl FnMut(Message) -> bool) {
        let mut chunk = [0u8; 64 * 1024];
        let t = Instant::now();
        loop {
            while let Some(m) = self.next() {
                if done(m) {
                    return;
                }
            }
            assert!(t.elapsed() < Duration::from_secs(120), "nothing more came");
            match self.link.read(&mut chunk) {
                Ok(0) => panic!("the node cut the link"),
                Ok(n) => self.unread.extend_from_slice(&chunk[..n]),
                Err(_) => {}
            }
        }
    }

    fn next(&mut self) -> Option<Message> {
        match Message::parse(&self.unread, magic_for(NET)) {
            Ok((m, used)) => {
                self.unread.drain(..used);
                Some(m)
            }
            Err(WireError::Incomplete) => None,
            Err(e) => panic!("unreadable frame: {e:?}"),
        }
    }
}

/// Somebody raises the penalties of sixty outputs of his own to the end, in
/// one breath, over three connections: more than a thousand of them, twice
/// what a node keeps to answer those it announced them to. Each output gives
/// four announcements and no more, the best penalty of each is taken, and
/// the neighbor that asks for all it was told of, once it is over, is
/// answered for every one.
#[test]
fn a_storm_of_raises_leaves_no_request_unanswered() {
    const RAISED: u8 = 60;
    let node = node_with(&shared(), RAISED + 1);
    let addr = node.listen("127.0.0.1:0").expect("listen");
    let most = forfeit::most_fee(V);
    let mut ladder = vec![10];
    while let Some(next) = ladder
        .last()
        .map(|f| f + forfeit_replace_step(*f))
        .filter(|f| *f < most)
    {
        ladder.push(next);
    }
    ladder.push(most);
    assert!(usize::from(RAISED) * (ladder.len() - 1) > 2 * OUTBID_MAX);

    let mut neighbor = Raw::to(&node, addr, 100);
    let mut senders: Vec<Raw> = (1..=3).map(|n| Raw::to(&node, addr, n)).collect();
    for n in 1..=RAISED {
        for fee in &ladder {
            let t = Box::new(penalty(made(n), *fee));
            senders[usize::from(n % 3)].send(&Message::Tx(t));
        }
    }
    // A pong comes once the node has judged all that was sent before it.
    for s in &mut senders {
        s.send(&Message::Ping(77));
        s.read_until(|m| m == Message::Pong(77));
    }
    // Announced last, asked for last, given last.
    let last = penalty(made(RAISED + 1), 10);
    publish(&node, &last);
    let mut told: Vec<Hash256> = Vec::new();
    neighbor.read_until(|m| {
        if let Message::Inv(items) = m {
            let txs = items.iter().filter(|i| i.kind == InvKind::Tx);
            told.extend(txs.map(|i| i.hash));
        }
        told.last() == Some(&last.txid())
    });
    for ask in told.chunks(512) {
        let items = ask.iter().map(|hash| InvItem {
            kind: InvKind::Tx,
            hash: *hash,
        });
        neighbor.send(&Message::GetData(items.collect()));
    }
    let mut given: Vec<Hash256> = Vec::new();
    neighbor.read_until(|m| {
        if let Message::Tx(t) = m {
            given.push(t.txid());
        }
        given.last() == Some(&last.txid())
    });
    let missing = told.iter().filter(|t| !given.contains(t)).count();
    assert_eq!(missing, 0, "of {} announced", told.len());
    for n in 1..=RAISED {
        assert!(holds(&node, &penalty(made(n), most)), "the best of {n}");
    }
    let each = usize::from(FORFEIT_FREE_REPLACEMENTS) + 2;
    assert_eq!(told.len(), usize::from(RAISED) * each + 1);
    node.shutdown();
}
