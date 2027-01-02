//! Nodes that hold different valid copies of one payment still receive the
//! block that carries it as a compact block: the one copy they lack travels,
//! not the block.

#![cfg(feature = "mldsa")]

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::signature::Keypair;
use ml_dsa::{MlDsa87, SigningKey, B32};
use q21_core::address::Network;
use q21_core::chain::{genesis_block, Chain};
use q21_core::channel::keys::Signer;
use q21_core::channel::txbuild::{key_output, to_remote_claim_tx};
use q21_core::compact::{CompactBlock, Ids};
use q21_core::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS, TARGET_BLOCK_WEIGHT};
use q21_core::hash::Hash256;
use q21_core::net::{magic_for, Node};
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction, TxIn, Witness};
use q21_core::wire::{InvItem, InvKind, Message, WireError, WITNESS_IDS_VERSION};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NET: Network = Network::Regtest;
const KEY: SchemeId = SchemeId::MlDsa87;
const PAYMENTS: usize = 60;

/// A key whose signatures differ each time, as a wallet's do.
struct Key(SigningKey<MlDsa87>, Vec<u8>);

impl Key {
    fn new() -> Key {
        let sk = SigningKey::<MlDsa87>::from_seed(&B32::from([7; 32]));
        let public = sk.verifying_key().encode()[..].to_vec();
        Key(sk, public)
    }
}

impl Signer for Key {
    fn pubkey(&self) -> &[u8] {
        &self.1
    }

    fn sign(&self, message: &Hash256) -> Result<Vec<u8>, q21_core::sig::SignError> {
        let key = self.0.expanded_key();
        let signed = key.sign_randomized(message.as_bytes(), b"", &mut Counted);
        Ok(signed.unwrap().encode()[..].to_vec())
    }

    fn revocation_root(&self, _: &Hash256) -> [u8; 32] {
        unreachable!("no channel here")
    }
}

/// Never the same bytes twice: all that is asked of it here.
struct Counted;

impl TryRng for Counted {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.try_next_u64().map(|n| n as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        static N: AtomicU64 = AtomicU64::new(1);
        Ok(N.fetch_add(1, Ordering::SeqCst))
    }
    fn try_fill_bytes(&mut self, to: &mut [u8]) -> Result<(), Self::Error> {
        for part in to.chunks_mut(8) {
            let n = self.try_next_u64()?.to_le_bytes();
            part.copy_from_slice(&n[..part.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for Counted {}

/// Copies `from` into `to`, at most `rate` bytes a second, counting them.
fn pump(mut from: TcpStream, mut to: TcpStream, rate: u64, count: Arc<AtomicU64>) {
    let (mut due, mut buf) = (Instant::now(), [0u8; 2048]);
    while let Ok(n) = from.read(&mut buf) {
        if n == 0 || to.write_all(&buf[..n]).is_err() {
            break;
        }
        count.fetch_add(n as u64, Ordering::SeqCst);
        due = due.max(Instant::now()) + Duration::from_micros(n as u64 * 1_000_000 / rate);
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

fn slow_link(target: SocketAddr, rate: u64, count: &Arc<AtomicU64>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = count.clone();
    std::thread::spawn(move || {
        let (a, _) = listener.accept().unwrap();
        let b = TcpStream::connect(target).unwrap();
        let (a2, b2, c2) = (
            a.try_clone().unwrap(),
            b.try_clone().unwrap(),
            count.clone(),
        );
        std::thread::spawn(move || pump(a, b, rate, count));
        pump(b2, a2, rate, c2);
    });
    addr
}

/// The blocks up to one that cuts a reward in `PAYMENTS` outputs of `key`,
/// and that cut.
fn start(key: &Key) -> (Vec<q21_core::block::Block>, Transaction) {
    let mut chain = Chain::new(NET, genesis_block(NET));
    let mut blocks = Vec::new();
    let mut cut = None;
    for h in 1..=COINBASE_MATURITY + 151 {
        let txs: Vec<Transaction> = if h == COINBASE_MATURITY + 151 {
            let reward = &chain.block_at(150).unwrap().transactions[0];
            let spent = reward.outputs[0];
            let each = (spent.value.units() - 2_000_000) / PAYMENTS as u64;
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TxIn {
                    prev_out: OutPoint {
                        txid: reward.txid(),
                        index: 0,
                    },
                    witness: Witness::default(),
                    sequence: u32::MAX,
                }],
                outputs: vec![key_output(key.pubkey_hash(), each); PAYMENTS],
                lock_time: 0,
            };
            let m = tx.sighash(0, NET, &spent);
            tx.inputs[0].witness = Witness {
                pubkey: key.pubkey().to_vec(),
                signature: key.sign(&m).unwrap(),
            };
            cut = Some(tx.clone());
            vec![tx]
        } else {
            Vec::new()
        };
        let t = chain.tip().time + TARGET_BLOCK_SECS;
        let b = chain
            .mine_block(key.pubkey_hash(), KEY, &txs, t, 50_000_000)
            .unwrap();
        chain.connect(&b, t + 1).unwrap();
        blocks.push(b);
    }
    (blocks, cut.unwrap())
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

struct Passed {
    bytes: u64,
    took: Duration,
    block: u64,
}

/// A line of five nodes over links of `rate` bytes a second, all holding the
/// payments of the next block, `split` of them in a copy of its own for each
/// node. What the block costs to reach the last one.
fn passes(rate: u64, split: usize) -> Passed {
    let key = Key::new();
    let (blocks, cut) = start(&key);
    let pay = |i: usize| {
        let from = OutPoint {
            txid: cut.txid(),
            index: i as u32,
        };
        to_remote_claim_tx(from, &cut.outputs[i], Hash256([9; 32]), 20_000, NET, &key).unwrap()
    };
    let common: Vec<Transaction> = (0..PAYMENTS).map(pay).collect();
    let nodes: Vec<Node> = (0..5)
        .map(|_| {
            let mut c = Chain::new(NET, genesis_block(NET));
            for b in &blocks {
                c.connect(b, b.header.time + 1).unwrap();
            }
            Node::new(NET, c)
        })
        .collect();
    let count = Arc::new(AtomicU64::new(0));
    for pair in nodes.windows(2) {
        let to = slow_link(pair[0].listen("127.0.0.1:0").unwrap(), rate, &count);
        pair[1].connect(to).unwrap();
        assert!(until(Duration::from_secs(20), || {
            pair[1].peer_count_established() >= 1
        }));
    }
    assert!(until(Duration::from_secs(20), || {
        nodes[1..4].iter().all(|n| n.peer_count_established() == 2)
    }));
    for n in &nodes {
        n.with_chain_and_mempool(|c, m| {
            for (i, tx) in common.iter().enumerate() {
                let own = pay(i);
                assert!(own.txid() == tx.txid() && own.wtxid() != tx.wtxid());
                let tx = if i < split { &own } else { tx };
                m.accept(tx, &c.utxo, NET, c.height()).unwrap();
            }
        });
    }
    let block = nodes[0].with_chain_and_mempool(|c, m| {
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let txs = m.select_for_block(TARGET_BLOCK_WEIGHT);
        let b = c
            .mine_block(Hash256([3; 32]), KEY, &txs, t, 50_000_000)
            .unwrap();
        c.connect(&b, t + 1).unwrap();
        b
    });
    assert_eq!(block.transactions.len(), 1 + PAYMENTS);
    let (before, started) = (count.load(Ordering::SeqCst), Instant::now());
    nodes[0].announce_block(&block);
    let height = blocks.len() as u64 + 1;
    assert!(until(Duration::from_secs(180), || {
        nodes.iter().all(|n| n.height() == height)
    }));
    let passed = Passed {
        bytes: count.load(Ordering::SeqCst) - before,
        took: started.elapsed(),
        block: block.encode().len() as u64,
    };
    for n in &nodes {
        assert_eq!(n.stats.peers_banned.load(Ordering::Relaxed), 0);
        n.shutdown();
    }
    passed
}

#[test]
fn a_payment_held_in_several_copies_does_not_cost_a_block() {
    for split in [0, 1, 6] {
        let p = passes(64 * 1024, split);
        eprintln!(
            "{split} split: {} bytes over 4 links, {:?}, block of {} bytes",
            p.bytes, p.took, p.block
        );
        // The copies, and little more: nowhere near one block for each link.
        let copies = 4 * split as u64 * p.block / PAYMENTS as u64;
        assert!(
            p.bytes < copies + 4 * 20_000,
            "{} bytes for blocks of {}, {split} payments split",
            p.bytes,
            p.block
        );
    }
}

/// A peer on a raw socket that announced `version`.
struct Raw(TcpStream, Vec<u8>);

impl Raw {
    fn to(node: &Node, version: u32) -> Raw {
        let s = TcpStream::connect(node.listen("127.0.0.1:0").unwrap()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut raw = Raw(s, Vec::new());
        raw.send(&Message::Version {
            version,
            timestamp: 0,
            nonce: u64::from(version) + 1,
            user_agent: "test".into(),
            start_height: 0,
        });
        raw.send(&Message::VerAck);
        raw.wait(|m| matches!(m, Message::VerAck).then_some(()));
        raw
    }

    fn send(&mut self, m: &Message) {
        self.0.write_all(&m.frame(magic_for(NET))).unwrap();
    }

    /// The first message that `wanted` takes.
    fn wait<T>(&mut self, wanted: impl Fn(&Message) -> Option<T>) -> T {
        loop {
            match Message::parse(&self.1, magic_for(NET)) {
                Ok((m, used)) => {
                    self.1.drain(..used);
                    if let Some(t) = wanted(&m) {
                        return t;
                    }
                }
                Err(WireError::Incomplete) => {
                    let mut buf = [0u8; 65536];
                    let n = self.0.read(&mut buf).expect("an answer in time");
                    assert!(n > 0, "cut");
                    self.1.extend_from_slice(&buf[..n]);
                }
                Err(e) => panic!("{e:?}"),
            }
        }
    }
}

/// An earlier version is sent the identifiers it reads, and those it sends are
/// read: no transaction is asked for, and nothing is held against it.
#[test]
fn an_earlier_version_makes_and_reads_its_own_identifiers() {
    let key = Key::new();
    let (blocks, cut) = start(&key);
    let chain = || {
        let mut c = Chain::new(NET, genesis_block(NET));
        for b in &blocks {
            c.connect(b, b.header.time + 1).unwrap();
        }
        c
    };
    let pool: Vec<Transaction> = (0..8)
        .map(|i| {
            let from = OutPoint {
                txid: cut.txid(),
                index: i as u32,
            };
            to_remote_claim_tx(from, &cut.outputs[i], Hash256([9; 32]), 20_000, NET, &key).unwrap()
        })
        .collect();
    let mut c = chain();
    let t = c.tip().time + TARGET_BLOCK_SECS;
    let block = c
        .mine_block(Hash256([3; 32]), KEY, &pool, t, 50_000_000)
        .unwrap();
    c.connect(&block, t + 1).unwrap();
    let holder = Node::new(NET, c);
    let item = InvItem {
        kind: InvKind::CompactBlock,
        hash: block.header.block_id(),
    };
    for (version, ids) in [
        (WITNESS_IDS_VERSION - 1, Ids::Txid),
        (WITNESS_IDS_VERSION, Ids::Wtxid),
    ] {
        let mut asks = Raw::to(&holder, version);
        asks.send(&Message::GetData(vec![item]));
        let sent = asks.wait(|m| match m {
            Message::CmpctBlock(c) => Some((**c).clone()),
            _ => None,
        });
        let made = CompactBlock::from_block_by(&block, sent.nonce, ids);
        assert_eq!(sent, made, "{version}");

        let behind = Node::new(NET, chain());
        behind.with_chain_and_mempool(|c, m| {
            for tx in &pool {
                m.accept(tx, &c.utxo, NET, c.height()).unwrap();
            }
        });
        let mut gives = Raw::to(&behind, version);
        gives.send(&Message::Inv(vec![item]));
        gives.wait(|m| matches!(m, Message::GetData(v) if v[0].hash == item.hash).then_some(()));
        gives.send(&Message::CmpctBlock(Box::new(made)));
        let height = blocks.len() as u64 + 1;
        assert!(until(Duration::from_secs(20), || behind.height() == height));
        let stats = &behind.stats;
        assert_eq!(stats.compacts_without_round_trip.load(Ordering::Relaxed), 1);
        assert_eq!(stats.invalid_blocks.load(Ordering::Relaxed), 0);
        behind.shutdown();
    }
    holder.shutdown();
}
