//! `Forfeit` around its activation height, on a chain that has one.
//!
//! The height of testnet is far above what a test can mine, so this process
//! gives one to regtest ([`H`]; audit builds only, once, before anything
//! reads it). Policy outputs are open there from block 1, as they are on
//! testnet long before any height of `Forfeit`.
//!
//! The boundary: below `H`, in a block and in the pool, a policy that holds a
//! `Forfeit` is what it was before the rule existed, an unknown node, by
//! whichever branch it is spent; at `H` it is read. A reorganization never
//! lets one below `H`, and the relay spares the peers that cannot read it.
//!
//! What a node of the version before makes of the same blocks was run apart,
//! with that version itself.

#![cfg(all(feature = "audit", feature = "mldsa"))]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Accept, Chain, ChainError};
use q21_core::channel::{ChannelKey, Signer};
use q21_core::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS};
use q21_core::forfeit;
use q21_core::hash::Hash256;
use q21_core::memhard::{PowTable, TableParams};
use q21_core::mempool::{Mempool, MempoolError};
use q21_core::policy::{self, Policy, PolicyError, Satisfaction};
use q21_core::pow;
use q21_core::sha256::sha256;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};
use q21_core::utxo::UtxoView;
use q21_core::validate::ValidationError;
use std::slice::from_ref;
use std::sync::OnceLock;

const NET: Network = Network::Regtest;
/// The first block of this process that may show a `Forfeit`.
const H: u64 = COINBASE_MATURITY + 230;
/// The block that makes the outputs the tests spend: below `H`, where
/// nothing tells them from any other policy output.
const MADE: u64 = H - 10;
/// How many of them.
const OUTPUTS: u32 = 4;
const D: u16 = 5;
const V: u64 = 1_000_000;
const FEE: u64 = 2_000;
const ATTEMPTS: u64 = 5_000_000;
const SECRET: [u8; 32] = [0x5e; 32];

fn activate() {
    forfeit::audit_set_activation_height(NET, H);
    assert_eq!(forfeit::activation_height(NET), H);
}

fn miner() -> &'static ChannelKey {
    static K: OnceLock<ChannelKey> = OnceLock::new();
    K.get_or_init(|| ChannelKey::from_seed(&[1; 32]))
}

fn cheater() -> &'static ChannelKey {
    static K: OnceLock<ChannelKey> = OnceLock::new();
    K.get_or_init(|| ChannelKey::from_seed(&[2; 32]))
}

const VICTIM: Hash256 = Hash256([3; 32]);

fn units(v: u64) -> Amount {
    Amount::from_units(v)
}

fn key_out(hash: Hash256, v: u64) -> TxOut {
    TxOut {
        value: units(v),
        scheme: SchemeId::MlDsa87,
        pubkey_hash: hash,
    }
}

fn revocable() -> Policy {
    Policy::Any(vec![
        Policy::Forfeit {
            rev: Hash256(sha256(&SECRET)),
            to: VICTIM,
        },
        Policy::All(vec![
            Policy::Key {
                scheme: SchemeId::MlDsa87,
                pubkey_hash: cheater().pubkey_hash(),
            },
            Policy::Older(D),
        ]),
    ])
}

fn spend(op: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prev_out: op,
            witness: Witness::default(),
            sequence: u32::MAX,
        }],
        outputs,
        lock_time: 0,
    }
}

fn penalty(op: OutPoint, fee: u64) -> Transaction {
    let mut tx = spend(op, vec![key_out(VICTIM, V - fee)]);
    let s = Satisfaction::Any {
        index: 0,
        branch: Box::new(Satisfaction::Forfeit(SECRET)),
    };
    tx.inputs[0].witness = policy::witness(&revocable(), &s);
    tx
}

fn delayed(op: OutPoint) -> Transaction {
    let p = revocable();
    let mut tx = spend(op, vec![key_out(cheater().pubkey_hash(), V - FEE)]);
    let m = policy::sighash(&tx, 0, NET, &p.output(units(V)), &p, 1, &[1]);
    let s = Satisfaction::Any {
        index: 1,
        branch: Box::new(Satisfaction::All(vec![
            Satisfaction::Key {
                pubkey: cheater().pubkey().to_vec(),
                signature: cheater().sign(&m).unwrap(),
            },
            Satisfaction::Older,
        ])),
    };
    tx.inputs[0].witness = policy::witness(&p, &s);
    tx
}

fn plain(op: OutPoint, spent: &TxOut, outputs: Vec<TxOut>) -> Transaction {
    let mut tx = spend(op, outputs);
    let m = tx.sighash(0, NET, spent);
    tx.inputs[0].witness = Witness {
        pubkey: miner().pubkey().to_vec(),
        signature: miner().sign(&m).unwrap(),
    };
    tx
}

fn table() -> std::sync::Arc<PowTable> {
    static TABLE: OnceLock<std::sync::Arc<PowTable>> = OnceLock::new();
    TABLE
        .get_or_init(|| std::sync::Arc::new(PowTable::build(TableParams::for_network(NET), 0)))
        .clone()
}

fn new_chain() -> Chain {
    let c = Chain::new(NET, genesis_block(NET));
    c.adopt_table(table());
    c
}

fn mine_for(c: &Chain, txs: &[Transaction], miner: Hash256) -> Block {
    let t = c.tip().time + TARGET_BLOCK_SECS;
    c.mine_block(miner, SchemeId::MlDsa87, txs, t, ATTEMPTS)
        .expect("mining")
}

fn mine(c: &Chain, txs: &[Transaction]) -> Block {
    mine_for(c, txs, miner().pubkey_hash())
}

fn connect(c: &mut Chain, b: &Block) -> Result<(), ValidationError> {
    c.connect(b, b.header.time + 1).map(|_| ())
}

fn reward(b: &Block) -> (OutPoint, TxOut) {
    let cb = &b.transactions[0];
    let op = OutPoint {
        txid: cb.txid(),
        index: 0,
    };
    (op, cb.outputs[0])
}

/// The blocks up to `H - 2`: rewards of the miner, and, in block [`MADE`],
/// [`OUTPUTS`] outputs under [`revocable`]. Mined once.
fn prefix() -> &'static (Vec<Block>, Vec<OutPoint>) {
    static BLOCKS: OnceLock<(Vec<Block>, Vec<OutPoint>)> = OnceLock::new();
    BLOCKS.get_or_init(|| {
        activate();
        let mut c = new_chain();
        let mut blocks: Vec<Block> = Vec::new();
        let mut made = Vec::new();
        for h in 1..=H - 2 {
            let mut txs = Vec::new();
            if h == MADE {
                let (op, o) = reward(&blocks[199]);
                let mut outputs: Vec<TxOut> =
                    (0..OUTPUTS).map(|_| revocable().output(units(V))).collect();
                let rest = o.value.units() - u64::from(OUTPUTS) * V - FEE;
                outputs.push(key_out(miner().pubkey_hash(), rest));
                let tx = plain(op, &o, outputs);
                made = (0..OUTPUTS)
                    .map(|index| OutPoint {
                        txid: tx.txid(),
                        index,
                    })
                    .collect();
                txs.push(tx);
            }
            let b = mine(&c, &txs);
            connect(&mut c, &b).expect("the prefix");
            blocks.push(b);
        }
        (blocks, made)
    })
}

/// A chain at `H - 2`, and the outputs made below `H`.
fn at_h_minus_2() -> (Chain, Vec<OutPoint>) {
    activate();
    let (blocks, made) = prefix();
    let mut c = new_chain();
    for b in blocks {
        connect(&mut c, b).expect("replay");
    }
    assert_eq!(c.height(), H - 2);
    (c, made.clone())
}

fn unknown() -> ValidationError {
    ValidationError::Policy(PolicyError::UnknownNode(7))
}

#[test]
fn the_process_moved_only_regtest() {
    activate();
    assert!(forfeit::has_transition(NET));
    assert!(!forfeit::may_appear_on(Network::Mainnet));
    assert_eq!(
        forfeit::activation_height(Network::Testnet),
        q21_core::consensus::FORFEIT_ACTIVATION_TESTNET
    );
    assert_eq!(forfeit::scheduled_activation(NET), 1);
}

/// The last block and the first, the pool a block ahead of the tip, and both
/// branches: the honest owner waits for the height too.
#[test]
fn below_h_the_tag_is_an_unknown_node_and_at_h_it_is_read() {
    let (mut c, made) = at_h_minus_2();
    let spends = [penalty(made[0], FEE), delayed(made[1])];
    let pool = |c: &Chain, tx: &Transaction| {
        Mempool::new()
            .accept(tx, &c.utxo, NET, c.height())
            .map(|_| ())
    };
    for tx in &spends {
        assert_eq!(pool(&c, tx), Err(MempoolError::Validation(unknown())));
        let early = mine(&c, from_ref(tx));
        assert_eq!(early.header.height, H - 1);
        assert_eq!(connect(&mut c, &early), Err(unknown()));
        assert_eq!(c.height(), H - 2, "the refused block is not connected");
    }
    let empty = mine(&c, &[]);
    connect(&mut c, &empty).expect("an ordinary block at H - 1");

    // The tip at H - 1: the next block is H.
    let mut m = Mempool::new();
    for tx in &spends {
        m.accept(tx, &c.utxo, NET, c.height())
            .expect("for the block at H");
    }
    let at_h = mine(&c, &m.select_for_block(u64::MAX));
    assert_eq!((at_h.header.height, at_h.transactions.len()), (H, 3));
    connect(&mut c, &at_h).expect("the template is valid at H");
    assert!(made[..2].iter().all(|op| c.utxo.lookup(op).is_none()));
}

/// The pool says the same of a spend of an output still waiting: an unknown
/// node, as before the rule existed, and not a delay to wait for.
#[test]
fn below_h_the_pool_reads_no_delay_in_what_it_cannot_read() {
    let (c, _) = at_h_minus_2();
    let (op, o) = reward(&prefix().0[200]);
    let make = plain(
        op,
        &o,
        vec![
            revocable().output(units(V)),
            key_out(miner().pubkey_hash(), o.value.units() - V - FEE),
        ],
    );
    let child = delayed(OutPoint {
        txid: make.txid(),
        index: 0,
    });
    let mut m = Mempool::new();
    m.accept(&make, &c.utxo, NET, c.height())
        .expect("an output shows only a hash");
    assert_eq!(
        m.accept(&child, &c.utxo, NET, c.height()),
        Err(MempoolError::Validation(unknown()))
    );
    // From the height on, the delay is what is said.
    let mut c = c;
    let b = mine(&c, &[]);
    connect(&mut c, &b).unwrap();
    assert!(matches!(
        m.accept(&child, &c.utxo, NET, c.height()),
        Err(MempoolError::Validation(ValidationError::Policy(
            PolicyError::TooEarly { .. }
        )))
    ));
}

#[test]
fn a_reorganization_onto_a_branch_crossing_h_with_a_penalty_is_adopted() {
    let (mut a, made) = at_h_minus_2();
    let (mut b, _) = at_h_minus_2();
    let tx = penalty(made[0], FEE);
    for _ in 0..2 {
        let blk = mine_for(&a, &[], Hash256([0xaa; 32]));
        connect(&mut a, &blk).unwrap();
    }
    let mut last = None;
    for txs in [vec![], vec![tx.clone()], vec![]] {
        let blk = mine_for(&b, &txs, Hash256([0xbb; 32]));
        connect(&mut b, &blk).unwrap();
        last = Some(a.submit(&blk, blk.header.time + 1).expect("valid branch"));
    }
    assert!(matches!(last, Some(Accept::Reorganized { .. })));
    assert_eq!(a.tip_id(), b.tip_id());
    assert!(a.utxo.lookup(&made[0]).is_none());

    // And off it again, onto a longer branch without the penalty: it comes
    // back to the pool, where a better one may still take its place.
    let (mut d, _) = at_h_minus_2();
    for _ in 0..4 {
        let blk = mine_for(&d, &[], Hash256([0xdd; 32]));
        connect(&mut d, &blk).unwrap();
        a.submit(&blk, blk.header.time + 1).expect("valid branch");
    }
    assert_eq!(a.tip_id(), d.tip_id());
    let mut m = Mempool::new();
    let abandoned = a.take_disconnected();
    assert_eq!(
        m.return_abandoned(&abandoned, &a.utxo, NET, a.height()),
        1,
        "the penalty: the next block is above H"
    );
    assert_eq!(m.txids(), vec![tx.txid()]);
    let better = penalty(made[0], FEE + 1_000);
    m.accept(&better, &a.utxo, NET, a.height())
        .expect("a better one");
    let blk = mine(&a, &m.select_for_block(u64::MAX));
    connect(&mut a, &blk).expect("the template after the reorganization");
    assert!(a.utxo.lookup(&made[0]).is_none());
}

/// A branch whose penalty sits at `H - 1` is invalid, however much work
/// follows it.
#[test]
fn a_branch_with_a_penalty_below_h_is_never_adopted() {
    let (mut a, made) = at_h_minus_2();
    let (mut b, _) = at_h_minus_2();
    let blk = mine_for(&a, &[], Hash256([0xaa; 32]));
    connect(&mut a, &blk).unwrap();
    let before = a.tip_id();

    // `bad` connects nowhere, so its child is an honest block at H moved onto
    // it, and mined again: same height, same coinbase, same difficulty.
    let bad = mine_for(&b, &[penalty(made[0], FEE)], Hash256([0xbb; 32]));
    assert_eq!(bad.header.height, H - 1);
    let good = mine_for(&b, &[], Hash256([0xbb; 32]));
    connect(&mut b, &good).unwrap();
    let mut child = mine_for(&b, &[], Hash256([0xcc; 32]));
    child.header.prev_block = bad.header.block_id();
    child.header.nonce = 0;
    pow::mine_with_table(&mut child.header, &table(), ATTEMPTS).expect("re-mining");

    assert_eq!(
        a.submit(&bad, bad.header.time + 1),
        Ok(Accept::SideBranch),
        "equal work: only stored"
    );
    let r = a.submit(&child, child.header.time + 1);
    assert!(
        matches!(&r, Err(ChainError::Validation(e)) if *e == unknown()),
        "{r:?}"
    );
    assert_eq!(a.tip_id(), before, "the chain stays on its branch");
    assert!(a.utxo.lookup(&made[0]).is_some());
}

/// The tip going back below `H - 1` leaves the pool holding what the next
/// block cannot read: it drops it, by whichever branch it spends, and keeps
/// the rest. Kept, it would make every miner build an invalid block.
#[test]
fn the_pool_drops_what_shows_a_forfeit_when_the_tip_goes_back() {
    let (mut c, made) = at_h_minus_2();
    let b = mine(&c, &[]);
    connect(&mut c, &b).unwrap();
    let (op, o) = reward(&prefix().0[200]);
    let ordinary = plain(
        op,
        &o,
        vec![key_out(miner().pubkey_hash(), o.value.units() - FEE)],
    );
    let mut m = Mempool::new();
    for tx in [&penalty(made[0], FEE), &delayed(made[1]), &ordinary] {
        m.accept(tx, &c.utxo, NET, c.height()).expect("at H - 1");
    }
    m.revalidate(&c.utxo, NET, c.height());
    assert_eq!(m.len(), 3, "nothing changes while the next block is at H");

    assert!(c.disconnect());
    assert_eq!(c.height(), H - 2);
    m.revalidate(&c.utxo, NET, c.height());
    assert_eq!(m.txids(), vec![ordinary.txid()]);
    let b = mine(&c, &m.select_for_block(u64::MAX));
    connect(&mut c, &b).expect("the template at H - 1");
}

/// A pool saved with penalties and read back at a start: below the height
/// they are dropped, as they would be refused; from the block before it on
/// they come back, the node's own as its own, one for each output, the best.
#[test]
fn a_restart_reads_back_the_penalties_the_next_block_can_carry() {
    let (mut c, made) = at_h_minus_2();
    let saved = [
        penalty(made[0], FEE),
        penalty(made[0], FEE + 1_000),
        delayed(made[1]),
        penalty(made[2], FEE),
    ];
    let own = |t: &Transaction| t.inputs[0].prev_out == made[0];
    let restore = |c: &Chain| {
        let mut m = Mempool::new();
        let n = m.restore_saved(&saved, &own, &c.utxo, NET, c.height());
        (m, n)
    };
    let (m, n) = restore(&c);
    assert_eq!((m.len(), n), (0, 0), "the next block is H - 1");
    let b = mine(&c, &[]);
    connect(&mut c, &b).unwrap();
    let (m, n) = restore(&c);
    assert_eq!((m.len(), n), (3, 4));
    assert_eq!(m.ordered_local_transactions(), vec![saved[1].clone()]);
    let b = mine(&c, &m.select_for_block(u64::MAX));
    assert_eq!(b.transactions.len(), 4);
    connect(&mut c, &b).expect("the template after the restart");
}

/// The relay: whom a penalty is offered to, and whose fault an early one is.
mod relay {
    use super::*;
    use q21_core::net::{magic_for, reads_forfeits, Node};
    use q21_core::wire::{InvItem, InvKind, Message, WireError, FORFEIT_VERSION};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::{Duration, Instant};

    /// The version before the one that follows the height.
    const OLD: u32 = FORFEIT_VERSION - 1;

    fn wait(what: &str, mut f: impl FnMut() -> bool) {
        let t = Instant::now();
        while !f() {
            assert!(t.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn established(node: &Node) -> usize {
        node.peer_list()
            .iter()
            .filter(|p| p.handshake_complete)
            .count()
    }

    /// A raw peer that completed the handshake with `version`.
    fn peer(node: &Node, addr: SocketAddr, version: u32) -> TcpStream {
        let mut s = TcpStream::connect(addr).expect("connect");
        let before = established(node);
        let hello = Message::Version {
            version,
            timestamp: 0,
            nonce: 0x5eed_0000 + u64::from(version),
            user_agent: "q21:test".into(),
            start_height: H,
        };
        send(&mut s, &hello);
        send(&mut s, &Message::VerAck);
        wait("handshake", || established(node) > before);
        s
    }

    fn send(s: &mut TcpStream, m: &Message) {
        // A write the node may refuse by cutting the link.
        let _ = s.write_all(&m.frame(magic_for(NET)));
    }

    /// Reads what the node sends until `done` says it is enough.
    fn read_until(s: &mut TcpStream, done: impl Fn(&[Message]) -> bool) -> Vec<Message> {
        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
        let (mut buf, mut out) = (Vec::new(), Vec::new());
        let mut chunk = [0u8; 64 * 1024];
        let t = Instant::now();
        while !done(&out) {
            assert!(t.elapsed() < Duration::from_secs(60), "nothing more came");
            match s.read(&mut chunk) {
                Ok(0) => panic!("the node cut the link"),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => {}
            }
            loop {
                match Message::parse(&buf, magic_for(NET)) {
                    Ok((m, used)) => {
                        buf.drain(..used);
                        out.push(m);
                    }
                    Err(WireError::Incomplete) => break,
                    Err(e) => panic!("unreadable frame: {e:?}"),
                }
            }
        }
        out
    }

    /// Waits until the node has read everything sent to it so far.
    fn until_read(s: &mut TcpStream) {
        send(s, &Message::Ping(77));
        read_until(s, |m| m.contains(&Message::Pong(77)));
    }

    fn offers(msgs: &[Message], tx: &Transaction) -> bool {
        msgs.iter().any(|m| {
            matches!(m, Message::Inv(items)
                if items.iter().any(|i| i.kind == InvKind::Tx && i.hash == tx.txid()))
        })
    }

    fn gives(msgs: &[Message], tx: &Transaction) -> bool {
        msgs.iter()
            .any(|m| matches!(m, Message::Tx(t) if t.txid() == tx.txid()))
    }

    #[test]
    fn a_forfeit_is_offered_only_to_the_peers_that_read_it() {
        let (mut c, made) = at_h_minus_2();
        let b = mine(&c, &[]);
        connect(&mut c, &b).unwrap();
        let (op, o) = reward(&prefix().0[200]);
        let ordinary = plain(
            op,
            &o,
            vec![key_out(miner().pubkey_hash(), o.value.units() - FEE)],
        );
        // Both branches show the condition, so both are kept back.
        let shown = [penalty(made[0], FEE), delayed(made[1])];
        assert!(reads_forfeits(NET, FORFEIT_VERSION) && !reads_forfeits(NET, OLD));

        let node = Node::new(NET, c);
        let addr = node.listen("127.0.0.1:0").expect("listen");
        let mut old = peer(&node, addr, OLD);
        let mut new = peer(&node, addr, FORFEIT_VERSION);
        for tx in shown.iter().chain([&ordinary]) {
            node.with_chain_and_mempool(|c, m| m.accept_local(tx, &c.utxo, NET, c.height()))
                .expect("accepted at H - 1");
            node.announce_tx(tx.txid());
        }
        // The ordinary one was announced last, and the links keep the order:
        // once it is there, whatever was to come before it has come.
        let last = |m: &[Message]| offers(m, &ordinary);
        let at_once = (read_until(&mut old, last), read_until(&mut new, last));
        node.announce_mempool();
        let again = (read_until(&mut old, last), read_until(&mut new, last));
        for (to_old, to_new) in [&at_once, &again] {
            for tx in &shown {
                assert!(offers(to_new, tx));
                assert!(!offers(to_old, tx), "{to_old:?}");
            }
        }

        // Asked for by id all the same: given to the one, not to the other.
        let ask = Message::GetData(
            shown
                .iter()
                .chain([&ordinary])
                .map(|t| InvItem {
                    kind: InvKind::Tx,
                    hash: t.txid(),
                })
                .collect(),
        );
        send(&mut old, &ask);
        send(&mut new, &ask);
        let last = |m: &[Message]| gives(m, &ordinary);
        let (to_old, to_new) = (read_until(&mut old, last), read_until(&mut new, last));
        for tx in &shown {
            assert!(gives(&to_new, tx) && !gives(&to_old, tx));
        }
        assert_eq!(node.peer_count(), 2);
        node.shutdown();
    }

    /// From the notice before the height on — here from the start, `H` being
    /// closer — the peers of a version that does not know the rule are
    /// counted in `getinfo`, and named in the log once for each link.
    #[test]
    fn the_peers_that_predate_the_height_are_counted_and_named_once() {
        let (c, _) = at_h_minus_2();
        let node = Node::new(NET, c);
        let addr = node.listen("127.0.0.1:0").expect("listen");
        let _new = peer(&node, addr, FORFEIT_VERSION);
        assert_eq!(node.peers_predating_forfeit(), 0);
        assert_eq!(node.warn_peers_predating_forfeit(), 0);
        let _old = peer(&node, addr, OLD);
        assert_eq!(node.peers_predating_forfeit(), 1);
        assert_eq!(node.warn_peers_predating_forfeit(), 1);
        assert_eq!(node.warn_peers_predating_forfeit(), 0, "once per link");
        // It follows the policies: that other warning is not for it.
        assert_eq!(node.peers_predating_activation(), 0);
        // Another right after waits for the next line.
        let _older = peer(&node, addr, OLD - 1);
        assert_eq!(node.warn_peers_predating_forfeit(), 0, "one line at a time");
        let ctx = q21_core::rpc::RpcContext::read_only(std::sync::Arc::new(node.clone()), NET);
        let raw = ctx.handle(r#"{"jsonrpc":"2.0","id":1,"method":"getinfo"}"#);
        let told = q21_core::json::parse(&raw)
            .ok()
            .and_then(|i| i.get("result").cloned())
            .and_then(|r| r.get("forfeit_rule").cloned())
            .and_then(|r| r.get("peers_predating_activation").and_then(|n| n.as_u64()));
        assert_eq!(told, Some(2));
        node.shutdown();

        // A node looks by itself, with the rest of its maintenance.
        let node = Node::new(NET, at_h_minus_2().0);
        let addr = node.listen("127.0.0.1:0").expect("listen");
        let _old = peer(&node, addr, OLD);
        node.maintain_peers();
        assert_eq!(node.warn_peers_predating_forfeit(), 0, "already named");
        node.shutdown();
    }

    /// The line says from which block, what an older node does, and what its
    /// operator installs; a user agent is shown as in any other.
    #[test]
    fn the_warning_says_what_an_older_node_does() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let evil = "q21:0.6\nwarning: forged".to_string();
        let old = [
            (addr, OLD, "q21:0.6.10+chanv3".to_string()),
            (addr, OLD, evil),
        ];
        let line = q21_core::net::forfeit_warning(15_050, 14_950, &old);
        for part in [
            "warning: 2 peer(s)",
            "at block 15050, 100 blocks from now",
            "stop following the chain at the first block that spends an output under it",
            "0.6.11 or later",
            "\"q21:0.6.10+chanv3\", protocol 6",
            "not shown",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
        assert!(!line.contains('\n'), "{line}");
        let line = q21_core::net::forfeit_warning(15_050, 15_050, &old);
        assert!(line.contains("since block 15050"), "{line}");
    }

    /// Announced, then replaced before the neighbors asked for it: they are
    /// still answered. Unanswered, each request held one of their slots for a
    /// minute, and a few outputs raised to the end in one breath stopped what
    /// the node relays to them. Those who cannot read it are given neither.
    #[test]
    fn a_penalty_replaced_since_it_was_announced_is_still_given() {
        let (mut c, made) = at_h_minus_2();
        let b = mine(&c, &[]);
        connect(&mut c, &b).unwrap();
        let (op, o) = reward(&prefix().0[200]);
        let ordinary = plain(
            op,
            &o,
            vec![key_out(miner().pubkey_hash(), o.value.units() - FEE)],
        );
        let node = Node::new(NET, c);
        let addr = node.listen("127.0.0.1:0").expect("listen");
        let mut from = peer(&node, addr, FORFEIT_VERSION);
        let mut to = peer(&node, addr, FORFEIT_VERSION);
        let mut old = peer(&node, addr, OLD);
        // As many as an output can give between two blocks.
        let raised: Vec<Transaction> = [1_000, 2_000, 3_000, forfeit::most_fee(V)]
            .map(|fee| penalty(made[0], fee))
            .into();
        for t in raised.iter().chain([&ordinary]) {
            send(&mut from, &Message::Tx(Box::new(t.clone())));
        }
        let seen = read_until(&mut to, |m| offers(m, &ordinary));
        assert!(raised.iter().all(|t| offers(&seen, t)));
        let ask = Message::GetData(
            raised
                .iter()
                .chain([&ordinary])
                .map(|t| InvItem {
                    kind: InvKind::Tx,
                    hash: t.txid(),
                })
                .collect(),
        );
        send(&mut to, &ask);
        send(&mut old, &ask);
        // The ordinary one was asked for last, and is given last.
        let given = read_until(&mut to, |m| gives(m, &ordinary));
        assert!(raised.iter().all(|t| gives(&given, t)));
        let given = read_until(&mut old, |m| gives(m, &ordinary));
        assert!(raised.iter().all(|t| !gives(&given, t)));
        node.shutdown();
    }

    /// Our next block is below the height; a peer a little ahead relays its
    /// penalties. They are refused and it is not charged: charged as invalid
    /// transactions, five would cut the link. A penalty that is false at any
    /// height still costs its sender the link once the height is there.
    #[test]
    fn an_early_penalty_is_not_the_fault_of_a_peer_ahead_of_us() {
        let (c, made) = at_h_minus_2();
        let node = Node::new(NET, c);
        let addr = node.listen("127.0.0.1:0").expect("listen");
        let mut s = peer(&node, addr, FORFEIT_VERSION);
        for fee in 0..10 {
            send(&mut s, &Message::Tx(Box::new(penalty(made[0], FEE + fee))));
        }
        until_read(&mut s);
        assert_eq!(node.peer_count(), 1, "still there after ten");
        assert_eq!(node.mempool_len(), 0);

        let b = node.with_chain(|c| mine(c, &[]));
        node.with_chain(|c| connect(c, &b)).unwrap();
        for fee in 0..10 {
            let mut t = penalty(made[0], FEE + fee);
            t.outputs[0].pubkey_hash = cheater().pubkey_hash();
            send(&mut s, &Message::Tx(Box::new(t)));
        }
        wait("a false penalty is its author's", || node.peer_count() == 0);
        node.shutdown();
    }
}

/// What an operator asks before the height: from which block, how many
/// remain, and whether the next one is under it. The peers that do not know
/// the rule: `the_peers_that_predate_the_height_are_counted_and_named_once`.
#[test]
fn getinfo_says_from_which_height() {
    use q21_core::json::{parse, Json};
    use q21_core::net::Node;
    use q21_core::rpc::RpcContext;
    use std::sync::Arc;
    let (mut c, _) = at_h_minus_2();
    let next = mine(&c, &[]);
    let closed = c.height();
    let ask = |c: Chain, net: Network| {
        let ctx = RpcContext::read_only(Arc::new(Node::new(net, c)), net);
        let raw = ctx.handle(r#"{"jsonrpc":"2.0","id":1,"method":"getinfo"}"#);
        let info = parse(&raw).unwrap();
        info.get("result")
            .and_then(|r| r.get("forfeit_rule"))
            .cloned()
            .expect("forfeit_rule")
    };
    let said = |height: Json, active: bool, left: Json| {
        Json::obj()
            .set("activation_height", height)
            .set("active", Json::Bool(active))
            .set("blocks_remaining", left)
            .set("peers_predating_activation", Json::u64(0))
            .build()
    };
    let (c2, _) = at_h_minus_2();
    assert_eq!(c2.height(), closed);
    assert_eq!(ask(c2, NET), said(Json::u64(H), false, Json::u64(2)));
    connect(&mut c, &next).unwrap();
    assert_eq!(
        ask(c, NET),
        said(Json::u64(H), true, Json::u64(0)),
        "the next block is H"
    );
    let testnet = Chain::new(Network::Testnet, genesis_block(Network::Testnet));
    let h = q21_core::consensus::FORFEIT_ACTIVATION_TESTNET;
    assert_eq!(
        ask(testnet, Network::Testnet),
        said(Json::u64(h), false, Json::u64(h))
    );
    // The network answered for decides, not the chain.
    let any = Chain::new(Network::Testnet, genesis_block(Network::Testnet));
    assert_eq!(
        ask(any, Network::Mainnet),
        said(Json::Null, false, Json::Null)
    );
}

/// The option by which a lab gives a real process its height: an audit build
/// only, and never on a main network.
#[test]
fn the_lab_option_needs_regtest_or_testnet() {
    use std::process::{Command, Stdio};
    for (network, why) in [
        (None, "requires --network regtest or testnet"),
        (Some("regtest"), "a height of 1 or more"),
    ] {
        let d = std::env::temp_dir().join(format!("q21-forfeit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_q21"));
        c.arg("--datadir").arg(&d).args(["node", "--no-bootstrap"]);
        if let Some(n) = network {
            c.args(["--network", n]);
        }
        let h = if network.is_some() { "0" } else { "5" };
        let out = c
            .args(["--audit-forfeit-activation", h, "--seconds", "1"])
            .stdin(Stdio::null())
            .output()
            .expect("q21");
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(!out.status.success(), "{network:?}: {err}");
        assert!(err.contains(why), "{network:?}: {err}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
