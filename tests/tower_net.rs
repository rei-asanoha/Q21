//! An old state in a block, and a node that holds the seal of its channel: on
//! real nodes, with real channels of which neither wallet is there.
//!
//! What is looked for, in what order and for how long, is tested in
//! `src/seals/tower.rs`. Here are the blocks, the pool, the peers and the
//! rules of the chain.

#![cfg(feature = "mldsa")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain};
use q21_core::channel::txbuild::{self, ACCEPTOR, FUNDER};
use q21_core::channel::{ChannelKey, ChannelParams, FeeTier, Signer};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::forfeit::{least_output, most_fee};
use q21_core::hash::Hash256;
use q21_core::net::{magic_for, ChannelLink, ChannelOutcome, ChannelSink, Node};
use q21_core::seal;
use q21_core::seals::own::Telling;
use q21_core::seals::table::lock;
use q21_core::seals::{Seal, Side};
use q21_core::sha256::sha256;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction, TxOut};
use q21_core::utxo::UtxoEntry;
use q21_core::wire::{Message, WireError, FORFEIT_VERSION, SEALS_VERSION};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const NET: Network = Network::Regtest;
const VALUE: u64 = 50_000_000;
const BALANCE: [u64; 2] = [VALUE - 9_000_000, 9_000_000];
const DELAY: u16 = 12;

fn chains() -> &'static [seal::Chain; 2] {
    static C: OnceLock<[seal::Chain; 2]> = OnceLock::new();
    C.get_or_init(|| [3u8, 4].map(|n| seal::Chain::new(&[n; 32])))
}

fn keys() -> &'static [ChannelKey; 2] {
    static K: OnceLock<[ChannelKey; 2]> = OnceLock::new();
    K.get_or_init(|| [1u8, 2].map(|n| ChannelKey::from_seed(&[n; 32])))
}

/// The channel of these tests: each funding has one of its own.
fn params() -> ChannelParams {
    ChannelParams {
        funding: [0, 1].map(|i| keys()[i].pubkey_hash()),
        capacity: Amount::from_units(VALUE),
        delay: DELAY,
        seal: Some([0, 1].map(|i| chains()[i].start())),
    }
}

/// The funding of channel `n`, put straight into the unspent outputs.
fn made(n: u32) -> OutPoint {
    OutPoint {
        txid: Hash256(sha256(&n.to_le_bytes())),
        index: 0,
    }
}

/// The state `n` of `holder` in channel `c`, signed by both as it was when
/// it was in force.
fn state(c: u32, holder: usize, n: u64) -> txbuild::Commitment {
    state_at(c, holder, n, 200_000)
}

/// The same, at the commitment fee `fee`.
fn state_at(c: u32, holder: usize, n: u64, fee: u64) -> txbuild::Commitment {
    let p = params();
    let rev = Hash256(sha256(&chains()[holder].secret(n + 1)));
    let mut s = p.commitment(holder, n, BALANCE, fee, rev);
    s.tx.inputs[0].prev_out = made(c);
    let sigs = [0, 1].map(|i| keys()[i].sign(&p.funding_sighash(&s.tx, NET, i)).unwrap());
    let pubkeys = [0, 1].map(|i| keys()[i].pubkey());
    p.complete_funding_spend(&mut s.tx, [&sigs[0], &sigs[1]], pubkeys);
    s
}

/// The penalty that anybody makes for that state, at this fee.
fn penalty(s: &txbuild::Commitment, holder: usize, n: u64, fee: Option<u64>) -> Transaction {
    let (own, secret) = (own_output(s), chains()[holder].secret(n + 1));
    let fee = fee.unwrap_or(most_fee(own.1.value.units()));
    let to = keys()[1 - holder].pubkey_hash();
    txbuild::forfeit_tx(own.0, &own.1, &s.to_local, secret, to, fee)
}

/// The delayed output of a state.
fn own_output(s: &txbuild::Commitment) -> (OutPoint, TxOut) {
    let op = OutPoint {
        txid: s.tx.txid(),
        index: 0,
    };
    (op, s.tx.outputs[0])
}

fn candidate(c: &Chain, txs: &[Transaction], miner: u8) -> Block {
    let t = c.tip().time + TARGET_BLOCK_SECS;
    c.mine_block(Hash256([miner; 32]), SchemeId::MlDsa87, txs, t, 5_000_000)
        .expect("mining")
}

/// The chain everybody starts from, with the fundings of four channels.
fn chain() -> Chain {
    chain_with(4)
}

fn chain_with(channels: u32) -> Chain {
    static B: OnceLock<Vec<Block>> = OnceLock::new();
    let blocks = B.get_or_init(|| {
        let mut c = Chain::new(NET, genesis_block(NET));
        let mut one = || {
            let b = candidate(&c, &[], 0xaa);
            c.connect(&b, b.header.time + 1).unwrap();
            b
        };
        (0..3).map(|_| one()).collect()
    });
    let mut c = Chain::new(NET, genesis_block(NET));
    for b in blocks {
        c.connect(b, b.header.time + 1).expect("the shared chain");
    }
    for n in 0..channels {
        let (output, height, is_coinbase) = (params().funding_output(), 1, false);
        let held = UtxoEntry {
            output,
            height,
            is_coinbase,
        };
        c.utxo.insert(made(n), held);
    }
    c
}

struct Alive(Node);

impl std::ops::Deref for Alive {
    type Target = Node;
    fn deref(&self) -> &Node {
        &self.0
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// A node that keeps the seals, in `folder` if there is one.
fn keeper(c: Chain, folder: Option<&Path>) -> Alive {
    let n = Node::new(NET, c);
    n.keep_seals(folder).unwrap();
    Alive(n)
}

/// A node that knows nothing of any seal, as those of before.
fn miner() -> Alive {
    Alive(Node::new(NET, chain()))
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(90), "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn link(a: &Node, b: &Node) {
    let addr = a.listen("127.0.0.1:0").expect("listen");
    let before = (a.peer_count_established(), b.peer_count_established());
    b.connect(addr).expect("connect");
    wait("both sides established", || {
        a.peer_count_established() > before.0 && b.peer_count_established() > before.1
    });
}

/// Tells `n` the state `k` that `side` gave up in channel `c`, as a peer.
fn tell(n: &Node, c: u32, side: Side, k: u32) {
    let condition = params().funding_policy().encode().try_into().unwrap();
    let x = chains()[side as usize].secret(k.into());
    let seal = Seal::new(made(c), side, k, x, Some(condition)).unwrap();
    let addr = n.listen("127.0.0.1:0").expect("listen");
    let mut peer = TcpStream::connect(addr).expect("connect");
    let hello = Message::Version {
        version: SEALS_VERSION,
        timestamp: 0,
        nonce: u64::from(c) * 1_000 + u64::from(k),
        user_agent: "q21:test".into(),
        start_height: 3,
    };
    for m in [hello, Message::VerAck, Message::Seal(seal)] {
        peer.write_all(&m.frame(magic_for(NET))).unwrap();
    }
    let number = || {
        let table = lock(n.seals().unwrap().table());
        table.get(&made(c)).map_or(0, |e| e.number(side))
    };
    wait("the seal is kept", || number() == k);
}

/// A block of `txs` and of what the pool of `n` chooses, if `pool`.
fn mine(n: &Node, txs: &[Transaction], pool: bool) -> Block {
    let block = n.with_chain_and_mempool(|c, m| {
        let mut all = txs.to_vec();
        if pool {
            all.extend(m.select_for_block(u64::MAX));
        }
        let block = candidate(c, &all, 1);
        c.connect(&block, block.header.time + 1).unwrap();
        m.on_own_block_connected(&block, &c.utxo, NET, c.height());
        block
    });
    n.announce_block(&block);
    block
}

fn holds(n: &Node, t: &Transaction) -> bool {
    n.with_mempool(|m| m.contains(&t.txid()))
}

/// What `who` has in outputs of its channel key.
fn has(n: &Node, who: usize) -> u64 {
    n.with_chain(|c| c.utxo.balance_of(&keys()[who].pubkey_hash()).0)
}

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("q21-tower-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Neither wallet is there. A miner who knows no seal puts an old state in a
/// block; a node that holds the seal of the channel makes the penalty, the
/// miner gets it from his peers and mines it, and the person cheated has the
/// whole of what the cheater had, less the fee, to the unit. So it is for
/// either side, at each of the three levels of fee a state is signed at.
#[test]
fn a_node_that_holds_the_seal_punishes() {
    let sides = [(FUNDER, Side::Funder), (ACCEPTOR, Side::Acceptor)];
    let rate = q21_core::mempool::MIN_FEE_RATE;
    let fees =
        FeeTier::ALL.map(|t| txbuild::commitment_fee(&params(), txbuild::tier_rate(rate, t)));
    assert!(fees[0] < fees[1] && fees[1] < fees[2]);
    for ((holder, side), fee) in sides.into_iter().flat_map(|s| fees.map(|f| (s, f))) {
        let (a, m) = (keeper(chain(), None), miner());
        link(&a, &m);
        tell(&a, 0, side, 5);
        let cheat = state_at(0, holder, 2, fee);
        let own = own_output(&cheat).1.value.units();
        let plain = BALANCE[1 - holder] - if holder == FUNDER { 0 } else { fee };
        mine(&m, std::slice::from_ref(&cheat.tx), false);
        assert_eq!(has(&m, 1 - holder), plain);
        let made = penalty(&cheat, holder, 2, None);
        wait("the penalty reaches the miner", || holds(&m, &made));
        mine(&m, &[], true);
        assert_eq!(has(&m, 1 - holder), plain + least_output(own));
        assert_eq!(least_output(own), own - 20_000);
        wait("the other node too", || {
            has(&a, 1 - holder) == has(&m, 1 - holder)
        });
        wait("only the one who told has left", || a.peer_count() == 1);
        assert_eq!(m.peer_count(), 1, "nobody was cut");
    }
}

/// The last state, and a node that does not know the state published: no
/// penalty. The seal comes after the block: the penalty goes at once.
#[test]
fn the_last_state_is_left_alone_and_a_later_seal_is_used() {
    let a = keeper(chain(), None);
    tell(&a, 0, Side::Funder, 5);
    tell(&a, 1, Side::Funder, 5);
    tell(&a, 2, Side::Funder, 5);
    // State 5 has the secret 6.
    let (last, late, old) = (
        state(0, FUNDER, 5),
        state(1, FUNDER, 7),
        state(2, FUNDER, 4),
    );
    mine(&a, &[last.tx, late.tx.clone(), old.tx.clone()], false);
    let punished = penalty(&old, FUNDER, 4, None);
    wait("the one it can answer", || holds(&a, &punished));
    assert_eq!(a.mempool_len(), 1);
    tell(&a, 1, Side::Funder, 8);
    let punished = penalty(&late, FUNDER, 7, None);
    wait("the one it could not", || holds(&a, &punished));
    assert_eq!(a.mempool_len(), 2);
}

/// A channel spent by a state of no secret, at the far end of its chain, and
/// fed with a seal every twentieth of a second, each of which would cost a
/// tenth to look at again: a real old state behind it is answered meanwhile.
#[test]
fn a_dead_channel_that_is_fed_does_not_hold_the_penalties() {
    let a = keeper(chain(), None);
    let far = seal::LAST as u32 - 700;
    tell(&a, 0, Side::Funder, far);
    tell(&a, 1, Side::Funder, 5);
    let p = params();
    let mut dead = state(0, FUNDER, 0).tx;
    dead.outputs[0].pubkey_hash = Hash256([8; 32]);
    let sigs = [0, 1].map(|i| keys()[i].sign(&p.funding_sighash(&dead, NET, i)).unwrap());
    let pubkeys = [0, 1].map(|i| keys()[i].pubkey());
    p.complete_funding_spend(&mut dead, [&sigs[0], &sigs[1]], pubkeys);
    let mut hand = Hand::new(&a, false, SEALS_VERSION, 1);
    mine(&a, &[dead], false);
    let gone = || lock(a.seals().unwrap().table()).gone(&made(0)).is_some();
    wait("the dead channel is seen", gone);
    let cheat = state(1, FUNDER, 2);
    let real = penalty(&cheat, FUNDER, 2, None);
    for k in 1..=600 {
        // Looked at again and again, without the guard, when the other comes.
        if k == 40 {
            mine(&a, std::slice::from_ref(&cheat.tx), false);
        }
        if holds(&a, &real) {
            return;
        }
        hand.say(&Message::Seal(seal_of(0, Side::Funder, far + k)));
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("no penalty while the dead channel was fed");
}

/// Every node that holds the seal makes the same transaction: one in each
/// pool, nothing to choose between.
#[test]
fn two_nodes_make_one_penalty() {
    let (a, b) = (keeper(chain(), None), keeper(chain(), None));
    tell(&a, 0, Side::Funder, 5);
    tell(&b, 0, Side::Funder, 9);
    let cheat = state(0, FUNDER, 2);
    let block = mine(&a, std::slice::from_ref(&cheat.tx), false);
    b.with_chain(|c| c.submit(&block, block.header.time + 1))
        .unwrap();
    let made = penalty(&cheat, FUNDER, 2, None);
    wait("made on both sides", || {
        holds(&a, &made) && holds(&b, &made)
    });
    let bytes = |n: &Node| n.with_mempool(|m| m.get(&made.txid()).map(|t| t.encode()));
    assert_eq!(bytes(&a), bytes(&b));
    link(&a, &b);
    assert_eq!((a.mempool_len(), b.mempool_len()), (1, 1));
}

/// The cheater puts a penalty of his own in the pools first, to keep the real
/// one out. A poor one gives way; one that nothing may replace pays the
/// person cheated, within a tenth of the fee.
#[test]
fn a_penalty_in_the_way_gives_way_or_pays() {
    for (fee, stays) in [(1_000, false), (18_000, false), (19_000, true)] {
        let a = keeper(chain(), None);
        tell(&a, 0, Side::Funder, 5);
        let cheat = state(0, FUNDER, 2);
        let pin = penalty(&cheat, FUNDER, 2, Some(fee));
        let real = penalty(&cheat, FUNDER, 2, None);
        // The block and the pin at once: no look at the chain in between.
        a.with_chain_and_mempool(|c, m| {
            let block = candidate(c, std::slice::from_ref(&cheat.tx), 1);
            c.connect(&block, block.header.time + 1).unwrap();
            m.accept(&pin, &c.utxo, NET, c.height()).unwrap();
        });
        // Something else to answer, in the next block: what comes after it in
        // the pool is known to have been tried.
        tell(&a, 1, Side::Funder, 5);
        let other = state(1, FUNDER, 1);
        mine(&a, std::slice::from_ref(&other.tx), false);
        let other = penalty(&other, FUNDER, 1, None);
        wait("the other one", || holds(&a, &other));
        if stays {
            assert!(holds(&a, &pin) && !holds(&a, &real));
        } else {
            wait("the real one", || holds(&a, &real));
            assert!(!holds(&a, &pin));
        }
        mine(&a, &[], true);
        let own = own_output(&cheat).1.value.units();
        let paid = if stays { own - fee } else { own - 20_000 };
        let others = own_output(&state(1, FUNDER, 1)).1.value.units() - 20_000;
        assert_eq!(has(&a, ACCEPTOR), paid + others + 2 * BALANCE[1]);
    }
}

/// A node that was off while the old state went in, and one that starts again
/// with the penalty not mined yet: the table of the last run is enough.
#[test]
fn a_node_that_was_off_punishes_when_it_starts() {
    let dir = folder("off");
    {
        let n = keeper(chain(), Some(&dir));
        tell(&n, 0, Side::Acceptor, 300);
        n.shutdown();
        n.close_seals(Duration::from_secs(60));
    }
    let cheat = state(0, ACCEPTOR, 12);
    let mut c = chain();
    for txs in [&[cheat.tx.clone()][..], &[], &[], &[]] {
        let b = candidate(&c, txs, 1);
        c.connect(&b, b.header.time + 1).unwrap();
    }
    let real = penalty(&cheat, ACCEPTOR, 12, None);
    let blocks: Vec<Block> = (4..=7).map(|h| c.block_at(h).unwrap()).collect();
    for _ in 0..2 {
        let mut c = chain();
        for b in &blocks {
            c.connect(b, b.header.time + 1).unwrap();
        }
        let n = keeper(c, Some(&dir));
        wait("the penalty", || holds(&n, &real));
        n.shutdown();
        n.close_seals(Duration::from_secs(60));
    }

    // The same, of a node that took a snapshot over the old state: it has the
    // outputs, and not one block.
    let blind = Chain::from_snapshot(NET, c.snapshot_at_depth(1).unwrap(), &c.headers()).unwrap();
    let blind = blind.chain;
    assert_eq!(blind.height(), 6);
    assert!(blind.block_at(4).is_none(), "it has the block");
    let n = keeper(blind, Some(&dir));
    wait("the penalty, by its lock", || holds(&n, &real));
    drop(n);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A reorganization of three blocks through the old state and its penalty,
/// then the old state again: punished again.
#[test]
fn a_reorganization_changes_nothing_for_the_person_cheated() {
    let (a, m) = (keeper(chain(), None), miner());
    link(&a, &m);
    tell(&a, 0, Side::Funder, 5);
    let cheat = state(0, FUNDER, 2);
    let real = penalty(&cheat, FUNDER, 2, None);
    mine(&m, std::slice::from_ref(&cheat.tx), false);
    wait("the penalty", || holds(&m, &real));
    mine(&m, &[], true);
    mine(&m, &[], false);
    wait("mined", || {
        a.height() == 6 && has(&a, ACCEPTOR) > BALANCE[1]
    });

    // A longer branch, without either.
    let mut c = chain();
    for _ in 0..4 {
        let b = candidate(&c, &[], 7);
        c.connect(&b, b.header.time + 1).unwrap();
        for n in [&a, &m] {
            n.with_chain(|c| c.submit(&b, b.header.time + 1)).unwrap();
        }
    }
    for n in [&a, &m] {
        assert_eq!((n.height(), has(n, ACCEPTOR)), (7, 0));
        // The pools start empty: nothing is left there by luck.
        n.with_mempool(|m| *m = Default::default());
    }
    mine(&m, std::slice::from_ref(&cheat.tx), false);
    wait("the penalty again", || holds(&m, &real));
    mine(&m, &[], true);
    wait("mined again", || has(&a, ACCEPTOR) > BALANCE[1]);
}

/// The pool loses the penalty, whatever the reason: it is there again at the
/// next block.
#[test]
fn a_penalty_lost_is_given_again() {
    let a = keeper(chain(), None);
    tell(&a, 0, Side::Funder, 5);
    let cheat = state(0, FUNDER, 2);
    let real = penalty(&cheat, FUNDER, 2, None);
    mine(&a, std::slice::from_ref(&cheat.tx), false);
    wait("the penalty", || holds(&a, &real));
    for _ in 0..2 {
        a.with_mempool(|m| *m = Default::default());
        mine(&a, &[], false);
        wait("there again", || holds(&a, &real));
    }
}

// --- Where nothing protects, shown -------------------------------------------

/// Miners who leave the penalty out of every block for the whole delay: the
/// one who cheated takes its money, and the penalty is worth nothing after.
#[test]
fn miners_who_leave_it_out_for_the_whole_delay_win() {
    let a = keeper(chain(), None);
    tell(&a, 0, Side::Funder, 5);
    let cheat = state(0, FUNDER, 2);
    let (real, own) = (penalty(&cheat, FUNDER, 2, None), own_output(&cheat));
    mine(&a, std::slice::from_ref(&cheat.tx), false);
    wait("the penalty", || holds(&a, &real));
    let home = Hash256([0x77; 32]);
    let key = &keys()[FUNDER];
    let sweep =
        txbuild::local_sweep_tx(own.0, &own.1, &cheat.to_local, home, 20_000, NET, key).unwrap();
    for _ in 1..DELAY {
        mine(&a, &[], false);
        wait("still there", || holds(&a, &real));
    }
    mine(&a, std::slice::from_ref(&sweep), false);
    let home = a.with_chain(|c| c.utxo.balance_of(&home).0);
    assert_eq!(home, own.1.value.units() - 20_000);
    assert_eq!(
        has(&a, ACCEPTOR),
        BALANCE[1],
        "what the old state left, no more"
    );
    mine(&a, &[], false);
    assert!(!holds(&a, &real));
}

/// One miner in five takes it: one is enough.
#[test]
fn one_honest_miner_in_five_is_enough() {
    let (a, m) = (keeper(chain(), None), miner());
    link(&a, &m);
    tell(&a, 0, Side::Funder, 5);
    let cheat = state(0, FUNDER, 2);
    let real = penalty(&cheat, FUNDER, 2, None);
    mine(&m, std::slice::from_ref(&cheat.tx), false);
    wait("the penalty", || holds(&m, &real));
    for i in 1..=5 {
        mine(&m, &[], i == 5);
    }
    let own = own_output(&cheat).1.value.units();
    assert_eq!(has(&m, ACCEPTOR), BALANCE[1] + least_output(own));
}

/// The first payment of a channel, its seal coming after the block that
/// spent the funding: no node can tell that there was a channel, and none
/// keeps it. Only the wallet of the person cheated can punish.
#[test]
fn a_first_seal_after_the_close_is_of_no_use() {
    let a = keeper(chain(), None);
    let cheat = state(0, FUNDER, 0);
    mine(&a, std::slice::from_ref(&cheat.tx), false);
    let mut hand = Hand::new(&a, false, SEALS_VERSION, 1);
    hand.say(&Message::Seal(seal_of(0, Side::Funder, 1)));
    // A later one from the same peer has been read: so was the first.
    hand.say(&Message::Seal(seal_of(1, Side::Funder, 1)));
    wait("the other channel", || {
        a.seal_info().unwrap().state.channels == 1
    });
    mine(&a, &[], false);
    let other = state(1, FUNDER, 0);
    mine(&a, std::slice::from_ref(&other.tx), false);
    let real = penalty(&other, FUNDER, 0, None);
    wait("the other one is punished", || holds(&a, &real));
    assert_eq!(a.mempool_len(), 1);
}

/// A node whose table is full of channels worth as much keeps nothing of one
/// more, and does nothing for it.
#[test]
fn a_node_without_room_does_nothing() {
    let n = Node::new(NET, chain());
    n.keep_seals_up_to(None, 1).unwrap();
    let a = Alive(n);
    tell(&a, 0, Side::Funder, 3);
    let mut hand = Hand::new(&a, false, SEALS_VERSION, 1);
    hand.say(&Message::Seal(seal_of(1, Side::Funder, 3)));
    hand.say(&Message::Seal(seal_of(0, Side::Funder, 4)));
    let number = || {
        let table = lock(a.seals().unwrap().table());
        table.get(&made(0)).map_or(0, |e| e.number(Side::Funder))
    };
    wait("what came after is read", || number() == 4);
    let (kept, refused) = (state(0, FUNDER, 1), state(1, FUNDER, 1));
    mine(&a, &[refused.tx.clone(), kept.tx.clone()], false);
    let real = penalty(&kept, FUNDER, 1, None);
    wait("the one it keeps", || holds(&a, &real));
    assert_eq!(a.mempool_len(), 1);
}

/// Two thousand old states at once, every channel at its far end, which costs
/// the most hashes there can be. By hand: how long until all are answered,
/// and one's own first.
#[test]
#[ignore = "a measure: some minutes"]
fn measure_a_storm_of_old_states() {
    const MANY: u32 = 2_000;
    let n = Node::new(NET, chain_with(MANY));
    n.keep_seals(None).unwrap();
    let a = Alive(n);
    let far = seal::LAST as u32;
    let channels = Arc::new(Channels::default());
    a.set_channel_sink(channels.clone());
    for side in Side::BOTH {
        let seals = a.seals().unwrap();
        a.with_chain(|c| {
            let all = (&c.utxo, c.height());
            assert!(seals.own(&seal_of(0, side, far), &all).learned);
        });
    }
    let entry = {
        let table = lock(a.seals().unwrap().table());
        Box::new(table.get(&made(0)).unwrap().clone())
    };
    a.with_chain(|c| {
        let mut table = lock(a.seals().unwrap().table());
        for n in 1..MANY {
            table.keep(made(n), entry.clone(), &(&c.utxo, c.height()));
        }
    });
    // The wallet's own channel is the last of all.
    channels
        .seals
        .lock()
        .unwrap()
        .push(seal_of(MANY - 1, Side::Acceptor, far));
    let states: Vec<_> = (0..MANY).map(|n| state(n, ACCEPTOR, 0)).collect();
    println!("{MANY} old states made");
    let own = penalty(&states[MANY as usize - 1], ACCEPTOR, 0, None);
    let start = Instant::now();
    let txs: Vec<Transaction> = states.iter().map(|s| s.tx.clone()).collect();
    for block in txs.chunks(250) {
        mine(&a, block, false);
    }
    println!(
        "in {} blocks, {:?}",
        txs.len().div_ceil(250),
        start.elapsed()
    );
    let start = Instant::now();
    let mut first = None;
    loop {
        let n = a.mempool_len();
        if first.is_none() && holds(&a, &own) {
            first = Some((n, start.elapsed()));
        }
        if n == MANY as usize {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(3_600), "{n}");
        std::thread::sleep(Duration::from_millis(20));
    }
    println!(
        "all answered in {:?}; one's own at {first:?}",
        start.elapsed()
    );
}

// --- The seals of this node's own channels -----------------------------------

/// The channels of a wallet, as far as its node asks them for seals.
#[derive(Default)]
struct Channels {
    seals: Mutex<Vec<Seal>>,
    asked: AtomicUsize,
}

impl ChannelSink for Channels {
    fn deliver(&self, _: u64, _: &ChannelLink, _: &[u8]) -> ChannelOutcome {
        panic!("no channel speaks here")
    }

    fn latest_seals(&self) -> Vec<Seal> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        self.seals.lock().unwrap().clone()
    }
}

impl Channels {
    /// The other side of channel `c` gives up its state of secret `k`.
    fn paid(&self, c: u32, k: u32) {
        let mut seals = self.seals.lock().unwrap();
        seals.retain(|s| s.funding() != made(c));
        seals.push(seal_of(c, Side::Funder, k));
    }
}

fn seal_of(c: u32, side: Side, k: u32) -> Seal {
    let condition = params().funding_policy().encode().try_into().unwrap();
    let x = chains()[side as usize].secret(k.into());
    Seal::new(made(c), side, k, x, Some(condition)).unwrap()
}

/// A node that has channels, and has looked at them once: what they give up
/// from now on is a payment of this run.
fn wallet(seals: &[(u32, u32)]) -> (Alive, Arc<Channels>) {
    let (n, channels) = (keeper(chain(), None), Arc::new(Channels::default()));
    for (c, k) in seals {
        channels.paid(*c, *k);
    }
    n.set_channel_sink(channels.clone());
    wait("the first look", || {
        channels.asked.load(Ordering::Relaxed) > 1
    });
    (n, channels)
}

/// A peer that the node calls, or that calls it, and that does only what the
/// test says.
struct Hand {
    link: TcpStream,
    unread: Vec<u8>,
    /// What came, and was not asked for yet.
    came: Vec<Message>,
}

impl Hand {
    fn new(node: &Node, called: bool, version: u32, nonce: u64) -> Hand {
        let link = if called {
            let door = TcpListener::bind("127.0.0.1:0").unwrap();
            let (n, addr) = (node.clone(), door.local_addr().unwrap());
            std::thread::spawn(move || n.connect(addr));
            door.accept().unwrap().0
        } else {
            TcpStream::connect(node.listen("127.0.0.1:0").unwrap()).unwrap()
        };
        link.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let (unread, came) = (Vec::new(), Vec::new());
        let mut hand = Hand { link, unread, came };
        hand.say(&Message::Version {
            version,
            timestamp: 0,
            nonce,
            user_agent: "q21:test".into(),
            start_height: 3,
        });
        hand.say(&Message::VerAck);
        // Answered once all that was said before has been read.
        hand.say(&Message::Ping(nonce));
        wait("established", || {
            hand.hear();
            hand.came.contains(&Message::Pong(nonce))
        });
        hand
    }

    fn say(&mut self, m: &Message) {
        self.link.write_all(&m.frame(magic_for(NET))).unwrap();
    }

    fn hear(&mut self) {
        let mut chunk = [0u8; 64 * 1024];
        if let Ok(n) = self.link.read(&mut chunk) {
            self.unread.extend_from_slice(&chunk[..n]);
        }
        loop {
            match Message::parse(&self.unread, magic_for(NET)) {
                Ok((m, used)) => {
                    self.unread.drain(..used);
                    self.came.push(m);
                }
                Err(WireError::Incomplete) => return,
                Err(e) => panic!("unreadable frame: {e:?}"),
            }
        }
    }

    /// The seals that have come since the last call.
    fn seals(&mut self) -> Vec<Seal> {
        self.hear();
        let of = |m| match m {
            Message::Seal(seal) => Some(seal),
            _ => None,
        };
        std::mem::take(&mut self.came)
            .into_iter()
            .filter_map(of)
            .collect()
    }
}

/// The links of a wallet's neighbour filled by 870 channels of the smallest
/// size, both sides of each giving up states without rest: of twenty payments
/// received meanwhile, how many are known four nodes away. By hand.
#[test]
#[ignore = "a measure: a minute"]
fn measure_the_seals_lost_among_small_channels() {
    const SMALL: u32 = 870;
    let small = |n: u32| made(10_000 + n);
    let chain = || {
        let mut c = chain_with(20);
        for n in 0..SMALL {
            let p = ChannelParams {
                capacity: Amount::from_units(40_000),
                ..params()
            };
            let (output, height, is_coinbase) = (p.funding_output(), 1, false);
            let held = UtxoEntry {
                output,
                height,
                is_coinbase,
            };
            c.utxo.insert(small(n), held);
        }
        c
    };
    let line: Vec<Alive> = (0..4).map(|_| keeper(chain(), None)).collect();
    for pair in line.windows(2) {
        link(&pair[0], &pair[1]);
    }
    let (w, channels) = (keeper(chain(), None), Arc::new(Channels::default()));
    w.set_channel_sink(channels.clone());
    wait("the first look", || {
        channels.asked.load(Ordering::Relaxed) > 1
    });
    link(&line[0], &w);

    let mut four: Vec<Hand> = (1..=4)
        .map(|i| Hand::new(&line[0], false, SEALS_VERSION, i))
        .collect();
    let mut sent = 0u32;
    let mut flood = |most: u32| {
        for _ in 0..most {
            let (side, n) = (Side::BOTH[(sent % 2) as usize], sent / 2 % SMALL);
            let k = 1 + sent / (2 * SMALL);
            let x = chains()[side as usize].secret(k.into());
            let condition = params().funding_policy().encode().try_into().unwrap();
            let seal = Seal::new(small(n), side, k, x, Some(condition)).unwrap();
            four[(sent % 4) as usize].say(&Message::Seal(seal));
            sent += 1;
        }
    };
    flood(2_400);
    let state = || line[0].seal_info().unwrap().state;
    wait("the flood is read", || {
        state().counts.accepted >= 2 * u64::from(SMALL)
    });
    for c in 0..20 {
        channels.paid(c, 1);
    }
    let known = || {
        let table = lock(line[3].seals().unwrap().table());
        (0..20).filter(|c| table.get(&made(*c)).is_some()).count()
    };
    let start = Instant::now();
    let mut next = start;
    while start.elapsed() < Duration::from_secs(60) && known() < 20 {
        // Ten a second each: all that a peer may send.
        if Instant::now() >= next {
            next += Duration::from_secs(1);
            flood(40);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    println!("{} of 20 known after {:?}", known(), start.elapsed());
}

/// A payment received: every peer but one has its seal at once; the one left
/// out says it back, and the wallet knows that it went through.
#[test]
fn a_payment_is_told_to_all_but_one_and_heard_back() {
    let (n, channels) = wallet(&[]);
    let mut hands: Vec<Hand> = (1..=4)
        .map(|i| Hand::new(&n, true, SEALS_VERSION, i))
        .collect();
    // On a machine that stands still for three seconds, the last one is told
    // before it can say anything: then the next payment shows it.
    for k in 1.. {
        assert!(k < 20, "always told before it could say it back");
        channels.paid(0, k);
        let mut has = [false; 4];
        wait("three of the four", || {
            for (hand, has) in hands.iter_mut().zip(&mut has) {
                *has |= hand.seals().contains(&seal_of(0, Side::Funder, k));
            }
            has.iter().filter(|h| **h).count() >= 3
        });
        let Some(left) = has.iter().position(|h| !h) else {
            continue;
        };
        assert_eq!(n.seal_told(&made(0)).map(|t| t.number), Some(k));
        hands[left].say(&Message::Seal(seal_of(0, Side::Funder, k)));
        let told = || n.seal_told(&made(0)).unwrap();
        wait("heard back, or told", || {
            told().heard_back || told().told == 4
        });
        if told().heard_back {
            assert_eq!(told().told, 3);
            break;
        }
    }
}

/// Two peers: both at once, and nothing is ever heard back. An older one is
/// told nothing, and does not count.
#[test]
fn a_payment_is_told_to_both_of_two_peers() {
    let (n, channels) = wallet(&[]);
    let mut two = [1, 2].map(|i| Hand::new(&n, true, SEALS_VERSION, i));
    let mut older = Hand::new(&n, true, FORFEIT_VERSION, 3);
    channels.paid(0, 7);
    for hand in &mut two {
        wait("the seal", || hand.seals() == [seal_of(0, Side::Funder, 7)]);
    }
    let telling = Telling {
        number: 7,
        told: 2,
        heard_back: false,
        with_called: 2,
    };
    wait("as the wallet says", || {
        n.seal_told(&made(0)) == Some(telling)
    });
    assert!(older.seals().is_empty());
    assert_eq!(n.seal_told(&made(1)), None);
}

/// A seal crosses from the wallet to nodes that it has never met, and they
/// punish for it once it is off; its own node keeps it too.
#[test]
fn the_network_punishes_for_a_wallet_that_is_off() {
    let (n, channels) = wallet(&[]);
    let (a, b) = (keeper(chain(), None), keeper(chain(), None));
    link(&a, &n);
    link(&b, &a);
    channels.paid(0, 9);
    let number = |n: &Node| {
        let table = lock(n.seals().unwrap().table());
        table.get(&made(0)).map_or(0, |e| e.number(Side::Funder))
    };
    wait("two nodes away", || number(&b) == 9);
    assert_eq!(number(&n), 9);
    drop(n);
    let cheat = state(0, FUNDER, 4);
    mine(&b, std::slice::from_ref(&cheat.tx), false);
    let real = penalty(&cheat, FUNDER, 4, None);
    wait("the penalty", || holds(&a, &real) && holds(&b, &real));
}

/// At a start the wallet says nothing of its channels; if it stops before its
/// minute of silence is over, all goes, and it waits for it to leave.
#[test]
fn what_is_untold_goes_when_the_wallet_stops() {
    let (n, _) = wallet(&[(0, 5), (1, 6)]);
    let mut hand = Hand::new(&n, true, SEALS_VERSION, 1);
    let start = Instant::now();
    n.tell_seals_before_stop(Duration::from_secs(60));
    assert!(
        start.elapsed() < Duration::from_secs(50),
        "it waited for nothing"
    );
    n.shutdown();
    let mut came = Vec::new();
    wait("both", || {
        came.extend(hand.seals());
        came.len() == 2
    });
    came.sort_by_key(|s| s.k());
    assert_eq!(
        came,
        [seal_of(0, Side::Funder, 5), seal_of(1, Side::Funder, 6)]
    );
}

/// A start of the wallet: a peer that it has called shows the seal in its
/// table, and it needs no telling.
#[test]
fn a_peer_that_shows_its_table_is_not_told() {
    let a = keeper(chain(), None);
    tell(&a, 0, Side::Funder, 5);
    let (n, _) = wallet(&[(0, 5)]);
    link(&a, &n);
    let telling = Telling {
        number: 5,
        told: 0,
        heard_back: true,
        with_called: 1,
    };
    wait("it is there already", || {
        n.seal_told(&made(0)) == Some(telling)
    });
}

/// A channel whose funding is in no block, or spent, is told to nobody.
#[test]
fn what_no_node_would_take_is_not_told() {
    let (n, channels) = wallet(&[]);
    let mut hand = Hand::new(&n, true, SEALS_VERSION, 1);
    channels.paid(77, 3);
    channels.paid(0, 3);
    let mut came = Vec::new();
    wait("the other one", || {
        came.extend(hand.seals());
        !came.is_empty()
    });
    assert_eq!(came, [seal_of(0, Side::Funder, 3)]);
    assert_eq!(n.seal_told(&made(77)), None);
}
