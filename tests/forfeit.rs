//! `Forfeit`, the penalty of a channel that needs no signature: its rule in
//! blocks and in the pool, attacked.
//!
//! Every refusal is checked twice, with the same transaction: at the door of
//! the pool, and in a mined block given to the chain. A pool that refuses
//! what a block accepts hides the rule; the reverse makes miners build
//! blocks nobody takes.
//!
//! Regtest, where the rule holds from block 1. Around an activation height:
//! `tests/forfeit_activation.rs`.

#![cfg(feature = "mldsa")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain};
use q21_core::channel::txbuild::{MAX_COMMIT_FEE_RATE, SWEEP_FEE, TO_LOCAL_DUST};
use q21_core::channel::{ChannelKey, Signer};
use q21_core::consensus::{
    COINBASE_MATURITY, FORFEIT_FEE_MOST, MAX_SUPPLY, MIN_OUTPUT_VALUE, TARGET_BLOCK_SECS,
    TARGET_BLOCK_WEIGHT, UNITS_PER_COIN, WITNESS_DISCOUNT,
};
use q21_core::forfeit;
use q21_core::hash::Hash256;
use q21_core::mempool::{
    forfeit_replace_step, Mempool, MempoolError, FORFEIT_REPLACE_STEP, MIN_FEE_RATE,
};
use q21_core::policy::{self, Nodes, Policy, PolicyError, Satisfaction};
use q21_core::ser::ReadError;
use q21_core::sha256::sha256;
use q21_core::sig::{SchemeId, VerifyError};
use q21_core::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};
use q21_core::utxo::{UtxoEntry, UtxoView};
use q21_core::validate::{check_transaction, ValidationError};
use std::collections::HashSet;
use std::slice::from_ref;
use std::sync::OnceLock;

const NET: Network = Network::Regtest;
/// The delay of the revocable outputs, in blocks.
const D: u16 = 5;
/// What the revocable output of most tests holds.
const V: u64 = 1_000_000;
/// The fee of everything that is not a penalty.
const FEE: u64 = 2_000;
const ATTEMPTS: u64 = 5_000_000;

// ---------------------------------------------------------------------------
// People, conditions, transactions
// ---------------------------------------------------------------------------

/// The miner, who owns every coin at first.
fn miner() -> &'static ChannelKey {
    static K: OnceLock<ChannelKey> = OnceLock::new();
    K.get_or_init(|| ChannelKey::from_seed(&[1; 32]))
}

/// The one who publishes an old balance.
fn cheater() -> &'static ChannelKey {
    static K: OnceLock<ChannelKey> = OnceLock::new();
    K.get_or_init(|| ChannelKey::from_seed(&[2; 32]))
}

/// The one it would rob.
fn victim() -> &'static ChannelKey {
    static K: OnceLock<ChannelKey> = OnceLock::new();
    K.get_or_init(|| ChannelKey::from_seed(&[3; 32]))
}

const SECRET: [u8; 32] = [0x5e; 32];

fn rev() -> Hash256 {
    Hash256(sha256(&SECRET))
}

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

fn leaf(k: &ChannelKey) -> Policy {
    Policy::Key {
        scheme: SchemeId::MlDsa87,
        pubkey_hash: k.pubkey_hash(),
    }
}

fn forfeit() -> Policy {
    Policy::Forfeit {
        rev: rev(),
        to: victim().pubkey_hash(),
    }
}

/// The revocable output of the cheater's old state: the victim's at once for
/// whoever shows the secret, the cheater's after `D`.
fn revocable() -> Policy {
    Policy::Any(vec![
        forfeit(),
        Policy::All(vec![leaf(cheater()), Policy::Older(D)]),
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

fn by_forfeit(index: u8, secret: [u8; 32]) -> Satisfaction {
    Satisfaction::Any {
        index,
        branch: Box::new(Satisfaction::Forfeit(secret)),
    }
}

/// The penalty of `op`, an output under [`revocable`], leaving `fee`.
fn penalty(op: OutPoint, value: u64, fee: u64) -> Transaction {
    let mut tx = spend(op, vec![key_out(victim().pubkey_hash(), value - fee)]);
    tx.inputs[0].witness = policy::witness(&revocable(), &by_forfeit(0, SECRET));
    tx
}

/// The cheater's own spend of the same output, after the delay.
fn delayed(op: OutPoint, value: u64, fee: u64) -> Transaction {
    let p = revocable();
    let mut tx = spend(op, vec![key_out(cheater().pubkey_hash(), value - fee)]);
    let m = policy::sighash(&tx, 0, NET, &p.output(units(value)), &p, 1, &[1]);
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

/// `k` signs input `i` of `tx`, which spends the key output `spent`.
fn sign_plain(tx: &mut Transaction, i: usize, spent: &TxOut, k: &ChannelKey) {
    let m = tx.sighash(i as u32, NET, spent);
    tx.inputs[i].witness = Witness {
        pubkey: k.pubkey().to_vec(),
        signature: k.sign(&m).unwrap(),
    };
}

/// `k` spends its key output `op`.
fn plain(op: OutPoint, spent: &TxOut, k: &ChannelKey, outputs: Vec<TxOut>) -> Transaction {
    let mut tx = spend(op, outputs);
    sign_plain(&mut tx, 0, spent, k);
    tx
}

fn out(tx: &Transaction, index: u32) -> OutPoint {
    OutPoint {
        txid: tx.txid(),
        index,
    }
}

// ---------------------------------------------------------------------------
// A chain
// ---------------------------------------------------------------------------

struct Lab {
    c: Chain,
    blocks: Vec<Block>,
}

/// Blocks far enough for a few sizeable rewards to be mature. Mined once.
fn prefix() -> &'static [Block] {
    static B: OnceLock<Vec<Block>> = OnceLock::new();
    B.get_or_init(|| {
        let mut lab = Lab {
            c: Chain::new(NET, genesis_block(NET)),
            blocks: Vec::new(),
        };
        while lab.c.height() < COINBASE_MATURITY + 220 {
            lab.mine(&[]).expect("an empty block");
        }
        lab.blocks
    })
}

impl Lab {
    fn new() -> Lab {
        let mut c = Chain::new(NET, genesis_block(NET));
        for b in prefix() {
            c.connect(b, b.header.time + 1).expect("the shared prefix");
        }
        Lab {
            c,
            blocks: prefix().to_vec(),
        }
    }

    fn candidate(&self, txs: &[Transaction]) -> Block {
        let t = self.c.tip().time + TARGET_BLOCK_SECS;
        self.c
            .mine_block(miner().pubkey_hash(), SchemeId::MlDsa87, txs, t, ATTEMPTS)
            .expect("mining")
    }

    fn mine(&mut self, txs: &[Transaction]) -> Result<(), ValidationError> {
        let b = self.candidate(txs);
        self.c.connect(&b, b.header.time + 1)?;
        self.blocks.push(b);
        Ok(())
    }

    /// The reward of block `h`, a key output of the miner.
    fn coin(&self, h: u64) -> (OutPoint, TxOut) {
        let cb = &self.blocks[h as usize - 1].transactions[0];
        (out(cb, 0), cb.outputs[0])
    }

    /// Splits the reward of block `h` into `outputs`, the rest back to the
    /// miner as the last output.
    fn pay(&self, h: u64, mut outputs: Vec<TxOut>) -> Transaction {
        let (op, o) = self.coin(h);
        let used: u64 = outputs.iter().map(|o| o.value.units()).sum();
        outputs.push(key_out(miner().pubkey_hash(), o.value.units() - used - FEE));
        plain(op, &o, miner(), outputs)
    }

    /// Confirms an output under `p`, in a block of its own.
    fn lock(&mut self, h: u64, p: &Policy, value: u64) -> OutPoint {
        let tx = self.pay(h, vec![p.output(units(value))]);
        self.mine(from_ref(&tx)).expect("the output is made");
        out(&tx, 0)
    }

    /// Puts an output of `value` under `p` straight into the unspent outputs:
    /// a sum no test chain mines.
    fn plant(&mut self, n: u8, p: &Policy, value: u64) -> OutPoint {
        let op = OutPoint {
            txid: Hash256([n; 32]),
            index: 0,
        };
        self.c.utxo.insert(
            op,
            UtxoEntry {
                output: p.output(units(value)),
                height: self.c.height(),
                is_coinbase: false,
            },
        );
        op
    }

    fn accept(&self, m: &mut Mempool, tx: &Transaction) -> Result<Hash256, MempoolError> {
        m.accept(tx, &self.c.utxo, NET, self.c.height())
    }

    /// `tx` is refused for `why`, by an empty pool and in a block, and leaves
    /// nothing behind.
    fn refused(&mut self, tx: &Transaction, why: ValidationError, what: &str) {
        let mut m = Mempool::new();
        assert_eq!(
            self.accept(&mut m, tx),
            Err(MempoolError::Validation(why.clone())),
            "{what}: in the pool"
        );
        assert!(m.is_empty());
        let before = (self.c.height(), self.c.tip_id());
        assert_eq!(self.mine(from_ref(tx)), Err(why), "{what}: in a block");
        assert_eq!((self.c.height(), self.c.tip_id()), before);
    }

    /// `tx` enters an empty pool, the template it makes is `tx`, and the
    /// block of that template connects.
    fn accepted(&mut self, tx: &Transaction, what: &str) {
        let mut m = Mempool::new();
        assert_eq!(self.accept(&mut m, tx), Ok(tx.txid()), "{what}: pool");
        let template = m.select_for_block(u64::MAX);
        assert_eq!(template, vec![tx.clone()], "{what}: template");
        assert_eq!(self.mine(&template), Ok(()), "{what}: block");
    }

    fn holds(&self, op: &OutPoint) -> Option<TxOut> {
        self.c.utxo.lookup(op).map(|e| e.output)
    }
}

fn pol(e: PolicyError) -> ValidationError {
    ValidationError::Policy(e)
}

// ---------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------

/// The secret alone, no key anywhere: the person cheated is paid, by a
/// transaction that anybody could have built, in the block after the output
/// and in the very block that makes it.
#[test]
fn whoever_shows_the_secret_pays_the_person_cheated() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let tx = penalty(op, V, FEE);
    assert_eq!(policy::verifications_claimed(&tx.inputs[0].witness), 1);
    lab.accepted(&tx, "the penalty");
    assert_eq!(
        lab.holds(&out(&tx, 0)),
        Some(key_out(victim().pubkey_hash(), V - FEE))
    );
    assert_eq!(lab.holds(&op), None);

    // The old balance and its penalty, both waiting: one block takes them.
    let old = lab.pay(201, vec![revocable().output(units(V))]);
    let tx = penalty(out(&old, 0), V, FEE);
    let mut m = Mempool::new();
    lab.accept(&mut m, &old).expect("the old balance");
    lab.accept(&mut m, &tx)
        .expect("its penalty, before any block");
    let template = m.select_for_block(u64::MAX);
    assert_eq!(template, vec![old, tx.clone()]);
    lab.mine(&template).expect("both in one block");
    assert!(lab.holds(&out(&tx, 0)).is_some());
}

/// The two branches do not mix: the honest owner still takes his output
/// after the delay, not before, with his signature. The position of his key
/// and the choice he signs count the `Forfeit` as one leaf, one branch.
#[test]
fn the_owner_still_takes_his_output_after_the_delay() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let born = lab.c.height();
    assert_eq!(revocable().leaf_count(), 3);
    assert_eq!(
        revocable().key_leaves(),
        vec![(1, SchemeId::MlDsa87, cheater().pubkey_hash())]
    );
    assert_eq!(revocable().choices_to(1), vec![1]);
    let tx = delayed(op, V, FEE);
    for _ in 1..D {
        lab.refused(
            &tx,
            pol(PolicyError::TooEarly {
                available_at: born + u64::from(D),
                height: lab.c.height() + 1,
            }),
            "before the delay",
        );
        lab.mine(&[]).unwrap();
    }
    lab.accepted(&tx, "at the delay");
    assert_eq!(lab.c.height(), born + u64::from(D));
}

/// A real penalty, measured: the figures the fee bound is argued from. If
/// the format of a transaction or the weight formula changes, this says so
/// before a penalty becomes too cheap to be mined.
#[test]
fn a_penalty_weighs_so_little_that_the_fee_bound_never_keeps_it_out() {
    let op = OutPoint {
        txid: Hash256([9; 32]),
        index: 0,
    };
    let tx = penalty(op, V, FORFEIT_FEE_MOST);
    let size = tx.encode().len();
    let weight = tx.weight(WITNESS_DISCOUNT);
    assert_eq!(tx.inputs[0].witness.pubkey.len(), 106, "the condition");
    assert_eq!(tx.inputs[0].witness.signature.len(), 33, "branch, secret");
    assert_eq!((size, weight), (236, 919));

    // The largest condition the bounds allow beside a `Forfeit`.
    let widest = Policy::Any(
        std::iter::once(forfeit())
            .chain((0..3).map(|_| Policy::All(vec![leaf(miner()), leaf(cheater())])))
            .chain([leaf(victim())])
            .collect(),
    );
    assert_eq!(widest.leaf_count(), 8);
    let mut wide = tx.clone();
    wide.inputs[0].witness = policy::witness(&widest, &by_forfeit(0, SECRET));
    let wide_weight = wide.weight(WITNESS_DISCOUNT);
    assert_eq!(wide_weight, 1_124);

    // What each would pay at the highest rate a channel may commit to: under
    // the bound, by a factor of two for the shape of a channel.
    let at_the_top = |w: u64| MAX_COMMIT_FEE_RATE * w / 1_000;
    assert_eq!(at_the_top(weight), 9_190);
    assert!(2 * at_the_top(weight) < FORFEIT_FEE_MOST);
    assert!(at_the_top(wide_weight) < FORFEIT_FEE_MOST);
    // And what the bound pays, against an ordinary rate.
    assert_eq!(FORFEIT_FEE_MOST * 1_000 / weight, 21_762);

    // The bound is what a channel penalty has always paid, and the smallest
    // revocable output still leaves a valid one.
    assert_eq!(FORFEIT_FEE_MOST, SWEEP_FEE);
    assert_eq!(TO_LOCAL_DUST - FORFEIT_FEE_MOST, MIN_OUTPUT_VALUE);
}

/// The encoding, byte by byte: part of consensus once the rule is open.
#[test]
fn the_encoding_of_the_condition_is_frozen() {
    let p = revocable();
    let mut want = vec![0x05, 2, 0x07];
    want.extend_from_slice(rev().as_bytes());
    want.extend_from_slice(victim().pubkey_hash().as_bytes());
    want.extend_from_slice(&[0x04, 2, 0x01, SchemeId::MlDsa87.as_u8()]);
    want.extend_from_slice(cheater().pubkey_hash().as_bytes());
    want.extend_from_slice(&[0x03, 5, 0]);
    assert_eq!(p.encode(), want);
    assert_eq!(Policy::decode_with(&want, Nodes::WithForfeit), Ok(p));
    assert_eq!(
        Policy::decode_with(&want, Nodes::Original),
        Err(PolicyError::UnknownNode(7))
    );
    assert_eq!(Policy::decode(&want), Err(PolicyError::UnknownNode(7)));
}

/// Everything else that reads a condition reads this one too: the check of
/// one signature a channel makes, the delay the pool asks again after a
/// reorganization, the signatures the relay budget counts, the branch and the
/// secret a watcher looks for.
#[test]
fn every_reader_of_a_condition_reads_a_forfeit() {
    let op = OutPoint {
        txid: Hash256([9; 32]),
        index: 0,
    };
    let p = revocable();
    let spent = p.output(units(V));
    let own = delayed(op, V, FEE);
    let Ok(Satisfaction::Any { index: 1, branch }) =
        Satisfaction::decode(&p, &own.inputs[0].witness.signature)
    else {
        panic!("the owner's branch");
    };
    let Satisfaction::All(parts) = *branch else {
        panic!("a key and a delay");
    };
    let Satisfaction::Key { pubkey, signature } = &parts[0] else {
        panic!("a key");
    };
    let lone = |net: Network| {
        policy::check_signature(
            &own,
            0,
            net,
            &spent,
            &p.encode(),
            1,
            &[1],
            pubkey,
            signature,
        )
    };
    assert_eq!(lone(NET), Ok(()));
    // Read as soon as the network has a height, and signed for one only.
    assert_eq!(
        lone(Network::Testnet),
        Err(ValidationError::Signature(VerifyError::InvalidSignature))
    );

    let entry = UtxoEntry {
        output: spent,
        height: 100,
        is_coinbase: false,
    };
    let (w, pen) = (&own.inputs[0].witness, penalty(op, V, FEE));
    let by_secret = &pen.inputs[0].witness;
    assert_eq!(policy::available_at(&entry, w), 100 + u64::from(D));
    assert_eq!(policy::relative_lock(&spent, w), u64::from(D));
    assert_eq!(policy::available_at(&entry, by_secret), 0);
    assert_eq!(policy::relative_lock(&spent, by_secret), 0);
    assert_eq!(
        Satisfaction::decode(&p, &by_secret.signature),
        Ok(by_forfeit(0, SECRET))
    );
    assert!(policy::reveals_forfeit(w) && policy::reveals_forfeit(by_secret));

    // Two keys on the branch taken: two signatures to charge for.
    let two = Policy::Any(vec![
        forfeit(),
        Policy::All(vec![leaf(cheater()), leaf(victim())]),
    ]);
    let key = |k: &ChannelKey| Satisfaction::Key {
        pubkey: k.pubkey().to_vec(),
        signature: vec![0; SchemeId::MlDsa87.sig_len()],
    };
    let s = Satisfaction::Any {
        index: 1,
        branch: Box::new(Satisfaction::All(vec![key(cheater()), key(victim())])),
    };
    assert_eq!(policy::verifications_claimed(&policy::witness(&two, &s)), 2);
}

// ---------------------------------------------------------------------------
// Attack 2: a Forfeit met wrongly
// ---------------------------------------------------------------------------

#[test]
fn attack_2_a_wrong_secret_is_refused() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let good = penalty(op, V, FEE);

    let mut tx = good.clone();
    let mut wrong = SECRET;
    wrong[31] ^= 1;
    tx.inputs[0].witness = policy::witness(&revocable(), &by_forfeit(0, wrong));
    lab.refused(&tx, pol(PolicyError::WrongPreimage), "another secret");

    // The hash itself, in place of what it is the hash of.
    tx.inputs[0].witness = policy::witness(&revocable(), &by_forfeit(0, rev().0));
    lab.refused(&tx, pol(PolicyError::WrongPreimage), "the hash as secret");

    let mut tx = good.clone();
    tx.inputs[0].witness.signature.pop();
    lab.refused(
        &tx,
        pol(PolicyError::Malformed(ReadError::UnexpectedEnd)),
        "31 bytes",
    );

    let mut tx = good.clone();
    tx.inputs[0].witness.signature.push(0);
    lab.refused(&tx, pol(PolicyError::ExtraWitnessData(1)), "33 bytes");

    let mut tx = good.clone();
    tx.inputs[0].witness.signature.clear();
    lab.refused(
        &tx,
        pol(PolicyError::Malformed(ReadError::UnexpectedEnd)),
        "nothing at all",
    );

    // Another condition than the one the output is locked to, the same but
    // for the person it pays.
    let mut tx = good.clone();
    let mine = Policy::Any(vec![
        Policy::Forfeit {
            rev: rev(),
            to: cheater().pubkey_hash(),
        },
        Policy::All(vec![leaf(cheater()), Policy::Older(D)]),
    ]);
    tx.inputs[0].witness = policy::witness(&mine, &by_forfeit(0, SECRET));
    tx.outputs[0].pubkey_hash = cheater().pubkey_hash();
    lab.refused(&tx, pol(PolicyError::DoesNotMatchLock), "another condition");

    lab.accepted(&good, "the good one, last");
}

#[test]
fn attack_2_a_penalty_does_one_thing_only() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let second = lab.lock(201, &revocable(), V);
    let to = victim().pubkey_hash();
    let good = penalty(op, V, FEE);
    let witness = good.inputs[0].witness.clone();
    let shape = |inputs, outputs| pol(PolicyError::ForfeitShape { inputs, outputs });

    // Two inputs: another penalty, or a coin of somebody's, on either side.
    let mut two = spend(op, vec![key_out(to, 2 * V - FEE)]);
    two.inputs.push(TxIn {
        prev_out: second,
        witness: witness.clone(),
        sequence: u32::MAX,
    });
    two.inputs[0].witness = witness.clone();
    lab.refused(&two, shape(2, 1), "two penalties in one");

    let (coin, coin_out) = lab.coin(202);
    for coin_first in [false, true] {
        let mut tx = spend(op, vec![key_out(to, V)]);
        tx.inputs.push(TxIn {
            prev_out: coin,
            witness: Witness::default(),
            sequence: u32::MAX,
        });
        let (mut at, mut paid) = (0, 1);
        if coin_first {
            tx.inputs.swap(0, 1);
            (at, paid) = (1, 0);
        }
        sign_plain(&mut tx, paid, &coin_out, miner());
        tx.inputs[at].witness = witness.clone();
        lab.refused(&tx, shape(2, 1), "a penalty and a coin");
    }

    // Two outputs, even both to the person cheated.
    let mut tx = good.clone();
    tx.outputs = vec![key_out(to, V - FEE - 50_000), key_out(to, 50_000)];
    lab.refused(&tx, shape(1, 2), "two outputs to the same person");
    tx.outputs = vec![
        key_out(to, V - FEE - 20_000),
        key_out(cheater().pubkey_hash(), 20_000),
    ];
    lab.refused(&tx, shape(1, 2), "a share for somebody else");

    // To somebody else, or to a lock the person cheated cannot open.
    let mut tx = good.clone();
    tx.outputs[0].pubkey_hash = cheater().pubkey_hash();
    lab.refused(&tx, pol(PolicyError::ForfeitPaysAnother), "another key");
    for scheme in [SchemeId::MlDsa65, SchemeId::LamportOts, SchemeId::Policy] {
        let mut tx = good.clone();
        tx.outputs[0].scheme = scheme;
        lab.refused(
            &tx,
            pol(PolicyError::ForfeitPaysAnother),
            "the right hash under another scheme",
        );
    }

    lab.accepted(&good, "the good one, last");
}

#[test]
fn attack_2_the_miner_takes_no_more_than_the_bound() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    lab.refused(
        &penalty(op, V, FORFEIT_FEE_MOST + 1),
        pol(PolicyError::ForfeitPaysTooLittle {
            minimum: V - FORFEIT_FEE_MOST,
            received: V - FORFEIT_FEE_MOST - 1,
        }),
        "one unit under the least",
    );
    lab.accepted(&penalty(op, V, FORFEIT_FEE_MOST), "the least");

    // Above two Q21 the bound is one part in ten thousand, up to the largest
    // channel.
    let largest = q21_core::channel::MAX_CAPACITY;
    for (n, value, most) in [
        (11, 2 * UNITS_PER_COIN, 20_000),
        (12, 200_010_000, 20_001),
        (13, 1_000 * UNITS_PER_COIN, 10_000_000),
        (14, largest, 2_100_000_000),
    ] {
        let op = lab.plant(n, &revocable(), value);
        lab.refused(
            &penalty(op, value, most + 1),
            pol(PolicyError::ForfeitPaysTooLittle {
                minimum: value - most,
                received: value - most - 1,
            }),
            "one unit under the least of a large output",
        );
        lab.accepted(&penalty(op, value, most), "the least of a large output");
    }

    // More than what is spent is refused as for anyone.
    let op = lab.lock(201, &revocable(), V);
    let mut tx = penalty(op, V, 0);
    tx.outputs[0].value = units(V + 1);
    let created = ValidationError::ValueNotConserved {
        inputs: V,
        outputs: V + 1,
    };
    assert_eq!(lab.mine(from_ref(&tx)), Err(created));

    // A penalty that leaves nothing to the miner is valid in a block: whoever
    // mines may do it. The pool asks its floor, as of anyone.
    let free = penalty(op, V, 0);
    assert!(matches!(
        lab.accept(&mut Mempool::new(), &free),
        Err(MempoolError::FeeRateTooLow { received: 0, .. })
    ));
    lab.mine(from_ref(&free))
        .expect("a miner may take no fee at all");

    // Small outputs: the dust floor is the least, and wins over the bound.
    let small = lab.lock(202, &revocable(), TO_LOCAL_DUST);
    lab.accepted(
        &penalty(small, TO_LOCAL_DUST, FORFEIT_FEE_MOST),
        "the smallest revocable output",
    );
    let tiny = lab.lock(203, &revocable(), 25_000);
    let under = penalty(tiny, 25_000, 15_001);
    lab.refused(
        &under,
        ValidationError::DustOutput {
            minimum: MIN_OUTPUT_VALUE,
            received: 9_999,
        },
        "under the dust floor",
    );
    lab.accepted(&penalty(tiny, 25_000, 15_000), "at the dust floor");
}

/// Everything about a penalty is checked before the signature of any input:
/// a node does not verify the signatures of a transaction that a `Forfeit`
/// at its end makes invalid.
#[test]
fn attack_2_a_misshapen_penalty_costs_no_signature() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let (coin, coin_out) = lab.coin(201);
    let mut tx = spend(coin, vec![key_out(victim().pubkey_hash(), V)]);
    tx.inputs.push(TxIn {
        prev_out: op,
        witness: policy::witness(&revocable(), &by_forfeit(0, SECRET)),
        sequence: u32::MAX,
    });
    sign_plain(&mut tx, 0, &coin_out, miner());
    // The first input's signature is false: were it read first, that would
    // be the answer.
    tx.inputs[0].witness.signature[100] ^= 1;
    lab.refused(
        &tx,
        pol(PolicyError::ForfeitShape {
            inputs: 2,
            outputs: 1,
        }),
        "the shape before the signature",
    );
}

// ---------------------------------------------------------------------------
// Attack 3: a Forfeit where it may not stand
// ---------------------------------------------------------------------------

#[test]
fn attack_3_a_forfeit_stands_directly_under_the_top_any_once() {
    let mut lab = Lab::new();
    let (a, b) = (leaf(cheater()), leaf(victim()));
    let other = Policy::Forfeit {
        rev: Hash256([8; 32]),
        to: cheater().pubkey_hash(),
    };
    let any = Policy::Any;
    let all = Policy::All;
    let old = Policy::Older(D);
    let mut deep = any(vec![forfeit(), a.clone()]);
    for _ in 0..3 {
        deep = all(vec![deep, a.clone()]);
    }
    let misplaced = PolicyError::MisplacedForfeit;
    let cases: Vec<(&str, Policy, PolicyError)> = vec![
        ("alone, no Any above it", forfeit(), misplaced),
        ("in an All", all(vec![forfeit(), a.clone()]), misplaced),
        (
            "in an All, last, behind a key",
            all(vec![a.clone(), forfeit()]),
            misplaced,
        ),
        (
            "in an All under the top Any",
            any(vec![all(vec![forfeit(), old.clone()]), a.clone()]),
            misplaced,
        ),
        (
            "in an Any under the top Any",
            any(vec![any(vec![forfeit(), a.clone()]), b.clone()]),
            misplaced,
        ),
        (
            "in an Any under the top All",
            all(vec![a.clone(), any(vec![forfeit(), b.clone()])]),
            misplaced,
        ),
        (
            "twice, the same",
            any(vec![forfeit(), forfeit()]),
            misplaced,
        ),
        (
            "twice, two different ones, a key between",
            any(vec![forfeit(), a.clone(), other]),
            misplaced,
        ),
        (
            "in the funding condition of a channel",
            all(vec![a.clone(), b.clone(), forfeit()]),
            misplaced,
        ),
        (
            "as the only branch",
            any(vec![forfeit()]),
            PolicyError::BadArity(1),
        ),
        ("at depth five", deep, PolicyError::TooDeep),
        (
            "with eight leaves beside it",
            any(vec![forfeit(), all(vec![a.clone(); 8])]),
            PolicyError::TooManyLeaves,
        ),
        // It excuses no other branch from holding a key.
        (
            "beside a bare secret",
            any(vec![forfeit(), Policy::Preimage(rev())]),
            PolicyError::Unsigned,
        ),
        (
            "beside a bare delay",
            any(vec![old.clone(), forfeit()]),
            PolicyError::Unsigned,
        ),
        (
            "beside a branch of locks",
            any(vec![
                forfeit(),
                a.clone(),
                all(vec![old, Policy::Preimage(rev())]),
            ]),
            PolicyError::Unsigned,
        ),
    ];
    // One transaction makes them all, so that the chain is not longer than
    // the coins it matures, and of half as much each, for one coin to do.
    let each = V / 2;
    let outputs: Vec<TxOut> = cases
        .iter()
        .map(|(_, p, _)| p.output(units(each)))
        .collect();
    let made = lab.pay(210, outputs);
    lab.mine(from_ref(&made))
        .expect("an output shows only a hash");
    for (i, (what, p, why)) in cases.iter().enumerate() {
        assert_eq!(
            Policy::decode_with(&p.encode(), Nodes::WithForfeit).as_ref(),
            Err(why),
            "{what}"
        );
        let mut tx = spend(
            out(&made, i as u32),
            vec![key_out(victim().pubkey_hash(), each - FEE)],
        );
        // The witness that would do, were the condition read: the secret,
        // through one choice or none.
        let s = match p {
            Policy::Any(_) => by_forfeit(0, SECRET),
            _ => Satisfaction::Forfeit(SECRET),
        };
        tx.inputs[0].witness = policy::witness(p, &s);
        lab.refused(&tx, pol(*why), what);
    }
}

/// Where it may stand: any place under the top `Any`, beside branches that
/// hold a key. Beside a two-key branch too: the chain does not know what a
/// channel is, and it is for the channel not to build that.
#[test]
fn attack_3_and_nowhere_else_is_it_refused() {
    let mut lab = Lab::new();
    let (a, b) = (leaf(cheater()), leaf(victim()));
    let shapes = [
        (0, Policy::Any(vec![forfeit(), a.clone()])),
        (1, Policy::Any(vec![a.clone(), forfeit()])),
        (2, Policy::Any(vec![a.clone(), b.clone(), forfeit()])),
        (
            1,
            Policy::Any(vec![Policy::All(vec![a.clone(), b.clone()]), forfeit()]),
        ),
        (
            0,
            Policy::Any(vec![
                forfeit(),
                Policy::All(vec![
                    a.clone(),
                    Policy::Any(vec![b.clone(), Policy::Older(D)]),
                ]),
            ]),
        ),
    ];
    for (i, (index, p)) in shapes.iter().enumerate() {
        assert_eq!(
            Policy::decode_with(&p.encode(), Nodes::WithForfeit).as_ref(),
            Ok(p)
        );
        let op = lab.lock(200 + i as u64, p, V);
        let mut tx = spend(op, vec![key_out(victim().pubkey_hash(), V - FEE)]);
        tx.inputs[0].witness = policy::witness(p, &by_forfeit(*index, SECRET));
        lab.accepted(&tx, "a lawful place");
    }
}

// ---------------------------------------------------------------------------
// Attack 1: the pool held by a poor penalty
// ---------------------------------------------------------------------------

/// The least fee the pool takes for a penalty.
fn least_fee() -> u64 {
    let op = OutPoint {
        txid: Hash256::ZERO,
        index: 0,
    };
    let w = penalty(op, V, 0).weight(WITNESS_DISCOUNT);
    (MIN_FEE_RATE * w).div_ceil(1_000)
}

/// The cheater puts a penalty of his own output in every pool at the least
/// fee, and blocks stay full of dearer payments for the whole delay.
///
/// First without help: his poor penalty waits, the delay ends, and he takes
/// everything back: the attack is real. Then with better penalties, raised
/// until one is in front of the crowd: it has the next block.
#[test]
fn attack_1_a_poor_penalty_does_not_keep_the_better_ones_out() {
    // A block of the test takes two payments of 7,999, and no penalty more.
    const BLOCK: u64 = 16_500;
    let mut lab = Lab::new();
    let crowd = 2 * usize::from(D) + 4;
    let split = lab.pay(
        205,
        (0..crowd)
            .map(|_| key_out(miner().pubkey_hash(), 100_000))
            .collect(),
    );
    lab.mine(from_ref(&split)).unwrap();
    let crowd: Vec<Transaction> = (0..crowd as u32)
        .map(|i| {
            plain(
                out(&split, i),
                &split.outputs[i as usize],
                miner(),
                vec![key_out(miner().pubkey_hash(), 80_000)],
            )
        })
        .collect();

    for rescued in [false, true] {
        let old = lab.pay(
            if rescued { 207 } else { 206 },
            vec![revocable().output(units(V))],
        );
        let op = out(&old, 0);
        lab.mine(from_ref(&old)).expect("the old balance");
        let born = lab.c.height();
        let mut m = Mempool::new();
        let pin = penalty(op, V, least_fee());
        lab.accept(&mut m, &pin).expect("the pin");
        for t in crowd
            .iter()
            .filter(|t| lab.holds(&t.inputs[0].prev_out).is_some())
        {
            lab.accept(&mut m, t).expect("a payment of the crowd");
        }
        assert!(!m.select_for_block(BLOCK).contains(&pin), "left out");

        if rescued {
            // Anybody's: the victim's own node, or any other.
            let better = penalty(op, V, least_fee() + FORFEIT_REPLACE_STEP);
            assert_eq!(lab.accept(&mut m, &better), Ok(better.txid()));
            assert!(!m.contains(&pin.txid()), "the pin is gone");
            assert!(
                !m.select_for_block(BLOCK).contains(&better),
                "one step is not enough against this crowd"
            );
            let better = penalty(op, V, 5_000);
            assert_eq!(lab.accept(&mut m, &better), Ok(better.txid()));
            let template = m.select_for_block(BLOCK);
            assert!(template.first() == Some(&better), "in front of the crowd");
            lab.mine(&template).expect("the next block");
            assert_eq!(lab.c.height(), born + 1);
            assert!(lab.holds(&out(&better, 0)).is_some(), "the victim is paid");
            continue;
        }
        while lab.c.height() + 1 < born + u64::from(D) {
            let template = m.select_for_block(BLOCK);
            assert_eq!(template.len(), 2, "full of the crowd");
            assert!(!template.contains(&pin));
            lab.mine(&template).unwrap();
            m.on_block_connected(lab.blocks.last().unwrap());
        }
        lab.mine(from_ref(&delayed(op, V, FEE)))
            .expect("the cheater's own miner, at the delay");
        assert_eq!(lab.holds(&op), None, "the attack works without the rule");
    }
}

/// The same with blocks as full as a miner makes them, for the whole delay:
/// 250 signed payments each, which leave no room for a penalty.
///
/// A crowd that pays an ordinary rate holds the poor penalty back to the end,
/// and one raised above it is in the next block. A crowd above the bound
/// holds back the best penalty there can be: no rule prevents it, and it is
/// what the bound is for. What each block then costs is what
/// `attack_1_what_a_pin_costs` and the constant say.
#[test]
fn attack_1_blocks_really_full_for_the_whole_delay() {
    const EACH: u64 = 7_999;
    let full = TARGET_BLOCK_WEIGHT / EACH;
    assert_eq!(full, 250);
    let mut lab = Lab::new();
    let op = lab.lock(206, &revocable(), V);
    let born = lab.c.height();
    let coin = |lab: &mut Lab, n: u64, fee: u64| {
        let mut id = [0xcc; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        let at = OutPoint {
            txid: Hash256(id),
            index: 0,
        };
        let output = key_out(miner().pubkey_hash(), fee + 10_000);
        lab.c.utxo.insert(
            at,
            UtxoEntry {
                output,
                height: 1,
                is_coinbase: false,
            },
        );
        let tx = plain(at, &output, miner(), vec![key_out(Hash256(id), 10_000)]);
        assert_eq!(tx.weight(WITNESS_DISCOUNT), EACH);
        tx
    };

    // 2,500 per thousand: ten times what the pool asks, a hundred over.
    let mut m = Mempool::new();
    let pin = penalty(op, V, least_fee());
    lab.accept(&mut m, &pin).unwrap();
    let blocks = u64::from(D) - 1;
    for n in 0..full * blocks {
        let tx = coin(&mut lab, n, 20_000);
        lab.accept(&mut m, &tx).expect("a payment of the crowd");
    }
    for _ in 0..blocks {
        let template = m.select_for_block(TARGET_BLOCK_WEIGHT);
        assert_eq!(template.len() as u64, full);
        assert!(!template.contains(&pin));
        // Raised above the crowd, it would be in this very block.
        let mut raised = Mempool::new();
        for t in &template {
            lab.accept(&mut raised, t).unwrap();
        }
        lab.accept(&mut raised, &pin).unwrap();
        let better = penalty(op, V, 5_000);
        lab.accept(&mut raised, &better).unwrap();
        assert!(raised
            .select_for_block(TARGET_BLOCK_WEIGHT)
            .contains(&better));
        lab.mine(&template).expect("a full block");
        m.on_block_connected(lab.blocks.last().unwrap());
    }
    assert_eq!(lab.c.height() + 1, born + u64::from(D));
    assert_eq!(m.txids(), vec![pin.txid()], "still waiting");
    assert!(
        check_transaction(
            &delayed(op, V, FEE),
            &lab.c.utxo,
            NET,
            lab.c.height() + 1,
            &mut HashSet::new()
        )
        .is_ok(),
        "and the delay is over"
    );

    // Above the bound: the best penalty there can be stays out.
    let best = penalty(op, V, FORFEIT_FEE_MOST);
    lab.accept(&mut m, &best).unwrap();
    let rate = FORFEIT_FEE_MOST * 1_000 / best.weight(WITNESS_DISCOUNT);
    let fee = (rate + 1) * EACH / 1_000 + 1;
    for n in 0..full {
        let tx = coin(&mut lab, 1_000_000 + n, fee);
        lab.accept(&mut m, &tx).unwrap();
    }
    let template = m.select_for_block(TARGET_BLOCK_WEIGHT);
    assert!(template.len() as u64 == full && !template.contains(&best));
    // For more than forty times what the cheater would save, each block.
    assert!(full * fee > 43 * V);
}

/// Two people outbid each other to the end, by the least step each time, a
/// block passing between two bids: the fee is bounded, so the game is too,
/// and every template on the way is a valid block with one penalty. For a
/// small output and for the largest channel, whose fee may go a hundred
/// thousand times higher.
#[test]
fn attack_1_the_bidding_ends() {
    let mut lab = Lab::new();
    let largest = q21_core::channel::MAX_CAPACITY;
    for (n, value, most) in [(1, V, 17), (2, largest, 138)] {
        let op = lab.plant(n, &revocable(), value);
        let bound = forfeit::most_fee(value);
        let mut m = Mempool::new();
        let mut fee = least_fee();
        let mut last = penalty(op, value, fee);
        lab.accept(&mut m, &last).expect("the first");
        let (bytes, mut rounds) = (m.bytes(), 0);
        loop {
            // Less than the step is a double spend like any other, at any
            // point.
            let step = forfeit_replace_step(fee);
            assert!(step >= FORFEIT_REPLACE_STEP && 10 * step >= fee);
            let short = penalty(op, value, fee + step - 1);
            assert_eq!(
                lab.accept(&mut m, &short),
                Err(MempoolError::SpendConflict(op)),
            );
            assert!(m.contains(&last.txid()));
            fee += step;
            let next = penalty(op, value, fee);
            m.on_block_connected(&genesis_block(NET));
            if fee > bound {
                // Past the bound it is no penalty at all, and what it tried
                // to replace is still there.
                assert!(matches!(
                    lab.accept(&mut m, &next),
                    Err(MempoolError::Validation(ValidationError::Policy(
                        PolicyError::ForfeitPaysTooLittle { .. }
                    )))
                ));
                break;
            }
            assert_eq!(lab.accept(&mut m, &next), Ok(next.txid()));
            rounds += 1;
            assert!(!m.contains(&last.txid()));
            assert_eq!((m.len(), m.bytes()), (1, bytes));
            assert_eq!(m.spender(&op), Some(next.txid()));
            assert_eq!(m.select_for_block(u64::MAX), vec![next.clone()]);
            assert_eq!(
                check_transaction(
                    &next,
                    &lab.c.utxo,
                    NET,
                    lab.c.height() + 1,
                    &mut HashSet::new()
                ),
                Ok(units(fee)),
                "what the template holds, the next block takes"
            );
            last = next;
        }
        assert_eq!(rounds, most, "an output of {value}");
        let last_fee = value - last.outputs[0].value.units();
        assert!(11 * last_fee > 10 * bound, "what cannot be outbid");
        lab.mine(&m.select_for_block(u64::MAX)).expect("the last");
        assert!(lab.holds(&out(&last, 0)).is_some());
    }
}

/// Each penalty taken is announced to the whole network: between two blocks,
/// an output gives four of them at most. The second replacement is the last
/// that any better fee buys; after it, only the penalty that pays the most
/// gets in, and it always does. A block opens the bidding again.
#[test]
fn attack_1_after_two_replacements_only_the_best_one_until_the_next_block() {
    let mut lab = Lab::new();
    let largest = q21_core::channel::MAX_CAPACITY;
    for (n, value) in [(1, V), (2, largest)] {
        let op = lab.plant(n, &revocable(), value);
        let most = forfeit::most_fee(value);
        let mut m = Mempool::new();
        let bid = |m: &mut Mempool, fee: u64| lab.accept(m, &penalty(op, value, fee));
        let refused = Err(MempoolError::SpendConflict(op));
        for fee in [100, 2_000, 4_000] {
            bid(&mut m, fee).expect("the first, and two that pay more");
        }
        for fee in [5_000, 10_000, most - 1] {
            assert_eq!(bid(&mut m, fee), refused, "{fee} for {value}");
            assert_eq!(m.spender(&op), Some(penalty(op, value, 4_000).txid()));
        }
        // Refused for what its id says: not asked for again before a block.
        assert!(!m.conflict_is_of_this_copy(&penalty(op, value, 5_000)));
        assert!(m.conflict_is_of_this_copy(&penalty(op, value, most)));

        // A block, whatever it holds, and two more may be taken.
        m.on_block_connected(&genesis_block(NET));
        for fee in [5_000, 6_000] {
            bid(&mut m, fee).expect("after a block");
        }
        assert_eq!(bid(&mut m, 7_000), refused);
        let best = bid(&mut m, most).expect("the best one always enters");
        assert_eq!((m.len(), m.spender(&op)), (1, Some(best)));
        lab.mine(&m.select_for_block(u64::MAX)).expect("the best");
    }
}

/// The figures written beside the bound and the step, worked out again from
/// the constants: what it costs to keep the best penalty out of the blocks,
/// and how long the bidding can last.
#[test]
fn attack_1_what_a_pin_costs() {
    let op = OutPoint {
        txid: Hash256::ZERO,
        index: 0,
    };
    let weight = penalty(op, V, 0).weight(WITNESS_DISCOUNT);
    // Units paid to fill one block above the rate of the best penalty.
    let block = |value: u64| {
        u128::from(TARGET_BLOCK_WEIGHT) * u128::from(forfeit::most_fee(value)) / u128::from(weight)
    };
    let q21 = u128::from(UNITS_PER_COIN);
    let whole = |value: u64, blocks: u128| blocks * block(value * UNITS_PER_COIN) / q21;
    assert_eq!(
        [1, 10, 1_000, 210_000].map(|v| whole(v, 1_440)),
        [626, 3_133, 313_384, 65_810_663]
    );
    assert_eq!(
        [1, 10, 1_000, 210_000].map(|v| whole(v, 144)),
        [62, 313, 31_338, 6_581_066]
    );
    // Never less than 31 times what is at stake, for 144 blocks.
    for v in [1, 2, 3, 10, 1_000, 210_000, 21_000_000] {
        assert!(whole(v, 144) >= 31 * u128::from(v), "{v} Q21");
    }

    let rounds = |value: u64| {
        let (mut fee, mut n) = (least_fee(), 0);
        while fee + forfeit_replace_step(fee) <= forfeit::most_fee(value) {
            fee += forfeit_replace_step(fee);
            n += 1;
        }
        n
    };
    assert_eq!(rounds(2 * UNITS_PER_COIN), 17);
    assert_eq!(rounds(q21_core::channel::MAX_CAPACITY), 138);
    assert_eq!(rounds(MAX_SUPPLY), 186, "were it all in one output");
}

// ---------------------------------------------------------------------------
// The pool: one exception, and nothing beside it
// ---------------------------------------------------------------------------

/// `held` waits; `tx`, a spend of the same output, does not take its place.
#[track_caller]
fn stays(lab: &Lab, m: &mut Mempool, held: &Transaction, tx: &Transaction) {
    let at = tx.inputs[0].prev_out;
    let before = (m.len(), m.bytes(), m.spender(&at));
    assert_eq!(
        lab.accept(m, tx),
        Err(MempoolError::SpendConflict(at)),
        "another spend of the same output"
    );
    assert_eq!((m.len(), m.bytes(), m.spender(&at)), before);
    assert_eq!(m.get(&held.txid()), Some(held));
}

/// A penalty replaces a penalty. It does not replace the owner's own spend,
/// nor a spend by another branch; and neither replaces it, whatever they pay.
#[test]
fn a_penalty_replaces_a_penalty_and_nothing_else() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    for _ in 0..D {
        lab.mine(&[]).unwrap();
    }
    // Past the delay, both branches are valid: whoever came first stays.
    let own = delayed(op, V, FEE);
    let mut m = Mempool::new();
    lab.accept(&mut m, &own).expect("the owner, first");
    stays(&lab, &mut m, &own, &penalty(op, V, FORFEIT_FEE_MOST));

    let first = penalty(op, V, FEE);
    let mut m = Mempool::new();
    lab.accept(&mut m, &first).expect("the penalty, first");
    stays(&lab, &mut m, &first, &delayed(op, V, V / 2));

    // A block with the one takes the other out of the pool, as any conflict.
    lab.mine(from_ref(&own)).expect("the owner's block");
    m.on_block_connected(lab.blocks.last().unwrap());
    assert!(m.is_empty());

    // An ordinary spend is replaced by nothing, a policy or not.
    let (coin, coin_out) = lab.coin(201);
    let pays = |fee: u64| {
        plain(
            coin,
            &coin_out,
            miner(),
            vec![key_out(miner().pubkey_hash(), coin_out.value.units() - fee)],
        )
    };
    let mut m = Mempool::new();
    let held = pays(FEE);
    lab.accept(&mut m, &held).unwrap();
    stays(&lab, &mut m, &held, &pays(FEE + 15_000));
}

/// A spend by another branch, dressed as a penalty: one input, one output to
/// the same person, a thousand units more. It is the branch that decides.
#[test]
fn a_spend_by_another_branch_does_not_pass_for_a_penalty() {
    let mut lab = Lab::new();
    let p = Policy::Any(vec![forfeit(), leaf(victim())]);
    let op = lab.lock(200, &p, V);
    let to = victim().pubkey_hash();
    let by_key = |fee: u64| {
        let mut tx = spend(op, vec![key_out(to, V - fee)]);
        let m = policy::sighash(&tx, 0, NET, &p.output(units(V)), &p, 1, &[1]);
        let s = Satisfaction::Any {
            index: 1,
            branch: Box::new(Satisfaction::Key {
                pubkey: victim().pubkey().to_vec(),
                signature: victim().sign(&m).unwrap(),
            }),
        };
        tx.inputs[0].witness = policy::witness(&p, &s);
        tx
    };
    let by_secret = |fee: u64| {
        let mut tx = spend(op, vec![key_out(to, V - fee)]);
        tx.inputs[0].witness = policy::witness(&p, &by_forfeit(0, SECRET));
        tx
    };
    let (a, b) = (by_secret(FEE), by_key(2 * FORFEIT_REPLACE_STEP + FEE));
    let mut m = Mempool::new();
    lab.accept(&mut m, &a).unwrap();
    stays(&lab, &mut m, &a, &b);
    let mut m = Mempool::new();
    let held = by_key(FEE);
    lab.accept(&mut m, &held).unwrap();
    stays(&lab, &mut m, &held, &by_secret(5_000));
    lab.accepted(&b, "alone, it is a good spend");
}

/// What claims to outbid and is not valid takes nothing's place: the pending
/// penalty leaves only once its successor has passed every check.
#[test]
fn a_false_outbid_leaves_the_penalty_where_it_is() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let held = penalty(op, V, FEE);
    let mut m = Mempool::new();
    lab.accept(&mut m, &held).unwrap();
    let better = penalty(op, V, FEE + 5_000);

    let mut spoiled = better.clone();
    spoiled.inputs[0].witness = policy::witness(&revocable(), &by_forfeit(0, [0; 32]));
    stays(&lab, &mut m, &held, &spoiled);

    let mut stolen = better.clone();
    stolen.outputs[0].pubkey_hash = cheater().pubkey_hash();
    assert_eq!(
        lab.accept(&mut m, &stolen),
        Err(MempoolError::Validation(pol(
            PolicyError::ForfeitPaysAnother
        )))
    );
    assert_eq!(m.get(&held.txid()), Some(&held));

    // With a second input or output it is no candidate at all.
    let mut two = better.clone();
    two.outputs = vec![
        key_out(victim().pubkey_hash(), V - 50_000),
        key_out(victim().pubkey_hash(), 40_000),
    ];
    stays(&lab, &mut m, &held, &two);
    let (coin, _) = lab.coin(201);
    let mut two = better.clone();
    two.inputs.push(TxIn {
        prev_out: coin,
        witness: Witness::default(),
        sequence: u32::MAX,
    });
    stays(&lab, &mut m, &held, &two);

    assert_eq!(lab.accept(&mut m, &better), Ok(better.txid()));
    assert_eq!(m.select_for_block(u64::MAX), vec![better]);
}

/// The id of a penalty leaves its witness out, and its refusal as a double
/// spend may be that of one copy: the pool says so, for the relay not to
/// remember it. A refusal that holds for every copy may be remembered.
#[test]
fn a_spoiled_copy_does_not_speak_for_the_id() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let mut m = Mempool::new();
    lab.accept(&mut m, &penalty(op, V, FEE)).unwrap();
    let mut spoiled = penalty(op, V, FEE + FORFEIT_REPLACE_STEP);
    spoiled.inputs[0].witness.signature[5] ^= 1;
    assert_eq!(
        lab.accept(&mut m, &spoiled),
        Err(MempoolError::SpendConflict(op))
    );
    assert!(m.conflict_is_of_this_copy(&spoiled));
    let poor = penalty(op, V, FEE + FORFEIT_REPLACE_STEP - 1);
    assert_eq!(
        lab.accept(&mut m, &poor),
        Err(MempoolError::SpendConflict(op))
    );
    assert!(!m.conflict_is_of_this_copy(&poor));
}

/// Version, sequence and lock time change the id of a transaction, and here
/// nobody signs them: they have one value. For one fee there is one penalty,
/// one id, whoever builds it.
#[test]
fn attack_2_a_penalty_has_one_form_for_a_given_fee() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let good = penalty(op, V, FEE);
    let mut m = Mempool::new();
    lab.accept(&mut m, &good).unwrap();
    for (what, change) in [
        (
            "another version",
            (|t| t.version = 0xdead_beef) as fn(&mut Transaction),
        ),
        ("a sequence", |t| t.inputs[0].sequence = 0),
        ("a lock time", |t| t.lock_time = u64::MAX),
    ] {
        let mut copy = good.clone();
        change(&mut copy);
        assert_ne!(copy.txid(), good.txid());
        lab.refused(&copy, pol(PolicyError::ForfeitField), what);
        // Nor does one take the place of a good one, at any fee.
        let mut dearer = penalty(op, V, 2 * FEE);
        change(&mut dearer);
        assert_eq!(
            lab.accept(&mut m, &dearer),
            Err(MempoolError::Validation(pol(PolicyError::ForfeitField)))
        );
        assert_eq!(m.get(&good.txid()), Some(&good));
    }
    lab.accepted(&good, "the one form");
}

/// A penalty that a pending transaction spends is not replaced: replacing it
/// would throw that transaction out, unpaid. The attack: hang the pool's
/// worth of transactions on a penalty of one's own making, sent by every
/// node, and drop them all for a thousand units, over and over.
#[test]
fn what_hangs_on_a_penalty_is_not_thrown_out() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let held = penalty(op, V, FEE);
    let mut m = Mempool::new();
    lab.accept(&mut m, &held).unwrap();
    let child = plain(
        out(&held, 0),
        &held.outputs[0],
        victim(),
        vec![key_out(miner().pubkey_hash(), V - 2 * FEE)],
    );
    lab.accept(&mut m, &child).expect("a spend of the penalty");
    stays(&lab, &mut m, &held, &penalty(op, V, FORFEIT_FEE_MOST));
    assert!(m.contains(&child.txid()));

    // Gone, the penalty may be replaced again.
    m.remove(&child.txid());
    let better = penalty(op, V, FORFEIT_FEE_MOST);
    assert_eq!(lab.accept(&mut m, &better), Ok(better.txid()));

    // The same when the penalty's own parent waits: it is not what hangs on
    // it, and stays, with one child in place of the other.
    let old = lab.pay(201, vec![revocable().output(units(V))]);
    let mut m = Mempool::new();
    lab.accept(&mut m, &old).unwrap();
    let (a, b) = (
        penalty(out(&old, 0), V, FEE),
        penalty(out(&old, 0), V, FEE + FORFEIT_REPLACE_STEP),
    );
    lab.accept(&mut m, &a).unwrap();
    assert_eq!(lab.accept(&mut m, &b), Ok(b.txid()));
    assert_eq!(m.child_count(&old.txid()), 1);
    let template = m.select_for_block(u64::MAX);
    assert_eq!(template, vec![old, b]);
    lab.mine(&template)
        .expect("the old balance and its penalty");
}

/// What this node submitted it keeps, whatever pays more; its fee raised by
/// a stranger, it still does. And a miner's own, with the whole fee for
/// itself, takes the pool's out when its block connects.
#[test]
fn the_node_s_own_penalty_stays_its_own_once_raised() {
    let mut lab = Lab::new();
    let op = lab.lock(200, &revocable(), V);
    let mut m = Mempool::new();
    let own = penalty(op, V, FEE);
    m.accept_local(&own, &lab.c.utxo, NET, lab.c.height())
        .unwrap();
    assert_eq!(m.ordered_local_transactions(), vec![own]);
    let raised = penalty(op, V, FEE + FORFEIT_REPLACE_STEP);
    lab.accept(&mut m, &raised).unwrap();
    assert_eq!(m.ordered_local_transactions(), vec![raised]);

    let whole = penalty(op, V, FORFEIT_FEE_MOST);
    lab.mine(from_ref(&whole)).expect("the miner's own");
    m.on_block_connected(lab.blocks.last().unwrap());
    assert!(m.is_empty());
    assert!(lab.holds(&out(&whole, 0)).is_some());
}
