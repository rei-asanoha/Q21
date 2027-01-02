//! The live state of a node against an independent book of accounts.
//!
//! Random blocks — plain payments, chains inside a block, policy spends,
//! penalties, names — valid ones and ones with a single known fault, on random
//! branches, around the height of every rule that opens at a height. Each
//! step is judged twice: by the chain, and by a small ledger written here from
//! the rules alone, which shares no code with the coin set. The same blocks go
//! to four nodes:
//!
//! - one fed in order, with a pool that builds templates;
//! - one fed out of order, in bursts;
//! - one on a disk, restarted again and again: clean, with a half-written
//!   record, with an old snapshot, with the recorded tip missing, pruned;
//! - one rebuilt from the genesis at the end of each episode.
//!
//! Checked all along: the verdict, the tip, the coin set entry by entry, its
//! commitment against the recomputed one, the names, the balances, the total
//! issued, and that all the coins equal what was issued minus what miners
//! left unclaimed.
//!
//! `Q21_TORTURE_EPISODES` and `Q21_TORTURE_SEED` make it longer or replay one.

#![cfg(all(feature = "mldsa", feature = "audit"))]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::{Block, BlockHeader};
use q21_core::chain::{genesis_block, Accept, Chain, Journal};
use q21_core::channel::{ChannelKey, Signer};
use q21_core::consensus::*;
use q21_core::emission::block_subsidy;
use q21_core::hash::Hash256;
use q21_core::memhard::{PowTable, TableParams};
use q21_core::mempool::{Mempool, MempoolError};
use q21_core::policy::{self, Policy, PolicyError, Satisfaction};
use q21_core::sha256::sha256;
use q21_core::sig::SchemeId;
use q21_core::state::StateStore;
use q21_core::store::{BlockArchive, HeaderStore};
use q21_core::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};
use q21_core::utxo::UtxoEntry;
use q21_core::validate::ValidationError;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

const NET: Network = Network::Regtest;
/// Where the random part starts.
const START: u64 = 330;
const STRICT: u64 = START + 6;
const POLICIES: u64 = START + 10;
const NAMES: u64 = START + 14;
const FORFEIT: u64 = START + 18;
const KEYS: usize = 6;
const NOW: u64 = u64::MAX / 2;

fn activate() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        q21_core::validate::audit_set_strict_time_activation(NET, STRICT);
        policy::audit_set_activation_height(NET, POLICIES);
        q21_core::names::audit_set_activation_height(NET, NAMES);
        q21_core::forfeit::audit_set_activation_height(NET, FORFEIT);
    });
}

// --- Chance ---------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n.max(1)
    }
    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
}

// --- Keys and conditions --------------------------------------------------

fn keys() -> &'static [ChannelKey] {
    static K: OnceLock<Vec<ChannelKey>> = OnceLock::new();
    K.get_or_init(|| {
        (0..KEYS)
            .map(|i| ChannelKey::from_seed(&[i as u8 + 1; 32]))
            .collect()
    })
}

fn owner_of(h: &Hash256) -> Option<usize> {
    static M: OnceLock<HashMap<Hash256, usize>> = OnceLock::new();
    M.get_or_init(|| {
        keys()
            .iter()
            .enumerate()
            .map(|(i, k)| (k.pubkey_hash(), i))
            .collect()
    })
    .get(h)
    .copied()
}

fn key_out(k: usize, v: u64) -> TxOut {
    TxOut {
        value: Amount::from_units(v),
        scheme: SchemeId::MlDsa87,
        pubkey_hash: keys()[k].pubkey_hash(),
    }
}

fn leaf(k: usize) -> Policy {
    Policy::Key {
        scheme: SchemeId::MlDsa87,
        pubkey_hash: keys()[k].pubkey_hash(),
    }
}

const SECRET: [u8; 32] = [0x77; 32];

/// The conditions used, all known in advance: a lock names one of them.
fn conditions() -> &'static [(Policy, Kind)] {
    static C: OnceLock<Vec<(Policy, Kind)>> = OnceLock::new();
    C.get_or_init(|| {
        let mut v = Vec::new();
        for (cheater, victim) in [(0usize, 1usize), (2, 3)] {
            for delay in [1u16, 3] {
                v.push((
                    Policy::Any(vec![
                        Policy::Forfeit {
                            rev: Hash256(sha256(&SECRET)),
                            to: keys()[victim].pubkey_hash(),
                        },
                        Policy::All(vec![leaf(cheater), Policy::Older(delay)]),
                    ]),
                    Kind::Revocable {
                        cheater,
                        victim,
                        delay: u64::from(delay),
                    },
                ));
            }
        }
        for after in [START + 13, START + 25] {
            v.push((
                Policy::Any(vec![
                    Policy::All(vec![leaf(4), Policy::Preimage(Hash256(sha256(&SECRET)))]),
                    Policy::All(vec![leaf(5), Policy::After(after as u32)]),
                ]),
                Kind::Hashed { after },
            ));
        }
        v.push((Policy::All(vec![leaf(0), leaf(1)]), Kind::Both));
        v
    })
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Revocable {
        cheater: usize,
        victim: usize,
        delay: u64,
    },
    Hashed {
        after: u64,
    },
    Both,
}

fn condition_of(h: &Hash256) -> Option<&'static (Policy, Kind)> {
    static M: OnceLock<HashMap<Hash256, usize>> = OnceLock::new();
    let i = *M
        .get_or_init(|| {
            conditions()
                .iter()
                .enumerate()
                .map(|(i, (p, _))| (p.lock_hash(), i))
                .collect()
        })
        .get(h)?;
    Some(&conditions()[i])
}

// --- The ledger: the rules, written a second time -------------------------

#[derive(Clone, Default)]
struct Ledger {
    coins: BTreeMap<OutPoint, UtxoEntry>,
    names: BTreeMap<String, Hash256>,
    issued: u64,
    /// What miners were owed and did not take, for ever.
    unclaimed: u64,
}

fn name_text(h: &Hash256) -> String {
    h.0.iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as char)
        .collect()
}

impl Ledger {
    /// Books a transaction; returns its fee (negative: it makes money).
    fn book(&mut self, tx: &Transaction, height: u64, coinbase: bool) -> i128 {
        let mut sum: i128 = 0;
        if !coinbase {
            for i in &tx.inputs {
                let e = self.coins.remove(&i.prev_out).expect("a coin of the book");
                sum += i128::from(e.output.value.units());
            }
        }
        let txid = tx.txid();
        for (n, o) in tx.outputs.iter().enumerate() {
            sum -= i128::from(o.value.units());
            let at = OutPoint {
                txid,
                index: n as u32,
            };
            if o.scheme == SchemeId::NameTag {
                let owner = tx.outputs[n + 1].pubkey_hash;
                assert!(self
                    .names
                    .insert(name_text(&o.pubkey_hash), owner)
                    .is_none());
            }
            let fresh = self.coins.insert(
                at,
                UtxoEntry {
                    output: *o,
                    height,
                    is_coinbase: coinbase,
                },
            );
            assert!(fresh.is_none(), "an outpoint made twice");
        }
        sum
    }

    fn block(&mut self, b: &Block) {
        let h = b.header.height;
        let mut fees: i128 = 0;
        for tx in &b.transactions[1..] {
            let f = self.book(tx, h, false);
            assert!(f >= 0);
            fees += f;
        }
        let taken = -self.book(&b.transactions[0], h, true);
        let owed = i128::from(block_subsidy(h).units()) + fees;
        assert!(taken <= owed, "the book took a block that makes money");
        self.issued += u64::try_from((taken - fees).max(0)).unwrap();
        self.unclaimed += u64::try_from((fees - taken).max(0)).unwrap();
    }

    fn total(&self) -> u64 {
        self.coins.values().map(|e| e.output.value.units()).sum()
    }
}

// --- Spends ---------------------------------------------------------------

fn bare(ops: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: 1,
        inputs: ops
            .iter()
            .map(|o| TxIn {
                prev_out: *o,
                witness: Witness::default(),
                sequence: u32::MAX,
            })
            .collect(),
        outputs,
        lock_time: 0,
    }
}

fn sign_keys(tx: &mut Transaction, spent: &[TxOut]) {
    for (i, o) in spent.iter().enumerate() {
        if o.scheme != SchemeId::MlDsa87 {
            continue;
        }
        let k = &keys()[owner_of(&o.pubkey_hash).expect("a key of ours")];
        let m = tx.sighash(i as u32, NET, o);
        tx.inputs[i].witness = Witness {
            pubkey: k.pubkey().to_vec(),
            signature: k.sign(&m).unwrap(),
        };
    }
}

fn key_part(
    tx: &Transaction,
    i: usize,
    o: &TxOut,
    p: &Policy,
    leaf: u8,
    c: &[u8],
    k: usize,
) -> Satisfaction {
    let m = policy::sighash(tx, i as u32, NET, o, p, leaf, c);
    Satisfaction::Key {
        pubkey: keys()[k].pubkey().to_vec(),
        signature: keys()[k].sign(&m).unwrap(),
    }
}

fn any(index: u8, s: Satisfaction) -> Satisfaction {
    Satisfaction::Any {
        index,
        branch: Box::new(s),
    }
}

/// Satisfies the condition of input `i` by its `branch`.
fn satisfy(tx: &mut Transaction, i: usize, o: &TxOut, branch: u8) {
    let (p, kind) = condition_of(&o.pubkey_hash).expect("a condition of ours");
    let s = match (kind, branch) {
        (Kind::Revocable { .. }, 0) => any(0, Satisfaction::Forfeit(SECRET)),
        (Kind::Revocable { cheater, .. }, _) => any(
            1,
            Satisfaction::All(vec![
                key_part(tx, i, o, p, 1, &[1], *cheater),
                Satisfaction::Older,
            ]),
        ),
        (Kind::Hashed { .. }, 0) => any(
            0,
            Satisfaction::All(vec![
                key_part(tx, i, o, p, 0, &[0], 4),
                Satisfaction::Preimage(SECRET),
            ]),
        ),
        (Kind::Hashed { .. }, _) => any(
            1,
            Satisfaction::All(vec![key_part(tx, i, o, p, 2, &[1], 5), Satisfaction::After]),
        ),
        (Kind::Both, _) => Satisfaction::All(vec![
            key_part(tx, i, o, p, 0, &[], 0),
            key_part(tx, i, o, p, 1, &[], 1),
        ]),
    };
    tx.inputs[i].witness = policy::witness(p, &s);
}

/// A block being written: the book with what the block did so far.
struct Draft {
    book: Ledger,
    height: u64,
    txs: Vec<Transaction>,
    fees: u64,
}

const LOOK_ALIKES: [(&str, &str); 4] = [
    ("delbu", "de1bu"),
    ("modern", "rnodern"),
    ("wave", "vv-ave"),
    ("bob-one", "b0bone"),
];

fn name_outputs(name: &str, owner: usize) -> [TxOut; 2] {
    let mut b = [0u8; 32];
    b[..name.len()].copy_from_slice(name.as_bytes());
    [
        TxOut {
            value: Amount::from_units(NAME_PRICE),
            scheme: SchemeId::NameTag,
            pubkey_hash: Hash256(b),
        },
        TxOut {
            value: Amount::ZERO,
            scheme: SchemeId::NameKey,
            pubkey_hash: keys()[owner].pubkey_hash(),
        },
    ]
}

impl Draft {
    fn new(book: &Ledger, height: u64) -> Draft {
        Draft {
            book: book.clone(),
            height,
            txs: Vec::new(),
            fees: 0,
        }
    }

    fn push(&mut self, tx: Transaction) {
        let f = self.book.book(&tx, self.height, false);
        self.fees += u64::try_from(f).expect("a fee");
        self.txs.push(tx);
    }

    fn ripe(&self, e: &UtxoEntry) -> bool {
        !e.is_coinbase || self.height >= e.height + COINBASE_MATURITY
    }

    /// Coins a plain key can spend here. The ones at the very edge of
    /// maturity and those just made come first.
    fn plain_coins(&self, rng: &mut Rng, least: u64) -> Vec<(OutPoint, UtxoEntry)> {
        let mut v: Vec<(OutPoint, UtxoEntry)> = self
            .book
            .coins
            .iter()
            .filter(|(_, e)| {
                e.output.scheme == SchemeId::MlDsa87
                    && owner_of(&e.output.pubkey_hash).is_some()
                    && e.output.value.units() >= least
                    && self.ripe(e)
            })
            .map(|(o, e)| (*o, *e))
            .collect();
        for i in (1..v.len()).rev() {
            v.swap(i, rng.below(i as u64 + 1) as usize);
        }
        let edge = |e: &UtxoEntry| {
            e.height == self.height
                || (e.is_coinbase && self.height == e.height + COINBASE_MATURITY)
        };
        v.sort_by_key(|(_, e)| !edge(e));
        if !v.is_empty() && !rng.one_in(3) {
            let n = v.len() as u64;
            v.swap(0, rng.below(n) as usize);
        }
        v
    }

    fn outputs(&self, rng: &mut Rng, mut left: u64) -> Vec<TxOut> {
        let mut v = Vec::new();
        for _ in 0..rng.below(3) {
            let part = if rng.one_in(4) {
                MIN_OUTPUT_VALUE
            } else {
                left / 3
            };
            if part < MIN_OUTPUT_VALUE || left < part + 2 * MIN_OUTPUT_VALUE {
                continue;
            }
            left -= part;
            if self.height >= POLICIES && rng.one_in(2) {
                let (p, _) = rng.pick(conditions());
                v.push(p.output(Amount::from_units(part)));
            } else {
                v.push(key_out(rng.below(KEYS as u64) as usize, part));
            }
        }
        v.push(key_out(rng.below(KEYS as u64) as usize, left));
        v
    }

    fn pay(&self, rng: &mut Rng) -> Option<(Transaction, Vec<TxOut>)> {
        let coins = self.plain_coins(rng, 400_000);
        let n = (1 + rng.below(3) as usize).min(coins.len());
        if n == 0 {
            return None;
        }
        let ops: Vec<OutPoint> = coins[..n].iter().map(|c| c.0).collect();
        let spent: Vec<TxOut> = coins[..n].iter().map(|c| c.1.output).collect();
        let sum: u64 = spent.iter().map(|o| o.value.units()).sum();
        let fee = 10_000 + rng.below(90_000);
        let mut outs = self.outputs(rng, sum - fee);
        if self.height >= POLICIES && rng.one_in(3) {
            // A condition made on purpose, so that there is always something
            // to spend.
            let last = outs.len() - 1;
            let v = outs[last].value.units() / 2;
            if v >= 200_000 {
                outs[last].value = Amount::from_units(outs[last].value.units() - v);
                let (p, _) = rng.pick(conditions());
                outs.insert(0, p.output(Amount::from_units(v)));
            }
        }
        let mut tx = bare(&ops, outs);
        tx.lock_time = rng.below(3);
        sign_keys(&mut tx, &spent);
        Some((tx, spent))
    }

    fn spend_condition(&self, rng: &mut Rng) -> Option<Transaction> {
        if self.height < POLICIES {
            return None;
        }
        let v: Vec<(OutPoint, UtxoEntry)> = self
            .book
            .coins
            .iter()
            .filter(|(_, e)| {
                e.output.scheme == SchemeId::Policy
                    && e.output.value.units() >= 60_000
                    && self.ripe(e)
            })
            .map(|(o, e)| (*o, *e))
            .collect();
        if v.is_empty() {
            return None;
        }
        let (op, e) = *rng.pick(&v);
        let value = e.output.value.units();
        let (_, kind) = condition_of(&e.output.pubkey_hash)?;
        let first = rng.below(2) as u8;
        for branch in [first, 1 - first] {
            let fee = 5_000 + rng.below(15_000);
            match (kind, branch) {
                (Kind::Revocable { victim, .. }, 0) if self.height >= FORFEIT => {
                    let least = q21_core::forfeit::least_output(value);
                    let pays = if rng.one_in(2) { least } else { value - fee };
                    let mut tx = bare(&[op], vec![key_out(*victim, pays)]);
                    satisfy(&mut tx, 0, &e.output, 0);
                    return Some(tx);
                }
                // A condition that holds a penalty is not read at all below
                // the height, by any of its branches.
                (Kind::Revocable { delay, .. }, 1)
                    if self.height >= FORFEIT && self.height >= e.height + delay => {}
                (Kind::Hashed { .. }, 0) | (Kind::Both, _) => {}
                (Kind::Hashed { after }, 1) if self.height >= *after => {}
                _ => continue,
            }
            // Sometimes beside a plain coin.
            let mut ops = vec![op];
            let mut spent = vec![e.output];
            let mut sum = value;
            if rng.one_in(3) {
                if let Some((o, c)) = self.plain_coins(rng, 100_000).first() {
                    ops.push(*o);
                    spent.push(c.output);
                    sum += c.output.value.units();
                }
            }
            let mut tx = bare(&ops, self.outputs(rng, sum - fee));
            sign_keys(&mut tx, &spent);
            satisfy(&mut tx, 0, &e.output, branch);
            return Some(tx);
        }
        None
    }

    fn name(&self, rng: &mut Rng) -> Option<Transaction> {
        if self.height < NAMES {
            return None;
        }
        let (a, b) = *rng.pick(&LOOK_ALIKES);
        if self.book.names.contains_key(a) || self.book.names.contains_key(b) {
            return None;
        }
        let owner = rng.below(KEYS as u64) as usize;
        let held = self
            .book
            .names
            .values()
            .filter(|o| **o == keys()[owner].pubkey_hash())
            .count();
        if held >= MAX_NAMES_PER_OWNER {
            return None;
        }
        let which = if rng.one_in(2) { a } else { b };
        self.register(rng, which, owner, owner)
    }

    fn register(
        &self,
        rng: &mut Rng,
        name: &str,
        owner: usize,
        payer: usize,
    ) -> Option<Transaction> {
        let mut coins: Vec<_> = self
            .plain_coins(rng, 100_000)
            .into_iter()
            .filter(|(_, e)| owner_of(&e.output.pubkey_hash) == Some(payer))
            .collect();
        coins.sort_by_key(|(_, e)| std::cmp::Reverse(e.output.value.units()));
        let (mut ops, mut spent, mut sum) = (Vec::new(), Vec::new(), 0);
        for (o, e) in coins {
            ops.push(o);
            spent.push(e.output);
            sum += e.output.value.units();
            if sum >= NAME_PRICE + 200_000 {
                let mut outs = name_outputs(name, owner).to_vec();
                let change = key_out(payer, sum - NAME_PRICE - 60_000);
                let at = if rng.one_in(2) { 0 } else { outs.len() };
                outs.insert(at, change);
                let mut tx = bare(&ops, outs);
                sign_keys(&mut tx, &spent);
                return Some(tx);
            }
            if ops.len() == 12 {
                break;
            }
        }
        None
    }

    fn any_valid(&self, rng: &mut Rng) -> Option<Transaction> {
        match rng.below(10) {
            0..=3 => self.pay(rng).map(|p| p.0),
            4..=7 => self.spend_condition(rng),
            _ => self.name(rng),
        }
    }

    fn fill(&mut self, rng: &mut Rng, n: u64) {
        for _ in 0..n {
            if let Some(tx) = self.any_valid(rng) {
                self.push(tx);
            }
        }
    }

    /// A transaction with one fault, which no block at this height may carry
    /// after the draft's own. And its name.
    fn wrong_transaction(&self, rng: &mut Rng) -> Option<(Transaction, &'static str)> {
        let h = self.height;
        let (good, spent) = self.pay(rng)?;
        let sum: u64 = spent.iter().map(|o| o.value.units()).sum();
        let resign = |mut tx: Transaction, spent: &[TxOut]| {
            sign_keys(&mut tx, spent);
            tx
        };
        let coin = |f: &dyn Fn(&UtxoEntry) -> bool| {
            self.book
                .coins
                .iter()
                .find(|(_, e)| f(e))
                .map(|(o, e)| (*o, *e))
        };
        Some(match rng.below(24) {
            0 => {
                // One unit more out than in.
                let mut tx = bare(&[good.inputs[0].prev_out], vec![]);
                let v = spent[0].value.units();
                tx.outputs = vec![key_out(0, v - 50_000), key_out(1, 50_001)];
                (resign(tx, &spent[..1]), "one unit too many")
            }
            1 => {
                // The coin of CVE-2018-17144: twice in one transaction.
                let op = good.inputs[0].prev_out;
                let v = spent[0].value.units();
                let tx = bare(&[op, op], vec![key_out(0, 2 * v - 50_000)]);
                (resign(tx, &[spent[0], spent[0]]), "one coin, two inputs")
            }
            2 => {
                let (o, e) = coin(&|e| e.is_coinbase && h + 1 == e.height + COINBASE_MATURITY)?;
                let tx = bare(&[o], vec![key_out(0, e.output.value.units() - 50_000)]);
                (resign(tx, &[e.output]), "a reward one block too young")
            }
            3 => {
                let mut tx = good;
                let n = tx.inputs.len() - 1;
                tx.inputs[n].witness.signature[200] ^= 1;
                (tx, "a wrong signature")
            }
            4 => {
                // 2010: outputs whose sum passes 2^64.
                let mut tx = good;
                tx.outputs = vec![key_out(0, u64::MAX / 2 + 1), key_out(1, u64::MAX / 2 + 51)];
                (resign(tx, &spent), "a sum past 2^64")
            }
            5 => {
                let mut tx = good;
                tx.outputs = vec![key_out(0, MAX_SUPPLY), key_out(1, MAX_SUPPLY)];
                (resign(tx, &spent), "more than the supply")
            }
            6 => {
                let mut tx = good;
                tx.outputs = vec![key_out(0, sum - 60_000), key_out(1, MIN_OUTPUT_VALUE - 1)];
                (resign(tx, &spent), "dust")
            }
            7 => {
                if h >= POLICIES {
                    return None;
                }
                let mut tx = good;
                tx.outputs = vec![conditions()[0].0.output(Amount::from_units(sum - 60_000))];
                (resign(tx, &spent), "a condition too soon")
            }
            8 => {
                if h >= NAMES {
                    return None;
                }
                (self.register(rng, "toosoon", 0, 0)?, "a name too soon")
            }
            9 | 10 => {
                let (o, e) = coin(&|e| {
                    e.output.scheme == SchemeId::Policy
                        && e.output.value.units() > 60_000
                        && matches!(
                            condition_of(&e.output.pubkey_hash),
                            Some((_, Kind::Revocable { .. }))
                        )
                })?;
                let (_, Kind::Revocable { victim, delay, .. }) =
                    condition_of(&e.output.pubkey_hash)?
                else {
                    return None;
                };
                let v = e.output.value.units();
                let least = q21_core::forfeit::least_output(v);
                let pays = |k: usize, v: u64| {
                    let mut tx = bare(&[o], vec![key_out(k, v)]);
                    satisfy(&mut tx, 0, &e.output, 0);
                    tx
                };
                if h < FORFEIT {
                    if rng.one_in(2) {
                        return Some((pays(*victim, v - 1_000), "a penalty too soon"));
                    }
                    let mut tx = bare(&[o], vec![key_out(0, v - 10_000)]);
                    satisfy(&mut tx, 0, &e.output, 1);
                    return Some((tx, "a condition not read yet, by its other branch"));
                }
                match rng.below(8) {
                    0 => (pays(*victim, least - 1), "a penalty one unit short"),
                    1 => (pays(*victim ^ 1, v - 1_000), "a penalty to another"),
                    2 => (pays(*victim, v + 1), "a penalty of more than the output"),
                    3 => {
                        let mut tx = pays(*victim, v - 1_000);
                        tx.lock_time = 1;
                        (tx, "a penalty with a lock time")
                    }
                    4 => {
                        let mut tx =
                            bare(&[o], vec![key_out(*victim, v - 20_000), key_out(0, 10_000)]);
                        satisfy(&mut tx, 0, &e.output, 0);
                        (tx, "a penalty with a second output")
                    }
                    5 => {
                        let mut tx = bare(
                            &[o, good.inputs[0].prev_out],
                            vec![key_out(*victim, v + spent[0].value.units() - 20_000)],
                        );
                        sign_keys(&mut tx, &[e.output, spent[0]]);
                        satisfy(&mut tx, 0, &e.output, 0);
                        (tx, "a penalty with a second input")
                    }
                    _ => {
                        if h >= e.height + delay {
                            return None;
                        }
                        let mut tx = bare(&[o], vec![key_out(0, v - 10_000)]);
                        satisfy(&mut tx, 0, &e.output, 1);
                        (tx, "the delayed branch too soon")
                    }
                }
            }
            11 => {
                let (o, e) = coin(&|e| {
                    matches!(condition_of(&e.output.pubkey_hash), Some((_, Kind::Hashed { after })) if h < *after)
                        && e.output.value.units() > 60_000
                })?;
                let mut tx = bare(&[o], vec![key_out(0, e.output.value.units() - 10_000)]);
                satisfy(&mut tx, 0, &e.output, 1);
                (tx, "before the height of an `After`")
            }
            12 | 13 => {
                // Taken, or a look-alike of it.
                if h < NAMES {
                    return None;
                }
                let taken = self.book.names.keys().next()?.clone();
                let (a, b) = *LOOK_ALIKES
                    .iter()
                    .find(|(a, b)| *a == taken || *b == taken)?;
                let who = rng.below(KEYS as u64) as usize;
                let which = if rng.one_in(2) { a } else { b };
                (self.register(rng, which, who, who)?, "a taken name")
            }
            14 => {
                if h < NAMES {
                    return None;
                }
                (
                    self.register(rng, "notmine", 0, 1)?,
                    "a name its owner does not sign",
                )
            }
            15 | 16 => {
                // The name's half unit, and its owner's record.
                let tag = rng.one_in(2);
                let (o, e) = coin(&|e| {
                    e.output.scheme
                        == if tag {
                            SchemeId::NameTag
                        } else {
                            SchemeId::NameKey
                        }
                })?;
                let mut tx = bare(
                    &[good.inputs[0].prev_out, o],
                    vec![key_out(
                        0,
                        spent[0].value.units() + e.output.value.units() - 50_000,
                    )],
                );
                sign_keys(&mut tx, &spent[..1]);
                tx.inputs[1].witness = tx.inputs[0].witness.clone();
                (tx, "a name output spent")
            }
            17 => {
                if h < NAMES {
                    return None;
                }
                let mut tx = good;
                let [t, k] = name_outputs("halfname", 0);
                if sum < 2 * MIN_OUTPUT_VALUE {
                    return None;
                }
                tx.outputs = match rng.below(3) {
                    0 => vec![key_out(0, sum - 60_000), k],
                    1 => vec![k, key_out(0, sum - 60_000)],
                    _ => vec![
                        TxOut {
                            value: Amount::from_units(MIN_OUTPUT_VALUE),
                            ..t
                        },
                        k,
                        key_out(0, sum - 80_000),
                    ],
                };
                (resign(tx, &spent), "half a name")
            }
            18 => {
                let mut tx = good;
                tx.inputs[0].prev_out.txid.0[0] ^= 1;
                (resign(tx, &spent), "a coin that does not exist")
            }
            19 => {
                let mut tx = good;
                tx.inputs[0].prev_out = OutPoint::COINBASE;
                if tx.inputs.len() == 1 {
                    return None;
                }
                (resign(tx, &spent), "a second coinbase input")
            }
            20 => {
                let mut tx = good;
                tx.inputs.clear();
                (tx, "no input")
            }
            21 => {
                let mut tx = good;
                tx.outputs.clear();
                (resign(tx, &spent), "no output")
            }
            22 => {
                // Another's coin with one's own key.
                let mut tx = good;
                let n = (owner_of(&spent[0].pubkey_hash)? + 1) % KEYS;
                let m = tx.sighash(0, NET, &spent[0]);
                tx.inputs[0].witness = Witness {
                    pubkey: keys()[n].pubkey().to_vec(),
                    signature: keys()[n].sign(&m).unwrap(),
                };
                (tx, "another's key")
            }
            _ => {
                // Signed for another network.
                let mut tx = good;
                let k = &keys()[owner_of(&spent[0].pubkey_hash)?];
                let m = tx.sighash(0, Network::Testnet, &spent[0]);
                tx.inputs[0].witness.signature = k.sign(&m).unwrap();
                (tx, "signed for another network")
            }
        })
    }
}

// --- Blocks ---------------------------------------------------------------

fn table() -> Arc<PowTable> {
    static T: OnceLock<Arc<PowTable>> = OnceLock::new();
    T.get_or_init(|| Arc::new(PowTable::build(TableParams::for_network(NET), 0)))
        .clone()
}

fn seal(b: &mut Block, roots: bool) {
    if roots {
        b.header.merkle_root = b.compute_merkle_root();
        b.header.uncles_root = b.compute_uncles_root();
    }
    b.header.nonce = 0;
    q21_core::pow::mine_with_table(&mut b.header, &table(), 50_000_000).expect("mined");
}

fn write_block(parent: &BlockHeader, d: &Draft, time: u64, miner: usize, short: u64) -> Block {
    let h = d.height;
    let owed = block_subsidy(h).units() + d.fees;
    let coinbase = Transaction {
        version: 1,
        inputs: vec![TxIn::coinbase(h.to_le_bytes().to_vec())],
        outputs: vec![key_out(
            miner,
            (owed - short.min(owed)).max(MIN_OUTPUT_VALUE),
        )],
        lock_time: 0,
    };
    let mut transactions = vec![coinbase];
    transactions.extend_from_slice(&d.txs);
    Block {
        header: BlockHeader {
            version: 1,
            prev_block: parent.block_id(),
            merkle_root: Hash256::ZERO,
            uncles_root: Hash256::ZERO,
            miner: keys()[miner].pubkey_hash(),
            time,
            bits: INITIAL_BITS,
            height: h,
            nonce: 0,
        },
        transactions,
        uncles: Vec::new(),
    }
}

/// Puts one fault in a block that had none. Its name, and whether the block
/// is refused before its state is looked at.
fn spoil(rng: &mut Rng, b: &mut Block, d: &Draft, parent_time: u64) -> Option<&'static str> {
    let h = b.header.height;
    let mut roots = true;
    let label = match rng.below(20) {
        0 => {
            let v = block_subsidy(h).units() + d.fees + 1;
            b.transactions[0].outputs[0].value = Amount::from_units(v);
            "a reward one unit too high"
        }
        1 => {
            let twice = b.transactions.last()?.clone();
            if twice.is_coinbase() {
                return None;
            }
            b.transactions.push(twice);
            "one transaction twice"
        }
        2 => {
            // CVE-2012-2459: the last ones again, under the same root.
            let n = b.transactions.len();
            b.header.merkle_root = b.compute_merkle_root();
            b.header.uncles_root = b.compute_uncles_root();
            if n % 2 == 1 {
                b.transactions.push(b.transactions[n - 1].clone());
            } else {
                let t = b.transactions[n - 2..].to_vec();
                b.transactions.extend(t);
            }
            roots = false;
            "the tail again under the same root"
        }
        3 => {
            b.transactions[0].inputs[0].witness.signature = (h - 1).to_le_bytes().to_vec();
            "the height of another block"
        }
        4 => {
            let o = b.transactions[0].outputs[0];
            b.transactions[0].outputs.push(o);
            "two rewards"
        }
        5 => {
            let cb = b.transactions[0].clone();
            b.transactions.push(cb);
            "two coinbases"
        }
        6 => {
            if h < STRICT {
                return None;
            }
            b.header.time = parent_time;
            "the time of its parent"
        }
        7 => {
            b.header.time = parent_time - 20 * TARGET_BLOCK_SECS;
            "before the median"
        }
        8 => {
            b.header.miner = keys()[KEYS - 1].pubkey_hash();
            if b.transactions[0].outputs[0].pubkey_hash == b.header.miner {
                return None;
            }
            "a reward to another than its miner"
        }
        9 => {
            let mut u = b.header;
            u.height -= 1;
            b.uncles.push(u);
            "an uncle"
        }
        10 => {
            let [t, _] = name_outputs("freename", 0);
            b.transactions[0].outputs[0] = TxOut {
                pubkey_hash: b.header.miner,
                value: Amount::from_units(MIN_OUTPUT_VALUE),
                ..t
            };
            "a name in a coinbase"
        }
        11 => {
            if h >= POLICIES {
                return None;
            }
            b.transactions[0].outputs[0].scheme = SchemeId::Policy;
            "a reward under a condition too soon"
        }
        12 => {
            // A child before its parent.
            let n = b.transactions.len();
            let made: HashMap<Hash256, usize> = b
                .transactions
                .iter()
                .enumerate()
                .map(|(i, t)| (t.txid(), i))
                .collect();
            let (c, p) = (1..n).find_map(|i| {
                b.transactions[i]
                    .inputs
                    .iter()
                    .find_map(|x| made.get(&x.prev_out.txid))
                    .map(|p| (i, *p))
            })?;
            b.transactions.swap(c, p);
            "a child before its parent"
        }
        _ => {
            let (tx, label) = d.wrong_transaction(rng)?;
            b.transactions.push(tx);
            label
        }
    };
    seal(b, roots);
    Some(label)
}

// --- The tree of all blocks made ------------------------------------------

struct Made {
    block: Block,
    parent: usize,
    /// The book after it; `None`: it or an ancestor is wrong.
    book: Option<Ledger>,
    why: &'static str,
}

struct World {
    made: Vec<Made>,
    by_id: HashMap<Hash256, usize>,
}

fn prefix() -> &'static (Vec<Block>, Ledger) {
    static P: OnceLock<(Vec<Block>, Ledger)> = OnceLock::new();
    P.get_or_init(|| {
        activate();
        let g = genesis_block(NET);
        let mut book = Ledger::default();
        let t = &g.transactions[0];
        book.book(t, 0, true);
        book.issued = t.outputs[0].value.units();
        let mut blocks = vec![g];
        for h in 1..=START {
            let parent = blocks.last().unwrap().header;
            let d = Draft::new(&book, h);
            let mut b = write_block(
                &parent,
                &d,
                parent.time + TARGET_BLOCK_SECS,
                (h / 3 % KEYS as u64) as usize,
                0,
            );
            seal(&mut b, true);
            book.block(&b);
            blocks.push(b);
        }
        (blocks, book)
    })
}

impl World {
    fn new() -> World {
        let (blocks, book) = prefix();
        let last = blocks.last().unwrap().clone();
        World {
            by_id: HashMap::from([(last.header.block_id(), 0)]),
            made: vec![Made {
                block: last,
                parent: 0,
                book: Some(book.clone()),
                why: "",
            }],
        }
    }

    fn height(&self, i: usize) -> u64 {
        self.made[i].block.header.height
    }

    fn add(&mut self, parent: usize, block: Block, good: bool, why: &'static str) -> usize {
        let book = match (&self.made[parent].book, good) {
            (Some(l), true) => {
                let mut l = l.clone();
                l.block(&block);
                Some(l)
            }
            _ => None,
        };
        let i = self.made.len();
        self.by_id.insert(block.header.block_id(), i);
        self.made.push(Made {
            block,
            parent,
            book,
            why,
        });
        i
    }

    /// A time that is right here: after the median, and after the parent
    /// from its height; at the very edge now and then.
    fn time(&self, rng: &mut Rng, parent: usize) -> u64 {
        let p = self.made[parent].block.header.time;
        let h = self.height(parent) + 1;
        match rng.below(6) {
            0 => p + 1,
            1 if h < STRICT && self.median(parent) < p => p,
            _ => p + TARGET_BLOCK_SECS,
        }
    }

    fn median(&self, mut i: usize) -> u64 {
        let mut v = Vec::new();
        let prefix = &prefix().0;
        loop {
            if i == 0 {
                v.extend(
                    prefix
                        .iter()
                        .rev()
                        .take(11 - v.len())
                        .map(|b| b.header.time),
                );
                break;
            }
            v.push(self.made[i].block.header.time);
            if v.len() == 11 {
                break;
            }
            i = self.made[i].parent;
        }
        v.sort_unstable();
        v[5]
    }

    fn up(&self, mut i: usize, n: u64) -> usize {
        for _ in 0..n {
            i = self.made[i].parent;
        }
        i
    }

    /// A block on `parent`; with `wrong`, one that must be refused.
    fn grow(&mut self, rng: &mut Rng, parent: usize, wrong: bool) -> usize {
        let header = self.made[parent].block.header;
        let Some(book) = &self.made[parent].book else {
            // On a wrong one: an empty block, right in itself.
            let d = Draft::new(&Ledger::default(), header.height + 1);
            let mut b = write_block(&header, &d, header.time + TARGET_BLOCK_SECS, 0, 0);
            seal(&mut b, true);
            return self.add(parent, b, false, "on a wrong one");
        };
        loop {
            let mut d = Draft::new(book, header.height + 1);
            let n = rng.below(5);
            d.fill(rng, n);
            let short = if rng.one_in(8) { rng.below(200_000) } else { 0 };
            let miner = rng.below(KEYS as u64) as usize;
            let mut b = write_block(&header, &d, self.time(rng, parent), miner, short);
            if !wrong {
                if d.height >= POLICIES && rng.one_in(6) {
                    b.header.miner = conditions()[6].0.lock_hash();
                    b.transactions[0].outputs[0].scheme = SchemeId::Policy;
                    b.transactions[0].outputs[0].pubkey_hash = b.header.miner;
                }
                seal(&mut b, true);
                if self.by_id.contains_key(&b.header.block_id()) {
                    continue;
                }
                return self.add(parent, b, true, "");
            }
            if let Some(why) = spoil(rng, &mut b, &d, header.time) {
                // One header, one block here: under the header of a right
                // one, a wrong body would pass for it, and it for the body.
                if self.by_id.contains_key(&b.header.block_id()) {
                    continue;
                }
                return self.add(parent, b, false, why);
            }
        }
    }
}

// --- What a node says against what the book says --------------------------

fn new_chain() -> Chain {
    let (blocks, _) = prefix();
    let mut c = Chain::new(NET, blocks[0].clone());
    c.adopt_table(table());
    for b in &blocks[1..] {
        c.connect(b, NOW).expect("the prefix");
    }
    c
}

fn same_state(w: &World, c: &Chain, who: &str, deep: bool) {
    let i = *w
        .by_id
        .get(&c.tip_id())
        .unwrap_or_else(|| panic!("{who}: a tip nobody made, at {}", c.height()));
    let m = &w.made[i];
    let Some(book) = &m.book else {
        panic!("{who}: the tip is a wrong block: {}", m.why);
    };
    assert_eq!(c.total_issued().units(), book.issued, "{who}: issued");
    assert_eq!(c.utxo.len(), book.coins.len(), "{who}: number of coins");
    for (o, e) in c.utxo.iter() {
        assert_eq!(book.coins.get(o), Some(e), "{who}: {o:?}");
    }
    assert_eq!(c.utxo.total_value().units(), book.total(), "{who}: money");
    assert_eq!(
        book.total(),
        book.issued - book.unclaimed,
        "{who}: all the coins are what was issued, less what was left"
    );
    let names: Vec<String> = book.names.keys().cloned().collect();
    assert_eq!(c.utxo.names().all(), names, "{who}: names");
    assert!(c.utxo.names().is_well_formed());
    for k in keys() {
        let h = k.pubkey_hash();
        assert_eq!(
            c.utxo.names().owned(&h),
            book.names.values().filter(|o| **o == h).count(),
            "{who}: names of an owner"
        );
        let of: Vec<u64> = book
            .coins
            .values()
            .filter(|e| e.output.pubkey_hash == h && !e.output.scheme.is_name())
            .map(|e| e.output.value.units())
            .collect();
        assert_eq!(
            c.utxo.balance_of(&h),
            (of.iter().sum(), of.len() as u64),
            "{who}: balance"
        );
    }
    if deep {
        assert_eq!(
            c.utxo.commitment(),
            c.utxo.recomputed_commitment(),
            "{who}: commitment"
        );
    }
}

#[derive(Default, Debug)]
struct Tally {
    forged: u64,
    valid: u64,
    wrong: u64,
    reorgs: u64,
    failed_reorgs: u64,
    restarts: u64,
    pruned: u64,
    templates: u64,
    pool_in: u64,
    pool_refused: BTreeMap<String, u64>,
    faults: BTreeMap<&'static str, u64>,
}

/// The node with a pool, as `net.rs` keeps one.
struct Front {
    c: Chain,
    pool: Mempool,
}

impl Front {
    fn take(&mut self, w: &World, i: usize, t: &mut Tally) {
        let m = &w.made[i];
        let before = self.c.tip_id();
        let r = self.c.submit(&m.block, NOW);
        match &r {
            Ok(Accept::Extended) => assert!(m.book.is_some(), "taken: {}", m.why),
            Ok(Accept::Reorganized { .. }) => {
                assert!(m.book.is_some(), "moved to: {}", m.why);
                t.reorgs += 1;
            }
            Ok(_) => {}
            Err(e) => {
                assert!(m.book.is_none(), "a right block refused: {e:?}");
                if m.block.header.prev_block != before
                    && self.c.has_block(&m.block.header.block_id())
                {
                    t.failed_reorgs += 1;
                }
                assert_eq!(self.c.tip_id(), before, "a refused block moved the tip");
            }
        }
        if self.c.tip_id() != before {
            let gone = self.c.take_disconnected_txids();
            self.pool.forget_confirmed(&gone);
            self.pool.on_block_connected(&m.block);
            let left = self.c.take_disconnected();
            let h = self.c.height();
            if !left.is_empty() {
                self.pool.return_abandoned(&left, &self.c.utxo, NET, h);
            }
            self.pool.revalidate(&self.c.utxo, NET, h);
        }
    }

    /// Transactions for the next block go in the pool; what it gives back
    /// must make a block every node takes.
    fn template(&mut self, w: &World, rng: &mut Rng, t: &mut Tally) -> Option<Block> {
        let at = *w.by_id.get(&self.c.tip_id())?;
        let h = self.c.height();
        let mut d = Draft::new(w.made[at].book.as_ref()?, h + 1);
        for _ in 0..rng.below(8) {
            if rng.one_in(3) {
                if let Some((tx, why)) = d.wrong_transaction(rng) {
                    let r = self.pool.accept(&tx, &self.c.utxo, NET, h);
                    assert!(r.is_err(), "the pool took: {why}");
                }
            } else if let Some(tx) = d.any_valid(rng) {
                match self.pool.accept(&tx, &self.c.utxo, NET, h) {
                    Ok(_) => {
                        t.pool_in += 1;
                        // The draft goes on from what the pool holds.
                        d.push(tx);
                    }
                    Err(MempoolError::Validation(e)) => {
                        // The pool judges what it holds beside the block the
                        // draft is for: a name pending there is taken, an age
                        // counts from a parent in a block.
                        assert!(
                            matches!(
                                e,
                                ValidationError::Name(_)
                                    | ValidationError::Policy(PolicyError::TooEarly { .. })
                            ),
                            "the pool refused what a block takes: {e:?}"
                        );
                        *t.pool_refused
                            .entry(format!("{e:?}").chars().take(12).collect())
                            .or_default() += 1;
                    }
                    Err(e) => {
                        let s = format!("{e:?}");
                        let s = s.split(['(', ' ']).next().unwrap().to_string();
                        *t.pool_refused.entry(s).or_default() += 1;
                    }
                }
            }
        }
        let txs = self.pool.select_for_block(TARGET_BLOCK_WEIGHT);
        let time = self.c.tip().time + rng.below(2) * TARGET_BLOCK_SECS;
        t.templates += 1;
        self.c.mine_block(
            keys()[rng.below(KEYS as u64) as usize].pubkey_hash(),
            SchemeId::MlDsa87,
            &txs,
            time,
            50_000_000,
        )
    }
}

/// The node on a disk, written as `net.rs` writes.
struct OnDisk {
    c: Chain,
    archive: Arc<BlockArchive>,
    dir: PathBuf,
    last_pruned: u64,
}

impl OnDisk {
    fn new(dir: PathBuf) -> OnDisk {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocks.dat");
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        let bytes = BYTES.get_or_init(|| {
            let mut v = Vec::new();
            for b in &prefix().0 {
                let e = b.encode();
                v.extend_from_slice(&(e.len() as u32).to_le_bytes());
                v.extend_from_slice(&e);
            }
            v
        });
        std::fs::write(&path, bytes).unwrap();
        let (archive, _, _) = BlockArchive::open(&path, NET).unwrap();
        let archive = Arc::new(archive);
        let mut c = new_chain();
        c.set_body_source(archive.clone());
        OnDisk {
            c,
            archive,
            dir,
            last_pruned: 0,
        }
    }

    fn take(&mut self, b: &Block) {
        let before = self.c.height();
        let id = b.header.block_id();
        match self.c.submit(b, NOW) {
            Ok(Accept::Extended) => self.archive.record(b),
            Ok(Accept::Reorganized { depth }) => {
                self.archive.record(b);
                for h in before - depth + 1..=self.c.height() {
                    if let Some(x) = self.c.block_at(h) {
                        self.archive.record(&x);
                    }
                }
            }
            Ok(Accept::SideBranch) if self.c.side_branch_within(&id, 6) => self.archive.record(b),
            _ => {}
        }
    }

    fn state(&self) -> StateStore {
        StateStore::new_sealed(self.dir.join("state.dat"), [9; 32])
    }

    fn headers(&self) -> HeaderStore {
        HeaderStore::new(self.dir.join("headers.dat"))
    }

    fn snapshot(&mut self, rng: &mut Rng, t: &mut Tally, prune: bool) {
        // Never closer to the tip than the deepest branch made here: a node
        // takes it as deep as it can undo, for that reason.
        if self.c.undo_window() < 14 {
            return;
        }
        let Some(s) = self.c.snapshot_at_depth(12 + rng.below(25) as usize) else {
            return;
        };
        self.state().save(&s).unwrap();
        if self.headers().exists() || prune {
            q21_core::pruning::complete_header_store(&self.c, &self.headers(), s.height).unwrap();
        }
        if prune {
            let p = q21_core::pruning::Policy {
                kept_bodies: 40,
                step: 1,
            };
            let r = q21_core::pruning::prune(
                &self.c,
                &self.archive,
                &self.headers(),
                &self.state(),
                NET,
                p,
                &mut self.last_pruned,
            )
            .unwrap();
            t.pruned += u64::from(r.is_some());
        }
    }

    /// Stops without warning and starts again on what the disk holds.
    fn restart(&mut self, rng: &mut Rng, t: &mut Tally) {
        let tip = match rng.below(3) {
            0 => None,
            1 => Some(self.c.tip_id()),
            _ => self.c.active_at(self.c.height() - 1),
        };
        if rng.one_in(2) {
            // The write of a block cut short.
            let b = self.c.block_at(self.c.height()).unwrap().encode();
            let mut v = (b.len() as u32).to_le_bytes().to_vec();
            v.extend_from_slice(&b);
            v.truncate(1 + rng.below(v.len() as u64 - 1) as usize);
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(self.dir.join("blocks.dat"))
                .unwrap()
                .write_all(&v)
                .unwrap();
        }
        if rng.one_in(4) {
            std::fs::write(self.dir.join("state.tmp"), [7; 99]).unwrap();
        }
        let (archive, headers, _) =
            BlockArchive::open(self.dir.join("blocks.dat"), NET).expect("the block file");
        let archive = Arc::new(archive);
        let mut c = q21_core::pruning::resume_chain_preferring(
            NET,
            &archive,
            headers,
            &self.headers(),
            &self.state(),
            tip,
        )
        .expect("a start");
        c.set_body_source(archive.clone());
        c.adopt_table(table());
        self.c = c;
        self.archive = archive;
        t.restarts += 1;
    }
}

fn root() -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    base.join(format!("q21-torture-{}", std::process::id()))
}

/// False bodies under the header of block `i`, and the block itself on a clock
/// that is late: nothing of it says anything against the block.
fn forged(rng: &mut Rng, w: &World, i: usize) -> Vec<(Block, u64)> {
    let good = &w.made[i].block;
    let mut out = Vec::new();
    let n = good.transactions.len();
    for _ in 0..3 {
        let mut f = good.clone();
        match rng.below(10) {
            0 => f.transactions.push(good.transactions[n - 1].clone()),
            1 => f.transactions.extend(good.transactions.clone()),
            2 => f.transactions.swap(0, n - 1),
            3 => drop(f.transactions.pop()),
            4 => {
                let k = rng.below(n as u64) as usize;
                // A wrong block may hold a transaction without input.
                let Some(i) = f.transactions[k].inputs.first_mut() else {
                    continue;
                };
                let s = &mut i.witness.signature;
                if s.is_empty() {
                    s.push(0);
                }
                let at = rng.below(s.len() as u64) as usize;
                s[at] ^= 1 << rng.below(8);
            }
            5 => f.uncles.push(good.header),
            6 => {
                let v = f.transactions[0].outputs[0].value.units();
                f.transactions[0].outputs[0].value = Amount::from_units(v + 1);
            }
            7 => {
                // A transaction of another block.
                let other = rng.below(w.made.len() as u64) as usize;
                let x = w.made[other].block.transactions.last().unwrap().clone();
                f.transactions.push(x);
            }
            8 => f.transactions.reverse(),
            _ => {
                let late = good.header.time.saturating_sub(MAX_FUTURE_TIME + 1);
                out.push((f, late));
                continue;
            }
        }
        // Under the header of a block whose body is wrong, one of these may be
        // the right one.
        if f.check_shape().is_err() {
            out.push((f, NOW));
        }
    }
    out
}

fn episode(seed: u64, t: &mut Tally) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut w = World::new();
    let mut a = Front {
        c: new_chain(),
        pool: Mempool::new(),
    };
    let mut b = new_chain();
    let mut disk = OnDisk::new(root().join(seed.to_string()));
    let prunes = rng.one_in(2);
    let mut late: Vec<usize> = Vec::new();
    let steps = 45 + rng.below(40);
    for step in 0..steps {
        let tip = w.by_id[&a.c.tip_id()];
        let above = w.height(tip) - START;
        let mut new: Vec<usize> = Vec::new();
        match rng.below(20) {
            0..=6 => new.push(w.grow(&mut rng, tip, false)),
            7..=11 => {
                if let Some(x) = a.template(&w, &mut rng, t) {
                    new.push(w.add(tip, x, true, ""));
                }
            }
            12..=14 => new.push(w.grow(&mut rng, tip, true)),
            _ => {
                // A branch from a few blocks below, one longer than ours, or
                // not; whole, or with one wrong block somewhere in it.
                let depth = rng.below(6).min(above);
                let mut at = w.up(tip, depth);
                let n = 1 + depth + rng.below(2);
                let bad = rng.one_in(2).then(|| rng.below(n));
                for i in 0..n {
                    at = w.grow(&mut rng, at, bad == Some(i));
                    new.push(at);
                }
            }
        }
        for &i in &new {
            for (f, now) in forged(&mut rng, &w, i) {
                // Under the header of the block to come: refused, and the
                // block itself is taken all the same, by every node.
                for c in [&mut a.c, &mut b, &mut disk.c] {
                    let (tip, held) = (c.tip_id(), c.has_block(&f.header.block_id()));
                    let known = c.is_refused(&f.header.block_id());
                    let r = c.submit(&f, now);
                    assert!(held || r.is_err(), "a false body taken: {r:?}");
                    assert_eq!(c.is_refused(&f.header.block_id()), known, "{r:?}");
                    assert_eq!(c.tip_id(), tip);
                }
                t.forged += 1;
            }
            if w.made[i].why.is_empty() && w.made[i].book.is_some() {
                t.valid += 1;
            } else {
                t.wrong += 1;
                *t.faults.entry(w.made[i].why).or_default() += 1;
            }
            a.take(&w, i, t);
            disk.take(&w.made[i].block);
            late.push(i);
        }
        same_state(&w, &a.c, "in order", step % 8 == 0);
        same_state(&w, &disk.c, "on disk", step % 8 == 0);
        if rng.one_in(4) {
            disk.snapshot(&mut rng, t, prunes);
        }
        if rng.one_in(4) {
            disk.restart(&mut rng, t);
            same_state(&w, &disk.c, "restarted", true);
            // The network shows it again all there is.
            for m in &w.made[1..] {
                disk.take(&m.block);
            }
            same_state(&w, &disk.c, "caught up", true);
            assert_eq!(disk.c.height(), a.c.height(), "restarted, it stays behind");
        }
        if rng.one_in(6) {
            // Out of order, in a burst, until nothing more goes in.
            for i in (1..late.len()).rev() {
                late.swap(i, rng.below(i as u64 + 1) as usize);
            }
            let mut seen: HashSet<usize> = HashSet::new();
            loop {
                let before = seen.len();
                for &i in &late {
                    let x = &w.made[i].block;
                    if !seen.contains(&i) && b.has_block(&x.header.prev_block) {
                        seen.insert(i);
                        let _ = b.submit(x, NOW);
                    }
                }
                if seen.len() == before {
                    break;
                }
            }
            late.clear();
            same_state(&w, &b, "out of order", true);
            assert_eq!(b.height(), a.c.height(), "out of order");
        }
    }
    // From nothing, along the chain the first node holds.
    let mut fresh = new_chain();
    for h in START + 1..=a.c.height() {
        let x = a.c.block_at(h).expect("a body");
        fresh.connect(&x, NOW).expect("the chain again");
    }
    same_state(&w, &fresh, "from nothing", true);
    assert_eq!(fresh.state_commitment(), a.c.state_commitment());
    let (s, r) = (fresh.snapshot_at_depth(3), a.c.snapshot_at_depth(3));
    if a.c.undo_window() > 3 {
        let (s, r) = (s.unwrap(), r.unwrap());
        let bytes = s.to_portable_bytes();
        assert_eq!(bytes, r.to_portable_bytes(), "snapshots");
        // A node that starts from it, and takes what follows.
        let s = q21_core::state::Snapshot::from_portable_bytes(&bytes, NET).expect("read back");
        let (from, at, says) = (s.height, s.tip, s.commitment());
        let mut c = Chain::adopt_snapshot(NET, s, &a.c.headers()[..=from as usize], at, says)
            .expect("adopted")
            .chain;
        for h in from + 1..=a.c.height() {
            c.connect(&a.c.block_at(h).unwrap(), NOW).expect("after it");
        }
        same_state(&w, &c, "adopted", true);
    }
    let _ = std::fs::remove_dir_all(&disk.dir);
}

#[test]
fn the_state_is_what_the_book_says_whatever_happens() {
    let n: u64 = std::env::var("Q21_TORTURE_EPISODES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let first: u64 = std::env::var("Q21_TORTURE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let mut t = Tally::default();
    for seed in first..first + n {
        println!("seed {seed}");
        episode(seed, &mut t);
    }
    println!("{t:#?}");
    let _ = std::fs::remove_dir_all(root());
}

/// One bit changed anywhere in a block: it no longer reads, or it reads as
/// those very bytes and is not the block its header names.
#[test]
fn a_block_has_one_form() {
    let mut rng = Rng(9);
    let mut w = World::new();
    let mut at = 0;
    let mut read = 0;
    for _ in 0..24 {
        at = w.grow(&mut rng, at, false);
        let b = &w.made[at].block;
        let bytes = b.encode();
        let id = b.header.block_id();
        for k in 0..1_500u64 {
            // The short fields first, then anywhere.
            let bit = if k < 800 {
                1_280 + k
            } else {
                rng.below(bytes.len() as u64 * 8)
            };
            if bit as usize / 8 >= bytes.len() {
                continue;
            }
            let mut x = bytes.clone();
            x[bit as usize / 8] ^= 1 << (bit % 8);
            let Ok(y) = Block::decode(&x) else { continue };
            read += 1;
            assert_eq!(y.encode(), x, "two forms of one block");
            assert!(
                y.header.block_id() != id || y.check_shape().is_err(),
                "another body under the same id, bit {bit}"
            );
        }
        for cut in [1, 2, 9] {
            assert!(Block::decode(&bytes[..bytes.len() - cut]).is_err());
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(Block::decode(&longer).is_err());
    }
    assert!(read > 5_000, "{read}");
}

// --- Killed at a chosen system call ---------------------------------------
//
// Three parts run by a tool outside (strace kills the second one at its
// n-th write, sync, rename or cut): the blocks are made once, a process
// takes them on a disk, and another starts on what was left.

fn lab() -> PathBuf {
    PathBuf::from(std::env::var("Q21_KILL_DIR").expect("Q21_KILL_DIR"))
}

#[test]
#[ignore = "a part of a lab run: see above"]
fn kill_make() {
    let mut rng = Rng(77);
    let mut w = World::new();
    let mut a = new_chain();
    let mut out = Vec::new();
    while a.height() < START + 34 {
        let tip = w.by_id[&a.tip_id()];
        let above = w.height(tip) - START;
        let mut made = Vec::new();
        if rng.one_in(4) {
            let depth = rng.below(6).min(above);
            let mut at = w.up(tip, depth);
            let bad = rng.one_in(3).then(|| rng.below(depth + 1));
            for i in 0..depth + 1 {
                at = w.grow(&mut rng, at, bad == Some(i));
                made.push(at);
            }
        } else {
            let wrong = rng.one_in(6);
            made.push(w.grow(&mut rng, tip, wrong));
        }
        for i in made {
            let b = &w.made[i].block;
            let _ = a.submit(b, NOW);
            let e = b.encode();
            out.extend_from_slice(&(e.len() as u32).to_le_bytes());
            out.extend_from_slice(&e);
        }
    }
    std::fs::create_dir_all(lab()).unwrap();
    std::fs::write(lab().join("stream"), out).unwrap();
    let d = OnDisk::new(lab().join("seed"));
    drop(d);
}

fn stream() -> Vec<Block> {
    let raw = std::fs::read(lab().join("stream")).unwrap();
    let (mut v, mut p) = (Vec::new(), 0);
    while p < raw.len() {
        let n = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap()) as usize;
        v.push(Block::decode(&raw[p + 4..p + 4 + n]).unwrap());
        p += 4 + n;
    }
    v
}

fn open_disk(dir: PathBuf) -> OnDisk {
    let (archive, headers, _) = BlockArchive::open(dir.join("blocks.dat"), NET).expect("blocks");
    let archive = Arc::new(archive);
    let tip = std::fs::read(dir.join("tip"))
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .map(Hash256);
    let mut c = q21_core::pruning::resume_chain_preferring(
        NET,
        &archive,
        headers,
        &HeaderStore::new(dir.join("headers.dat")),
        &StateStore::new_sealed(dir.join("state.dat"), [9; 32]),
        tip,
    )
    .expect("a start");
    c.set_body_source(archive.clone());
    OnDisk {
        c,
        archive,
        dir,
        last_pruned: 0,
    }
}

#[test]
#[ignore = "a part of a lab run: see above"]
fn kill_take() {
    activate();
    let mut d = open_disk(lab().join("node"));
    let (mut rng, mut t) = (Rng(5), Tally::default());
    for (i, b) in stream().iter().enumerate() {
        d.take(b);
        std::fs::write(d.dir.join("tip"), d.c.tip_id().as_bytes()).unwrap();
        if i % 6 == 5 {
            d.snapshot(&mut rng, &mut t, i % 12 == 11);
        }
    }
}

#[test]
#[ignore = "a part of a lab run: see above"]
fn kill_check() {
    activate();
    let all = stream();
    let mut best = new_chain();
    for b in &all {
        let _ = best.submit(b, NOW);
    }
    let book = |c: &Chain, who: &str| {
        // From the genesis, along its own chain.
        let mut fresh = new_chain();
        let by_id: HashMap<Hash256, &Block> =
            all.iter().map(|b| (b.header.block_id(), b)).collect();
        for h in START + 1..=c.height() {
            fresh
                .connect(by_id[&c.active_at(h).unwrap()], NOW)
                .expect("a right chain");
        }
        assert!(c.height() >= START || c.utxo.len() == c.height() as usize + 1);
        if c.height() >= START {
            assert_eq!(c.tip_id(), fresh.tip_id(), "{who}");
            assert!(c.utxo == fresh.utxo, "{who}: coins");
            assert_eq!(c.state_commitment(), fresh.state_commitment(), "{who}");
            assert_eq!(c.utxo.commitment(), c.utxo.recomputed_commitment(), "{who}");
            assert_eq!(c.utxo.names().all(), fresh.utxo.names().all(), "{who}");
        }
    };
    let mut d = open_disk(lab().join("node"));
    let first = d.c.height();
    book(&d.c, "after the kill");
    for b in prefix().0.iter().chain(&all) {
        d.take(b);
    }
    book(&d.c, "caught up");
    assert_eq!(d.c.height(), best.height(), "caught up, was at {first}");
    let d = open_disk(d.dir.clone());
    book(&d.c, "a second start");
    assert_eq!(d.c.height(), best.height(), "a second start");
    println!("first {first} best {}", best.height());
}

/// Every block of `Q21_TORTURE_EPISODES` episodes, right and wrong, in the
/// order a node gets them, for another program to judge: each one behind its
/// length, a length of zero between two episodes.
#[test]
#[ignore = "writes the file Q21_STREAM"]
fn a_stream_of_blocks_for_another_judge() {
    let n: u64 = std::env::var("Q21_TORTURE_EPISODES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6);
    let mut out = Vec::new();
    for seed in 1..=n {
        let mut rng = Rng((seed + 90_000).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut w = World::new();
        let mut c = new_chain();
        for b in &prefix().0[1..] {
            let e = b.encode();
            out.extend_from_slice(&(e.len() as u32).to_le_bytes());
            out.extend_from_slice(&e);
        }
        for _ in 0..50 {
            let tip = w.by_id[&c.tip_id()];
            let above = w.height(tip) - START;
            let mut at = w.up(tip, rng.below(3).min(above));
            let n = w.height(tip) - w.height(at) + 1;
            let bad = rng.one_in(2).then(|| rng.below(n));
            for i in 0..n {
                at = w.grow(&mut rng, at, bad == Some(i));
                let _ = c.submit(&w.made[at].block, NOW);
                let e = w.made[at].block.encode();
                out.extend_from_slice(&(e.len() as u32).to_le_bytes());
                out.extend_from_slice(&e);
            }
        }
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    std::fs::write(std::env::var("Q21_STREAM").expect("Q21_STREAM"), out).unwrap();
}
