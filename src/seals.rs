//! Seals: what every node keeps to answer a cheat in a sealed channel.
//!
//! In a sealed channel ([`crate::seal`]) the secrets of a side are one chain,
//! each the hash of the next, and whoever holds the secret of a state given
//! up can take that state back for the person cheated. A **seal** is the
//! latest secret a side has given up, told to everybody: with it the wallet
//! of the person cheated need not be running, any node can answer for it.
//!
//! This module holds the seal itself, what a node checks before it believes
//! one, and what it keeps of it. It opens no connection and sends nothing.
//! The seals kept are in [`table`], their file in [`log`], and those that came
//! a block too early in [`waiting`]. What passes between nodes is in
//! [`relay`], [`page`] and [`round`], and [`desk`] puts it all together.
//!
//! # A seal
//!
//! | Field | Bytes |
//! |---|---|
//! | the funding output: `txid`, index | 32 + 4 |
//! | the side whose states are given up: 0 the funder, 1 the acceptor | 1 |
//! | `k`, from 1 to [`LAST`](crate::seal::LAST) | 4 |
//! | `x[k]`, the secret of state `k` | 32 |
//! | the length of the funding condition, 211, and that condition | 2 + 211 |
//!
//! Integers are little-endian. The last line is there only for a node that
//! knows nothing of the channel yet: 73 bytes, or 286, and no other length.
//!
//! # Why it can be believed
//!
//! Nothing in a seal is taken on trust. The condition is the one whose hash
//! locks an unspent output of this node's own chain; it names the start of
//! each side's chain of secrets; and `x[k]` hashes down to that start in `k`
//! steps, or to the secret already kept. So there is one true `x[k]` for a
//! channel, a side and a `k`, and two honest nodes never disagree but on how
//! far each has got. A seal that does not hash down was made up.
//!
//! What a check costs is counted, and known before it is spent: [`check`]
//! is told what its sender may still cost.

use crate::amount::Amount;
use crate::channel::MIN_CAPACITY;
use crate::hash::{tagged_hash, tags, Hash256};
use crate::policy::Policy;
use crate::seal::{step, LAST};
use crate::ser::{ReadError, Reader, Writer};
use crate::sig::SchemeId;
use crate::tx::OutPoint;
use crate::utxo::{UtxoEntry, UtxoSet};

pub mod desk;
pub mod log;
pub mod own;
pub mod page;
pub mod penalty;
pub mod relay;
pub mod round;
pub mod table;
pub mod tower;
pub mod waiting;

/// The size of the funding condition of a sealed channel. All have the same.
pub const CONDITION_LEN: usize = 211;
/// The size of a seal without the condition.
pub const SHORT_LEN: usize = 73;
/// The size of a seal with the condition.
pub const WHOLE_LEN: usize = SHORT_LEN + 2 + CONDITION_LEN;

/// How many blocks must stand over the one that holds a funding output
/// before a first seal is taken: a channel whose funding is in the last
/// block may be gone at the next.
pub const BLOCKS_OVER: u64 = 1;

/// One of the two sides of a channel, by its place in every pair the channel
/// carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Side {
    Funder = 0,
    Acceptor = 1,
}

impl Side {
    pub const BOTH: [Side; 2] = [Side::Funder, Side::Acceptor];

    pub fn from_u8(v: u8) -> Option<Side> {
        match v {
            0 => Some(Side::Funder),
            1 => Some(Side::Acceptor),
            _ => None,
        }
    }

    const fn at(self) -> usize {
        self as usize
    }
}

/// Bytes that are no seal. No program that follows the format sends any.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Malformed {
    /// Neither of the two sizes, or a length that is not the condition's.
    Size(usize),
    Side(u8),
    /// `k` is 0, whose secret is public, or past the end of the chain.
    Number(u32),
}

/// A state given up, as one node tells it to another. Its number is always
/// from 1 to [`LAST`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Seal {
    funding: OutPoint,
    side: Side,
    k: u32,
    x: [u8; 32],
    condition: Option<Box<[u8; CONDITION_LEN]>>,
}

impl Seal {
    /// The seal of state `k` of `side`, `x` being its secret; `condition`,
    /// that of the funding output, for whoever has no entry yet.
    pub fn new(
        funding: OutPoint,
        side: Side,
        k: u32,
        x: [u8; 32],
        condition: Option<[u8; CONDITION_LEN]>,
    ) -> Result<Seal, Malformed> {
        if k == 0 || u64::from(k) > LAST {
            return Err(Malformed::Number(k));
        }
        Ok(Seal {
            funding,
            side,
            k,
            x,
            condition: condition.map(Box::new),
        })
    }

    pub fn funding(&self) -> OutPoint {
        self.funding
    }

    pub fn side(&self) -> Side {
        self.side
    }

    pub fn k(&self) -> u32 {
        self.k
    }

    pub fn x(&self) -> &[u8; 32] {
        &self.x
    }

    pub fn condition(&self) -> Option<&[u8; CONDITION_LEN]> {
        self.condition.as_deref()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(WHOLE_LEN);
        w.bytes(self.funding.txid.as_bytes())
            .u32(self.funding.index)
            .u8(self.side as u8)
            .u32(self.k)
            .bytes(&self.x);
        if let Some(c) = &self.condition {
            w.bytes(&(CONDITION_LEN as u16).to_le_bytes()).bytes(&c[..]);
        }
        w.finish()
    }

    /// Reads a seal, the whole of `data` and nothing else: row 1 of the
    /// checks. An error is the sender's fault.
    pub fn decode(data: &[u8]) -> Result<Seal, Malformed> {
        let size = Malformed::Size(data.len());
        let condition = match data.len() {
            SHORT_LEN => None,
            WHOLE_LEN if data[SHORT_LEN..][..2] == (CONDITION_LEN as u16).to_le_bytes() => {
                Some(data[SHORT_LEN + 2..].try_into().map_err(|_| size)?)
            }
            _ => return Err(size),
        };
        let mut r = Reader::new(&data[..SHORT_LEN]);
        let mut fields = || -> Result<_, ReadError> {
            Ok((
                OutPoint {
                    txid: Hash256(r.array32()?),
                    index: r.u32()?,
                },
                r.u8()?,
                r.u32()?,
                r.array32()?,
            ))
        };
        let (funding, side, k, x) = fields().map_err(|_| size)?;
        let side = Side::from_u8(side).ok_or(Malformed::Side(side))?;
        Seal::new(funding, side, k, x, condition)
    }
}

/// What a node keeps of one sealed channel: enough to check the next seal,
/// to tell this one to another node, and to rebuild the condition of any
/// state given up.
///
/// The value is no part of what a penalty needs. It is what decides which
/// entry goes when there is no more room, and once the output is spent the
/// chain no longer tells it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    keys: [Hash256; 2],
    starts: [Hash256; 2],
    delay: u16,
    value: u64,
    latest: Latest,
}

/// For each side, the number and the secret of the latest state given up.
type Latest = [Option<(u32, [u8; 32])>; 2];

/// The size of an entry in the file: 238 bytes with the output it is of, and
/// the value.
const ENTRY_LEN: usize = 2 * 32 + 2 * 32 + 2 + 8 + 2 * (4 + 32);

impl Entry {
    /// Reads the condition of a sealed channel, of an output of `value`
    /// units: exactly
    /// `Any[All[Key, Key], All[Key, Key, Preimage, Preimage, Older]]`, with
    /// the same two keys in both branches and of the one scheme that a
    /// channel uses. Anything else is `None`.
    fn read_condition(condition: &[u8; CONDITION_LEN], value: Amount) -> Option<Entry> {
        let Ok(Policy::Any(branches)) = Policy::decode(condition) else {
            return None;
        };
        let [_, Policy::All(carried)] = &branches[..] else {
            return None;
        };
        let &[Policy::Key { pubkey_hash: f, .. }, Policy::Key { pubkey_hash: a, .. }, Policy::Preimage(x_f), Policy::Preimage(x_a), Policy::Older(delay)] =
            &carried[..]
        else {
            return None;
        };
        let entry = Entry {
            keys: [f, a],
            starts: [x_f, x_a],
            delay,
            value: value.units(),
            latest: [None; 2],
        };
        // The first branch and the schemes: there is one condition for these
        // keys, starts and delay, and it is this one or it is not.
        (entry.condition() == *condition).then_some(entry)
    }

    /// The funding condition, in the bytes whose hash locks the output.
    pub fn condition(&self) -> [u8; CONDITION_LEN] {
        let keys = || {
            self.keys.map(|pubkey_hash| Policy::Key {
                scheme: crate::forfeit::SCHEME,
                pubkey_hash,
            })
        };
        let mut carried = Vec::from(keys());
        carried.extend(self.starts.map(Policy::Preimage));
        carried.push(Policy::Older(self.delay));
        let policy = Policy::Any(vec![Policy::All(keys().into()), Policy::All(carried)]);
        policy
            .encode()
            .try_into()
            .expect("two keys, two starts and a delay have one size")
    }

    /// The key hashes of the two sides.
    pub fn keys(&self) -> &[Hash256; 2] {
        &self.keys
    }

    /// The start of each side's chain of secrets.
    pub fn starts(&self) -> &[Hash256; 2] {
        &self.starts
    }

    /// How many blocks a side waits for its own money when it closes alone.
    pub fn delay(&self) -> u16 {
        self.delay
    }

    /// What the funding output holds, in units.
    pub fn value(&self) -> u64 {
        self.value
    }

    /// The number of the latest state `side` gave up; 0, none is known.
    pub fn number(&self, side: Side) -> u32 {
        self.latest[side.at()].map_or(0, |(k, _)| k)
    }

    /// That state and its secret.
    pub fn latest(&self, side: Side) -> Option<(u32, [u8; 32])> {
        self.latest[side.at()]
    }

    /// The seal of the latest state `side` gave up in the channel of
    /// `funding`, with the condition or without.
    pub fn seal(&self, funding: OutPoint, side: Side, whole: bool) -> Option<Seal> {
        let (k, x) = self.latest(side)?;
        Seal::new(funding, side, k, x, whole.then(|| self.condition())).ok()
    }

    fn write(&self, w: &mut Writer) {
        for h in self.keys.iter().chain(&self.starts) {
            w.bytes(h.as_bytes());
        }
        w.bytes(&self.delay.to_le_bytes()).u64(self.value);
        self.write_latest(w);
    }

    /// Reads back what [`Entry::write`] wrote. The secrets are not hashed
    /// again: whoever calls has a checksum over them.
    fn read(r: &mut Reader<'_>) -> Result<Entry, ReadError> {
        let mut hashes = || Ok([Hash256(r.array32()?), Hash256(r.array32()?)]);
        let (keys, starts) = (hashes()?, hashes()?);
        let delay = u16::from_le_bytes([r.u8()?, r.u8()?]);
        let value = r.u64()?;
        let latest = Self::read_latest(r)?;
        if delay == 0 {
            return Err(ReadError::InvalidValue);
        }
        Ok(Entry {
            keys,
            starts,
            delay,
            value,
            latest,
        })
    }
}

/// What a check reads of the chain of this node.
pub trait Outputs {
    /// The output at `o`, when it exists and nothing in the chain spends it.
    fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry>;
    /// The height of the last block.
    fn tip(&self) -> u64;
    /// Which of these outputs are there, and the height at which it is so:
    /// one look at the chain for all.
    fn there(&self, of: &[OutPoint]) -> (u64, Vec<bool>) {
        let there = of.iter().map(|o| self.unspent(o).is_some()).collect();
        (self.tip(), there)
    }
}

/// The unspent outputs, and the height they are at.
impl Outputs for (&UtxoSet, u64) {
    fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry> {
        self.0.get(o).copied()
    }

    fn tip(&self) -> u64 {
        self.1
    }
}

/// The output at `funding`, unspent and deep enough for a first seal.
fn standing(chain: &impl Outputs, funding: &OutPoint) -> Result<UtxoEntry, Dropped> {
    let found = chain.unspent(funding).ok_or(Dropped::NoOutput)?;
    if chain.tip() < found.height.saturating_add(BLOCKS_OVER) {
        return Err(Dropped::TooEarly);
    }
    Ok(found)
}

/// What this node has for the output of a seal, before it is checked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Held {
    Entry(Box<Entry>),
    /// Nothing; and an output is taken only if it holds more than `above`
    /// units: 0, unless the table is full.
    Nothing {
        above: u64,
    },
}

/// What the sender of a seal may still cost this node, before its minute
/// ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Allowance {
    pub seals: u64,
    /// Hashes of the chain of secrets.
    pub steps: u64,
}

impl Allowance {
    /// No bound: for a seal of one's own.
    pub const FREE: Allowance = Allowance {
        seals: u64::MAX,
        steps: u64::MAX,
    };
}

/// What a check did cost.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Cost {
    /// Outputs looked for in the chain.
    pub lookups: u32,
    /// Conditions hashed: 211 bytes each.
    pub locks: u32,
    /// Hashes of the chain of secrets: what [`Allowance::steps`] counts.
    pub steps: u64,
}

/// What a check says of a seal.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// True, and later than what was held: the entry, with it.
    Accepted(Box<Entry>),
    /// At or below what is held. A repeat is normal: not looked at further.
    NothingNew,
    /// Not taken, and nobody is at fault.
    Dropped(Dropped),
    /// Not taken, and only a liar or a broken program sends such a one.
    Misconduct(Misconduct),
}

/// Why a seal is not taken, its sender not being at fault.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dropped {
    /// Its sender has cost all it may for now.
    OverBudget,
    /// First seal of a channel, without its condition: to be asked for.
    Unknown,
    /// No such output in this node's chain, or it is spent.
    NoOutput,
    /// The output is in the chain, but not deep enough.
    TooEarly,
    /// The output is locked by something else than the condition shown.
    OtherLock,
    /// The output holds less than the smallest channel.
    TooSmall,
    /// The table is full of outputs worth as much or more.
    NoRoom,
}

/// What an honest node never sends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Misconduct {
    /// The condition does lock the output, and is not that of a sealed
    /// channel.
    NotAChannel,
    /// The secret does not hash down to the one held, or to the start.
    FalseSecret,
}

/// A verdict, and what it cost.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Checked {
    pub verdict: Verdict,
    pub cost: Cost,
}

/// Checks a seal, the cheapest first; the first check that fails ends it.
///
/// `held` is what this node has for that output, `may` what the sender may
/// still cost. Nothing is changed. At most [`LAST`] hashes, and only for an
/// output really there: what a false seal costs a node is bounded by `may`.
///
/// The entry of an output already known is enough to check a later seal,
/// whatever has become of the output since. It must be: a seal is never
/// more useful than when an old state has just spent the funding.
pub fn check(seal: &Seal, held: &Held, chain: &impl Outputs, may: Allowance) -> Checked {
    let mut cost = Cost::default();
    let verdict = match judge(seal, held, chain, may, &mut cost) {
        Ok(entry) => Verdict::Accepted(entry),
        Err(refused) => refused,
    };
    Checked { verdict, cost }
}

fn judge(
    seal: &Seal,
    held: &Held,
    chain: &impl Outputs,
    may: Allowance,
    cost: &mut Cost,
) -> Result<Box<Entry>, Verdict> {
    // 2. What the sender may cost, before anything is looked at. The bytes
    // (1) were read by `Seal::decode`.
    if may.seals == 0 {
        return Err(Verdict::Dropped(Dropped::OverBudget));
    }
    // 3. A repeat.
    let number = match held {
        Held::Entry(entry) => entry.number(seal.side),
        Held::Nothing { .. } => 0,
    };
    if seal.k <= number {
        return Err(Verdict::NothingNew);
    }
    // 2 again: the hashes to come are known, and none is done yet.
    let steps = u64::from(seal.k - number);
    if steps > may.steps {
        return Err(Verdict::Dropped(Dropped::OverBudget));
    }
    // 5 and 6. The channel, if it is a new one.
    let mut entry = match held {
        Held::Entry(entry) => entry.clone(),
        Held::Nothing { above } => Box::new(admit(seal, *above, chain, cost)?),
    };
    // 4 and 7. The secret, down to the one held or to the start.
    let side = seal.side.at();
    let down_to = entry.latest[side].map_or(entry.starts[side].0, |(_, x)| x);
    let mut x = seal.x;
    for _ in 0..steps {
        x = step(&x);
        cost.steps += 1;
    }
    if x != down_to {
        return Err(Verdict::Misconduct(Misconduct::FalseSecret));
    }
    entry.latest[side] = Some((seal.k, seal.x));
    Ok(entry)
}

/// Is the output of a first seal a sealed channel, in this node's own chain?
/// Its entry then, with no state given up yet.
fn admit(seal: &Seal, above: u64, chain: &impl Outputs, cost: &mut Cost) -> Result<Entry, Verdict> {
    let condition = seal.condition().ok_or(Verdict::Dropped(Dropped::Unknown))?;
    cost.lookups += 1;
    let found = standing(chain, &seal.funding)
        .map_err(Verdict::Dropped)?
        .output;
    if found.scheme != SchemeId::Policy {
        return Err(Verdict::Dropped(Dropped::OtherLock));
    }
    cost.locks += 1;
    if tagged_hash(tags::POLICY, condition) != found.pubkey_hash {
        return Err(Verdict::Dropped(Dropped::OtherLock));
    }
    let entry = Entry::read_condition(condition, found.value)
        .ok_or(Verdict::Misconduct(Misconduct::NotAChannel))?;
    if entry.value < MIN_CAPACITY {
        return Err(Verdict::Dropped(Dropped::TooSmall));
    }
    if entry.value <= above {
        return Err(Verdict::Dropped(Dropped::NoRoom));
    }
    Ok(entry)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::seal::Chain;
    use crate::tx::TxOut;
    use std::cell::Cell;
    use std::sync::OnceLock;

    /// The chains of the two sides: [`LAST`] hashes each, made once.
    fn chains() -> &'static [Chain; 2] {
        static C: OnceLock<[Chain; 2]> = OnceLock::new();
        C.get_or_init(|| [3u8, 4].map(|n| Chain::new(&[n; 32])))
    }

    pub(super) fn x(side: Side, k: u32) -> [u8; 32] {
        // The first ones are asked for again and again.
        static NEAR: OnceLock<[Vec<[u8; 32]>; 2]> = OnceLock::new();
        let near = NEAR.get_or_init(|| {
            let of = |c: &Chain| (0..=1_024).map(|k| c.secret(k)).collect();
            [of(&chains()[0]), of(&chains()[1])]
        });
        match near[side.at()].get(k as usize) {
            Some(x) => *x,
            None => chains()[side.at()].secret(k.into()),
        }
    }

    const FUNDING: OutPoint = OutPoint {
        txid: Hash256([9; 32]),
        index: 1,
    };
    const DELAY: u16 = 1_440;
    pub(super) const VALUE: u64 = 5_000_000;

    fn key(b: u8) -> Policy {
        Policy::Key {
            scheme: SchemeId::MlDsa87,
            pubkey_hash: Hash256([b; 32]),
        }
    }

    /// The funding condition of a sealed channel, as the channel builds it:
    /// written here again, to be compared with what an entry says.
    pub(super) fn policy() -> Policy {
        let start = |s: Side| Policy::Preimage(Hash256(x(s, 0)));
        Policy::Any(vec![
            Policy::All(vec![key(0xf1), key(0xa1)]),
            Policy::All(vec![
                key(0xf1),
                key(0xa1),
                start(Side::Funder),
                start(Side::Acceptor),
                Policy::Older(DELAY),
            ]),
        ])
    }

    pub(super) fn condition() -> [u8; CONDITION_LEN] {
        policy().encode().try_into().unwrap()
    }

    /// A chain with one output in it, that counts what is asked of it.
    struct One {
        output: Option<TxOut>,
        height: u64,
        tip: u64,
        asked: Cell<u32>,
    }

    impl Outputs for One {
        fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry> {
            self.asked.set(self.asked.get() + 1);
            assert_eq!(*o, FUNDING, "another output is asked for");
            self.output.map(|output| UtxoEntry {
                output,
                height: self.height,
                is_coinbase: false,
            })
        }

        fn tip(&self) -> u64 {
            self.tip
        }
    }

    fn holding(policy: &Policy, value: u64) -> One {
        One {
            output: Some(policy.output(Amount::from_units(value))),
            height: 100,
            tip: 101,
            asked: Cell::new(0),
        }
    }

    fn funded() -> One {
        holding(&policy(), VALUE)
    }

    /// A channel, its entry, and a chain that holds its funding, for the
    /// tests of other modules.
    pub(crate) fn a_channel() -> (OutPoint, Box<Entry>, impl Outputs) {
        (FUNDING, entry(3, 0), funded())
    }

    fn short(side: Side, k: u32) -> Seal {
        Seal::new(FUNDING, side, k, x(side, k), None).unwrap()
    }

    fn whole(side: Side, k: u32) -> Seal {
        Seal::new(FUNDING, side, k, x(side, k), Some(condition())).unwrap()
    }

    const NOTHING: Held = Held::Nothing { above: 0 };

    /// An entry at these numbers, 0 for none.
    fn entry(funder: u32, acceptor: u32) -> Box<Entry> {
        Box::new(entry_of(&condition(), VALUE, [funder, acceptor]))
    }

    /// The entry of a channel of this condition, whose sides gave up the
    /// states `latest`, each with the secret [`x`].
    pub(super) fn entry_of(condition: &[u8; CONDITION_LEN], value: u64, latest: [u32; 2]) -> Entry {
        let mut e = Entry::read_condition(condition, Amount::from_units(value)).unwrap();
        for side in Side::BOTH {
            let k = latest[side.at()];
            e.latest[side.at()] = (k > 0).then(|| (k, x(side, k)));
        }
        e
    }

    fn cost(lookups: u32, locks: u32, steps: u64) -> Cost {
        Cost {
            lookups,
            locks,
            steps,
        }
    }

    /// Checks a seal, and that the cost told is the one the chain has seen.
    fn judged(seal: &Seal, held: &Held, chain: &One, may: Allowance) -> (Verdict, Cost) {
        chain.asked.set(0);
        let done = check(seal, held, chain, may);
        assert_eq!(done.cost.lookups, chain.asked.get());
        assert!(done.cost.steps <= may.steps, "more than allowed");
        (done.verdict, done.cost)
    }

    fn free(seal: &Seal, held: &Held, chain: &One) -> (Verdict, Cost) {
        judged(seal, held, chain, Allowance::FREE)
    }

    /// The bytes that nodes exchange, against another program: the vectors
    /// below were computed from the text of the format, not by this crate.
    #[test]
    fn the_bytes_of_a_seal_are_frozen() {
        let seal = whole(Side::Acceptor, 5);
        let bytes = seal.encode();
        let told: String = bytes[..SHORT_LEN]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            told,
            "0909090909090909090909090909090909090909090909090909090909090909\
             01000000\
             01\
             05000000\
             41c582630a024965f8df30f786df9f56129c7a9829714845a352629a41ecf835"
        );
        assert_eq!(bytes.len(), 286);
        assert_eq!(
            Hash256(crate::sha256::sha256(&bytes)).to_hex(),
            "e303611116ba1b66a9379b8711ce2912e946a152195edc74446ca2645ac4bc9d"
        );
        assert_eq!(
            policy().lock_hash().to_hex(),
            "56d4fd12dbef157532136416baf0e1e5c9ae57690ecf4fd62f81e0ebe3e032d8"
        );
        assert_eq!(short(Side::Acceptor, 5).encode(), bytes[..SHORT_LEN]);
        assert_eq!(
            Hash256(x(Side::Funder, LAST as u32)).to_hex(),
            "9cbe1be942cdd1d98b6ac48b315ddbebeacead04836f525706347db4202e6c4c"
        );
        assert_eq!(
            Hash256(x(Side::Funder, 0)).to_hex(),
            "082aa101dfa002407aba2e61e8ae934acb88c71d2b09e84b9f9a2b8fd7b767c2"
        );
    }

    /// Row 1. Two sizes, two sides, a number of the chain: nothing else.
    #[test]
    fn only_a_seal_reads_as_one() {
        let (short, whole) = (short(Side::Funder, 7), whole(Side::Acceptor, 7));
        for seal in [&short, &whole] {
            assert_eq!(Seal::decode(&seal.encode()).as_ref(), Ok(seal));
        }
        let bytes = whole.encode();
        for n in 0..WHOLE_LEN + 40 {
            let mut cut = bytes.clone();
            cut.resize(n, 0);
            let read = Seal::decode(&cut);
            assert_eq!(read.is_ok(), n == 73 || n == 286, "{n} bytes");
            if read.is_err() {
                assert_eq!(read, Err(Malformed::Size(n)));
            }
        }
        // The length says 211 or nothing is read.
        for n in [0u16, 210, 212, 0x00d3 << 8, u16::MAX] {
            let mut other = bytes.clone();
            other[SHORT_LEN..][..2].copy_from_slice(&n.to_le_bytes());
            assert_eq!(Seal::decode(&other), Err(Malformed::Size(286)), "{n}");
        }
        for side in 2..=u8::MAX {
            let mut other = bytes.clone();
            other[36] = side;
            assert_eq!(Seal::decode(&other), Err(Malformed::Side(side)));
        }
        let last = LAST as u32;
        for (k, good) in [
            (0, false),
            (1, true),
            (last, true),
            (last + 1, false),
            (u32::MAX, false),
        ] {
            let mut other = bytes.clone();
            other[37..41].copy_from_slice(&k.to_le_bytes());
            match Seal::decode(&other) {
                Ok(seal) => assert!(good && seal.k() == k, "{k}"),
                Err(e) => assert!(!good && e == Malformed::Number(k), "{k}"),
            }
        }
    }

    /// Row 2. Over its budget, a sender costs neither a lookup nor a hash;
    /// and what the hashes would be is known before the first one.
    #[test]
    fn a_sender_over_its_budget_costs_nothing() {
        let chain = funded();
        let held = Held::Entry(entry(10, 0));
        let over = (Verdict::Dropped(Dropped::OverBudget), cost(0, 0, 0));
        let none = Allowance {
            seals: 0,
            ..Allowance::FREE
        };
        assert_eq!(
            judged(&whole(Side::Funder, 9), &NOTHING, &chain, none),
            over
        );
        assert_eq!(judged(&short(Side::Funder, 12), &held, &chain, none), over);
        let steps = |steps| Allowance { seals: 1, steps };
        // Two hashes from the secret held, nine from the start.
        for (seal, held, needed) in [
            (short(Side::Funder, 12), &held, 2),
            (short(Side::Acceptor, 9), &held, 9),
            (whole(Side::Funder, 9), &NOTHING, 9),
        ] {
            assert_eq!(judged(&seal, held, &chain, steps(needed - 1)), over);
            let (verdict, cost) = judged(&seal, held, &chain, steps(needed));
            assert!(matches!(verdict, Verdict::Accepted(_)));
            assert_eq!(cost.steps, needed);
        }
    }

    /// Row 3. A seal at or below the one held is not even looked at: true or
    /// false, whatever the chain says now.
    #[test]
    fn a_repeat_costs_nothing() {
        let held = Held::Entry(entry(10, 3));
        let chain = One {
            output: None,
            ..funded()
        };
        let nothing = (Verdict::NothingNew, cost(0, 0, 0));
        for (side, k) in [
            (Side::Funder, 10),
            (Side::Funder, 1),
            (Side::Acceptor, 3),
            (Side::Acceptor, 2),
        ] {
            assert_eq!(free(&short(side, k), &held, &chain), nothing);
            assert_eq!(free(&whole(side, k), &held, &chain), nothing);
            let lie = Seal::new(FUNDING, side, k, [1; 32], None).unwrap();
            assert_eq!(free(&lie, &held, &chain), nothing);
        }
    }

    /// Row 4. A later seal costs the hashes to the one held, nothing else;
    /// the two sides are two chains.
    #[test]
    fn a_later_seal_is_checked_from_the_one_held() {
        let last = LAST as u32;
        let chain = funded();
        for (from, side, k, to, steps) in [
            ((10, 3), Side::Funder, 11, (11, 3), 1),
            ((10, 3), Side::Acceptor, 11, (10, 11), 8),
            ((10, 3), Side::Funder, 700, (700, 3), 690),
            // The other side has given nothing up yet: from its start.
            ((10, 0), Side::Acceptor, 5, (10, 5), 5),
            // The far end.
            ((1, 0), Side::Funder, last, (last, 0), LAST - 1),
        ] {
            let held = Held::Entry(entry(from.0, from.1));
            assert_eq!(
                free(&short(side, k), &held, &chain),
                (Verdict::Accepted(entry(to.0, to.1)), cost(0, 0, steps)),
                "{from:?} {side:?} {k}"
            );
        }
    }

    /// Row 4 still. What does not hash down to the one held is a lie, told
    /// at the cost of the hashes and no more.
    #[test]
    fn a_false_secret_is_misconduct() {
        let chain = funded();
        let held = Held::Entry(entry(10, 3));
        let lie = |side, k, x| Seal::new(FUNDING, side, k, x, None).unwrap();
        let mut spoiled = x(Side::Funder, 12);
        spoiled[31] ^= 1;
        for (seal, steps) in [
            (lie(Side::Funder, 12, [1; 32]), 2),
            (lie(Side::Funder, 12, spoiled), 2),
            // The secret of another number, of the other side.
            (lie(Side::Funder, 12, x(Side::Funder, 11)), 2),
            (lie(Side::Funder, 12, x(Side::Funder, 13)), 2),
            (lie(Side::Funder, 12, x(Side::Acceptor, 12)), 2),
            // The very secret held, under a later number.
            (lie(Side::Acceptor, 4, x(Side::Acceptor, 3)), 1),
        ] {
            assert_eq!(
                free(&seal, &held, &chain),
                (
                    Verdict::Misconduct(Misconduct::FalseSecret),
                    cost(0, 0, steps)
                )
            );
        }
    }

    /// A seal is worth the most once an old state has spent the funding: it
    /// is then taken as before, from the entry alone.
    #[test]
    fn a_later_seal_is_taken_after_the_funding_is_spent() {
        let spent = One {
            output: None,
            ..funded()
        };
        assert_eq!(
            free(&short(Side::Funder, 11), &Held::Entry(entry(10, 0)), &spent),
            (Verdict::Accepted(entry(11, 0)), cost(0, 0, 1))
        );
    }

    /// Row 5.
    #[test]
    fn a_first_seal_without_its_condition_is_asked_for() {
        assert_eq!(
            free(&short(Side::Funder, 5), &NOTHING, &funded()),
            (Verdict::Dropped(Dropped::Unknown), cost(0, 0, 0))
        );
    }

    /// Row 6. The output: there, unspent, with a block over it, under that
    /// very lock, and holding a channel. None of it is the sender's fault,
    /// and none of it costs a hash of the chain of secrets.
    #[test]
    fn a_first_seal_needs_its_output_in_the_chain() {
        let seal = whole(Side::Funder, 5);
        let refused = |chain: &One, above, why, cost| {
            assert_eq!(
                free(&seal, &Held::Nothing { above }, chain),
                (Verdict::Dropped(why), cost),
                "{why:?}"
            );
        };
        let taken = |chain: &One, above| {
            let (verdict, spent) = free(&seal, &Held::Nothing { above }, chain);
            assert!(matches!(verdict, Verdict::Accepted(_)), "{verdict:?}");
            assert_eq!(spent, cost(1, 1, 5));
        };
        let at = |height, tip| One {
            height,
            tip,
            ..funded()
        };
        let none = One {
            output: None,
            ..funded()
        };
        refused(&none, 0, Dropped::NoOutput, cost(1, 0, 0));
        // In the last block; then with one over it.
        refused(&at(100, 100), 0, Dropped::TooEarly, cost(1, 0, 0));
        // Seen while the chain is being rewritten.
        refused(&at(100, 99), 0, Dropped::TooEarly, cost(1, 0, 0));
        taken(&at(100, 101), 0);
        taken(&at(100, 5_000), 0);

        // The key of somebody, and another channel.
        let mut plain = funded();
        plain.output = plain.output.map(|o| TxOut {
            scheme: SchemeId::MlDsa87,
            ..o
        });
        refused(&plain, 0, Dropped::OtherLock, cost(1, 0, 0));
        let other = holding(&Policy::All(vec![key(0xf1), key(0xa1)]), VALUE);
        refused(&other, 0, Dropped::OtherLock, cost(1, 1, 0));

        let small = holding(&policy(), MIN_CAPACITY - 1);
        refused(&small, 0, Dropped::TooSmall, cost(1, 1, 0));
        taken(&holding(&policy(), MIN_CAPACITY), 0);

        // A full table: only for more than the least it holds.
        refused(&funded(), VALUE, Dropped::NoRoom, cost(1, 1, 0));
        taken(&funded(), VALUE - 1);
    }

    /// Row 6 still: a condition that does lock the output and is no sealed
    /// channel was made on purpose. One place changed at a time.
    #[test]
    fn only_the_condition_of_a_sealed_channel_is_one() {
        let good = policy().encode();
        assert_eq!(good.len(), CONDITION_LEN);
        let places = [
            ("the first branch is another node", 2, 5),
            ("a key of another scheme, first branch", 5, 1),
            ("another funder in the first branch", 6, 0xf2),
            ("another acceptor in the first branch", 40, 0xa2),
            ("the second branch is another node", 72, 5),
            ("a key of another scheme, second branch", 75, 1),
            ("another funder in the second branch", 76, 0xf2),
            ("another acceptor in the second branch", 110, 0xa2),
            ("no delay", 209, 0),
        ];
        for (what, at, byte) in places {
            let mut bytes: [u8; CONDITION_LEN] = condition();
            assert_ne!(bytes[at], byte, "{what}");
            bytes[at] = byte;
            if what == "no delay" {
                bytes[210] = 0;
            }
            let seal = Seal::new(FUNDING, Side::Funder, 5, x(Side::Funder, 5), Some(bytes));
            let mut chain = funded();
            chain.output = chain.output.map(|o| TxOut {
                pubkey_hash: tagged_hash(tags::POLICY, &bytes),
                ..o
            });
            assert_eq!(
                free(&seal.unwrap(), &NOTHING, &chain),
                (Verdict::Misconduct(Misconduct::NotAChannel), cost(1, 1, 0)),
                "{what}"
            );
        }
        // The two branches exchanged: as long, and another condition.
        let sizes = |p: &Policy| (p.encode().len(), p.leaf_count());
        let turned = Policy::Any(vec![
            Policy::All(vec![
                key(0xf1),
                key(0xa1),
                Policy::Preimage(Hash256([1; 32])),
                Policy::Preimage(Hash256([2; 32])),
                Policy::Older(DELAY),
            ]),
            Policy::All(vec![key(0xf1), key(0xa1)]),
        ]);
        assert_eq!(sizes(&turned), sizes(&policy()));
        let bytes = turned.encode().try_into().unwrap();
        assert_eq!(
            Entry::read_condition(&bytes, Amount::from_units(VALUE)),
            None
        );
    }

    /// Row 7. A first seal is hashed down to the start that the condition
    /// names for its side, from the very end if it must.
    #[test]
    fn a_first_seal_is_hashed_down_to_its_start() {
        let chain = funded();
        let last = LAST as u32;
        assert_eq!(
            free(&whole(Side::Acceptor, 5), &NOTHING, &chain),
            (Verdict::Accepted(entry(0, 5)), cost(1, 1, 5))
        );
        assert_eq!(
            free(&whole(Side::Funder, last), &NOTHING, &chain),
            (Verdict::Accepted(entry(last, 0)), cost(1, 1, LAST))
        );
        let lie = |side, k, x| Seal::new(FUNDING, side, k, x, Some(condition())).unwrap();
        for (seal, steps) in [
            (lie(Side::Funder, 5, x(Side::Acceptor, 5)), 5),
            (lie(Side::Funder, 5, x(Side::Funder, 6)), 5),
            (lie(Side::Acceptor, last, [1; 32]), LAST),
        ] {
            assert_eq!(
                free(&seal, &NOTHING, &chain),
                (
                    Verdict::Misconduct(Misconduct::FalseSecret),
                    cost(1, 1, steps)
                )
            );
        }
    }

    /// The unspent outputs of a node answer the questions of a check.
    #[test]
    fn a_seal_is_checked_against_the_outputs_of_a_node() {
        let mut set = UtxoSet::new();
        let seal = whole(Side::Funder, 2);
        let judge = |set: &UtxoSet, tip| check(&seal, &NOTHING, &(set, tip), Allowance::FREE);
        assert_eq!(
            judge(&set, 101).verdict,
            Verdict::Dropped(Dropped::NoOutput)
        );
        set.insert(
            FUNDING,
            UtxoEntry {
                output: policy().output(Amount::from_units(VALUE)),
                height: 100,
                is_coinbase: false,
            },
        );
        assert_eq!(
            judge(&set, 100).verdict,
            Verdict::Dropped(Dropped::TooEarly)
        );
        assert_eq!(judge(&set, 101).verdict, Verdict::Accepted(entry(2, 0)));
        set.remove(&FUNDING);
        assert_eq!(
            judge(&set, 101).verdict,
            Verdict::Dropped(Dropped::NoOutput)
        );
    }

    /// What is kept tells the channel again: its condition to the byte, and
    /// a seal that another node takes.
    #[test]
    fn an_entry_tells_its_channel_again() {
        let e = entry(4, 0);
        assert_eq!(e.condition(), condition());
        assert_eq!(e.condition()[..], policy().encode()[..]);
        assert_eq!(e.keys(), &[Hash256([0xf1; 32]), Hash256([0xa1; 32])]);
        assert_eq!(e.starts(), &Side::BOTH.map(|s| Hash256(x(s, 0))));
        assert_eq!((e.delay(), e.value()), (DELAY, VALUE));
        assert_eq!(crate::forfeit::SCHEME, crate::channel::keys::CHANNEL_SCHEME);

        assert_eq!(e.seal(FUNDING, Side::Acceptor, true), None);
        let told = e.seal(FUNDING, Side::Funder, true).unwrap();
        assert_eq!(told, whole(Side::Funder, 4));
        assert_eq!(
            e.seal(FUNDING, Side::Funder, false),
            Some(short(Side::Funder, 4))
        );
        let read = Seal::decode(&told.encode()).unwrap();
        assert_eq!(
            free(&read, &NOTHING, &funded()).0,
            Verdict::Accepted(e.clone())
        );
    }

    /// The whole way: a node hears of a channel, keeps it, writes it down,
    /// starts again, tells another one, and both check what comes next from
    /// the secret they hold.
    #[test]
    fn a_seal_goes_from_node_to_node() {
        use super::log::{Log, FILE};
        use super::table::{Table, LIMIT};
        use std::sync::Mutex;
        use std::time::Instant;
        let hear = |t: &mut Table, bytes: &[u8]| {
            let seal = Seal::decode(bytes).unwrap();
            let chain = funded();
            let (verdict, cost) = free(&seal, &t.held(&seal.funding()), &chain);
            let Verdict::Accepted(entry) = verdict else {
                panic!("{verdict:?}");
            };
            assert!(t.keep(seal.funding(), entry, &chain));
            cost.steps
        };
        let dir = std::env::temp_dir().join(format!("q21-seals-way-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut log, mut first) = Log::open(&dir.join(FILE), LIMIT);
        assert_eq!(hear(&mut first, &whole(Side::Funder, 300).encode()), 300);
        assert_eq!(hear(&mut first, &short(Side::Acceptor, 20).encode()), 20);
        assert_eq!(hear(&mut first, &short(Side::Funder, 302).encode()), 2);
        log.tend(&Mutex::new(first), Instant::now());

        let (_, mut again) = Log::open(&dir.join(FILE), LIMIT);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(again.get(&FUNDING), Some(&*entry(302, 20)));
        let mut other = Table::default();
        for side in Side::BOTH {
            let known = other.get(&FUNDING).is_some();
            let told = again.get(&FUNDING).unwrap().seal(FUNDING, side, !known);
            hear(&mut other, &told.unwrap().encode());
        }
        assert_eq!(other.get(&FUNDING), again.get(&FUNDING));
        for t in [&mut again, &mut other] {
            assert_eq!(hear(t, &short(Side::Acceptor, 23).encode()), 3);
        }
    }

    /// An entry written and read back is the same, in the size announced.
    #[test]
    fn an_entry_reads_back() {
        for e in [entry(0, 0), entry(4, 0), entry(0, 9), entry(1, LAST as u32)] {
            let mut w = Writer::new();
            e.write(&mut w);
            let bytes = w.finish();
            assert_eq!(bytes.len(), ENTRY_LEN);
            assert_eq!(36 + ENTRY_LEN, 238 + 8, "238 bytes, and the value");
            let read = |bytes: &[u8]| Entry::read(&mut Reader::new(bytes));
            assert_eq!(read(&bytes).as_ref(), Ok(&*e));
            let changed = |at: usize, with: &[u8]| {
                let mut b = bytes.clone();
                b[at..][..with.len()].copy_from_slice(with);
                read(&b)
            };
            let past = (LAST as u32 + 1).to_le_bytes();
            assert_eq!(changed(128, &[0, 0]), Err(ReadError::InvalidValue));
            assert_eq!(changed(138, &past), Err(ReadError::InvalidValue));
            assert_eq!(changed(174, &past), Err(ReadError::InvalidValue));
        }
    }

    // ── Random seals ──

    fn rounds(default: u64) -> u64 {
        std::env::var("Q21_SEAL_FUZZ_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    pub(super) struct Rng(pub u64);

    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        pub fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
        pub fn one_in(&mut self, n: u64) -> bool {
            self.below(n) == 0
        }
        pub fn bytes32(&mut self) -> [u8; 32] {
            std::array::from_fn(|_| self.next() as u8)
        }
    }

    /// Bytes that decode are the ones that would be written, and they decode
    /// exactly when they say what the format says.
    #[test]
    fn random_bytes_are_never_misread() {
        let mut rng = Rng(0x5ea1);
        let whole = whole(Side::Acceptor, 77).encode();
        let mut read = 0;
        for _ in 0..rounds(20_000) {
            let mut b = whole.clone();
            if rng.one_in(2) {
                b.truncate(SHORT_LEN);
            }
            for _ in 0..rng.below(4) {
                // Mostly in the fields that have a rule.
                let at = match rng.below(4) {
                    0 => 36 + rng.below(5),
                    1 => 73 + rng.below(2),
                    _ => rng.below(b.len() as u64),
                } as usize;
                if let Some(b) = b.get_mut(at) {
                    *b = if rng.one_in(2) {
                        rng.below(6) as u8
                    } else {
                        rng.next() as u8
                    };
                }
            }
            if rng.one_in(8) {
                b.resize(rng.below(400) as usize, rng.next() as u8);
            }
            let number = |b: &[u8]| u32::from_le_bytes(b[37..41].try_into().unwrap());
            let good = (b.len() == 73 || b.len() == 286 && b[73..75] == [211, 0])
                && b[36] <= 1
                && (1..=262_144).contains(&number(&b));
            match Seal::decode(&b) {
                Ok(seal) => {
                    assert!(good, "{b:?}");
                    assert_eq!(seal.encode(), b);
                    read += 1;
                }
                Err(_) => assert!(!good, "{b:?}"),
            }
        }
        assert!(read > 0);
    }

    /// A seal is taken exactly when it is true, later, paid for, and of a
    /// channel this node knows or can see; and who tells the truth is never
    /// at fault, whatever this node has seen of the chain.
    #[test]
    fn a_seal_is_taken_if_and_only_if_it_is_true() {
        const FAR: u32 = 400;
        let truth = Side::BOTH.map(|s| (0..=FAR).map(|k| x(s, k)).collect::<Vec<_>>());
        let mut rng = Rng(0x7a1e);
        let (mut taken, mut lies) = (0, 0);
        for round in 0..rounds(20_000) {
            let side = Side::BOTH[rng.below(2) as usize];
            let k = 1 + rng.below(FAR.into()) as u32;
            let secret = match rng.below(8) {
                0 => rng.bytes32(),
                1 => truth[side.at()][rng.below(FAR as u64 + 1) as usize],
                2 => truth[1 - side.at()][k as usize],
                _ => truth[side.at()][k as usize],
            };
            let true_secret = secret == truth[side.at()][k as usize];
            // The condition shown, and the one that locks the output.
            let mut shown = condition();
            let shape = !rng.one_in(6);
            if !shape {
                shown[[2, 5, 6, 40, 72, 75, 76, 110][rng.below(8) as usize]] ^= 7;
            }
            let locks = !rng.one_in(6);
            let mut chain = funded();
            chain.output = (!rng.one_in(6)).then(|| TxOut {
                pubkey_hash: if locks {
                    tagged_hash(tags::POLICY, &shown)
                } else {
                    Hash256([3; 32])
                },
                value: Amount::from_units(MIN_CAPACITY - 2 + rng.below(8)),
                scheme: SchemeId::Policy,
            });
            chain.tip = 99 + rng.below(4);
            let with = !rng.one_in(4);
            let seal = Seal::new(FUNDING, side, k, secret, with.then_some(shown)).unwrap();

            let known = rng.one_in(2);
            let mut number = 0;
            let mut above = 0;
            let held = if known {
                let at = [0, 1].map(|_| rng.below(FAR as u64 + 1) as u32);
                number = at[side.at()];
                Held::Entry(entry(at[0], at[1]))
            } else {
                if rng.one_in(3) {
                    above = MIN_CAPACITY + rng.below(4);
                }
                Held::Nothing { above }
            };
            let may = Allowance {
                seals: rng.below(12),
                steps: if rng.one_in(3) {
                    rng.below(FAR.into())
                } else {
                    u64::MAX
                },
            };

            let later = k > number;
            let paid = may.seals > 0 && (k - number.min(k)) as u64 <= may.steps;
            let seen = known
                || with
                    && locks
                    && shape
                    && chain.tip >= 101
                    && chain
                        .output
                        .is_some_and(|o| o.value.units() >= MIN_CAPACITY.max(above + 1));
            let (verdict, spent) = judged(&seal, &held, &chain, may);
            assert_eq!(
                matches!(verdict, Verdict::Accepted(_)),
                true_secret && later && paid && seen,
                "round {round}: {verdict:?}"
            );
            match verdict {
                Verdict::Accepted(e) => {
                    taken += 1;
                    assert_eq!(e.latest(side), Some((k, secret)));
                    let other = Side::BOTH[1 - side.at()];
                    if let Held::Entry(before) = &held {
                        assert_eq!(e.latest(other), before.latest(other));
                    } else {
                        assert_eq!(e.latest(other), None);
                    }
                    assert_eq!(spent.steps, u64::from(k - number));
                }
                Verdict::Misconduct(why) => {
                    lies += 1;
                    assert!(!true_secret || !shape && locks, "round {round}: {why:?}");
                }
                Verdict::Dropped(_) | Verdict::NothingNew => {
                    assert_eq!(spent.steps, 0, "round {round}: hashed for nothing");
                }
            }
            if known {
                assert_eq!((spent.lookups, spent.locks), (0, 0));
            }
        }
        assert!(taken > 0 && lies > 0);
    }
}
