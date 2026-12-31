//! The seals a node keeps: one entry for each sealed channel it has seen.
//!
//! # What gets in
//!
//! An entry is made by a first seal that passed [`check`](super::check): it
//! stands for a real unspent output that holds a channel, so filling the
//! table takes coins locked on the chain. There is room for [`LIMIT`]
//! entries. When it is full, a new channel takes the place of the one worth
//! the least, if it is worth more, and is refused otherwise.
//!
//! # What gets out
//!
//! An entry leaves once its output is gone for good. The output is gone when
//! a block spends it, and also when a reorganization takes back the block
//! that made it. It is gone for good when no reorganization a node accepts
//! ([`MAX_REORG_DEPTH`]) can bring it back **and** nothing that an entry
//! serves for can still be done: an old state that spent the funding can be
//! answered as long as the side that published it cannot take its money, for
//! the delay of the channel. The table does not tell an old state from an
//! agreed close; it waits for both, and what it holds for nothing meanwhile
//! is one entry.
//!
//! So an entry leaves that many blocks after its output did, and is as good
//! as before if the output comes back. The caller tells every block that
//! enters or leaves the chain, in order ([`Table::connect`],
//! [`Table::disconnect`]), and once, at a start, the state of the chain
//! ([`Table::settle`]), which repairs whatever was missed.

use super::log::Record;
use super::{standing, Entry, Held, Outputs, Seal, Side};
use crate::block::Block;
use crate::channel::MAX_DELAY;
use crate::consensus::MAX_REORG_DEPTH;
use crate::tx::OutPoint;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

/// The most entries a node keeps.
pub const LIMIT: usize = 1_000_000;

struct Kept {
    entry: Entry,
    /// The height of the block that spent the output, or that made it and
    /// was taken back; `None` while the output is there.
    gone: Option<u64>,
}

impl Kept {
    /// The height at which an entry leaves whose output is gone since
    /// `gone`. A delay longer than any wallet accepts counts for the longest
    /// one that is: it would only be a way to stay for nothing.
    fn leaves(&self, gone: u64) -> u64 {
        gone.saturating_add(MAX_REORG_DEPTH)
            .saturating_add(self.entry.delay.min(MAX_DELAY).into())
    }
}

/// The most changes held for the file: a few minutes of a busy network. A
/// file that far behind is written again whole.
const MOST_CHANGES: usize = 50_000;

/// What the file does not say yet.
#[derive(Default)]
pub(super) struct Changes {
    records: Vec<Record>,
    /// There were too many: `records` is not all.
    lost: bool,
    /// The table is being read from the file.
    reading: bool,
}

impl Changes {
    fn add(&mut self, record: impl FnOnce() -> Record) {
        if self.lost || self.reading {
            return;
        }
        if self.records.len() >= MOST_CHANGES {
            self.records = Vec::new();
            self.lost = true;
            return;
        }
        self.records.push(record());
    }
}

/// The entries, by funding output.
pub struct Table {
    kept: BTreeMap<OutPoint, Box<Kept>>,
    /// The same, by what their output holds: the first is the one to go.
    by_value: BTreeSet<(u64, OutPoint)>,
    /// Those whose output is gone, by the height at which they leave.
    leaving: BTreeSet<(u64, OutPoint)>,
    limit: usize,
    changes: Changes,
}

impl Default for Table {
    fn default() -> Table {
        Table::new(LIMIT)
    }
}

impl Table {
    /// An empty table of at most `limit` entries.
    pub fn new(limit: usize) -> Table {
        Table {
            kept: BTreeMap::new(),
            by_value: BTreeSet::new(),
            leaving: BTreeSet::new(),
            limit,
            changes: Changes::default(),
        }
    }

    /// A table that says again what `records` say, whatever it held before
    /// each: a record that tells of an entry no more there, or of a state
    /// before the one held, changes nothing.
    pub(super) fn read(limit: usize, records: impl Iterator<Item = Record>) -> Table {
        let mut table = Table::new(limit);
        table.changes.reading = true;
        for record in records {
            match record {
                Record::Entry(o, entry) => {
                    table.remove(&o);
                    table.insert(o, *entry);
                }
                Record::Later(seal) => {
                    table.learn(&seal);
                }
                Record::Gone(o, since) => table.mark(&o, Some(since)),
                Record::Back(o) => table.mark(&o, None),
                Record::Left(o) => table.remove(&o),
            }
        }
        // Only now: a file written while the table was full and changing can
        // say one entry before it says which one had to go for it.
        while table.kept.len() > limit {
            let Some((_, least)) = table.by_value.pop_first() else {
                break;
            };
            table.remove(&least);
        }
        table.changes.reading = false;
        table
    }

    /// The changes since the last call, and whether that is all of them.
    pub(super) fn changes(&mut self) -> (Vec<Record>, bool) {
        let all = std::mem::take(&mut self.changes);
        (all.records, !all.lost)
    }

    /// The next `most` entries after `after`, as the file tells them.
    pub(super) fn page(&self, after: Option<OutPoint>, most: usize) -> Vec<Record> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut out = Vec::new();
        for (o, kept) in self.kept.range((from, Bound::Unbounded)).take(most) {
            out.push(Record::Entry(*o, Box::new(kept.entry.clone())));
            out.extend(kept.gone.map(|since| Record::Gone(*o, since)));
        }
        out
    }

    /// The size of the whole table in the file.
    pub(super) fn size(&self) -> u64 {
        super::log::size(self.kept.len(), self.leaving.len())
    }

    pub fn len(&self) -> usize {
        self.kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    pub fn get(&self, funding: &OutPoint) -> Option<&Entry> {
        self.kept.get(funding).map(|kept| &kept.entry)
    }

    /// Since which height the output of an entry is gone.
    pub fn gone(&self, funding: &OutPoint) -> Option<u64> {
        self.kept.get(funding)?.gone
    }

    /// What [`check`](super::check) needs to know of the output of a seal. A
    /// copy: a check can take a tenth of a second, and the table is not held
    /// meanwhile.
    pub fn held(&self, funding: &OutPoint) -> Held {
        match self.get(funding) {
            Some(entry) => Held::Entry(Box::new(entry.clone())),
            None => Held::Nothing {
                above: self.least().unwrap_or(0),
            },
        }
    }

    /// When the table is full, what the entry worth the least is worth.
    fn least(&self) -> Option<u64> {
        let full = self.kept.len() >= self.limit;
        self.by_value.first().filter(|_| full).map(|(v, _)| *v)
    }

    /// Keeps an entry that [`check`](super::check) accepted. Tells whether
    /// the table has learned anything.
    ///
    /// Time has passed since the check. Another seal of the same channel may
    /// have come first: the later one of each side stays. And a new channel
    /// may have been spent: `chain` is asked again, and must be the chain as
    /// of the last block told to the table, or a later one.
    pub fn keep(&mut self, funding: OutPoint, entry: Box<Entry>, chain: &impl Outputs) -> bool {
        if self.kept.contains_key(&funding) {
            let seals = Side::BOTH.map(|side| entry.seal(funding, side, false));
            let mut later = false;
            for seal in seals.iter().flatten() {
                later |= self.learn(seal);
            }
            return later;
        }
        standing(chain, &funding).is_ok() && self.insert(funding, *entry)
    }

    /// A state given up in a channel that has an entry. Tells whether it is
    /// later than the one held.
    fn learn(&mut self, seal: &Seal) -> bool {
        let Some(kept) = self.kept.get_mut(&seal.funding) else {
            return false;
        };
        if seal.k <= kept.entry.number(seal.side) {
            return false;
        }
        kept.entry.latest[seal.side.at()] = Some((seal.k, seal.x));
        self.changes.add(|| Record::Later(seal.clone()));
        true
    }

    /// Adds an entry of an output that has none, if there is room for it.
    fn insert(&mut self, funding: OutPoint, entry: Entry) -> bool {
        if self.kept.len() >= self.limit && !self.changes.reading {
            match self.by_value.first() {
                Some(&(least, out)) if least < entry.value => self.remove(&out),
                _ => return false,
            }
        }
        self.changes
            .add(|| Record::Entry(funding, Box::new(entry.clone())));
        self.by_value.insert((entry.value, funding));
        self.kept
            .insert(funding, Box::new(Kept { entry, gone: None }));
        true
    }

    fn remove(&mut self, funding: &OutPoint) {
        let Some(kept) = self.kept.remove(funding) else {
            return;
        };
        self.by_value.remove(&(kept.entry.value, *funding));
        if let Some(since) = kept.gone {
            self.leaving.remove(&(kept.leaves(since), *funding));
        }
        self.changes.add(|| Record::Left(*funding));
    }

    /// The output of an entry, if there is one, is gone since that height;
    /// or it is there.
    fn mark(&mut self, funding: &OutPoint, gone: Option<u64>) {
        let Some(kept) = self.kept.get_mut(funding) else {
            return;
        };
        if kept.gone == gone {
            return;
        }
        if let Some(before) = kept.gone {
            self.leaving.remove(&(kept.leaves(before), *funding));
        }
        kept.gone = gone;
        if let Some(since) = gone {
            self.leaving.insert((kept.leaves(since), *funding));
        }
        self.changes.add(|| match gone {
            Some(since) => Record::Gone(*funding, since),
            None => Record::Back(*funding),
        });
    }

    /// A block enters the chain, at its end.
    pub fn connect(&mut self, block: &Block) {
        if self.is_empty() {
            return;
        }
        let height = block.header.height;
        // Made again by another branch. First, for one made and spent here.
        if !self.leaving.is_empty() {
            for o in made(block) {
                self.mark(&o, None);
            }
        }
        for o in spent(block) {
            self.mark(o, Some(height));
        }
        self.leave(height);
    }

    /// The last block leaves the chain.
    pub fn disconnect(&mut self, block: &Block) {
        if self.is_empty() {
            return;
        }
        for o in spent(block) {
            self.mark(o, None);
        }
        for o in made(block) {
            self.mark(&o, Some(block.header.height));
        }
    }

    /// Brings every entry in line with the chain: to be called at a start,
    /// once the node is at the tip of the network, for the blocks that came
    /// or went while the table was not told. An output found gone without
    /// one's knowing when is taken as gone since the last block: its entry
    /// stays a little longer than it had to, never less.
    pub fn settle(&mut self, chain: &impl Outputs) {
        let tip = chain.tip();
        let moved: Vec<(OutPoint, Option<u64>)> = self
            .kept
            .iter()
            .filter_map(|(o, kept)| {
                let gone = match kept.gone {
                    _ if chain.unspent(o).is_some() => None,
                    Some(since) if since <= tip => Some(since),
                    _ => Some(tip),
                };
                (gone != kept.gone).then_some((*o, gone))
            })
            .collect();
        for (o, gone) in moved {
            self.mark(&o, gone);
        }
        self.leave(tip);
    }

    /// Lets go of the entries whose time has come, the tip being at `tip`.
    fn leave(&mut self, tip: u64) {
        while self.leaving.first().is_some_and(|(at, _)| *at <= tip) {
            if let Some((_, o)) = self.leaving.pop_first() {
                self.remove(&o);
            }
        }
    }
}

/// The outputs that a block spends.
fn spent(block: &Block) -> impl Iterator<Item = &OutPoint> {
    let inputs = block.transactions.iter().flat_map(|tx| &tx.inputs);
    inputs.map(|i| &i.prev_out)
}

/// The outputs that a block makes.
fn made(block: &Block) -> impl Iterator<Item = OutPoint> + '_ {
    block.transactions.iter().flat_map(|tx| {
        let txid = tx.txid();
        (0..tx.outputs.len() as u32).map(move |index| OutPoint { txid, index })
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::Rng;
    use super::*;
    use crate::block::BlockHeader;
    use crate::hash::Hash256;
    use crate::tx::{Transaction, TxIn, TxOut, Witness};
    use crate::utxo::{UtxoEntry, UtxoSet};

    const DELAY: u16 = 1_440;

    /// An entry of a channel worth `value`, its sides at these numbers. The
    /// table takes the secrets as they are: they were checked before.
    pub fn entry(value: u64, funder: u32, acceptor: u32) -> Box<Entry> {
        let latest = |side: u8, k: u32| {
            let mut x = [side; 32];
            x[..4].copy_from_slice(&k.to_le_bytes());
            (k > 0).then_some((k, x))
        };
        Box::new(Entry {
            keys: [Hash256([1; 32]), Hash256([2; 32])],
            starts: [Hash256([3; 32]), Hash256([4; 32])],
            delay: DELAY,
            value,
            latest: [latest(5, funder), latest(6, acceptor)],
        })
    }

    pub fn out(n: u64) -> OutPoint {
        let mut txid = [0x0f; 32];
        txid[..8].copy_from_slice(&n.to_be_bytes());
        OutPoint {
            txid: Hash256(txid),
            index: 0,
        }
    }

    /// A chain where every output is there, or none.
    #[derive(Clone, Copy)]
    pub struct All(pub bool, pub u64);

    impl Outputs for All {
        fn unspent(&self, _: &OutPoint) -> Option<UtxoEntry> {
            self.0.then(|| UtxoEntry {
                output: coin(),
                height: 1,
                is_coinbase: false,
            })
        }
        fn tip(&self) -> u64 {
            self.1
        }
    }

    pub const THERE: All = All(true, 100);

    fn coin() -> TxOut {
        TxOut {
            value: crate::amount::Amount::from_units(1),
            scheme: crate::sig::SchemeId::Policy,
            pubkey_hash: Hash256::ZERO,
        }
    }

    pub fn spending(o: OutPoint) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_out: o,
                witness: Witness::default(),
                sequence: u32::MAX,
            }],
            outputs: vec![coin(), coin()],
            lock_time: 0,
        }
    }

    pub fn block(height: u64, transactions: Vec<Transaction>) -> Block {
        Block {
            header: BlockHeader {
                version: 1,
                prev_block: Hash256::ZERO,
                merkle_root: Hash256::ZERO,
                uncles_root: Hash256::ZERO,
                miner: Hash256::ZERO,
                time: 0,
                bits: 0,
                height,
                nonce: 0,
            },
            transactions,
            uncles: Vec::new(),
        }
    }

    /// Every index of the table says the same thing.
    pub fn sound(t: &Table) {
        assert!(t.len() <= t.limit);
        let by_value: BTreeSet<_> = t.kept.iter().map(|(o, k)| (k.entry.value, *o)).collect();
        assert_eq!(by_value, t.by_value);
        let leaving: BTreeSet<_> = t
            .kept
            .iter()
            .filter_map(|(o, k)| Some((k.leaves(k.gone?), *o)))
            .collect();
        assert_eq!(leaving, t.leaving);
    }

    /// Everything a table holds.
    pub fn state(t: &Table) -> Vec<(OutPoint, Entry, Option<u64>)> {
        sound(t);
        let all = t.kept.iter();
        all.map(|(o, k)| (*o, k.entry.clone(), k.gone)).collect()
    }

    /// What the file does not say yet.
    pub fn pending(t: &Table) -> Vec<Record> {
        assert!(!t.changes.lost);
        t.changes.records.clone()
    }

    fn outputs(t: &Table) -> Vec<OutPoint> {
        sound(t);
        t.kept.keys().copied().collect()
    }

    /// A full table takes a new channel in place of the one worth the least,
    /// and only for more than that one; what a check is told says so.
    #[test]
    fn a_full_table_replaces_the_least_valuable() {
        let mut t = Table::new(3);
        for (n, value) in [(1, 70), (2, 50), (3, 60)] {
            assert_eq!(t.held(&out(n)), Held::Nothing { above: 0 });
            assert!(t.keep(out(n), entry(value, 1, 0), &THERE));
        }
        assert_eq!(t.held(&out(4)), Held::Nothing { above: 50 });
        for value in [1, 49, 50] {
            assert!(!t.keep(out(4), entry(value, 1, 0), &THERE), "{value}");
        }
        assert_eq!(outputs(&t), [out(1), out(2), out(3)]);
        assert!(t.keep(out(4), entry(51, 1, 0), &THERE));
        assert_eq!(outputs(&t), [out(1), out(3), out(4)]);
        assert_eq!(t.held(&out(5)), Held::Nothing { above: 51 });
        // A channel already there is no new one, however little it holds.
        assert!(t.keep(out(4), entry(51, 2, 0), &THERE));
        assert_eq!(outputs(&t), [out(1), out(3), out(4)]);
        // Room again.
        t.connect(&block(100, vec![spending(out(1))]));
        t.leave(u64::MAX);
        assert_eq!(outputs(&t), [out(3), out(4)]);
        assert_eq!(t.held(&out(5)), Held::Nothing { above: 0 });
        assert!(t.keep(out(5), entry(1, 1, 0), &THERE));
    }

    /// Two seals checked at once, from the same entry: each side keeps its
    /// latest, whichever is kept first.
    #[test]
    fn two_checks_that_cross_lose_nothing() {
        for turned in [false, true] {
            let mut t = Table::default();
            assert!(t.keep(out(1), entry(9, 5, 5), &THERE));
            let mut crossing = [entry(9, 8, 5), entry(9, 6, 7)];
            if turned {
                crossing.reverse();
            }
            for e in crossing {
                assert!(t.keep(out(1), e, &THERE));
            }
            assert_eq!(t.get(&out(1)), Some(&*entry(9, 8, 7)));
            assert_eq!(t.held(&out(1)), Held::Entry(entry(9, 8, 7)));
            assert!(!t.keep(out(1), entry(9, 8, 6), &THERE), "nothing new");
            assert!(!t.keep(out(1), entry(9, 0, 0), &THERE));
            assert_eq!(t.get(&out(1)), Some(&*entry(9, 8, 7)));
            assert_eq!(outputs(&t), [out(1)]);
        }
    }

    /// The funding is spent, or its block taken back, while its first seal
    /// is checked: no entry. One already there goes on learning.
    #[test]
    fn a_channel_spent_during_the_check_is_not_kept() {
        let mut t = Table::default();
        assert!(!t.keep(out(1), entry(9, 1, 0), &All(false, 100)));
        assert!(!t.keep(out(1), entry(9, 1, 0), &All(true, 1)), "too early");
        assert!(t.is_empty());
        assert!(t.keep(out(1), entry(9, 1, 0), &THERE));
        t.connect(&block(101, vec![spending(out(1))]));
        assert!(t.keep(out(1), entry(9, 2, 0), &All(false, 101)));
        assert_eq!(t.get(&out(1)), Some(&*entry(9, 2, 0)));
        assert_eq!(t.gone(&out(1)), Some(101));
    }

    /// An entry outlives its output by the deepest reorganization and the
    /// delay of the channel, to the block.
    #[test]
    fn an_entry_leaves_when_nothing_can_need_it() {
        let after = |delay: u16| {
            let mut t = Table::default();
            let mut e = entry(9, 1, 0);
            e.delay = delay;
            t.keep(out(1), e, &THERE);
            t.keep(out(2), entry(9, 1, 0), &THERE);
            t.connect(&block(1_000, vec![spending(out(7)), spending(out(1))]));
            assert_eq!(t.gone(&out(1)), Some(1_000));
            assert_eq!(t.gone(&out(2)), None);
            let mut height = 1_000;
            while t.get(&out(1)).is_some() {
                sound(&t);
                height += 1;
                assert!(height < 10_000, "it never leaves");
                t.connect(&block(height, Vec::new()));
            }
            assert_eq!(outputs(&t), [out(2)], "the other stays");
            height - 1_000
        };
        assert_eq!(after(DELAY), 720 + 1_440);
        assert_eq!(after(12), 720 + 12);
        // Longer than any wallet takes: no longer than the longest.
        assert_eq!(after(MAX_DELAY), 720 + 2_016);
        assert_eq!(after(u16::MAX), 720 + 2_016);
    }

    /// A reorganization takes back the block that spent the funding: the
    /// entry is as before, with what it learned meanwhile. Spent again by
    /// another branch, it counts from there.
    #[test]
    fn a_reorganization_gives_the_channel_back() {
        let mut t = Table::default();
        t.keep(out(1), entry(9, 1, 0), &THERE);
        let spend = block(1_000, vec![spending(out(1))]);
        t.connect(&spend);
        t.keep(out(1), entry(9, 3, 0), &THERE);
        // The deepest one a node accepts takes back blocks 1,000 to 1,719.
        for height in 1_001..1_720 {
            t.connect(&block(height, Vec::new()));
        }
        for height in (1_001..1_720).rev() {
            t.disconnect(&block(height, Vec::new()));
        }
        t.disconnect(&spend);
        assert_eq!(t.gone(&out(1)), None);
        for height in 1_000..5_000 {
            t.connect(&block(height, Vec::new()));
        }
        assert_eq!(t.get(&out(1)), Some(&*entry(9, 3, 0)));
        sound(&t);
        t.connect(&block(5_000, vec![spending(out(1))]));
        assert_eq!(t.gone(&out(1)), Some(5_000));
        t.leave(5_000 + 720 + 1_439);
        assert_eq!(outputs(&t), [out(1)]);
        t.leave(5_000 + 720 + 1_440);
        assert_eq!(outputs(&t), []);
    }

    /// It takes back the block that made the funding: the entry waits, and
    /// is whole again when another branch makes the same output.
    #[test]
    fn a_reorganization_takes_the_funding_away() {
        let funding = spending(out(50));
        let made = OutPoint {
            txid: funding.txid(),
            index: 1,
        };
        let mut t = Table::default();
        t.keep(made, entry(9, 1, 0), &THERE);
        let first = block(1_000, vec![funding.clone()]);
        t.disconnect(&first);
        assert_eq!(t.gone(&made), Some(1_000));
        t.connect(&block(1_000, vec![spending(out(51))]));
        assert_eq!(t.gone(&made), Some(1_000));
        t.connect(&block(1_001, vec![funding.clone()]));
        assert_eq!(t.gone(&made), None);
        sound(&t);
        // Made and spent by one block, in whatever order it says them; then
        // that block taken back.
        for turned in [false, true] {
            let mut both = vec![funding.clone(), spending(made)];
            if turned {
                both.reverse();
            }
            let both = block(1_002, both);
            t.disconnect(&block(1_001, vec![funding.clone()]));
            t.connect(&both);
            assert_eq!(t.gone(&made), Some(1_002));
            t.disconnect(&both);
            assert_eq!(t.gone(&made), Some(1_002));
            t.connect(&block(1_001, vec![funding.clone()]));
            assert_eq!(t.gone(&made), None);
        }
        // Never made again.
        t.disconnect(&first);
        t.leave(1_000 + 720 + 1_439);
        assert_eq!(outputs(&t), [made]);
        t.connect(&block(1_000 + 720 + 1_440, Vec::new()));
        assert_eq!(outputs(&t), []);
    }

    /// At a start the chain has the last word: an output found gone counts
    /// from now, one known to be gone from when it was, one back is back.
    #[test]
    fn a_start_repairs_what_was_missed() {
        let mut t = Table::default();
        let mut set = UtxoSet::new();
        for n in 1..=5 {
            t.keep(out(n), entry(9, 1, 0), &THERE);
        }
        for (n, since) in [(2, 900), (3, 900), (5, 7_000)] {
            t.mark(&out(n), Some(since));
        }
        // 1 and 3 are there; 2, 4 and 5 are not, 5 by a longer chain than
        // the one of today.
        for n in [1, 3] {
            set.insert(
                out(n),
                UtxoEntry {
                    output: coin(),
                    height: 1,
                    is_coinbase: false,
                },
            );
        }
        let state = |t: &Table| (1..=5).map(|n| t.gone(&out(n))).collect::<Vec<_>>();
        assert_eq!(state(&t), [None, Some(900), Some(900), None, Some(7_000)]);
        t.settle(&(&set, 1_000));
        assert_eq!(state(&t), [None, Some(900), None, Some(1_000), Some(1_000)]);
        sound(&t);
        // And the same start lets go of what has waited enough.
        t.settle(&(&set, 900 + 720 + 1_440));
        assert_eq!(outputs(&t), [out(1), out(3), out(4), out(5)]);
        t.settle(&(&set, 1_000 + 720 + 1_440));
        assert_eq!(outputs(&t), [out(1), out(3)]);
    }

    /// What changes nothing is not told to the file.
    #[test]
    fn what_did_not_change_is_not_written() {
        let mut t = Table::default();
        t.keep(out(1), entry(9, 1, 0), &THERE);
        let spend = block(1_000, vec![spending(out(1))]);
        t.connect(&spend);
        let gone = Record::Gone(out(1), 1_000);
        assert_eq!(pending(&t)[1..], [gone]);
        t.changes();
        t.connect(&spend);
        t.connect(&block(1_001, vec![spending(out(7))]));
        t.disconnect(&block(1_001, vec![spending(out(7))]));
        t.keep(out(1), entry(9, 1, 0), &THERE);
        t.settle(&All(false, 1_001));
        assert_eq!(pending(&t), []);
    }

    /// A file can say a thing twice, and stop anywhere: each record leaves
    /// the table whole, and says again what is.
    #[test]
    fn a_record_read_twice_says_it_once() {
        let first = Record::Entry(out(1), entry(9, 3, 1));
        let gone = Record::Gone(out(1), 100);
        let later = Record::Later(entry(9, 7, 0).seal(out(1), Side::Funder, false).unwrap());
        let told = [
            (first.clone(), (3, None)),
            (gone.clone(), (3, Some(100))),
            (first.clone(), (3, None)),
            (later.clone(), (7, None)),
            (later, (7, None)),
            (gone.clone(), (7, Some(100))),
            (gone, (7, Some(100))),
            (Record::Back(out(1)), (7, None)),
            (Record::Back(out(1)), (7, None)),
            (first, (3, None)),
        ];
        for n in 1..=told.len() {
            let t = Table::read(5, told[..n].iter().map(|(r, _)| r.clone()));
            sound(&t);
            let number = t.get(&out(1)).unwrap().number(Side::Funder);
            assert_eq!((number, t.gone(&out(1))), told[n - 1].1, "{n}");
        }
        let left = [Record::Left(out(1)), Record::Left(out(1))];
        let all = told.into_iter().map(|(r, _)| r).chain(left);
        assert_eq!(state(&Table::read(5, all)), []);
    }

    /// A chain that grows and is rewritten at random, up to the deepest a
    /// node accepts, the table being told or restarted. Whatever happens, a
    /// channel whose funding is unspent has its entry, unmarked; and one
    /// whose funding is gone for good has none.
    #[test]
    fn the_table_follows_any_chain() {
        const FUNDINGS: u64 = 6;
        let (mut returns, mut losses) = (0, 0);
        for seed in 0..6 {
            let mut rng = Rng(0xc4a1 + seed);
            let mut t = Table::default();
            let mut set = UtxoSet::new();
            let mut chain = vec![block(0, Vec::new())];
            let mut undo = vec![Default::default()];
            // The transaction that funds each channel, and the one that
            // spends it.
            let funding: Vec<Transaction> = (0..FUNDINGS).map(|n| spending(out(n))).collect();
            let made: Vec<OutPoint> = funding
                .iter()
                .map(|tx| OutPoint {
                    txid: tx.txid(),
                    index: 0,
                })
                .collect();
            for n in 0..FUNDINGS {
                set.insert(
                    out(n),
                    UtxoEntry {
                        output: coin(),
                        height: 0,
                        is_coinbase: false,
                    },
                );
            }
            // Since when each entry has been without its output.
            let mut away: Vec<Option<u64>> = vec![None; FUNDINGS as usize];
            let mut kept = vec![false; FUNDINGS as usize];
            for _ in 0..400 {
                let back = if rng.one_in(4) {
                    rng.below(MAX_REORG_DEPTH + 1).min(chain.len() as u64 - 1)
                } else {
                    0
                };
                for _ in 0..back {
                    let last = chain.pop().unwrap();
                    set.undo(&undo.pop().unwrap());
                    t.disconnect(&last);
                }
                let more = back
                    + if rng.one_in(3) {
                        rng.below(900)
                    } else {
                        1 + rng.below(3)
                    };
                for _ in 0..more {
                    let height = chain.len() as u64;
                    let mut txs = Vec::new();
                    if rng.one_in(60) {
                        let n = rng.below(FUNDINGS);
                        if set.contains(&out(n)) {
                            txs.push(funding[n as usize].clone());
                        } else if set.contains(&made[n as usize]) {
                            txs.push(spending(made[n as usize]));
                        }
                    }
                    let b = block(height, txs);
                    let mut record = Default::default();
                    for tx in &b.transactions {
                        set.apply_transaction(tx, height, &mut record);
                    }
                    t.connect(&b);
                    chain.push(b);
                    undo.push(record);
                    // The seal of each channel is heard now and then.
                    let n = rng.below(FUNDINGS * 20) as usize;
                    if n < FUNDINGS as usize {
                        kept[n] |= t.keep(made[n], entry(9, 1, 0), &(&set, height));
                    }
                }
                let tip = chain.len() as u64 - 1;
                if rng.one_in(5) {
                    t.settle(&(&set, tip));
                }
                sound(&t);
                for n in 0..FUNDINGS as usize {
                    let there = set.contains(&made[n]);
                    let held = t.get(&made[n]).is_some();
                    if there && kept[n] {
                        assert!(held, "seed {seed}: lost while its funding is there");
                        assert_eq!(t.gone(&made[n]), None);
                        returns += u32::from(away[n].is_some());
                        away[n] = None;
                    } else if kept[n] {
                        let since = *away[n].get_or_insert(tip);
                        let gone = tip - since >= 720 + 1_440 + 900 + 720;
                        assert!(!(held && gone), "seed {seed}: kept for nothing");
                        if !held {
                            kept[n] = false;
                            away[n] = None;
                            losses += 1;
                        }
                    }
                }
            }
        }
        assert!(returns > 0 && losses > 0, "nothing happened");
    }
}
