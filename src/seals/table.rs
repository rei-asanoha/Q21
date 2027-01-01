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
//! as before if the output comes back. The table is not told what each block
//! does: at each new tip it is compared with the unspent outputs
//! ([`settle`]), so that nothing can be missed, whatever happened to the
//! chain or to this node meanwhile. It is held for one page of entries at a
//! time.

use super::log::Record;
use super::page::Told;
use super::{standing, Entry, Held, Outputs, Seal, Side};
use crate::channel::MAX_DELAY;
use crate::consensus::MAX_REORG_DEPTH;
use crate::hash::Hash256;
use crate::sig::SchemeId;
use crate::tx::OutPoint;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::{Mutex, MutexGuard};

/// The most entries a node keeps: 80 MB of memory, on machines of which the
/// smallest has less than one GB, and far more channels than there are.
pub const LIMIT: usize = 200_000;

/// How many entries are read at a time, the table being held.
const PAGE: usize = 1_024;

struct Kept {
    entry: Entry,
    /// The height at which the output was found gone; `None` while it is
    /// there.
    gone: Option<u64>,
    /// For each side, whether the secret held was hashed in this run: one
    /// read from the file is only as good as its checksum, until a later
    /// seal is found to lead to it.
    proven: [bool; 2],
    /// Whether the keys, the starts and the value were compared with the
    /// output, in this run: an entry read from the file only says them.
    named: bool,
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

    /// The entries whose output is gone, and since which height.
    pub fn all_gone(&self) -> impl Iterator<Item = (OutPoint, u64)> + '_ {
        let gone = |(_, o): &(u64, OutPoint)| Some((*o, self.gone(o)?));
        self.leaving.iter().filter_map(gone)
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
        kept.proven[seal.side.at()] = !self.changes.reading;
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
        // While the file is read, an entry may come before the one it took the
        // place of has left: twice the room, whatever the file holds.
        if self.changes.reading && self.kept.len() >= self.limit.saturating_mul(2).max(1) {
            if let Some(&(_, least)) = self.by_value.first() {
                self.remove(&least);
            }
        }
        self.changes
            .add(|| Record::Entry(funding, Box::new(entry.clone())));
        self.by_value.insert((entry.value, funding));
        let kept = Kept {
            entry,
            gone: None,
            proven: [!self.changes.reading; 2],
            named: !self.changes.reading,
        };
        self.kept.insert(funding, Box::new(kept));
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

    /// The outputs of the next `most` entries after `after`.
    pub fn outputs(&self, after: Option<OutPoint>, most: usize) -> Vec<OutPoint> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let next = self.kept.range((from, Bound::Unbounded)).take(most);
        next.map(|(o, _)| *o).collect()
    }

    /// What another node is told, of the entries after `after`: `most` of
    /// them, and whether more follow. Not those whose output is gone, which
    /// nobody could check, nor those without any state given up. A side read
    /// from the file is left out until it is proven: a false one would be
    /// this node's fault for who reads it.
    pub fn told(&self, after: Option<OutPoint>, most: usize) -> (Vec<Told>, bool) {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut next = self
            .kept
            .range((from, Bound::Unbounded))
            .filter(|(_, k)| k.gone.is_none())
            .filter_map(|(o, k)| {
                let mut entry = k.entry.clone();
                for (latest, proven) in entry.latest.iter_mut().zip(k.proven) {
                    *latest = latest.filter(|_| proven);
                }
                let any = entry.latest.iter().any(Option::is_some);
                any.then(|| Told::new(*o, &entry))
            });
        let page: Vec<Told> = next.by_ref().take(most).collect();
        let more = !page.is_empty() && next.next().is_some();
        (page, more)
    }

    /// Brings entries in line with the chain: which of their outputs are
    /// `there`, the last block being at `tip`. An output first found gone is
    /// gone since that block. One known to be gone stays so since when it
    /// was, unless that was above `sure`, in a block that is no longer in the
    /// chain: then from now on. An entry may so stay longer than it had to,
    /// never less; but for a funding that a reorganization unmade, and that
    /// was made and spent again between two looks at the chain.
    fn follow(&mut self, outputs: &[OutPoint], there: &[bool], tip: u64, sure: u64) {
        for (o, there) in outputs.iter().zip(there) {
            let gone = match self.gone(o) {
                _ if *there => None,
                Some(since) if since <= sure.min(tip) => Some(since),
                _ => Some(tip),
            };
            self.mark(o, gone);
        }
    }

    /// Is there an entry that only the file tells of, its output having been
    /// gone at every look since the start? See [`settle`].
    pub fn hearsay(&self, funding: &OutPoint) -> bool {
        self.kept.get(funding).is_some_and(|kept| !kept.named)
    }

    /// The entry, if it was read from the file and not compared yet.
    fn unnamed(&self, funding: &OutPoint) -> Option<(Hash256, u64)> {
        let kept = self.kept.get(funding).filter(|kept| !kept.named)?;
        let lock = crate::policy::lock_hash_of(&kept.entry.condition());
        Some((lock, kept.entry.value))
    }

    /// What its output says of an entry of the file: kept if it is the same,
    /// else gone, and to be learned again.
    fn compared(&mut self, funding: &OutPoint, same: bool) {
        if !same {
            self.remove(funding);
        } else if let Some(kept) = self.kept.get_mut(funding) {
            kept.named = true;
        }
    }

    /// The secret held for a side, and the start of its chain, when it was
    /// read from the file and nothing has confirmed it in this run.
    pub fn unproven(&self, funding: &OutPoint, side: Side) -> Option<(u32, [u8; 32], Hash256)> {
        let kept = self.kept.get(funding)?;
        let (k, x) = kept.entry.latest(side)?;
        (!kept.proven[side.at()]).then_some((k, x, kept.entry.starts[side.at()]))
    }

    /// The first side to prove of the next page of entries after `after`, and
    /// where to look next: after that entry, or the page; `None` at the end.
    pub(super) fn to_prove(
        &self,
        after: Option<OutPoint>,
    ) -> (Option<(OutPoint, Side)>, Option<OutPoint>) {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let (mut last, mut before) = (None, after);
        for (o, kept) in self.kept.range((from, Bound::Unbounded)).take(PAGE) {
            let side = |s: &Side| !kept.proven[s.at()] && kept.entry.latest[s.at()].is_some();
            if let Some(side) = Side::BOTH.into_iter().find(side) {
                // This entry again: its other side may be to prove too.
                return (Some((*o, side)), before);
            }
            (last, before) = (Some(*o), Some(*o));
        }
        (None, last)
    }

    /// That secret was hashed down to its start: `right`, it stays; else the
    /// file was wrong, and the side has given up nothing that is known.
    pub fn judged(&mut self, funding: &OutPoint, side: Side, right: bool) {
        let Some(kept) = self.kept.get_mut(funding) else {
            return;
        };
        kept.proven[side.at()] = true;
        if right {
            return;
        }
        kept.entry.latest[side.at()] = None;
        let (entry, gone) = (kept.entry.clone(), kept.gone);
        self.changes
            .add(|| Record::Entry(*funding, Box::new(entry)));
        if let Some(since) = gone {
            self.changes.add(|| Record::Gone(*funding, since));
        }
    }

    /// Lets go of the entries whose time has come, the tip being at `tip`.
    pub(super) fn leave(&mut self, tip: u64) {
        while self.leaving.first().is_some_and(|(at, _)| *at <= tip) {
            if let Some((_, o)) = self.leaving.pop_first() {
                self.remove(&o);
            }
        }
    }
}

/// The table, whatever happened to a thread that held it: every change of it
/// is whole before the next begins, and it holds nothing that cannot be
/// learned again.
pub fn lock(table: &Mutex<Table>) -> MutexGuard<'_, Table> {
    table.lock().unwrap_or_else(|e| e.into_inner())
}

/// Brings the whole table in line with the chain: at each new tip, and at a
/// start, once the node has the chain of the network; before, it would find
/// every output missing. `sure` is the height up to which the chain is the
/// one it was at the last call: the fork of a reorganization, or anything
/// above the tip. The table is held for a page at a time.
pub fn settle(table: &Mutex<Table>, chain: &impl Outputs, sure: u64) {
    let mut after = None;
    loop {
        let page = lock(table).outputs(after, PAGE);
        if page.is_empty() {
            break;
        }
        after = page.last().copied();
        let (tip, there) = chain.there(&page);
        lock(table).follow(&page, &there, tip, sure);
        // Once in a run for each entry of the file whose output is there.
        for (o, _) in page.iter().zip(&there).filter(|(_, there)| **there) {
            let Some((lock_hash, value)) = lock(table).unnamed(o) else {
                continue;
            };
            if let Some(held) = chain.unspent(o).map(|held| held.output) {
                let same = (held.scheme, held.pubkey_hash, held.value.units())
                    == (SchemeId::Policy, lock_hash, value);
                lock(table).compared(o, same);
            }
        }
    }
    lock(table).leave(chain.tip());
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::Rng;
    use super::*;
    use crate::tx::TxOut;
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

    /// The output of channel `n` is found gone, or there, at that height.
    pub fn found(t: &mut Table, n: u64, there: bool, tip: u64) {
        t.follow(&[out(n)], &[there], tip, u64::MAX);
        t.leave(tip);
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
        found(&mut t, 1, false, 100);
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
        found(&mut t, 1, false, 101);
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
            found(&mut t, 7, false, 1_000);
            found(&mut t, 1, false, 1_000);
            assert_eq!(t.gone(&out(1)), Some(1_000));
            assert_eq!(t.gone(&out(2)), None);
            let mut height = 1_000;
            while t.get(&out(1)).is_some() {
                sound(&t);
                height += 1;
                assert!(height < 10_000, "it never leaves");
                found(&mut t, 1, false, height);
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
        found(&mut t, 1, false, 1_000);
        t.keep(out(1), entry(9, 3, 0), &THERE);
        // The deepest one a node accepts takes back blocks 1,000 to 1,719.
        for height in 1_001..1_720 {
            found(&mut t, 1, false, height);
        }
        assert_eq!(t.gone(&out(1)), Some(1_000));
        for height in 1_721..5_000 {
            found(&mut t, 1, true, height);
        }
        assert_eq!(t.get(&out(1)), Some(&*entry(9, 3, 0)));
        assert_eq!(t.gone(&out(1)), None);
        sound(&t);
        found(&mut t, 1, false, 5_000);
        assert_eq!(t.gone(&out(1)), Some(5_000));
        t.leave(5_000 + 720 + 1_439);
        assert_eq!(outputs(&t), [out(1)]);
        t.leave(5_000 + 720 + 1_440);
        assert_eq!(outputs(&t), []);
    }

    /// After a reorganization, a spend that is in the chain still, but was
    /// seen above the fork, may be in any later block of the new branch: it
    /// counts from now. One below the fork has not moved.
    #[test]
    fn a_spend_seen_above_the_fork_counts_again() {
        let mut t = Table::default();
        for n in [1, 2] {
            t.keep(out(n), entry(9, 1, 0), &THERE);
        }
        found(&mut t, 1, false, 1_000);
        found(&mut t, 2, false, 1_001);
        let both = [out(1), out(2)];
        t.follow(&both, &[false; 2], 1_600, 1_000);
        assert_eq!(both.map(|o| t.gone(&o)), [Some(1_000), Some(1_600)]);
        t.follow(&both, &[false; 2], 1_601, u64::MAX);
        assert_eq!(both.map(|o| t.gone(&o)), [Some(1_000), Some(1_600)]);
        sound(&t);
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
        let t = Mutex::new(t);
        settle(&t, &(&set, 1_000), u64::MAX);
        assert_eq!(
            state(&lock(&t)),
            [None, Some(900), None, Some(1_000), Some(1_000)]
        );
        // And the same start lets go of what has waited enough.
        settle(&t, &(&set, 900 + 720 + 1_440), u64::MAX);
        assert_eq!(outputs(&lock(&t)), [out(1), out(3), out(4), out(5)]);
        settle(&t, &(&set, 1_000 + 720 + 1_440), u64::MAX);
        assert_eq!(outputs(&lock(&t)), [out(1), out(3)]);
    }

    /// What changes nothing is not told to the file.
    #[test]
    fn what_did_not_change_is_not_written() {
        let mut t = Table::default();
        t.keep(out(1), entry(9, 1, 0), &THERE);
        found(&mut t, 1, false, 1_000);
        let gone = Record::Gone(out(1), 1_000);
        assert_eq!(pending(&t)[1..], [gone]);
        t.changes();
        found(&mut t, 1, false, 1_001);
        found(&mut t, 7, true, 1_001);
        t.keep(out(1), entry(9, 1, 0), &THERE);
        t.judged(&out(1), Side::Funder, true);
        t.judged(&out(7), Side::Funder, false);
        assert_eq!(pending(&t), []);
    }

    /// A table of several pages is compared whole, each entry once.
    #[test]
    fn every_page_of_the_table_is_compared() {
        let n = 2 * PAGE as u64 + 3;
        let mut t = Table::default();
        for n in 0..n {
            t.keep(out(n), entry(9, 1, 0), &THERE);
        }
        let t = Mutex::new(t);
        settle(&t, &All(false, 200), u64::MAX);
        let marks = state(&lock(&t));
        assert!(marks.iter().all(|(.., gone)| *gone == Some(200)));
        assert_eq!(marks.len() as u64, n);
        settle(&t, &All(true, 201), u64::MAX);
        assert!(state(&lock(&t)).iter().all(|(.., gone)| gone.is_none()));
    }

    /// A secret read from the file is trusted until somebody is to be
    /// punished on its word. Found wrong, the side starts again from nothing;
    /// the other side, and the fact that the output is gone, stay.
    #[test]
    fn a_secret_of_the_file_is_confirmed_or_forgotten() {
        let told = |gone: bool| {
            let mut all = vec![Record::Entry(out(1), entry(9, 3, 2))];
            all.extend(gone.then_some(Record::Gone(out(1), 50)));
            Table::read(5, all.into_iter())
        };
        let held = |t: &Table, side| t.unproven(&out(1), side).map(|(k, ..)| k);
        for gone in [false, true] {
            let mut t = told(gone);
            assert_eq!(held(&t, Side::Funder), Some(3));
            assert_eq!(held(&t, Side::Acceptor), Some(2));
            assert_eq!(held(&t, Side::Funder), Some(3), "until it is looked at");
            t.judged(&out(1), Side::Acceptor, true);
            assert_eq!(held(&t, Side::Acceptor), None);
            assert_eq!(t.get(&out(1)), Some(&*entry(9, 3, 2)));
            t.judged(&out(1), Side::Funder, false);
            assert_eq!(held(&t, Side::Funder), None);
            assert_eq!(t.get(&out(1)), Some(&*entry(9, 0, 2)));
            // The file says it too.
            let first = std::iter::once(Record::Entry(out(1), entry(9, 3, 2)));
            let again = Table::read(5, first.chain(t.changes().0));
            assert_eq!(state(&again), state(&t));
            assert_eq!(t.gone(&out(1)), gone.then_some(50));
        }
        // A later seal confirms the one it led to, and is proven itself; so
        // is what this run checked from the start.
        let mut t = told(false);
        t.keep(out(1), entry(9, 4, 0), &THERE);
        assert_eq!(held(&t, Side::Funder), None);
        assert_eq!(held(&t, Side::Acceptor), Some(2));
        t.keep(out(2), entry(9, 4, 1), &THERE);
        assert_eq!(t.unproven(&out(2), Side::Funder), None);
        assert_eq!(t.unproven(&out(3), Side::Funder), None);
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
    /// node accepts, looked at after each block or after several. Whatever
    /// happens, a channel whose funding is unspent has its entry, unmarked;
    /// and one whose funding is gone for good has none.
    #[test]
    fn the_table_follows_any_chain() {
        const FUNDINGS: usize = 6;
        /// The fundings there are at each height.
        struct There<'a>(&'a [[bool; FUNDINGS]]);
        impl Outputs for There<'_> {
            fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry> {
                let n = (0..FUNDINGS).find(|n| out(*n as u64) == *o)?;
                self.0.last()?[n].then(|| THERE.unspent(o)).flatten()
            }
            fn tip(&self) -> u64 {
                self.0.len() as u64 - 1
            }
        }
        let (mut returns, mut losses) = (0, 0);
        for seed in 0..12 {
            let mut rng = Rng(0xc4a1 + seed);
            let t = Mutex::new(Table::default());
            let mut chain = vec![[false; FUNDINGS]];
            // Since when each entry has been without its output.
            let mut away = [None; FUNDINGS];
            let mut kept = [false; FUNDINGS];
            for _ in 0..400 {
                let back = if rng.one_in(4) {
                    (rng.below(MAX_REORG_DEPTH + 1) as usize).min(chain.len() - 1)
                } else {
                    0
                };
                chain.truncate(chain.len() - back);
                let fork = chain.len() as u64 - 1;
                let most = if rng.one_in(3) { 900 } else { 3 };
                let more = back + 1 + rng.below(most) as usize;
                let mut looked = false;
                for left in (0..more).rev() {
                    let mut now = chain[chain.len() - 1];
                    let mut made = false;
                    if rng.one_in(60) {
                        // Made or spent; what is spent never comes back but
                        // by a reorganization.
                        let n = rng.below(FUNDINGS as u64) as usize;
                        let spent = chain.iter().rev().take(2_000).any(|there| there[n]);
                        if now[n] || !spent {
                            now[n] = !now[n];
                            made |= now[n];
                        }
                    }
                    chain.push(now);
                    // At each block, or only once in a while: but a funding
                    // made is seen before it is spent.
                    if left > 0 && !made && !rng.one_in(3) {
                        continue;
                    }
                    let sure = if looked || back == 0 { u64::MAX } else { fork };
                    looked = true;
                    let there = There(&chain);
                    settle(&t, &there, sure);
                    let n = rng.below(FUNDINGS as u64 * 8) as usize;
                    if n < FUNDINGS {
                        kept[n] |= lock(&t).keep(out(n as u64), entry(9, 1, 0), &there);
                    }
                    // What is held, after each look.
                    let t = lock(&t);
                    let tip = chain.len() as u64 - 1;
                    for n in 0..FUNDINGS {
                        if !kept[n] {
                            continue;
                        }
                        let o = out(n as u64);
                        if chain[tip as usize][n] {
                            assert!(t.get(&o).is_some(), "seed {seed}: lost");
                            assert_eq!(t.gone(&o), None);
                            returns += u32::from(away[n].take().is_some());
                            continue;
                        }
                        let since = *away[n].get_or_insert(tip);
                        if t.get(&o).is_some() {
                            assert!(tip.saturating_sub(since) < 4 * MAX_REORG_DEPTH + 2_016);
                            continue;
                        }
                        (kept[n], away[n]) = (false, None);
                        losses += 1;
                        // Never so soon that a fork could bring it back.
                        let last = chain.iter().rposition(|there| there[n]);
                        let depth = tip - last.map_or(0, |h| h as u64);
                        assert!(depth > MAX_REORG_DEPTH, "seed {seed}: {depth}");
                    }
                }
                sound(&lock(&t));
            }
        }
        assert!(returns > 0 && losses > 0, "nothing happened");
    }
}
