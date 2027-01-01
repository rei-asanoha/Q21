//! The old states that a node answers: where it looks for them, in what
//! order, and for how long.
//!
//! # From a missing output to a penalty
//!
//! The table ([`super::table`]) says which fundings are gone. For each, this
//! looks for the transaction that spent it, asks the entry for its answer
//! ([`super::penalty`]), and keeps the penalty as a [`Target`] until no
//! reorganization can change anything more. At each new tip every target is
//! given again to the pool of the node: one that is mined, or there already,
//! costs a lookup. So nothing has to follow what becomes of a penalty.
//!
//! The spender is found in the blocks, from the tip down, and only while an
//! entry misses its own: while no channel closes, no block is read. After a
//! stop it is the same work over the blocks of the stop, [`DEPTH`] at the
//! most: whoever published an older state has had the time to take its money.
//!
//! A node may not have the blocks (it started from a snapshot, or keeps few).
//! It then looks for the locks of all the states given up among the outputs
//! not spent: slow, and so last, and a quarter of the time at the most.
//!
//! # What is not kept
//!
//! Nothing of this is on the disk. A start finds it all again, from the
//! table and the chain. It belongs to one thread, and holds nothing of the
//! node while it works.

use super::penalty::{Spent, Target};
use super::table::{lock, Table};
use super::{Entry, Side};
use crate::channel::MAX_DELAY;
use crate::consensus::MAX_REORG_DEPTH;
use crate::hash::Hash256;
use crate::tx::{OutPoint, Transaction};
use crate::utxo::UtxoEntry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Instant;

/// How far under the tip a spender is looked for: as long as an entry stays
/// once its output is gone.
pub const DEPTH: u64 = MAX_REORG_DEPTH + MAX_DELAY as u64;

/// How many locks are looked for at a time: 20 ms of hashes, on a machine
/// that makes one in half a microsecond.
const LOCKS: usize = 8_192;

/// The search by lock rests this many times as long as it worked.
const REST: u32 = 3;

/// What a node has of the block at a height.
pub enum Body {
    Here(Vec<Transaction>),
    /// There is a block, and this node has only its header.
    Missing,
    /// The chain no longer goes so high.
    Above,
}

/// The chain of a node, as the tower reads it.
pub trait Ledger {
    fn body(&self, height: u64) -> Body;

    /// The outputs not spent that one of `locks` holds, with its place there.
    fn under(&self, locks: &[Hash256]) -> Vec<(usize, OutPoint, UtxoEntry)>;
}

/// What is known of an output that is gone.
struct Known {
    /// The height of what was found, or of the tip when nothing was: a
    /// reorganization below it makes it unknown again.
    height: u64,
    what: What,
}

enum What {
    /// Nothing to answer, whatever comes: a close agreed by both, or a
    /// funding that a reorganization unmade.
    Settled,
    /// A state of the channel, given up or not as far as is known, and for
    /// each side whether that was looked at: a later secret of the same chain
    /// gives the same answer. Without this, a channel that is spent, told one
    /// seal after the other, would stand before every other for ever.
    State(Spent, [bool; 2]),
    /// No lock of the states given up before these numbers was found.
    Searched([u32; 2]),
}

/// A search by lock that goes on.
struct Hunt {
    funding: OutPoint,
    entry: Entry,
    /// What is still to be looked for, for each side.
    next: [Option<(u32, [u8; 32])>; 2],
    /// Where to stop: these numbers were done before.
    done: [u32; 2],
}

/// The order of the work: one's own channels, then the nearest deadline.
type Turn = (bool, u64, OutPoint);

#[derive(Default)]
pub struct Tower {
    /// The tip at the last call of [`Tower::new_tip`].
    tip: Option<u64>,
    /// The heights to read, `(after, up to)`, the highest last.
    unread: Vec<(u64, u64)>,
    /// The highest block read whose body this node has not.
    missing: Option<u64>,
    /// The outputs gone whose spender is not known, and when they went; and
    /// those searched by lock that a later seal may answer.
    wanted: BTreeMap<OutPoint, u64>,
    known: BTreeMap<OutPoint, Known>,
    /// The states to answer.
    queue: BTreeSet<Turn>,
    hunt: Option<Hunt>,
    rested: Option<Instant>,
    targets: BTreeMap<OutPoint, Target>,
    /// The targets to give to the pool.
    giving: BTreeSet<Turn>,
    own: BTreeSet<OutPoint>,
    /// The old states answered since the start.
    answered: BTreeSet<OutPoint>,
}

impl Tower {
    /// The fundings of this node's own channels: answered before all others.
    pub fn own(&mut self, fundings: BTreeSet<OutPoint>) {
        self.own = fundings;
    }

    /// How many old states were answered since the start.
    pub fn answered(&self) -> usize {
        self.answered.len()
    }

    /// The chain has a new tip, and the table was told. `sure` is the height
    /// up to which the chain is the one of the last call: see
    /// [`super::table::settle`].
    pub fn new_tip(&mut self, tip: u64, sure: u64, table: &Mutex<Table>) {
        let floor = tip.saturating_sub(DEPTH);
        let before = self.tip.replace(tip);
        if sure < before.unwrap_or(0) {
            self.known.retain(|_, k| k.height <= sure);
            self.targets.retain(|_, t| t.height <= sure);
            self.hunt = None;
        }
        for (_, up_to) in &mut self.unread {
            *up_to = (*up_to).min(sure);
        }
        self.unread.push((before.map_or(0, |b| b.min(sure)), tip));
        for (after, _) in &mut self.unread {
            *after = (*after).max(floor);
        }
        self.unread.retain(|(after, up_to)| after < up_to);

        let gone: BTreeMap<OutPoint, u64> = lock(table).all_gone().collect();
        self.known.retain(|o, _| gone.contains_key(o));
        let long = |t: &Target| t.deadline.min(t.height + u64::from(MAX_DELAY));
        self.targets
            .retain(|_, t| tip <= long(t).saturating_add(MAX_REORG_DEPTH));
        let (known, targets) = (&self.known, &self.targets);
        let before = std::mem::replace(&mut self.wanted, gone);
        self.wanted.retain(|o, _| {
            (!known.contains_key(o) || before.contains_key(o)) && !targets.contains_key(o)
        });
        if let Some(hunt) = &self.hunt {
            if !self.wanted.contains_key(&hunt.funding) {
                self.hunt = None;
            }
        }
        self.queue.retain(|(_, _, o)| known.contains_key(o));
        self.giving = targets
            .iter()
            .map(|(o, t)| self.turn_of(o, t.deadline))
            .collect();
    }

    fn turn_of(&self, funding: &OutPoint, deadline: u64) -> Turn {
        (!self.own.contains(funding), deadline, *funding)
    }

    /// The table has learned a later state of a channel.
    pub fn learned(&mut self, funding: &OutPoint, table: &Mutex<Table>) {
        if self.targets.contains_key(funding) {
            return;
        }
        let Some(entry) = lock(table).get(funding).cloned() else {
            return;
        };
        self.consider(*funding, &entry);
    }

    /// Puts a state found in the queue, if its entry may answer it.
    fn consider(&mut self, funding: OutPoint, entry: &Entry) {
        let Some(known) = self.known.get(&funding) else {
            return;
        };
        match &known.what {
            What::State(spent, done) if entry.may_answer(spent, done) => {
                let deadline = spent.height.saturating_add(entry.delay().into());
                let turn = self.turn_of(&funding, deadline);
                self.queue.insert(turn);
            }
            // To be looked for again, above what was done.
            What::Searched(_) => {
                self.wanted.insert(funding, known.height);
            }
            _ => {}
        }
    }

    /// One step of the work, short of nothing that is urgent: a block read,
    /// and a state answered. `false` if there was nothing to do.
    pub fn work(
        &mut self,
        table: &Mutex<Table>,
        chain: &impl Ledger,
        clock: impl Fn() -> Instant,
    ) -> bool {
        let read = self.read_one(table, chain);
        let judged = self.answer_one(table);
        // Without anything else to do only: it is the longest, by far.
        read || judged || self.look_by_lock(table, chain, clock)
    }

    /// When the search by lock goes on, if there is one.
    pub fn wake(&self) -> Option<Instant> {
        self.hunt.as_ref().and(self.rested)
    }

    /// Reads the highest block not read yet, if an output misses its spender.
    fn read_one(&mut self, table: &Mutex<Table>, chain: &impl Ledger) -> bool {
        if self.wanted.is_empty() {
            self.unread.clear();
            return false;
        }
        let Some((after, up_to)) = self.unread.last_mut() else {
            return false;
        };
        let height = *up_to;
        *up_to -= 1;
        if up_to == after {
            self.unread.pop();
        }
        let txs = match chain.body(height) {
            Body::Here(txs) => txs,
            Body::Missing => {
                self.missing = self.missing.max(Some(height));
                return true;
            }
            Body::Above => return true,
        };
        for tx in &txs {
            for input in &tx.inputs {
                let funding = input.prev_out;
                if self.wanted.remove(&funding).is_none() {
                    continue;
                }
                let Some(entry) = lock(table).get(&funding).cloned() else {
                    continue;
                };
                let what = match entry.read_spend(tx, height) {
                    Some(spent) => What::State(spent, [false; 2]),
                    None => What::Settled,
                };
                self.known.insert(funding, Known { height, what });
                self.consider(funding, &entry);
            }
        }
        true
    }

    /// Answers the first state of the queue.
    fn answer_one(&mut self, table: &Mutex<Table>) -> bool {
        let Some((_, _, funding)) = self.queue.pop_first() else {
            return false;
        };
        let (entry, sure) = {
            let table = lock(table);
            let sure = Side::BOTH.map(|side| table.unproven(&funding, side).is_none());
            (table.get(&funding).cloned(), sure)
        };
        let known = self.known.get_mut(&funding).map(|k| &mut k.what);
        if let (Some(entry), Some(What::State(spent, done))) = (entry, known) {
            let target = entry.answer(spent, &mut 0);
            for side in Side::BOTH {
                // A secret read from the file may be wrong, and another come.
                done[side as usize] |= sure[side as usize] && entry.number(side) >= spent.k;
            }
            if let Some(target) = target {
                self.found(funding, target);
            }
        }
        true
    }

    fn found(&mut self, funding: OutPoint, target: Target) {
        self.giving.insert(self.turn_of(&funding, target.deadline));
        self.answered.insert(target.output);
        self.targets.insert(funding, target);
    }

    /// The outputs whose spender is in no block that this node can read: if
    /// some block of the time could not be read, their locks are looked for;
    /// else there is no spender, and a reorganization unmade the funding.
    fn look_by_lock(
        &mut self,
        table: &Mutex<Table>,
        chain: &impl Ledger,
        clock: impl Fn() -> Instant,
    ) -> bool {
        let tip = self.tip.unwrap_or(0);
        if self.hunt.is_none() {
            // One found gone in a block above the tip told here is for the
            // next call of `new_tip`.
            let ready = |since: u64| since <= tip;
            let blind = self.missing.is_some_and(|h| h > tip.saturating_sub(DEPTH));
            if !blind {
                let known = &mut self.known;
                self.wanted.retain(|o, since| {
                    let settled = ready(*since) && !known.contains_key(o);
                    if settled {
                        let (height, what) = (tip, What::Settled);
                        known.insert(*o, Known { height, what });
                    }
                    !settled
                });
            }
            let all = self.wanted.iter().filter(|(_, since)| ready(**since));
            let first = all.map(|(o, since)| self.turn_of(o, *since)).min();
            let Some((_, _, funding)) = first else {
                return false;
            };
            let Some(entry) = lock(table).get(&funding).cloned() else {
                self.wanted.remove(&funding);
                return true;
            };
            self.start_hunt(funding, entry);
        }
        let began = clock();
        if self.rested.is_some_and(|at| began < at) {
            return false;
        }
        self.hunt_on(table, chain, tip);
        let now = clock();
        self.rested = Some(now + now.saturating_duration_since(began) * REST);
        true
    }

    fn start_hunt(&mut self, funding: OutPoint, entry: Entry) {
        let done = match self.known.get(&funding).map(|k| &k.what) {
            Some(What::Searched(done)) => *done,
            _ => [0; 2],
        };
        self.hunt = Some(Hunt {
            funding,
            next: Side::BOTH.map(|side| entry.latest(side)),
            entry,
            done,
        });
    }

    /// Looks for the next locks of the search that goes on.
    fn hunt_on(&mut self, table: &Mutex<Table>, chain: &impl Ledger, tip: u64) {
        let Some(hunt) = &mut self.hunt else {
            return;
        };
        let mut old = Vec::with_capacity(LOCKS);
        for side in Side::BOTH {
            let (next, done) = (&mut hunt.next[side as usize], hunt.done[side as usize]);
            let mut states = hunt.entry.given_up_from(side, *next);
            let room = LOCKS - old.len();
            old.extend(states.by_ref().take_while(|o| o.k > done).take(room));
            *next = states.rest().filter(|(k, _)| *k > done);
        }
        let locks: Vec<Hash256> = old.iter().map(|o| o.lock).collect();
        // Anybody can pay to a lock. The old state is there, and whatever is
        // beside it and worth more goes to the same person.
        let most = chain.under(&locks).into_iter();
        let most = most.max_by_key(|(_, o, held)| (held.output.value, *o));
        let (funding, over) = (hunt.funding, hunt.next.iter().all(Option::is_none));
        if let Some((at, output, held)) = most {
            let target = hunt
                .entry
                .answer_to(&old[at], output, &held.output, held.height);
            self.found(funding, target);
        } else if over {
            let height = tip;
            let done = Side::BOTH.map(|s| hunt.entry.number(s));
            let what = What::Searched(done);
            self.known.insert(funding, Known { height, what });
            // A later seal may have come while this went on.
            let now = lock(table)
                .get(&funding)
                .map(|e| Side::BOTH.map(|s| e.number(s)));
            if now.is_some_and(|now| now != done) {
                self.hunt = None;
                return;
            }
        } else {
            return;
        }
        self.wanted.remove(&funding);
        self.hunt = None;
    }

    /// The next `most` penalties for the pool. Each is given when it is
    /// found, and again at each new tip.
    pub fn give(&mut self, most: usize) -> Vec<Target> {
        let mut out = Vec::new();
        while out.len() < most {
            let Some((_, _, funding)) = self.giving.pop_first() else {
                break;
            };
            out.extend(self.targets.get(&funding).cloned());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::penalty::tests::{given_up, state, waiting, CAP};
    use super::super::table::settle;
    use super::super::tests::Rng;
    use super::super::Outputs;
    use super::*;
    use crate::amount::Amount;
    use crate::channel::txbuild::{self, ACCEPTOR, FUNDER};
    use crate::utxo::UtxoSet;
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    const BALANCE: [u64; 2] = [CAP - 9_000_000, 9_000_000];
    const D: u16 = 144;

    /// A chain whose blocks can be undone and whose bodies can be missing,
    /// with the table and the tower of a node that looks at it.
    struct Lab {
        blocks: RefCell<Vec<Vec<Transaction>>>,
        /// What each block spent.
        undo: Vec<Vec<(OutPoint, UtxoEntry)>>,
        utxo: UtxoSet,
        missing: BTreeSet<u64>,
        /// The lowest tip since the last look.
        lowest: u64,
        table: Mutex<Table>,
        tower: Tower,
        now: Cell<Instant>,
        read: Cell<usize>,
        locks: Cell<usize>,
    }

    impl Outputs for Lab {
        fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry> {
            self.utxo.get(o).copied()
        }
        fn tip(&self) -> u64 {
            self.blocks.borrow().len() as u64
        }
    }

    impl Ledger for Lab {
        fn body(&self, height: u64) -> Body {
            self.read.set(self.read.get() + 1);
            if self.missing.contains(&height) {
                return Body::Missing;
            }
            match self.blocks.borrow().get(height as usize - 1) {
                Some(txs) => Body::Here(txs.clone()),
                None => Body::Above,
            }
        }
        fn under(&self, locks: &[Hash256]) -> Vec<(usize, OutPoint, UtxoEntry)> {
            self.locks.set(self.locks.get() + locks.len());
            let of = |(i, l)| {
                self.utxo
                    .outputs_of(l)
                    .into_iter()
                    .map(move |(o, e)| (i, o, e))
            };
            locks.iter().enumerate().flat_map(of).collect()
        }
    }

    fn funding(n: u64) -> OutPoint {
        let mut id = [0xf0; 32];
        id[..8].copy_from_slice(&n.to_be_bytes());
        OutPoint {
            txid: Hash256(id),
            index: 0,
        }
    }

    /// How long a side of the channel `c` waits. All have the same keys and
    /// the same secrets: this alone makes the locks of each its own.
    fn delay(c: u64) -> u16 {
        D + c as u16
    }

    /// What `holder` publishes: its state `n` of the channel `c`.
    fn old(c: u64, holder: usize, n: u64) -> Transaction {
        old_after(delay(c), c, holder, n)
    }

    fn old_after(delay: u16, c: u64, holder: usize, n: u64) -> Transaction {
        state(&waiting(delay), funding(c), (holder, n), BALANCE, 20_000).tx
    }

    fn agreed(c: u64) -> Transaction {
        let to = [Hash256([7; 32]); 2];
        let close = waiting(delay(c)).cooperative_close(funding(c), BALANCE, 20_000, to, FUNDER);
        close.tx
    }

    impl Lab {
        fn new() -> Lab {
            let mut lab = Lab {
                blocks: RefCell::default(),
                undo: Vec::new(),
                utxo: UtxoSet::new(),
                missing: BTreeSet::new(),
                lowest: u64::MAX,
                table: Mutex::default(),
                tower: Tower::default(),
                now: Cell::new(Instant::now()),
                read: Cell::new(0),
                locks: Cell::new(0),
            };
            lab.mine_empty(3);
            lab
        }

        /// A channel open since the first block, whose sides gave up these
        /// states.
        fn open(&mut self, c: u64, latest: [u32; 2]) {
            self.open_waiting(delay(c), c, latest);
        }

        fn open_waiting(&mut self, delay: u16, c: u64, latest: [u32; 2]) {
            let p = waiting(delay);
            let (output, height, is_coinbase) = (p.funding_output(), 1, false);
            let held = UtxoEntry {
                output,
                height,
                is_coinbase,
            };
            self.utxo.insert(funding(c), held);
            self.hear(delay, c, latest);
        }

        /// The table learns these states, and the tower of it.
        fn hear(&mut self, delay: u16, c: u64, latest: [u32; 2]) -> bool {
            let entry = Box::new(given_up(&waiting(delay), latest));
            let learned = lock(&self.table).keep(funding(c), entry, &(&self.utxo, self.tip()));
            if learned {
                self.tower.learned(&funding(c), &self.table);
            }
            learned
        }

        fn mine(&mut self, txs: &[Transaction]) {
            let height = self.tip() + 1;
            let mut spent = Vec::new();
            for tx in txs {
                let o = tx.inputs[0].prev_out;
                spent.push((o, self.utxo.remove(&o).expect("an output to spend")));
                for (index, output) in (0..).zip(&tx.outputs) {
                    let (txid, output, is_coinbase) = (tx.txid(), *output, false);
                    let held = UtxoEntry {
                        output,
                        height,
                        is_coinbase,
                    };
                    self.utxo.insert(OutPoint { txid, index }, held);
                }
            }
            self.undo.push(spent);
            self.blocks.borrow_mut().push(txs.to_vec());
        }

        fn mine_empty(&mut self, n: u64) {
            (0..n).for_each(|_| self.mine(&[]));
        }

        fn undo(&mut self, blocks: usize) {
            for _ in 0..blocks {
                let txs = self.blocks.borrow_mut().pop().unwrap();
                for tx in txs.iter().rev() {
                    for index in 0..tx.outputs.len() as u32 {
                        let txid = tx.txid();
                        self.utxo.remove(&OutPoint { txid, index });
                    }
                }
                for (o, held) in self.undo.pop().unwrap() {
                    self.utxo.insert(o, held);
                }
            }
            self.lowest = self.lowest.min(self.tip());
        }

        /// The node looks at the chain, and is told of no more than it has.
        fn told(&mut self) {
            let sure = std::mem::replace(&mut self.lowest, u64::MAX);
            let table = std::mem::take(&mut self.table);
            settle(&table, self, sure);
            self.tower.new_tip(self.tip(), sure, &table);
            self.table = table;
        }

        /// Works until nothing is left, and says what goes to the pool.
        fn work(&mut self) -> Vec<Target> {
            let mut tower = std::mem::take(&mut self.tower);
            let mut out = Vec::new();
            loop {
                // Time enough for any rest.
                self.now.set(self.now.get() + Duration::from_secs(3_600));
                let busy = tower.work(&self.table, self, || self.now.get());
                out.extend(tower.give(100));
                if !busy {
                    break;
                }
            }
            self.tower = tower;
            out
        }

        fn look(&mut self) -> Vec<Target> {
            self.told();
            self.work()
        }

        /// A node that starts again: the table is all it has.
        fn restart(&mut self) {
            self.tower = Tower::default();
            self.read.set(0);
            self.locks.set(0);
        }
    }

    /// The channels answered, in order.
    fn of(targets: &[Target], txs: &[(u64, &Transaction)]) -> Vec<u64> {
        let find = |t: &Target| {
            let c = txs.iter().find(|(_, tx)| tx.txid() == t.output.txid);
            c.expect("a penalty for a state that nobody published").0
        };
        targets.iter().map(find).collect()
    }

    /// An old state of either side is answered when its block comes; the last
    /// state, an agreed close and a channel that stays are not. No block is
    /// read while no channel closes.
    #[test]
    fn an_old_state_is_answered_at_its_block() {
        let mut lab = Lab::new();
        (1..=5).for_each(|c| lab.open(c, [6, 6]));
        assert!(lab.look().is_empty());
        lab.mine_empty(50);
        assert!(lab.look().is_empty());
        assert_eq!(lab.read.get(), 0, "a block was read for nothing");

        let (a, b) = (old(1, FUNDER, 2), old(2, ACCEPTOR, 5));
        lab.mine(&[a.clone(), old(3, FUNDER, 6), agreed(4), b.clone()]);
        let found = lab.look();
        let mut who = of(&found, &[(1, &a), (2, &b)]);
        who.sort_unstable();
        assert_eq!(who, [1, 2]);
        assert_eq!(lab.read.get(), 1);
        let deadline = |c| 54 + u64::from(delay(c));
        let mut when: Vec<u64> = found.iter().map(|t| t.deadline).collect();
        when.sort_unstable();
        assert_eq!(when, [deadline(1), deadline(2)]);
        assert_eq!(lab.tower.answered(), 2);
        for t in found {
            lab.mine(&[t.penalty]);
        }
    }

    /// After a stop, the blocks are read from the tip down, until every output
    /// gone has its spender and no further.
    #[test]
    fn a_node_that_was_off_finds_what_it_missed() {
        let mut lab = Lab::new();
        (1..=3).for_each(|c| lab.open(c, [6, 6]));
        lab.look();
        lab.restart();
        let (a, b) = (old(1, FUNDER, 2), old(2, ACCEPTOR, 0));
        lab.mine(std::slice::from_ref(&a));
        lab.mine_empty(40);
        lab.mine(std::slice::from_ref(&b));
        lab.mine_empty(9);
        let who = of(&lab.look(), &[(1, &a), (2, &b)]);
        assert_eq!(who, [2, 1], "as they are read");
        assert_eq!(lab.read.get(), 51);
    }

    /// No block is read deeper than it can serve, and an output gone without
    /// any spender stays so, at no more cost.
    #[test]
    fn the_search_has_a_floor() {
        let mut lab = Lab::new();
        lab.open(1, [6, 6]);
        lab.look();
        lab.restart();
        lab.mine_empty(DEPTH + 500);
        lab.utxo.remove(&funding(1));
        assert!(lab.look().is_empty());
        assert_eq!(lab.read.get() as u64, DEPTH);
        lab.mine_empty(1);
        assert!(lab.look().is_empty());
        assert_eq!(lab.read.get() as u64, DEPTH);
    }

    /// One's own channels first, then whoever has the least time left.
    #[test]
    fn the_nearest_deadline_comes_first() {
        let mut lab = Lab::new();
        let delays = [(1, 300), (2, 20), (3, 2_000), (4, 144)];
        for (c, delay) in delays {
            lab.open_waiting(delay, c, [6, 6]);
        }
        lab.look();
        lab.tower.own(BTreeSet::from([funding(3)]));
        let txs = delays.map(|(c, delay)| (c, old_after(delay, c, FUNDER, 1)));
        lab.mine(&txs.clone().map(|(_, tx)| tx));
        let refs = txs.each_ref().map(|(c, tx)| (*c, tx));
        assert_eq!(of(&lab.look(), &refs), [3, 2, 4, 1]);
        // Given again in that order too, all at once.
        lab.mine_empty(1);
        lab.told();
        assert_eq!(of(&lab.tower.give(10), &refs), [3, 2, 4, 1]);
    }

    /// A penalty is given again at each new tip, the same to the byte, until
    /// no reorganization can undo it.
    #[test]
    fn a_penalty_is_given_again_until_nothing_can_change() {
        let mut lab = Lab::new();
        lab.open(1, [6, 6]);
        lab.look();
        lab.mine(&[old(1, FUNDER, 2)]);
        let first = lab.look();
        assert_eq!(first.len(), 1);
        assert!(lab.work().is_empty(), "twice at one tip");
        lab.mine(&[first[0].penalty.clone()]);
        let last = first[0].deadline + MAX_REORG_DEPTH;
        while lab.tip() < last {
            assert_eq!(lab.look(), first, "{}", lab.tip());
            lab.mine_empty(1);
        }
        assert_eq!(lab.look(), first);
        lab.mine_empty(1);
        assert!(lab.look().is_empty());
        assert_eq!(lab.read.get(), 1);
    }

    /// The old state is undone and comes back in another block: it is
    /// answered there, its deadline later. Undone for good, it is forgotten.
    #[test]
    fn a_reorganization_through_the_old_state() {
        let mut lab = Lab::new();
        lab.open(1, [6, 6]);
        lab.look();
        let cheat = old(1, FUNDER, 2);
        lab.mine(std::slice::from_ref(&cheat));
        let first = lab.look();
        lab.mine(&[first[0].penalty.clone()]);
        lab.mine_empty(1);
        lab.look();

        lab.undo(3);
        lab.mine_empty(2);
        assert!(lab.look().is_empty(), "the funding is back");
        lab.mine(&[cheat]);
        let again = lab.look();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].penalty, first[0].penalty);
        assert_eq!(again[0].deadline, first[0].deadline + 2);

        lab.undo(1);
        lab.mine(&[agreed(1)]);
        assert!(lab.look().is_empty());
    }

    /// A reorganization deep enough to unmake the funding, and the coins of it
    /// spent elsewhere: there is no channel any more, and nothing to answer.
    /// What was paid in it is lost, as in any channel.
    #[test]
    fn a_funding_unmade_has_nothing_to_answer() {
        let mut lab = Lab::new();
        let (coin, output) = (funding(99), txbuild::key_output(Hash256([5; 32]), CAP));
        let (height, is_coinbase) = (1, false);
        let held = UtxoEntry {
            output,
            height,
            is_coinbase,
        };
        lab.utxo.insert(coin, held);
        let mut open = agreed(1);
        open.inputs[0].prev_out = coin;
        let mut elsewhere = open.clone();
        open.outputs = vec![waiting(D).funding_output()];
        elsewhere.outputs = vec![output];
        let made = OutPoint {
            txid: open.txid(),
            index: 0,
        };
        lab.mine(std::slice::from_ref(&open));
        lab.mine_empty(6);
        let entry = Box::new(given_up(&waiting(D), [6, 6]));
        assert!(lock(&lab.table).keep(made, entry, &(&lab.utxo, lab.tip())));
        lab.look();
        lab.undo(7);
        lab.mine(&[elsewhere]);
        lab.mine_empty(8);
        assert!(lab.look().is_empty());
        let read = lab.read.get();
        lab.mine_empty(3);
        assert!(lab.look().is_empty());
        assert_eq!(lab.read.get(), read, "looked for again");
        assert!(!lab.utxo.contains(&made));
    }

    /// The branch that wins has the old state too, lower than the tip there
    /// was: its blocks are read from the fork on, not from that tip.
    #[test]
    fn an_old_state_under_the_tip_of_before_is_found() {
        let mut lab = Lab::new();
        lab.open(1, [6, 6]);
        lab.mine_empty(6);
        lab.look();
        let cheat = old(1, FUNDER, 2);
        lab.undo(4);
        lab.mine(std::slice::from_ref(&cheat));
        lab.mine_empty(1);
        assert!(lab.tip() < 9);
        let found = lab.look();
        assert_eq!(of(&found, &[(1, &cheat)]), [1]);
        assert_eq!(found[0].deadline, 6 + u64::from(delay(1)));
    }

    /// A reorganization in the middle of a reading: what is left of the
    /// branch undone is not read, and no height is read twice.
    #[test]
    fn a_reading_goes_on_through_a_reorganization() {
        let mut lab = Lab::new();
        lab.open(1, [6, 6]);
        lab.look();
        lab.restart();
        lab.mine(&[agreed(1)]);
        lab.mine_empty(20);
        lab.told();
        let mut tower = std::mem::take(&mut lab.tower);
        let now = Instant::now();
        (0..3).for_each(|_| assert!(tower.work(&lab.table, &lab, || now)));
        lab.tower = tower;
        lab.undo(10);
        lab.mine_empty(4);
        assert!(lab.look().is_empty());
        // Three of before, then from 18 down to 4, where the spender is.
        assert_eq!((lab.tip(), lab.read.get()), (18, 3 + 15));
    }

    /// A channel that is spent, by a state that answers to no secret, and told
    /// one seal before each turn: it is looked at once for each side, and a
    /// real old state behind it does not wait.
    #[test]
    fn a_dead_channel_that_is_fed_holds_back_nobody() {
        let mut lab = Lab::new();
        lab.open_waiting(5, 1, [3, 3]);
        lab.open(2, [6, 6]);
        lab.look();
        let mut dead = old_after(5, 1, FUNDER, 1);
        dead.outputs[0].pubkey_hash = Hash256([8; 32]);
        lab.mine(&[dead]);
        assert!(lab.look().is_empty());
        let cheat = old(2, FUNDER, 1);
        lab.mine(std::slice::from_ref(&cheat));
        lab.told();
        let (mut found, now) = (Vec::new(), Instant::now());
        for k in 4..12 {
            lab.hear(5, 1, [k, k]);
            let mut tower = std::mem::take(&mut lab.tower);
            tower.work(&lab.table, &lab, || now);
            found.extend(tower.give(9));
            lab.tower = tower;
        }
        assert_eq!(of(&found, &[(2, &cheat)]), [2]);
    }

    /// Only the penalty is undone: it is given again at once.
    #[test]
    fn a_reorganization_through_the_penalty() {
        let mut lab = Lab::new();
        lab.open(1, [6, 6]);
        lab.look();
        lab.mine(&[old(1, FUNDER, 2)]);
        let first = lab.look();
        lab.mine(&[first[0].penalty.clone()]);
        lab.look();
        lab.undo(1);
        lab.mine_empty(2);
        assert_eq!(lab.look(), first);
    }

    /// The seal that answers comes after the old state.
    #[test]
    fn a_later_seal_answers_at_once() {
        let mut lab = Lab::new();
        lab.open(1, [3, 3]);
        lab.look();
        let cheat = old(1, FUNDER, 4);
        lab.mine(std::slice::from_ref(&cheat));
        assert!(lab.look().is_empty());
        assert!(lab.hear(delay(1), 1, [4, 9]));
        assert!(lab.work().is_empty(), "state 4 is given up by the secret 5");
        assert!(lab.hear(delay(1), 1, [5, 9]));
        assert_eq!(of(&lab.work(), &[(1, &cheat)]), [1]);
        assert_eq!(lab.read.get(), 1);
    }

    /// Without the body of the block, the lock of the old state is found among
    /// the outputs, in front of what others pay to that lock; and a later
    /// seal goes on from where the search stopped.
    #[test]
    fn a_node_without_the_block_looks_by_lock() {
        let mut lab = Lab::new();
        lab.open(1, [6, 1_000]);
        lab.open(2, [6, 6]);
        lab.look();
        lab.restart();
        let (a, b) = (old(1, ACCEPTOR, 20), old(2, FUNDER, 8));
        lab.mine(&[a.clone(), b.clone()]);
        lab.missing.insert(lab.tip());
        let mut small = a.outputs[0];
        small.value = Amount::from_units(30_000);
        let (height, is_coinbase) = (4, false);
        let held = UtxoEntry {
            output: small,
            height,
            is_coinbase,
        };
        lab.utxo.insert(funding(77), held);
        lab.mine_empty(5);
        let found = lab.look();
        assert_eq!(of(&found, &[(1, &a), (2, &b)]), [1]);
        assert_eq!(found[0].deadline, 4 + u64::from(delay(1)));
        let same = given_up(&waiting(delay(1)), [6, 1_000]);
        let same = same.answer(&same.read_spend(&a, 4).unwrap(), &mut 0);
        assert_eq!(Some(&found[0]), same.as_ref());

        let before = lab.locks.get();
        assert!(before <= 1_006 + 12);
        assert!(lab.hear(delay(2), 2, [9, 6]));
        assert_eq!(of(&lab.work(), &[(2, &b)]), [2]);
        assert_eq!(lab.locks.get() - before, 3, "7, 8 and 9");
    }

    /// Seals that come while a search by lock goes on, of its channel or of
    /// another: none is forgotten.
    #[test]
    fn a_seal_that_comes_during_a_search_is_not_lost() {
        let mut lab = Lab::new();
        (1..=2).for_each(|c| lab.open(c, [1, 6]));
        lab.look();
        lab.restart();
        let txs = [(1, old(1, FUNDER, 9_500)), (2, old(2, FUNDER, 7))];
        lab.mine(&txs.clone().map(|(_, tx)| tx));
        lab.missing.insert(lab.tip());
        assert!(lab.look().is_empty());
        // More locks than it looks for at a time.
        assert!(lab.hear(delay(1), 1, [9_000, 6]));
        let mut tower = std::mem::take(&mut lab.tower);
        let later = lab.now.get() + Duration::from_secs(3_600);
        assert!(tower.look_by_lock(&lab.table, &lab, || later));
        assert!(tower.hunt.is_some(), "the search is over");
        lab.tower = tower;
        assert!(lab.hear(delay(1), 1, [9_501, 6]) && lab.hear(delay(2), 2, [8, 6]));
        // And a block comes before they are looked at.
        lab.mine_empty(1);
        lab.told();
        let mut who = of(&lab.work(), &txs.each_ref().map(|(c, tx)| (*c, tx)));
        who.sort_unstable();
        assert_eq!(who, [1, 2]);
    }

    /// The search by lock works a quarter of the time.
    #[test]
    fn the_search_by_lock_rests() {
        let mut lab = Lab::new();
        lab.open(1, [200_000, 0]);
        lab.look();
        lab.restart();
        lab.mine(&[agreed(1)]);
        lab.missing.insert(lab.tip());
        lab.told();
        let start = lab.now.get();
        let (now, mut slices) = (Cell::new(start), 0);
        let mut tower = std::mem::take(&mut lab.tower);
        // Each look at the clock takes half a second; two in a slice.
        let clock = || {
            now.set(now.get() + Duration::from_millis(500));
            now.get()
        };
        assert!(tower.read_one(&lab.table, &lab));
        for _ in 0..40 {
            slices += u32::from(tower.look_by_lock(&lab.table, &lab, clock));
        }
        let (worked, all) = (slices * 500, now.get() - start);
        assert_eq!(
            slices, 14,
            "one look in three: half a second each, and one of work"
        );
        assert!(4 * worked <= all.as_millis() as u32 + 1_500, "{all:?}");
    }

    /// A block comes between the look at the tip and the one at the outputs:
    /// what is gone since is not taken for a funding without spender.
    #[test]
    fn a_block_between_two_looks_is_not_missed() {
        let mut lab = Lab::new();
        lab.open(1, [6, 6]);
        lab.look();
        let (seen, cheat) = (lab.tip(), old(1, FUNDER, 2));
        lab.mine_empty(1);
        lab.mine(std::slice::from_ref(&cheat));
        settle(&lab.table, &(&lab.utxo, lab.tip()), u64::MAX);
        lab.tower.new_tip(seen + 1, u64::MAX, &lab.table);
        assert!(lab.work().is_empty());
        assert_eq!(of(&lab.look(), &[(1, &cheat)]), [1]);
    }

    /// Whatever the chain does and whenever the seals come, the old states
    /// that can be answered are, and nothing else is: compared with what a
    /// reading of the whole chain says.
    #[test]
    fn the_tower_agrees_with_the_whole_chain() {
        let mut seen = 0;
        for seed in 0..60 {
            let mut rng = Rng(0x70_3e5 + seed);
            let mut lab = Lab::new();
            let channels = 1 + rng.below(6);
            let mut latest = vec![[0u32; 2]; channels as usize];
            for c in 0..channels {
                latest[c as usize] = [0; 2].map(|_| 1 + rng.below(6) as u32);
                lab.open(c, latest[c as usize]);
            }
            let mut last: Vec<Target> = Vec::new();
            for _ in 0..60 {
                match rng.below(11) {
                    0..=3 => {
                        let c = rng.below(channels);
                        let n = rng.below(10);
                        let side = rng.below(2) as usize;
                        let tx = match rng.below(6) {
                            0 => agreed(c),
                            _ => old(c, side, n),
                        };
                        if lab.utxo.contains(&funding(c)) {
                            lab.mine(&[tx]);
                        }
                    }
                    4 => lab.mine_empty(1 + rng.below(3)),
                    5 => lab.undo(rng.below(lab.tip().min(5)) as usize),
                    6 if rng.one_in(2) => {
                        lab.missing.insert(lab.tip());
                    }
                    6 => lab.restart(),
                    7 | 8 => {
                        let c = rng.below(channels);
                        let at = &mut latest[c as usize][rng.below(2) as usize];
                        *at += rng.below(4) as u32;
                        lab.hear(delay(c), c, latest[c as usize]);
                    }
                    9 => {
                        let there = last.iter().find(|t| lab.utxo.contains(&t.output));
                        if let Some(tx) = there.map(|t| t.penalty.clone()) {
                            lab.mine(&[tx]);
                        }
                    }
                    _ => {
                        let _ = lab.look();
                    }
                }
                if !rng.one_in(3) {
                    continue;
                }
                lab.look();
                lab.told();
                last = lab.tower.give(1_000);
                let there = |o: &OutPoint| lab.utxo.contains(o);
                let given = last.iter().map(|t| t.output).filter(there);
                let given: BTreeSet<OutPoint> = given.collect();
                let mut expected = BTreeSet::new();
                for (txs, height) in lab.blocks.borrow().iter().zip(1..) {
                    for tx in txs {
                        let c = tx.inputs[0].prev_out;
                        let Some(entry) = lock(&lab.table).get(&c).cloned() else {
                            continue;
                        };
                        let spent = entry.read_spend(tx, height);
                        let t = spent.and_then(|s| entry.answer(&s, &mut 0));
                        expected.extend(t.map(|t| t.output).filter(there));
                    }
                }
                seen += expected.len();
                assert_eq!(given, expected, "seed {seed}");
            }
        }
        assert!(seen > 500, "{seen}: the test does not test");
    }

    /// Two thousand old states in a few blocks, by hand: how long they take.
    #[test]
    #[ignore = "a measure"]
    fn measure_a_storm() {
        let mut lab = Lab::new();
        (0..2_000).for_each(|c| lab.open(c, [1_000, 1_000]));
        lab.look();
        let txs: Vec<Transaction> = (0..2_000).map(|c| old(c, c as usize % 2, 0)).collect();
        txs.chunks(290).for_each(|block| lab.mine(block));
        let start = Instant::now();
        let found = lab.look();
        println!("2000 old states, 1000 given up: {:?}", start.elapsed());
        assert_eq!(found.len(), 2_000);
    }
}
