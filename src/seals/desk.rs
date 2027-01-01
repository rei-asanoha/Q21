//! Where the seals of a node are dealt with, one at a time.
//!
//! The threads that read the peers put seals on the desk and go on. One
//! thread takes them from it ([`Seals::work`]), checks them, and says what to
//! send. So a check, which can take a tenth of a second and far more on a
//! small machine, holds back nobody: neither the blocks of the peer it came
//! from, nor the payments, nor the other peers.
//!
//! # How much of the machine it takes
//!
//! A long check ([`LONG`]) is followed by a rest three times as long as it
//! was: a quarter of one processor at the most, whatever the machine, for all
//! the peers together. Short checks, which are nearly all there are, do not
//! wait for it. While it rests, a peer that sends long ones waits behind
//! them, and the others do not.
//!
//! # Locks
//!
//! The desk, then the table, then the chain of the node, each held for a few
//! lookups and never while a hash is computed. What blocks and payments need
//! never waits for the first two.

use super::page::{Page, Question, Told};
use super::relay::{self, Heard, Job, Relay, LONG, NOBODY};
use super::round::{Answer, Round};
use super::table::{lock, settle, Table};
use super::waiting::Waiting;
use super::{check, Allowance, Dropped, Misconduct, Outputs, Seal, Side, Verdict};
use crate::seal::step;
use crate::tx::OutPoint;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A long check is followed by a rest of this many times its length.
const REST: u32 = 3;

/// What lies on the desk.
struct Desk {
    relay: Relay,
    round: Round,
    waiting: Waiting,
    /// No long check before that time.
    rested: Instant,
    /// Whose turn it is, when both have work: the walks.
    walks_turn: bool,
    counts: Counts,
    /// After which entry to go on proving what was read from the file; `None`
    /// once all is.
    proving: Option<Option<OutPoint>>,
}

/// What a node did with seals since its start.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Counts {
    /// Seals that peers sent, and those that were dropped unread.
    pub heard: u64,
    pub dropped: u64,
    /// Seals checked, those that taught something, and those that were false.
    pub checked: u64,
    pub accepted: u64,
    pub false_ones: u64,
    /// Hashes of the chains of secrets.
    pub steps: u64,
    /// Seals sent, and pages of entries told and read.
    pub sent: u64,
    pub pages_told: u64,
    pub pages_read: u64,
    /// Secrets read from the file and found wrong.
    pub repaired: u64,
}

/// The state of the seals of a node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct State {
    pub channels: usize,
    pub limit: usize,
    /// The peers that read seals.
    pub peers: usize,
    /// Seals that wait for a check, and for a block.
    pub queued: usize,
    pub waiting: usize,
    /// Whole tables read in this round, and being read.
    pub tables_read: usize,
    pub tables_going: usize,
    pub counts: Counts,
}

/// What came of one seal.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Done {
    /// The peer that told something false, and what.
    pub guilty: Option<(u64, Misconduct)>,
    /// What to ask a peer for.
    pub ask: Option<(u64, Question)>,
    /// The channel of which a later state is known now.
    pub learned: Option<OutPoint>,
}

/// What becomes of a seal of one's own.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwnSeal {
    /// The table has learned something.
    pub learned: bool,
    /// Another node could take it.
    pub to_tell: bool,
}

/// The seals of a node: what is kept, and what is going on.
pub struct Seals {
    table: Mutex<Table>,
    limit: usize,
    desk: Mutex<Desk>,
}

impl Seals {
    pub fn new(table: Table, limit: usize, now: Instant) -> Seals {
        Seals {
            table: Mutex::new(table),
            limit,
            desk: Mutex::new(Desk {
                relay: Relay::new(now),
                round: Round::new(limit),
                waiting: Waiting::default(),
                rested: now,
                walks_turn: false,
                counts: Counts::default(),
                proving: Some(None),
            }),
        }
    }

    pub fn table(&self) -> &Mutex<Table> {
        &self.table
    }

    /// Whatever happened to a thread that held it: see
    /// [`lock`](super::table::lock).
    fn desk(&self) -> MutexGuard<'_, Desk> {
        self.desk.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn state(&self) -> State {
        let desk = self.desk();
        let (tables_read, tables_going) = desk.round.progress();
        State {
            channels: lock(&self.table).len(),
            limit: self.limit,
            peers: desk.relay.peers(),
            queued: desk.relay.queued() + desk.round.queued(),
            waiting: desk.waiting.len(),
            tables_read,
            tables_going,
            counts: desk.counts,
        }
    }

    /// A peer that reads seals is there.
    pub fn joined(&self, peer: u64, now: Instant) {
        self.desk().relay.joined(peer, now);
    }

    pub fn left(&self, peer: u64) {
        let mut desk = self.desk();
        desk.relay.left(peer);
        desk.round.left(peer);
    }

    /// A peer sends a seal. Nothing is looked at yet.
    pub fn heard(&self, peer: u64, seal: Seal, now: Instant) -> Heard {
        let mut desk = self.desk();
        desk.counts.heard += 1;
        let heard = desk.relay.heard(peer, seal, now);
        desk.counts.dropped += u64::from(heard == Heard::Dropped);
        heard
    }

    /// A peer asks for entries: a page, if it may have one now.
    pub fn asked(&self, peer: u64, question: &Question, now: Instant) -> Option<Page> {
        {
            let mut desk = self.desk();
            if !desk.relay.may_tell(peer, question.most, now) {
                return None;
            }
            desk.counts.pages_told += 1;
        }
        let most = question.most.into();
        let (entries, more) = lock(&self.table).told(question.after, most);
        Some(Page {
            after: question.after,
            more,
            entries,
        })
    }

    /// A peer answers. `false`: to a question that nobody asked.
    pub fn answered(&self, peer: u64, page: Page, now: Instant) -> bool {
        let mut desk = self.desk();
        desk.counts.pages_read += 1;
        let answer = desk.round.answer(peer, page);
        desk.round.close(now);
        match answer {
            Answer::Walk | Answer::Late => true,
            Answer::Unasked => false,
            Answer::Only(entries) => {
                for seal in entries.iter().flat_map(Told::seals) {
                    desk.relay.again(peer, seal);
                }
                true
            }
        }
    }

    /// What to ask the peers that this node has called, to learn the tables
    /// of others. Only for a node at the tip of the network: before, it could
    /// check nothing of what it would be told.
    pub fn questions(
        &self,
        called: &[(u64, SocketAddr)],
        random: u64,
        now: Instant,
    ) -> Vec<(u64, Question)> {
        let mut desk = self.desk();
        desk.round.close(now);
        desk.round.questions(called, random, now)
    }

    /// The chain has a new tip: entries whose output is gone are marked, or
    /// leave, and the seals that waited for a block are checked again. See
    /// [`settle`] for `sure`.
    pub fn new_tip(&self, chain: &impl Outputs, sure: u64, now: Instant) {
        settle(&self.table, chain, sure);
        // The chain is looked at with nothing held.
        let mut waiting = std::mem::take(&mut self.desk().waiting);
        let ready = waiting.ready(chain, now);
        let mut desk = self.desk();
        waiting.and(std::mem::take(&mut desk.waiting), now);
        desk.waiting = waiting;
        for (from, seal) in ready {
            desk.relay.again(from, seal);
        }
    }

    /// The seals that leave now, `most` at once, each with its peer.
    pub fn leaving(&self, most: usize, now: Instant) -> Vec<(u64, Seal)> {
        let mut desk = self.desk();
        let out = desk.relay.leaving(&lock(&self.table), most, now);
        desk.counts.sent += out.len() as u64;
        out
    }

    /// A seal of one's own, as `peer` is to be sent it: with the condition
    /// the first time only, like any other seal from this node. Else its size
    /// would say whose channel it is.
    pub fn as_told(&self, peer: u64, seal: &Seal) -> Seal {
        self.desk().relay.as_told(peer, seal)
    }

    /// When there is something to do again, if nothing else happens.
    pub fn wake(&self) -> Option<Instant> {
        let desk = self.desk();
        let resting = desk.relay.queued() + desk.round.queued() > 0;
        desk.relay
            .wake()
            .into_iter()
            .chain(resting.then_some(desk.rested))
            .min()
    }

    /// The next seal to check, and whether it was told in a walk.
    fn next(&self, now: Instant) -> Option<(Job, bool)> {
        let mut desk = self.desk();
        let table = lock(&self.table);
        let resting = now < desk.rested;
        let long = |seal: &Seal| relay::steps(&table, seal) > LONG;
        let Desk {
            relay,
            round,
            walks_turn,
            ..
        } = &mut *desk;
        let of_walks = |round: &mut Round| {
            let (from, seal) = round.next(resting, long)?;
            let job = Job {
                from,
                held: table.held(&seal.funding()),
                seal,
                may: Allowance::FREE,
            };
            Some((job, true))
        };
        let first = walks_turn.then(|| of_walks(round)).flatten();
        let found = first
            .or_else(|| relay.next(&table, resting, now).map(|job| (job, false)))
            .or_else(|| of_walks(round));
        // Each its turn, when both have something.
        *walks_turn = matches!(found, Some((_, false)));
        found
    }

    /// Checks one seal, if there is one, and keeps it if it is worth it.
    /// `None`: nothing to do now.
    pub fn work(&self, chain: &impl Outputs, clock: impl Fn() -> Instant) -> Option<Done> {
        let began = clock();
        let (job, walk) = self.next(began)?;
        let (o, side, k) = (job.seal.funding(), job.seal.side(), job.seal.k());
        // --- Nothing is held from here on. ---
        let mut checked = check(&job.seal, &job.held, chain, job.may);
        let mut steps = checked.cost.steps;
        let mut repaired = false;
        if checked.verdict == Verdict::Misconduct(Misconduct::FalseSecret) {
            // Before its sender is punished on the word of a secret that was
            // only read from the file, that secret is checked too: once.
            if let Some(held) = self.confirm(&o, side, &mut steps) {
                repaired = true;
                checked = check(&job.seal, &held, chain, job.may);
                steps += checked.cost.steps;
            }
        }
        let mut learned = false;
        let mut value = 0;
        if let Verdict::Accepted(entry) = checked.verdict.clone() {
            value = entry.value();
            learned = lock(&self.table).keep(o, entry, chain);
        }
        // A repeat of the very state that is held.
        let same = || lock(&self.table).get(&o).map(|e| e.number(side)) == Some(k);
        let same = checked.verdict == Verdict::NothingNew && same();
        let now = clock();

        let mut desk = self.desk();
        if steps > LONG {
            desk.rested = now + now.saturating_duration_since(began) * REST;
        }
        desk.counts.checked += 1;
        desk.counts.steps += steps;
        desk.counts.repaired += u64::from(repaired);
        desk.counts.accepted += u64::from(learned);
        let mut done = Done {
            learned: learned.then_some(o),
            ..Done::default()
        };
        if !walk {
            desk.relay.charge(job.from, checked.cost.steps, now);
        }
        match checked.verdict {
            Verdict::Accepted(_) | Verdict::NothingNew => {
                desk.relay.knows(job.from, &o);
                if same {
                    desk.relay.has(job.from, &(o, side));
                }
                // What a walk teaches, the others have or will find by theirs.
                if learned && !walk {
                    desk.relay.pass_on((o, side), value, job.from, now);
                }
            }
            // On the word of the file alone, nobody is charged.
            Verdict::Misconduct(Misconduct::FalseSecret) if lock(&self.table).hearsay(&o) => {}
            Verdict::Misconduct(why) => {
                desk.counts.false_ones += 1;
                desk.relay.lied(job.from);
                if walk {
                    desk.round.failed_with(job.from);
                }
                done.guilty = (job.from != NOBODY).then_some((job.from, why));
            }
            Verdict::Dropped(_) if walk => {}
            Verdict::Dropped(Dropped::Unknown) => {
                if desk.relay.may_ask(job.from, &o) {
                    let question = desk.round.only(job.from, &o);
                    done.ask = question.map(|q| (job.from, q));
                }
            }
            Verdict::Dropped(Dropped::NoOutput | Dropped::TooEarly) => {
                desk.waiting.put(job.seal, job.from, now);
            }
            Verdict::Dropped(_) => {}
        }
        desk.round.close(now);
        Some(done)
    }

    /// A seal of one of this node's own channels: it is kept like any other,
    /// at whatever cost, and passed on to nobody, which is for
    /// [`super::own`].
    pub fn own(&self, seal: &Seal, chain: &impl Outputs) -> OwnSeal {
        let (o, side) = (seal.funding(), seal.side());
        let held = lock(&self.table).held(&o);
        let mut checked = check(seal, &held, chain, Allowance::FREE);
        if checked.verdict == Verdict::Misconduct(Misconduct::FalseSecret) {
            if let Some(held) = self.confirm(&o, side, &mut 0) {
                checked = check(seal, &held, chain, Allowance::FREE);
            }
        }
        match checked.verdict {
            Verdict::Accepted(entry) => OwnSeal {
                learned: lock(&self.table).keep(o, entry, chain),
                to_tell: true,
            },
            // Spent before its first seal, or not in a block yet: no node
            // would take it. A table that is full here may not be elsewhere.
            verdict => OwnSeal {
                learned: false,
                to_tell: matches!(
                    verdict,
                    Verdict::NothingNew | Verdict::Dropped(Dropped::NoRoom)
                ),
            },
        }
    }

    /// When there is nothing else to do: proves what was read from the file, a
    /// side after the other, for it to be told to others. A false one is
    /// dropped. `false`: nothing left, or the time to rest.
    pub fn prove(&self, clock: impl Fn() -> Instant) -> bool {
        let began = clock();
        let after = {
            let desk = self.desk();
            match desk.proving {
                Some(after) if began >= desk.rested => after,
                _ => return false,
            }
        };
        let (found, next) = lock(&self.table).to_prove(after);
        let mut steps = 0;
        if let Some((o, side)) = found {
            let repaired = self.confirm(&o, side, &mut steps).is_some();
            self.desk().counts.repaired += u64::from(repaired);
        }
        let now = clock();
        let mut desk = self.desk();
        desk.counts.steps += steps;
        desk.proving = (found.is_some() || next.is_some()).then_some(next);
        if steps > LONG {
            desk.rested = now + now.saturating_duration_since(began) * REST;
        }
        true
    }

    /// Hashes a secret read from the file down to its start, if nothing has
    /// confirmed it since. `Some`, with what is held instead, if it was wrong.
    fn confirm(&self, o: &OutPoint, side: Side, steps: &mut u64) -> Option<super::Held> {
        let (k, x, start) = lock(&self.table).unproven(o, side)?;
        let mut y = x;
        for _ in 0..k {
            y = step(&y);
            *steps += 1;
        }
        let right = y == start.0;
        let mut table = lock(&self.table);
        table.judged(o, side, right);
        (!right).then(|| table.held(o))
    }
}

/// For how long the thread that works may sleep, when nothing wakes it.
pub const NAP: Duration = Duration::from_secs(1);

#[cfg(test)]
mod tests {
    use super::super::log::{Log, FILE};
    use super::super::page::MOST;
    use super::super::relay::{ENTRIES_A_MINUTE, KNOWN, SEALS_A_MINUTE};
    use super::super::round::{AGAIN, EVERY, PAGE_EVERY, PATIENCE, TABLES};
    use super::super::table::tests::out;
    use super::super::table::LIMIT;
    use super::super::tests::{condition, policy, x, Rng, VALUE};
    use super::*;
    use crate::amount::Amount;
    use crate::seal::LAST;
    use crate::utxo::UtxoEntry;
    use std::collections::{BTreeMap, BTreeSet};

    const MINUTE: Duration = Duration::from_secs(60);

    /// The channels from this number on hold the least there is.
    const SMALL: u64 = 1 << 39;

    fn value(n: u64) -> u64 {
        if n < SMALL {
            VALUE
        } else {
            crate::channel::MIN_CAPACITY
        }
    }

    /// A chain that holds the funding of channels 0 to `.0`, each a real
    /// sealed channel with the same secrets; its tip is at `.1`.
    #[derive(Clone, Copy)]
    struct Fundings(u64, u64);

    impl Outputs for Fundings {
        fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry> {
            let n = u64::from_be_bytes(o.txid.0[..8].try_into().unwrap());
            (n < self.0 && *o == out(n)).then(|| UtxoEntry {
                output: policy().output(Amount::from_units(value(n))),
                height: 100,
                is_coinbase: false,
            })
        }
        fn tip(&self) -> u64 {
            self.1
        }
    }

    const CHAIN: Fundings = Fundings(1 << 40, 200);

    fn seal(n: u64, side: Side, k: u32, whole: bool) -> Seal {
        Seal::new(out(n), side, k, x(side, k), whole.then(condition)).unwrap()
    }

    fn of(n: u64, k: u32) -> Seal {
        seal(n, Side::Funder, k, true)
    }

    fn false_one(n: u64, k: u32) -> Seal {
        Seal::new(out(n), Side::Funder, k, [1; 32], Some(condition())).unwrap()
    }

    /// A node with these peers, its time given by hand: a check takes none.
    struct Lab {
        seals: Seals,
        now: Instant,
        guilty: Vec<(u64, Misconduct)>,
        asks: Vec<(u64, Question)>,
    }

    impl Lab {
        fn new(peers: std::ops::RangeInclusive<u64>) -> Lab {
            let now = Instant::now();
            let seals = Seals::new(Table::new(LIMIT), LIMIT, now);
            for p in peers {
                seals.joined(p, now);
            }
            Lab {
                seals,
                now,
                guilty: Vec::new(),
                asks: Vec::new(),
            }
        }

        fn hear(&self, peer: u64, seal: &Seal) -> bool {
            self.seals.heard(peer, seal.clone(), self.now) != Heard::Dropped
        }

        /// Checks all there is, and says what leaves.
        fn run(&mut self) -> Vec<(u64, Seal)> {
            self.run_on(&CHAIN)
        }

        fn run_on(&mut self, chain: &impl Outputs) -> Vec<(u64, Seal)> {
            while let Some(done) = self.seals.work(chain, || self.now) {
                self.guilty.extend(done.guilty);
                self.asks.extend(done.ask);
            }
            self.seals.leaving(usize::MAX, self.now)
        }

        fn number(&self, n: u64, side: Side) -> u32 {
            lock(&self.seals.table)
                .get(&out(n))
                .map_or(0, |e| e.number(side))
        }

        fn counts(&self) -> Counts {
            self.seals.state().counts
        }
    }

    /// What was read from the file is told to nobody before it is proven, and
    /// a false secret never: who reads it would charge this node.
    #[test]
    fn what_the_file_says_is_proven_before_it_is_told() {
        let mut lab = Lab::new(1..=1);
        for n in 1..=3 {
            lab.hear(1, &of(n, 40));
            lab.hear(1, &seal(n, Side::Acceptor, 6, true));
        }
        lab.run();
        let entries = (1..=3).map(|n| {
            let mut e = lock(&lab.seals.table).get(&out(n)).unwrap().clone();
            if n == 2 {
                e.latest[0] = Some((40, [9; 32]));
            }
            super::super::log::Record::Entry(out(n), Box::new(e))
        });
        let table = Table::read(LIMIT, entries.collect::<Vec<_>>().into_iter());
        lab.seals = Seals::new(table, LIMIT, lab.now);
        lab.seals.new_tip(&CHAIN, u64::MAX, lab.now);
        let told = || lock(&lab.seals.table).told(None, 9).0;
        assert!(told().is_empty(), "told on the word of the file");
        let mut turns = 0;
        while lab.seals.prove(|| lab.now) {
            turns += 1;
            assert!(turns < 20, "without end");
        }
        let all: Vec<_> = told().iter().map(|t| t.seals().count()).collect();
        assert_eq!(all, [2, 1, 2]);
        assert!(told()
            .iter()
            .flat_map(|t| t.seals().collect::<Vec<_>>())
            .all(|s| {
                s == seal(
                    u64::from_be_bytes(s.funding().txid.0[..8].try_into().unwrap()),
                    s.side(),
                    s.k(),
                    true,
                )
            }));
        assert_eq!(lab.counts().repaired, 1);
    }

    /// An entry of the file that lies about its channel, by its starts or by
    /// its value: gone at the first look at the chain, and the peer that says
    /// the truth is not charged, before that look or after it.
    #[test]
    fn an_entry_of_the_file_that_lies_blames_nobody() {
        let none = Fundings(0, 200);
        for (starts, value, chain) in [
            (true, VALUE, CHAIN),
            (false, u64::MAX, CHAIN),
            (true, VALUE, none),
        ] {
            let mut lab = Lab::new(1..=2);
            lab.hear(1, &of(7, 40));
            lab.run();
            let mut e = lock(&lab.seals.table).get(&out(7)).unwrap().clone();
            e.value = value;
            if starts {
                e.starts[0] = crate::hash::Hash256([9; 32]);
                e.latest = [None; 2];
            }
            let first = std::iter::once(super::super::log::Record::Entry(out(7), Box::new(e)));
            *lock(&lab.seals.table) = Table::read(LIMIT, first);
            lab.seals.new_tip(&chain, u64::MAX, lab.now);
            lab.hear(2, &of(7, 45));
            lab.run_on(&chain);
            assert_eq!(lab.guilty, []);
            let right = lock(&lab.seals.table)
                .get(&out(7))
                .map(|e| (e.value, e.number(Side::Funder)));
            let gone = chain.0 == 0;
            assert_eq!(right, Some(if gone { (VALUE, 0) } else { (VALUE, 45) }));
            // Who lies about a channel that has no entry is charged as ever.
            lab.hear(1, &false_one(8, 3));
            lab.run();
            assert_eq!(lab.guilty.len(), 1);
        }
    }

    /// One's own seal looks like any other: with the condition the first time
    /// a peer is sent one of that channel, without it after, whether the last
    /// one went through the relay or not.
    #[test]
    fn ones_own_seal_looks_like_any_other() {
        let mut lab = Lab::new(1..=3);
        let whole = |s: &Seal| s.encode().len() == super::super::WHOLE_LEN;
        assert!(whole(&lab.seals.as_told(2, &of(7, 1))));
        let second = lab.seals.as_told(2, &of(7, 2));
        assert_eq!(second, seal(7, Side::Funder, 2, false));
        assert!(whole(&lab.seals.as_told(3, &of(7, 2))));
        lab.hear(1, &of(8, 1));
        assert_eq!(lab.run().len(), 2);
        assert!(!whole(&lab.seals.as_told(2, &of(8, 2))));
        lab.seals.left(2);
        lab.seals.joined(2, lab.now);
        assert!(whole(&lab.seals.as_told(2, &of(8, 2))), "another link");
    }

    /// A seal of one's own: kept at whatever cost, and passed on to nobody
    /// from here. Told, unless no node could take it: where the table is full
    /// of channels worth as much, another may have room.
    #[test]
    fn a_full_table_still_tells_ones_own() {
        let now = Instant::now();
        let seals = Seals::new(Table::new(2), 2, now);
        seals.joined(1, now);
        let own = |learned, to_tell| OwnSeal { learned, to_tell };
        let far = seal(0, Side::Funder, 200_000, true);
        assert_eq!(seals.own(&far, &CHAIN), own(true, true));
        assert_eq!(seals.own(&far, &CHAIN), own(false, true));
        assert_eq!(seals.own(&of(1, 3), &CHAIN), own(true, true));
        assert_eq!(seals.own(&of(2, 3), &CHAIN), own(false, true));
        assert!(lock(seals.table()).get(&out(2)).is_none());
        assert!(seals.leaving(100, now).is_empty(), "passed on from here");
        // Not deep enough, then not there.
        assert_eq!(
            seals.own(&of(0, 200_001), &Fundings(0, 200)),
            own(true, true)
        );
        let none = Seals::new(Table::new(2), 2, now);
        assert_eq!(none.own(&of(0, 3), &Fundings(1, 100)), own(false, false));
        assert_eq!(none.own(&of(0, 3), &Fundings(0, 200)), own(false, false));
    }

    /// A seal goes to every peer but the one it came from: whole the first
    /// time each hears of the channel, short afterwards.
    #[test]
    fn a_seal_goes_to_every_other_peer() {
        let mut lab = Lab::new(1..=4);
        assert!(lab.hear(1, &of(7, 5)));
        let sent = lab.run();
        assert_eq!(sent, [2, 3, 4].map(|p| (p, of(7, 5))));
        lab.hear(2, &seal(7, Side::Funder, 6, false));
        let short = seal(7, Side::Funder, 6, false);
        assert_eq!(lab.run(), [1, 3, 4].map(|p| (p, short.clone())));
        // One more peer: it is told of the next one, whole.
        lab.seals.joined(5, lab.now);
        lab.hear(2, &seal(7, Side::Acceptor, 1, false));
        let sent = lab.run();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[3], (5, seal(7, Side::Acceptor, 1, true)));
        assert!(sent[..3].iter().all(|(_, s)| s.condition().is_none()));
        assert_eq!(lab.guilty, []);
        // Nobody is told twice.
        assert_eq!(lab.run(), []);
    }

    /// One seal from a hundred peers: checked once, kept once, and sent back
    /// to none of them.
    #[test]
    fn a_hundred_peers_repeat_one_seal() {
        let mut lab = Lab::new(1..=101);
        for p in 1..=100 {
            assert!(lab.hear(p, &of(7, 50)));
        }
        assert_eq!(lab.run(), [(101, of(7, 50))]);
        let counts = lab.counts();
        assert_eq!((counts.checked, counts.accepted), (100, 1));
        assert_eq!(counts.steps, 50, "hashed once");
        // And when they repeat it a minute long.
        for _ in 0..60 {
            lab.now += Duration::from_secs(1);
            for p in 1..=100 {
                lab.hear(p, &of(7, 50));
                lab.hear(p, &of(7, 49));
            }
            assert_eq!(lab.run(), []);
        }
        assert_eq!(lab.counts().steps, 50);
        assert_eq!(lab.guilty, []);
    }

    /// Six hundred seals in a minute, then ten a second: what comes above is
    /// dropped, and nobody is blamed.
    #[test]
    fn a_peer_sends_six_hundred_seals_a_minute() {
        let mut lab = Lab::new(1..=2);
        let mut taken = 0;
        let send = |lab: &mut Lab, n: u64| {
            let mut taken = 0;
            for _ in 0..n {
                taken += u64::from(lab.hear(1, &of(1, 1)));
                lab.run();
            }
            taken
        };
        taken += send(&mut lab, 1_000);
        assert_eq!(taken, SEALS_A_MINUTE);
        lab.now += Duration::from_secs(1);
        assert_eq!(send(&mut lab, 1_000), 10);
        lab.now += 10 * MINUTE;
        assert_eq!(send(&mut lab, 1_000), SEALS_A_MINUTE, "a minute's at most");
        // Another peer has its own.
        assert!(lab.hear(2, &of(1, 1)));
        assert_eq!(lab.guilty, []);
        assert_eq!(lab.counts().dropped, 3_000 - 2 * SEALS_A_MINUTE - 10);
    }

    /// Eight checks of a whole chain a minute, and then none for it; short
    /// ones neither, until there is something again.
    #[test]
    fn a_peer_costs_eight_whole_chains_a_minute() {
        let mut lab = Lab::new(1..=2);
        let last = LAST as u32;
        for n in 0..9 {
            lab.hear(1, &of(n, last));
        }
        lab.hear(1, &of(20, 1));
        lab.run();
        assert_eq!(lab.counts().steps, 8 * LAST);
        assert_eq!(lab.number(7, Side::Funder), last);
        assert_eq!(lab.number(8, Side::Funder), 0);
        assert_eq!(lab.number(20, Side::Funder), 0);
        lab.hear(2, &of(20, 1));
        lab.run();
        assert_eq!(lab.number(20, Side::Funder), 1, "not at the cost of others");
        // An eighth of a minute is one more.
        lab.now += MINUTE / 8;
        lab.hear(1, &of(8, last));
        lab.hear(1, &of(9, last));
        lab.run();
        assert_eq!(lab.counts().steps, 9 * LAST + 1);
        assert_eq!(lab.guilty, []);
    }

    /// One that floods waits behind itself: the others pass.
    #[test]
    fn each_peer_has_its_turn() {
        let mut lab = Lab::new(1..=3);
        let fill = |lab: &Lab| (0..1_000).filter(|n| lab.hear(1, &of(*n, 1))).count();
        assert_eq!(fill(&lab), 600);
        lab.now += MINUTE;
        assert_eq!(fill(&lab), 0, "its queue, and no more");
        lab.hear(2, &of(5_000, 1));
        lab.hear(3, &of(6_000, 1));
        for _ in 0..4 {
            lab.seals.work(&CHAIN, || lab.now);
        }
        assert_eq!(lab.number(5_000, Side::Funder), 1);
        assert_eq!(lab.number(6_000, Side::Funder), 1);
        assert_eq!(lab.seals.state().queued, 598);
        assert_eq!(lab.seals.state().peers, 3);
    }

    /// Who tells a seal and leaves at once is heard: a wallet that is turned
    /// off after a payment. It is told nothing any more, and then forgotten;
    /// a liar that leaves is not listened to further.
    #[test]
    fn what_a_peer_sent_before_it_left_is_checked() {
        let mut lab = Lab::new(1..=3);
        lab.hear(1, &seal(8, Side::Funder, 1, false));
        lab.hear(1, &of(7, 5));
        lab.seals.left(1);
        assert_eq!(lab.seals.state().peers, 2);
        lab.hear(2, &of(9, 5));
        // Its first, which nobody is there to explain, and that of another:
        // while it has one left, it is asked nothing and told nothing.
        for _ in 0..2 {
            let done = lab.seals.work(&CHAIN, || lab.now).unwrap();
            assert_eq!(done.ask, None, "nobody is there to answer");
        }
        assert_eq!(lab.seals.desk().relay.links(), 3);
        let now = lab.now;
        assert_eq!(lab.seals.leaving(usize::MAX, now), [(3, of(9, 5))]);
        assert_eq!(lab.run(), [2, 3].map(|p| (p, of(7, 5))));
        assert_eq!(lab.asks, []);
        assert_eq!(lab.seals.desk().relay.links(), 2);

        // A liar: what it had told after its lie is worth nothing.
        for gone in [false, true] {
            lab.seals.joined(5, lab.now);
            lab.hear(5, &false_one(20, 3));
            lab.hear(5, &of(21, 3));
            if gone {
                lab.seals.left(5);
                lab.run();
            } else {
                lab.seals.work(&CHAIN, || lab.now);
                lab.seals.left(5);
                lab.run();
            }
            assert_eq!(lab.number(21, Side::Funder), 0);
            assert_eq!(lab.seals.desk().relay.links(), 2);
        }

        // Many that come, flood and go: the one that left little is heard.
        lab.seals.joined(10, lab.now);
        lab.hear(10, &of(30, 3));
        lab.seals.left(10);
        for p in 100..1_000 {
            lab.seals.joined(p, lab.now);
            for n in 0..50 {
                lab.hear(p, &of(1_000 + n, 1));
            }
            lab.seals.left(p);
        }
        assert_eq!(lab.seals.desk().relay.links(), 2 + 32);
        assert!(lab.seals.state().queued <= 32 * 50 + 1);
        lab.run();
        assert_eq!(lab.number(30, Side::Funder), 3);
        assert_eq!(lab.seals.desk().relay.links(), 2);
        assert_eq!(lab.seals.state().peers, 2);
    }

    /// A long check is followed by a rest of three times its length. Short
    /// ones, from others, are checked meanwhile.
    #[test]
    fn long_checks_take_a_quarter_of_the_time() {
        let lab = Lab::new(1..=3);
        let time = std::cell::Cell::new(lab.now);
        // A clock by which every check takes 25 ms, and every look too.
        let tick = Duration::from_millis(25);
        let clock = || {
            time.set(time.get() + tick);
            time.get()
        };
        let long = LONG as u32 + 1;
        for n in 0..4 {
            lab.hear(1, &of(n, long));
            lab.hear(2, &of(10 + n, long));
            lab.hear(3, &of(20 + n, long - 1));
        }
        let start = time.get();
        let mut busy = Duration::ZERO;
        let mut order = Vec::new();
        while lab.seals.state().queued > 0 {
            let before = lab.counts().steps;
            if lab.seals.work(&CHAIN, clock).is_some() {
                let steps = lab.counts().steps - before;
                order.push(steps);
                if steps > LONG {
                    busy += tick;
                }
            }
        }
        // The last rest is not in it.
        let all = time.get() - start + 3 * tick;
        assert_eq!(busy, 8 * tick);
        assert!(busy * 4 <= all, "{busy:?} of {all:?}");
        assert_eq!(order.iter().filter(|s| **s == LONG).count(), 4);
        let second_long = order.iter().skip(1).position(|s| *s > LONG);
        assert!(second_long > Some(0), "a short one passed: {order:?}");
    }

    /// Ten states of a side at once, then one a minute, the latest: and the
    /// last of all is told.
    #[test]
    fn a_side_is_passed_on_once_a_minute() {
        let mut lab = Lab::new(1..=2);
        let mut told = Vec::new();
        for k in 1..=300 {
            lab.hear(1, &of(7, k));
            told.extend(lab.run().into_iter().map(|(p, s)| (p, s.k())));
            lab.now += Duration::from_secs(1);
        }
        let burst: Vec<_> = (1..=10).map(|k| (2, k)).collect();
        assert_eq!(told[..10], burst);
        // Ten, and one after each of four minutes: the fifth is not over.
        assert_eq!(told.len(), 14);
        lab.now += MINUTE;
        assert_eq!(lab.run(), [(2, seal(7, Side::Funder, 300, false))]);
        lab.now += 10 * MINUTE;
        assert_eq!(lab.run(), []);
        // Another side has a pace of its own; a silence gives ten again.
        for k in 301..=310 {
            lab.hear(1, &of(7, k));
            lab.hear(1, &seal(7, Side::Acceptor, k, false));
            assert_eq!(lab.run().len(), 2, "{k}");
        }
        assert_eq!(lab.guilty, []);
    }

    /// A peer is sent no more than it reads, and what is late is the latest.
    #[test]
    fn no_more_leaves_for_a_peer_than_it_reads() {
        let mut lab = Lab::new(1..=20);
        let send = |lab: &mut Lab, k: u32| {
            let mut left = Vec::new();
            for n in 0..1_000u64 {
                lab.hear(1 + n % 19, &of(n, k));
                left.extend(lab.run().into_iter().filter(|(p, _)| *p == 20));
            }
            left
        };
        let first = send(&mut lab, 1);
        assert_eq!(first.len(), 540);
        lab.now += Duration::from_secs(1);
        let then = send(&mut lab, 2);
        assert_eq!(then.len(), 9);
        // Another node takes all of it.
        let mut other = Lab::new(1..=1);
        for (_, s) in first.iter().chain(&then) {
            assert!(other.hear(1, s));
            other.run();
        }
        // Everything ends up told.
        let state = |(_, s): &(u64, Seal)| (s.funding(), s.k());
        let mut told: BTreeMap<OutPoint, u32> = first.iter().chain(&then).map(state).collect();
        for _ in 0..300 {
            lab.now += Duration::from_secs(1);
            let left = lab.run().into_iter().filter(|(p, _)| *p == 20);
            told.extend(left.map(|s| state(&s)));
        }
        assert_eq!(told.len(), 1_000);
        assert!(told.values().all(|k| *k == 2));
    }

    /// Only the last channels told to a peer are remembered: after that many
    /// others, the condition goes along again.
    #[test]
    fn what_a_peer_was_told_is_forgotten_in_time() {
        let mut lab = Lab::new(1..=2);
        lab.hear(1, &of(7, 1));
        assert!(lab.run()[0].1.condition().is_some());
        let others = |lab: &Lab, n: std::ops::Range<u64>| {
            let mut desk = lab.seals.desk();
            n.for_each(|n| desk.relay.knows(2, &out(1_000 + n)));
        };
        others(&lab, 0..KNOWN as u64 - 1);
        lab.hear(1, &of(7, 2));
        assert!(lab.run()[0].1.condition().is_none());
        others(&lab, KNOWN as u64..KNOWN as u64 + 1);
        lab.hear(1, &of(7, 3));
        assert!(lab.run()[0].1.condition().is_some());
    }

    /// A seal of a channel this node has never seen, without its condition:
    /// its sender is asked for the entry, once; the answer is checked, kept
    /// and passed on.
    #[test]
    fn an_unknown_channel_is_asked_for_once() {
        let mut lab = Lab::new(1..=3);
        let mut other = Lab::new(1..=1);
        other.hear(1, &of(7, 9));
        other.hear(1, &seal(7, Side::Acceptor, 4, true));
        other.hear(1, &of(8, 1));
        other.run();

        for _ in 0..3 {
            lab.hear(1, &seal(7, Side::Funder, 9, false));
        }
        assert_eq!(lab.run(), []);
        assert_eq!(lab.asks.len(), 1);
        let (peer, question) = lab.asks[0];
        assert_eq!((peer, question), (1, Question::only(&out(7))));
        let page = other.seals.asked(1, &question, other.now).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert!(lab.seals.answered(1, page.clone(), lab.now));
        let sent = lab.run();
        assert_eq!(lab.number(7, Side::Funder), 9);
        assert_eq!(lab.number(7, Side::Acceptor), 4);
        assert_eq!(sent.len(), 4, "both sides, to the two others");
        // The same answer again, and from another: nobody asked.
        assert!(!lab.seals.answered(1, page.clone(), lab.now));
        assert!(!lab.seals.answered(2, page, lab.now));
        // Another peer is asked in its turn.
        lab.hear(2, &seal(9, Side::Funder, 1, false));
        lab.hear(1, &seal(9, Side::Funder, 1, false));
        lab.run();
        assert_eq!(lab.asks.len(), 3);
        // It answers that it has no such thing: it is not asked again.
        let none = Page {
            after: Question::only(&out(9)).after,
            more: false,
            entries: Vec::new(),
        };
        assert!(lab.seals.answered(2, none, lab.now));
        lab.hear(2, &seal(9, Side::Funder, 2, false));
        lab.run();
        assert_eq!(lab.asks.len(), 3);
    }

    /// A first seal a block too early is checked again at the next tip, even
    /// if its sender has left; the relay goes on from there.
    #[test]
    fn an_early_seal_is_taken_at_the_next_block() {
        let mut lab = Lab::new(1..=3);
        let (before, early) = (Fundings(0, 100), Fundings(9, 100));
        lab.hear(1, &of(7, 5));
        lab.hear(2, &of(8, 5));
        assert_eq!(lab.run_on(&before), []);
        assert_eq!(lab.seals.state().waiting, 2);
        lab.seals.new_tip(&early, u64::MAX, lab.now);
        assert_eq!(lab.run_on(&early), []);
        assert_eq!(lab.seals.state().waiting, 2);
        lab.seals.left(2);
        let deep = Fundings(9, 101);
        lab.seals.new_tip(&deep, u64::MAX, lab.now);
        let sent = lab.run_on(&deep);
        assert_eq!(lab.seals.state().waiting, 0);
        let to: BTreeSet<_> = sent.iter().map(|(p, s)| (*p, s.funding())).collect();
        assert_eq!(to, BTreeSet::from([(3, out(7)), (1, out(8)), (3, out(8))]));
        // Its funding spent, the entry is marked; taken back, it is not.
        lab.seals.new_tip(&Fundings(8, 102), u64::MAX, lab.now);
        assert_eq!(lock(&lab.seals.table).gone(&out(8)), Some(102));
        lab.seals.new_tip(&Fundings(9, 103), 101, lab.now);
        assert_eq!(lock(&lab.seals.table).gone(&out(8)), None);
    }

    /// A false secret: its sender is named, and nothing of it is kept or
    /// passed on.
    #[test]
    fn who_tells_a_false_secret_is_named() {
        let mut lab = Lab::new(1..=3);
        lab.hear(1, &false_one(7, 5));
        assert_eq!(lab.run(), []);
        lab.hear(2, &of(7, 5));
        assert_eq!(lab.run().len(), 2);
        lab.hear(3, &false_one(7, 6));
        assert_eq!(lab.run(), []);
        let lie = Misconduct::FalseSecret;
        assert_eq!(lab.guilty, [(1, lie), (3, lie)]);
        assert_eq!(lab.number(7, Side::Funder), 5);
        assert_eq!(lab.counts().false_ones, 2);
    }

    /// The secret read from the file is wrong: who tells the true one is not
    /// at fault, and the entry is right again. Right, it is confirmed once,
    /// and the liar named.
    #[test]
    fn a_wrong_secret_of_the_file_blames_nobody() {
        let dir = std::env::temp_dir().join(format!("q21-seals-desk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(FILE);
        for wrong in [false, true] {
            let mut first = Lab::new(1..=1);
            first.hear(1, &of(7, 40));
            first.hear(1, &seal(7, Side::Acceptor, 6, true));
            first.run();
            if wrong {
                let mut t = lock(&first.seals.table);
                let mut e = t.get(&out(7)).unwrap().clone();
                e.latest[0] = Some((40, [9; 32]));
                let none = Table::new(LIMIT);
                *t = none;
                t.keep(out(7), Box::new(e), &CHAIN);
            }
            let _ = std::fs::remove_file(&file);
            let (mut log, _) = Log::open(&file, LIMIT);
            log.tend(&first.seals.table, Instant::now());
            let (_, table) = Log::open(&file, LIMIT);
            let mut lab = Lab::new(1..=3);
            *lock(&lab.seals.table) = table;
            lab.seals.new_tip(&CHAIN, u64::MAX, lab.now);

            // First a lie, then the truth.
            lab.hear(1, &false_one(7, 45));
            lab.hear(2, &seal(7, Side::Funder, 45, false));
            let sent = lab.run();
            assert_eq!(lab.guilty, [(1, Misconduct::FalseSecret)]);
            assert_eq!(lab.number(7, Side::Funder), 45);
            assert_eq!(lab.number(7, Side::Acceptor), 6);
            assert_eq!(sent.len(), 2);
            assert_eq!(lab.counts().repaired, u64::from(wrong));
            // The lie: five hashes, and the forty of the secret held, or its
            // forty-five again from the start. The truth: five, or forty-five.
            let steps = lab.counts().steps;
            assert_eq!(steps, if wrong { 5 + 40 + 45 + 45 } else { 5 + 40 + 5 });
            // Confirmed once: the next lie costs its own hashes.
            lab.hear(3, &false_one(7, 46));
            lab.run();
            assert_eq!(lab.counts().steps, steps + 1);
            assert_eq!(lab.guilty.len(), 2);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A second `verack` is no new link: what the peer has spent stays spent.
    #[test]
    fn a_peer_joined_twice_keeps_its_budgets() {
        let mut lab = Lab::new(1..=1);
        let send = |lab: &mut Lab| {
            let mut taken = 0;
            for _ in 0..SEALS_A_MINUTE {
                taken += u64::from(lab.hear(1, &of(1, 1)));
                lab.run();
            }
            taken
        };
        assert_eq!(send(&mut lab), SEALS_A_MINUTE);
        lab.seals.joined(1, lab.now);
        assert_eq!(send(&mut lab), 0);
    }

    /// As many leave at once as were asked for, and the others next.
    #[test]
    fn no_more_leaves_at_once_than_asked() {
        let lab = Lab::new(1..=11);
        for n in 0..20 {
            lab.hear(1, &of(n, 1));
            lab.seals.work(&CHAIN, || lab.now);
        }
        let mut all = 0;
        for most in [0, 1, 64, 100] {
            assert_eq!(lab.seals.leaving(most, lab.now).len(), most);
            all += most;
        }
        assert_eq!(lab.seals.leaving(1_000, lab.now).len(), 200 - all);
        assert_eq!(lab.seals.wake(), None);
    }

    /// The links full of small channels (870, less than one coin in all, a
    /// payment a minute each, on both sides): what an honest channel gives up
    /// crosses five nodes at once, and is lost by none. The attackers speak to
    /// the first node by as many links as they need.
    #[test]
    fn small_channels_do_not_hold_back_the_others() {
        const NODES: usize = 5;
        // In each node peer 1 is the one before it, peer 2 the one after.
        let mut nodes: Vec<Lab> = (0..NODES).map(|_| Lab::new(1..=2)).collect();
        for p in 10..14 {
            nodes[0].seals.joined(p, nodes[0].now);
        }
        let mut sent = BTreeMap::new();
        let mut came = BTreeMap::new();
        for second in 0..300u32 {
            for tick in 0..10u32 {
                // Each side of each small channel once a minute.
                for i in (0..1_740).filter(|i| i % 600 == (second * 10 + tick) % 600) {
                    let side = Side::BOTH[i as usize % 2];
                    let n = SMALL + u64::from(i / 2);
                    let s = seal(n, side, 1 + second / 60, true);
                    nodes[0].hear(10 + u64::from(i % 4), &s);
                }
                // And an honest channel now and then, once the links are full.
                if second >= 120 && second % 5 == 0 && tick == 3 {
                    let n = u64::from(second);
                    nodes[0].hear(1, &of(n, 9));
                    sent.insert(n, nodes[0].now);
                }
                for at in 0..NODES {
                    for (peer, s) in nodes[at].run() {
                        let (to, from) = match peer {
                            1 if at > 0 => (at - 1, 2),
                            2 if at + 1 < NODES => (at + 1, 1),
                            _ => continue,
                        };
                        nodes[to].hear(from, &s);
                    }
                    nodes[at].now += Duration::from_millis(100);
                }
                for n in sent.keys() {
                    if nodes[NODES - 1].number(*n, Side::Funder) == 9 {
                        came.entry(*n).or_insert(nodes[NODES - 1].now);
                    }
                }
            }
        }
        let small = |lab: &Lab| {
            let all = (0..870).map(|i| lab.number(SMALL + i, Side::Funder));
            all.filter(|k| *k > 0).count()
        };
        let late: Vec<u64> = came
            .iter()
            .map(|(n, at)| at.duration_since(sent[n]).as_secs())
            .collect();
        println!(
            "{} honest seals sent, {} came, {late:?} s; small channels known to the last: {}",
            sent.len(),
            came.len(),
            small(&nodes[NODES - 1])
        );
        assert_eq!((sent.len(), came.len()), (36, 36));
        assert!(late.iter().all(|s| *s <= 2), "{late:?}");
        // The small ones pass too, as there is room.
        assert!(small(&nodes[NODES - 1]) > 400);
        assert!(nodes.iter().all(|n| n.guilty.is_empty()));
    }

    /// What is owed leaves by value, the most first, then by age; full, the
    /// least gives its place, and a side already owed keeps its own.
    #[test]
    fn what_is_owed_leaves_by_value() {
        let mut lab = Lab::new(1..=12);
        let told = |lab: &Lab, most: usize| -> Vec<OutPoint> {
            let left = lab.seals.leaving(12 * most, lab.now);
            left.iter()
                .filter(|(p, _)| *p == 12)
                .map(|(_, s)| s.funding())
                .collect()
        };
        let pass = |lab: &Lab, n: u64, value: u64| {
            let mut desk = lab.seals.desk();
            desk.relay
                .pass_on((out(n), Side::Funder), value, 1, lab.now);
        };
        {
            let mut t = lock(&lab.seals.table);
            for n in 0..1_500 {
                let e = super::super::table::tests::entry(9, 1, 0);
                t.keep(out(n), e, &CHAIN);
            }
        }
        // As many as there are places, of little value; the first again.
        for n in 0..1_200 {
            pass(&lab, n, 50);
        }
        pass(&lab, 0, 50);
        // No place for as little, one for more: the last of the least goes.
        pass(&lab, 1_300, 50);
        pass(&lab, 1_301, 51);
        pass(&lab, 1_302, 99);
        let mut all = Vec::new();
        for _ in 0..200 {
            all.extend(told(&lab, 600));
            lab.now += Duration::from_secs(1);
        }
        let mut want = vec![out(1_302), out(1_301)];
        want.extend((0..1_198).map(out));
        assert_eq!(all, want);
    }

    /// The paces kept have an end too: those that hold nothing back are
    /// forgotten, then the least valuable gives its place.
    #[test]
    fn the_paces_kept_go_by_value() {
        const ROOM: u64 = 65_536;
        let mut lab = Lab::new(1..=2);
        let key = |n: u64| (out(n), Side::Funder);
        let pass = |lab: &Lab, n: u64, value: u64| {
            lab.seals.desk().relay.pass_on(key(n), value, 1, lab.now);
        };
        let paced = |lab: &Lab, n: u64| lab.seals.desk().relay.paces(&key(n));
        for n in 0..ROOM {
            pass(&lab, n, 100 + n);
        }
        pass(&lab, 1 << 20, 100);
        assert_eq!(paced(&lab, 1 << 20), None, "worth no more than the least");
        pass(&lab, 1 << 21, 101);
        assert_eq!(paced(&lab, 1 << 21), Some(1));
        assert_eq!((paced(&lab, 0), paced(&lab, 1)), (None, Some(1)));
        // One that holds something back goes all the same, for more.
        for _ in 0..11 {
            pass(&lab, 1 << 21, 101);
        }
        assert_eq!(paced(&lab, 1 << 21), Some(10));
        pass(&lab, 1, 101);
        pass(&lab, 1 << 22, 500);
        pass(&lab, 1 << 23, 500);
        assert_eq!((paced(&lab, 1), paced(&lab, 1 << 21)), (None, None));
        // A minute later they hold nothing back: there is room for anybody.
        lab.now += MINUTE + Duration::from_secs(1);
        pass(&lab, 1 << 20, 100);
        assert_eq!(paced(&lab, 1 << 20), Some(1));
        assert_eq!(paced(&lab, 60_000), None);
    }

    /// A network louder than a link: what a peer is owed has an end, and the
    /// first owed are the first told.
    #[test]
    fn what_is_owed_to_a_peer_has_an_end() {
        let mut lab = Lab::new(1..=12);
        for n in 0..3_000 {
            lab.hear(1 + n % 11, &of(n, 1));
            lab.seals.work(&CHAIN, || lab.now);
        }
        let mut told = Vec::new();
        for _ in 0..600 {
            let left = lab.seals.leaving(usize::MAX, lab.now);
            told.extend(
                left.iter()
                    .filter(|(p, _)| *p == 12)
                    .map(|(_, s)| s.funding()),
            );
            lab.now += Duration::from_secs(1);
        }
        assert_eq!(told, (0..1_200).map(out).collect::<Vec<_>>());
    }

    /// Anything, from thirty peers, for ten minutes: what is held of it has
    /// its bounds, and the one honest peer is heard.
    #[test]
    fn a_flood_holds_little_and_hides_nobody() {
        let mut lab = Lab::new(1..=31);
        let mut rng = Rng(0xf100d);
        let chain = Fundings(2_000, 200);
        for second in 0..600u32 {
            for p in 1..=30 {
                for _ in 0..40 {
                    let n = rng.below(4_000);
                    let k = 1 + rng.below(300) as u32;
                    let s = match rng.below(4) {
                        0 => false_one(n, k),
                        1 => seal(n, Side::Acceptor, k, false),
                        _ => of(n, k),
                    };
                    lab.hear(p, &s);
                }
            }
            lab.hear(31, &of(9_000_000, 1 + second));
            lab.hear(31, &of(2_000 - 1 - u64::from(second), 301));
            // Time for some of it only.
            for _ in 0..200 {
                lab.seals.work(&chain, || lab.now);
            }
            let left = lab.seals.leaving(256, lab.now);
            assert!(left.len() <= 256);
            let state = lab.seals.state();
            assert!(state.queued <= 31 * 600, "{}", state.queued);
            assert!(state.waiting <= 1_024, "{}", state.waiting);
            lab.now += Duration::from_secs(1);
        }
        lab.run_on(&chain);
        for second in 0..600 {
            assert_eq!(lab.number(1_999 - second, Side::Funder), 301, "{second}");
        }
    }

    // ── Pages and walks ──

    fn addr(p: u64) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, p as u8], 21_121))
    }

    /// The tables of some peers of `lab`, each told by a function: what a
    /// peer answers to a question, if it does.
    type Peer<'a> = &'a dyn Fn(&Question, Instant) -> Option<Page>;

    /// Lets time pass, the node asking and its peers answering, until
    /// nothing is asked for a minute. The questions asked, by peer.
    fn walk(lab: &mut Lab, peers: &[(u64, Peer)], minutes: u64) -> BTreeMap<u64, usize> {
        let called: Vec<_> = peers.iter().map(|(p, _)| (*p, addr(*p))).collect();
        let mut asked = BTreeMap::new();
        for s in 0..minutes * 60 {
            for (p, q) in lab.seals.questions(&called, s * 7 + 3, lab.now) {
                *asked.entry(p).or_insert(0) += 1;
                let (_, peer) = peers.iter().find(|(n, _)| *n == p).unwrap();
                if let Some(page) = peer(&q, lab.now) {
                    let page = Page::decode(&page.encode()).unwrap();
                    assert!(lab.seals.answered(p, page, lab.now));
                }
            }
            lab.run();
            lab.now += Duration::from_secs(1);
        }
        asked
    }

    /// A node that has `channels`, each at the state given.
    fn holding(channels: impl Iterator<Item = (u64, u32)>) -> Lab {
        let mut lab = Lab::new(1..=3);
        for (n, k) in channels {
            lab.now += Duration::from_secs(1);
            lab.hear(1, &of(n, k));
            lab.run();
        }
        lab
    }

    /// Two liars, one honest: the newcomer ends with all that the honest one
    /// has. One liar leaves most out and tells old states, the other tells
    /// false ones.
    #[test]
    fn one_honest_peer_of_three_is_enough() {
        let n = 1_203;
        let honest = holding((0..n).map(|n| (n, 20 + n as u32 % 30)));
        let partial = holding((0..n).step_by(7).map(|n| (n, 3)));
        let answers = |lab: &Lab| {
            let seals = Seals::new(Table::new(LIMIT), LIMIT, lab.now);
            seals.joined(1, lab.now);
            let t = std::mem::take(&mut *lock(&lab.seals.table));
            *lock(&seals.table) = t;
            move |q: &Question, now| seals.asked(1, q, now)
        };
        let (honest, partial) = (answers(&honest), answers(&partial));
        let lies = |q: &Question, now: Instant| {
            let mut page = honest(q, now)?;
            let lie = |t: &Told| {
                let mut e = lock(&holding([(5, 2)].into_iter()).seals.table)
                    .get(&out(5))
                    .unwrap()
                    .clone();
                e.latest[0] = Some((60, [3; 32]));
                Told::new(t.funding(), &e)
            };
            let first = lie(&page.entries[0]);
            page.entries[0] = first;
            Some(page)
        };
        let mut lab = Lab::new(1..=3);
        let peers: [(u64, Peer); 3] = [(1, &partial), (2, &lies), (3, &honest)];
        // After the time it took to fill the tables.
        lab.now += 100 * MINUTE;
        let asked = walk(&mut lab, &peers, 5);
        for n in 0..n {
            assert_eq!(lab.number(n, Side::Funder), 20 + n as u32 % 30, "{n}");
        }
        assert!(lab.guilty.iter().all(|(p, _)| *p == 2) && !lab.guilty.is_empty());
        assert_eq!(asked[&1], 1);
        assert_eq!(asked[&3], 3, "three pages");
        assert_eq!(
            lab.seals.state().tables_read,
            2,
            "the third is still to come"
        );
    }

    /// Two that say they have nothing, one honest: three are asked, so it is.
    #[test]
    fn two_that_say_nothing_hide_nothing() {
        let honest = holding((0..40).map(|n| (n, 9)));
        let tell = |q: &Question, now: Instant| honest.seals.asked(1, q, now.max(honest.now));
        let empty = |q: &Question, _: Instant| {
            Some(Page {
                after: q.after,
                more: false,
                entries: Vec::new(),
            })
        };
        for peers in [
            [(1, &empty as Peer), (2, &empty), (3, &tell)],
            [(1, &tell), (2, &empty), (3, &empty)],
            [(1, &empty), (2, &tell), (3, &empty)],
        ] {
            let mut lab = Lab::new(1..=3);
            let asked = walk(&mut lab, &peers, 1);
            assert_eq!(asked.len(), TABLES);
            assert_eq!(lab.seals.state().channels, 40);
        }
    }

    /// Three whole tables, then nothing for a day; what the second and the
    /// third tell again costs no hash.
    #[test]
    fn a_round_is_three_whole_tables_a_day() {
        let source = holding((0..30).map(|n| (n, 9)));
        for p in 4..=5 {
            source.seals.joined(p, source.now);
        }
        let start = source.now;
        let tell = |p: u64| {
            let source = &source;
            move |q: &Question, now: Instant| source.seals.asked(p, q, now.max(start))
        };
        let (a, b, c, d) = (tell(1), tell(2), tell(4), tell(5));
        let peers: [(u64, Peer); 4] = [(1, &a), (2, &b), (4, &c), (5, &d)];
        let mut lab = Lab::new(1..=5);
        lab.now = start;
        let asked = walk(&mut lab, &peers, 3);
        assert_eq!(asked.values().sum::<usize>(), TABLES);
        assert_eq!(lab.counts().steps, 30 * 9);
        assert_eq!(lab.seals.state().tables_read, TABLES);
        assert_eq!(walk(&mut lab, &peers, 60).len(), 0);
        lab.now += EVERY - 66 * MINUTE;
        assert_eq!(walk(&mut lab, &peers, 2).len(), 0, "not before a day");
        assert_eq!(walk(&mut lab, &peers, 3).values().sum::<usize>(), TABLES);
        assert_eq!(lab.counts().steps, 30 * 9);
        assert_eq!(lab.counts().sent, 0, "a walk is not passed on");
    }

    /// A peer that says nothing, one that leaves, one that never ends: the
    /// next one called is asked, and the round is not over without three.
    #[test]
    fn a_walk_that_fails_is_done_again_elsewhere() {
        let source = holding((0..30).map(|n| (n, 9)));
        for p in 4..=9 {
            source.seals.joined(p, source.now);
        }
        let start = source.now;
        let tell = |p: u64| {
            let source = &source;
            move |q: &Question, now: Instant| source.seals.asked(p, q, now.max(start))
        };
        let silent = |_: &Question, _: Instant| None;
        // Entries of outputs that nobody has, for ever.
        let endless = |q: &Question, _: Instant| {
            let from = q.after.map_or(1 << 41, |o| {
                u64::from_be_bytes(o.txid.0[..8].try_into().unwrap()) + 1
            });
            let e = lock(&source.seals.table).get(&out(1)).unwrap().clone();
            Some(Page {
                after: q.after,
                more: true,
                entries: (from..from + u64::from(MOST))
                    .map(|n| Told::new(out(n), &e))
                    .collect(),
            })
        };
        let a = tell(1);
        let mut lab = Lab::new(1..=9);
        lab.now = start;
        let asked = walk(&mut lab, &[(1, &a), (2, &silent)], 2);
        assert_eq!((asked[&1], asked[&2]), (1, 1));
        assert_eq!(lab.seals.state().tables_read, 1);
        assert_eq!(lab.seals.state().tables_going, 1, "it still waits");
        // Past its patience, and not asked again at once.
        let asked = walk(&mut lab, &[(1, &a), (2, &silent)], 4);
        assert_eq!(asked.len(), 0);
        assert!(4 * MINUTE > PATIENCE && 6 * MINUTE < AGAIN);
        assert_eq!(lab.seals.state().tables_going, 0);
        // Two others come; one leaves in the middle.
        let (c, d) = (tell(4), tell(5));
        let asked = walk(&mut lab, &[(1, &a), (2, &silent), (4, &c)], 1);
        assert_eq!(asked.len(), 1);
        assert_eq!(lab.seals.state().tables_read, 2);
        let called = [(1, addr(1)), (4, addr(4)), (5, addr(5))];
        let asked = lab.seals.questions(&called, 1, lab.now);
        assert_eq!(asked.len(), 1);
        lab.seals.left(5);
        assert_eq!(lab.seals.state().tables_going, 0);
        assert_eq!(lab.seals.questions(&called, 1, lab.now), []);
        assert_eq!(lab.seals.state().tables_read, 2);
        lab.now += AGAIN;
        // The endless one is given up past the size of a table.
        let small = Seals::new(Table::new(2_000), 2_000, lab.now);
        let mut small = Lab {
            seals: small,
            now: lab.now,
            guilty: vec![],
            asks: vec![],
        };
        small.seals.joined(3, lab.now);
        let asked = walk(&mut small, &[(3, &endless)], 5);
        assert_eq!(asked[&3], 5, "2,500 entries");
        assert_eq!(small.seals.state().tables_read, 0);
        assert_eq!(small.seals.state().channels, 0);
        assert_eq!(small.guilty, [], "they may be of another chain");
        let _ = d;
    }

    /// A page of `n` channels at state `k`, as the answer to a first question.
    fn first_page(n: std::ops::Range<u64>, k: u32, more: bool) -> Page {
        let source = Lab::new(1..=1);
        let mut entries = Vec::new();
        for n in n {
            source.hear(1, &of(n, k));
            source.seals.work(&CHAIN, || source.now);
            let table = lock(&source.seals.table);
            entries.push(Told::new(out(n), table.get(&out(n)).unwrap()));
        }
        Page {
            after: None,
            more,
            entries,
        }
    }

    /// A walk and a peer that floods have each its turn.
    #[test]
    fn a_walk_goes_on_through_a_flood() {
        let lab = Lab::new(1..=2);
        let asked = lab.seals.questions(&[(2, addr(2))], 0, lab.now);
        assert_eq!(asked.len(), 1);
        assert!(lab
            .seals
            .answered(2, first_page(100..130, 3, false), lab.now));
        for n in 0..64 {
            assert!(lab.hear(1, &of(n, 1)));
        }
        for _ in 0..60 {
            lab.seals.work(&CHAIN, || lab.now);
        }
        let known =
            |n: std::ops::Range<u64>| n.filter(|n| lab.number(*n, Side::Funder) > 0).count();
        assert_eq!((known(0..64), known(100..130)), (30, 30));
    }

    /// What a walk teaches rests as the seals of peers do.
    #[test]
    fn a_walk_rests_after_a_long_check() {
        let lab = Lab::new(1..=2);
        lab.seals.questions(&[(2, addr(2))], 0, lab.now);
        let long = LONG as u32 + 1;
        assert!(lab
            .seals
            .answered(2, first_page(0..3, long, false), lab.now));
        let time = std::cell::Cell::new(lab.now);
        let clock = || {
            time.set(time.get() + Duration::from_millis(25));
            time.get()
        };
        assert!(lab.seals.work(&CHAIN, clock).is_some());
        assert_eq!(
            lab.seals.wake(),
            Some(time.get() + Duration::from_millis(75))
        );
        assert!(lab.seals.work(&CHAIN, clock).is_none());
        // A short one of a peer passes.
        lab.hear(1, &of(9, 1));
        assert!(lab.seals.work(&CHAIN, clock).is_some());
        assert_eq!(lab.number(9, Side::Funder), 1);
        time.set(time.get() + Duration::from_millis(75));
        assert!(lab.seals.work(&CHAIN, clock).is_some());
        assert_eq!(lab.number(1, Side::Funder), long);
    }

    /// The next page is asked for once the last is checked, and no sooner
    /// than its peer would answer.
    #[test]
    fn a_walk_asks_no_faster_than_it_is_answered() {
        let mut lab = Lab::new(1..=2);
        let called = [(2, addr(2))];
        let start = lab.now;
        assert_eq!(lab.seals.questions(&called, 0, lab.now).len(), 1);
        assert_eq!(
            lab.seals.questions(&called, 0, lab.now),
            [],
            "one at a time"
        );
        assert!(lab.seals.answered(2, first_page(0..3, 1, true), lab.now));
        lab.now += PAGE_EVERY;
        assert_eq!(
            lab.seals.questions(&called, 0, lab.now),
            [],
            "not checked yet"
        );
        lab.now = start;
        lab.run();
        lab.now = start + PAGE_EVERY - Duration::from_millis(1);
        assert_eq!(lab.seals.questions(&called, 0, lab.now), []);
        lab.now = start + PAGE_EVERY;
        let after = Some(out(2));
        let next = Question { after, most: MOST };
        assert_eq!(lab.seals.questions(&called, 0, lab.now), [(2, next)]);
    }

    /// Six pages a minute a peer, or sixty questions for one entry; and a
    /// walk asks no faster than that.
    #[test]
    fn pages_are_told_six_a_minute() {
        let lab = holding((0..5).map(|n| (n, 1)));
        let tell = |p, most, now| {
            let q = Question { after: None, most };
            lab.seals.asked(p, &q, now).is_some()
        };
        let count = |p, most, now| (0..100).filter(|_| tell(p, most, now)).count();
        assert_eq!(count(1, MOST, lab.now), 6);
        assert_eq!(count(2, 1, lab.now), 60);
        assert_eq!(count(1, 1, lab.now), 0);
        assert!(tell(1, MOST, lab.now + MINUTE / 6));
        assert!(!tell(99, 1, lab.now), "a peer that is not there");
        assert!(PAGE_EVERY * ENTRIES_A_MINUTE as u32 / u32::from(MOST) > MINUTE);
    }

    /// What is told is what another can check: entries in order, without
    /// those whose funding is gone; and whether more follow is true.
    #[test]
    fn a_page_tells_what_can_be_checked() {
        let lab = holding((0..10).map(|n| (n, 1)));
        // Channels 8 and 9 are spent.
        lab.seals.new_tip(&Fundings(8, 300), u64::MAX, lab.now);
        let mut seen = Vec::new();
        let mut after = None;
        for more in [true, false] {
            let q = Question { after, most: 4 };
            let page = lab.seals.asked(2, &q, lab.now).unwrap();
            assert_eq!(page.after, after);
            assert_eq!(Page::decode(&page.encode()).as_ref(), Ok(&page));
            seen.extend(page.entries.iter().map(Told::funding));
            after = page.entries.last().map(Told::funding);
            assert_eq!(page.more, more);
        }
        assert_eq!(seen, (0..8).map(out).collect::<Vec<_>>());
        let end = Question { after, most: 3 };
        let page = lab.seals.asked(2, &end, lab.now).unwrap();
        assert_eq!((page.entries.len(), page.more), (0, false));
    }
}
