//! What a node and each of its peers owe each other in seals.
//!
//! # From a peer
//!
//! What a peer sends waits in a queue of its own, and the peers are served
//! each in turn: one that floods fills its own queue, and waits behind
//! itself. It may send [`SEALS_A_MINUTE`], and cost [`STEPS_A_MINUTE`] hashes:
//! what comes above is dropped, without blame.
//!
//! What it sent before it left is checked all the same, in its turn: a wallet
//! that tells its last seal and goes is the one that needs it the most.
//!
//! # To the peers
//!
//! Only the latest state of a side matters. So a peer is owed a *channel and
//! side*, not a message: what leaves is the latest state there is when its
//! turn comes. A side is passed on once a minute, ten at once after a
//! silence; what comes sooner waits for the next minute. And no more leaves
//! for a peer than it would read.
//!
//! When there is more to say than a link can carry, **the channel worth the
//! most goes first**, and the one worth the least gives its place when there
//! is none left. In the order of arrival, 870 channels of the smallest size,
//! less than one coin in all, each making a payment a minute, took two places
//! in three on every link, and the last seal of an honest channel was lost on
//! the way. By value, whoever wants to hold back a channel must lock some 270
//! times what it holds, and keep them busy.
//!
//! Who has sent a seal has it, and is not sent it. The condition goes along
//! the first time a peer is told of a channel; what each was told is
//! remembered for the last [`KNOWN`] channels.
//!
//! Nothing here opens a connection or reads a clock: every call is given the
//! time.

use super::table::Table;
use super::{Allowance, Held, Seal, Side};
use crate::tx::OutPoint;
use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::time::{Duration, Instant};

/// Seals a peer may send in a minute.
pub const SEALS_A_MINUTE: u64 = 600;
/// Hashes that its seals may cost in a minute: eight checks of a whole chain
/// of secrets.
pub const STEPS_A_MINUTE: u64 = 8 * super::LAST;
/// Seals sent to a peer in a minute: a little less than it reads, for those
/// that a slow link delivers all at once.
pub(super) const SENT_A_MINUTE: u64 = SEALS_A_MINUTE * 9 / 10;
/// Entries a peer may ask for in a minute: six pages.
pub const ENTRIES_A_MINUTE: u64 = 6 * super::page::MOST as u64;
/// The least a question counts for.
const LEAST_ENTRIES: u64 = 50;

pub(super) const MINUTE: Duration = Duration::from_secs(60);
/// How often a side is passed on, and how many times at once after a silence.
const SIDE_EVERY: Duration = MINUTE;
const SIDE_BURST: u32 = 10;

/// Seals of one peer that wait for a check: all that it may send at once. An
/// honest one that passes on a burst loses none of it.
const QUEUE: usize = SEALS_A_MINUTE as usize;
/// Peers that have left, and whose queue is not empty yet.
const GONE: usize = 32;
/// Sides owed to one peer: two minutes of sending.
const OWED: usize = 1_200;
/// Channels remembered as known to one peer.
pub const KNOWN: usize = 4_096;
/// Sides whose pace is remembered: ten times what all the peers can bring in
/// a minute.
const PACES: usize = 65_536;
/// How often those that no longer hold anything back are forgotten, when
/// there is no more room.
const FORGET_EVERY: Duration = Duration::from_secs(10);

/// A check of more hashes than this is a long one: a few milliseconds.
pub const LONG: u64 = 4_096;

/// The peer whose number no peer has: this node, for the seals that wait for
/// a check and whose sender has left.
pub const NOBODY: u64 = 0;

/// A side of a channel.
pub type Key = (OutPoint, Side);

/// A budget that fills with time: when all of it is there again.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pace(pub(super) Instant);

impl Pace {
    /// Takes `cost` from what `full` holds, or nothing if it is not there.
    pub(super) fn take(&mut self, now: Instant, cost: Duration, full: Duration) -> bool {
        let used = self.0.saturating_duration_since(now) + cost;
        if used > full {
            return false;
        }
        self.0 = now + used;
        true
    }

    fn left(&self, now: Instant, full: Duration) -> Duration {
        full.saturating_sub(self.0.saturating_duration_since(now))
    }
}

/// The part of a minute that `n` are, of `most` a minute.
pub(super) fn part(n: u64, most: u64) -> Duration {
    Duration::from_nanos(n.saturating_mul(MINUTE.as_nanos() as u64) / most)
}

/// The last channels a peer is known to have, as 8 bytes each.
#[derive(Default)]
struct Known {
    order: VecDeque<u64>,
    set: HashSet<u64>,
}

impl Known {
    fn add(&mut self, channel: u64) {
        if !self.set.insert(channel) {
            return;
        }
        self.order.push_back(channel);
        if self.order.len() > KNOWN {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }
}

/// What is between this node and one peer.
struct Link {
    /// It has left: only its queue is still of use.
    gone: bool,
    /// It told something false: nothing it sent is worth a check any more.
    lied: bool,
    /// What it sent, waiting for a check.
    queue: VecDeque<Seal>,
    /// What it may still send, and cost; what it may still be told, and ask.
    seals: Pace,
    steps: Pace,
    sent: Pace,
    asked: Pace,
    known: Known,
    /// Channels it was asked for, once each.
    wanted: HashSet<u64>,
    /// What it is owed, and the same in the order it leaves.
    owed: BTreeMap<Key, Place>,
    order: BTreeSet<(Place, Key)>,
}

/// A place among what is owed to a peer: the value of the channel, the most
/// first, then the turn in which it came.
type Place = (Reverse<u64>, u64);

impl Link {
    fn new(now: Instant) -> Link {
        Link {
            gone: false,
            lied: false,
            queue: VecDeque::new(),
            seals: Pace(now),
            steps: Pace(now),
            sent: Pace(now),
            asked: Pace(now),
            known: Known::default(),
            wanted: HashSet::new(),
            owed: BTreeMap::new(),
            order: BTreeSet::new(),
        }
    }

    /// Owed already, a side keeps its place: what leaves is the latest state.
    fn owe(&mut self, key: Key, place: Place) {
        if self.owed.contains_key(&key) {
            return;
        }
        if self.owed.len() >= OWED {
            match self.order.last() {
                Some(&(least, other)) if place < least => self.settled(&other),
                _ => return,
            }
        }
        self.owed.insert(key, place);
        self.order.insert((place, key));
    }

    /// A side is owed no more.
    fn settled(&mut self, key: &Key) {
        if let Some(place) = self.owed.remove(key) {
            self.order.remove(&(place, *key));
        }
    }
}

/// How often a side is passed on.
struct SidePace {
    pace: Pace,
    /// What its channel holds, in units.
    value: u64,
    /// A later state waits for the pace: until when, and who it came from.
    held: Option<(Instant, u64)>,
}

/// A seal whose turn has come.
pub struct Job {
    pub from: u64,
    pub seal: Seal,
    pub held: Held,
    pub may: Allowance,
}

/// What became of a seal that a peer sent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Heard {
    /// Queued, the only one of its peer: somebody may have to be woken.
    First,
    Queued,
    /// Above its budget, or its queue is full.
    Dropped,
}

pub struct Relay {
    links: BTreeMap<u64, Link>,
    /// The last peer served.
    last: u64,
    sides: BTreeMap<Key, SidePace>,
    /// The same by value: the first is the one to go.
    by_value: BTreeSet<(u64, Key)>,
    /// The sides held back, by the time at which they may leave.
    due: BTreeSet<(Instant, Key)>,
    /// When those that hold nothing back were last forgotten.
    forgot: Instant,
    /// How many times something was owed to all.
    turn: u64,
    hash: RandomState,
}

impl Relay {
    pub fn new(now: Instant) -> Relay {
        Relay {
            links: BTreeMap::from([(NOBODY, Link::new(now))]),
            last: NOBODY,
            sides: BTreeMap::new(),
            by_value: BTreeSet::new(),
            due: BTreeSet::new(),
            forgot: now,
            turn: 0,
            hash: RandomState::new(),
        }
    }

    /// A peer that reads seals is there. Said twice, it changes nothing: its
    /// budgets do not begin again.
    pub fn joined(&mut self, peer: u64, now: Instant) {
        self.links.entry(peer).or_insert_with(|| Link::new(now));
    }

    /// It has left. What it sent is still checked, in its turn, unless it
    /// lied. When too many are gone, the one that left the most to check goes.
    pub fn left(&mut self, peer: u64) {
        let Some(link) = self.links.get_mut(&peer).filter(|_| peer != NOBODY) else {
            return;
        };
        if link.lied || link.queue.is_empty() {
            self.links.remove(&peer);
            return;
        }
        link.gone = true;
        link.known = Known::default();
        link.wanted = HashSet::new();
        link.owed = BTreeMap::new();
        link.order = BTreeSet::new();
        let gone = || self.links.iter().filter(|(_, l)| l.gone);
        if gone().count() > GONE {
            if let Some((peer, _)) = gone().max_by_key(|(_, l)| l.queue.len()) {
                let peer = *peer;
                self.links.remove(&peer);
            }
        }
    }

    /// A peer told something false. If it has left, nothing else it sent is
    /// checked.
    pub fn lied(&mut self, peer: u64) {
        if let Some(link) = self.links.get_mut(&peer).filter(|_| peer != NOBODY) {
            link.lied = true;
            if link.gone {
                self.links.remove(&peer);
            }
        }
    }

    /// The peers that read seals, and are there.
    pub fn peers(&self) -> usize {
        self.links.values().filter(|l| !l.gone).count() - 1
    }

    /// The seals that wait for a check.
    pub fn queued(&self) -> usize {
        self.links.values().map(|l| l.queue.len()).sum()
    }

    /// A seal comes from a peer.
    pub fn heard(&mut self, peer: u64, seal: Seal, now: Instant) -> Heard {
        let Some(l) = self.links.get_mut(&peer) else {
            return Heard::Dropped;
        };
        if l.queue.len() >= QUEUE || !l.seals.take(now, part(1, SEALS_A_MINUTE), MINUTE) {
            return Heard::Dropped;
        }
        l.queue.push_back(seal);
        if l.queue.len() == 1 {
            Heard::First
        } else {
            Heard::Queued
        }
    }

    /// A seal to check that no budget for seals counts: one this node asked
    /// for, or one that has waited for its block.
    pub fn again(&mut self, peer: u64, seal: Seal) {
        let peer = if self.links.contains_key(&peer) {
            peer
        } else {
            NOBODY
        };
        if let Some(l) = self.links.get_mut(&peer) {
            // Twice the room: a flood from a peer is no reason to lose the
            // answer it was asked for.
            if l.queue.len() < 2 * QUEUE {
                l.queue.push_back(seal);
            }
        }
    }

    /// The next seal to check, each peer in turn. While `resting`, long
    /// checks are left where they are, and those who wait behind them too.
    pub fn next(&mut self, table: &Table, resting: bool, now: Instant) -> Option<Job> {
        let after = self.links.range(self.last + 1..).map(|(p, _)| *p);
        let before = self.links.range(..=self.last).map(|(p, _)| *p);
        let ready = |peer: &u64| {
            let first = self.links.get(peer).and_then(|l| l.queue.front());
            first.is_some_and(|seal| !resting || steps(table, seal) <= LONG)
        };
        let from = after.chain(before).find(ready)?;
        self.last = from;
        let link = self.links.get_mut(&from)?;
        let seal = link.queue.pop_front()?;
        let steps = link.steps.left(now, MINUTE).as_nanos() * u128::from(STEPS_A_MINUTE)
            / MINUTE.as_nanos();
        Some(Job {
            from,
            held: table.held(&seal.funding()),
            seal,
            may: Allowance {
                seals: 1,
                steps: steps as u64,
            },
        })
    }

    /// What a seal of that peer has cost, its check being over. One that has
    /// left is forgotten after its last.
    pub fn charge(&mut self, peer: u64, steps: u64, now: Instant) {
        if let Some(l) = self.links.get_mut(&peer) {
            l.steps.take(now, part(steps, STEPS_A_MINUTE), MINUTE);
            if l.gone && l.queue.is_empty() {
                self.links.remove(&peer);
            }
        }
    }

    fn channel(&self, o: &OutPoint) -> u64 {
        self.hash.hash_one(o)
    }

    /// A peer has shown that it has an entry for that output.
    pub fn knows(&mut self, peer: u64, o: &OutPoint) {
        let channel = self.channel(o);
        if let Some(l) = self.links.get_mut(&peer) {
            l.known.add(channel);
        }
    }

    /// A peer has the latest state of a side: it is not owed it.
    pub fn has(&mut self, peer: u64, key: &Key) {
        if let Some(l) = self.links.get_mut(&peer) {
            l.settled(key);
        }
    }

    /// May this peer be asked for that entry? Once.
    pub fn may_ask(&mut self, peer: u64, o: &OutPoint) -> bool {
        let channel = self.channel(o);
        let l = self.links.get_mut(&peer);
        let l = l.filter(|l| peer != NOBODY && !l.gone);
        l.is_some_and(|l| l.wanted.len() < KNOWN && l.wanted.insert(channel))
    }

    /// May this peer be told `most` entries?
    pub fn may_tell(&mut self, peer: u64, most: u16, now: Instant) -> bool {
        let cost = part(u64::from(most).max(LEAST_ENTRIES), ENTRIES_A_MINUTE);
        let l = self.links.get_mut(&peer);
        l.is_some_and(|l| l.asked.take(now, cost, MINUTE))
    }

    /// A later state of a side is held, of a channel worth `value`, which
    /// came from `from`: it is owed to every other peer, now or when its
    /// minute comes.
    pub fn pass_on(&mut self, key: Key, value: u64, from: u64, now: Instant) {
        if !self.sides.contains_key(&key) {
            if self.sides.len() >= PACES && !self.make_room(value, now) {
                return;
            }
            self.by_value.insert((value, key));
            let (pace, held) = (Pace(now), None);
            self.sides.insert(key, SidePace { pace, value, held });
        }
        let Some(side) = self.sides.get_mut(&key) else {
            return;
        };
        if let Some((_, who)) = &mut side.held {
            *who = from;
        } else if side.pace.take(now, SIDE_EVERY, SIDE_EVERY * SIDE_BURST) {
            self.owe(key, value, from);
        } else {
            let at = side.pace.0 - SIDE_EVERY * (SIDE_BURST - 1);
            side.held = Some((at, from));
            self.due.insert((at, key));
        }
    }

    /// Room for the pace of a side of a channel worth `value`: that of one
    /// that holds nothing back, or the least valuable, if it is worth less.
    fn make_room(&mut self, value: u64, now: Instant) -> bool {
        if now.saturating_duration_since(self.forgot) >= FORGET_EVERY {
            self.forgot = now;
            let by_value = &mut self.by_value;
            self.sides.retain(|key, s| {
                let keep = s.held.is_some() || s.pace.0 > now;
                if !keep {
                    by_value.remove(&(s.value, *key));
                }
                keep
            });
        }
        if self.sides.len() < PACES {
            return true;
        }
        let least = self.by_value.first().copied();
        let Some((_, key)) = least.filter(|(least, _)| *least < value) else {
            return false;
        };
        self.by_value.pop_first();
        let held = self.sides.remove(&key).and_then(|s| s.held);
        if let Some((at, _)) = held {
            self.due.remove(&(at, key));
        }
        true
    }

    fn owe(&mut self, key: Key, value: u64, from: u64) {
        self.turn += 1;
        for (peer, link) in &mut self.links {
            if *peer != from && *peer != NOBODY && !link.gone {
                link.owe(key, (Reverse(value), self.turn));
            }
        }
    }

    /// The seals that leave now, `most` of them, each with the peer it is
    /// for, the most valuable channels first; those held back whose minute has
    /// come among them.
    pub fn leaving(&mut self, table: &Table, most: usize, now: Instant) -> Vec<(u64, Seal)> {
        while let Some((at, key)) = self.due.first().copied() {
            if at > now {
                break;
            }
            self.due.pop_first();
            let side = self.sides.get_mut(&key);
            if let Some((side, (_, from))) = side.and_then(|s| s.held.take().map(|h| (s, h))) {
                side.pace.take(now, SIDE_EVERY, SIDE_EVERY * SIDE_BURST);
                let value = side.value;
                self.owe(key, value, from);
            }
        }
        let mut out = Vec::new();
        for (peer, link) in &mut self.links {
            while let Some((_, key)) = link.order.first().copied() {
                if out.len() >= most || !link.sent.take(now, part(1, SENT_A_MINUTE), MINUTE) {
                    break;
                }
                link.settled(&key);
                let channel = self.hash.hash_one(key.0);
                let whole = !link.known.set.contains(&channel);
                let entry = table.get(&key.0);
                if let Some(seal) = entry.and_then(|e| e.seal(key.0, key.1, whole)) {
                    link.known.add(channel);
                    out.push((*peer, seal));
                }
            }
        }
        out
    }

    /// A seal that does not go through the queues, as a peer is to be sent
    /// it: whole if it was told nothing of that channel, short after.
    pub fn as_told(&mut self, peer: u64, seal: &Seal) -> Seal {
        let channel = self.hash.hash_one(seal.funding);
        let mut seal = seal.clone();
        if let Some(link) = self.links.get_mut(&peer) {
            if link.known.set.contains(&channel) {
                seal.condition = None;
            }
            link.known.add(channel);
        }
        seal
    }

    /// All that is remembered of peers, there or gone.
    #[cfg(test)]
    pub fn links(&self) -> usize {
        self.links.len() - 1
    }

    /// How many times a side was passed on of late; `None`, its pace is not
    /// kept.
    #[cfg(test)]
    pub fn paces(&self, key: &Key) -> Option<u32> {
        let side = self.sides.get(key)?;
        let spent = side.pace.0.saturating_duration_since(self.forgot);
        Some((spent.as_secs() / SIDE_EVERY.as_secs()) as u32)
    }

    /// When there is something to send again, if nothing else happens.
    pub fn wake(&self) -> Option<Instant> {
        let owed = self.links.values().filter(|l| !l.owed.is_empty());
        let full = MINUTE - part(1, SENT_A_MINUTE);
        let paced = owed.map(|l| l.sent.0.checked_sub(full).unwrap_or(l.sent.0));
        paced.chain(self.due.first().map(|(at, _)| *at)).min()
    }
}

/// How many hashes a seal would cost, for what the table has.
pub(super) fn steps(table: &Table, seal: &Seal) -> u64 {
    let held = table
        .get(&seal.funding())
        .map_or(0, |e| e.number(seal.side()));
    u64::from(seal.k().saturating_sub(held))
}
