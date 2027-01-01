//! What a node and each of its peers owe each other in seals.
//!
//! # From a peer
//!
//! What a peer sends waits in a queue of its own, and the peers are served
//! each in turn: one that floods fills its own queue, and waits behind
//! itself. It may send [`SEALS_A_MINUTE`], and cost [`STEPS_A_MINUTE`] hashes:
//! what comes above is dropped, without blame.
//!
//! # To the peers
//!
//! Only the latest state of a side matters. So a peer is owed a *channel and
//! side*, not a message: what leaves is the latest state there is when its
//! turn comes. A side is passed on once a minute, ten at once after a
//! silence; what comes sooner waits for the next minute. And no more leaves
//! for a peer than it would read.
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
const SENT_A_MINUTE: u64 = SEALS_A_MINUTE * 9 / 10;
/// Entries a peer may ask for in a minute: six pages.
pub const ENTRIES_A_MINUTE: u64 = 6 * super::page::MOST as u64;
/// The least a question counts for.
const LEAST_ENTRIES: u64 = 50;

const MINUTE: Duration = Duration::from_secs(60);
/// How often a side is passed on, and how many times at once after a silence.
const SIDE_EVERY: Duration = MINUTE;
const SIDE_BURST: u32 = 10;

/// Seals of one peer that wait for a check: all that it may send at once. An
/// honest one that passes on a burst loses none of it.
const QUEUE: usize = SEALS_A_MINUTE as usize;
/// Sides owed to one peer: two minutes of sending.
const OWED: usize = 1_200;
/// Channels remembered as known to one peer.
pub const KNOWN: usize = 4_096;
/// Sides whose pace is remembered: ten times what all the peers can bring in
/// a minute.
const PACES: usize = 65_536;

/// A check of more hashes than this is a long one: a few milliseconds.
pub const LONG: u64 = 4_096;

/// The peer whose number no peer has: this node, for the seals that wait for
/// a check and whose sender has left.
pub const NOBODY: u64 = 0;

/// A side of a channel.
pub type Key = (OutPoint, Side);

/// A budget that fills with time: when all of it is there again.
#[derive(Clone, Copy, Debug)]
struct Pace(Instant);

impl Pace {
    /// Takes `cost` from what `full` holds, or nothing if it is not there.
    fn take(&mut self, now: Instant, cost: Duration, full: Duration) -> bool {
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
fn part(n: u64, most: u64) -> Duration {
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
    /// What it is owed, in the order it is to leave. `owed` decides:
    /// `order` may hold some that are no longer in it.
    order: VecDeque<Key>,
    owed: BTreeSet<Key>,
}

impl Link {
    fn new(now: Instant) -> Link {
        Link {
            queue: VecDeque::new(),
            seals: Pace(now),
            steps: Pace(now),
            sent: Pace(now),
            asked: Pace(now),
            known: Known::default(),
            wanted: HashSet::new(),
            order: VecDeque::new(),
            owed: BTreeSet::new(),
        }
    }

    fn owe(&mut self, key: Key) {
        if self.order.len() < OWED && self.owed.insert(key) {
            self.order.push_back(key);
        }
    }
}

/// How often a side is passed on.
struct SidePace {
    pace: Pace,
    /// A later state waits for the pace, and who it came from.
    held: Option<u64>,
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
    /// The sides held back, by the time at which they may leave.
    due: BTreeSet<(Instant, Key)>,
    hash: RandomState,
}

impl Relay {
    pub fn new(now: Instant) -> Relay {
        Relay {
            links: BTreeMap::from([(NOBODY, Link::new(now))]),
            last: NOBODY,
            sides: BTreeMap::new(),
            due: BTreeSet::new(),
            hash: RandomState::new(),
        }
    }

    /// A peer that reads seals is there. Said twice, it changes nothing: its
    /// budgets do not begin again.
    pub fn joined(&mut self, peer: u64, now: Instant) {
        self.links.entry(peer).or_insert_with(|| Link::new(now));
    }

    /// It has left. What it sent and was not checked goes with it.
    pub fn left(&mut self, peer: u64) {
        if peer != NOBODY {
            self.links.remove(&peer);
        }
    }

    /// The peers that read seals.
    pub fn peers(&self) -> usize {
        self.links.len() - 1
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

    /// What a seal of that peer has cost.
    pub fn charge(&mut self, peer: u64, steps: u64, now: Instant) {
        if let Some(l) = self.links.get_mut(&peer) {
            l.steps.take(now, part(steps, STEPS_A_MINUTE), MINUTE);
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
            l.owed.remove(key);
        }
    }

    /// May this peer be asked for that entry? Once.
    pub fn may_ask(&mut self, peer: u64, o: &OutPoint) -> bool {
        let channel = self.channel(o);
        let l = self.links.get_mut(&peer).filter(|_| peer != NOBODY);
        l.is_some_and(|l| l.wanted.len() < KNOWN && l.wanted.insert(channel))
    }

    /// May this peer be told `most` entries?
    pub fn may_tell(&mut self, peer: u64, most: u16, now: Instant) -> bool {
        let cost = part(u64::from(most).max(LEAST_ENTRIES), ENTRIES_A_MINUTE);
        let l = self.links.get_mut(&peer);
        l.is_some_and(|l| l.asked.take(now, cost, MINUTE))
    }

    /// A later state of a side is held, which came from `from`: it is owed to
    /// every other peer, now or when its minute comes.
    pub fn pass_on(&mut self, key: Key, from: u64, now: Instant) {
        if !self.sides.contains_key(&key) && self.sides.len() >= PACES {
            self.sides.retain(|_, s| s.held.is_some() || s.pace.0 > now);
            if self.sides.len() >= PACES {
                return;
            }
        }
        let side = self.sides.entry(key).or_insert(SidePace {
            pace: Pace(now),
            held: None,
        });
        if side.held.is_some() {
            side.held = Some(from);
        } else if side.pace.take(now, SIDE_EVERY, SIDE_EVERY * SIDE_BURST) {
            self.owe(key, from);
        } else {
            side.held = Some(from);
            let at = side.pace.0 - SIDE_EVERY * (SIDE_BURST - 1);
            self.due.insert((at, key));
        }
    }

    fn owe(&mut self, key: Key, from: u64) {
        for (peer, link) in &mut self.links {
            if *peer != from && *peer != NOBODY {
                link.owe(key);
            }
        }
    }

    /// The seals that leave now, `most` of them, each with the peer it is
    /// for; those held back whose minute has come among them.
    pub fn leaving(&mut self, table: &Table, most: usize, now: Instant) -> Vec<(u64, Seal)> {
        while let Some((at, key)) = self.due.first().copied() {
            if at > now {
                break;
            }
            self.due.pop_first();
            let side = self.sides.get_mut(&key);
            if let Some((side, from)) = side.and_then(|s| s.held.take().map(|from| (s, from))) {
                side.pace.take(now, SIDE_EVERY, SIDE_EVERY * SIDE_BURST);
                self.owe(key, from);
            }
        }
        let mut out = Vec::new();
        for (peer, link) in &mut self.links {
            while let Some(key) = link.order.front().copied() {
                // No longer owed: it was told by the peer itself meanwhile.
                if !link.owed.contains(&key) {
                    link.order.pop_front();
                    continue;
                }
                if out.len() >= most || !link.sent.take(now, part(1, SENT_A_MINUTE), MINUTE) {
                    break;
                }
                link.order.pop_front();
                link.owed.remove(&key);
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

    /// When there is something to send again, if nothing else happens.
    pub fn wake(&self) -> Option<Instant> {
        let owed = self.links.values().filter(|l| !l.order.is_empty());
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
