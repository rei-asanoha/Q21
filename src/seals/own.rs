//! The seals of one's own channels: when each is told, to whom, and what is
//! known of how far it went.
//!
//! # When
//!
//! Once a second, this is given the latest state that the other side gave up
//! in each of one's channels. What was not told yet is told. A payment, a
//! power cut between the payment and its seal, a channel that money was added
//! to: one case, and nothing in the way of a payment. The secret is the
//! other side's: telling it can hurt nobody else.
//!
//! # To whom
//!
//! To every peer that reads seals, at once, but for one when there are three
//! or more: a payment counts as received once enough of the network can
//! punish whoever would take it back. The one left out is drawn each time
//! among the peers that this node has called. It should hear of the seal from
//! the others, and then says it here, as to any peer that has not told it
//! first: **heard back**, the seal went through the network. If it has said
//! nothing after [`ECHO`], it is told like the rest.
//!
//! What is heard back proves no more than that. Whoever pays knows their own
//! secret, and can say it back from a peer of theirs.
//!
//! # How often
//!
//! At each look, so once a second at the most for a channel, and only its
//! latest seal. The seals of others are passed on once a minute after the
//! first ten ([`super::relay`]); at that pace, the eleventh payment of ten
//! minutes would wait up to a minute for its seal, and a wallet that dies
//! meanwhile would lose what it was told it had received. A peer is sent
//! fifty of them a minute at the most: with the 540 passed on, less than the
//! 600 it reads.
//!
//! # At a start
//!
//! Nothing is told for [`QUIET`]: to tell a new peer, all at once, every
//! channel that one is a side of, says who one is. The tables that the peers
//! are asked for at a start show whether they have the seals; what none has
//! shown is told then.
//!
//! Nothing here sends, or reads a clock.

use super::page::Told;
use super::relay::{self, part, Pace, MINUTE};
use super::{Seal, Side};
use crate::tx::OutPoint;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// How long the peer left out has to say a seal back.
pub const ECHO: Duration = Duration::from_secs(3);

/// How long nothing is told at a start.
pub const QUIET: Duration = Duration::from_secs(60);

/// How many peers there must be for one to be left out.
pub const ENOUGH: usize = 3;

/// In how many peers that this node called a seal must be for its channel to
/// be said protected by the network.
pub const PROTECTED_BY: usize = 2;

/// One's own seals sent to a peer in a minute: with those passed on
/// ([`super::relay`]), less than it reads.
const SENT_A_MINUTE: u64 = relay::SEALS_A_MINUTE / 12;

const _: () = assert!(relay::SENT_A_MINUTE + SENT_A_MINUTE < relay::SEALS_A_MINUTE);

/// A peer that reads seals.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    pub id: u64,
    /// This node chose it, and called it.
    pub called: bool,
}

/// What a wallet says of the latest seal of a channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Telling {
    /// How many states the other side has given up.
    pub number: u32,
    /// How many peers were told the last one.
    pub told: usize,
    /// A peer that was not told has said it.
    pub heard_back: bool,
    /// How many of the peers that this node called have it, by what was sent
    /// to them or by their own word.
    pub with_called: usize,
}

struct Mine {
    seal: Seal,
    /// Nobody is told before.
    quiet: Option<Instant>,
    /// Those it was sent to, and whether this node had called them.
    told: BTreeMap<u64, bool>,
    /// The peer left out, and until when.
    left: Option<(u64, Instant)>,
    /// Those that said it, and were not told.
    have: BTreeSet<u64>,
    heard_back: bool,
}

impl Mine {
    fn new(seal: Seal, quiet: Option<Instant>) -> Mine {
        Mine {
            seal,
            quiet,
            told: BTreeMap::new(),
            left: None,
            have: BTreeSet::new(),
            heard_back: false,
        }
    }

    fn with_called(&self, peers: &Peers) -> usize {
        let told = self.told.values().filter(|called| **called).count();
        told + self.have.iter().filter(|id| chose(peers, **id)).count()
    }
}

/// For each peer, whether this node called it, and what it may still be sent.
type Peers = BTreeMap<u64, (bool, Option<Pace>)>;

#[derive(Default)]
pub struct Own {
    mine: BTreeMap<(OutPoint, Side), Mine>,
    peers: Peers,
    started: bool,
}

impl Own {
    /// The latest seals of one's channels, and the peers there are: what to
    /// send now, and to whom. `random` chooses who is left out.
    pub fn look(
        &mut self,
        latest: &[Seal],
        peers: &[Peer],
        random: u64,
        now: Instant,
    ) -> Vec<(u64, Seal)> {
        self.take(latest, peers, now);
        let called: Vec<u64> = peers.iter().filter(|p| p.called).map(|p| p.id).collect();
        let mut out = Vec::new();
        let known = self.peers.clone();
        // One peer is not enough to be protected, even if it says it back.
        let missing = |m: &&mut Mine| !m.heard_back || m.with_called(&known) < PROTECTED_BY;
        for m in self.mine.values_mut().filter(missing) {
            if m.quiet.is_some_and(|until| now < until) {
                continue;
            }
            m.quiet = None;
            m.left = m.left.filter(|(_, until)| now < *until);
            let fresh = m.told.is_empty() && m.have.is_empty();
            if fresh && m.left.is_none() && peers.len() >= ENOUGH && !called.is_empty() {
                let one = called[(random % called.len() as u64) as usize];
                m.left = Some((one, now + ECHO));
            }
            let left = m.left.map(|(id, _)| id);
            for (id, (called, pace)) in &mut self.peers {
                if Some(*id) != left {
                    tell(m, (*id, *called), pace, now, &mut out);
                }
            }
        }
        out
    }

    /// This node stops: what no peer is known to have from the others goes to
    /// all of them.
    pub fn stop(&mut self, latest: &[Seal], peers: &[Peer], now: Instant) -> Vec<(u64, Seal)> {
        self.take(latest, peers, now);
        let mut out = Vec::new();
        for m in self.mine.values_mut().filter(|m| !m.heard_back) {
            for (id, (called, pace)) in &mut self.peers {
                tell(m, (*id, *called), pace, now, &mut out);
            }
        }
        out
    }

    fn take(&mut self, latest: &[Seal], peers: &[Peer], now: Instant) {
        let first = !std::mem::replace(&mut self.started, true);
        let quiet = first.then(|| now + QUIET);
        for seal in latest {
            let key = (seal.funding(), seal.side());
            let known = self.mine.get(&key).map_or(0, |m| m.seal.k());
            if seal.k() > known {
                self.mine.insert(key, Mine::new(seal.clone(), quiet));
            }
        }
        let there: BTreeSet<_> = latest.iter().map(|s| (s.funding(), s.side())).collect();
        self.mine.retain(|key, _| there.contains(key));
        let now: BTreeMap<u64, bool> = peers.iter().map(|p| (p.id, p.called)).collect();
        self.peers.retain(|id, _| now.contains_key(id));
        for (id, called) in now {
            self.peers.entry(id).or_default().0 = called;
        }
        // One that came and said it since the last look was not known yet.
        for m in self.mine.values_mut() {
            m.heard_back |= m.have.iter().any(|id| chose(&self.peers, *id));
        }
    }

    /// A peer says a seal: if it is the latest of one's own, it has it.
    pub fn said(&mut self, peer: u64, seal: &Seal) {
        let Some(m) = self.mine.get_mut(&(seal.funding(), seal.side())) else {
            return;
        };
        if m.seal.k() != seal.k() || m.seal.x() != seal.x() || m.told.contains_key(&peer) {
            return;
        }
        m.have.insert(peer);
        m.heard_back |= chose(&self.peers, peer);
    }

    /// A peer shows its table, or a part of it.
    pub fn shown(&mut self, peer: u64, entries: &[Told]) {
        for told in entries {
            let o = told.funding();
            if Side::BOTH
                .iter()
                .any(|side| self.mine.contains_key(&(o, *side)))
            {
                told.seals().for_each(|seal| self.said(peer, &seal));
            }
        }
    }

    /// The channels of this node that have a seal.
    pub fn fundings(&self) -> BTreeSet<OutPoint> {
        self.mine.keys().map(|(o, _)| *o).collect()
    }

    /// How far the latest seal of a channel went.
    pub fn telling(&self, funding: &OutPoint) -> Option<Telling> {
        let mut of = Side::BOTH
            .iter()
            .map(|side| self.mine.get(&(*funding, *side)));
        let m = of.find_map(|m| m)?;
        Some(Telling {
            number: m.seal.k(),
            told: m.told.len(),
            heard_back: m.heard_back,
            with_called: m.with_called(&self.peers),
        })
    }
}

/// Is this a peer that this node has called?
fn chose(peers: &Peers, id: u64) -> bool {
    peers.get(&id).is_some_and(|(called, _)| *called)
}

/// Tells a seal to a peer that has not got it, if it still reads any.
fn tell(
    m: &mut Mine,
    (id, called): (u64, bool),
    pace: &mut Option<Pace>,
    now: Instant,
    out: &mut Vec<(u64, Seal)>,
) {
    if m.told.contains_key(&id) || m.have.contains(&id) {
        return;
    }
    let pace = pace.get_or_insert(Pace(now));
    if pace.take(now, part(1, SENT_A_MINUTE), MINUTE) {
        m.told.insert(id, called);
        out.push((id, m.seal.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{condition, x};
    use super::*;
    use crate::hash::Hash256;

    fn funding(n: u8) -> OutPoint {
        OutPoint {
            txid: Hash256([n; 32]),
            index: 0,
        }
    }

    /// The state `k` that the other side gave up in channel `n`.
    fn seal(n: u8, k: u32) -> Seal {
        let x = x(Side::Acceptor, k);
        Seal::new(funding(n), Side::Acceptor, k, x, Some(condition())).unwrap()
    }

    fn peers(called: &[u64], callers: &[u64]) -> Vec<Peer> {
        let of = |ids: &[u64], called| ids.iter().map(|id| Peer { id: *id, called }).collect();
        let (mut all, more): (Vec<_>, Vec<_>) = (of(called, true), of(callers, false));
        all.extend(more);
        all
    }

    fn to(out: &[(u64, Seal)]) -> Vec<u64> {
        let mut ids: Vec<u64> = out.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        ids
    }

    /// A wallet that has been on for a while.
    fn running(peers: &[Peer]) -> (Own, Instant) {
        let (mut own, start) = (Own::default(), Instant::now());
        assert!(own.look(&[], peers, 0, start).is_empty());
        (own, start + QUIET)
    }

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    /// Three peers or more: all but one at once, the one drawn among those
    /// that were called; told after three seconds if it says nothing.
    #[test]
    fn all_but_one_at_once() {
        let four = peers(&[1, 2, 3], &[9]);
        let mut left = BTreeSet::new();
        for random in 0..30 {
            let (mut own, now) = running(&four);
            let out = own.look(&[seal(1, 1)], &four, random, now);
            let told = to(&out);
            assert_eq!(told.len(), 3, "{told:?}");
            assert!(told.contains(&9), "one that called is never left out");
            let one = [1, 2, 3].into_iter().find(|p| !told.contains(p)).unwrap();
            left.insert(one);
            let telling = |number, told, heard_back| Telling {
                number,
                told,
                heard_back,
                // All but the one that called.
                with_called: told - 1,
            };
            assert_eq!(own.telling(&funding(1)), Some(telling(1, 3, false)));
            for s in [1.0, 2.9] {
                let out = own.look(&[seal(1, 1)], &four, random + 1, now + secs(s));
                assert!(out.is_empty());
            }
            let out = own.look(&[seal(1, 1)], &four, random + 1, now + ECHO);
            assert_eq!(to(&out), [one]);
            assert_eq!(own.telling(&funding(1)), Some(telling(1, 4, false)));
            let out = own.look(&[seal(1, 1)], &four, 0, now + secs(4_000.0));
            assert!(out.is_empty(), "told twice");
        }
        assert_eq!(left.len(), 3, "always the same: {left:?}");
    }

    /// With fewer, or with none that this node chose, nobody is left out.
    #[test]
    fn with_two_peers_all_at_once() {
        for (few, all) in [
            (peers(&[1, 2], &[]), vec![1, 2]),
            (peers(&[1], &[]), vec![1]),
            (peers(&[], &[7, 8, 9]), vec![7, 8, 9]),
        ] {
            let (mut own, now) = running(&few);
            assert_eq!(to(&own.look(&[seal(1, 1)], &few, 0, now)), all);
        }
        // Nobody: told when somebody comes.
        let (mut own, now) = running(&[]);
        assert!(own.look(&[seal(1, 1)], &[], 0, now).is_empty());
        let one = peers(&[], &[5]);
        let out = own.look(&[seal(1, 1)], &one, 0, now + secs(900.0));
        assert_eq!(to(&out), [5]);
    }

    /// The peer left out says it back: it went through the network, and
    /// nothing more is told. One that was told proves nothing, nor one that
    /// called, nor another state, nor another secret.
    #[test]
    fn heard_back_from_the_one_left_out_only() {
        let four = peers(&[1, 2, 3], &[9]);
        let (mut own, now) = running(&four);
        let told = to(&own.look(&[seal(1, 5)], &four, 0, now));
        assert_eq!(told, [2, 3, 9]);
        let back = |own: &Own| own.telling(&funding(1)).unwrap().heard_back;
        own.said(2, &seal(1, 5));
        own.said(9, &seal(1, 5));
        own.said(1, &seal(1, 4));
        let x = [7; 32];
        own.said(
            1,
            &Seal::new(funding(1), Side::Acceptor, 5, x, None).unwrap(),
        );
        own.said(1, &seal(2, 5));
        own.said(77, &seal(1, 5));
        assert!(!back(&own));
        own.said(1, &seal(1, 5));
        assert!(back(&own));
        let out = own.look(&[seal(1, 5)], &four, 0, now + ECHO);
        assert!(out.is_empty());
        // The next payment begins again.
        let out = own.look(&[seal(1, 6)], &four, 1, now + ECHO);
        assert_eq!(to(&out), [1, 3, 9]);
        assert!(!back(&own));
        assert_eq!(own.fundings(), BTreeSet::from([funding(1)]));
    }

    /// At a start, nothing is told for a minute; what a peer shows to have is
    /// not told at all; and a payment made meanwhile does not wait.
    #[test]
    fn a_start_is_quiet_and_a_payment_is_not() {
        let three = peers(&[1, 2, 3], &[]);
        let (mut own, now) = (Own::default(), Instant::now());
        let all = [seal(1, 5), seal(2, 5), seal(3, 5)];
        assert!(own.look(&all, &three, 0, now).is_empty());
        // The table of a peer: that one, an older state, one of somebody else.
        let told = |n, k| {
            Told::new(
                funding(n),
                &super::super::tests::entry_of(&condition(), 1, [0, k]),
            )
        };
        own.shown(2, &[told(1, 4), told(2, 5), told(9, 5)]);
        assert!(own.telling(&funding(2)).unwrap().heard_back);
        assert!(!own.telling(&funding(1)).unwrap().heard_back);
        let all = [seal(1, 5), seal(2, 5), seal(3, 6)];
        let out = own.look(&all, &three, 0, now + secs(1.0));
        assert!(out.iter().all(|(_, s)| *s == seal(3, 6)));
        assert_eq!(out.len(), 2);
        own.said(1, &seal(3, 6));
        assert!(own.look(&all, &three, 0, now + secs(59.0)).is_empty());
        // One peer that shows it is not enough to be protected: two more are
        // told of the second.
        let out = own.look(&all, &three, 0, now + QUIET);
        let of = |k: u8| {
            out.iter()
                .filter(move |(_, s)| s.funding() == funding(k))
                .count()
        };
        assert_eq!((of(1), of(2), of(3)), (2, 2, 0));
    }

    /// Protected: in two peers that this node called, whatever those that
    /// called it say, and as many as they are.
    #[test]
    fn two_called_peers_make_a_channel_protected() {
        let with = |called: &[u64], callers: &[u64], said: &[u64]| {
            let all = peers(called, callers);
            let (mut own, now) = running(&all);
            own.look(&[seal(1, 5)], &all, 0, now);
            said.iter().for_each(|id| own.said(*id, &seal(1, 5)));
            own.telling(&funding(1)).unwrap().with_called >= PROTECTED_BY
        };
        assert!(with(&[1, 2], &[], &[]));
        assert!(!with(&[1], &[], &[]) && !with(&[1], &[7, 8, 9], &[7, 8, 9]));
        assert!(!with(&[], &[], &[]));
        // One is left out: it counts once it says it.
        assert!(!with(&[1, 2], &[7], &[]) && with(&[1, 2], &[7], &[1]));
        // One that left had it.
        let (two, none) = (peers(&[1, 2], &[]), peers(&[], &[]));
        let (mut own, now) = running(&two);
        own.look(&[seal(1, 5)], &two, 0, now);
        own.look(&[seal(1, 5)], &none, 0, now + secs(60.0));
        assert_eq!(own.telling(&funding(1)).unwrap().with_called, 2);
    }

    /// A stop tells all that is not known to have gone through, to every peer
    /// that was not told: the one left out, and what a start holds back.
    #[test]
    fn a_stop_leaves_nothing_untold() {
        let three = peers(&[1, 2, 3], &[]);
        let (mut own, now) = running(&three);
        own.look(&[seal(1, 5), seal(2, 5)], &three, 0, now);
        own.said(1, &seal(2, 5));
        let latest = [seal(1, 5), seal(2, 5), seal(3, 1)];
        let out = own.stop(&latest, &three, now);
        let of = |n: u8| out.iter().filter(move |(_, s)| s.funding() == funding(n));
        assert_eq!(of(1).map(|(id, _)| *id).collect::<Vec<_>>(), [1]);
        assert_eq!(of(2).count(), 0);
        assert_eq!(of(3).count(), 3);

        let (mut own, now) = (Own::default(), Instant::now());
        own.look(&[seal(1, 5)], &three, 0, now);
        assert_eq!(to(&own.stop(&[seal(1, 5)], &three, now)), [1, 2, 3]);
    }

    /// A peer that comes and says the seal before this has heard of the peer:
    /// it counts at the next look, if this node had called it.
    #[test]
    fn a_word_that_comes_before_its_peer_counts() {
        for called in [true, false] {
            let (one, two) = (peers(&[1], &[]), peers(&[1], &[]));
            let (mut own, now) = running(&one);
            own.look(&[seal(1, 5)], &one, 0, now);
            own.said(2, &seal(1, 5));
            assert!(!own.telling(&funding(1)).unwrap().heard_back);
            let all = [two, vec![Peer { id: 2, called }]].concat();
            assert!(own.look(&[seal(1, 5)], &all, 0, now).is_empty());
            assert_eq!(own.telling(&funding(1)).unwrap().heard_back, called);
        }
    }

    /// A peer that comes, as long as nothing was heard back, is told too; one
    /// that left and came back has another number, and is another peer.
    #[test]
    fn a_new_peer_is_told_while_nothing_came_back() {
        let (one, two) = (peers(&[1], &[]), peers(&[1, 2], &[]));
        let (mut own, now) = running(&one);
        assert_eq!(to(&own.look(&[seal(1, 5)], &one, 0, now)), [1]);
        let out = own.look(&[seal(1, 5)], &two, 0, now + secs(30.0));
        assert_eq!(to(&out), [2]);
    }

    /// Many channels at once: no peer is sent more in a minute than it reads
    /// beside what is passed on, and all go in the end.
    #[test]
    fn a_wallet_of_many_channels_keeps_to_what_a_peer_reads() {
        let two = peers(&[1, 2], &[]);
        let (mut own, mut now) = running(&two);
        let all: Vec<Seal> = (0..120).map(|n| seal(n, 3)).collect();
        let first = own.look(&all, &two, 0, now);
        assert_eq!(first.len() as u64, 2 * SENT_A_MINUTE);
        let mut sent = first.len();
        for _ in 0..90 {
            now += secs(1.0);
            let out = own.look(&all, &two, 0, now);
            assert!(out.len() <= 4, "{}", out.len());
            sent += out.len();
        }
        assert_eq!(sent, 240);
    }

    /// A channel that is no more is forgotten.
    #[test]
    fn a_closed_channel_is_forgotten() {
        let one = peers(&[1], &[]);
        let (mut own, now) = running(&one);
        own.look(&[seal(1, 5)], &one, 0, now);
        own.look(&[], &one, 0, now);
        assert_eq!(own.telling(&funding(1)), None);
        assert!(own.fundings().is_empty());
    }
}
