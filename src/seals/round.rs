//! The walks through the tables of others: how a node that knows nothing
//! learns what there is, and how every node finds once a day what it missed.
//!
//! Three peers are asked for their **whole** table, each from its first entry
//! to its last. A liar can only leave entries out, or tell old states: one
//! honest peer of the three is enough, if all three are asked for everything.
//! What the second and the third tell again costs no hash.
//!
//! The three are peers that this node has called. Those that called it cost a
//! liar nothing; one that was called must first have been chosen.
//!
//! A day begins when three different peers have given their whole table. Until
//! then, whoever this node calls next is asked.
//!
//! As in [`relay`](super::relay), no connection and no clock here.

use super::page::{Page, Question, Told, MOST};
use super::Seal;
use crate::tx::OutPoint;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How many whole tables are read in a round.
pub const TABLES: usize = 3;
/// From the end of a round to the next.
pub const EVERY: Duration = Duration::from_secs(24 * 3600);
/// Between two questions to one peer: it answers six in a minute.
pub const PAGE_EVERY: Duration = Duration::from_secs(11);
/// How long an answer may take, through a slow link.
pub const PATIENCE: Duration = Duration::from_secs(180);
/// Before a peer that did not answer, or not well, is asked again.
pub const AGAIN: Duration = Duration::from_secs(600);
/// Questions to one peer that have no answer yet, at the most.
const OPEN: usize = 32;

/// One walk through the table of a peer.
struct Walk {
    peer: u64,
    addr: SocketAddr,
    /// The last output told.
    after: Option<OutPoint>,
    /// When the question now open was asked.
    asked: Option<Instant>,
    next: Instant,
    /// The page being checked, and whether another follows.
    page: VecDeque<Seal>,
    more: bool,
    /// Entries told so far.
    told: usize,
}

/// What an answer is for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Answer {
    /// It goes on with a walk.
    Walk,
    /// The one entry that was asked for, or what the peer had in its place.
    Only(Vec<Told>),
    /// To a question given up, or that no longer matters.
    Late,
    /// Nobody asked.
    Unasked,
}

pub struct Round {
    /// The most entries an honest table has.
    limit: usize,
    /// Who gave a whole table since the round began, and when the last did.
    whole: Vec<SocketAddr>,
    done: Option<Instant>,
    /// Who did not, and when.
    failed: Vec<(SocketAddr, Instant)>,
    walks: Vec<Walk>,
    /// The questions open: a peer answers with the `after` it was asked.
    open: Vec<(u64, Question)>,
    /// The last walk served.
    last: usize,
}

impl Round {
    pub fn new(limit: usize) -> Round {
        Round {
            limit,
            whole: Vec::new(),
            done: None,
            failed: Vec::new(),
            walks: Vec::new(),
            open: Vec::new(),
            last: 0,
        }
    }

    /// Whole tables read in this round, and walks going on.
    pub fn progress(&self) -> (usize, usize) {
        (self.whole.len(), self.walks.len())
    }

    /// What to ask now, and whom. `called` are the peers this node has
    /// called; `random` chooses among them.
    pub fn questions(
        &mut self,
        called: &[(u64, SocketAddr)],
        random: u64,
        now: Instant,
    ) -> Vec<(u64, Question)> {
        if self
            .done
            .is_some_and(|d| now.saturating_duration_since(d) >= EVERY)
        {
            self.done = None;
            self.whole.clear();
        }
        self.failed
            .retain(|(_, at)| now.saturating_duration_since(*at) < AGAIN);
        let silent = |w: &Walk| {
            w.asked
                .is_some_and(|at| now.saturating_duration_since(at) >= PATIENCE)
        };
        for w in self.walks.iter().filter(|w| silent(w)) {
            self.failed.push((w.addr, now));
        }
        self.walks.retain(|w| !silent(w));

        let mut others: Vec<&(u64, SocketAddr)> = called
            .iter()
            .filter(|(_, a)| {
                !self.whole.contains(a)
                    && !self.failed.iter().any(|(f, _)| f == a)
                    && !self.walks.iter().any(|w| w.addr == *a)
            })
            .collect();
        while self.whole.len() + self.walks.len() < TABLES && !others.is_empty() {
            let (peer, addr) = *others.swap_remove((random % others.len() as u64) as usize);
            self.walks.push(Walk {
                peer,
                addr,
                after: None,
                asked: None,
                next: now,
                page: VecDeque::new(),
                more: true,
                told: 0,
            });
        }

        let mut asked = Vec::new();
        for w in &mut self.walks {
            if w.more && w.page.is_empty() && w.asked.is_none() && w.next <= now {
                let question = Question {
                    after: w.after,
                    most: MOST,
                };
                if opened(&mut self.open, w.peer, question) {
                    w.asked = Some(now);
                    w.next = now + PAGE_EVERY;
                    asked.push((w.peer, question));
                }
            }
        }
        asked
    }

    /// Asks a peer for the one entry it has shown to have.
    pub fn only(&mut self, peer: u64, o: &OutPoint) -> Option<Question> {
        let question = Question::only(o);
        opened(&mut self.open, peer, question).then_some(question)
    }

    /// A peer answers.
    pub fn answer(&mut self, peer: u64, page: Page) -> Answer {
        let asked = |(p, q): &(u64, Question)| {
            *p == peer && q.after == page.after && page.entries.len() <= usize::from(q.most)
        };
        let Some(at) = self.open.iter().position(asked) else {
            return Answer::Unasked;
        };
        let (_, question) = self.open.remove(at);
        if question.most == 1 {
            return Answer::Only(page.entries);
        }
        let waits = |w: &&mut Walk| w.peer == peer && w.asked.is_some() && w.after == page.after;
        let Some(w) = self.walks.iter_mut().find(waits) else {
            return Answer::Late;
        };
        w.asked = None;
        w.more = page.more;
        w.told += page.entries.len();
        if let Some(last) = page.entries.last() {
            w.after = Some(last.funding());
        }
        w.page = page.entries.iter().flat_map(Told::seals).collect();
        // No honest table is larger: this one is made up as it goes.
        if w.told > self.limit {
            self.failed_with(peer);
        } else {
            self.ended();
        }
        Answer::Walk
    }

    /// The next seal to check of the pages told, each walk in turn. While
    /// `resting`, none that `long` says is a long one.
    pub fn next(&mut self, resting: bool, long: impl Fn(&Seal) -> bool) -> Option<(u64, Seal)> {
        let n = self.walks.len();
        let ready = |i: &usize| {
            let first = self.walks[*i].page.front();
            first.is_some_and(|seal| !resting || !long(seal))
        };
        let at = (1..=n).map(|i| (self.last + i) % n).find(ready)?;
        self.last = at;
        let w = &mut self.walks[at];
        let seal = w.page.pop_front()?;
        let peer = w.peer;
        self.ended();
        Some((peer, seal))
    }

    /// The seals told that wait for a check.
    pub fn queued(&self) -> usize {
        self.walks.iter().map(|w| w.page.len()).sum()
    }

    /// The walks that have nothing more to read are whole tables.
    fn ended(&mut self) {
        let over = |w: &Walk| !w.more && w.page.is_empty() && w.asked.is_none();
        for w in self.walks.iter().filter(|w| over(w)) {
            self.whole.push(w.addr);
        }
        self.walks.retain(|w| !over(w));
    }

    /// The day begins once the last whole table of the round is read.
    pub fn close(&mut self, now: Instant) {
        if self.whole.len() >= TABLES && self.done.is_none() {
            self.done = Some(now);
        }
    }

    /// A peer told something false: its walk counts for nothing.
    pub fn failed_with(&mut self, peer: u64) {
        if let Some(at) = self.walks.iter().position(|w| w.peer == peer) {
            let w = self.walks.remove(at);
            self.failed.push((w.addr, w.next));
        }
    }

    /// A peer has left: its walk is not over, and neither is the round.
    pub fn left(&mut self, peer: u64) {
        self.open.retain(|(p, _)| *p != peer);
        self.failed_with(peer);
    }
}

/// Notes a question, unless the peer already has too many open, or another
/// that begins at the same place: their answers could not be told apart.
///
/// The question of a walk given up for lack of an answer may be asked again:
/// the first answer goes to the new walk, whichever it was for, and the other
/// comes late. Both were asked. A peer that never answers keeps them open,
/// and is asked no more once it has [`OPEN`].
fn opened(open: &mut Vec<(u64, Question)>, peer: u64, question: Question) -> bool {
    let to_it = || open.iter().filter(|(p, _)| *p == peer);
    let confused =
        |q: &Question| q.after == question.after && (q.most == 1 || q.most != question.most);
    if to_it().count() >= OPEN || to_it().any(|(_, q)| confused(q)) {
        return false;
    }
    open.push((peer, question));
    true
}

#[cfg(test)]
mod tests {
    use super::super::table::tests::{entry, out};
    use super::*;

    /// Two questions that begin at the same place are never open together;
    /// and a peer that answers nothing is not asked for ever.
    #[test]
    fn questions_can_be_told_apart() {
        let now = Instant::now();
        let mut round = Round::new(1_000);
        let first = OutPoint {
            txid: crate::hash::Hash256::ZERO,
            index: 0,
        };
        let called = [(1, SocketAddr::from(([10, 0, 0, 1], 1)))];
        assert_eq!(round.questions(&called, 0, now).len(), 1);
        assert_eq!(round.only(1, &first), None, "the walk begins there");
        assert!(round.only(2, &first).is_some());
        let asked = (0..100).filter(|n| round.only(3, &out(*n)).is_some());
        assert_eq!(asked.count(), OPEN);
        // One answered makes room for one.
        let page = Page {
            after: Question::only(&out(4)).after,
            more: false,
            entries: vec![Told::new(out(4), &entry(9, 1, 0))],
        };
        assert!(matches!(round.answer(3, page), Answer::Only(_)));
        assert!(round.only(3, &out(200)).is_some());
        assert_eq!(round.only(3, &out(201)), None);
    }

    /// A peer that did not answer in time is asked again on the same link,
    /// its two answers are both expected, and there is an end to it.
    #[test]
    fn a_silent_peer_is_asked_again_and_its_late_answer_was_asked() {
        let mut now = Instant::now();
        let mut round = Round::new(1_000);
        let called = [(1, SocketAddr::from(([10, 0, 0, 1], 1)))];
        let first = round.questions(&called, 0, now);
        assert_eq!(first.len(), 1);
        now += PATIENCE;
        assert!(round.questions(&called, 0, now).is_empty(), "given up");
        now += AGAIN;
        assert_eq!(round.questions(&called, 0, now), first, "asked again");
        let page = Page {
            after: first[0].1.after,
            more: false,
            entries: vec![Told::new(out(4), &entry(9, 1, 0))],
        };
        assert_eq!(round.answer(1, page.clone()), Answer::Walk);
        assert_eq!(round.answer(1, page.clone()), Answer::Late);
        assert_eq!(round.answer(1, page), Answer::Unasked);

        let mut round = Round::new(1_000);
        let mut asked = 0;
        for _ in 0..10 * OPEN {
            asked += round.questions(&called, 0, now).len();
            now += PATIENCE.max(AGAIN);
        }
        assert_eq!(asked, OPEN);
    }
}
