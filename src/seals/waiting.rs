//! First seals that came too early.
//!
//! A first seal is taken once a block stands over the one that holds the
//! funding ([`BLOCKS_OVER`](super::BLOCKS_OVER)). Blocks do not reach every
//! node at the same time: a seal passed on at once can arrive before the
//! block that lets it in, and nobody would send it again before the next
//! payment. So it waits here for a few blocks, and is checked again.
//!
//! Nothing is known of these seals but their form, and no hash is spent on
//! them: anybody can make up as many as they like. So there is little room,
//! for little time, and whoever fills it waits outside. Of what one peer
//! sends, the first is what stays: an honest one tells the most valuable
//! channels first.

use super::{standing, Outputs, Seal};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How many seals wait at the most: 300 kB.
pub const ROOM: usize = 1_024;
/// How long one waits: about five blocks.
pub const PATIENCE: Duration = Duration::from_secs(600);

struct Early {
    seal: Seal,
    /// The peer it came from, by whatever number its caller gives it.
    from: u64,
    since: Instant,
}

/// The seals that wait, the oldest first.
#[derive(Default)]
pub struct Waiting(Vec<Early>);

impl Waiting {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Lets a seal wait, that a check has dropped for
    /// [`NoOutput`](super::Dropped::NoOutput) or
    /// [`TooEarly`](super::Dropped::TooEarly). One without its condition
    /// could never be taken, and does not.
    ///
    /// Who sends a later state of the same side of the same channel replaces
    /// its own; the very same seal, from many peers, waits once. When there
    /// is no more room, the peer that has the most waiting gives the place of
    /// its last one, and has none to take.
    pub fn put(&mut self, seal: Seal, from: u64, now: Instant) {
        self.expire(now);
        if seal.condition().is_none() || self.0.iter().any(|e| e.seal == seal) {
            return;
        }
        let same = |e: &Early| {
            e.from == from && e.seal.funding == seal.funding && e.seal.side == seal.side
        };
        if let Some(at) = self.0.iter().position(same) {
            if self.0[at].seal.k > seal.k {
                return;
            }
            self.0.remove(at);
        }
        if self.0.len() >= ROOM {
            let mut count = BTreeMap::new();
            for e in &self.0 {
                *count.entry(e.from).or_insert(0) += 1;
            }
            let most = count.values().max();
            if count.get(&from) == most {
                return;
            }
            let goes = |e: &Early| count.get(&e.from) == most;
            if let Some(at) = self.0.iter().rposition(goes) {
                self.0.remove(at);
            }
        }
        self.0.push(Early {
            seal,
            from,
            since: now,
        });
    }

    /// Takes out those that can be checked again, `chain` having a new
    /// block, each with the peer it came from: their output is there now, and
    /// deep enough.
    pub fn ready(&mut self, chain: &impl Outputs, now: Instant) -> Vec<(u64, Seal)> {
        self.expire(now);
        let all = std::mem::take(&mut self.0);
        let (ready, still): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|e| standing(chain, &e.seal.funding).is_ok());
        self.0 = still;
        ready.into_iter().map(|e| (e.from, e.seal)).collect()
    }

    /// Puts back those that came while these were looked at.
    pub(super) fn and(&mut self, others: Waiting, now: Instant) {
        for e in others.0 {
            self.put(e.seal, e.from, now);
        }
    }

    fn expire(&mut self, now: Instant) {
        self.0
            .retain(|e| now.saturating_duration_since(e.since) < PATIENCE);
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::tests::{out, All};
    use super::super::{Side, CONDITION_LEN};
    use super::*;
    use crate::tx::OutPoint;
    use crate::utxo::UtxoEntry;

    /// The first seal of channel `n`, that nobody has checked.
    fn seal(n: u64, k: u32) -> Seal {
        let x = [k as u8; 32];
        Seal::new(out(n), Side::Funder, k, x, Some([7; CONDITION_LEN])).unwrap()
    }

    const NONE: All = All(false, 100);
    const EVERY_ONE: All = All(true, 100);

    /// A chain that holds the funding of these channels, made at that height.
    struct Holding(Vec<(u64, u64)>, u64);

    impl Outputs for Holding {
        fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry> {
            let (_, height) = self.0.iter().find(|(n, _)| out(*n) == *o)?;
            Some(UtxoEntry {
                height: *height,
                ..EVERY_ONE.unspent(o)?
            })
        }
        fn tip(&self) -> u64 {
            self.1
        }
    }

    /// Every seal that waits, with who sent it.
    fn all(w: &mut Waiting, now: Instant) -> Vec<(u64, Seal)> {
        w.ready(&EVERY_ONE, now)
    }

    /// A seal waits for the block that holds its funding, then for one over
    /// it, and comes out once.
    #[test]
    fn a_first_seal_waits_for_its_block() {
        let now = Instant::now();
        let mut w = Waiting::default();
        w.put(seal(1, 5), 40, now);
        w.put(seal(2, 6), 41, now);
        assert_eq!(w.ready(&NONE, now), []);
        assert_eq!(w.ready(&Holding(vec![(1, 100)], 100), now), []);
        assert_eq!(w.len(), 2);
        let over = Holding(vec![(1, 100), (2, 101)], 101);
        assert_eq!(w.ready(&over, now), [(40, seal(1, 5))]);
        assert_eq!(w.ready(&over, now), []);
        assert_eq!(all(&mut w, now), [(41, seal(2, 6))]);
        assert!(w.is_empty());
        // Without its condition it could wait for ever.
        let short = Seal::new(out(3), Side::Funder, 5, [0; 32], None).unwrap();
        w.put(short, 40, now);
        assert!(w.is_empty());
    }

    /// Ten minutes, whatever comes meanwhile.
    #[test]
    fn a_seal_does_not_wait_for_ever() {
        let start = Instant::now();
        let last = start + PATIENCE - Duration::from_millis(1);
        let mut w = Waiting::default();
        w.put(seal(1, 5), 40, start);
        w.put(seal(1, 5), 41, last);
        assert_eq!(w.ready(&NONE, last), []);
        assert_eq!(w.len(), 1);
        w.put(seal(2, 5), 40, start + PATIENCE);
        assert_eq!(all(&mut w, start + PATIENCE), [(40, seal(2, 5))]);
        w.put(seal(3, 5), 40, start);
        assert_eq!(all(&mut w, start + PATIENCE), []);
    }

    /// The same seal from all the peers takes one place. A later one of the
    /// same side takes the place of the first, and only of the same peer: a
    /// false one with a high number would else push out the true one.
    #[test]
    fn a_seal_takes_one_place() {
        let now = Instant::now();
        let mut w = Waiting::default();
        for from in 0..100 {
            w.put(seal(1, 5), from, now);
        }
        assert_eq!(w.len(), 1);
        w.put(seal(1, 7), 0, now);
        w.put(seal(1, 6), 0, now);
        assert_eq!(w.len(), 1, "the latest of what a peer sent");
        w.put(seal(1, 9), 1, now);
        let acceptor = Seal::new(out(1), Side::Acceptor, 1, [1; 32], Some([7; CONDITION_LEN]));
        w.put(acceptor.clone().unwrap(), 0, now);
        w.put(seal(2, 1), 0, now);
        assert_eq!(
            all(&mut w, now),
            [
                (0, seal(1, 7)),
                (1, seal(1, 9)),
                (0, acceptor.unwrap()),
                (0, seal(2, 1))
            ]
        );
    }

    /// One peer sends a hundred thousand of them: what the others sent stays,
    /// and its own first ones; newcomers find room, each at its cost alone.
    #[test]
    fn a_flood_waits_outside() {
        let now = Instant::now();
        let mut w = Waiting::default();
        w.put(seal(1, 5), 40, now);
        w.put(seal(2, 5), 41, now);
        for n in 0..100_000 {
            w.put(seal(1_000 + n, 1), 66, now);
        }
        assert_eq!(w.len(), ROOM);
        w.put(seal(3, 5), 42, now);
        w.put(seal(4, 5), 43, now);
        w.put(seal(999_999, 1), 66, now);
        assert_eq!(w.len(), ROOM);
        let left = all(&mut w, now);
        assert_eq!(left[0], (40, seal(1, 5)));
        assert_eq!(left[1], (41, seal(2, 5)));
        assert_eq!(left[ROOM - 2], (42, seal(3, 5)));
        assert_eq!(left[ROOM - 1], (43, seal(4, 5)));
        // The first of the flood, less one for each newcomer.
        assert_eq!(left[2], (66, seal(1_000, 1)));
        assert_eq!(left[ROOM - 3], (66, seal(1_000 + ROOM as u64 - 5, 1)));
        // As many peers as places: a newcomer takes the last one's.
        for from in 0..=ROOM as u64 {
            w.put(seal(from, 1), from, now);
        }
        let left = all(&mut w, now);
        let who = [left[0].0, left[ROOM - 2].0, left[ROOM - 1].0];
        assert_eq!(who, [0, ROOM as u64 - 2, ROOM as u64]);
    }
}
