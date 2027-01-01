//! The seals of this node's own channels, told to its peers.
//!
//! When and to whom is [`crate::seals::own`]. The channels are asked once a
//! second what the other sides gave up last; they wait for nothing here.

use super::seals::View;
use super::{frame_of, Node};
use crate::outbox::Outbox;
use crate::seals::desk::Seals;
use crate::seals::own::{Own, Peer, Telling};
use crate::seals::tower::Tower;
use crate::seals::Seal;
use crate::tx::OutPoint;
use crate::wire::Message;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

/// What is left to a seal once it has left this program, before the links
/// are cut: a link closed with something unread in it throws away what the
/// other side has not read, and the Tor of this node may have to carry it.
const LEAVE: Duration = Duration::from_millis(800);

impl Node {
    /// What is told of this node's own channels: held for some lookups.
    pub(super) fn own_seals(&self) -> MutexGuard<'_, Own> {
        let own = &self.seals.own;
        own.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The seals of this node's channels that another node would take, each
    /// in the table of this one. `None` as long as no channels are there: it
    /// is not their start yet.
    fn latest_seals(&self, seals: &Seals, mut learned: impl FnMut(OutPoint)) -> Option<Vec<Seal>> {
        let mut all = self.channel_sink()?.latest_seals();
        all.retain(|seal| {
            let own = seals.own(seal, &View(self));
            if own.learned {
                learned(seal.funding());
            }
            own.to_tell
        });
        Some(all)
    }

    fn seal_readers(&self) -> Vec<Peer> {
        let g = self.shared.lock().unwrap();
        let reads = |p: &&_| {
            let p: &super::Peer = p;
            p.handshaked && super::reads_seals(p.version)
        };
        let readers = g.peers.iter().filter(|(_, p)| reads(p));
        readers
            .map(|(id, p)| Peer {
                id: *id,
                called: p.outbound,
            })
            .collect()
    }

    /// Once a second: what the channels have that the peers must know.
    pub(super) fn tell_own_seals(&self, seals: &Seals, tower: &mut Tower, random: u64) {
        let latest = self.latest_seals(seals, |o| tower.learned(&o, seals.table()));
        let Some(latest) = latest else {
            return;
        };
        let peers = self.seal_readers();
        let (out, fundings) = {
            let mut own = self.own_seals();
            let out = own.look(&latest, &peers, random, Instant::now());
            (out, own.fundings())
        };
        tower.own(fundings);
        self.send_own(out);
    }

    /// Ahead of the blocks that a peer is being sent, and never dropped.
    fn send_own(&self, out: Vec<(u64, Seal)>) -> Vec<Arc<Outbox>> {
        let mut used = Vec::new();
        for (peer, seal) in out {
            let g = self.shared.lock().unwrap();
            let writer = g.peers.get(&peer).map(|p| p.writer.clone());
            drop(g);
            if let (Some(writer), Some(seals)) = (writer, self.seals()) {
                let seal = seals.as_told(peer, &seal);
                writer.push_force(frame_of(&Message::Seal(seal), self.magic));
                used.push(writer);
            }
        }
        used
    }

    /// Before this node stops: every peer is told what none of them is known
    /// to have from the others, and given `most` to take it.
    pub fn tell_seals_before_stop(&self, most: Duration) {
        let Some(seals) = self.seals() else {
            return;
        };
        let Some(latest) = self.latest_seals(seals, |_| ()) else {
            return;
        };
        let peers = self.seal_readers();
        let out = self.own_seals().stop(&latest, &peers, Instant::now());
        let used = self.send_own(out);
        if used.is_empty() {
            return;
        }
        let start = Instant::now();
        let waiting = || used.iter().any(|w| !w.is_closed() && w.queued_bytes() > 0);
        while waiting() && start.elapsed() < most {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(LEAVE.min(most.saturating_sub(start.elapsed())));
    }

    /// How far the latest seal of one of this node's channels went. `None` if
    /// it has none.
    pub fn seal_told(&self, funding: &OutPoint) -> Option<Telling> {
        self.own_seals().telling(funding)
    }
}
