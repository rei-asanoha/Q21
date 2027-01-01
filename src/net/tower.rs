//! The tower at work: the blocks and the outputs of this node read for it,
//! and its penalties given to the pool and to the peers.
//!
//! What to look for, in what order and for how long is
//! [`crate::seals::tower`]. The thread of the seals does it, between two
//! seals: nothing here is held while it hashes.

use super::seals::View;
use super::Node;
use crate::hash::Hash256;
use crate::mempool::MempoolError;
use crate::seals::desk::Seals;
use crate::seals::penalty::Target;
use crate::seals::tower::{Body, Ledger, Tower};
use crate::tx::OutPoint;
use crate::utxo::UtxoEntry;
use std::sync::atomic::Ordering;
use std::time::Instant;

/// How many penalties are given to the pool at a time, the node being locked:
/// one has no signature to check, and takes some microseconds.
const IN_A_ROW: usize = 32;

impl Ledger for View<'_> {
    fn body(&self, height: u64) -> Body {
        let g = self.0.shared.lock().unwrap();
        if height > g.chain.height() {
            return Body::Above;
        }
        match g.chain.block_at(height) {
            Some(block) => Body::Here(block.transactions),
            None => Body::Missing,
        }
    }

    fn under(&self, locks: &[Hash256]) -> Vec<(usize, OutPoint, UtxoEntry)> {
        let g = self.0.shared.lock().unwrap();
        let utxo = &g.chain.utxo;
        let of = |(i, lock)| {
            let held = utxo.outputs_of(lock).into_iter();
            held.map(move |(o, entry)| (i, o, entry))
        };
        locks.iter().enumerate().flat_map(of).collect()
    }
}

impl Node {
    /// One step of the tower, and what it found given at once. `false` if it
    /// had nothing to do.
    pub(super) fn watch_from(&self, tower: &mut Tower, seals: &Seals) -> bool {
        let worked = tower.work(seals.table(), &View(self), Instant::now);
        let targets = tower.give(IN_A_ROW);
        self.give_penalties(&targets);
        let answered = tower.answered() as u64;
        self.seals.penalties.store(answered, Ordering::Relaxed);
        worked || !targets.is_empty()
    }

    /// Gives these penalties to the pool, and says to the peers which ones it
    /// has, those of before too: a neighbour may have lost it, or come since.
    /// One whose output is spent, or that no rule lets in yet, is for the
    /// next tip.
    fn give_penalties(&self, targets: &[Target]) {
        if targets.is_empty() {
            return;
        }
        let held: Vec<Hash256> = self.with_chain_and_mempool(|chain, pool| {
            let (network, height) = (chain.network, chain.height());
            let there = targets.iter().filter(|t| chain.utxo.contains(&t.output));
            there
                .filter_map(|t| {
                    match pool.accept_penalty(&t.penalty, &chain.utxo, network, height) {
                        Ok(id) => Some(id),
                        Err(MempoolError::AlreadyPresent) => Some(t.penalty.txid()),
                        Err(_) => None,
                    }
                })
                .collect()
        });
        for id in held {
            self.announce_tx(id);
        }
    }
}
