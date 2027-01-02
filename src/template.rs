//! The block a miner works on: judged before any power is spent on it.
//!
//! # Why
//!
//! Work is spent only on a block that will connect. The template goes through
//! the very function that judges a block, but for its proof of work. All that
//! is wrong in it is found in one pass and leaves the pool; if nothing in
//! particular is, the miner works on a block without payments rather than on
//! none.
//!
//! # What it costs
//!
//! The verification of a template's signatures, under the node's lock. It is
//! done once for a given content: the same template, drawn again every second,
//! is not judged again. While payments keep coming in, a new content is taken
//! only once [`REST`] times what the last one cost has gone by: at most a
//! twentieth of the time, whatever the machine.

use crate::block::Block;
use crate::chain::Chain;
use crate::consensus::TARGET_BLOCK_WEIGHT;
use crate::hash::Hash256;
use crate::mempool::Mempool;
use crate::sig::SchemeId;
use crate::tx::Transaction;
use crate::validate::{self, ValidationError};
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// For how many times what judging a template cost it is kept, at the least,
/// while the tip stays.
pub const REST: u32 = 20;

/// A template found right.
struct Judged {
    tip: Hash256,
    root: Hash256,
    transactions: Vec<Transaction>,
    until: Instant,
}

/// The templates of one miner.
#[derive(Default)]
pub struct Templates {
    last: Option<Judged>,
    /// The template whose block did not connect all the same, why, and until
    /// when it is left aside. See [`Templates::set_aside`].
    aside: Option<(Hash256, ValidationError, Instant)>,
    /// Templates that went through the judgement of a block.
    pub judgements: u64,
}

/// What [`Templates::draw`] gives.
pub struct Drawn {
    pub block: Block,
    /// Even a block without payments would be refused: nothing to mine now.
    pub hopeless: bool,
    /// What left the pool, and why.
    pub dropped: Vec<(Hash256, ValidationError)>,
    /// Why a template was given up as a whole, if one was.
    pub refused: Option<ValidationError>,
}

impl Templates {
    /// The block to work on now, paying `payee`, dated `time`, on the tip of
    /// `chain` with what `pool` holds.
    pub fn draw(
        &mut self,
        chain: &Chain,
        pool: &mut Mempool,
        payee: Hash256,
        scheme: SchemeId,
        time: u64,
        now: u64,
    ) -> Drawn {
        let (tip, started) = (chain.tip_id(), Instant::now());
        let (mut dropped, mut refused) = (Vec::new(), None);
        let last = self.last.take().filter(|j| j.tip == tip);
        if let Some(j) = last.as_ref().filter(|j| started < j.until) {
            let block = chain.mining_candidate(payee, scheme, &j.transactions, time);
            self.last = last;
            return Drawn {
                block,
                hopeless: false,
                dropped,
                refused,
            };
        }
        self.aside = self.aside.take().filter(|(_, _, until)| *until > started);
        let mut chosen = pool.select_for_block(TARGET_BLOCK_WEIGHT);
        loop {
            let block = chain.mining_candidate(payee, scheme, &chosen, time);
            let root = block.header.merkle_root;
            let aside = self.aside.as_ref().filter(|a| a.0 == root);
            let verdict = if let Some((_, why, _)) = aside {
                Err(why.clone())
            } else if last.as_ref().is_some_and(|j| j.root == root) {
                Ok(())
            } else {
                self.judgements += 1;
                chain.judge_template(&block, now)
            };
            let Err(why) = verdict else {
                self.last = Some(Judged {
                    tip,
                    root,
                    transactions: chosen,
                    until: Instant::now() + (started.elapsed() * REST).min(Duration::from_secs(60)),
                });
                return Drawn {
                    block,
                    hopeless: false,
                    dropped,
                    refused,
                };
            };
            let wrong = validate::invalid_transactions(
                &block,
                &chain.utxo,
                chain.network,
                block.header.height,
            );
            if wrong.is_empty() {
                refused = Some(why);
                if chosen.is_empty() {
                    return Drawn {
                        block,
                        hopeless: true,
                        dropped,
                        refused,
                    };
                }
                chosen.clear();
                continue;
            }
            let ids: HashSet<Hash256> = wrong.iter().map(|(id, _)| *id).collect();
            for id in &ids {
                pool.remove(id);
            }
            chosen.retain(|t| !ids.contains(&t.txid()));
            dropped.extend(wrong);
        }
    }

    /// The block made of the template `root` did not connect, although it had
    /// been judged right and the tip had not moved: for a minute, a block
    /// without payments is mined in its place rather than the same one again.
    pub fn set_aside(&mut self, root: Hash256, why: ValidationError) {
        self.last = None;
        self.aside = Some((root, why, Instant::now() + Duration::from_secs(60)));
    }
}
