//! A chain with more work that this program refuses.
//!
//! A change of the rules of the chain leaves behind the programs that do not
//! have it: they refuse the first block that uses the new rule, and every one
//! after it. Up to 0.6.12 such a program knew nothing of it: it stopped there,
//! said "Up to date with the known peers", and mined alone if it mined.
//!
//! # What is known without reading a rule one does not have
//!
//! Whatever a block holds, its header proves the work done on it. So a block
//! refused for what is in it is remembered, and the headers built on it are
//! followed, each with its own proof of work ([`Refused::follow`]). Their work
//! adds up to what the network spent on a chain that this program cannot take.
//! No height a peer claims is used: only work, which cannot be made up.
//!
//! # When it is said
//!
//! [`RefusedChain::too_old`], and nothing less, makes the node say that it is
//! too old. All of these together:
//! - the refused chain is ahead of ours by the work of [`LEAD`] blocks. Work is
//!   what decides between two chains everywhere else in this program;
//! - it is shown by [`SOURCES`] peers at least, that this node chose to call,
//!   of different address groups, within [`SHOWN_WITHIN`];
//! - each of them speaks a later protocol than ours. Every rule that accepts
//!   more than the one before comes with a protocol number of its own
//!   ([`crate::wire::PROTOCOL_VERSION`]): peers of our own version that follow
//!   a chain we refuse mean something else, damaged files for one, that an
//!   update would not repair.
//!
//! # What a liar gets
//!
//! Without the work, nothing: a header that does not prove it is not counted.
//! With it, a sentence on a screen, and a miner that waits while the chain
//! shown to it stays ahead. Six blocks more than the chain this node has, and
//! so more than the network makes meanwhile, if one honest peer brings it: who
//! can do that can undo blocks, which is worse.
//!
//! # What is not seen
//!
//! A new proof of work, a header of another form, a message that this program
//! cannot read: nothing of these can be followed. A chain with less work than
//! ours, by definition. And a node that calls nobody.

use crate::block::BlockHeader;
use crate::hash::Hash256;
use crate::pow::block_work;
use crate::uint::U256;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How many blocks of work ahead of our own chain the refused one must be: as
/// deep as a payment that is considered done.
pub const LEAD: u64 = 6;

/// How many peers must show it. One may be alone on a chain of its own.
pub const SOURCES: usize = 2;

/// How long a peer counts after it last showed the refused chain. It brings
/// its next block within minutes.
pub const SHOWN_WITHIN: Duration = Duration::from_secs(3600);

/// A miner waits for a refused chain while it still grows: this long after its
/// last block, and no more. Whoever wants to hold a miner still has to go on
/// working for it.
pub const GROWS_WITHIN: Duration = Duration::from_secs(3600);

/// Chains followed at once. Each starts with a block whose work was done.
const MAX_CHAINS: usize = 4;

/// Headers remembered of one chain. Past that, what comes after the last one
/// is still followed; only a fork from an older one is not.
const MAX_KNOWN: usize = 4_096;

/// Headers whose work is checked for one message: a few milliseconds.
const MAX_PROVED_AT_ONCE: usize = 256;

/// A header whose work is more than this many times less than that of our tip
/// counts for nothing: it would cost us more to check than its maker to make.
const MAX_EASE: u64 = 16;

/// A chain whose first block was refused.
#[derive(Debug)]
struct Chain {
    first_height: u64,
    reason: String,
    /// Every header of it that proved its work: height, and work since
    /// genesis.
    known: HashMap<Hash256, (u64, U256)>,
    /// The one with the most work.
    best: (u64, U256),
    /// When that was last another.
    grew: Instant,
    /// The highest block of it that each source showed, and when.
    shown: HashMap<u64, (u64, Instant)>,
}

impl Chain {
    /// Notes that `source` shows block `id`, if it is one of this chain.
    fn show(&mut self, id: &Hash256, source: Option<u64>, now: Instant) {
        let (Some(source), Some(&(height, _))) = (source, self.known.get(id)) else {
            return;
        };
        self.shown
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < SHOWN_WITHIN);
        let best = self.shown.get(&source).map_or(0, |(h, _)| *h);
        if height >= best {
            self.shown.insert(source, (height, now));
        }
    }

    /// How many follow it: those that showed one of its last blocks lately.
    fn sources(&self, now: Instant) -> usize {
        let shown = self.shown.values();
        shown
            .filter(|(height, at)| {
                height.saturating_add(LEAD) > self.best.0
                    && now.saturating_duration_since(*at) < SHOWN_WITHIN
            })
            .count()
    }
}

/// The least work a header may claim to be counted.
fn least_work(tip_bits: u32) -> U256 {
    block_work(tip_bits)
        .checked_div_u64(MAX_EASE)
        .unwrap_or(U256::MAX)
}

fn plus(a: U256, b: U256) -> U256 {
    a.checked_add(b).unwrap_or(U256::MAX)
}

/// What the node says of a chain it refuses that has more work than its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedChain {
    /// The height of its first block that this program refused.
    pub first_height: u64,
    /// The highest block of it whose work is proven.
    pub height: u64,
    /// Peers that show it, one for each address group, all of a later
    /// protocol.
    pub sources: usize,
    /// Why the first one was refused, in the program's own terms.
    pub reason: String,
    /// This program is too old to follow the network. See the module.
    pub too_old: bool,
    /// It still gets new blocks: see [`GROWS_WITHIN`].
    pub growing: bool,
}

/// The chains refused since the start.
#[derive(Debug, Default)]
pub struct Refused {
    chains: Vec<Chain>,
}

impl Refused {
    /// Remembers a block refused under a rule. Its header proves its work, and
    /// `before` is that of the chain up to its parent. Returns false if it was
    /// known already, or is too easy to count.
    pub fn note_first(
        &mut self,
        header: &BlockHeader,
        before: U256,
        tip_bits: u32,
        reason: String,
        now: Instant,
    ) -> bool {
        let id = header.block_id();
        if self.holds(&id) || block_work(header.bits) < least_work(tip_bits) {
            return false;
        }
        if self.chains.len() >= MAX_CHAINS {
            // The one with the least work is the least likely to be the
            // network's.
            let least = (0..self.chains.len()).min_by_key(|i| self.chains[*i].best.1);
            self.chains.remove(least.unwrap_or(0));
        }
        let total = plus(before, block_work(header.bits));
        self.chains.push(Chain {
            first_height: header.height,
            reason,
            known: HashMap::from([(id, (header.height, total))]),
            best: (header.height, total),
            grew: now,
            shown: HashMap::new(),
        });
        true
    }

    /// Is `id` a refused block, or one known to be built on one? Its body is
    /// of no use here.
    pub fn holds(&self, id: &Hash256) -> bool {
        self.chains.iter().any(|c| c.known.contains_key(id))
    }

    /// The ids among `headers`, which follow one another, that belong to a
    /// refused chain, proven or not.
    pub fn among(&self, headers: &[BlockHeader]) -> HashSet<Hash256> {
        let mut out = HashSet::new();
        if self.chains.is_empty() {
            return out;
        }
        for h in headers {
            let id = h.block_id();
            if self.holds(&id) || self.holds(&h.prev_block) || out.contains(&h.prev_block) {
                out.insert(id);
            }
        }
        out
    }

    /// Follows `headers`, which follow one another, where they build on a
    /// refused chain. `proves` says whether a header carries the work it
    /// claims; `tip_bits` is the difficulty of our own tip. `source` is the
    /// peer that shows them, if it counts as one (see [`SOURCES`]).
    pub fn follow(
        &mut self,
        headers: &[BlockHeader],
        tip_bits: u32,
        source: Option<u64>,
        now: Instant,
        mut proves: impl FnMut(&BlockHeader) -> bool,
    ) {
        let least = least_work(tip_bits);
        for chain in &mut self.chains {
            let mut proved = 0;
            for h in headers {
                let id = h.block_id();
                if !chain.known.contains_key(&id) {
                    let Some(&(height, total)) = chain.known.get(&h.prev_block) else {
                        continue;
                    };
                    let work = block_work(h.bits);
                    if h.height != height + 1 || work < least || proved == MAX_PROVED_AT_ONCE {
                        break;
                    }
                    proved += 1;
                    if !proves(h) {
                        break;
                    }
                    let total = plus(total, work);
                    if chain.known.len() >= MAX_KNOWN {
                        // The lowest go: what comes builds on the highest.
                        let low = h.height.saturating_sub(MAX_KNOWN as u64 / 2);
                        chain.known.retain(|_, (at, _)| *at >= low);
                    }
                    chain.known.insert(id, (h.height, total));
                    if total > chain.best.1 {
                        chain.best = (h.height, total);
                        chain.grew = now;
                    }
                }
                chain.show(&id, source, now);
            }
        }
    }

    /// Notes that `source` announced the block `id`: it follows the chain that
    /// ends there, if this is one of these and no other was asked for it.
    pub fn announced(&mut self, id: &Hash256, source: Option<u64>, now: Instant) {
        for chain in &mut self.chains {
            chain.show(id, source, now);
        }
    }

    /// The refused chain that is ahead of ours, whose work is `ours` and whose
    /// tip has the difficulty `tip_bits`. `None` while none is.
    pub fn ahead(&self, ours: U256, tip_bits: u32, now: Instant) -> Option<RefusedChain> {
        let mut lead = ours;
        for _ in 0..LEAD {
            lead = plus(lead, block_work(tip_bits));
        }
        let chain = self.chains.iter().max_by_key(|c| c.best.1)?;
        if chain.best.1 < lead {
            return None;
        }
        let sources = chain.sources(now);
        Some(RefusedChain {
            first_height: chain.first_height,
            height: chain.best.0,
            sources,
            reason: chain.reason.clone(),
            too_old: sources >= SOURCES,
            growing: now.saturating_duration_since(chain.grew) < GROWS_WITHIN,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BITS: u32 = 0x1f00_ffff;
    /// Sixteen times easier is the limit: this is past it.
    const EASY: u32 = 0x2000_ffff;

    fn header(prev: Hash256, height: u64, bits: u32) -> BlockHeader {
        BlockHeader {
            version: 1,
            height,
            prev_block: prev,
            merkle_root: Hash256([height as u8; 32]),
            uncles_root: Hash256::ZERO,
            miner: Hash256::ZERO,
            time: 1_000 + height,
            bits,
            nonce: height,
        }
    }

    /// `n` headers that follow one another from `prev`, at `height`.
    fn run(mut prev: Hash256, height: u64, n: u64, bits: u32) -> Vec<BlockHeader> {
        (height..height + n)
            .map(|h| {
                let b = header(prev, h, bits);
                prev = b.block_id();
                b
            })
            .collect()
    }

    fn work(blocks: u64) -> U256 {
        block_work(BITS).checked_mul_u64(blocks).unwrap()
    }

    /// A node stopped at height 100, which refused block 101: the refused
    /// chain from there, its first block known.
    fn stopped(n: u64) -> (Refused, Vec<BlockHeader>) {
        let mut r = Refused::default();
        let chain = run(Hash256([7; 32]), 101, n, BITS);
        assert!(r.note_first(&chain[0], work(100), BITS, "a rule".into(), Instant::now()));
        (r, chain)
    }

    /// Said once the refused chain is ahead by the work of six blocks, and
    /// shown by two sources. One block less, or one source, is not enough; what
    /// is known is answered all the same.
    #[test]
    fn six_blocks_of_work_and_two_sources() {
        let now = Instant::now();
        let (mut r, chain) = stopped(7);
        for s in [1, 2] {
            r.follow(&chain[..5], BITS, Some(s), now, |_| true);
        }
        assert_eq!(r.ahead(work(100), BITS, now), None, "five blocks ahead");
        r.follow(&chain, BITS, Some(1), now, |_| true);
        r.follow(&chain, BITS, Some(1), now, |_| true);
        let mut lone = Refused::default();
        lone.note_first(&chain[0], work(100), BITS, "a rule".into(), Instant::now());
        lone.follow(&chain, BITS, Some(1), now, |_| true);
        let said = lone.ahead(work(100), BITS, now).unwrap();
        assert_eq!((said.sources, said.too_old), (1, false), "one is alone");
        let said = r.ahead(work(100), BITS, now).unwrap();
        assert!(said.too_old);
        assert_eq!((said.first_height, said.height), (101, 107));
        assert_eq!((said.sources, &said.reason[..]), (2, "a rule"));
        // Our own chain catches up with it: nothing to say any more.
        assert!(r.ahead(work(101), BITS, now).is_some());
        assert_eq!(r.ahead(work(102), BITS, now), None);
    }

    /// Only work counts: headers that do not prove it, that do not follow, or
    /// that are far too easy add nothing, however many they are.
    #[test]
    fn what_proves_no_work_counts_for_nothing() {
        let now = Instant::now();
        let (mut r, chain) = stopped(50);
        for s in 1..=20 {
            r.follow(&chain, BITS, Some(s), now, |_| false);
            r.announced(&chain[49].block_id(), Some(s), now);
        }
        assert_eq!(r.ahead(work(100), BITS, now), None);
        assert!(!r.holds(&chain[1].block_id()));
        // Three good ones, then one without work: nothing after it.
        r.follow(&chain, BITS, Some(1), now, |h| h.height != 104);
        assert!(r.holds(&chain[2].block_id()) && !r.holds(&chain[4].block_id()));
        // A height that does not follow, or a chain of easy blocks.
        let (mut r, chain) = stopped(1);
        let first = chain[0].block_id();
        r.follow(&run(first, 200, 50, BITS), BITS, Some(1), now, |_| true);
        r.follow(&run(first, 102, 2_000, EASY), BITS, Some(1), now, |_| {
            panic!("checked for nothing")
        });
        assert_eq!(r.ahead(work(100), BITS, now), None);
        assert!(!r.note_first(
            &header(Hash256([7; 32]), 101, EASY),
            work(100),
            BITS,
            "easy".into(),
            now
        ));
    }

    /// Who shows it counts for an hour, and only for its end: a peer that knows
    /// its beginning alone does not follow it.
    #[test]
    fn a_source_counts_while_it_shows_the_end() {
        let now = Instant::now();
        let (mut r, chain) = stopped(40);
        r.follow(&chain, BITS, Some(1), now, |_| true);
        r.follow(&chain[..10], BITS, Some(2), now, |_| true);
        assert_eq!(r.ahead(work(100), BITS, now).unwrap().sources, 1);
        // Its announcement is enough: no one asks it for what is known.
        r.announced(&chain[39].block_id(), Some(2), now);
        r.announced(&chain[39].block_id(), None, now);
        assert_eq!(r.ahead(work(100), BITS, now).unwrap().sources, 2);
        let later = now + SHOWN_WITHIN;
        assert!(!r.ahead(work(100), BITS, later).unwrap().too_old);
        // And it grows while its last block is no older than that.
        assert!(r.ahead(work(100), BITS, now).unwrap().growing);
        assert!(!r.ahead(work(100), BITS, later).unwrap().growing);
    }

    /// Bounded, whatever is sent: the chains, the headers kept of each, and
    /// those checked for one message. A long chain is followed all the same.
    #[test]
    fn what_is_kept_is_bounded() {
        let now = Instant::now();
        let (mut r, chain) = stopped(20_000);
        let mut checked = 0;
        for part in chain.chunks(2_000) {
            for _ in 0..10 {
                let before = checked;
                r.follow(part, BITS, Some(1), now, |_| {
                    checked += 1;
                    true
                });
                assert!(checked - before <= MAX_PROVED_AT_ONCE);
            }
            assert!(r.chains[0].known.len() <= MAX_KNOWN);
        }
        assert_eq!(r.ahead(work(100), BITS, now).unwrap().height, 20_100);
        // Others start: the one with the most work stays.
        for k in 0..50u8 {
            r.note_first(
                &header(Hash256([k; 32]), 5, BITS),
                work(4),
                BITS,
                "x".into(),
                now,
            );
        }
        assert_eq!(r.chains.len(), MAX_CHAINS);
        assert_eq!(r.ahead(work(100), BITS, now).unwrap().height, 20_100);
    }

    /// Of a batch of headers, those that lie on a refused chain: their bodies
    /// are not asked for. Those of our own chain are.
    #[test]
    fn the_bodies_beyond_a_refused_block_are_known() {
        let (r, chain) = stopped(5);
        let own = run(Hash256([7; 32]), 90, 3, BITS);
        assert!(r.among(&own).is_empty());
        let ids: HashSet<Hash256> = chain.iter().map(|h| h.block_id()).collect();
        assert_eq!(r.among(&chain), ids);
        assert!(Refused::default().among(&chain).is_empty());
    }
}
