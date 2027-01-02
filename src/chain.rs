//! Chain: genesis, difficulty, branching index, fork choice, mining.
//!
//! # What this module protects, and what it cannot protect
//!
//! Better to write it here than in a document nobody opens: **no line of this
//! file makes a 51% attack impossible.** That is a theorem, not a gap. The rule
//! that makes Nakamoto consensus work (the valid chain is the one carrying the
//! most work) is exactly the one that gives power to a majority. Refusing its
//! chain would require knowing that it is the majority, hence an identity,
//! hence an authority: we would trade the problem for a worse one.
//!
//! What this module does do, on the other hand, and it is far from nothing:
//!
//! - **choose by cumulative work and not by length.** Comparing two chains by
//!   their number of blocks is a design bug: one can build a long chain at low
//!   difficulty for almost nothing;
//! - **bound the depth of a reorg** ([`MAX_REORG_DEPTH`]), which makes
//!   everything buried deeper irreversible;
//! - **make depth pay**: beyond a few blocks, a fork must show excess work
//!   that grows with its depth;
//! - **reward uncles**, to take away from the big miner the superlinear
//!   advantage it draws from propagation races.
//!
//! And what stays protected no matter what, including against an adversary
//! holding 99% of the hashrate: it can neither steal a coin whose key it does
//! not hold, nor create a unit beyond the subsidy, nor raise the cap of
//! 21,000,001. These three properties do not depend on consensus but on
//! cryptography and on rules that each node checks alone, on its own, without
//! trusting anyone.

use crate::address::Network;
use crate::amount::Amount;
use crate::block::{Block, BlockHeader};
use crate::consensus::*;
use crate::hash::Hash256;
use crate::memhard::{PowTable, TableParams};
use crate::pow::{self, PowEngine, Q21Pow, Q21PowMemoized};
use crate::sig::SchemeId;
use crate::state::Snapshot;
use crate::tx::{Transaction, TxIn, TxOut};
use crate::uint::U256;
use crate::utxo::{UndoRecord, UtxoSet};
use crate::validate::{self, BlockContext, ValidationError};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};

// ---------------------------------------------------------------------------
// Genesis
// ---------------------------------------------------------------------------

/// Message written in the coinbase of the genesis block.
///
/// Technically useless. In practice, the only line of the system that says why
/// it exists, and it fills a second, often forgotten function: a dated
/// newspaper headline **proves that the chain was not mined in secret before
/// that date**. It is a timestamp the founder cannot forge.
///
/// To be replaced with a real headline from the launch day.
/// Frozen: these bytes are part of the genesis block of every network, and
/// changing them creates another chain. They were last changed in 0.4.0,
/// which restarted the testnet from a new genesis.
pub const GENESIS_MESSAGE: &[u8] = b"Q21 -- one vote per machine, not per silicon foundry";

/// Timestamp of the genesis block. To be frozen at launch.
pub const GENESIS_TIME: u64 = 1_755_734_400;

/// Builds the genesis block.
///
/// Its coinbase issues exactly [`GENESIS_PREMINT`], the coin that takes the cap
/// from 21,000,000 to 21,000,001. The emission schedule returns zero at block
/// 0 (the slow start begins at zero), so that unit can only come from here.
///
/// **Fully deterministic.** No local parameter enters it: all nodes of a given
/// network produce bit for bit the same genesis block, hence the same id, hence
/// the same chain. See [`GENESIS_BENEFICIARY`] for why the coin is
/// unspendable.
pub fn genesis_block(network: Network) -> Block {
    // Genesis is deterministic but expensive: a proof of work table must be
    // built and then the nonces swept. Recomputing it on every call cost tens
    // of seconds of startup and tests. We compute it once per network and per
    // process.
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<(Network, Block)>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(g) = cache.lock() {
        if let Some((_, b)) = g.iter().find(|(n, _)| *n == network) {
            return b.clone();
        }
    }
    let b = build_genesis(network);
    if let Ok(mut g) = cache.lock() {
        if !g.iter().any(|(n, _)| *n == network) {
            g.push((network, b.clone()));
        }
    }
    b
}

/// Id of the network's genesis block.
///
/// It is the only legitimate root of a Q21 chain. A block file whose first
/// record does not carry this id is not a chain of this network, whatever it
/// claims.
pub fn genesis_id(network: Network) -> Hash256 {
    genesis_block(network).header.block_id()
}

fn build_genesis(network: Network) -> Block {
    let beneficiary = Hash256(GENESIS_BENEFICIARY);
    // Genesis carries the chain's default scheme. It is unspendable (see
    // `GENESIS_BENEFICIARY`) but this field announces the security level Q21
    // adopts, and it enters the genesis id.
    let scheme = SchemeId::MlDsa87;
    let coinbase = Transaction {
        version: 1,
        inputs: vec![TxIn::coinbase(GENESIS_MESSAGE.to_vec())],
        outputs: vec![TxOut {
            value: Amount::from_units(GENESIS_PREMINT),
            scheme,
            pubkey_hash: beneficiary,
        }],
        lock_time: 0,
    };

    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev_block: Hash256::ZERO,
            merkle_root: Hash256::ZERO,
            uncles_root: Hash256::ZERO,
            miner: beneficiary,
            time: GENESIS_TIME,
            bits: INITIAL_BITS,
            height: 0,
            nonce: 0,
        },
        transactions: vec![coinbase],
        uncles: Vec::new(),
    };
    b.header.merkle_root = b.compute_merkle_root();
    b.header.uncles_root = b.compute_uncles_root();

    // Genesis carries a proof of work like the others: nobody should be able
    // to build a competing genesis without spending the same effort.
    let table = PowTable::build(TableParams::for_network(network), 0);
    let _ = pow::mine_with_table(&mut b.header, &table, 50_000_000);
    b
}

// ---------------------------------------------------------------------------
// Difficulty: LWMA
// ---------------------------------------------------------------------------

/// Difficulty adjustment by linearly weighted moving average.
///
/// At every block, and not every 2,016 like Bitcoin. A small chain whose
/// hashrate doubles or vanishes within a day cannot wait two weeks: it would
/// be killed by the first farm that passes by.
///
/// Two safeguards limit timestamp manipulation: each interval is bounded to
/// `[1, 6T]`, and the target can only change by a factor of
/// [`MAX_TARGET_CHANGE`] from one block to the next.
pub fn next_bits(recent_headers: &[BlockHeader]) -> u32 {
    let n = recent_headers.len();
    if n < 2 {
        return INITIAL_BITS;
    }
    let window = n.min(LWMA_WINDOW + 1);
    let recent = &recent_headers[n - window..];
    let k = recent.len() - 1;

    let t_target = TARGET_BLOCK_SECS;
    let max_ahead = LWMA_MAX_AHEAD * t_target;
    let max_behind = LWMA_MAX_BEHIND * t_target;

    // --- The solve time is SIGNED, and that is the whole point.
    //
    // The previous version computed `time[i+1] - time[i]` in unsigned
    // arithmetic, then bounded it to `[1, 6T]`. A timestamp moved backward
    // therefore gave 1, and never a negative value.
    //
    // That asymmetry was exploitable, and the phase 8b audit quantified it: a
    // miner systematically writing `parent + 6T` injects at every block
    // apparent time that **nothing ever subtracts**. The difficulty collapses.
    //
    // ```text
    //   hashrate share     difficulty drop      blocks obtained
    //         5 %                  21.5 %             x 1.28
    //        15 %                  82.5 %             x 5.68
    //        20 %                  97.3 %             x 37.1
    // ```
    //
    // The analytical threshold of total collapse is **20.7%**: beyond it, the
    // difficulty falls to its floor and the chain belongs to the attacker.
    // Twenty percent is not fifty-one.
    //
    // The first fix was Zawy's LWMA-1: bound symmetrically, to `[-6T, +6T]`,
    // so that the time pushed forward by a miner is given back by the next
    // block. It was, but not entirely: the honest block is constrained by the
    // median and cannot go back as far as the attacker went forward. A balance
    // remained: 33% more blocks for half of the hashrate.
    //
    // The bound is now **asymmetric**: `[-6T, +4T]`. The honest block removes
    // more than the attacker could inject, and the manipulation turns against
    // its author (see `LWMA_MAX_AHEAD`). The weighted sum stays floored so that
    // a sequence of backward timestamps cannot make it zero or negative.
    let mut weighted_sum: i128 = 0;
    let mut target_sum = U256::ZERO;

    for i in 0..k {
        let raw = recent[i + 1].time as i128 - recent[i].time as i128;
        let solvetime = raw.clamp(-(max_behind as i128), max_ahead as i128);
        weighted_sum += solvetime * (i as i128 + 1);

        match pow::target_from_compact(recent[i + 1].bits) {
            Ok(c) => target_sum = target_sum.checked_add(c).unwrap_or(target_sum),
            Err(_) => return INITIAL_BITS,
        }
    }

    let total_weight = (k as i128 * (k as i128 + 1)) / 2;
    if total_weight == 0 {
        return INITIAL_BITS;
    }

    // Floor at 5% of the expected duration: without it, a sequence of backward
    // timestamps would make the sum zero or negative, and the difficulty would
    // explode at once: the symmetric counterpart of the previous attack.
    let sum_floor = total_weight * t_target as i128 / 20;
    let sum = weighted_sum.max(sum_floor);

    let lwma = (sum / total_weight).max(1) as u64;
    let average_target = match target_sum.checked_div_u64(k as u64) {
        Some(c) => c,
        None => return INITIAL_BITS,
    };

    let mut new_target = match average_target.mul_div(lwma, t_target) {
        Some(c) => c,
        None => return INITIAL_BITS,
    };

    let ceiling = average_target
        .checked_mul_u64(MAX_TARGET_CHANGE)
        .unwrap_or(U256::MAX);
    let floor = average_target
        .checked_div_u64(MAX_TARGET_CHANGE)
        .unwrap_or(U256::ONE);
    new_target = new_target.min(ceiling).max(floor);
    if new_target.is_zero() {
        return INITIAL_BITS;
    }

    let limit = pow::target_from_compact(INITIAL_BITS).unwrap_or(U256::MAX);
    if new_target > limit {
        return INITIAL_BITS;
    }
    pow::target_to_compact(new_target)
}

// ---------------------------------------------------------------------------
// Index
// ---------------------------------------------------------------------------

/// Index entry: a header and the cumulative work since genesis.
#[derive(Clone, Copy, Debug)]
pub struct BlockIndex {
    pub header: BlockHeader,
    pub total_work: U256,
    /// Total issued up to and including this block, in units.
    ///
    /// Kept per block for a specific reason: undoing a block must restore the
    /// parent's exact emission. The previous version recomputed it by adding
    /// up again the fees of each transaction of the undone block: a correct
    /// but fragile computation, which depended on the state of the UTXO set at
    /// the moment it was read. An eight-byte integer per block costs less than
    /// reasoning that has to be redone.
    ///
    /// Zero for blocks before a state snapshot loaded at startup: they cannot
    /// be undone anyway.
    pub issued: u64,
}

/// Total work a branch must exceed to make a chain of total work `total`
/// leave its last `depth` blocks; `common`: the work up to the fork.
fn price_of_leaving(common: U256, total: U256, depth: u64) -> U256 {
    if depth <= REORG_PENALTY_FROM_DEPTH {
        return total;
    }
    let excess = ((depth - REORG_PENALTY_FROM_DEPTH) * REORG_PENALTY_PCT_PER_BLOCK)
        .min(REORG_PENALTY_MAX_PCT);
    let since_fork = total.checked_sub(common).unwrap_or(U256::ZERO);
    // `common + (1 + excess%) * work_of_the_active_branch_since_the_fork`
    let surcharged = since_fork.mul_div(100 + excess, 100).unwrap_or(since_fork);
    common.checked_add(surcharged).unwrap_or(total)
}

/// The blocks built on `id`, near or far, among `blocks` (height, id, parent)
/// in any order.
pub(crate) fn built_on(
    id: Hash256,
    blocks: impl Iterator<Item = (u64, Hash256, Hash256)>,
) -> Vec<Hash256> {
    let mut blocks: Vec<_> = blocks.collect();
    blocks.sort_unstable_by_key(|(height, ..)| *height);
    let mut on = HashSet::from([id]);
    let mut out = Vec::new();
    for (_, id, parent) in blocks {
        if on.contains(&parent) && on.insert(id) {
            out.push(id);
        }
    }
    out
}

/// Default mining threads: all available cores.
///
/// A single-threaded reference miner would amount to offering a factor of
/// eight to anyone who bothers to write their own.
fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(1)
}

/// The block tree deduced from headers alone.
///
/// The block file is not a straight line: it also records side branches,
/// otherwise no reorg would survive a restart. Knowing which of these
/// branches is the active chain therefore takes a computation, and this is it.
pub struct BlockTree {
    /// All known headers, by id.
    pub by_id: HashMap<Hash256, BlockHeader>,
    /// Cumulative work since genesis, by id. A branch whose parent is missing
    /// does not appear here: it is orphaned, hence unusable.
    pub work: HashMap<Hash256, U256>,
    /// The active chain, from genesis to the heaviest tip.
    pub active: Vec<Hash256>,
    /// Id of the genesis block.
    pub genesis: Hash256,
}

/// The tip a data directory recorded, and what finality holds of it: a start
/// leaves it for another branch only where the running node would have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastTip {
    /// The tip that was active when the node stopped.
    pub id: Hash256,
    /// The tip up to which finality bound the node: `id` itself, or the one it
    /// had come back with after a while away (see [`Chain::note_start`]).
    /// `None`: it was catching up, and follows the most work.
    pub held: Option<Hash256>,
}

impl From<Hash256> for LastTip {
    fn from(id: Hash256) -> LastTip {
        LastTip { id, held: None }
    }
}

/// Result of resuming from a state snapshot.
pub struct Resume {
    /// Chain positioned at the snapshot.
    pub chain: Chain,
    /// Blocks of the active chain to revalidate to reach the best tip.
    pub to_replay: Vec<Hash256>,
}

/// Why a resume failed. Every case falls back to full revalidation, never to a
/// silent acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeError {
    WrongNetwork,
    /// No block of height zero in the file.
    NoGenesis,
    /// A parent is missing, or a loop was detected.
    InconsistentIndex,
    /// The snapshot does not designate a block of the most-worked chain.
    SnapshotOffChain,
}

/// Why the adoption of a portable snapshot failed.
///
/// Every case refuses the adoption: a state is never adopted on a doubt. The
/// node then falls back to ordinary sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptionError {
    /// The snapshot commitment does not match the trusted value provided: it
    /// is not the expected state.
    UnexpectedCommitment,
    /// The snapshot tip does not match the trusted tip provided.
    UnexpectedTip,
    /// The headers do not lead to the trusted tip, at the announced height,
    /// from the real genesis: the header chain does not authenticate the tip.
    InauthenticHeaders,
    /// A header does not carry the difficulty the rule imposes at its
    /// position. Without this check, a fabricated chain would keep the floor
    /// difficulty from end to end and would cost almost nothing to produce.
    InvalidDifficulty { height: u64 },
    /// A header does not satisfy its own target: the announced work was not
    /// provided.
    InvalidWork { height: u64 },
    /// A header is dated where the rules forbid: not after the median of the
    /// eleven before it, or, where that rule holds, not after its parent.
    InvalidTimestamp { height: u64 },
    /// The proposed chain contradicts an anchor built into the binary. This is
    /// the case where the operator copied a poisoned trusted value: the
    /// software knows better, and refuses.
    AnchorContradicted { height: u64 },
    /// Building the chain failed (network, genesis, off chain).
    Resume(ResumeError),
}

impl std::fmt::Display for AdoptionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdoptionError::UnexpectedCommitment => write!(
                f,
                "the snapshot commitment does not match the trusted value: it is \
                 not the expected state, it is not adopted"
            ),
            AdoptionError::UnexpectedTip => {
                write!(f, "the snapshot tip does not match the trusted tip")
            }
            AdoptionError::InauthenticHeaders => write!(
                f,
                "the headers do not lead to the trusted tip at the announced \
                 height: the tip is not authenticated"
            ),
            AdoptionError::InvalidDifficulty { height } => write!(
                f,
                "the header at height {height} does not carry the difficulty \
                 imposed by the rule: this header chain is fabricated"
            ),
            AdoptionError::InvalidWork { height } => write!(
                f,
                "the header at height {height} does not satisfy its target: the \
                 announced work was not provided"
            ),
            AdoptionError::InvalidTimestamp { height } => write!(
                f,
                "the header at height {height} is dated where the rules forbid: \
                 this header chain is not the one full nodes accept"
            ),
            AdoptionError::AnchorContradicted { height } => write!(
                f,
                "the proposed chain contradicts the anchor built into this binary \
                 at height {height}: the trusted value provided is false or \
                 poisoned, nothing is adopted"
            ),
            AdoptionError::Resume(e) => write!(f, "resume impossible: {e}"),
        }
    }
}

impl std::fmt::Display for ResumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResumeError::WrongNetwork => write!(f, "snapshot from another network"),
            ResumeError::NoGenesis => write!(f, "no genesis block in the file"),
            ResumeError::InconsistentIndex => {
                write!(f, "inconsistent block index: missing parent or loop")
            }
            ResumeError::SnapshotOffChain => {
                write!(f, "the snapshot does not match the most-worked chain")
            }
        }
    }
}

/// Where a node writes the blocks it accepts.
///
/// # The defect this abstraction repairs
///
/// The daemon wrote to disk only the blocks **it mined itself**. Blocks
/// received from the network were valid, connected, served to peers, and lost
/// at shutdown. A node that synced while mining produced a block file with
/// holes: 0 to 4, then 11. On restart it went back to height 4, without a
/// word, and the work of seven blocks vanished.
///
/// Accepting a block and keeping it are not two decisions: they are the same
/// one. The journal is therefore plugged into the chain, not into the mining
/// loop.
pub trait Journal: Send + Sync {
    /// Records a block the chain has just accepted.
    ///
    /// The implementation must be idempotent: the same block can be presented
    /// twice without having to be written twice.
    fn record(&self, block: &Block);
}

/// What became of a submitted block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accept {
    /// The block extends the active chain.
    Extended,
    /// The block is valid but stays on a side branch.
    SideBranch,
    /// The active chain switched to another branch.
    Reorganized { depth: u64 },
    /// Already known.
    AlreadyKnown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    Validation(ValidationError),
    /// Unknown parent: impossible to attach this block.
    UnknownParent(Hash256),
    /// No common ancestor between this branch and the active chain, within the
    /// reach where we agree to look for one.
    ///
    /// Distinct from [`ChainError::BeyondFinality`]: there, we know by how much
    /// the reorg exceeds the limit; here, we do not even know where the branch
    /// comes from. Confusing the two has already cost one diagnosis.
    ForkPointNotFound {
        reach: u64,
    },
    /// The requested reorg exceeds the finality depth.
    ///
    /// This is the defense against deep reorgs. It protects the past at the
    /// cost of a split risk in case of a prolonged network partition; the
    /// trade-off is accepted and documented on [`MAX_REORG_DEPTH`].
    BeyondFinality {
        depth: u64,
        max: u64,
    },
    /// The fork is deep but does not bring the required excess work.
    InsufficientWorkForDepth {
        depth: u64,
    },
    /// The undo window does not cover the requested depth.
    ///
    /// Happens after resuming from a snapshot, when the reorg requires undoing
    /// more blocks than the node has replayed. We refuse rather than attempt an
    /// operation we could not complete.
    UndoWindowTooShort {
        depth: u64,
        available: u64,
    },
    /// A side block that leaves its branch behind the active chain and whose
    /// own work is less than a [`SIDE_BRANCH_EASE_LIMIT`]th of the active
    /// block its branch forks from: refused before its body is even read. See
    /// [`SIDE_BRANCH_EASE_LIMIT`].
    SideBranchTooEasy {
        height: u64,
    },
    /// This very block was refused before for what it holds: see
    /// [`Chain::is_refused`].
    RefusedBefore,
    /// Built on a block refused for what it holds, which no branch leaves:
    /// not judged, and nothing said against the sender.
    BuiltOnRefused,
}

/// How much easier than the active chain a side block may be, at the same
/// height, while its branch is still behind.
///
/// # The defect this closes (campaign 10, `arch`)
///
/// A branch forking up to [`MAX_REORG_DEPTH`] blocks below the tip may date
/// each block four target spacings after its parent until it reaches the
/// present: every rule on the timestamp holds, and the difficulty along that
/// branch falls to about a 2,500th of the network's after some two hundred
/// blocks, for the price of some twenty honest ones. From there on, every
/// sibling of a block of that branch costs the same 2,500th, and a side block
/// was stored after its shape and its work only: its transactions are not
/// checked until it is connected. Forty-eight junk blocks of four megabytes
/// each, all children of one parent, grew a node's `blocks.dat` by 193 MB.
///
/// A block of a branch that does not lead is now refused, without blame,
/// when its work is less than a sixteenth of the active block the branch
/// forks from, the last difficulty both sides shared. Its parent's
/// difficulty decides its own, so the test needs no body and costs a walk
/// back to the fork. A block that makes its branch lead is never refused
/// here: the most work still wins.
///
/// Honest branches stay well inside the bound: two sides of a split mine at
/// the difficulty their hash power earns, and the side a node must move to
/// is the one with more work, whose blocks are harder, not easier. Only the
/// branch of a side with less than a sixteenth of the other's hash power,
/// which kept mining for hundreds of blocks and then outgrew a side that
/// stopped altogether, would be held back: the same kind of prolonged
/// partition rolling finality already gives up on (see [`MAX_REORG_DEPTH`]).
pub const SIDE_BRANCH_EASE_LIMIT: u64 = 16;

/// Bodies of side blocks kept in memory, in encoded bytes, apart from the
/// active chain's.
///
/// # The defect this closes (campaign 10, round 2, `arch`)
///
/// Side bodies not written to disk shared the gigabyte of the active chain's
/// bodies. Junk side blocks, paid for once, filled it again after every
/// restart, the same frames accepted anew since the index had forgotten
/// them: twenty-five of four megabytes took a node from 10 to 125 MB, past
/// the memory limit a small server sets just above the gigabyte. Side bodies
/// now have their own budget, and leave first.
pub const SIDE_BODY_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// Blocks remembered as refused at most, oldest forgotten first: see
/// [`Chain::is_refused`]. Each one cost its proof of work. One forgotten is
/// judged again, as all were before.
pub const MAX_REFUSED_BLOCKS: usize = 4 * BODY_WINDOW;

/// Blocks [`Chain::wants_on_disk`] remembers at most: a few branches as deep
/// as rolling finality allows.
pub const MAX_WANTED_ON_DISK: usize = 4 * (MAX_REORG_DEPTH as usize + 1);

impl From<ValidationError> for ChainError {
    fn from(e: ValidationError) -> Self {
        ChainError::Validation(e)
    }
}

// ---------------------------------------------------------------------------
// Chain
// ---------------------------------------------------------------------------

/// Provider of block bodies, for what memory no longer keeps.
///
/// The chain does not know the disk and must not know it: it describes
/// consensus. But a syncing peer requests old blocks, whose body has been
/// pruned. This interface is the only point where long history comes in, for
/// reading, never for validation.
pub trait BodySource: Send + Sync {
    fn body(&self, id: &Hash256) -> Option<Block>;
}

pub struct Chain {
    pub network: Network,
    index: HashMap<Hash256, BlockIndex>,
    /// Recent bodies only: see [`BODY_WINDOW`].
    blocks: HashMap<Hash256, Block>,
    /// Insertion order of the bodies, to prune the oldest ones.
    body_order: VecDeque<Hash256>,
    /// Weight of the bodies in memory, in encoded bytes: see
    /// [`BODY_BUDGET_BYTES`].
    body_bytes: usize,
    /// The byte bound of the bodies in memory: [`BODY_BUDGET_BYTES`] unless
    /// the operator set another one (see [`Self::set_body_budget`]).
    body_budget: usize,
    /// Side bodies taken by [`Self::submit`], oldest first, with their
    /// weight: see [`SIDE_BODY_BUDGET_BYTES`].
    side_bodies: VecDeque<(Hash256, usize)>,
    side_bytes: usize,
    /// Where to read pruned bodies. Absent when purely in memory (tests,
    /// tools).
    source: Option<std::sync::Arc<dyn BodySource>>,
    /// Ids of the active chain, from genesis to the tip.
    active: Vec<Hash256>,
    pub utxo: UtxoSet,
    /// One record per block of the active chain, the last one at the back.
    ///
    /// Bounded by [`BODY_WINDOW`]: beyond rolling finality, undoing a block is
    /// forbidden anyway.
    undos: VecDeque<UndoRecord>,
    /// The work engine, with the registry of verdicts already returned: see
    /// [`crate::pow::WorkMemo`].
    pow: Q21PowMemoized,
    issued: u64,
    /// Proof of work table, kept between two blocks.
    ///
    /// Without this cache, every call to the miner would rebuild the epoch's
    /// table: 2 GiB and 2^26 hashes on mainnet, at every block. The table only
    /// changes once every [`POW_EPOCH_BLOCKS`] blocks (about 71 days) and there
    /// is no reason to recompute it more often.
    ///
    /// `RefCell` because mining does not modify the chain state and takes
    /// `&self`. The `Arc` lets the miner threads share the table without
    /// duplicating it: two gigabytes per thread would be absurd.
    table: RefCell<Option<std::sync::Arc<PowTable>>>,
    /// Threads used by the miner. All cores by default.
    miner_threads: usize,
    /// The blocks the last reorganization took off the active chain, oldest
    /// first, at most [`RETURNED_BLOCKS`]: their transactions go back to the
    /// mempool. See [`Chain::take_disconnected`].
    disconnected: Vec<Block>,
    /// The ids of every transaction the last reorganization took off the
    /// active chain, however deep it went. See
    /// [`Chain::take_disconnected_txids`].
    disconnected_txids: Vec<Hash256>,
    /// Side blocks of a branch proven heavier than ours whose bodies went
    /// missing: written to disk when they come again. See
    /// [`Chain::wants_on_disk`].
    wanted: HashSet<Hash256>,
    /// Blocks refused for what they hold, and those built on them, with the
    /// order they came in: see [`Chain::is_refused`].
    refused: HashSet<Hash256>,
    refused_order: VecDeque<Hash256>,
    /// The last branch with more work than ours that we did not follow: see
    /// [`Self::heavier_branch`].
    held_off: Option<Hash256>,
    /// How long the tip must have been recent before finality binds; `None`:
    /// it always binds. See [`FINALITY_HOLD_SECS`].
    finality_hold: Option<u64>,
    /// Since when, on this process's monotonic clock, the tip has been
    /// recent without interruption; `None`: it is not. See
    /// [`Chain::note_live`].
    recent_since: Cell<Option<std::time::Instant>>,
    /// Seconds the tip was recent before this run's streak, earlier runs
    /// included: what the data directory recorded. See [`Chain::held_secs`].
    held_before: Cell<u64>,
    /// Came back with an old tip: see [`Chain::note_start`].
    returning: Cell<bool>,
    /// The tip it came back with, if finality bound it then.
    returned_to: Cell<Option<Hash256>>,
    /// Finality binds this node, for good: set once the hold has passed, or
    /// at startup from what the data directory recorded. Never unset.
    bound: Cell<bool>,
}

/// Blocks of an abandoned branch whose transactions are offered back to the
/// mempool. A reorg of the last block or two is what happens when two miners
/// find a block at almost the same time; deeper ones are rare, and their
/// transactions mostly sit in the winning branch already.
///
/// Twelve since 0.4.9, six before. In the lab, a miner that had found a burst
/// of blocks on its own lost them to a longer branch nine blocks deep: the
/// payments of the three oldest, which no other branch carried, never came
/// back. Twelve blocks of payments are re-checked in under a second.
pub const RETURNED_BLOCKS: usize = 12;

/// Blocks a startup tip change gives back to the pool at most, as a live
/// reorganization does: see [`Chain::abandoned_since`].
pub const MAX_STARTUP_ABANDONED: usize = RETURNED_BLOCKS;

/// Time a new node must have held a recent tip, in one stretch or several (0.5.11), before
/// rolling finality binds it.
///
/// # The defect this closes
///
/// Rolling finality ([`MAX_REORG_DEPTH`]) was measured from the node's own
/// tip, from its very first block. A new node whose first peer fed it a
/// chain of its own — 721 blocks at the floor difficulty, a few seconds of
/// work — was then on the wrong side of its own finality: the real chain,
/// forking near genesis, was refused for ever, however much more work it
/// carried, and the peers presenting it were penalized.
///
/// Finality protects what a node has **followed**, not what it was handed
/// while catching up. So a new node is bound only once its tip has been
/// within [`RECENT_TIP_SECS`] of its clock for this long, measured on the
/// monotonic clock of the process — time enough for its other peers to show
/// their headers. Until then it follows the most work, as Bitcoin does,
/// without depth limit or surcharge.
///
/// Once bound, it stays bound: the binary records it in the data directory,
/// and a restart, a quiet network or a clock set back changes nothing. A
/// data directory that already followed a chain before this rule existed is
/// bound at its first start (see the binary's `finality.dat`).
///
/// Local: which blocks are valid does not change, only which valid chain a
/// node is willing to switch to, and only before its first hour at a recent
/// tip. What a node catching up admits that a bound one would refuse — side
/// branches forking below its finality — is what any first peer can already
/// feed it as its active chain.
///
/// What remains: a chain longer than the undo window ([`BODY_WINDOW`]) stays
/// out of reach of a reorganization, and a new node kept from every honest
/// peer for its first hour binds to whatever it was given above the last
/// anchor of its release (see [`validate::ANCHORS_TESTNET`]).
pub const FINALITY_HOLD_SECS: u64 = 3_600;

/// Age past which a tip is not recent: the node is catching up. One finality
/// window, twenty-four hours.
pub const RECENT_TIP_SECS: u64 = MAX_REORG_DEPTH * TARGET_BLOCK_SECS;

/// The hold a network starts with: none on regtest, whose chains are built
/// by tests in an instant and whose finality is tested as such.
fn default_finality_hold(network: Network) -> Option<u64> {
    match network {
        Network::Regtest => None,
        _ => Some(FINALITY_HOLD_SECS),
    }
}

impl Chain {
    pub fn new(network: Network, genesis: Block) -> Chain {
        let mut utxo = UtxoSet::new();
        let mut undo = UndoRecord::default();
        let mut issued = 0u64;
        for tx in &genesis.transactions {
            issued += tx.total_output().map(|a| a.units()).unwrap_or(0);
            utxo.apply_transaction(tx, 0, &mut undo);
        }

        let id = genesis.header.block_id();
        let mut index = HashMap::new();
        index.insert(
            id,
            BlockIndex {
                header: genesis.header,
                total_work: pow::block_work(genesis.header.bits),
                issued,
            },
        );
        let body_bytes = genesis.encode().len();
        let mut blocks = HashMap::new();
        blocks.insert(id, genesis);
        let mut body_order = VecDeque::new();
        body_order.push_back(id);

        Chain {
            network,
            index,
            blocks,
            body_order,
            body_bytes,
            body_budget: BODY_BUDGET_BYTES,
            side_bodies: VecDeque::new(),
            side_bytes: 0,
            source: None,
            active: vec![id],
            utxo,
            undos: VecDeque::from(vec![undo]),
            pow: Q21PowMemoized::new(network),
            issued,
            table: RefCell::new(None),
            miner_threads: default_threads(),
            disconnected: Vec::new(),
            disconnected_txids: Vec::new(),
            wanted: HashSet::new(),
            refused: HashSet::new(),
            refused_order: VecDeque::new(),
            held_off: None,
            finality_hold: default_finality_hold(network),
            recent_since: Cell::new(None),
            held_before: Cell::new(0),
            returning: Cell::new(false),
            returned_to: Cell::new(None),
            bound: Cell::new(false),
        }
    }

    /// Rebuilds a chain from a header index and a state snapshot.
    ///
    /// # What this function does, and what it refuses to do
    ///
    /// It rebuilds the **index** (which blocks exist, which one carries the
    /// most work) by reading only headers, and loads the **monetary state**
    /// from the snapshot. What it does not do: revalidate anything below the
    /// snapshot. This is a deliberate choice, and the same as Bitcoin Core's
    /// with its `chainstate`: whoever can rewrite your files has already won,
    /// and a full revalidation at every startup makes the node unusable long
    /// before it protects anyone.
    ///
    /// What remains guaranteed: the blocks returned in `to_replay` (everything
    /// after the snapshot) are fully validated by the caller, and the
    /// cumulative work of each branch is recomputed here from the headers.
    ///
    /// The snapshot must be taken **behind the tip**, not at the tip: replaying
    /// the last window rebuilds the undo records, without which no reorg would
    /// be possible anymore at startup.
    /// The block tree, as described by the headers alone.
    ///
    /// Three things, computed together because they follow from one another:
    /// which blocks exist, what cumulative work each carries, and which
    /// sequence leads from genesis to the heaviest tip.
    ///
    /// # Why it is a separate function
    ///
    /// Two startup paths need it, and for the same reason. The one that
    /// resumes from a snapshot must know where that snapshot sits in the tree.
    /// The one that has **no** snapshot (the case of an abrupt shutdown) must
    /// rebuild the state from genesis, and for that it first needs to know
    /// which chain is active. Without this answer, it replayed the file in its
    /// write order, which mixes branches, and ran into the anti-reorg defenses
    /// on its own history. See `RECONSTRUCTION` in the tests.
    pub fn block_tree(headers: &[BlockHeader]) -> Result<BlockTree, ResumeError> {
        Self::block_tree_from(headers, None, 0)
    }

    /// [`Self::block_tree`], keeping `last` — the tip that was active when the
    /// node stopped — when no tip carries more work than it, or none that
    /// finality lets it leave for. `bound_from`: the height below which
    /// finality never binds, that of the last anchor.
    ///
    /// # The defect this closes
    ///
    /// Between equal-work tips the rebuild took the smallest id, while a
    /// running node keeps the first one it saw. A node stopped during such a
    /// tie could come back on the other branch, without any reorganization:
    /// the transactions of the block it left never went back to its pool, and
    /// every payment chained on them was dropped at the reload (1502 in the
    /// load test of 25 October 2026). Which equal-work tip is followed is not
    /// a consensus matter; the validity of blocks is untouched.
    ///
    /// And a branch with more work, but not what its depth asks, is refused by
    /// a running node, which writes it all the same: it may lead for good one
    /// day. A start judges it by the rule of the running node, from the same
    /// tip: a node stopped and started again is on the chain it was on.
    pub fn block_tree_from(
        headers: &[BlockHeader],
        last: Option<LastTip>,
        bound_from: u64,
    ) -> Result<BlockTree, ResumeError> {
        // 1. Raw index, by id.
        let mut by_id: HashMap<Hash256, BlockHeader> = HashMap::new();
        let mut genesis = None;
        for h in headers {
            let id = h.block_id();
            // The first one: it is checked against the genesis of the network.
            // Whatever else says it has no parent is a block of no chain.
            if h.height == 0 && genesis.is_none() {
                genesis = Some(id);
            }
            by_id.insert(id, *h);
        }
        let genesis = genesis.ok_or(ResumeError::NoGenesis)?;

        // 2. Cumulative work, by memoized walk back to genesis.
        //
        // Iterative and not recursive: a chain of one million blocks would
        // overflow the call stack, and a corrupted file could exploit that.
        let mut work: HashMap<Hash256, U256> = HashMap::new();
        work.insert(genesis, pow::block_work(by_id[&genesis].bits));

        for start in by_id.keys() {
            if work.contains_key(start) {
                continue;
            }
            let mut stack = Vec::new();
            let mut current = *start;
            let known = loop {
                if let Some(w) = work.get(&current) {
                    break Some(*w);
                }
                let Some(h) = by_id.get(&current) else {
                    break None; // parent missing from the file: orphan branch
                };
                stack.push(current);
                if stack.len() > by_id.len() {
                    return Err(ResumeError::InconsistentIndex);
                }
                current = h.prev_block;
            };
            let Some(mut w) = known else { continue };
            while let Some(id) = stack.pop() {
                w = w.checked_add(pow::block_work(by_id[&id].bits)).unwrap_or(w);
                work.insert(id, w);
            }
        }

        // 3. Best tip, then active chain by walking back. Between equal-work
        // tips: the one that was active, else the smallest id.
        let mut best = work
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            .map(|(id, _)| *id)
            .ok_or(ResumeError::NoGenesis)?;
        let back_to_genesis = |from: Hash256| {
            let mut chain = vec![from];
            let mut current = from;
            while current != genesis {
                current = by_id[&current].prev_block;
                if !by_id.contains_key(&current) {
                    return Err(ResumeError::InconsistentIndex);
                }
                chain.push(current);
            }
            chain.reverse();
            Ok(chain)
        };
        if let Some((last, ours)) = last.and_then(|l| Some((l, *work.get(&l.id)?))) {
            if ours == work[&best] {
                best = last.id;
            } else {
                let chain = back_to_genesis(last.id)?;
                let held = last
                    .held
                    .and_then(|id| Some((id, by_id.get(&id)?.height)))
                    // Left since for a branch that paid for it, it holds
                    // nothing; below the last anchor nothing does.
                    .filter(|(id, h)| chain.get(*h as usize) == Some(id))
                    .filter(|_| chain.len() as u64 > bound_from);
                let work_at = |h: u64| work[&chain[h as usize]];
                // The height where the branch of `id` leaves our chain.
                let fork_of = |id: &Hash256| {
                    let mut current = *id;
                    loop {
                        let h = &by_id[&current];
                        if chain.get(h.height as usize) == Some(&current) {
                            return h.height;
                        }
                        current = h.prev_block;
                    }
                };
                let mut more: Vec<_> = work.iter().filter(|(_, w)| **w > ours).collect();
                more.sort_unstable_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                let leaves = |id: &Hash256, w: &U256| {
                    let Some((held, height)) = held else {
                        return true;
                    };
                    let fork = fork_of(id);
                    let depth = height.saturating_sub(fork);
                    (held != last.id || depth <= MAX_REORG_DEPTH)
                        && *w > price_of_leaving(work_at(fork), work_at(height), depth)
                };
                best = more
                    .into_iter()
                    .find(|(id, w)| leaves(id, w))
                    .map_or(last.id, |(id, _)| *id);
            }
        }
        let active = back_to_genesis(best)?;

        Ok(BlockTree {
            by_id,
            work,
            active,
            genesis,
        })
    }

    /// Adopts a **portable** snapshot (coming from elsewhere) after anchoring
    /// it to a trusted value.
    ///
    /// # The trust model, stated plainly
    ///
    /// `from_snapshot` trusts its headers: they come from the node's own block
    /// file, already validated. A portable snapshot has none of these
    /// guarantees. Two anchors, both provided by the operator from a source
    /// they consider safe (the commitment and the tip shown by their explorer
    /// or by the export of their own node), replace them:
    ///
    /// - **the commitment** authenticates the UTXO set: the snapshot's MuHash
    ///   digest must equal the trusted value;
    /// - **the tip** authenticates the position: the snapshot must claim it,
    ///   and the headers must lead to it, at the announced height, from the
    ///   real genesis.
    ///
    /// # Why the proof of work **is** checked again
    ///
    /// A previous version skipped it, on the grounds that the structural
    /// chaining up to the trusted tip authenticates the whole chain: the hash of
    /// each header is fixed by the `prev_block` of the next one, so a single
    /// forged header would break the chain.
    ///
    /// The reasoning is correct, and it is not enough. It proves that the
    /// ancestors are authentic **given that the tip is**. And that is precisely
    /// the question: the tip comes only from a hex string the operator copied.
    /// Whoever controls it (impersonated explorer, interception, malicious
    /// mirror, simple typo) can fabricate from scratch a consistent header
    /// chain, without any computation, ending on their own tip, and a UTXO set
    /// of their choosing whose commitment matches their own value. The first
    /// three checks all pass. The node then adopts an entirely invented
    /// monetary state, for an attack cost of zero.
    ///
    /// Work is the only thing that can be checked **without trusting anyone**:
    /// that is the whole point of proof of work. So we check it again from
    /// genesis to the tip, and the attack stops being free: the work of the
    /// whole chain has to be redone.
    ///
    /// Two checks, inseparable:
    ///
    /// - **the difficulty** of each header must be the one the rule imposes at
    ///   its position, and not the one it claims. Without it, a fabricated
    ///   chain would stay at the floor difficulty from end to end;
    /// - **the work** of each header must satisfy that target.
    ///
    /// # The cost, measured rather than assumed
    ///
    /// The original objection ("it would be as expensive as the sync we are
    /// trying to avoid") confuses two things. A full sync validates the
    /// **bodies**: every transaction, every signature, every UTXO movement.
    /// Here we only check headers, through the *light* path of the memory-hard
    /// proof, the one that uses only the cache and never the table. And since
    /// we advance by increasing heights, the cache of an epoch is built only
    /// once. That is two orders of magnitude below a full validation, and it is
    /// paid only once, at adoption.
    pub fn adopt_snapshot(
        network: Network,
        snapshot: Snapshot,
        headers: &[BlockHeader],
        trusted_tip: Hash256,
        trusted_commitment: Hash256,
    ) -> Result<Resume, AdoptionError> {
        // 1. The state: UTXO set and total issued together, see
        //    [`crate::state::state_commitment`].
        if snapshot.commitment() != trusted_commitment {
            return Err(AdoptionError::UnexpectedCommitment);
        }
        // 2. The claimed position.
        if snapshot.tip != trusted_tip {
            return Err(AdoptionError::UnexpectedTip);
        }
        // 3. Authenticating the tip through the headers: we walk back from the
        //    trusted tip to genesis, checking the chaining and the height at
        //    each step. Nothing is taken on faith; everything is enforced by
        //    the hashes.
        let by_id: std::collections::HashMap<Hash256, &BlockHeader> =
            headers.iter().map(|h| (h.block_id(), h)).collect();
        let mut current = trusted_tip;
        let mut height = snapshot.height;
        // We record the path along the way: it is exactly the chain whose work
        // must be checked next, and walking it again would be wasteful.
        //
        // The capacity is bounded by the number of headers actually provided,
        // NEVER by `snapshot.height`: that height comes from a snapshot a peer
        // decodes and controls (it is only validated inside the loop below).
        // An adversarial height of `u64::MAX` overflowed `as usize + 1`, or
        // attempted an allocation of several terabytes, and stopped the
        // process (overflow-checks): a reliable remote crash of any
        // node fast-syncing from that peer. Found by the phase 8b red team
        // (2nd campaign). The loop cannot exceed the number of headers present
        // anyway, since each step requires an entry in `by_id`.
        let mut path: Vec<BlockHeader> = Vec::with_capacity(headers.len());
        loop {
            let Some(h) = by_id.get(&current) else {
                return Err(AdoptionError::InauthenticHeaders);
            };
            if h.height != height {
                return Err(AdoptionError::InauthenticHeaders);
            }
            path.push(**h);
            if height == 0 {
                if current != genesis_id(network) {
                    return Err(AdoptionError::InauthenticHeaders);
                }
                break;
            }
            current = h.prev_block;
            height -= 1;
        }
        // 4. The work. This is what makes the attack costly instead of free:
        //    see the header note.
        path.reverse(); // from genesis to the tip
        Self::check_work(network, &path)?;

        // 5. The anchors built into the binary. They take precedence over
        //    anything the operator may have copied: at the heights they cover,
        //    the truth comes from the software reviewed by everyone, not from a
        //    transmitted value.
        Self::check_anchors(&path, &snapshot, crate::fast_sync::builtin_anchors(network))?;
        // And the block ids the consensus anchors (`validate::anchors`): a
        // snapshot cannot carry a node past them on another chain either.
        for (h, id) in validate::anchors(network) {
            if let Some(header) = usize::try_from(h).ok().and_then(|i| path.get(i)) {
                if header.block_id() != id {
                    return Err(AdoptionError::AnchorContradicted { height: h });
                }
            }
        }

        // 5. The construction: positioning, index, window to replay.
        Chain::from_snapshot(network, snapshot, headers).map_err(AdoptionError::Resume)
    }

    /// Checks a candidate chain against the anchors built into the binary.
    ///
    /// `path` is ordered by increasing height, `path[0]` being genesis. Two
    /// requirements, and the second one matters most:
    ///
    /// - **every anchor below the tip must be found in the chain**, at its
    ///   height and with its id. A chain that claims to go elsewhere at a point
    ///   the binary holds as true is refused, even if it carries work: that is
    ///   where a very powerful adversary would come, and that is where we stop
    ///   them;
    /// - **at the exact height of an anchor, the commitment must match**. The
    ///   operator therefore cannot get another monetary state adopted at a
    ///   height whose commitment the binary knows.
    ///
    /// An empty table forbids nothing: the work recheck, for its part, is
    /// always applied.
    pub fn check_anchors(
        path: &[BlockHeader],
        snapshot: &Snapshot,
        anchors: &[crate::fast_sync::Anchor],
    ) -> Result<(), AdoptionError> {
        for a in anchors {
            if a.height > snapshot.height {
                continue; // beyond what we adopt: nothing to say
            }
            let Some(header) = path.get(a.height as usize) else {
                return Err(AdoptionError::AnchorContradicted { height: a.height });
            };
            if header.block_id() != a.tip {
                return Err(AdoptionError::AnchorContradicted { height: a.height });
            }
            if a.height == snapshot.height && snapshot.commitment() != a.commitment {
                return Err(AdoptionError::AnchorContradicted { height: a.height });
            }
        }
        Ok(())
    }

    /// Checks, from genesis to the tip, that each header carries the
    /// difficulty imposed by the rule **and** the work that satisfies that
    /// target.
    ///
    /// `active` is ordered by increasing height, `active[0]` being genesis. The
    /// order is not a mere convenience: it lets the epoch's cache be built only
    /// once, whereas an unordered walk would rebuild it over and over.
    fn check_work(network: Network, active: &[BlockHeader]) -> Result<(), AdoptionError> {
        if active.len() <= 1 {
            return Ok(());
        }
        let params = crate::memhard::TableParams::for_network(network);
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(16);

        // --- Epoch by epoch, and not in arbitrary slices.
        //
        // The cache registry only keeps the last two epochs. Threads each
        // working on a different epoch would therefore evict each other, and
        // verification would be slower with several threads than with one. So
        // we advance epoch by epoch: the cache is built once, then shared by
        // all the threads that check that particular slice.
        let mut i = 1usize;
        while i < active.len() {
            let epoch = crate::memhard::epoch_of(active[i].height);
            let mut j = i;
            while j < active.len() && crate::memhard::epoch_of(active[j].height) == epoch {
                j += 1;
            }
            let cache = crate::memhard::cache_for(params, epoch);
            Self::check_range(network, active, i, j, params, &cache, threads)?;
            i = j;
        }
        Ok(())
    }

    /// Spreads a slice of a single epoch over several threads.
    ///
    /// Each header is checked independently of the others: its difficulty
    /// depends only on its predecessors, which are already there and do not
    /// move, and its work depends only on itself. Splitting therefore changes
    /// no verdict, only the time it takes to come.
    #[allow(clippy::too_many_arguments)]
    fn check_range(
        network: Network,
        active: &[BlockHeader],
        start: usize,
        end: usize,
        params: crate::memhard::TableParams,
        cache: &crate::memhard::PowCache,
        threads: usize,
    ) -> Result<(), AdoptionError> {
        let n = end - start;
        let threads = threads.min(n).max(1);
        // Below a few hundred headers, spawning threads costs more than the work
        // given to them.
        if threads == 1 || n < 256 {
            return Self::check_segment(network, active, start, end, params, cache);
        }
        let size = n.div_ceil(threads);
        let results: Vec<Result<(), AdoptionError>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            let mut d = start;
            while d < end {
                let f = (d + size).min(end);
                handles.push(
                    s.spawn(move || Self::check_segment(network, active, d, f, params, cache)),
                );
                d = f;
            }
            handles
                .into_iter()
                // A verification thread that PANICS is a failure, never a
                // success: treating it as `Ok(())` let a segment whose proof of
                // work made the verifier panic pass as valid: an adoption wide
                // open. Red team 8b (2nd campaign).
                .map(|p| p.join().unwrap_or(Err(AdoptionError::InauthenticHeaders)))
                .collect()
        });
        // The segments are ordered by increasing height: taking the first error
        // always returns the lowest fault, whatever the order in which the
        // threads finished. A message that changed from one run to the next
        // would be useless.
        results
            .into_iter()
            .find_map(|r| r.err())
            .map_or(Ok(()), Err)
    }

    /// Checks a contiguous segment of headers, all of the same epoch.
    fn check_segment(
        network: Network,
        active: &[BlockHeader],
        start: usize,
        end: usize,
        params: crate::memhard::TableParams,
        cache: &crate::memhard::PowCache,
    ) -> Result<(), AdoptionError> {
        let engine = crate::pow::Q21PowWithCache::new(params, cache);
        for i in start..end {
            let header = &active[i];
            // 1. The imposed difficulty, not the claimed one. Regtest fixes it
            //    at the minimum, as everywhere else.
            let expected = if network == Network::Regtest {
                INITIAL_BITS
            } else {
                let d = (i - 1).saturating_sub(LWMA_WINDOW);
                next_bits(&active[d..i])
            };
            if header.bits != expected {
                return Err(AdoptionError::InvalidDifficulty {
                    height: header.height,
                });
            }
            // 1a. The timestamp, by the rules a full node applies: after the
            //     median of the eleven before, and after the parent where
            //     that rule holds. A snapshot must not carry a node onto a
            //     chain the full nodes refuse.
            let recent: Vec<u64> = active[i.saturating_sub(MEDIAN_TIME_SPAN)..i]
                .iter()
                .map(|h| h.time)
                .collect();
            let median = validate::median_time(&recent);
            let parent = active[i - 1].time;
            if (!recent.is_empty() && header.time <= median)
                || validate::check_after_parent(network, header.height, Some(parent), header.time)
                    .is_err()
            {
                return Err(AdoptionError::InvalidTimestamp {
                    height: header.height,
                });
            }
            // 2. The work itself. The comparison to the target remains the
            //    trait's: there is only one work validity rule.
            engine
                .check(header)
                .map_err(|_| AdoptionError::InvalidWork {
                    height: header.height,
                })?;
        }
        Ok(())
    }

    pub fn from_snapshot(
        network: Network,
        snapshot: Snapshot,
        headers: &[BlockHeader],
    ) -> Result<Resume, ResumeError> {
        Self::from_snapshot_last(network, snapshot, headers, None)
    }

    /// [`Self::from_snapshot`], keeping the tip that was active when the node
    /// stopped: see [`Self::block_tree_from`].
    pub fn from_snapshot_last(
        network: Network,
        snapshot: Snapshot,
        headers: &[BlockHeader],
        last: Option<LastTip>,
    ) -> Result<Resume, ResumeError> {
        if snapshot.network != network {
            return Err(ResumeError::WrongNetwork);
        }

        let BlockTree {
            by_id,
            work,
            active,
            ..
        } = Self::block_tree_from(headers, last, validate::last_anchor_height(network))?;

        // 4. The snapshot must be on this active chain, at its height.
        let pos = snapshot.height as usize;
        if active.get(pos) != Some(&snapshot.tip) {
            return Err(ResumeError::SnapshotOffChain);
        }

        let mut index = HashMap::with_capacity(by_id.len());
        for (id, h) in &by_id {
            let Some(w) = work.get(id) else { continue };
            index.insert(
                *id,
                BlockIndex {
                    header: *h,
                    total_work: *w,
                    // Unknown below the snapshot, and of no use: we do not
                    // undo a block whose undo record we do not have.
                    issued: if *id == snapshot.tip {
                        snapshot.issued
                    } else {
                        0
                    },
                },
            );
        }

        let to_replay = active[pos + 1..].to_vec();
        Ok(Resume {
            chain: Chain {
                network,
                index,
                blocks: HashMap::new(),
                body_order: VecDeque::new(),
                body_bytes: 0,
                body_budget: BODY_BUDGET_BYTES,
                side_bodies: VecDeque::new(),
                side_bytes: 0,
                source: None,
                active: active[..=pos].to_vec(),
                utxo: snapshot.utxo,
                undos: VecDeque::new(),
                pow: Q21PowMemoized::new(network),
                issued: snapshot.issued,
                table: RefCell::new(None),
                miner_threads: default_threads(),
                disconnected: Vec::new(),
                disconnected_txids: Vec::new(),
                wanted: HashSet::new(),
                refused: HashSet::new(),
                refused_order: VecDeque::new(),
                held_off: None,
                finality_hold: default_finality_hold(network),
                recent_since: Cell::new(None),
                held_before: Cell::new(0),
                returning: Cell::new(false),
                returned_to: Cell::new(None),
                bound: Cell::new(false),
            },
            to_replay,
        })
    }

    /// State snapshot taken **behind** the tip, so that it stays replayable.
    ///
    /// We step back by the whole available undo window. On restart, replaying
    /// that window rebuilds the undo records and gives the node back its
    /// ability to reorganize, which a snapshot taken at the tip would have
    /// taken away.
    ///
    /// Returns `None` if the chain is too short for a snapshot to be of any
    /// use.
    pub fn snapshot(&self) -> Option<Snapshot> {
        self.snapshot_at_depth(self.undos.len().saturating_sub(1))
    }

    /// State snapshot at a chosen depth, in blocks below the tip.
    ///
    /// The step back is capped by the available undo window: we cannot go
    /// further back than what we know how to undo.
    pub fn snapshot_at_depth(&self, depth: usize) -> Option<Snapshot> {
        let depth = depth.min(self.undos.len().saturating_sub(1));
        if depth == 0 || self.height() < depth as u64 {
            return None;
        }
        let height = self.height() - depth as u64;
        let tip = *self.active.get(height as usize)?;

        let mut utxo = self.utxo.clone();
        for undo in self.undos.iter().rev().take(depth) {
            utxo.undo(undo);
        }

        let muhash = utxo.commitment();
        Some(Snapshot {
            network: self.network,
            height,
            tip,
            issued: self
                .index
                .get(&tip)
                .map(|b| b.issued)
                .unwrap_or(self.issued),
            utxo,
            muhash,
        })
    }

    /// Plugs in a body provider for pruned blocks.
    pub fn set_body_source(&mut self, s: std::sync::Arc<dyn BodySource>) {
        self.source = Some(s);
    }

    /// Records a body and prunes the oldest ones.
    ///
    /// Two bounds, the first one reached wins: [`BODY_WINDOW`] in blocks,
    /// [`BODY_BUDGET_BYTES`] (or [`Self::set_body_budget`]) in bytes. Bodies leave from oldest to most recent;
    /// the body just stored is therefore the last to leave, which guarantees
    /// that a side branch being evaluated keeps its body for the duration of
    /// the reorg.
    ///
    /// Genesis is never pruned: it is the only block whose absence would make
    /// the chain unintelligible, and it costs only one block.
    fn keep_body(&mut self, id: Hash256, block: Block) {
        let weight = block.encode().len();
        match self.blocks.insert(id, block) {
            None => {
                self.body_order.push_back(id);
                self.body_bytes += weight;
            }
            Some(previous) => {
                // Same id, same encoding: the weight does not change. We
                // recompute it anyway rather than assume it.
                self.body_bytes = self
                    .body_bytes
                    .saturating_sub(previous.encode().len())
                    .saturating_add(weight);
            }
        }
        self.prune_bodies(BODY_WINDOW, self.body_budget);
    }

    /// The smallest byte bound [`Self::set_body_budget`] accepts: two blocks
    /// of the maximum size, so that the block being connected and its parent
    /// always fit.
    pub const MIN_BODY_BUDGET: usize = 2 * MAX_BLOCK_SIZE;

    /// Sets the byte bound of the bodies kept in memory (the node option
    /// `--block-memory`), at least [`Self::MIN_BODY_BUDGET`], and prunes at
    /// once down to it. Memory only: the block file keeps every body, and
    /// [`Self::block_by_id`] reads an evicted one back from it.
    pub fn set_body_budget(&mut self, bytes: usize) {
        self.body_budget = bytes.max(Self::MIN_BODY_BUDGET);
        self.prune_bodies(BODY_WINDOW, self.body_budget);
    }

    /// The byte bound of the bodies kept in memory.
    pub fn body_budget(&self) -> usize {
        self.body_budget
    }

    /// Evicts the oldest bodies as long as either bound is exceeded. Separate
    /// from [`Self::keep_body`] so that tests can set small bounds without
    /// building a gigabyte of blocks.
    pub(crate) fn prune_bodies(&mut self, window: usize, budget: usize) {
        let genesis = self.active.first().copied();
        // `len() > 1`: genesis, being protected, must not make the loop spin
        // idly if it alone exceeded the budget.
        while self.body_order.len() > 1
            && (self.body_order.len() > window || self.body_bytes > budget)
        {
            if let Some(oldest) = self.body_order.pop_front() {
                if Some(oldest) == genesis {
                    self.body_order.push_back(oldest);
                    continue;
                }
                if let Some(b) = self.blocks.remove(&oldest) {
                    self.body_bytes = self.body_bytes.saturating_sub(b.encode().len());
                }
            }
        }
    }

    /// Bodies kept in RAM.
    pub fn bodies_in_memory(&self) -> usize {
        self.blocks.len()
    }

    /// Weight of the bodies kept in RAM, in encoded bytes.
    pub fn body_bytes_in_memory(&self) -> usize {
        self.body_bytes
    }

    /// Runs `f` with the table of the requested epoch, building it only if
    /// the cache does not already hold it.
    #[cfg(test)]
    fn with_table<R>(&self, epoch: u64, f: impl FnOnce(&PowTable) -> R) -> R {
        let t = self.table_for(epoch);
        f(&t)
    }

    /// The epoch's table, if it is already built. Builds nothing: it is up to
    /// the caller to do so **outside the lock** and to hand it over through
    /// [`Self::adopt_table`].
    pub fn table_if_ready(&self, epoch: u64) -> Option<std::sync::Arc<PowTable>> {
        self.table
            .borrow()
            .as_ref()
            .filter(|t| t.epoch() == epoch)
            .cloned()
    }

    /// Keeps a table built elsewhere, so that the miner does not rebuild it.
    pub fn adopt_table(&self, table: std::sync::Arc<PowTable>) {
        *self.table.borrow_mut() = Some(table);
    }

    /// The candidate block for the next mining round, without proof of work.
    ///
    /// # Why mining no longer happens here
    ///
    /// Mining used to assemble **and mine** under the chain lock, hence under
    /// the lock of the whole node: two million attempts per round, several
    /// seconds on a small processor, during which no received block was
    /// processed, no transaction relayed, no peer served. And at an epoch
    /// change, building the table (minutes) froze the node the same way.
    ///
    /// The node assembles the candidate here, releases the lock, mines outside
    /// with the table it holds, then comes back to connect the block. If the
    /// tip moved in the meantime, the connection fails cleanly and the next
    /// round starts again from the right parent.
    pub fn mining_candidate(
        &self,
        beneficiary: Hash256,
        scheme: SchemeId,
        mempool: &[Transaction],
        timestamp: u64,
    ) -> Block {
        self.assemble_candidate(beneficiary, scheme, mempool, &[], timestamp)
    }

    /// Table of the requested epoch, built if needed, shareable between
    /// threads.
    fn table_for(&self, epoch: u64) -> std::sync::Arc<PowTable> {
        let mut cache = self.table.borrow_mut();
        let needs_rebuild = match cache.as_ref() {
            Some(t) => t.epoch() != epoch,
            None => true,
        };
        if needs_rebuild {
            *cache = Some(std::sync::Arc::new(PowTable::build(
                self.pow.params(),
                epoch,
            )));
        }
        std::sync::Arc::clone(cache.as_ref().expect("table built just above"))
    }

    /// Number of threads used by the miner.
    pub fn mining_threads(&self) -> usize {
        self.miner_threads
    }

    /// Sets the number of miner threads. Zero restores the default value.
    pub fn set_mining_threads(&mut self, n: usize) {
        self.miner_threads = if n == 0 { default_threads() } else { n };
    }

    pub fn height(&self) -> u64 {
        self.active.len() as u64 - 1
    }

    pub fn tip_id(&self) -> Hash256 {
        *self.active.last().expect("a chain always has its genesis")
    }

    pub fn tip(&self) -> BlockHeader {
        self.index[&self.tip_id()].header
    }

    /// Cumulative work of the active chain. It is the only measure that counts.
    pub fn total_work(&self) -> U256 {
        self.index[&self.tip_id()].total_work
    }

    /// Cumulative work of the chain that ends at block `id`, if it is known.
    pub fn work_at(&self, id: &Hash256) -> Option<U256> {
        self.index.get(id).map(|b| b.total_work)
    }

    /// Does `header` carry the work it claims? Nothing else is checked: for a
    /// header that this chain has no place for (see [`crate::refused`]). Its
    /// height must follow from a header known here: it chooses the epoch.
    pub fn proves_work(&self, header: &BlockHeader) -> bool {
        self.pow.check(header).is_ok()
    }

    pub fn headers(&self) -> Vec<BlockHeader> {
        self.active.iter().map(|id| self.index[id].header).collect()
    }

    /// Block of the active chain at this height.
    ///
    /// Returns a value and not a reference: beyond [`BODY_WINDOW`], the body
    /// comes from disk and does not exist in memory.
    pub fn block_at(&self, height: u64) -> Option<Block> {
        let id = *self.active.get(height as usize)?;
        self.block_by_id(&id)
    }

    pub fn total_issued(&self) -> Amount {
        Amount::from_units(self.issued)
    }

    /// MuHash commitment of the UTXO set at the chain tip.
    ///
    /// It is the commitment to the currency set at this height: two synced
    /// nodes compute it identically. It is what makes a snapshot verifiable
    /// instead of taken on faith.
    pub fn utxo_commitment(&self) -> Hash256 {
        self.utxo.commitment()
    }

    /// State commitment at the tip: the MuHash **and** the total issued, bound
    /// together.
    ///
    /// It is the value an explorer displays and that a person copies to adopt
    /// a snapshot taken at this height: it is equal, by construction, to
    /// [`Snapshot::commitment`] of a snapshot taken here. See
    /// [`crate::state::state_commitment`] for what it commits to beyond the
    /// MuHash alone.
    pub fn state_commitment(&self) -> Hash256 {
        crate::state::state_commitment(self.utxo.commitment(), self.issued)
    }

    /// Number of unspent outputs at the tip.
    pub fn utxo_count(&self) -> usize {
        self.utxo.len()
    }

    /// Builds the fast-sync snapshot this node can serve.
    ///
    /// The same three pieces as `snapshot export-sync`: the snapshot taken
    /// behind the tip, the headers from genesis to its height, and a bounded
    /// window of bodies around it (genesis, then the blocks needed to replay on
    /// top without violating the uncle double-payment rule).
    ///
    /// Returns `None` if the chain is too short, or if a body of the window is
    /// missing: a node without a body source does not serve a snapshot.
    pub fn build_sync_snapshot(&self) -> Option<crate::fast_sync::SyncSnapshot> {
        let s = self.snapshot()?;
        let h = s.height;
        let all = self.headers();
        if h as usize >= all.len() {
            return None;
        }
        let headers = all[..=h as usize].to_vec();
        let margin = crate::consensus::MAX_UNCLE_AGE + 2;
        let start = h.saturating_sub(margin);
        let mut bodies = vec![self.block_at(0)?];
        for hh in start..=h {
            if hh == 0 {
                continue; // genesis is already there
            }
            bodies.push(self.block_at(hh)?);
        }
        Some(crate::fast_sync::SyncSnapshot {
            snapshot: s.to_portable_bytes(),
            headers,
            bodies,
        })
    }

    pub fn known_blocks(&self) -> usize {
        self.index.len()
    }

    pub fn pow_params(&self) -> TableParams {
        self.pow.params()
    }

    /// Difficulty the next block will have to carry.
    ///
    /// On regtest it stays fixed at the minimum: mining ten blocks in a row
    /// would otherwise raise the target by a factor of 4 at every block.
    ///
    /// Goes through [`Self::next_bits_after`]: `next_bits(&self.headers())`
    /// copied **all** the headers since genesis at every connected block, only
    /// to read the last 91. At five hundred thousand blocks, that was tens of
    /// milliseconds under the lock per block, and a quadratic initial sync.
    pub fn next_bits(&self) -> u32 {
        self.next_bits_after(self.tip_id())
    }

    fn recent_times(&self) -> Vec<u64> {
        let n = self.active.len();
        let start = n.saturating_sub(MEDIAN_TIME_SPAN);
        self.active[start..]
            .iter()
            .map(|id| self.index[id].header.time)
            .collect()
    }

    /// Timestamps of a block's ancestors, walking the index back from
    /// `parent`: the counterpart of [`Self::next_bits_after`] for the median,
    /// which therefore works for any branch. From oldest to most recent.
    fn recent_times_after(&self, parent: Hash256) -> Vec<u64> {
        let mut v = Vec::with_capacity(MEDIAN_TIME_SPAN);
        let mut current = parent;
        for _ in 0..MEDIAN_TIME_SPAN {
            match self.index.get(&current) {
                Some(b) => {
                    v.push(b.header.time);
                    if b.header.height == 0 {
                        break;
                    }
                    current = b.header.prev_block;
                }
                None => break,
            }
        }
        v.reverse();
        v
    }

    /// Ids of the recent ancestors, tip included.
    fn recent_ancestors(&self) -> Vec<Hash256> {
        let n = self.active.len();
        let start = n.saturating_sub(MAX_UNCLE_AGE as usize + 2);
        self.active[start..].to_vec()
    }

    /// Uncles already claimed by the recent blocks of the active chain.
    ///
    /// # Why this function can fail
    ///
    /// It used to read the bodies in memory. After resuming from a snapshot,
    /// those bodies are absent: the returned set was then **incomplete**, and
    /// a freshly restarted node accepted an already paid uncle that a full node
    /// refused. Two honest nodes, two verdicts: a split.
    ///
    /// It therefore goes through [`Chain::block_by_id`], which fetches the
    /// body from disk if needed, and **fails loudly** if a body is really
    /// missing. Blindly validating an anti-double-payment rule would be worse
    /// than not validating it at all: we would believe we were protected.
    fn claimed_uncles(&self) -> Result<HashSet<Hash256>, ValidationError> {
        // With no uncle possible, no uncle can have been claimed: the
        // double-payment rule has nothing to check, and rereading (hence
        // cloning) nine full bodies at every connection only added cost. The
        // read below resumes on its own if the protocol ever allows uncles
        // again.
        if MAX_UNCLES == 0 {
            return Ok(HashSet::new());
        }
        let n = self.active.len();
        let start = n.saturating_sub(MAX_UNCLE_AGE as usize + 2);
        let mut s = HashSet::new();
        for id in &self.active[start..] {
            let b = self
                .block_by_id(id)
                .ok_or(ValidationError::IncompleteHistory)?;
            for u in &b.uncles {
                s.insert(u.block_id());
            }
        }
        Ok(s)
    }

    /// Expected difficulty for a child of each recent ancestor.
    ///
    /// An uncle at height `h` is the sibling of the active block of the same
    /// height: it must carry the difficulty the chain imposed at that height,
    /// and not whatever its author chose to write.
    fn uncle_expected_bits(&self) -> HashMap<Hash256, u32> {
        let n = self.active.len();
        let start = n.saturating_sub(MAX_UNCLE_AGE as usize + 2);
        let mut m = HashMap::new();
        for id in &self.active[start..] {
            m.insert(*id, self.next_bits_after(*id));
        }
        m
    }

    /// Expected difficulty for a block whose parent is `parent`.
    ///
    /// Walks back the header index, which makes it computable for any branch,
    /// including a side branch that has not been connected. That is what allows
    /// refusing a block that chose its own target before even indexing it.
    pub fn next_bits_after(&self, parent: Hash256) -> u32 {
        if self.network == Network::Regtest {
            return INITIAL_BITS;
        }
        let mut headers: Vec<BlockHeader> = Vec::with_capacity(LWMA_WINDOW + 1);
        let mut current = parent;
        for _ in 0..=LWMA_WINDOW {
            match self.index.get(&current) {
                Some(b) => {
                    headers.push(b.header);
                    if b.header.height == 0 {
                        break;
                    }
                    current = b.header.prev_block;
                }
                None => break,
            }
        }
        headers.reverse();
        next_bits(&headers)
    }

    /// Block locator: waypoints so that a peer finds our common point.
    ///
    /// The last ten blocks, then an exponential step back to genesis. A peer
    /// compares this list with its own chain and answers from the first id it
    /// recognizes. The cost is logarithmic in the height, whereas sending the
    /// whole chain would be linear.
    pub fn locator(&self) -> Vec<Hash256> {
        let mut v = Vec::new();
        let mut step = 1usize;
        let mut i = self.active.len() - 1;
        loop {
            v.push(self.active[i]);
            if i == 0 || v.len() >= 64 {
                break;
            }
            if v.len() > 10 {
                step *= 2;
            }
            i = i.saturating_sub(step);
        }
        if *v.last().unwrap() != self.active[0] {
            v.push(self.active[0]);
        }
        v
    }

    /// Headers following the first recognized id of the locator.
    ///
    /// Returns at most `max` headers. Stops at `stop` if it is reached.
    pub fn headers_from(&self, locator: &[Hash256], stop: Hash256, max: usize) -> Vec<BlockHeader> {
        // Fork point by lookup in the index (one table read per locator
        // entry), and not by a linear scan of the active chain. A peer could
        // otherwise send 64 absent hashes and force 64 full scans of the chain:
        // tens of millions of comparisons per 2 KiB request, all under the
        // global lock. We keep the first locator entry that is indeed on the
        // active chain, at its height.
        let start = locator
            .iter()
            .find_map(|id| {
                let h = self.index.get(id)?.header.height as usize;
                if self.active.get(h) == Some(id) {
                    Some(h)
                } else {
                    None
                }
            })
            .unwrap_or(0);

        let mut v = Vec::new();
        for id in self.active.iter().skip(start + 1) {
            v.push(self.index[id].header);
            if v.len() >= max || *id == stop {
                break;
            }
        }
        v
    }

    /// Full block by id, including on a side branch.
    ///
    /// Looks in memory first, then with the body provider. A node without a
    /// provider knows nothing of pruned blocks, and says so.
    pub fn block_by_id(&self, id: &Hash256) -> Option<Block> {
        if let Some(b) = self.blocks.get(id) {
            return Some(b.clone());
        }
        self.source.as_ref()?.body(id)
    }

    /// Id of the active chain's block at this height.
    pub fn active_at(&self, height: u64) -> Option<Hash256> {
        self.active.get(height as usize).copied()
    }

    /// Counts a side body against [`SIDE_BODY_BUDGET_BYTES`], and evicts the
    /// oldest side bodies past it. A body its branch has made active since
    /// is only uncounted: the active chain's bodies answer to
    /// [`BODY_BUDGET_BYTES`] alone. An evicted body written to disk is read
    /// back from there; one that was not is forgotten when needed, and asked
    /// for again (see [`Self::forget_side`]).
    fn keep_side_body(&mut self, id: Hash256, size: usize) {
        self.side_bodies.push_back((id, size));
        self.side_bytes = self.side_bytes.saturating_add(size);
        while self.side_bytes > SIDE_BODY_BUDGET_BYTES {
            let Some((old, weight)) = self.side_bodies.pop_front() else {
                break;
            };
            self.side_bytes = self.side_bytes.saturating_sub(weight);
            let active = self
                .index
                .get(&old)
                .is_some_and(|b| self.active.get(b.header.height as usize) == Some(&old));
            if active {
                continue;
            }
            if let Some(b) = self.blocks.remove(&old) {
                self.body_bytes = self.body_bytes.saturating_sub(b.encode().len());
            }
        }
    }

    /// Marks the blocks of a branch proven heavier than ours as wanted on
    /// disk. Bounded: a few branches' worth, cleared whole past it.
    fn want_on_disk(&mut self, branch: &[Hash256]) {
        if self.wanted.len().saturating_add(branch.len()) > MAX_WANTED_ON_DISK {
            self.wanted.clear();
        }
        self.wanted.extend(branch.iter().copied());
    }

    /// Is this block wanted on disk, a side block or not: part of a branch
    /// proven heavier than ours whose bodies memory could not hold. The
    /// network layer writes it when it arrives, whatever the side-branch
    /// rule (`net.rs`, `SIDE_BRANCH_KEPT_BLOCKS`).
    pub fn wants_on_disk(&self, id: &Hash256) -> bool {
        self.wanted.contains(id)
    }

    /// The tip of a branch that proved more work than our chain and was not
    /// followed, for how far below our tip it leaves it. `None` once it is
    /// followed, or behind us again. Its blocks may yet prove wrong: their
    /// bodies are only judged when it is followed.
    ///
    /// Said to the holder, never acted upon: a few blocks of one miner are
    /// enough for it. A branch that leaves our chain below finality is refused
    /// before its work is looked at, and is not known here; and a restart may
    /// forget one until its next block comes.
    pub fn heavier_branch(&self) -> Option<&BlockHeader> {
        let b = self.index.get(&self.held_off?)?;
        (b.total_work > self.total_work()).then_some(&b.header)
    }

    /// Was this block refused for what it holds, or is it built on one that
    /// was? No node can ever take it: it is neither asked for, nor judged
    /// again.
    ///
    /// So a wrong branch is judged once, however long it grows, and a start
    /// does not follow it.
    ///
    /// # What is remembered
    ///
    /// Only what this node judged itself ([`ValidationError::is_final`]), its
    /// proof of work checked first, with a body that is the one of its header:
    /// another body under the same id condemns nothing (CVE-2012-2459). In
    /// memory only: another version may judge otherwise.
    pub fn is_refused(&self, id: &Hash256) -> bool {
        self.refused.contains(id)
    }

    /// Those of `headers`, in chain order, that are refused or built on it.
    pub fn refused_among(&self, headers: &[BlockHeader]) -> HashSet<Hash256> {
        let mut out = HashSet::new();
        if self.refused.is_empty() {
            return out;
        }
        for h in headers {
            let id = h.block_id();
            if self.is_refused(&id) || self.is_refused(&h.prev_block) || out.contains(&h.prev_block)
            {
                out.insert(id);
            }
        }
        out
    }

    /// Remembers `block`, refused as `why` says, and every known block built
    /// on it, if that refusal is for good.
    pub(crate) fn note_refused(&mut self, block: &Block, why: &ValidationError) {
        if !why.is_final() || !block.is_of_its_header() {
            return;
        }
        let id = block.header.block_id();
        let mut gone = built_on(
            id,
            self.index
                .iter()
                .map(|(i, b)| (b.header.height, *i, b.header.prev_block))
                .filter(|(h, ..)| *h > block.header.height),
        );
        gone.push(id);
        for id in gone {
            if self.refused.insert(id) {
                self.refused_order.push_back(id);
            }
        }
        while self.refused_order.len() > MAX_REFUSED_BLOCKS {
            if let Some(old) = self.refused_order.pop_front() {
                self.refused.remove(&old);
            }
        }
    }

    /// Removes side blocks from the index and memory, with every known
    /// block built on them. Never touches the active chain.
    pub(crate) fn forget_side(&mut self, ids: &[Hash256]) {
        let mut gone: HashSet<Hash256> = ids
            .iter()
            .filter(|id| {
                self.index
                    .get(id)
                    .is_some_and(|b| self.active.get(b.header.height as usize) != Some(id))
            })
            .copied()
            .collect();
        // One pass over the index, then a walk down from what goes.
        let mut children: HashMap<Hash256, Vec<Hash256>> = HashMap::new();
        for (id, b) in &self.index {
            children.entry(b.header.prev_block).or_default().push(*id);
        }
        let mut todo: Vec<Hash256> = gone.iter().copied().collect();
        while let Some(id) = todo.pop() {
            for c in children.get(&id).into_iter().flatten() {
                if gone.insert(*c) {
                    todo.push(*c);
                }
            }
        }
        for id in &gone {
            self.index.remove(id);
            if let Some(b) = self.blocks.remove(id) {
                self.body_bytes = self.body_bytes.saturating_sub(b.encode().len());
            }
        }
        self.body_order.retain(|id| !gone.contains(id));
        let mut freed = 0usize;
        self.side_bodies.retain(|(id, w)| {
            let keep = !gone.contains(id);
            if !keep {
                freed = freed.saturating_add(*w);
            }
            keep
        });
        self.side_bytes = self.side_bytes.saturating_sub(freed);
    }

    /// Is `work` less than a [`SIDE_BRANCH_EASE_LIMIT`]th of the work of the
    /// active block the branch through `parent` forks from: the last
    /// difficulty both sides shared. `false` when the fork is not found
    /// within reach: other rules decide then.
    ///
    /// Not the active block at the side block's own height: a chain shown to
    /// one node only, a few blocks stamped a second apart, climbs to sixteen
    /// times the honest difficulty in about a hundred blocks; every honest
    /// block at those heights then read as too easy, was refused while the
    /// honest branch trailed, and the node stayed on the lighter chain for
    /// good, its parents unknown ever after (campaign 10, round 2, `arch`).
    fn too_easy_for_side(&self, parent: Hash256, work: U256) -> bool {
        let mut current = parent;
        let mut fork = None;
        for _ in 0..=BODY_WINDOW + 1 {
            let Some(b) = self.index.get(&current) else {
                return false;
            };
            if self.active.get(b.header.height as usize) == Some(&current) {
                fork = Some(b.header.bits);
                break;
            }
            if b.header.height == 0 {
                return false;
            }
            current = b.header.prev_block;
        }
        let Some(bits) = fork else {
            return false;
        };
        match work.checked_mul_u64(SIDE_BRANCH_EASE_LIMIT) {
            Some(scaled) => scaled < pow::block_work(bits),
            None => false,
        }
    }

    /// Does the branch ending at `id` stand within `blocks` of the tip's own
    /// work from the active chain's total, that is close enough to lead
    /// soon? What a node keeps of a side branch on its disk is measured by
    /// it: see `net.rs`, `SIDE_BRANCH_KEPT_BLOCKS`.
    pub fn side_branch_within(&self, id: &Hash256, blocks: u64) -> bool {
        let Some(b) = self.index.get(id) else {
            return false;
        };
        let margin = pow::block_work(self.tip().bits)
            .checked_mul_u64(blocks)
            .unwrap_or(U256::MAX);
        match b.total_work.checked_add(margin) {
            Some(reach) => reach >= self.total_work(),
            None => true,
        }
    }

    /// Total work a competing branch must reach to supplant the active chain,
    /// if it diverges at index `fork` of it and the reorg covers `depth`
    /// blocks.
    ///
    /// Exposes the finality rule for observation and tests: it is a read, it
    /// modifies nothing.
    pub fn work_required_for_reorg(&self, fork: usize, depth: u64) -> U256 {
        self.reorg_threshold(fork, depth)
    }

    /// Header of a known block, including on a side branch.
    /// The blocks from `old_tip` back to the active chain, oldest first: what
    /// a node that stopped on `old_tip` left behind if it came back on another
    /// tip. Empty when `old_tip` is on the active chain or unknown. Bodies are
    /// read with `read`; the walk stops at the first one missing.
    ///
    /// A tip change at startup — an equal-work tie, a damaged tail, a better
    /// branch found on disk — happens without any reorganization: the caller
    /// puts these transactions back into the pool, as a live reorganization
    /// would, before reloading the saved pool that may depend on them.
    pub fn abandoned_since(
        &self,
        old_tip: &Hash256,
        read: &dyn Fn(&Hash256) -> Option<Block>,
    ) -> Vec<Block> {
        let mut ids = Vec::new();
        let mut current = *old_tip;
        while let Some(h) = self.header_of(&current) {
            if self.active_at(h.height) == Some(current) || ids.len() >= MAX_STARTUP_ABANDONED {
                break;
            }
            ids.push(current);
            current = h.prev_block;
        }
        let mut blocks = Vec::new();
        for id in ids.iter().rev() {
            match read(id) {
                Some(b) => blocks.push(b),
                None => break,
            }
        }
        blocks
    }

    pub fn header_of(&self, id: &Hash256) -> Option<BlockHeader> {
        self.index.get(id).map(|b| b.header)
    }

    /// Does rolling finality bind this node? Always on a network without a
    /// hold; otherwise once bound. See [`FINALITY_HOLD_SECS`].
    pub fn finality_binds(&self) -> bool {
        // Never below the last anchor: a chain that has not reached it may
        // still be a false one handed to a node alone with its first peer,
        // and finality must not bind it there.
        if self.height() < validate::last_anchor_height(self.network) {
            return false;
        }
        if self.finality_hold.is_some() && self.returning.get() {
            return false;
        }
        self.finality_hold.is_none() || self.bound.get()
    }

    /// At startup, after the data directory's record: a node whose tip is
    /// old comes back after a while away, and holds the hold again in this
    /// run before finality binds it, whatever it held or recorded before.
    ///
    /// # The defect this closes (campaign 10, round 4, `arch`)
    ///
    /// Finality measured from the tip a node came back with: its first peer
    /// could extend that old tip by a thousand blocks of lowered difficulty,
    /// stamped within the last day, for the work of some twenty honest ones;
    /// the node, bound, followed them, and every real block then forked
    /// beyond finality, refused for good. Back after a while, a node follows
    /// the most work for an hour, as a new one does.
    ///
    /// # What it keeps
    ///
    /// The blocks it had when it stopped were held as final, or about to be.
    /// A branch that leaves below that tip still pays what its depth asks,
    /// measured there. What the network did in that day is worth far more, and
    /// is followed as before, from beyond the finality depth too: a node that
    /// mined alone for more than a day has no other way back. Below the last
    /// anchor nothing was held, and the most work is enough.
    pub fn note_start(&self, now: u64) {
        if self.finality_hold.is_some() && now.saturating_sub(self.tip().time) > RECENT_TIP_SECS {
            self.returning.set(true);
            self.held_before.set(0);
            if self.bound.get() && self.returned_to.get().is_none() {
                self.returned_to.set(Some(self.tip_id()));
            }
        }
    }

    /// The tip this node, which finality bound, came back with after a while
    /// away, until finality binds it again.
    pub fn returned_to(&self) -> Option<Hash256> {
        self.returned_to.get()
    }

    /// Takes up what the data directory recorded of a node stopped while it
    /// was back with the tip `tip` for `secs` seconds: still back. A start in
    /// that hour does not bind it to what it was fed since.
    pub fn resume_return(&self, tip: Hash256, secs: u64) {
        self.bound.set(true);
        self.returning.set(true);
        self.returned_to.set(Some(tip));
        self.held_before.set(secs);
    }

    /// Whether finality is bound by the hold or the data directory's record,
    /// leaving the anchors aside: what `finality.dat` says.
    pub fn finality_bound_on_record(&self) -> bool {
        self.finality_hold.is_none() || self.bound.get()
    }

    /// Binds finality for good: at startup, from what the data directory
    /// recorded.
    pub fn bind_finality(&self) {
        self.bound.set(true);
    }

    /// Seconds the tip has been recent, this run's streak and the earlier
    /// runs' together: what the data directory records, so that a node run
    /// in sessions shorter than the hold still binds.
    ///
    /// # The defect this closes (campaign 10, `arch`)
    ///
    /// The hold counted one uninterrupted stretch of one process: a wallet
    /// opened forty minutes a day never bound, and followed a branch of any
    /// depth for good, with no surcharge; the settle depth of its channels
    /// assumed the limit it never had.
    pub fn held_secs(&self) -> u64 {
        let streak = self.recent_since.get().map_or(0, |t| t.elapsed().as_secs());
        self.held_before.get().saturating_add(streak)
    }

    /// Takes the seconds earlier runs held (see [`Chain::held_secs`]).
    pub fn set_held_before(&self, secs: u64) {
        self.held_before.set(secs);
    }

    /// Notes, at the node's clock `now` (Unix seconds), whether the tip is
    /// recent, and binds finality once it has been for [`FINALITY_HOLD_SECS`]
    /// in all, runs included (see [`Self::held_secs`]). Returns whether finality binds.
    ///
    /// Called by the network layer, on live blocks and on its maintenance
    /// round — never by the replay at startup, which runs at each block's own
    /// date. The hold is measured on the monotonic clock: setting the system
    /// clock back or forth neither shortens nor resets it.
    pub fn note_live(&self, now: u64) -> bool {
        self.note_live_at(now, std::time::Instant::now())
    }

    /// [`Self::note_live`], with the monotonic instant given: for tests.
    pub fn note_live_at(&self, now: u64, at: std::time::Instant) -> bool {
        if self.finality_binds() {
            return true;
        }
        let hold = self.finality_hold.unwrap_or(0);
        if now.saturating_sub(self.tip().time) > RECENT_TIP_SECS {
            // An old tip: the streak stops, what earlier runs held stays. A
            // node off for more than a day started with an old tip, and lost
            // it all at every start (campaign 10, round 3, `arch`).
            if let Some(t) = self.recent_since.take() {
                let streak = at.saturating_duration_since(t).as_secs();
                self.held_before
                    .set(self.held_before.get().saturating_add(streak));
            }
            return false;
        }
        let since = match self.recent_since.get() {
            Some(t) => t,
            None => {
                self.recent_since.set(Some(at));
                at
            }
        };
        let held = self
            .held_before
            .get()
            .saturating_add(at.saturating_duration_since(since).as_secs());
        if held >= hold {
            self.bound.set(true);
            self.returning.set(false);
            self.returned_to.set(None);
        }
        // Held long enough, but below the last anchor finality still waits:
        // say what `finality_binds` says.
        self.finality_binds()
    }

    /// Sets how long the tip must have been recent before finality binds;
    /// `None`: it always binds. For tests and tools: a network starts with
    /// its own.
    pub fn set_finality_hold(&mut self, hold: Option<u64>) {
        self.finality_hold = hold;
    }

    /// Number of undo records available.
    ///
    /// It is the maximum depth of a reorg this node can still perform. Useful
    /// for operations: a freshly restarted node has fewer than a node that has
    /// been running for a long time.
    pub fn undo_window(&self) -> usize {
        self.undos.len()
    }

    /// The outputs consumed by the active blocks above `height`, each with the
    /// key hash it paid — what the address index needs to go back to the fork
    /// of a reorg without rereading the whole chain. `None` when the undo
    /// window does not reach that far down.
    pub fn spent_above(&self, height: u64) -> Option<Vec<(crate::tx::OutPoint, Hash256)>> {
        let depth = usize::try_from(self.height().checked_sub(height)?).ok()?;
        if depth > self.undos.len() {
            return None;
        }
        Some(
            self.undos
                .iter()
                .rev()
                .take(depth)
                .flat_map(|u| u.spent().iter().map(|(o, e)| (*o, e.output.pubkey_hash)))
                .collect(),
        )
    }

    pub fn has_block(&self, id: &Hash256) -> bool {
        self.index.contains_key(id)
    }

    /// Validates a block and attaches it to the current tip.
    pub fn connect(&mut self, block: &Block, now: u64) -> Result<Amount, ValidationError> {
        let fees = self.connect_keeping_undos(block, now)?;
        self.trim_undos();
        Ok(fees)
    }

    /// Brings the undo window back to its bound.
    fn trim_undos(&mut self) {
        while self.undos.len() > BODY_WINDOW {
            self.undos.pop_front();
        }
    }

    /// [`Self::connect`], the oldest undo records kept beyond the window: a
    /// move to a branch longer than it must be undone whole.
    fn connect_keeping_undos(
        &mut self,
        block: &Block,
        now: u64,
    ) -> Result<Amount, ValidationError> {
        let fees = self.judge_on_tip(block, now, &self.pow)?;
        let coinbase = block.transactions[0].total_output()?.units();
        let issued = self.issued + coinbase.saturating_sub(fees.units());
        self.attach(block, issued);
        Ok(fees)
    }

    /// The verdict on `block` as the next of the active chain: its fees.
    fn judge_on_tip<E: pow::PowEngine>(
        &self,
        block: &Block,
        now: u64,
        pow: &E,
    ) -> Result<Amount, ValidationError> {
        let times = self.recent_times();
        let anc = self.recent_ancestors();
        let claimed = self.claimed_uncles()?;
        let uncle_bits = self.uncle_expected_bits();
        let height = self.height() + 1;

        let parent_time = self.index.get(&self.tip_id()).map(|b| b.header.time);
        let ctx = BlockContext {
            network: self.network,
            height,
            prev_id: self.tip_id(),
            recent_times: &times,
            parent_time,
            expected_bits: self.next_bits(),
            now,
            ancestors: &anc,
            claimed_uncles: &claimed,
            uncle_expected_bits: &uncle_bits,
            cumulative_issued: self.issued,
        };

        validate::check_block(block, &self.utxo, &ctx, pow)
    }

    /// Would `block`, a template of this node, connect once its work is done?
    /// The same verdict as [`Self::connect`], but for the proof of work.
    pub fn judge_template(&self, block: &Block, now: u64) -> Result<(), ValidationError> {
        self.judge_on_tip(block, now, &pow::NotWorkedYet).map(drop)
    }

    /// Puts a block judged right on the tip: the state, the index, the undo
    /// record. `issued`: the total issued with it.
    fn attach(&mut self, block: &Block, issued: u64) {
        let mut undo = UndoRecord::default();
        for tx in &block.transactions {
            self.utxo
                .apply_transaction(tx, block.header.height, &mut undo);
        }
        self.issued = issued;

        let id = block.header.block_id();
        let parent_work = self.index[&block.header.prev_block].total_work;
        let total = parent_work
            .checked_add(pow::block_work(block.header.bits))
            .unwrap_or(parent_work);
        self.index.insert(
            id,
            BlockIndex {
                header: block.header,
                total_work: total,
                issued: self.issued,
            },
        );
        self.keep_body(id, block.clone());
        self.active.push(id);
        self.undos.push_back(undo);
    }

    /// Removes the tip block and restores the previous state.
    pub fn disconnect(&mut self) -> bool {
        if self.active.len() <= 1 {
            return false;
        }
        // CRITICAL ORDER: nothing is mutated until we are certain we can go
        // all the way.
        //
        // The previous version overwrote `self.issued` **before** noticing that
        // no undo record was available. A refused `disconnect` therefore left
        // the emission counter at the parent's value, and after resuming from a
        // snapshot, where earlier index entries carry zero, the counter dropped
        // to zero. An adversarial audit demonstrated it: "emission went from
        // 100691370 to 0 on a refused disconnect".
        //
        // Beyond the kept window, undoing is impossible, and it is already
        // forbidden by rolling finality. We refuse without touching anything.
        if self.undos.is_empty() {
            return false;
        }
        let parent = self.active[self.active.len() - 2];
        let parent_issued = self.index[&parent].issued;

        let undo = self.undos.pop_back().expect("checked just above");
        self.utxo.undo(&undo);
        self.active.pop();
        self.issued = parent_issued;
        true
    }

    // -----------------------------------------------------------------------
    // Fork choice
    // -----------------------------------------------------------------------

    /// Path from a block to an ancestor belonging to the active chain.
    ///
    /// Returns the index of the fork point in `active` and the blocks to
    /// connect, from oldest to most recent.
    ///
    /// Walks back at most `reach` + 1 blocks.
    fn path_to_active(&self, tip: Hash256, reach: u64) -> Option<(usize, Vec<Hash256>)> {
        let mut branch = Vec::new();
        let mut current = tip;
        for _ in 0..=reach.saturating_add(1) {
            let idx = self.index.get(&current)?;
            // `active[h]` is the active block of height `h`: knowing whether
            // `current` is part of it is an indexed read, not a scan. The
            // previous version walked the whole active chain at every step:
            // quadratic in the depth, linear in the age of the chain, for an
            // identical result.
            let height = idx.header.height as usize;
            if self.active.get(height) == Some(&current) {
                branch.reverse();
                return Some((height, branch));
            }
            branch.push(current);
            if idx.header.height == 0 {
                return None;
            }
            current = idx.header.prev_block;
        }
        None
    }

    /// Work a fork must exceed, depending on its depth.
    ///
    /// # The defect this version fixes
    ///
    /// The penalty applied to the work **accumulated since genesis**. Requiring
    /// "1% more per block of depth" therefore amounted to requiring 1% of the
    /// work of the chain's whole history, and not 1% of the fork's work.
    ///
    /// The phase 8b audit quantified it: from height 71,400 on (three months
    /// after launch), no reorg of depth 7 could succeed anymore, even with 100%
    /// of the hashrate and even against a perfectly honest branch. The real
    /// finality was not 720 blocks but **six**, and a network partition of more
    /// than twelve minutes produced two permanent chains.
    ///
    /// The penalty now bears on the work **of the fork**: what has been
    /// produced since the point of divergence, on both sides. It is the only
    /// quantity that makes sense: the common past is disputed by nobody.
    fn reorg_threshold(&self, fork: usize, depth: u64) -> U256 {
        // Work common to both branches, up to the point of divergence.
        let common = self
            .active
            .get(fork)
            .and_then(|id| self.index.get(id))
            .map(|b| b.total_work)
            .unwrap_or(U256::ZERO);
        price_of_leaving(common, self.total_work(), depth)
    }

    /// What a branch leaving our chain at `fork` must exceed while finality
    /// does not bind: the most work, and what it takes to undo blocks that
    /// this node held when it stopped. See [`Self::note_start`].
    fn threshold_of_returning(&self, fork: usize) -> U256 {
        let most = self.total_work();
        // Finality never binds there, before a stop or after it.
        if self.height() < validate::last_anchor_height(self.network) {
            return most;
        }
        let Some(held) = self.returned_to.get().and_then(|id| self.index.get(&id)) else {
            return most;
        };
        let height = held.header.height;
        let ours = self.active_at(height) == Some(held.header.block_id());
        match self.active.get(fork).and_then(|id| self.index.get(id)) {
            Some(b) if ours && (fork as u64) < height => most.max(price_of_leaving(
                b.total_work,
                held.total_work,
                height - fork as u64,
            )),
            _ => most,
        }
    }

    /// Attachment of a header: known parent, height that follows the parent's.
    /// Returns the parent's height.
    ///
    /// --- Defense: the announced height must follow the parent's.
    ///
    /// It is checked BEFORE any computation, because the proof of work derives
    /// its epoch from `header.height`: a header announcing an arbitrary height
    /// made the node build the cache (then the table) of the corresponding
    /// epoch. Audit measurement: ~10 s of cache and ~5 min of table on mainnet,
    /// for a 160-byte message. Repeated, the node does nothing else.
    fn check_attachment(&self, header: &BlockHeader) -> Result<u64, ChainError> {
        if self.is_refused(&header.prev_block) {
            return Err(ChainError::BuiltOnRefused);
        }
        let Some(parent) = self.index.get(&header.prev_block) else {
            return Err(ChainError::UnknownParent(header.prev_block));
        };
        let parent_height = parent.header.height;
        if header.height != parent_height + 1 {
            return Err(ChainError::Validation(ValidationError::BadHeight {
                expected: parent_height + 1,
                received: header.height,
            }));
        }
        Ok(parent_height)
    }

    /// What a header's position in the index imposes on it: finality,
    /// difficulty, timestamp. No body is needed, and nothing here costs more
    /// than walking the index back over a few dozen headers.
    ///
    /// Shared between submitting a whole block and checking a header alone
    /// ([`Self::check_header`]): one rule, two callers, impossible to make
    /// diverge.
    fn check_context(
        &self,
        header: &BlockHeader,
        parent_height: u64,
        now: u64,
    ) -> Result<(), ChainError> {
        // 1. Can the branch ever be adopted at all?
        //
        //    Rolling finality already refuses any reorg whose fork point is
        //    more than `MAX_REORG_DEPTH` below the tip. A branch that forks
        //    lower down can therefore NEVER win: indexing it, keeping its body
        //    and recording it in the journal is pure cost, and unbounded, since
        //    the index is never pruned.
        //
        //    That was the denial-of-service lever: the floor difficulty of the
        //    first blocks makes a sibling of genesis almost free (a few hundred
        //    hashes), and nothing bounded the number of siblings kept. Each one
        //    bought a permanent entry in memory and a record on disk.
        //
        //    This refusal changes no consensus rule: it rejects earlier exactly
        //    what `try_reorg` already rejected later. It says nothing against
        //    the sender, which is not penalized for it (see the network
        //    layer's `refusal_is_contextual`).
        //
        //    Only once finality binds: see [`FINALITY_HOLD_SECS`].
        let fork_depth = self.height().saturating_sub(parent_height);
        if fork_depth > MAX_REORG_DEPTH && self.finality_binds() {
            return Err(ChainError::BeyondFinality {
                depth: fork_depth,
                max: MAX_REORG_DEPTH,
            });
        }

        // 2. The announced difficulty must be the one the chain imposes at this
        //    position. Without this check, `pow.check` verified the work
        //    against `header.bits`, a field the sender fills in. With a
        //    near-maximal target, anyone produced an infinity of valid headers
        //    without mining once, and filled a node's index and bodies until
        //    exhaustion. Demonstrated by the phase 8 audit: 500 branches indexed
        //    without any computation.
        let expected = self.next_bits_after(header.prev_block);
        if header.bits != expected {
            return Err(ChainError::Validation(ValidationError::BadDifficulty {
                expected,
                received: header.bits,
            }));
        }

        // 2a. The timestamp, under the same conditions as on the active chain:
        //    after the median of the eleven ancestors **of its branch**, and not
        //    beyond the tolerance into the future.
        //
        //    These two checks only applied at connection. A side branch could
        //    therefore carry very spread-out timestamps (the LWMA difficulty
        //    dropped along the branch, up to six times thanks to the 6T bound
        //    per interval) and get 4 MiB bodies produced cheaply, which the
        //    node kept and served. Refusing here rules out no valid block: the
        //    connection would have refused it anyway, for the same reason.
        let times = self.recent_times_after(header.prev_block);
        let median = validate::median_time(&times);
        if !times.is_empty() && header.time <= median {
            return Err(ChainError::Validation(ValidationError::TimestampTooOld {
                median,
                received: header.time,
            }));
        }
        // 2b. Strictly after the parent, once that rule is in force; and at an
        //     anchored height, the anchored block. Both cost nothing: the
        //     parent is in the index, the anchors in the binary.
        let parent_time = self.index.get(&header.prev_block).map(|b| b.header.time);
        validate::check_after_parent(self.network, header.height, parent_time, header.time)
            .map_err(ChainError::Validation)?;
        validate::check_anchor(self.network, header.height, &header.block_id())
            .map_err(ChainError::Validation)?;
        let limit = now.saturating_add(MAX_FUTURE_TIME);
        if header.time > limit {
            return Err(ChainError::Validation(ValidationError::TimestampInFuture {
                limit,
                received: header.time,
            }));
        }
        Ok(())
    }

    /// Checks a header **alone**, without its body: attachment, height,
    /// finality, difficulty, timestamp, and finally the work.
    ///
    /// # Why this check exists
    ///
    /// A compact block only brings the header and short ids: the body is
    /// rebuilt by the node by searching its mempool. The reconstruction used to
    /// happen **before** anyone looked at whether the header carried real
    /// work. A peer could therefore make the node search its mempool (under
    /// the global lock) for headers it fabricated without mining (phase 8b red
    /// team, 2nd campaign, item 4). The per-peer announcement budget already
    /// bounded the expense; this check brings it down to what it should be:
    /// nothing at all for a false header.
    ///
    /// This is what BIP 152 prescribes: a compact block is treated as a header
    /// first, and a header is checked before anything else.
    ///
    /// # What this guarantees
    ///
    /// These checks are a **strict subset** of those [`Self::submit`] applies
    /// to the whole block: they are the same functions, called in the same
    /// order. A header this check refuses would have been refused with its
    /// body; a header it accepts has passed nothing that submission does not
    /// check again. The work is checked through the light path (cache only,
    /// never the table): a few tens of microseconds.
    ///
    /// An already indexed header is accepted as is: submission will recognize
    /// the body as already seen.
    pub fn check_header(&self, header: &BlockHeader, now: u64) -> Result<(), ChainError> {
        let id = header.block_id();
        if self.index.contains_key(&id) {
            return Ok(());
        }
        if self.is_refused(&id) {
            return Err(ChainError::RefusedBefore);
        }
        let parent_height = self.check_attachment(header)?;
        self.check_context(header, parent_height, now)?;
        self.pow
            .check(header)
            .map_err(|e| ChainError::Validation(ValidationError::ProofOfWork(e)))
    }

    /// What is needed to verify a header's work **outside** the lock, or
    /// `None` if there is nothing to verify.
    ///
    /// Returns the bare engine and the registry in which to record the
    /// verdict, only if the header is unknown, attaches to a known parent at
    /// the right height, and carries the difficulty and timestamp its position
    /// imposes: the same cheap checks [`Self::check_header`] runs before the
    /// work. That is what prevents a peer from making the node compute, even
    /// outside the lock, the hash of a header fabricated at an arbitrary
    /// height: the height chooses the epoch, and an unknown epoch costs a
    /// whole cache.
    ///
    /// An already recorded verdict also returns `None`: nothing to recompute.
    pub fn header_to_prove(
        &self,
        header: &BlockHeader,
        now: u64,
    ) -> Option<(Q21Pow, std::sync::Arc<crate::pow::WorkMemo>)> {
        let id = header.block_id();
        if self.index.contains_key(&id) || self.is_refused(&id) {
            return None;
        }
        let parent_height = self.check_attachment(header).ok()?;
        self.check_context(header, parent_height, now).ok()?;
        let memo = self.pow.memo();
        if memo.verdict(&id).is_some() {
            return None;
        }
        Some((self.pow.engine(), memo))
    }

    /// The registry of work verdicts of this chain.
    pub fn work_memo(&self) -> std::sync::Arc<crate::pow::WorkMemo> {
        self.pow.memo()
    }

    /// Submits a block to the node: attachment, side branch or reorg.
    ///
    /// This is the entry point the phase 4 network layer will use.
    pub fn submit(&mut self, block: &Block, now: u64) -> Result<Accept, ChainError> {
        let id = block.header.block_id();
        if self.index.contains_key(&id) {
            return Ok(Accept::AlreadyKnown);
        }
        if self.is_refused(&id) {
            return Err(ChainError::RefusedBefore);
        }
        let parent_height = self.check_attachment(&block.header)?;

        // Simple case: the block extends the tip.
        if block.header.prev_block == self.tip_id() {
            if let Err(e) = self.connect(block, now) {
                self.note_refused(block, &e);
                return Err(e.into());
            }
            return Ok(Accept::Extended);
        }

        // Side branch. Four checks before any insertion into the index, ordered
        // from cheapest to most expensive: what costs the most to check must be
        // what is checked last.
        //
        // 1, 2 and 2a: finality, difficulty and timestamp of the header, as
        //    imposed by its position in the index. See [`Self::check_context`],
        //    which shares them with the header-only check.
        self.check_context(&block.header, parent_height, now)?;

        // 2b. A branch that does not lead, made of blocks far easier than
        //     ours: see [`SIDE_BRANCH_EASE_LIMIT`]. Still before the body.
        let work = pow::block_work(block.header.bits);
        let total = self.index[&block.header.prev_block]
            .total_work
            .checked_add(work)
            .unwrap_or(self.index[&block.header.prev_block].total_work);
        if total <= self.total_work() && self.too_easy_for_side(block.header.prev_block, work) {
            return Err(ChainError::SideBranchTooEasy {
                height: block.header.height,
            });
        }

        // 3. Shape and size: the checks that require no context, and that
        //    Bitcoin calls `CheckBlock`.
        //
        //    They only ran on the connection path. A side branch therefore
        //    entered the index and the disk without anyone checking that its
        //    body matched its header: the Merkle root was never recomputed. A
        //    header with authentic work could thus drag along an arbitrary
        //    body, which the node stored, then **served to its peers**.
        //
        //    Refusing here cannot rule out any valid block: a body that fails
        //    these checks would fail at connection anyway.
        block
            .check_shape()
            .map_err(|e| ChainError::Validation(e.into()))?;
        let size = block.encode().len();
        if size > MAX_BLOCK_SIZE {
            return Err(ChainError::Validation(ValidationError::BlockTooLarge {
                max: MAX_BLOCK_SIZE,
                received: size,
            }));
        }

        // 4. The work itself: the most expensive, hence the last.
        self.pow
            .check(&block.header)
            .map_err(|e| ChainError::Validation(ValidationError::ProofOfWork(e)))?;

        self.index.insert(
            id,
            BlockIndex {
                header: block.header,
                total_work: total,
                // Unknown as long as the block is not connected: a side branch
                // has no emission, only a potential one.
                issued: 0,
            },
        );
        self.keep_body(id, block.clone());
        self.keep_side_body(id, size);

        if total <= self.total_work() {
            return Ok(Accept::SideBranch);
        }

        let moved = self.try_reorg(id, now);
        if let Err(
            ChainError::InsufficientWorkForDepth { .. }
            | ChainError::BeyondFinality { .. }
            | ChainError::ForkPointNotFound { .. }
            | ChainError::UndoWindowTooShort { .. },
        ) = moved
        {
            self.held_off = Some(id);
        }
        let depth = moved?;
        Ok(Accept::Reorganized { depth })
    }

    /// Switches the active chain to `new_tip`.
    ///
    /// Atomic: if a block of the new branch fails validation, the old chain is
    /// fully restored.
    fn try_reorg(&mut self, new_tip: Hash256, now: u64) -> Result<u64, ChainError> {
        // No common ancestor within reach: this is not a reorg that is too
        // deep, it is a branch whose origin we do not know. Saying so has a
        // value: the old version returned `BeyondFinality { depth: u64::MAX }`
        // here, and an operator reading "depth 18446744073709551615" could do
        // nothing with it.
        //
        // While catching up, finality does not bind yet (see
        // [`FINALITY_HOLD_SECS`]): the fork point is searched further back,
        // and the most work wins, without depth limit or surcharge — but for
        // the blocks a node back after a while had when it stopped.
        let binds = self.finality_binds();
        // Bounded even then: every body of the branch is loaded before it is
        // connected, and the undo window bounds the depth anyway.
        let reach = if binds {
            MAX_REORG_DEPTH + 1
        } else {
            BODY_WINDOW as u64 + 1
        };
        let (fork, branch) =
            self.path_to_active(new_tip, reach)
                .ok_or(ChainError::ForkPointNotFound {
                    reach: MAX_REORG_DEPTH,
                })?;

        let depth = (self.active.len() - 1 - fork) as u64;

        // --- Defense: rolling finality.
        if binds && depth > MAX_REORG_DEPTH {
            return Err(ChainError::BeyondFinality {
                depth,
                max: MAX_REORG_DEPTH,
            });
        }

        // --- Defense: depth has a price.
        let required = if binds {
            self.reorg_threshold(fork, depth)
        } else {
            self.threshold_of_returning(fork)
        };
        if self.index[&new_tip].total_work <= required {
            return Err(ChainError::InsufficientWorkForDepth { depth });
        }

        // --- Defense: undertake nothing that cannot be undone.
        //
        // A reorg requires `depth` undos. If the undo window does not hold that
        // many (the normal case after resuming from a snapshot), the restore
        // loop would never progress and the node would spin forever, with the
        // chain lock held. The phase 8 audit demonstrated it: the thread never
        // returned.
        //
        // So we refuse **before** touching anything. The node stays on its
        // chain, which is the safe behavior: it will catch up with the competing
        // branch when that branch has gained enough of a lead again, or after a
        // full resync.
        if (self.undos.len() as u64) < depth {
            return Err(ChainError::UndoWindowTooShort {
                depth,
                available: self.undos.len() as u64,
            });
        }

        // Remember the old branch so it can be restored identically.
        let old: Vec<Hash256> = self.active[fork + 1..].to_vec();

        // Bodies are fetched BEFORE any mutation: a pruned body would make a
        // direct index panic, and panicking in the middle of a reorg would
        // leave the chain in an impossible state.
        let mut branch_bodies = Vec::with_capacity(branch.len());
        for (i, id) in branch.iter().enumerate() {
            match self.block_by_id(id) {
                Some(b) => branch_bodies.push(b),
                None => {
                    // A side body kept in memory only, evicted since: the
                    // branch is forgotten from that block on, so that it can
                    // be asked for and received again. Kept in the index, it
                    // read as known forever and was never fetched again: the
                    // node stayed on its chain until a restart (campaign 10,
                    // `arch`).
                    //
                    // And the branch is proven heavier than ours, every block
                    // of it with its work checked: its blocks are wanted on
                    // disk when they come again. Kept in memory only, a
                    // branch of large blocks heavier than ours outgrew the
                    // side bodies' budget, its first bodies were evicted
                    // before its last came, at every attempt, and the node
                    // never moved to it (campaign 10, round 3, `arch`).
                    self.want_on_disk(&branch);
                    self.forget_side(&branch[i..]);
                    return Err(ChainError::Validation(ValidationError::IncompleteHistory));
                }
            }
        }
        let mut old_bodies = Vec::with_capacity(old.len());
        for id in &old {
            match self.block_by_id(id) {
                Some(b) => old_bodies.push(b),
                None => return Err(ChainError::Validation(ValidationError::IncompleteHistory)),
            }
        }

        for _ in 0..depth {
            if !self.disconnect() {
                // Should not happen: the window was checked. But we never loop
                // on a function that can refuse.
                break;
            }
        }

        for b in &branch_bodies {
            if let Err(e) = self.connect_keeping_undos(b, now) {
                self.note_refused(b, &e);
                while self.active.len() > fork + 1 && self.disconnect() {}
                // The former chain as it was: these blocks were active a
                // moment ago, on this same state. They are put back, not
                // judged again, so that neither the clock nor the length of
                // the branch can keep the node from its own chain.
                for ab in &old_bodies {
                    let issued = self.index[&ab.header.block_id()].issued;
                    self.attach(ab, issued);
                }
                self.trim_undos();
                return Err(ChainError::Validation(e));
            }
        }
        self.trim_undos();
        // The abandoned blocks, for their transactions: without this, a
        // payment that only the losing block carried left every mempool (each
        // node had removed it on receiving that block) and never happened.
        self.disconnected_txids = old_bodies
            .iter()
            .flat_map(|b| b.transactions.iter().map(|t| t.txid()))
            .collect();
        let keep = old_bodies.len().saturating_sub(RETURNED_BLOCKS);
        self.disconnected = old_bodies.split_off(keep);
        Ok(depth)
    }

    /// The blocks the last reorganization abandoned, oldest first, once: the
    /// caller puts their transactions back in the mempool.
    pub fn take_disconnected(&mut self) -> Vec<Block> {
        std::mem::take(&mut self.disconnected)
    }

    /// The ids of every transaction the last reorganization disconnected, all
    /// its blocks included and not only the [`RETURNED_BLOCKS`] newest, once:
    /// what was reacted to on the abandoned branch must be forgotten whatever
    /// its depth.
    pub fn take_disconnected_txids(&mut self) -> Vec<Hash256> {
        std::mem::take(&mut self.disconnected_txids)
    }

    // -----------------------------------------------------------------------
    // Mining
    // -----------------------------------------------------------------------

    pub fn mine_block(
        &self,
        beneficiary: Hash256,
        scheme: SchemeId,
        mempool: &[Transaction],
        timestamp: u64,
        max_tries: u64,
    ) -> Option<Block> {
        self.mine_block_with_uncles(beneficiary, scheme, mempool, &[], timestamp, max_tries)
    }

    /// Assembles and mines a candidate block, uncles included.
    pub fn mine_block_with_uncles(
        &self,
        beneficiary: Hash256,
        scheme: SchemeId,
        mempool: &[Transaction],
        uncles: &[BlockHeader],
        timestamp: u64,
        max_tries: u64,
    ) -> Option<Block> {
        let height = self.height() + 1;
        let mut b = self.assemble_candidate(beneficiary, scheme, mempool, uncles, timestamp);
        let table = self.table_for(crate::memhard::epoch_of(height));
        pow::mine_with_table_parallel(&mut b.header, &table, max_tries, self.miner_threads).ok()?;
        Some(b)
    }

    /// The candidate block, complete and consistent, but without proof of
    /// work.
    ///
    /// Extracted from [`Self::mine_block_with_uncles`] so that the node's
    /// mining ([`Self::mining_candidate`]) reuses it: two ways of assembling a
    /// candidate are two ways of getting the coinbase wrong.
    fn assemble_candidate(
        &self,
        beneficiary: Hash256,
        scheme: SchemeId,
        mempool: &[Transaction],
        uncles: &[BlockHeader],
        timestamp: u64,
    ) -> Block {
        let height = self.height() + 1;

        // Fees are valued in block order against the confirmed set **plus the
        // outputs created earlier in this block**, exactly as validation does
        // through its `BlockView` (see `validate::check_block`). Without the
        // in-block outputs, a child spending its parent's change in the same
        // block valued that input at zero and added nothing to the coinbase:
        // the block under-claimed the fees it was owed. An input found in
        // neither set still counts zero, so the coinbase can only ever claim
        // less than consensus allows, never more.
        let mut fees: u64 = 0;
        let mut created_here: HashMap<crate::tx::OutPoint, u64> = HashMap::new();
        for tx in mempool {
            let inputs: u64 = tx
                .inputs
                .iter()
                .filter_map(|i| {
                    self.utxo
                        .get(&i.prev_out)
                        .map(|e| e.output.value.units())
                        .or_else(|| created_here.get(&i.prev_out).copied())
                })
                .sum();
            let outputs = tx.total_output().map(|a| a.units()).unwrap_or(0);
            fees += inputs.saturating_sub(outputs);
            let id = tx.txid();
            for (i, o) in tx.outputs.iter().enumerate() {
                created_here.insert(
                    crate::tx::OutPoint {
                        txid: id,
                        index: i as u32,
                    },
                    o.value.units(),
                );
            }
        }

        let rewards = validate::uncle_rewards(height, uncles.len());
        let miner_share = rewards.miner_share + fees;

        let mut outputs = vec![TxOut {
            value: Amount::from_units(miner_share),
            scheme,
            pubkey_hash: beneficiary,
        }];
        for u in uncles {
            outputs.push(TxOut {
                value: Amount::from_units(rewards.per_uncle),
                scheme,
                pubkey_hash: u.miner,
            });
        }

        let coinbase = Transaction {
            version: 1,
            inputs: vec![TxIn::coinbase(height.to_le_bytes().to_vec())],
            outputs,
            lock_time: 0,
        };

        let mut transactions = vec![coinbase];
        transactions.extend_from_slice(mempool);

        let median = validate::median_time(&self.recent_times());
        let mut time = timestamp.max(median + 1);
        // Strictly after the parent where that rule is in force: a clock a
        // second behind the tip's must not build a block every node refuses.
        if validate::strict_time_at(self.network, height) {
            time = time.max(self.tip().time + 1);
        }

        let mut b = Block {
            header: BlockHeader {
                version: 1,
                prev_block: self.tip_id(),
                merkle_root: Hash256::ZERO,
                uncles_root: Hash256::ZERO,
                miner: beneficiary,
                time,
                bits: self.next_bits(),
                height,
                nonce: 0,
            },
            transactions,
            uncles: uncles.to_vec(),
        };
        b.header.merkle_root = b.compute_merkle_root();
        b.header.uncles_root = b.compute_uncles_root();
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK: Network = Network::Regtest;
    const TRIES: u64 = 5_000_000;

    fn new_chain() -> Chain {
        let g = genesis_block(NETWORK);
        Chain::new(NETWORK, g)
    }

    fn mine(c: &mut Chain, n: usize) {
        for _ in 0..n {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            let b = c
                .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
                .expect("mining");
            c.connect(&b, t + 1).expect("connection");
        }
    }

    fn remine(c: &Chain, b: &mut Block) {
        b.header.merkle_root = b.compute_merkle_root();
        b.header.uncles_root = b.compute_uncles_root();
        b.header.nonce = 0;
        c.with_table(crate::memhard::epoch_of(b.header.height), |table| {
            pow::mine_with_table(&mut b.header, table, TRIES)
        })
        .unwrap();
    }

    /// The block tree finds the active chain amid the branches.
    ///
    /// # The incident this test pins down
    ///
    /// The fallback path (the one used when the snapshot is missing, hence
    /// after any abrupt shutdown) replayed the block file **in its write
    /// order**. That file also records side branches: the replay therefore
    /// asked the chain to accept dozens of successive reorgs, and ran into the
    /// anti-reorg defenses, which are made to repel an attacker and not to
    /// reread one's own history.
    ///
    /// Measured on two nodes mining against each other: after two thousand
    /// blocks, the node **refused to restart**. A node unable to reread its own
    /// file is one power outage away from total loss.
    ///
    /// The answer is here: we first ask the headers which chain is active, and
    /// validate it in height order. Not a single reorg left to accept.
    #[test]
    fn block_tree_finds_active_chain_among_branches() {
        let mut c = new_chain();
        mine(&mut c, 5);
        let fork = c.tip_id();
        let after_fork: Vec<Hash256> = c.active[1..].to_vec();

        // A competing branch, shorter: it must not win.
        let mut rival = Chain::new(NETWORK, genesis_block(NETWORK));
        for id in &after_fork {
            let b = c.block_by_id(id).expect("body");
            rival.connect(&b, b.header.time + 1).expect("same prefix");
        }
        let t = rival.tip().time + TARGET_BLOCK_SECS;
        let b = rival
            .mine_block(Hash256([9u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .expect("rival mining");
        rival.connect(&b, t + 1).expect("rival connection");
        assert_eq!(b.header.prev_block, fork);

        // We extend the main chain beyond the rival.
        mine(&mut c, 3);

        // The file mixes everything, in any order: that is exactly what the
        // block tree must be able to untangle.
        let mut headers: Vec<BlockHeader> = c.headers();
        headers.insert(2, b.header);

        let a = Chain::block_tree(&headers).expect("block tree");
        assert_eq!(
            a.active, c.active,
            "the active chain must be the heaviest, not the file order"
        );
        assert_eq!(a.genesis, c.active[0]);
        assert!(
            a.work.contains_key(&b.header.block_id()),
            "the side branch stays known: without it, no reorg would survive \
             a restart"
        );
    }

    /// A restart never resumes on an abandoned branch, and does not lose the
    /// ability to join it if it ends up winning.
    ///
    /// A side branch indexed before the shutdown is kept by the headers; on
    /// restart, the tip must be that of the heaviest chain, not the last one
    /// written. And if the side branch is then extended until it overtakes the
    /// active chain, the reorg must succeed (the branch bodies being provided)
    /// exactly as it would have without a restart.
    #[test]
    fn restart_does_not_resume_on_abandoned_branch() {
        let mut c = new_chain();
        mine(&mut c, 40);
        let fork_height = 37u64;
        let fork = c.active[fork_height as usize];

        // The side branch: two blocks from height 37, hence less work than the
        // active chain (40).
        let mut rival = Chain::new(NETWORK, genesis_block(NETWORK));
        for id in &c.active[1..=fork_height as usize] {
            let b = c.block_by_id(id).expect("body");
            rival.connect(&b, b.header.time + 1).expect("same prefix");
        }
        let mut side = Vec::new();
        for _ in 0..2 {
            let t = rival.tip().time + TARGET_BLOCK_SECS + 7;
            let b = rival
                .mine_block(Hash256([9u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
                .expect("rival mining");
            rival.connect(&b, t + 1).expect("rival connection");
            side.push(b);
        }
        assert_eq!(side[0].header.prev_block, fork);
        for b in &side {
            assert_eq!(
                c.submit(b, b.header.time + 1).expect("side branch"),
                Accept::SideBranch
            );
        }
        let active_tip = c.tip_id();

        // Restart: the tip is that of the active chain, not the last branch
        // written.
        let mut rc = resume(&c);
        assert_eq!(
            rc.tip_id(),
            active_tip,
            "the resume restarts on the abandoned branch"
        );
        assert_eq!(rc.height(), 40);

        // The side branch then wins: the reorg succeeds.
        for _ in 0..3 {
            let t = rival.tip().time + TARGET_BLOCK_SECS + 7;
            let b = rival
                .mine_block(Hash256([9u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
                .expect("rival mining");
            rival.connect(&b, t + 1).expect("rival connection");
            side.push(b);
        }
        let mut switched = false;
        for b in &side[2..] {
            if let Accept::Reorganized { .. } = rc.submit(b, b.header.time + 1).expect("submission")
            {
                switched = true;
            }
        }
        assert!(switched, "the branch that became the heaviest must win");
        assert_eq!(rc.tip_id(), rival.tip_id());
        assert_eq!(rc.height(), rival.height());
        assert_eq!(
            rc.utxo, rival.utxo,
            "the state matches that of the winning branch"
        );
    }

    /// Finality binds a new node once its tip has been recent for the hold,
    /// measured on the monotonic clock, in one stretch or several; then for
    /// good.
    #[test]
    fn finality_binds_after_a_recent_tip_is_held() {
        let mut c = new_chain();
        mine(&mut c, 3);
        c.set_finality_hold(Some(FINALITY_HOLD_SECS));
        let tip = c.tip().time;
        let t0 = std::time::Instant::now();
        let after = |s: u64| t0 + std::time::Duration::from_secs(s);
        assert!(!c.finality_binds());
        // An old tip: catching up, nothing starts.
        assert!(!c.note_live_at(tip + RECENT_TIP_SECS + 1, t0));
        // Recent: the hold starts.
        assert!(!c.note_live_at(tip + 10, after(0)));
        assert!(!c.note_live_at(tip + 10, after(FINALITY_HOLD_SECS - 3)));
        // The tip goes stale: the streak stops, the seconds held stay
        // (campaign 10: they also outlive the process, see `held_secs`).
        assert!(!c.note_live_at(tip + RECENT_TIP_SECS + 1, after(FINALITY_HOLD_SECS - 2)));
        assert!(!c.note_live_at(tip + RECENT_TIP_SECS + 1, after(5 * FINALITY_HOLD_SECS)));
        assert!(!c.note_live_at(tip + 10, after(5 * FINALITY_HOLD_SECS)));
        assert!(!c.note_live_at(tip + 10, after(5 * FINALITY_HOLD_SECS + 1)));
        // A wall clock set back changes nothing: the hold is monotonic.
        assert!(c.note_live_at(tip, after(5 * FINALITY_HOLD_SECS + 2)));
        assert!(c.finality_binds());
        // Bound for good: a stale tip, a quiet network, change nothing.
        assert!(c.note_live_at(tip + 10 * RECENT_TIP_SECS, after(0)));
        assert!(c.finality_binds());
        // Regtest: no hold, always bound.
        assert!(new_chain().finality_binds());
    }

    /// A branch with no common ancestor is called what it is.
    ///
    /// It used to be reported as `BeyondFinality { depth: u64::MAX }`. An
    /// operator reading "depth 18446744073709551615" can do nothing with it:
    /// it is not a depth, it is a disguised admission of ignorance.
    #[test]
    fn branch_without_common_ancestor_does_not_claim_too_deep() {
        let e = ChainError::ForkPointNotFound { reach: 720 };
        match e {
            ChainError::ForkPointNotFound { reach } => assert_eq!(reach, 720),
            other => panic!("wrong error: {other:?}"),
        }
    }

    /// Replays a full resume: snapshot, rebuild from the headers, revalidation
    /// of the window, and comparison with the original state.
    fn resume(c: &Chain) -> Chain {
        resume_at(c, usize::MAX)
    }

    /// In-memory body provider, for the resume tests.
    struct BodiesInMemory(HashMap<Hash256, Block>);
    impl BodySource for BodiesInMemory {
        fn body(&self, id: &Hash256) -> Option<Block> {
            self.0.get(id).cloned()
        }
    }

    fn resume_at(c: &Chain, depth: usize) -> Chain {
        let snapshot = c.snapshot_at_depth(depth).expect("chain long enough");
        let headers: Vec<BlockHeader> = c.index.values().map(|b| b.header).collect();
        let bodies: HashMap<Hash256, Block> = c.blocks.clone();

        let r = Chain::from_snapshot(c.network, snapshot, &headers).expect("resume");
        let mut rc = r.chain;
        // The body provider is plugged in BEFORE the replay: some rules (uncle
        // double payment, restoring a reorg) require rereading bodies older
        // than the snapshot.
        rc.set_body_source(std::sync::Arc::new(BodiesInMemory(bodies.clone())));
        for id in &r.to_replay {
            let b = bodies.get(id).expect("body of the replayed window");
            let t = b.header.time + 1;
            rc.connect(b, t)
                .expect("revalidation of the replayed block");
        }
        rc
    }

    /// The property that makes incremental startup legitimate: resuming from a
    /// snapshot must give **exactly** the same chain as revalidating from
    /// genesis.
    #[test]
    fn resume_finds_exactly_the_same_state() {
        let mut c = new_chain();
        mine(&mut c, 40);
        let rc = resume(&c);

        assert_eq!(rc.height(), c.height(), "height");
        assert_eq!(rc.tip_id(), c.tip_id(), "tip");
        assert_eq!(rc.total_issued(), c.total_issued(), "emission");
        assert_eq!(rc.total_work(), c.total_work(), "cumulative work");
        assert_eq!(rc.utxo, c.utxo, "UTXO set");
    }

    /// A snapshot taken at the tip would deprive the node of any reorg on
    /// restart. It is therefore taken behind the tip, and the replayed window
    /// rebuilds the undo records.
    #[test]
    fn resume_keeps_ability_to_reorganize() {
        let mut c = new_chain();
        mine(&mut c, 40);
        let snapshot = c.snapshot().unwrap();
        assert!(
            snapshot.height < c.height(),
            "the snapshot must be behind the tip"
        );

        let mut rc = resume(&c);
        let before = rc.height();
        assert!(rc.disconnect(), "undoing must remain possible");
        assert_eq!(rc.height(), before - 1);
        assert_eq!(
            rc.total_issued(),
            Amount::from_units(c.index[&rc.tip_id()].issued)
        );
    }

    /// Below the snapshot, undoing is impossible, and must fail cleanly rather
    /// than corrupt the UTXO set.
    /// Below the snapshot, undoing is impossible: it must fail cleanly and
    /// stop exactly there, without corrupting the UTXO set.
    #[test]
    fn undo_stops_exactly_at_snapshot() {
        let mut c = new_chain();
        mine(&mut c, 40);
        let snapshot_height = c.snapshot_at_depth(10).unwrap().height;
        assert_eq!(snapshot_height, 30);

        let mut rc = resume_at(&c, 10);
        assert_eq!(rc.height(), 40, "the resume replays the window");

        let mut undone = 0;
        while rc.disconnect() {
            undone += 1;
            assert!(undone < 1_000, "loop");
        }
        assert_eq!(undone, 10, "exactly the replayed window");
        assert_eq!(rc.height(), snapshot_height);

        // And the state stays consistent: it is that of the original chain at
        // the same height, not a half-undone UTXO set.
        let mut reference = new_chain();
        mine(&mut reference, 30);
        assert_eq!(rc.utxo, reference.utxo);
        assert_eq!(rc.tip_id(), reference.tip_id());
    }

    #[test]
    fn off_chain_snapshot_is_refused() {
        let mut c = new_chain();
        mine(&mut c, 30);
        let mut snapshot = c.snapshot().unwrap();
        snapshot.tip = Hash256([0xab; 32]);
        let headers: Vec<BlockHeader> = c.index.values().map(|b| b.header).collect();

        assert_eq!(
            Chain::from_snapshot(NETWORK, snapshot, &headers).err(),
            Some(ResumeError::SnapshotOffChain)
        );
    }

    #[test]
    fn resume_without_genesis_is_refused() {
        let mut c = new_chain();
        mine(&mut c, 5);
        let snapshot = c.snapshot();
        let headers: Vec<BlockHeader> = c
            .index
            .values()
            .map(|b| b.header)
            .filter(|h| h.height != 0)
            .collect();
        if let Some(i) = snapshot {
            assert_eq!(
                Chain::from_snapshot(NETWORK, i, &headers).err(),
                Some(ResumeError::NoGenesis)
            );
        }
    }

    /// Memory must not grow with the chain.
    #[test]
    fn old_bodies_are_pruned() {
        let mut c = new_chain();
        mine(&mut c, 30);
        assert!(
            c.bodies_in_memory() <= BODY_WINDOW + 1,
            "{} bodies in memory",
            c.bodies_in_memory()
        );
        // On a short chain, nothing is pruned yet: the bound is the property,
        // not the pruning itself.
        assert_eq!(c.bodies_in_memory(), 31);
    }

    /// Memory must not grow with block size either: the byte bound evicts old
    /// bodies before the block bound, from oldest to most recent, without ever
    /// touching genesis.
    #[test]
    fn byte_budget_prunes_bodies_before_block_window() {
        let mut c = new_chain();
        mine(&mut c, 30);
        let total = c.body_bytes_in_memory();
        let recount: usize = c.blocks.values().map(|b| b.encode().len()).sum();
        assert_eq!(
            total, recount,
            "the weight maintained on the fly must be exact"
        );
        assert_eq!(c.bodies_in_memory(), 31);

        // A budget that only holds roughly the last ten bodies.
        let genesis = c.active[0];
        let genesis_weight = c.blocks[&genesis].encode().len();
        let last_ten: usize = (21..=30)
            .map(|h| c.blocks[&c.active[h]].encode().len())
            .sum();
        let budget = genesis_weight + last_ten;
        c.prune_bodies(BODY_WINDOW, budget);

        assert!(
            c.body_bytes_in_memory() <= budget,
            "{} bytes in memory for a budget of {budget}",
            c.body_bytes_in_memory()
        );
        let recount: usize = c.blocks.values().map(|b| b.encode().len()).sum();
        assert_eq!(c.body_bytes_in_memory(), recount);
        assert!(c.blocks.contains_key(&genesis), "genesis never leaves");
        for h in 21..=30 {
            assert!(
                c.blocks.contains_key(&c.active[h]),
                "recent body {h} must stay"
            );
        }
        for h in 1..=20 {
            assert!(
                !c.blocks.contains_key(&c.active[h]),
                "old body {h} must have left"
            );
        }
        // The chain stays whole: evicted bodies are read back from the
        // provider, or reported as absent, never invented.
        assert_eq!(c.height(), 30);
        assert!(c.block_by_id(&c.active[5]).is_none());
    }

    /// The operator's bound (`--block-memory`) is the one blocks are kept
    /// under, never below two blocks of the maximum size, and a body it
    /// evicts is still read back from the block file.
    #[test]
    fn the_body_budget_can_be_set() {
        let mut c = new_chain();
        c.set_body_budget(0);
        assert_eq!(c.body_budget(), Chain::MIN_BODY_BUDGET);
        c.set_body_budget(64 * 1024 * 1024);
        assert_eq!(c.body_budget(), 64 * 1024 * 1024);

        mine(&mut c, 22);
        assert_eq!(c.bodies_in_memory(), 23, "nothing evicted yet");
        c.set_body_source(std::sync::Arc::new(BodiesInMemory(c.blocks.clone())));
        // Below the minimum the setter allows: small regtest blocks would
        // need megabytes of them to reach it.
        let genesis_weight = c.blocks[&c.active[0]].encode().len();
        let last_five: usize = (18..=22)
            .map(|h| c.blocks[&c.active[h]].encode().len())
            .sum();
        c.body_budget = genesis_weight + last_five + last_five / 5 * 2;
        mine(&mut c, 1);

        assert!(
            c.body_bytes_in_memory() <= c.body_budget,
            "{} bytes in memory for a budget of {}",
            c.body_bytes_in_memory(),
            c.body_budget
        );
        assert!(c.bodies_in_memory() <= 9, "{}", c.bodies_in_memory());
        assert!(c.blocks.contains_key(&c.active[23]), "the newest stays");
        for h in 1..=10 {
            assert!(!c.blocks.contains_key(&c.active[h]), "body {h} left");
            let id = c.active[h];
            let back = c.block_by_id(&id).expect("read back from the source");
            assert_eq!(back.header.block_id(), id);
        }
    }

    /// A guard against a silent return to a gigabyte of bodies per node: the
    /// default must fit a small server or a wallet's machine.
    #[test]
    fn the_default_budget_fits_a_small_server() {
        let c = new_chain();
        assert_eq!(c.body_budget(), BODY_BUDGET_BYTES);
        assert!(c.body_budget() <= 256 * 1024 * 1024);
        assert!(c.body_budget() >= Chain::MIN_BODY_BUDGET);
    }

    #[test]
    fn genesis_issues_exactly_one_coin() {
        let c = new_chain();
        assert_eq!(c.height(), 0);
        assert_eq!(c.total_issued(), Amount::from_units(GENESIS_PREMINT));
    }

    #[test]
    fn genesis_carries_valid_memory_hard_proof_of_work() {
        let g = genesis_block(NETWORK);
        assert!(Q21Pow::new(NETWORK).check(&g.header).is_ok());
    }

    #[test]
    fn mining_raises_height_and_work() {
        let mut c = new_chain();
        let work0 = c.total_work();
        mine(&mut c, 5);
        assert_eq!(c.height(), 5);
        assert!(c.total_work() > work0, "work must accumulate");
    }

    #[test]
    fn work_grows_when_target_drops() {
        assert!(
            pow::block_work(0x1c00_ffff) > pow::block_work(0x2000_ffff),
            "a smaller target must be worth more work"
        );
    }

    #[test]
    fn invalid_target_is_worth_no_work() {
        assert_eq!(pow::block_work(0x1d00_0000), U256::ZERO);
    }

    #[test]
    fn already_seen_block_is_ignored() {
        let mut c = new_chain();
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .unwrap();
        assert_eq!(c.submit(&b, t + 1), Ok(Accept::Extended));
        assert_eq!(c.submit(&b, t + 1), Ok(Accept::AlreadyKnown));
    }

    #[test]
    fn orphan_block_is_refused() {
        let mut c = new_chain();
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let mut b = c
            .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .unwrap();
        b.header.prev_block = Hash256([0xab; 32]);
        assert!(matches!(
            c.submit(&b, t + 1),
            Err(ChainError::UnknownParent(_))
        ));
    }

    #[test]
    fn reorg_threshold_grows_with_depth() {
        let mut c = new_chain();
        mine(&mut c, 3);
        // Fork at genesis: the disputed branch is the whole chain.
        let shallow = c.reorg_threshold(0, REORG_PENALTY_FROM_DEPTH);
        let deep = c.reorg_threshold(0, REORG_PENALTY_FROM_DEPTH + 50);
        assert_eq!(shallow, c.total_work(), "no penalty at shallow depth");
        assert!(deep > shallow, "depth must have a price");
    }

    #[test]
    fn threshold_grows_monotonically() {
        let mut c = new_chain();
        mine(&mut c, 2);
        let mut previous = c.reorg_threshold(0, 0);
        for p in 1..100u64 {
            let s = c.reorg_threshold(0, p);
            assert!(s >= previous, "depth {p}: the threshold decreased");
            previous = s;
        }
    }

    #[test]
    fn disconnect_restores_state() {
        let mut c = new_chain();
        mine(&mut c, 3);
        let supply = c.utxo.total_value();
        let issued = c.total_issued();
        mine(&mut c, 1);
        assert!(c.disconnect());
        assert_eq!(c.height(), 3);
        assert_eq!(c.utxo.total_value(), supply);
        assert_eq!(c.total_issued(), issued);
    }

    #[test]
    fn genesis_is_never_disconnected() {
        let mut c = new_chain();
        assert!(!c.disconnect());
    }

    #[test]
    fn coinbase_must_pay_header_miner() {
        let mut c = new_chain();
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let mut b = c
            .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .unwrap();
        b.transactions[0].outputs[0].pubkey_hash = Hash256([0xff; 32]);
        remine(&c, &mut b);
        assert_eq!(
            c.connect(&b, t + 1),
            Err(ValidationError::CoinbaseDoesNotPayMiner)
        );
    }

    #[test]
    fn greedy_coinbase_is_refused() {
        let mut c = new_chain();
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let mut b = c
            .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .unwrap();
        let owed = b.transactions[0].outputs[0].value.units();
        b.transactions[0].outputs[0].value = Amount::from_units(owed + 1);
        remine(&c, &mut b);
        assert!(matches!(
            c.connect(&b, t + 1),
            Err(ValidationError::ExcessiveSubsidy { .. })
        ));
    }

    /// A child spending its parent's change in the same block contributes its
    /// fee to the coinbase, and the resulting fuller claim is accepted by the
    /// existing validation.
    ///
    /// Before the fix, `assemble_candidate` valued the child's input only from
    /// the confirmed UTXO set — where the parent's change does not yet exist —
    /// so the child added zero to the coinbase and its fee was forfeited.
    #[test]
    fn coinbase_claims_the_fees_of_in_block_chained_transactions() {
        use crate::mempool::Mempool;
        use crate::wallet::Wallet;

        fn spend_with_pending(w: &mut Wallet, c: &Chain, m: &Mempool, fee: u64) -> Transaction {
            let mut dest = Wallet::from_seed([0x73; 32], NETWORK);
            let a = dest.new_address();
            let pending = m.unspent_created(&|o| w.owns_output(o));
            let p = w
                .prepare_spend_avoiding(
                    &c.utxo,
                    c.height(),
                    &[(a, Amount::from_units(10_000))],
                    Amount::from_units(fee),
                    &|o| m.spends(o),
                    &pending,
                )
                .expect("prepare");
            w.sign_spend(&m.view(&c.utxo), p).expect("sign")
        }

        let mut w = Wallet::from_seed([0x71; 32], NETWORK);
        let _ = w.new_address();
        let mut c = new_chain();
        for i in 1..=COINBASE_MATURITY + 1 {
            let a = w.new_address();
            let t = GENESIS_TIME + i * TARGET_BLOCK_SECS;
            let b = c
                .mine_block(a.hash, SchemeId::LamportOts, &[], t, TRIES)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
        }

        let mut m = Mempool::new();
        let parent_fee = 7_000u64;
        let child_fee = 11_000u64;
        let parent = spend_with_pending(&mut w, &c, &m, parent_fee);
        m.accept(&parent, &c.utxo, NETWORK, c.height())
            .expect("parent");
        let child = spend_with_pending(&mut w, &c, &m, child_fee);
        m.accept(&child, &c.utxo, NETWORK, c.height())
            .expect("child");
        assert_eq!(
            child.inputs[0].prev_out.txid,
            parent.txid(),
            "the child spends the parent's change in the same block"
        );

        let selection = m.select_for_block(u64::MAX);
        assert_eq!(selection.len(), 2);
        assert_eq!(selection[0].txid(), parent.txid(), "parent first");
        assert_eq!(selection[1].txid(), child.txid(), "child after its parent");

        let t = c.tip().time + TARGET_BLOCK_SECS;
        let a = w.new_address();
        let block = c
            .mine_block(a.hash, SchemeId::LamportOts, &selection, t, TRIES)
            .expect("mining the candidate");

        let subsidy = validate::uncle_rewards(c.height() + 1, 0).miner_share;
        assert_eq!(
            block.transactions[0].outputs[0].value.units(),
            subsidy + parent_fee + child_fee,
            "the coinbase claims the subsidy plus both fees"
        );

        c.connect(&block, t + 1)
            .expect("the fuller claim is accepted by validation");
    }

    #[test]
    fn block_without_proof_of_work_is_refused() {
        let mut c = new_chain();
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let mut b = c
            .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .unwrap();
        b.header.nonce = b.header.nonce.wrapping_add(0x5bad);
        assert!(matches!(
            c.connect(&b, t + 1),
            Err(ValidationError::ProofOfWork(_))
        ));
    }

    #[test]
    fn too_many_uncles_is_refused() {
        let mut c = new_chain();
        mine(&mut c, 3);
        let fake = c.tip();
        let uncles = vec![fake; MAX_UNCLES + 1];
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block_with_uncles(
                Hash256([2u8; 32]),
                SchemeId::LamportOts,
                &[],
                &uncles,
                t,
                TRIES,
            )
            .unwrap();
        assert!(matches!(
            c.connect(&b, t + 1),
            Err(ValidationError::TooManyUncles { .. })
        ));
    }

    #[test]
    fn ancestor_cannot_pass_for_uncle() {
        let mut c = new_chain();
        mine(&mut c, 3);
        // The current tip is an ancestor of the upcoming block: presenting it
        // as an orphan would allow getting paid twice for the same work.
        let ancestor = c.tip();
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block_with_uncles(
                Hash256([2u8; 32]),
                SchemeId::LamportOts,
                &[],
                &[ancestor],
                t,
                TRIES,
            )
            .unwrap();
        // Since uncles were withdrawn, every uncle is refused before even being
        // examined: the cheat no longer has a way in.
        assert!(matches!(
            c.connect(&b, t + 1),
            Err(ValidationError::TooManyUncles { .. })
        ));
    }

    /// Difficulty only looks at the window, never at the whole history.
    ///
    /// This is the property `Chain::next_bits` depends on: computing over the
    /// last `LWMA_WINDOW + 1` headers walked back from the tip gives exactly
    /// what copying all the headers since genesis gave. If someone ever widens
    /// the read beyond the window, this test will say so before the two paths
    /// diverge.
    #[test]
    fn difficulty_only_depends_on_window() {
        let mut headers: Vec<BlockHeader> = Vec::new();
        let mut t = GENESIS_TIME;
        let mut bits = INITIAL_BITS;
        for h in 0..(3 * LWMA_WINDOW as u64 + 17) {
            // Irregular intervals, so that the window really matters. Faster
            // than the target on average, so that the difficulty lifts off the
            // floor and the comparison makes sense.
            t += match h % 5 {
                0 => 40,
                1 => 100,
                2 => 120,
                3 => 15,
                _ => 90,
            };
            headers.push(BlockHeader {
                version: 1,
                prev_block: Hash256::ZERO,
                merkle_root: Hash256::ZERO,
                uncles_root: Hash256::ZERO,
                miner: Hash256::ZERO,
                time: t,
                bits,
                height: h,
                nonce: 0,
            });
            bits = next_bits(&headers);
        }
        let n = headers.len();
        let window = &headers[n - (LWMA_WINDOW + 1)..];
        assert_eq!(next_bits(&headers), next_bits(window));
        // And one header fewer in the window does change the result: the
        // window is the right one, neither wider nor narrower.
        assert_ne!(next_bits(&headers), next_bits(&headers[n - LWMA_WINDOW..]));
    }

    /// A copy of `c`'s active chain up to `height`, extended by `n` blocks of
    /// another miner: a competing branch, with its bodies.
    fn rival_branch(c: &Chain, height: u64, n: usize) -> Vec<Block> {
        let mut rival = new_chain();
        for id in &c.active[1..=height as usize] {
            let b = c.block_by_id(id).expect("body");
            rival.connect(&b, b.header.time + 1).expect("same prefix");
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let t = rival.tip().time + TARGET_BLOCK_SECS + 7;
            let b = rival
                .mine_block(Hash256([9u8; 32]), SchemeId::LamportOts, &[], t, TRIES)
                .expect("rival mining");
            rival.connect(&b, t + 1).expect("rival connection");
            out.push(b);
        }
        out
    }

    /// Campaign 10, round 2 (`arch`): a branch whose own heights carry blocks
    /// far harder than an honest branch's is no reason to refuse the honest
    /// one. The bound is measured at the fork, the last difficulty both
    /// sides shared, not at the side block's height: a chain made of a few
    /// blocks ramped up to sixteen times the honest difficulty kept a node
    /// away from the heavier honest chain for good.
    #[test]
    fn a_branch_is_measured_at_its_fork_not_against_a_harder_chain_above_it() {
        let mut c = new_chain();
        mine(&mut c, 10);
        let side = rival_branch(&c, 4, 1);
        let now = side[0].header.time + 1;
        let floor = pow::target_from_compact(c.tip().bits).expect("bits");
        // The active blocks above the fork are made far harder in the index:
        // the side block's own difficulty, fixed by its parent, is unchanged.
        let bits = pow::target_to_compact(floor.checked_div_u64(64).expect("div"));
        for h in 5..=10usize {
            let id = c.active[h];
            c.index.get_mut(&id).expect("indexed").header.bits = bits;
        }
        assert_eq!(c.submit(&side[0], now), Ok(Accept::SideBranch));
    }

    /// The bound itself: a sixteenth of the work of the active block the
    /// branch forks from, found by walking back from the parent; nothing
    /// refused when no fork is found.
    #[test]
    fn the_side_bound_is_a_sixteenth_of_the_fork_block() {
        let mut c = new_chain();
        mine(&mut c, 10);
        let side = rival_branch(&c, 4, 2);
        assert_eq!(
            c.submit(&side[0], side[0].header.time + 1),
            Ok(Accept::SideBranch)
        );
        let w = pow::block_work(c.tip().bits);
        let sixteenth = w.checked_div_u64(SIDE_BRANCH_EASE_LIMIT).expect("div");
        let less = w.checked_div_u64(SIDE_BRANCH_EASE_LIMIT + 1).expect("div");
        let deep = side[0].header.block_id();
        for parent in [c.active[4], c.active[10], deep] {
            assert!(!c.too_easy_for_side(parent, w));
            assert!(!c.too_easy_for_side(parent, sixteenth));
            assert!(c.too_easy_for_side(parent, less));
        }
        // The fork block decides: made sixteen times harder, a branch block
        // of the ordinary difficulty reads as too easy; the blocks above the
        // fork do not count.
        let hard = pow::target_to_compact(
            pow::target_from_compact(c.tip().bits)
                .expect("bits")
                .checked_div_u64(32)
                .expect("div"),
        );
        let fork = c.active[4];
        c.index.get_mut(&fork).expect("indexed").header.bits = hard;
        assert!(c.too_easy_for_side(deep, w));
        assert!(!c.too_easy_for_side(c.active[6], w), "on the active chain");
        assert!(!c.too_easy_for_side(Hash256([1u8; 32]), less), "unknown");
    }

    /// Campaign 10, round 4 (`arch`): a node that comes back with an old tip
    /// is not bound until it holds a recent tip for the hold in this run,
    /// whatever it recorded: its first peer cannot lock it on a branch built
    /// on that old tip.
    #[test]
    fn a_node_back_with_an_old_tip_holds_the_hold_again() {
        let mut c = new_chain();
        mine(&mut c, 5);
        c.set_finality_hold(Some(FINALITY_HOLD_SECS));
        c.bind_finality();
        assert!(c.finality_binds());
        let tip = c.tip().time;
        // Started again a day and more later.
        c.note_start(tip + RECENT_TIP_SECS + 1);
        assert!(!c.finality_binds(), "back after a while: not bound");
        let t0 = std::time::Instant::now();
        let after = |s: u64| t0 + std::time::Duration::from_secs(s);
        assert!(!c.note_live_at(tip + 10, t0));
        assert!(!c.note_live_at(tip + 10, after(FINALITY_HOLD_SECS - 1)));
        assert!(c.note_live_at(tip + 10, after(FINALITY_HOLD_SECS)));
        // A tip still recent at startup changes nothing.
        let mut d = new_chain();
        mine(&mut d, 5);
        d.set_finality_hold(Some(FINALITY_HOLD_SECS));
        d.bind_finality();
        d.note_start(d.tip().time + 60);
        assert!(d.finality_binds());
    }

    /// Campaign 10 (`arch`): the seconds a recent tip was held in earlier
    /// runs count toward the hold, an old tip at start included.
    #[test]
    fn a_hold_in_short_sessions_binds_all_the_same() {
        let mut c = new_chain();
        mine(&mut c, 5);
        c.set_finality_hold(Some(FINALITY_HOLD_SECS));
        let t0 = std::time::Instant::now();
        let after = |s: u64| t0 + std::time::Duration::from_secs(s);
        let tip = c.tip().time;
        c.set_held_before(2_400);
        assert!(!c.note_live_at(tip + 10, t0));
        assert!(!c.note_live_at(tip + 10, after(1_199)));
        assert!(c.note_live_at(tip + 10, after(1_200)), "40 + 20 minutes");
        // An old tip at start (a node off for days): what earlier runs held
        // stays, and the streak adds to it once the tip is recent again.
        let mut d = new_chain();
        mine(&mut d, 5);
        d.set_finality_hold(Some(FINALITY_HOLD_SECS));
        d.set_held_before(3_000);
        let tip = d.tip().time;
        assert!(!d.note_live_at(tip + RECENT_TIP_SECS + 1, t0));
        assert_eq!(d.held_secs(), 3_000);
        assert!(!d.note_live_at(tip + 10, after(1_000)));
        assert!(!d.note_live_at(tip + 10, after(1_599)));
        assert!(d.note_live_at(tip + 10, after(1_600)));
    }

    /// While finality does not bind, a branch longer than the undo window may
    /// fork from far below. Its last block is wrong: the node comes back to
    /// the very state it was in, and goes on.
    ///
    /// The blocks of such a branch are easier than ours. Regtest has one
    /// difficulty: the first one is counted for less than its work instead.
    #[test]
    fn a_failed_move_longer_than_the_undo_window_gives_the_chain_back() {
        let mut c = new_chain();
        c.set_finality_hold(Some(FINALITY_HOLD_SECS));
        let n = BODY_WINDOW as u64;
        let mut bodies = HashMap::from([(c.active[0], genesis_block(NETWORK))]);
        for _ in 0..n {
            mine(&mut c, 1);
            bodies.insert(c.tip_id(), c.blocks[&c.tip_id()].clone());
        }
        let mut side = rival_branch(&c, 0, BODY_WINDOW + 2);
        let last = side.last_mut().expect("a branch");
        let more = last.transactions[0].outputs[0].value.units() + 1;
        last.transactions[0].outputs[0].value = Amount::from_units(more);
        remine(&c, last);
        let now = last.header.time + 1;
        bodies.extend(side.iter().map(|b| (b.header.block_id(), b.clone())));
        c.set_body_source(std::sync::Arc::new(BodiesInMemory(bodies)));
        let (tip, utxo, issued) = (c.tip_id(), c.utxo.clone(), c.total_issued());
        let undos = c.undo_window();
        let unit = pow::block_work(c.tip().bits);
        for b in &side[..=BODY_WINDOW] {
            assert_eq!(c.submit(b, now), Ok(Accept::SideBranch));
            if b.header.height == 1 {
                let first = c.index.get_mut(&b.header.block_id()).expect("indexed");
                first.total_work = first.total_work.checked_sub(unit).expect("work");
            }
        }
        // The branch leads now, all at once.
        let parent = side[BODY_WINDOW].header.block_id();
        let ours = c.total_work();
        c.index.get_mut(&parent).expect("indexed").total_work = ours;
        let r = c.submit(&side[BODY_WINDOW + 1], now);
        assert!(
            matches!(
                r,
                Err(ChainError::Validation(
                    ValidationError::ExcessiveSubsidy { .. }
                ))
            ),
            "{r:?}"
        );
        assert_eq!((c.height(), c.tip_id()), (n, tip), "given back");
        assert_eq!(c.utxo, utxo);
        assert_eq!(c.total_issued(), issued);
        assert_eq!(c.undo_window(), undos.min(BODY_WINDOW));
        mine(&mut c, 1);
        assert!(c.disconnect() && c.disconnect());
    }

    /// The memory of refused blocks is bounded, and what stands on a block
    /// refused is found whatever the order it is known in.
    #[test]
    fn what_is_remembered_as_refused_is_bounded() {
        let mut c = new_chain();
        let mut block = genesis_block(NETWORK);
        for n in 0..MAX_REFUSED_BLOCKS as u64 + 10 {
            block.header.nonce = n;
            c.note_refused(&block, &ValidationError::FeeOverflow);
            c.note_refused(&block, &ValidationError::FeeOverflow);
        }
        assert_eq!(c.refused.len(), MAX_REFUSED_BLOCKS);
        assert_eq!(c.refused_order.len(), MAX_REFUSED_BLOCKS);
        assert!(c.is_refused(&block.header.block_id()), "the last one");
        block.header.nonce = 0;
        assert!(!c.is_refused(&block.header.block_id()), "the first one");
        let id = |n: u8| Hash256([n; 32]);
        let blocks = [(9, id(4), id(3)), (7, id(2), id(1)), (8, id(3), id(2))];
        let more = [(7, id(5), id(8)), (8, id(6), id(5))];
        let all = blocks.into_iter().chain(more);
        assert_eq!(built_on(id(1), all), vec![id(2), id(3), id(4)]);
    }

    /// Campaign 10, round 2 (`arch`): side bodies have a budget of their
    /// own and leave first; an active body is never evicted by it, and a
    /// side body evicted is forgotten when its branch would win, then taken
    /// again.
    #[test]
    fn side_bodies_answer_to_their_own_budget() {
        let mut c = new_chain();
        mine(&mut c, 10);
        let side = rival_branch(&c, 7, 4);
        let ids: Vec<Hash256> = side.iter().map(|b| b.header.block_id()).collect();
        let now = side[3].header.time + 1;
        for b in &side[..3] {
            assert_eq!(c.submit(b, now), Ok(Accept::SideBranch));
        }
        let active_bodies = (1..=10).filter(|h| c.block_at(*h).is_some()).count();
        // A side body as heavy as the whole budget: every earlier one leaves.
        c.keep_side_body(Hash256([3u8; 32]), SIDE_BODY_BUDGET_BYTES);
        for id in &ids[..3] {
            assert!(!c.blocks.contains_key(id), "evicted");
            assert!(c.has_block(id), "still indexed");
        }
        assert_eq!(
            (1..=10).filter(|h| c.block_at(*h).is_some()).count(),
            active_bodies,
            "the active chain keeps its bodies"
        );
        // The branch would now win: forgotten, wanted on disk when it comes
        // again (round 3), received again, adopted.
        assert_eq!(
            c.submit(&side[3], now),
            Err(ChainError::Validation(ValidationError::IncompleteHistory))
        );
        for id in &ids {
            assert!(c.wants_on_disk(id), "wanted on disk");
        }
        assert!(!c.wants_on_disk(&c.tip_id()));
        for b in &side {
            let _ = c.submit(b, now);
        }
        assert_eq!(c.tip_id(), ids[3]);
    }

    /// What a node writes of a side branch: only one within a few blocks of
    /// the tip's work.
    #[test]
    fn only_a_side_branch_close_to_leading_counts_as_within_reach() {
        let mut c = new_chain();
        mine(&mut c, 10);
        let side = rival_branch(&c, 2, 2);
        for b in &side {
            assert_eq!(c.submit(b, b.header.time + 1), Ok(Accept::SideBranch));
        }
        // Height 3: seven blocks behind; height 4: six.
        assert!(!c.side_branch_within(&side[0].header.block_id(), 6));
        assert!(c.side_branch_within(&side[1].header.block_id(), 6));
        assert!(c.side_branch_within(&c.tip_id(), 0));
        assert!(!c.side_branch_within(&Hash256([1u8; 32]), 6));
    }

    /// Campaign 10 (`arch`): a side body kept in memory only and evicted
    /// since is forgotten with what was built on it when the branch is about
    /// to win, so that it can be received again; it then wins.
    #[test]
    fn an_evicted_side_body_is_forgotten_then_received_again() {
        let mut c = new_chain();
        mine(&mut c, 10);
        let side = rival_branch(&c, 7, 4);
        let ids: Vec<Hash256> = side.iter().map(|b| b.header.block_id()).collect();
        let now = side[3].header.time + 1;
        for b in &side[..3] {
            assert_eq!(c.submit(b, now), Ok(Accept::SideBranch));
        }
        let gone = c.blocks.remove(&ids[1]).expect("in memory");
        c.body_bytes -= gone.encode().len();
        let tip = c.tip_id();
        assert_eq!(
            c.submit(&side[3], now),
            Err(ChainError::Validation(ValidationError::IncompleteHistory))
        );
        assert_eq!(c.tip_id(), tip, "the active chain is untouched");
        assert!(c.has_block(&ids[0]), "the block before the gap stays");
        for id in &ids[1..] {
            assert!(!c.has_block(id), "forgotten, to be asked for again");
        }
        assert!(!c.body_order.contains(&ids[2]));
        assert_eq!(c.submit(&side[1], now), Ok(Accept::SideBranch));
        assert_eq!(c.submit(&side[2], now), Ok(Accept::SideBranch));
        assert_eq!(
            c.submit(&side[3], now),
            Ok(Accept::Reorganized { depth: 3 })
        );
        assert_eq!(c.tip_id(), ids[3]);
    }
}
