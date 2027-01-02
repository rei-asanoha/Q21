//! Pool of pending transactions.
//!
//! The mempool is not consensus: two nodes can have different contents in it
//! without the chain splitting. It is, however, a **front-line attack
//! surface**, because it accepts unsolicited data coming from anyone. Each rule
//! in this file answers a specific abuse, named in a comment.
//!
//! # The particular problem of Q21
//!
//! A Q21 transaction is heavy: the witness makes up 99% of its size. Charging
//! fees per raw byte would amount to charging post-quantum cryptography at full
//! price and making the chain unusable. The mempool therefore orders by **fee
//! rate per weighted weight**, the weighting being the `witness discount` of
//! section 7 of the white paper.
//!
//! # Chains of unconfirmed transactions
//!
//! A transaction can spend an output created by another transaction still in
//! the mempool. Without this, one cannot send twice in a row without waiting
//! for a block — ten minutes on Bitcoin, two here. The phase 4 limitation is
//! lifted.
//!
//! Three consequences, all handled:
//!
//! - **validation is done against a view** ([`MempoolView`]) that overlays the
//!   mempool outputs on the confirmed outputs, without cloning the latter;
//! - **eviction is by package.** Removing a transaction removes all its
//!   descendants: leaving them would mean keeping transactions whose inputs no
//!   longer exist, hence invalid ones;
//! - **selection for a block is topological.** A child placed before its parent
//!   would produce an invalid block, and the miner would discover the problem
//!   after having spent its electricity.
//!
//! # First come, first kept, but for one case
//!
//! A pending transaction is never replaced by another spend of the same
//! output, whatever that one pays. The one exception is a penalty by
//! [`Forfeit`](crate::forfeit) replacing a penalty by `Forfeit` of the same
//! output: see [`FORFEIT_REPLACE_STEP`].

use crate::address::Network;
use crate::amount::Amount;
use crate::consensus::{MAX_BLOCK_SIZE, TARGET_BLOCK_WEIGHT, WITNESS_DISCOUNT};
use crate::hash::Hash256;
use crate::policy::Nodes;
use crate::sig::SchemeId;
use crate::tx::{OutPoint, Transaction, TxOut};
use crate::utxo::{UtxoEntry, UtxoSet, UtxoView};
use crate::validate::{self, ValidationError};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Maximum size of the mempool, in serialized bytes.
///
/// Hard bound: without it, an adversary fills the node's memory with valid but
/// never mined transactions.
pub const MEMPOOL_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Minimum accepted fee rate, in units per thousand weight units.
///
/// Filters out free noise. The goal is to keep out zero-cost flooding, not to
/// set a fee market: at ten units per thousand, an ordinary ML-DSA-87
/// transaction pays about 80 units, one millionth of a Q21. The first value, 1,
/// let the pool be saturated for a few thousand units; the weight per output
/// ([`crate::consensus::WEIGHT_PER_OUTPUT`]) does the rest against output
/// flooding.
pub const MIN_FEE_RATE: u64 = 10;

/// What a newcomer must pay, per thousand weight units, **above** the
/// transaction it pushes out of a full pool.
///
/// Without a margin, a fee rate one unit higher — a rounding difference
/// between two ordinary sends — was enough to evict. During the endurance
/// test, the pool stayed full for an hour and churned on such differences:
/// nearly a thousand accepted payments were pushed out without anyone paying
/// more for it. Bitcoin Core calls this the incremental relay fee.
pub const INCREMENTAL_FEE_RATE: u64 = MIN_FEE_RATE;

/// What a penalty by [`Forfeit`](crate::forfeit) must pay, in units,
/// **above** the pending penalty of the same output to take its place.
///
/// # Why there is an exception at all
///
/// Such a spend carries no signature, and the person who cheated knows his
/// own secrets: he can fill the pools, first, with a penalty of his own
/// output at the lowest fee, so that the better ones are refused as double
/// spends, and hope that crowded blocks leave it out until his delay is over
/// and he takes the output back. Every penalty of an output pays the same
/// person: nobody loses a payment when one takes the place of another.
///
/// # Why this step
///
/// It is the least of it: the step is a tenth of the fee replaced when that
/// is more ([`forfeit_replace_step`]). The fee is bounded by consensus
/// ([`crate::forfeit::most_fee`]), so the bidding ends, whoever takes part:
/// after 17 replacements for an output of up to 2 Q21, 138 for the largest
/// channel (210,000 Q21), 186 were every unit there is in one output. A
/// fixed step would have allowed two million of them for the largest channel.
/// And each pays for the few hundred bytes it sends through the network a
/// hundred times what any transaction must.
///
/// # Twice between two blocks, then the best one only
///
/// Each one accepted is announced to every peer. Raised to its end in one
/// breath, an output would send seventeen announcements through the network,
/// or a hundred and thirty-eight. After [`FORFEIT_FREE_REPLACEMENTS`] of
/// them, until the next block, a penalty takes the place of another only by
/// paying the most there is ([`crate::forfeit::most_fee`]): at most four
/// announcements an output and a block, and the best penalty, which no pin
/// can hold back, always enters.
///
/// # What it does not do
///
/// It replaces nothing else, and nothing else replaces it. A pending penalty
/// that another transaction already spends stays as well: replacing it would
/// throw that transaction out, unpaid. Anyone could otherwise hang megabytes
/// of transactions on a penalty of his own making, sent by every node, and
/// drop them all for 1,000 units, over and over. Only the person paid can
/// hang one there.
pub const FORFEIT_REPLACE_STEP: u64 = 1_000;

/// How many times the pending penalty of an output may be replaced between
/// two blocks by any that pays more; after that, only by one that pays the
/// most. See [`FORFEIT_REPLACE_STEP`].
pub const FORFEIT_FREE_REPLACEMENTS: u8 = 2;

/// What a penalty must pay above a pending one that pays `fee`, to take its
/// place: a tenth of it, rounded up, and at least [`FORFEIT_REPLACE_STEP`].
pub const fn forfeit_replace_step(fee: u64) -> u64 {
    let tenth = fee.div_ceil(10);
    if tenth > FORFEIT_REPLACE_STEP {
        tenth
    } else {
        FORFEIT_REPLACE_STEP
    }
}

/// Replaced penalties kept to answer the peers they were announced to: as
/// many as one peer asks at once ([`crate::net::MAX_REQUESTED_TXS`]).
///
/// Whoever sends a penalty may send the next one at once, and the one before
/// is gone when the neighbors ask for it. Unanswered, each request holds one
/// of their slots for a minute, and enough of them would stop what this node
/// relays to all of them. At most three for each output between two blocks
/// ([`FORFEIT_FREE_REPLACEMENTS`], and the best one), a few hundred bytes
/// each, and the oldest give way.
pub const OUTBID_MAX: usize = 512;

/// The highest rate the wallet pays on its own, per thousand weight units:
/// a hundred times the relay floor. Above it, only a rate the holder types
/// himself.
pub const MAX_AUTOMATIC_FEE_RATE: u64 = 100 * MIN_FEE_RATE;

/// The weight [`Mempool::automatic_fee_rate`] reserves for the transaction
/// being priced: an ordinary ML-DSA-87 payment, two inputs and two outputs.
pub const TYPICAL_TX_WEIGHT: u64 = 20_000;

/// The weight left aside in a block for its coinbase when estimating what
/// still fits.
pub const COINBASE_WEIGHT_RESERVE: u64 = 10_000;

/// [`Mempool::next_block_fee_rate`] over `(rate, weight)` pairs: the relay
/// floor while they all fit in a block beside `weight`, otherwise
/// [`INCREMENTAL_FEE_RATE`] above the rate of the first that no longer fits.
pub fn next_block_rate(mut rates: Vec<(u64, u64)>, weight: u64) -> u64 {
    let room = crate::consensus::TARGET_BLOCK_WEIGHT
        .saturating_sub(COINBASE_WEIGHT_RESERVE)
        .saturating_sub(weight);
    rates.sort_unstable_by_key(|r| std::cmp::Reverse(r.0));
    let mut used = 0u64;
    for (rate, w) in rates {
        used = used.saturating_add(w);
        if used > room {
            return rate.saturating_add(INCREMENTAL_FEE_RATE).max(MIN_FEE_RATE);
        }
    }
    MIN_FEE_RATE
}

/// How soon a send without a fee of its own wants to be mined (0.6.6). See
/// [`Mempool::priority_fee_rate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    /// What the pool asks to get in now ([`Mempool::entry_fee_rate`]): the
    /// payment may wait several blocks while the pool stays busy.
    Economy,
    /// What the next block asks for an ordinary transaction, never below the
    /// entry price: what a send paid before priorities existed, while the
    /// pool is not full.
    Normal,
    /// A quarter above what the next block asks, at least
    /// [`INCREMENTAL_FEE_RATE`] above the entry price, and above the best
    /// rate waiting ([`Mempool::best_fee_rate`]): in front of every pending
    /// payment, within [`MAX_AUTOMATIC_FEE_RATE`].
    Fast,
}

impl Priority {
    /// The three priorities, the cheapest first.
    pub const ALL: [Priority; 3] = [Priority::Economy, Priority::Normal, Priority::Fast];

    /// `economy`, `normal` or `fast`.
    pub fn parse(s: &str) -> Option<Priority> {
        Priority::ALL.into_iter().find(|p| p.name() == s)
    }

    pub fn name(self) -> &'static str {
        match self {
            Priority::Economy => "economy",
            Priority::Normal => "normal",
            Priority::Fast => "fast",
        }
    }
}

/// Why a send gets no automatic rate: see [`Mempool::priority_fee_rate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAutomaticRate {
    /// The pool is full and getting in costs more than
    /// [`MAX_AUTOMATIC_FEE_RATE`].
    AboveCap { entry: u64 },
    /// The pool is full of entries it never pushes out: nothing gets in.
    NoRoom,
}

/// Packages a full pool examines at most for one newcomer, cheapest first.
/// See `Mempool::room_for`.
pub const PACKAGE_CANDIDATES: usize = 256;

/// Transactions in one package at most, for eviction. A longer chain is not
/// pushed out as a package: its leaves still are, one by one.
pub const PACKAGE_MAX: usize = 64;

/// Ancestors a block template counts at most in one transaction's package
/// (see `Mempool::block_order`). Far above the chains the wallet builds
/// ([`crate::rpc::MAX_UNCONFIRMED_CHAIN`]); a deeper transaction is taken on
/// its own rate once its parents are in.
pub const BLOCK_PACKAGE_MAX: usize = 64;

/// The node's own confirmed transactions remembered, for a reorganization
/// that would bring them back. Far beyond what six blocks can hold.
pub const LOCAL_CONFIRMED_MAX: usize = 4096;

/// Transactions of the last blocks remembered as confirmed, for the relay
/// to skip announcements of them (see [`Mempool::confirmed_recently`]).
/// Several full blocks of small payments.
pub const RECENT_CONFIRMED_MAX: usize = 32_768;

/// Blocks during which a transaction put back by a reorganization is
/// protected from eviction. Past them it is an ordinary entry: a miner that
/// orphans its own blocks of minimum-fee transactions could otherwise pin pool
/// space for good. See [`MempoolEntry::returned`].
pub const RETURNED_PROTECTION_BLOCKS: u64 = 6;

#[derive(Clone, Debug)]
pub struct MempoolEntry {
    pub tx: Transaction,
    /// Its id with the witness, computed once: a compact block is matched
    /// against the whole pool. See [`crate::compact::Ids`].
    pub wtxid: Hash256,
    pub fee: Amount,
    /// Weighted weight, witness discounted.
    pub weight: u64,
    /// Full serialized size, for memory accounting.
    pub size: usize,
    /// Arrival order, to break ties at equal fee rate.
    pub arrival: u64,
    /// Submitted by this node's own wallet. Never evicted here: see
    /// [`Mempool::accept_local`].
    pub local: bool,
    /// Put back by a reorganization from a block that had already confirmed
    /// it. Not evicted here for [`RETURNED_PROTECTION_BLOCKS`]: it was
    /// confirmed once and the wallet that sent it counts on it, so a full pool
    /// makes room for it rather than refusing it. See
    /// [`Mempool::return_abandoned`].
    pub returned: bool,
    /// Creates or spends a policy output ([`SchemeId::Policy`]). Such a
    /// transaction can enter a block only from the activation height on, and
    /// is offered only to the peers that follow the activation.
    pub policy: bool,
    /// Registers a name ([`crate::names`]): offered only to the peers that
    /// read name outputs ([`crate::wire::NAME_ACTIVATION_VERSION`]).
    pub name: bool,
    /// Shows a policy that holds a `Forfeit`, by whichever branch it spends
    /// it: can enter a block only from that activation height on, and is
    /// offered only to the peers that know the rule.
    pub forfeit: bool,
    /// Spends its one input by `Forfeit`: a better one may take its place
    /// ([`FORFEIT_REPLACE_STEP`]).
    pub penalty: bool,
    /// How many times the penalty of its output has been replaced since the
    /// block counted here ([`Mempool::replacements`]).
    replacements: (u64, u8),
}

impl MempoolEntry {
    /// Fee per thousand weight units.
    pub fn fee_rate(&self) -> u64 {
        self.fee.units().saturating_mul(1000) / self.weight.max(1)
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum MempoolError {
    AlreadyPresent,
    /// An input consumes an output already committed by another mempool
    /// transaction. We do not relay a double spend. The one exception is
    /// [`FORFEIT_REPLACE_STEP`].
    SpendConflict(OutPoint),
    /// An input comes from a transaction that is still unconfirmed.
    UnconfirmedDependency(OutPoint),
    FeeRateTooLow {
        received: u64,
        minimum: u64,
    },
    /// Too heavy to fit in a block: it would never be mined, and would only
    /// occupy the pool at the expense of the others.
    Unmineable {
        weight: u64,
        size: usize,
    },
    /// The mempool is full and this transaction pays less than the lowest
    /// bidder.
    FullAndUnderpaid,
    Validation(ValidationError),
}

impl From<ValidationError> for MempoolError {
    fn from(e: ValidationError) -> Self {
        MempoolError::Validation(e)
    }
}

/// View overlaying the mempool outputs on the confirmed outputs.
///
/// Copies nothing: both sets are consulted on demand. The mempool takes
/// precedence, since its outputs are more recent than the chain.
/// Space actually usable by transactions in a block.
///
/// A block must also hold its coinbase and any uncles. We keep a generous
/// margin: a transaction that would fit in a block only on condition of being
/// alone in it has no business in the pool.
pub const MAX_USABLE_BLOCK_SIZE: usize = MAX_BLOCK_SIZE - 64 * 1024;

/// Maximum weight of a transaction accepted into the pool.
///
/// Set to the budget the miner actually uses to assemble a block
/// ([`crate::consensus::TARGET_BLOCK_WEIGHT`]). A heavier transaction would
/// never be selected: accepting it would amount to offering free pool space to
/// someone with no intention of paying.
pub const MAX_USABLE_WEIGHT: u64 = TARGET_BLOCK_WEIGHT;

// --- Dormant policies: relative time locks on unconfirmed outputs --------
//
// An output created by a transaction still in the pool has no height yet:
// its age is zero until its parent is in a block, and a block carrying both
// the parent and an `Older` spend of it is invalid. Accepting such a spend
// against the height the parent was *accepted* at let it through after one
// block, the template then packed parent and child together, and every
// upgraded miner built the same invalid block over and over. So an `Older`
// spend of an unconfirmed output is refused (`TooEarly`, not penalized) and
// waits for its parent's confirmation; revalidation evicts one that a
// reorganization put back in that state; and the template drops any that
// slipped through, with its descendants.

/// Refuses `tx` if it spends, under a relative time lock, an output created
/// by a transaction still in the pool. The policy is read as the next block
/// reads it (`nodes`): one it cannot read is refused as such further on.
fn unconfirmed_relative_lock(
    tx: &Transaction,
    created: &HashMap<OutPoint, UtxoEntry>,
    height: u64,
    nodes: Nodes,
) -> Result<(), MempoolError> {
    for input in &tx.inputs {
        if let Some(u) = created.get(&input.prev_out) {
            if crate::policy::relative_lock_with(&u.output, &input.witness, nodes) != 0 {
                return Err(MempoolError::Validation(ValidationError::Policy(
                    crate::policy::PolicyError::TooEarly {
                        // Unknown until the parent confirms: never before.
                        available_at: u64::MAX,
                        height: height + 1,
                    },
                )));
            }
        }
    }
    Ok(())
}

/// Can this spend of an unconfirmed output enter a block with its parent?
fn unconfirmed_lock_free(spent: &UtxoEntry, witness: &crate::tx::Witness) -> bool {
    crate::policy::relative_lock(&spent.output, witness) == 0
}

/// The block order minus every `Older` spend of an output of the pool, and
/// minus what depends on one.
fn without_unripe_policy_spends(
    order: Vec<&MempoolEntry>,
    created: &HashMap<OutPoint, UtxoEntry>,
) -> Vec<Transaction> {
    let mut dropped: HashSet<Hash256> = HashSet::new();
    let mut out = Vec::with_capacity(order.len());
    for e in order {
        let unripe = e.tx.inputs.iter().any(|i| {
            dropped.contains(&i.prev_out.txid)
                || created
                    .get(&i.prev_out)
                    .is_some_and(|u| !unconfirmed_lock_free(u, &i.witness))
        });
        if unripe {
            dropped.insert(e.tx.txid());
        } else {
            out.push(e.tx.clone());
        }
    }
    out
}
// --- End of dormant policies ----------------------------------------------

/// Does the spend of `spent` by `witness` still meet the time locks of its
/// policy, relative and absolute, in the block after `height`?
///
/// The same reasoning as coinbase maturity: a reorganization lowers the tip,
/// or moves the spent output to a later block (or back into the pool, where
/// it counts as entering the next block), and a time lock that was met can
/// be in the future again. Kept, the transaction would make the miner build
/// an invalid block. Nothing but the age is rechecked: the signatures do not
/// depend on the chain.
fn policy_locks_met(spent: &UtxoEntry, witness: &crate::tx::Witness, height: u64) -> bool {
    height + 1 >= crate::policy::available_at(spent, witness)
}

/// Apparent fees of a transaction, without verifying a single signature.
///
/// The input amounts are read from the UTXO set; knowing that a transaction
/// does not pay enough requires no cryptography. This is what makes it
/// possible to reject a flood before spending the slightest post-quantum
/// computation.
fn apparent_fees(tx: &Transaction, view: &MempoolView<'_>) -> Result<u64, MempoolError> {
    let mut inputs: u64 = 0;
    for e in &tx.inputs {
        let u = view
            .lookup(&e.prev_out)
            .ok_or(MempoolError::UnconfirmedDependency(e.prev_out))?;
        inputs = inputs
            .checked_add(u.output.value.units())
            .ok_or(MempoolError::UnconfirmedDependency(e.prev_out))?;
    }
    let outputs =
        tx.total_output()
            .map(|a| a.units())
            .map_err(|_| MempoolError::FeeRateTooLow {
                received: 0,
                minimum: MIN_FEE_RATE,
            })?;
    Ok(inputs.saturating_sub(outputs))
}

pub struct MempoolView<'a> {
    confirmed: &'a UtxoSet,
    overlay: &'a HashMap<OutPoint, UtxoEntry>,
    /// Outputs already consumed by the mempool: invisible, even if they still
    /// exist in the confirmed set.
    spent: &'a HashMap<OutPoint, Hash256>,
    /// The one of them the transaction being looked at takes over, with the
    /// place of the pending penalty that spends it.
    taken_over: Option<OutPoint>,
    /// Names the pool's transactions register, by skeleton.
    names: &'a HashMap<Vec<u8>, (String, Hash256)>,
    /// How many names each owner registers in the pool.
    owned: &'a HashMap<Hash256, usize>,
}

impl UtxoView for MempoolView<'_> {
    fn lookup(&self, o: &OutPoint) -> Option<UtxoEntry> {
        if let Some(e) = self.overlay.get(o) {
            return Some(*e);
        }
        if self.spent.contains_key(o) && self.taken_over != Some(*o) {
            return None;
        }
        self.confirmed.lookup(o)
    }

    /// A name pending in the pool counts as taken: a second registration of
    /// it, or of a look-alike, is refused at the door instead of building an
    /// invalid block later.
    fn name_by_skeleton(&self, skeleton: &[u8]) -> Option<String> {
        self.names
            .get(skeleton)
            .map(|(n, _)| n.clone())
            .or_else(|| self.confirmed.name_by_skeleton(skeleton))
    }

    fn names_owned(&self, owner: &Hash256) -> usize {
        self.confirmed.names_owned(owner) + self.owned.get(owner).copied().unwrap_or(0)
    }
}

/// Where the wallet's own pending transactions are written each time one is
/// accepted (see [`Mempool::set_local_sink`]): the full list when it is asked
/// for, and those accepted since the last call, in the order the pool took
/// them (some may be in the list too). Returns once they are written, and
/// says whether it wants the full list next time
/// (see [`crate::own_sends::OwnSends::write`]).
pub type LocalSink = Box<dyn FnMut(Option<Vec<Transaction>>, Vec<Transaction>) -> bool + Send>;

/// What waits for the sink.
#[derive(Default)]
struct LocalQueue {
    all: Option<Vec<Transaction>>,
    new: Vec<Transaction>,
}

/// The sink, and what it has yet to write.
///
/// The pool queues under the node's lock, in its own order; the writes happen
/// outside it. Whoever holds the sink writes **everything** queued so far: a
/// child never reaches the disk before its parent, a full list never drops a
/// payment accepted after it was taken, and sends finishing together share
/// one write. A sender comes back from [`LocalWriter::write`] only once its
/// payment is written: taken by another, that one still holds the sink.
struct LocalWriter {
    sink: Mutex<LocalSink>,
    queue: Mutex<LocalQueue>,
    /// The sink wants the full list with the next payment.
    want_all: AtomicBool,
}

impl LocalWriter {
    fn write(&self) {
        let mut sink = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        let queued = std::mem::take(&mut *self.queue.lock().unwrap_or_else(|e| e.into_inner()));
        if queued.all.is_none() && queued.new.is_empty() {
            return;
        }
        if sink(queued.all, queued.new) {
            self.want_all.store(true, Ordering::Relaxed);
        }
    }
}

type AfterUnlock = Box<dyn FnOnce()>;

thread_local! {
    /// The writes queued by this thread while it holds the node's lock, run
    /// once the lock is let go. `None`: not under the lock, a write runs at
    /// once.
    static AFTER_UNLOCK: RefCell<Option<Vec<AfterUnlock>>> = const { RefCell::new(None) };
}

/// Runs `write` once the node's lock is let go if this thread holds it
/// through [`writing_after_unlock`], at once otherwise.
fn after_unlock(write: AfterUnlock) {
    let queued = AFTER_UNLOCK.with(|q| match q.borrow_mut().as_mut() {
        Some(jobs) => {
            jobs.push(write);
            None
        }
        None => Some(write),
    });
    if let Some(write) = queued {
        write();
    }
}

/// Runs `locked`, which takes the node's lock and lets it go before it
/// returns; the wallet's pending transactions it handed to the sink are
/// written after, on this thread, before this returns.
///
/// # The defect this closes (0.6.3)
///
/// They were written under the lock, and synced to the disk, at each send. The
/// explorer of the same node, a block arriving, a peer asking: everything
/// waited for the disk. A caller still returns only once the file holds its
/// payment, as before: a send is answered "accepted" when a crash can no
/// longer forget it.
pub fn writing_after_unlock<R>(locked: impl FnOnce() -> R) -> R {
    /// Puts back what the thread had queued before, and runs what was queued
    /// since, even if `locked` unwinds.
    struct Writes(Option<Vec<AfterUnlock>>);
    impl Drop for Writes {
        fn drop(&mut self) {
            let jobs =
                AFTER_UNLOCK.with(|q| std::mem::replace(&mut *q.borrow_mut(), self.0.take()));
            for write in jobs.into_iter().flatten() {
                write();
            }
        }
    }
    let _writes = Writes(AFTER_UNLOCK.with(|q| q.borrow_mut().replace(Vec::new())));
    locked()
}

#[derive(Default)]
pub struct Mempool {
    /// Called with each of the wallet's own transactions the pool accepts:
    /// the node writes it to disk at once.
    /// The pool is otherwise written at a clean shutdown only, and a crash
    /// after a send forgot a payment already broadcast — the wallet showed
    /// its coins free again, and a second payment could confirm beside the
    /// first (challenge after campaign 14, C5-1).
    ///
    /// Under the node's lock, the write waits until the lock is let go: see
    /// [`writing_after_unlock`].
    local_sink: Option<Arc<LocalWriter>>,
    entries: HashMap<Hash256, MempoolEntry>,
    /// Outputs committed by the mempool: detects double spends.
    committed: HashMap<OutPoint, Hash256>,
    /// Outputs created by the mempool transactions, spendable by their
    /// descendants before confirmation.
    created: HashMap<OutPoint, UtxoEntry>,
    /// Direct children of each transaction, for package eviction.
    children: HashMap<Hash256, Vec<Hash256>>,
    /// Still unconfirmed parents of each transaction.
    parents: HashMap<Hash256, Vec<Hash256>>,
    /// The transactions a full pool may push out, cheapest first: those no
    /// other pending transaction depends on, and that this node's wallet did
    /// not submit. Key: fee rate, then the most recent first, then the id.
    evictable: BTreeSet<(u64, u64, Hash256)>,
    /// The node's own transactions recently confirmed: if a reorganization
    /// brings one back, it comes back as the node's own. Bounded by
    /// [`LOCAL_CONFIRMED_MAX`].
    local_confirmed: HashSet<Hash256>,
    bytes: usize,
    counter: u64,
    /// Bound in bytes; zero means [`MEMPOOL_MAX_BYTES`]. Only tests lower it.
    max_bytes: usize,
    /// Blocks connected so far, to date the protection of returned entries.
    blocks_seen: u64,
    /// Returned entries, oldest first, with the block count they came back
    /// at: their protection ends [`RETURNED_PROTECTION_BLOCKS`] later.
    returned_since: VecDeque<(u64, Hash256)>,
    /// The latest such count per returned entry: a transaction returned
    /// twice keeps the later date, and its older record is stale.
    returned_at: HashMap<Hash256, u64>,
    /// Names registered by pooled transactions: skeleton -> (name, txid).
    pending_names: HashMap<Vec<u8>, (String, Hash256)>,
    /// Names registered by pooled transactions, per owner.
    pending_owned: HashMap<Hash256, usize>,
    /// The last entry price computed, for one size, and the state of the
    /// pool it was computed on (see [`Mempool::entry_fee_rate`]).
    entry_cache: std::cell::Cell<Option<EntryPrice>>,
    /// Protections of returned entries ended so far: each one can change
    /// the entry price without changing anything else counted.
    protection_ends: u64,
    /// Transactions of the blocks connected lately, oldest first, at most
    /// [`RECENT_CONFIRMED_MAX`]; and the same as a set.
    recent_order: VecDeque<Hash256>,
    recent_confirmed: HashSet<Hash256>,
    /// Penalties a better one replaced, oldest first, at most
    /// [`OUTBID_MAX`]; and the same by id.
    outbid_order: VecDeque<Hash256>,
    outbid: HashMap<Hash256, Transaction>,
}

/// An entry price, the size it was asked for, and what identifies the state
/// of the pool it was read from: every accept moves `counter`, every removal
/// lowers `entries` and `bytes`, every end of protection moves `blocks`
/// (the protection of a returned entry that is no leaf ends without
/// touching `evictable`, and its package becomes one a newcomer may push
/// out).
#[derive(Clone, Copy, PartialEq, Eq)]
struct EntryPrice {
    counter: u64,
    blocks: u64,
    entries: usize,
    bytes: usize,
    evictable: usize,
    size: usize,
    price: Option<u64>,
}

impl Mempool {
    pub fn new() -> Mempool {
        Mempool::default()
    }

    /// A pool bounded at `max_bytes`, to exercise a full pool in tests
    /// without filling 64 MiB.
    #[cfg(test)]
    pub fn with_capacity(max_bytes: usize) -> Mempool {
        Mempool {
            max_bytes,
            ..Mempool::default()
        }
    }

    fn capacity(&self) -> usize {
        if self.max_bytes == 0 {
            MEMPOOL_MAX_BYTES
        } else {
            self.max_bytes
        }
    }

    /// Median fee rate of the pending transactions, in units per thousand
    /// weight units.
    ///
    /// Used to suggest fees that reflect the actual state of the network rather
    /// than a constant chosen once and for all. Returns `None` when the pool is
    /// empty: there is then nothing to measure, and making up a figure would be
    /// worse than saying nothing.
    pub fn median_fee_rate(&self) -> Option<u64> {
        if self.entries.is_empty() {
            return None;
        }
        let mut rates: Vec<u64> = self.entries.values().map(|e| e.fee_rate()).collect();
        rates.sort_unstable();
        Some(rates[rates.len() / 2])
    }

    /// The fee rate a transaction of `weight` needs to be in the next block:
    /// the relay floor while the pool holds less than a block, otherwise just
    /// above the cheapest transaction that would still fit beside it.
    ///
    /// # Why not the median (0.5.3)
    ///
    /// The automatic fee followed the median of the pending transactions.
    /// On a quiet network, where the pool holds a few transactions, a single
    /// one paying an enormous rate moved that median — and a consolidation of
    /// a hundred coins then paid away much of what it gathered. What the
    /// pool really asks of a newcomer is what it takes to get into the next
    /// block, which a few expensive transactions do not change while there
    /// is room.
    pub fn next_block_fee_rate(&self, weight: u64) -> u64 {
        next_block_rate(
            self.entries
                .values()
                .map(|e| (e.fee_rate(), e.weight))
                .collect(),
            weight,
        )
    }

    /// The rate the wallet pays when the holder does not choose one: the
    /// [`Priority::Normal`] rate of an ordinary transaction, what the next
    /// block asks for it, never below what the pool asks to get in, nor above
    /// [`MAX_AUTOMATIC_FEE_RATE`]. Past the cap, a transaction waits for the
    /// congestion to pass rather than pay a rate that anyone filling the pool
    /// could dictate; a send then refuses to sign (see
    /// [`Mempool::priority_fee_rate`]), and this answers the cap.
    pub fn automatic_fee_rate(&self) -> u64 {
        self.priority_fee_rate(Priority::Normal, TYPICAL_TX_WEIGHT as usize)
            .unwrap_or(MAX_AUTOMATIC_FEE_RATE)
    }

    /// The best rate of a transaction waiting here, `None` when there is
    /// none. No package pays more than its dearest member, so a rate above
    /// this one goes in front of every pending payment.
    ///
    /// Each entry is rated at the lower of its own rate and that of its
    /// package with its pending ancestors: a child paying for its parent,
    /// an acceleration, goes into a block at the package's rate, not at its
    /// own. Rated at its own, it made every `fast` send pay about twice what
    /// was needed, and a second acceleration climb toward the cap for
    /// nothing (review of 0.6.6).
    pub fn best_fee_rate(&self) -> Option<u64> {
        self.best_fee_rate_excluding(&HashSet::new())
    }

    /// [`Mempool::best_fee_rate`], leaving out `exclude`: a package does not
    /// compete with itself.
    pub fn best_fee_rate_excluding(&self, exclude: &HashSet<Hash256>) -> Option<u64> {
        self.entries
            .iter()
            .filter(|(id, _)| !exclude.contains(*id))
            .map(|(id, e)| {
                let own = e.fee_rate();
                let has_parents = self
                    .parents
                    .get(id)
                    .is_some_and(|ps| ps.iter().any(|p| self.entries.contains_key(p)));
                if !has_parents {
                    return own;
                }
                self.ancestor_package(id)
                    .map_or(own, |(f, w, _)| own.min(f.saturating_mul(1000) / w.max(1)))
            })
            .max()
    }

    /// `txid` and its pending ancestors.
    pub fn with_ancestors(&self, txid: &Hash256) -> HashSet<Hash256> {
        let mut seen: HashSet<Hash256> = HashSet::new();
        let mut todo = vec![*txid];
        while let Some(id) = todo.pop() {
            if self.entries.contains_key(&id) && seen.insert(id) {
                todo.extend(self.parents.get(&id).into_iter().flatten().copied());
            }
        }
        seen
    }

    /// The lowest fee rate a transaction of `size` bytes must pay to get
    /// into this pool **now**: the relay floor while there is room for it;
    /// once full, what [`Mempool::room_for`] asks to push out enough of the
    /// cheapest entries, [`INCREMENTAL_FEE_RATE`] above them. `None`: no rate
    /// gets in, what is left being the node's own payments or protected ones.
    ///
    /// # Why (0.6.6)
    ///
    /// During the 30-hour test of 0.6.4, the pools stayed full for a day.
    /// The wallet priced a payment on the next block alone, a rate a full
    /// pool can refuse: it was signed, refused, and the holder learned only
    /// that the pool was full. The entry price is read from the same rule
    /// that admits or refuses, so a rate at or above it gets in.
    pub fn entry_fee_rate(&self, size: usize) -> Option<u64> {
        if self.bytes.saturating_add(size) <= self.capacity() {
            return Some(MIN_FEE_RATE);
        }
        // Read again only once the pool changed: a send asks it at every
        // pass of its fee, for each priority, under the node's lock, and a
        // full pool of nine thousand entries takes a few milliseconds each
        // time (review of 0.6.6).
        let key = EntryPrice {
            counter: self.counter,
            blocks: self.protection_ends,
            entries: self.entries.len(),
            bytes: self.bytes,
            evictable: self.evictable.len(),
            size,
            price: None,
        };
        if let Some(c) = self.entry_cache.get() {
            if (EntryPrice { price: None, ..c }) == key {
                return c.price;
            }
        }
        let price = self.entry_fee_rate_uncached(size);
        self.entry_cache.set(Some(EntryPrice { price, ..key }));
        price
    }

    /// [`Mempool::entry_fee_rate`] of a full pool, computed.
    fn entry_fee_rate_uncached(&self, size: usize) -> Option<u64> {
        let none = HashSet::new();
        let admits = |rate: u64| self.room_for(rate, size, &none, false).is_some();
        // Every entry, alone or in a package, can be pushed out at this rate:
        // a package pays no more than its dearest member.
        let top = self
            .entries
            .values()
            .map(MempoolEntry::fee_rate)
            .max()
            .unwrap_or(0)
            .saturating_add(INCREMENTAL_FEE_RATE)
            .max(MIN_FEE_RATE);
        if !admits(top) {
            return None;
        }
        if admits(MIN_FEE_RATE) {
            return Some(MIN_FEE_RATE);
        }
        // A higher rate pushes out a superset of what a lower one does: the
        // lowest rate that gets in is found by halving, a few dozen passes.
        let (mut refused, mut admitted) = (MIN_FEE_RATE, top);
        while admitted - refused > 1 {
            let mid = refused + (admitted - refused) / 2;
            if admits(mid) {
                admitted = mid;
            } else {
                refused = mid;
            }
        }
        Some(admitted)
    }

    /// The rate a send of `size` bytes pays at `priority` when the holder
    /// gives no fee (see [`Priority`]), never above
    /// [`MAX_AUTOMATIC_FEE_RATE`]. Refused when even the entry price is
    /// above the cap: signed anyway, the payment would be refused by this
    /// pool, or, let in by a pool with room, would wait unconfirmed while the
    /// pools stay full.
    pub fn priority_fee_rate(
        &self,
        priority: Priority,
        size: usize,
    ) -> Result<u64, NoAutomaticRate> {
        self.priority_fee_rate_excluding(priority, size, &HashSet::new())
    }

    /// [`Mempool::priority_fee_rate`], the transactions of `exclude` left out
    /// of the best rate waiting: for a child accelerating them, they are not
    /// in front of it.
    pub fn priority_fee_rate_excluding(
        &self,
        priority: Priority,
        size: usize,
        exclude: &HashSet<Hash256>,
    ) -> Result<u64, NoAutomaticRate> {
        let entry = self.entry_fee_rate(size).ok_or(NoAutomaticRate::NoRoom)?;
        if entry > MAX_AUTOMATIC_FEE_RATE {
            return Err(NoAutomaticRate::AboveCap { entry });
        }
        let next = self
            .next_block_fee_rate(TYPICAL_TX_WEIGHT)
            .clamp(MIN_FEE_RATE, MAX_AUTOMATIC_FEE_RATE);
        let rate = match priority {
            Priority::Economy => entry,
            Priority::Normal => next.max(entry),
            // Above the best rate waiting, too: in front of every pending
            // payment when the next block cannot take them all (0.6.6, the
            // owner's request: pay more to pass in front of everyone).
            Priority::Fast => next
                .saturating_mul(5)
                .div_ceil(4)
                .max(entry.saturating_add(INCREMENTAL_FEE_RATE))
                .max(
                    self.best_fee_rate_excluding(exclude)
                        .map_or(0, |r| r.saturating_add(1)),
                ),
        };
        Ok(rate.clamp(MIN_FEE_RATE, MAX_AUTOMATIC_FEE_RATE))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Is this output already spent by a transaction waiting here?
    ///
    /// The wallet asks before choosing its coins: a coin spent by a pending
    /// transaction is still in the confirmed set until the next block, and
    /// choosing it again only builds a double spend that this pool refuses.
    pub fn spends(&self, o: &OutPoint) -> bool {
        self.committed.contains_key(o)
    }

    /// Was `txid` in one of the blocks connected lately? The relay skips an
    /// announcement of it: asked for, it got no answer, the peer having
    /// mined or dropped it, and held a request slot for a minute.
    ///
    /// # The defect this closes (live campaign of 0.6.6, R2-N1)
    ///
    /// After a burst of a few thousand cheap payments, mined at once, each
    /// neighbor still had their announcements queued, up to nine thousand,
    /// and asked for them in order, sixteen a second, each unanswered request
    /// holding its slot a minute: an honest payment announced next reached
    /// the neighbors after almost five minutes.
    pub fn confirmed_recently(&self, txid: &Hash256) -> bool {
        self.recent_confirmed.contains(txid)
    }

    /// Forgets that these transactions were confirmed: the block that carried
    /// them was abandoned. Announced again, they are worth asking for. For
    /// every abandoned block, not only the last ones, whose transactions
    /// [`Mempool::return_abandoned`] puts back: a payment erased by a deeper
    /// reorganization was never asked for again by a node that had seen it
    /// confirmed.
    pub fn forget_confirmed(&mut self, txids: &[Hash256]) {
        for txid in txids {
            self.recent_confirmed.remove(txid);
        }
    }

    /// The pending transaction that spends `o`, if one does.
    pub fn spender(&self, o: &OutPoint) -> Option<Hash256> {
        self.committed.get(o).copied()
    }

    /// Outputs created by pending transactions and not yet spent by another
    /// one, for which `mine` answers yes; sorted, so that two runs choose
    /// the same coins.
    ///
    /// The wallet spends its own change with them before the next block.
    /// Without this, a wallet whose confirmed coins were all committed had to
    /// wait two minutes for a block before it could pay again, although its
    /// change was right there.
    pub fn unspent_created(&self, mine: &dyn Fn(&TxOut) -> bool) -> Vec<(OutPoint, TxOut)> {
        let mut v: Vec<(OutPoint, TxOut)> = self
            .created
            .iter()
            .filter(|(o, e)| !self.committed.contains_key(o) && mine(&e.output))
            .map(|(o, e)| (*o, e.output))
            .collect();
        v.sort_by_key(|(o, _)| *o);
        v
    }

    /// Does every output that the pending transaction `txid` spends satisfy
    /// `mine`? Answers whether a pending transaction is one of the wallet's
    /// own sends, whose change it can trust before the block: a payment
    /// received from someone else can still be replaced by its sender, and
    /// whatever spends it would vanish with it.
    pub fn spends_only(
        &self,
        txid: &Hash256,
        confirmed: &UtxoSet,
        mine: &dyn Fn(&TxOut) -> bool,
    ) -> bool {
        let Some(e) = self.entries.get(txid) else {
            return false;
        };
        e.tx.inputs.iter().all(|i| {
            self.created
                .get(&i.prev_out)
                .or_else(|| confirmed.get(&i.prev_out))
                .is_some_and(|u| mine(&u.output))
        })
    }

    /// Number of pending ancestors of `txid`, counted up to `limit` (the
    /// walk stops there: a deep chain costs no more than the limit).
    pub fn ancestors_up_to(&self, txid: &Hash256, limit: usize) -> usize {
        let mut seen: HashSet<Hash256> = HashSet::new();
        let mut todo: Vec<Hash256> = vec![*txid];
        while let Some(id) = todo.pop() {
            for p in self.parents.get(&id).map(|v| v.as_slice()).unwrap_or(&[]) {
                if self.entries.contains_key(p) && seen.insert(*p) {
                    if seen.len() >= limit {
                        return limit;
                    }
                    todo.push(*p);
                }
            }
        }
        seen.len()
    }

    /// The fee and weight of `txid` with all its pending ancestors, and how
    /// many transactions that is: the package a block template weighs it by
    /// (see `Mempool::block_order`). `None` if it is not pending, or if its
    /// ancestors pass [`BLOCK_PACKAGE_MAX`]: a template then takes it on its
    /// own rate, and paying for the package would buy nothing.
    pub fn ancestor_package(&self, txid: &Hash256) -> Option<(u64, u64, usize)> {
        let e = self.entries.get(txid)?;
        let (mut fee, mut weight) = (e.fee.units(), e.weight);
        let mut seen: HashSet<Hash256> = HashSet::new();
        let mut todo: Vec<Hash256> = vec![*txid];
        while let Some(id) = todo.pop() {
            for p in self.parents.get(&id).map(|v| v.as_slice()).unwrap_or(&[]) {
                let Some(pe) = self.entries.get(p) else {
                    continue;
                };
                if seen.insert(*p) {
                    if seen.len() > BLOCK_PACKAGE_MAX {
                        return None;
                    }
                    fee = fee.saturating_add(pe.fee.units());
                    weight = weight.saturating_add(pe.weight);
                    todo.push(*p);
                }
            }
        }
        Some((fee, weight, seen.len() + 1))
    }

    /// The part of [`Mempool::ancestor_package`] a child of `txid` must pay
    /// for to bring it to `target`: `txid` and those of its pending
    /// ancestors that a template would not take first without the child.
    /// The ancestor package paying best, if it pays `target`, goes in on its
    /// own; leaving it in made the child pay less than the target, or not at
    /// all (review of 0.6.6: a parent at 300 under a payment at 10 read as a
    /// package above 100). Taken off until the best left pays less than
    /// `target`, as the template takes them. `None` as for
    /// `ancestor_package`.
    pub fn package_below(&self, txid: &Hash256, target: u64) -> Option<(u64, u64, usize)> {
        let e = self.entries.get(txid)?;
        let mut ancestors: Vec<Hash256> = Vec::new();
        let mut seen: HashSet<Hash256> = HashSet::new();
        let mut todo: Vec<Hash256> = vec![*txid];
        while let Some(id) = todo.pop() {
            for p in self.parents.get(&id).map(|v| v.as_slice()).unwrap_or(&[]) {
                if self.entries.contains_key(p) && seen.insert(*p) {
                    if seen.len() > BLOCK_PACKAGE_MAX {
                        return None;
                    }
                    ancestors.push(*p);
                    todo.push(*p);
                }
            }
        }
        ancestors.sort_unstable();
        let mut left: HashSet<Hash256> = ancestors.iter().copied().collect();
        // `a` with its ancestors still in `left`.
        let within = |a: &Hash256, left: &HashSet<Hash256>| -> Vec<Hash256> {
            let mut out = vec![*a];
            let mut todo = vec![*a];
            while let Some(id) = todo.pop() {
                for p in self.parents.get(&id).map(|v| v.as_slice()).unwrap_or(&[]) {
                    if left.contains(p) && !out.contains(p) {
                        out.push(*p);
                        todo.push(*p);
                    }
                }
            }
            out
        };
        let sum = |ids: &mut dyn Iterator<Item = &Hash256>| {
            ids.fold((0u64, 0u64), |(f, w), id| {
                let e = &self.entries[id];
                (f.saturating_add(e.fee.units()), w.saturating_add(e.weight))
            })
        };
        // As the template does: the best package first. A package lifted
        // above the target only by a dearer ancestor in it is not taken:
        // that ancestor goes first, alone, and what is left is weighed again.
        loop {
            let best = ancestors
                .iter()
                .filter(|a| left.contains(*a))
                .map(|a| {
                    let pkg = within(a, &left);
                    let (f, w) = sum(&mut pkg.iter());
                    (f.saturating_mul(1000) / w.max(1), pkg)
                })
                .max_by_key(|(rate, _)| *rate);
            let Some((rate, pkg)) = best else {
                break;
            };
            if rate < target {
                break;
            }
            for id in pkg {
                left.remove(&id);
            }
        }
        let (f, w) = sum(&mut left.iter());
        Some((
            f.saturating_add(e.fee.units()),
            w.saturating_add(e.weight),
            left.len() + 1,
        ))
    }

    /// The confirmed outputs as this pool sees them: plus those its
    /// transactions create, minus those they already spend.
    pub fn view<'a>(&'a self, confirmed: &'a UtxoSet) -> MempoolView<'a> {
        MempoolView {
            confirmed,
            overlay: &self.created,
            spent: &self.committed,
            taken_over: None,
            names: &self.pending_names,
            owned: &self.pending_owned,
        }
    }

    /// Does this pooled transaction register a name? See
    /// [`MempoolEntry::name`].
    pub fn touches_names(&self, txid: &Hash256) -> bool {
        self.entries.get(txid).is_some_and(|e| e.name)
    }

    /// Does this pooled transaction show a policy that holds a `Forfeit`?
    /// See [`MempoolEntry::forfeit`].
    pub fn touches_forfeits(&self, txid: &Hash256) -> bool {
        self.entries.get(txid).is_some_and(|e| e.forfeit)
    }

    /// Could a transaction of the id of `tx`, with a good enough witness,
    /// take the place of the pending `other`? All that [`Self::outbids`] asks
    /// but the witness, which the id leaves out.
    ///
    /// Both spend one same output, whole, into one output: what one pays more
    /// than the other is what its output holds less.
    fn could_outbid(&self, tx: &Transaction, other: &Hash256) -> bool {
        let (Some(e), [_], [output]) = (
            self.entries.get(other),
            tx.inputs.as_slice(),
            tx.outputs.as_slice(),
        ) else {
            return false;
        };
        e.penalty
            && self.child_count(other) == 0
            && e.tx.outputs.first().is_some_and(|held| {
                let fee = e.fee.units();
                let spent = held.value.units().saturating_add(fee);
                let offered = spent.saturating_sub(output.value.units());
                offered >= fee.saturating_add(forfeit_replace_step(fee))
                    && (self.replacements(e) < FORFEIT_FREE_REPLACEMENTS
                        || offered >= crate::forfeit::most_fee(spent))
            })
    }

    /// How many times the penalty `e` holds the place of has been replaced
    /// since the last block.
    fn replacements(&self, e: &MempoolEntry) -> u8 {
        match e.replacements {
            (at, n) if at == self.blocks_seen => n,
            _ => 0,
        }
    }

    /// May `tx` take the place of the pending `other`, which spends the same
    /// output? Only a penalty by `Forfeit`, of another one that nothing in
    /// the pool spends, for [`forfeit_replace_step`] more. Whether `tx` is
    /// valid is for the full validation that follows.
    fn outbids(&self, tx: &Transaction, other: &Hash256, utxo: &UtxoSet, nodes: Nodes) -> bool {
        self.could_outbid(tx, other)
            && tx.inputs.first().is_some_and(|i| {
                self.created
                    .get(&i.prev_out)
                    .or_else(|| utxo.get(&i.prev_out))
                    .is_some_and(|u| crate::policy::spends_by_forfeit(&u.output, &i.witness, nodes))
            })
    }

    /// Was `tx`, just refused as a double spend, refused for its witness
    /// alone? The id leaves the witness out: another copy of it could take
    /// the place of the pending penalty, so the refusal says nothing of the
    /// id. Remembered by id, it would let anyone keep the good copy out of
    /// this node for a block, with a spoiled one sent first.
    pub fn conflict_is_of_this_copy(&self, tx: &Transaction) -> bool {
        tx.inputs
            .first()
            .and_then(|i| self.committed.get(&i.prev_out))
            .is_some_and(|other| self.could_outbid(tx, other))
    }

    /// The registrations waiting in the pool, sorted by name.
    pub fn pending_registrations(&self) -> Vec<(crate::names::Registration, Hash256)> {
        let mut v: Vec<(crate::names::Registration, Hash256)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.name)
            .filter_map(|(id, e)| {
                crate::names::registration(&e.tx)
                    .ok()
                    .flatten()
                    .map(|r| (r, *id))
            })
            .collect();
        v.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        v
    }

    /// Does this pooled transaction create or spend a policy output? See
    /// [`MempoolEntry::policy`].
    pub fn touches_policy(&self, txid: &Hash256) -> bool {
        self.entries.get(txid).is_some_and(|e| e.policy)
    }

    pub fn contains(&self, txid: &Hash256) -> bool {
        self.entries.contains_key(txid)
    }

    /// The apparent fee rate of `tx` — units per thousand weight units — as
    /// this pool would value it, read from the UTXO set without verifying a
    /// single signature; `None` if an input is unknown.
    ///
    /// The relay remembers at what rate a transaction was refused for lack of
    /// room, so it can tell later whether the pool could finally take it.
    pub fn apparent_fee_rate(&self, tx: &Transaction, confirmed: &UtxoSet) -> Option<u64> {
        let view = self.view(confirmed);
        let fees = apparent_fees(tx, &view).ok()?;
        let weight = tx.weight(WITNESS_DISCOUNT);
        Some(fees.saturating_mul(1000) / weight.max(1))
    }

    /// Does every input of `tx` carry a key and a signature of exactly the
    /// sizes its spent output's scheme fixes? Read from the UTXO set and the
    /// pool, without verifying anything.
    ///
    /// The `txid` leaves the witness out, so anyone can relay a copy of a
    /// transaction with its signature padded: a heavier copy, of a lower
    /// apparent rate, under the same id. Every valid copy has the sizes its
    /// schemes fix, hence the same weight and the same rate; a refusal decided
    /// on a copy of those sizes holds for all of them, and only such a refusal
    /// may be remembered by id. A policy input has no fixed size: never
    /// canonical.
    pub fn witness_is_canonical(&self, tx: &Transaction, confirmed: &UtxoSet) -> bool {
        let view = self.view(confirmed);
        tx.inputs.iter().all(|i| {
            view.lookup(&i.prev_out).is_some_and(|u| {
                let s = u.output.scheme;
                crate::sig::SchemeId::ALL.contains(&s)
                    && i.witness.pubkey.len() == s.pubkey_len()
                    && i.witness.signature.len() == s.sig_len()
            })
        })
    }

    /// Could a transaction paying `rate` and occupying `size` bytes get into
    /// the pool right now — either because there is free space, or because it
    /// pays clearly more than cheap enough entries it could evict?
    ///
    /// Read-only and signature-free: the relay calls it to decide whether a
    /// transaction refused earlier for lack of room is worth requesting again,
    /// instead of downloading it at every offer only to refuse it once more.
    pub fn would_admit(&self, rate: u64, size: usize) -> bool {
        self.bytes + size <= self.capacity()
            || self.room_for(rate, size, &HashSet::new(), false).is_some()
    }

    pub fn get(&self, txid: &Hash256) -> Option<&Transaction> {
        self.entries.get(txid).map(|e| &e.tx)
    }

    /// The transaction a peer may still ask for because this node announced
    /// it: a pending one, or a penalty replaced since ([`OUTBID_MAX`]). The
    /// peer judges it by its own pool.
    pub fn announced(&self, txid: &Hash256) -> Option<&Transaction> {
        self.get(txid).or_else(|| self.outbid.get(txid))
    }

    /// Keeps a replaced penalty for the peers that will ask for it.
    fn remember_outbid(&mut self, txid: Hash256, tx: Transaction) {
        if self.outbid.insert(txid, tx).is_none() {
            self.outbid_order.push_back(txid);
            if self.outbid_order.len() > OUTBID_MAX {
                if let Some(old) = self.outbid_order.pop_front() {
                    self.outbid.remove(&old);
                }
            }
        }
    }

    /// Transactions of the pool, parents before children.
    ///
    /// # What this order is for
    ///
    /// The pool is rebuilt by replaying `accept` on each transaction. Now
    /// `accept` refuses a transaction one of whose unconfirmed parents is
    /// missing — rightly so: it would spend an output that exists nowhere.
    /// Returning them out of order would therefore lose every child on each
    /// reload.
    ///
    /// The order is also deterministic for a given state: two nodes in the same
    /// state write the same file, which makes the pools comparable.
    pub fn ordered_transactions(&self) -> Vec<Transaction> {
        self.ordered_entries()
            .into_iter()
            .map(|e| e.tx.clone())
            .collect()
    }

    /// The entries behind [`Mempool::ordered_transactions`], not copied.
    fn ordered_entries(&self) -> Vec<&MempoolEntry> {
        let mut remaining: Vec<Hash256> = self.txids();
        let mut emitted: HashSet<Hash256> = HashSet::new();
        let mut out: Vec<&MempoolEntry> = Vec::with_capacity(remaining.len());

        // At most as many passes as transactions: a chain of N transactions
        // needs N of them in the worst case, and the loop stops as soon as a
        // pass emits nothing.
        while !remaining.is_empty() {
            let before = remaining.len();
            let mut deferred = Vec::new();
            for id in remaining {
                let ready = self
                    .parents
                    .get(&id)
                    .map(|ps| {
                        ps.iter()
                            .all(|p| emitted.contains(p) || !self.entries.contains_key(p))
                    })
                    .unwrap_or(true);
                if ready {
                    if let Some(e) = self.entries.get(&id) {
                        out.push(e);
                    }
                    emitted.insert(id);
                } else {
                    deferred.push(id);
                }
            }
            remaining = deferred;
            if remaining.len() == before {
                // No progress: a cycle would remain, which validation forbids.
                // We stop rather than loop.
                break;
            }
        }
        out
    }

    /// Every transaction of the pool, in no order, by what `ids` makes of it.
    pub fn by_ids(
        &self,
        ids: crate::compact::Ids,
    ) -> impl Iterator<Item = (Hash256, &Transaction)> {
        self.entries.iter().map(move |(txid, e)| match ids {
            crate::compact::Ids::Txid => (*txid, &e.tx),
            crate::compact::Ids::Wtxid => (e.wtxid, &e.tx),
        })
    }

    pub fn txids(&self) -> Vec<Hash256> {
        let mut v: Vec<Hash256> = self.entries.keys().copied().collect();
        v.sort_unstable();
        v
    }

    /// Adds a transaction after full validation.
    pub fn accept(
        &mut self,
        tx: &Transaction,
        utxo: &UtxoSet,
        network: Network,
        height: u64,
    ) -> Result<Hash256, MempoolError> {
        let accepted = self.accept_with(tx, utxo, network, height, false, false)?;
        // In place of a penalty of this node's own, raised by someone else:
        // it is kept as the node's own, on disk too. After the one it
        // replaces, so that a start reads them in that order.
        if self.entries.get(&accepted).is_some_and(|e| e.local) {
            self.hand_to_sink(vec![tx.clone()], false);
        }
        Ok(accepted)
    }

    /// Accepts a transaction of this node's own wallet.
    ///
    /// It is never evicted from this pool, whatever pays more: the wallet
    /// counts on it, and an eviction here was silent — the payment simply
    /// vanished, and its coins stayed reserved until the reservation expired.
    /// Other nodes may still evict it; this one keeps it, and offers it again
    /// to its peers until a block includes it. The pool stays bounded: when
    /// it is full and nothing else can make room, the wallet gets an explicit
    /// refusal.
    ///
    /// A penalty by `Forfeit` can still be replaced by one of the same output
    /// that pays more ([`FORFEIT_REPLACE_STEP`]): the same person is paid, and
    /// the newcomer is kept in the same way.
    pub fn accept_local(
        &mut self,
        tx: &Transaction,
        utxo: &UtxoSet,
        network: Network,
        height: u64,
    ) -> Result<Hash256, MempoolError> {
        let accepted = self.accept_with(tx, utxo, network, height, true, false);
        if accepted.is_ok() {
            self.hand_to_sink(vec![tx.clone()], false);
        }
        accepted
    }

    /// Sets where the wallet's own pending transactions are written each
    /// time one is accepted.
    pub fn set_local_sink(&mut self, sink: LocalSink) {
        self.local_sink = Some(Arc::new(LocalWriter {
            sink: Mutex::new(sink),
            queue: Mutex::default(),
            want_all: AtomicBool::new(false),
        }));
    }

    /// Hands the full list of the wallet's own pending transactions to the
    /// sink: at a start and at a stop.
    pub fn write_all_local(&mut self) {
        self.hand_to_sink(Vec::new(), true);
    }

    /// Hands the wallet's own transactions just accepted to the sink, with
    /// the full list if `all` or if the sink asked for it: at once, or, under
    /// the node's lock, as soon as the lock is let go (see
    /// [`writing_after_unlock`]). In the ordinary case nothing but `new` is
    /// copied under the lock.
    fn hand_to_sink(&mut self, new: Vec<Transaction>, all: bool) {
        let Some(writer) = self.local_sink.clone() else {
            return;
        };
        let all = writer.want_all.swap(false, Ordering::Relaxed) || all;
        let list = all.then(|| self.ordered_local_transactions());
        {
            let mut q = writer.queue.lock().unwrap_or_else(|e| e.into_inner());
            if list.is_some() {
                q.all = list;
            }
            q.new.extend(new);
        }
        after_unlock(Box::new(move || writer.write()));
    }

    /// The wallet's own pending transactions, parents before children.
    pub fn ordered_local_transactions(&self) -> Vec<Transaction> {
        self.ordered_entries()
            .into_iter()
            .filter(|e| e.local)
            .map(|e| e.tx.clone())
            .collect()
    }

    fn accept_with(
        &mut self,
        tx: &Transaction,
        utxo: &UtxoSet,
        network: Network,
        height: u64,
        local: bool,
        returned: bool,
    ) -> Result<Hash256, MempoolError> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::AlreadyPresent);
        }

        // --- Abuse: relaying two competing versions of the same spend.
        //
        // One exception, for a penalty that has no signature and pays the
        // same person: see `FORFEIT_REPLACE_STEP`. The one it replaces stays
        // until this one has passed every check.
        let nodes = Nodes::at(network, height + 1);
        let mut replaced: Option<(OutPoint, Hash256)> = None;
        let mut parents: Vec<Hash256> = Vec::new();
        for e in &tx.inputs {
            if let Some(other) = self.committed.get(&e.prev_out) {
                if *other != txid {
                    if !self.outbids(tx, other, utxo, nodes) {
                        return Err(MempoolError::SpendConflict(e.prev_out));
                    }
                    replaced = Some((e.prev_out, *other));
                }
            }
            // An input coming from the mempool is now legitimate: we only
            // record the dependency, so as to be able to evict by package.
            if self.created.contains_key(&e.prev_out) {
                parents.push(e.prev_out.txid);
            } else if !utxo.contains(&e.prev_out) {
                return Err(MempoolError::UnconfirmedDependency(e.prev_out));
            }
        }

        // --- The newcomer's own in-pool ancestors, which making room must
        // never evict.
        //
        // Room is made **before** the newcomer is linked to its parents below.
        // A parent that is still a childless leaf is therefore a candidate for
        // eviction at that moment: evicting it to seat its own child left the
        // child spending an output that no longer exists, and the next block
        // template was invalid (MissingInput). We collect the transitive set
        // of ancestors here and shield them — and, since a package is rooted at
        // one of them only if that root is itself an ancestor, shielding the
        // ancestors shields every package that would carry one away.
        let mut protected: HashSet<Hash256> = HashSet::new();
        let mut todo: Vec<Hash256> = parents.clone();
        while let Some(id) = todo.pop() {
            if self.entries.contains_key(&id) && protected.insert(id) {
                if let Some(ps) = self.parents.get(&id) {
                    todo.extend(ps.iter().copied());
                }
            }
        }

        // --- Abuse: occupying the pool with what can never be mined.
        //
        // A transaction heavier than a whole block used to be accepted, then
        // never selected. The phase 8b audit measured it: thirty transactions
        // of this kind occupied **99.8%** of the pool, for an actual cost of
        // zero — nothing being mined, no fee was ever paid. Honest transactions
        // were left with only 107 KiB out of 64 MiB.
        //
        // So we refuse upfront what a block will not be able to hold.
        let weight = tx.weight(WITNESS_DISCOUNT);
        let size = tx.encode().len();
        if size > MAX_USABLE_BLOCK_SIZE || weight > MAX_USABLE_WEIGHT {
            return Err(MempoolError::Unmineable { weight, size });
        }

        // --- Abuse: getting post-quantum signatures verified for nothing.
        //
        // Signature verification came before the fee check. A zero-fee
        // rejection cost 15.9 ms of computation, against 91 us for a shape
        // rejection: a ratio of 175. An adversary could thus burn processor
        // time for the price of a send.
        //
        // We compute the fees **before** any cryptography. The input amount is
        // read from the UTXO set; no signature is needed to know that a
        // transaction does not pay enough.
        let view = MempoolView {
            confirmed: utxo,
            overlay: &self.created,
            spent: &self.committed,
            taken_over: replaced.map(|(o, _)| o),
            names: &self.pending_names,
            owned: &self.pending_owned,
        };
        let announced_fees = apparent_fees(tx, &view)?;
        let announced_rate = announced_fees.saturating_mul(1000) / weight.max(1);
        if announced_rate < MIN_FEE_RATE {
            return Err(MempoolError::FeeRateTooLow {
                received: announced_rate,
                minimum: MIN_FEE_RATE,
            });
        }
        // A full pool that this rate cannot get into is said before any
        // signature is checked: while the pool was full, every refused
        // transaction cost a post-quantum verification for nothing. A returned
        // transaction is admitted even against a full pool, making room out of
        // the cheapest ordinary entries whatever it pays. A penalty that takes
        // the place of another needs no room: the same input, the same policy,
        // one secret and one output make the same size, to the byte.
        let needs_room = replaced.is_none() && self.bytes + size > self.capacity();
        if needs_room
            && self
                .room_for(announced_rate, size, &protected, returned)
                .is_none()
        {
            return Err(MempoolError::FullAndUnderpaid);
        }

        // Full validation: signatures, value conservation, maturity. The height
        // used is that of the next block, since that is where this transaction
        // could get in.
        let mut seen: HashSet<OutPoint> = HashSet::new();
        unconfirmed_relative_lock(tx, &self.created, height, nodes)?;
        let fee = validate::check_transaction(tx, &view, network, height + 1, &mut seen)?;
        let policy = tx.outputs.iter().any(|o| o.scheme == SchemeId::Policy)
            || tx.inputs.iter().any(|i| {
                view.lookup(&i.prev_out)
                    .is_some_and(|e| e.output.scheme == SchemeId::Policy)
            });
        let forfeit = policy
            && tx
                .inputs
                .iter()
                .any(|i| crate::policy::reveals_forfeit(&i.witness));
        let penalty = forfeit
            && tx.inputs.iter().any(|i| {
                view.lookup(&i.prev_out)
                    .is_some_and(|e| crate::policy::spends_by_forfeit(&e.output, &i.witness, nodes))
            });
        // What this node keeps whatever pays more, it still keeps once
        // someone has raised its fee: for 1,000 units of the owner's own
        // money, anyone could otherwise strip it of that protection.
        let local =
            local || replaced.is_some_and(|(_, id)| self.entries.get(&id).is_some_and(|e| e.local));
        let replacements = replaced
            .and_then(|(_, id)| self.entries.get(&id))
            .map_or(0, |e| self.replacements(e).saturating_add(1));
        let registered = crate::names::registration(tx).ok().flatten();
        let entry = MempoolEntry {
            tx: tx.clone(),
            wtxid: tx.wtxid(),
            fee,
            weight,
            size,
            arrival: self.counter,
            local,
            returned,
            policy,
            name: registered.is_some(),
            forfeit,
            penalty,
            replacements: (self.blocks_seen, replacements),
        };

        // --- Abuse: flooding for free.
        let rate = entry.fee_rate();
        if rate < MIN_FEE_RATE {
            return Err(MempoolError::FeeRateTooLow {
                received: rate,
                minimum: MIN_FEE_RATE,
            });
        }

        // --- Abuse: saturating the node's memory.
        if needs_room && !self.make_room(rate, size, &protected, returned) {
            return Err(MempoolError::FullAndUnderpaid);
        }

        // Nothing can refuse the newcomer any more: the penalty it replaces
        // leaves, alone, since nothing in the pool spends it.
        if let Some((_, id)) = replaced {
            if let Some(old) = self.remove(&id) {
                debug_assert_eq!(old.size, size);
                self.remember_outbid(id, old.tx);
            }
        }

        self.counter += 1;
        self.bytes += size;
        if let Some(reg) = registered {
            *self.pending_owned.entry(reg.owner).or_default() += 1;
            self.pending_names
                .insert(crate::names::skeleton(&reg.name), (reg.name, txid));
        }
        for e in &tx.inputs {
            self.committed.insert(e.prev_out, txid);
        }
        // The outputs of this transaction become spendable by its descendants.
        // They are never coinbases: a coinbase does not enter the mempool.
        for (i, output) in tx.outputs.iter().enumerate() {
            self.created.insert(
                OutPoint {
                    txid,
                    index: i as u32,
                },
                UtxoEntry {
                    output: *output,
                    height: height + 1,
                    is_coinbase: false,
                },
            );
        }
        parents.sort_unstable();
        parents.dedup();
        for p in &parents {
            self.children.entry(*p).or_default().push(txid);
            // A parent is no longer a leaf.
            if let Some(e) = self.entries.get(p) {
                self.evictable.remove(&Self::eviction_key(p, e));
            }
        }
        self.parents.insert(txid, parents);
        // --- Children already waiting for it.
        //
        // A parent can arrive after its child: a reorganization undoes the
        // block that had confirmed it, and puts it back here while the child
        // never left. Not linked, the parent passed for a leaf — evictable
        // alone, leaving its child spending outputs that no longer exist.
        let mut adopted: Vec<Hash256> = (0..tx.outputs.len() as u32)
            .filter_map(|index| self.committed.get(&OutPoint { txid, index }).copied())
            .filter(|c| *c != txid && self.entries.contains_key(c))
            .collect();
        adopted.sort_unstable();
        adopted.dedup();
        for c in &adopted {
            let p = self.parents.entry(*c).or_default();
            if !p.contains(&txid) {
                p.push(txid);
            }
        }
        if !local && !returned && adopted.is_empty() {
            self.evictable.insert(Self::eviction_key(&txid, &entry));
        }
        if !adopted.is_empty() {
            self.children.entry(txid).or_default().extend(adopted);
        }
        self.entries.insert(txid, entry);
        if returned {
            self.returned_since.push_back((self.blocks_seen, txid));
            self.returned_at.insert(txid, self.blocks_seen);
        }
        Ok(txid)
    }

    fn eviction_key(txid: &Hash256, e: &MempoolEntry) -> (u64, u64, Hash256) {
        (e.fee_rate(), u64::MAX - e.arrival, *txid)
    }

    /// The transactions to push out so that `size` more bytes fit, for a
    /// newcomer paying `rate`; `None` if it cannot get in. Each one returned
    /// is removed with its descendants by [`Mempool::make_room`].
    ///
    /// Two passes, and in both, what goes out pays at least
    /// [`INCREMENTAL_FEE_RATE`] less than the newcomer:
    ///
    /// 1. **Leaves first**, cheapest first — transactions nothing else in the
    ///    pool depends on. An eviction then takes no chain along: up to
    ///    v0.4.8, evicting a parent removed every descendant with it, and one
    ///    newcomer paying a unit more wiped out whole chains of payments that
    ///    paid as much as it did.
    /// 2. **Then whole packages** — a transaction and all its descendants —
    ///    judged on the rate of the package as a whole, when the leaves are
    ///    not enough. Without this pass, large cheap parents each holding up
    ///    a tiny well-paying child would pin a full pool: the child is too
    ///    dear to push out, and the parent is never a leaf.
    ///
    /// The node's own wallet transactions are never in either pass. The work
    /// is bounded: [`PACKAGE_CANDIDATES`] packages of at most
    /// [`PACKAGE_MAX`] transactions are examined.
    ///
    /// `protected` holds transactions that must never be pushed out — the
    /// newcomer's own in-pool ancestors — and nothing rooted at one of them is
    /// pushed out either (a package root carrying a protected member would
    /// itself be a protected ancestor). When `priority` is set, the newcomer
    /// was put back by a reorganization: it comes in whatever it pays, and the
    /// cheapest ordinary entries make room for it without the usual margin.
    fn room_for(
        &self,
        rate: u64,
        size: usize,
        protected: &HashSet<Hash256>,
        priority: bool,
    ) -> Option<Vec<Hash256>> {
        let need = (self.bytes + size).saturating_sub(self.capacity());
        let mut freed = 0usize;
        let mut out = Vec::new();
        for (r, _, id) in &self.evictable {
            if freed >= need {
                break;
            }
            if !priority && r.saturating_add(INCREMENTAL_FEE_RATE) > rate {
                break;
            }
            if protected.contains(id) {
                continue;
            }
            freed += self.entries[id].size;
            out.push(*id);
        }
        if freed >= need {
            return Some(out);
        }

        // --- 2. Packages.
        let mut candidates: Vec<(u64, u64, Hash256)> = self
            .entries
            .iter()
            .filter(|(id, e)| {
                !e.local
                    && !e.returned
                    && !protected.contains(*id)
                    && self.children.get(*id).is_some_and(|v| !v.is_empty())
                    && (priority || e.fee_rate().saturating_add(INCREMENTAL_FEE_RATE) <= rate)
            })
            .map(|(id, e)| Self::eviction_key(id, e))
            .collect();
        candidates.sort_unstable();
        candidates.truncate(PACKAGE_CANDIDATES);
        let mut packages: Vec<(u64, Hash256, Vec<Hash256>)> = Vec::new();
        for (_, _, id) in candidates {
            let Some(members) = self.descendant_package(&id) else {
                continue;
            };
            let (fee, weight) = members.iter().fold((0u64, 0u64), |(f, w), m| {
                let e = &self.entries[m];
                (f.saturating_add(e.fee.units()), w.saturating_add(e.weight))
            });
            let package_rate = fee.saturating_mul(1000) / weight.max(1);
            if priority || package_rate.saturating_add(INCREMENTAL_FEE_RATE) <= rate {
                packages.push((package_rate, id, members));
            }
        }
        packages.sort_unstable_by_key(|(r, id, _)| (*r, *id));
        let mut taken: HashSet<Hash256> = out.iter().copied().collect();
        for (_, root, members) in packages {
            if freed >= need {
                break;
            }
            let mut added = false;
            for m in members {
                if taken.insert(m) {
                    freed += self.entries[&m].size;
                    added = true;
                }
            }
            if added {
                out.push(root);
            }
        }
        (freed >= need).then_some(out)
    }

    /// A transaction and every descendant of it in the pool; `None` if one of
    /// them is the node's own or put back by a reorganization, or if there are
    /// more than [`PACKAGE_MAX`].
    fn descendant_package(&self, root: &Hash256) -> Option<Vec<Hash256>> {
        let mut members = vec![*root];
        let mut seen: HashSet<Hash256> = HashSet::new();
        seen.insert(*root);
        let mut i = 0;
        while i < members.len() {
            if self
                .entries
                .get(&members[i])
                .is_some_and(|e| e.local || e.returned)
            {
                return None;
            }
            if let Some(children) = self.children.get(&members[i]) {
                for c in children {
                    if seen.insert(*c) {
                        members.push(*c);
                        if members.len() > PACKAGE_MAX {
                            return None;
                        }
                    }
                }
            }
            i += 1;
        }
        Some(members)
    }

    /// Evicts the lowest-paying transactions to make room for `size` bytes.
    ///
    /// Returns `false` if the newcomer does not pay enough more than what
    /// would have to be sacrificed: it is then refused rather than making the
    /// mempool poorer. See [`Mempool::room_for`].
    fn make_room(
        &mut self,
        incoming_rate: u64,
        size: usize,
        protected: &HashSet<Hash256>,
        priority: bool,
    ) -> bool {
        let Some(to_evict) = self.room_for(incoming_rate, size, protected, priority) else {
            return false;
        };
        for id in to_evict {
            // A leaf leaves alone; a package root takes its descendants.
            self.remove(&id);
        }
        self.bytes + size <= self.capacity()
    }

    /// Removes a transaction **and all its descendants**.
    ///
    /// Keeping a child whose parent has disappeared would amount to keeping a
    /// transaction whose inputs no longer exist: invalid, and relayed to the
    /// whole network.
    pub fn remove(&mut self, txid: &Hash256) -> Option<MempoolEntry> {
        // Breadth-first walk of the descendants, to avoid recursion on a deep
        // chain.
        //
        // Membership is tested in a set, not by scanning the vector:
        // `Vec::contains` on each child made removing a chain of n links
        // quadratic — the audit had measured it at n^1.35, and the 64 MiB cap
        // allows chains of several thousand links. With the set, removal is
        // linear again.
        let mut to_remove = vec![*txid];
        let mut seen: HashSet<Hash256> = HashSet::new();
        seen.insert(*txid);
        let mut i = 0;
        while i < to_remove.len() {
            if let Some(children) = self.children.get(&to_remove[i]) {
                for c in children.clone() {
                    if seen.insert(c) {
                        to_remove.push(c);
                    }
                }
            }
            i += 1;
        }

        let mut first = None;
        // The descendants are removed first, the target last, so as to return
        // the requested entry to the caller.
        for id in to_remove.into_iter().rev() {
            if let Some(e) = self.remove_one(&id) {
                if id == *txid {
                    first = Some(e);
                }
            }
        }
        first
    }

    /// Removes a single transaction, without touching its descendants.
    fn remove_one(&mut self, txid: &Hash256) -> Option<MempoolEntry> {
        let e = self.entries.remove(txid)?;
        self.evictable.remove(&Self::eviction_key(txid, &e));
        if e.name {
            if let Ok(Some(reg)) = crate::names::registration(&e.tx) {
                let sk = crate::names::skeleton(&reg.name);
                if self.pending_names.get(&sk).is_some_and(|(_, t)| t == txid) {
                    self.pending_names.remove(&sk);
                }
                if let Some(n) = self.pending_owned.get_mut(&reg.owner) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        self.pending_owned.remove(&reg.owner);
                    }
                }
            }
        }
        self.bytes = self.bytes.saturating_sub(e.size);
        for input in &e.tx.inputs {
            if self.committed.get(&input.prev_out) == Some(txid) {
                self.committed.remove(&input.prev_out);
            }
        }
        for i in 0..e.tx.outputs.len() {
            self.created.remove(&OutPoint {
                txid: *txid,
                index: i as u32,
            });
        }
        if let Some(parents) = self.parents.remove(txid) {
            for p in parents {
                if let Some(v) = self.children.get_mut(&p) {
                    v.retain(|c| c != txid);
                    // A parent left without children becomes a leaf again.
                    if v.is_empty() {
                        if let Some(pe) = self.entries.get(&p) {
                            if !pe.local && !pe.returned {
                                self.evictable.insert(Self::eviction_key(&p, pe));
                            }
                        }
                    }
                }
            }
        }
        self.children.remove(txid);
        Some(e)
    }

    /// Number of direct descendants of a transaction.
    pub fn child_count(&self, txid: &Hash256) -> usize {
        self.children.get(txid).map(|v| v.len()).unwrap_or(0)
    }

    /// Takes the penalty of a sealed channel that this node made from what the
    /// network told it ([`crate::seals::tower`]), at a fee nobody outbids. It
    /// comes in by the door of what a reorganization puts back: somebody
    /// counts on it, and a pool filled for the occasion must not keep it out.
    /// It is not the node's own: no wallet sent it.
    pub fn accept_penalty(
        &mut self,
        penalty: &Transaction,
        utxo: &UtxoSet,
        network: Network,
        height: u64,
    ) -> Result<Hash256, MempoolError> {
        self.accept_with(penalty, utxo, network, height, false, true)
    }

    /// Puts back the transactions of the blocks a reorganization abandoned
    /// (oldest block first, in block order, so that a parent comes before
    /// its children). Those the winning branch already confirmed, or made
    /// impossible, are refused by `accept` and dropped. Returns how many came
    /// back.
    pub fn return_abandoned(
        &mut self,
        blocks: &[crate::block::Block],
        utxo: &UtxoSet,
        network: Network,
        height: u64,
    ) -> usize {
        let mut back = 0;
        let mut own_back = Vec::new();
        for b in blocks {
            // The first transaction of a block is its coinbase: it has no
            // place in a pool.
            for tx in b.transactions.iter().skip(1) {
                // No longer confirmed: announced again, it is worth asking.
                self.recent_confirmed.remove(&tx.txid());
                let local = self.local_confirmed.remove(&tx.txid());
                // These transactions were confirmed a moment ago and the
                // wallets that sent them count on them: they come back through
                // the priority door, which admits them against a full pool by
                // evicting the cheapest ordinary entries, and never pushes
                // them out again. Those the winning branch already carries, or
                // has made impossible, are still refused by `accept_with` (a
                // double spend or a missing input) and dropped.
                if self
                    .accept_with(tx, utxo, network, height, local, true)
                    .is_ok()
                {
                    back += 1;
                    if local {
                        own_back.push(tx.clone());
                    }
                }
            }
        }
        // A payment of this wallet that a reorganization put back is pending
        // again: on disk again, like one just sent (D2-1). With the full
        // list: what is on disk may hold a child of it, and must keep the
        // parent first.
        if !own_back.is_empty() {
            self.hand_to_sink(own_back, true);
        }
        back
    }

    /// What a restart puts back in the pool: first the transactions of the
    /// blocks the node left behind if it came back on another tip (see
    /// [`crate::chain::Chain::abandoned_since`]), through the same door as a
    /// live reorganization; then the pool it saved when it stopped, the
    /// node's own transactions as its own (`own`). Returns how many of each
    /// came back.
    ///
    /// The order matters: a saved payment chained on a transaction of the
    /// left block finds its parent in the pool, instead of being dropped as
    /// spending an output that does not exist.
    pub fn restore_at_startup(
        &mut self,
        abandoned: &[crate::block::Block],
        saved: &[Transaction],
        own: &dyn Fn(&Transaction) -> bool,
        utxo: &UtxoSet,
        network: Network,
        height: u64,
    ) -> (usize, usize) {
        let returned = self.return_abandoned(abandoned, utxo, network, height);
        let restored = self.restore_saved(saved, own, utxo, network, height);
        (returned, restored)
    }

    /// The second step of [`Mempool::restore_at_startup`]: the saved pool, in
    /// its saved order (parents first), the node's own transactions as its
    /// own. Returns how many came back.
    ///
    /// Separate so that a start can restore the saved pool in slices, one
    /// short lock hold each, rather than all of it under one: the signatures
    /// of a full pool take seconds to check, more on a busy machine. The
    /// result is the same pool, in the same order of arrival: a child in a
    /// later slice finds its parent restored by an earlier one. Call
    /// [`Mempool::return_abandoned`] first, as `restore_at_startup` does.
    pub fn restore_saved(
        &mut self,
        saved: &[Transaction],
        own: &dyn Fn(&Transaction) -> bool,
        utxo: &UtxoSet,
        network: Network,
        height: u64,
    ) -> usize {
        let mut restored = 0;
        for tx in saved {
            let ok = if own(tx) {
                self.accept_local(tx, utxo, network, height)
            } else {
                self.accept(tx, utxo, network, height)
            };
            // Already back with its block: it counts as restored.
            if ok.is_ok() || matches!(ok, Err(MempoolError::AlreadyPresent)) {
                restored += 1;
            }
        }
        restored
    }

    /// Removes what a block has just confirmed, or made invalid.
    ///
    /// Two distinct cases: a transaction of the block is now confirmed, and a
    /// mempool transaction that spent the same output is now a double spend.
    /// Both must go.
    ///
    /// A confirmed transaction leaves **alone**: its descendants still waiting
    /// here stay, since what they spend is now a confirmed output. Removing
    /// them with it, as `remove` does, erased every payment chained on change
    /// that did not fit in the same block (load test of 14 October 2026).
    pub fn on_block_connected(&mut self, block: &crate::block::Block) {
        for tx in &block.transactions {
            let txid = tx.txid();
            if self.recent_confirmed.insert(txid) {
                self.recent_order.push_back(txid);
                if self.recent_order.len() > RECENT_CONFIRMED_MAX {
                    if let Some(old) = self.recent_order.pop_front() {
                        self.recent_confirmed.remove(&old);
                    }
                }
            }
            if self.remove_one(&txid).is_some_and(|e| e.local) {
                if self.local_confirmed.len() >= LOCAL_CONFIRMED_MAX {
                    self.local_confirmed.clear();
                }
                self.local_confirmed.insert(txid);
            }
            for input in &tx.inputs {
                if let Some(conflict) = self.committed.get(&input.prev_out).copied() {
                    self.remove(&conflict);
                }
            }
        }
        self.blocks_seen += 1;
        self.end_expired_protection();
    }

    /// A block this node mined has just connected at `height`: what
    /// [`Mempool::on_block_connected`] removes, then the rest revalidated
    /// against the chain it now extends, as for a block received
    /// (`net::Node::integrate`).
    ///
    /// The mining loop used to run the first step alone. A registration that
    /// the block made impossible — its name, or a look-alike, registered in
    /// it by a transaction the pool had evicted meanwhile — stayed in the
    /// pool, went into the next template, and a whole block of work was
    /// refused at the end (campaign 15).
    pub fn on_own_block_connected(
        &mut self,
        block: &crate::block::Block,
        utxo: &UtxoSet,
        network: Network,
        height: u64,
    ) {
        self.on_block_connected(block);
        self.revalidate(utxo, network, height);
    }

    /// Returned entries whose protection has run out become ordinary ones:
    /// evictable like any other, alone as a leaf or with their package.
    fn end_expired_protection(&mut self) {
        while let Some(&(since, txid)) = self.returned_since.front() {
            if self.blocks_seen.saturating_sub(since) < RETURNED_PROTECTION_BLOCKS {
                break;
            }
            self.returned_since.pop_front();
            if self.returned_at.get(&txid) != Some(&since) {
                continue;
            }
            self.returned_at.remove(&txid);
            let Some(e) = self.entries.get_mut(&txid) else {
                continue;
            };
            if !e.returned {
                continue;
            }
            e.returned = false;
            self.protection_ends += 1;
            let leaf = self.children.get(&txid).map_or(true, |v| v.is_empty());
            if !e.local && leaf {
                let key = Self::eviction_key(&txid, e);
                self.evictable.insert(key);
            }
        }
    }

    /// A pool entry built without any check, for measuring the template
    /// and the entry price on pools no signature could fill in a test's time: `parent`, if
    /// given, is spent through its first output.
    #[cfg(test)]
    pub(crate) fn insert_unchecked(
        &mut self,
        k: u64,
        parent: Option<Hash256>,
        fee: u64,
        witness: usize,
    ) -> Hash256 {
        let mut fake = [0u8; 32];
        fake[..8].copy_from_slice(&k.to_le_bytes());
        let prev_out = OutPoint {
            txid: parent.unwrap_or(Hash256(fake)),
            index: 0,
        };
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out,
                witness: crate::tx::Witness {
                    pubkey: Vec::new(),
                    signature: vec![0; witness],
                },
                sequence: u32::MAX,
            }],
            outputs: vec![TxOut {
                value: Amount::from_units(1_000_000),
                scheme: SchemeId::MlDsa87,
                pubkey_hash: Hash256(fake),
            }],
            lock_time: k,
        };
        let txid = tx.txid();
        let weight = tx.weight(WITNESS_DISCOUNT);
        let size = tx.encode().len();
        self.counter += 1;
        self.bytes += size;
        self.committed.insert(prev_out, txid);
        self.created.insert(
            OutPoint { txid, index: 0 },
            UtxoEntry {
                output: tx.outputs[0],
                height: 1,
                is_coinbase: false,
            },
        );
        let parents: Vec<Hash256> = parent.into_iter().collect();
        for p in &parents {
            self.children.entry(*p).or_default().push(txid);
            if let Some(e) = self.entries.get(p) {
                self.evictable.remove(&Self::eviction_key(p, e));
            }
        }
        self.parents.insert(txid, parents);
        let entry = MempoolEntry {
            wtxid: tx.wtxid(),
            tx,
            fee: Amount::from_units(fee),
            weight,
            size,
            arrival: self.counter,
            local: false,
            returned: false,
            policy: false,
            name: false,
            forfeit: false,
            penalty: false,
            replacements: (0, 0),
        };
        self.evictable.insert(Self::eviction_key(&txid, &entry));
        self.entries.insert(txid, entry);
        txid
    }

    /// Candidate transactions for a block, highest-paying first.
    ///
    /// Deterministic order at equal rate: without this, two miners starting
    /// from the same mempool would build different blocks for no reason.
    pub fn select_for_block(&self, max_weight: u64) -> Vec<Transaction> {
        let order = self.block_order(max_weight);
        without_unripe_policy_spends(order, &self.created)
    }

    /// Identifiers to announce to a peer: the start of the block order
    /// (parents before children, best rate first), up to `max_inputs` inputs
    /// in all.
    ///
    /// # Why it exists (0.4.5)
    ///
    /// A transaction was announced once, when it arrived. A peer connected
    /// later, or one that had refused a child because its parent had not
    /// reached it yet, never heard of it again: the load test of 11 October
    /// 2026 saw five transactions wait on the two seeds while the miners
    /// never had them. The node now announces its pool to each new peer, and
    /// again every ten minutes; a peer that already holds a transaction does
    /// not ask for it, so this costs a few identifiers when all is well.
    ///
    /// The bound in inputs, not in transactions, matches what the receiving
    /// peer counts: its budget is debited per input verified
    /// ([`crate::net::TX_BUCKET_MAX`]). Staying well under it means the
    /// answer to the announcement is never taken for a flood.
    ///
    /// A start of a topological order keeps every parent of what it keeps.
    pub fn announcement(&self, max_inputs: u64) -> Vec<Hash256> {
        let mut out = Vec::new();
        let mut inputs = 0u64;
        for e in self.block_order(u64::MAX) {
            inputs += e.tx.inputs.len() as u64;
            if inputs > max_inputs {
                break;
            }
            out.push(e.tx.txid());
        }
        out
    }

    /// Identifiers of the **whole** pool to re-offer a peer, in block order
    /// (parents before children), up to `max_txs`.
    ///
    /// # The defect this closes (0.4.9, lab of 19 October)
    ///
    /// [`Self::announcement`] offers only a prefix bounded by inputs — about a
    /// hundred and thirty transactions. The periodic re-offer kept sending
    /// that same prefix, which a peer already holds, so the rest of a large
    /// pool was never reconciled: a node that connected to a peer holding one
    /// thousand three hundred transactions received one hundred and
    /// forty-five, then nothing, for ever. A miner then mined near-empty
    /// blocks while its peers held thousands of accepted payments.
    ///
    /// The re-offer now covers the whole pool. The receiver bounds its own
    /// intake — it requests within its per-peer budget and queues the rest —
    /// so a full offer is never a flood; a peer that holds a transaction does
    /// not ask for it again.
    pub fn announcement_window(&self, max_txs: usize) -> Vec<Hash256> {
        self.block_order(u64::MAX)
            .into_iter()
            .take(max_txs)
            .map(|e| e.tx.txid())
            .collect()
    }

    /// The order of [`Self::select_for_block`], without copying anything.
    ///
    /// # By package (0.6.6)
    ///
    /// Each step takes the transaction whose **ancestor package** — itself
    /// and its in-pool ancestors not taken yet — pays the best rate, and
    /// takes the whole package, parents first. Ordered by their own rate, a
    /// child paying well for a cheap parent waited until the parent's own
    /// rate came up: under congestion it never did, and a wallet could not
    /// speed up a payment by spending its change at a higher rate (30-hour
    /// test of 0.6.4). Eviction already reasoned on packages
    /// ([`Self::room_for`]); the template now does too.
    ///
    /// # Bounded
    ///
    /// The pool does not bound its chains: 64 MiB hold chains of thousands of
    /// links. The ancestor walk of a transaction stops past
    /// [`BLOCK_PACKAGE_MAX`]; a transaction deeper than that is taken on its
    /// own rate, once its parents are in, as before. Each transaction taken
    /// updates the packages of its descendants within that bound, so the
    /// work is at most `n * BLOCK_PACKAGE_MAX` heap operations, `n log n`
    /// when the pool holds no chains.
    fn block_order(&self, max_weight: u64) -> Vec<&MempoolEntry> {
        // The identifiers come from the map's keys, computed **once**.
        //
        // The previous version called `txid()` — a hash over the whole
        // serialized transaction — inside the comparator, hence O(n log n)
        // times. On a pool full of large transactions, the phase 8b audit
        // measured **3.96 seconds to pick a single transaction**, and that
        // under the node's global lock: everything stopped during that time,
        // on every block template.
        let mut nodes: Vec<(&MempoolEntry, Hash256)> =
            self.entries.iter().map(|(id, e)| (e, *id)).collect();
        // A fixed numbering, so that two miners with the same pool build the
        // same block.
        nodes.sort_unstable_by(|a, b| a.0.arrival.cmp(&b.0.arrival).then(a.1.cmp(&b.1)));
        let n = nodes.len();
        let index: HashMap<Hash256, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, (_, id))| (*id, i))
            .collect();
        let parents: Vec<Vec<usize>> = nodes
            .iter()
            .map(|(_, id)| {
                let mut v: Vec<usize> = self
                    .parents
                    .get(id)
                    .map(|ps| ps.iter().filter_map(|p| index.get(p).copied()).collect())
                    .unwrap_or_default();
                v.sort_unstable();
                v.dedup();
                v
            })
            .collect();

        // --- The ancestors of each transaction, within the bound.
        //
        // `None`: deeper than the bound, taken on its own once its parents
        // are in. An ancestor of a bounded set has a smaller bounded set, so
        // every member of a package has one.
        let mut mark: Vec<usize> = vec![usize::MAX; n];
        let mut ancestors: Vec<Option<Vec<usize>>> = Vec::with_capacity(n);
        for i in 0..n {
            let mut found: Vec<usize> = Vec::new();
            let mut todo: Vec<usize> = parents[i].clone();
            let mut bounded = true;
            while let Some(p) = todo.pop() {
                if mark[p] == i {
                    continue;
                }
                mark[p] = i;
                found.push(p);
                if found.len() > BLOCK_PACKAGE_MAX {
                    bounded = false;
                    break;
                }
                todo.extend(parents[p].iter().copied());
            }
            ancestors.push(bounded.then_some(found));
        }
        // Who counts each transaction in its package.
        let mut counted_by: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut fee: Vec<u64> = Vec::with_capacity(n);
        let mut weight: Vec<u64> = Vec::with_capacity(n);
        for (i, (e, _)) in nodes.iter().enumerate() {
            let (mut f, mut w) = (e.fee.units(), e.weight);
            if let Some(anc) = &ancestors[i] {
                for &a in anc {
                    counted_by[a].push(i);
                    f = f.saturating_add(nodes[a].0.fee.units());
                    w = w.saturating_add(nodes[a].0.weight);
                }
            }
            fee.push(f);
            weight.push(w);
        }
        let rate = |f: u64, w: u64| f.saturating_mul(1000) / w.max(1);

        // Best package rate first; then the oldest, then the smallest id. A
        // package's entry stays in the heap after it changed: it is skipped
        // when its rate is no longer the current one.
        type Candidate = (
            u64,
            std::cmp::Reverse<u64>,
            std::cmp::Reverse<Hash256>,
            usize,
        );
        let candidate = |i: usize, f: u64, w: u64| -> Candidate {
            (
                rate(f, w),
                std::cmp::Reverse(nodes[i].0.arrival),
                std::cmp::Reverse(nodes[i].1),
                i,
            )
        };
        let mut heap: std::collections::BinaryHeap<Candidate> =
            (0..n).map(|i| candidate(i, fee[i], weight[i])).collect();

        let mut chosen: Vec<&MempoolEntry> = Vec::new();
        let mut selected: Vec<bool> = vec![false; n];
        let mut used = 0u64;
        // Transactions deeper than the bound, met before one of their
        // parents, by the parent they wait for.
        let mut waiting: HashMap<usize, Vec<usize>> = HashMap::new();
        while let Some((r, _, _, i)) = heap.pop() {
            if selected[i] || r != rate(fee[i], weight[i]) {
                continue;
            }
            let members: Vec<usize> = match &ancestors[i] {
                Some(anc) => {
                    // --- Topological order: a child never goes before its
                    // parent. A strict ancestor has fewer ancestors, so
                    // sorting on their number puts parents first.
                    let mut m: Vec<usize> = anc.iter().copied().filter(|a| !selected[*a]).collect();
                    m.push(i);
                    m.sort_unstable_by_key(|a| {
                        (ancestors[*a].as_ref().map_or(usize::MAX, Vec::len), *a)
                    });
                    m
                }
                None => {
                    if let Some(p) = parents[i].iter().find(|p| !selected[**p]) {
                        waiting.entry(*p).or_default().push(i);
                        continue;
                    }
                    vec![i]
                }
            };
            if used.saturating_add(weight[i]) > max_weight {
                // Does not fit: it comes back only if a package it belongs
                // to shrinks.
                continue;
            }
            used = used.saturating_add(weight[i]);
            for m in members {
                selected[m] = true;
                chosen.push(nodes[m].0);
                let (f, w) = (nodes[m].0.fee.units(), nodes[m].0.weight);
                for &d in &counted_by[m] {
                    if !selected[d] {
                        fee[d] = fee[d].saturating_sub(f);
                        weight[d] = weight[d].saturating_sub(w);
                        heap.push(candidate(d, fee[d], weight[d]));
                    }
                }
                if let Some(ready) = waiting.remove(&m) {
                    heap.extend(ready.into_iter().map(|d| candidate(d, fee[d], weight[d])));
                }
            }
        }
        chosen
    }

    /// Revalidates the whole mempool against a UTXO set.
    ///
    /// Needed after a reorg: confirmed transactions can become valid again,
    /// and others become impossible.
    pub fn revalidate(&mut self, utxo: &UtxoSet, network: Network, height: u64) {
        // The previous version revalidated each transaction with
        // `check_transaction` against a view where the spent set contained
        // **its own inputs**. Each transaction therefore saw itself as a double
        // spend of itself, and removed itself. Called on every connected block,
        // this function **emptied the pool entirely**: three perfectly valid
        // transactions became zero. Measurement from the phase 8b audit:
        // "before 50, after 0".
        //
        // The pool was therefore permanently empty on a real network, and no
        // transaction ever reached a block other than by being mined within
        // the second following its arrival.
        //
        // What actually changes when a block is connected is not the validity
        // of a signature — the signed hash does not depend on the chain — but
        // the **availability of the inputs** and the **maturity of
        // coinbases**. So we only check that, and cascade to the descendants.
        // It is also much faster: no post-quantum signature is rechecked.
        //
        // First, what is already confirmed leaves on its own, without its
        // descendants: a reorg connects several blocks while only the tip
        // goes through `on_block_connected`. Treated as an orphan below (its
        // inputs are spent: by itself), it took its still-valid children
        // with it. A confirmed transaction is recognized by an output of its
        // own present in the confirmed set.
        let confirmed: Vec<Hash256> = self
            .entries
            .iter()
            .filter(|(id, e)| {
                (0..e.tx.outputs.len() as u32)
                    .any(|index| utxo.get(&OutPoint { txid: **id, index }).is_some())
            })
            .map(|(id, _)| *id)
            .collect();
        for id in confirmed {
            if self.remove_one(&id).is_some_and(|e| e.local) {
                if self.local_confirmed.len() >= LOCAL_CONFIRMED_MAX {
                    self.local_confirmed.clear();
                }
                self.local_confirmed.insert(id);
            }
        }
        // A reorganization can take the tip back below the activation of
        // policies: what creates or spends one was admitted for a next block
        // at the activation height or above, and the next block is below it
        // again. Kept, it would make every miner build an invalid block.
        if !crate::policy::is_active(network, height + 1) {
            let dormant: Vec<Hash256> = self
                .entries
                .iter()
                .filter(|(_, e)| e.policy)
                .map(|(id, _)| *id)
                .collect();
            for id in dormant {
                // `remove` takes the descendants along.
                self.remove(&id);
            }
        }
        // The same for what shows a `Forfeit`, which opens at a height of its
        // own: below it, the next block cannot read the policy.
        if !crate::forfeit::is_active(network, height + 1) {
            let dormant: Vec<Hash256> = self
                .entries
                .iter()
                .filter(|(_, e)| e.forfeit)
                .map(|(id, _)| *id)
                .collect();
            for id in dormant {
                self.remove(&id);
            }
        }
        // The same for names, which open at a height of their own.
        if !crate::names::is_active(network, height + 1) {
            let dormant: Vec<Hash256> = self
                .entries
                .iter()
                .filter(|(_, e)| e.name)
                .map(|(id, _)| *id)
                .collect();
            for id in dormant {
                self.remove(&id);
            }
        }
        // A block may have registered, from another pool, a name this pool
        // still holds a registration of, or a look-alike of it, or filled
        // an owner's quota. What can no longer enter a block leaves.
        let mut by_owner: HashMap<Hash256, Vec<(u64, Hash256)>> = HashMap::new();
        let mut clashing: Vec<Hash256> = Vec::new();
        for (id, e) in &self.entries {
            if !e.name {
                continue;
            }
            match crate::names::registration(&e.tx) {
                Ok(Some(reg)) => {
                    if utxo
                        .name_by_skeleton(&crate::names::skeleton(&reg.name))
                        .is_some()
                    {
                        clashing.push(*id);
                    } else {
                        by_owner
                            .entry(reg.owner)
                            .or_default()
                            .push((e.arrival, *id));
                    }
                }
                _ => clashing.push(*id),
            }
        }
        for (owner, mut pending) in by_owner {
            let room =
                crate::consensus::MAX_NAMES_PER_OWNER.saturating_sub(utxo.names_owned(&owner));
            pending.sort_unstable();
            clashing.extend(pending.into_iter().skip(room).map(|(_, id)| id));
        }
        for id in clashing {
            self.remove(&id);
        }
        loop {
            let mut orphans: Vec<Hash256> = Vec::new();

            for (id, e) in &self.entries {
                for input in &e.tx.inputs {
                    let available = match utxo.get(&input.prev_out) {
                        Some(u) => {
                            // A reorg can make the height *go down*: a mature
                            // coinbase can become immature again.
                            (!u.is_coinbase
                                || height + 1
                                    >= u.height
                                        + crate::consensus::coinbase_maturity_at(network, u.height))
                                && policy_locks_met(u, &input.witness, height)
                        }
                        // Otherwise, the output must come from another
                        // transaction of the pool, still present.
                        None => self.created.get(&input.prev_out).is_some_and(|u| {
                            unconfirmed_lock_free(u, &input.witness)
                                && policy_locks_met(u, &input.witness, height)
                        }),
                    };
                    if !available {
                        orphans.push(*id);
                        break;
                    }
                }
            }

            if orphans.is_empty() {
                return;
            }
            for id in orphans {
                // `remove` already takes the descendants along.
                self.remove(&id);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Transactions waiting for a parent
// ---------------------------------------------------------------------------

/// Orphans kept at most. See [`OrphanPool`].
pub const MAX_ORPHANS: usize = 256;

/// Bytes of orphans kept at most.
pub const MAX_ORPHAN_BYTES: usize = 4 * 1024 * 1024;

/// A larger transaction is not kept as an orphan: payments are a few
/// kilobytes, and the pool must not be filled by a handful of large ones.
pub const MAX_ORPHAN_SIZE: usize = 100 * 1024;

/// How long an orphan waits for its parent.
pub const ORPHAN_EXPIRY: std::time::Duration = std::time::Duration::from_secs(20 * 60);

/// Transactions that arrived before their parent, kept until it comes.
///
/// # The defect this closes
///
/// A payment built on the change of another travels behind it, but not
/// always by the same route: a node can hear of the child from one peer
/// before the parent from another. The child was then refused —
/// "unconfirmed dependency" — and forgotten; the node only heard of it again
/// at the next offer of a peer's pool. In the endurance test, about forty
/// payments waited ten minutes that way, while the blocks went out almost
/// empty; in the lab, the last ones took three minutes to drain.
///
/// Kept here instead, the child is tried again the moment its parent is
/// accepted, or confirmed by a block. Nothing is verified when it is kept —
/// the refusal comes before any signature — and the pool is bounded in count
/// and in bytes; the oldest goes first.
#[derive(Default)]
pub struct OrphanPool {
    by_id: HashMap<Hash256, (Transaction, u64, std::time::Instant, usize)>,
    /// Missing parent -> orphans that spend it.
    by_parent: HashMap<Hash256, Vec<Hash256>>,
    bytes: usize,
}

impl OrphanPool {
    pub fn new() -> OrphanPool {
        OrphanPool::default()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn contains(&self, txid: &Hash256) -> bool {
        self.by_id.contains_key(txid)
    }

    /// Keeps `tx`, received from `peer`. Returns `false` if it is not kept
    /// (too large, or already there).
    pub fn add(&mut self, tx: Transaction, peer: u64, now: std::time::Instant) -> bool {
        let txid = tx.txid();
        let size = tx.encode().len();
        if size > MAX_ORPHAN_SIZE || self.by_id.contains_key(&txid) {
            return false;
        }
        self.expire(now);
        while !self.by_id.is_empty()
            && (self.by_id.len() >= MAX_ORPHANS || self.bytes + size > MAX_ORPHAN_BYTES)
        {
            let oldest = self
                .by_id
                .iter()
                .min_by_key(|(id, (_, _, at, _))| (*at, **id))
                .map(|(id, _)| *id)
                .expect("not empty");
            self.remove(&oldest);
        }
        let mut parents: Vec<Hash256> = tx.inputs.iter().map(|i| i.prev_out.txid).collect();
        parents.sort_unstable();
        parents.dedup();
        for p in parents {
            self.by_parent.entry(p).or_default().push(txid);
        }
        self.bytes += size;
        self.by_id.insert(txid, (tx, peer, now, size));
        true
    }

    /// Takes out the orphans that spend an output of `parent`, oldest first,
    /// with the peer each came from.
    pub fn take_children(&mut self, parent: &Hash256) -> Vec<(Transaction, u64)> {
        let Some(ids) = self.by_parent.remove(parent) else {
            return Vec::new();
        };
        let mut out: Vec<(std::time::Instant, Hash256)> = ids
            .iter()
            .filter_map(|id| self.by_id.get(id).map(|(_, _, at, _)| (*at, *id)))
            .collect();
        out.sort_unstable();
        out.dedup();
        out.into_iter()
            .filter_map(|(_, id)| self.remove(&id))
            .collect()
    }

    /// Drops the orphans older than [`ORPHAN_EXPIRY`].
    pub fn expire(&mut self, now: std::time::Instant) {
        let old: Vec<Hash256> = self
            .by_id
            .iter()
            .filter(|(_, (_, _, at, _))| now.saturating_duration_since(*at) >= ORPHAN_EXPIRY)
            .map(|(id, _)| *id)
            .collect();
        for id in old {
            self.remove(&id);
        }
    }

    /// Drops every orphan received from `peer`.
    pub fn forget_peer(&mut self, peer: u64) {
        let from: Vec<Hash256> = self
            .by_id
            .iter()
            .filter(|(_, (_, p, _, _))| *p == peer)
            .map(|(id, _)| *id)
            .collect();
        for id in from {
            self.remove(&id);
        }
    }

    fn remove(&mut self, txid: &Hash256) -> Option<(Transaction, u64)> {
        let (tx, peer, _, size) = self.by_id.remove(txid)?;
        self.bytes -= size;
        for i in &tx.inputs {
            if let Some(v) = self.by_parent.get_mut(&i.prev_out.txid) {
                v.retain(|c| c != txid);
                if v.is_empty() {
                    self.by_parent.remove(&i.prev_out.txid);
                }
            }
        }
        Some((tx, peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{genesis_block, Chain, GENESIS_TIME};
    use crate::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS};
    use crate::sig::SchemeId;
    use crate::wallet::Wallet;

    const NETWORK: Network = Network::Regtest;
    const ATTEMPTS: u64 = 5_000_000;

    /// A reorganization can put a policy time lock back in the future: the
    /// pool must then let go of the spend, as it does of an immature coinbase.
    /// Reading the age needs no signature check, so placeholder bytes of the
    /// right sizes are enough here.
    #[test]
    fn policy_time_lock_is_rechecked_against_the_tip() {
        use crate::policy::{Policy, Satisfaction};
        let s = SchemeId::MlDsa87;
        let p = Policy::All(vec![
            Policy::Key {
                scheme: s,
                pubkey_hash: Hash256([1; 32]),
            },
            Policy::Older(10),
        ]);
        let spent = UtxoEntry {
            output: p.output(Amount::from_units(100_000)),
            height: 50,
            is_coinbase: false,
        };
        let w = crate::policy::witness(
            &p,
            &Satisfaction::All(vec![
                Satisfaction::Key {
                    pubkey: vec![0; s.pubkey_len()],
                    signature: vec![0; s.sig_len()],
                },
                Satisfaction::Older,
            ]),
        );
        // The next block is at tip + 1: 59 + 1 = 60 = 50 + 10.
        assert!(policy_locks_met(&spent, &w, 59));
        assert!(!policy_locks_met(&spent, &w, 58));
        // A key output has no age to reach.
        let mut plain = spent;
        plain.output.scheme = s;
        assert!(policy_locks_met(&plain, &w, 0));
    }

    /// A few expensive transactions on a quiet network no longer set the
    /// automatic fee: while everything fits in the next block, the floor is
    /// enough. Only a pool fuller than a block asks for more, and the
    /// automatic rate never goes past its cap.
    #[test]
    fn the_automatic_fee_follows_the_next_block_not_the_median() {
        let room = crate::consensus::TARGET_BLOCK_WEIGHT - COINBASE_WEIGHT_RESERVE;
        // Quiet: three transactions, two at an enormous rate. The median of
        // these is 1_000_000; the next block asks for the floor.
        let quiet = vec![(1_000_000, 20_000), (1_000_000, 20_000), (10, 20_000)];
        assert_eq!(next_block_rate(quiet, TYPICAL_TX_WEIGHT), MIN_FEE_RATE);
        assert_eq!(next_block_rate(Vec::new(), TYPICAL_TX_WEIGHT), MIN_FEE_RATE);
        // Full: a block's worth at 50, then more at 30. Getting in means
        // beating the first that no longer fits.
        let n = room / 20_000;
        let mut full: Vec<(u64, u64)> = (0..n).map(|_| (50, 20_000)).collect();
        full.extend((0..10).map(|_| (30, 20_000)));
        assert_eq!(
            next_block_rate(full.clone(), TYPICAL_TX_WEIGHT),
            50 + INCREMENTAL_FEE_RATE
        );
        // Capped: a pool full of enormous rates does not drag the wallet
        // along past the cap.
        let costly: Vec<(u64, u64)> = (0..n + 5).map(|_| (5_000_000, 20_000)).collect();
        assert!(next_block_rate(costly, TYPICAL_TX_WEIGHT) > MAX_AUTOMATIC_FEE_RATE);
        assert_eq!(Mempool::new().automatic_fee_rate(), MIN_FEE_RATE);
        assert_eq!(MAX_AUTOMATIC_FEE_RATE, 100 * MIN_FEE_RATE);
    }

    pub fn funded_chain(w: &mut Wallet, n: u64) -> Chain {
        chain_with_funds(w, n)
    }

    fn chain_with_funds(w: &mut Wallet, n: u64) -> Chain {
        let _ = w.new_address();
        let g = genesis_block(NETWORK);
        let mut c = Chain::new(NETWORK, g);
        for i in 1..=n {
            let a = w.new_address();
            let t = GENESIS_TIME + i * TARGET_BLOCK_SECS;
            let b = c
                .mine_block(a.hash, SchemeId::LamportOts, &[], t, ATTEMPTS)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
        }
        c
    }

    fn transfer(w: &mut Wallet, c: &Chain, fee: u64) -> Transaction {
        let mut dest = Wallet::from_seed([0xbb; 32], NETWORK);
        let a = dest.new_address();
        w.create_transaction(
            &c.utxo,
            c.height(),
            &a,
            Amount::from_units(10_000),
            Amount::from_units(fee),
        )
        .expect("build")
    }

    #[test]
    fn a_valid_transaction_is_accepted() {
        let mut w = Wallet::from_seed([0x01; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 5_000);

        let mut m = Mempool::new();
        let id = m
            .accept(&tx, &c.utxo, NETWORK, c.height())
            .expect("acceptance");
        assert_eq!(id, tx.txid());
        assert_eq!(m.len(), 1);
        assert!(m.contains(&id));
        assert!(m.bytes() > 0);
    }

    #[test]
    fn an_already_present_transaction_is_refused() {
        let mut w = Wallet::from_seed([0x02; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 5_000);

        let mut m = Mempool::new();
        m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();
        assert_eq!(
            m.accept(&tx, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::AlreadyPresent)
        );
    }

    #[test]
    fn a_double_spend_is_refused() {
        let mut w = Wallet::from_seed([0x03; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx1 = transfer(&mut w, &c, 5_000);

        // Build a second transaction consuming the same input.
        let mut tx2 = tx1.clone();
        tx2.lock_time = 42; // changes the txid without changing the inputs

        let mut m = Mempool::new();
        m.accept(&tx1, &c.utxo, NETWORK, c.height()).unwrap();
        assert!(matches!(
            m.accept(&tx2, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::SpendConflict(_))
        ));
    }

    #[test]
    fn an_invalid_signature_is_refused() {
        let mut w = Wallet::from_seed([0x04; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let mut tx = transfer(&mut w, &c, 5_000);
        tx.inputs[0].witness.signature[0] ^= 0x01;

        let mut m = Mempool::new();
        assert!(matches!(
            m.accept(&tx, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::Validation(_))
        ));
        assert!(m.is_empty(), "nothing must remain after a refusal");
    }

    #[test]
    fn a_nonexistent_input_is_refused() {
        let mut w = Wallet::from_seed([0x05; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let mut tx = transfer(&mut w, &c, 5_000);
        tx.inputs[0].prev_out.txid = Hash256([0xee; 32]);

        let mut m = Mempool::new();
        assert!(matches!(
            m.accept(&tx, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::UnconfirmedDependency(_))
        ));
    }

    #[test]
    fn the_fee_rate_is_computed_on_the_weighted_weight() {
        let mut w = Wallet::from_seed([0x06; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 50_000);

        let mut m = Mempool::new();
        let id = m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();
        let e = &m.entries[&id];
        assert!(e.weight > 0);
        assert!(e.fee_rate() > 0);
        // The weighted weight must differ from the raw size: that is the whole
        // point of the witness discount.
        assert_ne!(e.weight, e.size as u64);
    }

    #[test]
    fn selection_orders_by_decreasing_rate() {
        let mut w = Wallet::from_seed([0x07; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 20);
        let mut dest = Wallet::from_seed([0xcc; 32], NETWORK);

        let mut m = Mempool::new();
        let mut expected_rates = Vec::new();
        for fee in [1_000u64, 90_000, 20_000] {
            let a = dest.new_address();
            let tx = w
                .create_transaction(
                    &c.utxo,
                    c.height(),
                    &a,
                    Amount::from_units(10_000),
                    Amount::from_units(fee),
                )
                .expect("build");
            let id = m
                .accept(&tx, &c.utxo, NETWORK, c.height())
                .expect("acceptance");
            expected_rates.push(m.entries[&id].fee_rate());
        }

        let chosen = m.select_for_block(u64::MAX);
        assert_eq!(chosen.len(), 3);
        let rates: Vec<u64> = chosen
            .iter()
            .map(|t| m.entries[&t.txid()].fee_rate())
            .collect();
        let mut sorted = rates.clone();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(rates, sorted, "the highest-paying must go first");
    }

    #[test]
    fn selection_respects_the_maximum_weight() {
        let mut w = Wallet::from_seed([0x08; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 5_000);

        let mut m = Mempool::new();
        m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();
        assert!(m.select_for_block(10).is_empty(), "weight too low");
        assert_eq!(m.select_for_block(u64::MAX).len(), 1);
    }

    #[test]
    fn selection_is_deterministic() {
        let mut w = Wallet::from_seed([0x09; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 20);
        let mut dest = Wallet::from_seed([0xdd; 32], NETWORK);

        let mut m = Mempool::new();
        for _ in 0..4 {
            let a = dest.new_address();
            let tx = w
                .create_transaction(
                    &c.utxo,
                    c.height(),
                    &a,
                    Amount::from_units(10_000),
                    Amount::from_units(5_000),
                )
                .expect("build");
            m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();
        }
        let a: Vec<Hash256> = m
            .select_for_block(u64::MAX)
            .iter()
            .map(|t| t.txid())
            .collect();
        let b: Vec<Hash256> = m
            .select_for_block(u64::MAX)
            .iter()
            .map(|t| t.txid())
            .collect();
        assert_eq!(a, b, "two miners must build the same block");
    }

    #[test]
    fn a_confirmed_block_clears_what_it_contains_from_the_mempool() {
        let mut w = Wallet::from_seed([0x0a; 32], NETWORK);
        let mut c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 5_000);

        let mut m = Mempool::new();
        m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();
        assert_eq!(m.len(), 1);

        let t = c.tip().time + TARGET_BLOCK_SECS;
        let a = w.new_address();
        let b = c
            .mine_block(a.hash, SchemeId::LamportOts, &[tx], t, ATTEMPTS)
            .unwrap();
        c.connect(&b, t + 1).unwrap();
        m.on_block_connected(&b);

        assert!(m.is_empty(), "the confirmed transaction had to leave");
        assert_eq!(m.bytes(), 0);
    }

    #[test]
    fn a_block_also_evicts_competing_double_spends() {
        let mut w = Wallet::from_seed([0x0b; 32], NETWORK);
        let mut c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 5_000);

        // A competing variant enters the mempool.
        let mut m = Mempool::new();
        m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();

        // A block confirms a transaction that consumes the same output under
        // another identifier.
        let mut competitor = tx.clone();
        competitor.lock_time = 7;
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let a = w.new_address();
        let b = c
            .mine_block(a.hash, SchemeId::LamportOts, &[], t, ATTEMPTS)
            .unwrap();
        c.connect(&b, t + 1).unwrap();

        // Simulates the confirmation of the competitor.
        let fake_block = crate::block::Block {
            header: b.header,
            transactions: vec![b.transactions[0].clone(), competitor],
            uncles: vec![],
        };
        m.on_block_connected(&fake_block);
        assert!(m.is_empty(), "the competitor, now invalid, had to leave");
    }

    #[test]
    fn removal_releases_the_committed_outputs() {
        let mut w = Wallet::from_seed([0x0c; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 5_000);

        let mut m = Mempool::new();
        let id = m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();
        assert!(!m.committed.is_empty());
        m.remove(&id);
        assert!(m.committed.is_empty(), "the commitments must be released");
        assert_eq!(m.bytes(), 0);
    }

    #[test]
    fn revalidation_purges_what_has_become_invalid() {
        let mut w = Wallet::from_seed([0x0d; 32], NETWORK);
        let c = chain_with_funds(&mut w, COINBASE_MATURITY + 5);
        let tx = transfer(&mut w, &c, 5_000);

        let mut m = Mempool::new();
        m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();

        // Against an empty UTXO set, nothing holds up anymore.
        m.revalidate(&UtxoSet::new(), NETWORK, c.height());
        assert!(m.is_empty());
    }
}

#[cfg(test)]
mod tests_chains {
    use super::tests::*;
    use super::*;
    use crate::chain::{genesis_block, Chain, GENESIS_TIME};
    use crate::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS};
    use crate::sig::SchemeId;
    use crate::wallet::Wallet;

    const NETWORK: Network = Network::Regtest;
    const ATTEMPTS: u64 = 5_000_000;

    /// The phase 4 limit, lifted.
    #[test]
    fn a_transaction_can_spend_an_output_still_in_the_mempool() {
        let mut w = Wallet::from_seed([0x20; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 10);
        let mut dest = Wallet::from_seed([0x21; 32], NETWORK);
        let mut m = Mempool::new();

        // First spend: the change comes back to the wallet.
        let a1 = dest.new_address();
        let tx1 = w
            .create_transaction(
                &c.utxo,
                c.height(),
                &a1,
                Amount::from_units(100_000),
                Amount::from_units(5_000),
            )
            .expect("first");
        let id1 = m
            .accept(&tx1, &c.utxo, NETWORK, c.height())
            .expect("acceptance 1");

        // Second spend: it consumes the change of the first one, which is not
        // confirmed anywhere yet.
        let change_output = tx1
            .outputs
            .iter()
            .position(|o| w.owns(&o.pubkey_hash))
            .expect("there must be change");
        assert!(
            m.created.contains_key(&OutPoint {
                txid: id1,
                index: change_output as u32
            }),
            "the output must be visible in the mempool view"
        );

        let a2 = dest.new_address();
        let tx2 = w
            .create_transaction(
                &c.utxo,
                c.height(),
                &a2,
                Amount::from_units(100_000),
                Amount::from_units(5_000),
            )
            .expect("second");
        m.accept(&tx2, &c.utxo, NETWORK, c.height())
            .expect("the second spend must go through");
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn removing_a_parent_removes_its_descendants() {
        let mut w = Wallet::from_seed([0x22; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 10);
        let mut dest = Wallet::from_seed([0x23; 32], NETWORK);
        let mut m = Mempool::new();

        let mut ids = Vec::new();
        for _ in 0..3 {
            let a = dest.new_address();
            let tx = w
                .create_transaction(
                    &c.utxo,
                    c.height(),
                    &a,
                    Amount::from_units(100_000),
                    Amount::from_units(5_000),
                )
                .expect("build");
            ids.push(
                m.accept(&tx, &c.utxo, NETWORK, c.height())
                    .expect("acceptance"),
            );
        }
        assert_eq!(m.len(), 3);

        // Removing the first one must take along all the descendants that
        // depend on it.
        m.remove(&ids[0]);
        assert!(
            m.len() < 3,
            "the descendants of a removed transaction must go too"
        );
        assert!(!m.contains(&ids[0]));
    }

    #[test]
    fn selection_always_places_parents_before_children() {
        let mut w = Wallet::from_seed([0x24; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 10);
        let mut dest = Wallet::from_seed([0x25; 32], NETWORK);
        let mut m = Mempool::new();

        let mut arrival_order = Vec::new();
        for _ in 0..4 {
            let a = dest.new_address();
            let tx = w
                .create_transaction(
                    &c.utxo,
                    c.height(),
                    &a,
                    Amount::from_units(100_000),
                    Amount::from_units(5_000),
                )
                .expect("build");
            arrival_order.push(
                m.accept(&tx, &c.utxo, NETWORK, c.height())
                    .expect("acceptance"),
            );
        }

        let chosen = m.select_for_block(u64::MAX);
        let positions: HashMap<Hash256, usize> = chosen
            .iter()
            .enumerate()
            .map(|(i, t)| (t.txid(), i))
            .collect();

        for tx in &chosen {
            let id = tx.txid();
            for e in &tx.inputs {
                if let Some(parent_pos) = positions.get(&e.prev_out.txid) {
                    assert!(
                        *parent_pos < positions[&id],
                        "a child was placed before its parent: the block would be invalid"
                    );
                }
            }
        }
    }

    /// A send from `w` that may spend the change of its pending sends.
    fn spend_with_pending(
        w: &mut Wallet,
        c: &crate::chain::Chain,
        m: &Mempool,
        fee: u64,
    ) -> Transaction {
        let mut dest = Wallet::from_seed([0x26; 32], NETWORK);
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

    /// One mature coin, three sends: each spends the change of the one
    /// before. The announcement keeps the parents before the children, and
    /// a bound in inputs keeps a start of the chain, never a child alone.
    /// A saved pool of parents and children, some of them the node's own:
    /// the transactions in saved order, and which are own.
    fn saved_pool() -> (Chain, Vec<Transaction>, HashSet<Hash256>) {
        let mut w = Wallet::from_seed([0x31; 32], NETWORK);
        // Two mature coins: the later sends can only spend pending change.
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 2);
        let mut m = Mempool::new();
        let mut own = HashSet::new();
        for i in 0..6u64 {
            // Each send may spend the change of the previous ones: children.
            let tx = spend_with_pending(&mut w, &c, &m, 5_000 + 1_000 * i);
            let id = m.accept(&tx, &c.utxo, NETWORK, c.height()).expect("accept");
            if i % 2 == 0 {
                own.insert(id);
            }
        }
        let saved = m.ordered_transactions();
        assert_eq!(saved.len(), 6);
        (c, saved, own)
    }

    /// What tells two pools apart for a restart: entries, order of arrival,
    /// own or not, and the bytes counted.
    fn pool_print(m: &Mempool) -> (Vec<(u64, Hash256, bool)>, usize) {
        let mut v: Vec<(u64, Hash256, bool)> = m
            .entries
            .iter()
            .map(|(id, e)| (e.arrival, *id, e.local))
            .collect();
        v.sort_unstable();
        (v, m.bytes())
    }

    #[test]
    fn restore_in_slices_gives_the_same_pool() {
        let (c, saved, own) = saved_pool();
        let is_own = |t: &Transaction| own.contains(&t.txid());
        let mut whole = Mempool::new();
        let (back, restored) =
            whole.restore_at_startup(&[], &saved, &is_own, &c.utxo, NETWORK, c.height());
        assert_eq!((back, restored), (0, 6));

        let mut sliced = Mempool::new();
        assert_eq!(
            sliced.return_abandoned(&[], &c.utxo, NETWORK, c.height()),
            0
        );
        let mut total = 0;
        for slice in saved.chunks(2) {
            total += sliced.restore_saved(slice, &is_own, &c.utxo, NETWORK, c.height());
        }
        assert_eq!(total, 6);
        assert_eq!(pool_print(&sliced), pool_print(&whole));
        assert_eq!(
            sliced.ordered_local_transactions(),
            whole.ordered_local_transactions()
        );
    }

    #[test]
    fn a_child_in_a_later_slice_finds_its_parent() {
        let (c, saved, _) = saved_pool();
        let mut m = Mempool::new();
        // Children spend the change of earlier sends: some transaction of
        // the second half has its parent in the first.
        let first: HashSet<Hash256> = saved[..3].iter().map(|t| t.txid()).collect();
        assert!(saved[3..]
            .iter()
            .any(|t| t.inputs.iter().any(|i| first.contains(&i.prev_out.txid))));
        assert_eq!(
            m.restore_saved(&saved[..3], &|_| false, &c.utxo, NETWORK, c.height()),
            3
        );
        assert_eq!(
            m.restore_saved(&saved[3..], &|_| false, &c.utxo, NETWORK, c.height()),
            3
        );
        for t in &saved {
            assert!(m.contains(&t.txid()));
        }
    }

    #[test]
    fn the_announcement_keeps_parents_first_and_stays_bounded() {
        let mut w = Wallet::from_seed([0x27; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 1);
        let mut m = Mempool::new();
        let mut ids = Vec::new();
        for k in 0..3u64 {
            // The child pays more than its parent: the best rate first must
            // not put it ahead.
            let tx = spend_with_pending(&mut w, &c, &m, 300 + 100 * k);
            if let Some(parent) = ids.last() {
                assert_eq!(
                    tx.inputs[0].prev_out.txid, *parent,
                    "send {k} spends the change"
                );
            }
            ids.push(
                m.accept(&tx, &c.utxo, NETWORK, c.height())
                    .expect("accepted"),
            );
        }
        assert_eq!(m.announcement(u64::MAX), ids, "parents first");
        assert_eq!(m.announcement(2), ids[..2].to_vec(), "a start of the chain");
        assert!(m.announcement(0).is_empty());
        assert_eq!(m.ancestors_up_to(&ids[2], 10), 2);
        assert_eq!(
            m.ancestors_up_to(&ids[2], 1),
            1,
            "the walk stops at its limit"
        );
    }

    #[test]
    fn the_view_hides_an_output_already_spent_by_the_mempool() {
        let mut w = Wallet::from_seed([0x26; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 10);
        let mut dest = Wallet::from_seed([0x27; 32], NETWORK);
        let mut m = Mempool::new();

        let a = dest.new_address();
        let tx = w
            .create_transaction(
                &c.utxo,
                c.height(),
                &a,
                Amount::from_units(100_000),
                Amount::from_units(5_000),
            )
            .expect("build");
        let consumed = tx.inputs[0].prev_out;
        m.accept(&tx, &c.utxo, NETWORK, c.height())
            .expect("acceptance");

        let view = m.view(&c.utxo);
        assert!(c.utxo.contains(&consumed), "the output is still confirmed");
        assert!(
            view.lookup(&consumed).is_none(),
            "but the view must hide it, otherwise a double spend would be validated"
        );
    }

    #[test]
    fn a_confirmed_block_cleans_up_the_whole_chain() {
        let mut w = Wallet::from_seed([0x28; 32], NETWORK);
        let mut c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 10);
        let mut dest = Wallet::from_seed([0x29; 32], NETWORK);
        let mut m = Mempool::new();

        let mut txs = Vec::new();
        for _ in 0..3 {
            let a = dest.new_address();
            let tx = w
                .create_transaction(
                    &c.utxo,
                    c.height(),
                    &a,
                    Amount::from_units(100_000),
                    Amount::from_units(5_000),
                )
                .expect("build");
            m.accept(&tx, &c.utxo, NETWORK, c.height())
                .expect("acceptance");
            txs.push(tx);
        }

        let selection = m.select_for_block(u64::MAX);
        let t = c.tip().time + crate::consensus::TARGET_BLOCK_SECS;
        let a = w.new_address();
        let block = c
            .mine_block(a.hash, SchemeId::LamportOts, &selection, t, 5_000_000)
            .expect("mining");
        c.connect(&block, t + 1).expect("the block must be valid");
        m.on_block_connected(&block);

        assert!(m.is_empty(), "everything confirmed must leave");
        assert_eq!(m.bytes(), 0);
        assert!(m.created.is_empty(), "no ghost output must remain");
        assert!(m.committed.is_empty());
    }
    /// A block that confirms a parent but has no room for its children keeps
    /// the children waiting: their input is now a confirmed coin.
    ///
    /// Before 0.4.7, confirming a transaction removed it **with all its
    /// descendants**. As soon as the wallet chained payments on its pending
    /// change (0.4.5) and blocks were full, every block that took a parent
    /// without its children erased them: on the load test of 14 October 2026,
    /// 208 of the last 600 payments checked had vanished from every node.
    #[test]
    fn confirming_a_parent_keeps_its_children_waiting() {
        let mut w = Wallet::from_seed([0x2a; 32], NETWORK);
        let mut c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 1);
        let mut m = Mempool::new();
        let mut ids = Vec::new();
        let mut txs = Vec::new();
        for k in 0..3u64 {
            let tx = spend_with_pending(&mut w, &c, &m, 300 + 100 * k);
            ids.push(
                m.accept(&tx, &c.utxo, NETWORK, c.height())
                    .expect("accepted"),
            );
            txs.push(tx);
        }
        // A full block: only the parent fits.
        let t = c.tip().time + crate::consensus::TARGET_BLOCK_SECS;
        let a = w.new_address();
        let block = c
            .mine_block(a.hash, SchemeId::LamportOts, &txs[..1], t, 5_000_000)
            .expect("mining");
        c.connect(&block, t + 1).expect("connect");
        m.on_block_connected(&block);
        m.revalidate(&c.utxo, NETWORK, c.height());

        assert_eq!(m.len(), 2, "the children must still be waiting");
        assert!(!m.contains(&ids[0]));
        assert_eq!(m.announcement(u64::MAX), ids[1..].to_vec());
        assert_eq!(
            m.ancestors_up_to(&ids[2], 10),
            1,
            "only the child remains above"
        );

        // And the next block takes them, in order.
        let next = m.select_for_block(u64::MAX);
        let t = c.tip().time + crate::consensus::TARGET_BLOCK_SECS;
        let block = c
            .mine_block(a.hash, SchemeId::LamportOts, &next, t, 5_000_000)
            .expect("mining");
        c.connect(&block, t + 1).expect("the children are valid");
        m.on_block_connected(&block);
        assert!(m.is_empty());
        assert!(m.created.is_empty() && m.committed.is_empty());
    }
    /// The largest coins pay first; and an amount that would need more coins
    /// than a transaction can carry is refused with a clear reason, not
    /// built into a transaction no block can hold.
    #[test]
    fn selection_takes_the_largest_coins_and_knows_its_limit() {
        let mut w = Wallet::from_seed([0x2f; 32], NETWORK);
        let max = w.max_inputs() as u64;
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + max + 2);
        let coins = w.spendable(&c.utxo, c.height());
        assert!(coins.len() as u64 > max);
        let largest = coins
            .iter()
            .map(|(_, o, _)| o.value.units())
            .max()
            .expect("coins");
        let all: u64 = coins.iter().map(|(_, o, _)| o.value.units()).sum();

        // One coin's worth: the largest one alone.
        let (chosen, _) = w
            .select_coins(&c.utxo, c.height(), largest)
            .expect("selection");
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].1.value.units(), largest);

        // Everything: more coins than one transaction can carry.
        assert_eq!(
            w.select_coins(&c.utxo, c.height(), all).err(),
            Some(crate::wallet::WalletError::TooManyCoins {
                max_inputs: max as usize
            })
        );
        // More than everything: really not enough money.
        assert!(matches!(
            w.select_coins(&c.utxo, c.height(), all + 1),
            Err(crate::wallet::WalletError::InsufficientFunds { .. })
        ));

        // Too many coins, but one pending coin of ours covers it alone: it
        // pays, instead of "too many coins".
        let addr = w.new_address();
        let pending_point = crate::tx::OutPoint {
            txid: crate::hash::Hash256([0x78; 32]),
            index: 0,
        };
        let pending_out = crate::tx::TxOut {
            value: crate::amount::Amount::from_units(all * 2),
            scheme: coins[0].1.scheme,
            pubkey_hash: addr.hash,
        };
        let (chosen, _) = w
            .select_coins_avoiding(
                &c.utxo,
                c.height(),
                all,
                &|_| false,
                &[(pending_point, pending_out)],
            )
            .expect("the pending coin pays");
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].0, pending_point);
    }

    /// When only crumbs are confirmed, one pending coin that covers the
    /// payment alone is preferred to a handful of them; when a confirmed
    /// coin covers it, nothing changes.
    #[test]
    fn one_pending_coin_is_preferred_to_many_confirmed_crumbs() {
        let mut w = Wallet::from_seed([0x31; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 6);
        let coins = w.spendable(&c.utxo, c.height());
        assert!(coins.len() >= 4);
        let smallest = coins.iter().map(|e| e.1.value.units()).min().unwrap();
        let largest = coins.iter().map(|e| e.1.value.units()).max().unwrap();
        // A pending coin of ours (the change of a send waiting for a block),
        // larger than any confirmed one.
        let addr = w.new_address();
        let pending_out = crate::tx::TxOut {
            value: crate::amount::Amount::from_units(largest * 10),
            pubkey_hash: addr.hash,
            scheme: coins[0].1.scheme,
        };
        let pending_point = crate::tx::OutPoint {
            txid: crate::hash::Hash256([0x77; 32]),
            index: 1,
        };
        let pending = [(pending_point, pending_out)];
        // Three crumbs' worth: the pending coin alone.
        let need = smallest.saturating_mul(3).max(largest * 2 + 1);
        let (chosen, total) = w
            .select_coins_avoiding(&c.utxo, c.height(), need, &|_| false, &pending)
            .expect("selection");
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].0, pending_point);
        assert_eq!(total, largest * 10);
        // One confirmed coin's worth: the confirmed coin, as before.
        let (chosen, _) = w
            .select_coins_avoiding(&c.utxo, c.height(), largest, &|_| false, &pending)
            .expect("selection");
        assert_eq!(chosen.len(), 1);
        assert_ne!(chosen[0].0, pending_point);
    }

    /// A payment that only the abandoned block carried comes back to the pool
    /// after a reorganization, instead of vanishing.
    #[test]
    fn a_reorg_puts_the_abandoned_payments_back() {
        let n = crate::consensus::COINBASE_MATURITY + 1;
        let mut w = Wallet::from_seed([0x2c; 32], NETWORK);
        let mut x = funded_chain(&mut w, n);
        // The same chain, built a second time: the competing miner.
        let mut y = funded_chain(&mut Wallet::from_seed([0x2c; 32], NETWORK), n);
        assert_eq!(x.tip_id(), y.tip_id());

        let mut m = Mempool::new();
        let payment = spend_with_pending(&mut w, &x, &m, 300);
        let id = m
            .accept(&payment, &x.utxo, NETWORK, x.height())
            .expect("accepted");

        // This node's block carries the payment.
        let t = x.tip().time + crate::consensus::TARGET_BLOCK_SECS;
        let mut ours = Wallet::from_seed([0x2d; 32], NETWORK);
        let a = ours.new_address();
        let mine = x
            .mine_block(a.hash, SchemeId::LamportOts, &[payment], t, 5_000_000)
            .expect("mining");
        x.connect(&mine, t + 1).expect("connect");
        m.on_block_connected(&mine);
        assert!(!m.contains(&id));

        // The other miner finds two empty blocks: its branch wins.
        let mut theirs = Wallet::from_seed([0x2e; 32], NETWORK);
        let b = theirs.new_address();
        let b1 = y
            .mine_block(b.hash, SchemeId::LamportOts, &[], t, 5_000_000)
            .expect("mining");
        y.connect(&b1, t + 1).expect("connect");
        let t2 = t + crate::consensus::TARGET_BLOCK_SECS;
        let b2 = y
            .mine_block(b.hash, SchemeId::LamportOts, &[], t2, 5_000_000)
            .expect("mining");
        assert!(matches!(
            x.submit(&b1, t2),
            Ok(crate::chain::Accept::SideBranch)
        ));
        assert!(matches!(
            x.submit(&b2, t2 + 1),
            Ok(crate::chain::Accept::Reorganized { depth: 1 })
        ));

        let abandoned = x.take_disconnected();
        assert_eq!(abandoned.len(), 1);
        assert_eq!(
            m.return_abandoned(&abandoned, &x.utxo, NETWORK, x.height()),
            1
        );
        m.revalidate(&x.utxo, NETWORK, x.height());
        assert!(m.contains(&id), "the payment is waiting again");
        assert!(x.take_disconnected().is_empty(), "handed over once");
    }

    /// The same on the path of a reorg, where only `revalidate` runs for the
    /// blocks of the new branch: the confirmed parent leaves, its child stays.
    #[test]
    fn revalidation_keeps_the_children_of_a_confirmed_parent() {
        let mut w = Wallet::from_seed([0x2b; 32], NETWORK);
        let mut c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 1);
        let mut m = Mempool::new();
        let parent = spend_with_pending(&mut w, &c, &m, 300);
        let p = m
            .accept(&parent, &c.utxo, NETWORK, c.height())
            .expect("parent");
        let child = spend_with_pending(&mut w, &c, &m, 400);
        let k = m
            .accept(&child, &c.utxo, NETWORK, c.height())
            .expect("child");
        let t = c.tip().time + crate::consensus::TARGET_BLOCK_SECS;
        let a = w.new_address();
        let block = c
            .mine_block(a.hash, SchemeId::LamportOts, &[parent], t, 5_000_000)
            .expect("mining");
        c.connect(&block, t + 1).expect("connect");
        // No `on_block_connected`: the reorg path.
        m.revalidate(&c.utxo, NETWORK, c.height());
        assert!(!m.contains(&p), "the confirmed parent leaves");
        assert!(m.contains(&k), "its child stays");
        assert_eq!(m.len(), 1);
    }

    // --- A full pool (0.4.9) ---------------------------------------------

    /// The set of evictable transactions is exactly the leaves that are
    /// neither the wallet's own nor put back by a reorganization.
    fn check_evictable(m: &Mempool) {
        let expected: BTreeSet<(u64, u64, Hash256)> = m
            .entries
            .iter()
            .filter(|(id, e)| {
                !e.local && !e.returned && m.children.get(*id).map_or(true, |v| v.is_empty())
            })
            .map(|(id, e)| Mempool::eviction_key(id, e))
            .collect();
        assert_eq!(m.evictable, expected);
    }

    /// One mature coin for `single`, five for `many`, on the same chain.
    fn two_wallets() -> (Wallet, Wallet, Chain) {
        let mut single = Wallet::from_seed([0x51; 32], NETWORK);
        let mut many = Wallet::from_seed([0x52; 32], NETWORK);
        let _ = single.new_address();
        let _ = many.new_address();
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        for i in 1..=COINBASE_MATURITY + 5 {
            let a = if i == 1 {
                single.new_address()
            } else {
                many.new_address()
            };
            let t = GENESIS_TIME + i * TARGET_BLOCK_SECS;
            let b = c
                .mine_block(a.hash, SchemeId::LamportOts, &[], t, ATTEMPTS)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
        }
        (single, many, c)
    }

    fn rate_of(tx: &Transaction, fee: u64) -> u64 {
        fee * 1000 / tx.weight(WITNESS_DISCOUNT)
    }

    /// A rounding difference no longer evicts: the newcomer must pay a clear
    /// margin more than what it pushes out.
    #[test]
    fn a_full_pool_needs_a_clear_margin_to_evict() {
        let (_, mut w, c) = two_wallets();
        let probe = Mempool::new();
        let a = spend_with_pending(&mut w, &c, &probe, 5_000);
        let size = a.encode().len();
        let mut m = Mempool::with_capacity(size * 2 + size / 2);
        let a = m.accept(&a, &c.utxo, NETWORK, c.height()).expect("a");
        let b = spend_with_pending(&mut w, &c, &m, 5_000);
        let b = m.accept(&b, &c.utxo, NETWORK, c.height()).expect("b");
        check_evictable(&m);

        let barely = spend_with_pending(&mut w, &c, &m, 5_001);
        assert_eq!(
            m.accept(&barely, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::FullAndUnderpaid)
        );
        let clearly = spend_with_pending(&mut w, &c, &m, 50_000);
        assert!(rate_of(&clearly, 50_000) >= rate_of(&barely, 5_000) + INCREMENTAL_FEE_RATE);
        let id = m
            .accept(&clearly, &c.utxo, NETWORK, c.height())
            .expect("clearly");
        assert_eq!(m.len(), 2);
        assert!(m.contains(&id));
        assert!(m.contains(&a), "the oldest of two equals stays");
        assert!(!m.contains(&b), "the most recent of two equals goes first");
        check_evictable(&m);
    }

    /// Eviction takes the tip of a chain, never the chain: up to v0.4.8,
    /// pushing out a parent removed every payment chained on its change.
    #[test]
    fn eviction_never_takes_descendants_along() {
        let (mut single, mut many, c) = two_wallets();
        let mut m = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &m, 1_000);
        let parent_size = parent.encode().len();
        let pid = m.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let child = spend_with_pending(&mut single, &c, &m, 1_000);
        assert_eq!(
            child.inputs[0].prev_out.txid, pid,
            "the child spends the change"
        );
        let child_size = child.encode().len();
        let mut m2 = Mempool::with_capacity(parent_size + child_size + child_size / 2);
        m2.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let cid = m2.accept(&child, &c.utxo, NETWORK, c.height()).unwrap();
        check_evictable(&m2);
        assert_eq!(m2.evictable.len(), 1, "only the child is a leaf");

        let rich = spend_with_pending(&mut many, &c, &m2, 200_000);
        let rid = m2.accept(&rich, &c.utxo, NETWORK, c.height()).unwrap();
        assert!(m2.contains(&pid), "the parent stays");
        assert!(!m2.contains(&cid), "the child, a leaf, goes");
        assert!(m2.contains(&rid));
        check_evictable(&m2);

        // The parent is now a leaf, and the next newcomer can push it out.
        let rich2 = spend_with_pending(&mut many, &c, &m2, 200_000);
        m2.accept(&rich2, &c.utxo, NETWORK, c.height()).unwrap();
        assert!(!m2.contains(&pid));
        assert!(m2.contains(&rid));
        check_evictable(&m2);
    }

    /// The node's own wallet sends are never pushed out of its own pool: the
    /// refusal goes to the newcomer, explicitly.
    #[test]
    fn the_wallet_s_own_sends_are_never_evicted_here() {
        let (mut single, mut many, c) = two_wallets();
        let probe = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &probe, 1_000);
        let size = parent.encode().len();
        let mut m = Mempool::with_capacity(size * 2 + size / 2);
        let pid = m
            .accept_local(&parent, &c.utxo, NETWORK, c.height())
            .unwrap();
        let child = spend_with_pending(&mut single, &c, &m, 1_000);
        let cid = m
            .accept_local(&child, &c.utxo, NETWORK, c.height())
            .unwrap();
        check_evictable(&m);
        assert!(m.evictable.is_empty());
        let rich = spend_with_pending(&mut many, &c, &m, 500_000);
        assert_eq!(
            m.accept(&rich, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::FullAndUnderpaid)
        );
        assert!(m.contains(&pid) && m.contains(&cid));
        // A confirmed parent leaves alone; the local child is still protected.
        let block = crate::block::Block {
            header: c.tip(),
            transactions: vec![parent.clone()],
            uncles: Vec::new(),
        };
        m.on_block_connected(&block);
        assert!(m.contains(&cid));
        check_evictable(&m);
        assert!(m.evictable.is_empty());
    }

    /// A newcomer that cannot get into a full pool is refused before its
    /// post-quantum signature is verified: a bad signature that pays too
    /// little is refused as underpaid, not as invalid.
    #[test]
    fn a_hopeless_newcomer_is_refused_before_its_signature_is_checked() {
        let (_, mut w, c) = two_wallets();
        let probe = Mempool::new();
        let a = spend_with_pending(&mut w, &c, &probe, 5_000);
        let size = a.encode().len();
        let mut m = Mempool::with_capacity(size + size / 2);
        m.accept(&a, &c.utxo, NETWORK, c.height()).unwrap();

        let mut cheap = spend_with_pending(&mut w, &c, &m, 5_000);
        cheap.inputs[0].witness.signature[0] ^= 1;
        assert_eq!(
            m.accept(&cheap, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::FullAndUnderpaid)
        );
        let mut rich = spend_with_pending(&mut w, &c, &m, 50_000);
        rich.inputs[0].witness.signature[0] ^= 1;
        let r = m.accept(&rich, &c.utxo, NETWORK, c.height());
        assert!(matches!(r, Err(MempoolError::Validation(_))), "{r:?}");
        assert_eq!(m.len(), 1, "nothing was evicted for an invalid newcomer");
    }

    /// The set of evictable transactions stays exact through accepts,
    /// removals, confirmations and package removals.
    #[test]
    fn the_evictable_set_stays_exact() {
        let (mut single, mut many, c) = two_wallets();
        let mut m = Mempool::new();
        let mut ids = Vec::new();
        for k in 0..4u64 {
            let tx = spend_with_pending(&mut single, &c, &m, 1_000 + k);
            ids.push(m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap());
            check_evictable(&m);
            let tx = spend_with_pending(&mut many, &c, &m, 2_000 + k);
            if k % 2 == 0 {
                ids.push(m.accept_local(&tx, &c.utxo, NETWORK, c.height()).unwrap());
            } else {
                ids.push(m.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap());
            }
            check_evictable(&m);
        }
        m.remove(&ids[2]);
        check_evictable(&m);
        m.remove(&ids[0]);
        check_evictable(&m);
        assert!(m.evictable.len() <= m.len());
    }

    /// Large cheap parents each holding up a dearer child no longer pin a
    /// full pool: the package goes out as a whole when the newcomer pays
    /// clearly more than the package does.
    #[test]
    fn a_cheap_parent_cannot_pin_the_pool_behind_a_dear_child() {
        let (mut single, mut many, c) = two_wallets();
        let mut probe = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &probe, 1_000);
        let pid = probe.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let child = spend_with_pending(&mut single, &c, &probe, 40_000);
        let cid = probe.accept(&child, &c.utxo, NETWORK, c.height()).unwrap();
        let newcomer = spend_with_pending(&mut many, &c, &probe, 30_000);
        // The rates as the pool computes them.
        let (p, ch) = (&probe.entries[&pid], &probe.entries[&cid]);
        let package_rate = (p.fee.units() + ch.fee.units()) * 1000 / (p.weight + ch.weight);
        let r_new = {
            let mut q = Mempool::new();
            let id = q.accept(&newcomer, &c.utxo, NETWORK, c.height()).unwrap();
            q.entries[&id].fee_rate()
        };
        assert!(
            ch.fee_rate() + INCREMENTAL_FEE_RATE > r_new,
            "the child alone is too dear"
        );
        assert!(
            package_rate + INCREMENTAL_FEE_RATE <= r_new,
            "the package is cheaper"
        );

        let (sp, sc) = (parent.encode().len(), child.encode().len());
        let mut m = Mempool::with_capacity(sp + sc + newcomer.encode().len() / 2);
        let pid = m.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let cid = m.accept(&child, &c.utxo, NETWORK, c.height()).unwrap();
        let nid = m
            .accept(&newcomer, &c.utxo, NETWORK, c.height())
            .expect("the package makes room");
        assert!(!m.contains(&pid) && !m.contains(&cid));
        assert!(m.contains(&nid));
        check_evictable(&m);
    }

    // --- Templates by package (0.6.6) -------------------------------------

    /// A cheap parent and the dear child that pays for it go into the block
    /// before a stranger paying more than the parent but less than the two
    /// together, when the block cannot hold all three. On their own rates the
    /// child waited for its parent, and the stranger took the room.
    #[test]
    fn a_dear_child_pays_for_its_cheap_parent_in_the_template() {
        let (mut single, mut many, c) = two_wallets();
        let mut m = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &m, 1_000);
        let pid = m.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let child = spend_with_pending(&mut single, &c, &m, 45_000);
        assert_eq!(child.inputs[0].prev_out.txid, pid);
        let cid = m.accept(&child, &c.utxo, NETWORK, c.height()).unwrap();
        let stranger = spend_with_pending(&mut many, &c, &m, 10_000);
        let sid = m.accept(&stranger, &c.utxo, NETWORK, c.height()).unwrap();
        let (p, ch, st) = (&m.entries[&pid], &m.entries[&cid], &m.entries[&sid]);
        let package = (p.fee.units() + ch.fee.units()) * 1000 / (p.weight + ch.weight);
        assert!(p.fee_rate() < st.fee_rate() && st.fee_rate() < package);
        // Room for the package, not for the stranger beside it.
        let room = p.weight + ch.weight;
        assert!(st.weight <= room, "the stranger alone would fit");
        let chosen: Vec<Hash256> = m.select_for_block(room).iter().map(|t| t.txid()).collect();
        assert_eq!(
            chosen,
            vec![pid, cid],
            "the package goes first, parent first"
        );
        // With room for everything, the package still comes first.
        let all: Vec<Hash256> = m
            .select_for_block(u64::MAX)
            .iter()
            .map(|t| t.txid())
            .collect();
        assert_eq!(all, vec![pid, cid, sid]);
        // Without the child, the parent is the cheapest and the stranger goes
        // first.
        m.remove(&cid);
        let alone: Vec<Hash256> = m
            .select_for_block(u64::MAX)
            .iter()
            .map(|t| t.txid())
            .collect();
        assert_eq!(alone, vec![sid, pid]);
    }

    /// The block order of a pool keeps every parent before its children.
    fn parents_first(m: &Mempool, order: &[Transaction]) {
        let mut seen: HashSet<Hash256> = HashSet::new();
        for tx in order {
            for i in &tx.inputs {
                assert!(
                    !m.contains(&i.prev_out.txid) || seen.contains(&i.prev_out.txid),
                    "a child before its parent"
                );
            }
            seen.insert(tx.txid());
        }
    }

    /// A chain far longer than the bound of a package: the links within the
    /// bound are taken by package, those past it on their own rate once
    /// their parent is in. The order stays topological and within the
    /// weight, and the work stays bounded: the 64 MiB of a pool hold chains
    /// of thousands of links.
    #[test]
    fn a_long_chain_stays_bounded_in_the_template() {
        let mut m = Mempool::new();
        let mut last = None;
        let mut chain = Vec::new();
        let links = 2_000u64;
        for k in 0..links {
            // Cheap links, and a dear one at the end.
            let fee = if k + 1 == links { 50_000_000 } else { 100 };
            let id = m.insert_unchecked(k, last, fee, 4_000);
            chain.push(id);
            last = Some(id);
        }
        // Strangers of a middle rate.
        let mut strangers = HashSet::new();
        for k in 0..20 {
            strangers.insert(m.insert_unchecked(1_000_000 + k, None, 2_000, 4_000));
        }
        let t0 = std::time::Instant::now();
        let order = m.select_for_block(u64::MAX);
        let d = t0.elapsed();
        println!("template of a chain of {links} links: {d:?}");
        assert!(d < std::time::Duration::from_secs(1), "{d:?}");
        assert_eq!(order.len(), m.len(), "everything fits");
        parents_first(&m, &order);
        // The last link lies far past the bound: it does not drag two
        // thousand cheap links ahead of the strangers.
        let head: HashSet<Hash256> = order[..20].iter().map(|t| t.txid()).collect();
        assert_eq!(head, strangers);
        // Within a budget, never more than the budget.
        let one = m.entries[&chain[0]].weight;
        for budget in [one - 1, one, 7 * one + one / 2, 50 * one] {
            let order = m.select_for_block(budget);
            let used: u64 = order.iter().map(|t| m.entries[&t.txid()].weight).sum();
            assert!(used <= budget, "{used} over {budget}");
            parents_first(&m, &order);
        }
    }

    /// A short chain whose last link pays for all the others goes in as one
    /// package, ahead of the strangers.
    #[test]
    fn a_chain_within_the_bound_goes_in_as_one_package() {
        let mut m = Mempool::new();
        let mut last = None;
        let mut chain = Vec::new();
        for k in 0..20u64 {
            let fee = if k == 19 { 5_000_000 } else { 100 };
            let id = m.insert_unchecked(k, last, fee, 4_000);
            chain.push(id);
            last = Some(id);
        }
        for k in 0..20 {
            m.insert_unchecked(1_000_000 + k, None, 2_000, 4_000);
        }
        let order: Vec<Hash256> = m
            .select_for_block(u64::MAX)
            .iter()
            .map(|t| t.txid())
            .collect();
        assert_eq!(order[..20], chain[..]);
    }

    /// A full pool of large transactions, some of them chained, is ordered
    /// well within a second under the node's lock.
    #[test]
    fn a_full_pool_of_large_transactions_is_ordered_quickly() {
        let mut m = Mempool::new();
        let mut k = 0u64;
        // ML-DSA-87 sized witnesses, about 7.4 KB a transaction; every tenth
        // starts a chain of five.
        while m.bytes() < MEMPOOL_MAX_BYTES - 64 * 1024 {
            let mut last = m.insert_unchecked(k, None, 1_000 + k % 997, 7_300);
            k += 1;
            if k % 10 == 0 {
                for _ in 0..5 {
                    last = m.insert_unchecked(k, Some(last), 500 + (k * 7) % 3_000, 7_300);
                    k += 1;
                }
            }
        }
        let t0 = std::time::Instant::now();
        let block = m.select_for_block(MAX_USABLE_WEIGHT);
        let whole = m.select_for_block(u64::MAX);
        let d = t0.elapsed();
        println!(
            "two templates of a pool of {} transactions, {} bytes: {d:?}",
            m.len(),
            m.bytes()
        );
        assert_eq!(whole.len(), m.len());
        assert!(!block.is_empty());
        parents_first(&m, &whole);
        assert!(d < std::time::Duration::from_secs(1), "{d:?}");
        // The entry price of the full pool, what `getmempool` and every
        // send ask for: bounded too.
        let t1 = std::time::Instant::now();
        // Larger than the room left: the pool is full for it.
        let price = m.entry_fee_rate(200_000);
        let e = t1.elapsed();
        let t2 = std::time::Instant::now();
        assert_eq!(m.entry_fee_rate(200_000), price);
        let again = t2.elapsed();
        println!("entry price of the full pool: {price:?} in {e:?}, then {again:?} unchanged");
        // Changed, read again.
        let id = *m.entries.keys().next().unwrap();
        m.remove(&id);
        let fresh = Mempool::entry_fee_rate_uncached(&m, 200_000);
        assert_eq!(m.entry_fee_rate(200_000), fresh);
        assert!(price.is_some_and(|p| p > MIN_FEE_RATE));
        assert!(e < std::time::Duration::from_secs(1), "{e:?}");
    }

    /// A dear parent goes into a block on its own: a child of the cheap
    /// payment under it pays for that payment alone (review of 0.6.6: A at
    /// 300, B at 10, target 100).
    #[test]
    fn a_child_does_not_count_an_ancestor_mined_without_it() {
        let mut probe = Mempool::new();
        let one = probe.insert_unchecked(0, None, 1, 7_300);
        let w = probe.entries[&one].weight;
        let mut m = Mempool::new();
        let a = m.insert_unchecked(1, None, 300 * w / 1000 + 1, 7_300);
        let b = m.insert_unchecked(2, Some(a), 10 * w / 1000 + 1, 7_300);
        let (ea, eb) = (&m.entries[&a], &m.entries[&b]);
        assert!(ea.fee_rate() >= 300 && eb.fee_rate() < 20);
        let (f, wt, n) = m.ancestor_package(&b).unwrap();
        assert!(
            f * 1000 / wt >= 100,
            "the whole package reads above the target"
        );
        assert_eq!(n, 2);
        assert_eq!(
            m.package_below(&b, 100),
            Some((eb.fee.units(), eb.weight, 1)),
            "A goes in without the child"
        );
        // At a target above A's own rate, A is part of what to pay for.
        assert_eq!(m.package_below(&b, 400).map(|p| p.2), Some(2));
        // A chain: C under B under A, A at 300: only B and C count.
        let c = m.insert_unchecked(3, Some(b), 10 * w / 1000 + 1, 7_300);
        assert_eq!(m.package_below(&c, 100).map(|p| p.2), Some(2));
    }

    /// The end of protection of a returned entry that is no leaf changes the
    /// entry price, though nothing else counted changes: the price is read
    /// again (review of 0.6.6).
    #[test]
    fn the_end_of_a_protection_moves_the_entry_price() {
        let mut probe = Mempool::new();
        let one = probe.insert_unchecked(0, None, 100, 7_300);
        let size = probe.entries[&one].size;
        let mut m = Mempool::with_capacity(5 * size);
        // A cheap chain P -> C -> D, P put back by a reorganization; two
        // dear leaves.
        let p = m.insert_unchecked(1, None, 200, 7_300);
        let c = m.insert_unchecked(2, Some(p), 200, 7_300);
        let _d = m.insert_unchecked(3, Some(c), 200, 7_300);
        m.insert_unchecked(4, None, 4_000, 7_300);
        m.insert_unchecked(5, None, 4_000, 7_300);
        m.entries.get_mut(&p).unwrap().returned = true;
        m.returned_since.push_back((m.blocks_seen, p));
        m.returned_at.insert(p, m.blocks_seen);
        // Three entries' worth: the cheap ones free two, a dear one is needed.
        let before = m.entry_fee_rate(3 * size).unwrap();
        assert!(before > 400, "{before}");
        let empty = crate::block::Block {
            header: genesis_block(NETWORK).header,
            transactions: Vec::new(),
            uncles: Vec::new(),
        };
        for _ in 0..RETURNED_PROTECTION_BLOCKS {
            m.on_block_connected(&empty);
        }
        assert!(!m.entries[&p].returned);
        let after = m.entry_fee_rate(3 * size).unwrap();
        assert_eq!(Some(after), m.entry_fee_rate_uncached(3 * size));
        assert!(after < before, "{after} not below {before}");
    }

    // --- The entry price and the priorities (0.6.6) -------------------------

    /// The entry price is the floor while there is room; once the pool is
    /// full, what the cheapest entries ask to be pushed out, read from the
    /// rule that admits: a rate at the price gets in, a unit less does not.
    #[test]
    fn the_entry_price_follows_the_rule_that_admits() {
        let mut probe = Mempool::new();
        let one = probe.insert_unchecked(0, None, 1_000, 7_300);
        let size = probe.entries[&one].size;
        let mut m = Mempool::with_capacity(3 * size);
        assert_eq!(m.entry_fee_rate(size), Some(MIN_FEE_RATE), "empty");
        let ids: Vec<Hash256> = [2_000u64, 5_000, 9_000]
            .iter()
            .enumerate()
            .map(|(k, fee)| m.insert_unchecked(k as u64, None, *fee, 7_300))
            .collect();
        let rates: Vec<u64> = ids.iter().map(|id| m.entries[id].fee_rate()).collect();
        assert_eq!(
            m.entry_fee_rate(0),
            Some(MIN_FEE_RATE),
            "room for nothing more"
        );
        let price = m.entry_fee_rate(size).expect("full, not closed");
        assert_eq!(price, rates[0] + INCREMENTAL_FEE_RATE);
        assert!(m.would_admit(price, size) && !m.would_admit(price - 1, size));
        // Twice the size pushes out the two cheapest.
        assert_eq!(
            m.entry_fee_rate(2 * size),
            Some(rates[1] + INCREMENTAL_FEE_RATE)
        );
        // A pool of the node's own payments lets nothing in.
        for id in &ids {
            let e = m.entries.get_mut(id).unwrap();
            e.local = true;
            let key = Mempool::eviction_key(id, e);
            m.evictable.remove(&key);
        }
        assert_eq!(m.entry_fee_rate(size), None);
        assert_eq!(
            m.priority_fee_rate(Priority::Economy, size),
            Err(NoAutomaticRate::NoRoom)
        );
    }

    /// The automatic rate never goes below the entry price: a full pool of
    /// a few dear entries asks more than the next block, which has room for
    /// them all. Above the cap, no automatic rate is offered.
    #[test]
    fn the_automatic_rate_is_never_below_the_entry_price() {
        let mut probe = Mempool::new();
        let one = probe.insert_unchecked(0, None, 1_000, 7_300);
        let size = probe.entries[&one].size;
        let mut m = Mempool::with_capacity(3 * size);
        for k in 0..3u64 {
            m.insert_unchecked(k, None, 4_000 + k, 7_300);
        }
        let price = m.entry_fee_rate(TYPICAL_TX_WEIGHT as usize).unwrap();
        assert!(price > MIN_FEE_RATE);
        assert_eq!(m.next_block_fee_rate(TYPICAL_TX_WEIGHT), MIN_FEE_RATE);
        assert!(
            m.automatic_fee_rate() >= price,
            "{} < {price}",
            m.automatic_fee_rate()
        );
        for p in Priority::ALL {
            assert!(m.priority_fee_rate(p, size).unwrap() >= m.entry_fee_rate(size).unwrap());
        }

        // Entries paying far above the cap: the price is above it too.
        let mut dear = Mempool::with_capacity(3 * size);
        for k in 0..3u64 {
            dear.insert_unchecked(k, None, 50_000_000, 7_300);
        }
        let entry = dear.entry_fee_rate(size).unwrap();
        assert!(entry > MAX_AUTOMATIC_FEE_RATE);
        for p in Priority::ALL {
            assert_eq!(
                dear.priority_fee_rate(p, size),
                Err(NoAutomaticRate::AboveCap { entry })
            );
        }
        assert_eq!(dear.automatic_fee_rate(), MAX_AUTOMATIC_FEE_RATE);
    }

    /// Three priorities, three increasing rates on a busy pool that is not
    /// full; the normal one is the rate of before, the next block's.
    #[test]
    fn three_priorities_give_increasing_rates() {
        let mut m = Mempool::new();
        assert_eq!(
            m.priority_fee_rate(Priority::Economy, 20_000),
            Ok(MIN_FEE_RATE)
        );
        assert_eq!(
            m.priority_fee_rate(Priority::Normal, 20_000),
            Ok(MIN_FEE_RATE)
        );
        assert_eq!(
            m.priority_fee_rate(Priority::Fast, 20_000),
            Ok(MIN_FEE_RATE + INCREMENTAL_FEE_RATE)
        );
        // More than a block's weight, far from 64 MiB.
        for k in 0..400u64 {
            m.insert_unchecked(k, None, 1_000 + 10 * k, 7_300);
        }
        let next = m
            .next_block_fee_rate(TYPICAL_TX_WEIGHT)
            .clamp(MIN_FEE_RATE, MAX_AUTOMATIC_FEE_RATE);
        assert!(next > MIN_FEE_RATE);
        let rates: Vec<u64> = Priority::ALL
            .iter()
            .map(|p| m.priority_fee_rate(*p, 20_000).unwrap())
            .collect();
        assert_eq!(rates[0], MIN_FEE_RATE);
        assert_eq!(rates[1], next);
        assert_eq!(m.automatic_fee_rate(), next, "the default is unchanged");
        assert!(rates[0] < rates[1] && rates[1] < rates[2], "{rates:?}");
        assert!(rates[2] >= next * 5 / 4);
        assert_eq!(Priority::parse("fast"), Some(Priority::Fast));
        assert_eq!(Priority::parse("urgent"), None);
    }

    /// A parent that comes back after a reorganization finds its child
    /// again: it is no leaf, and cannot be pushed out alone.
    #[test]
    fn a_returning_parent_finds_its_waiting_child() {
        let (mut single, _, mut c) = two_wallets();
        let mut m = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &m, 1_000);
        let pid = m.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let child = spend_with_pending(&mut single, &c, &m, 1_000);
        let cid = m.accept(&child, &c.utxo, NETWORK, c.height()).unwrap();

        // A block confirms the parent alone; the child waits.
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block(
                Hash256([9; 32]),
                SchemeId::LamportOts,
                std::slice::from_ref(&parent),
                t,
                ATTEMPTS,
            )
            .unwrap();
        c.connect(&b, t + 1).unwrap();
        m.on_block_connected(&b);
        assert!(!m.contains(&pid) && m.contains(&cid));
        check_evictable(&m);

        // The block is undone: the parent comes back.
        assert!(c.disconnect());
        assert_eq!(m.return_abandoned(&[b], &c.utxo, NETWORK, c.height()), 1);
        assert!(m.contains(&pid) && m.contains(&cid));
        assert_eq!(m.child_count(&pid), 1, "the child is linked again");
        check_evictable(&m);
        assert!(
            !m.evictable.iter().any(|(_, _, id)| *id == pid),
            "a parent with a child is no leaf"
        );
        // Removing the parent takes the child: nothing left spending outputs
        // that no longer exist.
        m.remove(&pid);
        assert!(!m.contains(&cid));
    }

    /// The wallet's own payment, confirmed then undone by a reorganization,
    /// comes back as the wallet's own.
    #[test]
    fn a_local_payment_stays_local_through_a_reorganization() {
        let (mut single, _, mut c) = two_wallets();
        let mut m = Mempool::new();
        let tx = spend_with_pending(&mut single, &c, &m, 1_000);
        let id = m.accept_local(&tx, &c.utxo, NETWORK, c.height()).unwrap();
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block(
                Hash256([9; 32]),
                SchemeId::LamportOts,
                std::slice::from_ref(&tx),
                t,
                ATTEMPTS,
            )
            .unwrap();
        c.connect(&b, t + 1).unwrap();
        m.on_block_connected(&b);
        assert!(!m.contains(&id));
        assert!(c.disconnect());
        // Back in the pool, it is handed to the sink again: a crash after
        // the reorganization does not forget it (D2-1).
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        m.set_local_sink(Box::new(move |all, _| {
            let all = all.expect("the full list");
            *s.lock().unwrap() = all.iter().map(|t| t.txid()).collect();
            false
        }));
        m.return_abandoned(&[b], &c.utxo, NETWORK, c.height());
        assert!(m.entries[&id].local);
        assert_eq!(*seen.lock().unwrap(), vec![id], "not written again");
        check_evictable(&m);
    }

    /// Challenge after campaign 14, C5-1: each of the wallet's own payments
    /// reaches the sink — the disk — the moment it is accepted, alone: those
    /// before it are written already.
    #[test]
    fn a_local_payment_is_handed_to_the_sink_at_once() {
        use std::sync::{Arc, Mutex};
        let (mut single, _, c) = two_wallets();
        let mut m = Mempool::new();
        let seen: Arc<Mutex<Vec<Vec<Hash256>>>> = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        m.set_local_sink(Box::new(move |all, new| {
            assert!(all.is_none(), "the whole list, for one payment");
            s.lock()
                .unwrap()
                .push(new.iter().map(|t| t.txid()).collect());
            false
        }));
        let first = spend_with_pending(&mut single, &c, &m, 1_000);
        let a = m
            .accept_local(&first, &c.utxo, NETWORK, c.height())
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![vec![a]]);
        let second = spend_with_pending(&mut single, &c, &m, 1_000);
        let b = m
            .accept_local(&second, &c.utxo, NETWORK, c.height())
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![vec![a], vec![b]]);
        // Refused: nothing written. Not the wallet's: nothing written.
        assert!(m
            .accept_local(&second, &c.utxo, NETWORK, c.height())
            .is_err());
        assert_eq!(seen.lock().unwrap().len(), 2);
        assert_eq!(m.ordered_local_transactions().len(), 2);
    }

    /// Under the node's lock, the wallet's pending payments are written once
    /// the lock is let go, and before the caller gets the answer back.
    #[test]
    fn a_local_payment_is_written_once_the_lock_is_let_go() {
        use std::sync::{Arc, Mutex};
        let (mut single, _, c) = two_wallets();
        let lock = Mutex::new(Mempool::new());
        let seen: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        lock.lock().unwrap().set_local_sink(Box::new(move |_, new| {
            s.lock().unwrap().push(new.len());
            false
        }));
        let first = spend_with_pending(&mut single, &c, &lock.lock().unwrap(), 1_000);
        let accepted = writing_after_unlock(|| {
            let mut m = lock.lock().unwrap();
            let r = m.accept_local(&first, &c.utxo, NETWORK, c.height());
            assert!(seen.lock().unwrap().is_empty(), "written under the lock");
            r
        });
        assert!(accepted.is_ok());
        assert_eq!(*seen.lock().unwrap(), vec![1], "not written once let go");
    }

    /// Two sends finishing together may reach the disk in the other order:
    /// whoever comes first writes both, in the order the pool took them, so
    /// a child is never on disk without its parent. The sink gets the full
    /// list when it asked for it, and no payment accepted after that list
    /// was taken is lost with it.
    #[test]
    fn payments_reach_the_sink_in_the_order_the_pool_took_them() {
        use std::sync::{Arc, Mutex};
        type Seen = (Option<Vec<Hash256>>, Vec<Hash256>);
        let (mut single, _, c) = two_wallets();
        let mut m = Mempool::new();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        m.set_local_sink(Box::new(move |all, new| {
            let ids = |v: Vec<Transaction>| v.iter().map(|t| t.txid()).collect::<Vec<_>>();
            let mut seen = s.lock().unwrap();
            seen.push((all.map(ids), ids(new)));
            // The list is asked for after the first write.
            seen.len() == 1
        }));
        let writer = m.local_sink.clone().unwrap();
        // Accepts `n` chained payments as `n` threads would, none of them
        // having written yet.
        let mut send = |m: &mut Mempool, n: usize| -> Vec<Hash256> {
            let before = AFTER_UNLOCK.with(|q| q.borrow_mut().replace(Vec::new()));
            let ids = (0..n)
                .map(|_| {
                    let tx = spend_with_pending(&mut single, &c, m, 1_000);
                    m.accept_local(&tx, &c.utxo, NETWORK, c.height()).unwrap()
                })
                .collect();
            AFTER_UNLOCK.with(|q| *q.borrow_mut() = before);
            ids
        };
        let first = send(&mut m, 2);
        writer.write();
        // The other thread comes second: nothing is left for it to write.
        writer.write();
        assert_eq!(*seen.lock().unwrap(), vec![(None, first.clone())]);
        let next = send(&mut m, 2);
        writer.write();
        let (all, new) = seen.lock().unwrap().pop().unwrap();
        // The list was taken with the third payment; the fourth is beside it.
        let mut listed = all.expect("the full list, asked for");
        listed.sort_unstable();
        let mut expected = vec![first[0], first[1], next[0]];
        expected.sort_unstable();
        assert_eq!(listed, expected);
        assert_eq!(new, next);
        // Asked for once: not again.
        let last = send(&mut m, 1);
        writer.write();
        assert_eq!(seen.lock().unwrap().pop().unwrap(), (None, last));
    }

    /// At a full pool, a child never makes room by evicting the very parent it
    /// depends on: the parent is the cheapest childless leaf, and room is made
    /// before the child is linked to it.
    ///
    /// Before the fix, the parent was pushed out and the child then spent an
    /// output that no longer existed, so the next block template was invalid
    /// (MissingInput).
    #[test]
    fn a_newcomer_never_evicts_its_own_ancestor() {
        let (mut single, _, c) = two_wallets();
        let probe = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &probe, 1_000);
        let psize = parent.encode().len();
        // Room for the parent alone.
        let mut m = Mempool::with_capacity(psize + psize / 2);
        let pid = m.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        // The child pays clearly more than its parent: without the fix, the
        // margin would not save the parent — the richer child would push it
        // out and then spend an output that no longer exists.
        let child = spend_with_pending(&mut single, &c, &m, 40_000);
        assert_eq!(
            child.inputs[0].prev_out.txid, pid,
            "the child spends the parent's change"
        );
        assert_eq!(
            m.accept(&child, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::FullAndUnderpaid),
            "the child cannot get in by evicting the only output it spends"
        );
        assert!(m.contains(&pid), "the parent stays");
        assert_eq!(m.len(), 1);
        check_evictable(&m);
    }

    /// With a cheap unrelated entry present, the newcomer evicts that stranger
    /// rather than its own parent, and the template holds the parent then the
    /// child.
    #[test]
    fn a_newcomer_evicts_a_stranger_before_its_own_ancestor() {
        // `single` holds one coin, so its child is forced to spend its
        // parent's change (a true in-pool ancestor); `many` funds the cheap
        // stranger from one of its larger coins.
        let (mut single, mut many, c) = two_wallets();
        // Sizes learned on a probe pool, then replayed into a bounded one.
        let mut probe = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &probe, 1_000);
        probe.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let child = spend_with_pending(&mut single, &c, &probe, 40_000);
        assert_eq!(
            child.inputs[0].prev_out.txid,
            parent.txid(),
            "the child spends the parent's change"
        );
        let stranger = spend_with_pending(&mut many, &c, &probe, 1_000);
        let (psize, ssize, csize) = (
            parent.encode().len(),
            stranger.encode().len(),
            child.encode().len(),
        );

        // The stranger arrives first, the parent last: at equal fee rate the
        // most recent leaf is the one eviction would take, so without the fix
        // the parent — not the stranger — would be the one pushed out.
        let mut m = Mempool::with_capacity(psize + ssize + csize / 2);
        let sid = m.accept(&stranger, &c.utxo, NETWORK, c.height()).unwrap();
        let pid = m.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        check_evictable(&m);
        let cid = m
            .accept(&child, &c.utxo, NETWORK, c.height())
            .expect("the stranger makes room, not the parent");
        assert!(m.contains(&pid), "the parent stays");
        assert!(m.contains(&cid), "the child gets in");
        assert!(!m.contains(&sid), "the cheap stranger is evicted instead");
        assert!(m.bytes() <= m.capacity(), "the pool stays within bounds");
        check_evictable(&m);

        let template: Vec<Hash256> = m
            .select_for_block(u64::MAX)
            .iter()
            .map(|t| t.txid())
            .collect();
        assert_eq!(
            template,
            vec![pid, cid],
            "parent then child, a valid template"
        );
    }

    /// A reorganization that puts low-fee payments back into a full pool gets
    /// them all back, keeps the pool within bounds, and never lets a later
    /// well-paying newcomer push them out.
    ///
    /// Before the fix, `return_abandoned` re-admitted them through the ordinary
    /// door: a full pool refused them for paying too little, and they vanished
    /// while the wallet still listed them as sent.
    #[test]
    fn a_reorg_returns_payments_into_a_full_pool_and_they_stay() {
        let mut w = Wallet::from_seed([0x61; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 9);

        // Three low-fee payments, as carried by a block a reorg just undid.
        let mut built = Mempool::new();
        let mut payments = Vec::new();
        for _ in 0..3 {
            let tx = spend_with_pending(&mut w, &c, &built, 1_000);
            built.accept(&tx, &c.utxo, NETWORK, c.height()).unwrap();
            payments.push(tx);
        }
        let s = payments[0].encode().len();

        // A pool that four cheap ordinary entries fill.
        let mut m = Mempool::with_capacity(4 * s + s / 2);
        let mut first_filler = None;
        for _ in 0..4 {
            let f = spend_with_pending(&mut w, &c, &m, 1_000);
            m.accept(&f, &c.utxo, NETWORK, c.height()).unwrap();
            first_filler.get_or_insert(f);
        }
        assert_eq!(m.len(), 4);

        // The abandoned block: a transaction in the coinbase slot (which
        // `return_abandoned` skips), then the payments.
        let block = crate::block::Block {
            header: c.tip(),
            transactions: {
                let mut v = vec![first_filler.unwrap()];
                v.extend(payments.iter().cloned());
                v
            },
            uncles: Vec::new(),
        };
        let back = m.return_abandoned(&[block], &c.utxo, NETWORK, c.height());
        assert_eq!(back, 3, "all three payments came back");
        for p in &payments {
            assert!(m.contains(&p.txid()), "a returned payment is waiting");
        }
        assert!(m.bytes() <= m.capacity(), "the pool stayed within bounds");

        // A well-paying newcomer may evict what ordinary entries remain, but
        // never a returned payment.
        let newcomer = spend_with_pending(&mut w, &c, &m, 200_000);
        let _ = m.accept(&newcomer, &c.utxo, NETWORK, c.height());
        for p in &payments {
            assert!(
                m.contains(&p.txid()),
                "the rich newcomer could not push a returned payment out"
            );
        }
        assert!(m.bytes() <= m.capacity());
    }

    /// Finding 13: the protection of a returned transaction lasts a few blocks.
    /// Past them, a newcomer that pays more evicts it like any other entry —
    /// otherwise a miner orphaning its own blocks of minimum-fee transactions
    /// pinned pool space for good.
    #[test]
    fn a_returned_payment_is_protected_only_for_a_few_blocks() {
        let mut w = Wallet::from_seed([0x62; 32], NETWORK);
        let c = funded_chain(&mut w, crate::consensus::COINBASE_MATURITY + 9);
        let mut built = Mempool::new();
        let payment = spend_with_pending(&mut w, &c, &built, 1_000);
        built
            .accept(&payment, &c.utxo, NETWORK, c.height())
            .unwrap();
        let s = payment.encode().len();

        // A pool that holds two entries, filled with cheap ordinary ones.
        let mut m = Mempool::with_capacity(2 * s + s / 2);
        for _ in 0..2 {
            let f = spend_with_pending(&mut w, &c, &m, 1_000);
            m.accept(&f, &c.utxo, NETWORK, c.height()).unwrap();
        }
        let block = |txs: Vec<Transaction>| crate::block::Block {
            header: c.tip(),
            transactions: txs,
            uncles: Vec::new(),
        };
        // Index 0 is the coinbase slot, skipped by `return_abandoned`.
        let abandoned = block(vec![payment.clone(), payment.clone()]);
        assert_eq!(
            m.return_abandoned(&[abandoned], &c.utxo, NETWORK, c.height()),
            1
        );

        // Within its protection: a rich newcomer cannot push it out.
        let rich = spend_with_pending(&mut w, &c, &m, 200_000);
        let _ = m.accept(&rich, &c.utxo, NETWORK, c.height());
        assert!(
            m.contains(&payment.txid()),
            "protected right after the reorg"
        );

        // Some blocks later, it is an ordinary cheap entry.
        for _ in 0..RETURNED_PROTECTION_BLOCKS {
            m.on_block_connected(&block(Vec::new()));
        }
        let richer = spend_with_pending(&mut w, &c, &m, 300_000);
        let _ = m.accept(&richer, &c.utxo, NETWORK, c.height());
        assert!(m.contains(&richer.txid()), "the newcomer got in");
        assert!(
            !m.contains(&payment.txid()),
            "the protection of a returned transaction never ended"
        );
        assert!(m.bytes() <= m.capacity());
    }

    /// A child that arrives before its parent waits for it, and goes in the
    /// moment the parent does.
    #[test]
    fn an_orphan_waits_for_its_parent() {
        let (mut single, _, c) = two_wallets();
        let mut probe = Mempool::new();
        let parent = spend_with_pending(&mut single, &c, &probe, 1_000);
        let pid = probe.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let child = spend_with_pending(&mut single, &c, &probe, 1_000);

        let mut m = Mempool::new();
        let mut orphans = OrphanPool::new();
        assert!(matches!(
            m.accept(&child, &c.utxo, NETWORK, c.height()),
            Err(MempoolError::UnconfirmedDependency(_))
        ));
        let now = std::time::Instant::now();
        assert!(orphans.add(child.clone(), 7, now));
        assert!(!orphans.add(child.clone(), 7, now), "kept once");
        m.accept(&parent, &c.utxo, NETWORK, c.height()).unwrap();
        let waiting = orphans.take_children(&pid);
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].1, 7, "the peer it came from");
        m.accept(&waiting[0].0, &c.utxo, NETWORK, c.height())
            .unwrap();
        assert!(orphans.is_empty());
        assert_eq!(orphans.bytes, 0);
        assert!(orphans.by_parent.is_empty());
    }

    /// Bounded in count, oldest first; expired after a while; forgotten with
    /// the peer that sent them.
    #[test]
    fn the_orphan_pool_stays_bounded() {
        let mut o = OrphanPool::new();
        let t0 = std::time::Instant::now();
        let tx = |n: u32| Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out: OutPoint {
                    txid: Hash256([(n % 251) as u8; 32]),
                    index: n,
                },
                witness: crate::tx::Witness {
                    pubkey: Vec::new(),
                    signature: Vec::new(),
                },
                sequence: 0,
            }],
            outputs: Vec::new(),
            lock_time: 0,
        };
        for n in 0..(MAX_ORPHANS as u32 + 50) {
            assert!(o.add(
                tx(n),
                u64::from(n % 3),
                t0 + std::time::Duration::from_millis(n as u64)
            ));
        }
        assert_eq!(o.len(), MAX_ORPHANS);
        assert!(!o.contains(&tx(0).txid()), "the oldest went first");
        assert!(o.contains(&tx(MAX_ORPHANS as u32 + 49).txid()));
        o.forget_peer(1);
        assert!(o.by_id.values().all(|(_, p, _, _)| *p != 1));
        o.expire(t0 + ORPHAN_EXPIRY + std::time::Duration::from_secs(1));
        assert!(o.is_empty());
        assert_eq!(o.bytes, 0);
        assert!(o.by_parent.is_empty());
    }
}

/// A block this node mines itself cleans the pool as a received block does.
#[cfg(all(test, feature = "mldsa"))]
mod tests_own_block {
    use super::*;
    use crate::block::Block;
    use crate::chain::{genesis_block, Chain, GENESIS_TIME};
    use crate::channel::keys::{ChannelKey, Signer};
    use crate::consensus::{
        COINBASE_MATURITY, NAME_PRICE, TARGET_BLOCK_SECS, TARGET_BLOCK_WEIGHT, WITNESS_DISCOUNT,
    };
    use crate::sig::{self, SchemeId};
    use crate::tx::{TxIn, TxOut, Witness};

    const NET: Network = Network::Regtest;

    fn time_of(h: u64) -> u64 {
        GENESIS_TIME + h * TARGET_BLOCK_SECS
    }

    fn mine(c: &Chain, txs: &[Transaction], miner: Hash256) -> Block {
        c.mine_block(
            miner,
            SchemeId::MlDsa87,
            txs,
            time_of(c.height() + 1),
            50_000_000,
        )
        .expect("mining")
    }

    /// Spends `coins`, all locked to `k`, into `outputs` and a change output
    /// that leaves `rate` units per thousand weight units of fee.
    fn spend(
        k: &ChannelKey,
        c: &Chain,
        coins: &[OutPoint],
        mut outputs: Vec<TxOut>,
        rate: u64,
    ) -> Transaction {
        let me = sig::pubkey_hash(SchemeId::MlDsa87, k.pubkey());
        let total: u64 = coins
            .iter()
            .map(|o| c.utxo.get(o).unwrap().output.value.units())
            .sum();
        let paid: u64 = outputs.iter().map(|o| o.value.units()).sum();
        outputs.push(TxOut {
            value: Amount::from_units(total - paid),
            scheme: SchemeId::MlDsa87,
            pubkey_hash: me,
        });
        let mut tx = Transaction {
            version: 1,
            inputs: coins
                .iter()
                .map(|o| TxIn {
                    prev_out: *o,
                    witness: Witness {
                        pubkey: k.pubkey().to_vec(),
                        signature: vec![0; SchemeId::MlDsa87.sig_len()],
                    },
                    sequence: 0,
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        let fee = tx.weight(WITNESS_DISCOUNT) * rate / 1000 + 1;
        let last = tx.outputs.len() - 1;
        tx.outputs[last].value = Amount::from_units(total - paid - fee);
        for (i, coin) in coins.iter().enumerate() {
            let spent = c.utxo.get(coin).unwrap().output;
            let m = tx.sighash(i as u32, NET, &spent);
            tx.inputs[i].witness.signature = k.sign(&m).unwrap();
        }
        tx
    }

    fn registration(name: &str, owner: Hash256) -> Vec<TxOut> {
        vec![
            TxOut {
                value: Amount::from_units(NAME_PRICE),
                scheme: SchemeId::NameTag,
                pubkey_hash: Hash256(crate::names::encode(name).unwrap()),
            },
            TxOut {
                value: Amount::ZERO,
                scheme: SchemeId::NameKey,
                pubkey_hash: owner,
            },
        ]
    }

    /// Campaign 15: the mining loop cleaned the pool after a block of its own
    /// with `on_block_connected` alone. A look-alike registration the block
    /// made impossible stayed in the pool, and the next block mined from the
    /// pool's own selection was refused after a whole block of work.
    #[test]
    fn a_block_of_our_own_leaves_no_dead_registration_in_the_pool() {
        let k = ChannelKey::from_seed(&[7; 32]);
        let me = sig::pubkey_hash(SchemeId::MlDsa87, k.pubkey());
        let mut c = Chain::new(NET, genesis_block(NET));
        for h in 1..=(COINBASE_MATURITY + 300) {
            let b = mine(&c, &[], me);
            c.connect(&b, time_of(h) + 1).expect("premine");
        }
        // The mature rewards, largest first.
        let mut coins: Vec<(u64, OutPoint)> = c
            .utxo
            .spendable_for(&me, c.height() + 1, NET)
            .into_iter()
            .map(|(o, e)| (e.output.value.units(), o))
            .collect();
        coins.sort();
        coins.reverse();
        let pick = |from: usize, n: usize| -> Vec<OutPoint> {
            coins[from..from + n].iter().map(|(_, o)| *o).collect()
        };

        // R1 registers "alice" with four inputs, the larger of the two
        // registrations; R2 registers its look-alike "al1ce"; N is a plain
        // payment that pays more than R1.
        let r1 = spend(&k, &c, &pick(0, 4), registration("alice", me), 20);
        let r2 = spend(&k, &c, &pick(4, 3), registration("al1ce", me), 60);
        let n = spend(&k, &c, &pick(7, 2), vec![], 40);
        let (s1, s2, sn) = (r1.encode().len(), r2.encode().len(), n.encode().len());
        assert!(s1 > s2);

        // A pool that holds N and R2 together, but not N and R1: a full pool
        // at the scale of a test.
        let mut m = Mempool::with_capacity(sn + s2);

        // 1. R1 is in the pool; the miner takes its template.
        m.accept(&r1, &c.utxo, NET, c.height()).expect("R1");
        let template = m.select_for_block(TARGET_BLOCK_WEIGHT);
        assert_eq!(template.len(), 1);

        // 2. While the round is hashed, N pushes R1 out of the full pool,
        //    then R2 arrives: "alice" is free again in the pool's eyes.
        m.accept(&n, &c.utxo, NET, c.height()).expect("N evicts R1");
        assert!(!m.contains(&r1.txid()), "R1 was evicted");
        m.accept(&r2, &c.utxo, NET, c.height())
            .expect("R2, the look-alike");

        // 3. The round finds its nonce: the block carries R1, connects, and
        //    the pool is cleaned as the mining loop does.
        let b1 = mine(&c, &template, me);
        let h = c.height() + 1;
        c.connect(&b1, time_of(h) + 1)
            .expect("the block with R1 connects");
        m.on_own_block_connected(&b1, &c.utxo, NET, c.height());
        assert!(!m.contains(&r2.txid()), "R2 can no longer connect");

        // 4. The next block, mined from the pool's own selection, connects.
        let next = m.select_for_block(TARGET_BLOCK_WEIGHT);
        let b2 = mine(&c, &next, me);
        let h = c.height() + 1;
        let r = c.connect(&b2, time_of(h) + 1);
        assert!(r.is_ok(), "the next block is refused: {r:?}");
    }
}
