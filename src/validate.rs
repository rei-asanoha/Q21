//! Consensus rules.
//!
//! This file decides what is valid. It is the only place in the project where
//! a mistake does not produce a bug but a chain split: two nodes that do not
//! give the same answer to "is this block valid?" are no longer on the same
//! network.
//!
//! The rules are therefore written one by one, named, and each has its test.
//! None is implicit.
//!
//! # What this module does not do
//!
//! It does not choose between two competing chains: that is the role of
//! [`crate::chain`]. It answers a local question: is this block, in that
//! state, acceptable?

use crate::address::Network;
use crate::amount::Amount;
use crate::block::{Block, BlockError};
use crate::consensus::*;
use crate::emission::block_subsidy;
use crate::names::{self, NameError};
use crate::policy::{self, PolicyError};
use crate::pow::{PowEngine, PowError};
use crate::sig::{self, SchemeId, VerifyError};
use crate::tx::{OutPoint, Transaction, TxError};
use crate::utxo::{UtxoSet, UtxoView};
use std::collections::{HashMap, HashSet};

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ValidationError {
    Structure(BlockError),
    Transaction(TxError),
    ProofOfWork(PowError),

    // --- Chaining ---
    BadHeight {
        expected: u64,
        received: u64,
    },
    BadParent,
    BadDifficulty {
        expected: u32,
        received: u32,
    },

    // --- Timestamp ---
    TimestampTooOld {
        median: u64,
        received: u64,
    },
    TimestampInFuture {
        limit: u64,
        received: u64,
    },
    /// Not strictly after its parent, where [`strict_time_at`] requires it.
    TimestampNotAfterParent {
        parent: u64,
        received: u64,
    },

    // --- Anchors ---
    /// At a height the release anchors, a block other than the anchored one.
    NotTheAnchor {
        height: u64,
    },

    // --- Size ---
    BlockTooLarge {
        max: usize,
        received: usize,
    },

    // --- Value ---
    MissingInput(OutPoint),
    DoubleSpend(OutPoint),
    CoinbaseImmature {
        available_at: u64,
        height: u64,
    },
    ValueNotConserved {
        inputs: u64,
        outputs: u64,
    },
    ExcessiveSubsidy {
        allowed: u64,
        claimed: u64,
    },
    FeeOverflow,

    // --- Uncles ---
    TooManyUncles {
        max: usize,
        received: usize,
    },
    DuplicateUncle(crate::hash::Hash256),
    UncleTooOld {
        age: u64,
        max: u64,
    },
    UncleInFuture,
    OrphanUncle,
    UncleAlreadyClaimed(crate::hash::Hash256),
    UncleIsAncestor,
    UncleProofOfWork(PowError),
    /// The coinbase does not pay the miner announced in the header.
    CoinbaseDoesNotPayMiner,
    /// The coinbase does not pay its share to an included uncle.
    UncleNotRewarded {
        index: usize,
    },

    /// An uncle carries a difficulty different from the one expected at its
    /// height.
    BadUncleDifficulty {
        expected: u32,
        received: u32,
    },
    /// This block would take the cumulative emission beyond the absolute cap.
    CapExceeded {
        cumulative: u64,
        emission: u64,
        cap: u64,
    },
    /// The coinbase does not commit to its height: two blocks could share the
    /// same transaction id.
    CoinbaseWithoutHeight,
    /// A recent block body is missing: impossible to check a rule that depends
    /// on it. We refuse rather than validate blindly.
    IncompleteHistory,

    // --- Signatures ---
    KeyDoesNotMatchLock,
    SchemeForbiddenOnNetwork(SchemeId),
    Signature(VerifyError),

    // --- Dust ---
    /// An output below [`MIN_OUTPUT_VALUE`]: it would occupy the UTXO set of
    /// every node without ever being worth the price of its own spend.
    DustOutput {
        minimum: u64,
        received: u64,
    },

    // --- Policies ---
    /// The spend of a policy output does not satisfy it. Signature failures
    /// inside a policy are reported as [`ValidationError::Signature`], so that
    /// an unavailable scheme keeps excusing the sender the same way.
    Policy(PolicyError),

    // --- Names ---
    /// A name registration breaks a rule of [`crate::names`], or an input
    /// spends a name output.
    Name(NameError),
}

impl ValidationError {
    /// Does the refusal come from **this binary**, which cannot verify the
    /// scheme, rather than from the block?
    ///
    /// `SchemeUnavailable` only covers a scheme **known** to the protocol but
    /// absent from this build (`--no-default-features`). An unknown id does
    /// not pass decoding and remains the sender's fault. When this function
    /// answers, nobody lied and nothing must be penalized or disconnected: it
    /// is the software that is not equipped to judge. The binary refuses to
    /// start in that state outside regtest anyway; this is belt and
    /// suspenders.
    pub fn locally_unverifiable_scheme(&self) -> Option<SchemeId> {
        match self {
            ValidationError::Signature(VerifyError::SchemeUnavailable(s)) => Some(*s),
            _ => None,
        }
    }

    /// Is this refusal about what the block holds, the same on every node and
    /// for good, whatever the clock and wherever the node stands? Only such a
    /// block is remembered as refused (see [`crate::chain::Chain::is_refused`]).
    ///
    /// Every case is named: a new one has to be thought about. `false` for a
    /// body that is not the one of its header (another body may be the good
    /// one), for what the header's place decides (checked again for nothing),
    /// for what this node lacks.
    pub fn is_final(&self) -> bool {
        use ValidationError as V;
        match self {
            V::Structure(_)
            | V::ProofOfWork(_)
            | V::BadHeight { .. }
            | V::BadParent
            | V::BadDifficulty { .. }
            | V::TimestampTooOld { .. }
            | V::TimestampInFuture { .. }
            | V::TimestampNotAfterParent { .. }
            | V::NotTheAnchor { .. }
            | V::BlockTooLarge { .. }
            | V::IncompleteHistory
            | V::Signature(VerifyError::SchemeUnavailable(_)) => false,
            V::Transaction(_)
            | V::MissingInput(_)
            | V::DoubleSpend(_)
            | V::CoinbaseImmature { .. }
            | V::ValueNotConserved { .. }
            | V::ExcessiveSubsidy { .. }
            | V::FeeOverflow
            | V::TooManyUncles { .. }
            | V::DuplicateUncle(_)
            | V::UncleTooOld { .. }
            | V::UncleInFuture
            | V::OrphanUncle
            | V::UncleAlreadyClaimed(_)
            | V::UncleIsAncestor
            | V::UncleProofOfWork(_)
            | V::CoinbaseDoesNotPayMiner
            | V::UncleNotRewarded { .. }
            | V::BadUncleDifficulty { .. }
            | V::CapExceeded { .. }
            | V::CoinbaseWithoutHeight
            | V::KeyDoesNotMatchLock
            | V::SchemeForbiddenOnNetwork(_)
            | V::Signature(_)
            | V::DustOutput { .. }
            | V::Policy(_)
            | V::Name(_) => true,
        }
    }
}

impl From<BlockError> for ValidationError {
    fn from(e: BlockError) -> Self {
        ValidationError::Structure(e)
    }
}
impl From<TxError> for ValidationError {
    fn from(e: TxError) -> Self {
        ValidationError::Transaction(e)
    }
}
impl From<PowError> for ValidationError {
    fn from(e: PowError) -> Self {
        ValidationError::ProofOfWork(e)
    }
}

// ---------------------------------------------------------------------------
// Block time strictly after the parent
// ---------------------------------------------------------------------------

/// The height from which a block's timestamp must be strictly greater than
/// its parent's on `network` ([`STRICT_TIME_ACTIVATION_TESTNET`] and the
/// others). `u64::MAX`: never. An audit build's tests may move it on regtest.
pub fn strict_time_activation(network: Network) -> u64 {
    #[cfg(feature = "audit")]
    if let Some(h) = audit_rules::strict_time(network) {
        return h;
    }
    match network {
        Network::Mainnet => STRICT_TIME_ACTIVATION_MAINNET,
        Network::Testnet => STRICT_TIME_ACTIVATION_TESTNET,
        Network::Regtest => STRICT_TIME_ACTIVATION_REGTEST,
    }
}

/// Must a block at `height` on `network` be dated strictly after its parent?
pub fn strict_time_at(network: Network, height: u64) -> bool {
    height >= strict_time_activation(network)
}

/// The rule itself, shared by a block's validation and a header's check.
pub fn check_after_parent(
    network: Network,
    height: u64,
    parent_time: Option<u64>,
    time: u64,
) -> Result<(), ValidationError> {
    match parent_time {
        Some(parent) if strict_time_at(network, height) && time <= parent => {
            Err(ValidationError::TimestampNotAfterParent {
                parent,
                received: time,
            })
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Anchors
// ---------------------------------------------------------------------------

/// Blocks of the real chain this release vouches for: at each height, the
/// one block id a chain may carry there.
///
/// # Why
///
/// A node that starts for the first time knows nothing of the chain, and
/// trusts the one with the most work its peers show it. A peer alone with it
/// for its first hour could hand it a cheap chain of its own, which finality
/// then bound for good; and a false branch deeper than the undo window could
/// never be left. An anchored height closes both: no chain without the
/// anchored block there can pass it, and finality never binds below the last
/// anchor (see [`crate::chain::Chain::finality_binds`]).
///
/// One every thousand blocks, closer than the undo window (1,008 blocks): a
/// node misled between two anchors can always come back to the real chain.
/// Above the last one, its first hour is what protects it (see
/// [`crate::chain::FINALITY_HOLD_SECS`]). So they are brought forward at each
/// release: `tests/testnet_anchors.rs` fails when the last one is more than
/// [`MAX_ANCHOR_AGE`] blocks below [`RELEASE_HEIGHT_TESTNET`].
///
/// The ids are those of the testnet's own blocks, read on two nodes when the
/// release was prepared, each buried below the undo window; the same test
/// rebuilds each id from its header and checks its work.
pub const ANCHORS_TESTNET: &[(u64, &str)] = &[
    (
        1_000,
        "ff33881b6fb3a68cb5e1b8eef37eb995a492bcf94ca3a85b703cd964aed027ca",
    ),
    (
        2_000,
        "627b819a12bc8351b9139b28cb4b0f9a59596e86f1bc9da4f2c460022325c7f4",
    ),
    (
        2_500,
        "104b317dfbad96fbe0ba616b708c519faeade0dd13b3520fd69e3ba9f593ac26",
    ),
    (
        3_000,
        "7a12e78633c437972381f307cb2e063d5cc119b90157afdb79f2a926636fa2c4",
    ),
    (
        4_000,
        "fa7f43c5e9124bd4a0ab4ae8aa93d6547800f5de82e3efcd99f81ff2331c79b4",
    ),
    (
        5_000,
        "e5f33ab0bc15f5d7b159cceda8b50526e46cf52983c4f08b868fa6e037fcd5db",
    ),
    (
        6_000,
        "41dd874cdad117de3bf3f5164686cac187a22ff9b6bf37b1ec9ec189ad6dc91b",
    ),
    (
        7_000,
        "c7e4077b0e2dbcca3aa1c0a89bcff8f35e01840eeaecdb7c7ad8f9ed60d7001f",
    ),
    (
        8_000,
        "607cc73265ff2968937bd3f2ca5bbdc9c1031b0fc68416a05eba4bcd68b1a028",
    ),
    (
        9_000,
        "10d234ff5c0c74c581df067e3ece5ca7d2a3be5904be5b39123c6ce20d45ba1c",
    ),
    (
        10_000,
        "356a2fe68b3d560da0f34823dea2a3b4a32ebad3f427fa87bea096ae0b10ab0e",
    ),
    (
        11_000,
        "d18e65654e2462143650f4fcd2e80c3a6265e2d49a15d44a6c1bcf2db8605b35",
    ),
    (
        12_000,
        "0c769be034a3244cc12e7d042162ff031f16995d4841aa984bc32af6a484e361",
    ),
    (
        13_000,
        "f7317b57f488504b5481fbe881b8bf65b10d1aa6030ef5c15c54e050eb8603d4",
    ),
    (
        14_000,
        "1d1754a92bc404c0837ba4822a7c57521d019384e457b1e2559cb074cc83ea62",
    ),
];

/// Where the testnet was when this release was prepared. Set with the anchors
/// above.
pub const RELEASE_HEIGHT_TESTNET: u64 = 15_209;

/// How many blocks of the network's past a release may leave unanchored: two
/// steps of a thousand, less than three days.
pub const MAX_ANCHOR_AGE: u64 = 2_000;

/// The anchors of `network`, as heights and block ids, lowest first.
pub fn anchors(network: Network) -> Vec<(u64, crate::hash::Hash256)> {
    #[cfg(feature = "audit")]
    if let Some(v) = audit_rules::anchors(network) {
        return v;
    }
    // Parsed once: the table is read at every header checked.
    static TESTNET: std::sync::OnceLock<Vec<(u64, crate::hash::Hash256)>> =
        std::sync::OnceLock::new();
    match network {
        Network::Testnet => TESTNET
            .get_or_init(|| {
                ANCHORS_TESTNET
                    .iter()
                    .map(|(h, id)| {
                        (
                            *h,
                            crate::hash::Hash256::from_hex(id).expect("an anchor is a block id"),
                        )
                    })
                    .collect()
            })
            .clone(),
        Network::Mainnet | Network::Regtest => Vec::new(),
    }
}

/// The highest anchored height of `network`, 0 without anchors.
pub fn last_anchor_height(network: Network) -> u64 {
    anchors(network).last().map_or(0, |(h, _)| *h)
}

/// A block at an anchored height must be the anchored block.
pub fn check_anchor(
    network: Network,
    height: u64,
    id: &crate::hash::Hash256,
) -> Result<(), ValidationError> {
    match anchors(network).iter().find(|(h, _)| *h == height) {
        Some((_, expected)) if expected != id => Err(ValidationError::NotTheAnchor { height }),
        _ => Ok(()),
    }
}

/// Moves the strict block time activation of regtest or testnet for this
/// process. Audit builds only, never mainnet; set once per process and
/// network.
#[cfg(feature = "audit")]
pub fn audit_set_strict_time_activation(network: Network, height: u64) {
    audit_rules::set_strict_time(network, height);
}

/// Replaces the anchors of regtest for this process. Audit builds only.
#[cfg(feature = "audit")]
pub fn audit_set_anchors(network: Network, anchors: Vec<(u64, crate::hash::Hash256)>) {
    audit_rules::set_anchors(network, anchors);
}

#[cfg(feature = "audit")]
mod audit_rules {
    use crate::address::Network;
    use crate::hash::Hash256;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    static STRICT_TESTNET: AtomicU64 = AtomicU64::new(0);
    static STRICT_REGTEST: AtomicU64 = AtomicU64::new(0);
    static ANCHORS_REGTEST: Mutex<Option<Vec<(u64, Hash256)>>> = Mutex::new(None);

    fn slot(network: Network) -> Option<&'static AtomicU64> {
        match network {
            Network::Mainnet => None,
            Network::Testnet => Some(&STRICT_TESTNET),
            Network::Regtest => Some(&STRICT_REGTEST),
        }
    }

    pub fn strict_time(network: Network) -> Option<u64> {
        match slot(network)?.load(Ordering::SeqCst) {
            0 => None,
            h => Some(h),
        }
    }

    pub fn set_strict_time(network: Network, height: u64) {
        assert!(height >= 1, "the genesis has no parent");
        let slot = slot(network).expect("mainnet keeps its rule");
        match slot.compare_exchange(0, height, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => {}
            Err(h) if h == height => {}
            Err(h) => panic!("{network:?} strict time already moved to {h}, not {height}"),
        }
    }

    pub fn anchors(network: Network) -> Option<Vec<(u64, Hash256)>> {
        match network {
            Network::Regtest => ANCHORS_REGTEST.lock().unwrap().clone(),
            _ => None,
        }
    }

    pub fn set_anchors(network: Network, anchors: Vec<(u64, Hash256)>) {
        assert!(network == Network::Regtest, "only regtest's anchors move");
        *ANCHORS_REGTEST.lock().unwrap() = Some(anchors);
    }
}

/// Context needed to validate a block: what the chain already knows.
pub struct BlockContext<'a> {
    pub network: Network,
    pub height: u64,
    pub prev_id: crate::hash::Hash256,
    /// Timestamps of the last `MEDIAN_TIME_SPAN` blocks, in any order.
    pub recent_times: &'a [u64],
    /// The parent's timestamp: a block must come strictly after it from the
    /// height [`strict_time_at`] says. `None` for the genesis.
    pub parent_time: Option<u64>,
    pub expected_bits: u32,
    /// Current time, injected rather than read: a consensus that calls the
    /// system clock cannot be tested deterministically.
    pub now: u64,
    /// Ids of the recent ancestors, from the parent backward.
    ///
    /// Used to check that an uncle does attach to the current branch and that
    /// it is not already part of it.
    pub ancestors: &'a [crate::hash::Hash256],
    /// Uncles already claimed by recent blocks.
    ///
    /// Without this check, two successive blocks could collect the reward for
    /// the same orphaned work twice.
    pub claimed_uncles: &'a HashSet<crate::hash::Hash256>,
    /// Expected difficulty for a child of each recent ancestor.
    ///
    /// An uncle is the sibling of a block of the active chain: it must carry
    /// the same difficulty as that block. Without this check, an uncle's proof
    /// of work was checked against `header.bits`, a field its author fills
    /// in, hence against a target of its choosing. Crafting an uncle then cost
    /// no computation at all.
    pub uncle_expected_bits: &'a HashMap<crate::hash::Hash256, u32>,
    /// Total already issued before this block, in units.
    ///
    /// Used for the last line of defense: no block can take the cumulative
    /// emission beyond [`MAX_SUPPLY`]. This rule depends on no schedule, no
    /// subsidy and no uncle: it holds even if everything else is wrong.
    pub cumulative_issued: u64,
}

/// Uncle-related rewards, in indivisible units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UncleRewards {
    /// Share paid to each uncle miner, **taken from the subsidy**.
    pub per_uncle: u64,
    /// What remains for the block's miner, excluding fees.
    pub miner_share: u64,
}

/// Computes the split of the subsidy between the miner and the uncles.
///
/// # The invariant this function carries
///
/// `miner_share + n_uncles * per_uncle == subsidy(height)`, always.
///
/// The previous version **added** the uncle shares to the subsidy, plus an
/// inclusion bonus. A block could therefore issue 210% of its subsidy, and the
/// maximum emission of the protocol reached 44,099,999 Q21 for an announced
/// cap of 21,000,001. A cap that a consensus rule can exceed is not a cap.
pub fn uncle_rewards(height: u64, n_uncles: usize) -> UncleRewards {
    let base = block_subsidy(height).units();
    let per_uncle = base / 100 * UNCLE_REWARD_PCT;
    // `saturating` out of caution: `n_uncles` is already bounded by MAX_UNCLES
    // upstream, but this function is public and must not depend on the order
    // of its caller's checks.
    let paid_out = per_uncle.saturating_mul(n_uncles as u64);
    UncleRewards {
        per_uncle,
        miner_share: base.saturating_sub(paid_out),
    }
}

/// Checks the uncles attached to a block.
///
/// Each rule answers a specific cheat, named in a comment. An uncle is real
/// work that lost a propagation race: we pay for it, but we check that it is
/// what it claims to be.
pub fn check_uncles<E: PowEngine>(
    block: &Block,
    ctx: &BlockContext<'_>,
    pow: &E,
) -> Result<(), ValidationError> {
    if block.uncles.len() > MAX_UNCLES {
        return Err(ValidationError::TooManyUncles {
            max: MAX_UNCLES,
            received: block.uncles.len(),
        });
    }

    let mut seen: HashSet<crate::hash::Hash256> = HashSet::new();
    let ancestors: HashSet<crate::hash::Hash256> = ctx.ancestors.iter().copied().collect();

    for uncle in &block.uncles {
        let id = uncle.block_id();

        // Cheat: including the same uncle twice in a block.
        if !seen.insert(id) {
            return Err(ValidationError::DuplicateUncle(id));
        }

        // Cheat: collecting work already paid to a previous block.
        if ctx.claimed_uncles.contains(&id) {
            return Err(ValidationError::UncleAlreadyClaimed(id));
        }

        // Cheat: presenting an ancestor of the main chain as an orphan, and
        // getting paid a second time for the same block.
        if ancestors.contains(&id) {
            return Err(ValidationError::UncleIsAncestor);
        }

        // Cheat: accumulating old orphans and collecting them all at once.
        if uncle.height >= ctx.height {
            return Err(ValidationError::UncleInFuture);
        }
        let age = ctx.height - uncle.height;
        if age > MAX_UNCLE_AGE {
            return Err(ValidationError::UncleTooOld {
                age,
                max: MAX_UNCLE_AGE,
            });
        }

        // Cheat: inventing an uncle out of nowhere. Its parent must belong to
        // the current branch.
        if !ancestors.contains(&uncle.prev_block) {
            return Err(ValidationError::OrphanUncle);
        }

        // Cheat: choosing one's own difficulty.
        //
        // `pow.check` decodes the target from `uncle.bits`, which its author
        // fills in. Without the comparison that follows, a header carrying a
        // near-maximal target passed without any computation having been done,
        // and the block that included it got paid for that nonexistent work.
        let expected = ctx
            .uncle_expected_bits
            .get(&uncle.prev_block)
            .copied()
            .ok_or(ValidationError::OrphanUncle)?;
        if uncle.bits != expected {
            return Err(ValidationError::BadUncleDifficulty {
                expected,
                received: uncle.bits,
            });
        }

        // Cheat: crafting a header without spending any work.
        pow.check(uncle)
            .map_err(ValidationError::UncleProofOfWork)?;
    }
    Ok(())
}

/// Median of recent timestamps.
pub fn median_time(times: &[u64]) -> u64 {
    if times.is_empty() {
        return 0;
    }
    let mut v: Vec<u64> = times.iter().rev().take(MEDIAN_TIME_SPAN).copied().collect();
    v.sort_unstable();
    v[v.len() / 2]
}

/// Checks a single transaction against the UTXO set.
///
/// Returns the fee it yields. The coinbase is not handled here.
pub fn check_transaction<V: UtxoView + ?Sized>(
    tx: &Transaction,
    utxo: &V,
    network: Network,
    height: u64,
    already_seen: &mut HashSet<OutPoint>,
) -> Result<Amount, ValidationError> {
    tx.check_shape()?;

    // --- Rule: outputs must use an allowed scheme, and must not be dust.
    //
    // Before the inputs: these checks cost nothing, signature verification
    // costs a lot. We refuse the cheap things first.
    for output in &tx.outputs {
        // A policy output is gated by height as well as network; until its
        // activation it is refused here, as an unknown lock always was.
        if !policy::scheme_allowed(output.scheme, network, height) {
            return Err(ValidationError::SchemeForbiddenOnNetwork(output.scheme));
        }
        // The owner output of a name is a record worth zero by rule: the
        // price sits on its tag, and `names::registration` checks both
        // amounts exactly.
        if output.scheme == SchemeId::NameKey {
            continue;
        }
        if output.value.units() < MIN_OUTPUT_VALUE {
            return Err(ValidationError::DustOutput {
                minimum: MIN_OUTPUT_VALUE,
                received: output.value.units(),
            });
        }
    }

    // --- Rule: a name registration is well formed, signed by the key that
    //     will own it, free, and within its owner's quota. All of it is
    //     cheap and comes before any signature is verified.
    if let Some(reg) = names::registration(tx).map_err(ValidationError::Name)? {
        let signed_by_owner = tx.inputs.iter().any(|i| {
            utxo.lookup(&i.prev_out).is_some_and(|e| {
                e.output.scheme == SchemeId::MlDsa87 && e.output.pubkey_hash == reg.owner
            })
        });
        if !signed_by_owner {
            return Err(ValidationError::Name(NameError::NoOwnerInput));
        }
        if utxo.name_by_skeleton(&names::skeleton(&reg.name)).is_some() {
            return Err(ValidationError::Name(NameError::Taken));
        }
        if utxo.names_owned(&reg.owner) >= MAX_NAMES_PER_OWNER {
            return Err(ValidationError::Name(NameError::OwnerFull));
        }
    }

    let mut total_inputs: u64 = 0;

    // --- Rule: every policy input passes its cheap checks — lock,
    //     decoding, branches, preimages, time locks, the shape a forfeit
    //     demands of the transaction, keys — before any
    //     signature of the transaction is verified. Otherwise a malformed
    //     last input made a node verify every signature before it.
    for input in &tx.inputs {
        if let Some(e) = utxo.lookup(&input.prev_out) {
            if e.output.scheme == SchemeId::Policy
                && policy::scheme_allowed(e.output.scheme, network, height)
            {
                policy::precheck_spend(tx, network, &e, height, &input.witness)?;
            }
        }
    }

    for (i, input) in tx.inputs.iter().enumerate() {
        // --- Rule: never the same output twice, neither in this block nor
        //     elsewhere.
        if !already_seen.insert(input.prev_out) {
            return Err(ValidationError::DoubleSpend(input.prev_out));
        }

        let e = utxo
            .lookup(&input.prev_out)
            .ok_or(ValidationError::MissingInput(input.prev_out))?;

        // --- Rule: a name output is never spent. Its value is destroyed,
        //     and the record it carries stays for good.
        if !e.output.scheme.is_spendable() {
            return Err(ValidationError::Name(NameError::Unspendable(
                input.prev_out,
            )));
        }

        // --- Rule: coinbase maturity: the one in force when the reward was
        //     created (200 blocks, then 720 from the activation height; see
        //     `consensus::coinbase_maturity_at`).
        if e.is_coinbase {
            let maturity = crate::consensus::coinbase_maturity_at(network, e.height);
            if height < e.height + maturity {
                return Err(ValidationError::CoinbaseImmature {
                    available_at: e.height + maturity,
                    height,
                });
            }
        }

        // --- Rule: the scheme must be allowed on this network.
        if !policy::scheme_allowed(e.output.scheme, network, height) {
            return Err(ValidationError::SchemeForbiddenOnNetwork(e.output.scheme));
        }

        // --- Rule: a policy output is spent by satisfying its policy.
        //
        // The witness carries the policy and its satisfaction in place of a
        // key and a signature; `policy::check_spend` verifies every key of
        // the chosen path and the time lock against this block's height.
        if e.output.scheme == SchemeId::Policy {
            policy::check_spend(tx, i as u32, network, &e, height, &input.witness)?;
            total_inputs = total_inputs
                .checked_add(e.output.value.units())
                .ok_or(ValidationError::FeeOverflow)?;
            continue;
        }

        // --- Rule: the key presented must match the lock.
        let key_hash = sig::pubkey_hash(e.output.scheme, &input.witness.pubkey);
        if key_hash != e.output.pubkey_hash {
            return Err(ValidationError::KeyDoesNotMatchLock);
        }

        // --- Rule: the signature must verify against this input's hash.
        let message = tx.sighash(i as u32, network, &e.output);
        sig::verify(
            e.output.scheme,
            &input.witness.pubkey,
            &message,
            &input.witness.signature,
        )
        .map_err(ValidationError::Signature)?;

        total_inputs = total_inputs
            .checked_add(e.output.value.units())
            .ok_or(ValidationError::FeeOverflow)?;
    }

    // --- Rule: conservation of value. No money is created.
    let total_outputs = tx.total_output()?.units();
    if total_outputs > total_inputs {
        return Err(ValidationError::ValueNotConserved {
            inputs: total_inputs,
            outputs: total_outputs,
        });
    }

    Ok(Amount::from_units(total_inputs - total_outputs))
}

/// The UTXO set as seen by the `n`-th transaction of a block: the confirmed
/// set, plus the outputs created by the previous transactions of the block,
/// minus those they consumed.
struct BlockView<'a> {
    confirmed: &'a UtxoSet,
    created: HashMap<OutPoint, crate::utxo::UtxoEntry>,
    spent: HashSet<OutPoint>,
    /// Names registered by the previous transactions of the block, by
    /// skeleton, and how many each owner registered.
    named: HashMap<Vec<u8>, String>,
    owned: HashMap<crate::hash::Hash256, usize>,
}

impl BlockView<'_> {
    /// Applies a validated transaction: its inputs disappear, its outputs
    /// appear for the following transactions of the block.
    fn apply(&mut self, tx: &Transaction, height: u64) {
        for e in &tx.inputs {
            self.spent.insert(e.prev_out);
        }
        if let Ok(Some(reg)) = names::registration(tx) {
            self.named.insert(names::skeleton(&reg.name), reg.name);
            *self.owned.entry(reg.owner).or_default() += 1;
        }
        let id = tx.txid();
        for (i, o) in tx.outputs.iter().enumerate() {
            self.created.insert(
                OutPoint {
                    txid: id,
                    index: i as u32,
                },
                crate::utxo::UtxoEntry {
                    output: *o,
                    height,
                    is_coinbase: false,
                },
            );
        }
    }
}

impl UtxoView for BlockView<'_> {
    fn lookup(&self, o: &OutPoint) -> Option<crate::utxo::UtxoEntry> {
        if self.spent.contains(o) {
            return None;
        }
        self.created
            .get(o)
            .copied()
            .or_else(|| self.confirmed.lookup(o))
    }

    fn name_by_skeleton(&self, skeleton: &[u8]) -> Option<String> {
        self.named
            .get(skeleton)
            .cloned()
            .or_else(|| self.confirmed.name_by_skeleton(skeleton))
    }

    fn names_owned(&self, owner: &crate::hash::Hash256) -> usize {
        self.confirmed.names_owned(owner) + self.owned.get(owner).copied().unwrap_or(0)
    }
}

/// The first transaction of `block` (index in the block, never the
/// coinbase) that is invalid where it stands, against `utxo` and the outputs
/// of the transactions before it, as [`check_block`] sees them.
///
/// For a miner whose own block was refused: it names the transaction to drop
/// from the pool, instead of building the same invalid block again.
pub fn first_invalid_transaction(
    block: &Block,
    utxo: &UtxoSet,
    network: Network,
    height: u64,
) -> Option<(usize, ValidationError)> {
    let mut already_seen: HashSet<OutPoint> = HashSet::new();
    let mut view = BlockView {
        confirmed: utxo,
        created: HashMap::new(),
        spent: HashSet::new(),
        named: HashMap::new(),
        owned: HashMap::new(),
    };
    for (i, tx) in block.transactions.iter().enumerate().skip(1) {
        if let Err(e) = check_transaction(tx, &view, network, height, &mut already_seen) {
            return Some((i, e));
        }
        view.apply(tx, height);
    }
    None
}

/// Every transaction of `block`, never the coinbase, that is invalid where it
/// stands once those before it that are invalid are taken out, and why: what
/// is left makes a block [`check_block`] has nothing to say against, as far as
/// its transactions go. One pass, whatever their number.
pub fn invalid_transactions(
    block: &Block,
    utxo: &UtxoSet,
    network: Network,
    height: u64,
) -> Vec<(crate::hash::Hash256, ValidationError)> {
    let mut view = BlockView {
        confirmed: utxo,
        created: HashMap::new(),
        spent: HashSet::new(),
        named: HashMap::new(),
        owned: HashMap::new(),
    };
    let mut wrong = Vec::new();
    for tx in block.transactions.iter().skip(1) {
        // A set for each: what an invalid one spends is still there for the
        // others, and the view knows what the valid ones spent.
        match check_transaction(tx, &view, network, height, &mut HashSet::new()) {
            Ok(_) => view.apply(tx, height),
            Err(e) => wrong.push((tx.txid(), e)),
        }
    }
    wrong
}

/// Validates a full block.
pub fn check_block<E: PowEngine>(
    block: &Block,
    utxo: &UtxoSet,
    ctx: &BlockContext<'_>,
    pow: &E,
) -> Result<Amount, ValidationError> {
    // --- Rule: size.
    //
    // From cheapest to most expensive: size, chaining, difficulty, timestamps
    // and proof of work are checked in microseconds; shape (which rehashes the
    // whole body for the Merkle roots) comes next, and signatures last. A
    // block without proof of work therefore no longer makes us hash four
    // mebibytes.
    let size = block.encode().len();
    if size > MAX_BLOCK_SIZE {
        return Err(ValidationError::BlockTooLarge {
            max: MAX_BLOCK_SIZE,
            received: size,
        });
    }

    // --- Rule: chaining.
    if block.header.height != ctx.height {
        return Err(ValidationError::BadHeight {
            expected: ctx.height,
            received: block.header.height,
        });
    }
    if block.header.prev_block != ctx.prev_id {
        return Err(ValidationError::BadParent);
    }

    // --- Rule: difficulty imposed by the chain, not chosen by the miner.
    if block.header.bits != ctx.expected_bits {
        return Err(ValidationError::BadDifficulty {
            expected: ctx.expected_bits,
            received: block.header.bits,
        });
    }

    // --- Rule: timestamp after the recent median.
    let median = median_time(ctx.recent_times);
    if !ctx.recent_times.is_empty() && block.header.time <= median {
        return Err(ValidationError::TimestampTooOld {
            median,
            received: block.header.time,
        });
    }

    // --- Rule: timestamp strictly after the parent's, once in force.
    check_after_parent(ctx.network, ctx.height, ctx.parent_time, block.header.time)?;

    // --- Rule: the anchored block at an anchored height.
    check_anchor(ctx.network, ctx.height, &block.header.block_id())?;

    // --- Rule: timestamp not too far in the future.
    let limit = ctx.now.saturating_add(MAX_FUTURE_TIME);
    if block.header.time > limit {
        return Err(ValidationError::TimestampInFuture {
            limit,
            received: block.header.time,
        });
    }

    // --- Rule: proof of work.
    pow.check(&block.header)?;

    // --- Rule: structure, single coinbase, Merkle roots.
    block.check_shape()?;

    // --- Rule: every transaction valid, no double spend.
    //
    // Transactions are validated **in order**, against a view that overlays
    // on the confirmed set the outputs created earlier in this block. Without
    // that view, a transaction spending the output of a previous transaction
    // of the same block (a payment then the spend of its change, which the
    // mempool accepts and block selection packs in parent-before-child order)
    // was refused (`MissingInput`): the miner built an invalid block, lost its
    // work, and built it again on the next round. Order is still enforced: an
    // output created further down the block does not exist yet, and an output
    // already consumed by a previous transaction no longer exists.
    let mut already_seen: HashSet<OutPoint> = HashSet::new();
    let mut total_fees: u64 = 0;
    let mut view = BlockView {
        confirmed: utxo,
        created: HashMap::new(),
        spent: HashSet::new(),
        named: HashMap::new(),
        owned: HashMap::new(),
    };
    for tx in &block.transactions[1..] {
        let f = check_transaction(tx, &view, ctx.network, ctx.height, &mut already_seen)?;
        total_fees = total_fees
            .checked_add(f.units())
            .ok_or(ValidationError::FeeOverflow)?;
        view.apply(tx, ctx.height);
    }

    // --- Rule: the uncles are valid.
    check_uncles(block, ctx, pow)?;

    // --- Rule: the coinbase does not take more than it is owed.
    //
    // This is the anti-inflation rule. It and the conservation of value are
    // the only two things that prevent money from being created, including
    // for an attacker holding 51% of the hashrate, who can reorganize blocks
    // but never create more money.
    let coinbase = &block.transactions[0];
    let rewards = uncle_rewards(ctx.height, block.uncles.len());

    // --- Rule: no dust in the coinbase either.
    //
    // A miner that pays fees pays them to itself: only the locking up of
    // capital slows it down, and that goes through this floor. Genesis is
    // exempt: it carries the unspendable unit of the cap.
    if ctx.height > 0 {
        for output in &coinbase.outputs {
            if output.value.units() < MIN_OUTPUT_VALUE {
                return Err(ValidationError::DustOutput {
                    minimum: MIN_OUTPUT_VALUE,
                    received: output.value.units(),
                });
            }
        }
    }

    // --- Rule: the coinbase commits to its height.
    //
    // Without it, two coinbases by the same miner for the same amount have the
    // same transaction id: the second overwrites the first in the UTXO set,
    // and undoing the second destroys the output of the first. Two honest
    // nodes then end up with the same tip and different UTXO sets: a silent
    // split. This is the lesson of BIP 30 and BIP 34 in Bitcoin, learned here
    // through an adversarial audit.
    let marker = ctx.height.to_le_bytes();
    if !coinbase.inputs[0].witness.signature.starts_with(&marker) {
        return Err(ValidationError::CoinbaseWithoutHeight);
    }

    // Required structure: the miner first, then one payment per uncle.
    if coinbase.outputs.len() != 1 + block.uncles.len() {
        return Err(ValidationError::UncleNotRewarded { index: 0 });
    }
    if coinbase.outputs[0].pubkey_hash != block.header.miner {
        return Err(ValidationError::CoinbaseDoesNotPayMiner);
    }
    for (i, uncle) in block.uncles.iter().enumerate() {
        let output = &coinbase.outputs[i + 1];
        if output.pubkey_hash != uncle.miner || output.value.units() != rewards.per_uncle {
            return Err(ValidationError::UncleNotRewarded { index: i });
        }
    }

    // The miner's share is what remains of the subsidy, plus fees. Uncle
    // shares are taken from it, never added.
    let miner_allowed = rewards
        .miner_share
        .checked_add(total_fees)
        .ok_or(ValidationError::FeeOverflow)?;
    let claimed = coinbase.outputs[0].value.units();
    if claimed > miner_allowed {
        return Err(ValidationError::ExcessiveSubsidy {
            allowed: miner_allowed,
            claimed,
        });
    }

    // --- Rule: the absolute cap. The last line of defense.
    //
    // Everything above is a schedule; this is a bound. It depends neither on
    // the subsidy, nor on uncles, nor on fees: it compares the cumulative
    // emission to the cap and refuses anything that would exceed it. Even if
    // an economic rule turned out to be wrong (it happened, twice), no block
    // can take the emission beyond 21,000,001 Q21.
    let total_coinbase = coinbase
        .total_output()
        .map_err(|_| ValidationError::FeeOverflow)?
        .units();
    let emission = total_coinbase.saturating_sub(total_fees);
    let cumulative = ctx
        .cumulative_issued
        .checked_add(emission)
        .ok_or(ValidationError::FeeOverflow)?;
    if cumulative > MAX_SUPPLY {
        return Err(ValidationError::CapExceeded {
            cumulative: ctx.cumulative_issued,
            emission,
            cap: MAX_SUPPLY,
        });
    }

    // --- Rule: the coinbase outputs respect the network, and never register
    //     a name: a registration must pass the rules of
    //     `check_transaction`, which a coinbase does not go through.
    for output in &block.transactions[0].outputs {
        if output.scheme.is_name() {
            return Err(ValidationError::Name(NameError::InCoinbase));
        }
        if !policy::scheme_allowed(output.scheme, ctx.network, ctx.height) {
            return Err(ValidationError::SchemeForbiddenOnNetwork(output.scheme));
        }
    }

    Ok(Amount::from_units(total_fees))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Hash256;

    #[test]
    fn median_ignores_an_outlier() {
        let t = [100u64, 101, 102, 103, 999_999];
        assert_eq!(median_time(&t), 102);
    }

    #[test]
    fn median_handles_edge_cases() {
        assert_eq!(median_time(&[]), 0);
        assert_eq!(median_time(&[42]), 42);
        assert_eq!(median_time(&[2, 1]), 2);
    }

    #[test]
    fn median_only_looks_at_the_window() {
        // Twenty old blocks at 0, eleven recent ones at 1000: the median must
        // follow the recent ones.
        let mut t = vec![0u64; 20];
        t.extend(vec![1000u64; MEDIAN_TIME_SPAN]);
        assert_eq!(median_time(&t), 1000);
    }

    #[test]
    fn lamport_is_refused_on_mainnet() {
        assert!(!SchemeId::LamportOts.allowed_on(Network::Mainnet));
        assert!(SchemeId::LamportOts.allowed_on(Network::Testnet));
        assert!(SchemeId::LamportOts.allowed_on(Network::Regtest));
    }

    #[test]
    fn ml_dsa_is_accepted_everywhere() {
        for r in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            assert!(SchemeId::MlDsa65.allowed_on(r));
            assert!(SchemeId::MlDsa87.allowed_on(r));
        }
    }

    /// SPHINCS+ has no verification implementation: allowing it when creating
    /// an output burned unspendable funds (red team 8b). It must be refused
    /// everywhere, at creation as at spending, as long as it is not
    /// implemented.
    #[test]
    fn unimplemented_sphincs_plus_is_refused_everywhere() {
        for r in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            assert!(
                !SchemeId::SphincsPlus.allowed_on(r),
                "an unverifiable scheme must not be able to lock an output"
            );
            assert!(!SchemeId::SphincsPlus.is_available());
        }
    }

    #[test]
    fn missing_input_is_rejected() {
        let utxo = UtxoSet::new();
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out: OutPoint {
                    txid: Hash256([1u8; 32]),
                    index: 0,
                },
                witness: crate::tx::Witness::default(),
                sequence: 0,
            }],
            outputs: vec![crate::tx::TxOut {
                value: Amount::from_units(MIN_OUTPUT_VALUE),
                scheme: SchemeId::LamportOts,
                pubkey_hash: Hash256::ZERO,
            }],
            lock_time: 0,
        };
        let mut seen = HashSet::new();
        assert!(matches!(
            check_transaction(&tx, &utxo, Network::Testnet, 1, &mut seen),
            Err(ValidationError::MissingInput(_))
        ));
    }

    /// Campaign 12 (`arch`): the soft-fork boundary, against the real
    /// consensus gate. A reward created at the testnet activation height
    /// matures in 720 blocks: the exact spend a 0.5.12 miner would include at
    /// 200 deep is refused, and still at 719; it passes maturity at 720. A
    /// reward created one block before activation keeps its 200. The rule
    /// is a pure function of the reward's creation height, so every 0.6.0
    /// node answers the same for the same chain, and 0.6.0 never accepts a
    /// spend 0.5.12 refuses (720 and 200 are both >= 200).
    #[test]
    fn maturity_boundary_is_enforced_at_the_consensus_gate() {
        use crate::consensus::{
            COINBASE_MATURITY, COINBASE_MATURITY_LONG, MATURITY_ACTIVATION_TESTNET,
        };
        use crate::utxo::UndoRecord;
        let act = MATURITY_ACTIVATION_TESTNET;
        let net = Network::Testnet;

        let coinbase = |value: u64, tag: u8| Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn::coinbase(vec![tag])],
            outputs: vec![crate::tx::TxOut {
                value: Amount::from_units(value),
                scheme: SchemeId::LamportOts,
                pubkey_hash: Hash256([tag; 32]),
            }],
            lock_time: 0,
        };
        let mut utxo = UtxoSet::new();
        let mut undo = UndoRecord::default();
        let cb_at = coinbase(MIN_OUTPUT_VALUE * 10, 7);
        let cb_before = coinbase(MIN_OUTPUT_VALUE * 10, 8);
        utxo.apply_transaction(&cb_at, act, &mut undo);
        utxo.apply_transaction(&cb_before, act - 1, &mut undo);

        let spend_at = |txid: Hash256, height: u64| {
            let tx = Transaction {
                version: 1,
                inputs: vec![crate::tx::TxIn {
                    prev_out: OutPoint { txid, index: 0 },
                    witness: crate::tx::Witness::default(),
                    sequence: 0,
                }],
                outputs: vec![crate::tx::TxOut {
                    value: Amount::from_units(MIN_OUTPUT_VALUE),
                    scheme: SchemeId::LamportOts,
                    pubkey_hash: Hash256::ZERO,
                }],
                lock_time: 0,
            };
            let mut seen = HashSet::new();
            check_transaction(&tx, &utxo, net, height, &mut seen)
        };
        let immature = |r: &Result<Amount, ValidationError>| {
            matches!(r, Err(ValidationError::CoinbaseImmature { .. }))
        };

        // The block a 0.5.12 miner would produce: the activation-height reward
        // spent 200 deep. A 0.6.0 node refuses it, naming the 720 day.
        match spend_at(cb_at.txid(), act + COINBASE_MATURITY) {
            Err(ValidationError::CoinbaseImmature {
                available_at,
                height,
            }) => {
                assert_eq!(available_at, act + COINBASE_MATURITY_LONG);
                assert_eq!(height, act + COINBASE_MATURITY);
            }
            other => panic!("0.5.12 miner's spend must be refused as immature, got {other:?}"),
        }
        // Still refused one block short of the long maturity.
        assert!(immature(&spend_at(
            cb_at.txid(),
            act + COINBASE_MATURITY_LONG - 1
        )));
        // Passes maturity exactly at 720 (any later refusal is the unsigned
        // witness, never immaturity).
        assert!(!immature(&spend_at(
            cb_at.txid(),
            act + COINBASE_MATURITY_LONG
        )));
        // The reward created one block before activation keeps its 200.
        assert!(!immature(&spend_at(
            cb_before.txid(),
            act - 1 + COINBASE_MATURITY
        )));
        assert!(immature(&spend_at(
            cb_before.txid(),
            act - 1 + COINBASE_MATURITY - 1
        )));
    }
}
