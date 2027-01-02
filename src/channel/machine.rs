//! The channel state machine: explicit phases, an append-only journal, and the
//! invariants that make a crash survivable.
//!
//! # Phases
//!
//! ```text
//! OPENING ─ funding built & both first commitments signed ─▶ FUNDED
//! FUNDED  ─ funding buried to depth ───────────────────────▶ OPEN
//! OPEN    ─ cooperative close agreed ───────────────────────▶ CLOSING
//! OPEN    ─ a commitment is to be broadcast ────────────────▶ FORCING
//! OPEN    ─ a revoked commitment of the peer seen ──────────▶ PENALISED
//! {CLOSING, FORCING, PENALISED} ─ settled on chain ─────────▶ CLOSED
//! ```
//!
//! # The three safety invariants, and where they are enforced
//!
//! **INV1 — never reveal state `m`'s revocation secret before the signed state
//! `m+1` is persisted.** Revealing `secret(m)` abandons our commitment `m`; we
//! do it only once we hold a counterparty-signed commitment `m+1` we can
//! enforce instead. In code: every path that builds a [`Revocation`] first
//! asserts `local_commit_number >= m + 1`, and `local_commit_number` only
//! advances when a [`Record::LocalCommit`] has been `fsync`ed.
//!
//! **INV2 — never acknowledge a received update before its signature is
//! persisted.** [`Machine::on_update`] and [`Machine::on_ack`] append the
//! `LocalCommit` record (which carries the counterparty's signature over our
//! commitment) and wait for the `fsync` to return *before* building the Ack or
//! Revoke that acknowledges it. A crash after sending but before persisting is
//! impossible: the persist comes first.
//!
//! **INV3 — after a crash at any point, reestablish brings both sides to the
//! same latest state, with no loss and with neither side holding a commitment
//! the other has already revoked.** State is reconstructed from the journal
//! alone ([`Machine::reopen`]); [`Machine::on_reestablish`] compares the two
//! sides' persisted counters and resends exactly the one in-flight message
//! that did not land. The handlers are idempotent, so a resend that did land
//! changes nothing.
//!
//! # Crossed proposals
//!
//! When both sides propose the same state `n` at once, each has signed the
//! other's commitment `n` at its own proposal. Neither proposal may become
//! state `n`: the other side would keep a signature over a different, for it
//! better, commitment at the same index, enforceable until the index is
//! revoked. Instead both are merged into `n + 1` ([`Machine::on_crossed_update`]):
//! each side takes the peer's proposal as its commitment `n` and reveals the
//! secret of `n - 1`; the side holding the initiative then proposes `n + 1`
//! with both payments, and completing it reveals both secrets of `n`, which
//! revokes every commitment at that index whatever its balances.

//!
//! # Splices
//!
//! Either side may put more of its own coins into an open channel
//! ([`Machine::propose_splice`]). One transaction spends the funding output
//! and the adder's coins, and pays a larger funding output to the same two
//! keys: the channel keeps its identity, its history and its revocations.
//!
//! The splice is an update to state `n`, the first on the new funding, whose
//! revocation step waits for the chain. The adder signs the other side's
//! commitment `n` on the new funding; the other side persists it, signs the
//! adder's, and only then signs the splice's funding input. Neither side
//! reveals the secret of `n - 1`, the last state on the old funding, until
//! the splice is buried to its lock depth (`manager::splice_lock_depth`): until then commitment `n - 1`
//! is what either side broadcasts to close alone, since the new funding may
//! never confirm. No payment moves meanwhile: the update is in flight. Once
//! both secrets of `n - 1` are in, the old funding is forgotten.
//!
//! A payment of the other side that crosses the splice wins: the adder drops
//! its splice, which nobody can complete without its signature, and the
//! payment settles as usual.

use crate::address::Network;
use crate::channel::journal::{Balances, Journal, Record};
use crate::channel::keys::{Signer, CHANNEL_SCHEME};
use crate::channel::messages::{self, Message, Revocation, TierSigs};
use crate::channel::txbuild::{self, ChannelParams, Commitment, FeeTier, ACCEPTOR, FUNDER};
use crate::channel::watcher::{OutputRef, Watch};
use crate::hash::{tagged_hash_parts, Hash256};
use crate::seal;
use crate::seals::{Seal, Side};
use crate::sha256::sha256;
use crate::shachain;
use crate::sig::SignError;
use crate::tx::{OutPoint, Transaction, TxOut};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::OnceLock;

/// The channel's lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Opening,
    Funded,
    Open,
    Closing,
    Forcing,
    Penalised,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    /// A journal write failed; the text is the OS error.
    Io(String),
    /// A counterparty signature did not verify.
    BadSignature,
    /// A revealed revocation secret did not match its announced point, or
    /// was inconsistent with the shachain.
    BadRevocation,
    /// A message arrived in a phase that does not expect it.
    Unexpected,
    /// A reestablish proof did not verify, or reused a nonce.
    BadReestablish,
    /// The balances of an update do not conserve the capacity, or underflow.
    BadBalances,
    /// A received update would move funds the wrong way — it lowers our own
    /// balance. A payment to us may only keep or raise our side; a proposer
    /// never drains the receiver.
    WrongDirection,
    /// An opening parameter (to-self delay, funding depth, or capacity) is out
    /// of the range this node will accept.
    BadParameters,
    /// We lack randomness for a nonce or a signature.
    NoRandomness,
    /// Our own signature did not verify, twice: it was not sent.
    FaultySignature,
    /// A sealed channel has made all the payments its chain of secrets
    /// allows ([`crate::seal::LAST_PAID`]).
    Exhausted,
    /// A signed control message whose sequence number is not above the last
    /// one accepted: a replay, or one overtaken on another connection.
    /// Ignored, not misconduct.
    Stale,
    /// A guard caught an attempt to break a safety invariant. Should never
    /// fire; it means a caller sequenced the protocol wrongly.
    Invariant(&'static str),
}

impl From<SignError> for ChannelError {
    fn from(e: SignError) -> Self {
        match e {
            SignError::NoRandomness => ChannelError::NoRandomness,
            SignError::Faulty => ChannelError::FaultySignature,
        }
    }
}

impl From<std::io::Error> for ChannelError {
    fn from(e: std::io::Error) -> Self {
        ChannelError::Io(e.to_string())
    }
}

/// Derivation tag of the reestablish proof message.
const TAG_REESTABLISH: &str = "Q21/channel/reestablish-proof";

/// The channel identifier: a tagged hash of both funding keys, funder first,
/// so both sides compute the same value before any funding transaction exists.
pub fn channel_id(funding: &[Hash256; 2]) -> Hash256 {
    tagged_hash_parts(
        "Q21/channel/id",
        &[funding[0].as_bytes(), funding[1].as_bytes()],
    )
}

/// The root of our revocation shachain: the signer's root for the channel id,
/// salted per channel instance when the opening record carries a salt.
///
/// The signer's root depends only on the wallet seed, the key index and the
/// channel id. A wallet restored from its backup code starts its key counters
/// at 0 again and so derives the same channel key; a former peer that offers
/// its old key gets the same channel id — and, unsalted, the same revocation
/// secrets it was handed in the old channel, which would let it take our
/// whole balance at our first close alone (campaign 14, T3-1). The salt, drawn
/// fresh at every creation and journaled before any point leaves, makes every
/// instance's chain its own. Without a salt (journals of earlier versions) the
/// root is the one their points were announced from.
fn salted_revocation_root(mut root: [u8; 32], salt: Option<&[u8; 32]>) -> [u8; 32] {
    match salt {
        None => root,
        Some(s) => {
            let salted = tagged_hash_parts(TAG_REVOKE_SALTED, &[&root, s]).0;
            crate::kdf::wipe(&mut root);
            salted
        }
    }
}

const TAG_REVOKE_SALTED: &str = "Q21/channel/revoke-root/salted";

/// The root of our revocation shachain derives every revocation secret of the
/// channel, past and future: it does not outlive the machine.
impl Drop for Machine {
    fn drop(&mut self) {
        crate::kdf::wipe(&mut self.revocation_seed);
    }
}

/// `base` plus the payments of both proposals over it, or `None` on overflow.
fn merge(base: Balances, ours: Balances, theirs: Balances) -> Option<Balances> {
    let mut out = [0u64; 2];
    for i in 0..2 {
        out[i] = ours[i].checked_add(theirs[i])?.checked_sub(base[i])?;
    }
    Some(out)
}

/// Keeps only the `keep` highest states of a per-state map.
/// The points each side announces at the opening: those of states 0 and 1.
const OPENING_POINTS: usize = 2;

fn prune_to_latest<V>(map: &mut BTreeMap<u64, V>, keep: usize) {
    while map.len() > keep {
        let oldest = *map.keys().next().expect("non-empty");
        map.remove(&oldest);
    }
}

/// The sequence number of a splice's funding input at `state`: two splices
/// at different states never share a transaction id, so signatures given for
/// a splice that was dropped can never apply to a later one.
pub fn splice_sequence(state: u64) -> u32 {
    (state & 0xffff_ffff) as u32
}

/// `tx` without its witnesses: what the other side of a splice receives,
/// and what every signature of it covers.
fn stripped(tx: &Transaction) -> Transaction {
    let mut t = tx.clone();
    for i in &mut t.inputs {
        i.witness = crate::tx::Witness::default();
    }
    t
}

/// The message a reestablish proof signs: the channel, the session's binding,
/// the sender's direction, and the four counters it reports — so a relay
/// cannot alter where the sender says it stands.
fn reestablish_message(
    channel_id: Hash256,
    nonce: [u8; 32],
    direction: u8,
    counters: [u64; 4],
) -> Hash256 {
    let mut c = [0u8; 32];
    for (i, v) in counters.iter().enumerate() {
        c[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    tagged_hash_parts(
        TAG_REESTABLISH,
        &[channel_id.as_bytes(), &nonce, &[direction], &c],
    )
}

/// A splice in progress (see "Splices" in the module documentation).
#[derive(Clone, Debug)]
struct Splice {
    /// The first state on the new funding.
    state: u64,
    /// Who adds coins, and how many units.
    adder: usize,
    add: u64,
    /// The funding the splice spends, and its capacity.
    old_capacity: u64,
    old_outpoint: OutPoint,
    /// The splice's input that spends the old funding.
    funding_input: u32,
    /// The splice transaction: the adder's carries its own coins'
    /// witnesses, then every witness; the other side's is stripped.
    tx: Transaction,
    /// The adder: the other side's signature of the funding input.
    peer_sig: Option<Vec<u8>>,
    /// The adder: the transaction is fully signed.
    complete: bool,
    /// Buried to the funding depth, and our secret of `state - 1` revealed.
    locked: bool,
}

/// What [`Machine::splice_status`] tells of a splice in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpliceStatus {
    /// The units added, and whether we add them.
    pub add: u64,
    pub ours: bool,
    /// The splice transaction and the new funding output.
    pub txid: Hash256,
    pub new_funding: OutPoint,
    /// The funding the splice spends.
    pub old_funding: OutPoint,
    /// Both sides hold their commitments on the new funding: the splice may
    /// reach the chain.
    pub signed: bool,
    /// Where it confirmed, as the node last saw it.
    pub height: Option<u64>,
    /// Buried, and our secret of the last old state revealed.
    pub locked: bool,
}

/// One running channel.
pub struct Machine {
    params: ChannelParams,
    network: Network,
    /// Our own index: `FUNDER` or `ACCEPTOR`.
    our_index: usize,
    channel_id: Hash256,
    signer: Box<dyn Signer>,
    our_pubkey: Vec<u8>,
    their_pubkey: Vec<u8>,
    /// Each party's wallet payout address, `[funder, acceptor]`, used to build a
    /// cooperative close that pays spendable wallet outputs rather than channel
    /// keys no wallet scans.
    payout: [Hash256; 2],
    /// The root of our revocation shachain, or of our chain of secrets in a
    /// sealed channel.
    revocation_seed: [u8; 32],
    /// Of a sealed channel, the start of our chain; `None`, a classic one.
    /// The parameters are complete, with the other side's start, once it has
    /// given it ([`ChannelParams::seal`]).
    our_start: Option<Hash256>,
    /// Our chain, built the first time a secret of it is needed.
    chain: OnceLock<seal::Chain>,
    /// The salt mixed into it, journaled in the opening record (`None` for a
    /// channel opened before campaign 14, which keeps its unsalted root).
    revocation_salt: Option<[u8; 32]>,
    funding_depth: u16,

    journal: Journal,
    phase: Phase,

    funding_outpoint: Option<OutPoint>,

    // --- Persisted counters, reconstructed on reopen. ---
    /// Highest state we hold a counterparty signature for (can enforce).
    local_commit_number: Option<u64>,
    /// Highest state we have signed the counterparty's commitment for.
    remote_commit_number: Option<u64>,
    /// Highest state we have revealed our revocation secret for.
    revocations_sent: Option<u64>,
    /// Highest state we hold the counterparty's revocation secret for.
    revocations_recv: Option<u64>,

    /// Our enforceable commitments, by state: balances and the counterparty's
    /// tier signatures. We keep the latest and the previous (the previous only
    /// to reason about reestablish; it is never broadcast once revoked).
    local_commits: BTreeMap<u64, (Balances, [Vec<u8>; 3])>,
    /// Balances we signed the counterparty's commitment at, by state.
    remote_balances: BTreeMap<u64, Balances>,
    /// Whether we initiated each recent state. The initiator persists its
    /// `RemoteCommit` before its `LocalCommit`, the responder the reverse, so
    /// replay recovers this from the order of the records. Reestablish needs it
    /// to resend the right message: a `Revoke` from the initiator, an `Ack`
    /// from the responder.
    initiated: BTreeMap<u64, bool>,
    /// The fee of the cooperative close we agreed to, once closing, so the
    /// `Close` can be sent again after a crash or a reconnect.
    close_fee: Option<u64>,
    /// Who pays the agreed close's fee: the party that proposed it.
    close_payer: Option<usize>,
    /// The funder's signed funding transaction, until the channel opens.
    funding_tx: Option<Transaction>,
    /// The wallet key index of our channel key, once journaled.
    key_index: Option<u32>,
    /// Whether we may have signed the cooperative close. Until we have, a
    /// payment to us that crossed our `Close` on the wire is still accepted;
    /// once we have, the peer holds a close over the old balances and no update
    /// may follow. Conservatively true for a channel reloaded while closing.
    close_signed: bool,
    /// The peer's signature over the cooperative close, once received.
    close_peer_sig: Option<Vec<u8>>,
    /// The height at which the funding confirmed, once known.
    funding_height: Option<u64>,
    /// The sequence number of the last control message we signed, and of the
    /// last one accepted from the peer (see
    /// [`crate::channel::messages::control_message`]).
    control_sent: u64,
    control_recv: u64,

    /// The counterparty's announced revocation points, by state.
    their_points: BTreeMap<u64, Hash256>,
    /// The counterparty's revealed secrets, compact.
    store: shachain::Store,

    /// Base fee rate (per thousand weight units); the tiers multiply it.
    base_fee_rate: u64,

    /// Reestablish nonces already accepted from the peer, for freshness: the
    /// most recent [`MAX_SEEN_NONCES`], oldest first.
    seen_nonces: VecDeque<[u8; 32]>,
    /// A state the peer proposed and we have not received, as its last
    /// reestablish showed: it signed our commitment at that state. Its update
    /// was lost with the old link and comes again; until it lands, a proposal
    /// of ours would cross it. Not journaled: every reestablish sets it anew.
    peer_proposal: Option<u64>,
    /// A state both sides proposed at once (see "Crossed proposals" in the
    /// module documentation). Set until the merged state above it settles.
    crossed: Option<u64>,
    /// What the last reestablish showed: both sides at the same point, or
    /// one of them behind by more than a message lost in flight (see
    /// [`SyncVerdict`]). Not journaled: every reestablish decides anew.
    sync: SyncVerdict,
    /// The peer's counters at its last reestablish, for a proof that its
    /// copy is older (see [`Machine::behind_proof`]).
    peer_counters: Option<[u64; 4]>,
    /// A splice in progress, until both secrets of its last old state are in.
    splice: Option<Splice>,
    /// The last splice, finished (both secrets of its last old state in),
    /// kept until the channel's funding is buried past any reorganization:
    /// its old funding is still watched, a revoked state there still
    /// punished, and its transaction announced again if a reorganization
    /// took it away. Forgotten once buried (see [`Machine::forget_retired`]).
    /// Dropped at once until 0.5.11: a reorganization deeper than the
    /// splice's burial brought the old funding back unspent, and a revoked
    /// state on it went unpunished (red-team campaign 9, C1).
    retired: Option<Splice>,
    /// Given up rather than closed: see [`Machine::was_abandoned`].
    abandoned: bool,
    /// Where the splice confirmed, as the node last saw the chain. Not
    /// journaled: the node tells it anew at every block and restart.
    splice_height: Option<u64>,
}

/// What a reestablish shows of the two sides' copies of the channel.
///
/// The protocol is strictly sequential: at most one state is in flight, so
/// two honest copies differ by at most that one state, which the reestablish
/// resends. A wider gap means one side runs an older copy of the channel —
/// a data folder restored from a backup, a disk that lost its last writes.
/// That side's latest commitment may be one it has already revoked:
/// broadcasting it would hand the whole channel to the other side as a
/// penalty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SyncVerdict {
    /// No reestablish yet, or both copies within one state of each other.
    #[default]
    InStep,
    /// Our copy is older than what the peer proves it holds: our latest
    /// commitment may be revoked. Nothing is resent, nothing may be signed or
    /// broadcast; the peer, which holds the latest state, is the one to close.
    WeAreBehind,
    /// The peer's copy is older than ours: its latest commitment may be
    /// revoked. We close with our latest state, so that the peer gets its
    /// funds back instead of losing them all by closing with its own.
    PeerIsBehind,
}

/// Compares our reestablish counters with the peer's. Each is `[next local
/// commitment, next remote commitment, next revocation sent, next revocation
/// received]`, as [`Machine::reestablish_for`] builds them: one more than the
/// state number, 0 for none.
pub fn sync_verdict(ours: [u64; 4], theirs: [u64; 4]) -> SyncVerdict {
    let [n_local, n_remote, n_sent, n_recv] = ours;
    let [p_local, p_remote, p_sent, p_recv] = theirs;
    // We are behind if the peer holds the revocation of our latest
    // commitment, signed commitments of ours two or more beyond it, holds a
    // commitment of its own we never signed, or revoked states we never
    // received the secrets of beyond the one in flight.
    let we_behind = (n_local > 0 && p_recv >= n_local)
        || p_remote >= n_local.saturating_add(2)
        || p_local > n_remote
        || p_sent > n_recv.saturating_add(1)
        || p_recv > n_sent;
    // The peer is behind in the mirror cases: we hold the revocation of its
    // latest commitment, signed two or more beyond it, it forgot signing our
    // latest, or it forgot revoking states we hold the secrets of.
    let peer_behind = (p_local > 0 && n_recv >= p_local)
        || n_remote >= p_local.saturating_add(2)
        || n_local > p_remote
        || p_sent < n_recv
        || p_recv.saturating_add(1) < n_sent;
    match (we_behind, peer_behind) {
        (false, false) => SyncVerdict::InStep,
        // Both at once is no honest history either: the safe side is to
        // broadcast nothing ourselves.
        (true, _) => SyncVerdict::WeAreBehind,
        (false, true) => SyncVerdict::PeerIsBehind,
    }
}

/// Reestablish nonces remembered per channel. One is accepted per reconnection;
/// the window covers far more reconnections than a captured message could
/// usefully be replayed across, and bounds what a long-lived channel keeps.
pub const MAX_SEEN_NONCES: usize = 64;

/// The random salt of a new channel's revocation root.
fn fresh_salt() -> Result<[u8; 32], ChannelError> {
    #[cfg(all(test, feature = "mldsa"))]
    if let Some(salt) = FIXED_SALT.with(|s| s.take()) {
        return Ok(salt);
    }
    crate::rng::bytes::<32>().map_err(|_| ChannelError::NoRandomness)
}

#[cfg(all(test, feature = "mldsa"))]
thread_local! {
    /// The salt of the next channel this thread opens, instead of a random
    /// one: with signatures without randomness, its bytes can be frozen
    /// (`vectors.rs`).
    pub(super) static FIXED_SALT: std::cell::Cell<Option<[u8; 32]>> =
        const { std::cell::Cell::new(None) };
}

/// Records a journal may hold before it is compacted into the few that
/// rebuild the same state. An update appends five or six, each commitment
/// record carrying three ML-DSA-87 signatures (about 14 KB).
pub const COMPACT_AFTER: usize = 64;

impl Machine {
    // --- Construction --------------------------------------------------------

    /// Opens the funder's side of a fresh channel and returns it with the
    /// [`Message::Open`] to send. The journal is created at `journal_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_funder(
        journal_path: impl AsRef<Path>,
        network: Network,
        signer: Box<dyn Signer>,
        their_pubkey: Vec<u8>,
        capacity: u64,
        delay: u16,
        funding_depth: u16,
        base_fee_rate: u64,
        our_payout: Hash256,
        their_payout: Hash256,
    ) -> Result<(Machine, Message), ChannelError> {
        Machine::open_as_funder(
            journal_path,
            network,
            signer,
            their_pubkey,
            capacity,
            delay,
            funding_depth,
            base_fee_rate,
            our_payout,
            their_payout,
            false,
        )
    }

    /// The same for a sealed channel ([`crate::seal`]), with the
    /// [`Message::OpenSealed`] to send.
    #[allow(clippy::too_many_arguments)]
    pub fn new_sealed_funder(
        journal_path: impl AsRef<Path>,
        network: Network,
        signer: Box<dyn Signer>,
        their_pubkey: Vec<u8>,
        capacity: u64,
        delay: u16,
        funding_depth: u16,
        base_fee_rate: u64,
        our_payout: Hash256,
        their_payout: Hash256,
    ) -> Result<(Machine, Message), ChannelError> {
        Machine::open_as_funder(
            journal_path,
            network,
            signer,
            their_pubkey,
            capacity,
            delay,
            funding_depth,
            base_fee_rate,
            our_payout,
            their_payout,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_as_funder(
        journal_path: impl AsRef<Path>,
        network: Network,
        signer: Box<dyn Signer>,
        their_pubkey: Vec<u8>,
        capacity: u64,
        delay: u16,
        funding_depth: u16,
        base_fee_rate: u64,
        our_payout: Hash256,
        their_payout: Hash256,
        sealed: bool,
    ) -> Result<(Machine, Message), ChannelError> {
        let our_pubkey = signer.pubkey().to_vec();
        let funding = [
            signer.pubkey_hash(),
            crate::sig::pubkey_hash(CHANNEL_SCHEME, &their_pubkey),
        ];
        let params = ChannelParams {
            funding,
            capacity: crate::amount::Amount::from_units(capacity),
            delay,
            seal: None,
        };
        // Funder is index 0, acceptor index 1.
        let payout = [our_payout, their_payout];
        let m = Machine::bootstrap(
            journal_path,
            network,
            FUNDER,
            signer,
            our_pubkey.clone(),
            their_pubkey,
            params,
            funding_depth,
            base_fee_rate,
            payout,
            sealed,
        )?;
        let first_hashes = vec![m.our_point(0), m.our_point(1)];
        let open = match m.our_start {
            None => Message::Open {
                capacity,
                delay,
                funding_depth,
                funder_pubkey: our_pubkey,
                first_hashes,
            },
            Some(start) => Message::OpenSealed {
                capacity,
                delay,
                funding_depth,
                funder_pubkey: our_pubkey,
                first_hashes,
                start,
            },
        };
        Ok((m, open))
    }

    /// Accepts an incoming [`Message::Open`] on the acceptor's side, returning
    /// the channel and the [`Message::Accept`] to send. An
    /// [`Message::OpenSealed`] makes a sealed channel, and is answered by
    /// [`Message::AcceptSealed`].
    pub fn accept(
        journal_path: impl AsRef<Path>,
        network: Network,
        signer: Box<dyn Signer>,
        base_fee_rate: u64,
        open: &Message,
        our_payout: Hash256,
        their_payout: Hash256,
    ) -> Result<(Machine, Message), ChannelError> {
        let (capacity, delay, funding_depth, funder_pubkey, first_hashes, start) = match open {
            Message::Open {
                capacity,
                delay,
                funding_depth,
                funder_pubkey,
                first_hashes,
            } => (
                capacity,
                delay,
                funding_depth,
                funder_pubkey,
                first_hashes,
                None,
            ),
            Message::OpenSealed {
                capacity,
                delay,
                funding_depth,
                funder_pubkey,
                first_hashes,
                start,
            } => (
                capacity,
                delay,
                funding_depth,
                funder_pubkey,
                first_hashes,
                Some(*start),
            ),
            _ => return Err(ChannelError::Unexpected),
        };
        // H3: the funder chooses these; an acceptor must refuse an open that
        // would leave its funds unprotected or frozen. A too-short to-self delay
        // gives a revoked cheater's own sweep no head-start over our penalty; a
        // huge one freezes funds for years; depth 0 would treat an unconfirmed
        // funding as final; a dust capacity cannot carry two outputs and a fee.
        // The bounds are the network's (`crate::channel::terms`): a delay or a
        // depth fit for regtest is no protection on a public chain.
        let terms = crate::channel::terms(network);
        // A funding depth beyond the longest delay is refused too: a channel
        // whose funding confirmed but that would only open after 65,535
        // blocks never opened and never expired, and held a slot for months
        // (red-team campaign 9).
        if *delay < terms.min_delay
            || *delay > terms.max_delay
            || *funding_depth < terms.funding_depth
            || *funding_depth > terms.max_delay
            || *capacity < crate::channel::MIN_CAPACITY
            || *capacity > crate::channel::MAX_CAPACITY
            // The points of states 0 and 1, and no other: see
            // `record_their_points`.
            || first_hashes.len() != OPENING_POINTS
        {
            return Err(ChannelError::BadParameters);
        }
        let our_pubkey = signer.pubkey().to_vec();
        let funding = [
            crate::sig::pubkey_hash(CHANNEL_SCHEME, funder_pubkey),
            signer.pubkey_hash(),
        ];
        let params = ChannelParams {
            funding,
            capacity: crate::amount::Amount::from_units(*capacity),
            delay: *delay,
            seal: None,
        };
        // Acceptor is index 1; the funder's payout is index 0.
        let payout = [their_payout, our_payout];
        let mut m = Machine::bootstrap(
            journal_path,
            network,
            ACCEPTOR,
            signer,
            our_pubkey.clone(),
            funder_pubkey.clone(),
            params,
            *funding_depth,
            base_fee_rate,
            payout,
            start.is_some(),
        )?;
        if let Some(start) = start {
            m.record_their_start(start)?;
        }
        m.record_their_points(first_hashes)?;
        let first_hashes = vec![m.our_point(0), m.our_point(1)];
        let accept = match m.our_start {
            None => Message::Accept {
                acceptor_pubkey: our_pubkey,
                first_hashes,
            },
            Some(start) => Message::AcceptSealed {
                acceptor_pubkey: our_pubkey,
                first_hashes,
                start,
            },
        };
        Ok((m, accept))
    }

    #[allow(clippy::too_many_arguments)]
    fn bootstrap(
        journal_path: impl AsRef<Path>,
        network: Network,
        our_index: usize,
        signer: Box<dyn Signer>,
        our_pubkey: Vec<u8>,
        their_pubkey: Vec<u8>,
        params: ChannelParams,
        funding_depth: u16,
        base_fee_rate: u64,
        payout: [Hash256; 2],
        sealed: bool,
    ) -> Result<Machine, ChannelError> {
        let cid = channel_id(&params.funding);
        // Drawn before the journal is touched: no randomness, no channel.
        let revocation_salt = fresh_salt()?;
        let revocation_seed =
            salted_revocation_root(signer.revocation_root(&cid), Some(&revocation_salt));
        let chain = OnceLock::new();
        let our_start = sealed.then(|| {
            chain
                .get_or_init(|| seal::Chain::new(&revocation_seed))
                .start()
        });
        let (mut journal, existing) = Journal::open(journal_path)?;
        if !existing.is_empty() {
            return Err(ChannelError::Invariant("journal already in use"));
        }
        journal.append(&Record::Opened {
            channel_id: cid,
            our_index: our_index as u8,
            funding: params.funding,
            capacity: params.capacity.units(),
            delay: params.delay,
            funding_depth,
            our_pubkey: our_pubkey.clone(),
            their_pubkey: their_pubkey.clone(),
            payout,
            key_index: signer.key_index(),
            // In the opening record itself: no crash can leave a journal whose
            // points were announced from a salt it does not hold.
            revocation_salt: Some(revocation_salt),
            seal: our_start,
        })?;
        let key_index = signer.key_index();
        Ok(Machine {
            params,
            network,
            our_index,
            channel_id: cid,
            signer,
            our_pubkey,
            their_pubkey,
            payout,
            revocation_seed,
            our_start,
            chain,
            revocation_salt: Some(revocation_salt),
            funding_depth,
            journal,
            phase: Phase::Opening,
            funding_outpoint: None,
            local_commit_number: None,
            remote_commit_number: None,
            revocations_sent: None,
            revocations_recv: None,
            local_commits: BTreeMap::new(),
            remote_balances: BTreeMap::new(),
            initiated: BTreeMap::new(),
            close_fee: None,
            close_payer: None,
            funding_tx: None,
            key_index,
            close_signed: false,
            close_peer_sig: None,
            funding_height: None,
            their_points: BTreeMap::new(),
            store: shachain::Store::new(),
            base_fee_rate,
            seen_nonces: VecDeque::new(),
            control_sent: 0,
            control_recv: 0,
            peer_proposal: None,
            crossed: None,
            sync: SyncVerdict::InStep,
            peer_counters: None,
            splice: None,
            retired: None,
            abandoned: false,
            splice_height: None,
        })
    }

    // --- Revocation points ---------------------------------------------------

    fn our_secret(&self, n: u64) -> [u8; 32] {
        if self.our_start.is_some() {
            let chain = self
                .chain
                .get_or_init(|| seal::Chain::new(&self.revocation_seed));
            return chain.secret(n.saturating_add(1));
        }
        shachain::derive(&self.revocation_seed, shachain::MAX_INDEX - n)
    }

    fn our_point(&self, n: u64) -> Hash256 {
        // The secret of a state not yet revoked: no copy of it outlives this.
        let mut secret = self.our_secret(n);
        let point = Hash256(sha256(&secret));
        crate::kdf::wipe(&mut secret);
        point
    }

    /// Whether this is a sealed channel ([`crate::seal`]).
    pub fn sealed(&self) -> bool {
        self.our_start.is_some()
    }

    /// Records the start of the other side's chain, which completes the
    /// conditions of a sealed channel. Another one is never taken after it:
    /// the funding output is made of it.
    fn record_their_start(&mut self, start: Hash256) -> Result<(), ChannelError> {
        let Some(ours) = self.our_start else {
            return Err(ChannelError::Unexpected);
        };
        let mut starts = [start; 2];
        starts[self.our_index] = ours;
        match self.params.seal {
            Some(held) if held == starts => return Ok(()),
            Some(_) => return Err(ChannelError::Unexpected),
            None => {}
        }
        let params = ChannelParams {
            seal: Some(starts),
            ..self.params.clone()
        };
        if !params.reads_back() {
            return Err(ChannelError::Invariant("a condition nobody could read"));
        }
        self.journal.append(&Record::Start { start })?;
        self.params = params;
        self.store = shachain::Store::chained(start);
        Ok(())
    }

    /// Refuses a state that the chains of a sealed channel have no room for:
    /// `spare` numbers past the last one a payment may use.
    fn check_room(&self, n: u64, spare: u64) -> Result<(), ChannelError> {
        if self.sealed() && n.saturating_add(1) > seal::last_paid() + spare {
            return Err(ChannelError::Exhausted);
        }
        Ok(())
    }

    /// Whether a sealed channel has come to the end of its chains: it makes
    /// no more payment, takes no more coins, and closes like any other.
    pub fn exhausted(&self) -> bool {
        self.check_room(self.next_state(), 0).is_err()
    }

    /// Records the points the counterparty announces at the opening: those
    /// of states 0 and 1 ([`OPENING_POINTS`]), and no other. The point of a
    /// state `n >= 2` comes with the revocation of `n - 2` and only then —
    /// that is what keeps at most two of the counterparty's states
    /// unrevoked. A third point at the opening let state 2 be countersigned
    /// while 0 and 1 were unrevoked, under a point the first revocation then
    /// replaced: that state counted as revoked here and could still be
    /// broadcast with no penalty possible, taking back every payment made
    /// after it (challenge after campaign 14, D1-1).
    fn record_their_points(&mut self, hashes: &[Hash256]) -> Result<(), ChannelError> {
        for (i, h) in hashes.iter().enumerate() {
            self.journal.append(&Record::TheirPoint {
                state: i as u64,
                point: *h,
            })?;
            self.their_points.insert(i as u64, *h);
        }
        Ok(())
    }

    // --- Fees ----------------------------------------------------------------

    /// The fee a commitment at `tier` pays, from the funder's side.
    pub fn commit_fee(&self, tier: FeeTier) -> u64 {
        txbuild::commitment_fee(&self.params, txbuild::tier_rate(self.base_fee_rate, tier))
    }

    // --- Commitment construction --------------------------------------------

    /// The channel's parameters for state `n`: those of the old funding for
    /// a state below a splice in progress, the current ones otherwise. Only
    /// the capacity differs.
    fn params_at(&self, n: u64) -> ChannelParams {
        match self.splice.as_ref().or(self.retired.as_ref()) {
            Some(sp) if n < sp.state => ChannelParams {
                capacity: crate::amount::Amount::from_units(sp.old_capacity),
                ..self.params.clone()
            },
            _ => self.params.clone(),
        }
    }

    /// The funding outpoint a commitment at state `n` spends.
    fn outpoint_at(&self, n: u64) -> Option<OutPoint> {
        match self.splice.as_ref().or(self.retired.as_ref()) {
            Some(sp) if n < sp.state => Some(sp.old_outpoint),
            _ => self.funding_outpoint,
        }
    }

    fn with_funding_input(&self, n: u64, mut c: Commitment) -> Commitment {
        if let Some(op) = self.outpoint_at(n) {
            c.tx.inputs[0].prev_out = op;
        }
        c
    }

    /// The counterparty's commitment at state `n`, tier `tier`: they are the
    /// holder, so the revocation point is theirs.
    fn their_commitment(&self, n: u64, bal: Balances, tier: FeeTier) -> Option<Commitment> {
        let holder = 1 - self.our_index;
        let rev = *self.their_points.get(&n)?;
        Some(
            self.with_funding_input(
                n,
                self.params_at(n)
                    .commitment(holder, n, bal, self.commit_fee(tier), rev),
            ),
        )
    }

    /// Our own commitment at state `n`, tier `tier`: we are the holder, so the
    /// revocation point is ours.
    fn our_commitment(&self, n: u64, bal: Balances, tier: FeeTier) -> Commitment {
        let rev = self.our_point(n);
        self.with_funding_input(
            n,
            self.params_at(n)
                .commitment(self.our_index, n, bal, self.commit_fee(tier), rev),
        )
    }

    /// Signs the counterparty's commitment at `n`, at every tier.
    fn sign_their_commitment(&self, n: u64, bal: Balances) -> Result<TierSigs, ChannelError> {
        // Every countersignature goes through here: never a third unrevoked
        // state of the counterparty, whatever points are known (D1-1). An
        // honest state `n` is always signed after `n - 2` is revoked.
        if n >= 2 && self.revocations_recv < Some(n - 2) {
            return Err(ChannelError::Invariant(
                "would countersign a third unrevoked state",
            ));
        }
        let params = self.params_at(n);
        let mut sigs: [Vec<u8>; 3] = Default::default();
        for tier in FeeTier::ALL {
            let c = self
                .their_commitment(n, bal, tier)
                .ok_or(ChannelError::Invariant("missing counterparty point"))?;
            let m = params.funding_sighash(&c.tx, self.network, self.our_index);
            sigs[tier as usize] = self.signer.sign(&m)?;
        }
        Ok(sigs)
    }

    /// Verifies the counterparty's signatures over our commitment at `n`, at
    /// every tier.
    fn verify_our_commitment(
        &self,
        n: u64,
        bal: Balances,
        sigs: &TierSigs,
    ) -> Result<(), ChannelError> {
        let their_leaf = (1 - self.our_index) as u8;
        let params = self.params_at(n);
        let policy_bytes = params.funding_policy().encode();
        let spent = params.funding_output();
        for tier in FeeTier::ALL {
            let c = self.our_commitment(n, bal, tier);
            crate::policy::check_signature(
                &c.tx,
                0,
                self.network,
                &spent,
                &policy_bytes,
                their_leaf,
                params.funding_choices(),
                &self.their_pubkey,
                &sigs[tier as usize],
            )
            .map_err(|_| ChannelError::BadSignature)?;
        }
        Ok(())
    }

    // --- Balance checks ------------------------------------------------------

    fn check_balances(&self, bal: Balances) -> Result<(), ChannelError> {
        let sum = bal[0]
            .checked_add(bal[1])
            .ok_or(ChannelError::BadBalances)?;
        if sum != self.params.capacity.units() {
            return Err(ChannelError::BadBalances);
        }
        // The funder must still cover the highest-tier commitment fee.
        if bal[FUNDER] < self.commit_fee(FeeTier::High) {
            return Err(ChannelError::BadBalances);
        }
        Ok(())
    }

    // --- Opening handshake ---------------------------------------------------

    /// Funder: learns the acceptor's key from [`Message::Accept`], and the
    /// start of its chain from [`Message::AcceptSealed`]. The funding
    /// transaction is built outside the engine (by the wallet); call
    /// [`Machine::funding_created`] once its outpoint is known.
    pub fn on_accept(&mut self, accept: &Message) -> Result<(), ChannelError> {
        let (acceptor_pubkey, first_hashes, start) = match accept {
            Message::Accept {
                acceptor_pubkey,
                first_hashes,
            } => (acceptor_pubkey, first_hashes, None),
            Message::AcceptSealed {
                acceptor_pubkey,
                first_hashes,
                start,
            } => (acceptor_pubkey, first_hashes, Some(*start)),
            _ => return Err(ChannelError::Unexpected),
        };
        // The kind is the funder's choice, made when it opened: an answer of
        // the other kind opens nothing.
        if start.is_some() != self.sealed() {
            return Err(ChannelError::Unexpected);
        }
        if self.our_index != FUNDER || self.phase != Phase::Opening {
            return Err(ChannelError::Unexpected);
        }
        // Already accepted: a replayed Accept must not fund the channel a
        // second time (see [`Machine::accepted`]).
        if self.accepted() {
            return Err(ChannelError::Unexpected);
        }
        // The acceptor's key was already folded into the funding policy at
        // construction; re-check it matches what we accepted.
        if crate::sig::pubkey_hash(CHANNEL_SCHEME, acceptor_pubkey) != self.params.funding[ACCEPTOR]
        {
            return Err(ChannelError::Unexpected);
        }
        self.their_pubkey = acceptor_pubkey.clone();
        if first_hashes.len() != OPENING_POINTS {
            return Err(ChannelError::BadParameters);
        }
        // Before the points, which mark the answer as taken.
        if let Some(start) = start {
            self.record_their_start(start)?;
        }
        self.record_their_points(first_hashes)?;
        Ok(())
    }

    /// Funder: whether the acceptor's `Accept` has been taken. Explicit in the
    /// state: the acceptor's announced points are recorded at that moment.
    pub fn accepted(&self) -> bool {
        self.our_index == FUNDER && !self.their_points.is_empty()
    }

    /// Funder: records the signed funding transaction — not broadcast: that
    /// waits for the acceptor's signature over our first commitment
    /// ([`Machine::on_funding_signed`]) — and returns [`Message::Funding`].
    pub fn funding_built(
        &mut self,
        outpoint: OutPoint,
        tx: &Transaction,
    ) -> Result<Message, ChannelError> {
        if self.our_index != FUNDER || self.phase != Phase::Opening || !self.accepted() {
            return Err(ChannelError::Unexpected);
        }
        if tx.txid() != outpoint.txid
            || tx.outputs.get(outpoint.index as usize) != Some(&self.params.funding_output())
        {
            return Err(ChannelError::Invariant(
                "funding transaction does not fund the channel",
            ));
        }
        self.journal
            .append(&Record::FundingTx { tx: tx.encode() })?;
        self.funding_tx = Some(tx.clone());
        self.funding_created(outpoint)
    }

    /// Either side: keeps the funding transaction `tx` seen in a block, when
    /// this channel holds none — the acceptor never had it. With it, the
    /// acceptor too announces the funding again when a reorganization took
    /// it away, and either side sees a transaction spending one of its coins
    /// elsewhere: then the funding can never confirm again, and the channel
    /// is given up once that spend is buried, instead of being held, and
    /// counted among the peer's, for good (red-team campaign 9, C7).
    /// Returns whether it was kept.
    pub fn keep_funding_tx(&mut self, tx: &Transaction) -> Result<bool, ChannelError> {
        if self.funding_tx.is_some() {
            return Ok(false);
        }
        let Some(op) = self.funding_outpoint else {
            return Ok(false);
        };
        if tx.txid() != op.txid
            || tx.outputs.get(op.index as usize) != Some(&self.params.funding_output())
        {
            return Ok(false);
        }
        self.journal
            .append(&Record::FundingTx { tx: tx.encode() })?;
        self.funding_tx = Some(tx.clone());
        Ok(true)
    }

    /// The signed funding transaction: the funder's own, or the one the
    /// acceptor saw confirm (see [`Machine::keep_funding_tx`]).
    pub fn funding_tx(&self) -> Option<&Transaction> {
        self.funding_tx.as_ref()
    }

    /// Funder: the `Funding` message again, for an acceptor that asks twice.
    pub fn funding_message(&self) -> Result<Message, ChannelError> {
        let outpoint = self.funding()?;
        let bal = [self.params.capacity.units(), 0];
        Ok(Message::Funding {
            funding_txid: outpoint.txid,
            funding_index: outpoint.index,
            tier_sigs: self.sign_their_commitment(0, bal)?,
        })
    }

    /// Funder: records the funding outpoint and returns [`Message::Funding`]
    /// with our signatures of the acceptor's first commitment.
    pub fn funding_created(&mut self, outpoint: OutPoint) -> Result<Message, ChannelError> {
        if self.our_index != FUNDER || self.phase != Phase::Opening {
            return Err(ChannelError::Unexpected);
        }
        if self.funding_outpoint.is_some() {
            return Err(ChannelError::Unexpected);
        }
        self.set_funding(outpoint)?;
        let bal = [self.params.capacity.units(), 0];
        let tier_sigs = self.sign_their_commitment(0, bal)?;
        self.persist_remote_commit(0, bal)?;
        Ok(Message::Funding {
            funding_txid: outpoint.txid,
            funding_index: outpoint.index,
            tier_sigs,
        })
    }

    /// Acceptor: handles [`Message::Funding`], returning
    /// [`Message::FundingSigned`].
    pub fn on_funding(&mut self, funding: &Message) -> Result<Message, ChannelError> {
        let Message::Funding {
            funding_txid,
            funding_index,
            tier_sigs,
        } = funding
        else {
            return Err(ChannelError::Unexpected);
        };
        if self.our_index != ACCEPTOR || self.phase != Phase::Opening {
            return Err(ChannelError::Unexpected);
        }
        let outpoint = OutPoint {
            txid: *funding_txid,
            index: *funding_index,
        };
        // One funding per channel. The same Funding again (its answer was
        // lost) is answered again; another outpoint is refused rather than
        // overwriting the first.
        if let Some(known) = self.funding_outpoint {
            if known != outpoint || self.local_commit_number != Some(0) {
                return Err(ChannelError::Unexpected);
            }
            let bal = [self.params.capacity.units(), 0];
            self.verify_our_commitment(0, bal, tier_sigs)?;
            return Ok(Message::FundingSigned {
                tier_sigs: self.sign_their_commitment(0, bal)?,
            });
        }
        self.set_funding(outpoint)?;
        let bal = [self.params.capacity.units(), 0];
        // INV2: persist their signature over our commitment 0 before we
        // acknowledge by signing theirs.
        self.verify_our_commitment(0, bal, tier_sigs)?;
        self.persist_local_commit(0, bal, tier_sigs.clone(), /*we_initiated=*/ false)?;
        let our_sigs = self.sign_their_commitment(0, bal)?;
        self.persist_remote_commit(0, bal)?;
        Ok(Message::FundingSigned {
            tier_sigs: our_sigs,
        })
    }

    /// Funder: handles [`Message::FundingSigned`]. After this both sides hold a
    /// signed commitment 0; the funder may broadcast the funding transaction.
    pub fn on_funding_signed(&mut self, msg: &Message) -> Result<(), ChannelError> {
        let Message::FundingSigned { tier_sigs } = msg else {
            return Err(ChannelError::Unexpected);
        };
        if self.our_index != FUNDER || self.phase != Phase::Opening {
            return Err(ChannelError::Unexpected);
        }
        let bal = [self.params.capacity.units(), 0];
        self.verify_our_commitment(0, bal, tier_sigs)?;
        self.persist_local_commit(0, bal, tier_sigs.clone(), /*we_initiated=*/ true)?;
        self.phase = Phase::Funded;
        Ok(())
    }

    fn set_funding(&mut self, outpoint: OutPoint) -> Result<(), ChannelError> {
        self.funding_outpoint = Some(outpoint);
        self.journal.append(&Record::Funded {
            funding_txid: outpoint.txid,
            funding_index: outpoint.index,
        })?;
        Ok(())
    }

    /// Either side: the funding transaction is buried to the agreed depth.
    /// Returns [`Message::Ready`].
    pub fn funding_confirmed(&mut self) -> Result<Message, ChannelError> {
        if !matches!(self.phase, Phase::Funded | Phase::Opening) {
            return Err(ChannelError::Unexpected);
        }
        // The acceptor reaches FUNDED only via its own commitment 0; both have
        // LocalCommit(0) by now.
        self.journal.append(&Record::Ready)?;
        self.phase = Phase::Open;
        let (seq, signature) = self.sign_control(messages::CONTROL_READY, &[])?;
        Ok(Message::Ready { seq, signature })
    }

    /// Either side: the peer signalled readiness. Its signature is checked
    /// like any control message's; nothing else follows from it.
    pub fn on_ready(&mut self, msg: &Message) -> Result<(), ChannelError> {
        let Message::Ready { seq, signature } = msg else {
            return Err(ChannelError::Unexpected);
        };
        self.check_control(messages::CONTROL_READY, &[], *seq, signature)?;
        // Before the channel opens on our side, nothing is journaled: each
        // record refreshed the journal's time, by which an unfunded channel
        // expires, and a funder that never funded kept one of the bounded
        // inbound places for good with a Ready now and then (campaign 10,
        // round 2, `tact`). Nothing follows from a Ready anyway.
        if matches!(self.phase, Phase::Opening | Phase::Funded) {
            return Ok(());
        }
        self.note_control(*seq)
    }

    // --- Signed control messages ---------------------------------------------

    /// Signs a control message of `kind` over `fields` with the next sequence
    /// number, journaled first so a number is never signed twice.
    fn sign_control(&mut self, kind: u8, fields: &[u8]) -> Result<(u64, Vec<u8>), ChannelError> {
        let seq = self.control_sent + 1;
        self.journal.append(&Record::ControlSent { seq })?;
        self.control_sent = seq;
        let m = messages::control_message(self.channel_id, self.our_index as u8, seq, kind, fields);
        Ok((seq, self.signer.sign(&m)?))
    }

    /// Verifies a control message from the peer: its funding key over the
    /// fields, with a sequence number above the last one accepted. A number
    /// already used is [`ChannelError::Stale`]. Nothing is journaled: once
    /// the message has been acted on, [`Machine::note_control`] records it.
    fn check_control(
        &mut self,
        kind: u8,
        fields: &[u8],
        seq: u64,
        signature: &[u8],
    ) -> Result<(), ChannelError> {
        if seq <= self.control_recv {
            return Err(ChannelError::Stale);
        }
        let peer = (1 - self.our_index) as u8;
        let m = messages::control_message(self.channel_id, peer, seq, kind, fields);
        crate::sig::verify(CHANNEL_SCHEME, &self.their_pubkey, &m, signature)
            .map_err(|_| ChannelError::BadSignature)
    }

    /// Journals that the peer's control message `seq` was acted on: at or
    /// below it, any other is a replay.
    fn note_control(&mut self, seq: u64) -> Result<(), ChannelError> {
        self.journal.append(&Record::ControlRecv { seq })?;
        self.control_recv = seq;
        Ok(())
    }

    /// Our signed [`Message::Close`] at `fee`. Checks nothing else: the
    /// callers have.
    pub(crate) fn close_message(&mut self, fee: u64) -> Result<Message, ChannelError> {
        let (seq, signature) = self.sign_control(messages::CONTROL_CLOSE, &fee.to_le_bytes())?;
        Ok(Message::Close {
            fee,
            seq,
            signature,
        })
    }

    /// Verifies the peer's [`Message::Close`] and returns its fee and
    /// sequence number.
    fn check_close(&mut self, msg: &Message) -> Result<(u64, u64), ChannelError> {
        let Message::Close {
            fee,
            seq,
            signature,
        } = msg
        else {
            return Err(ChannelError::Unexpected);
        };
        self.check_control(messages::CONTROL_CLOSE, &fee.to_le_bytes(), *seq, signature)?;
        Ok((*fee, *seq))
    }

    // --- Payment update flow -------------------------------------------------

    /// Initiator: proposes moving to `balances` (the new `[funder, acceptor]`),
    /// returning the [`Message::Update`] to send. Persists our signature of the
    /// counterparty's new commitment before returning.
    pub fn propose(&mut self, balances: Balances) -> Result<Message, ChannelError> {
        if self.phase != Phase::Open || self.splice.is_some() {
            return Err(ChannelError::Unexpected);
        }
        self.check_balances(balances)?;
        let n = self.next_state();
        self.check_room(n, 0)?;
        let tier_sigs = self.sign_their_commitment(n, balances)?;
        // Persist that we are committed to the counterparty's new state before
        // the signature leaves us.
        self.persist_remote_commit(n, balances)?;
        Ok(Message::Update {
            state: n,
            balances,
            tier_sigs,
        })
    }

    /// Responder: handles [`Message::Update`], returning [`Message::Ack`].
    pub fn on_update(&mut self, msg: &Message) -> Result<Message, ChannelError> {
        // An older copy signs nothing (campaign 14, T3-2): see SyncVerdict::WeAreBehind.
        if self.sync == SyncVerdict::WeAreBehind {
            return Err(ChannelError::Invariant(
                "this copy is older than the channel: it signs nothing",
            ));
        }
        let Message::Update {
            state,
            balances,
            tier_sigs,
        } = msg
        else {
            return Err(ChannelError::Unexpected);
        };
        let n = *state;
        // State 0 is the funding commitment, never the subject of an update;
        // its predecessor `n - 1` does not exist.
        if n == 0 {
            return Err(ChannelError::Unexpected);
        }
        // During a splice, no update: its state completes on the chain's
        // word alone (see "Splices" in the module documentation).
        if self.splice.as_ref().is_some_and(|sp| n >= sp.state) {
            return Err(ChannelError::Unexpected);
        }
        // Idempotent resend: we already processed this update. Answered even
        // once a cooperative close is agreed, so an update that was in flight
        // when the close began still completes.
        if matches!(self.phase, Phase::Open | Phase::Closing) && self.local_commit_number >= Some(n)
        {
            return self.resend_ack(n);
        }
        // A payment to us may still cross our own `Close`; it settles before
        // the close does. Never once we may have signed the close.
        let closing_open = self.phase == Phase::Closing && !self.close_signed;
        if self.phase != Phase::Open && !closing_open {
            return Err(ChannelError::Unexpected);
        }
        if n != self.next_state() {
            return Err(ChannelError::Unexpected);
        }
        // One more than a payment may take, for the merge of two.
        self.check_room(n, 1)?;
        self.check_balances(*balances)?;
        // C1: a received update is a payment the proposer makes TO us, so our
        // own balance may only stay the same or rise. A peer that lowers our
        // side is trying to drain us — reject it before we persist the drained
        // commitment or reveal any revocation secret. (We countersign and
        // reveal only after this guard; nothing is journaled above.)
        //
        // After crossed proposals at `n - 1`, the state above them is the merge
        // of both, and nothing else: the side holding the initiative proposes
        // it, the other accepts exactly that.
        let us = self.our_index;
        if self.crossed.is_some() && self.crossed == self.local_commit_number {
            if Some(*balances) != self.merged_balances() {
                return Err(ChannelError::BadBalances);
            }
        } else if balances[us] < self.current_balances()[us] {
            return Err(ChannelError::WrongDirection);
        }
        // INV2: persist the counterparty's signature over our commitment `n`
        // before acknowledging.
        self.verify_our_commitment(n, *balances, tier_sigs)?;
        // Our signature of the counterparty's commitment `n` is computed
        // before anything is recorded: it needs the point the counterparty
        // announces when it revokes `n - 2`, and an update sent while that
        // revocation is withheld is refused with nothing journaled. Recorded
        // first, such an update left a state we never countersigned in the
        // journal, and its resend recorded it as countersigned (challenge
        // after campaign 14, C3-1).
        let our_sigs = self.sign_their_commitment(n, *balances)?;
        self.persist_local_commit(
            n,
            *balances,
            tier_sigs.clone(),
            /*we_initiated=*/ false,
        )?;
        // Persist that we signed the counterparty's commitment `n`.
        self.persist_remote_commit(n, *balances)?;
        // INV1: reveal our secret for `n-1` only now that `n` is persisted.
        let revocation = self.make_revocation(n - 1)?;
        self.persist_revocation_sent(n - 1)?;
        Ok(Message::Ack {
            state: n,
            tier_sigs: our_sigs,
            revocation,
        })
    }

    /// Initiator: handles [`Message::Ack`], returning [`Message::Revoke`].
    pub fn on_ack(&mut self, msg: &Message) -> Result<Message, ChannelError> {
        let Message::Ack {
            state,
            tier_sigs,
            revocation,
        } = msg
        else {
            return Err(ChannelError::Unexpected);
        };
        // Our own proposal may complete after a cooperative close was agreed:
        // the Ack only settles the state we already committed to.
        if !matches!(self.phase, Phase::Open | Phase::Closing) {
            return Err(ChannelError::Unexpected);
        }
        let n = *state;
        // State 0 is the funding commitment, never the subject of an update;
        // its predecessor `n - 1` does not exist.
        if n == 0 {
            return Err(ChannelError::Unexpected);
        }
        // The other side finished a splice we locked, and its
        // `SpliceLocked` was lost: it resends its revocation as the Ack of
        // the splice state. Taken; ours goes back as our `SpliceLocked`.
        if let Some(sp) = self.splice.clone() {
            let ours_locked = sp.state == n
                && sp.locked
                && self.local_commit_number >= Some(n)
                && self.remote_commit_number >= Some(n);
            if !ours_locked {
                return Err(ChannelError::Unexpected);
            }
            let ours = Message::SpliceLocked {
                state: n,
                revocation: self.make_revocation(n - 1)?,
            };
            // Journaled as revealed before it leaves us.
            self.persist_revocation_sent(n - 1)?;
            if self.revocations_recv < Some(n - 1) {
                self.take_revocation(n - 1, revocation)?;
            }
            self.finish_splice()?;
            return Ok(ours);
        }
        // Idempotent resend path.
        if self.local_commit_number >= Some(n) && self.revocations_recv >= Some(n - 1) {
            return self.resend_revoke(n);
        }
        if self.remote_commit_number != Some(n) {
            return Err(ChannelError::Unexpected);
        }
        let balances = *self
            .remote_balances
            .get(&n)
            .ok_or(ChannelError::Invariant("missing remote balances"))?;
        // INV2: persist the counterparty's signature over our commitment `n`.
        self.verify_our_commitment(n, balances, tier_sigs)?;
        self.persist_local_commit(n, balances, tier_sigs.clone(), /*we_initiated=*/ true)?;
        // Store the counterparty's revocation of `n-1`.
        self.take_revocation(n - 1, revocation)?;
        // INV1: our commitment `n` is persisted, so reveal our secret `n-1`.
        let our_rev = self.make_revocation(n - 1)?;
        self.persist_revocation_sent(n - 1)?;
        self.compact_if_long()?;
        Ok(Message::Revoke {
            state: n,
            revocation: our_rev,
        })
    }

    /// Responder: handles [`Message::Revoke`], completing the update.
    pub fn on_revoke(&mut self, msg: &Message) -> Result<(), ChannelError> {
        let Message::Revoke { state, revocation } = msg else {
            return Err(ChannelError::Unexpected);
        };
        let n = *state;
        // State 0 is the funding commitment, never the subject of an update;
        // its predecessor `n - 1` does not exist.
        if n == 0 {
            return Err(ChannelError::Unexpected);
        }
        if self.revocations_recv >= Some(n - 1) {
            return self.finish_splice(); // idempotent resend
        }
        self.take_revocation(n - 1, revocation)?;
        // The adder resends its revocation of a splice it finished this
        // way, when its `SpliceLocked` was lost.
        self.finish_splice()?;
        self.compact_if_long()?;
        Ok(())
    }

    fn next_state(&self) -> u64 {
        self.local_commit_number
            .map_or(0, |n| n + 1)
            .max(self.remote_commit_number.map_or(0, |n| n + 1))
    }

    fn make_revocation(&self, m: u64) -> Result<Revocation, ChannelError> {
        // INV1 guard.
        if self.local_commit_number < Some(m + 1) {
            return Err(ChannelError::Invariant(
                "would reveal a secret before the replacement state is persisted",
            ));
        }
        Ok(Revocation {
            secret: self.our_secret(m),
            next_hash: self.our_point(m + 2),
        })
    }

    fn take_revocation(&mut self, m: u64, rev: &Revocation) -> Result<(), ChannelError> {
        let announced = self
            .their_points
            .get(&m)
            .copied()
            .ok_or(ChannelError::BadRevocation)?;
        if Hash256(sha256(&rev.secret)) != announced {
            return Err(ChannelError::BadRevocation);
        }
        // A point already known for a state is never replaced: a commitment
        // may have been countersigned under it (D1-1).
        if self
            .their_points
            .get(&(m + 2))
            .is_some_and(|p| *p != rev.next_hash)
        {
            return Err(ChannelError::BadRevocation);
        }
        self.store
            .insert(rev.secret, shachain::MAX_INDEX - m)
            .map_err(|_| ChannelError::BadRevocation)?;
        // Persist the newly announced point before recording the revocation,
        // so a crash never loses a point a resend would need.
        self.journal.append(&Record::TheirPoint {
            state: m + 2,
            point: rev.next_hash,
        })?;
        self.their_points.remove(&m);
        self.their_points.insert(m + 2, rev.next_hash);
        self.persist_revocation_recv(m, rev.secret)?;
        Ok(())
    }

    // --- Splices --------------------------------------------------------------

    /// Whether a splice is in progress: from its proposal until both secrets
    /// of its last old state are in.
    pub fn splicing(&self) -> bool {
        self.splice.is_some()
    }

    /// Where a splice in progress stands.
    pub fn splice_status(&self) -> Option<SpliceStatus> {
        let sp = self.splice.as_ref()?;
        let txid = sp.tx.txid();
        Some(SpliceStatus {
            add: sp.add,
            ours: sp.adder == self.our_index,
            txid,
            new_funding: OutPoint { txid, index: 0 },
            old_funding: sp.old_outpoint,
            signed: self.local_commit_number >= Some(sp.state)
                && self.remote_commit_number >= Some(sp.state),
            height: self.splice_height,
            locked: sp.locked,
        })
    }

    /// The adder's splice transaction, once fully signed: to broadcast, and
    /// again at every block until it confirms.
    pub fn splice_tx(&self) -> Option<&Transaction> {
        self.splice
            .as_ref()
            .filter(|sp| sp.complete)
            .map(|sp| &sp.tx)
    }

    /// The coins a splice in progress spends besides the old funding: what
    /// its adder adds.
    pub fn splice_added_coins(&self) -> Vec<OutPoint> {
        self.splice
            .as_ref()
            .map(|sp| {
                sp.tx
                    .inputs
                    .iter()
                    .map(|i| i.prev_out)
                    .filter(|op| *op != sp.old_outpoint)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Our own splice transaction, signed or not: its wallet coins are held
    /// back until it confirms or can no longer.
    pub fn our_splice_tx(&self) -> Option<&Transaction> {
        self.splice
            .as_ref()
            .filter(|sp| sp.adder == self.our_index)
            .map(|sp| &sp.tx)
    }

    /// The node saw the splice confirm at `height`, or leave the chain.
    pub fn note_splice_height(&mut self, height: Option<u64>) {
        if self.splice.is_some() {
            self.splice_height = height;
        }
    }

    /// `bal` is a valid state of a channel with `params`: the capacity
    /// conserved, and the funder still able to pay the highest-tier fee.
    fn check_balances_for(
        &self,
        params: &ChannelParams,
        bal: Balances,
    ) -> Result<(), ChannelError> {
        let sum = bal[0]
            .checked_add(bal[1])
            .ok_or(ChannelError::BadBalances)?;
        if sum != params.capacity.units() || bal[FUNDER] < self.commit_fee(FeeTier::High) {
            return Err(ChannelError::BadBalances);
        }
        Ok(())
    }

    /// Checks a splice transaction against the channel as it stands, and
    /// returns the parameters of the new funding: its last input, and only
    /// that one, spends the funding output; another input at least brings
    /// the added coins; output 0 is the new funding output, for the capacity
    /// plus `add`; nothing in it waits for a height.
    fn check_splice_tx(
        &self,
        tx: &Transaction,
        state: u64,
        funding_input: u32,
        add: u64,
    ) -> Result<ChannelParams, ChannelError> {
        let funding = self.funding()?;
        let k = funding_input as usize;
        if tx.inputs.get(k).map(|i| i.sequence) != Some(splice_sequence(state)) {
            return Err(ChannelError::BadParameters);
        }
        let inputs: std::collections::BTreeSet<OutPoint> =
            tx.inputs.iter().map(|i| i.prev_out).collect();
        if tx.inputs.len() < 2
            || k + 1 != tx.inputs.len()
            || tx.inputs[k].prev_out != funding
            || tx.inputs[..k].iter().any(|i| i.prev_out == funding)
            || inputs.len() != tx.inputs.len()
            || tx.lock_time != 0
            || add < crate::consensus::MIN_OUTPUT_VALUE
        {
            return Err(ChannelError::BadParameters);
        }
        let capacity = self
            .params
            .capacity
            .units()
            .checked_add(add)
            .filter(|c| *c <= crate::channel::MAX_CAPACITY)
            .ok_or(ChannelError::BadParameters)?;
        let params = ChannelParams {
            capacity: crate::amount::Amount::from_units(capacity),
            ..self.params.clone()
        };
        if tx.outputs.first() != Some(&params.funding_output()) {
            return Err(ChannelError::BadParameters);
        }
        Ok(params)
    }

    /// Takes a splice into the machine, in memory only: from its state on,
    /// commitments spend the new funding.
    fn install_splice(&mut self, sp: Splice, params: ChannelParams) {
        self.funding_outpoint = Some(OutPoint {
            txid: sp.tx.txid(),
            index: 0,
        });
        self.params = params;
        self.splice = Some(sp);
        self.splice_height = None;
    }

    /// Undoes [`Machine::install_splice`] before anything was journaled.
    fn uninstall_splice(&mut self) {
        if let Some(sp) = self.splice.take() {
            self.params.capacity = crate::amount::Amount::from_units(sp.old_capacity);
            self.funding_outpoint = Some(sp.old_outpoint);
        }
        self.splice_height = None;
    }

    fn journal_splice(&mut self, tx: &Transaction) -> Result<(), ChannelError> {
        let sp = self
            .splice
            .as_ref()
            .ok_or(ChannelError::Invariant("no splice to journal"))?;
        self.journal.append(&Record::Splice {
            state: sp.state,
            adder: sp.adder as u8,
            add: sp.add,
            old_capacity: sp.old_capacity,
            old_funding: (sp.old_outpoint.txid, sp.old_outpoint.index),
            funding_input: sp.funding_input,
            tx: tx.encode(),
        })?;
        Ok(())
    }

    /// Adder: proposes putting `add` units of our own coins into the channel
    /// with `tx`, built by the wallet: its last input spends the funding
    /// output, unsigned; the others are our coins, signed. Persists the
    /// splice and our signature of the other side's first commitment on the
    /// new funding, then returns the [`Message::Splice`] to send.
    pub fn propose_splice(&mut self, add: u64, tx: Transaction) -> Result<Message, ChannelError> {
        if self.phase != Phase::Open
            || self.splice.is_some()
            || self.retired.is_some()
            || self.update_in_flight()
            || self.sync != SyncVerdict::InStep
        {
            return Err(ChannelError::Unexpected);
        }
        let funding_input = tx.inputs.len().saturating_sub(1) as u32;
        let n = self.next_state();
        self.check_room(n, 0)?;
        let params = self.check_splice_tx(&tx, n, funding_input, add)?;
        let stripped = stripped(&tx).encode();
        if stripped.len() > messages::MAX_SPLICE_TX {
            return Err(ChannelError::BadParameters);
        }
        let us = self.our_index;
        let mut bal = self.current_balances();
        bal[us] = bal[us].checked_add(add).ok_or(ChannelError::BadBalances)?;
        self.check_balances_for(&params, bal)?;
        let funding = self.funding()?;
        self.install_splice(
            Splice {
                state: n,
                adder: us,
                add,
                old_capacity: self.params.capacity.units(),
                old_outpoint: funding,
                funding_input,
                tx: tx.clone(),
                peer_sig: None,
                complete: false,
                locked: false,
            },
            params,
        );
        let signed = self
            .sign_their_commitment(n, bal)
            .and_then(|t| self.journal_splice(&tx).map(|()| t));
        let tier_sigs = match signed {
            Ok(t) => t,
            Err(e) => {
                // Nothing in the journal, or a torn record a reopen cuts off.
                self.uninstall_splice();
                return Err(e);
            }
        };
        // From here the journal holds the splice: so does the machine. A
        // failure leaves it waiting for the reestablish to send it again.
        self.persist_remote_commit(n, bal)?;
        Ok(Message::Splice {
            state: n,
            add,
            funding_input,
            tx: stripped,
            tier_sigs,
        })
    }

    /// Other side: handles a peer's [`Message::Splice`]. Answers
    /// [`Message::SpliceAck`] and [`Message::SpliceSig`], each signature
    /// given only once our own commitment on the new funding is persisted;
    /// or [`Message::SpliceBusy`], with nothing kept, when a payment of ours
    /// or a revocation is still in flight.
    pub fn on_splice(&mut self, msg: &Message) -> Result<Vec<Message>, ChannelError> {
        let Message::Splice {
            state,
            add,
            funding_input,
            tx,
            tier_sigs,
        } = msg
        else {
            return Err(ChannelError::Unexpected);
        };
        let n = *state;
        let tx = Transaction::decode(tx).map_err(|_| ChannelError::BadParameters)?;
        if tx
            .inputs
            .iter()
            .any(|i| !i.witness.pubkey.is_empty() || !i.witness.signature.is_empty())
        {
            return Err(ChannelError::BadParameters);
        }
        // Not while the last splice is still watched (see `retired`): one
        // old funding at a time. The peer keeps nothing, and may add again
        // once it is buried.
        if self.splice.is_none() && self.retired.is_some() {
            return Ok(vec![Message::SpliceBusy { state: n }]);
        }
        // The same splice again: our answer was lost, or a crash came before
        // we persisted our commitment.
        if let Some(sp) = self.splice.clone() {
            // Both sides proposed a splice at once: refused on both sides,
            // keeping nothing; each drops its own, and may try again.
            if sp.adder == self.our_index && self.local_commit_number < Some(sp.state) {
                return Ok(vec![Message::SpliceBusy { state: n }]);
            }
            if sp.state != n || sp.adder == self.our_index || sp.tx.txid() != tx.txid() {
                return Err(ChannelError::Unexpected);
            }
            if self.local_commit_number < Some(n) {
                let mut bal = self.current_balances();
                bal[sp.adder] = bal[sp.adder]
                    .checked_add(sp.add)
                    .ok_or(ChannelError::BadBalances)?;
                self.verify_our_commitment(n, bal, tier_sigs)?;
                self.persist_local_commit(n, bal, tier_sigs.clone(), false)?;
            }
            return self.splice_answer();
        }
        // A close crossing it, closed: refused, nothing kept.
        if self.phase != Phase::Open {
            return Ok(vec![Message::SpliceBusy { state: n }]);
        }
        // A payment of ours crossed it, or the last update still settles:
        // refused, nothing kept. The adder drops its splice. The proposal a
        // reestablish told us to wait for may be this very splice.
        let awaited = self.peer_proposal;
        if awaited == Some(n) {
            self.peer_proposal = None;
        }
        if n == 0
            || n != self.next_state()
            || self.update_in_flight()
            || self.sync != SyncVerdict::InStep
        {
            self.peer_proposal = awaited;
            return Ok(vec![Message::SpliceBusy { state: n }]);
        }
        self.check_room(n, 0)?;
        let params = self.check_splice_tx(&tx, n, *funding_input, *add)?;
        let adder = 1 - self.our_index;
        let mut bal = self.current_balances();
        bal[adder] = bal[adder]
            .checked_add(*add)
            .ok_or(ChannelError::BadBalances)?;
        self.check_balances_for(&params, bal)?;
        let funding = self.funding()?;
        self.install_splice(
            Splice {
                state: n,
                adder,
                add: *add,
                old_capacity: self.params.capacity.units(),
                old_outpoint: funding,
                funding_input: *funding_input,
                tx: tx.clone(),
                peer_sig: None,
                complete: false,
                locked: false,
            },
            params,
        );
        // Their signatures over our commitment on the new funding, checked
        // before anything is journaled.
        if let Err(e) = self
            .verify_our_commitment(n, bal, tier_sigs)
            .and_then(|()| self.journal_splice(&tx))
        {
            self.uninstall_splice();
            return Err(e);
        }
        // INV2: persisted before we sign anything.
        self.persist_local_commit(n, bal, tier_sigs.clone(), false)?;
        self.splice_answer()
    }

    /// Other side: our signatures for the splice — the adder's commitment on
    /// the new funding, then the funding input. Completes the answer a crash
    /// interrupted, each write `fsync`ed first.
    fn splice_answer(&mut self) -> Result<Vec<Message>, ChannelError> {
        let sp = self
            .splice
            .clone()
            .ok_or(ChannelError::Invariant("no splice"))?;
        let n = sp.state;
        let bal = self
            .local_commits
            .get(&n)
            .map(|(b, _)| *b)
            .ok_or(ChannelError::Invariant("missing local commitment"))?;
        let tier_sigs = self.sign_their_commitment(n, bal)?;
        if self.remote_commit_number < Some(n) {
            self.persist_remote_commit(n, bal)?;
            self.initiated.insert(n, false);
        }
        let signature = self.sign_splice_input(&sp)?;
        Ok(vec![
            Message::SpliceAck {
                state: n,
                tier_sigs,
            },
            Message::SpliceSig {
                state: n,
                signature,
            },
        ])
    }

    /// Reestablish during a splice: what we owe the peer of it, from where
    /// its counters show it stands.
    fn resync_splice(
        &mut self,
        their_local: Option<u64>,
        their_recv: Option<u64>,
    ) -> Result<Vec<Message>, ChannelError> {
        let sp = self
            .splice
            .clone()
            .ok_or(ChannelError::Invariant("no splice"))?;
        let n = sp.state;
        let mut out = Vec::new();
        if sp.adder == self.our_index {
            // Our proposal did not land: the peer holds no commitment of ours
            // on the new funding.
            if self.local_commit_number < Some(n) && their_local.map_or(true, |tl| tl < n) {
                out.push(self.resend_splice()?);
            }
        } else if self.local_commit_number >= Some(n) && !sp.locked {
            // Our signatures may have been lost, the funding input's among
            // them: given again, the adder takes what it lacks.
            out.extend(self.splice_answer()?);
        }
        if sp.locked && their_recv.map_or(true, |tr| tr < n - 1) {
            out.push(self.splice_locked()?);
        }
        Ok(out)
    }

    /// Adder: our [`Message::Splice`] again, finishing what a crash
    /// interrupted.
    fn resend_splice(&mut self) -> Result<Message, ChannelError> {
        let sp = self
            .splice
            .clone()
            .ok_or(ChannelError::Invariant("no splice"))?;
        let n = sp.state;
        let bal = match self.remote_balances.get(&n) {
            Some(b) => *b,
            None => {
                let mut b = self.current_balances();
                b[sp.adder] = b[sp.adder]
                    .checked_add(sp.add)
                    .ok_or(ChannelError::BadBalances)?;
                self.persist_remote_commit(n, b)?;
                b
            }
        };
        Ok(Message::Splice {
            state: n,
            add: sp.add,
            funding_input: sp.funding_input,
            tx: stripped(&sp.tx).encode(),
            tier_sigs: self.sign_their_commitment(n, bal)?,
        })
    }

    /// Our signature of the splice's input that spends the old funding.
    fn sign_splice_input(&self, sp: &Splice) -> Result<Vec<u8>, ChannelError> {
        let old = self.params_at(sp.state - 1);
        let m = old.funding_sighash_at(&sp.tx, sp.funding_input, self.network, self.our_index);
        Ok(self.signer.sign(&m)?)
    }

    /// Adder: handles [`Message::SpliceAck`], the other side's signatures of
    /// our commitment on the new funding. With the funding input's signature
    /// already in, the splice is completed and returned, to broadcast.
    /// Idempotent.
    pub fn on_splice_ack(&mut self, msg: &Message) -> Result<Option<Transaction>, ChannelError> {
        // An older copy completes nothing: not even an addition of its own
        // still pending in the copy (campaign 14, B3-1).
        if self.sync == SyncVerdict::WeAreBehind {
            return Err(ChannelError::Invariant(
                "this copy is older than the channel: it signs nothing",
            ));
        }
        let Message::SpliceAck { state, tier_sigs } = msg else {
            return Err(ChannelError::Unexpected);
        };
        let n = *state;
        let ours = self
            .splice
            .as_ref()
            .is_some_and(|sp| sp.state == n && sp.adder == self.our_index);
        if !ours {
            return Err(ChannelError::Unexpected);
        }
        if self.local_commit_number >= Some(n) {
            return Ok(None);
        }
        if self.remote_commit_number != Some(n) {
            return Err(ChannelError::Unexpected);
        }
        let bal = *self
            .remote_balances
            .get(&n)
            .ok_or(ChannelError::Invariant("missing remote balances"))?;
        self.verify_our_commitment(n, bal, tier_sigs)?;
        self.persist_local_commit(n, bal, tier_sigs.clone(), true)?;
        self.complete_splice()
    }

    /// Adder: handles [`Message::SpliceSig`], the other side's signature of
    /// the splice's funding input. Kept, and once our own commitment on the
    /// new funding is held, the splice is completed with our signature and
    /// returned, to broadcast; `None` for a signature already taken.
    pub fn on_splice_sig(&mut self, msg: &Message) -> Result<Option<Transaction>, ChannelError> {
        // An older copy completes nothing: not even an addition of its own
        // still pending in the copy (campaign 14, B3-1).
        if self.sync == SyncVerdict::WeAreBehind {
            return Err(ChannelError::Invariant(
                "this copy is older than the channel: it signs nothing",
            ));
        }
        let Message::SpliceSig { state, signature } = msg else {
            return Err(ChannelError::Unexpected);
        };
        let Some(sp) = self.splice.clone() else {
            return Err(ChannelError::Unexpected);
        };
        if sp.state != *state || sp.adder != self.our_index {
            return Err(ChannelError::Unexpected);
        }
        if sp.complete || sp.peer_sig.is_some() {
            return Ok(None);
        }
        let old = self.params_at(sp.state - 1);
        crate::policy::check_signature(
            &sp.tx,
            sp.funding_input,
            self.network,
            &old.funding_output(),
            &old.funding_policy().encode(),
            (1 - self.our_index) as u8,
            old.funding_choices(),
            &self.their_pubkey,
            signature,
        )
        .map_err(|_| ChannelError::BadSignature)?;
        self.journal.append(&Record::SpliceSig {
            signature: signature.clone(),
        })?;
        if let Some(s) = self.splice.as_mut() {
            s.peer_sig = Some(signature.clone());
        }
        self.complete_splice()
    }

    /// Adder: signs the funding input and completes the splice, once we hold
    /// both our commitment on the new funding and the other side's signature.
    fn complete_splice(&mut self) -> Result<Option<Transaction>, ChannelError> {
        let Some(sp) = self.splice.clone() else {
            return Ok(None);
        };
        let Some(signature) = sp.peer_sig.clone() else {
            return Ok(None);
        };
        if sp.complete || sp.adder != self.our_index || self.local_commit_number < Some(sp.state) {
            return Ok(None);
        }
        let old = self.params_at(sp.state - 1);
        let our_sig = self.sign_splice_input(&sp)?;
        let mut tx = sp.tx.clone();
        let mut sigs: [&[u8]; 2] = [&[], &[]];
        let mut pks: [&[u8]; 2] = [&[], &[]];
        sigs[self.our_index] = &our_sig;
        sigs[1 - self.our_index] = &signature;
        pks[self.our_index] = &self.our_pubkey;
        pks[1 - self.our_index] = &self.their_pubkey;
        old.complete_funding_spend_at(&mut tx, sp.funding_input as usize, sigs, pks);
        self.journal.append(&Record::SpliceTx { tx: tx.encode() })?;
        if let Some(s) = self.splice.as_mut() {
            s.tx = tx.clone();
            s.complete = true;
        }
        Ok(Some(tx))
    }

    /// Adder: the other side refused the splice ([`Message::SpliceBusy`]).
    /// Dropped, if it still can be: returns the transaction whose coins go
    /// back to the wallet.
    pub fn on_splice_busy(&mut self, msg: &Message) -> Result<Option<Transaction>, ChannelError> {
        let Message::SpliceBusy { state } = msg else {
            return Err(ChannelError::Unexpected);
        };
        let ours = self.splice.as_ref().is_some_and(|sp| {
            sp.state == *state
                && sp.adder == self.our_index
                && self.local_commit_number < Some(sp.state)
        });
        if !ours {
            return Ok(None);
        }
        self.cancel_splice().map(Some)
    }

    /// Adder: whether `msg`, an update crossing our splice not yet taken,
    /// is one we would accept once the splice is dropped. Nothing changes.
    fn check_update_over_splice(&self, msg: &Message) -> Result<(), ChannelError> {
        let Message::Update {
            state,
            balances,
            tier_sigs,
        } = msg
        else {
            return Err(ChannelError::Unexpected);
        };
        let sp = self
            .splice
            .as_ref()
            .ok_or(ChannelError::Invariant("no splice"))?;
        let n = *state;
        let old = self.params_at(sp.state - 1);
        if Some(n) != self.local_commit_number.map(|l| l + 1) {
            return Err(ChannelError::Unexpected);
        }
        self.check_balances_for(&old, *balances)?;
        let us = self.our_index;
        if balances[us] < self.current_balances()[us] {
            return Err(ChannelError::WrongDirection);
        }
        // Our commitment `n` on the old funding, as the update proposes it.
        let rev = self.our_point(n);
        let policy_bytes = old.funding_policy().encode();
        let spent = old.funding_output();
        for tier in FeeTier::ALL {
            let mut c = old.commitment(us, n, *balances, self.commit_fee(tier), rev);
            c.tx.inputs[0].prev_out = sp.old_outpoint;
            crate::policy::check_signature(
                &c.tx,
                0,
                self.network,
                &spent,
                &policy_bytes,
                (1 - us) as u8,
                old.funding_choices(),
                &self.their_pubkey,
                &tier_sigs[tier as usize],
            )
            .map_err(|_| ChannelError::BadSignature)?;
        }
        Ok(())
    }

    /// Adder: drops a splice the other side has not taken. Safe because no
    /// one can complete it without our signature of its funding input, which
    /// we never gave: the other side's commitment we signed spends an output
    /// that never comes to exist. The journal is rewritten without it.
    fn cancel_splice(&mut self) -> Result<Transaction, ChannelError> {
        let sp = self
            .splice
            .clone()
            .ok_or(ChannelError::Invariant("no splice"))?;
        if sp.adder != self.our_index || sp.complete || self.local_commit_number >= Some(sp.state) {
            return Err(ChannelError::Invariant("a splice already taken stays"));
        }
        self.uninstall_splice();
        self.remote_balances.remove(&sp.state);
        self.initiated.remove(&sp.state);
        self.remote_commit_number = self.local_commit_number;
        self.compact()?;
        Ok(sp.tx)
    }

    /// Either side, once the splice is buried to its lock depth: reveals
    /// the secret of the last state on the old funding, which nothing can
    /// spend any more, and returns [`Message::SpliceLocked`]. Idempotent.
    pub fn splice_locked(&mut self) -> Result<Message, ChannelError> {
        let sp = self.splice.clone().ok_or(ChannelError::Unexpected)?;
        if !matches!(self.phase, Phase::Open | Phase::Closing) {
            return Err(ChannelError::Unexpected);
        }
        let m = sp.state - 1;
        // INV1: our commitment on the new funding is persisted.
        let revocation = self.make_revocation(m)?;
        if !sp.locked {
            self.journal.append(&Record::SpliceLocked)?;
            if let Some(s) = self.splice.as_mut() {
                s.locked = true;
            }
        }
        self.persist_revocation_sent(m)?;
        let msg = Message::SpliceLocked {
            state: sp.state,
            revocation,
        };
        self.finish_splice()?;
        Ok(msg)
    }

    /// Handles a peer's [`Message::SpliceLocked`]: its revocation of the last
    /// state on the old funding. Taken even before we see the splice buried
    /// ourselves: it can only cost the peer.
    pub fn on_splice_locked(&mut self, msg: &Message) -> Result<(), ChannelError> {
        let Message::SpliceLocked { state, revocation } = msg else {
            return Err(ChannelError::Unexpected);
        };
        let n = *state;
        if self.revocations_recv >= Some(n.saturating_sub(1)) && n >= 1 {
            return self.finish_splice(); // a resend
        }
        let ok = self
            .splice
            .as_ref()
            .is_some_and(|sp| sp.state == n && self.local_commit_number >= Some(n))
            && self.remote_commit_number >= Some(n);
        if !ok {
            return Err(ChannelError::Unexpected);
        }
        self.take_revocation(n - 1, revocation)?;
        self.finish_splice()
    }

    /// Once both secrets of the last old state are in, the old funding is
    /// forgotten and the journal rewritten for the new one.
    fn finish_splice(&mut self) -> Result<(), ChannelError> {
        let done = self.splice.as_ref().is_some_and(|sp| {
            sp.locked
                && self.revocations_sent >= Some(sp.state - 1)
                && self.revocations_recv >= Some(sp.state - 1)
        });
        if done {
            self.retired = self.splice.take();
            self.splice_height = None;
            self.compact()?;
        }
        Ok(())
    }

    /// The finished splice still watched (see [`Machine::retired`]): its
    /// transaction id, the old funding it spent, and the transaction itself
    /// when we hold it signed whole (the adder), to announce it again.
    pub fn retired_splice(&self) -> Option<(Hash256, OutPoint, Option<&Transaction>)> {
        self.retired
            .as_ref()
            .map(|sp| (sp.tx.txid(), sp.old_outpoint, sp.complete.then_some(&sp.tx)))
    }

    /// Forgets the finished splice, once the channel's funding is buried
    /// past any reorganization: its old funding can no longer come back.
    pub fn forget_retired(&mut self) -> Result<(), ChannelError> {
        if self.retired.take().is_some() {
            self.compact()?;
        }
        Ok(())
    }

    /// The state a close without the peer broadcasts: our latest, except
    /// during a splice not yet seen on chain, when it is the last state on
    /// the old funding — the new one may never exist.
    fn close_state(&self) -> Result<u64, ChannelError> {
        let n = self
            .local_commit_number
            .ok_or(ChannelError::Invariant("no commitment yet"))?;
        // Never once we revealed its secret: after a reorganization that
        // took a buried splice back, the last old state is revoked, and the
        // first new one is the only safe close, once the splice is back.
        Ok(match &self.splice {
            Some(sp)
                if n >= sp.state
                    && self.splice_height.is_none()
                    && !sp.locked
                    && self.revocations_sent < Some(sp.state - 1) =>
            {
                sp.state - 1
            }
            _ => n,
        })
    }

    // --- Proof of an older copy ----------------------------------------------

    /// The side holding the latest state, after a reestablish that showed the
    /// peer's copy older: the peer's own revocation secret of the latest
    /// commitment its copy holds, if we have it. Only the peer could have
    /// revealed it: it proves the copy older, and that broadcasting its
    /// latest commitment would lose it the channel.
    pub fn behind_proof(&self) -> Option<Message> {
        if self.sync != SyncVerdict::PeerIsBehind {
            return None;
        }
        let state = self.peer_counters?[0].checked_sub(1)?;
        let secret = self.store.get(shachain::MAX_INDEX - state)?;
        Some(Message::BehindProof { state, secret })
    }

    /// Checks a peer's [`Message::BehindProof`]: our own secret of a state at
    /// or beyond the latest commitment our copy holds. True if it proves our
    /// copy older.
    pub fn check_behind_proof(&self, msg: &Message) -> bool {
        let Message::BehindProof { state, secret } = msg else {
            return false;
        };
        let Some(latest) = self.local_commit_number else {
            return false;
        };
        if *state < latest || *state > shachain::MAX_INDEX {
            return false;
        }
        let mut ours = self.our_secret(*state);
        let proven = crate::kdf::constant_time_eq(&ours, secret);
        crate::kdf::wipe(&mut ours);
        proven
    }

    // --- Persistence helpers (each fsyncs before returning) ------------------

    fn persist_local_commit(
        &mut self,
        n: u64,
        bal: Balances,
        their_sigs: [Vec<u8>; 3],
        we_initiated: bool,
    ) -> Result<(), ChannelError> {
        self.journal.append(&Record::LocalCommit {
            state: n,
            balances: bal,
            their_tier_sigs: their_sigs.clone(),
        })?;
        self.local_commit_number = Some(n);
        self.local_commits.insert(n, (bal, their_sigs));
        // Keep only the latest two enforceable commitments.
        while self.local_commits.len() > 2 {
            let oldest = *self.local_commits.keys().next().unwrap();
            self.local_commits.remove(&oldest);
        }
        self.note_initiator(n, we_initiated);
        Ok(())
    }

    /// Records who initiated state `n`, the first time it is seen.
    fn note_initiator(&mut self, n: u64, we_initiated: bool) {
        self.initiated.entry(n).or_insert(we_initiated);
        while self.initiated.len() > 3 {
            let oldest = *self.initiated.keys().next().unwrap();
            self.initiated.remove(&oldest);
        }
    }

    fn persist_remote_commit(&mut self, n: u64, bal: Balances) -> Result<(), ChannelError> {
        self.journal.append(&Record::RemoteCommit {
            state: n,
            balances: bal,
        })?;
        self.remote_commit_number = Some(n);
        self.remote_balances.insert(n, bal);
        prune_to_latest(&mut self.remote_balances, 2);
        // A RemoteCommit journaled before its LocalCommit marks the initiator.
        self.note_initiator(n, true);
        Ok(())
    }

    fn persist_revocation_sent(&mut self, m: u64) -> Result<(), ChannelError> {
        // A resend after a crash reveals the same secret again; journal the
        // fact only once, and never move the counter backwards.
        if self.revocations_sent >= Some(m) {
            return Ok(());
        }
        self.journal.append(&Record::RevocationSent { state: m })?;
        self.revocations_sent = Some(m);
        Ok(())
    }

    fn persist_revocation_recv(&mut self, m: u64, secret: [u8; 32]) -> Result<(), ChannelError> {
        self.journal
            .append(&Record::RevocationRecv { state: m, secret })?;
        self.revocations_recv = Some(m);
        Ok(())
    }

    // --- Compaction ------------------------------------------------------------

    /// The fewest records that replay to this machine's exact state: the
    /// opening, the funding, the commitments and signed balances still
    /// retained (each state's pair in the order that marks its initiator), the
    /// revocation counters with the counterparty's secrets in compact shachain
    /// form, the points announced and not yet revoked, and the phase.
    fn snapshot_records(&self) -> Vec<Record> {
        // During a splice the opening and funding records name the old
        // funding; the splice record that follows moves to the new one.
        // A finished splice still watched is written the same way: its
        // records, read again, make it finished, and retired, again.
        let (capacity, funding_outpoint) = match self.splice.as_ref().or(self.retired.as_ref()) {
            Some(sp) => (sp.old_capacity, Some(sp.old_outpoint)),
            None => (self.params.capacity.units(), self.funding_outpoint),
        };
        let mut out = vec![Record::Opened {
            channel_id: self.channel_id,
            our_index: self.our_index as u8,
            funding: self.params.funding,
            capacity,
            delay: self.params.delay,
            funding_depth: self.funding_depth,
            our_pubkey: self.our_pubkey.clone(),
            their_pubkey: self.their_pubkey.clone(),
            payout: self.payout,
            key_index: self.key_index,
            // Compaction keeps the salt: dropping it would move the root.
            revocation_salt: self.revocation_salt,
            seal: self.our_start,
        }];
        if let Some(starts) = self.params.seal {
            out.push(Record::Start {
                start: starts[1 - self.our_index],
            });
        }
        if let Some(op) = funding_outpoint {
            out.push(Record::Funded {
                funding_txid: op.txid,
                funding_index: op.index,
            });
        }
        if let Some(sp) = self.splice.as_ref().or(self.retired.as_ref()) {
            // The adder's own copy keeps its coins' witnesses until the
            // whole transaction is signed.
            let first = if sp.complete {
                stripped(&sp.tx)
            } else {
                sp.tx.clone()
            };
            out.push(Record::Splice {
                state: sp.state,
                adder: sp.adder as u8,
                add: sp.add,
                old_capacity: sp.old_capacity,
                old_funding: (sp.old_outpoint.txid, sp.old_outpoint.index),
                funding_input: sp.funding_input,
                tx: first.encode(),
            });
            if let Some(signature) = &sp.peer_sig {
                out.push(Record::SpliceSig {
                    signature: signature.clone(),
                });
            }
            if sp.complete {
                out.push(Record::SpliceTx { tx: sp.tx.encode() });
            }
            if sp.locked {
                out.push(Record::SpliceLocked);
            }
        }
        let mut states: Vec<u64> = self
            .local_commits
            .keys()
            .chain(self.remote_balances.keys())
            .copied()
            .collect();
        states.sort_unstable();
        states.dedup();
        for n in states {
            let local = self
                .local_commits
                .get(&n)
                .map(|(b, sigs)| Record::LocalCommit {
                    state: n,
                    balances: *b,
                    their_tier_sigs: sigs.clone(),
                });
            // Both sides sign the same balances for a state, so a signed
            // balance pruned from memory is the commitment's own: writing it
            // keeps the record order that tells who initiated the state.
            let remote = self
                .remote_balances
                .get(&n)
                .copied()
                .or_else(|| {
                    (self.remote_commit_number >= Some(n))
                        .then(|| self.local_commits.get(&n).map(|(b, _)| *b))
                        .flatten()
                })
                .map(|b| Record::RemoteCommit {
                    state: n,
                    balances: b,
                });
            let (first, second) = if self.initiated.get(&n) == Some(&true) {
                (remote, local)
            } else {
                (local, remote)
            };
            out.extend(first);
            out.extend(second);
        }
        if let Some(c) = self.crossed {
            if Some(c) >= self.local_commit_number {
                out.push(Record::Crossed { state: c });
            }
        }
        if let Some(m) = self.revocations_sent {
            out.push(Record::RevocationSent { state: m });
        }
        if let Some(m) = self.revocations_recv {
            out.push(Record::Revocations {
                state: m,
                entries: self.store.entries(),
            });
        }
        for (state, point) in &self.their_points {
            out.push(Record::TheirPoint {
                state: *state,
                point: *point,
            });
        }
        if !matches!(self.phase, Phase::Opening | Phase::Funded) {
            out.push(Record::Ready);
        }
        if let Some(height) = self.funding_height {
            out.push(Record::Confirmed { height });
        }
        if self.control_sent > 0 {
            out.push(Record::ControlSent {
                seq: self.control_sent,
            });
        }
        if self.control_recv > 0 {
            out.push(Record::ControlRecv {
                seq: self.control_recv,
            });
        }
        // Kept in every phase: a reorganization can take the funding off the
        // chain long after the opening, and the funder then holds its coins
        // and announces it again. Dropped at the first compaction, it was
        // neither, and the wallet spent the coins elsewhere (round 2 of
        // red-team campaign 9).
        if let Some(tx) = &self.funding_tx {
            out.push(Record::FundingTx { tx: tx.encode() });
        }
        if let Some(fee) = self.close_fee {
            out.push(Record::ClosingCoopBy {
                fee,
                payer: self.close_payer.unwrap_or(FUNDER) as u8,
            });
            if let Some(signature) = &self.close_peer_sig {
                out.push(Record::CloseSigned {
                    fee,
                    signature: signature.clone(),
                });
            }
        }
        match self.phase {
            Phase::Forcing => out.push(Record::Forcing),
            Phase::Penalised => out.push(Record::Penalised),
            // Given up stays given up through a compaction (campaign 10,
            // round 4, `perse`).
            Phase::Closed if self.abandoned => out.push(Record::Abandoned),
            Phase::Closed => out.push(Record::Closed),
            _ => {}
        }
        out
    }

    /// Rewrites the journal as [`Machine::snapshot_records`], atomically. The
    /// journal otherwise grows by an update's records, signatures included, for
    /// the life of the channel.
    pub fn compact(&mut self) -> Result<(), ChannelError> {
        let records = self.snapshot_records();
        self.journal.rewrite(&records)?;
        Ok(())
    }

    /// Compacts once the journal holds more than [`COMPACT_AFTER`] records.
    fn compact_if_long(&mut self) -> Result<(), ChannelError> {
        if self.journal.records() > COMPACT_AFTER {
            self.compact()?;
        }
        Ok(())
    }

    /// Records in the journal file.
    pub fn journal_records(&self) -> usize {
        self.journal.records()
    }

    /// Entries held in each per-state map and the reestablish nonce window,
    /// for the memory bounds: `(commitments, signed balances, initiators,
    /// announced points, nonces, shachain entries)`.
    pub fn retained(&self) -> [usize; 6] {
        [
            self.local_commits.len(),
            self.remote_balances.len(),
            self.initiated.len(),
            self.their_points.len(),
            self.seen_nonces.len(),
            self.store.len(),
        ]
    }

    /// Where the revocation root lives, so a test can check it is wiped on
    /// drop.
    #[cfg(all(test, feature = "mldsa"))]
    pub(crate) fn revocation_root_location(&self) -> *const [u8; 32] {
        &self.revocation_seed
    }

    /// Everything replay must rebuild, as text, so a test can compare a
    /// machine with its reopened journal.
    #[cfg(all(test, feature = "mldsa"))]
    pub(crate) fn digest(&self) -> String {
        // Who initiated a state matters only while that state is retained.
        let initiated: BTreeMap<u64, bool> = self
            .initiated
            .iter()
            .filter(|(n, _)| {
                self.local_commits.contains_key(n) || self.remote_balances.contains_key(n)
            })
            .map(|(n, b)| (*n, *b))
            .collect();
        let text = format!(
            "{:?} {:?} L{:?} R{:?} S{:?} V{:?} lc{:?} rb{:?} in{:?} tp{:?} st{:?} cf{:?} cs{} ps{:?} fh{:?} cr{:?} cap{} sp{:?}",
            self.phase,
            self.funding_outpoint,
            self.local_commit_number,
            self.remote_commit_number,
            self.revocations_sent,
            self.revocations_recv,
            self.local_commits,
            self.remote_balances,
            initiated,
            self.their_points,
            self.store.entries(),
            self.close_fee,
            self.close_signed,
            self.close_peer_sig,
            self.funding_height,
            self.crossed,
            self.params.capacity.units(),
            self.splice.as_ref().map(|sp| (
                sp.state,
                sp.adder,
                sp.add,
                sp.old_capacity,
                sp.old_outpoint,
                sp.funding_input,
                sp.tx.wtxid(),
                sp.peer_sig.is_some(),
                sp.complete,
                sp.locked
            )),
        );
        format!(
            "{:?} L{:?} R{:?} {}",
            self.phase,
            self.local_commit_number,
            self.remote_commit_number,
            Hash256(sha256(text.as_bytes())).to_hex()
        )
    }

    // --- Idempotent resends for reestablish ----------------------------------

    /// Our `Ack` of state `n`, as responder. A crash inside
    /// [`Machine::on_update`] can leave the counterparty's signature over our
    /// commitment `n` persisted but our own over theirs not yet: the
    /// acknowledgement is then completed here, each write `fsync`ed before the
    /// message is built, exactly as the first pass would have done.
    fn resend_ack(&mut self, n: u64) -> Result<Message, ChannelError> {
        let tier_sigs = match self.remote_balances.get(&n) {
            Some(b) => self.sign_their_commitment(n, *b)?,
            None if self.local_commit_number == Some(n) && self.remote_commit_number < Some(n) => {
                let bal = self
                    .local_commits
                    .get(&n)
                    .map(|(b, _)| *b)
                    .ok_or(ChannelError::Invariant("missing local commitment"))?;
                // Signed before it is recorded as signed: a state that cannot
                // be countersigned yet (the counterparty withholds the
                // revocation that announces its point) is never counted among
                // the counterparty's commitments (C3-1).
                let tier_sigs = self.sign_their_commitment(n, bal)?;
                self.persist_remote_commit(n, bal)?;
                // We answered this state; we did not initiate it.
                self.initiated.insert(n, false);
                tier_sigs
            }
            None => {
                return Err(ChannelError::Invariant(
                    "missing remote balances for resend",
                ))
            }
        };
        let revocation = self.make_revocation(n - 1)?;
        self.persist_revocation_sent(n - 1)?;
        Ok(Message::Ack {
            state: n,
            tier_sigs,
            revocation,
        })
    }

    fn resend_revoke(&mut self, n: u64) -> Result<Message, ChannelError> {
        let revocation = self.make_revocation(n - 1)?;
        self.persist_revocation_sent(n - 1)?;
        Ok(Message::Revoke {
            state: n,
            revocation,
        })
    }

    fn resend_update(&self, n: u64) -> Result<Message, ChannelError> {
        let bal = *self.remote_balances.get(&n).ok_or(ChannelError::Invariant(
            "missing remote balances for resend",
        ))?;
        let tier_sigs = self.sign_their_commitment(n, bal)?;
        Ok(Message::Update {
            state: n,
            balances: bal,
            tier_sigs,
        })
    }

    // --- Cooperative close ---------------------------------------------------

    /// Proposes a cooperative close at the current balance, returning
    /// [`Message::Close`]. The proposer pays the fee, from its own side.
    ///
    /// On a channel already closing cooperatively on our proposal, it returns
    /// the agreed `Close` again, unchanged: a close whose message was lost to a
    /// crash or a dropped link can be completed instead of stranding the
    /// channel.
    pub fn propose_close(&mut self, fee: u64) -> Result<Message, ChannelError> {
        if self.phase == Phase::Closing {
            return match (self.close_fee, self.close_payer) {
                (Some(agreed), Some(p)) if p == self.our_index => self.close_message(agreed),
                _ => Err(ChannelError::Unexpected),
            };
        }
        if self.phase != Phase::Open {
            return Err(ChannelError::Unexpected);
        }
        // Both sides must sign the same balances: never while an update is
        // still settling.
        if self.update_in_flight() {
            return Err(ChannelError::Unexpected);
        }
        self.check_close_fee(fee, self.our_index)?;
        self.journal_close(fee, self.our_index)?;
        self.close_message(fee)
    }

    /// Agrees to a cooperative close at `fee` while an update is still in
    /// flight — our own (`ours`) or the peer's — moving to
    /// [`Phase::Closing`] at once, so no new update starts. Once the update
    /// settles, our `Close` follows, or our signature of the peer's (see
    /// [`Machine::close_after_update`]). Idempotent.
    pub fn agree_close(&mut self, fee: u64, ours: bool) -> Result<(), ChannelError> {
        let payer = if ours {
            self.our_index
        } else {
            1 - self.our_index
        };
        match self.phase {
            Phase::Open => {
                self.check_close_fee(fee, payer)?;
                self.journal_close(fee, payer)
            }
            Phase::Closing => Ok(()),
            _ => Err(ChannelError::Unexpected),
        }
    }

    /// The message an agreed close owes once no update is in flight: our
    /// `Close` if we proposed it, our `CloseSigned` if the peer did.
    pub fn close_after_update(&mut self) -> Result<Option<Message>, ChannelError> {
        if self.phase != Phase::Closing || self.update_in_flight() {
            return Ok(None);
        }
        match (self.close_fee, self.close_payer) {
            (Some(fee), Some(p)) if p == self.our_index => self.close_message(fee).map(Some),
            (Some(fee), Some(_)) => self.sign_peer_close(fee).map(Some),
            _ => Ok(None),
        }
    }

    /// A close fee `payer` may be charged: within [`txbuild::close_fee_bounds`]
    /// and within the payer's own balance. Bounded, because a fee is burned:
    /// unbounded, a peer proposing a close could make the other side pay away
    /// its whole balance.
    fn check_close_fee(&self, fee: u64, payer: usize) -> Result<(), ChannelError> {
        let (min, max) = txbuild::close_fee_bounds(&self.params);
        if fee < min || fee > max || fee > self.current_balances()[payer] {
            return Err(ChannelError::BadParameters);
        }
        Ok(())
    }

    fn journal_close(&mut self, fee: u64, payer: usize) -> Result<(), ChannelError> {
        self.journal.append(&Record::ClosingCoopBy {
            fee,
            payer: payer as u8,
        })?;
        self.phase = Phase::Closing;
        self.close_fee = Some(fee);
        self.close_payer = Some(payer);
        Ok(())
    }

    /// Handles a peer's [`Message::Close`], returning our [`Message::CloseSigned`].
    ///
    /// The close is the peer's proposal: its fee is charged to the peer alone,
    /// so our side is paid in full, and the fee must lie within the bounds we
    /// accept and within the peer's balance.
    pub fn on_close(&mut self, msg: &Message) -> Result<Message, ChannelError> {
        // An older copy signs nothing (campaign 14, T3-2): see SyncVerdict::WeAreBehind.
        if self.sync == SyncVerdict::WeAreBehind {
            return Err(ChannelError::Invariant(
                "this copy is older than the channel: it signs nothing",
            ));
        }
        if !matches!(msg, Message::Close { .. }) {
            return Err(ChannelError::Unexpected);
        }
        if !matches!(self.phase, Phase::Open | Phase::Closing | Phase::Closed)
            || self.update_in_flight()
        {
            return Err(ChannelError::Unexpected);
        }
        let (fee, seq) = self.check_close(msg)?;
        let signed = self.sign_peer_close(fee)?;
        self.note_control(seq)?;
        Ok(signed)
    }

    /// A peer's [`Message::Close`] that crossed an update still settling
    /// here: verified, and agreed to at once (see [`Machine::agree_close`]);
    /// our signature follows once the update completes.
    pub fn on_close_crossing(&mut self, msg: &Message) -> Result<(), ChannelError> {
        // An older copy signs nothing (campaign 14, T3-2): see SyncVerdict::WeAreBehind.
        if self.sync == SyncVerdict::WeAreBehind {
            return Err(ChannelError::Invariant(
                "this copy is older than the channel: it signs nothing",
            ));
        }
        let (fee, seq) = self.check_close(msg)?;
        self.agree_close(fee, false)?;
        self.note_control(seq)
    }

    /// Our [`Message::CloseSigned`] over the peer's close proposal at `fee`.
    fn sign_peer_close(&mut self, fee: u64) -> Result<Message, ChannelError> {
        // A peer still waiting on a close we already completed asks again:
        // sign the same transaction again so it can settle too.
        if !matches!(self.phase, Phase::Open | Phase::Closing | Phase::Closed) {
            return Err(ChannelError::Unexpected);
        }
        if self.update_in_flight() {
            return Err(ChannelError::Unexpected);
        }
        let peer = 1 - self.our_index;
        self.check_close_fee(fee, peer)?;
        if self.phase == Phase::Open {
            self.journal_close(fee, peer)?;
        }
        let bal = self.current_balances();
        let close = self
            .params
            .cooperative_close(self.funding()?, bal, fee, self.payout, peer);
        let m = self
            .params
            .funding_sighash(&close.tx, self.network, self.our_index);
        self.close_signed = true;
        Ok(Message::CloseSigned {
            fee,
            signature: self.signer.sign(&m)?,
        })
    }

    /// Verifies the peer's [`Message::CloseSigned`] and returns the fully
    /// signed cooperative close transaction, ready to broadcast.
    ///
    /// The channel stays [`Phase::Closing`] until the close confirms on chain;
    /// the peer's signature is journaled first, so the close can be rebuilt
    /// and broadcast again after a crash that lost it from the mempool (see
    /// [`Machine::signed_cooperative_close`]). Idempotent.
    pub fn on_close_signed(&mut self, msg: &Message) -> Result<Transaction, ChannelError> {
        let Message::CloseSigned { fee, signature } = msg else {
            return Err(ChannelError::Unexpected);
        };
        if !matches!(self.phase, Phase::Closing | Phase::Closed) {
            return Err(ChannelError::Unexpected);
        }
        // The peer's signature of OUR proposal: same fee, charged to us.
        if self.close_fee != Some(*fee) || self.close_payer != Some(self.our_index) {
            return Err(ChannelError::Unexpected);
        }
        let tx = self.assemble_close(*fee, signature)?;
        if self.close_peer_sig.is_none() {
            self.journal.append(&Record::CloseSigned {
                fee: *fee,
                signature: signature.clone(),
            })?;
            self.close_peer_sig = Some(signature.clone());
            self.close_fee = Some(*fee);
        }
        self.close_signed = true;
        Ok(tx)
    }

    /// The fully signed cooperative close, rebuilt from the peer's journaled
    /// signature, if we hold it.
    pub fn signed_cooperative_close(&self) -> Option<Transaction> {
        let sig = self.close_peer_sig.as_ref()?;
        self.assemble_close(self.close_fee?, sig).ok()
    }

    /// Whether the agreed cooperative close is our own proposal.
    pub fn closing_on_our_proposal(&self) -> bool {
        self.close_payer == Some(self.our_index)
    }

    /// Whether we hold the peer's signature over the cooperative close.
    pub fn has_signed_close(&self) -> bool {
        self.close_peer_sig.is_some()
    }

    /// Verifies the peer's signature over the cooperative close at `fee` and
    /// returns the close signed by both.
    fn assemble_close(&self, fee: u64, signature: &[u8]) -> Result<Transaction, ChannelError> {
        let bal = self.current_balances();
        let close =
            self.params
                .cooperative_close(self.funding()?, bal, fee, self.payout, self.our_index);
        let their_leaf = (1 - self.our_index) as u8;
        crate::policy::check_signature(
            &close.tx,
            0,
            self.network,
            &self.params.funding_output(),
            &self.params.funding_policy().encode(),
            their_leaf,
            self.params.funding_choices(),
            &self.their_pubkey,
            signature,
        )
        .map_err(|_| ChannelError::BadSignature)?;
        let mut tx = close.tx;
        let m = self
            .params
            .funding_sighash(&tx, self.network, self.our_index);
        let our_sig = self.signer.sign(&m)?;
        let mut sigs: [&[u8]; 2] = [&[], &[]];
        let mut pks: [&[u8]; 2] = [&[], &[]];
        sigs[self.our_index] = &our_sig;
        sigs[1 - self.our_index] = signature;
        pks[self.our_index] = &self.our_pubkey;
        pks[1 - self.our_index] = &self.their_pubkey;
        self.params.complete_funding_spend(&mut tx, sigs, pks);
        Ok(tx)
    }

    /// Journals the wallet key index our channel key derives from.
    pub fn note_key_index(&mut self, index: u32) -> Result<(), ChannelError> {
        if self.key_index != Some(index) {
            self.journal.append(&Record::KeyIndex { index })?;
            self.key_index = Some(index);
        }
        Ok(())
    }

    /// Records the height at which the funding confirmed, once (again after a
    /// reorganization moved it).
    pub fn note_funding_height(&mut self, height: u64) -> Result<(), ChannelError> {
        if self.funding_height != Some(height) {
            self.journal.append(&Record::Confirmed { height })?;
            self.funding_height = Some(height);
        }
        Ok(())
    }

    /// The wallet key index our channel key derives from, when journaled.
    pub fn key_index(&self) -> Option<u32> {
        self.key_index
    }

    /// The height at which the funding confirmed, if recorded.
    pub fn funding_height(&self) -> Option<u64> {
        self.funding_height
    }

    // --- Reestablish ---------------------------------------------------------

    /// Reopens a channel from its journal after a crash or disconnect,
    /// reconstructing every counter from the records alone.
    #[allow(clippy::too_many_arguments)]
    pub fn reopen(
        journal_path: impl AsRef<Path>,
        network: Network,
        signer: Box<dyn Signer>,
        base_fee_rate: u64,
    ) -> Result<Machine, ChannelError> {
        let (journal, records) = Journal::open(journal_path)?;
        let opened = records
            .first()
            .cloned()
            .ok_or(ChannelError::Invariant("empty journal"))?;
        let Record::Opened {
            channel_id: cid,
            our_index,
            funding,
            capacity,
            delay,
            funding_depth,
            their_pubkey,
            payout,
            key_index: opened_index,
            revocation_salt,
            seal: our_start,
            ..
        } = opened
        else {
            return Err(ChannelError::Invariant("first record is not Opened"));
        };
        let params = ChannelParams {
            funding,
            capacity: crate::amount::Amount::from_units(capacity),
            delay,
            seal: None,
        };
        let revocation_seed =
            salted_revocation_root(signer.revocation_root(&cid), revocation_salt.as_ref());
        let mut m = Machine {
            params,
            network,
            our_index: our_index as usize,
            channel_id: cid,
            our_pubkey: signer.pubkey().to_vec(),
            signer,
            their_pubkey,
            payout,
            revocation_seed,
            our_start,
            chain: OnceLock::new(),
            revocation_salt,
            funding_depth,
            journal,
            phase: Phase::Opening,
            funding_outpoint: None,
            local_commit_number: None,
            remote_commit_number: None,
            revocations_sent: None,
            revocations_recv: None,
            local_commits: BTreeMap::new(),
            remote_balances: BTreeMap::new(),
            initiated: BTreeMap::new(),
            close_fee: None,
            close_payer: None,
            funding_tx: None,
            key_index: opened_index,
            close_signed: false,
            close_peer_sig: None,
            funding_height: None,
            their_points: BTreeMap::new(),
            store: shachain::Store::new(),
            base_fee_rate,
            seen_nonces: VecDeque::new(),
            control_sent: 0,
            control_recv: 0,
            peer_proposal: None,
            crossed: None,
            sync: SyncVerdict::InStep,
            peer_counters: None,
            splice: None,
            retired: None,
            abandoned: false,
            splice_height: None,
        };
        m.replay(&records);
        // The conditions of a sealed channel are made of both starts: with
        // one missing, every transaction rebuilt would be of the other kind.
        if m.sealed() && m.params.seal.is_none() && !m.their_points.is_empty() {
            return Err(ChannelError::Invariant(
                "a sealed channel without the start of the other side",
            ));
        }
        m.compact_if_long()?;
        Ok(m)
    }

    fn replay(&mut self, records: &[Record]) {
        for rec in records {
            match rec {
                Record::Opened { .. } => {}
                Record::Start { start } => {
                    if let Some(ours) = self.our_start {
                        let mut starts = [*start; 2];
                        starts[self.our_index] = ours;
                        self.params.seal = Some(starts);
                        self.store = shachain::Store::chained(*start);
                    }
                }
                Record::Funded {
                    funding_txid,
                    funding_index,
                } => {
                    self.funding_outpoint = Some(OutPoint {
                        txid: *funding_txid,
                        index: *funding_index,
                    });
                }
                Record::LocalCommit {
                    state,
                    balances,
                    their_tier_sigs,
                } => {
                    self.local_commit_number = Some(*state);
                    self.local_commits
                        .insert(*state, (*balances, their_tier_sigs.clone()));
                    while self.local_commits.len() > 2 {
                        let oldest = *self.local_commits.keys().next().unwrap();
                        self.local_commits.remove(&oldest);
                    }
                    // LocalCommit first: we answered this state.
                    self.note_initiator(*state, false);
                }
                Record::RemoteCommit { state, balances } => {
                    self.remote_commit_number = Some(*state);
                    self.remote_balances.insert(*state, *balances);
                    prune_to_latest(&mut self.remote_balances, 2);
                    // RemoteCommit first: we proposed this state.
                    self.note_initiator(*state, true);
                }
                Record::RevocationSent { state } => self.revocations_sent = Some(*state),
                Record::RevocationRecv { state, secret } => {
                    self.revocations_recv = Some(*state);
                    let _ = self.store.insert(*secret, shachain::MAX_INDEX - *state);
                    self.their_points.remove(state);
                }
                Record::TheirPoint { state, point } => {
                    self.their_points.insert(*state, *point);
                }
                Record::Ready => self.phase = Phase::Open,
                Record::ClosingCoop { fee } => {
                    self.phase = Phase::Closing;
                    self.close_fee = Some(*fee);
                    self.close_payer = Some(FUNDER);
                }
                Record::ClosingCoopBy { fee, payer } => {
                    self.phase = Phase::Closing;
                    self.close_fee = Some(*fee);
                    self.close_payer = Some(usize::from(*payer).min(1));
                }
                Record::Forcing => self.phase = Phase::Forcing,
                Record::Penalised => self.phase = Phase::Penalised,
                Record::Closed => self.phase = Phase::Closed,
                Record::Abandoned => {
                    self.phase = Phase::Closed;
                    self.abandoned = true;
                }
                Record::Confirmed { height } => self.funding_height = Some(*height),
                Record::KeyIndex { index } => self.key_index = Some(*index),
                Record::FundingTx { tx } => {
                    self.funding_tx = Transaction::decode(tx).ok();
                }
                Record::Crossed { state } => self.crossed = Some(*state),
                Record::ControlSent { seq } => self.control_sent = self.control_sent.max(*seq),
                Record::ControlRecv { seq } => self.control_recv = self.control_recv.max(*seq),
                Record::CloseSigned { fee, signature } => {
                    self.close_fee = Some(*fee);
                    self.close_payer = Some(self.our_index);
                    self.close_peer_sig = Some(signature.clone());
                    if self.phase != Phase::Closed {
                        self.phase = Phase::Closing;
                    }
                }
                Record::Revocations { state, entries } => {
                    self.revocations_recv = Some(*state);
                    let store = match self.params.seal {
                        None => shachain::Store::restore(entries),
                        Some(starts) => {
                            shachain::Store::restore_chained(starts[1 - self.our_index], entries)
                        }
                    };
                    if let Ok(store) = store {
                        self.store = store;
                    }
                }
                Record::Splice {
                    state,
                    adder,
                    add,
                    old_capacity,
                    old_funding,
                    funding_input,
                    tx,
                } => {
                    if let Ok(tx) = Transaction::decode(tx) {
                        let params = ChannelParams {
                            capacity: crate::amount::Amount::from_units(
                                old_capacity.saturating_add(*add),
                            ),
                            ..self.params.clone()
                        };
                        self.params.capacity = crate::amount::Amount::from_units(*old_capacity);
                        self.install_splice(
                            Splice {
                                state: *state,
                                adder: usize::from(*adder).min(1),
                                add: *add,
                                old_capacity: *old_capacity,
                                old_outpoint: OutPoint {
                                    txid: old_funding.0,
                                    index: old_funding.1,
                                },
                                funding_input: *funding_input,
                                tx,
                                peer_sig: None,
                                complete: false,
                                locked: false,
                            },
                            params,
                        );
                    }
                }
                Record::SpliceSig { signature } => {
                    if let Some(sp) = self.splice.as_mut() {
                        sp.peer_sig = Some(signature.clone());
                    }
                }
                Record::SpliceTx { tx } => {
                    if let (Some(sp), Ok(tx)) = (self.splice.as_mut(), Transaction::decode(tx)) {
                        sp.tx = tx;
                        sp.complete = true;
                    }
                }
                Record::SpliceLocked => {
                    if let Some(sp) = self.splice.as_mut() {
                        sp.locked = true;
                    }
                }
            }
        }
        // A splice whose both secrets of its last old state are in is over:
        // kept as retired, its old funding still watched, until the funding
        // is buried past any reorganization (see `retired`).
        let done = self.splice.as_ref().is_some_and(|sp| {
            sp.locked
                && self.revocations_sent >= Some(sp.state - 1)
                && self.revocations_recv >= Some(sp.state - 1)
        });
        if done {
            self.retired = self.splice.take();
        }
        if self.phase == Phase::Opening && self.local_commit_number == Some(0) {
            self.phase = Phase::Funded;
        }
        self.close_signed = matches!(self.phase, Phase::Closing | Phase::Closed);
        // The counterparty's announced points were persisted as TheirPoint
        // records and are already back in `their_points`; the revoked ones were
        // removed above. Nothing more to rebuild.
    }

    /// Builds our [`Message::Reestablish`] on reconnection. It carries a fresh
    /// nonce and a proof of our funding key over `(channel_id, nonce,
    /// direction)`. From the peer's side the nonce is the peer's nonce, which
    /// is what its proof commits to; the peer rejects a nonce it has seen
    /// before, so a captured message cannot be replayed.
    pub fn reestablish(&self) -> Result<Message, ChannelError> {
        let nonce = crate::rng::bytes::<32>().map_err(|_| ChannelError::NoRandomness)?;
        self.reestablish_for(nonce)
    }

    /// Our [`Message::Reestablish`] for the session whose binding value is
    /// `nonce`: the proof of our funding key signs it, so the message is good
    /// for that session only.
    pub fn reestablish_for(&self, nonce: [u8; 32]) -> Result<Message, ChannelError> {
        let counters = self.sync_counters();
        let proof = self.signer.sign(&reestablish_message(
            self.channel_id,
            nonce,
            self.our_index as u8,
            counters,
        ))?;
        Ok(Message::Reestablish {
            channel_id: self.channel_id,
            local_commit_number: counters[0],
            remote_commit_number: counters[1],
            next_revocation_sent: counters[2],
            next_revocation_recv: counters[3],
            nonce,
            direction: self.our_index as u8,
            proof,
        })
    }

    /// Our reestablish counters (see [`sync_verdict`]).
    pub fn sync_counters(&self) -> [u64; 4] {
        [
            self.local_commit_number.map_or(0, |n| n + 1),
            self.remote_commit_number.map_or(0, |n| n + 1),
            self.revocations_sent.map_or(0, |m| m + 1),
            self.revocations_recv.map_or(0, |m| m + 1),
        ]
    }

    /// What the last reestablish showed of the two copies of the channel.
    pub fn sync(&self) -> SyncVerdict {
        self.sync
    }

    /// Verifies a peer's [`Message::Reestablish`] and returns the messages we
    /// must resend to resynchronize. The peer runs the mirror of this; the two
    /// resend sets together restore both sides.
    pub fn on_reestablish(&mut self, msg: &Message) -> Result<Vec<Message>, ChannelError> {
        let Message::Reestablish {
            channel_id: cid,
            local_commit_number: their_next_local,
            remote_commit_number: their_next_remote,
            next_revocation_sent: their_next_sent,
            next_revocation_recv: their_next_recv,
            nonce,
            direction,
            proof,
        } = msg
        else {
            return Err(ChannelError::Unexpected);
        };
        if *cid != self.channel_id {
            return Err(ChannelError::BadReestablish);
        }
        if self.seen_nonces.contains(nonce) {
            return Err(ChannelError::BadReestablish);
        }
        // The peer proved its funding key over its own fresh nonce and its
        // direction; the freshness check above stops a replay. The nonce is
        // remembered only once the proof verifies, so a forged message cannot
        // fill the set.
        if usize::from(*direction) != 1 - self.our_index {
            return Err(ChannelError::BadReestablish);
        }
        let expected = reestablish_message(
            self.channel_id,
            *nonce,
            *direction,
            [
                *their_next_local,
                *their_next_remote,
                *their_next_sent,
                *their_next_recv,
            ],
        );
        crate::sig::verify(CHANNEL_SCHEME, &self.their_pubkey, &expected, proof)
            .map_err(|_| ChannelError::BadReestablish)?;
        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            self.seen_nonces.pop_front();
        }
        self.seen_nonces.push_back(*nonce);
        // A channel settling on chain has nothing left to resynchronize.
        if matches!(
            self.phase,
            Phase::Forcing | Phase::Penalised | Phase::Closed
        ) {
            return Ok(Vec::new());
        }
        // Two copies more than one state apart: one side runs an older copy
        // of the channel. Nothing is resent over a history that does not
        // match; the caller decides who closes (see [`SyncVerdict`]).
        self.sync = sync_verdict(
            self.sync_counters(),
            [
                *their_next_local,
                *their_next_remote,
                *their_next_sent,
                *their_next_recv,
            ],
        );
        self.peer_counters = Some([
            *their_next_local,
            *their_next_remote,
            *their_next_sent,
            *their_next_recv,
        ]);
        if self.sync != SyncVerdict::InStep {
            return Ok(Vec::new());
        }
        if self.splice.is_some() {
            return self.resync_splice(
                their_next_local.checked_sub(1),
                their_next_recv.checked_sub(1),
            );
        }

        // --- Resync. The protocol is strictly sequential: at most one state
        // is in flight. Decide, from our persisted counters and the peer's,
        // what we owe it, in the order it must be processed.
        let their_local = their_next_local.checked_sub(1);
        let their_recv = their_next_recv.checked_sub(1);
        // The peer signed our commitment at a state we neither hold nor
        // proposed: its own update, lost with the old link, which it resends
        // on this reestablish. Proposing that state meanwhile crossed it, and
        // the channel deadlocked with both proposals in flight.
        let their_remote = their_next_remote.checked_sub(1);
        self.peer_proposal = their_remote
            .filter(|&r| self.local_commit_number < Some(r) && self.remote_commit_number < Some(r));
        let mut out = Vec::new();
        // The state whose Ack we have queued, so it is not sent twice.
        let mut acked: Option<u64> = None;

        if let Some(l) = self.local_commit_number {
            // A crash inside `on_update` after persisting the peer's signature
            // over our commitment `l`, before signing theirs: the Ack was never
            // built. Finish it now; it also carries our revocation of `l-1`.
            if l >= 1 && self.remote_commit_number < Some(l) {
                out.push(self.resend_ack(l)?);
                acked = Some(l);
            } else if l >= 1 && their_recv.map_or(true, |tr| tr < l - 1) {
                // We hold commitment `l`, so the secret of `l-1` is ours to
                // reveal (INV1), and the peer does not have it: the message
                // that carried it was lost, or a crash came between persisting
                // its receipt and journaling ours. The initiator of `l` reveals
                // it in a Revoke, the responder in an Ack.
                if self.initiated.get(&l) == Some(&true) {
                    out.push(self.resend_revoke(l)?);
                } else {
                    out.push(self.resend_ack(l)?);
                    acked = Some(l);
                }
            }
        }

        // We signed the peer's commitment at `r` but the peer has not persisted
        // it: resend our signature, as the Update we proposed or as the Ack we
        // answered with. After any revocation above, so the peer holds the
        // point it needs to sign our side of `r`.
        if let Some(r) = self.remote_commit_number {
            if r >= 1 && their_local.map_or(true, |tl| tl < r) && acked != Some(r) {
                if self.initiated.get(&r) == Some(&true) {
                    out.push(self.resend_update(r)?);
                } else {
                    out.push(self.resend_ack(r)?);
                }
            }
        }

        // Crossed proposals whose revocations are both in: the merge above
        // them, if ours to propose and not proposed yet.
        out.extend(self.merge_if_ready()?);

        // A cooperative close we agreed to is sent again: its Close may have
        // been lost, and the handlers are idempotent if it was not. Not while
        // an update still settles: both sides must sign the same balances, so
        // the Close then follows the update's completion.
        if self.phase == Phase::Closing && !self.update_in_flight() {
            // Only our own proposal: the peer resends its own, and a Close of
            // ours over the peer's proposal would charge us its fee.
            if let (Some(fee), Some(p)) = (self.close_fee, self.close_payer) {
                if p == self.our_index {
                    out.push(self.close_message(fee)?);
                }
            }
        }
        Ok(out)
    }

    /// Whether an update is still settling: we proposed a state the peer has not
    /// acknowledged, we hold a state we have not finished acknowledging, a
    /// revocation of the previous state is still owed in either direction, or
    /// the peer's reestablish showed a proposal of its own not received yet.
    /// While it is, no new update or close may start; a reestablish completes
    /// it.
    pub fn update_in_flight(&self) -> bool {
        let Some(l) = self.local_commit_number else {
            return false;
        };
        // The peer's own proposal, shown by its reestablish, is still on its
        // way to us.
        if self.peer_proposal.is_some_and(|p| l < p) {
            return true;
        }
        // Crossed proposals at `l`: in flight until their merge above settles.
        if self.crossed == Some(l) {
            return true;
        }
        if self.remote_commit_number != Some(l) {
            return true;
        }
        l >= 1 && (self.revocations_sent < Some(l - 1) || self.revocations_recv < Some(l - 1))
    }

    /// Whether `msg` is the peer's [`Message::Update`] for the very state we
    /// proposed and it has not acknowledged: both ends paid at the same
    /// moment. An honest race on the wire, not misconduct.
    pub fn crosses_our_proposal(&self, msg: &Message) -> bool {
        let Message::Update { state, .. } = msg else {
            return false;
        };
        matches!(self.phase, Phase::Open | Phase::Closing)
            && *state >= 1
            && self.remote_commit_number == Some(*state)
            && self.local_commit_number == Some(*state - 1)
            && self.initiated.get(state) == Some(&true)
    }

    /// Handles a peer's [`Message::Update`], whatever its relation to our own
    /// proposals: an ordinary update is acknowledged ([`Machine::on_update`]),
    /// one that crosses ours starts their merge ([`Machine::on_crossed_update`]),
    /// and a crossed proposal already taken is a resend with nothing to answer.
    pub fn on_peer_update(&mut self, msg: &Message) -> Result<Vec<Message>, ChannelError> {
        // An older copy signs nothing (campaign 14, T3-2): see SyncVerdict::WeAreBehind.
        if self.sync == SyncVerdict::WeAreBehind {
            return Err(ChannelError::Invariant(
                "this copy is older than the channel: it signs nothing",
            ));
        }
        let Message::Update { state, .. } = msg else {
            return Err(ChannelError::Unexpected);
        };
        if self.crossed == Some(*state) && self.local_commit_number >= Some(*state) {
            return Ok(Vec::new());
        }
        // The peer paid while our splice was on its way: the payment wins.
        // Our splice is dropped — the peer, as its own crossing, refuses it
        // with `SpliceBusy` — and the payment settles as any other.
        let crossed_splice = self.splice.as_ref().is_some_and(|sp| {
            sp.adder == self.our_index
                && sp.state == *state
                && self.local_commit_number < Some(sp.state)
        });
        if crossed_splice {
            // Checked against the old funding first: a forged update must
            // not drop our splice.
            self.check_update_over_splice(msg)?;
            self.cancel_splice()?;
        }
        if self.crosses_our_proposal(msg) {
            return self.on_crossed_update(msg);
        }
        Ok(vec![self.on_update(msg)?])
    }

    /// Both sides proposed state `n` at once: each signed the other's
    /// commitment `n` at its own proposal. Taking either proposal as state `n`
    /// would be unsafe: the other side keeps a signature over a different,
    /// for it better, commitment at the same index, enforceable until that
    /// index is revoked, so a payment both believe settled could be undone.
    ///
    /// So neither is taken. Each side journals the peer's proposal as its
    /// commitment `n` (it can enforce it: that is the peer's own payment to
    /// it), which lets it reveal the secret of `n - 1` now (INV1) and so
    /// announce the point of `n + 1`; it sends that revocation as a `Revoke`
    /// for `n`. Once both revocations are in, the side holding the initiative
    /// proposes `n + 1` at the merge of both proposals — both payments — and
    /// the ordinary update completes it, each side revealing the secret of
    /// `n`. That revokes every commitment either side holds at index `n`,
    /// whatever its balances, since a per-commitment point belongs to an
    /// index. Until then the channel is in flight, as for any update, and the
    /// most either side can enforce is the peer's own payment to it.
    pub fn on_crossed_update(&mut self, msg: &Message) -> Result<Vec<Message>, ChannelError> {
        let Message::Update {
            state,
            balances,
            tier_sigs,
        } = msg
        else {
            return Err(ChannelError::Unexpected);
        };
        if !self.crosses_our_proposal(msg) {
            return Err(ChannelError::Unexpected);
        }
        let n = *state;
        self.check_balances(*balances)?;
        // C1, against the last settled state: the peer's proposal is a payment
        // to us.
        let base = self.settled_balances(n - 1)?;
        let us = self.our_index;
        if balances[us] < base[us] {
            return Err(ChannelError::WrongDirection);
        }
        // The merge must be a valid state too.
        let ours = *self
            .remote_balances
            .get(&n)
            .ok_or(ChannelError::Invariant("missing our proposal"))?;
        merge(base, ours, *balances)
            .filter(|m| self.check_balances(*m).is_ok())
            .ok_or(ChannelError::BadBalances)?;
        self.verify_our_commitment(n, *balances, tier_sigs)?;
        if self.crossed != Some(n) {
            self.journal.append(&Record::Crossed { state: n })?;
            self.crossed = Some(n);
        }
        // INV2, then INV1: the peer's signature is persisted before we reveal
        // the secret of `n - 1`.
        self.persist_local_commit(n, *balances, tier_sigs.clone(), true)?;
        let revocation = self.make_revocation(n - 1)?;
        self.persist_revocation_sent(n - 1)?;
        let mut out = vec![Message::Revoke {
            state: n,
            revocation,
        }];
        out.extend(self.merge_if_ready()?);
        Ok(out)
    }

    /// The balances of a settled state `m`, as our commitment holds them.
    fn settled_balances(&self, m: u64) -> Result<Balances, ChannelError> {
        self.local_commits
            .get(&m)
            .map(|(b, _)| *b)
            .ok_or(ChannelError::Invariant("missing settled commitment"))
    }

    /// The merge of the two proposals crossed at the current state: the
    /// settled state below plus both payments.
    fn merged_balances(&self) -> Option<Balances> {
        let n = self.crossed?;
        let base = self.settled_balances(n.checked_sub(1)?).ok()?;
        let ours = *self.remote_balances.get(&n)?;
        let theirs = self.local_commits.get(&n)?.0;
        merge(base, ours, theirs)
    }

    /// After crossed proposals at `n`, once both sides have revealed the
    /// secret of `n - 1`, the side holding the initiative proposes their merge
    /// as `n + 1`. Returns that `Update`, or nothing if it is not yet time or
    /// not ours to send.
    pub fn merge_if_ready(&mut self) -> Result<Option<Message>, ChannelError> {
        let Some(n) = self.crossed else {
            return Ok(None);
        };
        let ready = self.local_commit_number == Some(n)
            && self.remote_commit_number == Some(n)
            && self.revocations_sent >= Some(n - 1)
            && self.revocations_recv >= Some(n - 1)
            && self.has_initiative()
            && matches!(self.phase, Phase::Open | Phase::Closing);
        if !ready {
            return Ok(None);
        }
        let merged = self
            .merged_balances()
            .ok_or(ChannelError::Invariant("crossed proposals do not merge"))?;
        self.check_balances(merged)?;
        let tier_sigs = self.sign_their_commitment(n + 1, merged)?;
        self.persist_remote_commit(n + 1, merged)?;
        Ok(Some(Message::Update {
            state: n + 1,
            balances: merged,
            tier_sigs,
        }))
    }

    /// Whether `tx` is a cooperative close of this channel: it spends the
    /// funding output and pays only the two parties' payout addresses, neither
    /// more than its current balance. A spend of the 2-of-2 funding output
    /// needs our signature, and we sign no other such shape, so this matches
    /// either party's proposal, whoever pays its fee.
    /// The wallet address our share of a cooperative close pays.
    pub fn our_payout(&self) -> Hash256 {
        self.payout[self.our_index]
    }

    pub fn is_cooperative_close(&self, tx: &Transaction) -> bool {
        let Some(funding) = self.funding_outpoint else {
            return false;
        };
        if tx.inputs.len() != 1 || tx.inputs[0].prev_out != funding || tx.outputs.is_empty() {
            return false;
        }
        let bal = self.current_balances();
        tx.outputs.iter().all(|o| {
            o.scheme == CHANNEL_SCHEME
                && (0..2).any(|i| o.pubkey_hash == self.payout[i] && o.value.units() <= bal[i])
        })
    }

    // --- Force close and accessors ------------------------------------------

    /// Our latest enforceable commitment, fully signed at `tier`, ready to
    /// broadcast as a unilateral (force) close.
    pub fn force_close(&mut self, tier: FeeTier) -> Result<Transaction, ChannelError> {
        let tx = self.closing_commitment(tier)?;
        self.journal.append(&Record::Forcing)?;
        self.phase = Phase::Forcing;
        Ok(tx)
    }

    /// The commitment a close without the peer broadcasts now, fully signed
    /// at `tier` (see [`Machine::close_state`]).
    pub fn closing_commitment(&self, tier: FeeTier) -> Result<Transaction, ChannelError> {
        self.signed_commitment_at(self.close_state()?, tier)
    }

    /// Records that a commitment is on chain and the channel is force-closing.
    /// Idempotent: a channel already in [`Phase::Forcing`] stays put. Used by
    /// the manager when it first sees a commitment spend the funding output.
    pub fn mark_forcing(&mut self) -> Result<(), ChannelError> {
        if self.phase != Phase::Forcing {
            self.journal.append(&Record::Forcing)?;
            self.phase = Phase::Forcing;
        }
        Ok(())
    }

    /// Records that we punished a revoked broadcast; moves to
    /// [`Phase::Penalised`].
    pub fn mark_penalised(&mut self) -> Result<(), ChannelError> {
        if self.phase != Phase::Penalised {
            self.journal.append(&Record::Penalised)?;
            self.phase = Phase::Penalised;
        }
        Ok(())
    }

    /// Records that we gave the channel up before its funding confirmed (see
    /// [`Record::Abandoned`]); moves to [`Phase::Closed`].
    pub fn mark_abandoned(&mut self) -> Result<(), ChannelError> {
        if self.phase != Phase::Closed {
            self.journal.append(&Record::Abandoned)?;
            self.phase = Phase::Closed;
            self.abandoned = true;
        }
        Ok(())
    }

    /// Whether the channel was given up ([`Machine::mark_abandoned`]), not
    /// closed on chain: its journal says so, should the archive's own record
    /// be missing after a crash.
    pub fn was_abandoned(&self) -> bool {
        self.abandoned
    }

    /// Records that the channel is settled on chain; moves to [`Phase::Closed`].
    pub fn mark_closed(&mut self) -> Result<(), ChannelError> {
        if self.phase != Phase::Closed {
            self.journal.append(&Record::Closed)?;
            self.phase = Phase::Closed;
        }
        Ok(())
    }

    /// Builds (and keeps private) a commitment at `n` for `tier` at the
    /// balances we signed it at, for use in tests of a revoked broadcast.
    pub fn signed_commitment_at(&self, n: u64, tier: FeeTier) -> Result<Transaction, ChannelError> {
        let (bal, their_sigs) = self
            .local_commits
            .get(&n)
            .cloned()
            .ok_or(ChannelError::Invariant("commitment not retained"))?;
        let c = self.our_commitment(n, bal, tier);
        let mut tx = c.tx;
        let params = self.params_at(n);
        let m = params.funding_sighash(&tx, self.network, self.our_index);
        let our_sig = self.signer.sign(&m)?;
        let their_sig = &their_sigs[tier as usize];
        let mut sigs: [&[u8]; 2] = [&[], &[]];
        let mut pks: [&[u8]; 2] = [&[], &[]];
        sigs[self.our_index] = &our_sig;
        sigs[1 - self.our_index] = their_sig;
        pks[self.our_index] = &self.our_pubkey;
        pks[1 - self.our_index] = &self.their_pubkey;
        params.complete_funding_spend(&mut tx, sigs, pks);
        Ok(tx)
    }

    pub fn current_balances(&self) -> Balances {
        self.local_commit_number
            .and_then(|n| self.local_commits.get(&n))
            .map(|(b, _)| *b)
            .unwrap_or([self.params.capacity.units(), 0])
    }

    fn funding(&self) -> Result<OutPoint, ChannelError> {
        self.funding_outpoint
            .ok_or(ChannelError::Invariant("no funding outpoint"))
    }

    // --- Read-only accessors -------------------------------------------------

    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn params(&self) -> &ChannelParams {
        &self.params
    }
    pub fn channel_id(&self) -> Hash256 {
        self.channel_id
    }
    pub fn our_index(&self) -> usize {
        self.our_index
    }
    /// Whether this side holds the initiative under the simultaneous-update
    /// tie-break: the party whose funding-pubkey hash is smaller proposes, and
    /// the other retries after its update lands.
    pub fn has_initiative(&self) -> bool {
        crate::channel::messages::initiative(&self.params.funding) == self.our_index
    }
    pub fn balances(&self) -> Balances {
        self.current_balances()
    }

    /// The balances of the newest state either side has signed: a payment
    /// of ours shows here as soon as we proposed it, one to us as soon as we
    /// hold it.
    pub fn latest_balances(&self) -> Balances {
        let local = self
            .local_commits
            .iter()
            .next_back()
            .map(|(n, (b, _))| (*n, *b));
        let remote = self
            .remote_balances
            .iter()
            .next_back()
            .map(|(n, b)| (*n, *b));
        match (local, remote) {
            (Some((l, lb)), Some((r, rb))) => {
                if r > l {
                    rb
                } else {
                    lb
                }
            }
            (Some((_, b)), None) | (None, Some((_, b))) => b,
            (None, None) => self.current_balances(),
        }
    }

    /// Our balance that the counterparty can no longer take back: the
    /// lowest it is in any of the counterparty's commitments not yet revoked
    /// to us, since the counterparty may still broadcast any of them. A
    /// payment to us counts here only once the payer has revoked the state
    /// before it; a payment of ours counts against us at once.
    pub fn irrevocable_balance(&self) -> u64 {
        let us = self.our_index;
        let latest = self.current_balances()[us];
        let Some(top) = self.remote_commit_number else {
            return latest;
        };
        let low = self.revocations_recv.map_or(0, |m| m + 1);
        if low > top {
            return latest;
        }
        // We countersign the counterparty's state `n` only with the point it
        // announces when it revokes `n - 2`: at most two of its states are
        // ever unrevoked, the two this engine keeps. More than two — a
        // journal written before the fix of C3-1 — and the oldest, which the
        // counterparty may still broadcast, is no longer known here: nothing
        // is counted as ours for good until it revokes.
        if top > low + 1 {
            return 0;
        }
        self.remote_balances
            .range(low..=top)
            .map(|(_, b)| b[us])
            .chain(self.local_commits.range(low..=top).map(|(_, (b, _))| b[us]))
            .chain(std::iter::once(latest))
            .min()
            .unwrap_or(latest)
    }
    pub fn local_commit_number(&self) -> Option<u64> {
        self.local_commit_number
    }
    /// What we keep in the channel to close it alone, as the side that
    /// opened it (see [`txbuild::close_reserve`]); nothing as the other side.
    pub fn close_reserve(&self) -> u64 {
        if self.our_index == FUNDER {
            self.commit_fee(FeeTier::High)
        } else {
            0
        }
    }

    /// What the side that opened the channel keeps to close it alone,
    /// whichever side we are.
    pub fn funder_reserve(&self) -> u64 {
        self.commit_fee(FeeTier::High)
    }

    /// The most the peer can pay us now: its balance, less the close
    /// reserve if it opened the channel.
    pub fn remote_sendable(&self) -> u64 {
        if self.exhausted() {
            return 0;
        }
        let peer = 1 - self.our_index;
        let keep = if peer == FUNDER {
            self.funder_reserve()
        } else {
            0
        };
        self.current_balances()[peer].saturating_sub(keep)
    }

    /// The most we can pay now: our balance, less the close reserve. Nothing
    /// once a sealed channel has come to the end of its chains.
    pub fn sendable(&self) -> u64 {
        if self.exhausted() {
            return 0;
        }
        self.current_balances()[self.our_index].saturating_sub(self.close_reserve())
    }

    /// The state the next proposal, or splice, would take.
    pub fn next_state_number(&self) -> u64 {
        self.next_state()
    }
    pub fn revocation_store(&self) -> &shachain::Store {
        &self.store
    }
    /// The latest state that the other side gave up, as the network is told
    /// it ([`crate::seals`]): one seal for each funding output that a state of
    /// this channel may spend. None in a classic channel.
    pub fn seals(&self) -> Vec<Seal> {
        let latest = self.store.latest_seal().filter(|_| self.sealed());
        let Some((k, x)) = latest else {
            return Vec::new();
        };
        let Ok(condition) = self.params.funding_policy().encode().try_into() else {
            return Vec::new();
        };
        let (k, side) = (k as u32, Side::BOTH[1 - self.our_index]);
        let of = |o| Seal::new(o, side, k, x, Some(condition)).ok();
        self.watched_outpoints()
            .into_iter()
            .filter_map(of)
            .collect()
    }
    pub fn funding_output(&self) -> TxOut {
        self.params.funding_output()
    }
    pub fn funding_outpoint(&self) -> Option<OutPoint> {
        self.funding_outpoint
    }
    /// Every funding output a commitment of this channel may spend: the
    /// current one, and during a splice the one it spends.
    pub fn watched_outpoints(&self) -> Vec<OutPoint> {
        let mut out: Vec<OutPoint> = self.funding_outpoint.into_iter().collect();
        if let Some(sp) = self.splice.as_ref().or(self.retired.as_ref()) {
            out.push(sp.old_outpoint);
        }
        out
    }
    pub fn funding_depth(&self) -> u16 {
        self.funding_depth
    }
    pub fn their_pubkey(&self) -> &[u8] {
        &self.their_pubkey
    }
    pub fn signer(&self) -> &dyn Signer {
        self.signer.as_ref()
    }
}

/// Broadcast-time transaction builders driven by a [`Watch`] decision. These
/// hold a key, so they live on the machine rather than in the watcher.
impl Machine {
    /// Classifies a spend of the funding output robustly, including a commitment
    /// with a single `to_local` output and no `to_remote` — the shape that
    /// defeats the output-count heuristic and let a revoked single-output
    /// broadcast go unpunished.
    ///
    /// The `to_local` output pays a *policy*, whose lock hash is independent of
    /// its value, so we rebuild the policy for each hypothesis (the peer's
    /// revoked state, our own state, the peer's announced latest) and match it
    /// against the output. Only the trimmed-`to_local` shapes (the holder's own
    /// balance was dust, leaving a lone `to_remote`) fall through to the
    /// output-count heuristic [`crate::channel::watcher::classify`].
    pub fn identify_spend(&self, tx: &Transaction) -> Watch {
        let Some(current) = self.funding_outpoint else {
            return Watch::NotOurChannel;
        };
        // During a splice, a commitment may spend the old funding too.
        let spent = tx.inputs.first().map(|i| i.prev_out);
        let funding = match self.splice.as_ref().or(self.retired.as_ref()) {
            Some(sp) if spent == Some(sp.old_outpoint) => sp.old_outpoint,
            _ => current,
        };
        if spent != Some(funding) {
            return Watch::NotOurChannel;
        }
        let n = self.params.state_of(tx);
        let txid = tx.txid();
        let our = self.our_index;
        let peer = 1 - our;
        let policy_out = tx
            .outputs
            .iter()
            .enumerate()
            .find(|(_, o)| o.scheme == crate::sig::SchemeId::Policy)
            .map(|(i, o)| (i as u32, *o));

        if let Some((idx, out)) = policy_out {
            let matches = |holder: usize, point: Hash256| {
                out.pubkey_hash == self.params.to_local_policy(holder, point).lock_hash()
            };
            let as_ref = OutputRef {
                outpoint: OutPoint { txid, index: idx },
                output: out,
            };
            // The peer's revoked commitment: we hold its secret for state `n`,
            // so the to_local point is the hash of that secret.
            if let Some(secret) = self.store.get(shachain::MAX_INDEX - n) {
                if matches(peer, Hash256(sha256(&secret))) {
                    return Watch::RevokedByPeer {
                        state: n,
                        to_local: as_ref,
                        revocation_secret: secret,
                        to_remote: self.find_our_output(tx, txid),
                    };
                }
            }
            // Our own commitment at state `n`.
            if matches(our, self.our_point(n)) {
                return Watch::OurCommitment {
                    state: n,
                    to_local: Some(as_ref),
                    delay: self.params.delay,
                };
            }
            // The peer's latest commitment (point announced, not revealed).
            if let Some(pt) = self.their_points.get(&n).copied() {
                if matches(peer, pt) {
                    let to_remote = self.find_our_output(tx, txid);
                    return Watch::PeerLatest {
                        state: n,
                        to_remote,
                    };
                }
            }
        }
        // No matchable to_local (trimmed to dust): the remaining shapes carry a
        // to_remote key output, which the output-count heuristic reads.
        let ctx = crate::channel::watcher::WatchContext {
            params: &self.params,
            our_index: our,
            store: &self.store,
            latest_state: self.local_commit_number.unwrap_or(0),
        };
        crate::channel::watcher::classify(&ctx, funding, tx)
    }

    /// A key output paying our own funding key (a `to_remote` that is ours).
    fn find_our_output(&self, tx: &Transaction, txid: Hash256) -> Option<OutputRef> {
        let ours = self.params.funding[self.our_index];
        tx.outputs.iter().enumerate().find_map(|(i, o)| {
            (o.scheme == CHANNEL_SCHEME && o.pubkey_hash == ours).then_some(OutputRef {
                outpoint: OutPoint {
                    txid,
                    index: i as u32,
                },
                output: *o,
            })
        })
    }

    /// Builds the signed penalty transaction that sweeps the counterparty's
    /// revoked `to_local` output to `sweep_to`, paying `fee`.
    ///
    /// In a sealed channel it is unsigned, and pays our channel key: the
    /// condition names it, not a wallet address. Like every output paying a
    /// channel key, it is then claimed to the wallet
    /// (`ChannelManager::recover_key_outputs`).
    pub fn build_penalty(
        &self,
        watch: &Watch,
        sweep_to: Hash256,
        fee: u64,
    ) -> Result<Transaction, ChannelError> {
        let Watch::RevokedByPeer {
            state,
            to_local,
            revocation_secret,
            ..
        } = watch
        else {
            return Err(ChannelError::Unexpected);
        };
        let _ = state;
        let holder = 1 - self.our_index;
        let point = Hash256(sha256(revocation_secret));
        let policy = self.params.to_local_policy(holder, point);
        if self.sealed() {
            return Ok(txbuild::forfeit_tx(
                to_local.outpoint,
                &to_local.output,
                &policy,
                *revocation_secret,
                self.params.funding[self.our_index],
                fee,
            ));
        }
        Ok(txbuild::penalty_tx(
            to_local.outpoint,
            &to_local.output,
            &policy,
            *revocation_secret,
            sweep_to,
            fee,
            self.network,
            self.signer.as_ref(),
        )?)
    }

    /// Builds the signed sweep of our own `to_local` output after the delay.
    pub fn build_local_sweep(
        &self,
        watch: &Watch,
        sweep_to: Hash256,
        fee: u64,
    ) -> Result<Transaction, ChannelError> {
        let Watch::OurCommitment {
            state,
            to_local: Some(to_local),
            ..
        } = watch
        else {
            return Err(ChannelError::Unexpected);
        };
        let policy = self
            .params
            .to_local_policy(self.our_index, self.our_point(*state));
        Ok(txbuild::local_sweep_tx(
            to_local.outpoint,
            &to_local.output,
            &policy,
            sweep_to,
            fee,
            self.network,
            self.signer.as_ref(),
        )?)
    }

    /// Builds the signed claim of a `to_remote` output that is already ours.
    pub fn build_to_remote_claim(
        &self,
        to_remote: &crate::channel::watcher::OutputRef,
        sweep_to: Hash256,
        fee: u64,
    ) -> Result<Transaction, ChannelError> {
        Ok(txbuild::to_remote_claim_tx(
            to_remote.outpoint,
            &to_remote.output,
            sweep_to,
            fee,
            self.network,
            self.signer.as_ref(),
        )?)
    }
}
