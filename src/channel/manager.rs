//! The node's channel manager: it owns the running [`Machine`]s, routes
//! inbound messages to the right channel, drives the protocol, and persists
//! through each channel's journal.
//!
//! # Framing
//!
//! A channel travels over the network as an opaque payload (see
//! [`crate::wire::Message::Channel`]), sealed in the authenticated session
//! between the two nodes ([`crate::channel::transport`], carried by
//! [`crate::channel::link`]). This module sees only what a session opened: a
//! 32-byte channel id, a one-byte kind, then a body. Two kinds are control
//! frames the manager handles itself — `Hello` and `HelloBack`, which
//! exchange the two parties' per-channel public keys before the funding policy
//! (and thus the channel id) can exist — and one kind carries an engine
//! [`crate::channel::messages::Message`] verbatim. Routing is by channel id,
//! except the two control frames, which are routed by peer (one open in flight
//! per peer).
//!
//! # Peers
//!
//! A peer is a connection with an established session, registered by
//! [`ChannelManager::on_session`] with the node id the session authenticated.
//! A channel is bound to that node id, journaled beside it, and to nothing
//! else: a frame for a channel is acted on only from a session authenticated
//! as the channel's counterparty, and a new session from it resynchronizes
//! every channel held with it, with a reestablish whose proof covers the
//! session's binding value.
//!
//! # Locking
//!
//! The manager holds its own mutex and never the node's chain lock. Signing and
//! verification happen under the manager mutex only. Anything that touches the
//! chain — building and broadcasting the funding transaction, broadcasting a
//! cooperative close or a penalty — is delegated to hooks the node installs,
//! which take the chain lock themselves, after the cryptography is done.

use crate::address::Network;
use crate::channel::keys::{ChannelKey, NodeIdentity, Signer, CHANNEL_SCHEME};
use crate::channel::machine::{channel_id, ChannelError, Machine, Phase, SyncVerdict};
use crate::channel::messages::Message as ChMsg;
use crate::channel::txbuild;
use crate::channel::verify;
use crate::channel::watcher::{OutputRef, Watch};
use crate::hash::Hash256;
use crate::ser::{Reader, Writer};
use crate::sig;
use crate::tx::{OutPoint, Transaction, TxOut};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const KIND_ENGINE: u8 = 0;
const KIND_HELLO: u8 = 1;
const KIND_HELLO_BACK: u8 = 2;
/// A contact verification message ([`crate::channel::verify`]). Sent only to
/// peers of protocol 6 or later: an older one counts an unknown kind against
/// the sender.
const KIND_VERIFY: u8 = 3;
/// How long a verification may wait for the other wallet before it is
/// dropped: the other holder declared a mismatch, closed its wallet, or never
/// answered. The words of a ready verification do not expire: the holder
/// reads them when the other person is on the phone.
pub const VERIFY_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Records whether the verification on `peer` now waits for the other
/// wallet, and drops those that waited too long.
fn track_waiting(inner: &mut Inner, peer: u64, now: std::time::Instant) {
    let waiting = matches!(
        inner.verifications.get(&peer),
        Some((
            verify::State::Committed { .. } | verify::State::Answered { .. },
            _
        ))
    );
    if waiting {
        inner.verify_waiting.entry(peer).or_insert(now);
    } else {
        inner.verify_waiting.remove(&peer);
    }
}

/// Drops the verifications that have waited longer than
/// [`VERIFY_WAIT_TIMEOUT`] for the other wallet.
fn expire_waiting(inner: &mut Inner, now: std::time::Instant) {
    expire_waiting_in(&mut inner.verifications, &mut inner.verify_waiting, now);
}

type Verifications = HashMap<u64, (verify::State, Option<std::time::Instant>)>;

fn expire_waiting_in(
    verifications: &mut Verifications,
    waiting: &mut HashMap<u64, std::time::Instant>,
    now: std::time::Instant,
) {
    let stale: Vec<u64> = waiting
        .iter()
        .filter(|(_, at)| now.saturating_duration_since(**at) >= VERIFY_WAIT_TIMEOUT)
        .map(|(p, _)| *p)
        .collect();
    for p in stale {
        waiting.remove(&p);
        if matches!(
            verifications.get(&p),
            Some((
                verify::State::Committed { .. } | verify::State::Answered { .. },
                _
            ))
        ) {
            verifications.remove(&p);
        }
    }
}

/// Fee reserved for a cooperative close, a penalty, or a sweep, in units. The
/// sweep builders cap it so a swept output never falls below the dust floor
/// (see [`crate::channel::txbuild::capped_fee`]).
pub const CLOSE_FEE: u64 = crate::channel::txbuild::SWEEP_FEE;

/// Builds and signs the funding transaction paying the given output, and
/// returns it — not broadcast: the manager broadcasts it only once the
/// acceptor has signed our first commitment. Takes the chain and wallet locks
/// itself.
pub type FundFn = dyn Fn(Hash256, TxOut) -> Result<Transaction, String> + Send + Sync;
/// Builds a splice for channel `cid`: the wallet's coins for the addition
/// and its fee, then the funding output at the given outpoint (unsigned,
/// last, with the given sequence number: see
/// [`crate::channel::machine::splice_sequence`]), paying the new funding
/// output and the change. The wallet's own
/// inputs are signed and its coins held back. Not broadcast: the channel
/// signs the funding input once both new commitments are held. Takes the
/// chain and wallet locks itself.
pub type SpliceFn =
    dyn Fn(Hash256, OutPoint, TxOut, TxOut, u32) -> Result<Transaction, String> + Send + Sync;
/// Broadcasts a transaction (cooperative close, penalty, sweep) through the
/// normal mempool and relay.
pub type BroadcastFn = dyn Fn(&Transaction) -> Result<(), String> + Send + Sync;
/// Yields a fresh wallet address to receive swept or claimed funds.
pub type SweepAddrFn = dyn Fn() -> Hash256 + Send + Sync;
/// Holds back (`true`) or releases (`false`) the wallet coins a funding
/// transaction spends, so no other spend selects them while the funding is
/// signed but not yet confirmed. Idempotent; takes the wallet lock itself.
pub type ReserveFn = dyn Fn(&Transaction, bool) + Send + Sync;

/// How far back a startup rescan looks for a channel whose journal holds no
/// funding height (one opened before it was journaled).
pub const MAX_RESCAN_BLOCKS: u64 = 20_000;

/// The chain oracle the block hook and the startup rescan receive: for an
/// unspent outpoint, its confirmation depth (`1` in the tip) and the output
/// itself; `None` once it is spent or absent.
pub type DepthOf<'a> = dyn Fn(&OutPoint) -> Option<(u64, TxOut)> + 'a;

/// What the node must do for the manager when the chain is involved.
pub struct Hooks {
    pub fund: Box<FundFn>,
    /// See [`SpliceFn`].
    pub splice: Box<SpliceFn>,
    pub broadcast: Box<BroadcastFn>,
    pub sweep_address: Box<SweepAddrFn>,
    /// See [`ReserveFn`]: from the funding's signature at Accept until it
    /// confirms, or until the channel is given up.
    pub reserve: Box<ReserveFn>,
    /// Yields a fresh wallet address to receive this party's cooperative-close
    /// payout — a real wallet address the wallet scans and can spend, never a
    /// channel key.
    pub payout_address: Box<SweepAddrFn>,
}

/// What handling one inbound frame produces.
#[derive(Default)]
pub struct Reaction {
    /// Opaque payloads to send back to the peer (already framed).
    pub frames: Vec<Vec<u8>>,
    /// Misconduct points for a malformed or out-of-place frame.
    pub penalize: u32,
}

/// A one-line summary of a channel, for the RPC.
#[derive(Clone, Debug)]
pub struct ChannelSummary {
    pub channel_id: Hash256,
    pub peer: u64,
    pub phase: Phase,
    pub capacity: u64,
    /// Ours irrevocably: what the counterparty can no longer take back by
    /// broadcasting a state it has not revoked (see
    /// [`Machine::irrevocable_balance`]).
    pub local_balance: u64,
    /// Paid to us in the latest state, not yet irrevocable: the payer has
    /// not revoked the state before it. `local_balance + pending_incoming +
    /// remote_balance` is the capacity.
    pub pending_incoming: u64,
    /// The counterparty's balance in the latest state.
    pub remote_balance: u64,
    pub state_number: u64,
    pub funding: Option<OutPoint>,
    /// An update is still settling: proposed, acknowledged, or a revocation
    /// still owed either way.
    pub in_flight: bool,
    /// The last transaction that ends the channel, once confirmed, and the
    /// height it confirmed at: the funds it pays are back in the wallets as
    /// soon as it is [`Self::funding_depth`] deep, long before the channel is
    /// marked closed at the settle depth ([`settle_depth`]).
    pub close_txid: Option<Hash256>,
    pub close_height: Option<u64>,
    /// The confirmations a funding waits for, also the depth a close is
    /// shown done at.
    pub funding_depth: u16,
    /// The splice in progress can no longer confirm: see [`SPLICE_DEAD`].
    pub splice_dead: bool,
    /// The confirmations an addition (a splice) waits for before payments
    /// resume: see [`splice_lock_depth`].
    pub splice_depth: u64,
    /// The to-self delay of a forced close, in blocks: how long the side
    /// that closes alone waits for its own funds, and how long the other side
    /// has to come back online and punish a revoked state.
    pub delay: u16,
    /// Whether we funded the channel: the capacity came from our wallet.
    pub we_funded: bool,
    /// The fee a close without the peer pays ([`FORCE_CLOSE_TIER`]), from the
    /// funder's side.
    pub force_close_fee: u64,
    /// Whether the peer's reestablish was answered on the current
    /// connection: until it is, no payment or close can start.
    pub synced: bool,
    /// When the transaction that ends the channel was first seen confirmed,
    /// in seconds since 1970, alongside [`Self::close_height`].
    pub close_time: Option<u64>,
    /// The height of the block that holds the funding, once one does: the
    /// page counts its confirmations up to [`Self::funding_depth`].
    pub funding_height: Option<u64>,
    /// After our own commitment confirmed: the height from which our side,
    /// held by the delay, can be swept back to the wallet.
    pub release_height: Option<u64>,
    /// The node id the channel is bound to, as its session authenticated it.
    pub peer_identity: String,
    /// The identity address (hex) the peer's session proved, as a contact
    /// pins it: empty until a session with the peer has been seen.
    pub peer_owner: String,
    /// Our copy of the channel is older than the peer's: it can no longer be
    /// operated, the peer is to close it (see [`SyncVerdict::WeAreBehind`]).
    pub behind: bool,
    /// The most we can pay now: our balance, less what the side that opened
    /// the channel keeps to close it alone ([`Self::close_reserve`]).
    pub sendable: u64,
    /// What we keep to close the channel alone: the highest-tier fee of a
    /// commitment, as the side that opened it; nothing as the other side.
    pub close_reserve: u64,
    /// The most the peer can pay us now, less its own close reserve.
    pub remote_sendable: u64,
    /// What the side that opened the channel keeps to close it alone: the
    /// capacity less this is what payments move between the two sides.
    pub funder_reserve: u64,
    /// The peer's last reestablish showed an older copy of the channel than
    /// ours, once: closed with our latest state if the next session shows the
    /// same (see [`SyncVerdict::PeerIsBehind`]); the holder may close it now.
    pub peer_behind: bool,
    /// The peer claimed our copy older without proving it, and the claim has
    /// lapsed: a close alone asks for a confirmation first
    /// ([`ChannelManager::force_close_with`]).
    pub behind_claimed: bool,
    /// A splice in progress: more coins put into the channel.
    pub splice: Option<crate::channel::machine::SpliceStatus>,
    /// The peer's current session takes splices.
    pub splices: bool,
    /// A sealed channel ([`crate::seal`]), and not a classic one.
    pub sealed: bool,
    /// Our last splice was refused: a payment of the peer crossed it.
    pub splice_refused: bool,
    /// The funding left the chain in a reorganization: nothing is signed on
    /// the channel until it confirms again.
    pub funding_gone: bool,
}

/// How a channel ended, as its last phase before it was marked closed tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosedHow {
    /// Both sides signed the final balances.
    Cooperative,
    /// A commitment was broadcast, by either side, and settled after its delay.
    Forced,
    /// A revoked commitment was broadcast and punished.
    Penalty,
    /// Given up: its funding left the chain and a coin of it was spent
    /// elsewhere, buried past any reorganization, so it can never come back
    /// (red-team campaign 9, C7). Nothing came back from it.
    Abandoned,
    /// Closed before this was recorded (a journal from 0.5.2 or earlier).
    Unknown,
}

/// A channel that the other side closed alone, at the last balance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByPeer {
    /// The height of the block that took the state.
    pub height: u64,
    /// When the program that first saw it had started, in seconds since 1970.
    pub started: u64,
    /// It is the one that runs.
    pub this_run: bool,
}

impl ClosedHow {
    pub fn as_str(self) -> &'static str {
        match self {
            ClosedHow::Cooperative => "cooperative",
            ClosedHow::Forced => "forced",
            ClosedHow::Penalty => "penalty",
            ClosedHow::Abandoned => "abandoned",
            ClosedHow::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> ClosedHow {
        match s {
            "cooperative" => ClosedHow::Cooperative,
            "forced" => ClosedHow::Forced,
            "penalty" => ClosedHow::Penalty,
            "abandoned" => ClosedHow::Abandoned,
            _ => ClosedHow::Unknown,
        }
    }
}

/// A closed channel, for the archives: what was put in, what came back, when.
#[derive(Clone, Debug)]
pub struct ArchivedChannel {
    pub channel_id: Hash256,
    pub peer_identity: String,
    /// The peer's identity address (hex), when it was recorded.
    pub peer_owner: String,
    pub capacity: u64,
    pub we_funded: bool,
    /// Our balance in the last state, before any on-chain fee.
    pub final_local: u64,
    /// The counterparty's balance in the last state.
    pub final_remote: u64,
    /// When the channel was closed, in seconds since 1970: when the
    /// transaction that ended it was seen confirmed; for a channel closed
    /// before this was recorded, when its journal was last written.
    pub closed_time: u64,
    /// The height that transaction confirmed at, when recorded.
    pub closed_height: Option<u64>,
    pub how: ClosedHow,
    /// Payments made in the channel, from its history.
    pub payments: usize,
    /// What we put in: the capacity when we opened it, and our additions.
    pub put_in: u64,
    /// What reached our wallet on chain once the channel ended, fees taken:
    /// recorded when the transaction that pays it confirms; `None` when
    /// unknown (a channel closed before 0.5.11, a penalty).
    pub came_back: Option<u64>,
}

/// One payment in a channel's history: the state it settled in, when, and
/// how much our balance moved (negative: we paid; positive: we were paid).
/// Or coins added to the channel (a splice): `added`, by us or the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub state: u64,
    pub time: u64,
    pub delta: i128,
    /// Units put into the channel at this state, `0` for a payment.
    pub added: u64,
    /// Whether we put them in.
    pub added_by_us: bool,
}

/// The time now, in seconds since 1970; 0 on a clock set before it.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A history line: when, the balance, and the coins a splice put in.
type HistoryLine = (u64, u64, Option<(u64, bool)>);

/// Parses a channel history: lines `state time balance`, in the order they
/// were appended. A state appears once (the first line wins: a payment is
/// dated when it settled), states are taken in order, and each entry is the
/// move of our balance from the state before. `initial` is our balance in
/// the first commitment. A malformed line is skipped: the history is a
/// courtesy, never what the channel's funds depend on.
///
/// A splice adds `splice <units> <1 if ours, else 0>` to its line: the
/// coins put in are told apart from a payment.
pub fn parse_history(text: &str, initial: u64) -> Vec<HistoryEntry> {
    let mut by_state: std::collections::BTreeMap<u64, HistoryLine> = Default::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        let splice = match f.len() {
            3 => None,
            6 if f[3] == "splice" => match (f[4].parse::<u64>(), f[5]) {
                (Ok(add), "1") => Some((add, true)),
                (Ok(add), "0") => Some((add, false)),
                _ => continue,
            },
            _ => continue,
        };
        let (Ok(state), Ok(time), Ok(balance)) = (
            f[0].parse::<u64>(),
            f[1].parse::<u64>(),
            f[2].parse::<u64>(),
        ) else {
            continue;
        };
        by_state.entry(state).or_insert((time, balance, splice));
    }
    let mut out = Vec::new();
    let mut previous = initial;
    for (state, (time, balance, splice)) in by_state {
        let (added, added_by_us) = splice.unwrap_or((0, false));
        let ours = if added_by_us { added } else { 0 };
        let delta = i128::from(balance) - i128::from(previous) - i128::from(ours);
        previous = balance;
        if delta != 0 || added != 0 {
            out.push(HistoryEntry {
                state,
                time,
                delta,
                added,
                added_by_us,
            });
        }
    }
    out
}

/// What the splices in a history put into the channel, by both sides: the
/// capacity now, less this, is the capacity it opened with.
pub fn history_additions(text: &str) -> u64 {
    parse_history(text, 0)
        .iter()
        .map(|e| e.added)
        .fold(0u64, u64::saturating_add)
}

struct Chan {
    machine: Machine,
    /// The live network connection id of the peer. Transient: it changes on
    /// every reconnect and is re-bound at the reestablish of the next session
    /// authenticated as `peer_identity`.
    peer: u64,
    /// The counterparty's node id (hex), as its session authenticated it,
    /// persisted beside the journal: what the channel is bound to. A journal
    /// written before the transport holds a legacy id there instead (see
    /// [`is_node_id`]), replaced at the first reestablish that proves the
    /// channel's funding key over an authenticated session.
    peer_identity: String,
    /// The identity address the peer's session proved, persisted beside the
    /// journal once seen: it names the contact the channel is with, also
    /// while the peer is offline and once the channel is archived. Display
    /// only: nothing the channel accepts depends on it.
    peer_owner: Option<Hash256>,
    /// A reestablish that showed the peer's copy older than ours: its
    /// counters, ours then, and the last session established by then. The
    /// holder is told; the node never closes on it by itself (red-team
    /// campaign 8).
    peer_behind: Option<([u64; 4], [u64; 4], u64)>,
    /// The height the transaction that ends the channel confirmed at, and
    /// when this node first saw it there: the date the archives give the
    /// close. Persisted beside the journal.
    closing: Option<(u64, u64)>,
    /// Whether the peer's reestablish has been received and answered on the
    /// current connection. Until it has, a message one side lost may still be
    /// owed, and a new update or close stacked on top of it would be refused
    /// by the peer; so neither starts before. A channel opened on the current
    /// connection starts synchronized.
    synced: bool,
    /// An in-step reestablish has come since this channel was loaded (or it
    /// was opened in this run). Unlike `synced`, a new session does not reset
    /// it: what it guards against is a copy that has not yet shown it holds
    /// the latest state (campaign 14, T3-2, and R1-2).
    in_step_once: bool,
    /// What the channel is waiting for on chain, once a commitment has been
    /// broadcast. `None` while the channel is still off-chain or settled.
    close: Option<CloseTracker>,
    /// The confirmed spend of the funding output the channel last reacted to.
    /// A funding output is spent once per chain: a different spend means the
    /// first left the chain in a reorganization, and the new one is
    /// classified afresh — a revoked commitment that replaced the latest one
    /// is still punished.
    spend: Option<Hash256>,
    /// Whether the coins of our funding transaction are held back in the
    /// wallet (see [`ReserveFn`]).
    reserved: bool,
    /// A transaction other than our funding seen confirmed spending one of
    /// its coins, with its height: once that is buried, the funding can never
    /// confirm and the channel is given up.
    conflict: Option<(Hash256, u64)>,
    /// The last state written to the channel's history (see
    /// [`ChannelManager::note_history`]).
    logged: Option<u64>,
    /// Our copy of the channel is older than the peer's (see
    /// [`SyncVerdict::WeAreBehind`]): nothing may be signed or broadcast on
    /// it. Persisted beside the journal, so a restart keeps it, once proven
    /// (see [`Chan::behind_proven`]).
    behind: bool,
    /// The older copy is proven by the peer's proof (0.5.5 and later).
    /// Written beside the journal, and never lifted. Unproven, the refusal
    /// lasts while the peer keeps saying so, and at most
    /// [`UNPROVEN_BEHIND`] from its first claim (see [`Chan::refuses`]).
    behind_proven: bool,
    /// When the peer first claimed, without proof, that our copy is older.
    behind_since: Option<std::time::Instant>,
    /// Our splice, while its wallet coins are held back.
    splice_held: Option<Transaction>,
    /// Blocks in a row a splice in progress was seen unable to confirm: in
    /// no block, and a coin it adds spent elsewhere. See [`SPLICE_DEAD`].
    splice_dead_blocks: u32,
    /// Our last splice was refused (see [`ChannelSummary::splice_refused`]).
    splice_refused: bool,
    /// The funding of this open channel is no longer confirmed on the active
    /// chain: a reorganization took it away. Nothing is signed on the
    /// channel until it confirms again (red-team campaign 9: both ends kept
    /// paying on a channel whose funding no longer existed). Kept in memory
    /// only, and checked again at every block.
    funding_gone: bool,
    /// The peer's last update or splice, left unsigned while the funding was
    /// gone, as it arrived (connection, frame): handled once the funding is
    /// back, so that neither side waits on a payment in flight until the
    /// next reconnection (round 2 of red-team campaign 9).
    held_frame: Option<(u64, Vec<u8>)>,
}

/// What a closing channel is waiting for on chain, so the block hook can finish
/// the close without any further message from the peer.
enum CloseTracker {
    /// Our own commitment is confirmed; its `to_local` output can be swept only
    /// after `delay` blocks have passed since `commit_height`.
    DelayedSweep {
        to_local: OutputRef,
        state: u64,
        delay: u16,
        commit_height: u64,
    },
    /// A finalizing transaction (claim, or delayed sweep) has been broadcast;
    /// the channel is settled once the output it spends is spent on chain — by
    /// this transaction, or by an earlier version of it broadcast before a
    /// restart. Kept whole, to be broadcast again after a restart.
    Finalizing { spends: OutPoint, tx: Transaction },
    /// A penalty has been broadcast at [`txbuild::penalty_fee`], with the
    /// claim of our own `to_remote` in the revoked commitment when it has
    /// one. While either stays unconfirmed it is announced again at every
    /// block, for the nodes that dropped it or never had it. Settled once
    /// the revoked output is spent — by the penalty, by a version built
    /// before a restart, or, too late, by the cheater — and our `to_remote`
    /// is spent too: `swept` and `claimed` name the spends seen.
    Penalty {
        watch: Box<Watch>,
        /// The height of the first block that held the revoked commitment:
        /// the fee of a sealed channel's penalty rises from there.
        since: u64,
        current: Transaction,
        claim: Option<Transaction>,
        swept: Option<Hash256>,
        claimed: Option<Hash256>,
    },
    /// The transactions `by` that end the channel confirmed, the last at
    /// `height`. The channel is marked closed — and no longer reloaded — only
    /// once that is buried to the settle depth; until then a reorganization
    /// that takes any of them off the chain brings back what was awaited.
    Settling {
        by: Vec<Hash256>,
        height: u64,
        prior: Option<Box<CloseTracker>>,
    },
}

/// At most this many unknown channels a peer reestablished are told (see
/// `Inner::unknown_told`).
const UNKNOWN_TOLD_MAX: usize = 256;
/// Of which, from any one peer.
const UNKNOWN_TOLD_PER_PEER: usize = 2;
/// Openings our wallet could not fund remembered, the latest (see
/// `Inner::given_up`).
const GIVEN_UP_MAX: usize = 64;

/// Channels we accepted that are not yet funded on chain, across all peers.
/// Each holds a journal and is reloaded at every start until it opens or
/// expires. Counted apart from the ones we open, which they never block.
pub const MAX_UNFUNDED_CHANNELS: usize = 32;
/// Channels we accepted from one peer — by connection or announced identity —
/// that are not yet funded on chain.
pub const MAX_UNFUNDED_PER_PEER: usize = 4;
/// Channels we open whose funding is not on chain yet.
pub const MAX_UNFUNDED_OUTBOUND: usize = 32;
/// How long a channel may wait for its funding before it is forgotten, its
/// journal deleted — only when nothing is at stake: our side accepted it and
/// put nothing in, or we fund it and never broadcast the funding.
pub const UNFUNDED_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
/// How long a channel we accepted may wait for the funder's Funding message:
/// an honest funder sends it within a round trip of our Accept.
pub const INBOUND_FUNDING_TTL: std::time::Duration = std::time::Duration::from_secs(3600);

/// Opens in progress from one announced identity, whatever its connections.
pub const MAX_PENDING_PER_IDENTITY: usize = 2;

/// Key indices from this one up are derived for the channels we accept (see
/// [`ChannelManager::acceptor_index`]); below it they count the channels we
/// open.
const ACCEPTOR_INDEX_BASE: u32 = 0x8000_0000;

/// Key indices from this one up to [`ACCEPTOR_INDEX_BASE`] are counted for
/// the channels we accept, from 0.5.3 on: counted, so that a wallet restored
/// from its backup code can derive them again and find what a peer's close
/// paid to them. Below it they count the channels we open; from
/// [`ACCEPTOR_INDEX_BASE`] up, the indices derived from the funder's key that
/// 0.5.2 and earlier gave the channels they accepted.
pub const ACCEPTOR_COUNTER_BASE: u32 = 0x4000_0000;

/// Indices of each kind derived beyond the last one used when looking for
/// funds a close paid to a channel key: a wallet restored from its backup
/// code knows none of its channels.
pub const KEY_SCAN_WINDOW: u32 = 200;

/// How long a claim of a key output is remembered, in blocks: past it, an
/// output still there is claimed again, and the memory of claims stays
/// bounded.
const CLAIM_MEMORY_BLOCKS: u64 = 1_000;

/// Why a channel whose copy is older than the peer's refuses everything.
/// Why a payment or a close waits during a splice.
const SPLICING: &str = "coins are being added to this channel: payments and closes resume \
     once the addition is buried in the chain";

/// Why a cooperative close is not proposed by a side whose share, once it
/// paid the close fee, would be dust: see `ChannelManager::close`.
pub const CLOSE_DUST: &str = "your share of this channel, once the closing fee is paid, would be \
     below the smallest amount the chain keeps, and would be lost: let the other side close it";

/// Why a cooperative close is not proposed by a side whose share cannot pay
/// the close fee. It was refused as "BadParameters", which told nobody what
/// to do (load tests of 0.6.6).
pub const CLOSE_UNPAID: &str = "your share of this channel cannot pay the closing fee: let the \
     other side close it, or close it alone (force)";

/// Why a payment or a cooperative close waits for good: a coin the splice
/// in progress adds was spent by another transaction, so the splice can
/// never confirm, and it was the only way out of the wait.
///
/// # The defect this answers (campaign 10, round 2, `tact`)
///
/// The adder's wallet spent the coin it added before the splice confirmed:
/// both sides waited for the splice for good, payments and closes refused,
/// and nothing said the only way out was a close alone. It is safe: during a
/// splice not in a block, a close alone broadcasts the last state on the old
/// funding, which neither side revoked.
pub const SPLICE_DEAD: &str = "the addition to this channel can no longer happen: a coin it adds \
     was spent elsewhere. Close the channel without the peer: your share comes back after \
     the channel's delay";

/// The refusal of a second addition while the last one is still watched:
/// until it is buried past any reorganization, its old funding is (see
/// `Machine::retired_splice`), and one at a time.
pub const SPLICE_RECENT: &str = "the last addition to this channel is still being buried: \
     another can be added once it is past any reorganization, in about a day";

/// How long a peer's unproven claim that our copy is older holds the channel.
///
/// A peer that really holds a later state proves it (0.5.5 and later) right
/// after its reestablish, within the same session. A claim left unproven
/// this long is not taken as fact: otherwise one signed message with
/// inflated counters, from a peer that simply never proves — or claims to be
/// an older release that cannot — would freeze our side of the channel for
/// good (red-team campaign 6, C1).
pub const UNPROVEN_BEHIND: std::time::Duration = std::time::Duration::from_secs(120);

impl Chan {
    /// The splice in progress can no longer confirm: seen so for the
    /// funding depth in a row. See [`SPLICE_DEAD`].
    fn splice_dead(&self) -> bool {
        self.machine.splicing()
            && self.splice_dead_blocks >= u32::from(self.machine.funding_depth().max(1))
    }

    /// Why a payment or a cooperative close waits during a splice.
    fn splicing_refusal(&self) -> &'static str {
        if self.splice_dead() {
            SPLICE_DEAD
        } else {
            SPLICING
        }
    }

    /// Whether nothing may be signed nor broadcast on this channel: our copy
    /// is proven older, or the peer has just claimed it and may still prove
    /// it.
    /// The transaction that ends the channel confirmed: closed for its owner,
    /// watched until it is buried.
    fn settling(&self) -> bool {
        matches!(self.close, Some(CloseTracker::Settling { .. }))
    }

    fn refuses(&self) -> bool {
        self.behind
            && (self.behind_proven
                || self
                    .behind_since
                    .map_or(true, |t| t.elapsed() < UNPROVEN_BEHIND))
    }
}

/// Why a wallet off the channel scheme closes its channels alone.
const NO_COOPERATIVE_CLOSE: &str = "this wallet cannot receive a cooperative close: close the \
     channel alone, and your share comes back to the identity address";

/// The refusal of anything signed on a channel whose funding a
/// reorganization took off the chain, until it confirms again.
pub const FUNDING_GONE: &str = "the channel's funding is no longer confirmed on the chain (a \
     reorganization took it away): payments wait until it confirms again";

/// The refusal of a close alone after an unproven claim of an older copy has
/// lapsed: the holder confirms it first ([`ChannelManager::force_close_with`]).
pub const UNPROVEN_CLAIM: &str = "the other side said this copy of the channel is older than \
its own, without proving it: if this wallet was restored from a backup, closing alone could \
lose the whole channel. Confirm the close alone to go on";

/// The refusal of a close alone while the peer seems to run an older copy:
/// the holder confirms first that this wallet was not restored from a backup
/// ([`ChannelManager::force_close_with`]).
pub const PEER_OLDER: &str = "the other side seems to run an older copy of the channel: \
if this wallet was restored from a backup, closing alone could lose the whole channel. \
Confirm the close alone to go on";

/// The refusal of a payment, or an addition, on a sealed channel at the end
/// of its chain of secrets ([`crate::seal::LAST_PAID`]).
pub const NO_MORE_PAYMENTS: &str = "this channel has made all the payments it can: close it and \
     open another one";

/// What [`ChannelManager::pay_at`] answers when the channel left the state the
/// caller named. The wallet page reads its first words.
const PAY_MOVED: &str = "the channel moved since this payment was prepared: nothing was paid";

const BEHIND: &str =
    "this copy of the channel is older than your contact's (restored from a backup?): \
     it can no longer be operated from here. Ask your contact to close it: your side \
     comes back to your wallet";

/// The fee tier of every commitment we broadcast to close without the peer.
/// The highest one: there is neither replacement nor child-pays-for-parent,
/// so the version broadcast is the one that must get through a congested
/// pool; the medium tier left funds frozen for as long as a congestion
/// lasted. The funder's balance always covers it (the state machine refuses
/// any state where it would not), and at the relay floor it costs a few
/// thousand units.
pub const FORCE_CLOSE_TIER: crate::channel::txbuild::FeeTier =
    crate::channel::txbuild::FeeTier::High;

/// Channels one peer may hold with this node at once, settled ones aside.
pub const MAX_CHANNELS_PER_PEER: usize = 8;
/// Channels with one peer whose close confirmed and that are still watched,
/// at most: each costs its owner an opening and a close on the chain, and a
/// peer that piles them up is refused a new channel until they are buried.
pub const MAX_SETTLING_PER_PEER: usize = 32;

/// The refusal of a new channel with a peer holding
/// [`MAX_SETTLING_PER_PEER`] recently closed channels.
pub const MANY_RECENT_CHANNELS: &str = "many recent channels with this contact: closed channels \
     stay watched for about a day for your safety; a new one can be opened tomorrow";
/// Channel opens waiting for the peer's next message, across all peers, on
/// each side of the handshake.
pub const MAX_PENDING_OPENS: usize = 16;
/// How long an open may wait for the peer's next message before it is
/// forgotten: an honest handshake answers within seconds, and a peer that
/// sent a `Hello` and vanished must not hold a slot forever.
pub const PENDING_OPEN_TTL: std::time::Duration = std::time::Duration::from_secs(120);

/// How long after its `Hello` an opening kept aside may still be answered
/// ([`ChannelManager::answer_ask`]). The opener forgets its request after
/// [`PENDING_OPEN_TTL`] and holds a later answer against its peer: this
/// leaves the way there and back.
pub const ASK_ANSWER_FOR: std::time::Duration = std::time::Duration::from_secs(100);
/// How long the holder is told of a request that can no longer be answered,
/// for someone whose words are there to confirm: they are asked to try again.
/// Without words it is forgotten at once.
pub const ASK_SHOWN_FOR: std::time::Duration = std::time::Duration::from_secs(600);
/// How long a refused identity is not shown again.
pub const ASK_REFUSED_FOR: std::time::Duration = std::time::Duration::from_secs(600);
/// Requests that can be answered, kept aside at once, one for each identity.
/// When all the places are taken, the oldest one without words gives its own
/// up: a crowd of strangers keeps nobody out who compared the words first.
/// As many again, past their time, are shown to be asked for once more.
pub const MAX_ASKS: usize = 16;
const MAX_REFUSED: usize = 64;

/// An opening asked for by someone this wallet does not know, kept aside
/// until its holder has compared the words with them. Nothing is spent on
/// it: no key, no address, no place among the openings under way.
struct Ask {
    /// Counts the requests since the start: a second one is another.
    id: u64,
    since: std::time::Instant,
    /// The identity address the session proved.
    owner: Hash256,
    peer_identity: String,
    capacity: u64,
    delay: u16,
    /// The `Hello` as it came, to be answered as if it had just come.
    hello: Vec<u8>,
}

/// An [`Ask`], for the holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskSummary {
    /// This request, and no other of this session of the program.
    pub id: u64,
    pub connection: u64,
    pub owner: Hash256,
    pub capacity: u64,
    /// The delay they ask for, in blocks: half of it is how long this wallet
    /// could stay closed while the channel is open.
    pub delay: u16,
    /// Whether the words confirmed now would open the channel by themselves:
    /// past [`ASK_ANSWER_FOR`], the other side has to ask again.
    pub in_time: bool,
}

/// Whether the holder of this wallet confirmed the words of the person behind
/// an identity address.
pub type KnownFn = dyn Fn(&Hash256) -> bool + Send + Sync;

struct PendingFunder {
    since: std::time::Instant,
    index: u32,
    capacity: u64,
    delay: u16,
    depth: u16,
    our_payout: Hash256,
    peer_identity: String,
}

struct PendingAcceptor {
    since: std::time::Instant,
    index: u32,
    funder_pubkey: Vec<u8>,
    capacity: u64,
    delay: u16,
    depth: u16,
    funder_payout: Hash256,
    our_payout: Hash256,
    peer_identity: String,
    /// The opening that followed, of a sealed channel and come before this
    /// node's tip lets one open: answered at the block that does, see
    /// [`ChannelManager::answer_early`].
    early: Option<(Hash256, ChMsg)>,
}

/// A connection whose session is established: what it authenticated.
struct Link {
    /// The peer's node id, hex ([`is_node_id`]).
    identity: String,
    /// The peer's legacy node id, hex, as it signed it in the handshake.
    legacy: String,
    /// The session's binding value: the nonce its reestablish proofs sign.
    binding: [u8; 32],
    /// The hash of the key the session proved, as an ML-DSA-87 address: what
    /// owns the peer's names, and what a contact pins. Set right after the
    /// session is recorded ([`ChannelManager::set_session_owner`]).
    owner: Option<Hash256>,
    /// The peer announced splices and the proof of an older copy
    /// ([`crate::wire::SPLICE_CAPABILITY`]).
    splices: bool,
    /// The peer opens and accepts sealed channels
    /// ([`crate::wire::SEAL_CAPABILITY`]).
    seals: bool,
}

/// Sessions established at once. A connection holds at most one, and the
/// link layer bounds connections; this only caps the map.
const MAX_LINKS: usize = 1024;

struct Inner {
    channels: HashMap<Hash256, Chan>,
    /// Connections with an established session, by connection id.
    links: HashMap<u64, Link>,
    /// Sessions established so far ([`Link::seq`]).
    session_seq: u64,
    pending_funder: HashMap<u64, PendingFunder>,
    /// Openings kept aside for the holder's answer, by connection.
    asks: HashMap<u64, Ask>,
    /// The number of the last of them.
    last_ask: u64,
    /// The identities refused lately.
    refused_asks: Vec<(Hash256, std::time::Instant)>,
    pending_acceptor: HashMap<u64, PendingAcceptor>,
    next_index: u32,
    /// See [`PENDING_OPEN_TTL`]; shortened by tests.
    pending_ttl: std::time::Duration,
    /// See [`UNFUNDED_TTL`]; shortened by tests.
    unfunded_ttl: std::time::Duration,
    /// See [`INBOUND_FUNDING_TTL`]; shortened by tests.
    inbound_funding_ttl: std::time::Duration,
    /// A wallet payout address offered in a Hello or HelloBack and not yet
    /// used by a channel: offered again until one is, so opens that never
    /// complete do not grow the wallet by an address each.
    spare_payout: Option<Hash256>,
    /// Contact verifications, by connection: where each stands, and when its
    /// last commitment arrived.
    verifications: Verifications,
    /// Since when each verification has been waiting for the other wallet
    /// (committed or answered, words not drawn yet). See
    /// [`VERIFY_WAIT_TIMEOUT`].
    verify_waiting: HashMap<u64, std::time::Instant>,
    /// Channels found closed in their journals at start: no longer operated,
    /// still shown, so a restart does not erase what the holder did.
    archived: Vec<ArchivedChannel>,
    /// The next counted acceptor index, past [`ACCEPTOR_COUNTER_BASE`].
    next_acceptor: u32,
    /// The chain's tip as the node last reported it (0 before the first):
    /// what an acceptor records when it signs a funding (see
    /// `signed_at_path`), and what funding depths are measured from.
    tip: u64,
    /// The node reports its tip itself ([`ChannelManager::note_chain`]); until
    /// it does — a manager driven by the block hooks alone — the height they
    /// hand is taken for the tip.
    tip_noted: bool,
    /// Channels a peer reestablished that this node does not know and never
    /// archived, with the peer's node id: most likely open before the wallet
    /// was restored from its backup code. Told once each, at most
    /// [`UNKNOWN_TOLD_MAX`] (campaign 14, RT2-1).
    unknown_told: Vec<(Hash256, String)>,
    /// Openings of ours given up because our own wallet could not fund them
    /// once accepted, the latest [`GIVEN_UP_MAX`]. The acceptor keeps each
    /// up to [`INBOUND_FUNDING_TTL`] and offers its reestablish at every
    /// session meanwhile: a channel this wallet dropped itself, not one it
    /// lost to a restore, so nothing is told.
    given_up: Vec<Hash256>,
    /// Acceptor indices offered in a HelloBack whose open never came:
    /// offered again first, so Hellos that lead nowhere spend no index.
    free_acceptor: Vec<u32>,
    /// The channel keys looked at for funds a close paid them, by the hash
    /// an output names: derived once (see [`ChannelManager::recover_key_outputs`]).
    key_hashes: Option<(u32, u32, HashMap<Hash256, u32>)>,
    /// Outputs paying a channel key already claimed, with the height of the
    /// claim: claimed again only if still unspent a few blocks later.
    claimed: HashMap<OutPoint, u64>,
    /// Connections that announced splices, from their handshake on.
    splice_peers: std::collections::HashSet<u64>,
    /// The same for sealed channels.
    seal_peers: std::collections::HashSet<u64>,
}

impl Inner {
    /// Forgets the opens that waited too long for the peer.
    fn note_given_up(&mut self, cid: Hash256) {
        if self.given_up.len() >= GIVEN_UP_MAX {
            self.given_up.remove(0);
        }
        self.given_up.push(cid);
    }

    fn expire_pending(&mut self) {
        let ttl = self.pending_ttl;
        self.pending_funder.retain(|_, p| p.since.elapsed() < ttl);
        let mut freed = Vec::new();
        self.pending_acceptor.retain(|_, p| {
            let keep = p.since.elapsed() < ttl;
            if !keep {
                freed.push(p.index);
            }
            keep
        });
        self.free_counted(freed);
    }

    /// Whether the words of the person on `peer` are there to compare, or are
    /// being drawn because this holder asked for them. Those the other side
    /// asks for count once they are drawn.
    fn words_on(&self, peer: u64) -> bool {
        matches!(
            self.verifications.get(&peer),
            Some((
                verify::State::Ready { .. } | verify::State::Committed { .. },
                _
            ))
        )
    }

    /// Forgets the requests that can no longer be answered, but for those of
    /// someone with words to confirm, and the refusals of a while ago.
    fn expire_asks(&mut self) {
        expire_waiting(self, std::time::Instant::now());
        let mut late: Vec<(u64, u64)> = Vec::new();
        let mut gone: Vec<u64> = Vec::new();
        for (peer, a) in &self.asks {
            let age = a.since.elapsed();
            if age < ASK_ANSWER_FOR {
                continue;
            }
            if age < ASK_SHOWN_FOR && self.words_on(*peer) {
                late.push((a.id, *peer));
            } else {
                gone.push(*peer);
            }
        }
        // The last ones, should there be too many.
        late.sort_unstable();
        let over = late.len().saturating_sub(MAX_ASKS);
        gone.extend(late.iter().take(over).map(|(_, peer)| *peer));
        for peer in gone {
            self.asks.remove(&peer);
        }
        self.refused_asks
            .retain(|(_, at)| at.elapsed() < ASK_REFUSED_FOR);
    }

    /// A place for one more request: a free one, or that of the oldest
    /// without words. False when everybody there has words to compare.
    fn room_for_ask(&mut self) -> bool {
        let answerable: Vec<(u64, u64)> = self
            .asks
            .iter()
            .filter(|(_, a)| a.since.elapsed() < ASK_ANSWER_FOR)
            .map(|(peer, a)| (a.id, *peer))
            .collect();
        if answerable.len() < MAX_ASKS {
            return true;
        }
        let oldest = answerable
            .into_iter()
            .filter(|(_, peer)| !self.words_on(*peer))
            .min();
        match oldest {
            Some((_, peer)) => self.asks.remove(&peer).is_some(),
            None => false,
        }
    }

    /// Gives counted acceptor indices back, for the next Hello.
    fn free_counted(&mut self, indices: Vec<u32>) {
        for i in indices {
            if (ACCEPTOR_COUNTER_BASE..ACCEPTOR_INDEX_BASE).contains(&i)
                && !self.free_acceptor.contains(&i)
            {
                self.free_acceptor.push(i);
            }
        }
    }

    /// Channels whose funding is not on chain yet: those we accepted
    /// (`inbound`), or those we open.
    fn unfunded(&self, inbound: bool) -> usize {
        self.unfunded_iter(inbound).count()
    }

    fn unfunded_iter(&self, inbound: bool) -> impl Iterator<Item = &Chan> {
        let side = if inbound {
            crate::channel::txbuild::ACCEPTOR
        } else {
            crate::channel::txbuild::FUNDER
        };
        self.channels.values().filter(move |c| {
            matches!(c.machine.phase(), Phase::Opening | Phase::Funded)
                && c.machine.our_index() == side
        })
    }

    /// Unfunded channels we accepted from a peer, by connection or identity.
    fn unfunded_inbound_with(&self, peer: u64, identity: &str) -> usize {
        self.unfunded_iter(true)
            .filter(|c| c.peer == peer || (!identity.is_empty() && c.peer_identity == identity))
            .count()
    }

    /// Room for one more channel accepted from this peer.
    fn inbound_room(&self, peer: u64, identity: &str) -> bool {
        self.unfunded(true) < MAX_UNFUNDED_CHANNELS
            && self.unfunded_inbound_with(peer, identity) < MAX_UNFUNDED_PER_PEER
    }

    /// Channels held with a peer, known by its connection id or its durable
    /// identity: those in progress, open or still closing. A channel whose
    /// close confirmed is closed for its owner, and no longer counts here,
    /// though it is watched until its close is buried (see
    /// [`Self::settling_with`]): eight closes in a day with one contact
    /// refused a ninth channel with it for a day (0.5.10).
    fn channels_with(&self, peer: u64, identity: &str) -> usize {
        self.channels
            .values()
            .filter(|c| c.machine.phase() != Phase::Closed && !c.settling())
            .filter(|c| c.peer == peer || (!identity.is_empty() && c.peer_identity == identity))
            .count()
    }

    /// Channels with a peer whose close confirmed, still watched until it is
    /// buried past any reorganization (see [`settle_depth`]).
    fn settling_with(&self, peer: u64, identity: &str) -> usize {
        self.channels
            .values()
            .filter(|c| c.machine.phase() != Phase::Closed && c.settling())
            .filter(|c| c.peer == peer || (!identity.is_empty() && c.peer_identity == identity))
            .count()
    }
}

/// Seals a frame into a peer's session and queues it (see
/// [`ChannelManager::send`]); installed by the link layer.
pub type SendFn = dyn Fn(u64, Vec<u8>) -> bool + Send + Sync;

pub struct ChannelManager {
    network: Network,
    base_fee_rate: u64,
    wallet_seed: [u8; 32],
    /// The static identity the transport authenticates this node by.
    identity: NodeIdentity,
    /// Where [`ChannelManager::send`] goes: the link layer's sealing send.
    outbound: std::sync::RwLock<Option<Box<SendFn>>>,
    journal_dir: PathBuf,
    default_delay: u16,
    default_depth: u16,
    hooks: Hooks,
    /// When this program started, in seconds since 1970.
    started: u64,
    inner: Mutex<Inner>,
    /// Set while [`ChannelManager::rescan`] replays past blocks: reactions are
    /// computed but nothing is broadcast until the replay reaches the tip.
    replaying: AtomicBool,
    /// Whether sealed channels are opened and accepted: see
    /// [`ChannelManager::offers_seals`].
    sealed: AtomicBool,
    /// Blocks the last start-up rescan could not read (see
    /// [`ChannelManager::rescan`]).
    rescan_unread: std::sync::atomic::AtomicU64,
    /// Transactions decided while the channel lock was held, broadcast once
    /// it is released (the broadcast hook takes the chain lock).
    to_broadcast: Mutex<Vec<(Transaction, &'static str)>>,
    /// Splices whose wallet coins are to be released, once no lock of ours
    /// is held (the wallet's hook takes the wallet's).
    to_release: Mutex<Vec<Transaction>>,
    /// Set when no new channel may be opened or accepted, with the reason:
    /// a wallet whose addresses are not of [`CHANNEL_SCHEME`] would be paid
    /// by every close an output no key of it can ever spend.
    opens_refused: std::sync::OnceLock<String>,
    /// Whom an opening is accepted from by itself (see
    /// [`ChannelManager::set_known`]). Not set: from everybody.
    known: std::sync::OnceLock<Box<KnownFn>>,
    /// The notice of a request kept aside was printed.
    ask_said: std::sync::atomic::AtomicBool,
    /// See [`ChannelManager::note_chain`].
    catching_up: std::sync::atomic::AtomicBool,
    /// The notice of a refused opening while catching up was printed.
    catching_up_said: std::sync::atomic::AtomicBool,
}

fn write_frame(cid: Hash256, kind: u8, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::with_capacity(33 + body.len());
    w.bytes(cid.as_bytes());
    w.u8(kind);
    w.bytes(body);
    w.finish()
}

impl ChannelManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: Network,
        base_fee_rate: u64,
        wallet_seed: [u8; 32],
        journal_dir: PathBuf,
        default_delay: u16,
        default_depth: u16,
        hooks: Hooks,
    ) -> ChannelManager {
        let mgr = ChannelManager {
            network,
            base_fee_rate,
            identity: NodeIdentity::derive(&wallet_seed),
            outbound: std::sync::RwLock::new(None),
            wallet_seed,
            journal_dir,
            default_delay,
            default_depth,
            hooks,
            started: unix_now(),
            replaying: AtomicBool::new(false),
            sealed: AtomicBool::new(crate::seal::OFFERED),
            rescan_unread: std::sync::atomic::AtomicU64::new(0),
            opens_refused: std::sync::OnceLock::new(),
            known: std::sync::OnceLock::new(),
            ask_said: std::sync::atomic::AtomicBool::new(false),
            catching_up: std::sync::atomic::AtomicBool::new(false),
            catching_up_said: std::sync::atomic::AtomicBool::new(false),
            inner: Mutex::new(Inner {
                channels: HashMap::new(),
                links: HashMap::new(),
                session_seq: 0,
                pending_funder: HashMap::new(),
                pending_acceptor: HashMap::new(),
                next_index: 0,
                asks: HashMap::new(),
                last_ask: 0,
                refused_asks: Vec::new(),
                pending_ttl: PENDING_OPEN_TTL,
                spare_payout: None,
                unfunded_ttl: UNFUNDED_TTL,
                inbound_funding_ttl: INBOUND_FUNDING_TTL,
                verifications: HashMap::new(),
                verify_waiting: HashMap::new(),
                archived: Vec::new(),
                next_acceptor: 0,
                tip: 0,
                tip_noted: false,
                unknown_told: Vec::new(),
                given_up: Vec::new(),
                free_acceptor: Vec::new(),
                key_hashes: None,
                claimed: HashMap::new(),
                splice_peers: Default::default(),
                seal_peers: Default::default(),
            }),
            to_broadcast: Mutex::new(Vec::new()),
            to_release: Mutex::new(Vec::new()),
        };
        // Reload every channel persisted under `journal_dir`, so a restart —
        // clean or after a crash — finds its channels again, with the watcher
        // armed, instead of an empty map over funds it can no longer manage.
        mgr.reload();
        mgr
    }

    /// Enumerates the journal directory and replays each channel back into the
    /// map. Each journal's signing key is the wallet key at some channel index;
    /// the index is not stored, so we recover it by deriving keys in order and
    /// matching the public key the opening record carries. On regtest a handful
    /// of indices are in play, so the search is short and runs once at startup.
    fn reload(&self) {
        let entries = match std::fs::read_dir(&self.journal_dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        use crate::channel::journal::{Journal, Record};
        // (journal path, our funding pubkey, journaled key index) for every
        // intact channel journal.
        let mut found: Vec<(PathBuf, Vec<u8>, Option<u32>)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("jrnl") {
                continue;
            }
            let (_journal, records) = match Journal::open(&path) {
                Ok(j) => j,
                Err(e) => {
                    // Left as it is: the channel is not managed until the
                    // journal is recovered, but nothing in it is destroyed.
                    eprintln!("ALERT: {e}; this channel is not loaded");
                    continue;
                }
            };
            let Some(Record::Opened {
                channel_id,
                our_pubkey,
                key_index,
                ..
            }) = records.first()
            else {
                continue;
            };
            // Every file of a channel is found by its id: a journal under
            // another name would be loaded and never expired, its other
            // files looked for in vain. Set aside, never deleted.
            if path != self.journal_path(*channel_id) {
                let aside = path.with_extension("jrnl.stray");
                let moved = std::fs::rename(&path, &aside).is_ok();
                eprintln!(
                    "ALERT: channel journal {} holds channel {}, not the one its name gives; \
                     {}; this channel is not loaded",
                    path.display(),
                    channel_id.to_hex(),
                    if moved {
                        format!("set aside as {}", aside.display())
                    } else {
                        "left in place".to_string()
                    }
                );
                continue;
            }
            // In the opening record; in journals written before it was, in a
            // record of its own.
            let index = key_index.or_else(|| {
                records.iter().find_map(|r| match r {
                    Record::KeyIndex { index } => Some(*index),
                    _ => None,
                })
            });
            found.push((path, our_pubkey.clone(), index));
        }
        let mut g = self.inner.lock().unwrap();
        g.next_index = self.read_next_index();
        g.next_acceptor = self.read_next_acceptor();
        let mut legacy = Vec::new();
        for (path, pubkey, index) in found {
            // The journaled index, checked against the key it must give.
            match index.filter(|&i| self.signer(i).pubkey() == pubkey.as_slice()) {
                Some(i) => self.load_channel(&mut g, &path, i),
                None => legacy.push((path, pubkey)),
            }
        }
        if legacy.is_empty() {
            return;
        }
        // Journals written before the index was: find it by deriving keys in
        // order. The cap bounds the search.
        let cap = (legacy.len() as u32)
            .saturating_mul(64)
            .saturating_add(1024)
            .max(g.next_index.saturating_add(64));
        let mut index = 0u32;
        while !legacy.is_empty() && index < cap {
            let pk = self.signer(index).pubkey().to_vec();
            if let Some(pos) = legacy.iter().position(|(_, candidate)| *candidate == pk) {
                let (path, _) = legacy.remove(pos);
                self.load_channel(&mut g, &path, index);
            }
            index += 1;
        }
        // A journal no key of this wallet opens: its channel cannot be
        // operated, and its funds may need attention. Never silently.
        for (path, _) in legacy {
            eprintln!(
                "ALERT: channel journal {} matches no key of this wallet; the channel is not loaded",
                path.display()
            );
        }
    }

    /// Reopens one channel journal with the key at `index` and adds it, unless
    /// settled.
    fn load_channel(&self, g: &mut Inner, path: &std::path::Path, index: u32) {
        if index < ACCEPTOR_COUNTER_BASE {
            g.next_index = g.next_index.max(index + 1);
        } else if index < ACCEPTOR_INDEX_BASE {
            g.next_acceptor = g.next_acceptor.max(index - ACCEPTOR_COUNTER_BASE + 1);
        }
        match Machine::reopen(path, self.network, self.signer(index), self.base_fee_rate) {
            Ok(mut machine) => {
                let _ = machine.note_key_index(index);
                if matches!(machine.phase(), Phase::Closed) {
                    // Not operated any more; kept for the archives, unless it
                    // never reached the chain (an abandoned open moved no
                    // funds and is no history).
                    if self.reached_chain(&machine) {
                        let entry = self.archived_entry(&machine, path);
                        g.archived.push(entry);
                    }
                    return;
                }
                let cid = machine.channel_id();
                // The peer's connection is transient; its node id, persisted
                // in a sidecar, tells which session the channel is with.
                let peer_identity = self.read_peer_identity(cid);
                let behind = self.behind_path(cid).exists();
                let peer_owner = self.read_owner(cid);
                let closing = self.read_closing(cid);
                g.channels.insert(
                    cid,
                    Chan {
                        machine,
                        peer: u64::MAX,
                        peer_identity,
                        peer_owner,
                        peer_behind: None,
                        closing,
                        synced: false,
                        in_step_once: false,
                        close: None,
                        spend: None,
                        reserved: false,
                        funding_gone: false,
                        held_frame: None,
                        conflict: None,
                        logged: None,
                        behind,
                        behind_proven: behind,
                        behind_since: None,
                        splice_held: None,
                        splice_dead_blocks: 0,
                        splice_refused: false,
                    },
                );
            }
            Err(e) => eprintln!(
                "ALERT: channel journal {} could not be reopened: {e:?}",
                path.display()
            ),
        }
    }

    /// Shortens how long an open may wait for the peer (see
    /// [`PENDING_OPEN_TTL`]), for tests.
    #[doc(hidden)]
    pub fn set_pending_open_ttl(&self, ttl: std::time::Duration) {
        self.inner.lock().unwrap().pending_ttl = ttl;
    }

    /// Opens waiting for the peer: `(as funder, as acceptor)`.
    pub fn pending_opens(&self) -> (usize, usize) {
        let mut g = self.inner.lock().unwrap();
        g.expire_pending();
        (g.pending_funder.len(), g.pending_acceptor.len())
    }

    /// The openings of ours that will still take coins from the wallet, by
    /// the capacity each funds, in the order their fundings are most likely
    /// built: those answered and not built yet, then those sent and not
    /// answered yet, the oldest first in each. Their coins are only held
    /// back once built. An opening sent to connection `replaced` is left
    /// out: the next opening sent there replaces it.
    ///
    /// An answered opening counts only within [`PENDING_OPEN_TTL`] of its
    /// journal: an honest acceptor answers within seconds. One whose Accept
    /// never came — the peer went quiet, or our Open was lost — stays in
    /// `opening` for a day, and counted all that time, refusing any opening
    /// the wallet could not fund twice over. Should its Accept come later
    /// and the wallet no longer fund it, it is given up then.
    pub fn openings_to_fund(&self, replaced: u64) -> Vec<u64> {
        let mut g = self.inner.lock().unwrap();
        g.expire_pending();
        let ttl = g.pending_ttl;
        let mut answered: Vec<(std::time::Duration, Hash256, u64)> = g
            .unfunded_iter(false)
            .filter(|c| {
                c.machine.phase() == Phase::Opening && c.machine.funding_outpoint().is_none()
            })
            .filter_map(|c| {
                let cid = c.machine.channel_id();
                // An age that cannot be read counts as none: still counted.
                let age = std::fs::metadata(self.journal_path(cid))
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .unwrap_or_default();
                (age < ttl).then(|| (age, cid, c.machine.params().capacity.units()))
            })
            .collect();
        answered.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut sent: Vec<(std::time::Instant, u64)> = g
            .pending_funder
            .iter()
            .filter(|(peer, _)| **peer != replaced)
            .map(|(_, p)| (p.since, p.capacity))
            .collect();
        sent.sort_by_key(|s| s.0);
        answered
            .into_iter()
            .map(|a| a.2)
            .chain(sent.into_iter().map(|s| s.1))
            .collect()
    }

    /// The network the channels live on.
    pub fn network(&self) -> Network {
        self.network
    }

    /// This node's channel identity, the key its transport sessions are
    /// authenticated with.
    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    /// This node's full node id (64 hex): what a peer's session authenticates
    /// it as, and what the peer binds its channels with us to.
    pub fn node_id(&self) -> String {
        self.identity
            .id()
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The authenticated node id (hex) of the session on connection `peer`.
    pub fn peer_node_id(&self, peer: u64) -> Option<String> {
        let g = self.inner.lock().unwrap();
        g.links.get(&peer).map(|l| l.identity.clone())
    }

    /// Records the identity address the session on `peer` proved.
    pub fn set_session_owner(&self, peer: u64, owner: Hash256) {
        let mut g = self.inner.lock().unwrap();
        if let Some(l) = g.links.get_mut(&peer) {
            l.owner = Some(owner);
        }
        self.fill_owners(&mut g);
    }

    /// The identity address the session on connection `peer` proved: the
    /// hash of its key, as the owner of its names.
    pub fn peer_owner(&self, peer: u64) -> Option<Hash256> {
        let g = self.inner.lock().unwrap();
        g.links.get(&peer).and_then(|l| l.owner)
    }

    /// The binding value of the session on connection `peer`.
    pub fn session_binding(&self, peer: u64) -> Option<[u8; 32]> {
        let g = self.inner.lock().unwrap();
        g.links.get(&peer).map(|l| l.binding)
    }

    /// A connection whose session proved `owner`, if any (the lowest id).
    pub fn connection_of_owner(&self, owner: &Hash256) -> Option<u64> {
        let g = self.inner.lock().unwrap();
        g.links
            .iter()
            .filter(|(_, l)| l.owner.as_ref() == Some(owner))
            .map(|(id, _)| *id)
            .min()
    }

    /// This node's identity address: the hash of its identity key, as the
    /// owner of its names.
    pub fn own_owner(&self) -> Hash256 {
        crate::sig::pubkey_hash(CHANNEL_SCHEME, self.identity.pubkey())
    }

    // --- Contact verification ----------------------------------------------

    /// Starts verifying the peer on connection `peer` with `count` words.
    /// The caller checked that the peer speaks protocol 6.
    pub fn start_verification(&self, peer: u64, count: u8) -> Result<(), String> {
        if count != verify::WORDS_DEFAULT && count != verify::WORDS_STRONG {
            return Err("4 or 6 words".into());
        }
        let id = crate::rng::bytes::<{ verify::ID_LEN }>().map_err(|e| format!("{e:?}"))?;
        let nonce = crate::rng::bytes::<32>().map_err(|e| format!("{e:?}"))?;
        let frame = {
            let mut g = self.inner.lock().unwrap();
            expire_waiting(&mut g, std::time::Instant::now());
            if !g.links.get(&peer).is_some_and(|l| l.owner.is_some()) {
                return Err("no session with this peer".into());
            }
            if matches!(g.verifications.get(&peer), Some((verify::State::Failed, _))) {
                return Err(
                    "the words did not match on this connection: reconnect to verify again".into(),
                );
            }
            let (state, msg) = verify::start(count, id, nonce);
            g.verifications.insert(peer, (state, None));
            g.verify_waiting.remove(&peer);
            track_waiting(&mut g, peer, std::time::Instant::now());
            write_frame(Hash256::ZERO, KIND_VERIFY, &msg.encode())
        };
        if self.send(peer, frame) {
            Ok(())
        } else {
            Err("the peer is not connected".into())
        }
    }

    fn on_verify(&self, peer: u64, binding: [u8; 32], body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let msg = verify::VerifyMsg::decode(body).ok_or("bad verification message")?;
        let fresh = crate::rng::bytes::<32>().map_err(|e| format!("{e:?}"))?;
        let us = self.own_owner();
        let mut g = self.inner.lock().unwrap();
        let Some(them) = g.links.get(&peer).and_then(|l| l.owner) else {
            return Ok(Vec::new());
        };
        let now = std::time::Instant::now();
        let entry = g.verifications.get(&peer);
        // A commitment per second at most: each one asks the other holder to
        // read words, and a flood of them is an annoyance, not a protocol.
        if matches!(msg, verify::VerifyMsg::Commit { .. })
            && entry
                .and_then(|(_, at)| *at)
                .is_some_and(|at| now.duration_since(at) < std::time::Duration::from_secs(1))
        {
            return Err("verification requests too fast".into());
        }
        let parties = verify::Parties {
            binding,
            us,
            peer: them,
        };
        let is_commit = matches!(msg, verify::VerifyMsg::Commit { .. });
        let last = entry.and_then(|(_, at)| *at);
        match verify::receive(entry.map(|(s, _)| s), msg, &parties, fresh) {
            Ok((state, reply)) => {
                g.verifications
                    .insert(peer, (state, if is_commit { Some(now) } else { last }));
                if is_commit {
                    g.verify_waiting.remove(&peer);
                }
                track_waiting(&mut g, peer, now);
                Ok(reply
                    .map(|m| vec![write_frame(Hash256::ZERO, KIND_VERIFY, &m.encode())])
                    .unwrap_or_default())
            }
            // Out of order, or refused after a mismatch: dropped, not
            // charged. A crossing or a late message is not misconduct.
            Err(_) => Ok(Vec::new()),
        }
    }

    /// Where the verification on connection `peer` stands.
    pub fn verification(&self, peer: u64) -> Option<verify::State> {
        let mut g = self.inner.lock().unwrap();
        expire_waiting(&mut g, std::time::Instant::now());
        g.verifications.get(&peer).map(|(s, _)| s.clone())
    }

    /// Every verification under way or ready, by connection, with the
    /// identity address its session proved.
    pub fn verifications(&self) -> Vec<(u64, Hash256, verify::State)> {
        let mut g = self.inner.lock().unwrap();
        expire_waiting(&mut g, std::time::Instant::now());
        let mut v: Vec<(u64, Hash256, verify::State)> = g
            .verifications
            .iter()
            .filter_map(|(p, (s, _))| {
                g.links
                    .get(p)
                    .and_then(|l| l.owner)
                    .map(|o| (*p, o, s.clone()))
            })
            .collect();
        v.sort_by_key(|(p, _, _)| *p);
        v
    }

    /// The holder read the words: `matched` or not. A match ends the
    /// verification; a mismatch refuses any other on this connection.
    pub fn conclude_verification(&self, peer: u64, matched: bool) {
        let mut g = self.inner.lock().unwrap();
        if matched {
            g.verifications.remove(&peer);
        } else {
            g.verifications.insert(peer, (verify::State::Failed, None));
        }
        g.verify_waiting.remove(&peer);
    }

    /// Installs where [`ChannelManager::send`] goes.
    pub fn set_outbound(&self, send: Box<SendFn>) {
        if let Ok(mut g) = self.outbound.write() {
            *g = Some(send);
        }
    }

    /// Sends a frame this manager produced to `peer`, sealed in its session.
    /// False when the peer holds no session, or nothing is installed.
    pub fn send(&self, peer: u64, frame: Vec<u8>) -> bool {
        match self.outbound.read() {
            Ok(g) => g.as_ref().is_some_and(|f| f(peer, frame)),
            Err(_) => false,
        }
    }

    /// The payout address to offer in a Hello or HelloBack: the spare one if
    /// any, else a fresh wallet address — drawn without the manager's lock
    /// held, since drawing one writes the wallet.
    fn spare_payout(&self) -> Hash256 {
        if let Some(p) = self.inner.lock().unwrap().spare_payout {
            return p;
        }
        let fresh = (self.hooks.payout_address)();
        *self.inner.lock().unwrap().spare_payout.get_or_insert(fresh)
    }

    /// The shortest to-self delay we accept from a funder: our own default
    /// delay, never below the network's floor.
    pub fn acceptor_min_delay(&self) -> u16 {
        let terms = crate::channel::terms(self.network);
        self.default_delay.max(terms.min_delay).min(terms.max_delay)
    }

    /// The key index of a channel we accept: counted from
    /// [`ACCEPTOR_COUNTER_BASE`], so that a wallet restored from its backup
    /// code derives it again (see [`Self::recover_key_outputs`]). An index
    /// offered to a Hello that led nowhere is offered again first, so Hellos
    /// that never become channels spend none. Until 0.5.2 the index derived
    /// from the funder's key, which nothing but the channel's journal could
    /// find again.
    fn acceptor_index(&self, g: &mut Inner) -> u32 {
        if let Some(i) = g.free_acceptor.pop() {
            return i;
        }
        let i = ACCEPTOR_COUNTER_BASE + g.next_acceptor;
        g.next_acceptor += 1;
        let _ = crate::channel::journal::atomic_write(
            &self.journal_dir.join("next_acceptor_index"),
            &g.next_acceptor.to_le_bytes(),
        );
        i
    }

    fn read_next_acceptor(&self) -> u32 {
        std::fs::read(self.journal_dir.join("next_acceptor_index"))
            .ok()
            .and_then(|b| {
                b.get(..4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            })
            .unwrap_or(0)
    }

    fn next_index_path(&self) -> PathBuf {
        self.journal_dir.join("next_index")
    }

    fn write_next_index(&self, next: u32) {
        let _ = crate::channel::journal::atomic_write(&self.next_index_path(), &next.to_le_bytes());
    }

    fn read_next_index(&self) -> u32 {
        std::fs::read(self.next_index_path())
            .ok()
            .and_then(|b| {
                b.get(..4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            })
            .unwrap_or(0)
    }

    pub(crate) fn signer(&self, index: u32) -> Box<dyn Signer> {
        Box::new(ChannelKey::derive(&self.wallet_seed, index))
    }

    /// The sidecar file holding the node id a channel is bound to, beside its
    /// journal. Kept out of the journal so the engine's crash-safe record
    /// format is untouched. It decides which session the channel listens to,
    /// not what the channel accepts: every frame that moves it is signed by
    /// the counterparty's funding key.
    fn peer_identity_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.peer", cid.to_hex()))
    }

    fn write_peer_identity(&self, cid: Hash256, identity: &str) {
        let _ = crate::channel::journal::atomic_write(
            &self.peer_identity_path(cid),
            identity.as_bytes(),
        );
    }

    /// The sidecar holding the identity address of a channel's peer, in hex.
    fn owner_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.owner", cid.to_hex()))
    }

    fn write_owner(&self, cid: Hash256, owner: &Hash256) {
        let _ =
            crate::channel::journal::atomic_write(&self.owner_path(cid), owner.to_hex().as_bytes());
    }

    fn read_owner(&self, cid: Hash256) -> Option<Hash256> {
        let text = std::fs::read_to_string(self.owner_path(cid)).ok()?;
        Hash256::from_hex(text.trim())
    }

    /// Gives the channels whose peer's identity address is not known yet the
    /// one a session with the same node id has proved, and keeps it.
    fn fill_owners(&self, g: &mut Inner) {
        let Inner {
            channels, links, ..
        } = g;
        for c in channels.values_mut().filter(|c| c.peer_owner.is_none()) {
            let found = links
                .values()
                .find(|l| !c.peer_identity.is_empty() && l.identity == c.peer_identity)
                .and_then(|l| l.owner);
            if let Some(o) = found {
                self.write_owner(c.machine.channel_id(), &o);
                c.peer_owner = Some(o);
            }
        }
    }

    /// The sidecar marking a channel whose copy is older than the peer's.
    fn behind_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.behind", cid.to_hex()))
    }

    fn write_behind(&self, cid: Hash256) {
        let _ = crate::channel::journal::atomic_write(&self.behind_path(cid), b"behind\n");
    }

    /// The sidecar recording how and when a channel ended: `height time how`.
    fn end_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.end", cid.to_hex()))
    }

    /// The sidecar listing the channel's settled states, one line each:
    /// `state time our_balance`. Kept out of the journal, whose records the
    /// channel's safety depends on; this one only tells the holder what
    /// happened.
    fn history_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.history", cid.to_hex()))
    }

    /// Records how a channel ended, once its last transaction confirmed at
    /// `height`, dated when that confirmation was first seen. Best effort:
    /// the archives fall back on the journal's date.
    fn write_end(&self, cid: Hash256, height: u64, how: ClosedHow) {
        let time = self
            .read_closing(cid)
            .filter(|(h, _)| *h == height)
            .map_or_else(unix_now, |(_, t)| t);
        let line = format!("{height} {time} {}\n", how.as_str());
        let _ = crate::channel::journal::atomic_write(&self.end_path(cid), line.as_bytes());
    }

    /// Who closed: the sidecar of a channel that the other side closed alone,
    /// at the last balance: the height of the block, and when the program that
    /// first saw it there had started. Nothing else has one.
    fn by_peer_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.bypeer", cid.to_hex()))
    }

    fn note_by_peer(&self, cid: Hash256, height: u64, by_peer: bool) {
        let path = self.by_peer_path(cid);
        if !by_peer {
            let _ = std::fs::remove_file(path);
        } else if self.closed_by_peer(cid).map(|c| c.height) != Some(height) {
            let line = format!("{height} {}\n", self.started);
            let _ = crate::channel::journal::atomic_write(&path, line.as_bytes());
        }
    }

    /// Did the other side close this channel alone, at its last balance?
    pub fn closed_by_peer(&self, cid: Hash256) -> Option<ByPeer> {
        let text = std::fs::read_to_string(self.by_peer_path(cid)).ok()?;
        let mut it = text.split_ascii_whitespace().map(|v| v.parse::<u64>().ok());
        let (height, started) = (it.next()??, it.next()??);
        Some(ByPeer {
            height,
            started,
            this_run: started == self.started,
        })
    }

    /// The sidecar dating the confirmation of the transaction that ends a
    /// channel: `height time`.
    fn closing_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.closing", cid.to_hex()))
    }

    fn read_closing(&self, cid: Hash256) -> Option<(u64, u64)> {
        let text = std::fs::read_to_string(self.closing_path(cid)).ok()?;
        let mut it = text.split_ascii_whitespace();
        let height = it.next()?.parse().ok()?;
        let time = it.next()?.parse().ok()?;
        Some((height, time))
    }

    /// Dates the confirmation of the transaction that ends a channel, the
    /// first time it is seen at its height (again after a reorganization
    /// moved it).
    fn note_closing(&self, chan: &mut Chan) {
        let Some(CloseTracker::Settling { height, .. }) = &chan.close else {
            return;
        };
        let height = *height;
        if chan.closing.is_some_and(|(h, _)| h == height) {
            return;
        }
        let seen = (height, unix_now());
        let _ = crate::channel::journal::atomic_write(
            &self.closing_path(chan.machine.channel_id()),
            format!("{} {}\n", seen.0, seen.1).as_bytes(),
        );
        chan.closing = Some(seen);
    }

    /// Appends the channel's latest state to its history once it has
    /// settled: no update in flight, and a state not written yet.
    fn note_history(&self, chan: &mut Chan) {
        // A splice is written once both sides hold its first new state, and
        // its line names the coins put in.
        if let Some(st) = chan.machine.splice_status() {
            let state = chan.machine.local_commit_number();
            if st.signed && state.is_some() && chan.logged < state {
                let state = state.unwrap_or(0);
                let balance = chan.machine.latest_balances()[chan.machine.our_index()];
                let line = format!(
                    "{state} {} {balance} splice {} {}\n",
                    unix_now(),
                    st.add,
                    u8::from(st.ours)
                );
                if self.append_history(chan.machine.channel_id(), &line) {
                    chan.logged = Some(state);
                }
            }
            return;
        }
        if chan.machine.update_in_flight() {
            return;
        }
        let Some(state) = chan.machine.local_commit_number() else {
            return;
        };
        if chan.logged.is_some_and(|l| l >= state) {
            return;
        }
        let us = chan.machine.our_index();
        let balance = chan.machine.latest_balances()[us];
        let line = format!("{state} {} {balance}\n", unix_now());
        if self.append_history(chan.machine.channel_id(), &line) {
            chan.logged = Some(state);
        }
    }

    /// Appends `line` to the channel's history. A line a full disk cut short
    /// is cut off again, so the next one is not glued to it.
    fn append_history(&self, cid: Hash256, line: &str) -> bool {
        use std::io::Write;
        let path = self.history_path(cid);
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .is_ok_and(|mut f| {
                crate::channel::journal::append_whole(&path, &mut f, line.as_bytes(), |f, b| {
                    f.write_all(b)
                })
                .is_ok()
            })
    }

    /// Our balance when the channel opened: the whole capacity for the
    /// funder — the capacity now, less what splices added since, as its
    /// `history` tells — nothing for the acceptor.
    fn initial_balance(machine: &Machine, history: &str) -> u64 {
        if machine.our_index() == crate::channel::txbuild::FUNDER {
            machine
                .params()
                .capacity
                .units()
                .saturating_sub(history_additions(history))
        } else {
            0
        }
    }

    /// The payments made in a channel, oldest first.
    pub fn history(&self, cid: Hash256) -> Vec<HistoryEntry> {
        let text = std::fs::read_to_string(self.history_path(cid)).unwrap_or_default();
        let initial = {
            let g = self.inner.lock().unwrap();
            match g.channels.get(&cid) {
                Some(c) => Self::initial_balance(&c.machine, &text),
                None => match g.archived.iter().find(|a| a.channel_id == cid) {
                    Some(a) if a.we_funded => a.capacity.saturating_sub(history_additions(&text)),
                    Some(_) => 0,
                    None => return Vec::new(),
                },
            }
        };
        parse_history(&text, initial)
    }

    /// The archive entry of a closed channel reopened from `path`.
    fn archived_entry(&self, machine: &Machine, path: &std::path::Path) -> ArchivedChannel {
        let cid = machine.channel_id();
        let us = machine.our_index();
        let bal = machine.latest_balances();
        let end = std::fs::read_to_string(self.end_path(cid)).ok();
        let mut fields = end.as_deref().unwrap_or("").split_ascii_whitespace();
        let height = fields.next().and_then(|v| v.parse::<u64>().ok());
        let time = fields.next().and_then(|v| v.parse::<u64>().ok());
        // Given up, its record lost in a crash before it was written: the
        // journal still says so (campaign 10, round 3).
        let how = fields
            .next()
            .map(ClosedHow::parse)
            .unwrap_or(if machine.was_abandoned() {
                ClosedHow::Abandoned
            } else {
                ClosedHow::Unknown
            });
        let time = time.unwrap_or_else(|| {
            std::fs::metadata(path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
        let history = std::fs::read_to_string(self.history_path(cid)).unwrap_or_default();
        let initial = Self::initial_balance(machine, &history);
        let entries = parse_history(&history, initial);
        let ours_added: u64 = entries
            .iter()
            .filter(|e| e.added_by_us)
            .map(|e| e.added)
            .sum();
        let came_back = std::fs::read_to_string(self.back_path(cid))
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok());
        // An addition still in progress when the channel ended, never seen
        // in a block: it never happened, and counts in nothing. Its state
        // gave the adder its coins in the balances and the capacity
        // (campaign 10, round 5, `tact`).
        let (mut capacity, mut bal, mut ours_added) =
            (machine.params().capacity.units(), bal, ours_added);
        let spliced = std::fs::read_to_string(self.spliced_path(cid))
            .ok()
            .and_then(|t| Hash256::from_hex(t.trim()));
        if let Some(st) = machine
            .splice_status()
            .filter(|st| !st.locked && st.height.is_none() && spliced != Some(st.txid))
        {
            capacity = capacity.saturating_sub(st.add);
            let adder = if st.ours { us } else { 1 - us };
            bal[adder] = bal[adder].saturating_sub(st.add);
            if st.ours {
                ours_added = ours_added.saturating_sub(st.add);
            }
        }
        ArchivedChannel {
            channel_id: cid,
            peer_identity: self.read_peer_identity(cid),
            peer_owner: self.read_owner(cid).map(|o| o.to_hex()).unwrap_or_default(),
            capacity,
            we_funded: us == crate::channel::txbuild::FUNDER,
            final_local: bal[us],
            final_remote: bal[1 - us],
            closed_time: time,
            closed_height: height,
            how,
            payments: entries.iter().filter(|e| e.added == 0).count(),
            put_in: initial.saturating_add(ours_added),
            came_back,
        }
    }

    /// The sidecar naming the addition the closing transaction spent the
    /// output of: an addition not yet locked when the channel ended that
    /// did happen. See `react_to_spend`.
    /// The sidecar holding the tip at which we, the acceptor, signed the
    /// channel's funding: a funding confirmed at or below it existed before
    /// the channel (campaign 14, B-T3-1-1). Absent for channels accepted
    /// before it was written, which keep the earlier behaviour.
    fn signed_at_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.signed-at", cid.to_hex()))
    }

    fn read_signed_at(&self, cid: Hash256) -> Option<u64> {
        std::fs::read_to_string(self.signed_at_path(cid))
            .ok()
            .and_then(|s| s.trim().parse().ok())
    }

    fn spliced_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.spliced", cid.to_hex()))
    }

    fn note_splice_happened(&self, cid: Hash256, splice: Option<Hash256>) {
        match splice {
            Some(txid) => {
                let _ = crate::channel::journal::atomic_write(
                    &self.spliced_path(cid),
                    format!("{}\n", txid.to_hex()).as_bytes(),
                );
            }
            None => {
                let _ = std::fs::remove_file(self.spliced_path(cid));
            }
        }
    }

    /// The sidecar recording what reached our wallet when the channel
    /// ended: see [`ArchivedChannel::came_back`].
    fn back_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.back", cid.to_hex()))
    }

    /// Records what reached our wallet from the transaction that ended the
    /// channel, fees taken. The archive's "came back" was our last balance,
    /// before any fee: a close fee, a sweep's or a claim's, or a share left
    /// as dust, never showed (campaign 10, `regul`).
    fn note_came_back(&self, cid: Hash256, units: u64) {
        let _ = crate::channel::journal::atomic_write(
            &self.back_path(cid),
            format!("{units}\n").as_bytes(),
        );
    }

    /// Whether a closed channel ever held funds on chain: its funding was seen
    /// confirmed, or its end was recorded. An open given up before its
    /// funding confirmed moved nothing, and has no place in the archives.
    fn reached_chain(&self, machine: &Machine) -> bool {
        machine.funding_height().is_some() || self.end_path(machine.channel_id()).exists()
    }

    /// How many blocks the last start-up rescan could not read: a channel
    /// closed in one of them went unseen.
    pub fn rescan_unread(&self) -> u64 {
        self.rescan_unread.load(Ordering::SeqCst)
    }

    /// Channels a peer reestablished that this node does not know (see
    /// `Inner::unknown_told`): the channel id and the peer's node id.
    pub fn unknown_channels(&self) -> Vec<(Hash256, String)> {
        self.inner.lock().unwrap().unknown_told.clone()
    }

    /// Every closed channel: those found closed at start, and those closed
    /// since, most recent first.
    pub fn archived(&self) -> Vec<ArchivedChannel> {
        let g = self.inner.lock().unwrap();
        let mut out = g.archived.clone();
        for c in g.channels.values() {
            if c.machine.phase() == Phase::Closed && self.reached_chain(&c.machine) {
                out.push(
                    self.archived_entry(&c.machine, &self.journal_path(c.machine.channel_id())),
                );
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.closed_time));
        out
    }

    fn read_peer_identity(&self, cid: Hash256) -> String {
        std::fs::read(self.peer_identity_path(cid))
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default()
    }

    fn journal_path(&self, cid: Hash256) -> PathBuf {
        self.journal_dir.join(format!("{}.jrnl", cid.to_hex()))
    }

    // --- Operations the node/RPC initiate --------------------------------

    /// From now on, no new channel is opened or accepted, and no coin is
    /// added to one; `open` and `splice` answer `reason`. Channels already
    /// open keep running, closing and watching.
    pub fn refuse_opens(&self, reason: &str) {
        let _ = self.opens_refused.set(reason.to_string());
    }

    /// From now on, an opening is accepted by itself only from someone this
    /// wallet knows: `known` tells it of an identity address (its holder
    /// confirmed the words of that person), and the other side of a channel
    /// this wallet has or had is known too, as reopenings always were, unless
    /// it ended by a penalty against them. Any other is kept aside for the holder: see [`ChannelManager::asks`].
    ///
    /// Without it, every opening is accepted, as until 0.6.9: a node with
    /// nobody in front of it.
    ///
    /// `known` is called with no lock of the manager held.
    pub fn set_known(&self, known: Box<KnownFn>) {
        let _ = self.known.set(known);
    }

    fn accepts_by_itself(&self, owner: Option<Hash256>) -> bool {
        let Some(known) = self.known.get() else {
            return true;
        };
        let Some(owner) = owner else {
            return false;
        };
        if known(&owner) {
            return true;
        }
        let hex = owner.to_hex();
        let g = self.inner.lock().unwrap();
        // A channel that ended by a penalty is one where they put an old
        // balance on the chain: it makes nobody known.
        g.channels
            .values()
            .any(|c| c.peer_owner == Some(owner) && !self.penalised(c))
            || g.archived
                .iter()
                .any(|a| a.peer_owner == hex && a.how != ClosedHow::Penalty)
    }

    /// Whether the other side of `c` was punished for an old balance, or is
    /// being. What is recorded once it is over is a penalty of ours alone: a
    /// balance taken from us ends a channel as forced.
    fn penalised(&self, c: &Chan) -> bool {
        match c.machine.phase() {
            Phase::Penalised => true,
            Phase::Closed => std::fs::read_to_string(self.end_path(c.machine.channel_id()))
                .is_ok_and(|end| {
                    end.split_ascii_whitespace().nth(2) == Some(ClosedHow::Penalty.as_str())
                }),
            _ => false,
        }
    }

    /// Keeps an opening aside until the holder has compared the words with
    /// whoever asks for it. The last one of each identity; none of an
    /// identity refused a moment ago.
    fn keep_aside(
        &self,
        peer: u64,
        peer_identity: &str,
        (capacity, delay): (u64, u16),
        hello: &[u8],
    ) {
        if !(crate::channel::MIN_CAPACITY..=crate::channel::MAX_CAPACITY).contains(&capacity) {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        g.expire_asks();
        let Some(owner) = g.links.get(&peer).and_then(|l| l.owner) else {
            return;
        };
        g.asks.retain(|p, a| *p != peer && a.owner != owner);
        if g.refused_asks.iter().any(|(o, _)| *o == owner) || !g.room_for_ask() {
            return;
        }
        g.last_ask += 1;
        let id = g.last_ask;
        g.asks.insert(
            peer,
            Ask {
                id,
                since: std::time::Instant::now(),
                owner,
                peer_identity: peer_identity.to_string(),
                capacity,
                delay,
                hello: hello.to_vec(),
            },
        );
        drop(g);
        if !self
            .ask_said
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            eprintln!(
                "notice: someone this wallet does not know asks to open a channel with it. \
                 Nothing opens until the words are compared: see the wallet page, or \
                 `channelasks`. A node with nobody in front of it can be started with \
                 --accept-channels-from-anyone"
            );
        }
    }

    /// The openings kept aside for the holder, in the order they came.
    pub fn asks(&self) -> Vec<AskSummary> {
        let mut g = self.inner.lock().unwrap();
        g.expire_asks();
        let mut v: Vec<AskSummary> = g
            .asks
            .iter()
            .map(|(p, a)| AskSummary {
                id: a.id,
                connection: *p,
                owner: a.owner,
                capacity: a.capacity,
                delay: a.delay,
                in_time: a.since.elapsed() < ASK_ANSWER_FOR,
            })
            .collect();
        v.sort_by_key(|a| a.id);
        v
    }

    /// Whether `owner` asks for a channel that can be answered, other than
    /// the request `seen` by the holder: what would open is not what they
    /// read.
    pub fn asks_another(&self, owner: &Hash256, seen: Option<u64>) -> bool {
        self.asks()
            .iter()
            .any(|a| a.owner == *owner && a.in_time && Some(a.id) != seen)
    }

    /// The holder confirmed the words of `owner`, with the request `seen` on
    /// screen: that opening, and no other, is answered as if it had just
    /// come. `None`: there was none, on screen or here. False: it came too
    /// long ago for its answer to be taken, it is gone, or a limit was
    /// reached since; they have to ask again, and are then accepted.
    ///
    /// Never called with the wallet held: answering draws an address from it.
    pub fn answer_ask(&self, owner: &Hash256, seen: Option<u64>) -> Option<bool> {
        let (peer, ask) = {
            let mut g = self.inner.lock().unwrap();
            g.expire_asks();
            g.refused_asks.retain(|(o, _)| o != owner);
            let found = g.asks.iter().find(|(_, a)| a.owner == *owner);
            let Some((peer, id)) = found.map(|(p, a)| (*p, a.id)) else {
                return seen.map(|_| false);
            };
            let ask = g.asks.remove(&peer)?;
            if seen != Some(id) {
                return Some(false);
            }
            // The connection is still theirs: a later session on it may be
            // somebody else's.
            let same = g
                .links
                .get(&peer)
                .is_some_and(|l| l.owner == Some(*owner) && l.identity == ask.peer_identity);
            if !same || ask.since.elapsed() >= ASK_ANSWER_FOR {
                return Some(false);
            }
            (peer, ask)
        };
        let frames = self
            .answer_hello(peer, &ask.peer_identity, &ask.hello)
            .unwrap_or_default();
        Some(!frames.is_empty() && frames.into_iter().all(|f| self.send(peer, f)))
    }

    /// The holder refuses the opening asked for on `connection`: forgotten,
    /// and nothing of this identity is shown for [`ASK_REFUSED_FOR`]. The
    /// other side is told nothing, as for any opening not answered. Whether
    /// there was one.
    pub fn refuse_ask(&self, connection: u64) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.expire_asks();
        let Some(ask) = g.asks.remove(&connection) else {
            return false;
        };
        if g.refused_asks.len() >= MAX_REFUSED {
            g.refused_asks.remove(0);
        }
        g.refused_asks.push((ask.owner, std::time::Instant::now()));
        true
    }

    /// Makes the requests kept aside `by` older, for tests.
    #[doc(hidden)]
    pub fn age_asks(&self, by: std::time::Duration) {
        for a in self.inner.lock().unwrap().asks.values_mut() {
            a.since = a.since.checked_sub(by).expect("a clock that old");
        }
    }

    /// The node's chain: its real tip, and whether it is still catching up.
    /// While it is, no new channel is accepted and no first funding signed:
    /// a node that has not caught up cannot tell an output that already
    /// exists — an earlier channel's, named again by a former peer after a
    /// restore — from a new one (campaign 14, B2).
    pub fn note_chain(&self, tip: u64, catching_up: bool) {
        self.catching_up
            .store(catching_up, std::sync::atomic::Ordering::Relaxed);
        if !catching_up {
            self.catching_up_said
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
        let mut g = self.inner.lock().unwrap();
        g.tip = tip;
        g.tip_noted = true;
    }

    /// Opens a channel to `peer` as funder, returning the control frame to
    /// send. The funding policy — and thus the channel id — cannot exist until
    /// the acceptor's key is known, so this first exchanges keys. The channel
    /// is with the node id `peer`'s session authenticated, whoever that is.
    pub fn open(
        &self,
        peer: u64,
        capacity: u64,
        delay: Option<u16>,
        depth: Option<u16>,
    ) -> Result<Vec<u8>, String> {
        if let Some(why) = self.opens_refused.get() {
            return Err(why.clone());
        }
        // The bounds every acceptor holds an opening to: one outside them is
        // refused here, before a key index is spent or a Hello leaves. Sent,
        // the acceptor answered, the channel was journaled, and the acceptor
        // then refused its Open: a channel that could never be funded stayed
        // in `opening` for a day.
        if capacity < crate::channel::MIN_CAPACITY {
            return Err(format!(
                "the capacity is too small: a channel holds at least {} Q21",
                crate::amount::Amount::from_units(crate::channel::MIN_CAPACITY)
            ));
        }
        if capacity > crate::channel::MAX_CAPACITY {
            return Err(format!(
                "the capacity is too large: a channel holds at most {} Q21",
                crate::amount::Amount::from_units(crate::channel::MAX_CAPACITY)
            ));
        }
        let identity = self
            .peer_node_id(peer)
            .ok_or("the peer holds no authenticated channel session")?;
        let peer_identity = identity.as_str();
        let our_payout = self.spare_payout();
        let mut g = self.inner.lock().unwrap();
        g.expire_pending();
        if g.pending_funder.len() >= MAX_PENDING_OPENS && !g.pending_funder.contains_key(&peer) {
            return Err("too many channel opens in progress".into());
        }
        if g.channels_with(peer, peer_identity) >= MAX_CHANNELS_PER_PEER {
            return Err("too many channels with this peer".into());
        }
        if g.settling_with(peer, peer_identity) >= MAX_SETTLING_PER_PEER {
            return Err(MANY_RECENT_CHANNELS.into());
        }
        if g.unfunded(false) >= MAX_UNFUNDED_OUTBOUND {
            return Err("too many channels waiting for their funding".into());
        }
        let index = g.next_index;
        if index >= ACCEPTOR_INDEX_BASE {
            return Err("channel key indices exhausted".into());
        }
        g.next_index += 1;
        // The counter survives a restart: an index once offered to a peer is
        // never handed to another channel.
        self.write_next_index(g.next_index);
        let delay = delay.unwrap_or(self.default_delay);
        let depth = depth.unwrap_or(self.default_depth);
        let our_pubkey = self.signer(index).pubkey().to_vec();
        g.pending_funder.insert(
            peer,
            PendingFunder {
                since: std::time::Instant::now(),
                index,
                capacity,
                delay,
                depth,
                our_payout,
                peer_identity: peer_identity.to_string(),
            },
        );
        // Hello body: our funding pubkey, capacity, delay, depth, payout.
        let mut w = Writer::new();
        w.var_bytes(&our_pubkey);
        w.u64(capacity);
        w.bytes(&delay.to_le_bytes());
        w.bytes(&depth.to_le_bytes());
        w.bytes(our_payout.as_bytes());
        Ok(write_frame(Hash256::ZERO, KIND_HELLO, &w.finish()))
    }

    /// Makes a payment of `amount` to the peer on `cid`.
    pub fn pay(&self, cid: Hash256, amount: u64) -> Result<Vec<u8>, String> {
        self.pay_at(cid, amount, None)
    }

    /// [`ChannelManager::pay`], only if the channel is still at the state
    /// `expect` names: the one [`ChannelSummary::state_number`] showed when
    /// the payment was reviewed.
    ///
    /// Checked under the lock the proposal is made under. A proposal leaves
    /// the channel in flight until it settles, and settling raises the state
    /// number: of any number of calls naming one state, at most one pays. That
    /// is what lets a caller whose answer was lost ask again.
    pub fn pay_at(
        &self,
        cid: Hash256,
        amount: u64,
        expect: Option<u64>,
    ) -> Result<Vec<u8>, String> {
        let mut g = self.inner.lock().unwrap();
        let chan = g.channels.get_mut(&cid).ok_or("unknown channel")?;
        if chan.refuses() {
            return Err(BEHIND.into());
        }
        if chan.machine.phase() != Phase::Open {
            return Err("channel not open".into());
        }
        if chan.funding_gone {
            return Err(FUNDING_GONE.into());
        }
        if !chan.synced {
            return Err("channel is not yet resynchronized with its peer".into());
        }
        if chan.machine.splicing() {
            return Err(chan.splicing_refusal().into());
        }
        // Derived from the persisted counters, so a proposal reloaded from the
        // journal after a crash still counts until the reestablish settles it.
        if chan.machine.update_in_flight() {
            return Err("a payment is already in flight".into());
        }
        if expect.is_some_and(|e| chan.machine.local_commit_number().unwrap_or(0) != e) {
            return Err(PAY_MOVED.into());
        }
        let us = chan.machine.our_index();
        let mut bal = chan.machine.balances();
        if bal[us] < amount {
            return Err("insufficient channel balance".into());
        }
        // The side that opened the channel pays the fee of every close
        // without the other side: it keeps that fee in the channel.
        if chan.machine.exhausted() {
            return Err(NO_MORE_PAYMENTS.into());
        }
        if amount > chan.machine.sendable() {
            return Err(format!(
                "insufficient channel balance: at most {} units can be sent; the side that \
                 opened the channel keeps {} units to close it alone",
                chan.machine.sendable(),
                chan.machine.close_reserve()
            ));
        }
        bal[us] -= amount;
        bal[1 - us] += amount;
        let msg = chan.machine.propose(bal).map_err(err)?;
        Ok(write_frame(cid, KIND_ENGINE, &msg.encode()))
    }

    /// Adds `add` units of our wallet's coins to the open channel `cid`
    /// (a splice), returning the `Splice` frame to send. The wallet builds
    /// the transaction and holds its coins back; they are released if the
    /// peer refuses it or the channel closes before it confirms.
    pub fn splice(&self, cid: Hash256, add: u64) -> Result<Vec<u8>, String> {
        // No more of the wallet's coins go into a channel this node no
        // longer opens: the same reason holds.
        if let Some(why) = self.opens_refused.get() {
            return Err(why.clone());
        }
        let (funding, funding_output, new_output, sequence) = {
            let g = self.inner.lock().unwrap();
            let chan = g.channels.get(&cid).ok_or("unknown channel")?;
            if chan.refuses() {
                return Err(BEHIND.into());
            }
            if chan.machine.phase() != Phase::Open {
                return Err("channel not open".into());
            }
            if chan.funding_gone {
                return Err(FUNDING_GONE.into());
            }
            if !chan.synced {
                return Err("channel is not yet resynchronized with its peer".into());
            }
            if !Self::peer_splices(&g, chan.peer) {
                return Err(
                    "your contact's wallet does not take additions yet (0.5.5 or later)".into(),
                );
            }
            if chan.machine.splicing() {
                return Err(chan.splicing_refusal().into());
            }
            if chan.machine.retired_splice().is_some() {
                return Err(SPLICE_RECENT.into());
            }
            if chan.machine.update_in_flight() {
                return Err("a payment is still settling: try again in a moment".into());
            }
            let capacity = chan.machine.params().capacity.units();
            let total = capacity
                .checked_add(add)
                .filter(|t| *t <= crate::channel::MAX_CAPACITY)
                .ok_or("the channel would hold too much")?;
            if add < crate::consensus::MIN_OUTPUT_VALUE {
                return Err("the amount is too small".into());
            }
            if chan.machine.exhausted() {
                return Err(NO_MORE_PAYMENTS.into());
            }
            // Read again at the tip of the day: see `seal::most_capacity`.
            if chan.machine.sealed() && total > crate::seal::most_capacity(self.network, g.tip) {
                return Err("the channel would hold too much".into());
            }
            let params = crate::channel::txbuild::ChannelParams {
                capacity: crate::amount::Amount::from_units(total),
                ..chan.machine.params().clone()
            };
            (
                chan.machine.funding_outpoint().ok_or("no funding")?,
                chan.machine.funding_output(),
                params.funding_output(),
                crate::channel::machine::splice_sequence(chan.machine.next_state_number()),
            )
        };
        // The wallet takes the chain lock: not under ours.
        let tx = (self.hooks.splice)(cid, funding, funding_output, new_output, sequence)?;
        let proposed = (|| {
            let mut g = self.inner.lock().unwrap();
            let chan = g.channels.get_mut(&cid).ok_or("unknown channel")?;
            let m = chan.machine.propose_splice(add, tx.clone()).map_err(err)?;
            chan.splice_held = Some(tx.clone());
            chan.splice_refused = false;
            Ok::<_, String>(m)
        })();
        match proposed {
            Ok(m) => Ok(write_frame(cid, KIND_ENGINE, &m.encode())),
            Err(e) => {
                // A journal failure after the splice was written keeps it:
                // the reestablish sends it again, and its coins stay held.
                let mut g = self.inner.lock().unwrap();
                let kept = g.channels.get_mut(&cid).is_some_and(|chan| {
                    let ours = chan
                        .machine
                        .our_splice_tx()
                        .is_some_and(|t| t.txid() == tx.txid());
                    if ours {
                        chan.splice_held = Some(tx.clone());
                    }
                    ours
                });
                drop(g);
                if !kept {
                    (self.hooks.reserve)(&tx, false);
                }
                Err(e)
            }
        }
    }

    /// Releases the wallet coins of our splice, if held: it was refused,
    /// dropped, or can no longer confirm.
    fn release_splice(&self, chan: &mut Chan) {
        if let Some(tx) = chan.splice_held.take() {
            self.to_release.lock().unwrap().push(tx);
        }
    }

    /// Releases what [`ChannelManager::release_splice`] set aside. Called
    /// with none of our locks held.
    fn release_pending(&self) {
        let txs = std::mem::take(&mut *self.to_release.lock().unwrap());
        for tx in txs {
            (self.hooks.reserve)(&tx, false);
        }
    }

    /// Proposes a cooperative close of `cid`, returning the `Close` frame to
    /// send. While a payment is still settling the close is agreed at once
    /// (no new payment starts) and its frame goes out when the payment
    /// completes, so this returns `None`. On a channel already closing
    /// cooperatively it returns the agreed `Close` again, so a close
    /// interrupted by a crash or a dropped link can be completed.
    pub fn close(&self, cid: Hash256) -> Result<Option<Vec<u8>>, String> {
        // A wallet off the channel scheme: the payout agreed at the opening
        // is one of its addresses, which a close would pay as an output it
        // can never spend. Closed alone instead, its share comes back to the
        // identity address (red-team campaign 6, round 5).
        if self.opens_refused.get().is_some() {
            return Err(NO_COOPERATIVE_CLOSE.into());
        }
        let mut g = self.inner.lock().unwrap();
        let chan = g.channels.get_mut(&cid).ok_or("unknown channel")?;
        if chan.refuses() {
            return Err(BEHIND.into());
        }
        // A close spends the funding: while it is off the chain, the close
        // could not confirm, and the channel stayed closing (round 2 of
        // red-team campaign 9).
        if chan.funding_gone {
            return Err(FUNDING_GONE.into());
        }
        if !chan.synced {
            return Err("channel is not yet resynchronized with its peer".into());
        }
        if chan.machine.splicing() {
            return Err(chan.splicing_refusal().into());
        }
        // The side that proposes pays the fee: a share that would fall below
        // the dust floor once it is paid went whole to the fee, the page
        // saying only that the fee was 0.0002 (campaign 10, `regul`).
        if chan.machine.phase() == Phase::Open {
            let bal = chan.machine.current_balances();
            let us = chan.machine.our_index();
            if bal[us] < CLOSE_FEE {
                return Err(CLOSE_UNPAID.into());
            }
            let dust_after = |b: u64| {
                b >= CLOSE_FEE
                    && b - CLOSE_FEE > 0
                    && b - CLOSE_FEE < crate::consensus::MIN_OUTPUT_VALUE
            };
            // Only when the other side can close without losing its own: on
            // a channel that small, neither could close otherwise (round 5,
            // `tact`).
            let they_can = bal[1 - us] >= CLOSE_FEE && !dust_after(bal[1 - us]);
            if dust_after(bal[us]) && they_can {
                return Err(CLOSE_DUST.into());
            }
        }
        if chan.machine.update_in_flight() {
            chan.machine.agree_close(CLOSE_FEE, true).map_err(err)?;
            return Ok(None);
        }
        // Closing already on the peer's proposal: nothing of ours to send.
        if chan.machine.phase() == Phase::Closing && !chan.machine.closing_on_our_proposal() {
            return Ok(None);
        }
        let msg = chan.machine.propose_close(CLOSE_FEE).map_err(err)?;
        Ok(Some(write_frame(cid, KIND_ENGINE, &msg.encode())))
    }

    /// Signals that `cid`'s funding is buried to the agreed depth, returning
    /// the `ready` frame to send.
    pub fn funding_confirmed(&self, cid: Hash256) -> Result<Vec<u8>, String> {
        let mut g = self.inner.lock().unwrap();
        let chan = g.channels.get_mut(&cid).ok_or("unknown channel")?;
        let msg = chan.machine.funding_confirmed().map_err(err)?;
        Ok(write_frame(cid, KIND_ENGINE, &msg.encode()))
    }

    /// Called when the session on connection `peer` is established: `identity`
    /// is the node id it authenticated (hex), `legacy` the legacy node id it
    /// signed (hex), `binding` its binding value. Returns the reestablish of
    /// every channel held with that node id, to send on it: each proves our
    /// funding key over the binding, and the channel resynchronizes once the
    /// peer's own proof comes back on this session.
    ///
    /// A channel whose journal still names its peer by a legacy id is offered
    /// too when the session signed that id; it is bound to the session's node
    /// id only once the peer's reestablish proves the channel's funding key.
    pub fn on_session(
        &self,
        peer: u64,
        identity: &str,
        legacy: &str,
        binding: [u8; 32],
    ) -> Vec<Vec<u8>> {
        let mut g = self.inner.lock().unwrap();
        if g.links.len() >= MAX_LINKS && !g.links.contains_key(&peer) {
            return Vec::new();
        }
        g.session_seq += 1;
        let splices = g.splice_peers.contains(&peer);
        let seals = g.seal_peers.contains(&peer);
        g.links.insert(
            peer,
            Link {
                identity: identity.to_string(),
                legacy: legacy.to_string(),
                binding,
                owner: None,
                splices,
                seals,
            },
        );
        let mut out = Vec::new();
        for c in g.channels.values_mut() {
            if !bound_to(c, identity, legacy) {
                continue;
            }
            // A new session on the link the channel uses: whatever the last
            // one left unsent is owed again, so nothing new starts before the
            // reestablish. A second link leaves the current one alone.
            if c.peer == peer {
                c.synced = false;
            }
            let cid = c.machine.channel_id();
            if let Ok(msg) = c.machine.reestablish_for(binding) {
                out.push(write_frame(cid, KIND_ENGINE, &msg.encode()));
            }
        }
        out
    }

    /// Ages every unproven claim of an older copy by `by`, as if it had been
    /// made that much earlier: tests use it to cross [`UNPROVEN_BEHIND`]
    /// without waiting.
    #[doc(hidden)]
    pub fn age_unproven_claims(&self, by: std::time::Duration) {
        let mut g = self.inner.lock().unwrap();
        for c in g.channels.values_mut() {
            if let Some(t) = c.behind_since {
                c.behind_since = Some(t.checked_sub(by).unwrap_or(t));
            }
        }
    }

    /// Records whether connection `peer` announced splices, before its
    /// session is recorded ([`ChannelManager::on_session`]).
    pub fn note_peer_splices(&self, peer: u64, splices: bool) {
        let mut g = self.inner.lock().unwrap();
        if splices {
            g.splice_peers.insert(peer);
        } else {
            g.splice_peers.remove(&peer);
        }
        if let Some(l) = g.links.get_mut(&peer) {
            l.splices = splices;
        }
    }

    /// Records whether connection `peer` announced sealed channels, before
    /// its session is recorded.
    pub fn note_peer_seals(&self, peer: u64, seals: bool) {
        let mut g = self.inner.lock().unwrap();
        if seals {
            g.seal_peers.insert(peer);
        } else {
            g.seal_peers.remove(&peer);
        }
        if let Some(l) = g.links.get_mut(&peer) {
            l.seals = seals;
        }
    }

    /// Whether this node opens and accepts sealed channels at all: the chain
    /// ([`crate::seal::is_open`]) and the peer have their say too.
    pub fn offers_seals(&self) -> bool {
        self.sealed.load(Ordering::Relaxed)
    }

    /// The latest state that the other side gave up, in every sealed channel
    /// of this wallet: see [`Machine::seals`].
    pub fn latest_seals(&self) -> Vec<crate::seals::Seal> {
        let g = self.inner.lock().unwrap();
        g.channels
            .values()
            .flat_map(|c| c.machine.seals())
            .collect()
    }

    /// Overrides [`crate::seal::OFFERED`] for this manager: the tests of
    /// either kind of channel set the one they are about.
    #[doc(hidden)]
    pub fn set_offers_seals(&self, offers: bool) {
        self.sealed.store(offers, Ordering::Relaxed);
    }

    /// May a sealed channel open here, the tip being at `tip`?
    pub fn takes_sealed(&self, tip: u64) -> bool {
        self.offers_seals() && crate::seal::is_open(self.network, tip)
    }

    /// Whether the session `peer` takes splices and proofs.
    fn peer_splices(g: &Inner, peer: u64) -> bool {
        g.links.get(&peer).is_some_and(|l| l.splices)
    }

    /// Called when the session on connection `peer` ends — the connection
    /// closed, or the session failed and a new one is to be negotiated.
    /// Nothing more is taken from it, and its channels wait for the next.
    pub fn on_session_closed(&self, peer: u64) {
        let mut g = self.inner.lock().unwrap();
        g.links.remove(&peer);
        g.splice_peers.remove(&peer);
        g.seal_peers.remove(&peer);
        g.verifications.remove(&peer);
        g.verify_waiting.remove(&peer);
        g.pending_funder.remove(&peer);
        g.pending_acceptor.remove(&peer);
        g.asks.remove(&peer);
        for c in g.channels.values_mut() {
            if c.peer == peer {
                c.synced = false;
            }
        }
    }

    /// Whether a channel not yet settled is held with the node `identity`
    /// (hex node id): its handshakes draw on a budget of their own (see
    /// [`crate::channel::link`]).
    pub fn holds_channel_with(&self, identity: &str) -> bool {
        let g = self.inner.lock().unwrap();
        g.channels
            .values()
            .any(|c| c.peer_identity == identity && c.machine.phase() != Phase::Closed)
    }

    /// Ends every session whose connection `keep` no longer holds, as
    /// [`ChannelManager::on_session_closed`] does: a connection may close
    /// while its handshake completes, before the link layer could say so.
    pub fn retain_sessions(&self, keep: &dyn Fn(u64) -> bool) {
        let gone: Vec<u64> = {
            let g = self.inner.lock().unwrap();
            g.links.keys().copied().filter(|p| !keep(*p)).collect()
        };
        for p in gone {
            self.on_session_closed(p);
        }
    }

    /// The connections with a session on which a channel waits for its peer:
    /// an update still settling, or, on an open channel, a reestablish not
    /// answered yet, while the two copies of the channel were last seen in
    /// step. An honest peer answers within a round trip; a session that stays
    /// silent meanwhile lost a message, and the link layer negotiates another
    /// (see [`crate::channel::link`]), whose reestablish sends it again.
    pub fn waiting_connections(&self) -> Vec<u64> {
        let g = self.inner.lock().unwrap();
        let mut v: Vec<u64> = g
            .channels
            .values()
            .filter(|c| {
                g.links.contains_key(&c.peer)
                    && matches!(c.machine.phase(), Phase::Open | Phase::Closing)
                    && c.machine.sync() == SyncVerdict::InStep
                    && !c.behind
                    && (c.machine.update_in_flight()
                        || (!c.synced && c.machine.phase() == Phase::Open))
            })
            .map(|c| c.peer)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// The connections with an established session, and the node id each
    /// authenticated.
    pub fn sessions(&self) -> Vec<(u64, String)> {
        let g = self.inner.lock().unwrap();
        let mut v: Vec<(u64, String)> = g
            .links
            .iter()
            .map(|(p, l)| (*p, l.identity.clone()))
            .collect();
        v.sort();
        v
    }

    // --- Inbound ----------------------------------------------------------

    /// Handles one frame a session opened on connection `peer`. A frame from
    /// a connection with no established session is ignored.
    pub fn deliver(&self, peer: u64, bytes: &[u8]) -> Reaction {
        let link = {
            let g = self.inner.lock().unwrap();
            g.links
                .get(&peer)
                .map(|l| (l.identity.clone(), l.legacy.clone(), l.binding))
        };
        let Some((identity, legacy, binding)) = link else {
            return Reaction::default();
        };
        let from = From {
            peer,
            identity: &identity,
            legacy: &legacy,
            binding,
        };
        let reaction = self.deliver_inner(&from, bytes);
        self.release_pending();
        let decided = std::mem::take(&mut *self.to_broadcast.lock().unwrap());
        for (tx, what) in decided {
            self.broadcast_or_warn(&tx, what);
        }
        match reaction {
            Ok(frames) => Reaction {
                frames,
                penalize: 0,
            },
            Err(_) => Reaction {
                frames: Vec::new(),
                penalize: crate::net::MISCONDUCT_CHANNEL,
            },
        }
    }

    fn deliver_inner(&self, from: &From, bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if bytes.len() < 33 {
            return Err("short frame".into());
        }
        let mut r = Reader::new(bytes);
        let cid = Hash256(r.array32().map_err(|_| "cid")?);
        let kind = r.u8().map_err(|_| "kind")?;
        let body = &bytes[33..];
        let (peer, peer_identity) = (from.peer, from.identity);
        match kind {
            KIND_HELLO => self.on_hello(peer, peer_identity, body),
            KIND_HELLO_BACK => self.on_hello_back(peer, peer_identity, body),
            KIND_VERIFY => self.on_verify(peer, from.binding, body),
            KIND_ENGINE => {
                let msg = ChMsg::decode(body).map_err(|_| "bad engine message")?;
                let out = self.on_engine(from, cid, msg);
                // A payment settles on a message from the peer: whatever this
                // one completed goes into the channel's history.
                if let Some(chan) = self.inner.lock().unwrap().channels.get_mut(&cid) {
                    self.note_history(chan);
                }
                out
            }
            _ => Err("unknown frame kind".into()),
        }
    }

    fn on_hello(
        &self,
        peer: u64,
        peer_identity: &str,
        body: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        self.hello(peer, peer_identity, body, false)
    }

    /// Answers an opening its holder agreed to, under every other condition.
    fn answer_hello(
        &self,
        peer: u64,
        peer_identity: &str,
        body: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        self.hello(peer, peer_identity, body, true)
    }

    fn hello(
        &self,
        peer: u64,
        peer_identity: &str,
        body: &[u8],
        agreed: bool,
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut r = Reader::new(body);
        let funder_pubkey = r.var_bytes().map_err(|_| "pubkey")?.to_vec();
        if funder_pubkey.len() != CHANNEL_SCHEME.pubkey_len() {
            return Err("pubkey length".into());
        }
        let capacity = r.u64().map_err(|_| "capacity")?;
        let delay = u16::from_le_bytes([r.u8().map_err(|_| "d")?, r.u8().map_err(|_| "d")?]);
        let depth = u16::from_le_bytes([r.u8().map_err(|_| "d")?, r.u8().map_err(|_| "d")?]);
        let funder_payout = Hash256(r.array32().map_err(|_| "payout")?);
        // The funder chooses the to-self delay, and the delay is how long we
        // may stay offline before a revoked state of theirs can no longer be
        // punished. We accept no less than what we would ask ourselves: the
        // network's floor (720 blocks on testnet, about a day) left whoever
        // accepted a channel a single day offline, and nothing told them.
        if delay < self.acceptor_min_delay() {
            return Ok(Vec::new());
        }
        // Not answered either when this node takes no new channel, nor while
        // it is catching up with the chain: it cannot yet tell an output that
        // already exists — an old channel's, named again — from a new one
        // (campaign 14, B2).
        if self.opens_refused.get().is_some() {
            return Ok(Vec::new());
        }
        if self.catching_up.load(std::sync::atomic::Ordering::Relaxed) {
            // Said once per catching-up spell, not at every Hello: the holder
            // who waits for a channel learns why (campaign 14, R2-2).
            if !self
                .catching_up_said
                .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                eprintln!(
                    "notice: channel openings are not answered while this node catches up \
                     with the chain; they are again once it has"
                );
            }
            return Ok(Vec::new());
        }
        // Bounded: opens in progress across all peers and per announced
        // identity (one per connection, by construction), and channels per
        // peer. Beyond any of them the Hello is not answered — the funder's
        // open lapses. Nothing persistent is spent on a Hello: the key index
        // derives from the funder's key, and the payout address offered is the
        // spare one, until a channel actually uses it.
        let admitted = |g: &mut Inner| {
            g.expire_pending();
            let full = g.pending_acceptor.len() >= MAX_PENDING_OPENS
                && !g.pending_acceptor.contains_key(&peer);
            let same_identity = !peer_identity.is_empty()
                && g.pending_acceptor
                    .iter()
                    .filter(|(p, a)| **p != peer && a.peer_identity == peer_identity)
                    .count()
                    >= MAX_PENDING_PER_IDENTITY;
            !full
                && !same_identity
                && g.channels_with(peer, peer_identity) < MAX_CHANNELS_PER_PEER
                && g.settling_with(peer, peer_identity) < MAX_SETTLING_PER_PEER
                && g.inbound_room(peer, peer_identity)
        };
        if !admitted(&mut self.inner.lock().unwrap()) {
            return Ok(Vec::new());
        }
        // Not answered either when this wallet does not know who asks: its
        // holder compares the words with them first. Everything else was
        // looked at before: what is shown to the holder is an opening that
        // would be accepted.
        if !agreed && !self.accepts_by_itself(self.peer_owner(peer)) {
            self.keep_aside(peer, peer_identity, (capacity, delay), body);
            return Ok(Vec::new());
        }
        let our_payout = self.spare_payout();
        let mut g = self.inner.lock().unwrap();
        if !admitted(&mut g) {
            return Ok(Vec::new());
        }
        let index = self.acceptor_index(&mut g);
        let our_pubkey = self.signer(index).pubkey().to_vec();
        let replaced = g.pending_acceptor.insert(
            peer,
            PendingAcceptor {
                since: std::time::Instant::now(),
                index,
                funder_pubkey,
                capacity,
                delay,
                depth,
                funder_payout,
                our_payout,
                peer_identity: peer_identity.to_string(),
                early: None,
            },
        );
        if let Some(old) = replaced {
            g.free_counted(vec![old.index]);
        }
        // HelloBack body: our funding pubkey and our payout.
        let mut w = Writer::new();
        w.var_bytes(&our_pubkey);
        w.bytes(our_payout.as_bytes());
        Ok(vec![write_frame(
            Hash256::ZERO,
            KIND_HELLO_BACK,
            &w.finish(),
        )])
    }

    fn on_hello_back(
        &self,
        peer: u64,
        peer_identity: &str,
        body: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut r = Reader::new(body);
        let acceptor_pubkey = r.var_bytes().map_err(|_| "pubkey")?.to_vec();
        if acceptor_pubkey.len() != CHANNEL_SCHEME.pubkey_len() {
            return Err("pubkey length".into());
        }
        let acceptor_payout = Hash256(r.array32().map_err(|_| "payout")?);
        let mut g = self.inner.lock().unwrap();
        // Ours to the node id this connection's session authenticated; a
        // later session on it is another peer's until proven otherwise.
        if g.pending_funder
            .get(&peer)
            .is_some_and(|p| p.peer_identity != peer_identity)
        {
            return Ok(Vec::new());
        }
        let pending = g.pending_funder.remove(&peer).ok_or("no pending open")?;
        let signer = self.signer(pending.index);
        let funding = [
            signer.pubkey_hash(),
            sig::pubkey_hash(CHANNEL_SCHEME, &acceptor_pubkey),
        ];
        if g.spare_payout == Some(pending.our_payout) {
            g.spare_payout = None;
        }
        let cid = channel_id(&funding);
        // Sealed when both sides know how and the chain holds the rule for
        // good; a classic channel in every other case, with whoever.
        let sealed = self.takes_sealed(g.tip)
            && g.links.get(&peer).is_some_and(|l| l.seals)
            && pending.capacity <= crate::seal::most_capacity(self.network, g.tip);
        let new_funder = if sealed {
            Machine::new_sealed_funder
        } else {
            Machine::new_funder
        };
        let (machine, open) = new_funder(
            self.journal_path(cid),
            self.network,
            signer,
            acceptor_pubkey,
            pending.capacity,
            pending.delay,
            pending.depth,
            self.base_fee_rate,
            pending.our_payout,
            acceptor_payout,
        )
        .map_err(err)?;
        self.write_peer_identity(cid, &pending.peer_identity);
        let peer_owner = g.links.get(&peer).and_then(|l| l.owner);
        if let Some(o) = peer_owner {
            self.write_owner(cid, &o);
        }
        g.channels.insert(
            cid,
            Chan {
                machine,
                peer,
                peer_identity: pending.peer_identity,
                peer_owner,
                peer_behind: None,
                closing: None,
                synced: true,
                in_step_once: true,
                close: None,
                spend: None,
                reserved: false,
                funding_gone: false,
                held_frame: None,
                conflict: None,
                logged: None,
                behind: false,
                behind_proven: false,
                behind_since: None,
                splice_held: None,
                splice_dead_blocks: 0,
                splice_refused: false,
            },
        );
        Ok(vec![write_frame(cid, KIND_ENGINE, &open.encode())])
    }

    fn on_engine(&self, from: &From, cid: Hash256, msg: ChMsg) -> Result<Vec<Vec<u8>>, String> {
        let (peer, peer_identity) = (from.peer, from.identity);
        // The acceptor's first engine message is the funder's Open: build the
        // channel from the pending acceptor state.
        if matches!(msg, ChMsg::Open { .. } | ChMsg::OpenSealed { .. }) {
            return self.accept_open(peer, peer_identity, cid, msg);
        }
        let mut g = self.inner.lock().unwrap();
        // The sessions alive now, for a reestablish: one arriving over a
        // second session while the channel runs on another may be older than
        // the traffic that went over that one since it was sent.
        let live: Vec<u64> = if matches!(msg, ChMsg::Reestablish { .. }) {
            g.links.keys().copied().collect()
        } else {
            Vec::new()
        };
        let seq_now = g.session_seq;
        // The peer proves an older copy and takes splices (0.5.5 and later).
        let peer_proves = Self::peer_splices(&g, peer);
        let tip_now = g.tip;
        let Some(chan) = g.channels.get_mut(&cid) else {
            // A peer that still tracks a channel we have settled and forgotten
            // (closed on our side, still closing on theirs) offers its
            // reestablish at every session. Penalising it dropped the link
            // at every reconnect; there is simply nothing to resynchronize.
            if matches!(msg, ChMsg::Reestablish { .. }) {
                // Unknown and never archived here: if this wallet was restored
                // from its backup code, the journal is gone, and the peer holds
                // every state and can close at an older one; the holder is told
                // which peer, once, so they can ask for a close (campaign 14,
                // RT2-1). Only a claim — nothing ties a channel id to this
                // wallet — so it is worded as one, and bounded per peer and in
                // all: a stranger naming made-up channels gets one line or two,
                // and cannot fill the list alone (B6-2). An opening of ours
                // given up unfunded is no such channel (`Inner::given_up`).
                let archived =
                    g.archived.iter().any(|a| a.channel_id == cid) || g.given_up.contains(&cid);
                let from_peer = g
                    .unknown_told
                    .iter()
                    .filter(|(_, p)| p.as_str() == peer_identity)
                    .count();
                if !archived
                    && is_node_id(peer_identity)
                    && from_peer < UNKNOWN_TOLD_PER_PEER
                    && g.unknown_told.len() < UNKNOWN_TOLD_MAX
                    && !g.unknown_told.iter().any(|(c, _)| *c == cid)
                {
                    g.unknown_told.push((cid, peer_identity.to_string()));
                    eprintln!(
                        "notice: node {peer_identity} says it shares channel {} with this \
                         wallet, which does not know it. If this wallet was restored from its \
                         backup code, that channel was open before: its holder can close it at \
                         an older state, and this wallet can no longer contest it. Ask them to \
                         close it on their side — it needs nothing from you — and open no new \
                         channel with them before that close is confirmed. Otherwise, there is \
                         nothing to do",
                        cid.to_hex()
                    );
                }
                return Ok(Vec::new());
            }
            // The answer to an opening of ours given up meanwhile: late, and
            // no misconduct. Nothing is funded nor signed for it any more.
            if g.given_up.contains(&cid) {
                return Ok(Vec::new());
            }
            return Err("unknown channel".into());
        };
        // Authentication. The session proved the sender's node id; a frame is
        // acted on only for a channel bound to that id. A frame for a channel
        // held with another node is ignored, not penalised: a node may hold
        // channels with several peers, and only learns which from the id.
        //
        // A reestablish is taken only over this session's own binding value,
        // which its proof signs with the channel's funding key: one captured
        // from an earlier session, or proven over another, is good for
        // nothing here. A channel journaled before the transport names its
        // peer by a legacy id; the session signed one, which proves nothing
        // alone, so such a channel takes only a reestablish, and is bound to
        // the session's node id once that proof verifies.
        match &msg {
            ChMsg::Reestablish { nonce, .. }
                if *nonce != from.binding || !bound_to(chan, peer_identity, from.legacy) =>
            {
                return Ok(Vec::new());
            }
            ChMsg::Reestablish { .. } => {}
            _ if chan.peer_identity != peer_identity => return Ok(Vec::new()),
            _ => {}
        }
        // An older copy signs nothing, for the peer either: a close or an
        // update it countersigned would settle the channel on its stale
        // balances, at once and unpunishable (campaign 14, T3-2). Nor does a
        // copy that has not resynchronized on this session — a reloaded
        // channel is `synced` only once an in-step reestablish came, which
        // always precedes the peer's frames on the same session. Ignored,
        // not penalised: the peer's software may simply not know yet.
        // Every frame that makes this copy sign or complete a state counts —
        // an addition's acknowledgement and signature too: a copy restored
        // from a backup taken while its own addition was pending completed
        // and broadcast it (campaign 14, B3-1).
        if matches!(
            msg,
            ChMsg::Update { .. }
                | ChMsg::Close { .. }
                | ChMsg::Splice { .. }
                | ChMsg::SpliceAck { .. }
                | ChMsg::SpliceSig { .. }
                | ChMsg::SpliceLocked { .. }
        ) && (chan.behind || !chan.in_step_once)
        {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        match msg {
            ChMsg::Accept { .. } | ChMsg::AcceptSealed { .. } => {
                // A replayed Accept funds nothing again: the Funding already
                // built is sent again, if any.
                if chan.machine.accepted() {
                    if chan.machine.funding_outpoint().is_some() {
                        let m = chan.machine.funding_message().map_err(err)?;
                        out.push(write_frame(cid, KIND_ENGINE, &m.encode()));
                    }
                    return Ok(out);
                }
                chan.machine.on_accept(&msg).map_err(err)?;
                // The funder builds and signs the funding transaction and tells
                // the acceptor its outpoint. It is broadcast only once the
                // acceptor's FundingSigned is in: broadcast earlier, the
                // capacity would sit in the 2-of-2 output with no commitment
                // the funder could enforce to get it back.
                let funding_output = chan.machine.funding_output();
                drop(g); // the fund hook takes the chain lock
                let tx = match (self.hooks.fund)(cid, funding_output) {
                    Ok(tx) => tx,
                    // Our own wallet cannot fund it (its coins went to
                    // another opening or a send meanwhile): nothing the
                    // acceptor did, and nothing of ours is at stake. The
                    // channel is forgotten at once rather than left in
                    // `opening` for a day; the acceptor forgets it when no
                    // Funding comes.
                    Err(e) => {
                        let mut g = self.inner.lock().unwrap();
                        if g.channels
                            .get(&cid)
                            .is_some_and(|c| c.machine.funding_outpoint().is_none())
                        {
                            let held = self.forget(&mut g, cid);
                            g.note_given_up(cid);
                            drop(g);
                            if let Some(tx) = held {
                                (self.hooks.reserve)(&tx, false);
                            }
                            eprintln!(
                                "channel {}: the wallet cannot fund it ({e}); opening given up",
                                cid.to_hex()
                            );
                        }
                        return Ok(Vec::new());
                    }
                };
                // Its coins are held back at once: until it is broadcast, a
                // round trip from now, they are in no mempool, and any other
                // spend would choose them again.
                (self.hooks.reserve)(&tx, true);
                let built = (|| {
                    let index = tx
                        .outputs
                        .iter()
                        .position(|o| *o == funding_output)
                        .ok_or("the funding transaction does not pay the channel")?;
                    let outpoint = OutPoint {
                        txid: tx.txid(),
                        index: index as u32,
                    };
                    let mut g = self.inner.lock().unwrap();
                    let chan = g.channels.get_mut(&cid).ok_or("unknown channel")?;
                    let m = chan.machine.funding_built(outpoint, &tx).map_err(err)?;
                    chan.reserved = true;
                    Ok::<_, String>(m)
                })();
                match built {
                    Ok(m) => out.push(write_frame(cid, KIND_ENGINE, &m.encode())),
                    Err(e) => {
                        (self.hooks.reserve)(&tx, false);
                        // Given up by the holder while the wallet was signing:
                        // nothing the acceptor did.
                        if self.inner.lock().unwrap().given_up.contains(&cid) {
                            return Ok(Vec::new());
                        }
                        return Err(e);
                    }
                }
            }
            ChMsg::Funding { .. } => {
                let first = chan.machine.funding_outpoint().is_none();
                let tip = tip_now;
                // A node still catching up does not know which outputs already
                // exist: it signs no funding until it has (campaign 14, B2).
                if first && self.catching_up.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(Vec::new());
                }
                // An honest funder broadcasts the funding only once our
                // FundingSigned is in: it cannot confirm at or below the tip
                // we sign at. The tip is written down before the signature
                // leaves, so that a funding output already on chain — the
                // OLD channel's, named again by a former peer after a restore
                // from the backup code, on which every old commitment we
                // signed is still valid — is refused when it is seen
                // (campaign 14, B-T3-1-1). A replayed Funding only re-signs.
                //
                // Written before the funding is journaled: a crash in between
                // must not leave a channel whose replayed Funding only
                // re-signs, with no record of the tip (campaign 14, B2).
                if first && tip > 0 {
                    crate::channel::journal::atomic_write(
                        &self.signed_at_path(cid),
                        format!("{tip}\n").as_bytes(),
                    )
                    .map_err(|e| format!("cannot record the funding height: {e}"))?;
                }
                let m = chan.machine.on_funding(&msg).map_err(err)?;
                out.push(write_frame(cid, KIND_ENGINE, &m.encode()));
            }
            ChMsg::FundingSigned { .. } => {
                chan.machine.on_funding_signed(&msg).map_err(err)?;
                // We hold the acceptor's signature over our commitment 0: the
                // capacity can always come back. Now the funding goes out.
                let tx = chan.machine.funding_tx().cloned();
                drop(g);
                if let Some(tx) = tx {
                    self.broadcast_or_warn(&tx, "funding");
                }
            }
            ChMsg::Ready { .. } => {
                fresh(chan.machine.on_ready(&msg))?;
            }
            // Nothing is signed on a channel whose funding left the chain:
            // the peer's update waits, and is resent at the next reestablish.
            ChMsg::Update { .. } | ChMsg::Splice { .. } if chan.funding_gone => {
                chan.held_frame = Some((peer, write_frame(cid, KIND_ENGINE, &msg.encode())));
            }
            ChMsg::Update { .. } => {
                // An ordinary update, one crossing our own proposal (both ends
                // paid at once: the two are merged into the next state), or a
                // crossed proposal resent at a reestablish. A payment that
                // crossed our splice wins: the splice is dropped.
                let splicing = chan.machine.splicing();
                let answered = chan.machine.on_peer_update(&msg).map_err(err)?;
                if splicing && !chan.machine.splicing() {
                    chan.splice_refused = true;
                    self.release_splice(chan);
                }
                for m in answered {
                    out.push(write_frame(cid, KIND_ENGINE, &m.encode()));
                }
            }
            ChMsg::Ack { .. } => {
                let m = chan.machine.on_ack(&msg).map_err(err)?;
                out.push(write_frame(cid, KIND_ENGINE, &m.encode()));
                out.extend(pending_close(chan, cid));
            }
            ChMsg::Revoke { .. } => {
                chan.machine.on_revoke(&msg).map_err(err)?;
                // The peer's revocation of crossed proposals: the merge may be
                // ours to propose now.
                if let Some(m) = chan.machine.merge_if_ready().map_err(err)? {
                    out.push(write_frame(cid, KIND_ENGINE, &m.encode()));
                }
                out.extend(pending_close(chan, cid));
            }
            ChMsg::Close { .. } if self.opens_refused.get().is_some() => {
                // Not signed: it would pay our share to an address of this
                // wallet as an output it can never spend. The peer can close
                // alone; so can we, to the identity address.
            }
            ChMsg::Close { .. } => {
                // Signed by the counterparty's funding key: from a connection
                // that merely relays both sides, an unsigned or replayed Close
                // moves nothing.
                if chan.machine.update_in_flight() {
                    // The peer's Close crossed an update still settling here:
                    // agree now, and send our own Close once the update
                    // completes; the peer signs that one.
                    fresh(chan.machine.on_close_crossing(&msg))?;
                } else if let Some(m) = fresh(chan.machine.on_close(&msg))? {
                    out.push(write_frame(cid, KIND_ENGINE, &m.encode()));
                }
            }
            ChMsg::CloseSigned { .. } => {
                let already = chan.machine.has_signed_close();
                let tx = chan.machine.on_close_signed(&msg).map_err(err)?;
                drop(g);
                // Both sides may complete the same close after a reconnect; a
                // copy already in the mempool is no fault of the peer's.
                if !already {
                    self.broadcast_or_warn(&tx, "cooperative close");
                }
            }
            ChMsg::Reestablish {
                local_commit_number,
                remote_commit_number,
                next_revocation_sent,
                next_revocation_recv,
                ..
            } => {
                let theirs = [
                    local_commit_number,
                    remote_commit_number,
                    next_revocation_sent,
                    next_revocation_recv,
                ];
                // The channel runs, in step, over another session still
                // alive: this reestablish may predate payments made over that
                // one since, and would show the peer behind when it is not.
                // It is checked, and nothing more: the channel stays where it
                // runs.
                let elsewhere = chan.synced && chan.peer != peer && live.contains(&chan.peer);
                let frames = chan.machine.on_reestablish(&msg).map_err(err)?;
                if elsewhere && chan.machine.sync() != SyncVerdict::InStep {
                    return Ok(out);
                }
                // The channel's funding key proved itself over this session:
                // the channel's traffic goes over it from now on. A channel
                // still named by a legacy id is bound to the node id.
                chan.peer = peer;
                if chan.peer_identity != peer_identity {
                    chan.peer_identity = peer_identity.to_string();
                    self.write_peer_identity(cid, peer_identity);
                }
                match chan.machine.sync() {
                    SyncVerdict::InStep => {
                        for f in frames {
                            out.push(write_frame(cid, KIND_ENGINE, &f.encode()));
                        }
                        chan.synced = true;
                        chan.in_step_once = true;
                        chan.peer_behind = None;
                        // A refusal the peer never proved lasts only while
                        // it keeps saying so. The time of its first claim
                        // stays: a peer alternating a claim and an in-step
                        // reestablish started the grace again each time, and
                        // kept the channel frozen for as long as it liked
                        // (red-team campaign 7).
                        if !chan.behind_proven {
                            chan.behind = false;
                        }
                    }
                    // Our copy is older: our latest commitment may be one we
                    // revoked. Never signed nor broadcast from now on; the
                    // peer holds the latest state and closes with it, which
                    // pays our side to our channel key, claimed as usual.
                    //
                    // A peer that proves (0.5.5 and later) sends its proof
                    // next: until it does, the refusal holds for this session
                    // only, and at most UNPROVEN_BEHIND from the first claim,
                    // so a peer claiming it falsely cannot freeze our side
                    // for good. A peer that proves nothing (it does not
                    // announce splices, as before 0.5.5) is not taken at its
                    // word either: one signed reestablish with inflated
                    // counters would otherwise latch the refusal forever.
                    SyncVerdict::WeAreBehind => {
                        if !chan.behind {
                            eprintln!(
                                "ALERT: channel {}: the peer says this copy of the channel is \
                                 older than its own; nothing is signed nor broadcast until \
                                 it proves it or says otherwise",
                                cid.to_hex()
                            );
                        }
                        chan.behind = true;
                        if !chan.behind_proven && chan.behind_since.is_none() {
                            chan.behind_since = Some(std::time::Instant::now());
                        }
                    }
                    // The peer's copy is older: its latest commitment may be
                    // revoked, and broadcasting it would lose it the whole
                    // channel. It is noted, the holder is told, and the
                    // channel stays as it is until they close it.
                    SyncVerdict::PeerIsBehind => {
                        // Its own secret of its latest commitment: the proof.
                        if peer_proves {
                            if let Some(p) = chan.machine.behind_proof() {
                                out.push(write_frame(cid, KIND_ENGINE, &p.encode()));
                            }
                        }
                        // Never closed alone on this verdict (red-team
                        // campaign 8): it rests on our copy being the latest,
                        // and only the holder knows whether this wallet was
                        // restored from a backup. A peer that kept an older
                        // copy of its own could otherwise make a restored
                        // wallet broadcast a revoked state, and take the whole
                        // channel by penalty. The holder is told, and closes
                        // from the page once they confirm.
                        let ours = chan.machine.sync_counters();
                        if chan
                            .peer_behind
                            .map_or(true, |(t, o, _)| t != theirs || o != ours)
                        {
                            eprintln!(
                                "ALERT: channel {}: the peer seems to run an older copy of \
                                 the channel; if this wallet was not restored from a backup, \
                                 close it from the page",
                                cid.to_hex()
                            );
                            chan.peer_behind = Some((theirs, ours, seq_now));
                        }
                    }
                }
            }
            ChMsg::Error { .. } | ChMsg::Open { .. } | ChMsg::OpenSealed { .. } => {}
            // The peer adds coins: our signatures, each once our own
            // commitment on the new funding is persisted — or a refusal,
            // keeping nothing, when a payment of ours crossed it.
            ChMsg::Splice { .. } => {
                if chan.refuses() {
                    return Ok(out);
                }
                for m in chan.machine.on_splice(&msg).map_err(err)? {
                    out.push(write_frame(cid, KIND_ENGINE, &m.encode()));
                }
            }
            // Our splice: once both its answers are in, it is complete, and
            // goes to the chain.
            ChMsg::SpliceAck { .. } | ChMsg::SpliceSig { .. } => {
                let done = if matches!(msg, ChMsg::SpliceAck { .. }) {
                    chan.machine.on_splice_ack(&msg)
                } else {
                    chan.machine.on_splice_sig(&msg)
                }
                .map_err(err)?;
                if let Some(tx) = done {
                    self.to_broadcast.lock().unwrap().push((tx, "splice"));
                }
            }
            ChMsg::SpliceLocked { .. } => {
                chan.machine.on_splice_locked(&msg).map_err(err)?;
                out.extend(pending_close(chan, cid));
            }
            ChMsg::SpliceBusy { .. } => {
                if chan.machine.on_splice_busy(&msg).map_err(err)?.is_some() {
                    chan.splice_refused = true;
                    self.release_splice(chan);
                }
                // A close agreed while it waited goes on now.
                out.extend(pending_close(chan, cid));
            }
            // Proof that our copy is older: the refusal becomes final.
            ChMsg::BehindProof { .. } => {
                if chan.machine.sync() == SyncVerdict::WeAreBehind
                    && chan.machine.check_behind_proof(&msg)
                    && !chan.behind_proven
                {
                    chan.behind = true;
                    chan.behind_proven = true;
                    self.write_behind(cid);
                    eprintln!(
                        "ALERT: channel {}: the peer proved this copy of the channel older \
                         than its own: it closes the channel with the latest state",
                        cid.to_hex()
                    );
                }
            }
        }
        Ok(out)
    }

    fn accept_open(
        &self,
        peer: u64,
        peer_identity: &str,
        cid: Hash256,
        open: ChMsg,
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut g = self.inner.lock().unwrap();
        if g.pending_acceptor
            .get(&peer)
            .is_some_and(|p| p.peer_identity != peer_identity)
        {
            return Ok(Vec::new());
        }
        // The funder believes a sealed channel may open; this node's own tip
        // decides here. At the block that lets them open, one of the two sees
        // it first: kept, and answered when this node has that block too.
        if let ChMsg::OpenSealed { capacity, .. } = &open {
            if !self.takes_sealed(g.tip) {
                if let (true, Some(p)) = (self.offers_seals(), g.pending_acceptor.get_mut(&peer)) {
                    p.early = Some((cid, open));
                }
                return Ok(Vec::new());
            }
            // An honest funder asked for no more than its own tip allows; the
            // two tips may be some blocks apart, and the reward moves.
            let apart = crate::seal::MARGIN;
            let most = [g.tip.saturating_sub(apart), g.tip.saturating_add(apart)]
                .map(|tip| crate::seal::most_capacity(self.network, tip));
            if *capacity > most[0].max(most[1]) {
                return Ok(Vec::new());
            }
        }
        let pending = g
            .pending_acceptor
            .remove(&peer)
            .ok_or("no pending accept")?;
        // Checked again: other channels may have taken the room since the
        // Hello. Not answered, as a Hello beyond the bounds is not.
        if !g.inbound_room(peer, &pending.peer_identity) {
            return Ok(Vec::new());
        }
        // The engine Open must match what the Hello promised: same funder key
        // and same terms, or the peer changed its mind mid-handshake.
        if let ChMsg::Open {
            capacity,
            delay,
            funding_depth,
            funder_pubkey,
            ..
        }
        | ChMsg::OpenSealed {
            capacity,
            delay,
            funding_depth,
            funder_pubkey,
            ..
        } = &open
        {
            if *funder_pubkey != pending.funder_pubkey
                || *capacity != pending.capacity
                || *delay != pending.delay
                || *funding_depth != pending.depth
            {
                return Err("open does not match hello".into());
            }
        }
        let signer = self.signer(pending.index);
        // The channel id the keys give, checked before anything is written:
        // a frame naming another one left a journal under the name it chose,
        // that never expired and took an inbound place at every start
        // (red-team campaign 15).
        let funding = [
            sig::pubkey_hash(CHANNEL_SCHEME, &pending.funder_pubkey),
            signer.pubkey_hash(),
        ];
        if channel_id(&funding) != cid {
            return Err("channel id mismatch".into());
        }
        // A journal this open creates and that does not become a channel is
        // removed; one already there is not this open's to remove.
        let path = self.journal_path(cid);
        let fresh = !path.exists();
        let accepted = Machine::accept(
            &path,
            self.network,
            signer,
            self.base_fee_rate,
            &open,
            pending.our_payout,
            pending.funder_payout,
        )
        .map_err(err)
        .and_then(|(machine, accept)| {
            if machine.channel_id() == cid {
                Ok((machine, accept))
            } else {
                Err("channel id mismatch".into())
            }
        });
        let (machine, accept) = match accepted {
            Ok(m) => m,
            Err(e) => {
                if fresh {
                    let _ = std::fs::remove_file(&path);
                }
                return Err(e);
            }
        };
        if g.spare_payout == Some(pending.our_payout) {
            g.spare_payout = None;
        }
        self.write_peer_identity(cid, &pending.peer_identity);
        let peer_owner = g.links.get(&peer).and_then(|l| l.owner);
        if let Some(o) = peer_owner {
            self.write_owner(cid, &o);
        }
        g.channels.insert(
            cid,
            Chan {
                machine,
                peer,
                peer_identity: pending.peer_identity,
                peer_owner,
                peer_behind: None,
                closing: None,
                synced: true,
                in_step_once: true,
                close: None,
                spend: None,
                reserved: false,
                funding_gone: false,
                held_frame: None,
                conflict: None,
                logged: None,
                behind: false,
                behind_proven: false,
                behind_since: None,
                splice_held: None,
                splice_dead_blocks: 0,
                splice_refused: false,
            },
        );
        Ok(vec![write_frame(cid, KIND_ENGINE, &accept.encode())])
    }

    // --- Watcher ----------------------------------------------------------

    /// Examines a transaction that spends a channel's funding output and acts on
    /// it: a revoked broadcast is punished, the counterparty's latest is
    /// claimed. Returns the penalty/claim transaction broadcast, if any. This is
    /// the direct-call path (the node drives the full lifecycle through
    /// [`ChannelManager::on_connected_block`], which also schedules the delayed
    /// sweep of our own commitment).
    pub fn on_funding_spend(&self, cid: Hash256, tx: &Transaction) -> Option<Transaction> {
        let mut g = self.inner.lock().unwrap();
        let tip = g.tip;
        let chan = g.channels.get_mut(&cid)?;
        let funding = chan.machine.funding_outpoint()?;
        chan.spend = Some(tx.txid());
        let decision = classify_spend(chan, funding, tx);
        let sweep_to = (self.hooks.sweep_address)();
        match decision {
            Watch::RevokedByPeer { .. } => self.start_penalty(chan, decision, sweep_to, tip),
            Watch::PeerLatest {
                to_remote: Some(to_remote),
                ..
            } if txbuild::claimable(to_remote.output.value.units()) => {
                let claim = chan
                    .machine
                    .build_to_remote_claim(&to_remote, sweep_to, CLOSE_FEE)
                    .ok()?;
                let _ = chan.machine.mark_forcing();
                chan.close = Some(CloseTracker::Finalizing {
                    spends: to_remote.outpoint,
                    tx: claim.clone(),
                });
                self.broadcast_or_warn(&claim, "to_remote claim");
                Some(claim)
            }
            _ => None,
        }
    }

    /// Drives every on-chain reaction for one connected block, off the chain
    /// lock: it records commitments that spend a funding output, confirms a
    /// funding buried to its agreed depth, schedules the delayed sweep of our
    /// own commitment, and settles a channel once its finalizing transaction
    /// confirms. `height` is the new tip; `depth_of` returns the confirmation
    /// depth (`1` in the tip) of an unspent outpoint, or `None` once it is
    /// spent or absent. Returns the frames to send, each with its peer.
    pub fn on_connected_block(
        &self,
        txs: &[Transaction],
        height: u64,
        depth_of: &DepthOf,
    ) -> Vec<(u64, Vec<u8>)> {
        {
            let mut g = self.inner.lock().unwrap();
            if !g.tip_noted {
                g.tip = height;
            }
        }
        self.watch_fundings(txs, height);
        self.react_to_spends(txs, height);
        let mut frames = self.confirm_buried(height, depth_of);
        self.advance_closes(txs, height);
        self.expire_unfunded(height, depth_of);
        frames.extend(self.tend_fundings(depth_of));
        frames.extend(self.answer_early());
        frames
    }

    /// Answers the openings of sealed channels that came a block too early,
    /// once this node's tip lets one open.
    fn answer_early(&self) -> Vec<(u64, Vec<u8>)> {
        let early: Vec<(u64, String, Hash256, ChMsg)> = {
            let mut g = self.inner.lock().unwrap();
            if !self.takes_sealed(g.tip) {
                return Vec::new();
            }
            g.expire_pending();
            let waiting = g.pending_acceptor.iter_mut();
            waiting
                .filter_map(|(peer, p)| {
                    let (cid, open) = p.early.take()?;
                    Some((*peer, p.peer_identity.clone(), cid, open))
                })
                .collect()
        };
        let mut out = Vec::new();
        for (peer, identity, cid, open) in early {
            let answer = self.accept_open(peer, &identity, cid, open);
            out.extend(answer.unwrap_or_default().into_iter().map(|f| (peer, f)));
        }
        out
    }

    /// Follows the fundings in the block at `height`: ours not yet open
    /// confirming (its height journaled, so a restart scans from there); the
    /// funding of a channel we accepted, kept when first seen (see
    /// [`crate::channel::machine::Machine::keep_funding_tx`]); and, for every
    /// channel whose funding is the transaction it holds, another
    /// transaction spending one of its coins — the only conflict there is:
    /// the funding spending them is no conflict. A conflict is followed for
    /// an open channel too: after a reorganization took its funding away, a
    /// spend of its coins elsewhere means it can never come back (red-team
    /// campaign 9, C7).
    fn watch_fundings(&self, txs: &[Transaction], height: u64) {
        let mut g = self.inner.lock().unwrap();
        for c in g.channels.values_mut() {
            let phase = c.machine.phase();
            if phase == Phase::Closed {
                continue;
            }
            // Before the channel opens, never after: a channel open may have
            // been added to, and a splice is no funding to keep. A restarted
            // acceptor replays into `Funded` (campaign 10, `perse`).
            if matches!(phase, Phase::Opening | Phase::Funded) && c.machine.funding_tx().is_none() {
                if let Some(op) = c.machine.funding_outpoint() {
                    if let Some(t) = txs.iter().find(|t| t.txid() == op.txid) {
                        let _ = c.machine.keep_funding_tx(t);
                    }
                }
            }
            let Some(funding) = c.machine.funding_tx() else {
                continue;
            };
            let txid = funding.txid();
            // After a splice the channel's funding is the splice's output:
            // the transaction held is no longer its funding. During one, it
            // still is the old funding the addition spends: followed too.
            let old_funding = c.machine.splice_status().map(|st| st.old_funding.txid);
            if c.machine
                .funding_outpoint()
                .is_some_and(|op| op.txid != txid)
                && old_funding != Some(txid)
            {
                continue;
            }
            let coins: Vec<OutPoint> = funding.inputs.iter().map(|i| i.prev_out).collect();
            let ours_unfunded = matches!(phase, Phase::Opening | Phase::Funded)
                && c.machine.our_index() == crate::channel::txbuild::FUNDER;
            if txs.iter().any(|t| t.txid() == txid) {
                if ours_unfunded {
                    let _ = c.machine.note_funding_height(height);
                }
                c.conflict = None;
            } else if let Some(t) = txs
                .iter()
                .find(|t| t.inputs.iter().any(|i| coins.contains(&i.prev_out)))
            {
                c.conflict = Some((t.txid(), height));
            }
        }
    }

    /// Each block: our funding, signed for by the acceptor and still in no
    /// block, is announced again — a pool may have dropped it — and the coins
    /// of a channel past its opening are released.
    fn tend_fundings(&self, depth_of: &DepthOf) -> Vec<(u64, Vec<u8>)> {
        let mut again = Vec::new();
        let mut release = Vec::new();
        let mut hold = Vec::new();
        let mut frames = Vec::new();
        let mut held = Vec::new();
        {
            let mut g = self.inner.lock().unwrap();
            for c in g.channels.values_mut() {
                // An open channel whose funding is no longer an unspent,
                // confirmed output of the active chain, with no spend of it
                // seen and no splice under way: a reorganization took it
                // away (red-team campaign 9).
                let gone = funding_left(c, depth_of);
                if gone != c.funding_gone {
                    c.funding_gone = gone;
                    // Back: the peer's update left unsigned meanwhile is
                    // handled now, as if it had just arrived; until then both
                    // sides read "a payment is already in flight" (round 2).
                    // A reestablish would not do: its nonce is the session's,
                    // already seen, and a replay is penalized.
                    if !gone {
                        held.extend(c.held_frame.take());
                    }
                    eprintln!(
                        "{}: channel {}: its funding {}",
                        if gone { "ALERT" } else { "notice" },
                        c.machine.channel_id().to_hex(),
                        if gone {
                            "left the chain in a reorganization; nothing is signed on it \
                             until it confirms again"
                        } else {
                            "is confirmed again"
                        }
                    );
                }
                // A close alone not yet in a block, its funding unspent: it
                // is announced again, as after a restart. A reorganization
                // that took it back with its block left it in no pool, and
                // the channel waited for a restart (round 2 of red-team
                // campaign 9). During a splice, see below.
                if c.machine.phase() == Phase::Forcing
                    && c.spend.is_none()
                    && !c.refuses()
                    && c.machine.splice_status().is_none()
                {
                    if let Ok(tx) = c.machine.closing_commitment(FORCE_CLOSE_TIER) {
                        if depth_of(&tx.inputs[0].prev_out).is_some() {
                            again.push(tx);
                        }
                    }
                }
                let Some(tx) = c.machine.funding_tx().cloned() else {
                    continue;
                };
                // Our funding gone: its coins are held back again, so the
                // wallet spends them nowhere else, and it is announced again
                // while every coin it spends is still unspent.
                if gone {
                    // The funder's own coins only: the acceptor holds the
                    // funder's transaction, not its coins.
                    if !c.reserved && c.machine.our_index() == crate::channel::txbuild::FUNDER {
                        c.reserved = true;
                        hold.push(tx.clone());
                    }
                    if tx.inputs.iter().all(|i| depth_of(&i.prev_out).is_some()) {
                        again.push(tx);
                    }
                    continue;
                }
                let opening = matches!(c.machine.phase(), Phase::Opening | Phase::Funded);
                if c.reserved && (!opening || c.spend.is_some()) {
                    c.reserved = false;
                    release.push(tx.clone());
                }
                // Unconfirmed and unconflicted: every coin it spends is still
                // unspent on chain.
                let pending = c.machine.phase() == Phase::Funded
                    && c.spend.is_none()
                    && c.machine
                        .funding_outpoint()
                        .is_some_and(|op| depth_of(&op).is_none())
                    && tx.inputs.iter().all(|i| depth_of(&i.prev_out).is_some());
                if pending {
                    again.push(tx);
                }
            }
            // A finished splice still watched: announced again by its adder
            // while a reorganization keeps it out of the chain and its old
            // funding is unspent (a revoked state there is punished
            // meanwhile); forgotten once the funding it made is buried past
            // any reorganization (red-team campaign 9, C1).
            let network = self.network;
            for c in g.channels.values_mut() {
                let Some((_, old, tx)) = c.machine.retired_splice() else {
                    continue;
                };
                let depth = c
                    .machine
                    .funding_outpoint()
                    .and_then(|op| depth_of(&op))
                    .map_or(0, |(d, _)| d);
                if depth >= settle_depth(network, c.machine.funding_depth()) {
                    let _ = c.machine.forget_retired();
                    release.extend(c.splice_held.take());
                    continue;
                }
                // The old funding spent while the splice is out (a revoked
                // state punished, a close): the splice can never come back,
                // and coins held for it go back to the wallet now, not at the
                // next restart (campaign 10, round 2).
                if depth == 0 && (depth_of(&old).is_none() || c.spend.is_some()) {
                    release.extend(c.splice_held.take());
                    continue;
                }
                if let (0, Some(tx)) = (depth, tx) {
                    if depth_of(&old).is_some() && c.spend.is_none() {
                        again.push(tx.clone());
                        // Its coins held back again: spent by the wallet
                        // elsewhere, they would keep it out for good, and
                        // the channel with it, every old state revoked
                        // (campaign 10, `tact`).
                        if c.splice_held.is_none() {
                            c.splice_held = Some(tx.clone());
                            hold.push(tx.clone());
                        }
                    }
                } else if depth > 0 {
                    if let Some(tx) = c.splice_held.take() {
                        release.push(tx);
                    }
                }
            }
            for c in g.channels.values_mut() {
                let Some(st) = c.machine.splice_status() else {
                    c.splice_dead_blocks = 0;
                    continue;
                };
                let on_chain = depth_of(&st.new_funding).is_some();
                let old_unspent = depth_of(&st.old_funding).is_some();
                // In no block, its old funding unspent, and a coin it adds
                // gone from the chain's unspent coins: it can never confirm.
                let dead = !on_chain
                    && old_unspent
                    && c.machine
                        .splice_added_coins()
                        .iter()
                        .any(|op| depth_of(op).is_none());
                c.splice_dead_blocks = if dead {
                    c.splice_dead_blocks.saturating_add(1)
                } else {
                    0
                };
                // Our splice, signed and in no block yet: announced again,
                // unless it can no longer be (round 5: refused at every block).
                if let (false, true, false, Some(tx)) =
                    (on_chain, old_unspent, dead, c.machine.splice_tx())
                {
                    again.push(tx.clone());
                }
                // A close alone, broadcast while the splice was waiting: its
                // old state can no longer confirm once the splice did; the
                // first state on the new funding goes instead.
                if c.machine.phase() == Phase::Forcing && c.spend.is_none() && !c.refuses() {
                    if let Ok(tx) = c.machine.closing_commitment(FORCE_CLOSE_TIER) {
                        let spends = tx.inputs[0].prev_out;
                        if depth_of(&spends).is_some() {
                            again.push(tx);
                        }
                    }
                }
            }
        }
        for tx in hold {
            (self.hooks.reserve)(&tx, true);
        }
        for tx in release {
            (self.hooks.reserve)(&tx, false);
        }
        for tx in again {
            self.broadcast_or_warn(&tx, "funding or close");
        }
        // Over the connection it came on, if still up: else the reestablish
        // of the next session sends it again. A failure is ours to ignore,
        // not the peer's to pay for.
        for (peer, frame) in held {
            let r = self.deliver(peer, &frame);
            frames.extend(r.frames.into_iter().map(|f| (peer, f)));
        }
        frames
    }

    /// Shortens how long a channel may wait for its funding (see
    /// [`UNFUNDED_TTL`]), for tests.
    #[doc(hidden)]
    pub fn set_unfunded_ttl(&self, ttl: std::time::Duration) {
        let mut g = self.inner.lock().unwrap();
        g.unfunded_ttl = ttl;
        g.inbound_funding_ttl = g.inbound_funding_ttl.min(ttl);
    }

    /// Forgets the channels that waited longer than [`UNFUNDED_TTL`] for a
    /// funding that is not on chain, deleting their journals — only those
    /// where nothing of ours is at stake: a channel we accepted (the funder
    /// alone puts funds in, and keeps our signature over its first commitment
    /// to recover them), or one we fund whose funding was never broadcast
    /// (we never received the acceptor's signature). A channel we funded and
    /// broadcast is kept: should its funding confirm late, our commitment is
    /// how the capacity comes back.
    ///
    /// A channel we accepted whose Funding never came waits only
    /// [`INBOUND_FUNDING_TTL`].
    fn expire_unfunded(&self, height: u64, depth_of: &DepthOf) {
        let mut g = self.inner.lock().unwrap();
        let (long, short) = (g.unfunded_ttl, g.inbound_funding_ttl);
        let ttl_of = |c: &Chan| {
            if c.machine.our_index() == crate::channel::txbuild::ACCEPTOR
                && c.machine.funding_outpoint().is_none()
            {
                short
            } else {
                long
            }
        };
        let stale: Vec<(Hash256, std::time::Duration)> = g
            .channels
            .values()
            .filter(|c| matches!(c.machine.phase(), Phase::Opening | Phase::Funded))
            .filter(|c| {
                c.machine.our_index() == crate::channel::txbuild::ACCEPTOR
                    || c.machine.local_commit_number().is_none()
            })
            .filter(|c| {
                c.machine
                    .funding_outpoint()
                    .map_or(true, |op| depth_of(&op).is_none())
            })
            .filter(|c| {
                let path = self.journal_path(c.machine.channel_id());
                std::fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age >= ttl_of(c))
            })
            .map(|c| (c.machine.channel_id(), ttl_of(c)))
            .collect();
        let mut release = Vec::new();
        for (cid, ttl) in stale {
            release.extend(self.forget(&mut g, cid));
            eprintln!(
                "channel {}: never funded; forgotten after waiting {}s",
                cid.to_hex(),
                ttl.as_secs()
            );
        }
        // Our funding, unconfirmed, one of whose coins another transaction
        // spent on chain: it can never confirm. Given up once that spend is
        // buried — the coins released, the channel marked abandoned, its
        // journal kept: were the funding on chain after all, its key and
        // commitments are still there to recover the capacity.
        //
        // An open channel whose funding a reorganization took away, and a
        // coin of which another transaction then spent, buried past any
        // reorganization, likewise: it was held for good, counted among the
        // peer's channels, and could never pay nor close (red-team campaign
        // 9, C7).
        let network = self.network;
        let mut abandoned = Vec::new();
        for c in g.channels.values_mut() {
            let Some((_, at)) = c.conflict else {
                continue;
            };
            let phase = c.machine.phase();
            let ours_unfunded = matches!(phase, Phase::Opening | Phase::Funded)
                && c.machine.our_index() == crate::channel::txbuild::FUNDER;
            // Open, its funding gone; or, since 0.5.11, closing, forcing, or
            // in the middle of an addition, its funding (and the old one an
            // addition spends) off the chain: held for good too, the
            // close never able to confirm (campaign 10, `tact`).
            let in_use = matches!(phase, Phase::Open | Phase::Closing | Phase::Forcing);
            let gone_open =
                in_use && (c.funding_gone || phase != Phase::Open || c.machine.splicing());
            if !ours_unfunded && !gone_open {
                continue;
            }
            let old_funding = c.machine.splice_status().map(|st| st.old_funding);
            let funded = c
                .machine
                .funding_outpoint()
                .into_iter()
                .chain(old_funding)
                .any(|op| depth_of(&op).is_some());
            let buried = height.saturating_add(1).saturating_sub(at)
                >= settle_depth(network, c.machine.funding_depth());
            if c.spend.is_some() || funded || !buried {
                continue;
            }
            if ours_unfunded && c.machine.funding_height().is_some() {
                continue;
            }
            if c.machine.mark_abandoned().is_ok() {
                if c.reserved {
                    c.reserved = false;
                    release.extend(c.machine.funding_tx().cloned());
                }
                c.funding_gone = false;
                c.held_frame = None;
                if gone_open {
                    // Archived as given up, not as a close whose share came
                    // back: nothing did (campaign 10, `regul`).
                    abandoned.push((
                        c.machine.channel_id(),
                        c.machine.our_index() == crate::channel::txbuild::ACCEPTOR,
                    ));
                    eprintln!(
                        "ALERT: channel {}: its funding left the chain, and a coin it spends was \
                         spent by another transaction, buried past any reorganization; the \
                         funding can never confirm again, channel abandoned",
                        c.machine.channel_id().to_hex()
                    );
                } else {
                    eprintln!(
                        "channel {}: a coin its funding spends was spent by another \
                         transaction; the funding can never confirm, channel abandoned",
                        c.machine.channel_id().to_hex()
                    );
                }
            }
        }
        drop(g);
        for (cid, acceptor) in abandoned {
            // Nothing came back to the side that did not fund it; the
            // funder's coins never stayed in the channel (round 5).
            if acceptor {
                self.note_came_back(cid, 0);
            }
            self.write_end(cid, height, ClosedHow::Abandoned);
        }
        for tx in release {
            (self.hooks.reserve)(&tx, false);
        }
    }

    /// Drops a channel with nothing at stake, its journal and sidecar too.
    /// Returns its funding transaction if its coins were held back: the
    /// caller releases them (see [`ReserveFn`]) once the lock is dropped.
    fn forget(&self, g: &mut Inner, cid: Hash256) -> Option<Transaction> {
        let chan = g.channels.remove(&cid)?;
        let _ = std::fs::remove_file(self.journal_path(cid));
        let _ = std::fs::remove_file(self.peer_identity_path(cid));
        let _ = std::fs::remove_file(self.signed_at_path(cid));
        chan.reserved
            .then(|| chan.machine.funding_tx().cloned())
            .flatten()
    }

    /// Catches up, at startup, with what happened on chain while the node was
    /// down or before a crash: the close and penalty tracking lives in memory.
    ///
    /// For every reloaded channel whose funding output is spent at the tip,
    /// the blocks from the funding's confirmation height (journaled), less
    /// the deepest reorganization, (without it, the last
    /// [`MAX_RESCAN_BLOCKS`]) up to the tip are replayed through
    /// the same reactions as live blocks: a revoked commitment is punished
    /// (and our own balance in it claimed), our
    /// own commitment's delayed sweep is scheduled, and a cooperative close, or
    /// a claim, sweep or penalty already confirmed, settles the channel once
    /// buried to the funding depth. Nothing is
    /// broadcast during the replay; at the tip, every transaction still
    /// awaited is broadcast once: a penalty, a claim or
    /// sweep, a cooperative close we hold signed, or our commitment if we were
    /// force-closing and it never confirmed. `txs_at` yields the transactions
    /// of the active chain's block at a height.
    pub fn rescan(
        &self,
        tip: u64,
        txs_at: &dyn Fn(u64) -> Option<Vec<Transaction>>,
        depth_of: &DepthOf,
    ) {
        // The tip is known from the start, before the first block hook: a
        // Funding signed right after a restart records it (B-T3-1-1).
        {
            let mut g = self.inner.lock().unwrap();
            g.tip = tip;
            g.tip_noted = true;
        }
        // An acceptor down when its funding confirmed never saw the block:
        // the funding is fetched from where it stands now, so that a spend
        // of its coins elsewhere is followed (campaign 10, `perse`; see
        // `Machine::keep_funding_tx`).
        let unkept: Vec<(Hash256, OutPoint, u64)> = {
            let g = self.inner.lock().unwrap();
            g.channels
                .values()
                // Open too: a channel accepted before 0.5.11 never kept its
                // funding. Not during a splice, nor while a finished one is
                // watched: the funding is then the splice's own output.
                // Once those are past, the transaction that made the funding
                // is the one to follow, a splice's or not: a spend of one of
                // its coins elsewhere means it can never come back.
                .filter(|c| {
                    let open = c.machine.phase() == Phase::Open
                        && !c.machine.splicing()
                        && c.machine.retired_splice().is_none();
                    (open || matches!(c.machine.phase(), Phase::Opening | Phase::Funded))
                        && c.machine.funding_tx().is_none()
                })
                .filter_map(|c| {
                    let op = c.machine.funding_outpoint()?;
                    let (depth, _) = depth_of(&op)?;
                    Some((
                        c.machine.channel_id(),
                        op,
                        tip.saturating_add(1).saturating_sub(depth),
                    ))
                })
                .collect()
        };
        for (cid, op, h) in unkept {
            let Some(tx) = txs_at(h).and_then(|txs| txs.into_iter().find(|t| t.txid() == op.txid))
            else {
                continue;
            };
            let mut g = self.inner.lock().unwrap();
            if let Some(c) = g.channels.get_mut(&cid) {
                let _ = c.machine.keep_funding_tx(&tx);
            }
        }
        let start = {
            let g = self.inner.lock().unwrap();
            g.channels
                .values()
                .filter(|c| {
                    let Some(op) = c.machine.funding_outpoint() else {
                        return false;
                    };
                    // Spent, or never seen confirmed: only a funding known to
                    // have confirmed is looked for — or our own funding one
                    // of whose coins is spent on chain: by the funding itself,
                    // confirmed (and maybe spent) while we were down, or by a
                    // conflict. Either is in the blocks scanned.
                    let coin_spent = c.machine.funding_tx().is_some_and(|tx| {
                        tx.inputs.iter().any(|i| depth_of(&i.prev_out).is_none())
                    });
                    depth_of(&op).is_none()
                        && (c.machine.funding_height().is_some()
                            || !matches!(c.machine.phase(), Phase::Opening | Phase::Funded)
                            || coin_spent)
                })
                // From below the journaled height by the deepest
                // reorganization: one that took the funding (or the splice
                // that made it) away may have mined a spend of it, or of the
                // old funding a splice spent, lower than where we saw it
                // confirm. Scanned from that height, a revoked state mined
                // below it went unpunished after a restart (campaign 10,
                // `perse`).
                .map(|c| match c.machine.funding_height() {
                    Some(h) => h.saturating_sub(crate::consensus::MAX_REORG_DEPTH + 1),
                    None => tip.saturating_sub(MAX_RESCAN_BLOCKS),
                })
                .min()
        };
        if let Some(start) = start {
            self.replaying.store(true, Ordering::SeqCst);
            let (mut unread, mut first_unread) = (0u64, None);
            for h in start..=tip {
                if let Some(txs) = txs_at(h) {
                    self.watch_fundings(&txs, h);
                    self.react_to_spends(&txs, h);
                    self.advance_closes(&txs, h);
                } else {
                    unread += 1;
                    first_unread.get_or_insert(h);
                }
            }
            self.replaying.store(false, Ordering::SeqCst);
            // A block this node cannot read (pruned, or below a snapshot) is
            // one where a channel's close — an old state included — goes
            // unseen: said aloud, never skipped in silence (challenge after
            // campaign 14, C4-1).
            self.rescan_unread.store(unread, Ordering::SeqCst);
            if let Some(h) = first_unread {
                eprintln!(
                    "ALERT: channels: {unread} block(s) from height {h} could not be read at \
                     start; a channel closed in one of them is not seen by this node. Keep \
                     the blocks of the last days on a node that holds channels"
                );
            }
        }
        self.resume_after_restart(tip, depth_of);
    }

    /// Broadcasts, once, every transaction a channel still waits on (see
    /// [`ChannelManager::rescan`]).
    fn resume_after_restart(&self, tip: u64, depth_of: &DepthOf) {
        let mut pending: Vec<(Transaction, &'static str)> = Vec::new();
        let mut hold = Vec::new();
        let mut punished = Vec::new();
        {
            let mut g = self.inner.lock().unwrap();
            for c in g.channels.values_mut() {
                // A funding that left the chain while the node was down
                // holds the channel from the start, not from the next block;
                // the next block holds its coins and announces it again.
                c.funding_gone = funding_left(c, depth_of);
                // A splice in progress: where it stands on chain; ours, not
                // yet there, holds its coins back again and goes out again
                // once signed.
                if let Some(st) = c.machine.splice_status() {
                    match depth_of(&st.new_funding) {
                        Some((depth, _)) => c
                            .machine
                            .note_splice_height(Some(tip.saturating_add(1).saturating_sub(depth))),
                        None => {
                            // Only while the splice can still confirm: once a
                            // commitment spent the old funding, its coins
                            // were held for good, until the channel was
                            // archived and the node restarted once more
                            // (red-team campaign 8).
                            let alive = depth_of(&st.old_funding).is_some()
                                && matches!(c.machine.phase(), Phase::Open | Phase::Closing);
                            // Seen dead before the restart, or while the node
                            // was down: said at once, not a funding depth
                            // after every start (campaign 10, round 3).
                            if alive
                                && c.machine
                                    .splice_added_coins()
                                    .iter()
                                    .any(|op| depth_of(op).is_none())
                            {
                                c.splice_dead_blocks = u32::from(c.machine.funding_depth().max(1));
                            }
                            if let Some(tx) = c.machine.our_splice_tx().filter(|_| alive) {
                                hold.push(tx.clone());
                                c.splice_held = Some(tx.clone());
                            }
                            if let (true, Some(tx)) = (alive, c.machine.splice_tx()) {
                                pending.push((tx.clone(), "splice"));
                            }
                        }
                    }
                }
                // Our finished splice, out of the chain by a reorganization
                // while the node was down, its old funding unspent: held and
                // announced again from the start, not from the next block,
                // so that the wallet cannot spend its coins meanwhile
                // (campaign 10, round 2).
                if let Some((_, old, Some(tx))) = c.machine.retired_splice() {
                    let out = c
                        .machine
                        .funding_outpoint()
                        .is_some_and(|op| depth_of(&op).is_none());
                    if out && depth_of(&old).is_some() && c.spend.is_none() {
                        let tx = tx.clone();
                        hold.push(tx.clone());
                        c.splice_held = Some(tx.clone());
                        pending.push((tx, "splice"));
                    }
                }
                // Our funding, signed and not yet on chain: its coins are held
                // back again (the wallet keeps that in memory only).
                if matches!(c.machine.phase(), Phase::Opening | Phase::Funded)
                    && c.machine.our_index() == crate::channel::txbuild::FUNDER
                    && c.machine
                        .funding_outpoint()
                        .is_some_and(|op| depth_of(&op).is_none())
                {
                    if let Some(tx) = c.machine.funding_tx() {
                        hold.push(tx.clone());
                        c.reserved = true;
                    }
                }
                // Our funding, signed for by the acceptor, not yet on chain: a
                // crash may have come before its broadcast, or lost it.
                if c.machine.phase() == Phase::Funded {
                    let unconfirmed = c
                        .machine
                        .funding_outpoint()
                        .is_some_and(|op| depth_of(&op).is_none());
                    if let (true, Some(tx)) = (unconfirmed, c.machine.funding_tx()) {
                        pending.push((tx.clone(), "funding"));
                    }
                }
                match &c.close {
                    Some(CloseTracker::Penalty {
                        current,
                        claim,
                        swept,
                        claimed,
                        ..
                    }) => {
                        if swept.is_none() {
                            punished.push((c.machine.channel_id(), current.clone()));
                        }
                        if let (Some(claim), None) = (claim, claimed) {
                            pending.push((claim.clone(), "to_remote claim"));
                        }
                    }
                    Some(CloseTracker::Finalizing { tx, .. }) => {
                        pending.push((tx.clone(), "claim or sweep"));
                    }
                    Some(CloseTracker::DelayedSweep { .. } | CloseTracker::Settling { .. }) => {}
                    None => {
                        let unspent = c
                            .machine
                            .watched_outpoints()
                            .iter()
                            .any(|op| depth_of(op).is_some());
                        if !unspent {
                            continue;
                        }
                        match c.machine.phase() {
                            Phase::Funded => {}
                            Phase::Closing => {
                                if let Some(tx) = c.machine.signed_cooperative_close() {
                                    pending.push((tx, "cooperative close"));
                                }
                            }
                            // Never from an older copy: its latest commitment
                            // may be revoked.
                            Phase::Forcing if !c.refuses() => {
                                if let Ok(tx) = c.machine.closing_commitment(FORCE_CLOSE_TIER) {
                                    pending.push((tx, "commitment"));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        for tx in hold {
            (self.hooks.reserve)(&tx, true);
        }
        for (cid, tx) in punished {
            if let Some(c) = self.inner.lock().unwrap().channels.get(&cid) {
                self.broadcast_penalty(c, &tx, tip);
            }
        }
        for (tx, what) in pending {
            self.broadcast_or_warn(&tx, what);
        }
    }

    /// Forgets, for every channel, a funding spend that a reorganization took
    /// off the chain, with whatever the channel was waiting for after it. The
    /// spend that replaces it, if any, is classified afresh when its block is
    /// connected; if the same one comes back, it is re-armed from its new
    /// height.
    pub fn on_disconnected_block(&self, txs: &[Transaction]) {
        let gone: Vec<Hash256> = txs.iter().map(|t| t.txid()).collect();
        self.on_disconnected_txids(&gone);
    }

    /// [`ChannelManager::on_disconnected_block`], from the transaction ids.
    pub fn on_disconnected_txids(&self, txids: &[Hash256]) {
        let gone: std::collections::HashSet<Hash256> = txids.iter().copied().collect();
        let mut g = self.inner.lock().unwrap();
        for chan in g.channels.values_mut() {
            let cid = chan.machine.channel_id();
            // The transaction that was settling the channel left the chain:
            // wait again for what it ended. What it paid us is no longer
            // known (round 5, `perse`).
            if matches!(&chan.close, Some(CloseTracker::Settling { by, .. })
                if by.iter().any(|b| gone.contains(b)))
            {
                if let Some(CloseTracker::Settling { prior, .. }) = chan.close.take() {
                    chan.close = prior.map(|p| *p);
                }
                let _ = std::fs::remove_file(self.back_path(cid));
            }
            // A penalty or claim seen confirmed that left the chain: awaited
            // again, and announced again at the next block.
            if let Some(CloseTracker::Penalty { swept, claimed, .. }) = &mut chan.close {
                if swept.is_some_and(|t| gone.contains(&t)) {
                    *swept = None;
                }
                if claimed.is_some_and(|t| gone.contains(&t)) {
                    *claimed = None;
                }
            }
            if chan.spend.is_some_and(|s| gone.contains(&s)) {
                chan.spend = None;
                chan.close = None;
                let _ = std::fs::remove_file(self.back_path(cid));
                // The close that recorded whether an unlocked addition had
                // happened left the chain too: forget that record, so a
                // reclassified close reads the addition from the new chain
                // and the archive cannot over-count it (campaign 11, tact).
                let _ = std::fs::remove_file(self.spliced_path(cid));
            }
            if chan.conflict.is_some_and(|(t, _)| gone.contains(&t)) {
                chan.conflict = None;
            }
            // Our splice left the chain: waiting again for it.
            if chan
                .machine
                .splice_status()
                .is_some_and(|st| gone.contains(&st.txid))
            {
                chan.machine.note_splice_height(None);
            }
        }
    }

    /// Reacts to any funding-output spend in `txs`, recording the commitment and
    /// starting the right close path for each channel it concerns.
    fn react_to_spends(&self, txs: &[Transaction], height: u64) {
        let watched = self.watched_funding();
        if watched.is_empty() {
            return;
        }
        for tx in txs {
            for inp in &tx.inputs {
                if let Some((cid, _)) = watched.iter().find(|(_, o)| *o == inp.prev_out) {
                    self.react_to_spend(*cid, tx, height);
                }
            }
        }
    }

    fn react_to_spend(&self, cid: Hash256, tx: &Transaction, height: u64) {
        let mut g = self.inner.lock().unwrap();
        let Some(chan) = g.channels.get_mut(&cid) else {
            return;
        };
        let Some(funding) = chan.machine.funding_outpoint() else {
            return;
        };
        let txid = tx.txid();
        // Our splice on chain: not a close. Its output is the channel's
        // funding now, and the splice is locked once buried.
        if chan
            .machine
            .splice_status()
            .is_some_and(|st| st.txid == txid)
        {
            chan.machine.note_splice_height(Some(height));
            return;
        }
        // Our finished splice, on chain again after a reorganization took
        // it away, or replayed at startup: not a close either.
        if chan
            .machine
            .retired_splice()
            .is_some_and(|(splice, _, _)| splice == txid)
        {
            return;
        }
        // An addition not yet locked when the channel ends: whether it
        // happened is what the closing transaction spends, the addition's
        // output or the old funding. Recorded, since the height the addition
        // was seen at is not journaled: after a restart, the archive dropped
        // an addition that had confirmed (campaign 10, round 6, `tact`).
        if let Some(st) = chan.machine.splice_status() {
            if tx.inputs.iter().any(|i| i.prev_out == st.new_funding) {
                self.note_splice_happened(cid, Some(st.txid));
            } else if tx.inputs.iter().any(|i| i.prev_out == st.old_funding) {
                self.note_splice_happened(cid, None);
            }
        }
        // Anything else spending a funding output ends the channel: a splice
        // still waiting can no longer confirm, and its coins come back.
        if chan.machine.splicing() {
            self.release_splice(chan);
        }
        if chan.spend == Some(txid) {
            // The same spend again: a reorganization put it in a later block.
            // The clocks that count from its confirmation restart there.
            match &mut chan.close {
                Some(CloseTracker::DelayedSweep { commit_height, .. }) => *commit_height = height,
                Some(CloseTracker::Penalty { since, .. }) => *since = height,
                _ => {}
            }
            return;
        }
        if chan.spend.is_some() {
            // A different spend of the funding output: the one we reacted to
            // left the chain. Whatever we were waiting for went with it.
            eprintln!(
                "channel {}: the funding output is now spent by {}; reclassifying",
                cid.to_hex(),
                txid.to_hex()
            );
            chan.close = None;
        }
        chan.spend = Some(txid);
        // The cooperative close we agreed to, broadcast by the peer: settled.
        if chan.machine.is_cooperative_close(tx) {
            self.note_by_peer(cid, height, false);
            let ours = chan.machine.our_payout();
            let back: u64 = tx
                .outputs
                .iter()
                .filter(|o| o.pubkey_hash == ours)
                .map(|o| o.value.units())
                .sum();
            self.note_came_back(cid, back);
            settle(chan, txid, height);
            return;
        }
        let decision = classify_spend(chan, funding, tx);
        let by_peer = matches!(decision, Watch::PeerLatest { .. });
        self.note_by_peer(cid, height, by_peer);
        let sweep_to = (self.hooks.sweep_address)();
        match decision {
            Watch::RevokedByPeer { .. } => {
                let _ = self.start_penalty(chan, decision, sweep_to, height);
            }
            Watch::PeerLatest { to_remote, .. } => {
                let _ = chan.machine.mark_forcing();
                let to_remote = to_remote.filter(|r| txbuild::claimable(r.output.value.units()));
                match to_remote {
                    Some(to_remote) => {
                        let Ok(claim) = chan
                            .machine
                            .build_to_remote_claim(&to_remote, sweep_to, CLOSE_FEE)
                        else {
                            return;
                        };
                        chan.close = Some(CloseTracker::Finalizing {
                            spends: to_remote.outpoint,
                            tx: claim.clone(),
                        });
                        self.broadcast_or_warn(&claim, "to_remote claim");
                    }
                    // Our funds were trimmed to dust, or are too small to pay
                    // a claim the pools relay: nothing to claim, settled.
                    None => {
                        self.note_came_back(cid, 0);
                        settle(chan, txid, height)
                    }
                }
            }
            Watch::OurCommitment {
                state,
                to_local,
                delay,
            } => {
                let _ = chan.machine.mark_forcing();
                match to_local {
                    Some(to_local) => {
                        chan.close = Some(CloseTracker::DelayedSweep {
                            to_local,
                            state,
                            delay,
                            commit_height: height,
                        });
                    }
                    // Our own output was trimmed to dust: nothing to sweep.
                    None => {
                        self.note_came_back(cid, 0);
                        settle(chan, txid, height)
                    }
                }
            }
            Watch::NotOurChannel | Watch::Unrecognized => {}
        }
    }

    /// Confirms the funding of every channel buried to its agreed depth, moving
    /// it to open and returning the `ready` frame to send its peer.
    fn confirm_buried(&self, height: u64, depth_of: &DepthOf) -> Vec<(u64, Vec<u8>)> {
        let mut g = self.inner.lock().unwrap();
        // Where each funding confirmed, journaled once: a restarted node scans
        // from there for a spend it missed while down. Recorded for any channel
        // whose funding is on chain, so one opened before this was journaled
        // gets it at the next block.
        let mut confirmed = Vec::new();
        for c in g.channels.values_mut() {
            if let Some((depth, _)) = c.machine.funding_outpoint().and_then(|op| depth_of(&op)) {
                let at = height.saturating_add(1).saturating_sub(depth);
                if c.machine.funding_height() != Some(at) {
                    let _ = c.machine.note_funding_height(at);
                }
                // Our funding is on chain: its coins are spent, nothing left
                // to hold back.
                if c.reserved {
                    c.reserved = false;
                    confirmed.extend(c.machine.funding_tx().cloned());
                }
            }
        }
        // The outpoint the funder named must be the channel's funding output:
        // the 2-of-2 policy, for the whole capacity. An outpoint names one
        // output forever, so any other is final: a channel we accepted on it
        // is forgotten at once — the funder alone would have put funds in,
        // and nothing on chain backs it. Left waiting, any existing coin
        // named by a stranger held one of the bounded unfunded slots for good.
        let named_elsewhere: Vec<Hash256> = g
            .unfunded_iter(true)
            .filter(|c| {
                c.machine
                    .funding_outpoint()
                    .and_then(|op| depth_of(&op))
                    .is_some_and(|(_, output)| output != c.machine.funding_output())
            })
            .map(|c| c.machine.channel_id())
            .collect();
        for cid in named_elsewhere {
            eprintln!(
                "channel {}: the announced funding output is not the channel's 2-of-2 \
                 output for its capacity; forgotten",
                cid.to_hex()
            );
            let _ = self.forget(&mut g, cid);
        }
        // A funding we accepted that was already on chain when we signed it
        // is an output that existed before this channel: an earlier channel's
        // on the same keys, whose old commitments we signed would spend it
        // (campaign 14, B-T3-1-1). Forgotten before it opens: we put nothing
        // in, and nothing is paid on it.
        let tip = g.tip;
        let older_than_signature: Vec<Hash256> = g
            .unfunded_iter(true)
            .filter(|c| {
                let Some((depth, _)) = c.machine.funding_outpoint().and_then(|op| depth_of(&op))
                else {
                    return false;
                };
                // Depths are read at the chain's tip, which may stand above the
                // block being handed while a reorganization connects several
                // (campaign 14, R1-1): the confirmation height is measured
                // from that tip.
                let at = tip.max(height).saturating_add(1).saturating_sub(depth);
                // A margin of the funding depth: after a reorganization the
                // tip we wrote down may briefly stand above the real one, and
                // an honest funding must never be taken for an old output.
                // The network's depth at most: the channel's own is the
                // funder's choice, up to 2016 blocks, and an old output that
                // deep passed (campaign 14, B5-1).
                let margin = u64::from(
                    c.machine
                        .funding_depth()
                        .min(crate::channel::terms(self.network).funding_depth),
                );
                self.read_signed_at(c.machine.channel_id())
                    .is_some_and(|signed_at| at.saturating_add(margin) <= signed_at)
            })
            .map(|c| c.machine.channel_id())
            .collect();
        for cid in older_than_signature {
            eprintln!(
                "ALERT: channel {}: the announced funding output was already on chain when \
                 this wallet signed it — an earlier channel's output named again; forgotten",
                cid.to_hex()
            );
            let _ = self.forget(&mut g, cid);
        }
        // Splices buried to their lock depth: the last old state is revoked
        // on both sides, and the old funding forgotten.
        let network = self.network;
        let mut frames = Vec::new();
        for c in g.channels.values_mut() {
            let Some(st) = c.machine.splice_status() else {
                continue;
            };
            let Some((depth, output)) = depth_of(&st.new_funding) else {
                continue;
            };
            c.machine
                .note_splice_height(Some(height.saturating_add(1).saturating_sub(depth)));
            if output != c.machine.funding_output() {
                continue;
            }
            // Its coins are spent on chain: nothing left to hold back.
            if let Some(tx) = c.splice_held.take() {
                confirmed.push(tx);
            }
            if !st.locked
                && st.signed
                && depth >= splice_lock_depth(network, c.machine.funding_depth())
            {
                if let Ok(m) = c.machine.splice_locked() {
                    frames.push((
                        c.peer,
                        write_frame(st_cid(&c.machine), KIND_ENGINE, &m.encode()),
                    ));
                }
            }
        }
        let ready: Vec<(Hash256, u64)> = g
            .channels
            .values()
            // A channel waiting on its funding: the funder sits in `Funded`, the
            // acceptor in `Opening` with its first commitment already signed.
            // Either way the funding outpoint and commitment zero are known.
            .filter(|c| {
                matches!(c.machine.phase(), Phase::Funded | Phase::Opening)
                    && c.machine.local_commit_number().is_some()
            })
            .filter_map(|c| {
                let op = c.machine.funding_outpoint()?;
                let (depth, output) = depth_of(&op)?;
                // Ours, as funder, cannot differ; never open on another one.
                if output != c.machine.funding_output() {
                    if depth == 1 {
                        eprintln!(
                            "ALERT: channel {}: the announced funding output is not the \
                             channel's 2-of-2 output for its capacity; not opening",
                            c.machine.channel_id().to_hex()
                        );
                    }
                    return None;
                }
                (depth >= u64::from(c.machine.funding_depth()))
                    .then_some((c.machine.channel_id(), c.peer))
            })
            .collect();
        for (cid, peer) in ready {
            if let Some(chan) = g.channels.get_mut(&cid) {
                if let Ok(msg) = chan.machine.funding_confirmed() {
                    frames.push((peer, write_frame(cid, KIND_ENGINE, &msg.encode())));
                }
            }
        }
        drop(g);
        for tx in confirmed {
            (self.hooks.reserve)(&tx, false);
        }
        frames
    }

    /// Advances every channel settling on chain: broadcasts the delayed sweep of
    /// our own commitment once its `Older(D)` has matured, and moves a channel to
    /// `closed` (or `penalised` then `closed`) when its finalizing transaction
    /// confirms in this block.
    fn advance_closes(&self, txs: &[Transaction], height: u64) {
        let mut g = self.inner.lock().unwrap();
        let cids: Vec<Hash256> = g.channels.keys().copied().collect();
        for cid in cids {
            let Some(chan) = g.channels.get_mut(&cid) else {
                continue;
            };
            match &chan.close {
                Some(CloseTracker::DelayedSweep {
                    to_local,
                    state,
                    delay,
                    commit_height,
                }) => {
                    // Our to_local spent before we swept it: only the
                    // revocation branch can do that, so the commitment was a
                    // revoked one — a journal restored from an old copy. Waiting
                    // for a sweep that can never confirm would hold the channel
                    // forever.
                    let outpoint = to_local.outpoint;
                    if let Some(by) = spender(txs, outpoint) {
                        eprintln!(
                            "ALERT: channel {}: our to_local was taken by a penalty; the \
                             broadcast commitment had been revoked",
                            cid.to_hex()
                        );
                        settle(chan, by, height);
                        self.note_closing(chan);
                        if let Some((at, how)) = finish_settling(chan, height, self.network) {
                            self.write_end(cid, at, how);
                        }
                        continue;
                    }
                    // `Older(D)` is satisfied once the chain is `D` blocks past
                    // the commitment: height >= commit_height + D.
                    if height >= commit_height.saturating_add(u64::from(*delay)) {
                        // A fresh wallet address only when a sweep is built,
                        // not one per channel at every block.
                        let sweep_to = (self.hooks.sweep_address)();
                        let watch = Watch::OurCommitment {
                            state: *state,
                            to_local: Some(*to_local),
                            delay: *delay,
                        };
                        if let Ok(sweep) =
                            chan.machine.build_local_sweep(&watch, sweep_to, CLOSE_FEE)
                        {
                            chan.close = Some(CloseTracker::Finalizing {
                                spends: to_local.outpoint,
                                tx: sweep.clone(),
                            });
                            self.broadcast_or_warn(&sweep, "delayed sweep");
                        }
                    }
                }
                Some(CloseTracker::Finalizing { spends, tx }) => {
                    if let Some(by) = spender(txs, *spends) {
                        // Our own sweep or claim: all its outputs are ours.
                        // Another spender (one built before a restart, or a
                        // penalty) leaves the figure unknown.
                        if by == tx.txid() {
                            let back = tx.outputs.iter().map(|o| o.value.units()).sum::<u64>();
                            self.note_came_back(cid, back);
                        }
                        settle(chan, by, height);
                    }
                }
                Some(CloseTracker::Penalty { .. }) => self.advance_penalty(chan, txs, height),
                Some(CloseTracker::Settling { .. }) | None => {}
            }
            self.note_closing(chan);
            if let Some((at, how)) = finish_settling(chan, height, self.network) {
                self.write_end(cid, at, how);
            }
        }
    }

    /// Builds and broadcasts the penalty against a revoked commitment, seen
    /// in the block at `height`, at [`txbuild::penalty_fee`], and the claim of
    /// our own `to_remote` there, and keeps both to announce again until they
    /// settle.
    ///
    /// The penalty of a sealed channel pays our channel key, and its fee
    /// rises block by block ([`txbuild::forfeit_fee`]).
    fn start_penalty(
        &self,
        chan: &mut Chan,
        watch: Watch,
        sweep_to: Hash256,
        height: u64,
    ) -> Option<Transaction> {
        let penalty = penalty_after(&chan.machine, &watch, sweep_to, 0)?;
        // Our own balance in the revoked state pays our channel key, as in
        // any commitment: claimed to the wallet like the peer's latest.
        let claim = match &watch {
            Watch::RevokedByPeer {
                to_remote: Some(to_remote),
                ..
            } if txbuild::claimable(to_remote.output.value.units()) => chan
                .machine
                .build_to_remote_claim(to_remote, sweep_to, CLOSE_FEE)
                .ok(),
            _ => None,
        };
        let _ = chan.machine.mark_penalised();
        chan.close = Some(CloseTracker::Penalty {
            watch: Box::new(watch),
            since: height,
            current: penalty.clone(),
            claim: claim.clone(),
            swept: None,
            claimed: None,
        });
        self.broadcast_penalty(chan, &penalty, height);
        if let Some(claim) = &claim {
            self.broadcast_or_warn(claim, "to_remote claim");
        }
        Some(penalty)
    }

    /// One block for a channel whose penalty is out: note the revoked output
    /// and our `to_remote` spent, settle once both are, and announce again
    /// whichever is still awaited. Past the cheater's delay the penalty stays
    /// valid until the cheater sweeps, so it is still worth announcing.
    fn advance_penalty(&self, chan: &mut Chan, txs: &[Transaction], height: u64) {
        let in_commitment_block = txs.iter().any(|t| Some(t.txid()) == chan.spend);
        let Some(CloseTracker::Penalty {
            watch,
            since,
            current,
            claim,
            swept,
            claimed,
        }) = &mut chan.close
        else {
            return;
        };
        let Watch::RevokedByPeer {
            to_local,
            revocation_secret,
            to_remote,
            ..
        } = watch.as_ref()
        else {
            return;
        };
        let revoked = to_local.outpoint;
        if let Some((tx, input)) = txs.iter().find_map(|t| {
            t.inputs
                .iter()
                .find(|i| i.prev_out == revoked)
                .map(|i| (t, i))
        }) {
            // Any penalty, whichever sweep address it pays (one built before
            // a restart pays another), reveals the revocation secret; the
            // cheater's delayed sweep does not.
            let ours = input
                .witness
                .signature
                .windows(revocation_secret.len())
                .any(|w| w == revocation_secret.as_slice());
            if !ours {
                eprintln!("ALERT: a revoked channel output was swept before the penalty confirmed");
            }
            *swept = Some(tx.txid());
        }
        if let Some(op) = to_remote.map(|r| r.outpoint) {
            if let Some(by) = spender(txs, op) {
                *claimed = Some(by);
            }
        }
        let done_claim = to_remote.is_none() || claimed.is_some();
        if let (Some(s), true) = (*swept, done_claim) {
            let by: Vec<Hash256> = std::iter::once(s).chain(*claimed).collect();
            let _ = chan.machine.mark_penalised();
            settle_all(chan, by, height);
            return;
        }
        // In the block holding the revoked commitment they have just gone out.
        if in_commitment_block {
            return;
        }
        if chan.machine.sealed() {
            // One block more: what the pools ask more. It pays our channel
            // key whatever it is given here. Before the height of the rule no
            // block could take it: the count starts there.
            let first = crate::forfeit::activation_height(self.network).saturating_sub(1);
            let waited = height.saturating_sub((*since).max(first));
            if let Some(p) = penalty_after(&chan.machine, watch, Hash256::ZERO, waited) {
                *current = p;
            }
        }
        let penalty = swept.is_none().then(|| current.clone());
        let claim = claim.clone().filter(|_| claimed.is_none());
        if let Some(tx) = penalty {
            self.broadcast_penalty(chan, &tx, height);
        }
        if let Some(tx) = claim {
            self.broadcast_or_warn(&tx, "to_remote claim");
        }
    }

    /// Broadcasts `penalty`, the one the channel holds now.
    ///
    /// That of a sealed channel may be refused because the pool holds another
    /// of the same output, made by anyone: a better one, or, twice between two
    /// blocks, one it takes no other for but the best
    /// ([`crate::mempool::FORFEIT_FREE_REPLACEMENTS`]). So the best is tried
    /// at once. Refused as well, one as good is there: whichever is mined
    /// pays us, and there is nothing to warn about. Only while the delay runs:
    /// after it, what the pool holds may be the spend of the one who cheated,
    /// and the holder is told at every block, as for a classic channel.
    fn broadcast_penalty(&self, chan: &Chan, penalty: &Transaction, height: u64) {
        if !chan.machine.sealed() {
            self.broadcast_or_warn(penalty, "penalty");
            return;
        }
        if self.replaying.load(Ordering::SeqCst) {
            return;
        }
        // A reorganization took the channel under the height of the rule: no
        // pool takes the penalty before, and nobody can spend the output.
        if !crate::forfeit::is_active(self.network, height.saturating_add(1)) {
            return;
        }
        if (self.hooks.broadcast)(penalty).is_ok() {
            return;
        }
        let Some(CloseTracker::Penalty { watch, since, .. }) = &chan.close else {
            return;
        };
        let Some(best) = penalty_after(&chan.machine, watch, Hash256::ZERO, u64::MAX) else {
            return;
        };
        let delay = u64::from(chan.machine.params().delay);
        let only_penalties = height.saturating_add(1) < since.saturating_add(delay);
        match (self.hooks.broadcast)(&best) {
            Err(e) if !(only_penalties && e.starts_with("SpendConflict")) => {
                eprintln!("ALERT: channel penalty transaction could not be broadcast: {e}");
            }
            _ => {}
        }
    }

    /// Claims what a close paid to one of our channel keys, for a channel
    /// this node no longer operates — above all after a wallet was restored
    /// from its backup code, which knows no channel: when the peer closes
    /// alone, our side of its commitment pays our channel key, and nothing
    /// else would ever spend it. `find` lists the unspent outputs paying a
    /// key hash. The claims pay a fresh wallet address and are broadcast.
    ///
    /// Every key output paying a channel key is ours to take at once: the
    /// `to_remote` of a commitment carries no delay, and a funding is a
    /// two-key policy, never a key output. A live channel claims the one its
    /// own close pays, and that one is skipped. Returns how many claims went
    /// out.
    pub fn recover_key_outputs(
        &self,
        height: u64,
        find: &dyn Fn(&Hash256) -> Vec<(OutPoint, TxOut)>,
    ) -> usize {
        let mut claims = Vec::new();
        {
            let mut g = self.inner.lock().unwrap();
            let funder_upto = g.next_index.saturating_add(KEY_SCAN_WINDOW);
            let acceptor_upto = g.next_acceptor.saturating_add(KEY_SCAN_WINDOW);
            // Derived once, then extended as channels use further indices.
            let (f0, a0, mut map) = g.key_hashes.take().unwrap_or((0, 0, HashMap::new()));
            let indices = (f0..funder_upto)
                .chain((a0..acceptor_upto).map(|i| ACCEPTOR_COUNTER_BASE.saturating_add(i)));
            for i in indices {
                map.insert(self.signer(i).pubkey_hash(), i);
            }
            g.key_hashes = Some((funder_upto.max(f0), acceptor_upto.max(a0), map));
            // A live channel claims its own `to_remote` from the close it
            // follows; any other output paying one of its keys — left by an
            // earlier channel on the same index, before a restore reset the
            // counters — is recovered here.
            let live: std::collections::HashSet<Hash256> = g
                .channels
                .values()
                .filter(|c| c.machine.phase() != Phase::Closed)
                .filter_map(|c| c.spend)
                .collect();
            g.claimed
                .retain(|_, at| height < at.saturating_add(CLAIM_MEMORY_BLOCKS));
            let hashes: Vec<(Hash256, u32)> = g
                .key_hashes
                .as_ref()
                .map(|(_, _, m)| m.iter().map(|(h, i)| (*h, *i)).collect())
                .unwrap_or_default();
            for (hash, index) in hashes {
                for (op, out) in find(&hash) {
                    if out.scheme != CHANNEL_SCHEME
                        || out.pubkey_hash != hash
                        || live.contains(&op.txid)
                    {
                        continue;
                    }
                    // Claimed already, and not yet long enough ago to try again.
                    // Claimed above this height: on a branch that is gone.
                    if g.claimed
                        .get(&op)
                        .is_some_and(|at| (*at..at.saturating_add(6)).contains(&height))
                    {
                        continue;
                    }
                    let value = out.value.units();
                    let fee = crate::channel::txbuild::capped_fee(
                        value,
                        crate::channel::txbuild::SWEEP_FEE,
                    );
                    // Too small for a claim the pools relay: left as dust,
                    // not refused at every block (campaign 10, round 3).
                    if value.saturating_sub(fee) < crate::consensus::MIN_OUTPUT_VALUE
                        || !txbuild::claimable(value)
                    {
                        continue;
                    }
                    g.claimed.insert(op, height);
                    claims.push((op, out, index, fee));
                }
            }
        }
        let n = claims.len();
        for (op, out, index, fee) in claims {
            let sweep_to = (self.hooks.sweep_address)();
            let signer = self.signer(index);
            let Ok(tx) = crate::channel::txbuild::to_remote_claim_tx(
                op,
                &out,
                sweep_to,
                fee,
                self.network,
                signer.as_ref(),
            ) else {
                continue;
            };
            eprintln!(
                "channel key {index}: claiming {} paid to it by a close, back to the wallet",
                out.value
            );
            self.broadcast_or_warn(&tx, "claim of a channel key output");
        }
        n
    }

    /// The funding outpoints this manager is watching, with their channel ids.
    pub fn watched_funding(&self) -> Vec<(Hash256, OutPoint)> {
        let g = self.inner.lock().unwrap();
        g.channels
            .values()
            .flat_map(|c| {
                let cid = c.machine.channel_id();
                c.machine
                    .watched_outpoints()
                    .into_iter()
                    .map(move |o| (cid, o))
            })
            .collect()
    }

    // --- RPC views --------------------------------------------------------

    pub fn list(&self) -> Vec<ChannelSummary> {
        let mut g = self.inner.lock().unwrap();
        self.fill_owners(&mut g);
        let g = &*g;
        g.channels
            .values()
            .map(|c| summary(c, Self::peer_splices(g, c.peer), self.network))
            .collect()
    }

    pub fn info(&self, cid: Hash256) -> Option<ChannelSummary> {
        let g = self.inner.lock().unwrap();
        g.channels
            .get(&cid)
            .map(|c| summary(c, Self::peer_splices(&g, c.peer), self.network))
    }

    /// The funding output a channel expects on chain: the 2-of-2 policy for
    /// its whole capacity.
    pub fn funding_output_of(&self, cid: Hash256) -> Option<TxOut> {
        let g = self.inner.lock().unwrap();
        g.channels.get(&cid).map(|c| c.machine.funding_output())
    }

    /// The peer a channel is with.
    pub fn peer_of(&self, cid: Hash256) -> Option<u64> {
        let g = self.inner.lock().unwrap();
        g.channels.get(&cid).map(|c| c.peer)
    }

    /// Gives up an opening of ours that the peer never answered to the end,
    /// at the holder's request rather than after [`UNFUNDED_TTL`]: the
    /// channel is forgotten, and the coins held for its funding are free.
    ///
    /// Only while we hold no commitment: the funding leaves this node once
    /// the acceptor's signature over the first one is journaled, never before
    /// ([`crate::channel::machine::Machine::on_funding_signed`]), and the
    /// acceptor knows its outpoint, not the transaction. Nothing of such an
    /// opening can be on the chain. Any other channel is left as it is, and
    /// the answer is `false`.
    pub fn give_up_opening(&self, cid: Hash256) -> bool {
        let mut g = self.inner.lock().unwrap();
        let never_funded = g.channels.get(&cid).is_some_and(|c| {
            c.machine.our_index() == crate::channel::txbuild::FUNDER
                && c.machine.phase() == Phase::Opening
                && c.machine.local_commit_number().is_none()
        });
        if !never_funded {
            return false;
        }
        let held = self.forget(&mut g, cid);
        g.note_given_up(cid);
        drop(g);
        if let Some(tx) = held {
            (self.hooks.reserve)(&tx, false);
        }
        true
    }

    /// Force-closes a channel by broadcasting our latest commitment. Returns
    /// the transaction broadcast.
    pub fn force_close(&self, cid: Hash256) -> Result<Transaction, String> {
        self.force_close_with(cid, false)
    }

    /// [`Self::force_close`], once the holder has read that the peer claimed,
    /// without proving it, that this copy is older (`despite_claim`).
    ///
    /// The claim lapses after [`UNPROVEN_BEHIND`], so that a peer lying
    /// cannot freeze the channel. But a copy restored from a backup really is
    /// older, and a peer that withholds its proof would wait for it to close
    /// alone with a revoked state, then take the whole channel by penalty:
    /// the holder, who knows whether they restored a backup, decides.
    pub fn force_close_with(
        &self,
        cid: Hash256,
        despite_claim: bool,
    ) -> Result<Transaction, String> {
        let mut g = self.inner.lock().unwrap();
        let chan = g.channels.get_mut(&cid).ok_or("unknown channel")?;
        // Its commitment spends the funding: while the funding is off the
        // chain, nothing could confirm it, and the channel stayed forcing
        // with nothing announced once the funding came back (round 2 of
        // red-team campaign 9).
        if chan.funding_gone {
            return Err(FUNDING_GONE.into());
        }
        // An older copy's latest commitment may be revoked: broadcasting it
        // would lose the whole channel to a penalty. A claim never proved is
        // the holder's to judge: once they confirm that this wallet was not
        // restored from a backup, nothing the peer said holds the close back.
        if chan.refuses() && (!despite_claim || chan.behind_proven) {
            return Err(BEHIND.into());
        }
        if chan.behind && !chan.behind_proven && !despite_claim {
            return Err(UNPROVEN_CLAIM.into());
        }
        // The peer showed an older copy: our "latest" state is the latest
        // only if this wallet was not restored from a backup.
        if chan.peer_behind.is_some() && !despite_claim {
            return Err(PEER_OLDER.into());
        }
        let splicing = chan.machine.splicing();
        let tx = chan.machine.force_close(FORCE_CLOSE_TIER).map_err(err)?;
        drop(g);
        match (self.hooks.broadcast)(&tx) {
            Ok(()) => Ok(tx),
            // During a splice the pool may already hold the splice, which
            // spends the same funding: whichever reaches a block first, the
            // channel closes. Once the splice is in, the first state on the
            // new funding goes instead, at the next block.
            Err(e) if splicing => {
                eprintln!(
                    "channel {}: closing alone during a splice: {e}; the splice is ahead in \
                     the pool, the close follows it",
                    cid.to_hex()
                );
                Ok(tx)
            }
            Err(e) => Err(e),
        }
    }

    /// A fully-signed commitment at state `n`, for exercising the watcher with
    /// a (possibly revoked) broadcast. An audit hook, never a production path.
    #[cfg(feature = "audit")]
    pub fn signed_commitment(&self, cid: Hash256, n: u64) -> Option<Transaction> {
        let g = self.inner.lock().unwrap();
        g.channels.get(&cid).and_then(|c| {
            c.machine
                .signed_commitment_at(n, crate::channel::txbuild::FeeTier::Low)
                .ok()
        })
    }

    /// The channel id of the (single) channel with `peer`, if any — used by the
    /// RPC to let a caller name a peer instead of a channel id when
    /// unambiguous.
    pub fn channel_with_peer(&self, peer: u64) -> Option<Hash256> {
        let g = self.inner.lock().unwrap();
        let mut found = None;
        for c in g.channels.values() {
            if c.peer == peer {
                if found.is_some() {
                    return None; // ambiguous
                }
                found = Some(c.machine.channel_id());
            }
        }
        found
    }
}

/// The `Close` of a cooperative close agreed while an update was still in
/// flight, once that update has settled: the close could not be signed over
/// balances the two sides did not yet share, so it follows the update.
/// An open channel whose funding is no longer an unspent output of the
/// active chain buried to the agreed depth, with no spend of it seen and no
/// splice under way: a reorganization took it away (red-team campaign 9).
/// Back on the chain, it holds the channel until buried to that depth again,
/// as at the opening: at one block, a payment rested on a funding one block
/// deep (round 2).
fn funding_left(c: &Chan, depth_of: &DepthOf) -> bool {
    c.machine.phase() == Phase::Open
        && c.spend.is_none()
        && c.machine.splice_status().is_none()
        && c.machine.funding_outpoint().is_some_and(|op| {
            depth_of(&op).map_or(0, |(depth, _)| depth) < u64::from(c.machine.funding_depth())
        })
}

fn pending_close(chan: &mut Chan, cid: Hash256) -> Option<Vec<u8>> {
    let msg = chan.machine.close_after_update().ok()??;
    Some(write_frame(cid, KIND_ENGINE, &msg.encode()))
}

/// The channel seed derives every channel key and revocation root this node
/// holds: it does not outlive the manager.
impl Drop for ChannelManager {
    fn drop(&mut self) {
        crate::kdf::wipe(&mut self.wallet_seed);
    }
}

/// The penalty of the revoked commitment `watch`, once it has waited `blocks`
/// blocks: always the same in a classic channel, whose pools take no other.
fn penalty_after(
    m: &Machine,
    watch: &Watch,
    sweep_to: Hash256,
    blocks: u64,
) -> Option<Transaction> {
    // The weight does not depend on the fee: built once to weigh it.
    let draft = m.build_penalty(watch, sweep_to, CLOSE_FEE).ok()?;
    let fee = match watch {
        Watch::RevokedByPeer { to_local, .. } if m.sealed() => {
            txbuild::forfeit_fee(&draft, to_local.output.value.units(), blocks)
        }
        _ => txbuild::penalty_fee(&draft),
    };
    m.build_penalty(watch, sweep_to, fee).ok()
}

/// Classifies a funding-output spend for `chan`, robust to the single-output
/// commitment shape (see [`Machine::identify_spend`]).
fn classify_spend(chan: &Chan, _funding: OutPoint, tx: &Transaction) -> Watch {
    chan.machine.identify_spend(tx)
}

impl ChannelManager {
    /// Broadcasts an on-chain protection transaction (penalty, claim, sweep),
    /// warning loudly on failure. A swallowed error here can mean lost funds —
    /// a penalty that never confirms lets a cheater's delayed sweep win — so it
    /// must never pass silently.
    fn broadcast_or_warn(&self, tx: &Transaction, what: &str) {
        // Replaying blocks the node already holds at startup: what would have
        // gone out then is broadcast once, at the tip, by `rescan`.
        if self.replaying.load(Ordering::SeqCst) {
            return;
        }
        if let Err(e) = (self.hooks.broadcast)(tx) {
            eprintln!("ALERT: channel {what} transaction could not be broadcast: {e}");
        }
    }
}

/// The transaction in `txs` spending `op`, if any.
fn spender(txs: &[Transaction], op: OutPoint) -> Option<Hash256> {
    txs.iter()
        .find(|t| t.inputs.iter().any(|i| i.prev_out == op))
        .map(|t| t.txid())
}

/// The channel's last transaction, `by`, confirmed at `height`: wait for it
/// to be buried before marking the channel closed, keeping what was awaited
/// in case a reorganization takes it away.
fn settle(chan: &mut Chan, by: Hash256, height: u64) {
    settle_all(chan, vec![by], height);
}

/// [`settle`], for a channel ended by several transactions.
fn settle_all(chan: &mut Chan, by: Vec<Hash256>, height: u64) {
    let prior = chan.close.take().map(Box::new);
    chan.close = Some(CloseTracker::Settling { by, height, prior });
}

/// The confirmations past which an addition (a splice) is locked: the last
/// state on the old funding revoked on both sides, payments resumed.
///
/// # The defect this narrows (campaign 10, `tact`)
///
/// Once locked, every state on the old funding is revoked. A reorganization
/// that takes the splice away while its adder spends the coin it added
/// elsewhere leaves the old funding unspent with only revoked states on it:
/// the other side can never close, and its whole balance is frozen. Locked
/// at the funding depth, six blocks on the test network, that reorganization
/// cost no surcharge (see `REORG_PENALTY_FROM_DEPTH`). Six blocks more put it
/// past the surcharge's threshold, at the price of twelve minutes more without
/// payments after an addition. What remains is a majority of the hash power
/// rewriting twelve blocks, the model's own limit.
///
/// On regtest, the funding depth, as everywhere in the labs.
pub fn splice_lock_depth(network: Network, funding_depth: u16) -> u64 {
    let funding = u64::from(funding_depth.max(1));
    match network {
        Network::Regtest => funding,
        _ => funding.saturating_add(SPLICE_LOCK_EXTRA),
    }
}

/// Blocks an addition waits for beyond the funding depth: see
/// [`splice_lock_depth`].
pub const SPLICE_LOCK_EXTRA: u64 = 6;

/// How deep the transaction that ends a channel must be buried before the
/// channel is marked closed and no longer watched or reloaded. On regtest,
/// the funding depth, as a funding is buried to open the channel; elsewhere,
/// past the deepest reorganization a node accepts
/// ([`crate::consensus::MAX_REORG_DEPTH`]), so a closed channel is never
/// forgotten while a reorganization could still take its close away.
pub fn settle_depth(network: Network, funding_depth: u16) -> u64 {
    let funding = u64::from(funding_depth.max(1));
    match network {
        Network::Regtest => funding,
        _ => funding.max(crate::consensus::MAX_REORG_DEPTH + 1),
    }
}

/// Marks a settling channel closed once its last transaction is buried to
/// [`settle_depth`] at chain height `height`.
///
/// Returns the height the channel's last transaction confirmed at and how
/// the channel ended, when it is marked closed now.
fn finish_settling(chan: &mut Chan, height: u64, network: Network) -> Option<(u64, ClosedHow)> {
    if let Some(CloseTracker::Settling { height: at, .. }) = &chan.close {
        let at = *at;
        let depth = height.saturating_add(1).saturating_sub(at);
        if depth >= settle_depth(network, chan.machine.funding_depth()) {
            let how = match chan.machine.phase() {
                Phase::Closing => ClosedHow::Cooperative,
                Phase::Penalised => ClosedHow::Penalty,
                Phase::Forcing => ClosedHow::Forced,
                _ => ClosedHow::Unknown,
            };
            let _ = chan.machine.mark_closed();
            chan.close = None;
            return Some((at, how));
        }
    }
    None
}

fn summary(c: &Chan, splices: bool, network: Network) -> ChannelSummary {
    let bal = c.machine.latest_balances();
    let us = c.machine.our_index();
    let sure = c.machine.irrevocable_balance().min(bal[us]);
    ChannelSummary {
        channel_id: c.machine.channel_id(),
        peer: c.peer,
        phase: c.machine.phase(),
        capacity: c.machine.params().capacity.units(),
        local_balance: sure,
        pending_incoming: bal[us] - sure,
        remote_balance: bal[1 - us],
        state_number: c.machine.local_commit_number().unwrap_or(0),
        funding: c.machine.funding_outpoint(),
        funding_height: c.machine.funding_height(),
        in_flight: c.machine.update_in_flight(),
        close_txid: match &c.close {
            Some(CloseTracker::Settling { by, .. }) => by.last().copied(),
            _ => None,
        },
        close_height: match &c.close {
            Some(CloseTracker::Settling { height, .. }) => Some(*height),
            _ => None,
        },
        funding_depth: c.machine.funding_depth(),
        splice_depth: splice_lock_depth(network, c.machine.funding_depth()),
        delay: c.machine.params().delay,
        we_funded: us == crate::channel::txbuild::FUNDER,
        force_close_fee: c.machine.commit_fee(FORCE_CLOSE_TIER),
        synced: c.synced,
        release_height: match &c.close {
            Some(CloseTracker::DelayedSweep {
                commit_height,
                delay,
                ..
            }) => Some(commit_height.saturating_add(u64::from(*delay))),
            _ => None,
        },
        close_time: match (&c.close, c.closing) {
            (Some(CloseTracker::Settling { height, .. }), Some((h, t))) if *height == h => Some(t),
            _ => None,
        },
        peer_identity: c.peer_identity.clone(),
        peer_owner: c.peer_owner.map(|o| o.to_hex()).unwrap_or_default(),
        behind: c.refuses(),
        behind_claimed: c.behind && !c.behind_proven && !c.refuses(),
        sendable: c.machine.sendable(),
        close_reserve: c.machine.close_reserve(),
        remote_sendable: c.machine.remote_sendable(),
        funder_reserve: c.machine.funder_reserve(),
        peer_behind: c.peer_behind.is_some(),
        splice: c.machine.splice_status(),
        splice_dead: c.splice_dead(),
        splices: splices && c.synced,
        sealed: c.machine.sealed(),
        splice_refused: c.splice_refused,
        funding_gone: c.funding_gone,
    }
}

/// The channel id of `m`, for a frame.
fn st_cid(m: &Machine) -> Hash256 {
    m.channel_id()
}

fn err(e: ChannelError) -> String {
    format!("{e:?}")
}

/// A signed control message's outcome: a stale one (a replay, or one
/// overtaken on another connection) is ignored rather than misconduct.
fn fresh<T>(r: Result<T, ChannelError>) -> Result<Option<T>, String> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(ChannelError::Stale) => Ok(None),
        Err(e) => Err(err(e)),
    }
}

/// Where an inbound frame comes from: a connection, and what its session
/// authenticated.
struct From<'a> {
    peer: u64,
    identity: &'a str,
    legacy: &'a str,
    binding: [u8; 32],
}

/// Whether `s` is a node id, as a session authenticates it: 64 lowercase hex
/// characters. A channel journaled before the transport names its peer
/// otherwise — by the 32 hex characters of a legacy id, or an address.
pub fn is_node_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether a channel is held with the peer of a session that authenticated
/// `identity` and signed `legacy`: by node id, or — for a channel journaled
/// before the transport, until its first reestablish — by legacy id.
fn bound_to(chan: &Chan, identity: &str, legacy: &str) -> bool {
    chan.peer_identity == identity
        || (!is_node_id(&chan.peer_identity) && !legacy.is_empty() && chan.peer_identity == legacy)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Campaign 10 (`tact`): an addition locks six blocks past the funding
    /// depth, beyond the depth a reorganization costs no surcharge; on
    /// regtest, at the funding depth as before.
    #[test]
    fn an_addition_locks_past_the_reorganization_surcharge() {
        assert_eq!(splice_lock_depth(Network::Testnet, 6), 12);
        assert_eq!(splice_lock_depth(Network::Mainnet, 6), 12);
        assert_eq!(splice_lock_depth(Network::Regtest, 2), 2);
        assert_eq!(splice_lock_depth(Network::Testnet, 0), 7);
        assert!(
            splice_lock_depth(Network::Testnet, 6) > crate::consensus::REORG_PENALTY_FROM_DEPTH
        );
    }

    /// A verification left waiting by the other wallet — it declared a
    /// mismatch, closed, or never answered — is dropped after
    /// [`VERIFY_WAIT_TIMEOUT`], so that the screen stops showing it and a new
    /// one can start; words already drawn, and a failure, are kept.
    #[test]
    fn a_verification_waiting_for_nothing_expires() {
        let t0 = std::time::Instant::now();
        let mut v: Verifications = HashMap::new();
        let mut w: HashMap<u64, std::time::Instant> = HashMap::new();
        let (waiting, _) = verify::start(verify::WORDS_STRONG, [1; verify::ID_LEN], [2; 32]);
        v.insert(1, (waiting.clone(), None));
        w.insert(1, t0);
        v.insert(2, (verify::State::Failed, None));
        w.insert(2, t0);
        v.insert(3, (waiting, None));
        w.insert(3, t0 + VERIFY_WAIT_TIMEOUT / 2);
        expire_waiting_in(&mut v, &mut w, t0 + VERIFY_WAIT_TIMEOUT / 2);
        assert_eq!(v.len(), 3, "nothing before its time");
        expire_waiting_in(&mut v, &mut w, t0 + VERIFY_WAIT_TIMEOUT);
        assert!(!v.contains_key(&1), "the one waiting too long is dropped");
        assert!(
            matches!(v.get(&2), Some((verify::State::Failed, _))),
            "a failure stays"
        );
        assert!(v.contains_key(&3), "a later one waits on");
        assert!(!w.contains_key(&1) && !w.contains_key(&2));
    }

    /// Campaign 14, B6-2: a stranger naming made-up channels in reestablish
    /// frames gets at most two lines, whatever its count, and cannot fill
    /// the list that names a real unknown channel to the holder.
    #[test]
    fn made_up_channels_do_not_hide_a_real_unknown_one() {
        let dir = std::env::temp_dir().join(format!("q21-mgr-unknown-{}", std::process::id()));
        let hooks = Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("no".into())),
            broadcast: Box::new(|_| Ok(())),
            sweep_address: Box::new(|| Hash256::ZERO),
            payout_address: Box::new(|| Hash256::ZERO),
            reserve: Box::new(|_, _| {}),
        };
        let mgr = ChannelManager::new(
            Network::Regtest,
            10,
            [0x78u8; 32],
            dir.clone(),
            12,
            2,
            hooks,
        );
        let reestablish = |cid: Hash256| ChMsg::Reestablish {
            channel_id: cid,
            local_commit_number: 3,
            remote_commit_number: 3,
            next_revocation_sent: 3,
            next_revocation_recv: 3,
            nonce: [0; 32],
            direction: 0,
            proof: Vec::new(),
        };
        let stranger = "ab".repeat(32);
        let from = From {
            peer: 1,
            identity: &stranger,
            legacy: "",
            binding: [0; 32],
        };
        for n in 0..UNKNOWN_TOLD_MAX as u32 {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&n.to_le_bytes());
            let _ = mgr.on_engine(&from, Hash256(id), reestablish(Hash256(id)));
        }
        assert_eq!(mgr.unknown_channels().len(), UNKNOWN_TOLD_PER_PEER);
        let former = "cd".repeat(32);
        let from = From {
            peer: 2,
            identity: &former,
            legacy: "",
            binding: [0; 32],
        };
        let real = Hash256([0xee; 32]);
        let _ = mgr.on_engine(&from, real, reestablish(real));
        assert!(
            mgr.unknown_channels()
                .iter()
                .any(|(c, p)| *c == real && *p == former),
            "the real unknown channel was hidden by made-up ones"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A capacity outside a channel's bounds, which every acceptor refuses,
    /// is refused before a key index is spent or a Hello leaves.
    #[test]
    fn an_opening_out_of_bounds_is_refused_before_anything() {
        let dir = std::env::temp_dir().join(format!("q21-mgr-bounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hooks = Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("no".into())),
            broadcast: Box::new(|_| Ok(())),
            sweep_address: Box::new(|| Hash256::ZERO),
            payout_address: Box::new(|| Hash256::ZERO),
            reserve: Box::new(|_, _| {}),
        };
        let mgr = ChannelManager::new(
            Network::Regtest,
            10,
            [0x79u8; 32],
            dir.clone(),
            12,
            2,
            hooks,
        );
        mgr.on_session(1, &"ab".repeat(32), "", [0; 32]);
        let index = mgr.inner.lock().unwrap().next_index;
        for capacity in [
            0,
            crate::channel::MIN_CAPACITY - 1,
            crate::channel::MAX_CAPACITY + 1,
            u64::MAX,
        ] {
            assert!(mgr.open(1, capacity, None, None).is_err(), "{capacity}");
            assert_eq!(mgr.pending_opens(), (0, 0), "{capacity}");
            assert_eq!(mgr.inner.lock().unwrap().next_index, index, "{capacity}");
        }
        for capacity in [crate::channel::MIN_CAPACITY, crate::channel::MAX_CAPACITY] {
            assert!(mgr.open(1, capacity, None, None).is_ok(), "{capacity}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn quiet_manager(seed: u8, dir: &std::path::Path) -> ChannelManager {
        let hooks = Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("no".into())),
            broadcast: Box::new(|_| Ok(())),
            sweep_address: Box::new(|| Hash256([1; 32])),
            payout_address: Box::new(|| Hash256([2; 32])),
            reserve: Box::new(|_, _| {}),
        };
        std::fs::create_dir_all(dir).unwrap();
        ChannelManager::new(
            Network::Regtest,
            10,
            [seed; 32],
            dir.to_path_buf(),
            12,
            2,
            hooks,
        )
    }

    fn journals(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jrnl"))
            .count()
    }

    /// `funder` opens to `acceptor` on connection `conn` up to the Open, which
    /// is given back; `cid` replaces the channel id it names if given.
    fn open_frame(
        funder: &ChannelManager,
        acceptor: &ChannelManager,
        conn: u64,
        cid: Option<Hash256>,
    ) -> Vec<u8> {
        funder.on_session(conn, &acceptor.node_id(), "", [3; 32]);
        acceptor.on_session(conn, &funder.node_id(), "", [4; 32]);
        let hello = funder.open(conn, 1_000_000, None, None).unwrap();
        let back = acceptor.deliver(conn, &hello).frames;
        assert_eq!(back.len(), 1, "HelloBack");
        let mut open = funder.deliver(conn, &back[0]).frames;
        assert_eq!(open.len(), 1, "Open");
        if let Some(cid) = cid {
            open[0][..32].copy_from_slice(cid.as_bytes());
        }
        open.remove(0)
    }

    /// Red-team campaign 15: an Open naming another channel id than the one
    /// its keys give was refused, and its journal stayed, under the name the
    /// stranger chose. Loaded at every start and never expired, 32 of them
    /// filled the room for unfunded channels: no opening was answered again.
    #[test]
    fn an_open_under_another_channel_id_leaves_no_journal() {
        let base = std::env::temp_dir().join(format!("q21-mgr-stray-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (adir, fdir) = (base.join("acceptor"), base.join("funder"));
        let victim = quiet_manager(0x21, &adir);
        for k in 0..MAX_UNFUNDED_CHANNELS as u8 {
            let funder = quiet_manager(0x40 + k, &fdir.join(k.to_string()));
            let conn = 100 + u64::from(k);
            let open = open_frame(&funder, &victim, conn, Some(Hash256([0xe0 ^ k; 32])));
            assert!(victim.deliver(conn, &open).frames.is_empty());
            victim.on_session_closed(conn);
        }
        assert_eq!(journals(&adir), 0, "a refused Open left its journal");
        drop(victim);
        let victim = quiet_manager(0x21, &adir);
        assert_eq!(victim.list().len(), 0, "refused Opens come back at a start");
        let honest = quiet_manager(0x77, &fdir.join("honest"));
        let open = open_frame(&honest, &victim, 7, None);
        assert_eq!(victim.deliver(7, &open).frames.len(), 1, "Accept");
        assert_eq!(victim.list().len(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The one asked holds a sealed channel to the same size as the one who
    /// asks, whose program may be another: a larger one is not answered.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_sealed_opening_too_large_is_not_answered() {
        use crate::seal::tests::LESS_CAPACITY;
        let dir = crate::channel::tests::tmpdir();
        let asked = quiet_manager(0x5a, &dir.join("asked"));
        let asks = quiet_manager(0x5b, &dir.join("asks"));
        const CONN: u64 = 9;
        for m in [&asked, &asks] {
            m.set_offers_seals(true);
            m.note_peer_seals(CONN, true);
        }
        let open = open_frame(&asks, &asked, CONN, None);
        assert!(asks.list()[0].sealed);
        LESS_CAPACITY.with(|l| l.set(Some(999_999)));
        let answer = asked.deliver(CONN, &open);
        assert_eq!((answer.penalize, answer.frames.len()), (0, 0));
        assert_eq!(journals(&dir.join("asked")), 0);
        LESS_CAPACITY.with(|l| l.set(Some(1_000_000)));
        assert_eq!(asked.deliver(CONN, &open).frames.len(), 1, "no more: taken");
        LESS_CAPACITY.with(|l| l.set(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sealed channel at the end of its chain of secrets: the holder reads
    /// why a payment is refused, and an addition before any coin of the wallet
    /// is touched; so is an addition past what such a channel may hold.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_sealed_channel_at_its_end_or_too_large_says_so() {
        use crate::channel::tests::{akey, tmpdir};
        const CAPACITY: u64 = 50_000_000;
        let dir = tmpdir();
        let m = quiet_manager(0x57, &dir);
        let to = Hash256([9; 32]);
        let theirs = akey().pubkey().to_vec();
        let ours = m.signer(0);
        let cid = channel_id(&[ours.pubkey_hash(), akey().pubkey_hash()]);
        let (mut f, open) = Machine::new_sealed_funder(
            m.journal_path(cid),
            Network::Regtest,
            ours,
            theirs,
            CAPACITY,
            12,
            2,
            10,
            to,
            to,
        )
        .unwrap();
        let (mut a, answer) = Machine::accept(
            dir.join("peer"),
            Network::Regtest,
            akey(),
            10,
            &open,
            to,
            to,
        )
        .unwrap();
        f.on_accept(&answer).unwrap();
        let funding = f.funding_created(OutPoint { txid: to, index: 0 }).unwrap();
        f.on_funding_signed(&a.on_funding(&funding).unwrap())
            .unwrap();
        f.funding_confirmed().unwrap();
        drop((f, m));

        let m = quiet_manager(0x57, &dir);
        const PEER: u64 = 3;
        m.note_peer_splices(PEER, true);
        m.on_session(PEER, &"ab".repeat(32), "", [1; 32]);
        {
            let mut g = m.inner.lock().unwrap();
            let c = g.channels.get_mut(&cid).expect("loaded again");
            (c.synced, c.peer) = (true, PEER);
        }
        assert!(m.info(cid).unwrap().sealed);
        assert!(m.info(cid).unwrap().sendable > 0);
        let asked = "no splices here";
        assert_eq!(m.splice(cid, 1_000_000), Err(asked.into()), "the wallet's");

        crate::seal::tests::LESS_CAPACITY.with(|l| l.set(Some(CAPACITY + 999_999)));
        assert_eq!(
            m.splice(cid, 1_000_000),
            Err("the channel would hold too much".into())
        );
        assert_eq!(m.splice(cid, 999_999), Err(asked.into()));

        crate::seal::tests::NEARER_END.with(|k| k.set(Some(1)));
        assert_eq!(m.pay(cid, 10), Err(NO_MORE_PAYMENTS.into()));
        assert_eq!(m.splice(cid, 999_999), Err(NO_MORE_PAYMENTS.into()));
        assert_eq!(m.info(cid).unwrap().sendable, 0);
        assert!(m.close(cid).unwrap().is_some(), "it still closes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same, for a journal already under another name: set aside at the
    /// start, not loaded, not deleted.
    #[test]
    fn a_journal_under_another_name_is_set_aside_at_the_start() {
        let base = std::env::temp_dir().join(format!("q21-mgr-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (adir, fdir) = (base.join("acceptor"), base.join("funder"));
        let victim = quiet_manager(0x22, &adir);
        let funder = quiet_manager(0x41, &fdir);
        let open = open_frame(&funder, &victim, 1, None);
        assert_eq!(victim.deliver(1, &open).frames.len(), 1, "Accept");
        let cid = victim.list()[0].channel_id;
        drop(victim);
        let named = adir.join(format!("{}.jrnl", cid.to_hex()));
        let other = adir.join(format!("{}.jrnl", Hash256([0xe5; 32]).to_hex()));
        std::fs::rename(&named, &other).unwrap();
        let victim = quiet_manager(0x22, &adir);
        assert_eq!(victim.list().len(), 0, "loaded under another name");
        assert_eq!(journals(&adir), 0);
        assert!(other.with_extension("jrnl.stray").exists(), "not set aside");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The channel seed a manager holds is wiped when it is dropped.
    #[test]
    fn the_channel_seed_is_wiped_on_drop() {
        let dir = std::env::temp_dir().join(format!("q21-mgr-wipe-{}", std::process::id()));
        let hooks = Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("no".into())),
            broadcast: Box::new(|_| Ok(())),
            sweep_address: Box::new(|| Hash256::ZERO),
            payout_address: Box::new(|| Hash256::ZERO),
            reserve: Box::new(|_, _| {}),
        };
        let mgr = ChannelManager::new(Network::Regtest, 10, [0x77u8; 32], dir, 12, 2, hooks);
        let mut slot = std::mem::ManuallyDrop::new(mgr);
        let p: *const [u8; 32] = &slot.wallet_seed;
        assert_eq!(unsafe { *p }, [0x77u8; 32]);
        // Safe: dropped once, here; the bytes read stay in `slot`'s storage.
        let after = unsafe {
            std::mem::ManuallyDrop::drop(&mut slot);
            std::ptr::read_volatile(p)
        };
        assert_eq!(after, [0u8; 32]);
    }
}
