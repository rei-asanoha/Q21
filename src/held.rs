//! Payments the wallet holds, and sends by itself later, when the network
//! is full (0.6.7).
//!
//! # The defect this closes
//!
//! When every pool asks more than the wallet pays on its own
//! ([`crate::mempool::MAX_AUTOMATIC_FEE_RATE`]), a send is refused before
//! anything is signed (0.6.6). The holder was then left to try again by
//! hand, for hours: during the full pools of the 30-hour tests, a payment at
//! the normal fee waited up to 4 h 43 before a pool took it. A held payment
//! is the same payment, kept by the wallet after the holder's explicit yes,
//! and sent by the node itself as soon as a pool lets it in at a fee within
//! the most the holder accepted.
//!
//! # What the yes covers
//!
//! The recipients and their amounts, a maximum fee, and a time limit of
//! [`HOLD_SECONDS`]. Before the yes, nothing is signed, reserved or written.
//! At the limit, a payment that has not left is expired, never extended:
//! nothing was sent or debited. Until it leaves, its total and its maximum
//! fee are set aside: the other sends of the wallet cannot spend them.
//!
//! # Once only
//!
//! A crash, a restart, two windows or a double click must never make the
//! same payment leave twice. The node signs the transaction, writes the
//! record as [`HeldState::Departing`] with that very transaction, and only
//! then offers it to its pool. A record found leaving after a crash is
//! never given another transaction: the same one is looked for in the pool
//! and in the blocks, or offered again. It goes back to waiting only once a
//! different spend of one of its coins is buried [`CONFLICT_DEPTH`] blocks
//! deep, when it can no longer confirm. Past its deadline, it is never
//! offered again: found nowhere, in the pool or in the blocks, it is expired
//! (see `RpcContext::held_recover`). Every change of state is a compare
//! and set on the record (see [`HeldPayments::change`]), written to the disk
//! before it counts: a cancellation that arrives while the payment is being
//! signed wins, and the signed transaction, never offered, is dropped.
//!
//! # On disk
//!
//! `held-payments.dat`, sealed with the key of the folder (see
//! [`crate::state::datadir_key`]) and rewritten whole at every change: a
//! temporary file born private, synced, renamed over the old one, and the
//! folder synced. A file that cannot be read is set aside as
//! `held-payments.dat.unread-1` (see [`crate::own_sends`]), said in the log,
//! and never written over; the payments it held do not leave.

use crate::hash::Hash256;
use crate::mempool::Priority;
use crate::ser::{Reader, Writer};
use crate::state::{create_private_temp, StateError};
use crate::tx::Transaction;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// How long a held payment may wait before it is expired: 24 hours, the
/// owner's choice. The longest wait seen in the 30-hour tests was 4 h 43.
pub const HOLD_SECONDS: u64 = 86_400;

/// How long a finished payment (sent, canceled, expired) stays listed, for
/// the page to say what happened to it.
pub const KEEP_FINISHED_SECONDS: u64 = 2 * 86_400;

/// Payments waiting or leaving at once, at most: past it, a new one is
/// refused.
pub const MAX_ACTIVE: usize = 20;

/// Finished payments kept at most, the oldest dropped first: the file is
/// rewritten whole at every change, and a script holding and canceling in a
/// loop must not make each change cost more than the last.
pub const MAX_FINISHED: usize = 100;

/// Recipients of one held payment, at most: the same bound as `sendmany`.
pub const MAX_DESTINATIONS: usize = 1000;

/// Blocks on top of a different spend of one of its coins after which a
/// payment that was leaving can no longer confirm, and goes back to waiting.
pub const CONFLICT_DEPTH: u64 = 6;

/// The file, in the data folder.
pub const FILE_NAME: &str = "held-payments.dat";

/// Unreadable files kept aside: past it, the oldest gives way.
const UNREAD_MAX: u32 = 8;

/// How long a file set aside is still said to the page at the next starts:
/// a week.
pub const UNREAD_SAID_SECONDS: u64 = 7 * 86_400;

/// Frozen format magic of `held-payments.dat` (binary file format), not a
/// word to translate.
const MAGIC: &[u8; 8] = b"Q21HELDP";
const VERSION: u32 = 1;

/// Separates the seal of this file from every other use of the key.
const DOMAIN: &[u8] = b"Q21-HELD-PAYMENTS-v1";

/// Records read at most from one file, whatever it announces.
const MAX_RECORDS: usize = 10_000;

/// Longest address string read back.
const MAX_ADDRESS_LEN: usize = 200;

/// Before a file that could not be read for a moment is read again.
const READ_AGAIN: std::time::Duration = std::time::Duration::from_millis(100);

/// A held payment's identifier: drawn at random when it is held.
pub type HeldId = [u8; 16];

/// Where a held payment stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldState {
    /// Held, waiting for a pool to let it in at a fee within its maximum.
    Waiting,
    /// Signed, written, offered to the pool or about to be: `tx` is the only
    /// transaction this payment will ever have unless it can no longer
    /// confirm. `height`: the tip when it was signed. Past the deadline, a
    /// transaction found neither in the pool nor in a block is expired, never
    /// offered again.
    Departing { tx: Transaction, height: u64 },
    /// In the pool, relayed: it left. `at`: unix seconds.
    Sent { txid: Hash256, at: u64 },
    /// Canceled by the holder before it left.
    Canceled { at: u64 },
    /// Not sent within [`HOLD_SECONDS`]: nothing was sent or debited.
    Expired { at: u64 },
}

impl HeldState {
    /// `waiting`, `departing`, `sent`, `canceled` or `expired`: the names the
    /// page reads.
    pub fn name(&self) -> &'static str {
        match self {
            HeldState::Waiting => "waiting",
            HeldState::Departing { .. } => "departing",
            HeldState::Sent { .. } => "sent",
            HeldState::Canceled { .. } => "canceled",
            HeldState::Expired { .. } => "expired",
        }
    }

    /// Waiting or leaving: it still sets its amount aside.
    pub fn is_active(&self) -> bool {
        matches!(self, HeldState::Waiting | HeldState::Departing { .. })
    }

    /// When it was sent, canceled or expired.
    pub fn finished_at(&self) -> Option<u64> {
        match self {
            HeldState::Sent { at, .. } | HeldState::Canceled { at } | HeldState::Expired { at } => {
                Some(*at)
            }
            _ => None,
        }
    }
}

/// One held payment, as the holder accepted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldPayment {
    pub id: HeldId,
    /// Chosen by the client for one dialog: a second call with the same one
    /// answers this payment and holds nothing more (two windows, a double
    /// click).
    pub request_id: String,
    /// Address, as given and checked when held, and units.
    pub destinations: Vec<(String, u64)>,
    /// The most it may pay in fee, in units, change too small to keep
    /// included.
    pub max_fee: u64,
    pub priority: Priority,
    /// Unix seconds.
    pub created: u64,
    /// `created` plus [`HOLD_SECONDS`].
    pub deadline: u64,
    pub state: HeldState,
}

impl HeldPayment {
    /// What its recipients receive in all.
    pub fn total(&self) -> u64 {
        self.destinations
            .iter()
            .fold(0u64, |a, (_, v)| a.saturating_add(*v))
    }

    /// What it sets aside while it waits or leaves: its total and its
    /// maximum fee; nothing once finished.
    pub fn set_aside(&self) -> u64 {
        if self.state.is_active() {
            self.total().saturating_add(self.max_fee)
        } else {
            0
        }
    }

    pub fn id_hex(&self) -> String {
        id_hex(&self.id)
    }
}

/// A held payment's identifier, as 32 hexadecimal characters.
pub fn id_hex(id: &HeldId) -> String {
    hex(id)
}

/// Why a change of the held payments did not happen. Nothing changed, on
/// disk or in memory.
#[derive(Debug, PartialEq, Eq)]
pub enum HeldError {
    /// The disk refused the write.
    NotWritten(String),
    /// [`MAX_ACTIVE`] payments already wait.
    TooMany,
    /// No held payment has this identifier.
    Unknown,
    /// The payment is not in a state the change starts from: its state now.
    State(HeldState),
}

/// Where the reading of the blocks stands for a payment found leaving: the
/// next height to read, the last block read (its height and id: once it is
/// no longer the chain's, a reorganization replaced it, and the reading
/// starts again), and a different spend of one of its coins, with the height
/// of its block. In memory only: a restart reads again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    pub next: u64,
    pub last: Option<(u64, Hash256)>,
    pub conflict: Option<(u64, Hash256)>,
}

/// A payment whose transaction the pool refused as it left, or whose
/// leaving could not be written: it is not tried again before `until`
/// (unix seconds) nor before the tip moves from `tip`, whichever is later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    pub until: u64,
    pub tip: Hash256,
}

/// How long a payment refused as it left waits before it is tried again, at
/// least: and a new block, too.
pub const BACKOFF_SECONDS: u64 = 60;

/// The steps of a departure where a test stops it as a crash would.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Signed, not written as leaving.
    Signed,
    /// Written as leaving, not offered to the pool.
    Departing,
    /// Accepted by the pool, not written as sent.
    Accepted,
}

#[cfg(test)]
type StepHook = Box<dyn FnMut(Step, &HeldPayments) -> bool + Send>;

#[derive(Default)]
struct Inner {
    /// `None`: in memory only (tests, a node without a wallet).
    path: Option<PathBuf>,
    key: [u8; 32],
    records: Vec<HeldPayment>,
    /// The file could not be read nor set aside: nothing is written over it,
    /// and no payment can be held.
    blocked: bool,
    /// What went wrong with the file when it was read, in a sentence the
    /// page shows: `None` when all is well.
    problem: Option<String>,
}

/// The held payments of one wallet, and their file.
#[derive(Default)]
pub struct HeldPayments {
    inner: Mutex<Inner>,
    scans: Mutex<HashMap<HeldId, Scan>>,
    backoffs: Mutex<HashMap<HeldId, Backoff>>,
    /// Since when (unix seconds) a peer has been connected without a break:
    /// a waiting payment leaves only once the pool has had time to look
    /// like the network's.
    peers_since: Mutex<Option<u64>>,
    /// Peers and whether a peer announces a longer chain, as a test sets them.
    #[cfg(test)]
    peers: Mutex<Option<(usize, bool)>>,
    #[cfg(test)]
    clock: Mutex<Option<u64>>,
    #[cfg(test)]
    hook: Mutex<Option<StepHook>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// A held payment's identifier, from its 32 hexadecimal characters.
pub fn parse_id(s: &str) -> Option<HeldId> {
    let bytes = unhex(s).filter(|b| b.len() == 16)?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes);
    Some(id)
}

/// A client's request identifier: 16 to 64 hexadecimal characters, kept in
/// lower case.
pub fn parse_request_id(s: &str) -> Option<String> {
    let ok = (16..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_hexdigit());
    ok.then(|| s.to_ascii_lowercase())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn encode(records: &[HeldPayment], key: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::with_capacity(64 + records.len() * 256);
    w.bytes(MAGIC);
    w.u32(VERSION);
    w.varint(records.len() as u64);
    for p in records {
        w.bytes(&p.id);
        w.var_bytes(p.request_id.as_bytes());
        w.varint(p.destinations.len() as u64);
        for (address, units) in &p.destinations {
            w.var_bytes(address.as_bytes());
            w.u64(*units);
        }
        w.u64(p.max_fee);
        w.u8(match p.priority {
            Priority::Economy => 0,
            Priority::Normal => 1,
            Priority::Fast => 2,
        });
        w.u64(p.created);
        w.u64(p.deadline);
        match &p.state {
            HeldState::Waiting => {
                w.u8(0);
            }
            HeldState::Departing { tx, height } => {
                w.u8(1);
                w.var_bytes(&tx.encode());
                w.u64(*height);
            }
            HeldState::Sent { txid, at } => {
                w.u8(2);
                w.bytes(txid.as_bytes());
                w.u64(*at);
            }
            HeldState::Canceled { at } => {
                w.u8(3);
                w.u64(*at);
            }
            HeldState::Expired { at } => {
                w.u8(4);
                w.u64(*at);
            }
        }
    }
    let mut data = w.finish();
    let seal = crate::kdf::hmac_sha256(key, &[DOMAIN, &data].concat());
    data.extend_from_slice(&seal);
    data
}

fn decode(data: &[u8], key: &[u8; 32]) -> Result<Vec<HeldPayment>, StateError> {
    if data.len() < 32 {
        return Err(StateError::Unreadable);
    }
    let (payload, seal) = data.split_at(data.len() - 32);
    let expected = crate::kdf::hmac_sha256(key, &[DOMAIN, payload].concat());
    if !crate::kdf::constant_time_eq(&expected, seal) {
        return Err(StateError::InvalidSeal);
    }
    let bad = |_| StateError::Unreadable;
    let mut r = Reader::new(payload);
    let mut magic = [0u8; 8];
    for b in &mut magic {
        *b = r.u8().map_err(bad)?;
    }
    if &magic != MAGIC {
        return Err(StateError::InvalidMagic);
    }
    let version = r.u32().map_err(bad)?;
    if version != VERSION {
        return Err(StateError::UnknownVersion(version));
    }
    let n = r.read_count(16).map_err(bad)?;
    if n > MAX_RECORDS {
        return Err(StateError::TooManyEntries(n as u64));
    }
    let mut records = Vec::with_capacity(n);
    for _ in 0..n {
        let mut id = [0u8; 16];
        for b in &mut id {
            *b = r.u8().map_err(bad)?;
        }
        let request_id = std::str::from_utf8(r.var_bytes().map_err(bad)?)
            .ok()
            .and_then(parse_request_id)
            .ok_or(StateError::Unreadable)?;
        let count = r.read_count(9).map_err(bad)?;
        if count == 0 || count > MAX_DESTINATIONS {
            return Err(StateError::Unreadable);
        }
        let mut destinations = Vec::with_capacity(count);
        for _ in 0..count {
            let address = r.var_bytes().map_err(bad)?;
            if address.len() > MAX_ADDRESS_LEN {
                return Err(StateError::Unreadable);
            }
            let address = std::str::from_utf8(address)
                .map_err(|_| StateError::Unreadable)?
                .to_string();
            destinations.push((address, r.u64().map_err(bad)?));
        }
        let max_fee = r.u64().map_err(bad)?;
        let priority = match r.u8().map_err(bad)? {
            0 => Priority::Economy,
            1 => Priority::Normal,
            2 => Priority::Fast,
            _ => return Err(StateError::Unreadable),
        };
        let created = r.u64().map_err(bad)?;
        let deadline = r.u64().map_err(bad)?;
        let state = match r.u8().map_err(bad)? {
            0 => HeldState::Waiting,
            1 => {
                let raw = r.var_bytes().map_err(bad)?;
                if raw.len() > crate::consensus::MAX_BLOCK_SIZE {
                    return Err(StateError::Unreadable);
                }
                let tx = Transaction::decode(raw).map_err(|_| StateError::Unreadable)?;
                HeldState::Departing {
                    tx,
                    height: r.u64().map_err(bad)?,
                }
            }
            2 => HeldState::Sent {
                txid: Hash256(r.array32().map_err(bad)?),
                at: r.u64().map_err(bad)?,
            },
            3 => HeldState::Canceled {
                at: r.u64().map_err(bad)?,
            },
            4 => HeldState::Expired {
                at: r.u64().map_err(bad)?,
            },
            _ => return Err(StateError::Unreadable),
        };
        records.push(HeldPayment {
            id,
            request_id,
            destinations,
            max_fee,
            priority,
            created,
            deadline,
            state,
        });
    }
    r.expect_end().map_err(bad)?;
    Ok(records)
}

/// Renames a file that could not be read, never written over: answers its
/// new name. Up to [`UNREAD_MAX`] are kept, the oldest giving way.
fn set_aside_file(path: &Path) -> std::io::Result<PathBuf> {
    let name = |n: u32| {
        let mut p = path.as_os_str().to_owned();
        p.push(format!(".unread-{n}"));
        PathBuf::from(p)
    };
    let to = match (1..=UNREAD_MAX).map(name).find(|p| !p.exists()) {
        Some(p) => p,
        None => {
            let age = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
            let oldest = (1..=UNREAD_MAX)
                .map(name)
                .min_by_key(age)
                .unwrap_or_else(|| name(1));
            std::fs::remove_file(&oldest)?;
            oldest
        }
    };
    std::fs::rename(path, &to)?;
    Ok(to)
}

/// The name of the most recent file set aside beside `path` in the last
/// [`UNREAD_SAID_SECONDS`], if any.
fn recent_unread(path: &Path) -> Option<String> {
    let now = std::time::SystemTime::now();
    (1..=UNREAD_MAX)
        .filter_map(|n| {
            let mut p = path.as_os_str().to_owned();
            p.push(format!(".unread-{n}"));
            let p = PathBuf::from(p);
            let modified = std::fs::metadata(&p).and_then(|m| m.modified()).ok()?;
            // A date in the future counts as now.
            let age = now.duration_since(modified).map_or(0, |d| d.as_secs());
            (age < UNREAD_SAID_SECONDS).then_some((modified, p))
        })
        .max_by_key(|(modified, _)| *modified)
        .and_then(|(_, p)| p.file_name().map(|n| n.to_string_lossy().into_owned()))
}

/// The folder's own entries on disk: a file renamed in it. Nothing to do on
/// Windows.
fn sync_folder(path: &Path) {
    let folder = path.parent().unwrap_or(Path::new("."));
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(folder) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = folder;
}

impl HeldPayments {
    /// The held payments of the wallet of `datadir`, read from its file.
    ///
    /// A file that cannot be read, its seal, its format or the disk at
    /// fault, is read again twice a moment later, then set aside, never
    /// written over, and said in the log. If it cannot even be set aside,
    /// nothing is written over it and no payment can be held until it can.
    pub fn open(datadir: &Path) -> HeldPayments {
        match crate::state::datadir_key(datadir) {
            Ok(key) => HeldPayments::open_at(datadir.join(FILE_NAME), key),
            Err(e) => {
                eprintln!(
                    "warning: the key of {} could not be read ({e}): no payment can be held",
                    datadir.display()
                );
                let held = HeldPayments::default();
                {
                    let mut inner = held.lock();
                    inner.blocked = true;
                    inner.problem = Some(
                        "The key of the wallet's folder could not be read: no payment can be \
                         held."
                            .to_string(),
                    );
                }
                held
            }
        }
    }

    /// [`Self::open`] with the file and the key given.
    pub fn open_at(path: PathBuf, key: [u8; 32]) -> HeldPayments {
        let mut inner = Inner {
            path: Some(path.clone()),
            key,
            records: Vec::new(),
            blocked: false,
            problem: None,
        };
        // An error of the disk is not an absence: a file that is there but
        // cannot be looked at would be written over at the next change.
        let there = match path.try_exists() {
            Ok(there) => there,
            Err(e) => {
                inner.blocked = true;
                inner.problem = Some(format!(
                    "The file {FILE_NAME} could not be looked at: no payment can be held until \
                     it can."
                ));
                eprintln!(
                    "warning: {} could not be looked at ({e}): it is left as it is, and no \
                     payment can be held",
                    path.display()
                );
                false
            }
        };
        if there {
            let read = || std::fs::read(&path).map_err(StateError::from);
            let mut tries = 0;
            let loaded = loop {
                let r = read().and_then(|data| decode(&data, &key));
                tries += 1;
                // The disk, not the content, may be at fault for a moment: a
                // file open elsewhere, no descriptor left.
                if matches!(r, Err(StateError::Io(_))) && tries < 3 {
                    std::thread::sleep(READ_AGAIN);
                    continue;
                }
                break r;
            };
            match loaded {
                Ok(records) => inner.records = records,
                Err(e) => match set_aside_file(&path) {
                    Ok(to) => {
                        sync_folder(&path);
                        let kept = to
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        inner.problem = Some(format!(
                            "The file of held payments could not be read: it is kept as {kept}, \
                             and the payments it held will not leave."
                        ));
                        eprintln!(
                            "warning: held payments not read from {} ({e}): the file is kept \
                             as {}, and none of its payments will leave",
                            path.display(),
                            to.display()
                        );
                    }
                    Err(io) => {
                        inner.blocked = true;
                        inner.problem = Some(format!(
                            "The file {FILE_NAME} could not be read nor set aside: no payment \
                             can be held until it can."
                        ));
                        eprintln!(
                            "warning: held payments not read from {} ({e}), and the file could \
                             not be set aside ({io}): it is left as it is, and no payment can \
                             be held",
                            path.display()
                        );
                    }
                },
            }
        }
        // A file set aside at an earlier start is still said, for a week:
        // the next start no longer finds the file it could not read, and the
        // page said nothing any more (second review of 0.6.7).
        if inner.problem.is_none() {
            if let Some(kept) = recent_unread(&path) {
                inner.problem = Some(format!(
                    "The file of held payments could not be read at an earlier start: it is \
                     kept as {kept}, and the payments it held will not leave."
                ));
            }
        }
        HeldPayments {
            inner: Mutex::new(inner),
            ..HeldPayments::default()
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What tells whether the lock of the list comes free: see
    /// [`crate::shutdown::not_left_half_changed`].
    pub fn lock_probe(self: &std::sync::Arc<Self>) -> crate::shutdown::Probe {
        let held = self.clone();
        Box::new(move || held.inner.try_lock().is_ok())
    }

    /// What went wrong with the file when it was read, in a sentence the
    /// page shows; `None` when all is well.
    pub fn store_problem(&self) -> Option<String> {
        self.lock().problem.clone()
    }

    /// Notes whether a peer is connected at `now`: answers since when one
    /// has been, without a break.
    pub fn note_peers(&self, connected: bool, now: u64) -> Option<u64> {
        let mut since = self.peers_since.lock().unwrap_or_else(|e| e.into_inner());
        if !connected {
            *since = None;
        } else if since.is_none() {
            *since = Some(now);
        }
        *since
    }

    /// The peers connected and whether one announces a longer chain: what
    /// `read` says, or what a test set.
    pub fn peer_view(&self, read: impl FnOnce() -> (usize, bool)) -> (usize, bool) {
        #[cfg(test)]
        if let Some(v) = *self.peers.lock().unwrap_or_else(|e| e.into_inner()) {
            return v;
        }
        read()
    }

    /// Sets what [`Self::peer_view`] answers, in a test.
    #[cfg(all(test, feature = "mldsa"))]
    pub(crate) fn set_peers(&self, peers: usize, behind: bool) {
        *self.peers.lock().unwrap_or_else(|e| e.into_inner()) = Some((peers, behind));
    }

    /// The back-off of payment `id`, if it was refused as it left.
    pub fn backoff(&self, id: &HeldId) -> Option<Backoff> {
        self.backoffs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .copied()
    }

    pub fn set_backoff(&self, id: &HeldId, b: Option<Backoff>) {
        let mut all = self.backoffs.lock().unwrap_or_else(|e| e.into_inner());
        match b {
            Some(b) => all.insert(*id, b),
            None => all.remove(id),
        };
    }

    /// Unix seconds, the clock every deadline is read on.
    pub fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(t) = *self.clock.lock().unwrap_or_else(|e| e.into_inner()) {
            return t;
        }
        unix_now()
    }

    /// Sets the clock of a test: deadlines pass without sleeping.
    #[cfg(all(test, feature = "mldsa"))]
    pub(crate) fn set_clock(&self, t: u64) {
        *self.clock.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
    }

    /// Runs at each step of a departure in a test: answers whether the
    /// departure stops there, as a crash would.
    #[cfg(all(test, feature = "mldsa"))]
    pub(crate) fn on_step(&self, hook: StepHook) {
        *self.hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    #[cfg(test)]
    pub(crate) fn at(&self, step: Step) -> bool {
        let hook = self.hook.lock().unwrap_or_else(|e| e.into_inner()).take();
        let Some(mut hook) = hook else {
            return false;
        };
        let stop = hook(step, self);
        *self.hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
        stop
    }

    /// Every held payment, in the order they were held.
    pub fn list(&self) -> Vec<HeldPayment> {
        self.lock().records.clone()
    }

    pub fn get(&self, id: &HeldId) -> Option<HeldPayment> {
        self.lock().records.iter().find(|p| p.id == *id).cloned()
    }

    /// The payment held for this request identifier, if any.
    pub fn by_request(&self, request_id: &str) -> Option<HeldPayment> {
        self.lock()
            .records
            .iter()
            .find(|p| p.request_id == request_id)
            .cloned()
    }

    /// The payments waiting or leaving, the oldest first.
    pub fn active_ids(&self) -> Vec<HeldId> {
        let mut active: Vec<(u64, HeldId)> = self
            .lock()
            .records
            .iter()
            .filter(|p| p.state.is_active())
            .map(|p| (p.created, p.id))
            .collect();
        active.sort();
        active.into_iter().map(|(_, id)| id).collect()
    }

    /// `records` on disk, then in memory: never one without the other.
    fn commit(inner: &mut Inner, records: Vec<HeldPayment>) -> Result<(), HeldError> {
        if inner.blocked {
            return Err(HeldError::NotWritten(
                "the file of held payments could not be read nor set aside".to_string(),
            ));
        }
        if let Some(path) = &inner.path {
            let data = encode(&records, &inner.key);
            let tmp = path.with_extension("tmp");
            let write = || -> std::io::Result<()> {
                let mut f = create_private_temp(&tmp)?;
                f.write_all(&data)?;
                f.sync_all()?;
                drop(f);
                std::fs::rename(&tmp, path)
            };
            if let Err(e) = write() {
                // Left behind on a full disk, it would take the room the
                // next write needs.
                let _ = std::fs::remove_file(&tmp);
                return Err(HeldError::NotWritten(e.to_string()));
            }
            sync_folder(path);
        }
        inner.records = records;
        Ok(())
    }

    /// Holds `p`, on disk before this returns. Refused past [`MAX_ACTIVE`].
    pub fn add(&self, p: HeldPayment) -> Result<(), HeldError> {
        let mut inner = self.lock();
        if inner.records.iter().filter(|r| r.state.is_active()).count() >= MAX_ACTIVE {
            return Err(HeldError::TooMany);
        }
        let mut records = inner.records.clone();
        records.push(p);
        Self::commit(&mut inner, records)
    }

    /// Moves payment `id` to `to`, only from a state `from` accepts: the
    /// check and the change happen under one lock, and the change counts
    /// once on disk. Answers the payment as it is now.
    pub fn change(
        &self,
        id: &HeldId,
        from: impl Fn(&HeldState) -> bool,
        to: HeldState,
    ) -> Result<HeldPayment, HeldError> {
        let mut inner = self.lock();
        let Some(at) = inner.records.iter().position(|p| p.id == *id) else {
            return Err(HeldError::Unknown);
        };
        if !from(&inner.records[at].state) {
            return Err(HeldError::State(inner.records[at].state.clone()));
        }
        let mut records = inner.records.clone();
        records[at].state = to;
        let now = records[at].clone();
        Self::commit(&mut inner, records)?;
        // What the blocks said was about the transaction it had: a payment
        // back to waiting leaves later with another one.
        self.scans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if !now.state.is_active() {
            self.set_backoff(id, None);
        }
        Ok(now)
    }

    /// Drops the payments finished more than [`KEEP_FINISHED_SECONDS`] ago,
    /// and the oldest finished ones past [`MAX_FINISHED`]. Answers how many
    /// went; none if the disk refused.
    pub fn prune(&self, now: u64) -> usize {
        let mut inner = self.lock();
        let mut finished: Vec<(u64, HeldId)> = inner
            .records
            .iter()
            .filter_map(|p| p.state.finished_at().map(|at| (at, p.id)))
            .collect();
        finished.sort();
        let excess = finished.len().saturating_sub(MAX_FINISHED);
        let dropped: Vec<HeldId> = finished
            .iter()
            .enumerate()
            .filter(|(i, (at, _))| *i < excess || at.saturating_add(KEEP_FINISHED_SECONDS) <= now)
            .map(|(_, (_, id))| *id)
            .collect();
        if dropped.is_empty() {
            return 0;
        }
        let records: Vec<HeldPayment> = inner
            .records
            .iter()
            .filter(|p| !dropped.contains(&p.id))
            .cloned()
            .collect();
        match Self::commit(&mut inner, records) {
            Ok(()) => dropped.len(),
            Err(_) => 0,
        }
    }

    /// Where the reading of the blocks stands for a payment found leaving.
    pub fn scan(&self, id: &HeldId) -> Option<Scan> {
        self.scans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .copied()
    }

    pub fn set_scan(&self, id: &HeldId, scan: Scan) {
        self.scans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(*id, scan);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amount::Amount;
    use crate::sig::SchemeId;
    use crate::tx::{OutPoint, TxIn, TxOut, Witness};

    const KEY: [u8; 32] = [0x48; 32];

    struct Folder(PathBuf);
    impl Folder {
        fn new(name: &str) -> Folder {
            let d = std::env::temp_dir().join(format!("q21-held-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Folder(d)
        }
        fn file(&self) -> PathBuf {
            self.0.join(FILE_NAME)
        }
        fn open(&self) -> HeldPayments {
            HeldPayments::open_at(self.file(), KEY)
        }
        fn aside(&self, n: u32) -> PathBuf {
            self.0.join(format!("{FILE_NAME}.unread-{n}"))
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tx(seed: u8) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_out: OutPoint {
                    txid: Hash256([seed; 32]),
                    index: 1,
                },
                witness: Witness {
                    pubkey: vec![1; 2_592],
                    signature: vec![2; 4_627],
                },
                sequence: u32::MAX,
            }],
            outputs: vec![TxOut {
                value: Amount::from_units(40_000),
                scheme: SchemeId::MlDsa87,
                pubkey_hash: Hash256([3; 32]),
            }],
            lock_time: 0,
        }
    }

    fn payment(seed: u8, state: HeldState) -> HeldPayment {
        HeldPayment {
            id: [seed; 16],
            request_id: format!("{:02x}", seed).repeat(10),
            destinations: vec![
                (format!("rq21address{seed}"), 100_000 + u64::from(seed)),
                ("rq21other".to_string(), 20_000),
            ],
            max_fee: 9_000,
            priority: Priority::Fast,
            created: 1_000 + u64::from(seed),
            deadline: 1_000 + u64::from(seed) + HOLD_SECONDS,
            state,
        }
    }

    /// Every state comes back from the disk as it was written, under the
    /// folder's seal, and the file is readable by its owner only.
    #[test]
    fn every_state_survives_a_restart() {
        let d = Folder::new("round");
        let held = d.open();
        let all = vec![
            payment(1, HeldState::Waiting),
            payment(
                2,
                HeldState::Departing {
                    tx: tx(2),
                    height: 77,
                },
            ),
            payment(
                3,
                HeldState::Sent {
                    txid: Hash256([9; 32]),
                    at: 5_000,
                },
            ),
            payment(4, HeldState::Canceled { at: 6_000 }),
            payment(5, HeldState::Expired { at: 7_000 }),
        ];
        for p in &all {
            held.add(p.clone()).unwrap();
        }
        assert_eq!(d.open().list(), all);
        assert_eq!(
            d.open().by_request(&all[2].request_id),
            Some(all[2].clone())
        );
        assert_eq!(d.open().active_ids(), vec![[1u8; 16], [2u8; 16]]);
        assert!(!d.0.join("held-payments.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.file()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A file changed by a single byte, sealed under another key, cut short
    /// or that is no such file at all: nothing of it is taken, it is kept
    /// aside, never written over, and the next payment starts a new file.
    #[test]
    fn a_tampered_file_is_refused_and_kept_aside() {
        let d = Folder::new("tampered");
        d.open().add(payment(1, HeldState::Waiting)).unwrap();
        let good = std::fs::read(d.file()).unwrap();
        let mut flipped = good.clone();
        flipped[40] ^= 1;
        let other_key = encode(&[payment(1, HeldState::Waiting)], &[0x11; 32]);
        let cut = good[..good.len() - 1].to_vec();
        let cases: [(&str, Vec<u8>); 4] = [
            ("flipped", flipped),
            ("other key", other_key),
            ("cut", cut),
            (
                "not ours",
                b"anything at all, long enough to hold a seal....".to_vec(),
            ),
        ];
        for (n, (what, bytes)) in cases.iter().enumerate() {
            std::fs::write(d.file(), bytes).unwrap();
            let held = d.open();
            assert!(held.list().is_empty(), "{what}: read");
            assert!(!d.file().exists(), "{what}: left in place");
            let kept = d.aside(n as u32 + 1);
            assert_eq!(&std::fs::read(&kept).unwrap(), bytes, "{what}: not kept");
            held.add(payment(2, HeldState::Waiting)).unwrap();
            assert_eq!(
                &std::fs::read(&kept).unwrap(),
                bytes,
                "{what}: written over"
            );
            assert_eq!(d.open().list(), vec![payment(2, HeldState::Waiting)]);
        }
    }

    /// A finished payment stays listed 48 hours, then goes; an active one
    /// stays whatever its age; past [`MAX_FINISHED`] the oldest finished go.
    #[test]
    fn finished_payments_go_after_48_hours() {
        let d = Folder::new("prune");
        let held = d.open();
        held.add(payment(1, HeldState::Canceled { at: 10_000 }))
            .unwrap();
        held.add(payment(2, HeldState::Expired { at: 20_000 }))
            .unwrap();
        held.add(payment(3, HeldState::Waiting)).unwrap();
        assert_eq!(held.prune(10_000 + KEEP_FINISHED_SECONDS - 1), 0);
        assert_eq!(held.prune(10_000 + KEEP_FINISHED_SECONDS), 1);
        assert_eq!(d.open().list().len(), 2, "pruned on disk too");
        assert_eq!(held.prune(20_000 + KEEP_FINISHED_SECONDS + 1_000_000), 1);
        assert_eq!(held.list(), vec![payment(3, HeldState::Waiting)]);
        for k in 0..(MAX_FINISHED as u64 + 5) {
            let mut p = payment(
                4,
                HeldState::Sent {
                    txid: Hash256::ZERO,
                    at: 50_000 + k,
                },
            );
            p.id[..8].copy_from_slice(&k.to_le_bytes());
            held.add(p).unwrap();
        }
        assert_eq!(held.prune(50_000), 5);
        let left = held.list();
        assert_eq!(left.len(), MAX_FINISHED + 1);
        assert!(left
            .iter()
            .all(|p| p.state.finished_at().map_or(true, |at| at >= 50_005)));
    }

    /// At most [`MAX_ACTIVE`] wait at once; a finished one frees its place.
    #[test]
    fn at_most_twenty_wait_at_once() {
        let held = HeldPayments::default();
        for k in 0..MAX_ACTIVE as u8 {
            held.add(payment(k, HeldState::Waiting)).unwrap();
        }
        assert_eq!(
            held.add(payment(100, HeldState::Waiting)),
            Err(HeldError::TooMany)
        );
        held.change(
            &[3; 16],
            |s| *s == HeldState::Waiting,
            HeldState::Canceled { at: 1 },
        )
        .unwrap();
        held.add(payment(100, HeldState::Waiting)).unwrap();
        assert_eq!(
            held.add(payment(101, HeldState::Waiting)),
            Err(HeldError::TooMany)
        );
    }

    /// A change happens only from the state it starts from, and is answered
    /// with the state found otherwise; nothing moves when the disk refuses.
    #[test]
    fn a_change_starts_only_from_its_state_and_counts_once_written() {
        let d = Folder::new("change");
        let held = d.open();
        held.add(payment(1, HeldState::Waiting)).unwrap();
        let waiting = |s: &HeldState| *s == HeldState::Waiting;
        held.change(&[1; 16], waiting, HeldState::Canceled { at: 5 })
            .unwrap();
        assert_eq!(
            held.change(&[1; 16], waiting, HeldState::Expired { at: 6 }),
            Err(HeldError::State(HeldState::Canceled { at: 5 }))
        );
        assert_eq!(
            held.change(&[2; 16], waiting, HeldState::Expired { at: 6 }),
            Err(HeldError::Unknown)
        );
        held.add(payment(2, HeldState::Waiting)).unwrap();
        // The file cannot be replaced: nothing changes, in memory either.
        std::fs::remove_file(d.file()).unwrap();
        std::fs::create_dir(d.file()).unwrap();
        std::fs::write(d.file().join("x"), b"x").unwrap();
        assert!(matches!(
            held.change(&[2; 16], waiting, HeldState::Canceled { at: 7 }),
            Err(HeldError::NotWritten(_))
        ));
        assert_eq!(held.get(&[2; 16]).unwrap().state, HeldState::Waiting);
    }

    /// Review M3: a file that cannot even be looked at is not taken for an
    /// absent one: nothing is written over it, and it is said. A path under
    /// a plain file answers an error other than "not found" on Unix.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_looked_at_is_never_written_over() {
        let d = Folder::new("unseen");
        std::fs::write(d.0.join("plain"), b"x").unwrap();
        let held = HeldPayments::open_at(d.0.join("plain").join(FILE_NAME), KEY);
        let problem = held.store_problem().expect("said");
        assert!(problem.contains(FILE_NAME), "{problem}");
        assert!(matches!(
            held.add(payment(1, HeldState::Waiting)),
            Err(HeldError::NotWritten(_))
        ));
        assert!(held.list().is_empty());
        assert!(d.open().store_problem().is_none(), "all is well");
    }

    /// A file set aside is still said at the next starts, for a week, naming
    /// it; then no more.
    #[test]
    fn a_file_set_aside_is_said_again_at_the_next_start() {
        let d = Folder::new("said");
        std::fs::write(d.file(), b"not a file of held payments, long enough").unwrap();
        let first = d.open().store_problem().expect("said");
        assert!(first.contains(&format!("{FILE_NAME}.unread-1")), "{first}");
        // The next start finds no file: still said.
        let again = d.open().store_problem().expect("said again");
        assert!(again.contains(&format!("{FILE_NAME}.unread-1")), "{again}");
        // A week later, no more.
        let old = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(UNREAD_SAID_SECONDS + 60))
            .expect("a clock past 1970");
        std::fs::File::options()
            .write(true)
            .open(d.aside(1))
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(d.open().store_problem().is_none());
    }

    /// Identifiers: 32 hexadecimal characters for a payment, 16 to 64 for a
    /// request, in either case.
    #[test]
    fn identifiers_are_read_strictly() {
        assert_eq!(parse_id(&"ab".repeat(16)), Some([0xab; 16]));
        assert_eq!(parse_id(&"AB".repeat(16)), Some([0xab; 16]));
        for bad in [
            "",
            "ab",
            &"ab".repeat(17),
            &"zz".repeat(16),
            &"a".repeat(31),
        ] {
            assert_eq!(parse_id(bad), None, "{bad}");
        }
        assert_eq!(
            parse_request_id(&"C0".repeat(8)).as_deref(),
            Some("c0c0c0c0c0c0c0c0")
        );
        assert!(parse_request_id(&"a".repeat(64)).is_some());
        for bad in [
            &"a".repeat(15),
            &"a".repeat(65),
            &"g".repeat(20),
            "0123456789abcde-",
        ] {
            assert_eq!(parse_request_id(bad), None, "{bad}");
        }
    }
}
