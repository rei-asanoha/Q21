//! The wallet's own pending payments on disk: a full list and a journal.
//!
//! A send is answered "accepted" once a crash can no longer forget it (C5-1,
//! campaign 14): the node writes the payment before it answers.
//!
//! # The defect this closes (load tests of 0.6.6)
//!
//! Each send rewrote `own-sends.dat` whole, every pending payment of the
//! wallet with its signatures: with 4,500 pending, 34 MB a send. A busy
//! wallet wrote terabytes in a day, fell from 28 sends a second to two, and
//! held a copy of the whole list per call.
//!
//! # Two files
//!
//! - `own-sends.dat`, the full list, in the format of `mempool.dat`, written
//!   whole and swapped in by a rename;
//! - `own-sends.log`, the payments accepted since: one sealed record each,
//!   appended and synced.
//!
//! The journal is folded into the full list once it is longer than it (and
//! than [`JOURNAL_MIN`]): what a send costs no longer depends on how many
//! are pending. A crash between the two steps of that leaves payments in both
//! files, and reading them drops the duplicates.
//!
//! # What cannot be read is kept
//!
//! Every record begins with a mark and ends with a seal of its own: past a
//! damaged stretch, whatever its length and whatever it did to the lengths,
//! reading resumes at the next good record. A file with such a stretch, or
//! that could not be read at all, is never written over nor removed: it is
//! renamed `own-sends.log.unread-1` (or `.dat.unread-1`, up to
//! [`UNREAD_MAX`]) when it has to give way.
//!
//! What is read back is never taken at its word: it goes through
//! `Mempool::accept` again.
//!
//! # When the disk refuses
//!
//! A payment that could not be written is written before the next one, so
//! that no child is on disk without its parent. When the full list cannot be
//! written, it goes into the journal, begun again; when that fails too, the
//! journal goes on as it is. Either way it is said in the log, once a minute
//! at most and at a clean stop, and the list is tried again after 30 seconds,
//! then twice as long each time, ten minutes at most. The journal is thus
//! never longer than twice the full list (or than it and [`JOURNAL_MIN`])
//! plus the sends of ten minutes, unless neither file can be replaced: it
//! then grows by one record a send until one can.

use crate::hash::Hash256;
use crate::state::{create_private_temp, MempoolStore, StateError};
use crate::tx::Transaction;
use std::collections::{HashMap, HashSet};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Size below which the journal is never folded into the full list.
pub const JOURNAL_MIN: u64 = 4 * 1024 * 1024;

/// Unreadable files kept aside, of each of the two: past it, the oldest
/// gives way.
pub const UNREAD_MAX: u32 = 8;

/// Separates the seals of the journal from every other use of the key, and
/// names its format: a record is [`MARK`], the length of the transaction
/// (four bytes, little-endian), the transaction, and the seal of all that.
const DOMAIN: &[u8] = b"Q21-OWN-SENDS-JOURNAL-v1";

/// Begins every record: where reading resumes past a damaged one.
const MARK: &[u8; 8] = b"\xf1Q21own\x0a";

const HEAD: usize = MARK.len() + 4;
const SEAL: usize = 32;

/// First wait before a full list that could not be written is tried again,
/// and the longest.
const RETRY_FIRST: Duration = Duration::from_secs(30);
const RETRY_LAST: Duration = Duration::from_secs(600);

/// Before a file that could not be read is read again.
const READ_AGAIN: Duration = Duration::from_millis(100);

/// Between two lines of the log about writes that fail.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// What the journal holds.
#[derive(Default)]
struct Journal {
    txs: Vec<Transaction>,
    /// Stretches that are no good record, the last one included if `torn`.
    damaged: usize,
    /// Does the last stretch run to the end of the file? A record cut while
    /// being written, most often.
    torn: bool,
}

/// What a file held when last read.
#[derive(Clone, Copy, PartialEq)]
enum Read {
    /// Not read by this value yet.
    No,
    /// All of it: it may be replaced or removed.
    Whole,
    /// Not all of it: it must be set aside, never lost.
    Part,
}

/// The two files. One value per folder and per process: it knows what it
/// read of them and how long the journal it wrote is.
pub struct OwnSends {
    base_path: PathBuf,
    base: MempoolStore,
    base_read: Read,
    journal: PathBuf,
    journal_read: Read,
    folder: PathBuf,
    key: [u8; 32],
    /// Length of the journal up to its last whole record, when this value
    /// wrote it: past it, only what a failed write of its own left.
    len: Option<u64>,
    /// Length of the full list as last written, and how much of the journal
    /// it takes when it had to go there.
    list_len: u64,
    list_in_journal: u64,
    /// Accepted payments no write has put on disk yet.
    unwritten: Vec<Transaction>,
    /// The full list is wanted, not before `retry_at`.
    owed: bool,
    retry_at: Option<Instant>,
    wait: Duration,
    logged_at: Option<Instant>,
    /// The journal cannot be appended to, as when it is open elsewhere.
    #[cfg(test)]
    refused: bool,
    /// Neither file can be replaced, as on a full disk.
    #[cfg(test)]
    full: bool,
    /// The last step of a journal begun again fails.
    #[cfg(test)]
    no_swap: bool,
    /// Run between two readings, once.
    #[cfg(test)]
    repair: Option<Box<dyn FnOnce() + Send>>,
}

/// `txs` as records of the journal.
fn records(key: &[u8; 32], txs: &[Transaction]) -> Vec<u8> {
    let mut data = Vec::new();
    for tx in txs {
        let raw = tx.encode();
        let from = data.len();
        data.extend_from_slice(MARK);
        data.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        data.extend_from_slice(&raw);
        let seal = seal(key, &data[from..]);
        data.extend_from_slice(&seal);
    }
    data
}

fn seal(key: &[u8; 32], record: &[u8]) -> [u8; 32] {
    crate::kdf::hmac_sha256(key, &[DOMAIN, record].concat())
}

/// The good records of `data`, and the stretches between them.
///
/// The work is bounded: marks planted in a damaged file could each ask for
/// the seal of megabytes. Past sixteen times the size of the file, the rest
/// is one more unreadable stretch, and the file is kept aside.
fn read_records(key: &[u8; 32], data: &[u8]) -> Journal {
    let mut j = Journal::default();
    let mut budget = data.len().saturating_mul(16);
    let mut at = 0;
    let mut in_damage = false;
    while at < data.len() {
        let good = (|| {
            if data.get(at..at + MARK.len())? != MARK {
                return None;
            }
            let n = data.get(at + MARK.len()..at + HEAD)?;
            let len = u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize;
            if len > crate::consensus::MAX_BLOCK_SIZE {
                return None;
            }
            let body = at + HEAD + len;
            let found = data.get(body..body + SEAL)?;
            budget = budget.checked_sub(HEAD + len)?;
            if !crate::kdf::constant_time_eq(&seal(key, &data[at..body]), found) {
                return None;
            }
            let tx = Transaction::decode(&data[at + HEAD..body]).ok()?;
            Some((tx, body + SEAL))
        })();
        if let Some((tx, next)) = good {
            j.txs.push(tx);
            in_damage = false;
            at = next;
            continue;
        }
        if !in_damage {
            in_damage = true;
            j.damaged += 1;
        }
        at = data[at + 1..]
            .windows(MARK.len())
            .position(|w| w == MARK)
            .map_or(data.len(), |n| at + 1 + n);
    }
    j.torn = in_damage;
    j
}

/// The same transactions, each after those of the list it spends from. They
/// are written in that order; a payment a reorganization put back is written
/// again, after its children, when the full list could not be.
fn parents_first(txs: Vec<Transaction>) -> Vec<Transaction> {
    let index: HashMap<Hash256, usize> =
        txs.iter().enumerate().map(|(i, t)| (t.txid(), i)).collect();
    let mut order = Vec::with_capacity(txs.len());
    let mut met = vec![false; txs.len()];
    for start in 0..txs.len() {
        // Each entry comes twice: its parents first, then itself.
        let mut todo = vec![(start, false)];
        while let Some((i, ready)) = todo.pop() {
            if ready {
                order.push(i);
            } else if !met[i] {
                met[i] = true;
                todo.push((i, true));
                let parents = txs[i].inputs.iter().rev();
                todo.extend(
                    parents.filter_map(|e| index.get(&e.prev_out.txid).map(|p| (*p, false))),
                );
            }
        }
    }
    let mut txs: Vec<Option<Transaction>> = txs.into_iter().map(Some).collect();
    order.into_iter().filter_map(|i| txs[i].take()).collect()
}

impl OwnSends {
    pub fn new(base: &Path, journal: &Path, key: [u8; 32]) -> OwnSends {
        OwnSends {
            base_path: base.to_path_buf(),
            base: MempoolStore::new(base, key),
            base_read: Read::No,
            journal: journal.to_path_buf(),
            journal_read: Read::No,
            folder: base.parent().unwrap_or(Path::new(".")).to_path_buf(),
            key,
            len: None,
            list_len: std::fs::metadata(base).map_or(0, |m| m.len()),
            list_in_journal: 0,
            unwritten: Vec::new(),
            owed: false,
            retry_at: None,
            wait: RETRY_FIRST,
            logged_at: None,
            #[cfg(test)]
            refused: false,
            #[cfg(test)]
            full: false,
            #[cfg(test)]
            no_swap: false,
            #[cfg(test)]
            repair: None,
        }
    }

    /// The payments on disk, each once, parents before children, and what is
    /// to be said about what could not be read. That part hides nothing of
    /// the rest, and is kept: a file not read whole, for whatever reason, is
    /// set aside, not replaced, when it has to give way (see
    /// [`Self::give_way`]).
    pub fn load(&mut self) -> (Vec<Transaction>, Vec<String>) {
        let mut warnings = Vec::new();
        let mut txs = Vec::new();
        self.base_read = Read::Whole;
        if self.base_path.exists() {
            let read = self.read_again(|s| s.base.load(), |e| matches!(e, StateError::Io(_)));
            match read {
                Ok(v) => txs = v,
                Err(e) => {
                    self.base_read = Read::Part;
                    warnings.push(format!(
                        "pending payments of this wallet not read from {} ({e})",
                        self.base_path.display()
                    ));
                }
            }
        }
        let journal = self.read_again(
            |s| std::fs::read(&s.journal),
            |e| e.kind() != std::io::ErrorKind::NotFound,
        );
        let journal = match journal {
            Ok(data) => Ok(read_records(&self.key, &data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Journal::default()),
            Err(e) => Err(e),
        };
        self.journal_read = Read::Part;
        match journal {
            Ok(j) => {
                let inside = j.damaged - usize::from(j.torn);
                if inside > 0 {
                    warnings.push(format!(
                        "{inside} unreadable stretch(es) in {}: the pending payments around \
                         them are kept",
                        self.journal.display()
                    ));
                }
                if j.torn {
                    warnings.push(format!(
                        "the end of {} is not readable, cut while being written most often: \
                         the pending payments before it are kept",
                        self.journal.display()
                    ));
                }
                if j.damaged == 0 {
                    self.journal_read = Read::Whole;
                }
                txs.extend(j.txs);
            }
            Err(e) => warnings.push(format!(
                "latest pending payments of this wallet not read from {} ({e})",
                self.journal.display()
            )),
        }
        let mut seen: HashSet<Hash256> = HashSet::new();
        txs.retain(|t| seen.insert(t.txid()));
        (parents_first(txs), warnings)
    }

    /// Reads, and again twice a moment later while the disk, not the content,
    /// is at fault: a file open elsewhere, no descriptor left.
    fn read_again<T, E>(
        &mut self,
        read: impl Fn(&Self) -> Result<T, E>,
        passing: impl Fn(&E) -> bool,
    ) -> Result<T, E> {
        for _ in 0..2 {
            match read(self) {
                Err(e) if passing(&e) => {}
                done => return done,
            }
            #[cfg(test)]
            if let Some(repair) = self.repair.take() {
                repair();
            }
            std::thread::sleep(READ_AGAIN);
        }
        read(self)
    }

    /// Writes the payments just accepted, `new`, oldest first, and comes back
    /// once they are on disk. `all` is the full list when the caller has it
    /// at hand: both files are then brought down to it (nothing pending: both
    /// are removed), and `new` is still written should that fail.
    ///
    /// Answers whether the next call should bring the full list. A payment
    /// that could not be written is said in the log, and written before the
    /// next one.
    pub fn write(&mut self, all: Option<Vec<Transaction>>, new: Vec<Transaction>) -> bool {
        self.write_at(all, new, Instant::now())
    }

    fn write_at(
        &mut self,
        all: Option<Vec<Transaction>>,
        new: Vec<Transaction>,
        now: Instant,
    ) -> bool {
        if self.base_read == Read::No {
            // Never replaced unread.
            self.load();
        }
        let mut seen: HashSet<Hash256> = HashSet::new();
        let mut new = [std::mem::take(&mut self.unwritten), new].concat();
        new.retain(|t| seen.insert(t.txid()));
        if let Some(mut all) = all {
            let listed: HashSet<Hash256> = all.iter().map(|t| t.txid()).collect();
            all.extend(new.iter().filter(|t| !listed.contains(&t.txid())).cloned());
            if new.is_empty() {
                // A start or a stop: a failure is said whatever was before.
                self.logged_at = None;
            }
            if !self.rewrite(&all, now) {
                // No room for the whole list, perhaps, but for these.
                if let Err(e) = self.append(&new) {
                    self.log(now, "pending payments", &e);
                    // All of them: the list was taken before the last ones
                    // were accepted. One that left the pool since is refused
                    // when it is read back.
                    self.unwritten = new;
                }
            }
        } else if !new.is_empty() {
            if let Err(e) = self.append(&new) {
                if !self.add_to_list(&new, now) {
                    self.log(now, "pending payments", &e);
                    self.unwritten = new;
                }
                // Made from the disk alone: the pool's own is better.
                self.owed = true;
            }
        }
        let since_list = self.len.unwrap_or(0).saturating_sub(self.list_in_journal);
        self.owed |= since_list > self.list_len.max(JOURNAL_MIN);
        self.owed && self.retry_at.map_or(true, |t| now >= t)
    }

    /// The journal refused `new` (open elsewhere on Windows): the full list
    /// again, from what the disk holds, if all of it can be read.
    fn add_to_list(&mut self, new: &[Transaction], now: Instant) -> bool {
        if self.retry_at.is_some_and(|t| now < t) {
            return false;
        }
        let (mut all, _) = self.load();
        if self.base_read != Read::Whole || self.journal_read != Read::Whole {
            return false;
        }
        let held: HashSet<Hash256> = all.iter().map(|t| t.txid()).collect();
        all.extend(new.iter().filter(|t| !held.contains(&t.txid())).cloned());
        self.rewrite(&all, now)
    }

    /// The full list in one file, and an empty journal; in the journal if
    /// the other cannot be written. Is it on disk?
    ///
    /// The file that cannot be written is said, and tried again later, even
    /// with the list safe in the journal.
    fn rewrite(&mut self, all: &[Transaction], now: Instant) -> bool {
        match self.save_list(all) {
            Ok(n) => {
                self.base_read = Read::Whole;
                self.list_len = n;
                self.list_in_journal = 0;
                // The list must be there for good before the journal goes.
                self.sync_folder();
                self.drop_journal();
                self.owed = false;
                self.retry_at = None;
                self.wait = RETRY_FIRST;
                true
            }
            Err(e) => {
                self.log(now, "the list of pending payments", &e);
                self.owed = true;
                self.retry_at = now.checked_add(self.wait);
                self.wait = (self.wait * 2).min(RETRY_LAST);
                !all.is_empty() && self.restart_journal(all).is_ok()
            }
        }
    }

    fn save_list(&mut self, all: &[Transaction]) -> Result<u64, StateError> {
        #[cfg(test)]
        if self.full {
            return Err(StateError::Unreadable);
        }
        self.give_way_base()?;
        if all.is_empty() {
            self.base.remove().map(|()| 0)
        } else {
            self.base.save(all)
        }
    }

    /// A file not read whole is renamed, not lost, before another takes its
    /// place. Answers its new name, to be said by [`Self::say_kept`].
    pub(crate) fn give_way(path: &Path) -> std::io::Result<Option<PathBuf>> {
        if !path.exists() {
            return Ok(None);
        }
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
        Ok(Some(to))
    }

    pub(crate) fn say_kept(path: &Path, kept: Option<PathBuf>) {
        if let Some(to) = kept {
            eprintln!(
                "warning: {} could not be read whole; it is kept as {}",
                path.display(),
                to.display()
            );
        }
    }

    fn give_way_base(&mut self) -> Result<(), StateError> {
        if self.base_read != Read::Whole {
            let kept = Self::give_way(&self.base_path)?;
            Self::say_kept(&self.base_path, kept);
            self.base_read = Read::Whole;
        }
        Ok(())
    }

    /// The journal goes, its payments being in the full list; set aside if
    /// it was not read whole.
    fn drop_journal(&mut self) {
        if self.journal_read != Read::Whole {
            let Ok(kept) = Self::give_way(&self.journal) else {
                // Left where it is; written after its end, never over it.
                self.len = None;
                return;
            };
            Self::say_kept(&self.journal, kept);
            self.journal_read = Read::Whole;
        }
        // Not removed (open elsewhere on Windows): it only repeats the list,
        // and the next append cuts it back to nothing.
        let _ = std::fs::remove_file(&self.journal);
        self.len = Some(0);
    }

    /// The full list as a journal begun again, swapped in by a rename.
    fn restart_journal(&mut self, all: &[Transaction]) -> Result<(), StateError> {
        let data = records(&self.key, all);
        let mut tmp = self.journal.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let write = || -> std::io::Result<()> {
            let mut f = create_private_temp(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()
        };
        #[cfg(test)]
        if self.full {
            return Err(StateError::Unreadable);
        }
        let swapped = write().and_then(|()| {
            let kept = if self.journal_read == Read::Whole {
                None
            } else {
                Self::give_way(&self.journal)?
            };
            #[cfg(test)]
            if self.no_swap {
                std::fs::remove_file(&tmp)?;
            }
            if let Err(e) = std::fs::rename(&tmp, &self.journal) {
                // Back under its name: what could be read of it still counts.
                if let Some(kept) = kept {
                    let _ = std::fs::rename(kept, &self.journal);
                }
                return Err(e);
            }
            Self::say_kept(&self.journal, kept);
            Ok(())
        });
        if let Err(e) = swapped {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        self.sync_folder();
        self.journal_read = Read::Whole;
        self.len = Some(data.len() as u64);
        self.list_len = data.len() as u64;
        self.list_in_journal = data.len() as u64;
        Ok(())
    }

    fn append(&mut self, new: &[Transaction]) -> Result<(), StateError> {
        if new.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if self.refused {
            return Err(StateError::Unreadable);
        }
        let data = records(&self.key, new);
        let created = !self.journal.exists();
        let mut f = if created {
            create_private_temp(&self.journal)?
        } else {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&self.journal)?
        };
        let found = f.metadata()?.len();
        let at = match self.len {
            // What a failed write of ours left past the end goes.
            Some(n) if n <= found => n,
            // Cut or removed behind our back: the list is written again.
            Some(_) => {
                self.owed = true;
                found
            }
            // Not ours yet: after whatever is there.
            None => found,
        };
        let written = f
            .set_len(at)
            .and_then(|()| f.seek(SeekFrom::Start(at)).map(|_| ()))
            .and_then(|()| f.write_all(&data))
            .and_then(|()| f.sync_all());
        if let Err(e) = written {
            self.len = Some(at);
            let _ = f.set_len(at);
            return Err(e.into());
        }
        drop(f);
        if created {
            self.sync_folder();
        }
        self.len = Some(at + data.len() as u64);
        Ok(())
    }

    /// One line a minute at most.
    fn log(&mut self, now: Instant, what: &str, e: &StateError) {
        let quiet = self
            .logged_at
            .is_some_and(|t| now.saturating_duration_since(t) < LOG_EVERY);
        if !quiet {
            self.logged_at = Some(now);
            eprintln!("warning: {what} of this wallet not written, tried again later: {e}");
        }
    }

    /// The folder's own entries on disk: a file created, renamed or removed
    /// in it. Nothing to do on Windows.
    fn sync_folder(&self) {
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(&self.folder) {
            let _ = d.sync_all();
        }
        #[cfg(not(unix))]
        let _ = &self.folder;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amount::Amount;
    use crate::sig::SchemeId;
    use crate::tx::{OutPoint, TxIn, TxOut, Witness};

    const KEY: [u8; 32] = [7; 32];

    struct Folder(PathBuf);
    impl Folder {
        fn new(name: &str) -> Folder {
            let d = std::env::temp_dir().join(format!("q21-own-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Folder(d)
        }
        fn base(&self) -> PathBuf {
            self.0.join("own-sends.dat")
        }
        fn log(&self) -> PathBuf {
            self.0.join("own-sends.log")
        }
        fn open(&self) -> OwnSends {
            OwnSends::new(&self.base(), &self.log(), KEY)
        }
        fn aside(&self, which: &str, n: u32) -> PathBuf {
            self.0.join(format!("own-sends.{which}.unread-{n}"))
        }
        /// What a start reads: the order and the number of warnings.
        fn read(&self) -> (Vec<Hash256>, usize) {
            let (txs, warnings) = self.open().load();
            (ids(&txs), warnings.len())
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn len(p: &Path) -> u64 {
        std::fs::metadata(p).map_or(0, |m| m.len())
    }

    fn ids(txs: &[Transaction]) -> Vec<Hash256> {
        txs.iter().map(|t| t.txid()).collect()
    }

    /// `n` payments of the size of an ML-DSA one, each spending the one
    /// before.
    fn chain(n: u64, seed: u64) -> Vec<Transaction> {
        let mut prev = Hash256([seed as u8; 32]);
        (0..n)
            .map(|k| {
                let tx = Transaction {
                    version: 1,
                    inputs: vec![TxIn {
                        prev_out: OutPoint {
                            txid: prev,
                            index: 0,
                        },
                        witness: Witness {
                            pubkey: vec![1; 2_592],
                            signature: vec![2; 4_627],
                        },
                        sequence: u32::MAX,
                    }],
                    outputs: vec![TxOut {
                        value: Amount::from_units(10_000),
                        scheme: SchemeId::MlDsa87,
                        pubkey_hash: Hash256([3; 32]),
                    }],
                    lock_time: seed * 1_000_000 + k,
                };
                prev = tx.txid();
                tx
            })
            .collect()
    }

    /// Whatever is pending, a send writes its own payment and nothing more.
    /// Every send rewrote the full list: 34 MB each with 4,500 pending.
    #[test]
    fn a_send_writes_its_own_payment_only() {
        let d = Folder::new("bounded");
        let all = chain(1_050, 1);
        let mut s = d.open();
        assert!(!s.write(Some(all[..1_000].to_vec()), Vec::new()));
        let base = len(&d.base());
        assert!(base > 7_000_000);
        for tx in &all[1_000..] {
            let before = len(&d.log());
            assert!(!s.write(None, vec![tx.clone()]));
            let one = tx.encode().len() as u64 + (HEAD + SEAL) as u64;
            assert_eq!(len(&d.log()) - before, one);
            assert_eq!(len(&d.base()), base, "the list was written again");
        }
        assert_eq!(d.read(), (ids(&all), 0));
    }

    /// The journal asks for the full list once it is longer than it, and
    /// than four mebibytes: over many sends, a few times what they weigh is
    /// written. Folded in, it goes; a payment accepted after the list was
    /// taken stays.
    #[test]
    fn the_journal_is_folded_into_the_list() {
        let d = Folder::new("folded");
        let all = chain(1_800, 2);
        let mut s = d.open();
        let (mut want, mut lists, mut written) = (false, 0, 0);
        for (i, tx) in all.iter().enumerate() {
            let list = want.then(|| all[..i].to_vec());
            let before = len(&d.log());
            let folding = list.is_some();
            want = s.write(list, vec![tx.clone()]);
            if folding {
                lists += 1;
                written += len(&d.base());
                assert!(!d.log().exists());
            } else {
                written += len(&d.log()) - before;
            }
        }
        assert_eq!(lists, 2, "at 4 MiB, then once doubled");
        assert!(written < 3 * 1_800 * 7_400, "{written}");
        assert_eq!(d.read(), (ids(&all), 0));
        // Nothing pending: nothing left.
        s.write(Some(Vec::new()), Vec::new());
        assert!(!d.base().exists() && !d.log().exists());
        assert_eq!(d.read(), (Vec::new(), 0));
    }

    /// Cut anywhere in its last record, the journal gives back every payment
    /// before it, and the next one is found past the debris.
    #[test]
    fn a_cut_tail_costs_only_what_was_never_answered() {
        let d = Folder::new("torn");
        let all = chain(4, 3);
        d.open().write(None, all[..2].to_vec());
        let two = len(&d.log());
        d.open().write(None, vec![all[2].clone()]);
        let whole = std::fs::read(d.log()).unwrap();
        for cut in [two + 1, two + 10, two + 500, whole.len() as u64 - 1] {
            std::fs::write(d.log(), &whole[..cut as usize]).unwrap();
            assert_eq!(d.read(), (ids(&all[..2]), 1), "cut at {cut}");
            d.open().write(None, vec![all[3].clone()]);
            let kept = [ids(&all[..2]), ids(&all[3..])].concat();
            assert_eq!(d.read(), (kept, 1), "cut at {cut}");
        }
    }

    /// Whatever is damaged in a record, its mark, its length, its body or its
    /// seal, or a whole stretch of the file: that record alone is lost, and
    /// all those after it are read.
    #[test]
    fn a_damaged_stretch_hides_nothing_after_it() {
        let d = Folder::new("flipped");
        let all = chain(6, 4);
        d.open().write(None, all.clone());
        let good = std::fs::read(d.log()).unwrap();
        let one = good.len() / 6;
        let without = |a: usize, b: usize| [ids(&all[..a]), ids(&all[b..])].concat();
        // Its mark, each byte of its length, its body, its seal.
        for at in [0, 3, 8, 9, 10, 11, 12, one / 2, one - 1] {
            for flip in [1u8, 0x80] {
                let mut bytes = good.clone();
                bytes[2 * one + at] ^= flip;
                std::fs::write(d.log(), &bytes).unwrap();
                assert_eq!(d.read(), (without(2, 3), 1), "byte {at}");
            }
        }
        // A hole of zeros, as a power cut leaves on some disks: from the
        // middle of the second record into the fourth.
        let mut bytes = good.clone();
        bytes[one + one / 2..3 * one + 5].fill(0);
        std::fs::write(d.log(), &bytes).unwrap();
        assert_eq!(d.read(), (without(1, 4), 1));
        // Marks planted all over a large file: read in a bounded time.
        let mut bytes: Vec<u8> = Vec::new();
        while bytes.len() < 3_000_000 {
            bytes.extend(MARK);
            bytes.extend(1_000_000u32.to_le_bytes());
        }
        let since = Instant::now();
        assert!(read_records(&KEY, &bytes).txs.is_empty());
        assert!(since.elapsed() < Duration::from_secs(20));
        // Sealed under another key: nothing is read, and it is kept.
        let mut other = OwnSends::new(&d.0.join("none"), &d.log(), [8; 32]);
        std::fs::write(d.log(), &good).unwrap();
        let (txs, warnings) = other.load();
        assert!(txs.is_empty() && warnings.len() == 1);
        other.write(Some(Vec::new()), Vec::new());
        assert_eq!(std::fs::read(d.aside("log", 1)).unwrap(), good);
    }

    /// A file not read whole is renamed, never written over nor removed, be
    /// it by the full list or because nothing is pending; eight are kept.
    #[test]
    fn what_cannot_be_read_is_kept_aside() {
        let all = chain(3, 10);
        for pending in [&all[..], &[]] {
            let d = Folder::new("aside");
            let mut s = d.open();
            s.write(Some(all[..1].to_vec()), Vec::new());
            s.write(None, all[1..].to_vec());
            let (mut base, mut log) = (
                std::fs::read(d.base()).unwrap(),
                std::fs::read(d.log()).unwrap(),
            );
            base[100] ^= 1;
            log.truncate(log.len() - 1);
            std::fs::write(d.base(), &base).unwrap();
            std::fs::write(d.log(), &log).unwrap();
            // As a start does.
            let mut s = d.open();
            assert_eq!(s.load().1.len(), 2);
            s.write(Some(pending.to_vec()), Vec::new());
            assert_eq!(std::fs::read(d.aside("dat", 1)).unwrap(), base);
            assert_eq!(std::fs::read(d.aside("log", 1)).unwrap(), log);
            assert_eq!(d.read(), (ids(pending), 0));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode();
                assert_eq!(mode(&d.aside("log", 1)) & 0o777, 0o600);
            }
            // Read whole, they give way as usual.
            s.write(Some(all.clone()), Vec::new());
            assert!(!d.aside("dat", 2).exists() && !d.aside("log", 2).exists());
            for _ in 0..UNREAD_MAX + 3 {
                std::fs::write(d.log(), b"debris").unwrap();
                d.open().write(Some(all.clone()), Vec::new());
            }
            assert!(d.aside("log", UNREAD_MAX).exists());
            assert!(!d.aside("log", UNREAD_MAX + 1).exists());
        }
        // Written without having been read first: read then.
        let d = Folder::new("aside-unread");
        std::fs::write(d.base(), b"not a list").unwrap();
        d.open().write(Some(all.clone()), Vec::new());
        assert_eq!(std::fs::read(d.aside("dat", 1)).unwrap(), b"not a list");
    }

    /// Either file alone, both with the same payments (a crash between the
    /// two steps of a folding), an empty journal, a list no longer readable.
    #[test]
    fn each_file_is_read_whatever_the_other_is() {
        let d = Folder::new("alone");
        let all = chain(6, 5);
        assert_eq!(d.read(), (Vec::new(), 0));
        d.open().write(None, all[..4].to_vec());
        assert!(!d.base().exists());
        assert_eq!(d.read(), (ids(&all[..4]), 0), "no list");
        let journal = std::fs::read(d.log()).unwrap();
        d.open().write(Some(all.clone()), Vec::new());
        assert!(!d.log().exists());
        assert_eq!(d.read(), (ids(&all), 0), "no journal");
        std::fs::write(d.log(), &journal).unwrap();
        assert_eq!(d.read(), (ids(&all), 0), "both");
        std::fs::write(d.log(), b"").unwrap();
        assert_eq!(d.read(), (ids(&all), 0), "empty journal");
        std::fs::write(d.log(), &journal).unwrap();
        let mut bytes = std::fs::read(d.base()).unwrap();
        bytes[100] ^= 1;
        std::fs::write(d.base(), &bytes).unwrap();
        assert_eq!(d.read(), (ids(&all[..4]), 1), "damaged list");
    }

    /// A payment put back by a reorganization is written after its child:
    /// the parent is read first all the same.
    #[test]
    fn a_parent_is_read_before_its_child() {
        let d = Folder::new("order");
        let all = chain(4, 6);
        let mut s = d.open();
        s.write(None, vec![all[3].clone(), all[1].clone()]);
        s.write(None, vec![all[2].clone(), all[0].clone()]);
        assert_eq!(d.read(), (ids(&all), 0));
    }

    /// A payment that could not be written goes to disk before the next one,
    /// once, in order: a child never without its parent.
    #[test]
    fn a_failed_payment_is_written_before_the_next() {
        let all = chain(5, 7);
        // With the journal alone, then through the full list.
        for list in [false, true] {
            let d = Folder::new("unwritten");
            let mut s = d.open();
            s.write(None, all[..1].to_vec());
            (s.refused, s.full) = (true, true);
            s.write(None, vec![all[1].clone()]);
            assert!(s.owed && s.retry_at.is_some(), "the list is wanted");
            s.write(list.then(|| all[..3].to_vec()), vec![all[2].clone()]);
            assert_eq!(d.read(), (ids(&all[..1]), 0));
            // Room again for a record, not for the list.
            s.refused = false;
            let whole = list.then(|| all[..4].to_vec());
            s.write(whole, vec![all[3].clone(), all[1].clone()]);
            assert_eq!(d.read(), (ids(&all[..4]), 0));
            s.write(None, vec![all[4].clone()]);
            assert_eq!(d.read(), (ids(&all), 0));
            let records = read_records(&KEY, &std::fs::read(d.log()).unwrap()).txs;
            assert_eq!(records.len(), 5, "each once");
        }
    }

    /// The full list cannot be written: it goes into the journal, begun
    /// again, and is asked for again after a while only, longer each time.
    #[test]
    fn a_list_that_cannot_be_written_goes_to_the_journal_and_waits() {
        let d = Folder::new("list-blocked");
        std::fs::create_dir(d.base()).unwrap();
        std::fs::write(d.base().join("x"), b"x").unwrap();
        // Read whole as far as it knows: a file is there, not to be renamed.
        let mut s = d.open();
        s.base_read = Read::Whole;
        s.journal_read = Read::Whole;
        let all = chain(6, 11);
        let t0 = Instant::now();
        s.write_at(None, all[..3].to_vec(), t0);
        let three = len(&d.log());
        // Swapped in, not appended: the first payment left the pool.
        assert!(!s.write_at(Some(all[1..4].to_vec()), vec![all[3].clone()], t0));
        assert_eq!(len(&d.log()), three);
        assert_eq!(d.open().load().0, all[1..4]);
        // Safe there, the list is owed to its own file all the same: said,
        // and asked for again after a while.
        assert!(s.owed && s.logged_at == Some(t0));
        assert!(!s.write_at(None, Vec::new(), t0 + RETRY_FIRST / 2));
        assert!(s.write_at(None, Vec::new(), t0 + RETRY_FIRST));
        // Within the minute, a stop says it again; a send does not.
        let soon = t0 + Duration::from_secs(1);
        s.write_at(Some(all[1..4].to_vec()), vec![all[3].clone()], soon);
        assert_eq!(s.logged_at, Some(t0));
        s.write_at(Some(all[1..4].to_vec()), Vec::new(), soon);
        assert_eq!(s.logged_at, Some(soon));
        // Nothing can be replaced any more, only appended.
        std::fs::create_dir(d.0.join("own-sends.log.tmp")).unwrap();
        std::fs::write(d.0.join("own-sends.log.tmp/x"), b"x").unwrap();
        s.owed = true;
        s.retry_at = None;
        s.wait = RETRY_FIRST;
        let mut now = t0;
        for wait in [30, 60, 120, 240, 480, 600, 600] {
            let list = Some(all[1..5].to_vec());
            assert!(!s.write_at(list, vec![all[4].clone()], now));
            let sec = Duration::from_secs(1);
            assert!(!s.write_at(None, vec![all[5].clone()], now + sec));
            assert!(!s.write_at(None, Vec::new(), now + sec * (wait - 1)));
            assert!(s.write_at(None, Vec::new(), now + sec * wait), "{wait}");
            now += sec * wait;
        }
        assert_eq!(d.open().load().0, all[1..]);
        // Written at last: nothing is owed.
        std::fs::remove_dir_all(d.base()).unwrap();
        assert!(!s.write_at(Some(all.clone()), Vec::new(), now));
        assert!(!s.write_at(None, Vec::new(), now + RETRY_LAST));
        assert_eq!(d.read(), (ids(&all), 0));
        assert!(!d.log().exists());
    }

    /// A full list taken before the last payments were accepted: they are
    /// written with it, or kept when nothing can be written, never dropped.
    #[test]
    fn a_payment_newer_than_the_list_is_never_dropped() {
        let d = Folder::new("newer");
        let all = chain(5, 13);
        let mut s = d.open();
        s.write(Some(all[..1].to_vec()), all[..2].to_vec());
        assert_eq!(d.read(), (ids(&all[..2]), 0), "written with the list");
        (s.refused, s.full) = (true, true);
        s.write(Some(all[..3].to_vec()), all[2..4].to_vec());
        assert_eq!(d.read(), (ids(&all[..2]), 0));
        s.refused = false;
        s.write(None, vec![all[4].clone()]);
        assert_eq!(d.read(), (ids(&all), 0));
    }

    /// A file that cannot be read for a moment is read again, not set aside;
    /// one whose content is bad is not read again.
    #[test]
    fn a_passing_failure_to_read_is_tried_again() {
        let all = chain(3, 14);
        for which in ["dat", "log"] {
            let d = Folder::new("passing");
            let mut s = d.open();
            s.write(Some(all[..2].to_vec()), Vec::new());
            s.write(None, all[2..].to_vec());
            let path = d.0.join(format!("own-sends.{which}"));
            let away = d.0.join("away");
            std::fs::rename(&path, &away).unwrap();
            std::fs::create_dir(&path).unwrap();
            let mut s = d.open();
            s.repair = Some(Box::new(move || {
                std::fs::remove_dir(&path).unwrap();
                std::fs::rename(&away, &path).unwrap();
            }));
            let (txs, warnings) = s.load();
            assert_eq!((ids(&txs), warnings.len()), (ids(&all), 0), "{which}");
            s.write(Some(txs), Vec::new());
            assert!(!d.aside(which, 1).exists());
        }
        let d = Folder::new("bad-content");
        std::fs::write(d.base(), b"not a list, at any time").unwrap();
        let mut s = d.open();
        s.repair = Some(Box::new(|| ()));
        assert_eq!(s.load().1.len(), 1);
        assert!(s.repair.is_some(), "read again");
    }

    /// A damaged journal set aside for one begun again that then could not
    /// take its place comes back under its name.
    #[test]
    fn a_journal_set_aside_for_nothing_comes_back() {
        let d = Folder::new("back");
        let all = chain(4, 15);
        d.open().write(None, all[..3].to_vec());
        let mut bytes = std::fs::read(d.log()).unwrap();
        let end = bytes.len() - 1;
        bytes[end] ^= 1;
        std::fs::write(d.log(), &bytes).unwrap();
        std::fs::create_dir(d.base()).unwrap();
        std::fs::write(d.base().join("x"), b"x").unwrap();
        let mut s = d.open();
        s.load();
        // The list cannot be written, and its journal cannot be swapped in.
        s.base_read = Read::Whole;
        s.no_swap = true;
        s.write(Some(all.clone()), Vec::new());
        assert_eq!(std::fs::read(d.log()).unwrap(), bytes);
        assert!(!d.aside("log", 1).exists());
        s.write(None, vec![all[3].clone()]);
        let kept = [ids(&all[..2]), ids(&all[3..])].concat();
        assert_eq!(d.read().0, kept);
        // Swapped in at last, the damaged one is aside.
        s.no_swap = false;
        s.write(Some(all.clone()), Vec::new());
        assert_eq!(d.read().0, ids(&all));
        assert!(d.aside("log", 1).exists());
    }

    /// The journal can be read but not written: the payment is on disk all
    /// the same, in the full list, when its sender gets its answer.
    #[test]
    fn a_payment_the_journal_refuses_goes_to_the_list() {
        let d = Folder::new("refused");
        let all = chain(4, 12);
        let mut s = d.open();
        s.write(Some(all[..1].to_vec()), Vec::new());
        s.write(None, vec![all[1].clone()]);
        s.refused = true;
        assert!(s.write(None, vec![all[2].clone()]));
        assert_eq!(d.read(), (ids(&all[..3]), 0));
        s.refused = false;
        s.write(None, vec![all[3].clone()]);
        assert_eq!(d.read(), (ids(&all), 0));
    }

    /// The journal cut or removed behind the node's back: the full list is
    /// asked for.
    #[test]
    fn a_journal_that_shrank_asks_for_the_list() {
        let d = Folder::new("shrank");
        let all = chain(4, 8);
        let mut s = d.open();
        assert!(!s.write(None, all[..3].to_vec()));
        std::fs::remove_file(d.log()).unwrap();
        assert!(s.write(None, vec![all[3].clone()]));
        assert_eq!(d.read(), (ids(&all[3..]), 0));
    }

    /// Private from its creation, like every file of the folder.
    #[cfg(unix)]
    #[test]
    fn the_journal_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = Folder::new("private");
        d.open().write(None, chain(1, 9));
        let mode = std::fs::metadata(d.log()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// Payments accepted by many threads at once, the full list asked for
    /// over and over: each one is on disk when its sender gets its answer,
    /// and at the end the files hold them all, parents first.
    #[cfg(feature = "mldsa")]
    #[test]
    fn concurrent_sends_and_foldings_lose_nothing() {
        use crate::address::Network;
        use crate::chain::{genesis_block, Chain, GENESIS_TIME};
        use crate::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS};
        use crate::mempool::{writing_after_unlock, Mempool};
        use crate::wallet::Wallet;
        use std::sync::{Arc, Mutex};
        const NETWORK: Network = Network::Regtest;
        const THREADS: u64 = 6;
        let mut wallets: Vec<Wallet> = (0..THREADS)
            .map(|k| {
                Wallet::from_seed_scheme([0xa0 + k as u8; 32], NETWORK, SchemeId::MlDsa87).unwrap()
            })
            .collect();
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        // The first rewards are small.
        for i in 0..20 * THREADS + COINBASE_MATURITY {
            let to = wallets[(i % THREADS) as usize].new_address();
            let t = GENESIS_TIME + (i + 1) * TARGET_BLOCK_SECS;
            let b = c.mine_block(to.hash, to.scheme, &[], t, 5_000_000).unwrap();
            c.connect(&b, t + 1).unwrap();
        }
        let d = Folder::new("race");
        let answered: Arc<Mutex<HashSet<Hash256>>> = Arc::default();
        let on_disk: Arc<Mutex<HashSet<Hash256>>> = Arc::default();
        let mut m = Mempool::new();
        {
            let (mut s, mut reader) = (d.open(), d.open());
            let (answered, on_disk) = (answered.clone(), on_disk.clone());
            let mut calls = 0;
            m.set_local_sink(Box::new(move |all, new| {
                let want = s.write(all, new);
                // Nothing answered is ever missing from the disk.
                let held: HashSet<Hash256> = ids(&reader.load().0).into_iter().collect();
                assert!(answered.lock().unwrap().is_subset(&held));
                *on_disk.lock().unwrap() = held;
                calls += 1;
                want || calls % 3 == 0
            }));
        }
        let (coins, height) = (Arc::new(c.utxo.clone()), c.height());
        let pool = Arc::new(Mutex::new(m));
        let threads: Vec<_> = wallets
            .into_iter()
            .map(|mut w| {
                let (coins, pool) = (coins.clone(), pool.clone());
                let (answered, on_disk) = (answered.clone(), on_disk.clone());
                std::thread::spawn(move || {
                    let to = w.new_address();
                    for _ in 0..12 {
                        let id = writing_after_unlock(|| {
                            let mut m = pool.lock().unwrap();
                            let pending = m.unspent_created(&|o| w.owns_output(o));
                            let p = w
                                .prepare_spend_avoiding(
                                    &coins,
                                    height,
                                    &[(to, Amount::from_units(10_000))],
                                    Amount::from_units(1_000),
                                    &|o| m.spends(o),
                                    &pending,
                                )
                                .unwrap();
                            let tx = w.sign_spend(&m.view(&coins), p).unwrap();
                            m.accept_local(&tx, &coins, NETWORK, height).unwrap()
                        });
                        assert!(on_disk.lock().unwrap().contains(&id), "answered too soon");
                        answered.lock().unwrap().insert(id);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let saved = d.open().load().0;
        assert_eq!(saved.len(), 12 * THREADS as usize);
        let mut again = Mempool::new();
        assert_eq!(
            again.restore_saved(&saved, &|_| true, &coins, NETWORK, height),
            saved.len(),
            "a child before its parent"
        );
    }
}
