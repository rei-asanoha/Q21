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
//! Every record carries its own seal, so a damaged one costs itself alone.
//! What is read back is never taken at its word: it goes through
//! `Mempool::accept` again.

use crate::hash::Hash256;
use crate::state::{create_private_temp, MempoolStore, StateError};
use crate::tx::Transaction;
use std::collections::{HashMap, HashSet};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Size below which the journal is never folded into the full list.
pub const JOURNAL_MIN: u64 = 4 * 1024 * 1024;

/// Separates the seals of the journal from every other use of the key, and
/// names its format: a record is the length of the transaction (four bytes,
/// little-endian), the transaction, and the seal of both.
const DOMAIN: &[u8] = b"Q21-OWN-SENDS-JOURNAL-v1";

const SEAL: usize = 32;

/// What the journal holds.
#[derive(Default)]
struct Journal {
    txs: Vec<Transaction>,
    /// Where the next record goes: after the last one whose length can be
    /// followed. Beyond it, a tail cut by a crash.
    end: u64,
    /// Records skipped, their seal not matching.
    damaged: usize,
    /// Is there anything past `end`?
    torn: bool,
}

/// The two files. One value per folder and per process: it knows how long
/// the journal it wrote is.
pub struct OwnSends {
    base: MempoolStore,
    journal: PathBuf,
    folder: PathBuf,
    key: [u8; 32],
    /// Length of the journal up to its last whole record; `None` when not
    /// known (at the start, after a failed write): read back then.
    len: Option<u64>,
    /// Length of the full list as last written.
    base_len: u64,
}

fn seal(key: &[u8; 32], record: &[u8]) -> [u8; 32] {
    crate::kdf::hmac_sha256(key, &[DOMAIN, record].concat())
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
            base: MempoolStore::new(base, key),
            journal: journal.to_path_buf(),
            folder: base.parent().unwrap_or(Path::new(".")).to_path_buf(),
            key,
            len: None,
            base_len: std::fs::metadata(base).map_or(0, |m| m.len()),
        }
    }

    /// The payments on disk, each once, in the order they were accepted:
    /// parents before children. What cannot be read is reported and skipped;
    /// it never hides the rest.
    pub fn load(&self) -> (Vec<Transaction>, Vec<String>) {
        let (txs, warnings, _, _) = self.read();
        (txs, warnings)
    }

    /// [`Self::load`], and whether the full list and the journal could be
    /// read: a file that cannot be read now may be read later, and must not
    /// give way to less than it holds.
    fn read(&self) -> (Vec<Transaction>, Vec<String>, bool, bool) {
        let (mut base_read, mut journal_read) = (true, true);
        let mut warnings = Vec::new();
        let mut txs = Vec::new();
        if self.base.exists() {
            match self.base.load() {
                Ok(v) => txs = v,
                Err(e) => {
                    base_read = false;
                    warnings.push(format!("pending payments of this wallet ignored ({e})"));
                }
            }
        }
        match self.read_journal() {
            Ok(j) => {
                if j.damaged > 0 {
                    warnings.push(format!(
                        "{} damaged pending payment(s) of this wallet ignored",
                        j.damaged
                    ));
                }
                if j.torn {
                    warnings.push(
                        "the last pending payment of this wallet was cut while being written: \
                         ignored, those before it are kept"
                            .into(),
                    );
                }
                txs.extend(j.txs);
            }
            Err(e) => {
                journal_read = false;
                warnings.push(format!(
                    "latest pending payments of this wallet not read ({e})"
                ));
            }
        }
        let mut seen: HashSet<Hash256> = HashSet::new();
        txs.retain(|t| seen.insert(t.txid()));
        (parents_first(txs), warnings, base_read, journal_read)
    }

    /// Writes the payments just accepted, `new`, oldest first, and answers
    /// once they are on disk. `all` is the full list when the caller has it
    /// at hand: both files are then brought down to it (nothing pending: both
    /// are removed), and `new` is still written should that fail.
    ///
    /// Answers whether the next call should bring the full list: the journal
    /// has grown past it, or a write had to go around a failure. An error
    /// means `new` is not on disk; the full list brought next time holds it.
    pub fn write(
        &mut self,
        all: Option<Vec<Transaction>>,
        new: Vec<Transaction>,
    ) -> Result<bool, StateError> {
        if let Some(mut all) = all {
            let known: HashSet<Hash256> = all.iter().map(|t| t.txid()).collect();
            all.extend(new.iter().filter(|t| !known.contains(&t.txid())).cloned());
            return match self.rewrite(&all) {
                Ok(()) => Ok(false),
                Err(e) if new.is_empty() => Err(e),
                // No room for the whole list, perhaps, but for this one.
                Err(e) => self.append(&new).map(|()| true).map_err(|_| e),
            };
        }
        if new.is_empty() {
            return Ok(false);
        }
        let failure = match self.append(&new) {
            Ok(()) => return Ok(self.len.unwrap_or(0) > self.base_len.max(JOURNAL_MIN)),
            Err(e) => e,
        };
        // The journal cannot be written (locked, removed, disk full): the
        // full list, from what the disk holds.
        let (mut all, _, base_read, journal_read) = self.read();
        if !base_read {
            return Err(failure);
        }
        let known: HashSet<Hash256> = all.iter().map(|t| t.txid()).collect();
        all.extend(new.into_iter().filter(|t| !known.contains(&t.txid())));
        if journal_read {
            self.rewrite(&all)?;
        } else {
            // Not readable for now: left there, beside the list.
            self.base_len = self.base.save(&all)?;
            self.sync_folder();
        }
        Ok(true)
    }

    /// The full list in one file, then no journal.
    fn rewrite(&mut self, all: &[Transaction]) -> Result<(), StateError> {
        if all.is_empty() {
            self.base.remove()?;
            self.base_len = 0;
        } else {
            self.base_len = self.base.save(all)?;
        }
        // The list must be there for good before the journal goes.
        self.sync_folder();
        // Not removed (open elsewhere on Windows): it only repeats the list,
        // and the next append cuts it back to nothing.
        let _ = std::fs::remove_file(&self.journal);
        self.len = Some(0);
        Ok(())
    }

    fn append(&mut self, new: &[Transaction]) -> Result<(), StateError> {
        let at = match self.len {
            Some(n) => n,
            None => self.read_journal()?.end,
        };
        // Unknown until this write is whole: a failure leaves a cut tail.
        self.len = None;
        let mut data = Vec::new();
        for tx in new {
            let raw = tx.encode();
            let from = data.len();
            data.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            data.extend_from_slice(&raw);
            let seal = seal(&self.key, &data[from..]);
            data.extend_from_slice(&seal);
        }
        let created = !self.journal.exists();
        let mut f = if created {
            create_private_temp(&self.journal)?
        } else {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&self.journal)?
        };
        let found = f.metadata()?.len();
        if found < at {
            // Cut or replaced by someone else: what it held is gone.
            return Err(StateError::Unreadable);
        }
        if found > at {
            f.set_len(at)?;
        }
        f.seek(SeekFrom::Start(at))?;
        f.write_all(&data)?;
        f.sync_all()?;
        drop(f);
        if created {
            self.sync_folder();
        }
        self.len = Some(at + data.len() as u64);
        Ok(())
    }

    fn read_journal(&self) -> Result<Journal, StateError> {
        let data = match std::fs::read(&self.journal) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Journal::default()),
            Err(e) => return Err(e.into()),
        };
        let mut j = Journal::default();
        let mut at = 0;
        while let Some(head) = data.get(at..at + 4) {
            let len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
            if len > crate::consensus::MAX_BLOCK_SIZE {
                break;
            }
            let body = at + 4 + len;
            let Some(found) = data.get(body..body + SEAL) else {
                break;
            };
            let whole = crate::kdf::constant_time_eq(&seal(&self.key, &data[at..body]), found);
            match Transaction::decode(&data[at + 4..body]) {
                Ok(tx) if whole => j.txs.push(tx),
                _ => j.damaged += 1,
            }
            at = body + SEAL;
        }
        j.end = at as u64;
        j.torn = at < data.len();
        Ok(j)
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
        assert!(!s.write(Some(all[..1_000].to_vec()), Vec::new()).unwrap());
        let base = len(&d.base());
        assert!(base > 7_000_000);
        for tx in &all[1_000..] {
            let before = len(&d.log());
            assert!(!s.write(None, vec![tx.clone()]).unwrap());
            let one = tx.encode().len() as u64 + 36;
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
            want = s.write(list, vec![tx.clone()]).unwrap();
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
        s.write(Some(Vec::new()), Vec::new()).unwrap();
        assert!(!d.base().exists() && !d.log().exists());
        assert_eq!(d.read(), (Vec::new(), 0));
    }

    /// Cut anywhere in its last record, the journal gives back every payment
    /// before it, and the next one is written after them, not after the
    /// debris.
    #[test]
    fn a_cut_tail_costs_only_what_was_never_answered() {
        let d = Folder::new("torn");
        let all = chain(4, 3);
        d.open().write(None, all[..2].to_vec()).unwrap();
        let two = len(&d.log());
        d.open().write(None, vec![all[2].clone()]).unwrap();
        let whole = std::fs::read(d.log()).unwrap();
        for cut in [two + 1, two + 4, two + 500, whole.len() as u64 - 1] {
            std::fs::write(d.log(), &whole[..cut as usize]).unwrap();
            assert_eq!(d.read(), (ids(&all[..2]), 1), "cut at {cut}");
            d.open().write(None, vec![all[3].clone()]).unwrap();
            let kept = [ids(&all[..2]), ids(&all[3..])].concat();
            assert_eq!(d.read(), (kept, 0), "cut at {cut}");
        }
        // Followed by a length no transaction has.
        let mut bad = whole.clone();
        bad.extend([0xff; 40]);
        std::fs::write(d.log(), &bad).unwrap();
        assert_eq!(d.read(), (ids(&all[..3]), 1));
    }

    /// A byte flipped in a record costs that record; a journal sealed under
    /// another key gives nothing, and hides nothing.
    #[test]
    fn a_damaged_record_costs_itself_alone() {
        let d = Folder::new("flipped");
        let all = chain(5, 4);
        let mut s = d.open();
        s.write(Some(all[..1].to_vec()), Vec::new()).unwrap();
        s.write(None, all[1..].to_vec()).unwrap();
        let mut bytes = std::fs::read(d.log()).unwrap();
        let one = bytes.len() / 4;
        bytes[one + one / 2] ^= 1;
        std::fs::write(d.log(), &bytes).unwrap();
        let kept = [ids(&all[..2]), ids(&all[3..])].concat();
        assert_eq!(d.read(), (kept, 1));
        let other = OwnSends::new(&d.0.join("none"), &d.log(), [8; 32]);
        let (txs, warnings) = other.load();
        assert!(txs.is_empty() && warnings.len() == 1);
        // The journal of another folder beside a good list.
        OwnSends::new(&d.0.join("none"), &d.0.join("b.log"), [8; 32])
            .write(None, all[1..].to_vec())
            .unwrap();
        std::fs::rename(d.0.join("b.log"), d.log()).unwrap();
        assert_eq!(d.read(), (ids(&all[..1]), 1));
    }

    /// Either file alone, both with the same payments (a crash between the
    /// two steps of a folding), an empty journal, a list no longer readable.
    #[test]
    fn each_file_is_read_whatever_the_other_is() {
        let d = Folder::new("alone");
        let all = chain(6, 5);
        assert_eq!(d.read(), (Vec::new(), 0));
        d.open().write(None, all[..4].to_vec()).unwrap();
        assert!(!d.base().exists());
        assert_eq!(d.read(), (ids(&all[..4]), 0), "no list");
        let journal = std::fs::read(d.log()).unwrap();
        d.open().write(Some(all.clone()), Vec::new()).unwrap();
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
        s.write(None, vec![all[3].clone(), all[1].clone()]).unwrap();
        s.write(None, vec![all[2].clone(), all[0].clone()]).unwrap();
        assert_eq!(d.read(), (ids(&all), 0));
    }

    /// When the journal cannot be written, the payment goes to the full
    /// list with all that is on disk; when the full list cannot, to the
    /// journal. In both cases the full list is asked for again.
    #[test]
    fn a_write_that_fails_goes_to_the_other_file() {
        let d = Folder::new("journal-blocked");
        let all = chain(4, 7);
        let mut s = d.open();
        s.write(Some(all[..2].to_vec()), Vec::new()).unwrap();
        // A folder in its place: neither written nor read.
        std::fs::create_dir(d.log()).unwrap();
        assert!(s.write(None, vec![all[2].clone()]).unwrap());
        assert_eq!(d.read(), (ids(&all[..3]), 1));
        std::fs::remove_dir(d.log()).unwrap();
        assert!(!s.write(None, vec![all[3].clone()]).unwrap());
        assert_eq!(d.read(), (ids(&all), 0));

        let d = Folder::new("list-blocked");
        std::fs::create_dir(d.base()).unwrap();
        std::fs::write(d.base().join("x"), b"x").unwrap();
        let mut s = d.open();
        s.write(None, all[..2].to_vec()).unwrap();
        assert!(s
            .write(Some(all[..3].to_vec()), vec![all[2].clone()])
            .unwrap());
        assert_eq!(d.read(), (ids(&all[..3]), 1));
        assert!(!d.0.join("own-sends.tmp").exists(), "debris left");
    }

    /// The journal cut or removed behind the node's back: said, and the
    /// full list asked for, rather than a hole left in it.
    #[test]
    fn a_journal_that_shrank_is_not_written_past_its_end() {
        let d = Folder::new("shrank");
        let all = chain(4, 8);
        let mut s = d.open();
        s.write(None, all[..3].to_vec()).unwrap();
        std::fs::remove_file(d.log()).unwrap();
        assert!(s.write(None, vec![all[3].clone()]).unwrap());
        assert_eq!(d.read(), (ids(&all[3..]), 0));
    }

    /// Private from its creation, like every file of the folder.
    #[cfg(unix)]
    #[test]
    fn the_journal_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = Folder::new("private");
        d.open().write(None, chain(1, 9)).unwrap();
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
            let (mut s, reader) = (d.open(), d.open());
            let (answered, on_disk) = (answered.clone(), on_disk.clone());
            let mut calls = 0;
            m.set_local_sink(Box::new(move |all, new| {
                let want = s.write(all, new).unwrap();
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
