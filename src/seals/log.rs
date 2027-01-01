//! The file of the table of seals: `seals.log`, in the folder of the node.
//!
//! # What it is worth
//!
//! A seal lost is not money lost: the wallet it protects sends it again, and
//! so do the other nodes. The file saves asking for all of them at each
//! start, no more. So it never stops anything: a seal is kept and passed on
//! before it is written, the file is synced once a second at the most, and
//! when it cannot be written the node goes on without it, says so once, and
//! tries again every ten minutes.
//!
//! # What it holds
//!
//! Eight bytes that say what it is, then records, each the change of one
//! channel, added at the end:
//!
//! | Tag | The change | Bytes after the tag |
//! |---|---|---|
//! | 1 | an entry, whole | output 36, keys 64, starts 64, delay 2, value 8, and `k` 4, `x[k]` 32 for each side |
//! | 2 | a later state given up | a seal without its condition: 73 |
//! | 3 | the output is gone since a height | output 36, height 8 |
//! | 4 | the output is back | output 36 |
//! | 5 | the entry has left | output 36 |
//!
//! Each ends with the first four bytes of the SHA-256 of its tag and body.
//! Reading stops at the first record that does not check: a write that a
//! crash cut short, and all that may follow it. The table is then that of a
//! moment before.
//!
//! It is written again whole at the first write of each run, and when it is
//! twice the size of what the table holds: beside, synced, then renamed over
//! the old one. The table is not held during that time, only copied page by
//! page; what changes meanwhile is added after the pages. A record says what
//! *is*, not what to add, so one that repeats what a page already holds
//! changes nothing.
//!
//! A file of which nothing reads is somebody's, or a later version's: it is
//! renamed `seals.log.unread-1`, not written over.

use super::table::{lock, Table};
use super::{Entry, Seal, ENTRY_LEN, SHORT_LEN};
use crate::hash::Hash256;
use crate::own_sends::OwnSends;
use crate::ser::{ReadError, Reader, Writer};
use crate::sha256::sha256;
use crate::tx::OutPoint;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// The name of the file, in the folder of the node.
pub const FILE: &str = "seals.log";

/// The first bytes of the file. Another format will have others.
const MAGIC: &[u8; 8] = b"Q21SEAL1";

/// The file is written, and synced, once in that time at the most.
const EVERY: Duration = Duration::from_secs(1);
/// After a write that failed.
const RETRY: Duration = Duration::from_secs(600);
/// Below this size a file is not written again whole for being twice too
/// large: it would be, every few seals, for a table of a few channels.
const SMALL: u64 = 1 << 20;
/// How many entries are copied at a time, the table being held.
const PAGE: usize = 1_024;

const OUTPUT_LEN: usize = 36;
/// The tag before a record, and the checksum after it.
const AROUND: usize = 1 + 4;
const LARGEST: usize = OUTPUT_LEN + ENTRY_LEN;

/// One change of the table: what the file says of one channel.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Record {
    Entry(OutPoint, Box<Entry>),
    Later(Seal),
    Gone(OutPoint, u64),
    Back(OutPoint),
    Left(OutPoint),
}

/// The size in the file of a table of `entries`, `gone` of them without
/// their output.
pub(super) fn size(entries: usize, gone: usize) -> u64 {
    let each = |n: usize, body: usize| n as u64 * (AROUND + body) as u64;
    MAGIC.len() as u64 + each(entries, OUTPUT_LEN + ENTRY_LEN) + each(gone, OUTPUT_LEN + 8)
}

fn checksum(bytes: &[u8]) -> [u8; 4] {
    let h = sha256(bytes);
    [h[0], h[1], h[2], h[3]]
}

impl Record {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(AROUND + LARGEST);
        let output = |w: &mut Writer, tag: u8, o: &OutPoint| {
            w.u8(tag).bytes(o.txid.as_bytes()).u32(o.index);
        };
        match self {
            Record::Entry(o, entry) => {
                output(&mut w, 1, o);
                entry.write(&mut w);
            }
            Record::Later(seal) => {
                w.u8(2).bytes(&seal.encode()[..SHORT_LEN]);
            }
            Record::Gone(o, since) => {
                output(&mut w, 3, o);
                w.u64(*since);
            }
            Record::Back(o) => output(&mut w, 4, o),
            Record::Left(o) => output(&mut w, 5, o),
        }
        let sum = checksum(w.as_slice());
        w.bytes(&sum);
        w.finish()
    }

    /// The size of what follows a tag; `None`, no record has it.
    fn body(tag: u8) -> Option<usize> {
        match tag {
            1 => Some(OUTPUT_LEN + ENTRY_LEN),
            2 => Some(SHORT_LEN),
            3 => Some(OUTPUT_LEN + 8),
            4 | 5 => Some(OUTPUT_LEN),
            _ => None,
        }
    }

    fn decode(tag: u8, body: &[u8]) -> Result<Record, ReadError> {
        if tag == 2 {
            let seal = Seal::decode(body).map_err(|_| ReadError::InvalidValue)?;
            return Ok(Record::Later(seal));
        }
        let mut r = Reader::new(body);
        let o = OutPoint {
            txid: Hash256(r.array32()?),
            index: r.u32()?,
        };
        let record = match tag {
            1 => Record::Entry(o, Box::new(Entry::read(&mut r)?)),
            3 => Record::Gone(o, r.u64()?),
            4 => Record::Back(o),
            5 => Record::Left(o),
            _ => return Err(ReadError::InvalidValue),
        };
        r.expect_end()?;
        Ok(record)
    }
}

/// The records of a file, up to the first that does not check.
struct Records<R> {
    file: R,
    /// How many bytes were read whole and right.
    good: u64,
}

impl<R: Read> Records<R> {
    /// Nothing is read of a file that does not begin as this one does.
    fn new(mut file: R) -> Records<R> {
        let mut head = [0u8; MAGIC.len()];
        let ours = file.read_exact(&mut head).is_ok() && head == *MAGIC;
        let good = if ours { MAGIC.len() as u64 } else { 0 };
        Records { file, good }
    }
}

impl<R: Read> Iterator for Records<R> {
    type Item = Record;

    fn next(&mut self) -> Option<Record> {
        if self.good == 0 {
            return None;
        }
        let mut buf = [0u8; AROUND + LARGEST];
        self.file.read_exact(&mut buf[..1]).ok()?;
        let end = 1 + Record::body(buf[0])?;
        self.file.read_exact(&mut buf[1..end + 4]).ok()?;
        if checksum(&buf[..end]) != buf[end..end + 4] {
            return None;
        }
        let record = Record::decode(buf[0], &buf[1..end]).ok()?;
        self.good += (end + 4) as u64;
        Some(record)
    }
}

/// The file, and what this run knows of it.
pub struct Log {
    path: PathBuf,
    /// Its size, as last written or read by this run; 0, there is none.
    len: u64,
    /// To be written again whole before anything is added to it.
    whole: bool,
    /// There is something under that name of which nothing reads.
    unread: bool,
    /// No write before that time.
    next: Option<Instant>,
    /// The last write failed, and it was said.
    failing: bool,
    /// When this run last wrote it.
    written: Option<SystemTime>,
    #[cfg(test)]
    trial: Trial,
}

impl Log {
    /// The file at `path` and the table it tells, of at most `limit`
    /// entries. Never an error: what does not read is not there. Nothing is
    /// written or renamed yet.
    pub fn open(path: &Path, limit: usize) -> (Log, Table) {
        let found = match std::fs::metadata(path) {
            Ok(m) if m.is_file() => Some(m.len()),
            // Not a file: a folder is of no length on Windows, and would be
            // taken for an empty file, which nothing sets aside.
            Ok(_) => Some(u64::MAX),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            // Something is there, that cannot even be looked at.
            Err(_) => Some(u64::MAX),
        };
        let mut good = 0;
        // This program writes the file again whole at twice what lives: one of
        // four times the largest table is not its own, and is not read.
        let most = 4 * size(limit, limit) + SMALL;
        let small = found.is_some_and(|n| n <= most);
        let table = match File::open(path) {
            Ok(file) if small => {
                let mut records = Records::new(BufReader::with_capacity(1 << 16, file));
                let table = Table::read(limit, records.by_ref());
                good = records.good;
                table
            }
            _ => Table::new(limit),
        };
        // Its first bytes alone are a whole file, of an empty table.
        let header = MAGIC.len() as u64;
        let unread = found.is_some_and(|n| n != good && good <= header);
        if !unread && found.is_some_and(|n| n > good) {
            eprintln!(
                "warning: {} is read up to byte {good} only; the seals after it will come again from the network",
                path.display()
            );
        }
        let log = Log {
            path: path.to_owned(),
            len: good,
            whole: found.is_some(),
            unread,
            next: None,
            failing: false,
            written: None,
            #[cfg(test)]
            trial: Trial::default(),
        };
        (log, table)
    }

    /// The size of the file, as far as this run knows.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// When this run last wrote it.
    pub fn written(&self) -> Option<SystemTime> {
        self.written
    }

    /// The last write of a run: whatever the time.
    pub fn close(mut self, table: &Mutex<Table>) {
        self.next = None;
        self.tend(table, Instant::now());
    }

    /// Writes what the table has learned, if a second has passed since the
    /// last write, or ten minutes since one that failed. To be called often,
    /// by one thread that nothing waits for, and which does not hold the
    /// table: it is taken here, for a moment at a time.
    pub fn tend(&mut self, table: &Mutex<Table>, now: Instant) {
        if self.next.is_some_and(|at| now < at) {
            return;
        }
        let wait = match self.write(table) {
            Ok(false) => return,
            Ok(true) => {
                if self.failing {
                    eprintln!("{} is written again", self.path.display());
                }
                self.failing = false;
                self.written = Some(SystemTime::now());
                EVERY
            }
            Err(e) => {
                self.whole = true;
                if !self.failing {
                    eprintln!(
                        "warning: {} not written, the node goes on without it and tries again every ten minutes: {e}",
                        self.path.display()
                    );
                }
                self.failing = true;
                RETRY
            }
        };
        self.next = now.checked_add(wait);
    }

    /// Tells whether anything had to be written.
    fn write(&mut self, table: &Mutex<Table>) -> io::Result<bool> {
        let (records, all, size) = {
            let mut table = lock(table);
            let (records, all) = table.changes();
            (records, all, table.size())
        };
        if self.whole || !all {
            return self.rewrite(table).map(|()| true);
        }
        if records.is_empty() {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        for record in &records {
            bytes.extend(record.encode());
        }
        let grown = self.len + bytes.len() as u64;
        let large = grown > SMALL && grown > 2 * size;
        if large || !self.append(&bytes)? {
            self.rewrite(table)?;
        }
        Ok(true)
    }

    /// Adds to the end of the file; `false`, and nothing done, if it is no
    /// longer the one this run has written.
    fn append(&mut self, bytes: &[u8]) -> io::Result<bool> {
        let mut file = match std::fs::OpenOptions::new().append(true).open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        if file.metadata()?.len() != self.len {
            return Ok(false);
        }
        self.did("append");
        self.put(&mut file, bytes)?;
        self.sync(&file)?;
        self.len += bytes.len() as u64;
        Ok(true)
    }

    /// The whole table, in a file beside that takes the place of this one.
    /// The changes not told yet were just taken from it: what it learns from
    /// here on is told after the pages.
    fn rewrite(&mut self, table: &Mutex<Table>) -> io::Result<()> {
        let mut beside = self.path.as_os_str().to_owned();
        beside.push(".tmp");
        let beside = PathBuf::from(beside);
        let written = self.write_beside(&beside, table);
        if written.is_err() {
            // What a full disk let through is room for others.
            let _ = std::fs::remove_file(&beside);
        }
        written
    }

    fn write_beside(&mut self, beside: &Path, table: &Mutex<Table>) -> io::Result<()> {
        self.did("beside");
        let mut file = File::create(beside)?;
        let mut bytes = MAGIC.to_vec();
        let mut len = 0;
        let mut after = None;
        loop {
            let page = lock(table).page(after, PAGE);
            for record in &page {
                bytes.extend(record.encode());
                if let Record::Entry(o, _) = record {
                    after = Some(*o);
                }
            }
            self.put(&mut file, &bytes)?;
            len += bytes.len() as u64;
            bytes.clear();
            if page.is_empty() {
                break;
            }
            #[cfg(test)]
            self.between(table);
        }
        let (records, all) = lock(table).changes();
        for record in &records {
            bytes.extend(record.encode());
        }
        self.put(&mut file, &bytes)?;
        len += bytes.len() as u64;
        self.sync(&file)?;
        drop(file);
        if self.unread {
            let kept = OwnSends::give_way(&self.path)?;
            OwnSends::say_kept(&self.path, kept);
            self.unread = false;
        }
        self.did("rename");
        std::fs::rename(beside, &self.path)?;
        // The new name itself on the disk; not a thing on Windows.
        #[cfg(unix)]
        if let Some(folder) = self.path.parent() {
            if let Ok(folder) = File::open(folder) {
                let _ = folder.sync_all();
            }
        }
        self.len = len;
        // Too much changed meanwhile to be told: once more, at the next call.
        self.whole = !all;
        Ok(())
    }

    fn put(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(room) = &mut self.trial.room {
            let fits = bytes.len().min(*room);
            *room -= fits;
            file.write_all(&bytes[..fits])?;
            if fits < bytes.len() {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            return Ok(());
        }
        file.write_all(bytes)
    }

    fn sync(&mut self, file: &File) -> io::Result<()> {
        self.did("sync");
        file.sync_all()
    }

    #[cfg(not(test))]
    fn did(&mut self, _: &'static str) {}
    #[cfg(test)]
    fn did(&mut self, what: &'static str) {
        self.trial.done.push(what);
    }

    #[cfg(test)]
    fn between(&mut self, table: &Mutex<Table>) {
        if let Some(what) = &mut self.trial.between {
            what(table);
        }
    }
}

/// What the tests do to the disk, and see of it.
#[cfg(test)]
#[derive(Default)]
struct Trial {
    /// The bytes that the disk still has room for.
    room: Option<usize>,
    /// What was asked of it, in order.
    done: Vec<&'static str>,
    /// Done to the table between two pages of a whole writing.
    between: Option<Between>,
}

#[cfg(test)]
type Between = Box<dyn FnMut(&Mutex<Table>) + Send>;

#[cfg(test)]
mod tests {
    use super::super::table::tests::{entry, found, out, pending, sound, state, THERE};
    use super::super::table::{settle, LIMIT};
    use super::super::tests::Rng;
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let d = std::env::temp_dir().join(format!("q21-seals-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Folder(d)
        }
        fn file(&self) -> PathBuf {
            self.0.join(FILE)
        }
        fn aside(&self, n: u32) -> PathBuf {
            self.0.join(format!("{FILE}.unread-{n}"))
        }
        fn beside(&self) -> PathBuf {
            self.0.join(format!("{FILE}.tmp"))
        }
        fn open(&self) -> (Log, Mutex<Table>) {
            let (log, table) = Log::open(&self.file(), LIMIT);
            (log, Mutex::new(table))
        }
        /// What a start finds, everything written being on the disk.
        fn read(&self) -> Vec<(OutPoint, Entry, Option<u64>)> {
            state(&Log::open(&self.file(), LIMIT).1)
        }
        fn bytes(&self) -> Vec<u8> {
            std::fs::read(self.file()).unwrap()
        }
        fn names(&self) -> Vec<String> {
            let all = std::fs::read_dir(&self.0).unwrap();
            let mut names: Vec<_> = all
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn keep(t: &Mutex<Table>, n: u64, funder: u32, acceptor: u32) -> bool {
        lock(t).keep(out(n), entry(100 + n, funder, acceptor), &THERE)
    }

    /// One change of each kind at a time, on a table that already has some.
    fn changes() -> Vec<fn(&mut Table)> {
        fn put(t: &mut Table, n: u64, funder: u32, acceptor: u32) {
            assert!(t.keep(out(n), entry(100 + n, funder, acceptor), &THERE));
        }
        vec![
            |t| put(t, 1, 5, 0),
            |t| put(t, 2, 0, 7),
            |t| put(t, 1, 6, 0),
            |t| put(t, 1, 6, 9),
            |t| found(t, 1, false, 300),
            |t| put(t, 1, 8, 9),
            |t| put(t, 3, 1, 1),
            |t| found(t, 2, false, 301),
            |t| found(t, 2, true, 301),
            |t| put(t, 2, 3, 7),
            |t| t.leave(300 + 720 + 1_440),
            |t| put(t, 1, 1, 0),
            |t| found(t, 3, false, 4_000),
        ]
    }

    /// A file far larger than any this program writes is not read, and set
    /// aside like one that is no file of seals.
    #[test]
    fn a_file_of_any_size_is_not_read() {
        let dir = std::env::temp_dir().join(format!("q21-seals-large-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE);
        for (more, read) in [(0, true), (1, false)] {
            let _ = std::fs::remove_file(&path);
            let (mut log, _) = Log::open(&path, 2);
            let (o, entry, chain) = super::super::tests::a_channel();
            let table = Mutex::new(Table::new(2));
            assert!(super::super::table::lock(&table).keep(o, entry, &chain));
            log.tend(&table, Instant::now());
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(4 * size(2, 2) + SMALL + more).unwrap();
            let (log, table) = Log::open(&path, 2);
            assert_eq!((table.len(), log.unread), (usize::from(read), !read));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The bytes of the file, against another program (see the vectors of
    /// the seals): a later version must read what this one wrote.
    #[test]
    fn the_bytes_of_the_file_are_frozen() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        for change in changes() {
            change(&mut lock(&t));
            log.tend(&t, Instant::now());
            log.next = None;
        }
        let bytes = f.bytes();
        assert_eq!(bytes[..8], *b"Q21SEAL1");
        assert_eq!(
            (bytes.len(), &Hash256(sha256(&bytes)).to_hex()[..],),
            (
                1553,
                "53ecc5a3ca5851e61c18314a189737f8b158f713cba76ba9f4f0b39f95a3d4d9"
            )
        );
    }

    /// A restart finds the table as it was, whether it was written change by
    /// change or whole.
    #[test]
    fn a_table_is_the_same_after_a_restart() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        assert_eq!((log.len(), log.is_empty()), (0, true));
        for change in changes() {
            change(&mut lock(&t));
            log.tend(&t, Instant::now());
            log.next = None;
            assert_eq!(f.read(), state(&lock(&t)));
            assert_eq!(log.len(), f.bytes().len() as u64);
        }
        assert_eq!(state(&lock(&t)).len(), 3);
        let before = f.bytes().len() as u64;
        // The next run begins by writing it whole.
        let (mut log, again) = f.open();
        assert_eq!(pending(&lock(&again)), [], "read, not learned");
        log.tend(&again, Instant::now());
        assert_eq!(f.read(), state(&lock(&t)));
        assert_eq!(log.len(), lock(&t).size());
        assert_eq!(log.len(), f.bytes().len() as u64);
        assert!(log.len() < before);
        assert_eq!(f.names(), [FILE]);
    }

    /// Where nothing was ever kept, no file is made.
    #[test]
    fn a_node_that_saw_no_seal_writes_nothing() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        log.tend(&t, Instant::now());
        found(&mut lock(&t), 1, false, 5);
        log.tend(&t, Instant::now());
        assert_eq!(f.names(), [""; 0]);
    }

    /// A crash at any byte of the file: the table is that of the last change
    /// written whole. The next run goes on from there and loses nothing more.
    #[test]
    fn a_cut_at_each_byte_leaves_what_was_whole() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        // The size of the file after each change, and the table then.
        let mut at = vec![(MAGIC.len(), Vec::new())];
        for change in changes() {
            change(&mut lock(&t));
            log.tend(&t, Instant::now());
            log.next = None;
            at.push((f.bytes().len(), state(&lock(&t))));
        }
        let bytes = f.bytes();
        for n in 0..=bytes.len() {
            let whole = at.iter().rev().find(|(len, _)| *len <= n);
            let want = whole.map_or(&at[0].1, |(_, state)| state);
            // The file ends there; or is of its full length, and what was
            // not written reads as zeros, as other bytes.
            for rest in [None, Some(0u8), Some(0xa5), Some(1)] {
                let mut cut = bytes[..n].to_vec();
                if let Some(byte) = rest {
                    cut.resize(bytes.len(), byte);
                }
                if cut == bytes && n < bytes.len() {
                    continue;
                }
                let g = Folder::new();
                std::fs::write(g.file(), &cut).unwrap();
                assert_eq!(&g.read(), want, "cut at {n}, then {rest:?}");
                if rest.is_some() && n % 16 != 0 {
                    continue;
                }
                let (mut log, t) = g.open();
                assert!(keep(&t, 9, 2, 2));
                log.tend(&t, Instant::now());
                assert_eq!(g.read(), state(&lock(&t)));
                // Kept aside only when nothing of it reads.
                let nothing = n < at[1].0 && ![0, MAGIC.len()].contains(&cut.len());
                assert_eq!(g.names().len(), 1 + usize::from(nothing), "{n}");
                assert_eq!(g.read().len(), want.len() + 1);
            }
        }
    }

    /// A byte changed anywhere, by the disk: nothing false is read, only
    /// what comes before it.
    #[test]
    fn a_damaged_byte_ends_the_reading_there() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        let mut at = vec![(MAGIC.len(), Vec::new())];
        for change in changes() {
            change(&mut lock(&t));
            log.tend(&t, Instant::now());
            log.next = None;
            at.push((f.bytes().len(), state(&lock(&t))));
        }
        let bytes = f.bytes();
        for n in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[n] ^= 1 << (n % 8);
            std::fs::write(f.file(), &damaged).unwrap();
            let whole = at.iter().rev().find(|(len, _)| *len <= n);
            let want = whole.map_or(&at[0].1, |(_, state)| state);
            assert_eq!(&f.read(), want, "byte {n}");
        }
    }

    /// A full disk, at whichever byte: the table goes on, the file still
    /// tells what it told or a part of it, nothing is left beside, and all is
    /// written ten minutes after there is room.
    #[test]
    fn a_full_disk_never_stops_the_table() {
        let start = Instant::now();
        let mut whole_ones = 0;
        // Five entries are added: 1,255 bytes; or 1,765, the first time whole.
        for room in (0..1_800).step_by(3) {
            let f = Folder::new();
            let (mut log, t) = f.open();
            keep(&t, 1, 1, 0);
            keep(&t, 2, 1, 0);
            log.tend(&t, start);
            let before = f.read();
            assert_eq!(before.len(), 2);
            // Added at the end; or, one time in two, written whole.
            log.whole = room % 2 == 1;
            log.trial.room = Some(room);
            let mut now = start + EVERY;
            for n in 3..8 {
                assert!(keep(&t, n, 1, 0));
                log.tend(&t, now);
                now += EVERY;
            }
            assert_eq!(lock(&t).len(), 7, "every seal is kept");
            assert_eq!(f.names(), [FILE]);
            let found = f.read();
            assert!(before.iter().all(|e| found.contains(e)), "room {room}");
            if !log.failing {
                whole_ones += 1;
                assert_eq!(found, state(&lock(&t)));
                continue;
            }
            // Room again, and nothing new to say.
            log.trial.room = None;
            let failed = log.next.unwrap() - RETRY;
            log.tend(&t, failed + RETRY - Duration::from_millis(1));
            assert_eq!(f.read(), found, "before its time");
            log.tend(&t, failed + RETRY);
            assert_eq!(f.read(), state(&lock(&t)));
            assert!(!log.failing);
        }
        assert!(whole_ones > 0);
    }

    /// The same with the refusal of a real system: the file beside is a
    /// device that is always full.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_that_is_full_is_only_a_line_in_the_log() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        std::os::unix::fs::symlink("/dev/full", f.beside()).unwrap();
        let start = Instant::now();
        log.tend(&t, start);
        assert!(log.failing);
        assert_eq!(f.names(), [""; 0]);
        keep(&t, 2, 1, 0);
        log.tend(&t, start + EVERY);
        assert_eq!(f.names(), [""; 0], "not before ten minutes");
        log.tend(&t, start + RETRY);
        assert_eq!(f.read(), state(&lock(&t)));
    }

    /// A folder that is no longer there, a name that cannot be written.
    #[test]
    fn a_folder_that_refuses_everything_stops_nothing() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        std::fs::remove_dir_all(&f.0).unwrap();
        let start = Instant::now();
        log.tend(&t, start);
        assert!(log.failing);
        assert!(keep(&t, 2, 1, 0));
        std::fs::create_dir_all(&f.0).unwrap();
        log.tend(&t, start + RETRY);
        assert_eq!(f.read(), state(&lock(&t)));
    }

    /// A thread that died while it held the table is no reason to stop
    /// writing it.
    #[test]
    fn a_thread_that_died_with_the_table_stops_nothing() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        let died = std::thread::scope(|s| {
            let holds = || {
                let _held = t.lock().unwrap();
                panic!("on purpose");
            };
            s.spawn(holds).join().is_err()
        });
        assert!(died && t.is_poisoned());
        log.tend(&t, Instant::now());
        assert_eq!(f.read().len(), 1);
    }

    /// What is under the name of the file and is not one gives way and is
    /// kept, byte for byte, each under a name of its own.
    #[test]
    fn a_file_of_rubbish_is_set_aside_not_deleted() {
        let f = Folder::new();
        let mut rng = Rng(77);
        let mut noise = |n: usize| (0..n).map(|_| rng.next() as u8).collect::<Vec<u8>>();
        let mut later = b"Q21SEAL2".to_vec();
        later.extend(Record::Left(out(1)).encode());
        let mut nothing_reads = MAGIC.to_vec();
        nothing_reads.extend(noise(3_000));
        let rubbish = [
            noise(5_000),
            vec![0; 300],
            b"Q21".to_vec(),
            later,
            nothing_reads,
        ];
        for (n, bytes) in (1..).zip(&rubbish) {
            std::fs::write(f.file(), bytes).unwrap();
            let (mut log, t) = f.open();
            assert!(lock(&t).is_empty(), "{n}");
            assert_eq!(&f.bytes(), bytes, "opening changes nothing");
            assert!(keep(&t, 1, 1, 0));
            log.tend(&t, Instant::now());
            assert_eq!(&std::fs::read(f.aside(n)).unwrap(), bytes);
            assert_eq!(f.read(), state(&lock(&t)));
        }
        // A folder under that name.
        std::fs::remove_file(f.file()).unwrap();
        std::fs::create_dir(f.file()).unwrap();
        let (mut log, t) = f.open();
        log.tend(&t, Instant::now());
        assert!(f.aside(6).is_dir());
        assert!(f.file().is_file());
        // An empty file, and one of an empty table, are nothing to keep.
        for bytes in [&b""[..], MAGIC] {
            std::fs::write(f.file(), bytes).unwrap();
            let (mut log, t) = f.open();
            log.tend(&t, Instant::now());
            assert_eq!(f.bytes(), MAGIC);
            assert_eq!(f.names().len(), 1 + 6);
        }
    }

    /// A folder that says it is of no length, as they all do on Windows, is
    /// no empty file: it gives way like the others.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_of_no_length_is_set_aside() {
        assert_eq!(std::fs::metadata("/proc").unwrap().len(), 0);
        let f = Folder::new();
        std::os::unix::fs::symlink("/proc", f.file()).unwrap();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        log.tend(&t, Instant::now());
        assert!(f.aside(1).is_dir());
        assert!(std::fs::symlink_metadata(f.file()).unwrap().is_file());
        assert_eq!(f.read(), state(&lock(&t)));
    }

    /// A disk full when a file of rubbish has to give way: it stays where it
    /// is, whole.
    #[test]
    fn rubbish_stays_while_nothing_can_take_its_place() {
        let f = Folder::new();
        std::fs::write(f.file(), b"not a file of seals").unwrap();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        log.trial.room = Some(100);
        let start = Instant::now();
        log.tend(&t, start);
        assert_eq!(f.bytes(), b"not a file of seals");
        assert_eq!(f.names(), [FILE]);
        log.trial.room = None;
        log.tend(&t, start + RETRY);
        assert_eq!(std::fs::read(f.aside(1)).unwrap(), b"not a file of seals");
        assert_eq!(f.read(), state(&lock(&t)));
    }

    /// A thousand calls and a thousand seals in a second: one write, one
    /// sync. And none when there is nothing to say.
    #[test]
    fn the_file_is_synced_once_a_second_at_most() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        let start = Instant::now();
        keep(&t, 1, 1, 0);
        log.tend(&t, start);
        let first = f.bytes();
        log.trial.done.clear();
        for ms in 1..1_000 {
            keep(&t, 1, 1 + ms, 0);
            log.tend(&t, start + Duration::from_millis(ms.into()));
        }
        assert_eq!(log.trial.done, [""; 0]);
        assert_eq!(f.bytes(), first);
        log.tend(&t, start + EVERY);
        assert_eq!(log.trial.done, ["append", "sync"]);
        assert_eq!(f.read(), state(&lock(&t)));
        log.trial.done.clear();
        for s in 2..100 {
            log.tend(&t, start + s * EVERY);
        }
        assert_eq!(log.trial.done, [""; 0], "nothing to say");
    }

    /// Whole, it is written beside, synced, and only then given the name;
    /// what a crash left beside is written over.
    #[test]
    fn the_file_is_rewritten_beside_synced_and_renamed() {
        let f = Folder::new();
        let start = Instant::now();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        log.tend(&t, start);
        assert_eq!(log.trial.done, ["beside", "sync", "rename"]);
        let written = f.bytes();

        std::fs::write(f.beside(), vec![7; 9_000]).unwrap();
        let (mut log, t) = f.open();
        assert_eq!(lock(&t).len(), 1);
        log.tend(&t, start);
        assert_eq!(log.trial.done, ["beside", "sync", "rename"]);
        assert_eq!(f.bytes(), written);
        assert_eq!(f.names(), [FILE]);
    }

    /// It grows by what changes, and is written again when it is twice what
    /// the table holds: never so for a small one.
    #[test]
    fn the_file_is_rewritten_when_twice_too_large() {
        let f = Folder::new();
        let start = Instant::now();
        let mut now = start;
        let (mut log, t) = f.open();
        for n in 0..3_000 {
            keep(&t, n, 1, 0);
        }
        log.tend(&t, now);
        let table = log.len();
        assert_eq!(table, lock(&t).size());
        assert!(table < SMALL && 2 * table > SMALL);
        let mut k = 1;
        let mut before = table;
        loop {
            k += 1;
            for n in 0..3_000 {
                keep(&t, n, k, 0);
            }
            now += EVERY;
            log.trial.done.clear();
            log.tend(&t, now);
            if log.trial.done[0] != "append" {
                break;
            }
            assert_eq!(log.len(), before + 3_000 * 78);
            before = log.len();
            assert!(before <= 2 * table);
        }
        assert!(before + 3_000 * 78 > 2 * table, "no sooner than it must");
        assert_eq!(log.len(), table);
        assert_eq!(f.read(), state(&lock(&t)));

        // A table of one channel: thousands of seals before it is.
        let f = Folder::new();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        log.tend(&t, now);
        for k in 2..3_000 {
            keep(&t, 1, k, 0);
        }
        now += EVERY;
        log.trial.done.clear();
        log.tend(&t, now);
        assert_eq!(log.trial.done, ["append", "sync"]);
        assert!(log.len() > 100 * lock(&t).size() && log.len() < SMALL);
        assert_eq!(f.read(), state(&lock(&t)));
    }

    /// The table is free while the file is written whole: what it learns
    /// then, behind the page being copied or ahead of it, is in the file.
    #[test]
    fn what_changes_during_a_whole_writing_is_in_it() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        let last = 3 * PAGE as u64;
        for n in 1..=last {
            keep(&t, n, 1, 0);
        }
        let mut page = 0;
        log.trial.between = Some(Box::new(move |t| {
            page += 1;
            for n in [1, 2, last - 1, last] {
                assert!(keep(t, n, 1 + page, page));
            }
            let mut t = lock(t);
            match page {
                1 => {
                    // Gone ahead, and behind; one leaves, one comes, and one
                    // leaves to come back poorer than it was.
                    for n in [5, last - 5, 6, last - 6, 7] {
                        found(&mut t, n, false, 10_000);
                    }
                    t.leave(10_000 + 720 + 1_440);
                    assert_eq!(t.len() as u64, last - 5);
                    assert!(t.keep(out(7), entry(3, 0, 1), &THERE));
                    assert!(t.keep(out(last + 9), entry(3, 4, 0), &THERE));
                }
                2 => {
                    found(&mut t, 8, false, 12_500);
                    found(&mut t, 9, false, 12_500);
                    found(&mut t, 9, true, 12_501);
                }
                _ => {}
            }
        }));
        let start = Instant::now();
        log.tend(&t, start);
        assert_eq!(f.read(), state(&lock(&t)));
        assert_eq!(lock(&t).gone(&out(8)), Some(12_500));
        // And it can be added to.
        log.trial.done.clear();
        keep(&t, 1, 99, 99);
        log.tend(&t, start + EVERY);
        assert_eq!(log.trial.done, ["append", "sync"]);
        assert_eq!(f.read(), state(&lock(&t)));
    }

    /// The same for a full table, where one comes when another goes: the file
    /// says for a while one entry more than there is room for.
    #[test]
    fn a_full_table_changes_while_it_is_written() {
        let f = Folder::new();
        let room = 2 * PAGE;
        let (mut log, table) = Log::open(&f.file(), room);
        let t = Mutex::new(table);
        for n in 1..=room as u64 {
            // All worth the same.
            assert!(lock(&t).keep(out(2 * n), entry(50, 1, 0), &THERE));
        }
        log.trial.between = Some(Box::new(move |t| {
            let mut t = lock(t);
            // The first one goes, that the first page has told already, for
            // one that the second page will tell.
            t.keep(out(room as u64 + 101), entry(60, 1, 0), &THERE);
            assert!(t.get(&out(2)).is_none());
        }));
        log.tend(&t, Instant::now());
        let (_, read) = Log::open(&f.file(), room);
        assert_eq!(state(&read), state(&lock(&t)));
    }

    /// More changes than are held for the file: it is written whole.
    #[test]
    fn a_file_too_far_behind_is_written_whole() {
        let f = Folder::new();
        let start = Instant::now();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        log.tend(&t, start);
        let more = |t: &Mutex<Table>, from: u32| {
            for k in from..from + 50_001 {
                assert!(keep(t, 1, k, 0));
            }
        };
        more(&t, 2);
        log.trial.done.clear();
        log.tend(&t, start + EVERY);
        assert_eq!(log.trial.done, ["beside", "sync", "rename"]);
        assert_eq!(f.read(), state(&lock(&t)));
        // The same while it is being written: once more, a second later.
        more(&t, 60_000);
        let mut once = true;
        log.trial.between = Some(Box::new(move |t| {
            if std::mem::take(&mut once) {
                more(t, 120_000);
            }
        }));
        log.tend(&t, start + 2 * EVERY);
        assert!(log.whole);
        log.trial.done.clear();
        log.tend(&t, start + 3 * EVERY);
        assert_eq!(log.trial.done, ["beside", "sync", "rename"]);
        assert_eq!(f.read(), state(&lock(&t)));
        assert!(!log.whole);
    }

    /// The file removed, cut or replaced while the node runs: not added to,
    /// written again.
    #[test]
    fn a_file_changed_behind_its_back_is_written_again() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        keep(&t, 1, 1, 0);
        log.tend(&t, Instant::now());
        let cut = |f: &Folder| std::fs::write(f.file(), &f.bytes()[..40]).unwrap();
        let removed = |f: &Folder| std::fs::remove_file(f.file()).unwrap();
        let longer = |f: &Folder| std::fs::write(f.file(), vec![1; 5_000]).unwrap();
        let ways: [&dyn Fn(&Folder); 3] = [&cut, &removed, &longer];
        for (k, way) in (2..).zip(ways) {
            way(&f);
            keep(&t, 1, k, 0);
            log.next = None;
            log.tend(&t, Instant::now());
            assert_eq!(f.read(), state(&lock(&t)));
        }
    }

    /// A smaller limit than the one the file was written with.
    #[test]
    fn a_file_of_more_than_the_limit_keeps_the_most_valuable() {
        let f = Folder::new();
        let (mut log, t) = f.open();
        for n in [4, 1, 5, 2, 3] {
            keep(&t, n, 1, 0);
        }
        log.tend(&t, Instant::now());
        let (_, small) = Log::open(&f.file(), 2);
        let outputs: Vec<_> = state(&small).into_iter().map(|(o, ..)| o).collect();
        assert_eq!(outputs, [out(4), out(5)]);
        assert_eq!(state(&Log::open(&f.file(), 5).1), state(&lock(&t)));
    }

    /// The records of a file, as they are read.
    fn records(f: &Folder) -> Vec<Record> {
        match File::open(f.file()) {
            Ok(file) => Records::new(file).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Any life of a small table: seals, blocks, reorganizations, a disk
    /// full now and then, crashes. A start finds the table as last written;
    /// and when that write failed, as it was then after some of the changes,
    /// in their order.
    #[test]
    fn random_lives_are_read_back() {
        const ROOM: usize = 6;
        let (mut failed, mut crashed) = (0, 0);
        for seed in 0..40 {
            let mut rng = Rng(0x10c + seed);
            let f = Folder::new();
            let open = || {
                let (log, table) = Log::open(&f.file(), ROOM);
                (log, Mutex::new(table))
            };
            let (mut log, mut t) = open();
            let mut now = Instant::now();
            let mut height = 100;
            // The states that the file may tell.
            let mut told = vec![Vec::new()];
            for _ in 0..300 {
                let n = rng.below(12);
                match rng.below(10) {
                    0..=4 => {
                        let k = [0, 1].map(|_| rng.below(40) as u32);
                        lock(&t).keep(out(n), entry(50 + 7 * n, k[0], k[1]), &THERE);
                    }
                    5 => {
                        height += 1 + rng.below(1_500);
                        found(&mut lock(&t), n, false, height);
                    }
                    6 => found(&mut lock(&t), n, true, height),
                    7 => log.trial.room = rng.one_in(2).then(|| rng.below(2_000) as usize),
                    8 => {
                        // A crash: what was not written is gone.
                        (log, t) = open();
                        let found = state(&lock(&t));
                        assert!(told.contains(&found), "seed {seed}");
                        told = vec![found];
                        crashed += 1;
                    }
                    _ => {
                        now = log.next.map_or(now, |next| next.max(now));
                        let already = log.failing;
                        let (written, more) = (records(&f), pending(&lock(&t)));
                        log.tend(&t, now);
                        if !log.failing {
                            told = vec![state(&lock(&t))];
                        } else if !already {
                            failed += 1;
                            told = (0..=more.len())
                                .map(|n| {
                                    let all = written.iter().chain(&more[..n]).cloned();
                                    state(&Table::read(ROOM, all))
                                })
                                .collect();
                        }
                        assert!(told.contains(&state(&lock(&open().1))), "seed {seed}");
                    }
                }
                sound(&lock(&t));
            }
        }
        assert!(failed > 0 && crashed > 0);
    }

    /// How much memory this process holds, in KiB.
    fn held_kib() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let line = status.lines().find(|l| l.starts_with("VmRSS:"));
        line.and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
            .unwrap_or(0)
    }

    /// `Q21_SEALS=1000000 cargo test --release --lib a_large_table --
    /// --ignored --nocapture`
    #[test]
    #[ignore = "measurement, not an assertion"]
    fn a_large_table_is_measured() {
        let n: u64 = std::env::var("Q21_SEALS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100_000);
        let output = |n: u64| OutPoint {
            txid: Hash256(sha256(&n.to_le_bytes())),
            index: 0,
        };
        let f = Folder::new();
        let (mut log, t) = f.open();
        let before = held_kib();
        let clock = Instant::now();
        for i in 0..n {
            let e = entry(40_000 + i * 7_919 % 1_000_003, 5, 9);
            assert!(lock(&t).keep(output(i), e, &THERE));
        }
        println!("{n} entries kept in {:?}", clock.elapsed());
        lock(&t).changes();
        log.whole = true;
        println!("memory: {} KiB", held_kib() - before);
        let clock = Instant::now();
        log.tend(&t, Instant::now());
        println!("written in {:?}, {} bytes", clock.elapsed(), log.len());
        let before = held_kib();
        let clock = Instant::now();
        let (_, read) = Log::open(&f.file(), LIMIT);
        println!("read in {:?}", clock.elapsed());
        println!("memory: {} KiB", held_kib() - before);
        assert_eq!(read.len() as u64, n);
        let mut set = crate::utxo::UtxoSet::new();
        for i in 0..n {
            let there = super::super::Outputs::unspent(&THERE, &output(i));
            set.insert(output(i), there.unwrap());
        }
        let clock = Instant::now();
        let read = Mutex::new(read);
        settle(&read, &(&set, 100), u64::MAX);
        println!("settled in {:?}", clock.elapsed());
        let clock = Instant::now();
        let copied = lock(&t).page(None, PAGE).len();
        println!(
            "the table is held {:?} for {copied} entries",
            clock.elapsed()
        );
        assert_eq!(state(&lock(&read)).len(), state(&lock(&t)).len());
    }
}
