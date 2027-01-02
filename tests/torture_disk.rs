//! What a write cut short, or a wrong branch, leaves behind in the block file.

#![cfg(feature = "audit")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Accept, Chain, ChainError, Journal, LastTip};
use q21_core::consensus::*;
use q21_core::hash::Hash256;
use q21_core::pruning::{resume_chain_preferring, resume_chain_reporting};
use q21_core::sig::SchemeId;
use q21_core::state::StateStore;
use q21_core::store::{BlockArchive, HeaderStore, StoreError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

const NET: Network = Network::Regtest;

/// One test at a time: the limit on the size of files is the process's.
static ALONE: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
    ALONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("q21-torture-disk-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn mine(c: &Chain, who: u8) -> Block {
    let t = c.tip().time + TARGET_BLOCK_SECS;
    c.mine_block(Hash256([who; 32]), SchemeId::LamportOts, &[], t, 50_000_000)
        .expect("mined")
}

/// Does the work of a block changed by hand.
fn seal(c: &Chain, b: &mut Block) {
    b.header.merkle_root = b.compute_merkle_root();
    b.header.nonce = 0;
    let t = q21_core::memhard::PowTable::build(c.pow_params(), 0);
    q21_core::pow::mine_with_table(&mut b.header, &t, 50_000_000).expect("mined");
}

/// A block whose miner takes one unit too many, its work done.
fn greedy(c: &Chain, who: u8) -> Block {
    let mut b = mine(c, who);
    let v = b.transactions[0].outputs[0].value.units() + 1;
    b.transactions[0].outputs[0].value = Amount::from_units(v);
    seal(c, &mut b);
    b
}

fn connect(c: &mut Chain, b: &Block) {
    c.connect(b, b.header.time + 1).expect("right");
}

fn open(d: &Path, tip: Option<Hash256>) -> (Chain, Arc<BlockArchive>, Option<StoreError>) {
    let (a, headers, problem) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    let a = Arc::new(a);
    let c = resume_chain_preferring(
        NET,
        &a,
        headers,
        &HeaderStore::new(d.join("headers.dat")),
        &state(d),
        tip,
    )
    .expect("a start");
    (c, a, problem)
}

/// A start with what the directory says of the tip: see `LastTip`.
fn start(d: &Path, last: Option<LastTip>) -> (Chain, Arc<BlockArchive>) {
    let (a, headers, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    let a = Arc::new(a);
    let store = HeaderStore::new(d.join("headers.dat"));
    let c = resume_chain_reporting(NET, &a, headers, &store, &state(d), last, &|_, _| {});
    (c.expect("a start"), a)
}

fn state(d: &Path) -> StateStore {
    StateStore::new_sealed(d.join("state.dat"), [4; 32])
}

fn started(d: &Path, n: usize) -> (Chain, Arc<BlockArchive>) {
    let (a, _, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    a.append(&genesis_block(NET)).unwrap();
    let a = Arc::new(a);
    let mut c = Chain::new(NET, genesis_block(NET));
    c.set_body_source(a.clone());
    for _ in 0..n {
        let b = mine(&c, 1);
        connect(&mut c, &b);
        a.record(&b);
    }
    (c, a)
}

/// The system takes part of a block, then refuses the rest (a full disk, a
/// limit on the size of files); later there is room again and the node goes
/// on writing. What it wrote after must be there at the next start.
///
/// `part`: bytes of the record that reached the disk.
#[cfg(target_os = "linux")]
fn partial_write(part: u64, past: bool) -> (u64, u64) {
    let d = dir(&format!("partial-{part}-{past}"));
    let (mut c, a) = started(&d, 30);
    state(&d).save(&c.snapshot_at_depth(10).unwrap()).unwrap();
    let size = std::fs::metadata(d.join("blocks.dat")).unwrap().len();

    let b = mine(&c, 1);
    connect(&mut c, &b);
    // SAFETY: plain system calls on a local structure.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        let mut old: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut old), 0);
        let low = libc::rlimit {
            rlim_cur: size + part,
            rlim_max: old.rlim_max,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &low), 0);
        a.record(&b);
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &old), 0);
    }
    assert!(!a.contains(&b.header.block_id()), "the write failed");
    println!(
        "left behind: {} bytes",
        std::fs::metadata(d.join("blocks.dat")).unwrap().len() - size
    );
    // Room again: the next blocks, and the one that failed (what
    // `repair_archive_holes` does every five minutes).
    for _ in 0..10 {
        let b = mine(&c, 1);
        connect(&mut c, &b);
        a.record(&b);
    }
    a.record(&b);
    if past {
        // The node went on long enough for its snapshot to pass that block.
        state(&d).save(&c.snapshot_at_depth(3).unwrap()).unwrap();
    }
    let (tip, height) = (c.tip_id(), c.height());
    drop((c, a));
    let (c1, a1, _) = open(&d, Some(tip));
    let first = c1.height();
    // The network gives the rest again, the node writes it, and starts again.
    let mut c1 = c1;
    while c1.height() < height + 5 {
        let b = mine(&c1, 1);
        connect(&mut c1, &b);
        a1.record(&b);
    }
    if past {
        state(&d).save(&c1.snapshot_at_depth(3).unwrap()).unwrap();
    }
    let want = c1.height();
    let tip = c1.tip_id();
    drop((c1, a1));
    let (c2, _, _) = open(&d, Some(tip));
    println!(
        "height {height}; after a start {first}; then {want}, after another {}",
        c2.height()
    );
    let _ = std::fs::remove_dir_all(&d);
    (height - first, want - c2.height())
}

#[test]
#[cfg(target_os = "linux")]
fn what_follows_a_write_cut_short_is_still_there_after_a_restart() {
    let _alone = alone();
    let mut lost = Vec::new();
    for past in [false, true] {
        for part in [1, 2, 3, 4, 100, 200, 271] {
            lost.push((past, part, partial_write(part, past)));
        }
    }
    println!("{lost:?}");
    assert!(
        lost.iter().all(|(_, _, l)| *l == (0, 0)),
        "blocks lost at the first and the second start, by bytes written: {lost:?}"
    );
}

/// A file where an earlier version left the part of a block, the next ones
/// behind it: it is cut there at the first start, the network gives the rest
/// again, and the next start has it all.
///
/// `again`: the block that failed was written again behind the others, as
/// the node does within five minutes.
fn old_hole(part: usize, past: bool, again: bool) -> (u64, u64) {
    let d = dir(&format!("hole-{part}-{past}-{again}"));
    let (mut c, a) = started(&d, 30);
    state(&d).save(&c.snapshot_at_depth(10).unwrap()).unwrap();
    let b = mine(&c, 1);
    connect(&mut c, &b);
    let mut record = (b.encode().len() as u32).to_le_bytes().to_vec();
    record.extend(b.encode());
    let mut raw = std::fs::read(d.join("blocks.dat")).unwrap();
    raw.extend(&record[..part]);
    std::fs::write(d.join("blocks.dat"), raw).unwrap();
    for _ in 0..10 {
        let b = mine(&c, 1);
        connect(&mut c, &b);
        a.record(&b);
    }
    if again {
        a.record(&b);
    }
    if past {
        state(&d).save(&c.snapshot_at_depth(3).unwrap()).unwrap();
    }
    let (tip, height) = (c.tip_id(), c.height());
    drop(a);
    let (mut c1, a1, _) = open(&d, Some(tip));
    let first = c1.height();
    // The network gives what is missing.
    for h in first + 1..=height {
        let b = c.block_at(h).unwrap();
        connect(&mut c1, &b);
        a1.record(&b);
    }
    drop((c1, a1));
    let (c2, _, problem) = open(&d, Some(tip));
    println!(
        "height {height}; at a start {first}; at the next {}",
        c2.height()
    );
    assert!(problem.is_none(), "{problem:?}");
    let _ = std::fs::remove_dir_all(&d);
    (height - first, height - c2.height())
}

#[test]
fn a_file_with_an_old_hole_is_whole_again_after_one_start() {
    let _alone = alone();
    for past in [false, true] {
        // Behind the snapshot nothing leads to it: the chain is taken again.
        let asked = if past { 41 } else { 11 };
        for part in [1, 2, 3, 4, 100, 163, 164, 200, 271] {
            for again in [false, true] {
                let (first, next) = old_hole(part, past, again);
                assert!(first <= asked, "{part} bytes, {past}: {first} asked");
                assert_eq!(next, 0, "{part} bytes, {past}");
            }
        }
    }
}

/// The copy of what was cut holds those bytes and nothing else.
#[test]
fn what_is_cut_from_the_file_is_kept_aside() {
    let _alone = alone();
    let d = dir("aside");
    let (c, a) = started(&d, 5);
    drop(a);
    let blocks = d.join("blocks.dat");
    let whole = std::fs::read(&blocks).unwrap();
    let last = 4 + c.block_at(5).unwrap().encode().len();
    let at = whole.len() - last;
    // Zeros too: what a power cut leaves of a write.
    for junk in [vec![0xa5; 300], vec![0; 300], whole[at..at + 200].to_vec()] {
        let mut raw = whole[..at].to_vec();
        raw.extend(&junk);
        raw.extend(&whole[at..]);
        std::fs::write(&blocks, raw).unwrap();
        let (_, headers, problem) = BlockArchive::open(&blocks, NET).unwrap();
        assert!(problem.is_none(), "{problem:?}");
        assert_eq!(headers.len(), 5);
        assert_eq!(std::fs::read(&blocks).unwrap(), whole[..at]);
        let cut = [&junk[..], &whole[at..]].concat();
        assert_eq!(std::fs::read(d.join("blocks.dat.cut")).unwrap(), cut);
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A wrong block as heavy as ours, or a wrong branch heavier than ours, on
/// the disk of a node that starts: it leaves with what is built on it, and no
/// good block does.
///
/// `ahead`: how many blocks the wrong branch has more than ours. `known`:
/// the tip was recorded.
fn wrong_branch_at_a_start(ahead: usize, snapshot: bool, known: bool, who: u8) {
    let d = dir(&format!("wrong-{ahead}-{snapshot}-{known}-{who}"));
    let (mut c, a) = started(&d, 20);
    if snapshot {
        state(&d).save(&c.snapshot_at_depth(5).unwrap()).unwrap();
    }
    let mut wrong = vec![greedy(&c, who)];
    for _ in 0..3 {
        let right = mine(&c, 1);
        connect(&mut c, &right);
        a.record(&right);
    }
    // What is built on it is never looked at: a copy of it, at its place.
    let mut index = Chain::new(NET, genesis_block(NET));
    for h in 1..=20 {
        connect(&mut index, &c.block_at(h).unwrap());
    }
    let now = c.tip().time + 10_000;
    connect_side(&mut index, &wrong[0], now);
    while wrong.len() < 3 + ahead {
        let parent = wrong.last().unwrap().header;
        let mut b = wrong[0].clone();
        b.header.prev_block = parent.block_id();
        b.header.height = parent.height + 1;
        b.header.time = parent.time + TARGET_BLOCK_SECS;
        b.header.bits = index.next_bits_after(parent.block_id());
        seal(&index, &mut b);
        connect_side(&mut index, &b, now);
        wrong.push(b);
    }
    for b in &wrong {
        a.append(b).unwrap();
    }
    let tip = c.tip_id();
    drop(a);
    for start in 0..2 {
        let (r, a, problem) = open(&d, known.then_some(tip));
        assert!(problem.is_none());
        assert_eq!(r.tip_id(), tip, "start {start}, {ahead} {snapshot} {known}");
        for h in 1..=c.height() {
            assert!(a.contains(&c.active_at(h).unwrap()), "block {h} was cut");
        }
        if ahead > 0 {
            assert!(wrong.iter().all(|b| !a.contains(&b.header.block_id())));
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Puts a block in the index of a throwaway chain, for the difficulty of
/// what follows; its being refused does not matter.
fn connect_side(c: &mut Chain, b: &Block, now: u64) {
    while c.height() >= b.header.height {
        assert!(c.disconnect());
    }
    if c.tip_id() == b.header.prev_block {
        // A sibling first: what extends the tip would be judged.
        let sibling = mine(c, 77);
        connect(c, &sibling);
    }
    let _ = c.submit(b, now);
}

#[test]
fn a_wrong_branch_on_disk_costs_no_right_block_at_a_start() {
    let _alone = alone();
    for who in 50..54 {
        wrong_branch_at_a_start(0, false, false, who);
        wrong_branch_at_a_start(0, true, false, who);
    }
    for snapshot in [false, true] {
        for known in [false, true] {
            wrong_branch_at_a_start(2, snapshot, known, 60);
        }
    }
}

/// A branch with more work than ours, but not what its depth asks, is refused
/// by the running node and written to its disk: a start refuses it too. Ours
/// has 40 blocks since the fork: 51 are asked.
#[test]
fn a_start_keeps_to_the_verdict_of_the_running_node() {
    let _alone = alone();
    for snapshot in [None, Some(20), Some(43)] {
        let d = dir(&format!("verdict-{snapshot:?}"));
        let (mut c, a) = started(&d, 5);
        let mut other = Chain::new(NET, genesis_block(NET));
        for h in 1..=5 {
            connect(&mut other, &c.block_at(h).unwrap());
        }
        for _ in 0..40 {
            let b = mine(&c, 1);
            connect(&mut c, &b);
            a.record(&b);
        }
        if let Some(depth) = snapshot {
            state(&d)
                .save(&c.snapshot_at_depth(depth).unwrap())
                .unwrap();
        }
        let now = c.tip().time + 10_000;
        let (tip, mut refused) = (c.tip_id(), 0);
        for _ in 0..50 {
            let b = mine(&other, 7);
            connect(&mut other, &b);
            match c.submit(&b, now) {
                Ok(Accept::SideBranch) => {}
                Err(ChainError::InsufficientWorkForDepth { .. }) => refused += 1,
                r => panic!("{r:?}"),
            }
            a.record(&b);
        }
        assert_eq!((refused, c.tip_id()), (10, tip));
        assert_eq!(
            c.heavier_branch().map(|h| h.block_id()),
            Some(other.tip_id())
        );
        drop(a);
        let bound = LastTip {
            id: tip,
            held: Some(tip),
        };
        let (mut r, _) = start(&d, Some(bound));
        assert_eq!(r.tip_id(), tip, "{snapshot:?}");
        // The branch is known: the block that pays for it is enough.
        let b = mine(&other, 7);
        let paid = r.submit(&b, now);
        let wanted = match snapshot {
            // The blocks below a snapshot cannot be undone.
            Some(20) => Err(ChainError::UndoWindowTooShort {
                depth: 40,
                available: 20,
            }),
            _ => Ok(Accept::Reorganized { depth: 40 }),
        };
        // Said until it is followed.
        assert_eq!(r.heavier_branch().is_some(), paid.is_err());
        assert_eq!(paid, wanted);
        // Back with block 40 as its old tip, five blocks on it since: 43 are
        // asked. And one that was catching up follows the most work.
        for held in [c.active_at(40), None] {
            let (r, _) = start(&d, Some(LastTip { id: tip, held }));
            assert_eq!(r.tip_id(), other.tip_id(), "{snapshot:?} {held:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A tip whose own body is damaged: the last sound block under it holds.
#[test]
fn a_start_with_a_damaged_tip_still_refuses_a_refused_branch() {
    let _alone = alone();
    let d = dir("damaged-tip");
    let (mut c, a) = started(&d, 40);
    let mut other = Chain::new(NET, genesis_block(NET));
    for _ in 0..45 {
        let b = mine(&other, 7);
        connect(&mut other, &b);
        a.record(&b);
    }
    let b = mine(&c, 1);
    connect(&mut c, &b);
    a.record(&b);
    drop(a);
    let mut raw = std::fs::read(d.join("blocks.dat")).unwrap();
    // The value of its coinbase: its header still reads.
    let at = raw.len() - 60;
    raw[at] ^= 1;
    std::fs::write(d.join("blocks.dat"), raw).unwrap();
    let id = c.tip_id();
    let last = LastTip { id, held: Some(id) };
    let (r, a) = start(&d, Some(last));
    assert_eq!(Some(r.tip_id()), c.active_at(40));
    assert!(!a.contains(&id) && !r.has_block(&id), "asked for again");
    let _ = std::fs::remove_dir_all(&d);
}
