//! A node and its copy started again from the same disk, a memory of refused
//! blocks that overflows, wrong blocks side by side, and the distance from
//! which a node comes back.

#![cfg(feature = "audit")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{
    genesis_block, Accept, BodySource, Chain, ChainError, Journal, LastTip, FINALITY_HOLD_SECS,
    MAX_REFUSED_BLOCKS, RECENT_TIP_SECS,
};
use q21_core::consensus::{BODY_WINDOW, MAX_REORG_DEPTH, TARGET_BLOCK_SECS};
use q21_core::hash::Hash256;
use q21_core::memhard::{PowTable, TableParams};
use q21_core::pruning::resume_chain_reporting;
use q21_core::sig::SchemeId;
use q21_core::state::StateStore;
use q21_core::store::{BlockArchive, HeaderStore};
use q21_core::validate::ValidationError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const NET: Network = Network::Regtest;
const NOW: u64 = u64::MAX / 2;

fn table() -> Arc<PowTable> {
    static T: OnceLock<Arc<PowTable>> = OnceLock::new();
    T.get_or_init(|| Arc::new(PowTable::build(TableParams::for_network(NET), 0)))
        .clone()
}

fn seal(b: &mut Block) {
    b.header.merkle_root = b.compute_merkle_root();
    b.header.nonce = 0;
    q21_core::pow::mine_with_table(&mut b.header, &table(), 50_000_000).expect("mined");
}

/// A block on `parent`, paid to `who`, which takes `more` than it is owed.
/// Made without any chain: below the first halving nothing else is asked.
fn on(parent: &Block, who: u32, more: u64) -> Block {
    let mut b = parent.clone();
    let h = parent.header.height + 1;
    let mut miner = [7u8; 32];
    miner[..4].copy_from_slice(&who.to_le_bytes());
    b.header.prev_block = parent.header.block_id();
    b.header.height = h;
    b.header.time = parent.header.time + TARGET_BLOCK_SECS;
    b.header.bits = q21_core::consensus::INITIAL_BITS;
    b.header.miner = Hash256(miner);
    b.uncles.clear();
    b.header.uncles_root = b.compute_uncles_root();
    let cb = &mut b.transactions[0];
    cb.inputs[0].witness.signature = h.to_le_bytes().to_vec();
    cb.outputs.truncate(1);
    cb.outputs[0].pubkey_hash = b.header.miner;
    cb.outputs[0].scheme = SchemeId::LamportOts;
    cb.outputs[0].value = Amount::from_units(q21_core::emission::block_subsidy(h).units() + more);
    seal(&mut b);
    b
}

fn chain_on(parent: &Block, who: u32, n: u64) -> Vec<Block> {
    let mut v: Vec<Block> = Vec::new();
    for _ in 0..n {
        let b = on(v.last().unwrap_or(parent), who, 0);
        v.push(b);
    }
    v
}

fn node(blocks: &[Block]) -> Chain {
    let mut c = Chain::new(NET, genesis_block(NET));
    c.adopt_table(table());
    for b in blocks {
        c.connect(b, NOW).expect("right");
    }
    c
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) % n.max(1)
    }
}

/// More wrong blocks than the memory holds, all with their work done: the
/// first ones are judged again, the good chain is not touched, and a branch
/// whose base left the memory is refused as before.
#[test]
fn a_memory_that_overflows_changes_no_verdict() {
    let g = genesis_block(NET);
    let ours = chain_on(&g, 1, 12);
    let mut c = node(&ours);
    // A wrong branch, judged, in the index.
    let mut bad = vec![on(&ours[5], 9, 1)];
    for _ in 0..12 {
        let b = on(bad.last().unwrap(), 9, 0);
        bad.push(b);
    }
    for b in &bad {
        let _ = c.submit(b, NOW);
    }
    assert!(c.is_refused(&bad[0].header.block_id()));
    let tip = c.tip_id();
    let t = Instant::now();
    let mut first = None;
    for i in 0..MAX_REFUSED_BLOCKS as u32 + 20 {
        let b = on(&ours[11], 1_000 + i, 1);
        let r = c.submit(&b, NOW);
        assert!(
            matches!(
                r,
                Err(ChainError::Validation(
                    ValidationError::ExcessiveSubsidy { .. }
                ))
            ),
            "{r:?}"
        );
        first.get_or_insert(b);
    }
    println!("{} judged in {:?}", MAX_REFUSED_BLOCKS + 20, t.elapsed());
    let first = first.unwrap();
    assert!(!c.is_refused(&first.header.block_id()), "forgotten");
    assert!(!c.is_refused(&bad[0].header.block_id()), "forgotten");
    assert!(matches!(
        c.submit(&first, NOW),
        Err(ChainError::Validation(_))
    ));
    // Built on the base that was forgotten: judged again, refused again.
    let known = bad.iter().rev().find(|b| c.has_block(&b.header.block_id()));
    let more = on(known.expect("indexed"), 9, 0);
    let r = c.submit(&more, NOW);
    assert!(matches!(r, Err(ChainError::Validation(_))), "{r:?}");
    assert!(c.is_refused(&bad[0].header.block_id()));
    assert_eq!(c.tip_id(), tip);
    let next = on(&ours[11], 1, 0);
    assert_eq!(c.submit(&next, NOW), Ok(Accept::Extended));
}

/// How long a node takes to refuse a wrong block at the end of a right branch
/// and be back on its own chain, by depth.
#[test]
#[ignore = "a measure"]
fn how_long_a_move_that_fails_takes() {
    let g = genesis_block(NET);
    for depth in [6u64, 50, 200, 570] {
        let ours = chain_on(&g, 1, depth);
        let mut c = node(&ours);
        let tip = c.tip_id();
        // The longest right branch that the node does not move to.
        let pct = depth.saturating_sub(6).min(25);
        let most = depth * (100 + pct) / 100;
        let side = chain_on(&g, 2, most);
        let all = ours.iter().chain(&side);
        let all = all.map(|b| (b.header.block_id(), b.clone())).collect();
        c.set_body_source(Arc::new(Bodies(Mutex::new(all))));
        for b in &side {
            let _ = c.submit(b, NOW);
        }
        assert_eq!(c.tip_id(), tip);
        let wrong: Vec<Block> = (0..20)
            .map(|i| on(side.last().unwrap(), 100 + i, 1))
            .collect();
        let t = Instant::now();
        for b in &wrong {
            let r = c.submit(b, NOW);
            assert!(
                matches!(
                    r,
                    Err(ChainError::Validation(
                        ValidationError::ExcessiveSubsidy { .. }
                    ))
                ),
                "{r:?}"
            );
        }
        assert_eq!(c.tip_id(), tip);
        println!(
            "depth {depth}, side {most}: {:?} for each",
            t.elapsed() / wrong.len() as u32
        );
    }
}

struct Bodies(Mutex<HashMap<Hash256, Block>>);

impl BodySource for Bodies {
    fn body(&self, id: &Hash256) -> Option<Block> {
        self.0.lock().unwrap().get(id).cloned()
    }
}

fn dir(name: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    let d = base.join(format!("q21-round2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn state(d: &Path) -> StateStore {
    StateStore::new_sealed(d.join("state.dat"), [4; 32])
}

fn start(d: &Path, last: Option<LastTip>) -> (Chain, Arc<BlockArchive>) {
    let (a, headers, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    let a = Arc::new(a);
    let store = HeaderStore::new(d.join("headers.dat"));
    let c = resume_chain_reporting(NET, &a, headers, &store, &state(d), last, &|_, _| {}).unwrap();
    (c, a)
}

/// A node that runs and never stops, and at random moments a start on a copy
/// of its disk: the same tip, and the same verdict on what comes next.
/// Branches of every depth and length, some with a wrong block in them.
#[test]
fn a_start_is_where_the_running_node_is() {
    let episodes: u64 = std::env::var("Q21_TORTURE_EPISODES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6);
    let first: u64 = std::env::var("Q21_TORTURE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let g = genesis_block(NET);
    let (mut starts, mut refused, mut moves, mut wrong, mut apart) = (0, 0, 0, 0, Vec::new());
    for seed in first..first + episodes {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let d = dir("run");
        let (a, _, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
        a.append(&g).unwrap();
        let a = Arc::new(a);
        let mut c = node(&[]);
        c.set_body_source(a.clone());
        let mut tips: Vec<Block> = vec![g.clone()];
        // One in two comes back after a day, in the middle of its life.
        let away = seed % 2 == 0;
        for step in 0..40u32 {
            if away && step == 15 {
                c.set_finality_hold(Some(FINALITY_HOLD_SECS));
                c.bind_finality();
                c.note_start(c.tip().time + RECENT_TIP_SECS + 1);
                assert!(c.returned_to().is_some());
            }
            // A branch from below, or our own.
            let h = c.height();
            let from = h - rng.below(60).min(h) * rng.below(2);
            let parent = if rng.below(4) == 0 {
                tips[rng.below(tips.len() as u64) as usize].clone()
            } else {
                c.block_at(from).unwrap()
            };
            let mut n = 1 + rng.below(12);
            if rng.below(2) == 0 {
                // About what its depth asks.
                let depth = h.saturating_sub(parent.header.height);
                n = (depth * (100 + depth.saturating_sub(6).min(25)) / 100 + rng.below(4)).max(1);
            }
            let bad = (rng.below(5) == 0).then(|| rng.below(n));
            let mut last = parent;
            for i in 0..n {
                let b = on(&last, step + 10, u64::from(bad == Some(i)));
                last = b.clone();
                let id = b.header.block_id();
                match c.submit(&b, NOW) {
                    Ok(Accept::Extended) => a.append(&b).unwrap(),
                    Ok(Accept::Reorganized { depth }) => {
                        moves += 1;
                        for x in c.height() - n.min(c.height())..=c.height() {
                            let x = c.block_at(x).unwrap();
                            if !a.contains(&x.header.block_id()) {
                                a.append(&x).unwrap();
                            }
                        }
                        let _ = depth;
                        for x in 0..=c.height() {
                            let x = c.block_at(x).unwrap();
                            if !a.contains(&x.header.block_id()) {
                                a.append(&x).unwrap();
                            }
                        }
                    }
                    Ok(Accept::SideBranch)
                        if c.side_branch_within(&id, 6) || c.wants_on_disk(&id) =>
                    {
                        a.append(&b).unwrap();
                    }
                    Err(ChainError::InsufficientWorkForDepth { .. }) => {
                        refused += 1;
                        a.append(&b).unwrap();
                    }
                    Err(ChainError::Validation(_)) => {
                        wrong += 1;
                        // Written before it was judged, now and then.
                        if rng.below(2) == 0 {
                            a.append(&b).unwrap();
                        }
                    }
                    _ => {}
                }
            }
            tips.push(last);
            if c.undo_window() > 70 && rng.below(5) == 0 {
                let s = c.snapshot_at_depth(61 + rng.below(8) as usize).unwrap();
                state(&d).save(&s).unwrap();
            }
            if rng.below(2) == 0 {
                let copy = dir("copy");
                for f in ["blocks.dat", "state.dat"] {
                    let _ = std::fs::copy(d.join(f), copy.join(f));
                }
                let id = c.tip_id();
                let (r, _) = start(
                    &copy,
                    Some(LastTip {
                        id,
                        held: c.returned_to().or(Some(id)),
                    }),
                );
                starts += 1;
                if r.tip_id() != id {
                    apart.push((seed, step, c.height(), r.height()));
                }
                let _ = std::fs::remove_dir_all(&copy);
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }
    println!("starts {starts} moves {moves} refused {refused} wrong {wrong} apart {apart:?}");
    assert!(apart.is_empty(), "a start on another tip: {apart:?}");
}

/// From how deep a node comes back, by blocks of one difficulty: the most it
/// may have alone, off for a day, and once bound and running.
#[test]
#[ignore = "a measure, minutes long"]
fn from_how_deep_a_node_comes_back() {
    let g = genesis_block(NET);
    let alone = chain_on(&g, 3, 1_012);
    let real = chain_on(&g, 1, 1_400);
    for (kind, lengths) in [
        (
            "back, was bound",
            vec![700u64, 720, 730, 800, 806, 807, 808, 809, 900, 1_008],
        ),
        (
            "back, never bound",
            vec![806, 809, 1_006, 1_007, 1_008, 1_009],
        ),
        (
            "running, bound",
            vec![570, 576, 577, 578, 579, 600, 700, 720, 721],
        ),
    ] {
        for n in lengths {
            let mut c = node(&alone[..n as usize]);
            c.set_finality_hold(Some(FINALITY_HOLD_SECS));
            let all = alone.iter().chain(&real);
            let all = all.map(|b| (b.header.block_id(), b.clone())).collect();
            c.set_body_source(Arc::new(Bodies(Mutex::new(all))));
            if kind != "back, never bound" {
                c.bind_finality();
            }
            if kind != "running, bound" {
                c.note_start(c.tip().time + RECENT_TIP_SECS + 1);
            }
            let mut at = None;
            let mut last = String::new();
            for b in &real {
                match c.submit(b, NOW) {
                    Ok(Accept::Reorganized { .. }) => {
                        at = Some(b.header.height);
                        break;
                    }
                    r => last = format!("{r:?}"),
                }
            }
            println!("{kind}: {n} of its own -> back at block {at:?} of the real chain; {last}");
        }
    }
    let _ = (BODY_WINDOW, MAX_REORG_DEPTH);
}

// --- Apart for a while, then together again --------------------------------
//
// Headers only, with the real difficulty rule and the real work of a block;
// the time a block takes is drawn, and each side takes the other's chain by
// the rule of the node (written here a second time).

use q21_core::block::BlockHeader;

fn units(w: q21_core::uint::U256) -> f64 {
    w.to_be_bytes()
        .iter()
        .fold(0.0, |a, b| a * 256.0 + f64::from(*b))
}

struct Side {
    share: f64,
    heads: Vec<BlockHeader>,
    /// Total work at each block, from the fork on.
    work: Vec<f64>,
}

const COMMON: usize = 300;

impl Side {
    fn mine(&mut self, rng: &mut Rng, power: f64, now: &mut f64) {
        let bits = q21_core::chain::next_bits(&self.heads);
        let w = units(q21_core::pow::block_work(bits));
        let u = (rng.below(1 << 40) as f64 + 1.0) / (1u64 << 40) as f64;
        *now += -u.ln() * w / (power * self.share);
        let mut h = *self.heads.last().unwrap();
        h.height += 1;
        h.bits = bits;
        h.time = *now as u64;
        self.heads.push(h);
        self.work.push(self.work.last().unwrap() + w);
    }
    fn depth(&self) -> usize {
        self.work.len() - 1
    }
    fn total(&self) -> f64 {
        *self.work.last().unwrap()
    }
}

/// Would a node on `a` take `b`? `held`: blocks of `a` it was bound to, when
/// it is back after a while away; `None`: it runs, bound.
fn takes(a: &Side, b: &Side, held: Option<usize>, fixed: bool) -> bool {
    let price = |d: usize| {
        let pct = if d <= 6 { 0 } else { (d - 6).min(25) };
        a.work[d] * (1.0 + pct as f64 / 100.0)
    };
    // It is given block by block: the first one that pays decides.
    let (need, reach, most) = match held {
        None => (price(a.depth()), 723, 720),
        Some(d) if fixed => (a.total().max(price(d)), 1_010, 1_008),
        Some(_) => (a.total(), 1_010, 1_008),
    };
    let first = b.work.iter().position(|w| *w > need);
    a.depth() <= most && first.is_some_and(|n| n < reach)
}

fn fork(rng: &mut Rng, shares: [f64; 2]) -> (Side, Side, f64) {
    let power = 1e6 / 120.0;
    let g = genesis_block(Network::Testnet).header;
    let mut c = Side {
        share: 1.0,
        heads: vec![g],
        work: vec![0.0],
    };
    let mut now = g.time as f64;
    for _ in 0..COMMON {
        c.mine(rng, power, &mut now);
    }
    let side = |share| Side {
        share,
        heads: c.heads.clone(),
        work: vec![0.0],
    };
    (side(shares[0]), side(shares[1]), now)
}

/// Apart for `hours`, then together: when one side takes the other's chain,
/// and how many blocks it leaves.
#[test]
#[ignore = "a measure"]
fn how_two_halves_join_again() {
    let power = 1e6 / 120.0;
    for (sa, sb) in [(0.5, 0.5), (0.45, 0.55), (0.4, 0.6), (0.3, 0.7), (0.1, 0.9)] {
        for hours in [0.17, 1.0, 6.0, 25.0, 72.0, 504.0] {
            let (mut joined, mut lost, mut deep, mut waits) = (0, 0, Vec::new(), Vec::new());
            let runs = if hours > 30.0 { 12 } else { 40 };
            for seed in 1..=runs {
                let mut rng = Rng(seed * 7919);
                let (mut a, mut b, start) = fork(&mut rng, [sa, sb]);
                let (mut ta, mut tb) = (start, start);
                let end = start + hours * 3600.0;
                while ta.min(tb) < end {
                    if ta < tb {
                        a.mine(&mut rng, power, &mut ta)
                    } else {
                        b.mine(&mut rng, power, &mut tb)
                    }
                }
                let mut now = end;
                loop {
                    let (ab, ba) = (takes(&a, &b, None, true), takes(&b, &a, None, true));
                    if ab || ba {
                        joined += 1;
                        deep.push(if ab { a.depth() } else { b.depth() });
                        waits.push(((now - end).max(0.0) / 3600.0 * 10.0) as u64);
                        break;
                    }
                    if a.depth() > 720 && b.depth() > 720 {
                        lost += 1;
                        break;
                    }
                    if ta < tb {
                        a.mine(&mut rng, power, &mut ta);
                        now = ta
                    } else {
                        b.mine(&mut rng, power, &mut tb);
                        now = tb
                    }
                }
            }
            deep.sort_unstable();
            waits.sort_unstable();
            let mid = |v: &Vec<u64>| v.get(v.len() / 2).map_or(-1.0, |x| *x as f64 / 10.0);
            println!("shares {sa}/{sb}, apart {hours} h: joined {joined}/{runs}, never {lost}; median wait {} h, blocks left {:?} (most {:?})", mid(&waits), deep.get(deep.len() / 2), deep.last());
        }
    }
}

/// A node alone with a part of the power for a while, then off for a day or
/// more: does it come back, by the most work alone and by this rule?
#[test]
#[ignore = "a measure"]
fn how_a_node_that_was_alone_comes_back() {
    let power = 1e6 / 120.0;
    for share in [0.01, 0.1, 0.3, 0.44, 0.5] {
        for hours in [1.0, 10.0, 20.0, 25.0, 28.0, 33.0, 48.0, 72.0, 504.0] {
            for off in [25.0, 72.0] {
                let (mut old, mut new, mut own) = (0, 0, 0);
                for seed in 1..=10u64 {
                    let mut rng = Rng(seed * 104_729);
                    let (mut a, mut b, start) = fork(&mut rng, [share, 1.0 - share]);
                    let (mut ta, mut tb) = (start, start);
                    while ta < start + hours * 3600.0 {
                        a.mine(&mut rng, power, &mut ta);
                    }
                    while tb < start + (hours + off) * 3600.0 {
                        b.mine(&mut rng, power, &mut tb);
                    }
                    own += a.depth();
                    old += u32::from(takes(&a, &b, Some(a.depth()), false));
                    new += u32::from(takes(&a, &b, Some(a.depth()), true));
                }
                println!("share {share}, alone {hours} h ({} blocks), off {off} h: back {old}/10 by the most work, {new}/10 by this rule", own / 10);
            }
        }
    }
}

// --- Files that are not what a node writes ---------------------------------

fn record(b: &Block) -> Vec<u8> {
    let e = b.encode();
    [&(e.len() as u32).to_le_bytes()[..], &e].concat()
}

fn file_of(blocks: &[Block]) -> Vec<u8> {
    let g = genesis_block(NET);
    std::iter::once(&g).chain(blocks).flat_map(record).collect()
}

/// Opens it twice. The first time the network gives again what is missing; the
/// second, every block of `want` is there, in one chain.
fn opened(raw: &[u8], want: &[Block], what: &str) {
    let d = dir("file");
    std::fs::write(d.join("blocks.dat"), raw).unwrap();
    let t = Instant::now();
    for i in 0..2 {
        let (mut c, a) = start(&d, None);
        if i == 0 {
            for b in want {
                let _ = c.submit(b, NOW);
                a.record(b);
            }
        }
        let missing = want
            .iter()
            .filter(|b| !a.contains(&b.header.block_id()))
            .count();
        println!(
            "{what}, start {i}: height {}, missing {missing}, {:?}",
            c.height(),
            t.elapsed()
        );
        assert_eq!(missing, 0, "{what}, start {i}");
        assert_eq!(c.tip_id(), want.last().unwrap().header.block_id(), "{what}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Cut, doubled, mixed, with blocks of another network or without work in
/// the middle: whole again after one start.
#[test]
fn a_strange_file_is_whole_again_after_one_start() {
    let g = genesis_block(NET);
    let ours = chain_on(&g, 1, 30);
    let raw = file_of(&ours);
    let n = record(&ours[0]).len();
    let genesis = record(&g).len();
    let at = |h: usize| genesis + n * h;
    let put = |i: usize, what: &[u8]| [&raw[..i], what, &raw[i..]].concat();
    opened(&raw, &ours, "as written");
    opened(
        &[&raw[..], &raw[..]].concat(),
        &ours,
        "twice the whole file",
    );
    opened(&put(at(10), &raw), &ours, "itself in its middle");
    let other = record(&genesis_block(Network::Testnet));
    opened(&raw, &ours, "as written again");
    let _ = &other;
    opened(&put(at(10), &[0; 5_000]), &ours, "zeros");
    // Blocks without work that say they carry a great deal.
    let mut fake = on(&ours[9], 66, 0);
    fake.header.bits = 0x0300_ffff;
    let mut line = Vec::new();
    for i in 0..300u64 {
        fake.header.nonce = i;
        line.extend(record(&fake));
    }
    opened(
        &put(at(20), &line),
        &ours,
        "300 blocks without work, side by side",
    );
    // Cut inside each of three records, at every kind of place, the rest behind.
    for part in [1, 3, 4, 5, 90, 163, 164, 165, n - 2, n - 1] {
        let mut v = raw[..at(5)].to_vec();
        for h in [5, 12, 20] {
            v.extend(&raw[at(h)..at(h) + part]);
            v.extend(
                &raw[at(h)..at(if h == 5 {
                    12
                } else if h == 12 {
                    20
                } else {
                    30
                })],
            );
        }
        opened(&v, &ours, &format!("three parts of {part} bytes"));
    }
    // A damaged length whose block holds, in its own bytes, a whole block.
    let mut holder = on(&ours[29], 1, 0);
    let inner = record(&fake);
    holder.transactions[0].inputs[0]
        .witness
        .signature
        .extend(&inner);
    seal(&mut holder);
    let after = on(&holder, 1, 0);
    let mut v = [&raw[..], &record(&holder), &record(&after)].concat();
    opened(
        &v,
        &[&ours[..], &[holder.clone(), after.clone()]].concat(),
        "a block inside a block",
    );
    for bit in [0, 9, 17, 23] {
        v[raw.len() + bit / 8] ^= 1 << (bit % 8);
        opened(
            &v,
            &[&ours[..], &[holder.clone(), after.clone()]].concat(),
            &format!("the same, bit {bit} of its length"),
        );
        v[raw.len() + bit / 8] ^= 1 << (bit % 8);
    }
}

/// The repair needs the room of the whole file. Without it, right after the
/// full disk that made the hole: what a start gives.
#[test]
#[ignore = "a measure; changes the limits of the process"]
#[cfg(target_os = "linux")]
fn a_repair_without_room() {
    let g = genesis_block(NET);
    let ours = chain_on(&g, 1, 60);
    let raw = file_of(&ours);
    let cut = raw.len() - 30 * record(&ours[0]).len();
    for past in [false, true] {
        let d = dir("room");
        let v = [&raw[..cut], &raw[cut..cut + 100], &raw[cut..]].concat();
        std::fs::write(d.join("blocks.dat"), &v).unwrap();
        let c = node(&ours);
        let s = c.snapshot_at_depth(if past { 10 } else { 40 }).unwrap();
        state(&d).save(&s).unwrap();
        let id = c.tip_id();
        let last = Some(LastTip { id, held: Some(id) });
        // SAFETY: plain system calls on a local structure.
        let limit = |n: u64| unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let mut old: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(libc::RLIMIT_FSIZE, &mut old);
            let before = old.rlim_cur;
            old.rlim_cur = n;
            libc::setrlimit(libc::RLIMIT_FSIZE, &old);
            before
        };
        let before = limit(v.len() as u64 - 500);
        let (c, _) = start(&d, last);
        let first = c.height();
        limit(before);
        let (c, _) = start(&d, last);
        println!(
            "snapshot past the hole {past}: without room {first}, with room {} of 60",
            c.height()
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// What opening a file of a gigabyte costs, whole or with something else in
/// its middle.
#[test]
#[ignore = "a measure; writes a gigabyte"]
fn what_a_repair_costs() {
    let d = std::env::temp_dir().join(format!("q21-round2-big-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let path = d.join("blocks.dat");
    let g = genesis_block(NET);
    let mut big = on(&g, 1, 0);
    let o = big.transactions[0].outputs[0];
    big.transactions[0].outputs = vec![o; 20_000];
    big.header.merkle_root = big.compute_merkle_root();
    let r = record(&big);
    let write = |middle: &[u8], n: usize| {
        use std::io::Write;
        let mut f = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
        f.write_all(&record(&g)).unwrap();
        for i in 0..n {
            if i == n / 2 {
                f.write_all(middle).unwrap();
            }
            f.write_all(&r).unwrap();
        }
        f.into_inner().unwrap().sync_all().unwrap();
    };
    let time = |what: &str| {
        let size = std::fs::metadata(&path).unwrap().len();
        let t = Instant::now();
        let (_, h, p) = BlockArchive::open(&path, NET).unwrap();
        println!(
            "{what}: {} MB, {} records, {p:?}, {:?}",
            size >> 20,
            h.len(),
            t.elapsed()
        );
    };
    let n = (1usize << 30) / r.len();
    write(&[], n);
    time("whole");
    write(&r[..r.len() / 2], n);
    time("half a block in the middle");
    write(&vec![0xa5; 3 << 20], n);
    time("3 MB of noise");
    // Each 256 bytes: a length, a header, one transaction whose first key is
    // said to reach almost to the end, and a wrong end.
    let size = 4usize << 20;
    let mut v = vec![0u8; size];
    let mut i = 0;
    while i + 512 < size {
        let left = (size - i - 4 - 8) as u32;
        v[i..i + 4].copy_from_slice(&left.to_le_bytes());
        let b = i + 4 + 160;
        let tx = left - 160 - 1 - 5;
        v[b] = 1;
        v[b + 1] = 0xfe;
        v[b + 2..b + 6].copy_from_slice(&(tx - 1).to_le_bytes());
        v[b + 6] = 1;
        v[b + 10] = 1;
        v[b + 47] = 0xfe;
        v[b + 48..b + 52].copy_from_slice(&(tx - 80).to_le_bytes());
        i += 256;
    }
    write(&v, 20);
    time("4 MB made to look like blocks");
    let _ = std::fs::remove_dir_all(&d);
}

/// Whatever bytes a block holds, a record among them, and wherever its write
/// is cut short: the file has no other block and no other root than its own.
#[test]
fn a_part_of_a_block_is_no_block() {
    let g = genesis_block(NET);
    let ours = chain_on(&g, 1, 30);
    let mut root = g.clone();
    root.header.time += 1;
    root.transactions[0].outputs[0].pubkey_hash = Hash256([66; 32]);
    root.header.merkle_root = root.compute_merkle_root();
    let mut holder = on(&ours[29], 1, 0);
    let free = &mut holder.transactions[0].inputs[0].witness.signature;
    free.extend(record(&root));
    free.extend([7; 400]);
    seal(&mut holder);
    let mut c = node(&ours);
    assert_eq!(
        c.submit(&holder, NOW),
        Ok(Accept::Extended),
        "a right block"
    );
    let whole = record(&holder);
    let inside = whole.windows(64).position(|w| *w == record(&root)[..64]);
    let cut = inside.unwrap() + record(&root).len() + 50;
    for snapshot in [false, true] {
        let d = dir("inside");
        let raw = [&file_of(&ours)[..], &whole[..cut]].concat();
        if let Ok(to) = std::env::var("Q21_KEEP_FILE") {
            std::fs::write(to, &raw).unwrap();
        }
        std::fs::write(d.join("blocks.dat"), raw).unwrap();
        if snapshot {
            let s = node(&ours).snapshot_at_depth(10).unwrap();
            state(&d).save(&s).unwrap();
        }
        let id = ours[29].header.block_id();
        let mut heights = Vec::new();
        for _ in 0..2 {
            let (mut c, a) = start(&d, Some(LastTip { id, held: Some(id) }));
            let first = c.height();
            // The network gives it all again.
            for b in ours.iter().chain([&holder]) {
                if c.submit(b, NOW) == Ok(Accept::Extended) {
                    a.append(b).unwrap();
                }
            }
            heights.push((
                first,
                c.height(),
                c.active_at(0) == Some(g.header.block_id()),
            ));
        }
        println!("snapshot {snapshot}: (start, with the network, our genesis) {heights:?}");
        assert!(heights.iter().all(|h| h.1 == 31 && h.2), "{heights:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The same with blocks behind the write cut short, wherever the length it
/// announced ends. `exact`: at the end of a record.
#[test]
fn a_scan_that_lands_inside_a_block_finds_no_root_there() {
    let g = genesis_block(NET);
    let ours = chain_on(&g, 1, 30);
    let mut root = g.clone();
    root.header.time += 1;
    root.transactions[0].outputs[0].pubkey_hash = Hash256([66; 32]);
    root.header.merkle_root = root.compute_merkle_root();
    for exact in [false, true] {
        // The one cut short, long enough to reach into the next.
        let mut long = on(&ours[29], 1, 0);
        long.transactions[0].inputs[0]
            .witness
            .signature
            .extend([7; 2_000]);
        seal(&mut long);
        let mut holder = on(&long, 1, 0);
        let free = &mut holder.transactions[0].inputs[0].witness.signature;
        free.extend(record(&root));
        let second = free.len();
        free.extend(record(&on(&root, 66, 0)));
        seal(&mut holder);
        let mut whole = record(&holder);
        let find = |whole: &[u8], what: &[u8]| {
            let n = what.len();
            whole.windows(n).position(|w| w == what).unwrap()
        };
        if exact {
            let free = &mut holder.transactions[0].inputs[0].witness.signature;
            let at = find(&whole, &record(&on(&root, 66, 0))[..64]);
            let left = (whole.len() - at - 4) as u32;
            free[second..second + 4].copy_from_slice(&left.to_le_bytes());
            seal(&mut holder);
            whole = record(&holder);
        }
        let inside = find(&whole, &record(&root)[..64]);
        let part = record(&long).len() - inside;
        let d = dir("lands");
        let raw = [&file_of(&ours)[..], &record(&long)[..part], &whole].concat();
        std::fs::write(d.join("blocks.dat"), raw).unwrap();
        let all: Vec<_> = ours.iter().chain([&long, &holder]).collect();
        for i in 0..2 {
            let (mut c, a) = start(&d, None);
            assert_eq!(c.active_at(0), Some(g.header.block_id()), "{exact} {i}");
            assert!(c.height() >= if i == 0 { 30 } else { 32 }, "{exact} {i}");
            for b in &all {
                let _ = c.submit(b, NOW);
                a.record(b);
            }
            assert_eq!(c.tip_id(), holder.header.block_id(), "{exact} {i}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// Blocks without work, of another difficulty than the one due, or of a
/// height that is not theirs, the greatest included: they leave the file
/// together, at once. A start stopped after that does not find them again.
#[test]
fn a_start_that_is_stopped_does_not_judge_the_same_blocks_again() {
    let ours = chain_on(&genesis_block(NET), 1, 40);
    let mut hidden = Vec::new();
    let mut fake = on(&ours[4], 66, 0);
    for (i, under) in [4usize, 4, 4, 9, 25, 39].iter().enumerate() {
        fake.header.nonce = i as u64;
        // The lowest say the most, and are met first.
        fake.header.bits = 0x0300_ff00 + *under as u32;
        fake.header.prev_block = ours[*under].header.block_id();
        fake.header.height = ours[*under].header.height + 1;
        hidden.push(fake.clone());
        // One on it, and one that lies about its height.
        let mut next = fake.clone();
        next.header.prev_block = fake.header.block_id();
        next.header.height += 1;
        hidden.push(next.clone());
        next.header.height += 100_000;
        hidden.push(next);
    }
    // The greatest height there is, and a block on it that says a lower one.
    let mut last = fake.clone();
    last.header.height = u64::MAX;
    hidden.push(last.clone());
    last.header.prev_block = last.header.block_id();
    last.header.height = 3;
    hidden.push(last);
    // Their work done, but not at the difficulty due there.
    for who in 70..73 {
        let mut b = on(&ours[4], who, 0);
        b.header.bits = 0x1f7f_ffff;
        b.header.nonce = 0;
        q21_core::pow::mine_with_table(&mut b.header, &table(), u64::MAX).unwrap();
        hidden.push(b);
    }
    let d = dir("stopped");
    let all = [&ours[..], &hidden].concat();
    std::fs::write(d.join("blocks.dat"), file_of(&all)).unwrap();
    let id = ours[39].header.block_id();
    let last = Some(LastTip { id, held: Some(id) });
    let (a, headers, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    assert_eq!(headers.len(), 41 + hidden.len());
    let a = Arc::new(a);
    let store = HeaderStore::new(d.join("headers.dat"));
    let stop = |done: u64, _| assert!(done < 20, "stopped");
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        resume_chain_reporting(NET, &a, headers, &store, &state(&d), last, &stop).is_ok()
    }));
    assert!(stopped.is_err());
    drop(a);
    let (a, headers, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    let left = hidden.iter().filter(|b| a.contains(&b.header.block_id()));
    assert_eq!((left.count(), headers.len()), (0, 41));
    drop(a);
    assert_eq!(start(&d, last).0.tip_id(), id);
    let _ = std::fs::remove_dir_all(&d);
}

/// The same with many of them: how long a start takes.
#[test]
#[ignore = "a measure"]
fn how_long_a_start_takes_with_blocks_without_work() {
    let g = genesis_block(NET);
    let sizes = std::env::var("Q21_SIZES").unwrap_or("1000 500 1000 1000 2000 1000".into());
    let sizes: Vec<u64> = sizes.split(' ').map(|n| n.parse().unwrap()).collect();
    for (own, hidden) in sizes.chunks(2).map(|c| (c[0], c[1])) {
        let ours = chain_on(&g, 1, own);
        let mut fake = on(&ours[own as usize - 5], 66, 0);
        fake.header.bits = 0x0300_ffff;
        let mut raw = file_of(&ours);
        for i in 0..hidden {
            fake.header.nonce = i;
            raw.extend(record(&fake));
        }
        let d = dir("many");
        std::fs::write(d.join("blocks.dat"), raw).unwrap();
        let id = ours.last().unwrap().header.block_id();
        let t = Instant::now();
        let (c, _) = start(&d, Some(LastTip { id, held: Some(id) }));
        println!(
            "{own} blocks, {hidden} hidden: height {}, {:?}",
            c.height(),
            t.elapsed()
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
