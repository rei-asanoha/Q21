//! Anchors that contradict what a node has: a right one, a wrong one, on a
//! whole folder and on a pruned one.

#![cfg(feature = "audit")]

use q21_core::address::Network;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Accept, Chain, LastTip};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::hash::Hash256;
use q21_core::pruning::{complete_header_store, prune, resume_chain_reporting, Policy};
use q21_core::sig::SchemeId;
use q21_core::state::StateStore;
use q21_core::store::{BlockArchive, HeaderStore};
use q21_core::validate::audit_set_anchors;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const NET: Network = Network::Regtest;

fn grow(c: &mut Chain, n: u64, who: u8) {
    for _ in 0..n {
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block(Hash256([who; 32]), SchemeId::LamportOts, &[], t, 50_000_000)
            .unwrap();
        c.connect(&b, t).unwrap();
    }
}

fn blocks(c: &Chain) -> Vec<Block> {
    (1..=c.height()).map(|h| c.block_at(h).unwrap()).collect()
}

fn state(d: &Path) -> StateStore {
    StateStore::new_sealed(d.join("state.dat"), [4; 32])
}

fn start(d: &Path, tip: Hash256) -> (Chain, Arc<BlockArchive>) {
    let (a, headers, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    let a = Arc::new(a);
    let store = HeaderStore::new(d.join("headers.dat"));
    let last = Some(LastTip {
        id: tip,
        held: Some(tip),
    });
    let c = resume_chain_reporting(NET, &a, headers, &store, &state(d), last, &|_, _| {});
    let mut c = c.expect("a start");
    c.set_body_source(a.clone());
    (c, a)
}

/// A folder with the chain of `c`, its snapshot 20 below the tip.
fn folder(c: &Chain, name: &str, pruned: bool) -> PathBuf {
    let d = std::env::temp_dir().join(format!("q21-anchors-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let (a, _, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
    a.append(&genesis_block(NET)).unwrap();
    for b in blocks(c) {
        a.append(&b).unwrap();
    }
    let s = c.snapshot_at_depth(20).unwrap();
    state(&d).save(&s).unwrap();
    if pruned {
        let store = HeaderStore::new(d.join("headers.dat"));
        complete_header_store(c, &store, s.height).unwrap();
        let p = Policy {
            kept_bodies: 25,
            step: 1,
        };
        let done = prune(c, &a, &store, &state(&d), NET, p, &mut 0).unwrap();
        assert!(done.is_some(), "pruned");
    }
    d
}

/// The network gives its chain: what the node does not have is taken, and
/// written. Returns the height at the next start too.
fn network(c: &mut Chain, a: &BlockArchive, real: &[Block]) {
    for b in real {
        if c.has_block(&b.header.block_id()) {
            continue;
        }
        let at = c.height();
        match c.submit(b, u64::MAX / 2) {
            Ok(Accept::Extended | Accept::SideBranch) => a.append(b).unwrap(),
            Ok(Accept::Reorganized { depth }) => {
                for h in at - depth + 1..=c.height() {
                    let b = c.block_at(h).unwrap();
                    if !a.contains(&b.header.block_id()) {
                        a.append(&b).unwrap();
                    }
                }
            }
            r => println!("  {} {r:?}", b.header.height),
        }
    }
}

#[test]
fn an_anchor_never_makes_a_folder_unusable() {
    let mut real = Chain::new(NET, genesis_block(NET));
    grow(&mut real, 80, 1);
    let all = blocks(&real);
    let mut liar = Chain::new(NET, genesis_block(NET));
    for b in &all[..25] {
        liar.connect(b, u64::MAX / 2).unwrap();
    }
    grow(&mut liar, 50, 9);
    let right = |h: u64| (h, real.active_at(h).unwrap());
    for pruned in [false, true] {
        for (kind, chain, anchors, lost) in [
            (
                "right anchors, right chain",
                &real,
                vec![right(10), right(40), right(70)],
                0,
            ),
            (
                "an anchor above the tip",
                &real,
                vec![right(10), (90, Hash256([3; 32]))],
                0,
            ),
            (
                "right anchors, false chain",
                &liar,
                vec![right(10), right(40)],
                1,
            ),
            (
                "a wrong anchor, right chain",
                &real,
                vec![(40, Hash256([3; 32]))],
                2,
            ),
        ] {
            audit_set_anchors(NET, vec![]);
            let d = folder(chain, "a", pruned);
            audit_set_anchors(NET, anchors);
            let (mut c, a) = start(&d, chain.tip_id());
            let first = c.height();
            network(&mut c, &a, &all);
            let after = c.height();
            let tip = c.tip_id();
            drop((c, a));
            let (c, a) = start(&d, tip);
            let second = c.height();
            drop((c, a));
            // The next release, its anchors right.
            audit_set_anchors(NET, vec![right(10), right(40)]);
            let (mut c, a) = start(&d, tip);
            let repaired = c.height();
            network(&mut c, &a, &all);
            println!("{kind}, pruned {pruned}: first start {first}, with the network {after}, next start {second}; anchors right again {repaired}, then {}", c.height());
            assert_eq!(c.tip_id(), real.tip_id(), "{kind}, pruned {pruned}");
            match lost {
                0 => assert_eq!((first, second), (80, 80)),
                1 => assert_eq!((after, second), (80, 80)),
                _ => assert!(after < 40),
            }
            drop((c, a));
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}
