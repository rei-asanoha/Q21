//! 0.5.4: anchored blocks (`validate::anchors`). At an anchored height a
//! chain may carry only the anchored block, and finality never binds below
//! the last anchor: a node alone with a peer that hands it a chain of its own
//! can no longer be bound to it, and a false branch forking below an anchor
//! can never pass it.
//!
//! The anchors are those of the testnet; on regtest an audit build sets them
//! for this process.

use q21_core::address::Network;
use q21_core::chain::{genesis_block, Chain, ChainError, GENESIS_TIME};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::hash::Hash256;
use q21_core::sig::SchemeId;
use q21_core::validate::{self, ValidationError};

const NET: Network = Network::Regtest;
const TRIES: u64 = 50_000_000;

fn grow(c: &mut Chain, blocks: u64, start: u64, miner: u8, now: u64) {
    for _ in 0..blocks {
        let t = start + (c.height() + 1) * TARGET_BLOCK_SECS;
        let b = c
            .mine_block(Hash256([miner; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .expect("mined");
        c.submit(&b, now).expect("accepted");
    }
}

/// The anchors of regtest are the process's: one test at a time.
static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A node that an earlier release left bound to a false chain, above its last
/// anchor: the release that anchors a block there frees it at the start, with
/// or without its snapshot, and it joins the real chain.
#[test]
fn a_new_anchor_frees_a_node_bound_to_a_false_chain() {
    use q21_core::chain::{Journal, LastTip};
    use q21_core::pruning::resume_chain_reporting;
    use q21_core::state::StateStore;
    use q21_core::store::{BlockArchive, HeaderStore};
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    validate::audit_set_anchors(NET, vec![]);
    let now = GENESIS_TIME + 10_000_000;
    let mut real = Chain::new(NET, genesis_block(NET));
    grow(&mut real, 15, GENESIS_TIME, 1, now);
    let mut held = Chain::new(NET, genesis_block(NET));
    grow(&mut held, 5, GENESIS_TIME, 1, now);
    grow(&mut held, 20, GENESIS_TIME + 7, 2, now);
    for snapshot in [None, Some(10)] {
        let d = std::env::temp_dir().join(format!(
            "q21-anchor-frees-{snapshot:?}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (a, _, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
        for h in 0..=held.height() {
            a.record(&held.block_at(h).unwrap());
        }
        drop(a);
        let state = StateStore::new_sealed(d.join("state.dat"), [4; 32]);
        if let Some(depth) = snapshot {
            state.save(&held.snapshot_at_depth(depth).unwrap()).unwrap();
        }
        let start = || {
            let (a, headers, _) = BlockArchive::open(d.join("blocks.dat"), NET).unwrap();
            let id = held.tip_id();
            let last = Some(LastTip { id, held: Some(id) });
            let store = HeaderStore::new(d.join("headers.dat"));
            let a = std::sync::Arc::new(a);
            resume_chain_reporting(NET, &a, headers, &store, &state, last, &|_, _| {}).unwrap()
        };
        validate::audit_set_anchors(NET, vec![]);
        assert_eq!(start().tip_id(), held.tip_id(), "the earlier release");
        let anchored = real.active_at(8).unwrap();
        validate::audit_set_anchors(NET, vec![(8, anchored)]);
        let mut c = start();
        // What is below the anchor is kept, snapshot or not.
        assert!(!c.finality_binds());
        assert_eq!(c.height(), 7, "{snapshot:?}");
        for h in 1..=real.height() {
            let b = real.block_at(h).unwrap();
            let r = c.submit(&b, now);
            assert!(r.is_ok(), "block {h}: {r:?}");
        }
        assert_eq!(c.tip_id(), real.tip_id(), "{snapshot:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// Below the last anchor the most work is enough, for a node back after a
/// while as for one that never was bound: finality held nothing there.
#[test]
fn below_the_last_anchor_a_node_back_after_a_day_follows_the_most_work() {
    use q21_core::chain::{FINALITY_HOLD_SECS, RECENT_TIP_SECS};
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    validate::audit_set_anchors(NET, vec![]);
    let now = GENESIS_TIME + 10_000_000;
    let mut real = Chain::new(NET, genesis_block(NET));
    grow(&mut real, 1_000, GENESIS_TIME, 1, now);
    let mut own = Chain::new(NET, genesis_block(NET));
    grow(&mut own, 900, GENESIS_TIME + 7, 2, now);
    validate::audit_set_anchors(NET, vec![(1_000, real.tip_id())]);
    // More bodies than memory keeps: from the disk, as in a node.
    struct Bodies(std::collections::HashMap<Hash256, q21_core::block::Block>);
    impl q21_core::chain::BodySource for Bodies {
        fn body(&self, id: &Hash256) -> Option<q21_core::block::Block> {
            self.0.get(id).cloned()
        }
    }
    let all = [&real, &own].into_iter();
    let all = all.flat_map(|c| (0..=c.height()).map(|h| c.block_at(h).unwrap()));
    let all = all.map(|b| (b.header.block_id(), b)).collect();
    let bodies = std::sync::Arc::new(Bodies(all));
    for bound_once in [false, true] {
        let mut c = Chain::new(NET, genesis_block(NET));
        c.set_finality_hold(Some(FINALITY_HOLD_SECS));
        c.set_body_source(bodies.clone());
        for h in 1..=own.height() {
            c.connect(&own.block_at(h).unwrap(), now).unwrap();
        }
        if bound_once {
            c.bind_finality();
        }
        c.note_start(c.tip().time + RECENT_TIP_SECS + 1);
        assert_eq!(c.returned_to().is_some(), bound_once);
        let mut last = None;
        let moved = (1..=real.height()).find(|h| {
            last = Some(c.submit(&real.block_at(*h).unwrap(), now));
            c.active_at(1) == real.active_at(1)
        });
        assert_eq!(moved, Some(901), "bound once: {bound_once}, {last:?}");
    }
}

#[test]
fn a_chain_without_the_anchored_block_cannot_pass_it() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    validate::audit_set_anchors(NET, vec![]);
    let now = GENESIS_TIME + 10_000_000;
    // The real chain, three blocks.
    let mut real = Chain::new(NET, genesis_block(NET));
    grow(&mut real, 3, GENESIS_TIME, 1, now);
    let anchored = real.block_at(2).expect("block 2").header.block_id();
    validate::audit_set_anchors(NET, vec![(2, anchored)]);
    assert_eq!(validate::last_anchor_height(NET), 2);
    assert!(validate::check_anchor(NET, 2, &anchored).is_ok());
    assert!(
        validate::check_anchor(NET, 3, &Hash256([9; 32])).is_ok(),
        "not an anchored height"
    );

    // A chain of its own, from the genesis: its block 2 is not the anchor.
    let mut other = Chain::new(NET, genesis_block(NET));
    grow(&mut other, 1, GENESIS_TIME + 7, 2, now);
    let b2 = other
        .mine_block(
            Hash256([2; 32]),
            SchemeId::LamportOts,
            &[],
            GENESIS_TIME + 7 + 2 * TARGET_BLOCK_SECS,
            TRIES,
        )
        .expect("mined");
    assert_eq!(b2.header.height, 2);
    assert_ne!(b2.header.block_id(), anchored);
    match other.submit(&b2, now) {
        Err(ChainError::Validation(ValidationError::NotTheAnchor { height: 2 })) => {}
        r => panic!("a block other than the anchor at its height: {r:?}"),
    }
    match other.check_header(&b2.header, now) {
        Err(ChainError::Validation(ValidationError::NotTheAnchor { height: 2 })) => {}
        r => panic!("its header alone: {r:?}"),
    }

    // The same branch offered to the real chain, as a fork: refused at the
    // anchored height too.
    let fork1 = other.block_at(1).expect("block 1 of the other chain");
    let _ = real.submit(&fork1, now);
    match real.submit(&b2, now) {
        Err(ChainError::Validation(ValidationError::NotTheAnchor { height: 2 })) => {}
        r => panic!("the fork at the anchored height: {r:?}"),
    }
    assert_eq!(real.height(), 3, "the real chain stays where it was");

    // Finality never binds below the last anchor, even with no hold at all.
    let mut young = Chain::new(NET, genesis_block(NET));
    young.set_finality_hold(None);
    assert!(!young.finality_binds(), "at the genesis, below the anchor");
    grow(&mut young, 1, GENESIS_TIME, 1, now);
    assert!(!young.finality_binds(), "at block 1, below the anchor");
    grow(&mut young, 1, GENESIS_TIME, 1, now);
    assert_eq!(
        young.block_at(2).map(|b| b.header.block_id()),
        Some(anchored),
        "the same chain, the same blocks"
    );
    assert!(young.finality_binds(), "at the anchor");
}

#[test]
fn the_testnet_anchors_are_well_formed() {
    let anchors = validate::anchors(Network::Testnet);
    // Lowest first, and each a block id.
    assert!(anchors.windows(2).all(|w| w[0].0 < w[1].0));
    // Closer than the undo window, from the genesis on: a node misled between
    // two anchors can always come back.
    let mut previous = 0;
    for (h, _) in &anchors {
        assert!(
            h - previous < q21_core::consensus::BODY_WINDOW as u64,
            "gap below {h}"
        );
        previous = *h;
    }
    assert!(!anchors.is_empty(), "the testnet has anchors");
    for (h, id) in &anchors {
        assert!(*h > 0);
        assert_ne!(*id, Hash256::ZERO);
    }
    assert!(validate::anchors(Network::Mainnet).is_empty());
}
