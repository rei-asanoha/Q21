//! Branches that must not move a node, nor cost it twice.

#![cfg(feature = "audit")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::{Block, BlockHeader};
use q21_core::chain::{
    genesis_block, Accept, Chain, ChainError, FINALITY_HOLD_SECS, GENESIS_TIME, RECENT_TIP_SECS,
};
use q21_core::consensus::{MAX_FUTURE_TIME, MAX_REORG_DEPTH, TARGET_BLOCK_SECS};
use q21_core::hash::Hash256;
use q21_core::memhard::{epoch_of, PowTable, TableParams};
use q21_core::pow;
use q21_core::sig::SchemeId;
use q21_core::validate::ValidationError;

const NET: Network = Network::Regtest;
const TRIES: u64 = 50_000_000;

/// Mines `blocks` valid blocks onto `c`, paid to `miner`, connecting each.
fn grow(c: &mut Chain, blocks: u64, miner: u8) {
    for _ in 0..blocks {
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block(Hash256([miner; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .expect("mined");
        c.connect(&b, t + 1).expect("connected");
    }
}

/// Re-mines a block after its body was altered: restores a valid proof of work
/// at the same announced difficulty (`bits` unchanged).
fn remine(b: &mut Block) {
    b.header.merkle_root = b.compute_merkle_root();
    b.header.uncles_root = b.compute_uncles_root();
    b.header.nonce = 0;
    let table = PowTable::build(TableParams::for_network(NET), epoch_of(b.header.height));
    pow::mine_with_table(&mut b.header, &table, TRIES).expect("re-mined");
}

/// A block that takes more than it is owed, its work done.
fn greedy(c: &Chain, miner: u8) -> Block {
    let t = c.tip().time + TARGET_BLOCK_SECS;
    let mut b = c
        .mine_block(Hash256([miner; 32]), SchemeId::LamportOts, &[], t, TRIES)
        .expect("candidate");
    let due = b.transactions[0].outputs[0].value.units();
    b.transactions[0].outputs[0].value = Amount::from_units(due + 1);
    remine(&mut b);
    b
}

/// A block of the right form on `parent`; its branch never gets judged that
/// far, so that what it holds does not matter.
fn built_on(c: &Chain, template: &Block, parent: &BlockHeader) -> Block {
    let mut b = template.clone();
    b.header.prev_block = parent.block_id();
    b.header.height = parent.height + 1;
    b.header.time = parent.time + TARGET_BLOCK_SECS;
    b.header.bits = c.next_bits_after(parent.block_id());
    remine(&mut b);
    b
}

/// A branch whose first block is wrong, and whose work leads: judged once,
/// and nothing of ours is undone for what is added to it.
#[test]
fn a_wrong_branch_is_judged_once_however_long_it_grows() {
    for depth in [1u64, 6, 50] {
        let mut node = Chain::new(NET, genesis_block(NET));
        grow(&mut node, depth, 1);
        let ours = node.tip_id();
        let base = greedy(&Chain::new(NET, genesis_block(NET)), 9);
        let now = GENESIS_TIME + 10_000_000;
        let first = node.submit(&base, now);
        assert_eq!(first, Ok(Accept::SideBranch));
        let mut branch = vec![base.header];
        // Up to the block that makes it lead by what the depth asks.
        let judged = loop {
            let b = built_on(&node, &base, branch.last().unwrap());
            branch.push(b.header);
            match node.submit(&b, now) {
                Ok(Accept::SideBranch) | Err(ChainError::InsufficientWorkForDepth { .. }) => {}
                other => break other,
            }
            assert!(branch.len() < 200, "never judged");
        };
        assert!(
            matches!(
                judged,
                Err(ChainError::Validation(
                    ValidationError::ExcessiveSubsidy { .. }
                ))
            ),
            "{judged:?}"
        );
        assert_eq!(node.tip_id(), ours);
        assert_eq!(node.refused_among(&branch).len(), branch.len());
        // From there on, nothing is undone: the block is not even looked at.
        let bits = base.header.bits;
        for _ in 0..3 {
            let parent = *branch.last().unwrap();
            let mut b = base.clone();
            b.header.prev_block = parent.block_id();
            b.header.height = parent.height + 1;
            b.header.time = parent.time + TARGET_BLOCK_SECS;
            b.header.bits = bits;
            remine(&mut b);
            assert_eq!(node.submit(&b, now), Err(ChainError::BuiltOnRefused));
            assert_eq!(
                node.check_header(&b.header, now),
                Err(ChainError::BuiltOnRefused)
            );
            assert!(!node.has_block(&b.header.block_id()));
        }
        // And the node goes on with its own.
        grow(&mut node, 1, 1);
    }
}

/// The same at the tip: a wrong block sent again is not judged again.
#[test]
fn a_wrong_block_at_the_tip_is_judged_once() {
    let mut node = Chain::new(NET, genesis_block(NET));
    grow(&mut node, 3, 1);
    let bad = greedy(&node, 9);
    let now = bad.header.time + 1;
    assert!(matches!(
        node.submit(&bad, now),
        Err(ChainError::Validation(
            ValidationError::ExcessiveSubsidy { .. }
        ))
    ));
    assert_eq!(node.submit(&bad, now), Err(ChainError::RefusedBefore));
    let good = node
        .mine_block(Hash256([1; 32]), SchemeId::LamportOts, &[], now, TRIES)
        .unwrap();
    assert_eq!(node.submit(&good, now), Ok(Accept::Extended));
}

/// What is not the block's own fault condemns nothing: another body under
/// its header (CVE-2012-2459), a clock that is late.
#[test]
fn a_good_block_is_not_condemned_by_a_false_body_nor_by_the_clock() {
    let mut node = Chain::new(NET, genesis_block(NET));
    grow(&mut node, 3, 1);
    let good = node
        .mine_block(
            Hash256([1; 32]),
            SchemeId::LamportOts,
            &[],
            node.tip().time + TARGET_BLOCK_SECS,
            TRIES,
        )
        .unwrap();
    let now = good.header.time + 1;
    let id = good.header.block_id();
    let mut twice = good.clone();
    twice.transactions.push(good.transactions[0].clone());
    let mut more = good.clone();
    let due = more.transactions[0].outputs[0].value.units();
    more.transactions[0].outputs[0].value = Amount::from_units(due + 1);
    for false_body in [twice, more] {
        assert_eq!(false_body.header.block_id(), id);
        let r = node.submit(&false_body, now);
        assert!(
            matches!(
                r,
                Err(ChainError::Validation(ValidationError::Structure(_)))
            ),
            "{r:?}"
        );
        assert!(!node.is_refused(&id));
    }
    let late = good.header.time - MAX_FUTURE_TIME - 1;
    assert!(matches!(
        node.submit(&good, late),
        Err(ChainError::Validation(
            ValidationError::TimestampInFuture { .. }
        ))
    ));
    assert!(!node.is_refused(&id));
    assert_eq!(node.submit(&good, now), Ok(Accept::Extended));
}

/// The clock set back while the node runs: its own blocks are ahead of it,
/// and a failed move still gives them back.
#[test]
fn a_failed_move_gives_the_chain_back_whatever_the_clock_says() {
    let mut node = Chain::new(NET, genesis_block(NET));
    let wrong = greedy(&node, 9);
    for _ in 0..3 {
        let t = node.tip().time + 2 * MAX_FUTURE_TIME;
        let b = node
            .mine_block(Hash256([1; 32]), SchemeId::LamportOts, &[], t, TRIES)
            .unwrap();
        node.connect(&b, t).unwrap();
    }
    let tip = node.tip_id();
    let now = wrong.header.time + 4 * TARGET_BLOCK_SECS;
    let mut last = wrong.clone();
    let mut r = node.submit(&wrong, now);
    while r == Ok(Accept::SideBranch) {
        last = built_on(&node, &wrong, &last.header);
        r = node.submit(&last, now);
    }
    assert!(
        matches!(
            r,
            Err(ChainError::Validation(
                ValidationError::ExcessiveSubsidy { .. }
            ))
        ),
        "{r:?}"
    );
    assert_eq!(node.tip_id(), tip);
}

/// A node at block 45, with the branch of `n` blocks that leaves at block 5.
fn node_and_branch(n: u64) -> (Chain, Vec<Block>) {
    let mut c = Chain::new(NET, genesis_block(NET));
    c.set_finality_hold(Some(FINALITY_HOLD_SECS));
    let mut other = Chain::new(NET, genesis_block(NET));
    grow(&mut c, 5, 1);
    for h in 1..=5 {
        let b = c.block_at(h).unwrap();
        other.connect(&b, b.header.time + 1).unwrap();
    }
    grow(&mut c, 40, 1);
    grow(&mut other, n, 7);
    let branch = (6..=5 + n).map(|h| other.block_at(h).unwrap()).collect();
    (c, branch)
}

/// The branch given block by block: does the node move to it?
fn moves(c: &mut Chain, branch: &[Block], now: u64) -> bool {
    for b in branch {
        let _ = c.submit(b, now);
    }
    c.tip_id() == branch.last().unwrap().header.block_id()
}

/// What a running node refuses for its depth, it refuses after a day off: 45
/// blocks against 40, where a quarter more is asked. What pays, it takes.
#[test]
fn a_day_off_does_not_change_the_verdict_on_a_branch() {
    for (n, paid) in [(45, false), (50, false), (51, true)] {
        let (mut running, branch) = node_and_branch(n);
        running.bind_finality();
        let now = running.tip().time;
        running.note_start(now);
        assert!(running.finality_binds());
        assert_eq!(moves(&mut running, &branch, now + 100_000), paid, "{n}");
        let (mut back, _) = node_and_branch(0);
        back.bind_finality();
        let now = now + RECENT_TIP_SECS + 1;
        back.note_start(now);
        assert!(!back.finality_binds(), "back after a while");
        assert_eq!(moves(&mut back, &branch, now), paid, "{n}, back");
    }
}

struct Bodies(std::collections::HashMap<Hash256, Block>);

impl q21_core::chain::BodySource for Bodies {
    fn body(&self, id: &Hash256) -> Option<Block> {
        self.0.get(id).cloned()
    }
}

/// What it must not cost: a node back after a while follows the network,
/// whatever its first peer fed it on its old tip, and comes back from a side
/// of its own deeper than finality.
#[test]
fn a_node_off_for_long_still_joins_the_network() {
    // Fed on its old tip: 40 blocks of a liar, left for one more block.
    let (mut back, _) = node_and_branch(0);
    back.bind_finality();
    let mut real = Chain::new(NET, genesis_block(NET));
    for h in 1..=45 {
        let b = back.block_at(h).unwrap();
        real.connect(&b, b.header.time + 1).unwrap();
    }
    let now = back.tip().time + 10 * RECENT_TIP_SECS;
    back.note_start(now);
    grow(&mut back, 40, 66);
    grow(&mut real, 41, 1);
    let blocks: Vec<_> = (46..=86).map(|h| real.block_at(h).unwrap()).collect();
    assert!(moves(&mut back, &blocks, now), "left for the most work");

    // Alone for more than a day, then off.
    let mut alone = Chain::new(NET, genesis_block(NET));
    alone.set_finality_hold(Some(FINALITY_HOLD_SECS));
    grow(&mut alone, MAX_REORG_DEPTH + 10, 3);
    alone.bind_finality();
    alone.note_start(now);
    let mut real = Chain::new(NET, genesis_block(NET));
    grow(&mut real, (MAX_REORG_DEPTH + 10) * 5 / 4 + 1, 1);
    let blocks: Vec<_> = (1..=real.height())
        .map(|h| real.block_at(h).unwrap())
        .collect();
    // More bodies than memory keeps: from the disk, as in a node.
    let own = (0..=alone.height()).map(|h| alone.block_at(h).unwrap());
    let all = own.chain(blocks.iter().cloned());
    alone.set_body_source(std::sync::Arc::new(Bodies(
        all.map(|b| (b.header.block_id(), b)).collect(),
    )));
    assert!(moves(&mut alone, &blocks, now), "no way back");
}

/// Stopped again within the hour: it is still back, with the same old tip.
/// What it was fed since does not become a tip it held.
#[test]
fn a_second_start_within_the_hour_binds_nothing_it_was_fed() {
    let (mut back, _) = node_and_branch(0);
    let old = back.tip_id();
    back.bind_finality();
    assert_eq!(back.returned_to(), None);
    let now = back.tip().time + RECENT_TIP_SECS + 1;
    back.note_start(now);
    assert_eq!(back.returned_to(), Some(old));
    grow(&mut back, 10, 66);
    // Started again on what it was fed.
    let (mut again, _) = node_and_branch(0);
    for h in 46..=55 {
        let b = back.block_at(h).unwrap();
        again.connect(&b, b.header.time + 1).unwrap();
    }
    again.resume_return(old, 60);
    again.note_start(again.tip().time + 1);
    assert!(!again.finality_binds());
    assert_eq!(again.returned_to(), Some(old));
    // The rest of the hour, and it is bound, for good.
    let (t0, now) = (std::time::Instant::now(), again.tip().time);
    let after = |s| t0 + std::time::Duration::from_secs(s);
    assert!(!again.note_live_at(now, t0));
    assert!(!again.note_live_at(now, after(FINALITY_HOLD_SECS - 61)));
    assert!(again.note_live_at(now, after(FINALITY_HOLD_SECS - 60)));
    assert_eq!(again.returned_to(), None);
}
