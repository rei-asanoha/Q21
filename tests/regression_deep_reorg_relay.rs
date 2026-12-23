//! After a deep reorganization, a neighbor follows the node that made it at
//! once, not after the body timeout.
//!
//! In the live campaign of 0.6.6 (KO-1), a branch forking twenty blocks
//! below the tip, heavy enough to pay the depth surcharge, was released to
//! one node: it reorganized, and its neighbors stayed on the old chain for
//! one to two minutes, then dropped it as withholding. The blocks of the
//! branch above the old tip but short of the surcharge were refused for the
//! depth and kept in the index; the neighbor freed nothing for them, asked
//! for nothing more of the batch, and never resumed the announced block that
//! waited for them, the very one that paid the surcharge.

use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain, GENESIS_TIME};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::hash::Hash256;
use q21_core::net::Node;
use q21_core::sig::SchemeId;
use q21_core::Network;
use std::time::{Duration, Instant};

const NETWORK: Network = Network::Regtest;

/// Height of the common chain, and of the fork point below it.
const TIP: u64 = 40;
const FORK: u64 = 20;
/// Blocks of the branch: 20 deep, the surcharge of 14 % paid by the 23rd,
/// the one announced: the 21st and the 22nd lead the old tip, short of the
/// surcharge.
const BRANCH: u64 = 23;

fn mine_on(c: &mut Chain, payee: u8, t: u64) -> Block {
    let b = c
        .mine_block(
            Hash256([payee; 32]),
            SchemeId::LamportOts,
            &[],
            t,
            5_000_000,
        )
        .expect("mining");
    c.connect(&b, t + 1).expect("connect");
    b
}

#[test]
fn a_neighbor_follows_a_deep_reorganization_at_once() {
    // The common chain, and the private branch forking at FORK.
    let mut common = Vec::new();
    let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
    for h in 1..=TIP {
        common.push(mine_on(&mut c, 1, GENESIS_TIME + h * TARGET_BLOCK_SECS));
    }
    let mut p = Chain::new(NETWORK, genesis_block(NETWORK));
    for b in &common[..FORK as usize] {
        p.connect(b, b.header.time + 1).expect("connect");
    }
    let mut branch = Vec::new();
    for k in 1..=BRANCH {
        // Dated apart from the common blocks: other identifiers.
        branch.push(mine_on(
            &mut p,
            2,
            GENESIS_TIME + (FORK + k) * TARGET_BLOCK_SECS + 7,
        ));
    }

    let a = Node::new(NETWORK, c);
    let mut cb = Chain::new(NETWORK, genesis_block(NETWORK));
    for b in &common {
        cb.connect(b, b.header.time + 1).expect("connect");
    }
    let b = Node::new(NETWORK, cb);
    let addr = a.listen("127.0.0.1:0").expect("listen");
    b.connect(addr).expect("connect");
    let start = Instant::now();
    while a.peer_count_established() == 0 || b.peer_count_established() == 0 {
        assert!(start.elapsed() < Duration::from_secs(30), "no handshake");
        std::thread::sleep(Duration::from_millis(50));
    }

    // The branch reaches A, which reorganizes onto it and announces its tip.
    let tip = branch.last().unwrap().header.block_id();
    a.with_chain(|ch| {
        for blk in &branch {
            let _ = ch.submit(blk, blk.header.time + 1);
        }
    });
    assert_eq!(a.with_chain(|ch| ch.tip_id()), tip, "A took the branch");
    a.announce_block(branch.last().unwrap());

    // B follows within seconds; unfixed, it waited for the body timeout
    // (60 s) or the next header request (120 s).
    let start = Instant::now();
    while b.with_chain(|ch| ch.tip_id()) != tip {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "B still at height {} on the old chain after {:?}",
            b.height(),
            start.elapsed()
        );
        a.maintain_peers();
        b.maintain_peers();
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("B followed in {:?}", start.elapsed());
    assert_eq!(b.height(), FORK + BRANCH);
    assert!(b.peer_count_established() > 0, "A was not dropped");
}
