//! A payment stuck behind a congested network is sped up by `bumpfee`.
//!
//! In the 30-hour test of 0.6.4 the pools stayed full for a day: a wallet's
//! ordinary payment, priced on its own pool, was overtaken by dearer
//! transactions arriving after it, stayed unconfirmed for more than an hour,
//! and nothing could speed it up: the block templates ordered transactions
//! by their own rate, so a child paying for its parent bought nothing.
//!
//! Two regtest nodes on the loopback: a miner's node and a wallet's node,
//! both pools full (64 MiB). The wallet pays at the normal priority; dearer
//! transactions then fill the miner's next block, and the payment is left
//! out of it. `bumpfee` spends its change in a child that pays for both; the
//! child reaches the miner by relay, and the miner's next template carries
//! the payment and its child.

#![cfg(feature = "mldsa")]

use q21_core::address::Address;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain};
use q21_core::consensus::{
    COINBASE_MATURITY, TARGET_BLOCK_SECS, TARGET_BLOCK_WEIGHT, WEIGHT_PER_OUTPUT, WITNESS_DISCOUNT,
};
use q21_core::hash::Hash256;
use q21_core::json::{parse, Json};
use q21_core::mempool::{MempoolError, MEMPOOL_MAX_BYTES};
use q21_core::net::Node;
use q21_core::rpc::RpcContext;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction};
use q21_core::wallet::Wallet;
use q21_core::Network;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NETWORK: Network = Network::Regtest;

/// Inputs of one large filler: about 519,000 weight units, 510 KB. A pool
/// is filled for little money with inputs (the witness of each weighs 7 KB
/// for a coin of 0.0001 Q21), not with outputs.
const FILLER_INPUTS: usize = 70;

/// Large fillers prepared: more than 64 MiB of them.
const FILLERS: usize = 140;

/// Dear arrivals: three large ones, and small ones that fill what the
/// large ones leave of a block, more than a block in all.
const DEAR_LARGE: usize = 3;
const DEAR_SMALL: usize = 60;

/// Small fillers that close what the large ones leave of the 64 MiB.
const GAP_FILLERS: usize = 100;

/// Value of a coin of a large filler; of a small dear one: 10,000 units out
/// and 4,005 of fee, no change, 8,007 weight units, a rate of 500.
const COIN: u64 = 11_000;
const SMALL_COIN: u64 = 14_005;

/// Mines one block of `txs` paying `to`, and connects it to both chains.
fn mine_into(chains: &mut [&mut Chain], to: &Address, txs: &[Transaction]) -> Block {
    let first = &mut chains[0];
    let t = first.tip().time + TARGET_BLOCK_SECS;
    let b = first
        .mine_block(to.hash, to.scheme, txs, t, 5_000_000)
        .expect("mining");
    for c in chains.iter_mut() {
        c.connect(&b, t + 1).expect("connect");
    }
    b
}

/// A payment from `w` spending exactly `coins`, all of them, to `to`, paying
/// `fee`: no change.
fn spend_all(
    w: &mut Wallet,
    height: u64,
    utxo: &q21_core::utxo::UtxoSet,
    coins: &[(OutPoint, q21_core::tx::TxOut, u32)],
    to: Address,
    fee: u64,
) -> Transaction {
    let total: u64 = coins.iter().map(|c| c.1.value.units()).sum();
    let p = w
        .prepare_spend_among(
            coins,
            height,
            &[(to, Amount::from_units(total - fee))],
            Amount::from_units(fee),
            &|_| false,
            &[],
        )
        .expect("prepare");
    assert_eq!(p.indices().len(), coins.len(), "every coin");
    w.sign_spend(utxo, p).expect("sign")
}

/// The weight of a payment of `inputs` ML-DSA-87 inputs and one output.
fn weight_of(inputs: u64) -> u64 {
    let s = SchemeId::MlDsa87;
    (8 + inputs * 48 + 41) * WITNESS_DISCOUNT
        + inputs * (s.pubkey_len() + s.sig_len()) as u64
        + WEIGHT_PER_OUTPUT
}

fn rate_fee(weight: u64, rate: u64) -> u64 {
    weight * rate / 1000 + 1
}

fn call(c: &RpcContext, method: &str, params: &str) -> Json {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let r = parse(&c.handle(&body)).expect("JSON");
    assert!(r.get("error").is_none(), "{method} refused: {}", r.encode());
    r.get("result").cloned().expect("result")
}

fn in_template(node: &Node, id: &Hash256) -> bool {
    node.with_mempool(|m| {
        m.select_for_block(TARGET_BLOCK_WEIGHT)
            .iter()
            .any(|t| t.txid() == *id)
    })
}

/// Waits until `node` holds `id`, keeping both links alive.
fn wait_for(node: &Node, other: &Node, id: &Hash256) {
    let start = Instant::now();
    while !node.with_mempool(|m| m.contains(id)) {
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "the transaction never reached the miner"
        );
        node.maintain_peers();
        other.maintain_peers();
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_payment_left_out_by_a_congested_network_is_sped_up_by_its_change() {
    let mut filler_wallet =
        Wallet::from_seed_scheme([0x61; 32], NETWORK, SchemeId::MlDsa87).unwrap();
    let mut payer = Wallet::from_seed_scheme([0x62; 32], NETWORK, SchemeId::MlDsa87).unwrap();
    let mut sink = Wallet::from_seed_scheme([0x63; 32], NETWORK, SchemeId::MlDsa87).unwrap();
    let sink_address = sink.new_address();

    // --- Two copies of one chain: coins for the fillers and for the payer
    // (the rewards start small: the fillers take the first seventy blocks).
    let mut miner_chain = Chain::new(NETWORK, genesis_block(NETWORK));
    let mut wallet_chain = Chain::new(NETWORK, genesis_block(NETWORK));
    for i in 0..(72 + COINBASE_MATURITY) {
        let to = if i < 70 {
            filler_wallet.new_address()
        } else if i < 72 {
            payer.new_address()
        } else {
            sink_address
        };
        mine_into(&mut [&mut miner_chain, &mut wallet_chain], &to, &[]);
    }

    // --- The coins of the fillers, in blocks of fan-outs.
    let own = filler_wallet.new_address();
    let mut wanted: Vec<u64> = vec![COIN; (FILLERS + DEAR_LARGE) * FILLER_INPUTS + GAP_FILLERS];
    wanted.extend(std::iter::repeat(SMALL_COIN).take(DEAR_SMALL));
    for chunk in wanted.chunks(2_500) {
        let outs: Vec<(Address, Amount)> = chunk
            .iter()
            .map(|v| (own, Amount::from_units(*v)))
            .collect();
        let p = filler_wallet
            .prepare_spend(
                &miner_chain.utxo,
                miner_chain.height(),
                &outs,
                Amount::from_units(100_000),
            )
            .expect("fan-out");
        let fan_out = filler_wallet
            .sign_spend(&miner_chain.utxo, p)
            .expect("sign");
        mine_into(
            &mut [&mut miner_chain, &mut wallet_chain],
            &sink_address,
            std::slice::from_ref(&fan_out),
        );
    }
    let height = miner_chain.height();
    let mut coins: Vec<_> = filler_wallet
        .spendable(&miner_chain.utxo, height)
        .into_iter()
        .filter(|c| c.1.pubkey_hash == own.hash)
        .collect();
    coins.sort_by_key(|c| c.0);
    let (small, large): (Vec<_>, Vec<_>) = coins
        .into_iter()
        .partition(|c| c.1.value.units() == SMALL_COIN);
    assert_eq!(small.len(), DEAR_SMALL);
    assert_eq!(
        large.len(),
        (FILLERS + DEAR_LARGE) * FILLER_INPUTS + GAP_FILLERS
    );
    let (gap, large) = large.split_at(GAP_FILLERS);
    let mut groups = large.chunks(FILLER_INPUTS);

    // --- The fillers: rates from 20 to 100 per thousand weight units.
    let large_weight = weight_of(FILLER_INPUTS as u64);
    let mut fillers = Vec::with_capacity(FILLERS);
    for k in 0..FILLERS {
        let rate = 20 + (k as u64 * 37) % 81;
        let group = groups.next().unwrap();
        fillers.push(spend_all(
            &mut filler_wallet,
            height,
            &miner_chain.utxo,
            group,
            sink_address,
            rate_fee(large_weight, rate),
        ));
    }

    for (k, coin) in gap.iter().enumerate() {
        let rate = 20 + (k as u64 * 13) % 20;
        fillers.push(spend_all(
            &mut filler_wallet,
            height,
            &miner_chain.utxo,
            std::slice::from_ref(coin),
            sink_address,
            rate_fee(weight_of(1), rate),
        ));
    }

    // --- What arrives after the payment: dearer than every filler, three
    // large ones at 520 and small ones at 500, more than a block in all; the
    // small ones fill what the large ones leave of it, closer than a payment.
    let mut dear = Vec::new();
    for _ in 0..DEAR_LARGE {
        let group = groups.next().unwrap();
        dear.push(spend_all(
            &mut filler_wallet,
            height,
            &miner_chain.utxo,
            group,
            sink_address,
            rate_fee(large_weight, 520),
        ));
    }
    for coin in &small {
        dear.push(spend_all(
            &mut filler_wallet,
            height,
            &miner_chain.utxo,
            std::slice::from_ref(coin),
            sink_address,
            SMALL_COIN - 10_000,
        ));
    }

    // --- Both pools full of the same fillers.
    let miner = Arc::new(Node::new(NETWORK, miner_chain));
    let wallet_node = Arc::new(Node::new(NETWORK, wallet_chain));
    for node in [&miner, &wallet_node] {
        node.with_chain_and_mempool(|c, m| {
            for tx in &fillers {
                match m.accept(tx, &c.utxo, NETWORK, c.height()) {
                    Ok(_) | Err(MempoolError::FullAndUnderpaid) => {}
                    Err(e) => panic!("filler refused: {e:?}"),
                }
            }
            let small = fillers.last().unwrap().encode().len();
            assert!(m.bytes() + small > MEMPOOL_MAX_BYTES, "the pool is full");
        });
    }
    let entry = wallet_node
        .with_mempool(|m| m.entry_fee_rate(q21_core::mempool::TYPICAL_TX_WEIGHT as usize))
        .expect("an entry price");
    assert!(entry > q21_core::mempool::MIN_FEE_RATE, "full: {entry}");

    let addr = miner.listen("127.0.0.1:0").expect("listen");
    wallet_node.connect(addr).expect("connect");
    let start = Instant::now();
    while miner.peer_count_established() == 0 || wallet_node.peer_count_established() == 0 {
        assert!(start.elapsed() < Duration::from_secs(30), "no handshake");
        std::thread::sleep(Duration::from_millis(50));
    }

    // --- The wallet pays at the normal priority, priced on its own pool.
    let rpc = RpcContext {
        on_change: None,
        scans: None,
        configured_bootstrap: 0,
        reachable: std::sync::atomic::AtomicBool::new(true),
        reachable_session: true,
        router_status: None,
        set_reachable: None,
        tor: None,
        channels: None,
        swaps: None,
        backup_checks: Default::default(),
        held: Default::default(),
        index: None,
        mining: None,
        node: wallet_node.clone(),
        wallet: Some(Arc::new(Mutex::new(payer))),
        network: NETWORK,
    };
    let to = sink.new_address().to_string_bech32();
    let sent = call(
        &rpc,
        "sendtoaddress",
        &format!(r#"{{"address":"{to}","units":100000,"priority":"normal"}}"#),
    );
    let paid = sent
        .get("rate_per_kilo_weight")
        .and_then(|v| v.as_u64())
        .unwrap();
    assert!(
        paid >= entry,
        "never below the entry price: {paid} < {entry}"
    );
    let parent = Hash256::from_hex(sent.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
    wait_for(&miner, &wallet_node, &parent);

    assert!(in_template(&miner, &parent), "priced for the next block");

    // --- Dearer transactions arrive and fill the miner's next block: the
    // payment is left out.
    for node in [&miner, &wallet_node] {
        node.with_chain_and_mempool(|c, m| {
            for tx in &dear {
                m.accept(tx, &c.utxo, NETWORK, c.height()).expect("dear");
            }
        });
    }
    assert!(!in_template(&miner, &parent), "overtaken");

    // --- Accelerated: a child spends its change and pays for both.
    let preview = call(
        &rpc,
        "bumpfee",
        &format!(r#"{{"txid":"{}","preview":true}}"#, parent.to_hex()),
    );
    let extra = preview
        .get("fee")
        .and_then(|f| f.get("units"))
        .and_then(|u| u.as_u64())
        .unwrap();
    let bumped = call(
        &rpc,
        "bumpfee",
        &format!(r#"{{"txid":"{}","max_fee":{extra}}}"#, parent.to_hex()),
    );
    let child = Hash256::from_hex(bumped.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
    wait_for(&miner, &wallet_node, &child);
    assert!(
        in_template(&miner, &parent) && in_template(&miner, &child),
        "the payment and its child are in the miner's next block"
    );
    let (fee, weight, _) = miner.with_mempool(|m| m.ancestor_package(&child)).unwrap();
    let target = bumped.get("target_rate").and_then(|v| v.as_u64()).unwrap();
    assert!(fee * 1000 / weight >= target);
    // Nothing was replaced: the payment is the one first sent.
    assert!(miner.with_mempool(|m| m.contains(&parent)));
}
