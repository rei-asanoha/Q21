//! A miner's template is judged as a block before any power is spent on it:
//! whatever the pool holds that no block can carry is found in few steps, and
//! the miner is never left without a block to work on.

#![cfg(feature = "mldsa")]

use q21_core::address::Network;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain};
use q21_core::channel::keys::{ChannelKey, Signer};
use q21_core::channel::txbuild::{key_output, to_remote_claim_tx};
use q21_core::consensus::{
    COINBASE_MATURITY, MAX_FUTURE_TIME, TARGET_BLOCK_SECS, TARGET_BLOCK_WEIGHT,
};
use q21_core::hash::Hash256;
use q21_core::mempool::Mempool;
use q21_core::sig::SchemeId;
use q21_core::template::Templates;
use q21_core::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};
use q21_core::validate::ValidationError;
use std::time::{Duration, Instant};

const NET: Network = Network::Regtest;
const KEY: SchemeId = SchemeId::MlDsa87;

struct Lab {
    chain: Chain,
    key: ChannelKey,
}

impl Lab {
    /// A chain with seven hundred rewards of ours to spend, the last ones the larger.
    fn new() -> Lab {
        let key = ChannelKey::from_seed(&[7; 32]);
        let chain = Chain::new(NET, genesis_block(NET));
        let mut lab = Lab { chain, key };
        for _ in 0..COINBASE_MATURITY + 700 {
            lab.mine(&[]);
        }
        lab
    }

    fn mine(&mut self, txs: &[Transaction]) -> Block {
        let t = self.chain.tip().time + TARGET_BLOCK_SECS;
        let to = self.key.pubkey_hash();
        let b = self.chain.mine_block(to, KEY, txs, t, 50_000_000).unwrap();
        self.chain.connect(&b, t + 1).unwrap();
        b
    }

    /// The reward of block `height`, cut in `n` outputs of ours.
    fn cut(&self, height: u64, n: usize) -> Transaction {
        let reward = &self.chain.block_at(height).unwrap().transactions[0];
        let spent = reward.outputs[0];
        let each = (spent.value.units() - 5_000_000) / n as u64;
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_out: OutPoint {
                    txid: reward.txid(),
                    index: 0,
                },
                witness: Witness::default(),
                sequence: u32::MAX,
            }],
            outputs: vec![key_output(self.key.pubkey_hash(), each); n],
            lock_time: 0,
        };
        let m = tx.sighash(0, NET, &spent);
        tx.inputs[0].witness = Witness {
            pubkey: self.key.pubkey().to_vec(),
            signature: self.key.sign(&m).unwrap(),
        };
        tx
    }

    /// A payment of each output of `cut`, at `fee`.
    fn payments(&self, cut: &Transaction, fee: u64) -> Vec<Transaction> {
        let pay = |(i, o): (usize, &TxOut)| {
            let from = OutPoint {
                txid: cut.txid(),
                index: i as u32,
            };
            to_remote_claim_tx(from, o, Hash256([9; 32]), fee, NET, &self.key).unwrap()
        };
        cut.outputs.iter().enumerate().map(pay).collect()
    }

    fn take(&self, pool: &mut Mempool, txs: &[Transaction]) {
        for t in txs {
            pool.accept(t, &self.chain.utxo, NET, self.chain.height())
                .unwrap();
        }
    }

    fn work(&self, mut b: Block) -> Block {
        let epoch = q21_core::memhard::epoch_of(b.header.height);
        let table = q21_core::memhard::PowTable::build(self.chain.pow_params(), epoch);
        q21_core::pow::mine_with_table(&mut b.header, &table, 50_000_000).unwrap();
        b
    }
}

const PAYEE: Hash256 = Hash256([3; 32]);

#[test]
fn what_no_block_can_carry_leaves_in_few_steps_and_costs_no_work() {
    let mut lab = Lab::new();
    let good = lab.cut(699, 40);
    lab.mine(std::slice::from_ref(&good));
    let good = lab.payments(&good, 20_000);
    // Six hundred payments of outputs that the chain does not have, at a
    // better rate than the good ones, in a pool that was not looked through.
    let mut elsewhere = Lab::new();
    elsewhere.mine(std::slice::from_ref(
        &lab.chain.block_at(lab.chain.height()).unwrap().transactions[1],
    ));
    let bad = elsewhere.cut(698, 600);
    elsewhere.mine(std::slice::from_ref(&bad));
    let bad = elsewhere.payments(&bad, 50_000);
    let mut pool = Mempool::new();
    elsewhere.take(&mut pool, &bad);
    lab.take(&mut pool, &good);

    let (mut templates, mut dropped, mut drawn) = (Templates::default(), 0, 0);
    let start = Instant::now();
    loop {
        let t = lab.chain.tip().time + TARGET_BLOCK_SECS;
        let d = templates.draw(&lab.chain, &mut pool, PAYEE, KEY, t, t);
        drawn += 1;
        // At every step there is a block to work on, and it connects.
        assert!(!d.hopeless && d.refused.is_none());
        lab.chain.judge_template(&d.block, t).unwrap();
        dropped += d.dropped.len();
        if d.block.transactions.len() == 1 + good.len() {
            let b = lab.work(d.block);
            lab.chain.connect(&b, t).unwrap();
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{dropped}");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(dropped, bad.len());
    // Six hundred of them fill less than three templates.
    assert!(templates.judgements <= 8, "{}", templates.judgements);
    eprintln!(
        "{dropped} gone in {} judgements, {drawn} draws",
        templates.judgements
    );
}

#[test]
fn a_template_is_judged_once_and_a_new_payment_enters_it() {
    let mut lab = Lab::new();
    let cut = lab.cut(699, 4);
    lab.mine(std::slice::from_ref(&cut));
    let all = lab.payments(&cut, 20_000);
    let mut pool = Mempool::new();
    lab.take(&mut pool, &all[..2]);
    let mut templates = Templates::default();
    let t = lab.chain.tip().time + TARGET_BLOCK_SECS;
    let mut draw = |pool: &mut Mempool| {
        std::thread::sleep(Duration::from_millis(300));
        let d = templates.draw(&lab.chain, pool, PAYEE, KEY, t, t);
        (d.block.transactions.len(), templates.judgements)
    };
    assert_eq!(draw(&mut pool), (3, 1));
    assert_eq!(draw(&mut pool), (3, 1));
    lab.take(&mut pool, &all[2..]);
    let start = Instant::now();
    while draw(&mut pool) != (5, 2) {
        assert!(start.elapsed() < Duration::from_secs(60));
    }
}

#[test]
fn a_template_refused_as_a_whole_leaves_a_block_without_payments() {
    let mut lab = Lab::new();
    let cut = lab.cut(699, 4);
    lab.mine(std::slice::from_ref(&cut));
    let mut pool = Mempool::new();
    lab.take(&mut pool, &lab.payments(&cut, 20_000));
    let mut templates = Templates::default();
    let t = lab.chain.tip().time + TARGET_BLOCK_SECS;
    let first = templates
        .draw(&lab.chain, &mut pool, PAYEE, KEY, t, t)
        .block;
    assert_eq!(first.transactions.len(), 5);
    // Its block did not connect, for a reason that names no transaction.
    let why = ValidationError::FeeOverflow;
    templates.set_aside(first.header.merkle_root, why.clone());
    let d = templates.draw(&lab.chain, &mut pool, PAYEE, KEY, t, t);
    assert_eq!((d.block.transactions.len(), d.hopeless), (1, false));
    assert_eq!(d.refused, Some(why));
    assert!(d.dropped.is_empty() && pool.len() == 4);
    let b = lab.work(d.block);
    // A clock far behind: no block at all would be taken, and it is said.
    let late = t - MAX_FUTURE_TIME - 1;
    let d = Templates::default().draw(&lab.chain, &mut pool, PAYEE, KEY, t, late);
    assert!(d.hopeless && d.dropped.is_empty() && pool.len() == 4);
    lab.chain.connect(&b, t).unwrap();
}

/// What the judgement costs on the largest template: printed, not judged.
#[test]
fn the_cost_of_a_full_template() {
    let mut lab = Lab::new();
    let cut = lab.cut(699, 300);
    lab.mine(std::slice::from_ref(&cut));
    let mut pool = Mempool::new();
    lab.take(&mut pool, &lab.payments(&cut, 20_000));
    let t = lab.chain.tip().time + TARGET_BLOCK_SECS;
    let start = Instant::now();
    let chosen = pool.select_for_block(TARGET_BLOCK_WEIGHT);
    let b = lab.chain.mining_candidate(PAYEE, KEY, &chosen, t);
    let built = start.elapsed();
    lab.chain.judge_template(&b, t).unwrap();
    eprintln!(
        "{} payments, {} bytes: built in {built:?}, judged in {:?}",
        chosen.len(),
        b.encode().len(),
        start.elapsed() - built
    );
}
