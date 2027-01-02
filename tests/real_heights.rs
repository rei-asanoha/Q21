//! The real heights of the testnet, without moving any: for each rule that
//! opens at one, the pool, a block, the search for what a miner must drop
//! and the revalidation after a move of the tip say the same thing one block
//! before, at the height, and one block after.

#![cfg(feature = "mldsa")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::{Block, BlockHeader};
use q21_core::channel::{ChannelKey, Signer};
use q21_core::consensus::*;
use q21_core::hash::Hash256;
use q21_core::mempool::Mempool;
use q21_core::policy::{self, Policy, Satisfaction};
use q21_core::sha256::sha256;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};
use q21_core::utxo::{UtxoEntry, UtxoSet};
use q21_core::validate::{check_transaction, first_invalid_transaction};
use std::collections::HashSet;

const NET: Network = Network::Testnet;
const V: u64 = 100_000_000;
const SECRET: [u8; 32] = [8; 32];

fn key() -> ChannelKey {
    ChannelKey::from_seed(&[7; 32])
}

fn out(v: u64) -> TxOut {
    TxOut {
        value: Amount::from_units(v),
        scheme: SchemeId::MlDsa87,
        pubkey_hash: key().pubkey_hash(),
    }
}

fn revocable() -> Policy {
    Policy::Any(vec![
        Policy::Forfeit {
            rev: Hash256(sha256(&SECRET)),
            to: key().pubkey_hash(),
        },
        Policy::All(vec![
            Policy::Key {
                scheme: SchemeId::MlDsa87,
                pubkey_hash: key().pubkey_hash(),
            },
            Policy::Older(1),
        ]),
    ])
}

fn coin(o: TxOut, height: u64, is_coinbase: bool) -> (UtxoSet, OutPoint) {
    let op = OutPoint {
        txid: Hash256([5; 32]),
        index: 0,
    };
    let mut u = UtxoSet::new();
    u.insert(
        op,
        UtxoEntry {
            output: o,
            height,
            is_coinbase,
        },
    );
    (u, op)
}

fn spend(op: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prev_out: op,
            witness: Witness::default(),
            sequence: u32::MAX,
        }],
        outputs,
        lock_time: 0,
    }
}

fn signed(op: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    let mut tx = spend(op, outputs);
    let m = tx.sighash(0, NET, &out(V));
    tx.inputs[0].witness = Witness {
        pubkey: key().pubkey().to_vec(),
        signature: key().sign(&m).unwrap(),
    };
    tx
}

/// Every path's answer for a block at `height`; they must be one.
fn verdict(tx: &Transaction, u: &UtxoSet, height: u64) -> bool {
    let block = check_transaction(tx, u, NET, height, &mut HashSet::new());
    let pool = Mempool::new().accept(tx, u, NET, height - 1);
    assert_eq!(
        block.is_ok(),
        pool.is_ok(),
        "at {height}: {block:?} {pool:?}"
    );
    let b = Block {
        header: BlockHeader {
            version: 1,
            prev_block: Hash256::ZERO,
            merkle_root: Hash256::ZERO,
            uncles_root: Hash256::ZERO,
            miner: Hash256::ZERO,
            time: 0,
            bits: 0,
            height,
            nonce: 0,
        },
        transactions: vec![tx.clone(), tx.clone()],
        uncles: vec![],
    };
    let first = first_invalid_transaction(&b, u, NET, height);
    assert_eq!(block.is_ok(), first.is_none(), "at {height}: {first:?}");
    block.is_ok()
}

/// In the pool for a next block far above, then the tip moves to `height - 1`.
fn stays(tx: &Transaction, u: &UtxoSet, height: u64) -> bool {
    let mut m = Mempool::new();
    m.accept(tx, u, NET, 20_000).expect("taken far above");
    m.revalidate(u, NET, height - 1);
    m.len() == 1
}

fn opens_at(h: u64, tx: &Transaction, u: &UtxoSet, what: &str) {
    for at in [h - 2, h - 1, h, h + 1, h + 2] {
        assert_eq!(verdict(tx, u, at), at >= h, "{what} at {at}");
        assert_eq!(stays(tx, u, at), at >= h, "{what}, tip back below {at}");
    }
}

#[test]
fn policy_outputs_open_at_their_height() {
    let (u, op) = coin(out(V), 10, false);
    let tx = signed(op, vec![revocable().output(Amount::from_units(V - 50_000))]);
    opens_at(POLICY_ACTIVATION_TESTNET, &tx, &u, "a condition");
}

#[test]
fn names_open_at_their_height() {
    let (u, op) = coin(out(V), 10, false);
    let mut n = [0u8; 32];
    n[..5].copy_from_slice(b"delbu");
    let tx = signed(
        op,
        vec![
            TxOut {
                value: Amount::from_units(NAME_PRICE),
                scheme: SchemeId::NameTag,
                pubkey_hash: Hash256(n),
            },
            TxOut {
                value: Amount::ZERO,
                scheme: SchemeId::NameKey,
                pubkey_hash: key().pubkey_hash(),
            },
            out(V - NAME_PRICE - 50_000),
        ],
    );
    opens_at(NAME_ACTIVATION_TESTNET, &tx, &u, "a name");
}

#[test]
fn both_branches_of_a_penalty_condition_open_at_its_height() {
    let p = revocable();
    let o = p.output(Amount::from_units(V));
    let (u, op) = coin(o, 6_000, false);
    let mut a = spend(op, vec![out(V - FORFEIT_FEE_MOST)]);
    let s = Satisfaction::Any {
        index: 0,
        branch: Box::new(Satisfaction::Forfeit(SECRET)),
    };
    a.inputs[0].witness = policy::witness(&p, &s);
    opens_at(FORFEIT_ACTIVATION_TESTNET, &a, &u, "a penalty");

    let mut b = spend(op, vec![out(V - 50_000)]);
    let m = policy::sighash(&b, 0, NET, &o, &p, 1, &[1]);
    let s = Satisfaction::Any {
        index: 1,
        branch: Box::new(Satisfaction::All(vec![
            Satisfaction::Key {
                pubkey: key().pubkey().to_vec(),
                signature: key().sign(&m).unwrap(),
            },
            Satisfaction::Older,
        ])),
    };
    b.inputs[0].witness = policy::witness(&p, &s);
    opens_at(FORFEIT_ACTIVATION_TESTNET, &b, &u, "the other branch");
}

/// A reward keeps the maturity of the height it was made at.
#[test]
fn a_reward_keeps_the_maturity_of_its_own_height() {
    let h = MATURITY_ACTIVATION_TESTNET;
    for (made, wait) in [
        (h - 2, COINBASE_MATURITY),
        (h - 1, COINBASE_MATURITY),
        (h, COINBASE_MATURITY_LONG),
        (h + 1, COINBASE_MATURITY_LONG),
    ] {
        let (u, op) = coin(out(V), made, true);
        let tx = signed(op, vec![out(V - 50_000)]);
        opens_at(made + wait, &tx, &u, "a reward");
        for at in [made + wait - 1, made + wait, made + wait + 1] {
            let shown = !u.spendable_for(&key().pubkey_hash(), at, NET).is_empty();
            assert_eq!(shown, at >= made + wait, "what the wallet is shown at {at}");
        }
    }
}
