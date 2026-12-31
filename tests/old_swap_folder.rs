//! A wallet folder of 0.6.8 in the middle of an atomic swap, on the test
//! network, opened by this version.
//!
//! 0.6.8 could lock coins for a swap there; this version begins none. What it
//! must do with the records it finds: say what is still locked, take a lock
//! back once its height has come, take one made for this wallet when its
//! secret is known, send nothing by itself, and leave every file of the
//! folder where it is.
//!
//! The chain is a testnet chain mined here, its policy height moved to
//! [`H`] (audit builds only); everything else is the testnet itself.

#![cfg(all(feature = "audit", feature = "mldsa"))]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::chain::{genesis_block, Chain};
use q21_core::channel::keys::Signer as _;
use q21_core::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS};
use q21_core::hash::Hash256;
use q21_core::json::{parse, Json};
use q21_core::net::Node;
use q21_core::policy;
use q21_core::rpc::{RpcContext, NO_SWAP_RECORDS, SWAP_TOOLS_ONLY};
use q21_core::sig::SchemeId;
use q21_core::swap::{self, Lock, Record, Role, SwapBook};
use q21_core::tx::{OutPoint, Transaction};
use q21_core::wallet::Wallet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const NET: Network = Network::Testnet;
const H: u64 = COINBASE_MATURITY + 24;
const ATTEMPTS: u64 = 50_000_000;
/// Blocks from the lock to its refund height: enough for a claim in time.
const LENGTH: u64 = 40;
/// What each lock holds: 0.005 Q21.
const LOCKED: u64 = 500_000;
const FEE: u64 = 50_000;

fn timestamp(height: u64) -> u64 {
    genesis_block(NET).header.time + height * TARGET_BLOCK_SECS
}

fn call(c: &RpcContext, method: &str, params: &str) -> Json {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    parse(&c.handle(&body)).expect("valid JSON")
}

fn ok(c: &RpcContext, method: &str, params: &str) -> Json {
    let r = call(c, method, params);
    r.get("result")
        .cloned()
        .unwrap_or_else(|| panic!("{method} {params}: {}", r.encode()))
}

fn err(c: &RpcContext, method: &str, params: &str) -> String {
    let r = call(c, method, params);
    r.get("error")
        .and_then(|e| e.get("message"))
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("{method} {params} answered {}", r.encode()))
        .to_string()
}

fn text(j: &Json, k: &str) -> String {
    j.get(k)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("no {k} in {}", j.encode()))
        .to_string()
}

/// The units `getbalance` gives under `k`.
fn balance(c: &RpcContext, k: &str) -> u64 {
    ok(c, "getbalance", "{}")
        .get(k)
        .and_then(|v| v.get("units"))
        .and_then(Json::as_u64)
        .unwrap_or_else(|| panic!("no {k} in the balance"))
}

/// Mines `n` blocks with what the pool holds.
fn mine(node: &Node, n: u64) {
    for _ in 0..n {
        node.with_chain_and_mempool(|c, m| {
            let t = timestamp(c.height() + 1);
            let txs = m.ordered_transactions();
            let b = c
                .mine_block(Hash256([0x77; 32]), SchemeId::MlDsa87, &txs, t, ATTEMPTS)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
            m.on_block_connected(&b);
            m.revalidate(&c.utxo, NET, c.height());
        });
    }
}

/// Every file of a folder, by name, with its bytes.
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| {
            let name = p.file_name().unwrap().to_str().unwrap().to_string();
            (name, std::fs::read(&p).unwrap())
        })
        .collect();
    all.sort();
    all
}

/// A lock of `w` to `claim_key`, signed, and the record 0.6.8 wrote before it
/// sent it. `used`: the coins of the locks made before.
fn lock(
    c: &Chain,
    w: &mut Wallet,
    id: [u8; 16],
    claim_key: Hash256,
    used: &mut Vec<OutPoint>,
) -> (Record, Transaction) {
    let seed = w.swap_seed();
    let own_key = swap::key(&seed, &id).pubkey_hash();
    let terms = Lock {
        hash: swap::hash_of(&swap::secret(&seed, &id)),
        claim_key,
        refund_key: own_key,
        timeout: (c.height() + LENGTH) as u32,
    };
    let output = terms.output(LOCKED);
    let fee = Amount::from_units(FEE);
    let prepared = w
        .prepare_funding(&c.utxo, c.height(), output, fee, &|o| used.contains(o), &[])
        .expect("funding");
    let tx = w.sign_spend(&c.utxo, prepared).expect("sign");
    used.extend(tx.inputs.iter().map(|i| i.prev_out));
    let index = tx.outputs.iter().position(|o| *o == output).unwrap() as u32;
    let mut r = Record::claimer(id, NET, c.height(), own_key, Some(terms.hash));
    r.role = Role::Locker;
    r.lock = Some(terms);
    r.units = LOCKED;
    r.outpoint = Some(OutPoint {
        txid: tx.txid(),
        index,
    });
    r.lock_tx = Some(tx.clone());
    (r, tx)
}

#[test]
fn a_swap_of_0_6_8_is_said_and_finished_by_hand() {
    policy::audit_set_activation_height(NET, H);
    let base = std::env::temp_dir().join(format!("q21-old-swaps-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dirs: [PathBuf; 2] = ["alice", "bob"].map(|who| {
        let d = base.join(who).join("swaps");
        std::fs::create_dir_all(&d).unwrap();
        // What else that version kept there, which this one does not read.
        std::fs::write(d.join("account.key"), [7u8; 60]).unwrap();
        std::fs::write(d.join(format!("{}.other", "0c".repeat(16))), "state=1\n").unwrap();
        d
    });

    let mut alice = Wallet::from_seed_scheme([0xa1; 32], NET, SchemeId::MlDsa87).unwrap();
    let bob = Wallet::from_seed_scheme([0xb2; 32], NET, SchemeId::MlDsa87).unwrap();
    let mut c = Chain::new(NET, genesis_block(NET));
    for h in 1..H {
        let a = alice.new_address();
        let b = c
            .mine_block(a.hash, a.scheme, &[], timestamp(h), ATTEMPTS)
            .expect("mining");
        c.connect(&b, timestamp(h) + 1).expect("connect");
    }

    // Two swaps, each a record on both sides: Alice locks, Bob may claim. And
    // a third lock whose record alone was written: it never left.
    let ids = [[0x11; 16], [0x22; 16], [0x33; 16]];
    let (books, secret) = (
        dirs.each_ref().map(SwapBook::open),
        swap::secret(&alice.swap_seed(), &ids[1]),
    );
    let (mut sent, mut used) = (Vec::new(), Vec::new());
    for (n, id) in ids.into_iter().enumerate() {
        let claim_key = swap::key(&bob.swap_seed(), &id).pubkey_hash();
        let (r, tx) = lock(&c, &mut alice, id, claim_key, &mut used);
        books[0].save(&r).unwrap();
        if n == 2 {
            continue;
        }
        let mut b = Record::claimer(id, NET, c.height(), claim_key, None);
        (b.lock, b.hash, b.units, b.outpoint) = (r.lock, r.hash, r.units, r.outpoint);
        books[1].save(&b).unwrap();
        sent.push(tx);
    }
    let refund_at = c.height() + LENGTH;

    let node = Arc::new(Node::new(NET, c));
    let context = |w: Wallet, dir: &Path| RpcContext {
        wallet: Some(Arc::new(Mutex::new(w))),
        swaps: Some(Arc::new(SwapBook::open(dir))),
        ..RpcContext::read_only(node.clone(), NET)
    };
    let before = dirs.each_ref().map(|d| files(d));
    let (alice, bob) = (context(alice, &dirs[0]), context(bob, &dirs[1]));
    node.with_chain_and_mempool(|c, m| {
        for tx in &sent {
            m.accept_local(tx, &c.utxo, NET, c.height()).unwrap();
        }
    });
    mine(&node, 1);

    // Said at the start, the lock that never left excepted: nothing of it is
    // locked. The balance knows of the two.
    let hex = ids.map(|id| swap::to_hex(&id));
    let (a, b) = (alice.swaps_left(), bob.swaps_left());
    assert_eq!((a.len(), b.len()), (2, 2), "{a:?} {b:?}");
    for (n, id) in hex[..2].iter().enumerate() {
        assert!(a[n].contains(id) && a[n].contains("swaprefund"), "{a:?}");
        assert!(a[n].contains(&refund_at.to_string()), "{a:?}");
        assert!(b[n].contains(id) && b[n].contains("swapclaim"), "{b:?}");
    }
    assert_eq!(balance(&alice, "in_swaps"), 2 * LOCKED);
    assert_eq!(files(&dirs[0]), before[0], "reading wrote something");

    // Nothing begins here, and the secret is given to nobody.
    for m in ["swapprepare", "swaplock", "swapimport"] {
        assert_eq!(err(&alice, m, "{}"), SWAP_TOOLS_ONLY, "{m}");
    }
    let one = |n: usize| format!(r#"{{"id":"{}"}}"#, hex[n]);
    let e = err(
        &alice,
        "swapstatus",
        &format!(r#"{{"id":"{}","reveal_secret":true}}"#, hex[0]),
    );
    assert!(e.contains("is not given"), "{e}");
    assert_eq!(text(&ok(&alice, "swapstatus", &one(0)), "state"), "locked");
    let lost = ok(&alice, "swapstatus", &one(2));
    assert_eq!(text(&lost, "state"), "lock_missing");
    assert!(!text(&lost, "next").contains("sends it again"), "{lost:?}");
    ok(&alice, "swapstatus", "{}");
    assert_eq!(node.mempool_len(), 0, "a lock was sent again");

    // The two ways a swap ends, by hand.
    let e = err(&alice, "swaprefund", &one(0));
    assert!(e.contains("the refund opens at block"), "{e}");
    let e = err(&bob, "swapclaim", &one(1));
    assert!(e.contains("'preimage' expected"), "{e}");
    let claim = format!(
        r#"{{"id":"{}","preimage":"{}"}}"#,
        hex[1],
        swap::to_hex(&secret)
    );
    ok(&bob, "swapclaim", &claim);
    mine(&node, refund_at - 1 - node.height());
    assert_eq!(node.mempool_len(), 0, "a refund left by itself");
    assert_eq!(alice.swaps_left().len(), 1);
    ok(&alice, "swaprefund", &one(0));
    mine(&node, 1);
    assert_eq!(
        text(&ok(&alice, "swapstatus", &one(0)), "state"),
        "refunded"
    );
    assert_eq!(text(&ok(&alice, "swapstatus", &one(1)), "state"), "claimed");
    assert!(alice.swaps_left().is_empty() && bob.swaps_left().is_empty());
    assert_eq!(balance(&alice, "in_swaps"), 0);
    let paid = balance(&bob, "spendable");
    assert!(paid > 0 && paid < LOCKED, "{paid}");

    // Every file is still there, and what this version does not read is as it
    // was, to the byte.
    for (dir, before) in dirs.iter().zip(&before) {
        let after = files(dir);
        let names = |v: &[(String, Vec<u8>)]| v.iter().map(|f| f.0.clone()).collect::<Vec<_>>();
        assert_eq!(names(&after), names(before));
        for (old, new) in before.iter().zip(&after) {
            assert!(old.0.ends_with(".swap") || old == new, "{} changed", old.0);
        }
    }

    // A wallet of the test network without such a folder has nothing.
    let none = RpcContext {
        wallet: alice.wallet.clone(),
        ..RpcContext::read_only(node.clone(), NET)
    };
    assert_eq!(err(&none, "swapstatus", "{}"), NO_SWAP_RECORDS);
    let _ = std::fs::remove_dir_all(&base);
}
