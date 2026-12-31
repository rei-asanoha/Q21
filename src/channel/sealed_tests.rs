//! Sealed channels: what is theirs alone.
//!
//! What a sealed channel shares with a classic one is tested by the tests of
//! the classic one, run again on a sealed pair (`both_kinds`, below).

use super::keys::{ChannelKey, Signer};
use super::tests::{CAP, DELAY, NET, RATE};
use super::txbuild::{self, ChannelParams, FeeTier, ACCEPTOR, FUNDER};
use crate::amount::Amount;
use crate::consensus::WITNESS_DISCOUNT;
use crate::hash::Hash256;
use crate::policy::{Nodes, Policy, Satisfaction};
use crate::seal::Chain;
use crate::sha256::sha256;
use crate::tx::{OutPoint, Transaction};
use crate::validate::ValidationError;
use std::collections::HashSet;
use std::sync::OnceLock;

fn keys() -> [ChannelKey; 2] {
    [1u8, 2].map(|n| ChannelKey::from_seed(&[n; 32]))
}

/// The chains of the two sides: a hundred thousand hashes each, made once.
fn chains() -> &'static [Chain; 2] {
    static C: OnceLock<[Chain; 2]> = OnceLock::new();
    C.get_or_init(|| [3u8, 4].map(|n| Chain::new(&[n; 32])))
}

fn params() -> ChannelParams {
    ChannelParams {
        funding: keys().map(|k| k.pubkey_hash()),
        capacity: Amount::from_units(CAP),
        delay: DELAY,
        seal: Some([0, 1].map(|i| chains()[i].start())),
    }
}

fn classic() -> ChannelParams {
    ChannelParams {
        seal: None,
        ..params()
    }
}

fn point(holder: usize, k: u64) -> Hash256 {
    Hash256(sha256(&chains()[holder].secret(k)))
}

const FUNDING: OutPoint = OutPoint {
    txid: Hash256([9; 32]),
    index: 0,
};

/// `holder`'s commitment of state `n`, signed by both.
fn commitment(p: &ChannelParams, holder: usize, n: u64, bal: [u64; 2]) -> txbuild::Commitment {
    let fee = txbuild::commitment_fee(p, txbuild::tier_rate(RATE, FeeTier::Low));
    let mut c = p.commitment(holder, n, bal, fee, point(holder, n + 1));
    c.tx.inputs[0].prev_out = FUNDING;
    sign(p, &mut c.tx);
    c
}

/// Both signatures of a spend of the funding output.
fn sign(p: &ChannelParams, tx: &mut Transaction) {
    let k = keys();
    let sigs = [0, 1].map(|i| k[i].sign(&p.funding_sighash(tx, NET, i)));
    p.complete_funding_spend(tx, [&sigs[0], &sigs[1]], [k[0].pubkey(), k[1].pubkey()]);
}

/// What a block at height 11 says of `tx`, `spent` being the one output it
/// can spend, confirmed at height `born`.
fn judge(
    tx: &Transaction,
    spent: &crate::tx::TxOut,
    born: u64,
    next: u64,
) -> Result<Amount, ValidationError> {
    let mut u = crate::utxo::UtxoSet::new();
    u.insert(
        tx.inputs[0].prev_out,
        crate::utxo::UtxoEntry {
            output: *spent,
            height: born,
            is_coinbase: false,
        },
    );
    crate::validate::check_transaction(tx, &u, NET, next, &mut HashSet::new())
}

/// The conditions of a sealed channel, to the byte: every node will read
/// them, and rebuild the second from the first and a secret.
#[test]
fn the_conditions_are_frozen_and_read_back() {
    let p = ChannelParams {
        funding: [Hash256([0xf1; 32]), Hash256([0xa1; 32])],
        capacity: Amount::from_units(CAP),
        delay: 1_440,
        seal: Some([Hash256([0xf0; 32]), Hash256([0xa0; 32])]),
    };
    let key = |h: Hash256| Policy::Key {
        scheme: crate::sig::SchemeId::MlDsa87,
        pubkey_hash: h,
    };
    let [f, a] = p.funding;
    let funding = Policy::Any(vec![
        Policy::All(vec![key(f), key(a)]),
        Policy::All(vec![
            key(f),
            key(a),
            Policy::Preimage(Hash256([0xf0; 32])),
            Policy::Preimage(Hash256([0xa0; 32])),
            Policy::Older(1_440),
        ]),
    ]);
    assert_eq!(p.funding_policy(), funding);
    let bytes = funding.encode();
    assert_eq!((bytes.len(), funding.leaf_count()), (211, 7));
    // Read by a node that knows nothing of `Forfeit`: a close agreed by both
    // sides depends on no height.
    assert_eq!(Policy::decode(&bytes), Ok(funding));

    let rev = Hash256([0x5e; 32]);
    for (holder, to) in [(FUNDER, a), (ACCEPTOR, f)] {
        let own = p.to_local_policy(holder, rev);
        assert_eq!(
            own,
            Policy::Any(vec![
                Policy::Forfeit { rev, to },
                Policy::All(vec![key(p.funding[holder]), Policy::Older(1_440)]),
            ])
        );
        let bytes = own.encode();
        assert_eq!(bytes.len(), 106);
        assert_eq!(
            Policy::decode_with(&bytes, Nodes::WithForfeit),
            Ok(own.clone())
        );
        assert!(Policy::decode(&bytes).is_err());
    }
}

/// A commitment carries the number of its secret, from 1 on; each kind reads
/// back the state it was given.
#[test]
fn a_commitment_carries_the_number_of_its_secret() {
    for (p, first) in [(params(), 1), (classic(), 0)] {
        for n in [0, 1, 2, 1_000, 262_000] {
            let c = p.commitment(FUNDER, n, [CAP, 0], 1_000, Hash256::ZERO);
            assert_eq!(c.tx.lock_time ^ p.obscurer(), n + first);
            assert_eq!(p.state_of(&c.tx), n);
        }
    }
    // Number 0 belongs to the start, which is public: no state has it.
    let p = params();
    let mut none = p.commitment(FUNDER, 0, [CAP, 0], 1_000, Hash256::ZERO).tx;
    none.lock_time = p.obscurer();
    assert_eq!(p.state_of(&none), crate::shachain::MAX_INDEX);
}

/// Attack 19: the fees a sealed channel pays are computed from the weight
/// its transactions really have, and its reserve covers the heavier spend.
#[test]
fn every_weight_is_the_one_the_node_counts() {
    let (p, old) = (params(), classic());
    let bal = [CAP - 9_000_000, 9_000_000];
    let c = commitment(&p, FUNDER, 0, bal);
    let weight = c.tx.weight(WITNESS_DISCOUNT);
    assert_eq!(txbuild::standard_commitment_weight(&p), weight);
    assert_eq!(txbuild::standard_commitment_weight(&old) + 142, weight);
    let mut close = p
        .cooperative_close(FUNDING, bal, 20_000, [Hash256([7; 32]); 2], FUNDER)
        .tx;
    sign(&p, &mut close);
    assert_eq!(
        txbuild::standard_close_weight(&p),
        close.weight(WITNESS_DISCOUNT)
    );
    for rate in [1, RATE, 700, 20_000] {
        let high = txbuild::tier_rate(rate, FeeTier::High);
        let reserve = txbuild::sealed_close_reserve(DELAY, rate);
        assert_eq!(reserve, txbuild::commitment_fee(&p, high));
        assert!(reserve > txbuild::close_reserve(DELAY, rate));
    }
}

/// Every transaction of a sealed channel, against the rules of the chain:
/// the two ways to spend the funding, the penalty by anyone, the owner after
/// his delay and not before, and the plain output of the other side.
#[test]
fn every_transaction_of_a_sealed_channel_is_valid() {
    let p = params();
    let k = keys();
    let funding = p.funding_output();
    let bal = [CAP - 9_000_000, 9_000_000];
    let to = Hash256([7; 32]);
    let mut close = p
        .cooperative_close(FUNDING, bal, 20_000, [to; 2], ACCEPTOR)
        .tx;
    sign(&p, &mut close);
    judge(&close, &funding, 1, 2).expect("a close agreed");

    for holder in [FUNDER, ACCEPTOR] {
        let victim = 1 - holder;
        let c = commitment(&p, holder, 4, bal);
        judge(&c.tx, &funding, 1, 2).expect("a commitment");
        let op = |index| OutPoint {
            txid: c.tx.txid(),
            index,
        };
        let own = c.tx.outputs[0];
        let secret = chains()[holder].secret(5);
        let taken = txbuild::forfeit_tx(op(0), &own, &c.to_local, secret, p.funding[victim], 9_190);
        assert_eq!(judge(&taken, &own, 10, 11), Ok(Amount::from_units(9_190)));
        assert_eq!(taken.outputs[0].pubkey_hash, k[victim].pubkey_hash());
        assert_eq!(taken.weight(WITNESS_DISCOUNT), 919);
        // Another state's secret, or a payment elsewhere, takes nothing.
        let later = chains()[holder].secret(6);
        for (secret, to) in [(later, p.funding[victim]), (secret, to)] {
            let t = txbuild::forfeit_tx(op(0), &own, &c.to_local, secret, to, 9_190);
            assert!(judge(&t, &own, 10, 11).is_err());
        }

        let late = txbuild::local_sweep_tx(op(0), &own, &c.to_local, to, 20_000, NET, &k[holder]);
        let ripe = 10 + u64::from(DELAY);
        assert!(judge(&late, &own, 10, ripe - 1).is_err(), "too early");
        judge(&late, &own, 10, ripe).expect("after the delay");

        let plain = c.tx.outputs[1];
        let claim = txbuild::to_remote_claim_tx(op(1), &plain, to, 20_000, NET, &k[victim]);
        judge(&claim, &plain, 10, 11).expect("the other side's own");
    }
}

/// Attack 16: the second branch of the funding condition is there to be read.
/// With both signatures and the delay over, it still wants two values that
/// hash to the starts, and a signature for the first branch is none for it.
#[test]
fn the_second_branch_of_the_funding_is_dead() {
    let p = params();
    let k = keys();
    let funding = p.funding_output();
    let good = {
        let mut t = p
            .cooperative_close(FUNDING, [CAP, 0], 20_000, [Hash256([7; 32]); 2], FUNDER)
            .tx;
        sign(&p, &mut t);
        t
    };
    let policy = p.funding_policy();
    let by_the_second = |choices: &[u8], leaves: [u8; 2], secrets: [[u8; 32]; 2]| {
        let mut t = good.clone();
        let keys = [0, 1].map(|i| {
            let m = crate::policy::sighash(&t, 0, NET, &funding, &policy, leaves[i], choices);
            Satisfaction::Key {
                pubkey: k[i].pubkey().to_vec(),
                signature: k[i].sign(&m),
            }
        });
        let mut all = keys.to_vec();
        all.extend(secrets.map(Satisfaction::Preimage));
        all.push(Satisfaction::Older);
        let s = Satisfaction::Any {
            index: 1,
            branch: Box::new(Satisfaction::All(all)),
        };
        t.inputs[0].witness = crate::policy::witness(&policy, &s);
        judge(&t, &funding, 1, 5_000)
    };
    // Everything a side can know: the starts, the first secrets, their hashes.
    let of = |k: u64| [0, 1].map(|i| chains()[i].secret(k));
    for secrets in [of(0), of(1), [[0; 32]; 2]] {
        assert!(by_the_second(&[1], [2, 3], secrets).is_err());
    }
    // The signatures of the first branch, put under the second.
    assert!(by_the_second(&[0], [0, 1], of(1)).is_err());
    judge(&good, &funding, 1, 2).expect("by the first branch");

    // One side made its start from 32 bytes it knows: the other start still
    // stands in the way.
    let known = [0xbb; 32];
    let p = ChannelParams {
        seal: Some([chains()[0].start(), Hash256(sha256(&known))]),
        ..params()
    };
    let (funding, policy) = (p.funding_output(), p.funding_policy());
    let mut t = good;
    let signed = [0, 1].map(|i| {
        let m = crate::policy::sighash(&t, 0, NET, &funding, &policy, 2 + i as u8, &[1]);
        Satisfaction::Key {
            pubkey: k[i].pubkey().to_vec(),
            signature: k[i].sign(&m),
        }
    });
    let mut all = signed.to_vec();
    all.extend([chains()[0].secret(1), known].map(Satisfaction::Preimage));
    all.push(Satisfaction::Older);
    let s = Satisfaction::Any {
        index: 1,
        branch: Box::new(Satisfaction::All(all)),
    };
    t.inputs[0].witness = crate::policy::witness(&policy, &s);
    assert!(judge(&t, &funding, 1, 5_000).is_err());
}

/// The fee of a penalty starts high, rises once a block by what the pools
/// ask, and ends at the most the rule allows, however long it waits.
#[test]
fn the_fee_of_a_penalty_rises_block_by_block_to_the_most() {
    let p = params();
    for value in [30_000, 1_000_000, 2 * CAP, crate::channel::MAX_CAPACITY] {
        let own = p.to_local_policy(FUNDER, point(FUNDER, 1));
        let out = own.output(Amount::from_units(value));
        let make = |fee| {
            txbuild::forfeit_tx(
                FUNDING,
                &out,
                &own,
                chains()[0].secret(1),
                p.funding[1],
                fee,
            )
        };
        let draft = make(0);
        let most = crate::forfeit::most_fee(value);
        let mut before = txbuild::forfeit_fee(&draft, value, 0);
        assert_eq!(before, 9_190);
        for blocks in 1..200 {
            let fee = txbuild::forfeit_fee(&draft, value, blocks);
            assert!(fee == most || fee == before + crate::mempool::forfeit_replace_step(before));
            assert_eq!(judge(&make(fee), &out, 10, 11), Ok(Amount::from_units(fee)));
            before = fee;
        }
        assert_eq!(before, most);
        assert_eq!(txbuild::forfeit_fee(&draft, value, u64::MAX), most);
        // Asked for more, it still leaves the person cheated what is his.
        assert_eq!(
            judge(&make(u64::MAX), &out, 10, 11),
            Ok(Amount::from_units(most))
        );
    }
}
