//! Sealed channels: what is theirs alone.
//!
//! What a sealed channel shares with a classic one is tested by the tests of
//! the classic one, run again on a sealed pair (`both_kinds`, below).

use super::journal::{self, Record};
use super::keys::{ChannelKey, Signer};
use super::machine::{ChannelError, Machine, Phase};
use super::messages::Message;
use super::tests::{
    accept, akey, fkey, new_funder, on_channels, open_pair, pay, tmpdir, Kind, CAP, DELAY, DEPTH,
    NET, RATE,
};
use super::txbuild::{self, ChannelParams, FeeTier, ACCEPTOR, FUNDER};
use super::watcher::Watch;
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
    let sigs = [0, 1].map(|i| k[i].sign(&p.funding_sighash(tx, NET, i)).unwrap());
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
    // And so asked of every channel before it is one: a delay of nothing is
    // a condition nobody reads.
    assert!(p.reads_back());
    let unread = ChannelParams { delay: 0, ..p };
    assert!(!unread.reads_back());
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

        let late =
            txbuild::local_sweep_tx(op(0), &own, &c.to_local, to, 20_000, NET, &k[holder]).unwrap();
        let ripe = 10 + u64::from(DELAY);
        assert!(judge(&late, &own, 10, ripe - 1).is_err(), "too early");
        judge(&late, &own, 10, ripe).expect("after the delay");

        let plain = c.tx.outputs[1];
        let claim =
            txbuild::to_remote_claim_tx(op(1), &plain, to, 20_000, NET, &k[victim]).unwrap();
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
                signature: k[i].sign(&m).unwrap(),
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
            signature: k[i].sign(&m).unwrap(),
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

// --- The machine -------------------------------------------------------------

/// Runs `test` on a sealed pair, freshly opened, in its own folder.
fn on_a_sealed_pair(test: fn(&std::path::Path, Machine, Machine)) {
    thread_local!(static TEST: std::cell::Cell<Option<Tested>> = const { std::cell::Cell::new(None) });
    type Tested = fn(&std::path::Path, Machine, Machine);
    TEST.with(|t| t.set(Some(test)));
    on_channels(Kind::Sealed, || {
        let dir = tmpdir();
        let (f, a) = open_pair(&dir);
        assert!(f.sealed() && a.sealed());
        TEST.with(|t| t.get()).unwrap()(&dir, f, a);
    });
}

/// Opens as far as the acceptor's answer: the funder, its opening, the
/// acceptor and its answer.
fn answered(dir: &std::path::Path) -> (Machine, Message, Machine, Message) {
    let (fp, ap) = (Hash256([0xf0; 32]), Hash256([0xa0; 32]));
    let (f, open) = new_funder(
        dir.join("f.jrnl"),
        NET,
        fkey(),
        akey().pubkey().to_vec(),
        CAP,
        DELAY,
        DEPTH,
        RATE,
        fp,
        ap,
    )
    .unwrap();
    let (a, answer) = accept(dir.join("a.jrnl"), NET, akey(), RATE, &open, ap, fp).unwrap();
    (f, open, a, answer)
}

/// The two messages of its opening round trip, and nothing shorter, longer or
/// of the other kind reads as one.
#[test]
fn the_opening_messages_round_trip() {
    on_channels(Kind::Sealed, || {
        let (_f, open, _a, answer) = answered(&tmpdir());
        for (m, tag) in [(&open, 20u8), (&answer, 21)] {
            let bytes = m.encode();
            assert_eq!(bytes[..2], [super::messages::WIRE_VERSION, tag]);
            assert_eq!(Message::decode(&bytes).as_ref(), Ok(m));
            assert!(Message::decode(&bytes[..bytes.len() - 1]).is_err());
            assert!(Message::decode(&[&bytes[..], &[0]].concat()).is_err());
            // The older form is the same but for its tag and the start.
            let mut older = bytes[..bytes.len() - 32].to_vec();
            older[1] = tag - 19;
            match (Message::decode(&older).unwrap(), m) {
                (
                    Message::Open {
                        capacity,
                        first_hashes,
                        ..
                    },
                    Message::OpenSealed {
                        capacity: c,
                        first_hashes: h,
                        ..
                    },
                ) => assert_eq!((&capacity, &first_hashes), (c, h)),
                (
                    Message::Accept { first_hashes, .. },
                    Message::AcceptSealed {
                        first_hashes: h, ..
                    },
                ) => assert_eq!(&first_hashes, h),
                other => panic!("{other:?}"),
            }
        }
    });
}

/// The kind is agreed by the two messages of the opening, or nothing opens:
/// neither side can end up with a funding condition the other would not
/// recognize.
#[test]
fn an_answer_of_the_other_kind_opens_nothing() {
    let classic = {
        let (_f, _open, _a, answer) = answered(&tmpdir());
        answer
    };
    thread_local!(static CLASSIC: std::cell::RefCell<Option<Message>> =
        const { std::cell::RefCell::new(None) });
    let mut sealed = None;
    CLASSIC.with(|c| *c.borrow_mut() = Some(classic));
    on_channels(Kind::Sealed, || {
        let (mut f, _open, _a, answer) = answered(&tmpdir());
        CLASSIC.with(|c| {
            let classic = c.borrow_mut().replace(answer).unwrap();
            assert_eq!(f.on_accept(&classic), Err(ChannelError::Unexpected));
            assert!(!f.accepted());
        });
    });
    CLASSIC.with(|c| sealed = c.borrow_mut().take());
    let (mut f, _open, _a, _) = answered(&tmpdir());
    assert_eq!(f.on_accept(&sealed.unwrap()), Err(ChannelError::Unexpected));
    assert!(!f.accepted() && !f.sealed());
}

/// An opening announces the points of two states, sealed or not.
#[test]
fn a_sealed_opening_announces_exactly_two_points() {
    on_channels(Kind::Sealed, || {
        let dir = tmpdir();
        let (mut f, mut open, _a, mut answer) = answered(&dir);
        for m in [&mut open, &mut answer] {
            let (Message::OpenSealed { first_hashes, .. }
            | Message::AcceptSealed { first_hashes, .. }) = m
            else {
                panic!("{m:?}")
            };
            first_hashes.push(Hash256([0x66; 32]));
        }
        let to = Hash256([0; 32]);
        let refused = accept(dir.join("b.jrnl"), NET, akey(), RATE, &open, to, to);
        assert!(refused.is_err());
        assert!(f.on_accept(&answer).is_err());
    });
}

/// A power cut at any write of the opening, on either side. Reopened, the
/// machine is a sealed one; the start is on disk before the points that mark
/// the answer as taken, so no journal says "accepted" without it; and once it
/// is there, no other start is ever taken in its place.
#[test]
fn a_cut_at_every_write_of_the_opening_leaves_no_half_channel() {
    on_channels(Kind::Sealed, || {
        let dir = tmpdir();
        let (mut f, _open, a, answer) = answered(&dir);
        f.on_accept(&answer).unwrap();
        let whole = f.params().clone();
        assert_eq!(a.params(), &whole);
        drop((f, a));
        let Message::AcceptSealed {
            acceptor_pubkey,
            first_hashes,
            start,
        } = answer.clone()
        else {
            panic!()
        };
        for side in ["f", "a"] {
            let raw = std::fs::read(dir.join(format!("{side}.jrnl"))).unwrap();
            let records = journal::replay(&raw);
            assert!(matches!(records[0], Record::Opened { seal: Some(_), .. }));
            assert!(matches!(records[1], Record::Start { .. }));
            assert!(matches!(records[2], Record::TheirPoint { state: 0, .. }));
            assert_eq!(records.len(), 4);
            for bytes in 0..=raw.len() {
                // Every record boundary, and a few torn writes.
                let kept = journal::replay(&raw[..bytes]).len();
                if kept == 0
                    || (bytes % 97 != 0 && journal::replay(&raw[..bytes - 1]).len() == kept)
                {
                    continue;
                }
                let path = dir.join("cut.jrnl");
                std::fs::write(&path, &raw[..bytes]).unwrap();
                let key = if side == "f" { fkey() } else { akey() };
                let mut m = Machine::reopen(&path, NET, key, RATE).unwrap();
                assert!(m.sealed());
                assert_eq!(m.phase(), Phase::Opening);
                assert_eq!(m.params().seal.is_some(), kept >= 2);
                if kept >= 2 {
                    assert_eq!(m.params(), &whole);
                }
                if side == "a" {
                    continue;
                }
                assert_eq!(m.accepted(), kept >= 3, "{kept} records");
                if kept == 1 || kept == 2 {
                    let other = Message::AcceptSealed {
                        acceptor_pubkey: acceptor_pubkey.clone(),
                        first_hashes: first_hashes.clone(),
                        start: Hash256([0x99; 32]),
                    };
                    if kept == 2 {
                        assert_eq!(m.on_accept(&other), Err(ChannelError::Unexpected));
                    }
                    m.on_accept(&answer).unwrap();
                    assert_eq!(m.params(), &whole);
                    assert_ne!(start, Hash256([0x99; 32]));
                }
            }
        }
    });
}

/// A journal that lacks the start of the other side, and yet its points, is
/// refused: every transaction would be rebuilt under the wrong condition.
#[test]
fn a_journal_without_the_start_is_refused() {
    on_a_sealed_pair(|dir, f, a| {
        drop((f, a));
        let path = dir.join("f.jrnl");
        let mut records = journal::replay(&std::fs::read(&path).unwrap());
        records.retain(|r| !matches!(r, Record::Start { .. }));
        std::fs::remove_file(&path).unwrap();
        let (mut j, _) = journal::Journal::open(&path).unwrap();
        for r in &records {
            j.append(r).unwrap();
        }
        drop(j);
        assert!(matches!(
            Machine::reopen(&path, NET, fkey(), RATE),
            Err(ChannelError::Invariant(_))
        ));
    });
}

/// Attacks 8 and 15 on one machine: whatever state it gave up a side puts on
/// the chain, at any fee, the first one included, the other knows it and
/// takes the whole of it with no signature; the latest state is not punished.
#[test]
fn every_state_given_up_is_taken_back_without_a_signature() {
    on_a_sealed_pair(|_, mut f, mut a| {
        let mut given_up = Vec::new();
        let mut bal = [CAP - 5_000_000, 5_000_000];
        pay(&mut f, &mut a, bal);
        given_up.push((0, f.signed_commitment_at(0, FeeTier::High).unwrap(), true));
        for n in 1..=6u64 {
            for (m, funder) in [(&f, true), (&a, false)] {
                for tier in FeeTier::ALL {
                    given_up.push((n, m.signed_commitment_at(n, tier).unwrap(), funder));
                }
            }
            let (x, y, side) = if n % 2 == 0 {
                (&mut f, &mut a, FUNDER)
            } else {
                (&mut a, &mut f, ACCEPTOR)
            };
            bal[side] -= 100_000 * n;
            bal[1 - side] += 100_000 * n;
            pay(x, y, bal);
        }
        for (n, tx, funder) in given_up {
            assert_eq!(tx.lock_time ^ f.params().obscurer(), n + 1);
            let victim = if funder { &a } else { &f };
            let watch = victim.identify_spend(&tx);
            let Watch::RevokedByPeer {
                state, to_local, ..
            } = &watch
            else {
                panic!("state {n}: {watch:?}")
            };
            assert_eq!(*state, n);
            let nowhere = Hash256([0xee; 32]);
            let penalty = victim.build_penalty(&watch, nowhere, 9_190).unwrap();
            assert_eq!(
                judge(&penalty, &to_local.output, 10, 11),
                Ok(Amount::from_units(9_190))
            );
            let ours = victim.params().funding[victim.our_index()];
            assert_eq!(penalty.outputs[0].pubkey_hash, ours);
            // The condition and the secret are all there is: no key signed.
            assert_eq!(penalty.weight(WITNESS_DISCOUNT), 919);
        }
        for (m, other) in [(&f, &a), (&a, &f)] {
            let latest = m.closing_commitment(FeeTier::Low).unwrap();
            assert!(matches!(
                other.identify_spend(&latest),
                Watch::PeerLatest { state: 7, .. }
            ));
            assert!(matches!(
                m.identify_spend(&latest),
                Watch::OurCommitment { state: 7, .. }
            ));
        }
    });
}

/// What the network is told of a channel: nothing before a state is given up,
/// then the last one of the other side, which a node that knows only the
/// chain takes; it answers every old state of it, and with the penalty that
/// this wallet makes. After an addition, for the new output as well.
#[test]
fn the_seals_of_a_channel_are_what_other_nodes_take() {
    use crate::seals::{check, Allowance, Held, Verdict};
    on_a_sealed_pair(|_, mut f, mut a| {
        assert!(f.seals().is_empty() && a.seals().is_empty());
        let mut old = Vec::new();
        let mut bal = [CAP - 5_000_000, 5_000_000];
        for n in 0..4u64 {
            for (m, funder) in [(&f, true), (&a, false)] {
                if funder || n > 0 {
                    old.push((funder, m.signed_commitment_at(n, FeeTier::High).unwrap()));
                }
            }
            pay(&mut f, &mut a, bal);
            bal = [bal[0] - 200_000, bal[1] + 200_000];
            for m in [&f, &a] {
                let all = m.seals();
                assert_eq!(all.len(), 1);
                assert_eq!(all[0].k() as u64, n + 1);
                assert_eq!(all[0].funding(), FUNDING);
                assert_eq!(all[0].side() as usize, 1 - m.our_index());
            }
        }
        let on_chain = |m: &Machine, o| {
            let mut u = crate::utxo::UtxoSet::new();
            let (output, height, is_coinbase) = (m.funding_output(), 1, false);
            let held = crate::utxo::UtxoEntry {
                output,
                height,
                is_coinbase,
            };
            u.insert(o, held);
            u
        };
        let take = |m: &Machine, seal: &crate::seals::Seal| {
            let (u, held) = (
                on_chain(m, m.funding_outpoint().unwrap()),
                Held::Nothing { above: 0 },
            );
            match check(seal, &held, &(&u, 9), Allowance::FREE).verdict {
                Verdict::Accepted(entry) => entry,
                refused => panic!("{refused:?}"),
            }
        };
        for (funder, tx) in &old {
            let victim = if *funder { &a } else { &f };
            let entry = take(victim, &victim.seals()[0]);
            let spent = entry.read_spend(tx, 10).expect("a state");
            let target = entry.answer(&spent, &mut 0).expect("a penalty");
            let watch = victim.identify_spend(tx);
            let most = crate::forfeit::most_fee(tx.outputs[0].value.units());
            let own = victim.build_penalty(&watch, Hash256([0xee; 32]), most);
            assert_eq!(target.penalty.encode(), own.unwrap().encode());
            // The one who cheated has nothing to say against itself.
            let cheater = if *funder { &f } else { &a };
            let entry = take(cheater, &cheater.seals()[0]);
            assert_eq!(entry.answer(&spent, &mut 0), None);
        }
        for m in [&f, &a] {
            let last = m.closing_commitment(FeeTier::Low).unwrap();
            for teller in [&f, &a] {
                let entry = take(teller, &teller.seals()[0]);
                let spent = entry.read_spend(&last, 10).unwrap();
                assert_eq!(entry.answer(&spent, &mut 0), None, "the last state");
            }
        }

        // An addition: both outputs, until nothing can spend the first.
        let c = super::splice_tests::coin(FUNDER as u8);
        super::splice_tests::splice(&mut f, &mut a, &c, 2_000_000);
        let both: Vec<OutPoint> = a.seals().iter().map(|s| s.funding()).collect();
        assert_eq!(both, [a.funding_outpoint().unwrap(), FUNDING]);
        super::splice_tests::lock(&mut f, &mut a);
        let now = a.balances();
        pay(&mut f, &mut a, [now[0] - 100_000, now[1] + 100_000]);
        let seals = a.seals();
        assert_eq!(seals[0].funding(), a.funding_outpoint().unwrap());
        take(&a, &seals[0]);
    });
}

/// A classic channel has nothing to tell.
#[test]
fn a_classic_channel_has_no_seal() {
    on_channels(Kind::Classic, || {
        let (mut f, mut a) = open_pair(&tmpdir());
        pay(&mut f, &mut a, [CAP - 5_000_000, 5_000_000]);
        assert!(f.seals().is_empty() && a.seals().is_empty());
    });
}

/// The peer gave a start that is no chain's. Nothing shows it at the opening;
/// its first revocation does, and is refused. The channel stops there: this
/// side reveals nothing, makes no other payment, and closes alone.
#[test]
fn a_false_start_stops_the_channel_at_its_first_payment() {
    on_channels(Kind::Sealed, || {
        let dir = tmpdir();
        let (mut f, _open, a, mut answer) = answered(&dir);
        let Message::AcceptSealed { start, .. } = &mut answer else {
            panic!()
        };
        *start = Hash256([0x31; 32]);
        f.on_accept(&answer).unwrap();
        // The acceptor that lies knows what it said: its own journal, with
        // the same false start in our place, signs the same conditions.
        drop(a);
        let path = dir.join("a.jrnl");
        let mut records = journal::replay(&std::fs::read(&path).unwrap());
        let Record::Opened { seal, .. } = &mut records[0] else {
            panic!()
        };
        *seal = Some(Hash256([0x31; 32]));
        std::fs::remove_file(&path).unwrap();
        let (mut j, _) = journal::Journal::open(&path).unwrap();
        for r in &records {
            j.append(r).unwrap();
        }
        drop(j);
        let mut a = Machine::reopen(&path, NET, akey(), RATE).unwrap();
        assert_eq!(f.params(), a.params());
        let funding = f.funding_created(FUNDING).unwrap();
        let signed = a.on_funding(&funding).unwrap();
        f.on_funding_signed(&signed).unwrap();
        f.funding_confirmed().unwrap();
        a.funding_confirmed().unwrap();

        let update = f.propose([CAP - 1_000_000, 1_000_000]).unwrap();
        let ack = a.on_update(&update).unwrap();
        for _ in 0..2 {
            assert_eq!(f.on_ack(&ack), Err(ChannelError::BadRevocation));
        }
        let kept = journal::replay(&std::fs::read(dir.join("f.jrnl")).unwrap());
        assert!(!kept.iter().any(|r| matches!(
            r,
            Record::RevocationSent { .. } | Record::RevocationRecv { .. }
        )));
        assert!(f.propose([CAP - 2_000_000, 2_000_000]).is_err());
        let alone = f.closing_commitment(FeeTier::High).unwrap();
        judge(&alone, &f.funding_output(), 1, 2).expect("closed alone");
    });
}

/// A secret that matches the point announced for its state, and yet is not
/// the next of the chain, is refused: with it, the secrets after it would no
/// longer say it.
#[test]
fn a_secret_must_be_the_next_of_the_chain() {
    on_channels(Kind::Sealed, || {
        let dir = tmpdir();
        let (mut f, _open, mut a, mut answer) = answered(&dir);
        let alien = [0x44; 32];
        let Message::AcceptSealed { first_hashes, .. } = &mut answer else {
            panic!()
        };
        first_hashes[1] = Hash256(sha256(&alien));
        f.on_accept(&answer).unwrap();
        let funding = f.funding_created(FUNDING).unwrap();
        f.on_funding_signed(&a.on_funding(&funding).unwrap())
            .unwrap();
        f.funding_confirmed().unwrap();
        a.funding_confirmed().unwrap();
        // State 0 is given up as it should: the alien point was state 1's.
        let update = f.propose([CAP - 1_000_000, 1_000_000]).unwrap();
        // The acceptor cannot check a signature over its commitment under a
        // point that is not its own: the lie stops here, on its own side.
        assert_eq!(a.on_update(&update), Err(ChannelError::BadSignature));

        // Told directly to the store, as if it had signed all the same.
        let mut s = crate::shachain::Store::chained(chains()[1].start());
        let top = crate::shachain::MAX_INDEX;
        s.insert(chains()[1].secret(1), top).unwrap();
        assert!(s.insert(alien, top - 1).is_err());
        assert_eq!(s.get(top), Some(chains()[1].secret(1)));
    });
}

/// The end of the chain: payments stop at the same number on both sides, two
/// that cross there still merge, nothing can be added any more, and the
/// channel closes by agreement. What can be sent is told as nothing.
#[test]
fn at_the_end_of_the_chain_payments_stop_and_the_channel_closes() {
    for crossing in [false, true] {
        thread_local!(static CROSSING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
        CROSSING.with(|c| c.set(crossing));
        on_a_sealed_pair(|_, mut f, mut a| {
            // State 3 carries number 4.
            crate::seal::tests::NEARER_END.with(|k| k.set(Some(4)));
            let mut bal = [CAP - 5_000_000, 5_000_000];
            pay(&mut f, &mut a, bal);
            pay(&mut a, &mut f, [bal[0] + 1_000, bal[1] - 1_000]);
            bal = f.balances();
            assert!(f.sendable() > 0 && a.sendable() > 0);
            if CROSSING.with(|c| c.get()) {
                let uf = f.propose([bal[0] - 700, bal[1] + 700]).unwrap();
                let ua = a.propose([bal[0] + 300, bal[1] - 300]).unwrap();
                let mut to_a = vec![uf];
                let mut to_f = vec![ua];
                while !to_a.is_empty() || !to_f.is_empty() {
                    let (me, inbox, outbox) = if to_a.is_empty() {
                        (&mut f, &mut to_f, &mut to_a)
                    } else {
                        (&mut a, &mut to_a, &mut to_f)
                    };
                    let m = inbox.remove(0);
                    outbox.extend(match &m {
                        Message::Update { .. } => me.on_peer_update(&m).unwrap(),
                        Message::Ack { .. } => vec![me.on_ack(&m).unwrap()],
                        _ => {
                            me.on_revoke(&m).unwrap();
                            me.merge_if_ready().unwrap().into_iter().collect()
                        }
                    });
                }
                bal = [bal[0] - 400, bal[1] + 400];
                assert_eq!(f.local_commit_number(), Some(4), "merged past the last");
            } else {
                bal = [bal[0] - 700, bal[1] + 700];
                pay(&mut f, &mut a, bal);
                assert_eq!(f.local_commit_number(), Some(3), "the last payment");
            }
            assert_eq!((f.balances(), a.balances()), (bal, bal));
            for m in [&mut f, &mut a] {
                assert_eq!((m.sendable(), m.remote_sendable()), (0, 0));
                let less = m.our_index();
                let mut next = bal;
                next[less] -= 10;
                next[1 - less] += 10;
                assert_eq!(m.propose(next), Err(ChannelError::Exhausted));
                let coin = super::splice_tests::coin(9);
                let tx = super::splice_tests::splice_tx(m, &coin, super::splice_tests::ADD);
                assert_eq!(
                    m.propose_splice(super::splice_tests::ADD, tx),
                    Err(ChannelError::Exhausted)
                );
                assert!(!m.update_in_flight());
            }
            let close = f.propose_close(20_000).unwrap();
            let agreed = a.on_close(&close).unwrap();
            let tx = f.on_close_signed(&agreed).unwrap();
            judge(&tx, &f.funding_output(), 1, 2).expect("closed by agreement");
        });
    }
}

/// A peer that pays past the end is refused before anything is signed.
#[test]
fn a_payment_past_the_end_is_refused_by_the_one_paid() {
    on_a_sealed_pair(|_, mut f, mut a| {
        let bal = [CAP - 5_000_000, 5_000_000];
        pay(&mut f, &mut a, bal);
        let end = |k| crate::seal::tests::NEARER_END.with(|e| e.set(Some(k)));
        // The payer alone believes there is room: state 2 is number 3, one
        // more than the last for the one paid is 2.
        let update = f.propose([bal[0] - 10, bal[1] + 10]).unwrap();
        end(1);
        let before = a.digest();
        assert_eq!(a.on_update(&update), Err(ChannelError::Exhausted));
        assert_eq!(a.digest(), before);
    });
}

/// So is an addition: its own state is the last a chain can hold, and none
/// begins past it on either side.
#[test]
fn an_addition_past_the_end_is_refused_on_both_sides() {
    use super::splice_tests::{coin, splice_tx, ADD};
    on_a_sealed_pair(|_, mut f, mut a| {
        pay(&mut f, &mut a, [CAP - 5_000_000, 5_000_000]);
        let end = |k| crate::seal::tests::NEARER_END.with(|e| e.set(Some(k)));
        // State 2 carries number 3.
        end(2);
        let tx = splice_tx(&f, &coin(9), ADD);
        let refused = Err(ChannelError::Exhausted);
        assert_eq!(f.propose_splice(ADD, tx.clone()), refused);
        end(3);
        let asked = f.propose_splice(ADD, tx).unwrap();
        end(2);
        let before = a.digest();
        assert_eq!(a.on_splice(&asked), Err(ChannelError::Exhausted));
        assert_eq!(a.digest(), before);
        end(3);
        assert!(!a.on_splice(&asked).unwrap().is_empty());
    });
}

/// The opener keeps the fee of a close alone, which is heavier here, and can
/// send the rest to the last unit.
#[test]
fn the_opener_keeps_the_reserve_of_a_sealed_channel() {
    on_a_sealed_pair(|_, mut f, mut a| {
        let reserve = f.close_reserve();
        assert_eq!(reserve, txbuild::sealed_close_reserve(DELAY, RATE));
        assert_eq!((f.sendable(), a.close_reserve()), (CAP - reserve, 0));
        assert_eq!(
            f.propose([reserve - 1, CAP - reserve + 1]),
            Err(ChannelError::BadBalances)
        );
        pay(&mut f, &mut a, [reserve, CAP - reserve]);
        assert_eq!(f.sendable(), 0);
        let alone = f.closing_commitment(FeeTier::High).unwrap();
        judge(&alone, &f.funding_output(), 1, 2).expect("paid by the reserve");
    });
}

/// The journal of a channel holds one secret of the other side after a
/// compaction, however many it gave, and reads back to the same machine.
#[test]
fn a_compacted_journal_holds_one_secret_and_both_starts() {
    on_a_sealed_pair(|dir, mut f, mut a| {
        let mut bal = [CAP - 5_000_000, 5_000_000];
        for _ in 0..9 {
            pay(&mut f, &mut a, bal);
            bal = [bal[0] - 10, bal[1] + 10];
        }
        f.compact().unwrap();
        let d = f.digest();
        let raw = std::fs::read(dir.join("f.jrnl")).unwrap();
        let records = journal::replay(&raw);
        assert!(matches!(
            records[..2],
            [Record::Opened { seal: Some(_), .. }, Record::Start { .. }]
        ));
        let held: Vec<usize> = records
            .iter()
            .filter_map(|r| match r {
                Record::Revocations { entries, .. } => Some(entries.len()),
                _ => None,
            })
            .collect();
        assert_eq!(held, [1]);
        let params = f.params().clone();
        drop(f);
        let mut f = Machine::reopen(dir.join("f.jrnl"), NET, fkey(), RATE).unwrap();
        assert_eq!((f.digest(), f.params()), (d, &params));
        pay(&mut f, &mut a, bal);
    });
}

/// The tests of the classic channel, each run again on a sealed one. Those of
/// the messages, the keys and the builders alone have nothing to run again.
mod both_kinds {
    use super::super::{splice_tests, tests};
    use tests::Kind;

    macro_rules! again {
        ($kind:expr, $module:ident, $($name:ident),* $(,)?) => {
            $(#[test]
            fn $name() {
                tests::on_channels($kind, $module::$name);
            })*
        };
    }

    again!(
        Kind::Sealed,
        tests,
        a_channel_opens_and_both_agree,
        payments_both_directions_settle,
        an_unbalanced_update_is_refused,
        a_truncated_journal_replays_to_a_clean_prefix,
        a_corrupt_record_stops_replay_without_touching_earlier_ones,
        a_machine_reopens_from_its_journal_at_every_record_boundary,
        an_old_state_is_punished_and_the_latest_is_not,
        reestablish_between_complete_states_resends_nothing,
        reestablish_rejects_a_forged_proof_and_a_replayed_nonce,
        reestablish_recovers_from_a_crash_mid_update,
        reestablish_holds_our_proposal_until_the_peers_lost_one_lands,
        a_cooperative_close_is_signed_by_both,
        our_own_commitment_is_swept_only_after_the_delay,
        a_spend_of_another_outpoint_is_not_our_channel,
        honest_party_never_loses_against_a_random_broadcast,
        fee_tiers_are_signed_and_each_validates_on_chain,
        simultaneous_updates_resolve_by_initiative,
        reestablish_after_each_message_keeps_both_consistent,
        a_crash_at_every_update_write_point_reestablishes_without_loss,
        an_update_that_drains_us_is_rejected,
        a_to_remote_too_small_for_a_relayed_claim_is_left_as_dust,
        a_small_to_local_still_yields_a_valid_penalty,
        accept_rejects_dangerous_open_parameters,
        a_testnet_acceptor_applies_the_testnet_bounds,
        a_crash_at_any_journal_write_of_an_update_recovers_on_either_side,
        a_reloaded_proposal_is_in_flight_until_reestablish,
        a_lost_close_is_resent_on_reestablish,
        an_update_message_for_state_zero_is_refused_not_a_crash,
        a_long_channel_keeps_its_maps_and_journal_bounded,
        a_journal_compacted_mid_update_still_completes_it,
        reestablish_nonces_are_a_bounded_window,
        a_crash_after_compaction_recovers_at_every_journal_write,
        a_machine_revocation_root_is_wiped_on_drop,
        a_signed_close_survives_a_restart,
        crossed_proposals_merge_at_every_interleaving,
        crossed_proposals_merge_across_a_restart_at_any_step,
        crossed_proposals_survive_a_crash_at_every_journal_write,
        a_crossed_proposal_draining_us_is_refused,
        a_peer_proposed_close_fee_is_bounded_and_charged_to_the_proposer,
        our_own_close_fee_is_bounded_too,
        a_second_funding_is_refused,
        a_close_is_taken_only_signed_and_only_once,
        a_ready_is_taken_only_signed_and_only_once,
        a_tampered_reestablish_is_refused,
        an_older_copy_signs_no_close_over_its_stale_balances,
        an_older_copy_signs_no_update_over_its_stale_state,
        a_withheld_revocation_never_makes_a_payment_look_final,
        a_point_known_ahead_of_its_revocation_never_gets_a_third_state_countersigned,
        a_revocation_never_replaces_a_point_already_known,
    );
    again!(
        Kind::SealedAtRandom,
        tests,
        a_new_channel_on_the_same_keys_shares_no_revocation_secret_with_the_old_one,
        the_revocation_salt_survives_a_compaction_and_a_restart,
    );
    again!(
        Kind::Sealed,
        splice_tests,
        a_splice_adds_to_the_same_channel_and_every_close_stays_valid,
        a_cooperative_close_after_a_splice_spends_the_new_funding,
        a_payment_crossing_a_splice_wins_and_the_splice_can_come_again,
        a_splice_busy_from_the_peer_drops_ours,
        a_malformed_splice_is_refused_and_leaves_nothing,
        no_update_and_no_old_secret_while_a_splice_waits_for_the_chain,
        a_revoked_old_state_broadcast_during_a_splice_is_punished,
        a_funding_signature_ahead_of_the_commitment_is_kept,
        a_crash_at_every_splice_write_point_reconnects_without_loss,
        a_splice_reopens_to_the_same_machine_at_every_record,
        an_older_copy_is_proven_older_and_a_bare_claim_proves_nothing,
        every_prefix_of_a_splice_journal_reopens_and_never_reveals_the_old_state_early,
        a_lost_splice_locked_comes_back_whichever_side_finished,
        a_close_crossing_a_splice_closes,
        after_its_secret_is_out_the_last_old_state_is_never_broadcast,
        two_splices_at_once_both_drop_and_can_come_again,
        a_forged_update_does_not_drop_our_splice,
        a_splice_dropped_never_shares_its_transaction_with_a_later_one,
        a_crash_between_locking_and_revealing_still_journals_the_reveal,
        a_finished_splice_keeps_its_old_funding_watched_until_forgotten,
        a_given_up_channel_stays_given_up_through_a_compaction,
        an_older_copy_completes_no_pending_addition_of_its_own,
    );
}
