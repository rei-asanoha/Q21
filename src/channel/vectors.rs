//! Every byte a classic channel signs, sends or writes, frozen.
//!
//! One script runs a whole channel life between two machines whose keys and
//! salts are fixed: the opening, payments both ways, two that cross, an
//! addition, the closes agreed and alone, the sweeps, the penalty, the
//! messages of a reconnection. ML-DSA signs deterministically here, so each
//! message, transaction and journal has one form. The digests below were
//! taken from 0.6.11, before a channel could be of any other kind: a classic
//! channel must stay what it was, to the byte, for the peers and the
//! journals of the versions before.
//!
//! A digest that moves is not updated here: the change is undone.

use super::machine::{Machine, FIXED_SALT};
use super::messages::Message;
use super::splice_tests::{coin, lock, splice_tx, utxo, valid, ADD};
use super::tests::{akey, fkey, tmpdir, CAP, DELAY, DEPTH, NET, RATE};
use super::txbuild::{self, FeeTier};
use super::watcher::Watch;
use crate::hash::Hash256;
use crate::tx::{OutPoint, Transaction};
use std::path::Path;

const SWEEP_TO: Hash256 = Hash256([0x77; 32]);

/// The names and the digests of a run, in order.
#[derive(Default)]
struct Bytes(Vec<(String, String)>);

impl Bytes {
    fn put(&mut self, name: &str, bytes: &[u8]) {
        let digest = Hash256(crate::sha256::sha256(bytes)).to_hex();
        self.0.push((name.into(), digest[..24].into()));
    }
    fn number(&mut self, name: &str, n: u64) {
        self.0.push((name.into(), n.to_string()));
    }
    fn message(&mut self, name: &str, m: &Message) {
        self.put(name, &m.encode());
    }
    fn transaction(&mut self, name: &str, t: &Transaction) {
        self.put(name, &t.encode());
    }
    fn journals(&mut self, name: &str, dir: &Path) {
        for side in ["f", "a"] {
            let raw = std::fs::read(dir.join(format!("{side}.jrnl"))).unwrap();
            self.put(&format!("{name}, journal of {side}"), &raw);
        }
    }
}

/// One payment, message by message.
fn pay(b: &mut Bytes, name: &str, x: &mut Machine, y: &mut Machine, bal: [u64; 2]) {
    let update = x.propose(bal).unwrap();
    let ack = y.on_update(&update).unwrap();
    let revoke = x.on_ack(&ack).unwrap();
    y.on_revoke(&revoke).unwrap();
    b.message(&format!("{name}: update"), &update);
    b.message(&format!("{name}: ack"), &ack);
    b.message(&format!("{name}: revoke"), &revoke);
}

/// The commitments both sides could put on the chain now, at each fee tier.
fn commitments(b: &mut Bytes, name: &str, f: &Machine, a: &Machine) {
    for (side, m) in [("funder", f), ("acceptor", a)] {
        for tier in FeeTier::ALL {
            let t = m.closing_commitment(tier).unwrap();
            b.transaction(&format!("{name}, {side} alone, {tier:?}"), &t);
        }
    }
}

/// The whole life. `Machine::accept` answers the kind it is asked for.
fn life(b: &mut Bytes) {
    let dir = tmpdir();
    let (f_payout, a_payout) = (Hash256([0xf0; 32]), Hash256([0xa0; 32]));
    FIXED_SALT.with(|s| s.set(Some([0x51; 32])));
    let (mut f, open) = Machine::new_funder(
        dir.join("f.jrnl"),
        NET,
        fkey(),
        akey().pubkey().to_vec(),
        CAP,
        DELAY,
        DEPTH,
        RATE,
        f_payout,
        a_payout,
    )
    .unwrap();
    FIXED_SALT.with(|s| s.set(Some([0x52; 32])));
    let (mut a, accept) = Machine::accept(
        dir.join("a.jrnl"),
        NET,
        akey(),
        RATE,
        &open,
        a_payout,
        f_payout,
    )
    .unwrap();
    f.on_accept(&accept).unwrap();
    b.message("open", &open);
    b.message("accept", &accept);
    b.put("channel id", f.channel_id().as_bytes());
    b.put("funding condition", &f.params().funding_policy().encode());
    b.put("funding output", f.funding_output().pubkey_hash.as_bytes());
    b.number(
        "commitment weight",
        txbuild::standard_commitment_weight(f.params()),
    );
    b.number("close weight", txbuild::standard_close_weight(f.params()));
    for tier in FeeTier::ALL {
        b.number(&format!("commitment fee, {tier:?}"), f.commit_fee(tier));
    }
    b.number("close reserve", txbuild::close_reserve(DELAY, RATE));
    let (least, most) = txbuild::close_fee_bounds(f.params());
    b.number("least close fee", least);
    b.number("most close fee", most);

    let first = OutPoint {
        txid: Hash256([9; 32]),
        index: 0,
    };
    let first_output = f.funding_output();
    let funding = f.funding_created(first).unwrap();
    let signed = a.on_funding(&funding).unwrap();
    f.on_funding_signed(&signed).unwrap();
    b.message("funding", &funding);
    b.message("funding signed", &signed);
    let (rf, ra) = (
        f.funding_confirmed().unwrap(),
        a.funding_confirmed().unwrap(),
    );
    f.on_ready(&ra).unwrap();
    a.on_ready(&rf).unwrap();
    b.message("ready, funder", &rf);
    b.message("ready, acceptor", &ra);
    commitments(b, "state 0", &f, &a);
    b.journals("opened", &dir);

    pay(
        b,
        "to the acceptor",
        &mut f,
        &mut a,
        [CAP - 2_000_000, 2_000_000],
    );
    commitments(b, "state 1", &f, &a);
    let cheat = a.closing_commitment(FeeTier::High).unwrap();
    pay(b, "back", &mut a, &mut f, [CAP - 1_500_000, 1_500_000]);

    // The acceptor puts state 1 on the chain; the funder takes it all.
    let u = utxo(&[(first, first_output)]);
    valid(&cheat, &u);
    let watch = f.identify_spend(&cheat);
    let Watch::RevokedByPeer {
        state: 1,
        to_local,
        to_remote: Some(own),
        ..
    } = &watch
    else {
        panic!("{watch:?}")
    };
    let penalty = f.build_penalty(&watch, SWEEP_TO, 60_000).unwrap();
    valid(&penalty, &utxo(&[(to_local.outpoint, to_local.output)]));
    b.transaction("penalty", &penalty);
    b.transaction(
        "claim beside the penalty",
        &f.build_to_remote_claim(own, SWEEP_TO, 20_000),
    );

    // Both pay at once: state 3 on each side, merged into state 4.
    let uf = f.propose([CAP - 1_800_000, 1_800_000]).unwrap();
    let ua = a.propose([CAP - 1_400_000, 1_400_000]).unwrap();
    b.message("crossed, funder", &uf);
    b.message("crossed, acceptor", &ua);
    let mut to_f = std::collections::VecDeque::from(vec![ua]);
    let mut to_a = std::collections::VecDeque::from(vec![uf]);
    let mut n = 0;
    while let Some((me, m, out)) = match (to_f.pop_front(), to_a.pop_front()) {
        (Some(m), other) => {
            to_a.extend(other);
            Some((&mut f, m, true))
        }
        (None, Some(m)) => Some((&mut a, m, false)),
        (None, None) => None,
    } {
        let replies = match &m {
            Message::Update { .. } => me.on_peer_update(&m).unwrap(),
            Message::Ack { .. } => vec![me.on_ack(&m).unwrap()],
            Message::Revoke { .. } => {
                me.on_revoke(&m).unwrap();
                me.merge_if_ready().unwrap().into_iter().collect()
            }
            other => panic!("{other:?}"),
        };
        for r in replies {
            n += 1;
            b.message(&format!("crossed, answer {n}"), &r);
            if out {
                to_a.push_back(r);
            } else {
                to_f.push_back(r);
            }
        }
    }
    assert_eq!(f.balances(), [CAP - 1_700_000, 1_700_000]);
    assert_eq!(a.balances(), f.balances());
    b.journals("after the crossing", &dir);

    // A reconnection, each side's nonce given.
    let (hf, ha) = (f.reestablish_for([5; 32]), a.reestablish_for([6; 32]));
    b.message("reestablish, funder", &hf);
    b.message("reestablish, acceptor", &ha);
    assert!(a.on_reestablish(&hf).unwrap().is_empty());
    assert!(f.on_reestablish(&ha).unwrap().is_empty());

    // An addition by the acceptor.
    let c = coin(3);
    let splice = splice_tx(&a, &c, ADD);
    let proposed = a.propose_splice(ADD, splice).unwrap();
    let answer = f.on_splice(&proposed).unwrap();
    assert!(a.on_splice_ack(&answer[0]).unwrap().is_none());
    let whole = a.on_splice_sig(&answer[1]).unwrap().expect("complete");
    valid(
        &whole,
        &utxo(&[(first, first_output), (c.outpoint, c.output)]),
    );
    b.message("splice", &proposed);
    b.message("splice ack", &answer[0]);
    b.message("splice signature", &answer[1]);
    b.transaction("the addition", &whole);
    b.journals("during the addition", &dir);
    commitments(b, "addition in no block", &f, &a);
    lock(&mut f, &mut a);
    b.journals("addition over", &dir);
    commitments(b, "addition buried", &f, &a);
    let bal = [CAP - 1_700_000, 1_700_000 + ADD];
    pay(
        b,
        "after the addition",
        &mut a,
        &mut f,
        [bal[0] + 600_000, bal[1] - 600_000],
    );
    for m in [&mut f, &mut a] {
        m.forget_retired().unwrap();
    }
    b.journals("addition forgotten", &dir);

    // The funder closes alone, and each side takes its own.
    let new = f.funding_outpoint().unwrap();
    let alone = f.closing_commitment(FeeTier::High).unwrap();
    valid(&alone, &utxo(&[(new, whole.outputs[0])]));
    let ours = f.identify_spend(&alone);
    b.transaction(
        "sweep after the delay",
        &f.build_local_sweep(&ours, SWEEP_TO, 20_000).unwrap(),
    );
    let Watch::PeerLatest {
        to_remote: Some(theirs),
        ..
    } = a.identify_spend(&alone)
    else {
        panic!("the latest state of the peer")
    };
    b.transaction(
        "claim of the other side",
        &a.build_to_remote_claim(&theirs, SWEEP_TO, 20_000),
    );

    // Or both agree.
    let close = f.propose_close(20_000).unwrap();
    let agreed = a.on_close(&close).unwrap();
    let closed = f.on_close_signed(&agreed).unwrap();
    valid(&closed, &utxo(&[(new, whole.outputs[0])]));
    b.message("close", &close);
    b.message("close signed", &agreed);
    b.transaction("the close agreed", &closed);
    b.journals("closed", &dir);
}

/// Compares a run with what was frozen, and shows every line that differs.
fn check(got: Bytes, frozen: &[(&str, &str)]) {
    let got: Vec<(&str, &str)> = got.0.iter().map(|(n, d)| (&n[..], &d[..])).collect();
    if got == frozen {
        return;
    }
    for (n, d) in &got {
        let was = frozen.iter().find(|(m, _)| m == n).map(|(_, d)| *d);
        let mark = if was == Some(*d) { "" } else { "  // moved" };
        println!("    ({n:?}, {d:?}),{mark}");
    }
    panic!("the bytes of a channel moved");
}

#[test]
fn a_classic_channel_is_what_it_was_to_the_byte() {
    let mut b = Bytes::default();
    life(&mut b);
    check(b, CLASSIC);
}

const CLASSIC: &[(&str, &str)] = &[
    ("open", "efb32b062a2d4e5fdd54e559"),
    ("accept", "f89c60bc39c3db8fb2952d53"),
    ("channel id", "311665ffd0fc7f0f4c9dddfd"),
    ("funding condition", "7ab4fce73affdddcf52ad9e3"),
    ("funding output", "5475f2f6a2bfe0400f6f9405"),
    ("commitment weight", "15864"),
    ("close weight", "15864"),
    ("commitment fee, Low", "158"),
    ("commitment fee, Medium", "634"),
    ("commitment fee, High", "2538"),
    ("close reserve", "2538"),
    ("least close fee", "159"),
    ("most close fee", "158640"),
    ("funding", "3fbf0cbc6ad61c8880920153"),
    ("funding signed", "bf78fcdcfdc4f7f567b62484"),
    ("ready, funder", "e0a86e48df650f8f37365e27"),
    ("ready, acceptor", "a512be349ce27acebadbaf93"),
    ("state 0, funder alone, Low", "ba68d1fef34efe2ccb1cadf1"),
    ("state 0, funder alone, Medium", "0d8a0471215bc99d41297761"),
    ("state 0, funder alone, High", "7d2e6a54be6bcb721d331c1c"),
    ("state 0, acceptor alone, Low", "15349c22c4f4ed05f3f269ad"),
    (
        "state 0, acceptor alone, Medium",
        "b10c00c5a600625296114d29",
    ),
    ("state 0, acceptor alone, High", "5e515fcbfd16296a052a7b9f"),
    ("opened, journal of f", "56e4422f91a220bfc9df1367"),
    ("opened, journal of a", "298ae0e362f73bb859b74f0d"),
    ("to the acceptor: update", "da4c3095894b5588d587772c"),
    ("to the acceptor: ack", "7a2c5f9a00f2af03f6fc2abc"),
    ("to the acceptor: revoke", "9628fc84cd56fb7e4bb79a36"),
    ("state 1, funder alone, Low", "33ebe49e9ab4ba8acd1b0ea1"),
    ("state 1, funder alone, Medium", "f6e71f46a557c2db650c40c9"),
    ("state 1, funder alone, High", "f05692ed142fcb705cd5fedf"),
    ("state 1, acceptor alone, Low", "7eb1550b1347cbcca36d2c90"),
    (
        "state 1, acceptor alone, Medium",
        "b3ec1b25762746de8c83317b",
    ),
    ("state 1, acceptor alone, High", "c3b60dbecb1a77bfd26babbb"),
    ("back: update", "94d4c88c4c769dddd8cef2c3"),
    ("back: ack", "ea8ad82c7992d095683a8af7"),
    ("back: revoke", "9042d58798f4ff67261a2133"),
    ("penalty", "d593e787f34266e71e8929dc"),
    ("claim beside the penalty", "ef41f8cdf0c6e3623168957f"),
    ("crossed, funder", "cf317319c4c8bf7657904dd5"),
    ("crossed, acceptor", "37264fb2b9b25c84153688fa"),
    ("crossed, answer 1", "0e7ade554ac180fd2eaaab68"),
    ("crossed, answer 2", "22d52886fb9053b0e5686dfc"),
    ("crossed, answer 3", "506440844badc86157c9fa27"),
    ("crossed, answer 4", "ff68395613af915b1eefebd0"),
    ("crossed, answer 5", "c578ae4390569d412a6990f4"),
    (
        "after the crossing, journal of f",
        "cdeee8f84cba6de37d47f985",
    ),
    (
        "after the crossing, journal of a",
        "e8659c3e82b8092a43b8f382",
    ),
    ("reestablish, funder", "cc001fb1f9eabe5fe510c16a"),
    ("reestablish, acceptor", "3cbfc49edb3fab055d99b943"),
    ("splice", "1d48efe676cf662748b86bd7"),
    ("splice ack", "c2d9040ad0a383718d9344a3"),
    ("splice signature", "fe4412ff27d248f3f38dc466"),
    ("the addition", "1ea7f61ac4bed18a698beb3a"),
    (
        "during the addition, journal of f",
        "f96beb13b985cdae7e3f4245",
    ),
    (
        "during the addition, journal of a",
        "ec4ac0ff8da78b555ec2e843",
    ),
    (
        "addition in no block, funder alone, Low",
        "04daafaf45f42a5069534c6e",
    ),
    (
        "addition in no block, funder alone, Medium",
        "fffec07cba582e8229cd21cf",
    ),
    (
        "addition in no block, funder alone, High",
        "30a5f78fab43811002a2d640",
    ),
    (
        "addition in no block, acceptor alone, Low",
        "a6af0ffef8f7006e84394ea1",
    ),
    (
        "addition in no block, acceptor alone, Medium",
        "5366e86d1d83e710d89c4ff8",
    ),
    (
        "addition in no block, acceptor alone, High",
        "e242f0f91161cb8c6069f897",
    ),
    ("addition over, journal of f", "4c309e49a60c4c20be4043ac"),
    ("addition over, journal of a", "a8b2230be434cadfdc13ac51"),
    (
        "addition buried, funder alone, Low",
        "30713d9535db34fdc3c57944",
    ),
    (
        "addition buried, funder alone, Medium",
        "7502831f74ea0f09f5a5a84f",
    ),
    (
        "addition buried, funder alone, High",
        "49b67d44d73f47da357e37e4",
    ),
    (
        "addition buried, acceptor alone, Low",
        "257db12ed90ffe4257fdca4f",
    ),
    (
        "addition buried, acceptor alone, Medium",
        "72b5e78260a19421d915765b",
    ),
    (
        "addition buried, acceptor alone, High",
        "3ad19d505a51e429d0f9de7c",
    ),
    ("after the addition: update", "45e03779fa4e00cad31cf019"),
    ("after the addition: ack", "cf00f33354673b192e70e799"),
    ("after the addition: revoke", "be938e818078d1969bd8abab"),
    (
        "addition forgotten, journal of f",
        "51da2958dcc810e8475231a1",
    ),
    (
        "addition forgotten, journal of a",
        "07c0f00dc6c612caf24ac2eb",
    ),
    ("sweep after the delay", "5850528741a4cb013e292234"),
    ("claim of the other side", "a7cb8d1bc1960b218a06d729"),
    ("close", "f9b9bd430ef9a4f3b1650213"),
    ("close signed", "e67d8e31bfa34fb7e671b7ce"),
    ("the close agreed", "cd5b502bc2a1976d2b94e592"),
    ("closed, journal of f", "9c57e638c5ddc7f25ffd1a5f"),
    ("closed, journal of a", "27633ee14aa1a1ff7e82d0d6"),
];
