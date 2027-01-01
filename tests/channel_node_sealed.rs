//! The tests of `tests/channel_node.rs` (two managers over the real messages), run again on sealed channels
//! ([`q21_core::seal`]): whatever a classic channel does, a sealed one does.
//! What only one of the two kinds does is said in that file where it differs.
//! Below, what a sealed channel alone does: when one opens, with whom, and the
//! penalty that needs no signature.

#![cfg(feature = "mldsa")]

#[path = "channel_node.rs"]
mod again;

use again::*;
use q21_core::address::Network;
#[cfg(feature = "audit")]
use q21_core::amount::Amount;
use q21_core::channel::machine::Phase;
use q21_core::channel::manager::{ChannelManager, Hooks, CLOSE_FEE};
use q21_core::channel::txbuild::SWEEP_FEE;
use q21_core::consensus::WITNESS_DISCOUNT;
use q21_core::hash::Hash256;
use q21_core::mempool::forfeit_replace_step;
use q21_core::tx::{OutPoint, Transaction};
use std::sync::{Arc, Mutex};

/// Hooks that do nothing: for what happens before anything is funded.
fn idle_hooks() -> Hooks {
    Hooks {
        splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
        fund: Box::new(|_, _| Err("does not fund".into())),
        broadcast: Box::new(|_| Ok(())),
        sweep_address: Box::new(|| Hash256([0x5e; 32])),
        payout_address: Box::new(|| Hash256([0xa0; 32])),
        reserve: Box::new(|_, _| {}),
    }
}

/// One of the two sides of an opening: whether its version opens sealed
/// channels, and where its chain stands.
#[derive(Clone, Copy, Debug)]
struct Side {
    offers: bool,
    tip: u64,
}

/// Runs an opening on `network` as far as the acceptor's answer. Returns the
/// kind of the channel the funder made, and whether the acceptor has it too.
fn opening(network: Network, funder: Side, acceptor: Side, capacity: u64) -> (bool, bool) {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = tmpdir(&format!("kinds-{n}"));
    let terms = q21_core::channel::terms(network);
    let make = |name: &str, seed: u8, side: Side| {
        let dir = dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let m = ChannelManager::new(
            network,
            10,
            [seed; 32],
            dir,
            terms.default_delay,
            terms.funding_depth,
            idle_hooks(),
        );
        assert!(!m.offers_seals() || q21_core::seal::OFFERED);
        m.set_offers_seals(side.offers);
        m.note_chain(side.tip, false);
        m
    };
    let (f, a) = (make("f", 0x61, funder), make("a", 0x62, acceptor));
    // What each one's node announces, wherever its tip is.
    let binding = [7; 32];
    f.note_peer_seals(A_PEER, acceptor.offers);
    a.note_peer_seals(F_PEER, funder.offers);
    f.on_session(A_PEER, &a.node_id(), "", binding);
    a.on_session(F_PEER, &f.node_id(), "", binding);
    let hello = f.open(A_PEER, capacity, None, None).unwrap();
    let back = a.deliver(F_PEER, &hello);
    let open = f.deliver(A_PEER, &back.frames[0]);
    let made = f.list();
    let [made] = &made[..] else {
        panic!("{} channels", made.len())
    };
    let answer = a.deliver(F_PEER, &open.frames[0]);
    assert_eq!((back.penalize, open.penalize, answer.penalize), (0, 0, 0));
    let held = a.list();
    assert!(held.iter().all(|c| c.sealed == made.sealed));
    let _ = std::fs::remove_dir_all(&dir);
    (made.sealed, held.len() == 1)
}

/// Two versions side by side: the channel is sealed only when both sides open
/// such ones; in every other case it is classic, and opens.
#[test]
fn a_channel_is_sealed_only_between_two_that_know_how() {
    let capacity = 5_000_000;
    let side = |offers| Side { offers, tip: 300 };
    for (f, a) in [(true, true), (true, false), (false, true), (false, false)] {
        let kind = opening(Network::Regtest, side(f), side(a), capacity);
        assert_eq!(kind, (f && a, true), "funder {f}, acceptor {a}");
    }
}

/// On testnet, not before the margin past the height of the rule, each side by
/// its own tip: the one that asks has the last word on what it asks, the one
/// asked answers no sealed opening its tip does not let it take yet.
#[test]
fn a_sealed_channel_waits_for_the_rule_to_be_out_of_reach() {
    let capacity = 5_000_000;
    let gate = q21_core::consensus::FORFEIT_ACTIVATION_TESTNET + q21_core::seal::MARGIN;
    let at = |tip| Side { offers: true, tip };
    let test = |f, a| opening(Network::Testnet, at(f), at(a), capacity);
    assert_eq!(test(gate - 200, gate - 200), (false, true));
    assert_eq!(test(gate - 1, gate - 1), (false, true));
    assert_eq!(test(gate, gate - 1), (true, false), "not answered yet");
    assert_eq!(test(gate - 1, gate), (false, true));
    assert_eq!(test(gate, gate), (true, true));
    assert_eq!(test(gate + 5_000, gate + 5_000), (true, true));
}

/// The side that asks has the block that lets them open, the one asked not
/// yet, or it will never have it: a sealed opening is not answered below it,
/// costs nothing and leaves nothing on the disk. Kept meanwhile, it is
/// answered at that very block.
#[test]
fn a_sealed_opening_is_not_answered_below_the_gate() {
    let gate = q21_core::consensus::FORFEIT_ACTIVATION_TESTNET + q21_core::seal::MARGIN;
    let dir = tmpdir("below-gate");
    let terms = q21_core::channel::terms(Network::Testnet);
    let make = |name: &str, seed: u8, tip: u64| {
        let dir = dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let (delay, depth) = (terms.default_delay, terms.funding_depth);
        let m = ChannelManager::new(
            Network::Testnet,
            10,
            [seed; 32],
            dir,
            delay,
            depth,
            idle_hooks(),
        );
        m.set_offers_seals(true);
        m.note_chain(tip, false);
        m
    };
    let (f, a) = (make("f", 0x63, gate), make("a", 0x64, gate - 1));
    f.note_peer_seals(A_PEER, true);
    f.on_session(A_PEER, &a.node_id(), "", [7; 32]);
    a.on_session(F_PEER, &f.node_id(), "", [7; 32]);
    let hello = f.open(A_PEER, 5_000_000, None, None).unwrap();
    let back = a.deliver(F_PEER, &hello);
    let open = f.deliver(A_PEER, &back.frames[0]);
    assert!(f.list()[0].sealed);
    let answer = a.deliver(F_PEER, &open.frames[0]);
    assert_eq!((answer.penalize, answer.frames.len()), (0, 0));
    assert!(a.list().is_empty());
    let left = std::fs::read_dir(dir.join("a")).unwrap().flatten();
    assert!(left.map(|e| e.path()).all(|p| p.extension().is_none()));
    let none = |_: &OutPoint| None;
    assert!(a.on_connected_block(&[], gate - 1, &none).is_empty());
    // A block later it is answered, once.
    a.note_chain(gate, false);
    let answer = a.on_connected_block(&[], gate, &none);
    assert_eq!((answer.len(), answer[0].0), (1, F_PEER));
    assert!(a.list()[0].sealed);
    assert!(a.on_connected_block(&[], gate, &none).is_empty());
    let funding = f.deliver(A_PEER, &answer[0].1);
    assert_eq!(funding.penalize, 0, "taken as any answer");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Above a thousand block rewards the channel is classic.
#[test]
fn a_channel_worth_too_much_is_classic() {
    let tip = q21_core::consensus::FORFEIT_ACTIVATION_TESTNET + 1_000;
    let side = Side { offers: true, tip };
    let most = q21_core::seal::most_capacity(Network::Testnet, tip);
    assert!(most < q21_core::channel::MAX_CAPACITY);
    let test = |capacity| opening(Network::Testnet, side, side, capacity);
    assert_eq!(test(most), (true, true));
    assert_eq!(test(most + 1), (false, true));
}

/// Attack 14 on one node: the cheater's old state is on the chain, the penalty
/// is in the next block with no signature, paying the victim's channel key;
/// from there the node brings it to the wallet, once, with what the victim had
/// in that state. To the unit.
#[test]
#[cfg(feature = "audit")]
fn a_cheat_comes_back_to_the_channel_key_and_then_to_the_wallet() {
    let (mut p, _wallet, chain, dir, cid, capacity) =
        open_channel([0x71; 32], [0x72; 32], "sealed-cheat");
    assert!(p.funder.info(cid).unwrap().sealed && p.acceptor.info(cid).unwrap().sealed);
    for amt in [700_000u64, 700_000, 700_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
    let own = to_local_of(&revoked);
    let cheated = revoked.outputs[own.index as usize].value.units();
    chain.lock().unwrap().mine(std::slice::from_ref(&revoked));
    let seen = chain.lock().unwrap().height();
    drive(&p.acceptor, &chain);

    let sweep = Hash256([0x5e; 32]);
    let penalty = spender_of(&chain, &own, 5).expect("in a block");
    assert_eq!(penalty.value.units(), cheated - 9_190);
    assert_ne!(penalty.pubkey_hash, sweep);
    let blocks: Vec<Transaction> = {
        let c = chain.lock().unwrap();
        (seen..=c.height())
            .flat_map(|h| c.chain.block_at(h).unwrap().transactions)
            .collect()
    };
    let tx = blocks.iter().find(|t| t.inputs[0].prev_out == own).unwrap();
    assert_eq!(tx.weight(WITNESS_DISCOUNT), 919, "nobody signed it");
    // Its own balance there came back beside it, as ever.
    let mine = 1_400_000 - CLOSE_FEE;
    assert_eq!(held(&chain, sweep), mine);

    let find = |hash: &Hash256| outputs_paying(&chain, hash);
    let h = chain.lock().unwrap().height();
    assert_eq!(p.acceptor.recover_key_outputs(h, &find), 1);
    let all = mine + cheated - 9_190 - SWEEP_FEE;
    assert_eq!(held(&chain, sweep), all);
    let h = chain.lock().unwrap().height();
    assert_eq!(p.acceptor.recover_key_outputs(h, &find), 0, "once");
    // The cheater has nothing left of a channel it opened alone.
    assert!(all > capacity - 100_000, "{all} of {capacity}");
    // Every block read again, as at a start: over, and nothing left to send.
    bury(&[&p.acceptor], &chain);
    drop(p);
    let h = chain.lock().unwrap().height();
    let hooks = acceptor_hooks(chain.clone(), sweep);
    let back = restart_and_rescan([0x72; 32], &dir.join("acceptor"), hooks, &chain);
    assert_eq!(back.info(cid).unwrap().phase, Phase::Closed);
    assert_eq!(chain.lock().unwrap().height(), h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs one test of this file again, alone, in a process of its own, and gives
/// what it wrote; `None` is that process, which does the work. For what is
/// the same in a whole process: the height of the rule, the log.
#[cfg(feature = "audit")]
fn alone(test: &str) -> Option<String> {
    const ALONE: &str = "Q21_TEST_ALONE";
    if std::env::var_os(ALONE).is_some() {
        return None;
    }
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(ALONE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stdout) + String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success() && said.contains("1 passed"), "{said}");
    Some(said.into_owned())
}

/// A reorganization of more than the margin, right after the height of the
/// rule, puts a sealed channel and the old state its opener published back
/// under that height ([`q21_core::seal::MARGIN`]). Nobody can spend that state
/// there: the penalty, mined once already, waits for the height and is in its
/// very block, at the first fee. The victim ends with what it had before the
/// reorganization, to the unit.
///
/// And what is said to people: it must run again past the height. Where it ran
/// before only, the cheater takes that output once its delay is over, and
/// never sooner; the victim keeps its own part of the old state.
#[test]
#[cfg(feature = "audit")]
fn a_reorganization_under_the_height_delays_a_penalty_and_never_loses_it() {
    let me = "a_reorganization_under_the_height_delays_a_penalty_and_never_loses_it";
    if alone(me).is_some() {
        return;
    }
    const H: u64 = 260;
    const FORK: u64 = 250;
    const LONG: u16 = 40;
    q21_core::forfeit::audit_set_activation_height(NET, H);
    let gate = H + q21_core::seal::MARGIN;
    for runs_past_the_height in [true, false] {
        let (fs, vs) = ([0x76; 32], [0x77; 32]);
        let (wallet, chain) = setup(fs);
        let dir = tmpdir("under-the-height");
        let sweep = Hash256([0x5e; 32]);
        // The coins of the first blocks alone, which both branches have.
        let late: Vec<OutPoint> = {
            let mut c = chain.lock().unwrap();
            c.miner = Hash256([0x99; 32]);
            let coins = c.chain.utxo.iter();
            coins
                .filter(|(_, e)| e.height > FORK - 200)
                .map(|(op, _)| *op)
                .collect()
        };
        wallet.lock().unwrap().lock_coins(&late);
        let mut p = managers(fs, vs, wallet.clone(), chain.clone(), sweep, &dir);
        while chain.lock().unwrap().height() < gate {
            chain.lock().unwrap().mine(&[]);
        }
        p.funder.note_chain(gate, false);
        p.acceptor.note_chain(gate, false);
        let capacity = 50_000_000;
        let hello = p.funder.open(A_PEER, capacity, Some(LONG), None).unwrap();
        p.queue.push_back((1, hello));
        p.pump();
        let cid = p.funder.list()[0].channel_id;
        assert!(p.acceptor.info(cid).unwrap().sealed);
        let funding = chain.lock().unwrap().last_txs[1].clone();
        for _ in 0..DEPTH {
            chain.lock().unwrap().mine(&[]);
        }
        let rf = p.funder.funding_confirmed(cid).unwrap();
        let ra = p.acceptor.funding_confirmed(cid).unwrap();
        p.queue.push_back((1, rf));
        p.queue.push_back((0, ra));
        p.pump();
        for k in 0..3 {
            let m = p.funder.pay(cid, 7_000_000).unwrap();
            p.queue.push_back((1, m));
            p.pump();
            if k == 0 {
                restore_dir(&dir.join("funder"), &dir.join("cheater"));
            }
        }

        // The opener comes back as it was after its first payment.
        let hooks = funder_hooks(wallet.clone(), chain.clone());
        let copy = dir.join("cheater");
        let cheater = new_manager(NET, RATE, fs, copy, DELAY, DEPTH, hooks);
        let old = cheater.force_close(cid).unwrap();
        drop((cheater, p.funder));
        let own = to_local_of(&old);
        let own_value = old.outputs[own.index as usize].value.units();
        let gain = own_value - 9_190 - SWEEP_FEE;
        let part = 7_000_000 - CLOSE_FEE;
        let settle = |m: &ChannelManager| {
            drive(m, &chain);
            let h = chain.lock().unwrap().height();
            m.recover_key_outputs(h, &|hash: &Hash256| outputs_paying(&chain, hash));
        };
        settle(&p.acceptor);
        assert_eq!(
            held(&chain, sweep),
            part + gain,
            "punished, all brought back"
        );

        // Another branch, from under the height, with the two that matter.
        let gone: Vec<Hash256> = {
            let mut c = chain.lock().unwrap();
            let tip = c.height();
            assert!(tip - FORK > q21_core::seal::MARGIN);
            let blocks = |r: std::ops::RangeInclusive<u64>| -> Vec<_> {
                r.map(|h| c.chain.block_at(h).unwrap()).collect()
            };
            let (kept, left) = (blocks(1..=FORK), blocks(FORK + 1..=tip));
            let mut other = q21_core::chain::Chain::new(NET, q21_core::chain::genesis_block(NET));
            for (h, b) in (1..).zip(&kept) {
                other.connect(b, timestamp(h) + 1).unwrap();
            }
            c.chain = other;
            let txs = left.iter().flat_map(|b| &b.transactions);
            txs.map(|t| t.txid()).collect()
        };
        p.acceptor.on_disconnected_txids(&gone);
        for tx in [&funding, &old] {
            chain.lock().unwrap().mine(std::slice::from_ref(tx));
        }
        let at = chain.lock().unwrap().height();
        assert!(at < H && at + u64::from(LONG) > H);
        // No block under the height takes the penalty: a node that sent it
        // there would stop this test, whose blocks hold all that is sent.
        while chain.lock().unwrap().height() < H - 2 {
            settle(&p.acceptor);
            chain.lock().unwrap().mine(&[]);
        }
        settle(&p.acceptor);
        assert_eq!(held(&chain, sweep), part, "its own part, at once");
        assert!(chain.lock().unwrap().depth_of(&own).is_some());

        let hooks = funder_hooks(wallet.clone(), chain.clone());
        let copy = dir.join("cheater");
        let cheater = restart_and_rescan(fs, &copy, hooks, &chain);
        for _ in 0..u64::from(LONG) + 5 {
            chain.lock().unwrap().mine(&[]);
            if runs_past_the_height {
                settle(&p.acceptor);
            }
            drive(&cheater, &chain);
        }
        let (spent, height) = {
            let c = chain.lock().unwrap();
            assert!(c.depth_of(&own).is_none());
            (at..=c.height())
                .find_map(|h| {
                    let txs = c.chain.block_at(h).unwrap().transactions;
                    let by = |t: &Transaction| t.inputs.iter().any(|i| i.prev_out == own);
                    txs.into_iter().find(by).map(|t| (t, h))
                })
                .unwrap()
        };
        if runs_past_the_height {
            assert_eq!(height, H, "in the first block that may hold it");
            assert_eq!(spent.outputs[0].value.units(), own_value - 9_190);
            assert_eq!(held(&chain, sweep), part + gain, "to the unit, again");
        } else {
            assert_eq!(spent.outputs[0].pubkey_hash, FUNDER_PAYOUT);
            assert!(height >= at + u64::from(LONG), "not before its delay");
            assert_eq!(held(&chain, sweep), part);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What a relaying manager broadcast, and whether the pools refuse a penalty
/// for one of the same output that they hold.
type Refusing = Arc<Mutex<(Vec<Transaction>, bool)>>;

/// The penalty of a sealed channel waits in no block: its fee starts high and
/// rises once a block by what the pools ask. Refused because another penalty
/// of the same output is there, the best one is offered at once; refused too,
/// one as good is there and nothing more is done. A restart goes on from the
/// height of the old state, not from the first fee.
#[test]
#[cfg(feature = "audit")]
fn the_penalty_rises_with_the_blocks_and_bids_the_best_when_refused() {
    let seed = [0x74; 32];
    let (mut p, _wallet, _chain, dir, cid, _capacity) =
        open_channel([0x73; 32], seed, "sealed-fee");
    for amt in [700_000u64, 700_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
    let own = to_local_of(&revoked);
    let value = revoked.outputs[own.index as usize].value.units();
    let most = q21_core::forfeit::most_fee(value);
    drop(p);

    let start = || {
        let sent: Refusing = Arc::default();
        let to = sent.clone();
        let mut hooks = idle_hooks();
        hooks.broadcast = Box::new(move |tx: &Transaction| {
            let mut g = to.lock().unwrap();
            if tx.inputs[0].prev_out != own {
                return Ok(());
            }
            g.0.push(tx.clone());
            if g.1 {
                return Err(format!("SpendConflict({own:?})"));
            }
            Ok(())
        });
        let m = new_manager(NET, RATE, seed, dir.join("acceptor"), DELAY, DEPTH, hooks);
        (m, sent)
    };
    let fees = |sent: &Refusing| -> Vec<u64> {
        let txs = std::mem::take(&mut sent.lock().unwrap().0);
        txs.iter()
            .map(|t| value - t.outputs[0].value.units())
            .collect()
    };
    let none = |_: &OutPoint| None;
    let (m, sent) = start();
    let h = 1_000;
    m.on_connected_block(std::slice::from_ref(&revoked), h, &none);
    let mut fee = 9_190;
    assert_eq!(fees(&sent), [fee]);
    for k in 1..=3 {
        m.on_connected_block(&[], h + k, &none);
        fee += forfeit_replace_step(fee);
        assert_eq!(fees(&sent), [fee], "block {k}");
    }
    // The pools hold one they will not leave for this one.
    sent.lock().unwrap().1 = true;
    m.on_connected_block(&[], h + 4, &none);
    fee += forfeit_replace_step(fee);
    assert_eq!(fees(&sent), [fee, most]);
    sent.lock().unwrap().1 = false;

    drop(m);
    let (m, sent) = start();
    m.on_connected_block(std::slice::from_ref(&revoked), h, &none);
    for k in 1..=5 {
        m.on_connected_block(&[], h + k, &none);
    }
    let again = fees(&sent);
    assert_eq!(again.len(), 6);
    assert_eq!(again[4], fee, "at the same block, the same fee");
    // The old state in a later block, after a reorganization: the cheater's
    // delay starts there, and so does the fee.
    m.on_connected_block(std::slice::from_ref(&revoked), h + 6, &none);
    fees(&sent);
    m.on_connected_block(&[], h + 7, &none);
    assert_eq!(fees(&sent), [again[1]]);
    // To the end, and no further.
    for k in 8..50 {
        m.on_connected_block(&[], h + k, &none);
    }
    assert_eq!(fees(&sent).last(), Some(&most));
    // Whoever made it, a penalty in a block settles it.
    let mut other = m.info(cid).unwrap();
    assert_eq!(other.phase, Phase::Penalised);
    let penalty = {
        sent.lock().unwrap().1 = false;
        m.on_connected_block(&[], h + 50, &none);
        sent.lock().unwrap().0.pop().unwrap()
    };
    m.on_connected_block(&[penalty], h + 51, &none);
    fees(&sent);
    m.on_connected_block(&[], h + 52, &none);
    assert!(fees(&sent).is_empty(), "nothing more to publish");
    other = m.info(cid).unwrap();
    assert_eq!(other.phase, Phase::Penalised, "the claim is still awaited");
    let _ = std::fs::remove_dir_all(&dir);
}

/// On a real pool: a penalty is refused because another spend of the output
/// is there, and the pool does not say which. While the delay of the one who
/// cheated runs it is a penalty, good for its victim: nothing to tell. From
/// the block where his own spend may be there, the holder is told, each time.
#[test]
#[cfg(feature = "audit")]
fn a_penalty_kept_out_by_the_cheater_is_told_and_by_a_penalty_is_not() {
    use q21_core::mempool::{Mempool, MempoolError};
    const PINNED: &str = "[a penalty is there]";
    const SWEPT: &str = "[the cheater's spend is there]";
    if let Some(said) = alone("a_penalty_kept_out_by_the_cheater_is_told_and_by_a_penalty_is_not") {
        let log = &said[said.find(PINNED).unwrap()..];
        let (pinned, swept) = log.split_at(log.find(SWEPT).unwrap());
        let told = |log: &str| log.matches("ALERT: channel penalty transaction").count();
        assert_eq!((told(pinned), told(swept)), (0, 2), "{said}");
        assert!(swept.contains("SpendConflict"), "{said}");
        return;
    }
    let fs = [0x78; 32];
    let (mut p, wallet, chain, dir, cid, _) = open_channel(fs, [0x79; 32], "real-pool");
    for k in 0..3 {
        let m = p.funder.pay(cid, 700_000).unwrap();
        p.queue.push_back((1, m));
        p.pump();
        if k == 0 {
            restore_dir(&dir.join("funder"), &dir.join("cheater"));
        }
    }
    drop(p);
    let cheater = |hooks| new_manager(NET, RATE, fs, dir.join("cheater"), DELAY, DEPTH, hooks);
    let old = cheater(funder_hooks(wallet, chain.clone()))
        .force_close(cid)
        .unwrap();
    let own = to_local_of(&old);
    let value = old.outputs[own.index as usize].value.units();
    let since = chain.lock().unwrap().height();

    // As the node's own hook does.
    let pool = Arc::new(Mutex::new(Mempool::new()));
    let pooled = || {
        let (chain, pool) = (chain.clone(), pool.clone());
        let mut hooks = idle_hooks();
        hooks.broadcast = Box::new(move |tx: &Transaction| {
            let c = chain.lock().unwrap();
            let height = c.chain.height();
            let mut pool = pool.lock().unwrap();
            match pool.accept_local(tx, &c.chain.utxo, NET, height) {
                Ok(_) | Err(MempoolError::AlreadyPresent) => Ok(()),
                Err(e) => Err(format!("{e:?}")),
            }
        });
        hooks
    };
    let there = || {
        let pool = pool.lock().unwrap();
        let spender = pool.spender(&own).expect("a spend of the old state");
        pool.get(&spender).unwrap().clone()
    };
    let none = |_: &OutPoint| None;
    let folder = dir.join("acceptor");
    let victim = new_manager(NET, RATE, [0x79; 32], folder, DELAY, DEPTH, pooled());
    victim.on_connected_block(std::slice::from_ref(&old), since, &none);
    let first = there();
    assert_eq!(value - first.outputs[0].value.units(), 9_190);

    // Anyone may write its fee again: just under the most, no better one is
    // enough better, and the most itself is refused.
    let mut pin = first;
    let most = q21_core::forfeit::most_fee(value);
    pin.outputs[0].value = Amount::from_units(value - most + 500);
    *pool.lock().unwrap() = Mempool::new();
    (pooled().broadcast)(&pin).unwrap();
    eprintln!("{PINNED}");
    let delay = u64::from(DELAY);
    for h in since + 1..since + delay - 1 {
        chain.lock().unwrap().mine(&[]);
        victim.on_connected_block(&[], h, &none);
        assert_eq!(there().txid(), pin.txid());
    }

    // One block before the end of the delay, the pools take his own spend.
    chain.lock().unwrap().mine(&[]);
    *pool.lock().unwrap() = Mempool::new();
    let thief = cheater(pooled());
    thief.on_connected_block(std::slice::from_ref(&old), since, &none);
    thief.on_connected_block(&[], since + delay, &none);
    let sweep = there();
    assert_eq!(chain.lock().unwrap().height(), since + delay - 1);
    eprintln!("{SWEPT}");
    for h in since + delay - 1..=since + delay {
        victim.on_connected_block(&[], h, &none);
        assert_eq!(there().txid(), sweep.txid());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A manager opens no sealed channel by itself in a version that does not
/// offer them; this file sets it, and says so here when that changes.
#[test]
fn what_this_version_offers() {
    let m = ChannelManager::new(
        NET,
        RATE,
        [0x75; 32],
        tmpdir("offers"),
        DELAY,
        DEPTH,
        idle_hooks(),
    );
    assert_eq!(m.offers_seals(), q21_core::seal::OFFERED);
}
