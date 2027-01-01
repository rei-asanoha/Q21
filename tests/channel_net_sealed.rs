//! The tests of `tests/channel_net.rs` (two real nodes), run again on sealed channels
//! ([`q21_core::seal`]): whatever a classic channel does, a sealed one does.
//! What only one of the two kinds does is said in that file where it differs.
//! Below, two nodes linked long before a sealed channel may open.

#![cfg(feature = "mldsa")]

#[path = "channel_net.rs"]
mod again;

/// The height of the rule moves for a whole process: this test runs again,
/// alone, in a process of its own.
#[cfg(feature = "audit")]
fn in_its_own_process(test: &str) -> bool {
    const ALONE: &str = "Q21_TEST_ALONE";
    if std::env::var_os(ALONE).is_some() {
        return true;
    }
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(ALONE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stdout) + String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success() && said.contains("1 passed"), "{said}");
    false
}

/// Two wallets linked before the height of the rule, and never since: what
/// they open below the block of sealed channels is classic, what they open
/// from that block on is sealed, over the same link. At that very block the
/// one asked may be a block behind: it answers as soon as it has it.
#[test]
#[cfg(feature = "audit")]
fn a_link_older_than_the_rule_opens_a_sealed_channel_at_its_block() {
    use again::{next_block, setup, take_block, wait, SERIAL};
    if !in_its_own_process("a_link_older_than_the_rule_opens_a_sealed_channel_at_its_block") {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    const H: u64 = 240;
    q21_core::forfeit::audit_set_activation_height(q21_core::address::Network::Regtest, H);
    let gate = H + q21_core::seal::MARGIN;
    let net = setup("old-link", [0xc1; 32], [0xc2; 32]);
    assert!(net.height() < H, "linked before the rule");
    let links = (net.a.channel_peers(), net.fmgr.sessions());
    let sealed = |cid| {
        let of = |m: &q21_core::channel::manager::ChannelManager| m.info(cid).unwrap().sealed;
        (of(&net.fmgr), of(&net.amgr))
    };
    while net.height() < gate - 20 {
        net.mine();
    }
    let before = net.open(5_000_000);
    assert_eq!(sealed(before), (false, false));

    // The block that lets them open comes to the one that asks first.
    while net.height() < gate - 1 {
        net.mine();
    }
    let block = next_block(&net.a, &net.pending, net.miner);
    take_block(&net.a, &block);
    let hello = net.fmgr.open(net.bid, 5_000_000, None, None).unwrap();
    assert!(net.fmgr.send(net.bid, hello));
    let new = || {
        let list = net.fmgr.list().into_iter().map(|c| c.channel_id);
        list.into_iter().find(|c| *c != before)
    };
    assert!(wait(|| new().is_some(), 50), "asked");
    std::thread::sleep(std::time::Duration::from_millis(300));
    let cid = new().unwrap();
    assert!(net.fmgr.info(cid).unwrap().sealed);
    assert!(net.amgr.info(cid).is_none() && net.pending_len() == 0);
    take_block(&net.b, &block);
    assert!(wait(|| net.pending_len() == 1, 50), "answered, and funded");
    let open = || {
        let phase = |m: &q21_core::channel::manager::ChannelManager| m.info(cid).unwrap().phase;
        let open = q21_core::channel::machine::Phase::Open;
        phase(&net.fmgr) == open && phase(&net.amgr) == open
    };
    for _ in 0..20 {
        if open() {
            break;
        }
        net.mine();
        wait(open, 1);
    }
    assert!(open());
    assert_eq!(sealed(cid), (true, true));
    assert_eq!(sealed(before), (false, false), "a channel keeps its kind");
    assert_eq!((net.a.channel_peers(), net.fmgr.sessions()), links);
}
