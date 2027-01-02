//! Two in-process nodes open and operate a payment channel over the real
//! engine messages, with a real regtest chain and wallet funding.
//!
//! The two [`ChannelManager`]s exchange the exact bytes they would send over
//! the network (channel id, kind, body), routed by a small pump. The funding,
//! cooperative close and penalty transactions go onto a shared regtest chain
//! through the managers' hooks, and the on-chain outcomes are checked to the
//! unit.

#![cfg(feature = "mldsa")]

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::chain::{genesis_block, Chain, GENESIS_TIME};
use q21_core::channel::machine::Phase;
use q21_core::channel::manager::{ChannelManager, Hooks, CLOSE_FEE};
use q21_core::consensus::{COINBASE_MATURITY, MIN_OUTPUT_VALUE, TARGET_BLOCK_SECS};
use q21_core::hash::Hash256;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction, TxOut};
use q21_core::wallet::Wallet;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

pub(crate) const NET: Network = Network::Regtest;
pub(crate) const ATTEMPTS: u64 = 50_000_000;
pub(crate) const DELAY: u16 = 12;
pub(crate) const DEPTH: u16 = 2;
pub(crate) const RATE: u64 = 10;
pub(crate) const FUND_FEE: u64 = 50_000;

// Peer ids each node uses for the other.
pub(crate) const A_PEER: u64 = 1; // the funder's id for the acceptor
pub(crate) const F_PEER: u64 = 0; // the acceptor's id for the funder

/// Whether the tests of this file are about sealed channels: they are run a
/// second time so, by `tests/channel_node_sealed.rs`, which takes this file as a module.
pub(crate) fn sealed() -> bool {
    module_path!().contains("::again")
}

/// A manager that opens and accepts the kind of channel under test, when its
/// peer does too.
#[allow(clippy::too_many_arguments)]
pub(crate) fn new_manager(
    network: Network,
    rate: u64,
    seed: [u8; 32],
    dir: std::path::PathBuf,
    delay: u16,
    depth: u16,
    hooks: Hooks,
) -> ChannelManager {
    let m = ChannelManager::new(network, rate, seed, dir, delay, depth, hooks);
    m.set_offers_seals(sealed());
    m
}

/// A session, with what the peer announced at the handshake.
pub(crate) trait SessionWith {
    fn session_with(
        &self,
        peer: u64,
        identity: &str,
        legacy: &str,
        binding: [u8; 32],
    ) -> Vec<Vec<u8>>;
}

impl SessionWith for ChannelManager {
    fn session_with(
        &self,
        peer: u64,
        identity: &str,
        legacy: &str,
        binding: [u8; 32],
    ) -> Vec<Vec<u8>> {
        self.note_peer_seals(peer, sealed());
        self.on_session(peer, identity, legacy, binding)
    }
}

pub(crate) fn timestamp(height: u64) -> u64 {
    GENESIS_TIME + height * TARGET_BLOCK_SECS
}

/// A shared regtest chain, mined on demand.
pub(crate) struct SharedChain {
    pub(crate) chain: Chain,
    pub(crate) miner: Hash256,
    /// The transactions of the most recently connected block, as the node's
    /// block hook would see them.
    pub(crate) last_txs: Vec<Transaction>,
}

impl SharedChain {
    pub(crate) fn mine(&mut self, txs: &[Transaction]) {
        let h = self.chain.height() + 1;
        let t = timestamp(h);
        let b = self
            .chain
            .mine_block(self.miner, SchemeId::MlDsa87, txs, t, ATTEMPTS)
            .expect("mining");
        self.chain.connect(&b, t + 1).expect("connect");
        self.last_txs = b.transactions.clone();
    }
    pub(crate) fn height(&self) -> u64 {
        self.chain.height()
    }
    /// The confirmation depth of an unspent outpoint (`1` in the tip), as the
    /// node's depth oracle computes it.
    pub(crate) fn depth_of(&self, op: &OutPoint) -> Option<(u64, TxOut)> {
        let h = self.chain.height();
        self.chain
            .utxo
            .get(op)
            .map(|e| (h.saturating_sub(e.height).saturating_add(1), e.output))
    }
}

/// Builds the funder wallet with mature funds and the shared chain.
pub(crate) fn setup(funder_seed: [u8; 32]) -> (Arc<Mutex<Wallet>>, Arc<Mutex<SharedChain>>) {
    let mut w = Wallet::from_seed_scheme(funder_seed, NET, SchemeId::MlDsa87).unwrap();
    let miner = w.new_address().hash;
    let mut chain = Chain::new(NET, genesis_block(NET));
    for i in 1..=(COINBASE_MATURITY + 40) {
        let a = w.new_address();
        let t = timestamp(i);
        let b = chain
            .mine_block(a.hash, SchemeId::MlDsa87, &[], t, ATTEMPTS)
            .expect("mining");
        chain.connect(&b, t + 1).expect("connect");
    }
    (
        Arc::new(Mutex::new(w)),
        Arc::new(Mutex::new(SharedChain {
            chain,
            miner,
            last_txs: Vec::new(),
        })),
    )
}

/// Drives one manager the way the node's block hook does: it hands the current
/// tip's transactions, the chain height and a depth oracle to the manager, and
/// returns the frames (peer, bytes) it wants sent. It settles the tip fully,
/// looping while the manager's own broadcasts (a sweep, a penalty) grow the
/// chain, so a transaction broadcast now is reacted to on the next pass.
pub(crate) fn drive(mgr: &ChannelManager, chain: &Arc<Mutex<SharedChain>>) -> Vec<(u64, Vec<u8>)> {
    let mut all = Vec::new();
    loop {
        let (txs, height) = {
            let c = chain.lock().unwrap();
            (c.last_txs.clone(), c.height())
        };
        let frames = {
            let c = chain.clone();
            let depth_of = move |op: &OutPoint| chain_depth(&c, op);
            mgr.on_connected_block(&txs, height, &depth_of)
        };
        all.extend(frames);
        // If the manager broadcast a transaction, the hook mined it and the tip
        // moved; run again so the new tip is reacted to. Otherwise we are done.
        if chain.lock().unwrap().height() == height {
            break;
        }
    }
    all
}

/// Buries the tip to the funding depth, driving each manager at every block:
/// a channel's last transaction settles it only once that deep.
pub(crate) fn bury(mgrs: &[&ChannelManager], chain: &Arc<Mutex<SharedChain>>) {
    for _ in 1..DEPTH {
        chain.lock().unwrap().mine(&[]);
        for m in mgrs {
            drive(m, chain);
        }
    }
}

pub(crate) fn chain_depth(chain: &Arc<Mutex<SharedChain>>, op: &OutPoint) -> Option<(u64, TxOut)> {
    chain.lock().unwrap().depth_of(op)
}

/// Builds one manager (a funder's hooks) on `dir`, as a node would at startup.
pub(crate) fn one_manager(
    seed: [u8; 32],
    wallet: Arc<Mutex<Wallet>>,
    chain: Arc<Mutex<SharedChain>>,
    dir: &std::path::Path,
) -> ChannelManager {
    std::fs::create_dir_all(dir).unwrap();
    new_manager(
        NET,
        RATE,
        seed,
        dir.to_path_buf(),
        DELAY,
        DEPTH,
        funder_hooks(wallet, chain),
    )
}

/// The funder's hooks: build/sign/broadcast funding from its wallet and chain,
/// and broadcast closes/penalties by mining them.
pub(crate) fn funder_hooks(wallet: Arc<Mutex<Wallet>>, chain: Arc<Mutex<SharedChain>>) -> Hooks {
    let w1 = wallet.clone();
    let c1 = chain.clone();
    let fund = Box::new(
        move |_cid: Hash256, funding_output: TxOut| -> Result<Transaction, String> {
            let mut w = w1.lock().unwrap();
            let c = c1.lock().unwrap();
            let prepared = w
                .prepare_funding(
                    &c.chain.utxo,
                    c.chain.height(),
                    funding_output,
                    Amount::from_units(FUND_FEE),
                    &|_| false,
                    &[],
                )
                .map_err(|e| format!("{e:?}"))?;
            w.sign_spend(&c.chain.utxo, prepared)
                .map_err(|e| format!("{e:?}"))
        },
    );
    let broadcast = mining_broadcast(chain.clone());
    Hooks {
        splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
        fund,
        broadcast,
        sweep_address: Box::new(|| FUNDER_PAYOUT),
        payout_address: Box::new(|| FUNDER_PAYOUT),
        reserve: wallet_reserve(wallet),
    }
}

/// A broadcast hook that mines the transaction at once when it is valid
/// against the chain, and refuses it otherwise, as a mempool would: one
/// announced again after it confirmed spends what is already spent.
pub(crate) fn mining_broadcast(
    chain: Arc<Mutex<SharedChain>>,
) -> Box<q21_core::channel::manager::BroadcastFn> {
    Box::new(move |tx: &Transaction| {
        let mut c = chain.lock().unwrap();
        if tx
            .inputs
            .iter()
            .any(|i| c.chain.utxo.get(&i.prev_out).is_none())
        {
            return Err("missing input".into());
        }
        c.mine(std::slice::from_ref(tx));
        Ok(())
    })
}

/// Feeds a manager every block from `from` to the tip, as the node's block
/// hook does, and returns the frames it wants sent.
pub(crate) fn catch_up(mgr: &ChannelManager, chain: &Arc<Mutex<SharedChain>>, from: u64) {
    let mut h = from;
    loop {
        let (txs, tip) = {
            let c = chain.lock().unwrap();
            (
                c.chain.block_at(h).map(|b| b.transactions),
                c.chain.height(),
            )
        };
        if h > tip {
            break;
        }
        let c = chain.clone();
        let depth_of = move |op: &OutPoint| chain_depth(&c, op);
        mgr.on_connected_block(&txs.unwrap_or_default(), h, &depth_of);
        h += 1;
    }
}

/// What a victim recovered from a revoked two-output commitment: the
/// penalty's output (the cheater's to_local) and the claim of its own
/// to_remote, both paying `sweep`. Asserts the claim recovered the victim's
/// own balance less the claim fee.
pub(crate) fn assert_victim_made_whole(
    chain: &Arc<Mutex<SharedChain>>,
    revoked: &Transaction,
    sweep: Hash256,
) {
    let own = revoked
        .outputs
        .iter()
        .position(|o| o.scheme != SchemeId::Policy)
        .expect("the victim's to_remote");
    let own_value = revoked.outputs[own].value.units();
    let back = chain.lock().unwrap().height();
    let claim = spender_of(
        chain,
        &OutPoint {
            txid: revoked.txid(),
            index: own as u32,
        },
        back,
    )
    .expect("the victim's own to_remote was claimed");
    assert_eq!(claim.pubkey_hash, sweep, "claimed to the wallet");
    assert_eq!(claim.value.units(), own_value - CLOSE_FEE);
    let penalty = spender_of(chain, &to_local_of(revoked), back).expect("the penalty confirmed");
    assert_eq!(penalty.pubkey_hash, punished_to(revoked, sweep));
    // In a sealed channel the penalty is still at the victim's channel key,
    // for the node to claim as any output paying one.
    let at_once = if sealed() { 0 } else { penalty.value.units() };
    assert_eq!(
        paid_to(chain, sweep),
        claim.value.units() + at_once,
        "the victim's wallet holds both"
    );
}

/// What the penalty of `revoked` pays: the victim's wallet at `sweep`, or, in a
/// sealed channel, the key the condition names: the victim's channel key,
/// which its own balance in `revoked` pays too.
pub(crate) fn punished_to(revoked: &Transaction, sweep: Hash256) -> Hash256 {
    if !sealed() {
        return sweep;
    }
    let own = revoked
        .outputs
        .iter()
        .find(|o| o.scheme != SchemeId::Policy);
    own.expect("the victim's to_remote").pubkey_hash
}

/// The reserve hook a node installs: the funding's coins locked in the
/// wallet, or released.
pub(crate) fn wallet_reserve(
    wallet: Arc<Mutex<Wallet>>,
) -> Box<q21_core::channel::manager::ReserveFn> {
    Box::new(move |tx: &Transaction, hold: bool| {
        let coins: Vec<OutPoint> = tx.inputs.iter().map(|i| i.prev_out).collect();
        let mut w = wallet.lock().unwrap();
        if hold {
            w.lock_coins(&coins);
        } else {
            w.unlock_coins(&coins);
        }
    })
}

/// The funder's cooperative-close / sweep payout address in these tests.
pub(crate) const FUNDER_PAYOUT: Hash256 = Hash256([0xf0; 32]);
/// The acceptor's cooperative-close payout address in these tests.
pub(crate) const ACCEPTOR_PAYOUT: Hash256 = Hash256([0xa0; 32]);

/// The acceptor's hooks: it never funds; it broadcasts penalties/claims.
pub(crate) fn acceptor_hooks(chain: Arc<Mutex<SharedChain>>, sweep: Hash256) -> Hooks {
    Hooks {
        splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
        fund: Box::new(|_, _| Err("acceptor does not fund".into())),
        broadcast: mining_broadcast(chain),
        sweep_address: Box::new(move || sweep),
        payout_address: Box::new(|| ACCEPTOR_PAYOUT),
        reserve: Box::new(|_, _| {}),
    }
}

pub(crate) struct Pair {
    pub(crate) funder: ChannelManager,
    pub(crate) acceptor: ChannelManager,
    pub(crate) queue: VecDeque<(u64, Vec<u8>)>, // (destination node: 0 funder / 1 acceptor, frame)
}

/// A fresh session binding value, as the transport derives one per session:
/// never the same twice.
pub(crate) fn next_binding() -> [u8; 32] {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    q21_core::hash::tagged_hash_parts(
        "test/binding",
        &[&n.to_le_bytes(), &std::process::id().to_le_bytes()],
    )
    .0
}

/// A node id for test peer number `n`.
pub(crate) fn id_of(n: u64) -> String {
    format!("{n:064x}")
}

/// Registers a session on connection `peer` of `mgr`, authenticated as
/// `identity`, as the transport does once a handshake completes. Returns the
/// reestablish frames the manager wants sent on it.
pub(crate) fn session(mgr: &ChannelManager, peer: u64, identity: &str) -> Vec<Vec<u8>> {
    mgr.session_with(peer, identity, "", next_binding())
}

impl Pair {
    /// A new session between the two, as the transport establishes one after
    /// a (re)connection: each learns the other's node id and the session's
    /// binding, and the reestablish frames both produce are queued.
    pub(crate) fn reconnect(&mut self) {
        let binding = next_binding();
        let (fid, aid) = (self.funder.node_id(), self.acceptor.node_id());
        for f in self.funder.session_with(A_PEER, &aid, "", binding) {
            self.queue.push_back((1, f));
        }
        for f in self.acceptor.session_with(F_PEER, &fid, "", binding) {
            self.queue.push_back((0, f));
        }
    }

    /// The funding output of `cid` as the funder's channel defines it.
    pub(crate) fn funder_funding_output(&self, cid: Hash256) -> TxOut {
        self.funder.funding_output_of(cid).expect("a channel")
    }

    /// Rebuilds the funder's manager from its journal directory, as a crash and
    /// restart would — the reloaded manager replays its channels from disk.
    pub(crate) fn reload_funder(
        &mut self,
        seed: [u8; 32],
        wallet: Arc<Mutex<Wallet>>,
        chain: Arc<Mutex<SharedChain>>,
        dir: &std::path::Path,
    ) {
        self.funder = new_manager(
            NET,
            RATE,
            seed,
            dir.join("funder"),
            DELAY,
            DEPTH,
            funder_hooks(wallet, chain),
        );
    }

    /// Drives every queued frame to quiescence, asserting no misconduct.
    pub(crate) fn pump(&mut self) {
        let mut steps = 0;
        while let Some((to, frame)) = self.queue.pop_front() {
            steps += 1;
            assert!(steps < 1000, "protocol did not settle");
            let r = if to == 1 {
                self.acceptor.deliver(F_PEER, &frame)
            } else {
                self.funder.deliver(A_PEER, &frame)
            };
            assert_eq!(r.penalize, 0, "a frame was treated as misconduct");
            let reply_to = if to == 1 { 0 } else { 1 };
            for f in r.frames {
                self.queue.push_back((reply_to, f));
            }
        }
    }
}

pub(crate) fn managers(
    funder_seed: [u8; 32],
    acceptor_seed: [u8; 32],
    wallet: Arc<Mutex<Wallet>>,
    chain: Arc<Mutex<SharedChain>>,
    sweep: Hash256,
    dir: &std::path::Path,
) -> Pair {
    let funder = new_manager(
        NET,
        RATE,
        funder_seed,
        dir.join("funder"),
        DELAY,
        DEPTH,
        funder_hooks(wallet, chain.clone()),
    );
    let acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain, sweep),
    );
    std::fs::create_dir_all(dir.join("funder")).unwrap();
    std::fs::create_dir_all(dir.join("acceptor")).unwrap();
    let mut p = Pair {
        funder,
        acceptor,
        queue: VecDeque::new(),
    };
    p.reconnect();
    p.reconnect();
    p
}

pub(crate) fn tmpdir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("q21chan-node-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn two_nodes_open_pay_and_cooperatively_close() {
    let funder_seed = [0x11u8; 32];
    let acceptor_seed = [0x22u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let sweep = Hash256([0x5e; 32]);
    let dir = tmpdir("coop");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        sweep,
        &dir,
    );

    // Capacity the funder can afford.
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        let bal = w.balance(&c.chain.utxo, c.chain.height()).units();
        assert!(bal > 2_000_000, "funder must hold funds: {bal}");
        (bal / 4).max(2 * MIN_OUTPUT_VALUE)
    };

    // Open: funder sends Hello; the pump drives key exchange, Open/Accept,
    // funding (built, signed and mined by the hook), funding_signed.
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();

    let cid = p.funder.list()[0].channel_id;
    let info = p.funder.info(cid).expect("channel exists");
    assert_eq!(info.capacity, capacity);
    assert_eq!(info.local_balance, capacity);
    assert_eq!(info.remote_balance, 0);
    assert!(info.funding.is_some(), "funding broadcast");

    // Bury the funding to the agreed depth, then both signal ready.
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();

    // Payments both ways.
    let pay1 = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay1));
    p.pump();
    let pay2 = p.funder.pay(cid, 500_000).unwrap();
    p.queue.push_back((1, pay2));
    p.pump();
    // Acceptor pays some back.
    let back = p.acceptor.pay(cid, 400_000).unwrap();
    p.queue.push_back((0, back));
    p.pump();

    let fi = p.funder.info(cid).unwrap();
    let ai = p.acceptor.info(cid).unwrap();
    assert_eq!(fi.local_balance, capacity - 1_100_000);
    assert_eq!(fi.remote_balance, 1_100_000);
    assert_eq!(ai.local_balance, 1_100_000);
    assert_eq!(ai.remote_balance, capacity - 1_100_000);

    // Cooperative close: the funder proposes; the pump completes it and the
    // hook mines the close transaction.
    let before_h = chain.lock().unwrap().height();
    let close = p.funder.close(cid).unwrap().expect("a close frame");
    p.queue.push_back((1, close));
    p.pump();
    let after_h = chain.lock().unwrap().height();
    assert!(after_h > before_h, "close mined");

    // On-chain outcomes: each side's **payout** (wallet) output, not its
    // channel key — the funder's less the close fee — exact to the unit.
    let got = |hash: Hash256| -> u64 {
        let c = chain.lock().unwrap();
        c.chain
            .utxo
            .iter()
            .filter(|(_, e)| e.output.scheme == SchemeId::MlDsa87 && e.output.pubkey_hash == hash)
            .map(|(_, e)| e.output.value.units())
            .sum()
    };
    let gf = got(FUNDER_PAYOUT);
    let ga = got(ACCEPTOR_PAYOUT);
    assert_eq!(
        gf,
        capacity - 1_100_000 - CLOSE_FEE,
        "funder payout on chain"
    );
    assert_eq!(ga, 1_100_000, "acceptor payout on chain");
    assert_eq!(gf + ga + CLOSE_FEE, capacity, "conserved to the unit");
}

/// A payment names the state its holder reviewed: of any number of calls
/// naming one state, one pays. The second meets the first in flight; once it
/// settled, the state has moved and the call is refused, the balances as they
/// were. Without a state, a payment is made as before.
#[test]
fn a_payment_prepared_on_another_state_is_refused() {
    let funder_seed = [0x1bu8; 32];
    let acceptor_seed = [0x2bu8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("expect-state");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5b; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();

    let seen = p.funder.info(cid).unwrap().state_number;
    let first = p.funder.pay_at(cid, 300_000, Some(seen)).unwrap();
    // The same request again, before anything left: one is in flight.
    let again = p.funder.pay_at(cid, 300_000, Some(seen)).unwrap_err();
    assert!(again.contains("already in flight"), "{again}");
    p.queue.push_back((1, first));
    p.pump();
    let settled = p.funder.info(cid).unwrap();
    assert!(settled.state_number > seen && !settled.in_flight);
    assert_eq!(settled.local_balance, capacity - 300_000);

    // The same request once more, after it settled: the state has moved.
    let late = p.funder.pay_at(cid, 300_000, Some(seen)).unwrap_err();
    assert!(late.starts_with("the channel moved"), "{late}");
    // So does one that names a state still to come.
    assert!(p
        .funder
        .pay_at(cid, 300_000, Some(settled.state_number + 1))
        .is_err());
    p.pump();
    let after = p.funder.info(cid).unwrap();
    assert_eq!(after.state_number, settled.state_number);
    assert!(
        !after.in_flight,
        "a refused payment left something in flight"
    );
    assert_eq!(after.local_balance, capacity - 300_000, "paid twice");
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 300_000);

    // The state it is at, or none named: paid.
    let now = p
        .funder
        .pay_at(cid, 200_000, Some(after.state_number))
        .unwrap();
    p.queue.push_back((1, now));
    p.pump();
    let plain = p.funder.pay(cid, 100_000).unwrap();
    p.queue.push_back((1, plain));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 600_000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(feature = "audit")]
fn a_revoked_broadcast_is_punished_before_the_delay() {
    let funder_seed = [0x33u8; 32];
    let acceptor_seed = [0x44u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let sweep = Hash256([0x7au8; 32]);
    let dir = tmpdir("penalty");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        sweep,
        &dir,
    );

    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();

    // A few payments so there is an old, revoked state.
    for amt in [700_000u64, 700_000, 700_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number; // current
    let revoked = p
        .funder
        .signed_commitment(cid, state - 1)
        .expect("a retained revoked commitment");

    // The funder cheats: broadcasts the revoked commitment.
    let broadcast_h = {
        let mut c = chain.lock().unwrap();
        c.mine(std::slice::from_ref(&revoked));
        c.height()
    };

    // The acceptor's watcher sees the spend and punishes it.
    let penalty = p
        .acceptor
        .on_funding_spend(cid, &revoked)
        .expect("a penalty was built and broadcast");
    let after = chain.lock().unwrap().height();
    assert!(after > broadcast_h, "penalty mined in the next block");
    // The penalty landed well before the funder's to-self delay.
    assert!(
        after < broadcast_h + DELAY as u64,
        "penalty must win before the delay"
    );

    // The acceptor's swept output exists on chain and is non-trivial.
    let swept: u64 = {
        let c = chain.lock().unwrap();
        c.chain
            .utxo
            .iter()
            .filter(|(_, e)| e.output.scheme == SchemeId::MlDsa87 && e.output.pubkey_hash == sweep)
            .map(|(_, e)| e.output.value.units())
            .sum()
    };
    assert!(
        swept >= MIN_OUTPUT_VALUE,
        "the acceptor recovered the to_local"
    );
    assert_eq!(penalty.outputs[0].pubkey_hash, punished_to(&revoked, sweep));
    // And its own balance in that state, from its channel key to its wallet.
    assert_victim_made_whole(&chain, &revoked, sweep);
}

#[test]
fn reestablish_after_a_clean_reconnect_resends_nothing() {
    let funder_seed = [0x55u8; 32];
    let acceptor_seed = [0x66u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("reest");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x9a; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    let m = p.funder.pay(cid, 600_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();

    // Reconnect: both sides exchange reestablish; since they are in sync, the
    // pump produces no further protocol messages and both agree.
    p.reconnect();
    p.pump();
    let fi = p.funder.info(cid).unwrap();
    let ai = p.acceptor.info(cid).unwrap();
    assert_eq!(fi.local_balance, ai.remote_balance);
    assert_eq!(fi.remote_balance, ai.local_balance);
    assert_eq!(fi.state_number, ai.state_number);
}

/// Sums the value of every ML-DSA-87 output paying `hash` in the UTXO set.
pub(crate) fn paid_to(chain: &Arc<Mutex<SharedChain>>, hash: Hash256) -> u64 {
    let c = chain.lock().unwrap();
    c.chain
        .utxo
        .iter()
        .filter(|(_, e)| e.output.scheme == SchemeId::MlDsa87 && e.output.pubkey_hash == hash)
        .map(|(_, e)| e.output.value.units())
        .sum()
}

/// D1: two real managers reach `open` purely because the node's block hook
/// detected the funding buried to the agreed depth. No test code calls
/// `funding_confirmed`; both sides detect their own depth independently.
#[test]
fn two_nodes_reach_open_through_the_block_hook() {
    let funder_seed = [0x1au8; 32];
    let acceptor_seed = [0x2bu8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("d1-open");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    // The funder sits in `Funded`, the acceptor in `Opening`; neither is open
    // until the block hook confirms the funding.
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Funded);
    assert_ne!(p.acceptor.info(cid).unwrap().phase, Phase::Open);
    assert!(p.acceptor.info(cid).unwrap().funding.is_some());

    // Mine blocks over the funding; after each, the block hook drives both
    // managers, which confirm their own funding and exchange `ready`.
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
        for (_, f) in drive(&p.funder, &chain) {
            p.queue.push_back((1, f));
        }
        for (_, f) in drive(&p.acceptor, &chain) {
            p.queue.push_back((0, f));
        }
        p.pump();
    }
    assert_eq!(
        p.funder.info(cid).unwrap().phase,
        Phase::Open,
        "funder opened by the block hook"
    );
    assert_eq!(
        p.acceptor.info(cid).unwrap().phase,
        Phase::Open,
        "acceptor opened by the block hook"
    );
}

/// D2: a unilateral (force) close is swept through the node block hook, and the
/// sweep is broadcast only after the to-self delay, then settles the channel.
#[test]
fn a_unilateral_close_is_swept_after_the_delay() {
    let funder_seed = [0x3cu8; 32];
    let acceptor_seed = [0x4du8; 32];
    let (wallet, chain) = setup(funder_seed);
    // The funder force-closes and sweeps to its own payout address.
    let sweep = FUNDER_PAYOUT;
    let dir = tmpdir("d2-sweep");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        sweep,
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();

    // The funder force-closes: its commitment is broadcast (mined) by the hook.
    p.funder.force_close(cid).unwrap();
    let hc = chain.lock().unwrap().height();
    drive(&p.funder, &chain);
    assert_eq!(
        p.funder.info(cid).unwrap().phase,
        Phase::Forcing,
        "force close recorded"
    );
    assert_eq!(paid_to(&chain, sweep), 0, "nothing swept before the delay");

    for _ in 0..DELAY {
        assert!(
            chain.lock().unwrap().height() < hc + DELAY as u64,
            "still inside the delay window"
        );
        assert_eq!(
            paid_to(&chain, sweep),
            0,
            "the sweep must wait out the delay"
        );
        chain.lock().unwrap().mine(&[]);
        drive(&p.funder, &chain);
    }
    bury(&[&p.funder], &chain);
    assert_eq!(
        p.funder.info(cid).unwrap().phase,
        Phase::Closed,
        "the channel closed once the sweep confirmed"
    );
    assert!(
        paid_to(&chain, sweep) >= MIN_OUTPUT_VALUE,
        "the delayed sweep recovered the to_local output"
    );
}

/// D7: a manager rebuilt on the same journal directory reloads its channels,
/// with the same state and the watcher armed, instead of forgetting them.
#[test]
fn a_manager_reloads_its_channels_on_restart() {
    let funder_seed = [0x5eu8; 32];
    let acceptor_seed = [0x6fu8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("d7-reload");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    let pay = p.funder.pay(cid, 700_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();

    let before = p.funder.info(cid).expect("channel is live");
    let funding = before.funding.expect("funding known");

    // Drop the funder's manager and build a fresh one on the same directory, as
    // a restart would. The channel must come back with the same state.
    drop(p);
    let reloaded = one_manager(
        funder_seed,
        wallet.clone(),
        chain.clone(),
        &dir.join("funder"),
    );
    let after = reloaded.info(cid).expect("channel reloaded");
    assert_eq!(after.phase, before.phase, "phase survived the restart");
    assert_eq!(
        after.local_balance, before.local_balance,
        "balance survived"
    );
    assert_eq!(after.remote_balance, before.remote_balance);
    assert_eq!(
        after.state_number, before.state_number,
        "state number survived"
    );
    assert_eq!(after.capacity, before.capacity);
    assert!(
        reloaded
            .watched_funding()
            .iter()
            .any(|(_, o)| *o == funding),
        "the watcher is armed on the reloaded channel"
    );
}

/// D3: after a message is dropped mid-update, a reconnect (the node's
/// new session registered with `on_session`) resyncs both sides to the same
/// state through the engine's reestablish.
#[test]
fn reestablish_recovers_a_dropped_update() {
    let funder_seed = [0x7au8; 32];
    let acceptor_seed = [0x8bu8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("d3-reest");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    // One completed payment so there is a settled state to build on.
    let m = p.funder.pay(cid, 500_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();

    // A second payment, but the acceptor's acknowledgement is dropped on the
    // wire: the two sides are now out of step.
    let upd = p.funder.pay(cid, 300_000).unwrap();
    let dropped = p.acceptor.deliver(F_PEER, &upd);
    assert_eq!(dropped.penalize, 0, "the update was well formed");
    assert!(!dropped.frames.is_empty(), "the acceptor produced an ack");
    // ... and we deliberately do not deliver it.

    // Reconnect: the node's handshake hook asks each side to resync.
    p.reconnect();
    p.pump();

    let fi = p.funder.info(cid).unwrap();
    let ai = p.acceptor.info(cid).unwrap();
    assert_eq!(fi.state_number, ai.state_number, "both at the same state");
    assert_eq!(fi.local_balance, ai.remote_balance, "balances agree");
    assert_eq!(fi.remote_balance, ai.local_balance);
    assert_eq!(
        fi.local_balance,
        capacity - 800_000,
        "the dropped payment completed after reestablish"
    );
}

/// D11-residual: a channel reloaded while an update was in flight (proposed but
/// not acknowledged) reconciles on reconnect — both sides reach the same latest
/// state and the channel keeps working — instead of jamming on "already in
/// flight" / "not open".
#[test]
fn a_reloaded_channel_reconciles_an_incomplete_update() {
    let funder_seed = [0xd1u8; 32];
    let acceptor_seed = [0xd2u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("reload-midupdate");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    // One settled payment.
    let m = p.funder.pay(cid, 500_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();

    // The funder proposes another update but it is NOT delivered (the funder
    // crashes right after persisting its side of it).
    let _stuck = p.funder.pay(cid, 300_000).unwrap();
    // Reload the funder from its journal: the in-flight proposal is on disk.
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);

    // Reconnect: both sides exchange reestablish; the engine resends the one
    // in-flight message and both converge.
    p.reconnect();
    p.pump();

    let fi = p.funder.info(cid).unwrap();
    let ai = p.acceptor.info(cid).unwrap();
    assert_eq!(fi.state_number, ai.state_number, "both at the same state");
    assert_eq!(fi.local_balance, ai.remote_balance, "balances agree");
    assert_eq!(fi.remote_balance, ai.local_balance);

    // The channel still works: a further payment settles on both sides.
    let before = ai.local_balance;
    let pay = p.funder.pay(cid, 100_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    assert_eq!(
        p.acceptor.info(cid).unwrap().local_balance,
        before + 100_000,
        "the reloaded channel keeps working after reconciliation"
    );
    assert_eq!(
        p.funder.info(cid).unwrap().state_number,
        p.acceptor.info(cid).unwrap().state_number
    );
}

/// An open channel: the pair, the funder's wallet, the chain, the journal
/// directory, the channel id and its capacity.
pub(crate) type Opened = (
    Pair,
    Arc<Mutex<Wallet>>,
    Arc<Mutex<SharedChain>>,
    std::path::PathBuf,
    Hash256,
    u64,
);

/// Opens a channel between two fresh managers and buries its funding, so it is
/// `open` on both sides. Returns the pair, the chain, the channel id and its
/// capacity.
pub(crate) fn open_channel(funder_seed: [u8; 32], acceptor_seed: [u8; 32], tag: &str) -> Opened {
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir(tag);
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    (p, wallet, chain, dir, cid, capacity)
}

/// Both sides exchange reestablish over a fresh connection, as the node's
/// handshake hook does, and the pump settles what each owes.
pub(crate) fn reconnect(p: &mut Pair) {
    p.reconnect();
    p.pump();
}

/// What a payout address holds on chain.
pub(crate) fn held(chain: &Arc<Mutex<SharedChain>>, hash: Hash256) -> u64 {
    let c = chain.lock().unwrap();
    c.chain
        .utxo
        .iter()
        .filter(|(_, e)| e.output.scheme == SchemeId::MlDsa87 && e.output.pubkey_hash == hash)
        .map(|(_, e)| e.output.value.units())
        .sum()
}

/// D11: a payment journaled but never delivered before a crash is in flight
/// in the reloaded channel. A second payment is refused until the reestablish
/// has run — stacking it on the unacknowledged one made the peer refuse it as
/// misconduct and drop the link — and both then settle.
#[test]
fn a_reloaded_unsent_payment_blocks_a_second_until_reestablish() {
    let funder_seed = [0xe1u8; 32];
    let acceptor_seed = [0xe2u8; 32];
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel(funder_seed, acceptor_seed, "d11-unsent");
    let m = p.funder.pay(cid, 500_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    let _never_delivered = p.funder.pay(cid, 300_000).unwrap();
    p.reload_funder(funder_seed, wallet, chain, &dir);

    assert!(
        p.funder.pay(cid, 100_000).is_err(),
        "a payment stacked on the reloaded, unacknowledged one"
    );
    reconnect(&mut p);
    assert_eq!(
        p.acceptor.info(cid).unwrap().local_balance,
        800_000,
        "the journaled payment completed on reestablish"
    );
    let m = p.funder.pay(cid, 100_000).expect("payments resume");
    p.queue.push_back((1, m));
    p.pump();
    let fi = p.funder.info(cid).unwrap();
    let ai = p.acceptor.info(cid).unwrap();
    assert_eq!(ai.local_balance, 900_000);
    assert_eq!(fi.local_balance, capacity - 900_000);
    assert_eq!(fi.state_number, ai.state_number);
}

/// D11: a cooperative close asked for while a payment is still settling is
/// agreed at once and sent when the payment completes; the close pays both
/// sides the final balances, and the peer that did not broadcast it settles
/// when it confirms.
#[test]
fn a_close_asked_during_a_payment_follows_it_and_both_sides_settle() {
    let (mut p, _wallet, chain, _dir, cid, capacity) =
        open_channel([0xe3u8; 32], [0xe4u8; 32], "d11-close-follows");
    let m = p.funder.pay(cid, 600_000).unwrap();
    assert!(
        p.funder.close(cid).unwrap().is_none(),
        "the Close waits for the payment to settle"
    );
    assert!(p.funder.pay(cid, 1).is_err(), "no payment after the close");
    p.queue.push_back((1, m));
    p.pump();
    assert_eq!(held(&chain, ACCEPTOR_PAYOUT), 600_000);
    assert_eq!(held(&chain, FUNDER_PAYOUT), capacity - 600_000 - CLOSE_FEE);
    // Both learn of the close from the block that confirms it: the closer
    // stays closing until then, holding the close to broadcast again.
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closing);
    assert_eq!(p.funder.info(cid).unwrap().close_txid, None);
    drive(&p.funder, &chain);
    drive(&p.acceptor, &chain);
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closing);
    // Both name the close and its height, for the wallet to count its
    // confirmations; the same transaction on both sides.
    let fi = p.funder.info(cid).unwrap();
    let ai = p.acceptor.info(cid).unwrap();
    assert!(fi.close_txid.is_some() && fi.close_height.is_some());
    assert_eq!(fi.close_txid, ai.close_txid);
    assert_eq!(fi.close_height, ai.close_height);
    assert!(fi.close_height.unwrap() <= chain.lock().unwrap().height());
    assert_eq!(fi.funding_depth, ai.funding_depth);
    bury(&[&p.funder, &p.acceptor], &chain);
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closed);
    assert_eq!(
        p.acceptor.info(cid).unwrap().phase,
        Phase::Closed,
        "the closer's peer settles when the close confirms"
    );
}

/// D11: a cooperative close whose `Close` was lost to a crash completes after
/// the restart, through the reestablish, with no force-close.
#[test]
fn a_close_lost_to_a_crash_completes_after_restart() {
    let funder_seed = [0xe5u8; 32];
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel(funder_seed, [0xe6u8; 32], "d11-close-lost");
    let m = p.funder.pay(cid, 250_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    let _lost = p.funder.close(cid).unwrap().expect("a close frame");
    p.reload_funder(funder_seed, wallet, chain.clone(), &dir);
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closing);
    reconnect(&mut p);
    assert_eq!(held(&chain, ACCEPTOR_PAYOUT), 250_000);
    assert_eq!(held(&chain, FUNDER_PAYOUT), capacity - 250_000 - CLOSE_FEE);
    drive(&p.funder, &chain);
    bury(&[&p.funder], &chain);
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closed);
}

/// D11: a peer that still tracks a channel we settled and forgot offers its
/// reestablish at every connection; that is not misconduct, or the link would
/// drop at every reconnect.
#[test]
fn a_reestablish_for_a_forgotten_channel_is_not_misconduct() {
    let (p, wallet, chain, _dir, _cid, _capacity) =
        open_channel([0xe7u8; 32], [0xe8u8; 32], "d11-forgotten");
    let stranger = one_manager([0xe9u8; 32], wallet, chain, &tmpdir("d11-stranger"));
    let binding = next_binding();
    let frames = p
        .funder
        .session_with(A_PEER, &p.acceptor.node_id(), "", binding);
    assert!(!frames.is_empty());
    stranger.session_with(F_PEER, &p.funder.node_id(), "", binding);
    for f in frames {
        let r = stranger.deliver(F_PEER, &f);
        assert_eq!(r.penalize, 0, "a reestablish for an unknown channel");
        assert!(r.frames.is_empty());
    }
}

/// D11: a channel frame arriving on a session authenticated as another node
/// is not acted on, whatever connection it uses; a new session authenticated
/// as the counterparty, on another connection, takes the channel over once
/// its reestablish verifies, and the dropped payment completes there.
#[test]
fn only_the_counterpartys_session_moves_a_channel_to_another_connection() {
    let (p, _wallet, _chain, _dir, cid, _capacity) =
        open_channel([0xeau8; 32], [0xebu8; 32], "d11-rebind");
    const OTHER: u64 = 77;
    let m = p.funder.pay(cid, 400_000).unwrap();
    let _ = session(&p.acceptor, OTHER, &"ab".repeat(32));
    let r = p.acceptor.deliver(OTHER, &m);
    assert_eq!(r.penalize, 0);
    assert!(r.frames.is_empty(), "a frame from another node's session");
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 0);
    assert_eq!(p.acceptor.peer_of(cid), Some(F_PEER));

    // The funder reconnects on the other connection: its reestablish proves
    // its funding key over the new session, the acceptor moves the channel
    // there, and the dropped payment completes.
    let binding = next_binding();
    let mut queue: VecDeque<(u64, Vec<u8>)> = p
        .acceptor
        .session_with(OTHER, &p.funder.node_id(), "", binding)
        .into_iter()
        .map(|f| (0, f))
        .chain(
            p.funder
                .session_with(A_PEER, &p.acceptor.node_id(), "", binding)
                .into_iter()
                .map(|f| (1, f)),
        )
        .collect();
    let mut steps = 0;
    while let Some((to, frame)) = queue.pop_front() {
        steps += 1;
        assert!(steps < 100, "did not settle");
        let r = if to == 1 {
            p.acceptor.deliver(OTHER, &frame)
        } else {
            p.funder.deliver(A_PEER, &frame)
        };
        assert_eq!(r.penalize, 0);
        queue.extend(r.frames.into_iter().map(|f| (1 - to, f)));
    }
    assert_eq!(p.acceptor.peer_of(cid), Some(OTHER));
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 400_000);
    assert_eq!(
        p.funder.info(cid).unwrap().state_number,
        p.acceptor.info(cid).unwrap().state_number
    );
}

/// What a [`relaying_manager`] broadcast, in order.
pub(crate) type Sent = Arc<Mutex<Vec<Transaction>>>;

/// A manager reloaded from `dir` whose hooks relay without mining, so what it
/// broadcasts stays unconfirmed until the test confirms it.
pub(crate) fn relaying_manager(
    seed: [u8; 32],
    dir: &std::path::Path,
    sweep: Hash256,
) -> (ChannelManager, Sent) {
    let sent: Sent = Arc::new(Mutex::new(Vec::new()));
    let s1 = sent.clone();
    let mgr = new_manager(
        NET,
        RATE,
        seed,
        dir.to_path_buf(),
        DELAY,
        DEPTH,
        Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("does not fund".into())),
            broadcast: Box::new(move |tx: &Transaction| {
                s1.lock().unwrap().push(tx.clone());
                Ok(())
            }),
            sweep_address: Box::new(move || sweep),
            payout_address: Box::new(|| ACCEPTOR_PAYOUT),
            reserve: Box::new(|_, _| {}),
        },
    );
    (mgr, sent)
}

/// M4: the network relays no replacement by fee, so a penalty cannot climb a
/// fee ladder outside the node that built it: the first version other pools
/// hold keeps every later one out. It pays the top fee from its first
/// broadcast instead, is announced again at every block while unconfirmed,
/// and settles once the revoked output is spent — by it, or by a version built
/// before a restart that pays another address.
#[test]
#[cfg(feature = "audit")]
fn an_unconfirmed_penalty_pays_the_top_fee_at_once_and_is_announced_again() {
    if sealed() {
        // Its fee can rise, for it is no double spend: see
        // `the_penalty_rises_with_the_blocks_and_bids_the_best_when_refused`.
        return;
    }
    use q21_core::channel::txbuild::{penalty_fee, MAX_COMMIT_FEE_RATE, SWEEP_FEE};
    use q21_core::consensus::WITNESS_DISCOUNT;
    let funder_seed = [0xf1u8; 32];
    let acceptor_seed = [0xf2u8; 32];
    let (mut p, _wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "m4-bump");
    for amt in [700_000u64, 700_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();

    // The victim's node, reloaded with hooks that relay without mining, as a
    // congested network would leave a penalty waiting.
    let sweep = Hash256([0x7bu8; 32]);
    let (victim, sent) = relaying_manager(acceptor_seed, &dir.join("acceptor"), sweep);
    let to_local = revoked
        .outputs
        .iter()
        .find(|o| o.scheme == SchemeId::Policy)
        .map(|o| o.value.units())
        .expect("the revoked commitment has a to_local");
    let fee_of = |t: &Transaction| to_local - t.outputs[0].value.units();
    let no_depth = |_: &OutPoint| None;

    // The revoked commitment confirms at height h: the penalty goes out at
    // the top fee, not at a tier it could never climb from.
    let h = 1_000u64;
    victim.on_connected_block(std::slice::from_ref(&revoked), h, &no_depth);
    // With it, the claim of the victim's own to_remote there.
    assert_eq!(sent.lock().unwrap().len(), 2);
    let is_penalty = |t: &Transaction| t.inputs[0].prev_out == to_local_of(&revoked);
    let penalty = sent.lock().unwrap()[0].clone();
    let claim = sent.lock().unwrap()[1].clone();
    assert!(is_penalty(&penalty) && !is_penalty(&claim));
    let fee = fee_of(&penalty);
    assert!(fee > SWEEP_FEE, "more than a plain sweep");
    assert_eq!(fee, penalty_fee(&penalty));
    assert_eq!(
        fee * 1000 / penalty.weight(WITNESS_DISCOUNT),
        MAX_COMMIT_FEE_RATE,
        "the highest rate any commitment may pay"
    );
    assert_eq!(penalty.outputs[0].pubkey_hash, punished_to(&revoked, sweep));

    // Unconfirmed: the same transaction is announced again at every block,
    // past the cheater's delay too, never a conflicting version.
    let blocks = u64::from(DELAY) + 3;
    for k in 1..=blocks {
        victim.on_connected_block(&[], h + k, &no_depth);
    }
    let all = sent.lock().unwrap().clone();
    assert_eq!(
        all.len() as u64,
        2 * (1 + blocks),
        "both announced at every block"
    );
    assert!(all
        .iter()
        .all(|t| t.txid() == penalty.txid() || t.txid() == claim.txid()));
    assert_eq!(victim.info(cid).unwrap().phase, Phase::Penalised);

    // Both are valid spends on chain.
    chain.lock().unwrap().mine(std::slice::from_ref(&revoked));
    chain.lock().unwrap().mine(std::slice::from_ref(&penalty));
    chain.lock().unwrap().mine(std::slice::from_ref(&claim));
    assert_victim_made_whole(&chain, &revoked, sweep);

    // A penalty built before a restart, paying another address, settles it
    // just the same, without an alert.
    drop(victim);
    let (other, other_sent) =
        relaying_manager(acceptor_seed, &dir.join("acceptor"), Hash256([0x7c; 32]));
    other.on_connected_block(std::slice::from_ref(&revoked), h, &no_depth);
    let rebuilt = other_sent.lock().unwrap()[0].clone();
    assert_ne!(rebuilt.txid(), penalty.txid());
    // The penalty alone does not settle it: the claim is still awaited, and
    // announced again.
    other.on_connected_block(std::slice::from_ref(&penalty), h + 1, &no_depth);
    assert_eq!(other.info(cid).unwrap().phase, Phase::Penalised);
    assert_eq!(other_sent.lock().unwrap().len(), 3, "the claim, again");
    other.on_connected_block(std::slice::from_ref(&claim), h + 2, &no_depth);
    for k in 1..u64::from(DEPTH) {
        other.on_connected_block(&[], h + 2 + k, &no_depth);
    }
    assert_eq!(other.info(cid).unwrap().phase, Phase::Closed);
    assert_eq!(
        other_sent.lock().unwrap().len(),
        3,
        "nothing more once settled"
    );
}

/// Whoever put an old balance on the chain cannot hold the place of the
/// penalty in the pools with a cheap spend of his own, although the penalty of
/// a classic channel replaces nothing: until his delay is over he has no valid
/// spend of that output to send. One branch asks for the key of the person
/// cheated; the other, for a commitment as deep as the delay.
///
/// The funding output is another matter: any of its two sides holds valid
/// spends of it, its commitments, and one of them in the pools keeps the
/// close agreed on out. Nothing is lost by it: the same balances are paid, or
/// the penalty is, and both may spend that commitment before it is mined.
#[test]
#[cfg(feature = "audit")]
fn a_cheater_cannot_hold_the_place_of_a_classic_penalty() {
    if sealed() {
        // No key signs that penalty: see `mempool::FORFEIT_REPLACE_STEP`.
        return;
    }
    use q21_core::channel::keys::{ChannelKey, Signer};
    use q21_core::channel::manager::ACCEPTOR_COUNTER_BASE;
    use q21_core::channel::txbuild::{
        commitment_fee, local_sweep_tx, penalty_tx, tier_rate, to_remote_claim_tx, FeeTier,
    };
    use q21_core::channel::ChannelParams;
    use q21_core::consensus::TARGET_BLOCK_WEIGHT;
    use q21_core::mempool::{Mempool, MempoolError};
    use q21_core::policy::{self, Nodes, Policy, PolicyError, Satisfaction};
    use q21_core::validate::ValidationError;

    let (cheater_seed, victim_seed) = ([0xc1u8; 32], [0xc2u8; 32]);
    let (mut p, _wallet, chain, dir, cid, capacity) =
        open_channel(cheater_seed, victim_seed, "classic-pin");
    for _ in 0..2 {
        let m = p.funder.pay(cid, 700_000).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let info = p.funder.info(cid).unwrap();
    let latest = p.funder.signed_commitment(cid, info.state_number).unwrap();
    let revoked = p
        .funder
        .signed_commitment(cid, info.state_number - 1)
        .unwrap();

    // The keys of both, found as their wallets make them.
    let funding = Policy::decode(&revoked.inputs[0].witness.pubkey).unwrap();
    let hashes: Vec<Hash256> = funding.key_leaves().iter().map(|k| k.2).collect();
    let key = |seed: &[u8; 32], hash: Hash256| {
        [0, ACCEPTOR_COUNTER_BASE]
            .into_iter()
            .flat_map(|first| first..first + 4)
            .map(|i| ChannelKey::derive(seed, i))
            .find(|k| k.pubkey_hash() == hash)
            .expect("a key of this channel")
    };
    let cheater = key(&cheater_seed, hashes[0]);
    let victim = key(&victim_seed, hashes[1]);

    let params = ChannelParams {
        funding: [hashes[0], hashes[1]],
        capacity: Amount::from_units(capacity),
        delay: DELAY,
        seal: None,
    };
    let sign = |tx: &mut Transaction| {
        let sigs = [(&cheater, 0), (&victim, 1)]
            .map(|(k, leaf)| k.sign(&params.funding_sighash(tx, NET, leaf)).unwrap());
        let keys = [cheater.pubkey(), victim.pubkey()];
        params.complete_funding_spend(tx, [&sigs[0], &sigs[1]], keys);
    };
    // He holds each of his balances at three fees. At the lowest, a unit
    // short of what the pools ask; the one above, the funder paying for it.
    let fee = |tier| commitment_fee(&params, tier_rate(RATE, tier));
    let raise = |low: &Transaction| {
        let mut tx = low.clone();
        let own = &mut tx.outputs[to_local_of(low).index as usize].value;
        *own = Amount::from_units(own.units() + fee(FeeTier::Low) - fee(FeeTier::Medium));
        sign(&mut tx);
        tx
    };
    let (latest, revoked) = (raise(&latest), raise(&revoked));
    let out = to_local_of(&revoked);
    let held = revoked.outputs[out.index as usize];

    // The penalty of the victim's own node, and what it shows: the condition
    // and the secret, which the cheater always knew.
    let (node, sent) = relaying_manager(victim_seed, &dir.join("acceptor"), Hash256([0x7b; 32]));
    node.on_connected_block(std::slice::from_ref(&revoked), 1_000, &|_: &OutPoint| None);
    let penalty = sent.lock().unwrap()[0].clone();
    assert_eq!(penalty.inputs[0].prev_out, out);
    let shown = &penalty.inputs[0].witness;
    let condition = Policy::decode_with(&shown.pubkey, Nodes::Original).unwrap();
    let Ok(Satisfaction::Any { branch, .. }) = Satisfaction::decode(&condition, &shown.signature)
    else {
        panic!("a penalty by the first branch");
    };
    let Satisfaction::All(parts) = *branch else {
        panic!("a key and a secret");
    };
    let Satisfaction::Preimage(secret) = parts[1] else {
        panic!("the secret");
    };

    // All the cheater can sign: by the first branch with his own key, or with
    // the name of the victim's under his signature; by the second, his own.
    let his = Hash256([0xba; 32]);
    let own_key = penalty_tx(out, &held, &condition, secret, his, 100, NET, &cheater).unwrap();
    let mut borrowed = own_key.clone();
    let sighash = policy::sighash(&borrowed, 0, NET, &held, &condition, 0, &[0]);
    borrowed.inputs[0].witness = policy::witness(
        &condition,
        &Satisfaction::Any {
            index: 0,
            branch: Box::new(Satisfaction::All(vec![
                Satisfaction::Key {
                    pubkey: victim.pubkey().to_vec(),
                    signature: cheater.sign(&sighash).unwrap(),
                },
                Satisfaction::Preimage(secret),
            ])),
        },
    );
    let delayed = local_sweep_tx(out, &held, &condition, his, 100, NET, &cheater).unwrap();
    let pins = |pool: &mut Mempool, when: &str| {
        let c = chain.lock().unwrap();
        for (pin, name) in [(&own_key, "own key"), (&borrowed, "borrowed key")] {
            let r = pool.accept(pin, &c.chain.utxo, NET, c.height());
            assert!(
                matches!(r, Err(MempoolError::Validation(_))),
                "{when}, {name}: {r:?}"
            );
        }
        let r = pool.accept(&delayed, &c.chain.utxo, NET, c.height());
        assert!(
            matches!(
                r,
                Err(MempoolError::Validation(ValidationError::Policy(
                    PolicyError::TooEarly { .. }
                )))
            ),
            "{when}, by the delay: {r:?}"
        );
    };
    let enters = |pool: &mut Mempool, tx: &Transaction| {
        let c = chain.lock().unwrap();
        pool.accept(tx, &c.chain.utxo, NET, c.height())
    };
    let template = |pool: &Mempool| pool.select_for_block(TARGET_BLOCK_WEIGHT);

    // 1. The old balance waits in the pools, where it keeps the agreed close
    // out. No pin enters; the penalty does, and the next block takes both.
    let mut close = params
        .cooperative_close(
            revoked.inputs[0].prev_out,
            [info.local_balance, info.remote_balance],
            CLOSE_FEE,
            [FUNDER_PAYOUT, ACCEPTOR_PAYOUT],
            0,
        )
        .tx;
    sign(&mut close);
    enters(&mut Mempool::new(), &close).expect("the close is valid by itself");
    let mut pool = Mempool::new();
    enters(&mut pool, &revoked).unwrap();
    assert!(matches!(
        enters(&mut pool, &close),
        Err(MempoolError::SpendConflict(_))
    ));
    pins(&mut pool, "unconfirmed");
    enters(&mut pool, &penalty).expect("the penalty of a commitment not mined yet");
    let ids: Vec<Hash256> = template(&pool).iter().map(|t| t.txid()).collect();
    assert_eq!(ids, [revoked.txid(), penalty.txid()]);

    // 2. His last balance in place of the old one: the close stays out, and
    // the other side is paid the same, at once, by a spend that hurries it.
    let mut pool = Mempool::new();
    enters(&mut pool, &latest).unwrap();
    assert!(enters(&mut pool, &close).is_err());
    let share = latest
        .outputs
        .iter()
        .position(|o| o.scheme != SchemeId::Policy)
        .unwrap();
    assert_eq!(latest.outputs[share].value.units(), info.remote_balance);
    let claim = to_remote_claim_tx(
        OutPoint {
            txid: latest.txid(),
            index: share as u32,
        },
        &latest.outputs[share],
        ACCEPTOR_PAYOUT,
        CLOSE_FEE,
        NET,
        &victim,
    )
    .unwrap();
    enters(&mut pool, &claim).unwrap();
    assert_eq!(template(&pool).len(), 2);

    // 3. Confirmed: at every block before his delay, still no pin, and the
    // penalty enters a pool that he was the first to reach.
    chain.lock().unwrap().mine(std::slice::from_ref(&revoked));
    for depth in 1..DELAY {
        let mut pool = Mempool::new();
        pins(&mut pool, &format!("{depth} deep"));
        enters(&mut pool, &penalty).expect("nothing holds its place");
        // And then nothing of his takes it.
        let c = chain.lock().unwrap();
        for late in [&own_key, &borrowed, &delayed] {
            let r = pool.accept(late, &c.chain.utxo, NET, c.height());
            assert!(matches!(r, Err(MempoolError::SpendConflict(_))), "{r:?}");
        }
        drop(c);
        chain.lock().unwrap().mine(&[]);
    }
    // The delay over, his spend is valid: only then is there a race.
    let mut pool = Mempool::new();
    enters(&mut pool, &delayed).expect("his own again");
    assert!(enters(&mut pool, &penalty).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A channel makes its other side known, but for one where they put an old
/// balance on the chain and were punished for it: from then on, and once it
/// is in the archives, they compare the words like anybody else.
#[test]
#[cfg(feature = "audit")]
fn whoever_was_punished_for_an_old_balance_is_not_known() {
    use q21_core::channel::manager::ClosedHow;
    let (acceptor_seed, h) = ([0x4e; 32], 1_000u64);
    let (mut p, _wallet, _chain, dir, cid, capacity) =
        open_channel([0x4d; 32], acceptor_seed, "asks-punished");
    let owner = p.funder.own_owner();
    p.acceptor.set_session_owner(F_PEER, owner);
    for amt in [700_000u64, 700_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
    let hello = p.funder.open(A_PEER, capacity / 2, None, None).unwrap();
    drop(p);
    let start = || {
        let (m, sent) = relaying_manager(acceptor_seed, &dir.join("acceptor"), Hash256([0x7b; 32]));
        m.set_known(Box::new(|_| false));
        session(&m, F_PEER, &id_of(F_PEER));
        m.set_session_owner(F_PEER, owner);
        (m, sent)
    };
    let known = |m: &ChannelManager| !m.deliver(F_PEER, &hello).frames.is_empty();
    let (victim, sent) = start();
    assert!(known(&victim), "with a channel open");
    let no_depth = |_: &OutPoint| None;
    victim.on_connected_block(std::slice::from_ref(&revoked), h, &no_depth);
    assert_eq!(victim.info(cid).unwrap().phase, Phase::Penalised);
    assert!(!known(&victim), "while they are punished");
    let txs = sent.lock().unwrap().clone();
    victim.on_connected_block(&txs, h + 1, &no_depth);
    for k in 2..=u64::from(DEPTH) + 1 {
        victim.on_connected_block(&[], h + k, &no_depth);
    }
    assert_eq!(victim.info(cid).unwrap().phase, Phase::Closed);
    assert!(!known(&victim), "once it is over");
    drop(victim);
    let (victim, _) = start();
    assert_eq!(victim.archived()[0].how, ClosedHow::Penalty);
    assert!(victim.info(cid).is_none());
    assert!(!known(&victim), "from the archives");
}

/// M5: the block holding the counterparty's latest commitment is disconnected
/// and a revoked commitment confirms in its place. The watcher, which had
/// started claiming from the first, reclassifies the spend and punishes the
/// second — whether or not it was told of the disconnection first.
#[test]
#[cfg(feature = "audit")]
fn a_revoked_commitment_that_replaces_a_reorged_spend_is_punished() {
    for told_of_disconnect in [true, false] {
        let funder_seed = [0xf3u8; 32];
        let acceptor_seed = [0xf4u8; 32];
        let tag = format!("m5-reorg-{told_of_disconnect}");
        let (mut p, _wallet, chain, dir, cid, _capacity) =
            open_channel(funder_seed, acceptor_seed, &tag);
        for amt in [700_000u64, 700_000, 700_000] {
            let m = p.funder.pay(cid, amt).unwrap();
            p.queue.push_back((1, m));
            p.pump();
        }
        let state = p.funder.info(cid).unwrap().state_number;
        let latest = p.funder.signed_commitment(cid, state).unwrap();
        let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
        assert_eq!(latest.inputs[0].prev_out, revoked.inputs[0].prev_out);

        let sweep = Hash256([0x7cu8; 32]);
        let (victim, sent) = relaying_manager(acceptor_seed, &dir.join("acceptor"), sweep);
        let no_depth = |_: &OutPoint| None;

        // The latest commitment confirms: the victim claims its to_remote.
        victim.on_connected_block(std::slice::from_ref(&latest), 500, &no_depth);
        assert_eq!(victim.info(cid).unwrap().phase, Phase::Forcing);
        assert_eq!(sent.lock().unwrap().len(), 1, "the to_remote claim");

        // A reorganization replaces it with the revoked one.
        if told_of_disconnect {
            victim.on_disconnected_block(std::slice::from_ref(&latest));
        }
        victim.on_connected_block(std::slice::from_ref(&revoked), 500, &no_depth);
        assert_eq!(
            victim.info(cid).unwrap().phase,
            Phase::Penalised,
            "the revoked replacement is punished (told_of_disconnect={told_of_disconnect})"
        );
        // Reclassified: the penalty of the cheater's to_local, and the claim
        // of the victim's own to_remote in the revoked commitment.
        let out = sent.lock().unwrap()[1..].to_vec();
        assert_eq!(out.len(), 2, "the penalty and the claim");
        let spends = |t: &Transaction, op: OutPoint| t.inputs[0].prev_out == op;
        let own = OutPoint {
            txid: revoked.txid(),
            index: revoked
                .outputs
                .iter()
                .position(|o| o.scheme != SchemeId::Policy)
                .unwrap() as u32,
        };
        let penalty = out
            .iter()
            .find(|t| spends(t, to_local_of(&revoked)))
            .expect("the penalty")
            .clone();
        let claim = out
            .iter()
            .find(|t| spends(t, own))
            .expect("the claim of the victim's own to_remote")
            .clone();
        assert_eq!(penalty.outputs[0].pubkey_hash, punished_to(&revoked, sweep));
        assert_eq!(claim.outputs[0].pubkey_hash, sweep);
        // Seen again in a later block (another reorganization), the same spend
        // is not punished twice.
        victim.on_connected_block(std::slice::from_ref(&revoked), 501, &no_depth);
        assert_eq!(sent.lock().unwrap().len(), 3);

        // Both are valid on chain against the revoked commitment, and the
        // victim's wallet ends with both.
        {
            let mut c = chain.lock().unwrap();
            c.mine(std::slice::from_ref(&revoked));
            c.mine(std::slice::from_ref(&penalty));
            c.mine(std::slice::from_ref(&claim));
        }
        assert_victim_made_whole(&chain, &revoked, sweep);
    }
}

/// L6: opens waiting for the peer are bounded across peers and expire; a
/// Hello beyond the bound is left unanswered, without misconduct and without
/// allocating anything for it.
#[test]
fn pending_opens_are_bounded_and_expire() {
    use q21_core::channel::manager::MAX_PENDING_OPENS;
    let funder_seed = [0xa1u8; 32];
    let acceptor_seed = [0xa2u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("l6-pending");
    let p = managers(
        funder_seed,
        acceptor_seed,
        wallet,
        chain,
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = 4 * MIN_OUTPUT_VALUE;
    // The funder side: its own opens in progress are bounded too.
    let mut hello = None;
    for peer in 0..MAX_PENDING_OPENS as u64 {
        session(&p.funder, 100 + peer, &id_of(100 + peer));
        hello = Some(p.funder.open(100 + peer, capacity, None, None).unwrap());
    }
    session(&p.funder, 999, &id_of(999));
    assert!(p.funder.open(999, capacity, None, None).is_err());
    assert_eq!(p.funder.pending_opens().0, MAX_PENDING_OPENS);
    // The acceptor side: Hellos from as many connections as it takes.
    let hello = hello.unwrap();
    for peer in 0..(MAX_PENDING_OPENS as u64 + 5) {
        session(&p.acceptor, 200 + peer, &id_of(200 + peer));
        let r = p.acceptor.deliver(200 + peer, &hello);
        assert_eq!(r.penalize, 0);
        assert_eq!(
            r.frames.is_empty(),
            peer >= MAX_PENDING_OPENS as u64,
            "Hello {peer} answered beyond the bound, or refused within it"
        );
    }
    assert_eq!(p.acceptor.pending_opens().1, MAX_PENDING_OPENS);
    // A Hello whose peer vanished does not hold its slot forever.
    p.acceptor.set_pending_open_ttl(std::time::Duration::ZERO);
    p.funder.set_pending_open_ttl(std::time::Duration::ZERO);
    assert_eq!(p.acceptor.pending_opens(), (0, 0));
    assert_eq!(p.funder.pending_opens(), (0, 0));
    p.acceptor
        .set_pending_open_ttl(q21_core::channel::manager::PENDING_OPEN_TTL);
    session(&p.acceptor, 300, &id_of(300));
    assert!(!p.acceptor.deliver(300, &hello).frames.is_empty());
}

/// L6: the channels one peer holds with a node are bounded, on both sides.
#[test]
fn channels_per_peer_are_bounded() {
    use q21_core::channel::manager::MAX_CHANNELS_PER_PEER;
    let funder_seed = [0xa3u8; 32];
    let acceptor_seed = [0xa4u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("l6-per-peer");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = 4 * MIN_OUTPUT_VALUE;
    for _ in 0..MAX_CHANNELS_PER_PEER {
        let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
        p.queue.push_back((1, hello));
        p.pump();
        // Funded and open: unfunded channels have a budget of their own.
        for _ in 0..DEPTH {
            chain.lock().unwrap().mine(&[]);
        }
        for (_, f) in drive(&p.funder, &chain) {
            p.queue.push_back((1, f));
        }
        for (_, f) in drive(&p.acceptor, &chain) {
            p.queue.push_back((0, f));
        }
        p.pump();
    }
    assert_eq!(p.funder.list().len(), MAX_CHANNELS_PER_PEER);
    assert_eq!(p.acceptor.list().len(), MAX_CHANNELS_PER_PEER);
    assert!(
        p.funder.open(A_PEER, capacity, None, None).is_err(),
        "one channel too many with this peer"
    );
    // A Hello arriving from that same peer is not answered by the acceptor.
    let elsewhere = one_manager([0xa5u8; 32], wallet, chain, &dir.join("elsewhere"));
    session(&elsewhere, A_PEER, &p.acceptor.node_id());
    let hello = elsewhere.open(A_PEER, capacity, None, None).unwrap();
    let r = p.acceptor.deliver(F_PEER, &hello);
    assert_eq!(r.penalize, 0);
    assert!(r.frames.is_empty(), "a ninth channel with the same peer");
    assert_eq!(p.acceptor.pending_opens().1, 0);
    // Another peer is still served.
    session(&p.acceptor, F_PEER + 50, &elsewhere.node_id());
    assert!(!p.acceptor.deliver(F_PEER + 50, &hello).frames.is_empty());
}

/// A channel opened before such wallets were refused: its agreed payout is a
/// wallet address the close would pay as an output it cannot spend. The
/// node neither proposes nor signs a cooperative close; it closes alone,
/// and its share then goes to the identity address (red-team campaign 6,
/// round 5).
#[test]
fn a_wallet_off_the_channel_scheme_closes_only_alone() {
    let (funder_seed, acceptor_seed) = ([0x71u8; 32], [0x72u8; 32]);
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("off-scheme-close");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    // The wallet turns out to be off the channel scheme (as after an
    // upgrade): no cooperative close, either way, and no addition.
    p.funder
        .refuse_opens("payment channels need a wallet on ML-DSA-87");
    let err = p.funder.close(cid).unwrap_err();
    assert!(err.contains("cooperative close"), "{err}");
    assert!(p.funder.splice(cid, MIN_OUTPUT_VALUE).is_err());
    let close = p.acceptor.close(cid).unwrap().expect("a close frame");
    let r = p.funder.deliver(A_PEER, &close);
    assert!(r.frames.is_empty(), "a refusing node signed a close");
    assert_eq!(r.penalize, 0);
    // Closing alone still works.
    assert!(p.funder.force_close(cid).is_ok());
}

/// A wallet whose addresses are not of the channel scheme would be paid, by
/// every close, an output none of its keys can spend: such a node neither
/// opens nor accepts a channel, and says why.
#[test]
fn a_wallet_off_the_channel_scheme_neither_opens_nor_accepts() {
    let (funder_seed, acceptor_seed) = ([0x61u8; 32], [0x62u8; 32]);
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("off-scheme");
    let p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = 4 * MIN_OUTPUT_VALUE;
    p.funder
        .refuse_opens("payment channels need a wallet on ML-DSA-87");
    let err = p.funder.open(A_PEER, capacity, None, None).unwrap_err();
    assert!(err.contains("need a wallet on"), "{err}");
    // The acceptor side: a Hello is not answered and nothing is pending.
    let other = one_manager([0x63u8; 32], wallet, chain, &dir.join("other"));
    session(&other, A_PEER, &p.acceptor.node_id());
    let hello = other.open(A_PEER, capacity, None, None).unwrap();
    p.acceptor
        .refuse_opens("payment channels need a wallet on ML-DSA-87");
    let r = p.acceptor.deliver(F_PEER, &hello);
    assert_eq!(r.penalize, 0);
    assert!(r.frames.is_empty(), "a refusing node answered a Hello");
    assert_eq!(p.acceptor.pending_opens().1, 0);
}

// --- Startup rescan: what confirmed while a node was down ---------------------

/// Restarts a manager from `dir` with `hooks` and runs its startup rescan
/// against the shared chain, as the node does before it connects to anyone.
pub(crate) fn restart_and_rescan(
    seed: [u8; 32],
    dir: &std::path::Path,
    hooks: Hooks,
    chain: &Arc<Mutex<SharedChain>>,
) -> ChannelManager {
    let mgr = new_manager(NET, RATE, seed, dir.to_path_buf(), DELAY, DEPTH, hooks);
    let tip = chain.lock().unwrap().height();
    let c1 = chain.clone();
    let txs_at = move |h: u64| c1.lock().unwrap().chain.block_at(h).map(|b| b.transactions);
    let c2 = chain.clone();
    let depth_of = move |op: &OutPoint| chain_depth(&c2, op);
    mgr.rescan(tip, &txs_at, &depth_of);
    mgr
}

/// The policy (to_local) output of a commitment.
pub(crate) fn to_local_of(tx: &Transaction) -> OutPoint {
    let i = tx
        .outputs
        .iter()
        .position(|o| o.scheme == SchemeId::Policy)
        .expect("a to_local output");
    OutPoint {
        txid: tx.txid(),
        index: i as u32,
    }
}

/// Whether some transaction in the chain's last `back` blocks spends `op`,
/// and the output it pays first.
pub(crate) fn spender_of(
    chain: &Arc<Mutex<SharedChain>>,
    op: &OutPoint,
    back: u64,
) -> Option<TxOut> {
    let c = chain.lock().unwrap();
    let tip = c.chain.height();
    (tip.saturating_sub(back)..=tip).find_map(|h| {
        c.chain.block_at(h).and_then(|b| {
            b.transactions
                .iter()
                .find(|t| t.inputs.iter().any(|i| i.prev_out == *op))
                .map(|t| t.outputs[0])
        })
    })
}

/// The victim's node is stopped when the cheater's revoked commitment
/// confirms. It restarts before the to-self delay: the startup rescan finds
/// the spend in the blocks it missed and the penalty confirms, the cheater
/// keeping nothing of its to_local.
#[test]
#[cfg(feature = "audit")]
fn an_offline_victim_punishes_a_revoked_commitment_on_restart() {
    let funder_seed = [0xb1u8; 32];
    let acceptor_seed = [0xb2u8; 32];
    let (mut p, _wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "rescan-offline-victim");
    for amt in [700_000u64, 700_000, 700_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
    // The victim stops; the cheater's revoked commitment confirms, and a few
    // blocks follow, fewer than the delay.
    let Pair { acceptor, .. } = p;
    drop(acceptor);
    let committed_at = {
        let mut c = chain.lock().unwrap();
        c.mine(std::slice::from_ref(&revoked));
        let h = c.height();
        for _ in 0..4 {
            c.mine(&[]);
        }
        h
    };
    let sweep = Hash256([0x7du8; 32]);
    let victim = restart_and_rescan(
        acceptor_seed,
        &dir.join("acceptor"),
        acceptor_hooks(chain.clone(), sweep),
        &chain,
    );
    assert!(chain.lock().unwrap().height() < committed_at + u64::from(DELAY));
    // Penalty and claim went out at the tip of the rescan: both credited.
    assert_victim_made_whole(&chain, &revoked, sweep);
    catch_up(&victim, &chain, committed_at + 5);
    bury(&[&victim], &chain);
    assert_eq!(victim.info(cid).unwrap().phase, Phase::Closed);
}

/// A node killed after broadcasting a penalty, before it confirmed, lost it
/// with its mempool. On restart the rescan rebuilds and broadcasts it, and it
/// confirms.
#[test]
#[cfg(feature = "audit")]
fn a_penalty_lost_in_a_crash_is_broadcast_again_on_restart() {
    let funder_seed = [0xb3u8; 32];
    let acceptor_seed = [0xb4u8; 32];
    let (mut p, _wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "rescan-lost-penalty");
    for amt in [500_000u64, 500_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
    let Pair { acceptor, .. } = p;
    drop(acceptor);
    // The victim sees the revoked commitment and broadcasts a penalty that
    // never confirms, then is killed.
    let (victim, sent) = relaying_manager(acceptor_seed, &dir.join("acceptor"), Hash256([1; 32]));
    let h = {
        let mut c = chain.lock().unwrap();
        c.mine(std::slice::from_ref(&revoked));
        c.height()
    };
    victim.on_connected_block(std::slice::from_ref(&revoked), h, &|_| None);
    assert_eq!(
        sent.lock().unwrap().len(),
        2,
        "the penalty and the claim went out"
    );
    drop(victim);
    chain.lock().unwrap().mine(&[]);
    let sweep = Hash256([0x7eu8; 32]);
    let victim = restart_and_rescan(
        acceptor_seed,
        &dir.join("acceptor"),
        acceptor_hooks(chain.clone(), sweep),
        &chain,
    );
    assert_victim_made_whole(&chain, &revoked, sweep);
    catch_up(&victim, &chain, h + 2);
    bury(&[&victim], &chain);
    assert_eq!(victim.info(cid).unwrap().phase, Phase::Closed);
}

/// A cooperative close confirms while one side is down — the side that only
/// signed it, or the closer, killed before it confirmed. On restart either
/// ends closed, its payout credited on chain.
#[test]
fn a_close_confirmed_while_down_settles_on_restart() {
    for closer_down in [false, true] {
        let funder_seed = [0xb5u8; 32];
        let acceptor_seed = [0xb6u8; 32];
        let tag = format!("rescan-close-{closer_down}");
        let (mut p, wallet, chain, dir, cid, capacity) =
            open_channel(funder_seed, acceptor_seed, &tag);
        let m = p.funder.pay(cid, 450_000).unwrap();
        p.queue.push_back((1, m));
        p.pump();
        // The close is signed by both; the funder's hook mines it at once.
        let close = p.funder.close(cid).unwrap().expect("a close frame");
        p.queue.push_back((1, close));
        p.pump();
        chain.lock().unwrap().mine(&[]);
        assert_eq!(held(&chain, ACCEPTOR_PAYOUT), 450_000);
        assert_eq!(held(&chain, FUNDER_PAYOUT), capacity - 450_000 - CLOSE_FEE);
        // Neither manager saw the confirming block; the one that was down
        // restarts.
        let Pair {
            funder, acceptor, ..
        } = p;
        drop(funder);
        drop(acceptor);
        let back = if closer_down {
            restart_and_rescan(
                funder_seed,
                &dir.join("funder"),
                funder_hooks(wallet, chain.clone()),
                &chain,
            )
        } else {
            restart_and_rescan(
                acceptor_seed,
                &dir.join("acceptor"),
                acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
                &chain,
            )
        };
        assert_eq!(
            back.info(cid).unwrap().phase,
            Phase::Closed,
            "closer_down={closer_down}"
        );
    }
}

/// The closer killed after the close was signed by both, before it confirmed,
/// with its mempool lost: on restart the close, rebuilt from the journal, is
/// broadcast again and confirms.
#[test]
fn an_unconfirmed_close_is_broadcast_again_on_restart() {
    let funder_seed = [0xb7u8; 32];
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel(funder_seed, [0xb8u8; 32], "rescan-close-lost");
    let m = p.funder.pay(cid, 300_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    // The funder restarts with broadcasts that go nowhere: its close never
    // reaches a block.
    let (lost, _sent) = relaying_manager(funder_seed, &dir.join("funder"), Hash256([2; 32]));
    p.funder = lost;
    reconnect(&mut p);
    let close = p.funder.close(cid).unwrap().expect("a close frame");
    let signed = p.acceptor.deliver(F_PEER, &close);
    assert_eq!(signed.penalize, 0);
    for f in signed.frames {
        assert_eq!(p.funder.deliver(A_PEER, &f).penalize, 0);
    }
    assert_eq!(
        held(&chain, ACCEPTOR_PAYOUT),
        0,
        "the close did not confirm"
    );
    let Pair { funder, .. } = p;
    drop(funder);
    let back = restart_and_rescan(
        funder_seed,
        &dir.join("funder"),
        funder_hooks(wallet, chain.clone()),
        &chain,
    );
    assert_eq!(
        held(&chain, ACCEPTOR_PAYOUT),
        300_000,
        "the close confirmed"
    );
    assert_eq!(held(&chain, FUNDER_PAYOUT), capacity - 300_000 - CLOSE_FEE);
    drive(&back, &chain);
    bury(&[&back], &chain);
    assert_eq!(back.info(cid).unwrap().phase, Phase::Closed);
}

/// Our own commitment confirmed and the node went down: on restart past the
/// delay, the rescan schedules the delayed sweep and it is broadcast at once.
#[test]
fn our_commitment_confirmed_while_down_is_swept_on_restart() {
    let funder_seed = [0xb9u8; 32];
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, [0xbau8; 32], "rescan-own-commitment");
    let m = p.funder.pay(cid, 800_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    let commitment = p.funder.force_close(cid).unwrap();
    let Pair { funder, .. } = p;
    drop(funder);
    for _ in 0..DELAY {
        chain.lock().unwrap().mine(&[]);
    }
    let before = held(&chain, FUNDER_PAYOUT);
    let back = restart_and_rescan(
        funder_seed,
        &dir.join("funder"),
        funder_hooks(wallet, chain.clone()),
        &chain,
    );
    let swept = held(&chain, FUNDER_PAYOUT) - before;
    let to_local = commitment.outputs[to_local_of(&commitment).index as usize]
        .value
        .units();
    assert_eq!(swept, to_local - CLOSE_FEE, "the delayed sweep confirmed");
    drive(&back, &chain);
    bury(&[&back], &chain);
    assert_eq!(back.info(cid).unwrap().phase, Phase::Closed);
}

/// Our own commitment confirms, but it was a revoked one (a journal restored
/// from an old copy), and the counterparty's penalty takes its to_local before
/// the delay. The channel settles instead of waiting forever for a sweep that
/// can never confirm — and no sweep is attempted, live or in a startup rescan.
#[test]
#[cfg(feature = "audit")]
fn a_to_local_taken_by_a_penalty_settles_our_side() {
    let funder_seed = [0xbbu8; 32];
    let (mut p, _wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, [0xbcu8; 32], "taken-to-local");
    for amt in [600_000u64, 600_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
    // The commitment confirms and the acceptor's penalty follows (its hook
    // mines it at once).
    let h = {
        let mut c = chain.lock().unwrap();
        c.mine(std::slice::from_ref(&revoked));
        c.height()
    };
    p.acceptor
        .on_funding_spend(cid, &revoked)
        .expect("the acceptor punishes");
    // Its penalty and its claim, each mined at once in a block of its own.
    let penalty_block = chain
        .lock()
        .unwrap()
        .chain
        .block_at(h + 1)
        .unwrap()
        .transactions;
    let claim_block = chain
        .lock()
        .unwrap()
        .chain
        .block_at(h + 2)
        .unwrap()
        .transactions;
    for _ in 0..DELAY {
        chain.lock().unwrap().mine(&[]);
    }
    let Pair { funder, .. } = p;
    drop(funder);
    // A copy of the funder's journals for the rescan variant below.
    let copy = dir.join("funder-copy");
    std::fs::create_dir_all(&copy).unwrap();
    for e in std::fs::read_dir(dir.join("funder")).unwrap().flatten() {
        std::fs::copy(e.path(), copy.join(e.file_name())).unwrap();
    }
    // Live: the funder sees its commitment, then the penalty, then the delay.
    let (live, sent) = relaying_manager(funder_seed, &dir.join("funder"), Hash256([3; 32]));
    live.on_connected_block(std::slice::from_ref(&revoked), h, &|_| None);
    live.on_connected_block(&penalty_block, h + 1, &|_| None);
    live.on_connected_block(&claim_block, h + 2, &|_| None);
    for k in 3..=u64::from(DELAY) + 2 {
        live.on_connected_block(&[], h + k, &|_| None);
    }
    assert_eq!(live.info(cid).unwrap().phase, Phase::Closed);
    assert!(sent.lock().unwrap().is_empty(), "a sweep of a spent output");
    drop(live);
    // And through a startup rescan of the same blocks.
    let (back, sent) = relaying_manager(funder_seed, &copy, Hash256([3; 32]));
    assert_eq!(back.info(cid).unwrap().phase, Phase::Open);
    let tip = chain.lock().unwrap().height();
    let c1 = chain.clone();
    let txs_at = move |h: u64| c1.lock().unwrap().chain.block_at(h).map(|b| b.transactions);
    let c2 = chain.clone();
    back.rescan(tip, &txs_at, &move |op: &OutPoint| chain_depth(&c2, op));
    assert!(sent.lock().unwrap().is_empty());
    assert_eq!(back.info(cid).unwrap().phase, Phase::Closed);
}

// --- Funding: broadcast only once the funder can get its capacity back -------

/// The funder signs the funding transaction when the acceptor accepts, but
/// broadcasts it only once it holds the acceptor's signature over its first
/// commitment; a replayed Accept funds nothing a second time.
#[test]
fn funding_is_broadcast_only_after_funding_signed_and_only_once() {
    let funder_seed = [0xc5u8; 32];
    let acceptor_seed = [0xc6u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("funding-order");
    std::fs::create_dir_all(dir.join("f")).unwrap();
    std::fs::create_dir_all(dir.join("a")).unwrap();
    let built = Arc::new(Mutex::new(0usize));
    let sent: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
    let real = funder_hooks(wallet, chain.clone());
    let (b1, s1) = (built.clone(), sent.clone());
    let fund = real.fund;
    let funder = new_manager(
        NET,
        RATE,
        funder_seed,
        dir.join("f"),
        DELAY,
        DEPTH,
        Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(move |cid, out| {
                *b1.lock().unwrap() += 1;
                fund(cid, out)
            }),
            broadcast: Box::new(move |tx| {
                s1.lock().unwrap().push(tx.clone());
                Ok(())
            }),
            sweep_address: real.sweep_address,
            payout_address: real.payout_address,
            reserve: real.reserve,
        },
    );
    let acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("a"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain, Hash256([0x5e; 32])),
    );
    let one = |r: q21_core::channel::manager::Reaction| -> Vec<u8> {
        assert_eq!(r.penalize, 0);
        assert_eq!(r.frames.len(), 1);
        r.frames.into_iter().next().unwrap()
    };
    session(&funder, A_PEER, &acceptor.node_id());
    session(&acceptor, F_PEER, &funder.node_id());
    let hello = funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    let hello_back = one(acceptor.deliver(F_PEER, &hello));
    let open = one(funder.deliver(A_PEER, &hello_back));
    let accept = one(acceptor.deliver(F_PEER, &open));
    let funding = one(funder.deliver(A_PEER, &accept));
    assert_eq!(*built.lock().unwrap(), 1);
    assert!(
        sent.lock().unwrap().is_empty(),
        "funding broadcast before FundingSigned"
    );
    // The same Accept again: the same Funding, signed anew, nothing built or
    // sent. The acceptor takes it in place of the first.
    let again = one(funder.deliver(A_PEER, &accept));
    assert_ne!(again, funding);
    assert_eq!(*built.lock().unwrap(), 1, "a replayed Accept funded again");
    assert!(sent.lock().unwrap().is_empty());
    let signed = one(acceptor.deliver(F_PEER, &again));
    let r = funder.deliver(A_PEER, &signed);
    assert_eq!(r.penalize, 0);
    let first = {
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "the funding goes out after FundingSigned");
        sent[0].clone()
    };
    let cid = funder.list()[0].channel_id;
    assert_eq!(
        Some(first.txid()),
        funder.info(cid).and_then(|i| i.funding).map(|o| o.txid)
    );
    // Killed before the funding confirmed, its mempool lost: the restarted
    // funder broadcasts it again from its journal.
    drop(funder);
    let (back, again) = relaying_manager(funder_seed, &dir.join("f"), Hash256([4; 32]));
    back.rescan(500, &|_| None, &|_| None);
    assert_eq!(again.lock().unwrap().len(), 1);
    assert_eq!(again.lock().unwrap()[0], first);
    // Not one block could be read: the rescan says so, it does not pass over
    // them in silence (C4-1).
    assert!(back.rescan_unread() > 0, "unread blocks passed in silence");
}

/// The acceptor opens a channel only on its real funding output: the 2-of-2
/// policy for the whole capacity. An outpoint names one output forever, so a
/// Funding that names any other — an existing coin, chosen by a stranger to
/// hold one of the bounded unfunded slots for good — is final: the channel is
/// forgotten at once, its journal deleted, as soon as a block shows it.
#[test]
fn a_channel_named_on_another_output_is_forgotten_at_once() {
    let funder_seed = [0xc7u8; 32];
    let acceptor_seed = [0xc8u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("fake-funding");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet,
        chain,
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = 4 * MIN_OUTPUT_VALUE * 10;
    let journal_of = |cid: Hash256| dir.join("acceptor").join(format!("{}.jrnl", cid.to_hex()));
    let open_one = |p: &mut Pair| -> Hash256 {
        let before: Vec<Hash256> = p.acceptor.list().iter().map(|c| c.channel_id).collect();
        let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
        p.queue.push_back((1, hello));
        p.pump();
        let new = p
            .acceptor
            .list()
            .into_iter()
            .find(|c| !before.contains(&c.channel_id))
            .expect("a new channel");
        assert!(
            new.funding.is_some(),
            "the acceptor learned the funding outpoint"
        );
        new.channel_id
    };
    let wrongs = |real: TxOut| {
        [
            // An ordinary key output of the right value.
            TxOut {
                scheme: SchemeId::MlDsa87,
                ..real
            },
            // The right policy, too little.
            TxOut {
                value: Amount::from_units(capacity - 1),
                ..real
            },
            // Another policy.
            TxOut {
                pubkey_hash: Hash256([0x42; 32]),
                ..real
            },
        ]
    };
    for k in 0..3 {
        let cid = open_one(&mut p);
        let real = TxOut {
            value: Amount::from_units(capacity),
            ..p.funder_funding_output(cid)
        };
        let out = wrongs(real)[k];
        assert!(journal_of(cid).exists());
        p.acceptor.on_connected_block(&[], 900, &|_| Some((1, out)));
        assert!(p.acceptor.info(cid).is_none(), "forgotten at once");
        assert!(!journal_of(cid).exists(), "its journal deleted");
    }
    let cid = open_one(&mut p);
    let real = TxOut {
        value: Amount::from_units(capacity),
        ..p.funder_funding_output(cid)
    };
    // The real output, confirmed after the acceptor signed it (at tip 900,
    // the last block it saw): an honest funding goes out only once
    // FundingSigned is in, and one already on chain when signed is an older
    // output named again (campaign 14, B-T3-1-1).
    p.acceptor
        .on_connected_block(&[], 950, &|_| Some((50, real)));
    assert_eq!(p.acceptor.info(cid).unwrap().phase, Phase::Open);
}

/// A session authenticated as another node gets nothing acted on — not even
/// a Close — whatever it claims, and a reestablish captured from one session,
/// replayed in another (even one authenticated as the counterparty, after a
/// restart), binds nothing: its proof covers the session it was made for.
#[test]
fn only_the_counterpartys_session_is_heard_and_a_reestablish_is_good_for_one_session() {
    let funder_seed = [0xedu8; 32];
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, [0xeeu8; 32], "auth-session");
    const IMPOSTOR: u64 = 66;
    let impostor = "cd".repeat(32);
    // The impostor's session claims, as its legacy id, what the acceptor's
    // would: a channel bound to a node id gives that no weight.
    let legacy = "00".repeat(16);
    assert!(p
        .funder
        .session_with(IMPOSTOR, &impostor, &legacy, next_binding())
        .is_empty());
    let close = [
        cid.as_bytes().as_slice(),
        &[0u8],
        &q21_core::channel::Message::Close {
            fee: 20_000,
            seq: 1,
            signature: vec![0; q21_core::channel::keys::CHANNEL_SCHEME.sig_len()],
        }
        .encode(),
    ]
    .concat();
    let r = p.funder.deliver(IMPOSTOR, &close);
    assert_eq!(r.penalize, 0);
    assert!(r.frames.is_empty());
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Open);
    assert_eq!(p.funder.peer_of(cid), Some(A_PEER));

    // A real reconnect: capture the acceptor's reestablish, and let the
    // exchange complete.
    let mut captured = None;
    let binding = next_binding();
    let (fid, aid) = (p.funder.node_id(), p.acceptor.node_id());
    let mut queue: VecDeque<(u64, Vec<u8>)> = p
        .funder
        .session_with(A_PEER, &aid, "", binding)
        .into_iter()
        .map(|f| (1, f))
        .chain(
            p.acceptor
                .session_with(F_PEER, &fid, "", binding)
                .into_iter()
                .map(|f| (0, f)),
        )
        .collect();
    while let Some((to, frame)) = queue.pop_front() {
        let r = if to == 1 {
            p.acceptor.deliver(F_PEER, &frame)
        } else {
            if frame[32] == 0 && captured.is_none() && frame.len() > 1000 {
                captured = Some(frame.clone());
            }
            p.funder.deliver(A_PEER, &frame)
        };
        assert_eq!(r.penalize, 0);
        queue.extend(r.frames.into_iter().map(|f| (1 - to, f)));
    }
    let captured = captured.expect("the acceptor's reestablish");
    // Replayed in the impostor's session: ignored, nothing rebound.
    let r = p.funder.deliver(IMPOSTOR, &captured);
    assert!(r.frames.is_empty());
    assert_eq!(p.funder.peer_of(cid), Some(A_PEER));
    // Replayed after the funder's restart, in a new session authenticated as
    // the acceptor: its proof covers the old session's binding, not this one.
    p.reload_funder(funder_seed, wallet, chain, &dir);
    let _ = session(&p.funder, A_PEER, &aid);
    let r = p.funder.deliver(A_PEER, &captured);
    assert_eq!(r.penalize, 0);
    assert!(r.frames.is_empty());
    assert_ne!(p.funder.peer_of(cid), Some(A_PEER));
    assert!(p.funder.pay(cid, 1).is_err(), "not resynchronized");
}

// --- Hello spam -------------------------------------------------------------

/// Hellos that never lead to a channel spend nothing persistent: no key index
/// and no wallet address each. A flood of them used to push a real channel's
/// key index past the reload search, losing the channel at the next restart;
/// the index is now derived, journaled, and found directly.
#[test]
fn hello_spam_spends_nothing_and_a_real_channel_still_reloads() {
    let funder_seed = [0xd5u8; 32];
    let acceptor_seed = [0xd6u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("hello-spam");
    std::fs::create_dir_all(dir.join("a")).unwrap();
    let addresses = Arc::new(Mutex::new(0usize));
    let counted = |chain: Arc<Mutex<SharedChain>>| {
        let n = addresses.clone();
        let mut h = acceptor_hooks(chain, Hash256([0x5e; 32]));
        h.payout_address = Box::new(move || {
            *n.lock().unwrap() += 1;
            ACCEPTOR_PAYOUT
        });
        h
    };
    let acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("a"),
        DELAY,
        DEPTH,
        counted(chain.clone()),
    );
    acceptor.set_pending_open_ttl(std::time::Duration::ZERO);
    let spammer = one_manager([0xd7u8; 32], wallet.clone(), chain.clone(), &dir.join("s"));
    session(&spammer, 1, &acceptor.node_id());
    let hello = spammer
        .open(1, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    for conn in 0..1_200u64 {
        // Each a node of its own, on a connection that then goes away.
        session(&acceptor, 10_000 + conn, &id_of(10_000 + conn));
        let r = acceptor.deliver(10_000 + conn, &hello);
        assert_eq!(r.penalize, 0);
        acceptor.on_session_closed(10_000 + conn);
    }
    assert_eq!(
        *addresses.lock().unwrap(),
        1,
        "one spare address, offered again"
    );
    acceptor.set_pending_open_ttl(q21_core::channel::manager::PENDING_OPEN_TTL);

    // A real channel after the flood.
    let funder = one_manager(funder_seed, wallet, chain.clone(), &dir.join("f"));
    let mut p = Pair {
        funder,
        acceptor,
        queue: VecDeque::new(),
    };
    p.reconnect();
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    assert!(p.acceptor.info(cid).is_some());
    let Pair { acceptor, .. } = p;
    drop(acceptor);
    let back = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("a"),
        DELAY,
        DEPTH,
        counted(chain),
    );
    assert!(
        back.info(cid).is_some(),
        "the channel reloads after the flood"
    );
}

/// Opens in progress are bounded per announced identity too, whatever the
/// number of connections it comes on.
#[test]
fn pending_opens_are_bounded_per_identity() {
    use q21_core::channel::manager::MAX_PENDING_PER_IDENTITY;
    let (wallet, chain) = setup([0xd8u8; 32]);
    let dir = tmpdir("hello-identity");
    let acceptor = one_manager([0xd9u8; 32], wallet.clone(), chain.clone(), &dir.join("a"));
    let spammer = one_manager([0xdau8; 32], wallet, chain, &dir.join("s"));
    session(&spammer, 1, &acceptor.node_id());
    let hello = spammer
        .open(1, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    for conn in 0..(MAX_PENDING_PER_IDENTITY as u64 + 3) {
        // The same node over many connections: its sessions all
        // authenticate the one node id.
        session(&acceptor, 50 + conn, &spammer.node_id());
        let r = acceptor.deliver(50 + conn, &hello);
        assert_eq!(r.penalize, 0);
        assert_eq!(
            r.frames.is_empty(),
            conn >= MAX_PENDING_PER_IDENTITY as u64,
            "connection {conn}"
        );
    }
    assert_eq!(acceptor.pending_opens().1, MAX_PENDING_PER_IDENTITY);
}

// --- Unfunded channels ------------------------------------------------------

/// A channel whose funding never comes is forgotten after a while, its
/// journal deleted, when nothing of ours is at stake: on the acceptor's side,
/// and on the funder's before it ever broadcast the funding. A funder that
/// did broadcast keeps it.
#[test]
fn unfunded_channels_expire_when_nothing_is_at_stake() {
    let funder_seed = [0xdbu8; 32];
    let acceptor_seed = [0xdcu8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("unfunded-expiry");
    let p = managers(
        funder_seed,
        acceptor_seed,
        wallet,
        chain,
        Hash256([0x5e; 32]),
        &dir,
    );
    let one = |r: q21_core::channel::manager::Reaction| -> Vec<u8> {
        assert_eq!(r.penalize, 0);
        r.frames.into_iter().next().expect("a frame")
    };
    // Opened as far as the acceptor's Accept; the funder never answers.
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    let hello_back = one(p.acceptor.deliver(F_PEER, &hello));
    let open = one(p.funder.deliver(A_PEER, &hello_back));
    let _accept = one(p.acceptor.deliver(F_PEER, &open));
    let cid = p.acceptor.list()[0].channel_id;
    let journals = |side: &str| {
        std::fs::read_dir(dir.join(side))
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "jrnl"))
            .count()
    };
    assert_eq!((journals("acceptor"), journals("funder")), (1, 1));
    // Not yet expired.
    p.acceptor.on_connected_block(&[], 900, &|_| None);
    assert!(p.acceptor.info(cid).is_some());
    // Expired: forgotten on both sides, journals gone.
    p.acceptor.set_unfunded_ttl(std::time::Duration::ZERO);
    p.funder.set_unfunded_ttl(std::time::Duration::ZERO);
    p.acceptor.on_connected_block(&[], 901, &|_| None);
    p.funder.on_connected_block(&[], 901, &|_| None);
    assert!(p.acceptor.info(cid).is_none());
    assert!(p.funder.info(cid).is_none());
    assert_eq!((journals("acceptor"), journals("funder")), (0, 0));
}

/// An opening the peer never answered to the end is given up at the holder's
/// request: before its Accept, and before its signature over our first
/// commitment, the funding has not left. The coins held for it are free
/// again, an answer that comes later funds nothing and is no misconduct, and
/// the next opening goes through. Once that signature is in, the funding is
/// out: nothing is given up any more.
#[test]
fn an_opening_never_answered_is_given_up_and_frees_its_coins() {
    let funder_seed = [0xc5u8; 32];
    let acceptor_seed = [0xc6u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("give-up");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5f; 32]),
        &dir,
    );
    p.reconnect();
    p.pump();
    let one = |r: q21_core::channel::manager::Reaction| -> Vec<u8> {
        assert_eq!(r.penalize, 0);
        r.frames.into_iter().next().expect("a frame")
    };
    let height = || chain.lock().unwrap().chain.height();
    let held = || {
        let (c, w) = (chain.lock().unwrap(), wallet.lock().unwrap());
        c.chain.utxo.iter().filter(|(o, _)| w.is_locked(o)).count()
    };
    let kept = || {
        std::fs::read_dir(dir.join("funder"))
            .unwrap()
            .flatten()
            .filter(|e| {
                e.path()
                    .extension()
                    .is_some_and(|x| x == "jrnl" || x == "peer")
            })
            .count()
    };
    let capacity = 4 * MIN_OUTPUT_VALUE * 10;
    let start = height();
    for answered in [false, true] {
        let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
        let hello_back = one(p.acceptor.deliver(F_PEER, &hello));
        let open = one(p.funder.deliver(A_PEER, &hello_back));
        let cid = p.funder.list()[0].channel_id;
        let accept = one(p.acceptor.deliver(F_PEER, &open));
        // The answer that comes too late: its Accept, or its signature.
        let late = if answered {
            let funding = one(p.funder.deliver(A_PEER, &accept));
            assert!(held() > 0, "the coins of the funding are not held");
            one(p.acceptor.deliver(F_PEER, &funding))
        } else {
            accept
        };
        assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Opening);
        // The other side has no such opening to give up.
        assert!(!p.acceptor.give_up_opening(cid));
        assert!(p.acceptor.info(cid).is_some());
        assert!(p.funder.give_up_opening(cid));
        assert!(p.funder.info(cid).is_none());
        assert_eq!((held(), kept()), (0, 0), "answered: {answered}");
        let r = p.funder.deliver(A_PEER, &late);
        assert_eq!(r.penalize, 0, "a late answer is misconduct");
        assert!(r.frames.is_empty(), "a late answer is followed");
        assert!(p.funder.list().is_empty());
        assert_eq!((held(), height()), (0, start), "a late answer funds it");
        assert!(!p.funder.give_up_opening(cid), "given up twice");
    }
    // The next opening goes through, and nothing gives it up.
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    assert!(height() > start, "the funding did not leave");
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Funded);
    assert!(!p.funder.give_up_opening(cid));
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Funded);
}

/// A funder that broadcast its funding keeps the channel, however long the
/// funding takes: its commitment is how the capacity comes back.
#[test]
fn a_broadcast_funding_is_never_forgotten() {
    let funder_seed = [0xddu8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("unfunded-kept");
    std::fs::create_dir_all(dir.join("funder")).unwrap();
    std::fs::create_dir_all(dir.join("acceptor")).unwrap();
    let acceptor = new_manager(
        NET,
        RATE,
        [0xdeu8; 32],
        dir.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
    );
    // Broadcasts go nowhere: the funding never confirms.
    let funder = new_manager(
        NET,
        RATE,
        funder_seed,
        dir.join("funder"),
        DELAY,
        DEPTH,
        Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            broadcast: Box::new(|_| Ok(())),
            ..funder_hooks(wallet, chain)
        },
    );
    let mut p = Pair {
        funder,
        acceptor,
        queue: VecDeque::new(),
    };
    p.reconnect();
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Funded);
    p.funder.set_unfunded_ttl(std::time::Duration::ZERO);
    p.funder.on_connected_block(&[], 901, &|_| None);
    assert!(
        p.funder.info(cid).is_some(),
        "a broadcast funding was forgotten"
    );
}

/// The channels waiting for their funding are bounded across all peers.
#[test]
fn unfunded_channels_are_bounded() {
    use q21_core::channel::manager::MAX_UNFUNDED_CHANNELS;
    let (wallet, chain) = setup([0xdfu8; 32]);
    let dir = tmpdir("unfunded-cap");
    let acceptor = one_manager([0xe0u8; 32], wallet.clone(), chain.clone(), &dir.join("a"));
    // Five spammers, each on its own connections, so neither the bound on
    // the opens each funds nor its bound on channels with one peer — the
    // acceptor, as each spammer's sessions authenticate it — stops them
    // first.
    let spammers: Vec<ChannelManager> = (0..5u8)
        .map(|i| {
            one_manager(
                [0xf0 + i; 32],
                wallet.clone(),
                chain.clone(),
                &dir.join(format!("s{i}")),
            )
        })
        .collect();
    let mut opened = 0;
    for k in 0..(MAX_UNFUNDED_CHANNELS as u64 + 3) {
        let spammer = &spammers[(k % 5) as usize];
        // Each connection a node of its own, as far as the acceptor knows.
        session(spammer, k, &acceptor.node_id());
        session(&acceptor, 1_000 + k, &id_of(1_000 + k));
        let hello = spammer.open(k, 4 * MIN_OUTPUT_VALUE * 10, None, None);
        let Ok(hello) = hello else { break };
        let r = acceptor.deliver(1_000 + k, &hello);
        let Some(back) = r.frames.into_iter().next() else {
            continue;
        };
        let r = spammer.deliver(k, &back);
        if let Some(open) = r.frames.into_iter().next() {
            if !acceptor.deliver(1_000 + k, &open).frames.is_empty() {
                opened += 1;
            }
        }
    }
    assert_eq!(opened, MAX_UNFUNDED_CHANNELS);
    assert_eq!(acceptor.list().len(), MAX_UNFUNDED_CHANNELS);
    // Channels others opened to us never block one we open.
    session(&acceptor, 9_999, &id_of(9_999));
    assert!(
        acceptor
            .open(9_999, 4 * MIN_OUTPUT_VALUE * 10, None, None)
            .is_ok(),
        "inbound unfunded channels block our own open"
    );
}

/// One peer — by its announced identity, over any number of connections —
/// holds only a few unfunded channels with us.
#[test]
fn unfunded_channels_are_budgeted_per_peer() {
    use q21_core::channel::manager::MAX_UNFUNDED_PER_PEER;
    let (wallet, chain) = setup([0xe5u8; 32]);
    let dir = tmpdir("unfunded-per-peer");
    let acceptor = one_manager([0xe6u8; 32], wallet.clone(), chain.clone(), &dir.join("a"));
    let spammer = one_manager([0xe7u8; 32], wallet, chain, &dir.join("s"));
    let mut opened = 0;
    for k in 0..8u64 {
        // One node, many connections: each session authenticates its id.
        session(&spammer, k, &acceptor.node_id());
        session(&acceptor, 1_000 + k, &spammer.node_id());
        let Ok(hello) = spammer.open(k, 4 * MIN_OUTPUT_VALUE * 10, None, None) else {
            break;
        };
        let r = acceptor.deliver(1_000 + k, &hello);
        let Some(back) = r.frames.into_iter().next() else {
            continue;
        };
        let r = spammer.deliver(k, &back);
        if let Some(open) = r.frames.into_iter().next() {
            if !acceptor.deliver(1_000 + k, &open).frames.is_empty() {
                opened += 1;
            }
        }
    }
    assert_eq!(opened, MAX_UNFUNDED_PER_PEER);
}

/// A channel we accepted whose Funding never came is forgotten after an
/// hour, not a day; one whose Funding came waits for its confirmation as
/// before.
#[test]
fn an_accepted_channel_without_its_funding_expires_within_the_hour() {
    use q21_core::channel::manager::{INBOUND_FUNDING_TTL, UNFUNDED_TTL};
    let funder_seed = [0xe8u8; 32];
    let acceptor_seed = [0xe9u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("inbound-ttl");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet,
        chain,
        Hash256([0x5e; 32]),
        &dir,
    );
    let one = |r: q21_core::channel::manager::Reaction| -> Vec<u8> {
        r.frames.into_iter().next().expect("a frame")
    };
    // Up to the acceptor's Accept: no Funding follows.
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    let back = one(p.acceptor.deliver(F_PEER, &hello));
    let open = one(p.funder.deliver(A_PEER, &back));
    let _accept = one(p.acceptor.deliver(F_PEER, &open));
    let waiting = p.acceptor.list()[0].channel_id;
    // A second, complete up to the Funding (never broadcast here).
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let funded = p
        .acceptor
        .list()
        .into_iter()
        .map(|c| c.channel_id)
        .find(|c| *c != waiting)
        .unwrap();
    assert!(p.acceptor.info(funded).unwrap().funding.is_some());
    // Both journals last written past the hour, inside the day.
    assert!(INBOUND_FUNDING_TTL * 2 < UNFUNDED_TTL);
    let then = std::time::SystemTime::now() - INBOUND_FUNDING_TTL * 2;
    for cid in [waiting, funded] {
        let path = dir.join("acceptor").join(format!("{}.jrnl", cid.to_hex()));
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(then)
            .unwrap();
    }
    p.acceptor.on_connected_block(&[], 900, &|_| None);
    assert!(p.acceptor.info(waiting).is_none(), "no Funding: forgotten");
    assert!(
        p.acceptor.info(funded).is_some(),
        "Funding in: still waiting"
    );
}

/// A cooperative close is settled only once buried to the funding depth. One
/// confirmation, then a reorganization: the channel was not forgotten, it
/// reloads after a restart, and settles when the close confirms again and is
/// buried.
#[test]
fn a_close_settles_only_once_buried_and_survives_a_reorganization() {
    let funder_seed = [0xc5u8; 32];
    let acceptor_seed = [0xc6u8; 32];
    let (mut p, _wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "settle-depth");
    let m = p.funder.pay(cid, 450_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    // Signed by both; the funder's hook mines it at once.
    let close = p.funder.close(cid).unwrap().expect("a close frame");
    p.queue.push_back((1, close));
    p.pump();
    let block = chain.lock().unwrap().last_txs.clone();
    let close_tx = block
        .iter()
        .find(|t| !t.is_coinbase())
        .expect("the close is mined")
        .clone();

    // One confirmation: not settled yet.
    drive(&p.acceptor, &chain);
    let phase = p.acceptor.info(cid).unwrap().phase;
    assert_ne!(phase, Phase::Closed, "closed at one confirmation");

    // A reorganization takes the close away, and the node restarts.
    {
        let mut c = chain.lock().unwrap();
        assert!(c.chain.disconnect());
    }
    p.acceptor.on_disconnected_block(&block);
    chain.lock().unwrap().mine(&[]);
    drop(p);
    let acceptor = restart_and_rescan(
        acceptor_seed,
        &dir.join("acceptor"),
        acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
        &chain,
    );
    let info = acceptor
        .info(cid)
        .expect("a channel whose close left the chain is reloaded");
    assert_ne!(info.phase, Phase::Closed);

    // The close confirms again, and settles once buried.
    chain.lock().unwrap().mine(std::slice::from_ref(&close_tx));
    drive(&acceptor, &chain);
    assert_ne!(acceptor.info(cid).unwrap().phase, Phase::Closed);
    for _ in 1..DEPTH {
        chain.lock().unwrap().mine(&[]);
        drive(&acceptor, &chain);
    }
    assert_eq!(acceptor.info(cid).unwrap().phase, Phase::Closed);
}

/// A penalty and the claim of the victim's own to_remote that confirmed,
/// then left the chain in a reorganization, are announced again: the channel
/// stays penalised, not closed, until both are buried.
#[test]
#[cfg(feature = "audit")]
fn a_reorganized_penalty_is_announced_again() {
    let funder_seed = [0xc7u8; 32];
    let acceptor_seed = [0xc8u8; 32];
    let (mut p, _wallet, _chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "settle-penalty");
    for amt in [700_000u64, 700_000] {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let state = p.funder.info(cid).unwrap().state_number;
    let revoked = p.funder.signed_commitment(cid, state - 1).unwrap();
    let (victim, sent) =
        relaying_manager(acceptor_seed, &dir.join("acceptor"), Hash256([0x7d; 32]));
    let no_depth = |_: &OutPoint| None;
    let h = 1_000u64;
    victim.on_connected_block(std::slice::from_ref(&revoked), h, &no_depth);
    let (penalty, claim) = {
        let sent = sent.lock().unwrap();
        (sent[0].clone(), sent[1].clone())
    };
    assert_eq!(penalty.inputs[0].prev_out, to_local_of(&revoked));

    // Both confirm: penalised, not yet closed.
    let both = [penalty.clone(), claim.clone()];
    victim.on_connected_block(&both, h + 1, &no_depth);
    assert_eq!(victim.info(cid).unwrap().phase, Phase::Penalised);

    // Either leaving the chain is awaited again, and only it is announced
    // at the next block.
    for gone in [&penalty, &claim] {
        victim.on_disconnected_block(std::slice::from_ref(gone));
        let before = sent.lock().unwrap().len();
        victim.on_connected_block(&[], h + 1, &no_depth);
        let sent_now = sent.lock().unwrap().clone();
        assert_eq!(sent_now.len(), before + 1, "announced again");
        if sealed() && gone.txid() == penalty.txid() {
            // The same penalty, at the fee of the block it is in now.
            assert_eq!(sent_now[before].inputs[0].prev_out, to_local_of(&revoked));
        } else {
            assert_eq!(sent_now[before].txid(), gone.txid());
        }
        // Confirmed again: settling once more.
        victim.on_connected_block(std::slice::from_ref(gone), h + 2, &no_depth);
        assert_eq!(victim.info(cid).unwrap().phase, Phase::Penalised);
    }

    // Buried: closed, and announced no more.
    for k in 1..u64::from(DEPTH) {
        victim.on_connected_block(&[], h + 2 + k, &no_depth);
    }
    assert_eq!(victim.info(cid).unwrap().phase, Phase::Closed);
    let n = sent.lock().unwrap().len();
    victim.on_connected_block(&[], h + 10, &no_depth);
    assert_eq!(sent.lock().unwrap().len(), n);
}

/// N6: a crash between creating a channel's journal and journaling its key
/// index left a journal no reload could match to its key — for an accepted
/// channel, whose index derives from the funder's key, never. The opening
/// record carries the index itself.
#[test]
fn a_journal_without_a_key_index_record_still_reloads() {
    use q21_core::channel::journal::{Journal, Record};
    let funder_seed = [0xd5u8; 32];
    let acceptor_seed = [0xd6u8; 32];
    let (p, _wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "n6-index");
    drop(p);
    for side in ["funder", "acceptor"] {
        let path = dir.join(side).join(format!("{}.jrnl", cid.to_hex()));
        let (mut j, records) = Journal::open(&path).unwrap();
        let kept: Vec<Record> = records
            .into_iter()
            .filter(|r| !matches!(r, Record::KeyIndex { .. }))
            .collect();
        j.rewrite(&kept).unwrap();
    }
    let acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
    );
    assert_eq!(
        acceptor.info(cid).map(|i| i.phase),
        Some(Phase::Open),
        "the accepted channel reloads"
    );
}

/// N5: off regtest, a closed channel stays watched until its close is past
/// the deepest reorganization a node accepts, not merely as deep as its
/// funding had to be; on regtest the funding depth keeps tests short.
#[test]
fn a_close_settles_past_the_deepest_reorganization_off_regtest() {
    use q21_core::channel::manager::settle_depth;
    use q21_core::consensus::MAX_REORG_DEPTH;
    assert_eq!(settle_depth(Network::Regtest, DEPTH), u64::from(DEPTH));
    for net in [Network::Testnet, Network::Mainnet] {
        assert!(settle_depth(net, DEPTH) > MAX_REORG_DEPTH);
        assert!(settle_depth(net, 2016) >= 2016);
    }
}

/// [`unconfirmed_funding_pair`]: the pair, the funder's wallet, the chain,
/// the journal directory and what the funder broadcast.
pub(crate) type UnconfirmedPair = (
    Pair,
    Arc<Mutex<Wallet>>,
    Arc<Mutex<SharedChain>>,
    std::path::PathBuf,
    Arc<Mutex<Vec<Transaction>>>,
);

/// A funder whose broadcasts go nowhere, so its funding stays unconfirmed
/// until the test mines it, and an acceptor; both driven by hand.
pub(crate) fn unconfirmed_funding_pair(
    funder_seed: [u8; 32],
    acceptor_seed: [u8; 32],
    tag: &str,
) -> UnconfirmedPair {
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir(tag);
    std::fs::create_dir_all(dir.join("funder")).unwrap();
    std::fs::create_dir_all(dir.join("acceptor")).unwrap();
    let sent: Arc<Mutex<Vec<Transaction>>> = Arc::new(Mutex::new(Vec::new()));
    let s1 = sent.clone();
    let funder = new_manager(
        NET,
        RATE,
        funder_seed,
        dir.join("funder"),
        DELAY,
        DEPTH,
        Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            broadcast: Box::new(move |tx| {
                s1.lock().unwrap().push(tx.clone());
                Ok(())
            }),
            ..funder_hooks(wallet.clone(), chain.clone())
        },
    );
    let acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
    );
    let mut p = Pair {
        funder,
        acceptor,
        queue: VecDeque::new(),
    };
    p.reconnect();
    (p, wallet, chain, dir, sent)
}

/// N4: the funding is signed when the acceptor accepts and broadcast a round
/// trip later, after its FundingSigned. Meanwhile its coins were in no
/// mempool, and any other send chose them again, turning the funding into a
/// double spend. They are held back from signing until the funding confirms,
/// and again after a restart.
#[test]
fn funding_coins_are_held_back_until_the_funding_confirms() {
    let (p, wallet, chain, dir, sent) =
        unconfirmed_funding_pair([0xb1u8; 32], [0xb2u8; 32], "n4-hold");
    let one = |r: q21_core::channel::manager::Reaction| -> Vec<u8> {
        assert_eq!(r.penalize, 0);
        r.frames.into_iter().next().expect("a frame")
    };
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    let back = one(p.acceptor.deliver(F_PEER, &hello));
    let open = one(p.funder.deliver(A_PEER, &back));
    let accept = one(p.acceptor.deliver(F_PEER, &open));
    let funding = one(p.funder.deliver(A_PEER, &accept));
    let cid = p.funder.list()[0].channel_id;
    let txid = p.funder.info(cid).unwrap().funding.unwrap().txid;
    // Signed, not broadcast: a send now picks other coins.
    assert!(sent.lock().unwrap().is_empty());
    let spend_avoids_funding = |inputs: &[OutPoint]| {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        let (chosen, _) = w
            .select_coins_avoiding(&c.chain.utxo, c.chain.height(), 1, &|_| false, &[])
            .expect("other coins");
        chosen.iter().all(|(o, _, _)| !inputs.contains(o)) && inputs.iter().all(|o| w.is_locked(o))
    };
    let signed = one(p.acceptor.deliver(F_PEER, &funding));
    assert_eq!(p.funder.deliver(A_PEER, &signed).penalize, 0);
    let tx = sent.lock().unwrap()[0].clone();
    assert_eq!(tx.txid(), txid);
    let inputs: Vec<OutPoint> = tx.inputs.iter().map(|i| i.prev_out).collect();
    assert!(
        spend_avoids_funding(&inputs),
        "the funding's coins chosen again"
    );

    // A restart, its locks lost with the process: held back again.
    wallet.lock().unwrap().unlock_coins(&inputs);
    let Pair { funder, .. } = p;
    drop(funder);
    let funder = restart_and_rescan(
        [0xb1u8; 32],
        &dir.join("funder"),
        Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            broadcast: Box::new(|_| Ok(())),
            ..funder_hooks(wallet.clone(), chain.clone())
        },
        &chain,
    );
    assert!(
        spend_avoids_funding(&inputs),
        "not held back after a restart"
    );

    // Confirmed: nothing left to hold.
    chain.lock().unwrap().mine(std::slice::from_ref(&tx));
    drive(&funder, &chain);
    assert!(inputs.iter().all(|o| !wallet.lock().unwrap().is_locked(o)));
}

/// N4: a coin our unconfirmed funding spends is spent on chain by something
/// else: the funding can never confirm, and once that spend is buried the
/// channel is given up — marked abandoned, its coins released, its journal
/// kept (M1).
#[test]
fn a_funding_whose_coin_is_spent_elsewhere_is_given_up() {
    let (mut p, wallet, chain, dir, sent) =
        unconfirmed_funding_pair([0xb3u8; 32], [0xb4u8; 32], "n4-conflict");
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    let funding = sent.lock().unwrap()[0].clone();
    // The same coin, spent by another transaction that confirms.
    let conflict = {
        let mut w = wallet.lock().unwrap();
        let coins: Vec<OutPoint> = funding.inputs.iter().map(|i| i.prev_out).collect();
        w.unlock_coins(&coins);
        let c = chain.lock().unwrap();
        let (utxo, height) = (&c.chain.utxo, c.chain.height());
        let to = w.new_address();
        let prepared = w
            .prepare_spend(
                utxo,
                height,
                &[(to, Amount::from_units(MIN_OUTPUT_VALUE))],
                Amount::from_units(FUND_FEE),
            )
            .unwrap();
        let tx = w.sign_spend(utxo, prepared).unwrap();
        assert!(tx.inputs.iter().any(|i| coins.contains(&i.prev_out)));
        // Held back again, as the node still holds them.
        w.lock_coins(&coins);
        tx
    };
    chain.lock().unwrap().mine(std::slice::from_ref(&conflict));
    let journal = dir.join("funder").join(format!("{}.jrnl", cid.to_hex()));
    drive(&p.funder, &chain);
    let phase = |p: &Pair| p.funder.info(cid).map(|i| i.phase);
    assert_eq!(
        phase(&p),
        Some(Phase::Funded),
        "not before the spend is buried"
    );
    for _ in 1..DEPTH {
        chain.lock().unwrap().mine(&[]);
        drive(&p.funder, &chain);
    }
    assert_eq!(phase(&p), Some(Phase::Closed), "given up");
    assert!(journal.exists(), "the journal is kept, marked abandoned");
    // Its coins are free again: the conflict spent one, the rest are back.
    let w = wallet.lock().unwrap();
    assert!(funding.inputs.iter().all(|i| !w.is_locked(&i.prev_out)));
}

/// An engine frame as the manager writes it: the channel id, the kind, the
/// message.
pub(crate) fn engine_frame(cid: Hash256, msg: &q21_core::channel::messages::Message) -> Vec<u8> {
    let mut f = cid.0.to_vec();
    f.push(0);
    f.extend(msg.encode());
    f
}

/// N1: a relay between the two ends of a channel — connected to each,
/// passing every frame on. Its sessions authenticate its own node id, never
/// the counterparty's: no channel is offered to it, and nothing it sends is
/// acted on. A Close made up and injected over the real counterparty's
/// session is refused too: control messages carry the funding key's
/// signature, whatever carried them.
#[test]
fn a_relay_cannot_close_a_channel_it_sits_in() {
    use q21_core::channel::messages::Message;
    let (mut p, _wallet, _chain, _dir, cid, _capacity) =
        open_channel([0xa7u8; 32], [0xa8u8; 32], "n1-relay");
    let m = p.funder.pay(cid, 300_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    // The relay's connections: 77 on the funder, 88 on the acceptor.
    const ON_F: u64 = 77;
    const ON_A: u64 = 88;
    let relay = "77".repeat(32);
    let mut to_f: VecDeque<Vec<u8>> = session(&p.acceptor, ON_A, &relay).into();
    let mut to_a: VecDeque<Vec<u8>> = session(&p.funder, ON_F, &relay).into();
    assert!(
        to_f.is_empty() && to_a.is_empty(),
        "a channel offered to it"
    );
    // It knows the channel id: it saw the earlier traffic. It passes along
    // the funder's last payment and every answer.
    to_a.push_back(p.funder.pay(cid, 1).unwrap_or_default());
    let mut steps = 0;
    while !(to_f.is_empty() && to_a.is_empty()) {
        steps += 1;
        assert!(steps < 100);
        if let Some(f) = to_f.pop_front() {
            to_a.extend(p.funder.deliver(ON_F, &f).frames);
        }
        if let Some(f) = to_a.pop_front() {
            to_f.extend(p.acceptor.deliver(ON_A, &f).frames);
        }
    }
    use q21_core::channel::keys::{ChannelKey, Signer, CHANNEL_SCHEME};
    let own = ChannelKey::from_seed(&[0x66; 32]);
    for sender in [0u8, 1] {
        let m = q21_core::channel::messages::control_message(
            cid,
            sender,
            1,
            q21_core::channel::messages::CONTROL_CLOSE,
            &CLOSE_FEE.to_le_bytes(),
        );
        for signature in [vec![0u8; CHANNEL_SCHEME.sig_len()], own.sign(&m).unwrap()] {
            let forged = engine_frame(
                cid,
                &Message::Close {
                    fee: CLOSE_FEE,
                    seq: 1,
                    signature,
                },
            );
            let to = if sender == 1 { &p.funder } else { &p.acceptor };
            // Over its own session, and over the counterparty's.
            let (relayed, genuine) = if sender == 1 {
                (ON_F, A_PEER)
            } else {
                (ON_A, F_PEER)
            };
            let r = to.deliver(relayed, &forged);
            assert!(r.frames.is_empty());
            assert_eq!(r.penalize, 0, "ignored, not blamed");
            let r = to.deliver(genuine, &forged);
            assert!(r.frames.is_empty());
        }
    }
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Open, "funder");
    assert_eq!(p.acceptor.info(cid).unwrap().phase, Phase::Open, "acceptor");
    // The relayed payment was never acted on; the channel still pays.
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 300_000);
    p.reconnect();
    p.pump();
    let m = p.funder.pay(cid, 1_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    assert!(p.acceptor.info(cid).unwrap().local_balance >= 301_000);
}

/// N1: a session tells a node who its peer is before any channel frame
/// moves: a session from another node is offered no reestablish, and so
/// learns no channel id, while the counterparty's gets one per channel.
#[test]
fn a_session_from_another_node_learns_no_channel() {
    let (p, _wallet, _chain, _dir, cid, _capacity) =
        open_channel([0xa9u8; 32], [0xaau8; 32], "n1-locator");
    assert!(session(&p.funder, 99, &"99".repeat(32)).is_empty());
    let frames = session(&p.funder, A_PEER, &p.acceptor.node_id());
    assert_eq!(frames.len(), 1);
    assert!(frames[0].windows(32).any(|w| w == cid.as_bytes()));
}

/// M1: we fund, and go down before the funding confirms: no funding height
/// is journaled. The funding confirms and the acceptor broadcasts its
/// commitment 0. On restart the channel must be rescanned — its funding's
/// coins are spent, by the funding itself — and our capacity claimed, never
/// taken for a funding beaten by a conflict, and the journal never deleted.
#[test]
fn a_funding_confirmed_while_we_were_down_is_claimed_not_given_up() {
    let funder_seed = [0xb5u8; 32];
    let acceptor_seed = [0xb6u8; 32];
    let (mut p, wallet, chain, dir, sent) =
        unconfirmed_funding_pair(funder_seed, acceptor_seed, "m1-offline-funder");
    let capacity = 4 * MIN_OUTPUT_VALUE * 10;
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    let funding = sent.lock().unwrap()[0].clone();
    // The funder goes down; the funding confirms without it.
    let Pair {
        funder, acceptor, ..
    } = p;
    drop(funder);
    chain.lock().unwrap().mine(std::slice::from_ref(&funding));
    drive(&acceptor, &chain);
    bury(&[&acceptor], &chain);
    assert_eq!(acceptor.info(cid).unwrap().phase, Phase::Open);
    // The acceptor force-closes: its commitment 0 pays the funder's whole
    // balance to the funder's channel key.
    let commitment = acceptor.force_close(cid).unwrap();
    assert_eq!(chain.lock().unwrap().last_txs[1].txid(), commitment.txid());
    chain.lock().unwrap().mine(&[]);

    let before = held(&chain, FUNDER_PAYOUT);
    // Its broadcasts are mined when they are valid, refused otherwise, as a
    // mempool would.
    let c = chain.clone();
    let funder = restart_and_rescan(
        funder_seed,
        &dir.join("funder"),
        Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            broadcast: Box::new(move |tx: &Transaction| {
                let mut c = c.lock().unwrap();
                if tx
                    .inputs
                    .iter()
                    .any(|i| c.chain.utxo.get(&i.prev_out).is_none())
                {
                    return Err("missing input".into());
                }
                c.mine(std::slice::from_ref(tx));
                Ok(())
            }),
            ..funder_hooks(wallet, chain.clone())
        },
        &chain,
    );
    for _ in 0..(2 * DEPTH + 2) {
        chain.lock().unwrap().mine(&[]);
        drive(&funder, &chain);
    }
    let journal = dir.join("funder").join(format!("{}.jrnl", cid.to_hex()));
    assert!(journal.exists(), "the funder's journal was deleted");
    let claimed = held(&chain, FUNDER_PAYOUT) - before;
    assert!(
        claimed + 100_000 >= capacity,
        "the funder's capacity was not claimed ({claimed} of {capacity})"
    );
}

/// M2: our funding, signed for by the acceptor, may drop out of every pool
/// before it confirms. It is announced again at every block while it waits,
/// and its coins are released as soon as the channel leaves its opening —
/// here by a force-close — rather than held until a restart.
#[test]
fn an_unconfirmed_funding_is_announced_again_and_released_when_the_channel_ends() {
    let (mut p, wallet, chain, _dir, sent) =
        unconfirmed_funding_pair([0xb7u8; 32], [0xb8u8; 32], "m2-rebroadcast");
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE * 10, None, None)
        .unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    let funding = sent.lock().unwrap()[0].clone();
    for k in 1..=3 {
        chain.lock().unwrap().mine(&[]);
        drive(&p.funder, &chain);
        let all = sent.lock().unwrap().clone();
        assert_eq!(all.len(), 1 + k, "announced again at block {k}");
        assert!(all.iter().all(|t| t.txid() == funding.txid()));
    }
    let locked = |w: &Wallet| funding.inputs.iter().all(|i| w.is_locked(&i.prev_out));
    assert!(locked(&wallet.lock().unwrap()));
    // The channel ends before its funding confirmed.
    p.funder.force_close(cid).unwrap();
    chain.lock().unwrap().mine(&[]);
    drive(&p.funder, &chain);
    let w = wallet.lock().unwrap();
    assert!(
        funding.inputs.iter().all(|i| !w.is_locked(&i.prev_out)),
        "coins held after the channel ended"
    );
}

/// A payee's reported balance counts a payment only once the payer can no
/// longer undo it: once the payer has revoked the state before it. Until
/// then the payer could still broadcast that state, and the payment shows
/// as pending, not as balance. The payer's own balance drops at once.
#[test]
fn a_payment_counts_for_the_payee_only_once_it_is_irrevocable() {
    let (p, _wallet, _chain, _dir, cid, capacity) =
        open_channel([0xbbu8; 32], [0xbcu8; 32], "irrevocable");
    let one = |r: q21_core::channel::manager::Reaction| -> Vec<u8> {
        assert_eq!(r.penalize, 0);
        assert_eq!(r.frames.len(), 1);
        r.frames.into_iter().next().unwrap()
    };
    let update = p.funder.pay(cid, 300_000).unwrap();
    // The payee holds the signed update: not yet its balance.
    let ack = one(p.acceptor.deliver(F_PEER, &update));
    let a = p.acceptor.info(cid).unwrap();
    assert_eq!(a.local_balance, 0, "counted before the payer revoked");
    assert_eq!(a.pending_incoming, 300_000);
    assert!(a.in_flight);
    // The payer's side drops at once.
    let f = p.funder.info(cid).unwrap();
    assert_eq!(f.local_balance, capacity - 300_000);
    assert_eq!(f.pending_incoming, 0);
    // The payer revokes the old state: settled on its side ...
    let revoke = one(p.funder.deliver(A_PEER, &ack));
    let f = p.funder.info(cid).unwrap();
    assert!(!f.in_flight);
    assert_eq!(f.local_balance + f.remote_balance, capacity);
    // ... and, the revocation received, on the payee's.
    let r = p.acceptor.deliver(F_PEER, &revoke);
    assert_eq!(r.penalize, 0);
    let a = p.acceptor.info(cid).unwrap();
    assert_eq!(a.local_balance, 300_000);
    assert_eq!(a.pending_incoming, 0);
    assert!(!a.in_flight);
    assert_eq!(a.local_balance + a.remote_balance, capacity);
}

/// A channel journaled by 0.4.10 names its peer, beside the journal, by the
/// id that peer advertised then — a legacy id, which no user agent carries
/// any more. Each side's session signs its legacy id: after the upgrade both
/// ends find the channel by it, re-bind it once the reestablish proves the
/// funding keys, and name the node id from then on.
#[test]
fn a_channel_journaled_by_0_4_10_rebinds_through_the_legacy_ids() {
    let (funder_seed, acceptor_seed) = ([0xc5u8; 32], [0xc6u8; 32]);
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "legacy-rebind");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let (fid, aid) = (p.funder.node_id(), p.acceptor.node_id());
    let (fl, al) = (
        hex(&p.funder.identity().legacy_id()),
        hex(&p.acceptor.identity().legacy_id()),
    );
    let sidecar = |side: &str| dir.join(side).join(format!("{}.peer", cid.to_hex()));
    // As 0.4.10 left them.
    std::fs::write(sidecar("funder"), &al).unwrap();
    std::fs::write(sidecar("acceptor"), &fl).unwrap();
    p.reload_funder(funder_seed, wallet, chain.clone(), &dir);
    p.acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain, Hash256([0x5e; 32])),
    );
    let binding = next_binding();
    for f in p.funder.session_with(A_PEER, &aid, &al, binding) {
        p.queue.push_back((1, f));
    }
    for f in p.acceptor.session_with(F_PEER, &fid, &fl, binding) {
        p.queue.push_back((0, f));
    }
    p.pump();
    assert_eq!(std::fs::read_to_string(sidecar("funder")).unwrap(), aid);
    assert_eq!(std::fs::read_to_string(sidecar("acceptor")).unwrap(), fid);
    let m = p.funder.pay(cid, 1_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 1_000);
}

/// 0.5.3: the payments of a channel are kept as they settle, both sides see
/// them, and a closed channel stays in the archives — with what was put in,
/// what came back and how it ended — after a restart, when it is no longer
/// operated.
#[test]
fn history_and_archives_survive_a_restart() {
    use q21_core::channel::manager::ClosedHow;
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel([0xa3u8; 32], [0xb4u8; 32], "history-archive");
    for (from_funder, amount) in [(true, 1_000_000u64), (true, 500_000), (false, 400_000)] {
        let (frame, to) = if from_funder {
            (p.funder.pay(cid, amount).unwrap(), 1)
        } else {
            (p.acceptor.pay(cid, amount).unwrap(), 0)
        };
        p.queue.push_back((to, frame));
        p.pump();
    }
    let deltas =
        |m: &ChannelManager| -> Vec<i128> { m.history(cid).iter().map(|e| e.delta).collect() };
    assert_eq!(deltas(&p.funder), [-1_000_000, -500_000, 400_000]);
    assert_eq!(deltas(&p.acceptor), [1_000_000, 500_000, -400_000]);
    assert!(p
        .funder
        .history(cid)
        .windows(2)
        .all(|w| w[0].state < w[1].state));
    assert!(
        p.funder.archived().is_empty(),
        "an open channel is not archived"
    );

    let close = p.funder.close(cid).unwrap().expect("a close frame");
    p.queue.push_back((1, close));
    p.pump();
    drive(&p.funder, &chain);
    drive(&p.acceptor, &chain);
    bury(&[&p.funder, &p.acceptor], &chain);
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closed);
    let check = |a: &q21_core::channel::manager::ArchivedChannel, funder: bool| {
        assert_eq!(a.channel_id, cid);
        assert_eq!(a.capacity, capacity);
        assert_eq!(a.we_funded, funder);
        let (mine, theirs) = (capacity - 1_100_000, 1_100_000);
        assert_eq!(a.final_local, if funder { mine } else { theirs });
        assert_eq!(a.final_remote, if funder { theirs } else { mine });
        assert_eq!(a.how, ClosedHow::Cooperative);
        assert!(a.closed_height.is_some());
        assert!(a.closed_time > 1_700_000_000, "dated by the clock");
        assert_eq!(a.payments, 3);
        // What was put in, and what reached the wallet on chain: the close
        // fee comes out of the funder's share (campaign 10, `regul`).
        assert_eq!(a.put_in, if funder { capacity } else { 0 });
        let back = a.came_back.expect("recorded at the close");
        if funder {
            assert!(back < mine && back + 100_000 > mine, "{back} of {mine}");
        } else {
            assert_eq!(back, theirs);
        }
    };
    let live = p.funder.archived();
    assert_eq!(live.len(), 1);
    check(&live[0], true);
    check(&p.acceptor.archived()[0], false);

    // A restart no longer loads the channel, and the archives still have it.
    drop(p);
    let reloaded = one_manager([0xa3u8; 32], wallet, chain, &dir.join("funder"));
    assert!(
        reloaded.info(cid).is_none(),
        "a closed channel is not reloaded"
    );
    let archived = reloaded.archived();
    assert_eq!(archived.len(), 1);
    check(&archived[0], true);
    assert_eq!(reloaded.history(cid).len(), 3, "its history is kept too");
}

/// 0.5.3: a channel remembers the identity address its peer's session
/// proved, so that the wallet names the contact it is with while the peer is
/// offline, after a restart and in the archives; and the archives date a
/// close by the first confirmation of its transaction.
#[test]
fn a_channel_remembers_whom_it_is_with_and_when_it_closed() {
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel([0xa7u8; 32], [0xb8u8; 32], "peer-owner");
    let owner = p.acceptor.own_owner();
    assert_eq!(
        p.funder.info(cid).unwrap().peer_owner,
        "",
        "no session owner seen yet"
    );
    // A session proving the peer's identity address fills it in.
    p.funder.set_session_owner(A_PEER, owner);
    assert_eq!(p.funder.list()[0].peer_owner, owner.to_hex());
    assert_eq!(p.funder.info(cid).unwrap().peer_owner, owner.to_hex());

    let close = p.funder.close(cid).unwrap().expect("a close frame");
    p.queue.push_back((1, close));
    p.pump();
    drive(&p.funder, &chain);
    drive(&p.acceptor, &chain);
    // The close is dated when its transaction is first seen confirmed, and
    // the archives keep that date, not the later one it is marked closed at.
    let seen = p.funder.info(cid).unwrap();
    let (at, when) = (
        seen.close_height.expect("confirmed"),
        seen.close_time.expect("dated"),
    );
    let dated =
        std::fs::read_to_string(dir.join("funder").join(format!("{}.closing", cid.to_hex())))
            .unwrap();
    assert_eq!(dated.trim(), format!("{at} {when}"));
    // Back-date the sidecar, as for a close seen long before it settles: the
    // archive's date must come from it.
    std::fs::write(
        dir.join("funder").join(format!("{}.closing", cid.to_hex())),
        format!("{at} 1700000000\n"),
    )
    .unwrap();
    bury(&[&p.funder, &p.acceptor], &chain);
    assert_eq!(p.funder.archived()[0].peer_owner, owner.to_hex());
    assert_eq!(p.funder.archived()[0].closed_time, 1_700_000_000);
    assert_eq!(p.funder.archived()[0].closed_height, Some(at));
    drop(p);
    let reloaded = one_manager([0xa7u8; 32], wallet, chain, &dir.join("funder"));
    assert_eq!(
        reloaded.archived()[0].peer_owner,
        owner.to_hex(),
        "kept across a restart"
    );
}

/// 0.5.3: a close without the peer broadcasts the highest fee tier, so that
/// it gets through a congested pool (there is no way to bump it later), and
/// the summary says what it costs before the holder decides.
#[test]
fn a_close_without_the_peer_pays_the_high_tier() {
    use q21_core::channel::txbuild::FeeTier;
    let (mut p, _wallet, chain, _dir, cid, capacity) =
        open_channel([0xa5u8; 32], [0xb6u8; 32], "force-high");
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    let shown = p.funder.info(cid).unwrap().force_close_fee;
    assert_eq!(
        shown,
        p.acceptor.info(cid).unwrap().force_close_fee,
        "both sides agree"
    );
    let tx = p.funder.force_close(cid).unwrap();
    let out: u64 = tx.outputs.iter().map(|o| o.value.units()).sum();
    assert_eq!(capacity - out, shown, "the fee paid is the fee shown");
    let low = q21_core::channel::txbuild::tier_rate(RATE, FeeTier::Low);
    let high = q21_core::channel::txbuild::tier_rate(RATE, FeeTier::High);
    assert_eq!(high, 16 * low);
    assert_eq!(
        q21_core::channel::manager::FORCE_CLOSE_TIER as u8,
        FeeTier::High as u8
    );
    drive(&p.funder, &chain);
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Forcing);
}

/// 0.5.3: the funder chooses the to-self delay, and it is how long the
/// acceptor may stay offline before a revoked state can no longer be
/// punished. An acceptor takes no less than its own default: a shorter one is
/// not answered, and no channel exists on either side.
#[test]
fn an_acceptor_refuses_a_delay_shorter_than_its_own() {
    let funder_seed = [0xa7u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("acceptor-delay");
    let mut p = managers(
        funder_seed,
        [0xb8u8; 32],
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    assert_eq!(p.acceptor.acceptor_min_delay(), DELAY);
    let short = q21_core::channel::terms(NET).min_delay;
    assert!(short < DELAY);
    let hello = p.funder.open(A_PEER, 3_000_000, Some(short), None).unwrap();
    let r = p.acceptor.deliver(F_PEER, &hello);
    assert!(r.frames.is_empty(), "not answered");
    assert_eq!(r.penalize, 0, "a short delay is a choice, not misconduct");
    assert!(p.acceptor.list().is_empty() && p.funder.list().is_empty());
    let hello = p.funder.open(A_PEER, 3_000_000, Some(DELAY), None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    assert_eq!(p.acceptor.list().len(), 1, "its own delay is accepted");
    assert_eq!(p.acceptor.list()[0].delay, DELAY);
}

/// Copies every file of `from` into `to`, replacing what is there: a data
/// folder restored from a backup.
pub(crate) fn restore_dir(from: &std::path::Path, to: &std::path::Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// 0.5.3: a reestablish held up on a second session (a slower route) while
/// payments go on over the first arrives with counters older than the
/// channel's: it must not read as an older copy, nor close anything.
#[test]
fn a_reestablish_held_up_on_a_second_session_closes_nothing() {
    let (mut p, _wallet, chain, _dir, cid, _capacity) =
        open_channel([0x5au8; 32], [0x5bu8; 32], "race-second-session");
    const A2: u64 = 91;
    const F2: u64 = 92;
    let binding = next_binding();
    let to_acceptor = p
        .funder
        .session_with(A2, &p.acceptor.node_id(), "", binding);
    let to_funder = p
        .acceptor
        .session_with(F2, &p.funder.node_id(), "", binding);
    assert!(!to_acceptor.is_empty() && !to_funder.is_empty());
    // Payments go on over the first session meanwhile.
    for amount in [300_000u64, 200_000] {
        let m = p.funder.pay(cid, amount).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    let h0 = chain.lock().unwrap().height();
    // The held reestablishes arrive now, both ways.
    for f in to_acceptor {
        assert_eq!(p.acceptor.deliver(F2, &f).penalize, 0);
    }
    for f in to_funder {
        assert_eq!(p.funder.deliver(A2, &f).penalize, 0);
    }
    drive(&p.funder, &chain);
    drive(&p.acceptor, &chain);
    assert_eq!(chain.lock().unwrap().height(), h0, "nothing broadcast");
    for m in [&p.funder, &p.acceptor] {
        let i = m.info(cid).unwrap();
        assert_eq!(i.phase, Phase::Open);
        assert!(!i.behind && !i.peer_behind, "{i:?}");
    }
    assert_eq!(
        p.acceptor.peer_of(cid),
        Some(F_PEER),
        "the channel stays where it runs"
    );
    // And it still pays over the first session.
    let m = p.funder.pay(cid, 100_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 600_000);
}

/// 0.5.3: two sessions opened at the same moment both carry what the peer's
/// copy was then: they are one sighting, not two. Only a session opened after
/// the first sighting confirms an older copy and closes the channel.
#[test]
fn two_sessions_opened_together_are_one_sighting() {
    let funder_seed = [0xc3u8; 32];
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, [0xd4u8; 32], "older-copy-twin-sessions");
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    let backup = dir.join("funder-backup");
    restore_dir(&dir.join("funder"), &backup);
    for amount in [2_000_000u64, 500_000] {
        let pay = p.funder.pay(cid, amount).unwrap();
        p.queue.push_back((1, pay));
        p.pump();
    }
    restore_dir(&backup, &dir.join("funder"));
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);
    p.acceptor.on_session_closed(F_PEER);
    let h0 = chain.lock().unwrap().height();
    // Two sessions, both established before either reestablish is read.
    const F2: u64 = 93;
    const F3: u64 = 94;
    let (b2, b3) = (next_binding(), next_binding());
    let _ = p.acceptor.session_with(F2, &p.funder.node_id(), "", b2);
    let _ = p.acceptor.session_with(F3, &p.funder.node_id(), "", b3);
    let r2 = p.funder.session_with(A_PEER, &p.acceptor.node_id(), "", b2);
    let r3 = p
        .funder
        .session_with(A_PEER + 100, &p.acceptor.node_id(), "", b3);
    for f in r2 {
        assert_eq!(p.acceptor.deliver(F2, &f).penalize, 0);
    }
    for f in r3 {
        assert_eq!(p.acceptor.deliver(F3, &f).penalize, 0);
    }
    assert!(p.acceptor.info(cid).unwrap().peer_behind, "seen");
    assert_eq!(
        chain.lock().unwrap().height(),
        h0,
        "one sighting, nothing broadcast"
    );
    // A session opened afterwards shows the same: now it is closed.
    const F4: u64 = 95;
    let b4 = next_binding();
    let _ = p.acceptor.session_with(F4, &p.funder.node_id(), "", b4);
    for f in p
        .funder
        .session_with(A_PEER + 200, &p.acceptor.node_id(), "", b4)
    {
        assert_eq!(p.acceptor.deliver(F4, &f).penalize, 0);
    }
    // Still nothing: the holder closes, once they confirm that this wallet
    // was not restored from a backup (red-team campaign 8).
    assert_eq!(
        chain.lock().unwrap().height(),
        h0,
        "never closed alone by itself"
    );
    assert!(p.acceptor.info(cid).unwrap().peer_behind);
    assert!(
        p.acceptor.force_close_with(cid, false).is_err(),
        "not without the holder's word"
    );
    p.acceptor.force_close_with(cid, true).unwrap();
    assert!(
        chain.lock().unwrap().height() > h0,
        "closed with the latest state"
    );
}

/// B4, the loss the 0.5.0 review reproduced: a data folder restored from a
/// copy taken two payments ago, then "close without the peer", broadcast a
/// revoked state and lost the whole channel to the penalty. Now the restored
/// side learns at the reestablish that its copy is older, refuses to pay, to
/// close and to close alone; the peer, which holds the latest state, closes
/// with it once a second session confirms what the first showed; and the restored side gets exactly its latest balance back, less
/// the claim fee. Nobody is penalised.
#[test]
fn a_channel_restored_from_an_older_copy_is_closed_by_the_peer_and_loses_nothing() {
    let funder_seed = [0xc1u8; 32];
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel(funder_seed, [0xd2u8; 32], "restored-copy");
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    // The copy: two payments ago.
    let backup = dir.join("funder-backup");
    restore_dir(&dir.join("funder"), &backup);
    for amount in [2_000_000u64, 500_000] {
        let pay = p.funder.pay(cid, amount).unwrap();
        p.queue.push_back((1, pay));
        p.pump();
    }
    let latest = p.funder.info(cid).unwrap().local_balance;
    assert_eq!(latest, capacity - 3_500_000);
    // The funder pays the commitment fee: the peer's commitment pays it its
    // balance less that fee.
    let commit_fee = p.funder.info(cid).unwrap().force_close_fee;

    // The funder's folder is restored from the copy, and the node restarts.
    restore_dir(&backup, &dir.join("funder"));
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);
    assert_eq!(
        p.funder.info(cid).unwrap().local_balance,
        capacity - 1_000_000,
        "the copy believes the older balance"
    );
    let h0 = chain.lock().unwrap().height();
    reconnect(&mut p);

    // The restored side knows, and refuses everything that signs or
    // broadcasts.
    let info = p.funder.info(cid).unwrap();
    assert!(info.behind, "the older copy is recognised");
    assert!(p.funder.pay(cid, 1).is_err());
    assert!(p.funder.close(cid).is_err());
    let refused = p.funder.force_close(cid).unwrap_err();
    assert!(refused.contains("older"), "{refused}");

    // The peer saw an older copy once: not proof enough — a reestablish held
    // up in transit looks the same — so it closes nothing yet, and says so.
    assert_eq!(
        chain.lock().unwrap().height(),
        h0,
        "nothing broadcast on one sighting"
    );
    assert!(p.acceptor.info(cid).unwrap().peer_behind);
    assert!(!p.funder.info(cid).unwrap().peer_behind);
    // The next session shows the same: nothing is closed by itself (red-team
    // campaign 8); the peer's holder, told on the page, closes with the
    // latest state once they confirm this wallet was not restored.
    reconnect(&mut p);
    assert_eq!(
        chain.lock().unwrap().height(),
        h0,
        "never closed alone by itself"
    );
    let refused = p.acceptor.force_close_with(cid, false).unwrap_err();
    assert!(refused.contains("restored from a backup"), "{refused}");
    p.acceptor.force_close_with(cid, true).unwrap();
    assert!(
        chain.lock().unwrap().height() > h0,
        "the peer's commitment is on chain"
    );
    drive(&p.acceptor, &chain);
    drive(&p.funder, &chain);
    assert_eq!(p.acceptor.info(cid).unwrap().phase, Phase::Forcing);
    for _ in 0..(DELAY as u64 + DEPTH as u64 + 2) {
        chain.lock().unwrap().mine(&[]);
        drive(&p.acceptor, &chain);
        drive(&p.funder, &chain);
    }
    // The restored side claimed its latest balance, to the unit, less the
    // commitment's fee (the funder's to pay) and the claim's; the peer swept
    // its own after the delay. No penalty.
    let funder_got = held(&chain, FUNDER_PAYOUT);
    let claim_fee = q21_core::channel::txbuild::SWEEP_FEE;
    assert_eq!(
        funder_got,
        latest - commit_fee - claim_fee,
        "the restored side lost nothing"
    );
    assert!(
        held(&chain, Hash256([0x5e; 32])) > 0,
        "the peer swept its side"
    );
    assert!(p
        .funder
        .info(cid)
        .is_none_or(|i| i.phase != Phase::Penalised));
    assert!(p
        .acceptor
        .info(cid)
        .is_none_or(|i| i.phase != Phase::Penalised));

    // A restart keeps the restored side refusing.
    p.reload_funder(funder_seed, wallet, chain.clone(), &dir);
    if let Some(i) = p.funder.info(cid) {
        assert!(i.behind || i.phase == Phase::Closed);
    }
}

/// Red-team campaign 6, C1: a peer's word that our copy is older never
/// freezes the channel for good. One signed reestablish with inflated
/// counters, from a peer that does not announce proofs, used to latch a
/// refusal written to disk and never lifted: the honest side could no longer
/// pay, close, nor close alone. Now an unproven claim holds only for the
/// session, is never written, and lapses after UNPROVEN_BEHIND; a proof, from
/// a peer that announces it, still makes it final.
#[test]
fn an_unproven_claim_of_an_older_copy_never_freezes_the_channel() {
    let funder_seed = [0xc5u8; 32];
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, [0xd6u8; 32], "unproven-claim");
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    // A copy two payments behind makes the peer's reestablish claim it.
    let backup = dir.join("funder-backup");
    restore_dir(&dir.join("funder"), &backup);
    for amount in [2_000_000u64, 500_000] {
        let pay = p.funder.pay(cid, amount).unwrap();
        p.queue.push_back((1, pay));
        p.pump();
    }
    restore_dir(&backup, &dir.join("funder"));
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);
    // Neither side announces proofs: the claim is a word, not a proof.
    reconnect(&mut p);
    assert!(p.funder.info(cid).unwrap().behind, "refused while claimed");
    assert!(p.funder.force_close(cid).is_err());
    assert!(
        !dir.join("funder")
            .join(format!("{}.behind", cid.to_hex()))
            .exists(),
        "an unproven claim is never written"
    );
    // A restart does not keep it.
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);
    assert!(
        !p.funder.info(cid).unwrap().behind,
        "not kept across a restart"
    );
    // Claimed again, then left unproven past the grace: it lapses.
    reconnect(&mut p);
    assert!(p.funder.info(cid).unwrap().behind);
    p.funder.age_unproven_claims(
        q21_core::channel::manager::UNPROVEN_BEHIND + std::time::Duration::from_secs(1),
    );
    let info = p.funder.info(cid).unwrap();
    assert!(
        !info.behind,
        "an unproven claim lapses: the channel can be closed again"
    );
    // But closing alone asks the holder first: a restored copy really is
    // older, and a peer withholding its proof would wait for exactly that.
    assert!(info.behind_claimed);
    let refused = p.funder.force_close(cid).unwrap_err();
    assert_eq!(refused, q21_core::channel::manager::UNPROVEN_CLAIM);
    // A later session claiming it again does not restart the grace.
    reconnect(&mut p);
    assert!(
        !p.funder.info(cid).unwrap().behind,
        "the grace is not reset"
    );

    // With proofs announced, the peer proves it: the refusal is final,
    // kept across a restart and never aged out.
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);
    let binding = next_binding();
    let (fid, aid) = (p.funder.node_id(), p.acceptor.node_id());
    p.funder.note_peer_splices(A_PEER, true);
    p.acceptor.note_peer_splices(F_PEER, true);
    for f in p.funder.session_with(A_PEER, &aid, "", binding) {
        p.queue.push_back((1, f));
    }
    for f in p.acceptor.session_with(F_PEER, &fid, "", binding) {
        p.queue.push_back((0, f));
    }
    p.pump();
    assert!(p.funder.info(cid).unwrap().behind);
    assert!(
        dir.join("funder")
            .join(format!("{}.behind", cid.to_hex()))
            .exists(),
        "a proven older copy is written"
    );
    p.funder
        .age_unproven_claims(q21_core::channel::manager::UNPROVEN_BEHIND * 10);
    assert!(p.funder.info(cid).unwrap().behind, "a proof never lapses");
    p.reload_funder(funder_seed, wallet, chain, &dir);
    assert!(p.funder.info(cid).unwrap().behind, "kept across a restart");
}

/// The verdict over every pair of counters an honest channel can show:
/// the two copies differ by at most the state in flight, and then nothing
/// is suspected. Any copy two states older is recognised, from both sides.
#[test]
fn the_sync_verdict_suspects_no_honest_pair_of_counters() {
    use q21_core::channel::machine::{sync_verdict, SyncVerdict};
    // An honest history, step by step: [local, remote, sent, recv] as next
    // counters, both sides, through updates proposed by either side.
    let mut a = [1u64, 1, 0, 0];
    let mut b = [1u64, 1, 0, 0];
    let mut seen = vec![(a, b)];
    for round in 0..6 {
        let (p, q) = if round % 2 == 0 {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        // p proposes state n: it signs q's commitment n.
        p[1] += 1;
        seen.push((*p, *q));
        // q receives it, signs p's n, revokes its n-1.
        q[0] += 1;
        q[1] += 1;
        q[2] += 1;
        seen.push((*p, *q));
        // p receives the ack: holds n, receives q's revocation, revokes n-1.
        p[0] += 1;
        p[3] += 1;
        p[2] += 1;
        seen.push((*p, *q));
        // q receives p's revocation.
        q[3] += 1;
        seen.push((*p, *q));
    }
    for (x, y) in &seen {
        assert_eq!(sync_verdict(*x, *y), SyncVerdict::InStep, "{x:?} {y:?}");
        assert_eq!(sync_verdict(*y, *x), SyncVerdict::InStep, "{y:?} {x:?}");
    }
    // A copy taken two settled states before: recognised by both.
    let (old, _) = seen[0];
    let (_, now_b) = *seen.last().unwrap();
    assert_eq!(sync_verdict(old, now_b), SyncVerdict::WeAreBehind);
    assert_eq!(sync_verdict(now_b, old), SyncVerdict::PeerIsBehind);
}

/// The unspent outputs paying `hash`, as the node's block hook looks them up.
pub(crate) fn outputs_paying(
    chain: &Arc<Mutex<SharedChain>>,
    hash: &Hash256,
) -> Vec<(OutPoint, TxOut)> {
    let c = chain.lock().unwrap();
    let h = c.chain.height();
    c.chain
        .utxo
        .spendable_for(hash, h, c.chain.network)
        .into_iter()
        .map(|(o, e)| (o, e.output))
        .collect()
}

/// B4, the other half: a wallet restored from its backup code knows none of
/// its channels. When the peer closes alone, our side of its commitment pays
/// our channel key, which nothing used to spend again. The node now derives
/// its channel keys from the seed and claims such outputs back to the
/// wallet — for a channel it accepted and for one it opened.
#[test]
fn a_wallet_restored_from_its_seed_recovers_what_a_peer_close_paid_it() {
    let acceptor_seed = [0xe4u8; 32];
    let funder_seed = [0xe3u8; 32];
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel(funder_seed, acceptor_seed, "seed-restore");
    let pay = p.funder.pay(cid, 2_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    let commit_fee = p.funder.info(cid).unwrap().force_close_fee;

    // The acceptor's disk is lost: a node restored from the seed alone, on an
    // empty folder, knows nothing of the channel.
    let restored_sweep = Hash256([0x77; 32]);
    let fresh = dir.join("acceptor-restored");
    std::fs::create_dir_all(&fresh).unwrap();
    let restored = new_manager(
        NET,
        RATE,
        acceptor_seed,
        fresh,
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), restored_sweep),
    );
    assert!(restored.list().is_empty());
    let h = chain.lock().unwrap().height();
    let find = |hash: &Hash256| outputs_paying(&chain, hash);
    assert_eq!(
        restored.recover_key_outputs(h, &find),
        0,
        "nothing to claim yet"
    );

    // The funder closes alone: the acceptor's 2 Q21 go to its channel key.
    p.funder.force_close(cid).unwrap();
    let h = chain.lock().unwrap().height();
    assert_eq!(restored.recover_key_outputs(h, &find), 1);
    assert_eq!(
        held(&chain, restored_sweep),
        2_000_000 - q21_core::channel::txbuild::SWEEP_FEE,
        "the restored wallet got its side back"
    );
    let h = chain.lock().unwrap().height();
    assert_eq!(restored.recover_key_outputs(h, &find), 0, "claimed once");

    // And the side that opened the channel: a second channel, which the
    // acceptor closes alone this time; the funder's folder is lost.
    drop(restored);
    let mut p2 = {
        let funder = new_manager(
            NET,
            RATE,
            funder_seed,
            dir.join("funder"),
            DELAY,
            DEPTH,
            funder_hooks(wallet.clone(), chain.clone()),
        );
        let acceptor = new_manager(
            NET,
            RATE,
            acceptor_seed,
            dir.join("acceptor2"),
            DELAY,
            DEPTH,
            acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
        );
        std::fs::create_dir_all(dir.join("acceptor2")).unwrap();
        let mut q = Pair {
            funder,
            acceptor,
            queue: VecDeque::new(),
        };
        q.reconnect();
        q.reconnect();
        q
    };
    drop(p);
    let hello = p2.funder.open(A_PEER, capacity / 2, None, None).unwrap();
    p2.queue.push_back((1, hello));
    p2.pump();
    let cid2 = p2
        .funder
        .list()
        .into_iter()
        .find(|c| c.channel_id != cid)
        .expect("a second channel")
        .channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p2.funder.funding_confirmed(cid2).unwrap();
    let ra = p2.acceptor.funding_confirmed(cid2).unwrap();
    p2.queue.push_back((1, rf));
    p2.queue.push_back((0, ra));
    p2.pump();
    let pay = p2.funder.pay(cid2, 1_000_000).unwrap();
    p2.queue.push_back((1, pay));
    p2.pump();
    let funder_side = p2.funder.info(cid2).unwrap().local_balance;
    let fee2 = p2.funder.info(cid2).unwrap().force_close_fee;
    let gone = dir.join("funder-restored");
    std::fs::create_dir_all(&gone).unwrap();
    let funder_sweep = Hash256([0x78; 32]);
    let mut hooks = funder_hooks(wallet, chain.clone());
    hooks.sweep_address = Box::new(move || funder_sweep);
    let restored_funder = new_manager(NET, RATE, funder_seed, gone, DELAY, DEPTH, hooks);
    p2.acceptor.force_close(cid2).unwrap();
    let h = chain.lock().unwrap().height();
    assert_eq!(restored_funder.recover_key_outputs(h, &find), 1);
    assert_eq!(
        held(&chain, funder_sweep),
        funder_side - fee2 - q21_core::channel::txbuild::SWEEP_FEE,
        "the funder's side, less the commitment fee it pays and the claim's"
    );
    assert!(commit_fee > 0);
}
/// Red-team campaign 7: a peer alternating a claim that our copy is older and
/// an in-step reestablish used to start the two-minute grace again each time,
/// and froze the channel for as long as it liked — even the holder's
/// confirmed close alone was refused. The grace now runs from the first
/// claim, and a confirmed close alone goes through whatever the peer says.
#[test]
fn an_unproven_claim_cannot_be_rearmed_by_an_in_step_reestablish() {
    let funder_seed = [0x71u8; 32];
    let acceptor_seed = [0x72u8; 32];
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, acceptor_seed, "thinker-rearm");
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    // Snapshot both folders at this state S.
    restore_dir(&dir.join("funder"), &dir.join("funder-S"));
    restore_dir(&dir.join("acceptor"), &dir.join("acceptor-S"));
    for amount in [2_000_000u64, 500_000] {
        let pay = p.funder.pay(cid, amount).unwrap();
        p.queue.push_back((1, pay));
        p.pump();
    }
    // Victim = funder at S. "claim" copy = live acceptor (S+2): its
    // reestablish reads WeAreBehind on the victim. "in step" copy = acceptor
    // at S.
    restore_dir(&dir.join("funder-S"), &dir.join("funder"));
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);
    let in_step = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("acceptor-S"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
    );
    let fid = p.funder.node_id();
    let aid = p.acceptor.node_id();

    // One session of the attacker, from `copy`: only its reestablish reaches
    // the victim; what the victim answers is dropped (the attacker reads it
    // and does nothing).
    let session_from = |victim: &ChannelManager, copy: &ChannelManager| {
        victim.on_session_closed(A_PEER);
        let binding = next_binding();
        let _ = victim.session_with(A_PEER, &aid, "", binding);
        for f in copy.session_with(F_PEER, &fid, "", binding) {
            let r = victim.deliver(A_PEER, &f);
            assert_eq!(r.penalize, 0);
        }
    };

    // First claim.
    session_from(&p.funder, &p.acceptor);
    assert!(p.funder.info(cid).unwrap().behind, "claimed");

    // The attacker re-arms just before the grace lapses: the grace still
    // runs from the first claim.
    let almost = q21_core::channel::manager::UNPROVEN_BEHIND - std::time::Duration::from_secs(1);
    p.funder.age_unproven_claims(almost);
    session_from(&p.funder, &in_step);
    session_from(&p.funder, &p.acceptor);
    p.funder
        .age_unproven_claims(std::time::Duration::from_secs(2));
    for round in 0..3 {
        session_from(&p.funder, &in_step);
        session_from(&p.funder, &p.acceptor);
        let info = p.funder.info(cid).unwrap();
        assert!(!info.behind, "round {round}: the grace did not start again");
        // Alone, the holder is still asked first.
        let e = p.funder.force_close(cid).unwrap_err();
        assert!(e.contains("without proving it"), "round {round}: {e}");
    }
    // Confirmed by the holder, the close alone goes through.
    assert!(p.funder.force_close_with(cid, true).is_ok());
}

/// Red-team campaign 8 (innov1): a wallet restored from a backup (its latest
/// state revoked) met a peer running an even older copy of its own journal.
/// It saw "the peer is behind", and at the second session closed alone with
/// its revoked state; the peer's current copy took the whole channel by
/// penalty. A close on that verdict is now the holder's, after they confirm
/// this wallet was not restored from a backup.
#[test]
fn an_older_twin_of_the_peer_cannot_make_a_restored_wallet_close_with_a_revoked_state() {
    let funder_seed = [0xe1u8; 32];
    let acceptor_seed = [0xe2u8; 32];
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel(funder_seed, acceptor_seed, "innov1-older-twin");
    fn pay(p: &mut Pair, cid: Hash256, amt: u64) {
        let m = p.funder.pay(cid, amt).unwrap();
        p.queue.push_back((1, m));
        p.pump();
    }
    pay(&mut p, cid, 1_000_000); // state 1
                                 // The cheater (acceptor) keeps a copy of its journal at state 1.
    let acc_old = dir.join("acceptor-old");
    restore_dir(&dir.join("acceptor"), &acc_old);
    pay(&mut p, cid, 1_000_000); // state 2
    pay(&mut p, cid, 1_000_000); // state 3
                                 // The victim's (funder's) ordinary backup, taken at state 3.
    let backup = dir.join("funder-backup");
    restore_dir(&dir.join("funder"), &backup);
    pay(&mut p, cid, 1_000_000); // state 4: the funder revokes 3
    pay(&mut p, cid, 1_000_000); // state 5
    let victim_latest = p.funder.info(cid).unwrap().local_balance;
    assert_eq!(victim_latest, capacity - 5_000_000);
    // The cheater's current copy (holds the funder's secrets of 0..=4).
    let acc_now = dir.join("acceptor-now");
    restore_dir(&dir.join("acceptor"), &acc_now);

    // The victim's disk fails; it restores the backup and restarts.
    restore_dir(&backup, &dir.join("funder"));
    p.reload_funder(funder_seed, wallet.clone(), chain.clone(), &dir);
    // The cheater comes back running its OLD copy, under the same seed.
    restore_dir(&acc_old, &dir.join("acceptor"));
    p.acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
    );

    let h0 = chain.lock().unwrap().height();
    reconnect(&mut p);
    let i = p.funder.info(cid).unwrap();
    assert!(
        i.peer_behind,
        "the restored wallet believes the peer is behind"
    );
    // However often the older twin comes back, nothing is closed by itself:
    // the restored wallet's "latest" state is revoked.
    for _ in 0..3 {
        reconnect(&mut p);
    }
    assert_eq!(
        chain.lock().unwrap().height(),
        h0,
        "nothing broadcast by itself"
    );
    // And the holder is asked before any close alone.
    let refused = p.funder.force_close_with(cid, false).unwrap_err();
    assert!(refused.contains("restored from a backup"), "{refused}");
    let _ = (capacity, victim_latest, acc_now);
}

/// Red-team campaign 9: a reorganization took a channel's funding off the
/// chain, and both ends kept paying on it, the payee holding a balance
/// nothing backed. Nothing is signed on such a channel — neither a payment of
/// ours nor one of the peer's — until its funding confirms again; then the
/// peer's waiting payment goes through at the next reestablish.
#[test]
fn a_channel_whose_funding_left_the_chain_signs_nothing_until_it_confirms_again() {
    use q21_core::channel::manager::FUNDING_GONE;
    let (mut p, _wallet, chain, _dir, cid, _capacity) =
        open_channel([0xa7u8; 32], [0xa8u8; 32], "funding-gone");
    let m = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 1_000_000);

    // The funding is no longer an output of the active chain.
    let h = chain.lock().unwrap().height();
    let no_depth = |_: &OutPoint| None;
    p.funder.on_connected_block(&[], h, &no_depth);
    p.acceptor.on_connected_block(&[], h, &no_depth);
    assert!(p.funder.info(cid).unwrap().funding_gone);
    assert!(p.acceptor.info(cid).unwrap().funding_gone);
    assert_eq!(p.funder.pay(cid, 1_000_000).unwrap_err(), FUNDING_GONE);
    assert_eq!(p.acceptor.pay(cid, 1).unwrap_err(), FUNDING_GONE);
    assert_eq!(p.funder.splice(cid, 1_000_000).unwrap_err(), FUNDING_GONE);

    // Back on the chain for the funder only: its payment reaches an acceptor
    // that still sees the funding gone, and signs nothing.
    drive(&p.funder, &chain);
    assert!(!p.funder.info(cid).unwrap().funding_gone);
    let m = p.funder.pay(cid, 2_000_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 1_000_000);

    // Back at one block only, for the acceptor: still held, as at the
    // opening, until buried to the agreed depth (round 2).
    let shallow = {
        let c = chain.clone();
        move |op: &OutPoint| chain_depth(&c, op).map(|(_, out)| (1, out))
    };
    p.acceptor.on_connected_block(&[], h, &shallow);
    assert!(p.acceptor.info(cid).unwrap().funding_gone);
    // Nothing that spends the funding goes out meanwhile: neither close.
    assert_eq!(p.acceptor.close(cid).unwrap_err(), FUNDING_GONE);
    assert_eq!(p.acceptor.force_close(cid).unwrap_err(), FUNDING_GONE);

    // Buried again for the acceptor: it sends its reestablish, the funder
    // sends the payment again, and it goes through with no reconnection
    // (round 2: both ends read "a payment is already in flight" until one).
    for (_, f) in drive(&p.acceptor, &chain) {
        p.queue.push_back((0, f));
    }
    assert!(!p.acceptor.info(cid).unwrap().funding_gone);
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 3_000_000);
    assert_eq!(p.funder.info(cid).unwrap().remote_balance, 3_000_000);
    // And the channel pays on.
    let m = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().local_balance, 4_000_000);
}

/// A funding that left the chain while the node was down holds the channel
/// from the restart on, not only from the next block.
#[test]
fn a_funding_gone_while_down_holds_the_channel_from_the_restart() {
    use q21_core::channel::manager::FUNDING_GONE;
    let acceptor_seed = [0xaau8; 32];
    let (p, _wallet, chain, dir, cid, _capacity) =
        open_channel([0xa9u8; 32], acceptor_seed, "funding-gone-restart");
    let Pair { acceptor, .. } = p;
    drop(acceptor);
    let back = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), Hash256([0x7du8; 32])),
    );
    let tip = chain.lock().unwrap().height();
    let c1 = chain.clone();
    let txs_at = move |h: u64| c1.lock().unwrap().chain.block_at(h).map(|b| b.transactions);
    back.rescan(tip, &txs_at, &|_: &OutPoint| None);
    assert!(back.info(cid).unwrap().funding_gone);
    assert_eq!(back.pay(cid, 1).unwrap_err(), FUNDING_GONE);
    // Where the funding is still there, the restart holds nothing.
    drop(back);
    let again = restart_and_rescan(
        acceptor_seed,
        &dir.join("acceptor"),
        acceptor_hooks(chain.clone(), Hash256([0x7du8; 32])),
        &chain,
    );
    assert!(!again.info(cid).unwrap().funding_gone);
}

/// Red-team campaign 9, C7: a channel whose funding a reorganization took
/// away, and a coin of which another transaction then spent, can never come
/// back. Once that spend is buried past any reorganization, both sides give
/// it up — the acceptor too, which keeps the funding it saw confirm — and it
/// no longer counts among the peer's channels.
#[test]
fn a_funding_whose_coin_was_spent_elsewhere_after_a_reorg_is_given_up_on_both_sides() {
    let (funder_seed, acceptor_seed) = ([0xabu8; 32], [0xacu8; 32]);
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("zombie");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet,
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE, None, None)
        .unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    // The acceptor sees the block its funding confirmed in, as a node sees
    // every block, while the channel is still opening: it keeps it.
    drive(&p.acceptor, &chain);
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().phase, Phase::Open);
    let funding = p.acceptor.info(cid).unwrap().funding.expect("funded");
    let funding_tx = {
        let c = chain.lock().unwrap();
        (0..=c.height())
            .rev()
            .filter_map(|h| c.chain.block_at(h))
            .flat_map(|b| b.transactions)
            .find(|t| t.txid() == funding.txid)
            .expect("the funding on chain")
    };
    // Another transaction spending the funding's first coin.
    let mut conflict = funding_tx.clone();
    conflict.outputs.truncate(1);
    conflict.outputs[0].value = q21_core::amount::Amount::from_units(1);
    assert_ne!(conflict.txid(), funding_tx.txid());

    let h = chain.lock().unwrap().height();
    let gone = |_: &OutPoint| None;
    for m in [&p.funder, &p.acceptor] {
        m.on_connected_block(&[], h, &gone);
        assert!(m.info(cid).unwrap().funding_gone);
        m.on_connected_block(std::slice::from_ref(&conflict), h + 1, &gone);
        // Not yet buried: still held, still counted.
        assert_eq!(m.info(cid).unwrap().phase, Phase::Open);
    }
    // Buried to the channel's settle depth (its funding depth on regtest).
    let depth = u64::from(p.acceptor.info(cid).unwrap().funding_depth);
    for m in [&p.funder, &p.acceptor] {
        m.on_connected_block(&[], h + depth - 1, &gone);
        assert_eq!(m.info(cid).unwrap().phase, Phase::Open, "not yet buried");
        m.on_connected_block(&[], h + depth, &gone);
        let i = m.info(cid).unwrap();
        assert_eq!(i.phase, Phase::Closed, "given up");
        assert!(!i.funding_gone);
        // Archived as given up, not as a close whose share came back
        // (campaign 10, `regul`).
        let a = m
            .archived()
            .into_iter()
            .find(|a| a.channel_id == cid)
            .expect("archived");
        assert_eq!(a.how, q21_core::channel::manager::ClosedHow::Abandoned);
    }
}

/// 0.5.10: a channel whose close confirmed is closed for its owner. Watched
/// until the close is buried, it no longer counts toward the channels a peer
/// may hold: eight closes with one contact refused a ninth channel with it
/// until they were buried, a day on testnet.
#[test]
fn closed_channels_still_watched_do_not_hold_a_peers_slots() {
    use q21_core::channel::manager::MAX_CHANNELS_PER_PEER;
    let funder_seed = [0xb3u8; 32];
    let acceptor_seed = [0xb4u8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("closed-is-closed");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet,
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = 4 * MIN_OUTPUT_VALUE;
    // Buried at 20 blocks: on regtest a close is watched as long as the
    // funding was buried, so all eight stay watched below.
    let depth = 20u16;
    // Four at a time: opens not yet funded have a budget of their own.
    for _ in 0..2 {
        for _ in 0..MAX_CHANNELS_PER_PEER / 2 {
            let hello = p.funder.open(A_PEER, capacity, None, Some(depth)).unwrap();
            p.queue.push_back((1, hello));
            p.pump();
        }
        for _ in 0..depth {
            chain.lock().unwrap().mine(&[]);
        }
        for (_, f) in drive(&p.funder, &chain) {
            p.queue.push_back((1, f));
        }
        for (_, f) in drive(&p.acceptor, &chain) {
            p.queue.push_back((0, f));
        }
        p.pump();
    }
    let cids: Vec<Hash256> = p.funder.list().iter().map(|s| s.channel_id).collect();
    assert_eq!(cids.len(), MAX_CHANNELS_PER_PEER);
    assert!(
        p.funder.open(A_PEER, capacity, None, Some(depth)).is_err(),
        "eight channels in progress"
    );
    for cid in &cids {
        assert_eq!(p.funder.info(*cid).unwrap().phase, Phase::Open);
        let close = p.funder.close(*cid).unwrap().expect("a close frame");
        p.queue.push_back((1, close));
        p.pump();
        // Its block, seen by both.
        drive(&p.funder, &chain);
        drive(&p.acceptor, &chain);
    }
    // Every close confirmed; none buried yet: all still watched.
    for cid in &cids {
        let s = p.funder.info(*cid).unwrap();
        assert!(s.close_height.is_some(), "close confirmed");
        assert_ne!(s.phase, Phase::Closed, "still watched");
    }
    // A ninth channel with the same contact: opened, and accepted.
    let hello = p.funder.open(A_PEER, capacity, None, Some(depth)).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    assert_eq!(p.acceptor.pending_opens().1, 0);
    assert_eq!(
        p.acceptor
            .list()
            .iter()
            .filter(|s| !cids.contains(&s.channel_id))
            .count(),
        1,
        "the acceptor took the ninth channel"
    );
}

/// Campaign 10 (`perse`): an acceptor that restarted after signing, or was
/// down while its funding confirmed, never kept the funding: it replays into
/// `Funded`, or never sees the block. A spend of the funding's coins
/// elsewhere after a reorganization went unseen, and the channel was held
/// for good on its side.
#[test]
fn an_acceptor_restarted_or_down_when_its_funding_confirmed_still_gives_up_a_funding_gone_for_good()
{
    for down_at_confirmation in [false, true] {
        let (funder_seed, acceptor_seed) = ([0xd1u8; 32], [0xd2u8; 32]);
        let (wallet, chain) = setup(funder_seed);
        let dir = tmpdir(&format!("perse-c7-{down_at_confirmation}"));
        let mut p = managers(
            funder_seed,
            acceptor_seed,
            wallet,
            chain.clone(),
            Hash256([0x5e; 32]),
            &dir,
        );
        let hello = p
            .funder
            .open(A_PEER, 4 * MIN_OUTPUT_VALUE, None, None)
            .unwrap();
        p.queue.push_back((1, hello));
        p.pump();
        let cid = p.funder.list()[0].channel_id;
        // The acceptor restarts after signing, before the funding's block is
        // handed to it (a laptop closed, a crash, an upgrade).
        let restart = |chain: &Arc<Mutex<SharedChain>>| {
            restart_and_rescan(
                acceptor_seed,
                &dir.join("acceptor"),
                acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
                chain,
            )
        };
        if down_at_confirmation {
            // Down while the funding confirms and is buried.
            for _ in 0..DEPTH {
                chain.lock().unwrap().mine(&[]);
            }
            p.acceptor = restart(&chain);
        } else {
            p.acceptor = restart(&chain);
            assert_eq!(
                p.acceptor.info(cid).unwrap().phase,
                Phase::Funded,
                "replay made the acceptor Funded"
            );
            drive(&p.acceptor, &chain); // the funding's block: kept in `Funded` too
            for _ in 0..DEPTH {
                chain.lock().unwrap().mine(&[]);
            }
        }
        p.reconnect();
        p.pump();
        let rf = p.funder.funding_confirmed(cid).unwrap();
        let ra = p.acceptor.funding_confirmed(cid).unwrap();
        p.queue.push_back((1, rf));
        p.queue.push_back((0, ra));
        p.pump();
        assert_eq!(p.acceptor.info(cid).unwrap().phase, Phase::Open);
        let funding = p.acceptor.info(cid).unwrap().funding.expect("funded");
        let funding_tx = {
            let c = chain.lock().unwrap();
            (0..=c.height())
                .rev()
                .filter_map(|h| c.chain.block_at(h))
                .flat_map(|b| b.transactions)
                .find(|t| t.txid() == funding.txid)
                .expect("the funding on chain")
        };
        let mut conflict = funding_tx.clone();
        conflict.outputs.truncate(1);
        conflict.outputs[0].value = q21_core::amount::Amount::from_units(1);
        let h = chain.lock().unwrap().height();
        let gone = |_: &OutPoint| None;
        let depth = u64::from(p.acceptor.info(cid).unwrap().funding_depth);
        for m in [&p.funder, &p.acceptor] {
            m.on_connected_block(&[], h, &gone);
            assert!(m.info(cid).unwrap().funding_gone);
            m.on_connected_block(std::slice::from_ref(&conflict), h + 1, &gone);
            for k in 2..=depth + 2 {
                m.on_connected_block(&[], h + k, &gone);
            }
        }
        // Both sides give up, the acceptor too: it kept the funding when it
        // replayed into `Funded`, or fetched it at startup when it was down
        // at its confirmation.
        assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closed);
        assert_eq!(
            p.acceptor.info(cid).unwrap().phase,
            Phase::Closed,
            "down at confirmation: {down_at_confirmation}"
        );
    }
}

/// Campaign 10 (`tact`): C7 for a channel closing, not only open: the close
/// proposed before a reorganization took the funding away could never
/// confirm, and the channel was held for good.
#[test]
fn a_closing_channel_whose_funding_can_never_come_back_is_given_up_too() {
    let (funder_seed, acceptor_seed) = ([0xadu8; 32], [0xaeu8; 32]);
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("zombie-closing");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet,
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let hello = p
        .funder
        .open(A_PEER, 4 * MIN_OUTPUT_VALUE, None, None)
        .unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    // The acceptor sees the block its funding confirmed in, as a node sees
    // every block, while the channel is still opening: it keeps it.
    drive(&p.acceptor, &chain);
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    assert_eq!(p.acceptor.info(cid).unwrap().phase, Phase::Open);
    let funding = p.acceptor.info(cid).unwrap().funding.expect("funded");
    let funding_tx = {
        let c = chain.lock().unwrap();
        (0..=c.height())
            .rev()
            .filter_map(|h| c.chain.block_at(h))
            .flat_map(|b| b.transactions)
            .find(|t| t.txid() == funding.txid)
            .expect("the funding on chain")
    };
    // Another transaction spending the funding's first coin.
    let mut conflict = funding_tx.clone();
    conflict.outputs.truncate(1);
    conflict.outputs[0].value = q21_core::amount::Amount::from_units(1);
    assert_ne!(conflict.txid(), funding_tx.txid());

    // The funder proposed a close the acceptor never answered: closing.
    let _ = p.funder.close(cid).unwrap().expect("a close frame");
    assert_eq!(p.funder.info(cid).unwrap().phase, Phase::Closing);
    let h = chain.lock().unwrap().height();
    let gone = |_: &OutPoint| None;
    for m in [&p.funder, &p.acceptor] {
        m.on_connected_block(&[], h, &gone);
        m.on_connected_block(std::slice::from_ref(&conflict), h + 1, &gone);
        assert_ne!(m.info(cid).unwrap().phase, Phase::Closed, "not yet buried");
    }
    // Buried to the channel's settle depth (its funding depth on regtest).
    let depth = u64::from(p.acceptor.info(cid).unwrap().funding_depth);
    for m in [&p.funder, &p.acceptor] {
        m.on_connected_block(&[], h + depth - 1, &gone);
        assert_ne!(m.info(cid).unwrap().phase, Phase::Closed, "not yet buried");
        m.on_connected_block(&[], h + depth, &gone);
        let i = m.info(cid).unwrap();
        assert_eq!(i.phase, Phase::Closed, "given up");
        // Archived as given up, not as a close whose share came back
        // (campaign 10, `regul`).
        let a = m
            .archived()
            .into_iter()
            .find(|a| a.channel_id == cid)
            .expect("archived");
        assert_eq!(a.how, q21_core::channel::manager::ClosedHow::Abandoned);
    }
}

/// Campaign 14, B-T3-1-1: a former peer names, as the funding of a new channel
/// on the same keys (a wallet restored from its backup code derives them
/// again), the OLD channel's funding output, still unspent on chain: every old
/// commitment the acceptor signed would spend it. An honest funder broadcasts
/// only after FundingSigned, so a funding already on chain when the acceptor
/// signed is refused, and the channel forgotten before it opens.
#[test]
fn a_funding_already_on_chain_when_the_acceptor_signed_is_refused() {
    funding_already_on_chain_is_refused([0x1cu8; 32], [0x2du8; 32], None, "b-t3-1-1");
}

/// Campaign 14, B5-1: the margin of the check is the network's funding depth
/// at most — the channel's own is the funder's choice, and a funder asking
/// for 500 confirmations widened the margin enough for an old output to pass.
#[test]
fn a_deep_funding_depth_does_not_widen_the_age_check() {
    funding_already_on_chain_is_refused([0x1du8; 32], [0x2eu8; 32], Some(500), "b5-1");
}

pub(crate) fn funding_already_on_chain_is_refused(
    funder_seed: [u8; 32],
    acceptor_seed: [u8; 32],
    depth: Option<u16>,
    tag: &str,
) {
    let (wallet, chain) = setup(funder_seed);
    // The old channel, opened through the block hook.
    let dir1 = tmpdir(&format!("{tag}-old"));
    let mut p1 = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir1,
    );
    drive(&p1.acceptor, &chain);
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p1.funder.open(A_PEER, capacity, None, None).unwrap();
    p1.queue.push_back((1, hello));
    p1.pump();
    let cid = p1.funder.list()[0].channel_id;
    let funding_output = p1.funder_funding_output(cid);
    let old_funding = chain
        .lock()
        .unwrap()
        .last_txs
        .iter()
        .find(|t| t.outputs.contains(&funding_output))
        .cloned()
        .expect("the old funding was mined at FundingSigned");
    // It is buried well past the funding depth: an output of the past.
    for _ in 0..(3 * DEPTH) {
        chain.lock().unwrap().mine(&[]);
        for (_, f) in drive(&p1.funder, &chain) {
            p1.queue.push_back((1, f));
        }
        for (_, f) in drive(&p1.acceptor, &chain) {
            p1.queue.push_back((0, f));
        }
        p1.pump();
    }
    assert_eq!(p1.acceptor.info(cid).unwrap().phase, Phase::Open);

    // The acceptor restores from its code (fresh folder, same key); the former
    // peer opens again with its old key and "funds" the new channel with the
    // old channel's output.
    let dir2 = tmpdir(&format!("{tag}-new"));
    let mut evil = funder_hooks(wallet.clone(), chain.clone());
    let replay = old_funding.clone();
    evil.fund = Box::new(move |_, _| Ok(replay.clone()));
    let funder = new_manager(
        NET,
        RATE,
        funder_seed,
        dir2.join("funder"),
        DELAY,
        DEPTH,
        evil,
    );
    let acceptor = new_manager(
        NET,
        RATE,
        acceptor_seed,
        dir2.join("acceptor"),
        DELAY,
        DEPTH,
        acceptor_hooks(chain.clone(), Hash256([0x5e; 32])),
    );
    std::fs::create_dir_all(dir2.join("funder")).unwrap();
    std::fs::create_dir_all(dir2.join("acceptor")).unwrap();
    let mut p2 = Pair {
        funder,
        acceptor,
        queue: VecDeque::new(),
    };
    p2.reconnect();
    p2.reconnect();
    // A running node knows its tip: the block hook has run.
    drive(&p2.acceptor, &chain);
    let hello = p2.funder.open(A_PEER, capacity, None, depth).unwrap();
    if sealed() {
        // The new chains are in the condition of the funding: the old output
        // is not that of the new channel, whose id is yet the same. The
        // program of the peer itself finds nothing to name.
        let back = p2.acceptor.deliver(F_PEER, &hello);
        let open = p2.funder.deliver(A_PEER, &back.frames[0]);
        let answer = p2.acceptor.deliver(F_PEER, &open.frames[0]);
        assert_ne!(p2.funder_funding_output(cid), funding_output);
        let named = p2.funder.deliver(A_PEER, &answer.frames[0]);
        assert!(named.frames.is_empty() && named.penalize > 0);
        assert_eq!(p2.acceptor.info(cid).unwrap().funding, None);
        return;
    }
    p2.queue.push_back((1, hello));
    p2.pump();
    assert_eq!(
        p2.funder.list()[0].channel_id,
        cid,
        "same keys, same channel id: the premise"
    );
    assert_eq!(
        p2.acceptor.info(cid).and_then(|i| i.funding),
        p1.acceptor.info(cid).and_then(|i| i.funding),
        "the new channel names the old funding output: the attack"
    );
    // The next block shows the funding deep in the past: refused, forgotten.
    chain.lock().unwrap().mine(&[]);
    for (_, f) in drive(&p2.acceptor, &chain) {
        p2.queue.push_back((0, f));
    }
    p2.pump();
    assert!(
        p2.acceptor.info(cid).is_none(),
        "the acceptor kept a channel funded by an output older than its signature: {:?}",
        p2.acceptor.info(cid).map(|i| i.phase)
    );
}

/// Campaign 14, T3-2: a copy restored from an older backup countersigns no
/// cooperative close the peer sends — neither before the session's
/// reestablish (not yet resynchronized) nor after it (known older).
#[test]
fn a_restored_older_copy_countersigns_no_close() {
    let funder_seed = [0xc3u8; 32];
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, [0xd4u8; 32], "older-no-close");
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    let backup = dir.join("funder-backup");
    restore_dir(&dir.join("funder"), &backup);
    for amount in [2_000_000u64, 500_000] {
        let pay = p.funder.pay(cid, amount).unwrap();
        p.queue.push_back((1, pay));
        p.pump();
    }
    // The peer's close over the latest state, kept for later.
    let close = p.acceptor.close(cid).unwrap().expect("a close frame");
    // The funder's folder is restored from the copy, and the node restarts.
    restore_dir(&backup, &dir.join("funder"));
    p.reload_funder(funder_seed, wallet, chain, &dir);
    assert!(
        p.funder.deliver(A_PEER, &close).frames.is_empty(),
        "a copy not yet resynchronized countersigned the close"
    );
    reconnect(&mut p);
    assert!(p.funder.info(cid).unwrap().behind);
    assert!(
        p.funder.deliver(A_PEER, &close).frames.is_empty(),
        "a copy known to be older countersigned the close"
    );
}

/// Campaign 14, B2: a node still catching up with the chain takes no new
/// channel — it cannot yet tell an output that already exists (an old
/// channel's, named again after a restore) from a new one. Caught up, it does.
#[test]
fn a_node_catching_up_takes_no_new_channel() {
    let funder_seed = [0x1eu8; 32];
    let acceptor_seed = [0x2fu8; 32];
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("catching-up");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let h = chain.lock().unwrap().height();
    let capacity = 4 * MIN_OUTPUT_VALUE * 10;
    p.acceptor.note_chain(h, true);
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    assert!(
        p.acceptor.list().is_empty(),
        "a node catching up accepted a channel"
    );
    p.acceptor.note_chain(h, false);
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    assert_eq!(p.acceptor.list().len(), 1, "caught up, it accepts");
}

/// Campaign 14, RT2-1: a wallet restored from its backup code has lost its
/// channel journals, and the peer can then close at an older state. When that
/// peer reestablishes the channel, the restored node names it to its holder
/// — once — instead of dropping it in silence. A channel it closed and
/// archived itself is not named.
#[test]
fn a_channel_reestablished_after_a_restore_is_named_to_the_holder() {
    let funder_seed = [0x7au8; 32];
    let (mut p, wallet, chain, dir, cid, _capacity) =
        open_channel(funder_seed, [0x8bu8; 32], "unknown-after-restore");
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    // The funder's disk is lost; the wallet comes back from its code, in an
    // empty folder.
    let _ = std::fs::remove_dir_all(dir.join("funder"));
    std::fs::create_dir_all(dir.join("funder")).unwrap();
    p.reload_funder(funder_seed, wallet, chain, &dir);
    assert!(p.funder.unknown_channels().is_empty());
    reconnect(&mut p);
    let told = p.funder.unknown_channels();
    assert_eq!(told.len(), 1, "the unknown channel was dropped in silence");
    assert_eq!(told[0].0, cid);
    assert_eq!(told[0].1, p.acceptor.node_id());
    // Told once: a second session adds nothing.
    reconnect(&mut p);
    assert_eq!(p.funder.unknown_channels().len(), 1);
}

/// Ends the session between the pair, as a lost record does: whatever was
/// still on its way is lost with it. Then a new session comes up, both sides
/// exchange their reestablish, and the pump settles what each owes.
pub(crate) fn kill_session(p: &mut Pair) {
    p.queue.clear();
    p.funder.on_session_closed(A_PEER);
    p.acceptor.on_session_closed(F_PEER);
    reconnect(p);
}

/// Delivers at most `n` of the queued frames, each reply joining the queue,
/// as a session does until it ends.
pub(crate) fn deliver_at_most(p: &mut Pair, n: usize) {
    for _ in 0..n {
        let Some((to, frame)) = p.queue.pop_front() else {
            return;
        };
        let r = if to == 1 {
            p.acceptor.deliver(F_PEER, &frame)
        } else {
            p.funder.deliver(A_PEER, &frame)
        };
        assert_eq!(r.penalize, 0, "a frame was treated as misconduct");
        for f in r.frames {
            p.queue.push_back((1 - to, f));
        }
    }
}

/// The reestablish counters of `cid` each side announces on a new session
/// (its next commitment number, the peer's, the next revocation it sends and
/// the next it expects), read from the reestablish it sends; the pump then
/// settles the session, which owes nothing.
pub(crate) fn announced_counters(p: &mut Pair, cid: Hash256) -> [[u64; 4]; 2] {
    use q21_core::channel::messages::Message;
    let binding = next_binding();
    let (fid, aid) = (p.funder.node_id(), p.acceptor.node_id());
    let from_f = p.funder.session_with(A_PEER, &aid, "", binding);
    let from_a = p.acceptor.session_with(F_PEER, &fid, "", binding);
    let read = |frames: &[Vec<u8>]| -> [u64; 4] {
        let f = frames
            .iter()
            .find(|f| f[..32] == cid.0)
            .expect("a reestablish for the channel");
        match Message::decode(&f[33..]).expect("an engine message") {
            Message::Reestablish {
                local_commit_number,
                remote_commit_number,
                next_revocation_sent,
                next_revocation_recv,
                ..
            } => [
                local_commit_number,
                remote_commit_number,
                next_revocation_sent,
                next_revocation_recv,
            ],
            other => panic!("not a reestablish: {other:?}"),
        }
    };
    let counters = [read(&from_f), read(&from_a)];
    p.queue.extend(from_f.into_iter().map(|f| (1, f)));
    p.queue.extend(from_a.into_iter().map(|f| (0, f)));
    p.pump();
    counters
}

/// Both sides at one state, settled, synchronized, and holding `to_acceptor`
/// on the acceptor's side of a channel of `capacity`: every payment counted
/// once. Each holds its commitment at that state, the latest, unrevoked, and
/// has revoked every one below it, and so has the peer.
pub(crate) fn assert_converged(
    p: &mut Pair,
    cid: Hash256,
    capacity: u64,
    to_acceptor: u64,
    what: &str,
) {
    let (f, a) = (p.funder.info(cid).unwrap(), p.acceptor.info(cid).unwrap());
    assert!(
        !f.in_flight && !a.in_flight && f.synced && a.synced,
        "{what}: still settling"
    );
    assert_eq!(f.state_number, a.state_number, "{what}: one state");
    assert_eq!(a.local_balance, to_acceptor, "{what}: the acceptor's side");
    assert_eq!(
        f.local_balance,
        capacity - to_acceptor,
        "{what}: the funder's side"
    );
    assert_eq!(f.remote_balance, a.local_balance, "{what}");
    assert_eq!(a.remote_balance, f.local_balance, "{what}");
    assert_eq!(f.pending_incoming + a.pending_incoming, 0, "{what}");
    let n = f.state_number;
    for (side, c) in announced_counters(p, cid).iter().enumerate() {
        assert_eq!(
            *c,
            [n + 1, n + 1, n, n],
            "{what}: side {side} holds state {n} unrevoked, and every state below revoked"
        );
    }
    // Both copies of the latest commitment are signed and complete.
    assert!(p.funder.signed_commitment(cid, n).is_some(), "{what}");
    assert!(p.acceptor.signed_commitment(cid, n).is_some(), "{what}");
}

/// A session lost at every point of a payment — before its Update arrives,
/// after it but before the Ack, after the Ack but before the Revoke, and
/// once complete — by either side, and of two payments crossed at the same
/// moment: the next session's reestablish sends again what was lost, and
/// both sides reach the same state, every payment counted once, nothing
/// revoked that either side still holds as its latest.
#[test]
fn a_session_lost_at_every_point_of_a_payment_reconciles_both_sides() {
    let (mut p, _wallet, _chain, _dir, cid, capacity) =
        open_channel([0xd7u8; 32], [0xd8u8; 32], "lost-every-point");
    let mut to_acceptor = 0u64;
    // One way, then the other: Update, Ack, Revoke.
    for (payer, amount) in [(0u64, 300_000u64), (1, 50_000)] {
        for lost_after in 0..=3 {
            let what = format!("side {payer} paying, session lost after {lost_after} frames");
            let mgr = if payer == 0 { &p.funder } else { &p.acceptor };
            let frame = mgr.pay(cid, amount).unwrap();
            p.queue.push_back((1 - payer, frame));
            deliver_at_most(&mut p, lost_after);
            kill_session(&mut p);
            to_acceptor = if payer == 0 {
                to_acceptor + amount
            } else {
                to_acceptor - amount
            };
            assert_converged(&mut p, cid, capacity, to_acceptor, &what);
        }
    }
    // Both at once: two Updates, two Revokes, the merge's Update, its Ack
    // and its Revoke.
    for lost_after in 0..=8 {
        let what = format!("crossed payments, session lost after {lost_after} frames");
        let from_f = p.funder.pay(cid, 20_000).unwrap();
        let from_a = p.acceptor.pay(cid, 7_000).unwrap();
        p.queue.push_back((1, from_f));
        p.queue.push_back((0, from_a));
        deliver_at_most(&mut p, lost_after);
        kill_session(&mut p);
        to_acceptor = to_acceptor + 20_000 - 7_000;
        assert_converged(&mut p, cid, capacity, to_acceptor, &what);
    }
    // And the channel keeps paying.
    let m = p.funder.pay(cid, 1_000).unwrap();
    p.queue.push_back((1, m));
    p.pump();
    assert_converged(&mut p, cid, capacity, to_acceptor + 1_000, "after");
}

/// A side whose share cannot pay the close fee, the one that did not fund a
/// new channel, is told so and what to do. It was told "BadParameters" (load
/// tests of 0.6.6). The other side closes as before.
#[test]
fn a_share_that_cannot_pay_the_close_fee_is_said_so() {
    let (funder_seed, acceptor_seed) = ([0x7bu8; 32], [0x7cu8; 32]);
    let (wallet, chain) = setup(funder_seed);
    let dir = tmpdir("unpaid-close");
    let mut p = managers(
        funder_seed,
        acceptor_seed,
        wallet.clone(),
        chain.clone(),
        Hash256([0x5e; 32]),
        &dir,
    );
    let capacity = {
        let w = wallet.lock().unwrap();
        let c = chain.lock().unwrap();
        (w.balance(&c.chain.utxo, c.chain.height()).units() / 4).max(2 * MIN_OUTPUT_VALUE)
    };
    let hello = p.funder.open(A_PEER, capacity, None, None).unwrap();
    p.queue.push_back((1, hello));
    p.pump();
    let cid = p.funder.list()[0].channel_id;
    for _ in 0..DEPTH {
        chain.lock().unwrap().mine(&[]);
    }
    let rf = p.funder.funding_confirmed(cid).unwrap();
    let ra = p.acceptor.funding_confirmed(cid).unwrap();
    p.queue.push_back((1, rf));
    p.queue.push_back((0, ra));
    p.pump();
    let err = p.acceptor.close(cid).unwrap_err();
    assert_eq!(err, q21_core::channel::manager::CLOSE_UNPAID);
    assert!(err.contains("cannot pay the closing fee"), "{err}");
    assert!(p.funder.close(cid).unwrap().is_some());
}

/// The frames a manager sent by itself, with the connection of each.
pub(crate) type SentFrames = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

/// Two managers whose sessions proved an identity address to each other, the
/// acceptor accepting by itself only from those its holder knows. What the
/// acceptor sends by itself goes to `sent`.
pub(crate) struct Strangers {
    p: Pair,
    capacity: u64,
    known: Arc<Mutex<Vec<Hash256>>>,
    sent: SentFrames,
    /// What the funder sends by itself.
    asked: SentFrames,
}

pub(crate) fn strangers(seed: u8, tag: &str) -> Strangers {
    let (wallet, chain) = setup([seed; 32]);
    let p = managers(
        [seed; 32],
        [seed + 1; 32],
        wallet,
        chain,
        Hash256([0x5e; 32]),
        &tmpdir(tag),
    );
    let known = Arc::new(Mutex::new(Vec::new()));
    let book = known.clone();
    p.acceptor
        .set_known(Box::new(move |owner| book.lock().unwrap().contains(owner)));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let to = sent.clone();
    p.acceptor.set_outbound(Box::new(move |peer, frame| {
        to.lock().unwrap().push((peer, frame));
        true
    }));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let to = asked.clone();
    p.funder.set_outbound(Box::new(move |peer, frame| {
        to.lock().unwrap().push((peer, frame));
        true
    }));
    p.acceptor.set_session_owner(F_PEER, p.funder.own_owner());
    p.funder.set_session_owner(A_PEER, p.acceptor.own_owner());
    Strangers {
        p,
        capacity: 4 * MIN_OUTPUT_VALUE,
        known,
        sent,
        asked,
    }
}

impl Strangers {
    /// The funder asks for a channel; what the acceptor answers at once.
    fn ask(&self) -> Vec<Vec<u8>> {
        let hello = self
            .p
            .funder
            .open(A_PEER, self.capacity, None, None)
            .unwrap();
        let r = self.p.acceptor.deliver(F_PEER, &hello);
        assert_eq!(r.penalize, 0, "asking is no misconduct");
        r.frames
    }

    fn owner(&self) -> Hash256 {
        self.p.funder.own_owner()
    }

    /// The holder confirmed the words, with the request `seen` on screen:
    /// written in the book, then said.
    fn confirm(&self, seen: Option<u64>) -> Option<bool> {
        self.known.lock().unwrap().push(self.owner());
        self.p.acceptor.answer_ask(&self.owner(), seen)
    }

    /// The request of the only person asking.
    fn shown(&self) -> Option<u64> {
        let asks = self.p.acceptor.asks();
        assert!(asks.len() <= 1);
        asks.first().map(|a| a.id)
    }

    /// Someone else, on connection `n`, asks for a channel; whether they are
    /// shown.
    fn stranger(&self, n: u64) -> bool {
        let hello = self
            .p
            .funder
            .open(A_PEER, self.capacity, None, None)
            .unwrap();
        session(&self.p.acceptor, n, &id_of(n));
        self.p
            .acceptor
            .set_session_owner(n, Hash256([(n % 251) as u8 + 1; 32]));
        assert!(self.p.acceptor.deliver(n, &hello).frames.is_empty());
        self.shows(n)
    }

    fn shows(&self, n: u64) -> bool {
        self.p.acceptor.asks().iter().any(|a| a.connection == n)
    }

    /// The other side of connection `n` asks to compare words; `reveal`: goes
    /// through with it, and the words are there.
    fn words(&self, n: u64, reveal: bool) {
        use q21_core::channel::verify::State;
        self.p.funder.start_verification(A_PEER, 4).unwrap();
        let (_, commit) = self.asked.lock().unwrap().pop().expect("a commitment");
        let back = self.p.acceptor.deliver(n, &commit).frames;
        assert_eq!(back.len(), 1);
        if reveal {
            for f in self.p.funder.deliver(A_PEER, &back[0]).frames {
                self.p.acceptor.deliver(n, &f);
            }
        }
        let state = self.p.acceptor.verification(n);
        assert_eq!(matches!(state, Some(State::Ready { .. })), reveal);
    }

    /// What the acceptor sent reaches the funder, and the rest follows.
    fn deliver_sent(&mut self) {
        for (peer, frame) in self.sent.lock().unwrap().drain(..) {
            assert_eq!(peer, F_PEER);
            self.p.queue.push_back((0, frame));
        }
        self.p.pump();
    }
}

/// Someone the holder does not know: nothing opens, nothing is spent, and the
/// request is shown. The words confirmed, the channel opens by itself, with
/// nothing asked again; the next one is accepted at once.
#[test]
fn a_channel_from_a_stranger_opens_once_its_words_are_confirmed() {
    let mut s = strangers(0x31, "asks-confirm");
    assert!(s.ask().is_empty(), "accepted from someone unknown");
    assert_eq!(s.p.acceptor.pending_opens().1, 0, "a place is taken");
    let asks = s.p.acceptor.asks();
    assert_eq!(asks.len(), 1);
    assert_eq!(
        (asks[0].connection, asks[0].owner, asks[0].capacity),
        (F_PEER, s.owner(), s.capacity)
    );
    assert!(asks[0].in_time);
    assert!(s.p.funder.list().is_empty() && s.p.acceptor.list().is_empty());
    // Asked again meanwhile: one request, not two.
    assert!(s.ask().is_empty());
    assert_eq!(s.p.acceptor.asks().len(), 1);

    let seen = s.shown();
    assert_eq!(s.confirm(seen), Some(true));
    assert!(s.p.acceptor.asks().is_empty());
    s.deliver_sent();
    assert_eq!(s.p.funder.list().len(), 1, "it did not open");
    assert_eq!(s.p.acceptor.list().len(), 1);
    assert_eq!(s.confirm(None), None);
    assert_eq!(s.confirm(seen), Some(false), "answered twice");
    assert!(s.sent.lock().unwrap().is_empty());

    // Known from now on.
    assert!(!s.ask().is_empty(), "a known person has to wait");
    assert!(s.p.acceptor.asks().is_empty());
}

/// Confirmed after the opener stopped waiting: nothing is sent, since a late
/// answer counts against its sender; the opener asks again and is accepted.
#[test]
fn words_confirmed_too_late_are_for_the_next_request() {
    use q21_core::channel::manager::{ASK_ANSWER_FOR, PENDING_OPEN_TTL};
    assert!(ASK_ANSWER_FOR + std::time::Duration::from_secs(20) <= PENDING_OPEN_TTL);
    let mut s = strangers(0x33, "asks-late");
    assert!(s.ask().is_empty());
    s.words(F_PEER, true);
    s.p.acceptor.age_asks(ASK_ANSWER_FOR);
    assert!(!s.p.acceptor.asks()[0].in_time, "said to be in time");
    let seen = s.shown();
    assert_eq!(s.confirm(seen), Some(false));
    assert!(s.sent.lock().unwrap().is_empty(), "answered too late");
    let back = s.ask();
    assert_eq!(back.len(), 1);
    for f in back {
        s.p.queue.push_back((0, f));
    }
    s.p.pump();
    assert_eq!(s.p.funder.list().len(), 1);
}

/// Refused: forgotten, not shown again for a while, and not a word to the
/// other side; the words confirmed after all lift the refusal. A connection
/// that ends takes its request with it.
#[test]
fn a_refused_request_is_not_shown_again() {
    let s = strangers(0x35, "asks-refused");
    assert!(s.ask().is_empty());
    assert!(!s.p.acceptor.refuse_ask(F_PEER + 7), "another connection");
    assert!(s.p.acceptor.refuse_ask(F_PEER));
    assert!(!s.p.acceptor.refuse_ask(F_PEER));
    assert!(s.p.acceptor.asks().is_empty());
    assert!(s.ask().is_empty(), "a refusal opens a channel");
    assert!(s.p.acceptor.asks().is_empty(), "shown again");
    assert!(s.sent.lock().unwrap().is_empty());
    assert_eq!(s.confirm(None), None);
    assert!(!s.ask().is_empty(), "refused for good");

    let s = strangers(0x37, "asks-gone");
    assert!(s.ask().is_empty());
    s.p.acceptor.on_session_closed(F_PEER);
    assert!(s.p.acceptor.asks().is_empty(), "kept without a connection");
}

/// The words confirmed for one person open nothing for another, on the same
/// connection or not; and a session of somebody else on that connection does
/// not receive the answer.
#[test]
fn a_confirmation_answers_that_person_alone() {
    let s = strangers(0x39, "asks-other");
    assert!(s.ask().is_empty());
    let other = Hash256([0x77; 32]);
    s.known.lock().unwrap().push(other);
    let seen = s.shown();
    assert_eq!(s.p.acceptor.answer_ask(&other, None), None);
    assert_eq!(s.p.acceptor.answer_ask(&other, seen), Some(false));
    assert_eq!(s.p.acceptor.asks().len(), 1);
    s.p.acceptor.set_session_owner(F_PEER, other);
    assert_eq!(s.confirm(seen), Some(false));
    assert!(s.sent.lock().unwrap().is_empty(), "sent to somebody else");
}

/// What is answered is the request the holder read, not the last one: asked
/// again for another amount in between, nothing opens before it was read.
#[test]
fn only_the_request_that_was_read_is_answered() {
    let mut s = strangers(0x3f, "asks-read");
    let owner = s.owner();
    assert!(!s.p.acceptor.asks_another(&owner, None));
    assert!(s.ask().is_empty());
    let first = s.shown();
    assert!(!s.p.acceptor.asks_another(&owner, first));
    assert!(s.p.acceptor.asks_another(&owner, None), "nobody read it");
    s.capacity *= 2;
    assert!(s.ask().is_empty());
    let second = s.shown();
    assert_ne!(first, second);
    assert_eq!(s.p.acceptor.asks()[0].capacity, s.capacity);
    assert!(s.p.acceptor.asks_another(&owner, first), "taken for it");
    assert!(!s.p.acceptor.asks_another(&owner, second));
    assert_eq!(s.confirm(first), Some(false));
    assert!(s.sent.lock().unwrap().is_empty(), "opened unread");
    // One past its time opens nothing: it holds nobody up.
    s.known.lock().unwrap().clear();
    assert!(s.ask().is_empty());
    s.words(F_PEER, true);
    s.p.acceptor
        .age_asks(q21_core::channel::manager::ASK_ANSWER_FOR);
    assert!(s.shown().is_some() && !s.p.acceptor.asks_another(&owner, None));
}

/// A person this wallet already has or had a channel with is known, as it
/// always was: an opening with them is accepted by itself, whatever the book.
#[test]
fn whoever_had_a_channel_here_is_not_asked_for_words() {
    let (mut p, wallet, chain, dir, cid, capacity) =
        open_channel([0x3b; 32], [0x3c; 32], "asks-again");
    p.acceptor.set_known(Box::new(|_| false));
    p.acceptor.set_session_owner(F_PEER, p.funder.own_owner());
    let owner = p.acceptor.own_owner();
    p.funder.set_session_owner(A_PEER, owner);
    let ask = |p: &Pair| {
        let hello = p.funder.open(A_PEER, capacity / 2, None, None).unwrap();
        p.acceptor.deliver(F_PEER, &hello).frames
    };
    assert!(!ask(&p).is_empty(), "with a channel open");
    // The channel in use goes on without a word.
    let pay = p.funder.pay(cid, 1_000_000).unwrap();
    p.queue.push_back((1, pay));
    p.pump();
    assert_eq!(p.acceptor.history(cid).len(), 1);
    // Closed: still known.
    let close = p.funder.close(cid).unwrap().expect("a close frame");
    p.queue.push_back((1, close));
    p.pump();
    drive(&p.funder, &chain);
    drive(&p.acceptor, &chain);
    bury(&[&p.funder, &p.acceptor], &chain);
    assert_eq!(p.acceptor.info(cid).unwrap().phase, Phase::Closed);
    assert!(!ask(&p).is_empty(), "with a channel closed");
    // After a restart, when only the archives have it. Someone else on that
    // connection is not taken for them.
    let hello = p.acceptor.open(F_PEER, capacity / 2, None, None).unwrap();
    drop(p);
    let reloaded = one_manager([0x3b; 32], wallet, chain, &dir.join("funder"));
    reloaded.set_known(Box::new(|_| false));
    assert!(reloaded.info(cid).is_none() && reloaded.archived().len() == 1);
    session(&reloaded, A_PEER, &id_of(A_PEER));
    reloaded.set_session_owner(A_PEER, Hash256([0x55; 32]));
    assert!(reloaded.deliver(A_PEER, &hello).frames.is_empty());
    reloaded.set_session_owner(A_PEER, owner);
    assert!(
        !reloaded.deliver(A_PEER, &hello).frames.is_empty(),
        "with a channel of the archives"
    );
}

/// Requests are bounded, one for each identity. A crowd of strangers keeps
/// nobody out: the oldest one without words gives its place up, and whoever
/// has words to compare, or is being shown them, keeps theirs.
#[test]
fn a_crowd_of_strangers_keeps_nobody_out() {
    use q21_core::channel::manager::MAX_ASKS;
    let most = MAX_ASKS as u64;
    let s = strangers(0x3d, "asks-crowd");
    let count = || s.p.acceptor.asks().len();
    for n in 100..100 + most {
        assert!(s.stranger(n));
    }
    // Two connections of one identity count once.
    assert!(s.stranger(100 + 251) && !s.shows(100) && count() == MAX_ASKS);
    // The places are taken: the friend has one, the oldest stranger is gone.
    assert!(s.ask().is_empty());
    assert!(s.shows(F_PEER) && !s.shows(101) && s.shows(102));
    assert_eq!(count(), MAX_ASKS);
    // With words, and so for the one whose words this holder asked for;
    // not for one who asks for words and never goes through with it.
    s.words(F_PEER, true);
    s.p.acceptor.start_verification(102, 6).unwrap();
    s.words(103, false);
    for n in 200..200 + 3 * most {
        assert!(s.stranger(n), "a newcomer kept out");
        assert_eq!(count(), MAX_ASKS);
    }
    assert!(s.shows(F_PEER) && s.shows(102), "pushed out by a crowd");
    assert!(!s.shows(103), "a place held by words never drawn");
    // Words to compare on every one of them: none is taken away.
    let there: Vec<u64> = s.p.acceptor.asks().iter().map(|a| a.connection).collect();
    for n in there.iter().filter(|n| **n != F_PEER && **n != 102) {
        s.words(*n, true);
    }
    assert!(!s.stranger(300), "words on screen taken away");
    let still: Vec<u64> = s.p.acceptor.asks().iter().map(|a| a.connection).collect();
    assert_eq!(still, there);
}

/// Past its time a request gives its place up. Its card stays for whoever has
/// words to confirm, to be told to ask again; for the others it goes.
#[test]
fn a_request_past_its_time_gives_its_place_up() {
    use q21_core::channel::manager::{ASK_ANSWER_FOR, ASK_SHOWN_FOR, MAX_ASKS};
    let most = MAX_ASKS as u64;
    let s = strangers(0x4b, "asks-past");
    for n in 100..100 + most {
        assert!(s.stranger(n));
        if n > 100 {
            s.words(n, true);
        }
    }
    s.p.acceptor.age_asks(ASK_ANSWER_FOR);
    let asks = s.p.acceptor.asks();
    assert_eq!(asks.len(), MAX_ASKS - 1);
    assert!(!s.shows(100), "shown without words");
    assert!(asks.iter().all(|a| !a.in_time));
    // All the places are free again, words or not.
    for n in 200..200 + most {
        assert!(s.stranger(n), "a place held past its time");
        s.words(n, true);
    }
    assert!(!s.stranger(300), "more than the places");
    // As many past their time, the last ones.
    s.p.acceptor.age_asks(ASK_ANSWER_FOR);
    let asks = s.p.acceptor.asks();
    assert_eq!(asks.len(), MAX_ASKS);
    assert!(asks.iter().all(|a| a.connection >= 200));
    s.p.acceptor.age_asks(ASK_SHOWN_FOR);
    assert!(s.p.acceptor.asks().is_empty(), "shown for ever");
}
