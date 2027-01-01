//! The seals of a node, on the network: what arrives, what leaves, and the
//! two threads that see to it. What is decided is in [`crate::seals`].
//!
//! The thread that reads a peer does nothing but put a seal on the desk, or
//! answer a question from memory. One thread checks, passes on, compares the
//! table with the chain and asks the peers; another writes the file, so that
//! a slow disk holds back no seal. Neither ever holds the lock of the node
//! for more than a page of lookups, or one block to read.
//!
//! The first also answers the old states that come in blocks: see
//! [`super::tower`].

use super::{unix_now, Message, Node};
use crate::address::Network;
use crate::hash::Hash256;
use crate::seals::desk::{Seals, State, NAP};
use crate::seals::log::{Log, FILE};
use crate::seals::own::Own;
use crate::seals::relay::Heard;
use crate::seals::table::LIMIT;
use crate::seals::tower::Tower;
use crate::seals::Outputs;
use crate::tx::OutPoint;
use crate::utxo::UtxoEntry;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Cost of a seal that is false, or of an output that is no channel: no node
/// passes one on without having checked it, and it cost this one up to a
/// tenth of a second. Two are enough to disconnect.
pub const MISCONDUCT_FALSE_SEAL: u32 = 50;

/// Cost of an answer to a question that was not asked.
pub const MISCONDUCT_UNASKED_SEALS: u32 = 10;

/// How often the chain is looked at for a new tip.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// How long a tip must stand for a node to hold it for the one of the
/// network, when it is too old to tell by itself: see [`Stand`].
const STILL: Duration = Duration::from_secs(600);
/// Seals that leave at once, the desk being held.
const LEAVING: usize = 256;
/// Seals checked before anything else is looked at.
const IN_A_ROW: usize = 64;
/// Tips remembered, to find where a reorganization began: more than the
/// deepest a node accepts.
const TIPS: usize = crate::consensus::MAX_REORG_DEPTH as usize + 80;

/// Can there be sealed channels on `network`? On the main one their rule has
/// no height: nothing is kept, asked or said there.
fn has_seals(network: Network) -> bool {
    crate::forfeit::may_appear_on(network)
}

/// The seals of a node, once it keeps them.
#[derive(Default)]
pub(super) struct Service {
    seals: OnceLock<Seals>,
    /// What is told of this node's own channels.
    pub(super) own: Mutex<Own>,
    /// The old states this node has answered since its start.
    pub(super) penalties: AtomicU64,
    /// Rung when something lies on the desk.
    bell: (Mutex<bool>, Condvar),
    /// The file, as last written: its size, and when, in Unix seconds, 0 for
    /// never; and whether the last write of the run is done.
    bytes: AtomicU64,
    written: AtomicU64,
    closed: AtomicBool,
}

impl Service {
    fn ring(&self) {
        let (rung, bell) = &self.bell;
        *rung.lock().unwrap_or_else(|e| e.into_inner()) = true;
        bell.notify_one();
    }

    /// Sleeps until the bell rings, for `most` at the most.
    fn wait(&self, most: Duration) {
        let (rung, bell) = &self.bell;
        let guard = rung.lock().unwrap_or_else(|e| e.into_inner());
        let guard = bell.wait_timeout_while(guard, most, |rung| !*rung);
        match guard {
            Ok((mut rung, _)) => *rung = false,
            Err(e) => *e.into_inner().0 = false,
        }
    }

    fn note(&self, log: &Log) {
        self.bytes.store(log.len(), Ordering::Relaxed);
        let secs = log
            .written()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        self.written.store(secs, Ordering::Relaxed);
    }
}

/// What a node says of its seals ([`Node::seal_info`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealInfo {
    pub state: State,
    /// The size of the file, and when it was last written by this run, in
    /// Unix seconds.
    pub file_bytes: u64,
    pub last_write: Option<u64>,
    /// The old states answered since the start: a penalty made for each.
    pub penalties: u64,
}

/// The chain of a node, as a check looks at it: locked for each look.
pub(super) struct View<'a>(pub(super) &'a Node);

impl Outputs for View<'_> {
    fn unspent(&self, o: &OutPoint) -> Option<UtxoEntry> {
        let g = self.0.shared.lock().unwrap();
        g.chain.utxo.get(o).copied()
    }

    fn tip(&self) -> u64 {
        self.0.height()
    }

    fn there(&self, of: &[OutPoint]) -> (u64, Vec<bool>) {
        let g = self.0.shared.lock().unwrap();
        let there = of.iter().map(|o| g.chain.utxo.contains(o)).collect();
        (g.chain.height(), there)
    }
}

/// The tips this node was seen at, to know what a new one changed.
#[derive(Default)]
struct Tips(VecDeque<(u64, Hash256)>);

impl Tips {
    /// The tip now, and what the chain has at a height. `None` if it has not
    /// moved since the last call; else the height up to which it is known to
    /// be the one it was: see [`crate::seals::table::settle`].
    fn moved(&mut self, now: (u64, Hash256), at: impl Fn(u64) -> Option<Hash256>) -> Option<u64> {
        if self.0.back() == Some(&now) {
            return None;
        }
        let mut sure = u64::MAX;
        while let Some((height, id)) = self.0.back() {
            if at(*height) == Some(*id) {
                break;
            }
            self.0.pop_back();
            sure = self.0.back().map_or(0, |(height, _)| *height);
        }
        self.0.push_back(now);
        if self.0.len() > TIPS {
            self.0.pop_front();
        }
        Some(sure)
    }
}

/// Where a node stands, to know whether it has the chain of the network.
/// Before, it can check no channel, and would find the fundings of all
/// missing.
#[derive(Clone, Copy, Debug)]
struct Stand {
    height: u64,
    /// The height of the last block its network is anchored at.
    anchor: u64,
    /// Its tip is more than a day old.
    old: bool,
    /// How long its tip has not moved.
    still: Duration,
    /// How many peers it has called, and the height that its peers claim.
    called: usize,
    claimed: u64,
}

impl Stand {
    /// At the tip, when no peer claims more, and the tip is recent; or, when
    /// it is old, if it has stood for ten minutes and a peer this node has
    /// called claims no more. A network whose miners all rest has an old tip
    /// and nothing above it: its channels go on, and so must their seals. A
    /// node that is behind moves, or is told of a height above its own.
    fn at_the_tip(&self) -> bool {
        self.claimed <= self.height
            && self.height >= self.anchor
            && (!self.old || (self.still >= STILL && self.called > 0))
    }
}

impl Node {
    /// From now on this node keeps the seals of the channels it hears of,
    /// passes them on, and asks its peers for theirs; with `folder`, it
    /// writes them there ([`FILE`]) and reads them back first. To be called
    /// once, before the node listens or calls anybody. Nothing where no
    /// sealed channel can exist.
    pub fn keep_seals(&self, folder: Option<&Path>) -> std::io::Result<()> {
        self.keep_seals_up_to(folder, LIMIT)
    }

    /// [`Node::keep_seals`] for a table of another size.
    pub fn keep_seals_up_to(&self, folder: Option<&Path>, limit: usize) -> std::io::Result<()> {
        if !has_seals(self.shared.lock().unwrap().network) {
            return Ok(());
        }
        let (log, table) = match folder {
            Some(folder) => {
                let (log, table) = Log::open(&folder.join(FILE), limit);
                (Some(log), table)
            }
            None => (None, crate::seals::table::Table::new(limit)),
        };
        if self
            .seals
            .seals
            .set(Seals::new(table, limit, Instant::now()))
            .is_err()
        {
            return Ok(());
        }
        let node = self.clone();
        std::thread::Builder::new()
            .name("seals".into())
            .spawn(move || node.tend_seals())?;
        match log {
            Some(log) => {
                self.seals.note(&log);
                let node = self.clone();
                std::thread::Builder::new()
                    .name("seals-file".into())
                    .spawn(move || node.write_seals(log))?;
            }
            None => self.seals.closed.store(true, Ordering::Relaxed),
        }
        Ok(())
    }

    /// What this node has of seals; `None` if it keeps none.
    pub fn seal_info(&self) -> Option<SealInfo> {
        let state = self.seals.seals.get()?.state();
        let written = self.seals.written.load(Ordering::Relaxed);
        Some(SealInfo {
            state,
            file_bytes: self.seals.bytes.load(Ordering::Relaxed),
            last_write: (written > 0).then_some(written),
            penalties: self.seals.penalties.load(Ordering::Relaxed),
        })
    }

    /// The seals themselves, for the tests and the labs.
    pub fn seals(&self) -> Option<&Seals> {
        self.seals.seals.get()
    }

    /// Waits for the last write of the file, once the node is stopping
    /// ([`Node::shutdown`]), for `most` at the most.
    pub fn close_seals(&self, most: Duration) {
        let Some(until) = Instant::now().checked_add(most) else {
            return;
        };
        while self.seals().is_some()
            && !self.seals.closed.load(Ordering::Relaxed)
            && Instant::now() < until
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub(super) fn seal_peer_joined(&self, id: u64) {
        if let Some(seals) = self.seals() {
            seals.joined(id, Instant::now());
            // Gone meanwhile: its leaving may have been told first.
            if !self.shared.lock().unwrap().peers.contains_key(&id) {
                seals.left(id);
            }
        }
    }

    pub(super) fn seal_peer_left(&self, id: u64) {
        if let Some(seals) = self.seals() {
            seals.left(id);
        }
    }

    /// A message about seals, from a peer that reads them. What to answer, if
    /// anything; or what it costs its sender. Called by the thread that reads
    /// that peer, the lock of the node being free.
    pub(super) fn seal_message(&self, id: u64, m: Message) -> Result<Option<Message>, u32> {
        let Some(seals) = self.seals() else {
            return Ok(None);
        };
        let now = Instant::now();
        match m {
            Message::Seal(seal) => {
                self.seal_said(id, &seal);
                // Rung for the first of a queue only: a flood does not wake
                // that thread for nothing.
                if seals.heard(id, seal, now) == Heard::First {
                    self.seals.ring();
                }
                Ok(None)
            }
            Message::GetSeals(question) => Ok(seals.asked(id, &question, now).map(Message::Seals)),
            Message::Seals(page) => {
                for seal in page.entries.iter().flat_map(|told| told.seals()) {
                    self.seal_said(id, &seal);
                }
                if !seals.answered(id, page, now) {
                    return Err(MISCONDUCT_UNASKED_SEALS);
                }
                self.seals.ring();
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Where this node stands; `since` is when it was first seen at its
    /// present tip, and is kept up to date here.
    fn stand(&self, since: &mut (Hash256, Instant), now: Instant) -> Stand {
        let claimed = self.max_announced_height();
        let g = self.shared.lock().unwrap();
        if since.0 != g.chain.tip_id() {
            *since = (g.chain.tip_id(), now);
        }
        let age = unix_now().saturating_sub(g.chain.tip().time);
        let called = g.peers.values().filter(|p| p.handshaked && p.outbound);
        Stand {
            height: g.chain.height(),
            anchor: crate::validate::last_anchor_height(g.network),
            // The chains of regtest are dated as the tests please.
            old: g.network != Network::Regtest && age > crate::chain::RECENT_TIP_SECS,
            still: now.saturating_duration_since(since.1),
            called: called.count(),
            claimed,
        }
    }

    /// The thread of the seals.
    fn tend_seals(&self) {
        let Some(seals) = self.seals() else {
            return;
        };
        give_way();
        let mut tips = Tips::default();
        let mut tower = Tower::default();
        let mut next_look = Instant::now();
        let mut ready = false;
        let mut since = (Hash256::ZERO, Instant::now());
        let mut random = unix_now() ^ self.shared.lock().unwrap().nonce;
        while !self.is_stopped() {
            let now = Instant::now();
            if now >= next_look {
                next_look = now + LOOK_EVERY;
                ready = self.stand(&mut since, now).at_the_tip();
                if ready {
                    random = random
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    self.look_around(seals, &mut tips, &mut tower, random >> 33);
                }
            }
            let mut busy = false;
            for _ in 0..IN_A_ROW {
                let done = ready.then(|| seals.work(&View(self), Instant::now));
                let Some(done) = done.flatten() else {
                    break;
                };
                busy = true;
                if let Some((peer, _)) = done.guilty {
                    if !self.penalize(peer, MISCONDUCT_FALSE_SEAL, "false seal") {
                        self.disconnect(peer);
                    }
                }
                if let Some((peer, question)) = done.ask {
                    self.send_to(peer, &Message::GetSeals(question));
                }
                if let Some(channel) = done.learned {
                    tower.learned(&channel, seals.table());
                }
            }
            busy |= ready && self.watch_from(&mut tower, seals);
            let leaving = seals.leaving(LEAVING, Instant::now());
            busy |= !leaving.is_empty();
            for (peer, seal) in leaving {
                self.send_to(peer, &Message::Seal(seal));
            }
            if !busy {
                let now = Instant::now();
                let wake = seals.wake().into_iter().chain(tower.wake());
                let wake = wake.min().filter(|_| ready);
                let nap = wake.map_or(NAP, |at| at.saturating_duration_since(now));
                // Never so short that this thread turns for nothing.
                self.seals.wait(nap.clamp(Duration::from_millis(2), NAP));
            }
        }
    }

    /// Once a second, at the tip: a new block, and what to ask the peers.
    fn look_around(&self, seals: &Seals, tips: &mut Tips, tower: &mut Tower, random: u64) {
        let (height, moved) = {
            let g = self.shared.lock().unwrap();
            let tip = (g.chain.height(), g.chain.tip_id());
            (tip.0, tips.moved(tip, |height| g.chain.active_at(height)))
        };
        if let Some(sure) = moved {
            seals.new_tip(&View(self), sure, Instant::now());
            tower.new_tip(height, sure, seals.table());
        }
        self.tell_own_seals(seals, tower, random);
        let called: Vec<(u64, SocketAddr)> = {
            let g = self.shared.lock().unwrap();
            g.peers
                .iter()
                .filter(|(_, p)| p.handshaked && p.outbound && super::reads_seals(p.version))
                .map(|(id, p)| (*id, p.addr))
                .collect()
        };
        for (peer, question) in seals.questions(&called, random, Instant::now()) {
            self.send_to(peer, &Message::GetSeals(question));
        }
    }

    /// The thread of the file.
    fn write_seals(&self, mut log: Log) {
        let Some(seals) = self.seals() else {
            return;
        };
        while !self.is_stopped() {
            log.tend(seals.table(), Instant::now());
            self.seals.note(&log);
            std::thread::sleep(Duration::from_millis(200));
        }
        log.close(seals.table());
        self.seals.closed.store(true, Ordering::Relaxed);
    }
}

/// This thread comes after the others when the processor is short. On Linux
/// a thread has a priority of its own; elsewhere the rests it takes are what
/// bounds it.
fn give_way() {
    #[cfg(target_os = "linux")]
    // SAFETY: changes the scheduling of the calling thread, and nothing else;
    // a refusal is without effect.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 10);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a new tip changed: nothing below the last block that both the
    /// chain of before and the one of now have.
    #[test]
    fn a_new_tip_tells_where_the_chain_forked() {
        // A block is its height and its branch.
        let id = |height: u64, branch: u8| {
            let mut h = [branch; 32];
            h[..8].copy_from_slice(&height.to_le_bytes());
            Hash256(h)
        };
        // The chain of branch 1, which left branch 0 after `fork`.
        let chain =
            |fork: u64, tip: u64| move |h: u64| (h <= tip).then(|| id(h, u8::from(h > fork)));
        let mut tips = Tips::default();
        let whole = chain(u64::MAX, 100);
        assert_eq!(tips.moved((50, id(50, 0)), whole), Some(u64::MAX));
        assert_eq!(tips.moved((50, id(50, 0)), whole), None);
        for h in [51, 52, 60, 61] {
            assert_eq!(tips.moved((h, id(h, 0)), whole), Some(u64::MAX), "{h}");
        }
        // 61 replaced, then the chain goes on.
        let one = chain(60, 62);
        assert_eq!(tips.moved((62, id(62, 1)), one), Some(60));
        assert_eq!(tips.moved((63, id(63, 1)), chain(60, 63)), Some(u64::MAX));
        // The fork is between two tips that were seen: the lower one counts.
        let mut tips = Tips::default();
        for h in [51, 52, 60] {
            tips.moved((h, id(h, 0)), whole);
        }
        assert_eq!(tips.moved((70, id(70, 1)), chain(55, 70)), Some(52));
        // Shorter, and heavier.
        assert_eq!(
            tips.moved((54, id(54, 9)), |h| (h < 52).then(|| id(h, 0))),
            Some(51)
        );
        // Below all that was seen: nothing is sure.
        assert_eq!(tips.moved((90, id(90, 1)), chain(10, 90)), Some(0));
    }

    /// Whatever asks for it, none of the three messages leaves for a peer that
    /// would take it for a malformed frame.
    #[test]
    fn nothing_leaves_for_an_older_peer() {
        use crate::chain::{genesis_block, Chain};
        use crate::seals::page::{Page, Question};
        use crate::seals::{Seal, Side};
        use std::io::{Read, Write};
        let net = Network::Regtest;
        let node = Node::new(net, Chain::new(net, genesis_block(net)));
        let addr = node.listen("127.0.0.1:0").unwrap();
        let o = OutPoint {
            txid: Hash256([9; 32]),
            index: 0,
        };
        let question = Question {
            after: None,
            most: 1,
        };
        let page = Page {
            after: None,
            more: false,
            entries: Vec::new(),
        };
        let all = [
            Message::Seal(Seal::new(o, Side::Funder, 1, [1; 32], None).unwrap()),
            Message::GetSeals(question),
            Message::Seals(page),
        ];
        let last = crate::wire::SEALS_VERSION;
        for (version, reads) in [(last - 1, false), (last, true)] {
            let mut link = std::net::TcpStream::connect(addr).unwrap();
            let magic = super::super::magic_for(net);
            for m in [
                Message::Version {
                    version,
                    timestamp: 0,
                    nonce: version.into(),
                    user_agent: "q21:test".into(),
                    start_height: 0,
                },
                Message::VerAck,
            ] {
                link.write_all(&m.frame(magic)).unwrap();
            }
            let t = Instant::now();
            let id = loop {
                let g = node.shared.lock().unwrap();
                let mut peers = g.peers.iter();
                if let Some((id, _)) = peers.find(|(_, p)| p.handshaked && p.version == version) {
                    break *id;
                }
                drop(g);
                assert!(t.elapsed() < Duration::from_secs(60), "no handshake");
                std::thread::sleep(Duration::from_millis(5));
            };
            for m in &all {
                node.send_to(id, m);
            }
            // In the same queue, behind them: a ping would pass before.
            node.send_to(id, &Message::Addr(Vec::new()));
            let (mut bytes, mut chunk, mut told) = (Vec::new(), [0u8; 4096], 0);
            loop {
                match Message::parse(&bytes, magic) {
                    Ok((Message::Addr(a), _)) if a.is_empty() => break,
                    Ok((m, used)) => {
                        told += usize::from(all.contains(&m));
                        bytes.drain(..used);
                    }
                    Err(_) => {
                        let n = link.read(&mut chunk).unwrap();
                        assert!(n > 0, "cut");
                        bytes.extend_from_slice(&chunk[..n]);
                    }
                }
            }
            assert_eq!(told, if reads { 3 } else { 0 }, "version {version}");
        }
        node.shutdown();
    }

    #[test]
    fn the_main_network_has_no_seals() {
        let all = [Network::Mainnet, Network::Testnet, Network::Regtest];
        assert_eq!(all.map(has_seals), [false, true, true]);
    }

    /// At the tip: nobody above, and a recent block; or an old one that has
    /// stood for ten minutes before a peer that was called.
    #[test]
    fn a_tip_that_stands_still_is_the_tip() {
        let rested = Stand {
            height: 15_300,
            anchor: 15_000,
            old: true,
            still: STILL,
            called: 1,
            claimed: 15_300,
        };
        let recent = Stand {
            old: false,
            still: Duration::ZERO,
            called: 0,
            claimed: 0,
            ..rested
        };
        assert!(rested.at_the_tip() && recent.at_the_tip());
        for s in [rested, recent] {
            let behind = Stand {
                claimed: 15_301,
                ..s
            };
            assert!(!behind.at_the_tip(), "a peer is above");
            let below = Stand {
                height: 14_999,
                claimed: 14_999,
                ..s
            };
            assert!(!below.at_the_tip(), "below the last anchor");
        }
        let moves = Stand {
            still: STILL - Duration::from_secs(1),
            ..rested
        };
        assert!(!moves.at_the_tip());
        // Who called it may be anybody, and says what it likes.
        let alone = Stand {
            called: 0,
            ..rested
        };
        assert!(!alone.at_the_tip());
    }

    /// The time counts from the last block, whatever the peers do.
    #[test]
    fn a_new_block_begins_the_wait_again() {
        use crate::chain::{genesis_block, Chain};
        let net = Network::Regtest;
        let node = Node::new(net, Chain::new(net, genesis_block(net)));
        let start = Instant::now();
        let mut since = (Hash256::ZERO, start);
        let at = |s: u64| start + Duration::from_secs(s);
        let mut still = |s| node.stand(&mut since, at(s)).still.as_secs();
        assert_eq!([still(5), still(6), still(900)], [0, 1, 895]);
        node.with_chain(|c| {
            let t = c.tip().time + crate::consensus::TARGET_BLOCK_SECS;
            let scheme = crate::sig::SchemeId::MlDsa87;
            let b = c.mine_block(Hash256([1; 32]), scheme, &[], t, 5_000_000);
            c.connect(&b.expect("mining"), t + 1).unwrap();
        });
        assert_eq!([still(901), still(960)], [0, 59]);
    }

    /// What is remembered has an end, and reaches past the deepest
    /// reorganization.
    #[test]
    fn enough_tips_are_remembered() {
        let id = |h: u64| Hash256([h as u8; 32]);
        let mut tips = Tips::default();
        for h in 0..3 * TIPS as u64 {
            tips.moved((h, id(h)), |h| Some(id(h)));
        }
        assert_eq!(tips.0.len(), TIPS);
        assert!(TIPS as u64 > crate::consensus::MAX_REORG_DEPTH);
    }
}
