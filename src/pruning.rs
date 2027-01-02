//! Pruning of the block file, and restarting a node on what it has.
//!
//! # Why
//!
//! The block file only ever grew. A node that validates for itself — a wallet,
//! a miner on a Raspberry Pi — yet only needs what it can still undo (the reorg
//! window) and what its history displays: everything before that is summed up
//! in the snapshot. An SD card does not hold ten years of bodies; it holds ten
//! years of snapshots.
//!
//! # What makes pruning safe: the order of writes
//!
//! A pruned node is, on restart, in the exact situation of a node that adopted
//! a snapshot: it starts again from the recorded state, rereads its headers
//! from the header store, and replays the bodies after the snapshot. Three
//! things must therefore be true **before** removing a single body:
//!
//! 1. the snapshot is **on disk** — not "has just been written" according to
//!    the caller, but read back from the file by [`prune`] itself;
//! 2. the header store covers the genesis up to the snapshot height — it is
//!    completed here, and if that fails nothing is pruned;
//! 3. the bodies after the snapshot remain — the kept window goes well beyond
//!    the depth of the snapshot, and this is checked here.
//!
//! Rewriting the file does not hold the chain lock any longer than reading the
//! headers; the archive serializes its own reads and writes.
//!
//! # The restart, for every node
//!
//! [`resume_chain`] is the single path through which the binary rebuilds its
//! chain at startup — full, pruned or adopted node. It lives here, in the
//! library, for a simple reason: it is the path that must work on the day the
//! disk lied, and it can only be tested if it can be called from a test. Its
//! rule: **a local corruption costs network traffic, never a refusal to
//! start**, as long as the genesis is readable. What does not read back is
//! removed, what is missing will be requested again.
//!
//! # What a pruned node can no longer do
//!
//! Serve as an explorer (the address index points to bodies it no longer has),
//! and revalidate its history without being supplied the bodies of a full
//! node. It still checks everything it receives; it simply does not keep what
//! it will never read again.

use crate::address::Network;
use crate::block::BlockHeader;
use crate::chain::{built_on, BlockTree, Chain, LastTip};
use crate::consensus::{BODY_WINDOW, MAX_FUTURE_TIME};
use crate::hash::Hash256;
use crate::state::StateStore;
use crate::store::{BlockArchive, HeaderStore, PruneSummary};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// What a pruned node keeps, and how often it prunes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Bodies kept below the tip.
    pub kept_bodies: u64,
    /// Blocks between two prunings.
    pub step: u64,
}

/// The default policy: the wallet history window plus the reorg window —
/// everything a node may still have to read again or display —, and a rewrite
/// every two thousand blocks (less than three days), enough to keep the file
/// at its cruising size without rewriting it every five minutes.
pub const DEFAULT_POLICY: Policy = Policy {
    kept_bodies: crate::rpc::HISTORY_WINDOW + BODY_WINDOW as u64,
    step: 2_016,
};

/// Completes the header store, from what it already holds up to height
/// `up_to` inclusive, with the headers of the active chain.
///
/// # The defect this closes
///
/// The store was only completed at pruning time, every 2,016 blocks. Between
/// two prunings, the header chain of a pruned node was therefore the store
/// (genesis -> last pruning) **extended by the headers read from the block
/// file**. In that window — up to three thousand blocks — the first 164 bytes
/// of each record were vital: one flipped bit in one of them, and the snapshot
/// was no longer on the chain, with no body to rebuild the state. Called after
/// every snapshot written, this function makes the window disappear: a few
/// 160-byte headers every five minutes, and the store always covers the
/// genesis up to the snapshot.
///
/// It does not reread the file: its size tells how many headers it carries,
/// and its tail is checked against the chain before writing after it (see
/// [`reattach_header_store`]).
///
/// Returns the number of headers added.
pub fn complete_header_store(
    chain: &Chain,
    header_store: &HeaderStore,
    up_to: u64,
) -> Result<usize, String> {
    let already = reattach_header_store(chain, header_store)?;
    append_from_chain(chain, header_store, already, up_to)
}

/// Brings the tail of the store back to what the active chain confirms, and
/// returns the next height to write.
///
/// The store does not check the proof of work on reread: a damaged header that
/// still links to its parent — a bit in its nonce — stays in it, in last
/// position, since the one that followed it no longer links to it and was cut.
/// The in-memory chain, on the other hand, knows which header is the real one
/// at that height. We walk back from the end to the first header the chain
/// confirms, cut what follows, and the caller rewrites the rest from the
/// chain. Without this, a store whose tail was wrong was never completed again,
/// and the node no longer pruned.
///
/// A damaged header is rare: the walk back almost always stops at the first
/// one — a single 160-byte read.
pub fn reattach_header_store(chain: &Chain, header_store: &HeaderStore) -> Result<u64, String> {
    let count = header_store.count().unwrap_or(0);
    let mut n = count;
    while n > 0 {
        let confirmed = header_store
            .header_at(n - 1)
            .is_some_and(|h| h.height + 1 == n && chain.active_at(h.height) == Some(h.block_id()));
        if confirmed {
            break;
        }
        n -= 1;
    }
    if n < count {
        header_store
            .truncate(n)
            .map_err(|e| format!("header store not truncated: {e}"))?;
        eprintln!(
            "  header store repaired: {} header(s) at the tail contradicted by the chain, \
             removed from height {n}; they will be rewritten from the chain",
            count - n
        );
    }
    Ok(n)
}

/// Writes the headers `already..=up_to` of the active chain after the store.
/// The caller has checked that `already` is indeed the next height.
fn append_from_chain(
    chain: &Chain,
    header_store: &HeaderStore,
    already: u64,
    up_to: u64,
) -> Result<usize, String> {
    if already > up_to {
        return Ok(0);
    }
    let mut new_headers: Vec<BlockHeader> = Vec::with_capacity((up_to - already + 1) as usize);
    for h in already..=up_to {
        let id = chain
            .active_at(h)
            .ok_or_else(|| format!("the active chain does not reach height {h}"))?;
        let header = chain
            .header_of(&id)
            .ok_or_else(|| format!("header at height {h} missing from the index"))?;
        new_headers.push(header);
    }
    header_store
        .append(&new_headers)
        .map_err(|e| format!("headers not written: {e}"))?;
    Ok(new_headers.len())
}

/// Prunes if enough blocks have piled up since the last pruning.
///
/// `snapshot` is the snapshot file of the directory: its height is read back
/// **from disk** here, before removing anything. `last_pruned` is the tip
/// height at the last pruning, updated here.
///
/// # The defect this closes
///
/// The snapshot height used to be a parameter, supplied by the caller from the
/// snapshot it had just **tried** to write. When the write failed — full disk,
/// rename refused — the height passed was fictitious, the safeguard compared
/// it with the kept window, and let it through: the bodies between the
/// snapshot actually on disk and the window were removed. On restart, the
/// first body to replay was missing, and the node fell back to the old
/// snapshot. Here, the only height that counts is the one the file announces,
/// seal checked; if it is older than the window, nothing is pruned and we say
/// so.
///
/// Returns `Ok(None)` when there was nothing to do, `Ok(Some(summary))` after a
/// rewrite, and an error — the file then intact — if the snapshot on disk is
/// unreadable, too old or off the chain, or if the header store could not be
/// completed.
pub fn prune(
    chain: &Chain,
    archive: &BlockArchive,
    header_store: &HeaderStore,
    snapshot: &StateStore,
    network: Network,
    policy: Policy,
    last_pruned: &mut u64,
) -> Result<Option<PruneSummary>, String> {
    let tip = chain.height();
    if tip < *last_pruned + policy.step || tip <= policy.kept_bodies {
        return Ok(None);
    }

    // Safeguard 1: the snapshot, as the disk carries it.
    let (snapshot_height, snapshot_tip) = snapshot
        .header_on_disk(network)
        .map_err(|e| format!("the snapshot on disk is unreadable ({e}): not pruning"))?;
    if chain.active_at(snapshot_height) != Some(snapshot_tip) {
        return Err(format!(
            "the snapshot on disk (height {snapshot_height}) does not designate the \
             active chain: not pruning"
        ));
    }
    // Safeguard 3: what follows the snapshot must remain. The default policy
    // guarantees it by far; a test policy, or a snapshot whose write has been
    // failing for hours, could miss it.
    let keep_from = tip.saturating_sub(policy.kept_bodies);
    if snapshot_height < keep_from {
        return Err(format!(
            "the snapshot on disk (height {snapshot_height}) is older than \
             the kept window (from {keep_from}): pruning would lose bodies to \
             replay, not pruning"
        ));
    }
    // Safeguard 2: the header store, from the genesis to the snapshot. Read in
    // full here — it is rare — so that a damaged header is cut and rewritten
    // from the chain, which has them all in memory, rather than discovered at
    // the next startup.
    header_store
        .load(network)
        .map_err(|e| format!("unreadable header store: {e}"))?;
    let already = reattach_header_store(chain, header_store)?;
    append_from_chain(chain, header_store, already, snapshot_height)?;

    // The bodies: the genesis, and everything less than `kept_bodies` from the
    // tip. Anything older is summed up in the snapshot.
    let summary = archive
        .prune(|h| h.height == 0 || h.height >= keep_from)
        .map_err(|e| format!("rewriting the block file: {e}"))?;

    // The "last pruned" height is only advanced HERE, after pruning succeeded.
    // Placed higher, a failure of `load`, `reattach_header_store`,
    // `append_from_chain` or `prune` would have advanced it without any body
    // being removed, delaying the next pruning by a whole step.
    *last_pruned = tip;
    Ok(Some(summary))
}

/// A block that **this binary** cannot verify is not a wrong block: nothing is
/// cut, we stop and say so.
///
/// Without this guard, a binary built without ML-DSA that reopened a directory
/// carrying an ML-DSA transaction removed every body from that block on —
/// measured: 72,342 bytes brought down to 56,625, "block 208 refused during
/// reconstruction: SchemeUnavailable" — and the node started again truncated,
/// on a chain it could not have followed anyway.
fn refuse_to_cut_if_unable(
    e: &crate::validate::ValidationError,
    height: u64,
) -> Result<(), String> {
    if let Some(scheme) = e.locally_unverifiable_scheme() {
        return Err(format!(
            "block {height} carries {} signatures that this binary cannot verify \
             (built without ML-DSA). Nothing is cut: the block file is intact.\n\n\
             Rebuild it:   cargo build --release   (ML-DSA is included by default)",
            scheme.name()
        ));
    }
    Ok(())
}

/// Those of `headers` whose work is not done, or whose height is not the one
/// after their parent's, and what is built on them. What `c` has connected is
/// not looked at again; a header whose parent is unknown leads nowhere, and is
/// left where it is. Nor is the work of `out`, already on its way out, or of
/// what is built on it.
///
/// A header says itself how much work it carries, and the tree is made from
/// what they say: at the first refusal, all those that do not hold what they
/// say leave together, and the tree is built again once.
fn without_work(c: &Chain, headers: &[BlockHeader], out: &[Hash256]) -> HashSet<Hash256> {
    let mut by_height: Vec<_> = headers.iter().map(|h| (h, h.block_id())).collect();
    by_height.sort_unstable_by_key(|(h, _)| h.height);
    let heights: HashMap<_, _> = by_height.iter().map(|(h, id)| (*id, h.height)).collect();
    let mut wrong: HashSet<Hash256> = out.iter().copied().collect();
    for (h, id) in by_height {
        let Some(parent) = heights.get(&h.prev_block) else {
            continue;
        };
        if c.active_at(h.height) == Some(id) || wrong.contains(&id) {
            continue;
        }
        // The height before the work: it chooses the table. A header may say
        // any, the greatest included.
        if wrong.contains(&h.prev_block)
            || parent.checked_add(1) != Some(h.height)
            || !c.proves_work(h)
        {
            wrong.insert(id);
        }
    }
    wrong
}

/// Does the block `id` stand on one of `those`, itself included? `others`:
/// the headers between.
fn stands_on(mut id: Hash256, those: &[BlockHeader], others: &[BlockHeader]) -> bool {
    if those.is_empty() {
        return false;
    }
    let those: HashSet<_> = those.iter().map(|h| h.block_id()).collect();
    let others: HashMap<_, _> = others
        .iter()
        .map(|h| (h.block_id(), h.prev_block))
        .collect();
    while let Some(parent) = others.get(&id) {
        id = *parent;
    }
    those.contains(&id)
}

/// Connects to `c`, in height order, `active`: the best chain that `headers`
/// make, its genesis first. The bodies are those of the file.
///
/// A body that is unreadable — a flipped bit on an SD card — or refused takes
/// out of the file itself and what is built on it, and nothing else: what
/// comes before is sound, the good blocks beside it stay, and the network
/// supplies the rest. The next best chain is then followed, and its tree
/// given back.
fn replay(
    c: &mut Chain,
    archive: &BlockArchive,
    headers: &mut Vec<BlockHeader>,
    mut active: Vec<Hash256>,
    mut last_tip: Option<LastTip>,
    progress: &dyn Fn(u64, u64),
) -> Result<Option<BlockTree>, String> {
    let mut total = (active.len() as u64).saturating_sub(c.height() + 1);
    progress(0, total);
    let mut gone: HashSet<Hash256> = HashSet::new();
    let mut next_best = None;
    let mut done = 0u64;
    let mut swept = false;
    let mut written = 0;
    while let Some(&id) = active.get(c.height() as usize + 1) {
        if done > 0 {
            progress(done.min(total), total);
        }
        let height = c.height() + 1;
        let reason = match archive.read(&id) {
            None => "missing or unreadable".to_string(),
            Some(b) => {
                let now = b.header.time.saturating_add(MAX_FUTURE_TIME);
                match c.connect(&b, now) {
                    Ok(_) => {
                        done += 1;
                        continue;
                    }
                    Err(e) => {
                        refuse_to_cut_if_unable(&e, height)?;
                        c.note_refused(&b, &e);
                        format!("refused: {e:?}")
                    }
                }
            }
        };
        let mut out = built_on(
            id,
            headers
                .iter()
                .filter(|h| h.height > height)
                .map(|h| (h.height, h.block_id(), h.prev_block)),
        );
        out.push(id);
        // Beside it, those of another difficulty than the one due here: on our
        // tip, the easiest block leads.
        let due = c.next_bits_after(c.tip_id());
        out.extend(
            headers
                .iter()
                .filter(|h| h.prev_block == c.tip_id() && h.bits != due)
                .map(|h| h.block_id()),
        );
        let sweep = !std::mem::replace(&mut swept, true);
        if sweep {
            out.extend(without_work(c, headers, &out));
        }
        out.sort_unstable();
        out.dedup();
        eprintln!(
            "  block file: block {height} ({id}) {reason}.\n               \
             It is removed with what is built on it or is no better ({} block(s)); the \n               \
             network will supply what is missing.",
            out.len()
        );
        // Out of the index too: the network is asked for what is not there.
        c.forget_side(&out);
        gone.extend(out);
        headers.retain(|h| !gone.contains(&h.block_id()));
        if sweep {
            // At once: a start that is stopped does not find them again.
            written = gone.len();
            write_without(archive, &gone);
        }
        // The tip this node had lost a body: its last sound block stands for
        // it.
        if let (Some(last), Some(sound)) = (&mut last_tip, c.active_at(height - 1)) {
            if gone.contains(&last.id) {
                last.id = sound;
            }
            if last.held.is_some_and(|h| gone.contains(&h)) {
                last.held = Some(sound);
            }
        }
        let bound_from = crate::validate::last_anchor_height(c.network);
        let tree = Chain::block_tree_from(headers, last_tip, bound_from)
            .map_err(|e| format!("unreadable block index: {e:?}"))?;
        active = tree.active.clone();
        next_best = Some(tree);
        // The next best chain may leave ours below where we stand.
        let common = (0..=c.height())
            .rev()
            .find(|h| active.get(*h as usize).copied() == c.active_at(*h))
            .unwrap_or(0);
        if c.height() - common > c.undo_window() as u64 {
            // Out of reach from here: the running node will see to it.
            break;
        }
        while c.height() > common && c.disconnect() {}
        total = done + (active.len() as u64).saturating_sub(common + 1);
    }
    progress(total, total);
    if gone.len() > written {
        write_without(archive, &gone);
    }
    Ok(next_best)
}

/// Writes the block file again without `gone`. No room for it is not a reason
/// to refuse to start: what is left there is passed over again.
fn write_without(archive: &BlockArchive, gone: &HashSet<Hash256>) {
    if let Err(e) = archive.prune(|h| !gone.contains(&h.block_id())) {
        let size = std::fs::metadata(archive.store().path()).map_or(0, |m| m.len());
        eprintln!(
            "warning: the block file could not be written again ({e}). The node runs all the \
             same; free {} MB on this disk before its next start.",
            size.div_ceil(1_000_000)
        );
    }
}

/// What the side blocks that [`forget_buried`] takes out must weigh, in bytes
/// and as a part of the file: below that, they are not worth writing it again.
/// Anything is, in the tests of this file.
const WORTH_WRITING: (u64, u64) = if cfg!(test) {
    (1, u64::MAX)
} else {
    (256 * 1024 * 1024, 10)
};

/// Takes out of the file the branches whose last block is more than the undo
/// window below the tip: this node can follow none of them any more, whatever
/// is built on them. A branch with one block nearer than that is kept whole:
/// it is written so that a restart can still follow it.
fn forget_buried(c: &mut Chain, archive: &BlockArchive, headers: &[BlockHeader]) {
    let Some(oldest) = c.height().checked_sub(BODY_WINDOW as u64) else {
        return;
    };
    let side: HashMap<_, _> = headers
        .iter()
        .map(|h| (h.block_id(), h))
        .filter(|(id, h)| c.active_at(h.height) != Some(*id))
        .collect();
    let mut kept = HashSet::new();
    for (id, h) in side.iter().filter(|(_, h)| h.height >= oldest) {
        let (mut id, mut h) = (*id, *h);
        while kept.insert(id) {
            match side.get(&h.prev_block) {
                Some(parent) => (id, h) = (h.prev_block, *parent),
                None => break,
            }
        }
    }
    let gone: HashSet<_> = side.into_keys().filter(|id| !kept.contains(id)).collect();
    let weight: u64 = gone.iter().filter_map(|id| archive.weight(id)).sum();
    let whole = std::fs::metadata(archive.store().path()).map_or(0, |m| m.len());
    if weight < WORTH_WRITING.0.max(whole / WORTH_WRITING.1) {
        return;
    }
    eprintln!(
        "  block file: {} block(s) of branches long left behind are removed, {} MB.",
        gone.len(),
        weight / 1_000_000
    );
    c.forget_side(&gone.iter().copied().collect::<Vec<_>>());
    write_without(archive, &gone);
}

/// Name under which an unusable header store is set aside.
fn damaged_path(header_store: &HeaderStore) -> std::path::PathBuf {
    let mut name = header_store
        .path()
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".damaged");
    header_store.path().with_file_name(name)
}

/// Rebuilds the chain of a directory from what its disk allows.
///
/// `bare_headers` are the headers that [`BlockArchive::open`] scanned;
/// `header_store` and `state_store` are the header store and the snapshot of
/// the directory, present or not.
///
/// # The three paths, and what ties them together
///
/// 1. **Adopted or pruned directory** (the store exists): the header chain is
///    the store — genesis up to wherever it goes — extended by the headers of
///    the block file beyond it. The store repairs itself on reread (truncation
///    at the first damaged header); if it is unusable, it is set aside as
///    `headers.dat.damaged` and we carry on with the block file alone.
/// 2. **Snapshot**: if it reads back and designates a block of the active
///    chain, we start again from it and replay the bodies that follow. An
///    unreadable or refused body stops the replay at the last sound block, and
///    the file is cut there: the network will supply the rest.
/// 3. **No usable snapshot**: revalidation from the genesis, in height order,
///    as far as the bodies allow. On a directory that does not have the bodies
///    from before the snapshot, this stops at the genesis — this is the
///    **minimal state**: the node starts, and syncs again.
///
/// # The defect this closes
///
/// Path 3 was forbidden to adopted or pruned directories: "nothing to replay,
/// sync again into an empty directory". A single flipped bit — in the store,
/// or in a header of the block file between the last pruning and the snapshot
/// — therefore made the directory permanently unable to start, and the advice
/// given led to erasing a directory that contains the wallet. Now a directory
/// refuses to start only if its genesis is unreadable; everything else costs
/// network traffic, not data.
pub fn resume_chain(
    network: Network,
    archive: &Arc<BlockArchive>,
    bare_headers: Vec<BlockHeader>,
    header_store: &HeaderStore,
    state_store: &StateStore,
) -> Result<Chain, String> {
    resume_chain_preferring(
        network,
        archive,
        bare_headers,
        header_store,
        state_store,
        None,
    )
}

/// [`resume_chain`], keeping `last_tip` — the tip that was active when the
/// node stopped — over any other tip of equal work. See
/// [`Chain::block_tree_from`].
pub fn resume_chain_preferring(
    network: Network,
    archive: &Arc<BlockArchive>,
    bare_headers: Vec<BlockHeader>,
    header_store: &HeaderStore,
    state_store: &StateStore,
    last_tip: Option<Hash256>,
) -> Result<Chain, String> {
    resume_chain_reporting(
        network,
        archive,
        bare_headers,
        header_store,
        state_store,
        last_tip.map(LastTip::from),
        &|_, _| {},
    )
}

/// [`resume_chain_preferring`], calling `progress(done, total)` before the
/// first block it replays and after each one: the replay of a window of full
/// blocks takes minutes on a busy machine, and a starting node tells its RPC
/// clients how far it is.
pub fn resume_chain_reporting(
    network: Network,
    archive: &Arc<BlockArchive>,
    mut bare_headers: Vec<BlockHeader>,
    header_store: &HeaderStore,
    state_store: &StateStore,
    last_tip: Option<LastTip>,
    progress: &dyn Fn(u64, u64),
) -> Result<Chain, String> {
    let bound_from = crate::validate::last_anchor_height(network);
    // --- 1. Adopted directory: the header chain comes from the store, not
    // from the bodies. A node that started from a snapshot does not have the
    // bodies from before it, so their headers cannot be read from the block
    // file.
    let adopted = header_store.exists();
    if adopted {
        let base = match header_store.load(network) {
            Ok(b) if !b.is_empty() => Some(b),
            Ok(_) => {
                eprintln!("warning: empty header store, ignored");
                None
            }
            Err(e) => {
                let aside = damaged_path(header_store);
                let moved = std::fs::rename(header_store.path(), &aside).is_ok();
                eprintln!(
                    "warning: unusable header store ({e}).\n               {} \
                     The chain starts again from what the block file allows; the network \n               \
                     will supply the missing headers again. The wallet is not touched.",
                    if moved {
                        format!("It is set aside in {}.", aside.display())
                    } else {
                        String::new()
                    }
                );
                None
            }
        };
        if let Some(mut base) = base {
            // The headers of the block file are **all** added, not only those
            // beyond the store: the block tree merges duplicates by
            // identifier, and the chain with the most work wins. Taking only
            // the later ones let the last link of the store, if it was damaged
            // but still linked, override the real header that the block file
            // carried at the same height — and the reconstruction cut the
            // archive at that height, after a resync that was nonetheless
            // complete.
            base.extend(bare_headers.iter().copied());
            bare_headers = base;
        }
    }

    // A block that is not the one this release anchors at its height is on a
    // false chain, and so is all that stands on it: a node kept on one by an
    // earlier release starts again from what it shares with the real one.
    let anchors = crate::validate::anchors(network);
    let (false_ones, kept): (Vec<_>, Vec<_>) = bare_headers.into_iter().partition(|h| {
        anchors
            .iter()
            .any(|(height, id)| *height == h.height && *id != h.block_id())
    });
    let mut bare_headers = kept;

    // --- 2. Resume from the snapshot, if we have one and it is consistent.
    //
    // A snapshot off the most-worked chain **and higher than its tip** is
    // the sign of a hole in the block file: a body missing somewhere below,
    // so that the real chain no longer links to the genesis, and an old side
    // branch — blocks this node once mined alone, for instance — passes for
    // the best chain. Rebuilding that branch made the node fall back hundreds
    // of blocks and present it to its peers, who disconnected it. In that
    // case only the genesis is kept, the block file is left as it is, and
    // the network supplies the chain again, as for a new node.
    let mut hole_below: Option<u64> = None;
    let resumed = match state_store.load(network) {
        Ok(i) => {
            let (snapshot_height, snapshot_tip) = (i.height, i.tip);
            match Chain::from_snapshot_last(network, i, &bare_headers, last_tip) {
                Ok(r) => Some(r),
                Err(_) if stands_on(snapshot_tip, &false_ones, &bare_headers) => {
                    eprintln!(
                        "warning: the chain this folder followed is not the one of the network: \
                         this version knows the right block at a height where it holds another.\n               \
                         The blocks below that height are kept, and the network will supply the \
                         rest. The wallet is not touched."
                    );
                    None
                }
                Err(e) => {
                    let best = Chain::block_tree_from(&bare_headers, last_tip, bound_from)
                        .map(|t| t.active.len().saturating_sub(1) as u64)
                        .unwrap_or(0);
                    if matches!(e, crate::chain::ResumeError::SnapshotOffChain)
                        && best < snapshot_height
                    {
                        hole_below = Some(snapshot_height);
                        eprintln!(
                            "warning: the block file has a hole: its best linked chain stops at \
                             height {best}, below this node's own snapshot ({snapshot_height}).\n               \
                             Starting again from the genesis instead of an old side branch; the \
                             network will supply the chain again. The wallet is not touched."
                        );
                    } else {
                        eprintln!("warning: unusable snapshot ({e}) — full revalidation");
                    }
                    None
                }
            }
        }
        Err(e) if state_store.exists() => {
            eprintln!("warning: {e}");
            None
        }
        Err(_) => None,
    };

    if let Some(r) = resumed {
        let mut c = r.chain;
        // The body source is plugged in BEFORE the replay: the uncle double
        // payment rule rereads the bodies from before the snapshot, and
        // validating without them would be validating blind.
        c.set_body_source(archive.clone());
        // Only the window that follows the snapshot is revalidated — this is
        // what rebuilds the undo records, hence the ability to reorg.
        let active = (0..=c.height())
            .filter_map(|h| c.active_at(h))
            .chain(r.to_replay)
            .collect();
        replay(
            &mut c,
            archive,
            &mut bare_headers,
            active,
            last_tip,
            progress,
        )?;
        forget_buried(&mut c, archive, &bare_headers);
        return Ok(c);
    }

    // --- 3. Without a usable snapshot, we rebuild from the genesis.
    //
    // This is the fallback path, the one that must work on the day everything
    // else has failed — an unplugging, a flat battery, a forced shutdown, a
    // flipped bit.
    //
    // On an adopted or pruned directory, there are no bodies from before the
    // snapshot: the reconstruction stops at the genesis, or at the last body
    // present, and the network supplies the rest again. It is a cost — a
    // resync — and not a refusal: the directory, and the wallet it contains,
    // stay in place.
    if adopted {
        eprintln!(
            "warning: this directory does not have the whole history (adopted from a \
             snapshot, or pruned) and its snapshot is not usable.\n               \
             Starting again from what the block file allows to rebuild; the network \n               \
             will supply the rest. The wallet is not touched."
        );
    }
    //
    // --- What was wrong, and cost an incident
    //
    // This path replayed the file **in its write order**, calling `submit`
    // for each record. But the file is not a straight line: it also records
    // the side branches, without which no reorg would survive a restart.
    // Replaying that order therefore amounted to asking the chain to accept
    // dozens of successive reorgs — and to running into the **anti-reorg
    // defenses**, which are made to push back an attacker, not to reread
    // one's own history that was already validated.
    //
    // Measured on two nodes mining against each other: after two thousand
    // blocks, the node flatly refused to restart, with a message that could
    // lead nowhere — `BeyondFinality { depth: 18446744073709551615 }`. A node
    // unable to reread its own file is one power outage away from total loss.
    //
    // --- What we do instead
    //
    // We first ask the **headers** which chain is active — it is a
    // computation, not an opinion: the heaviest tip, then the walk back to the
    // genesis. Then we validate that sequence **in height order**, from the
    // genesis to the tip, with `connect`.
    //
    // There is then not a single reorg left to accept: each block extends the
    // previous one, by construction. The side branches stay in the file and in
    // the index — a later reorg will find their bodies.
    let tree = Chain::block_tree_from(&bare_headers, last_tip, bound_from)
        .map_err(|e| format!("unreadable block index: {e:?}"))?;
    let genesis_id = tree.active[0];
    let genesis_body = archive.read(&genesis_id).ok_or(
        "the body of the genesis block cannot be read back from the block file: it is the only \
         loss that prevents starting. First put the wallet in a safe place (wallet.dat, \
         wallet.seq, addresses.dat). Then either move blocks.dat, state.dat and \
         headers.dat out of the directory — the genesis will be rewritten and the network will \
         supply the chain again —, or sync again into an empty directory",
    )?;
    let mut c = Chain::new(network, genesis_body);
    c.set_body_source(archive.clone());
    if hole_below.is_some() {
        return Ok(c);
    }
    let active = tree.active.clone();
    let tree = replay(
        &mut c,
        archive,
        &mut bare_headers,
        active,
        last_tip,
        progress,
    )?
    .unwrap_or(tree);
    // The side branches are fed back afterwards, once the active chain is in
    // place, parents first. Each one is then a mere competing branch with less
    // work, or less than finality asks: none triggers a reorg, and their
    // presence in the index is what will allow adopting one later if it takes
    // the lead.
    if let Some((last, held)) = last_tip.and_then(|l| Some((l, l.held?))) {
        if held == last.id {
            c.bind_finality();
        } else {
            c.resume_return(held, 0);
        }
    }
    let active: HashSet<_> = tree.active.iter().copied().collect();
    let mut side_blocks = 0usize;
    let mut known: Vec<_> = tree.by_id.iter().collect();
    known.sort_unstable_by_key(|(_, h)| h.height);
    for (id, header) in known {
        if active.contains(id) || !tree.work.contains_key(id) {
            continue;
        }
        let Some(b) = archive.read(id) else { continue };
        let now = header.time.saturating_add(MAX_FUTURE_TIME);
        if c.submit(&b, now).is_ok() {
            side_blocks += 1;
        }
    }
    if side_blocks > 0 {
        println!("  {side_blocks} side branch block(s) reinstated");
    }
    forget_buried(&mut c, archive, &bare_headers);
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{genesis_block, BodySource};
    use crate::consensus::TARGET_BLOCK_SECS;
    use crate::hash::Hash256;
    use crate::sig::SchemeId;
    use crate::state::Snapshot;
    use std::path::{Path, PathBuf};

    fn state_store_in(d: &Path) -> StateStore {
        StateStore::new_sealed(d.join("state.dat"), [3u8; 32])
    }

    const NETWORK: Network = Network::Regtest;

    fn test_dir(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("q21-pruning-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn mine(c: &mut Chain, archive: &BlockArchive, n: usize) {
        for _ in 0..n {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            let b = c
                .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
            archive.append(&b).unwrap();
        }
    }

    /// Branches this node can follow no more leave the file at a start, with
    /// a snapshot or without; one that ends nearer is kept to its first block.
    #[test]
    fn branches_long_left_behind_leave_the_file() {
        let d = test_dir("buried");
        let (archive, _, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        archive.append(&genesis_block(NETWORK)).unwrap();
        mine(&mut c, &archive, BODY_WINDOW + 10);
        let branch = |payee: u8, n: usize| -> Vec<Hash256> {
            let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
            let blocks = (0..n).map(|_| {
                let t = c.tip().time + TARGET_BLOCK_SECS;
                let payee = Hash256([payee; 32]);
                let b = c.mine_block(payee, SchemeId::LamportOts, &[], t, 5_000_000);
                let b = b.expect("mining");
                c.connect(&b, t + 1).expect("connect");
                archive.append(&b).unwrap();
                b.header.block_id()
            });
            blocks.collect()
        };
        let (state_store, tip) = (state_store_in(&d), c.tip_id());
        let header_store = HeaderStore::new(d.join("headers.dat"));
        for with_snapshot in [false, true] {
            // The last of the first is at 9, one too far below; of the other, at 10.
            let (buried, near) = (branch(3, 9), branch(4, 10));
            if with_snapshot {
                let snapshot = c.snapshot_at_depth(20).expect("snapshot");
                state_store.save(&snapshot).expect("snapshot written");
            }
            let (archive, headers, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
            let archive = Arc::new(archive);
            let r = resume_chain(NETWORK, &archive, headers, &header_store, &state_store);
            assert_eq!(r.expect("start").tip_id(), tip);
            let held = |ids: &[Hash256]| ids.iter().filter(|id| archive.read(id).is_some()).count();
            assert_eq!((held(&buried), held(&near)), (0, 10), "{with_snapshot}");
            assert!((0..=c.height()).all(|h| archive.contains(&c.active_at(h).unwrap())));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A hole in the block file must not bring back an old side branch.
    ///
    /// Seen on a test node: blocks it had once mined alone were still in
    /// its file, a body of the real chain was missing below, and at restart
    /// the old branch passed for the best chain. The node fell back hundreds
    /// of blocks and presented that branch to its peers.
    #[test]
    fn a_hole_in_the_block_file_does_not_revive_an_old_side_branch() {
        let d = test_dir("hole");
        let (archive, _, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let archive = Arc::new(archive);
        archive.append(&genesis_block(NETWORK)).unwrap();

        // The old branch, mined alone: 10 blocks.
        let mut alone = Chain::new(NETWORK, genesis_block(NETWORK));
        for _ in 0..10 {
            let t = alone.tip().time + TARGET_BLOCK_SECS;
            let b = alone
                .mine_block(Hash256([7u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                .expect("mining");
            alone.connect(&b, t + 1).expect("connect");
            archive.append(&b).unwrap();
        }
        // The real chain: 30 blocks, the body at height 3 never written.
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        for _ in 0..30 {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            let b = c
                .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
            if b.header.height != 3 {
                archive.append(&b).unwrap();
            }
        }
        let state_store = state_store_in(&d);
        state_store
            .save(&c.snapshot_at_depth(5).expect("snapshot"))
            .expect("snapshot written");
        drop(archive);

        let (archive, headers, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let archive = Arc::new(archive);
        let store = HeaderStore::new(d.join("headers.dat"));
        let r = resume_chain(NETWORK, &archive, headers, &store, &state_store).expect("starts");
        assert_eq!(r.height(), 0, "the genesis, not the old branch");
        assert!(
            archive.contains(&c.active_at(20).unwrap()),
            "the file is left as it is: its bodies serve the resync"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A start says how far its replay is: from 0 to the number of blocks
    /// replayed, once per block, after a snapshot as without one.
    #[test]
    fn the_replay_reports_its_progress() {
        let d = test_dir("progress");
        let (archive, _, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let archive = Arc::new(archive);
        archive.append(&genesis_block(NETWORK)).unwrap();
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        for _ in 0..12 {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            let b = c
                .mine_block(Hash256([2u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
            archive.append(&b).unwrap();
        }
        drop(archive);
        let state_store = state_store_in(&d);
        let store = HeaderStore::new(d.join("headers.dat"));
        let run = |expected_total: u64| {
            let (archive, headers, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
            let archive = Arc::new(archive);
            let seen = std::cell::RefCell::new(Vec::new());
            let r = resume_chain_reporting(
                NETWORK,
                &archive,
                headers,
                &store,
                &state_store,
                None,
                &|done, total| seen.borrow_mut().push((done, total)),
            )
            .expect("starts");
            assert_eq!(r.height(), 12);
            let seen = seen.into_inner();
            let want: Vec<(u64, u64)> = (0..=expected_total).map(|n| (n, expected_total)).collect();
            assert_eq!(seen, want);
        };
        // No snapshot: the whole chain from the genesis.
        run(12);
        // A snapshot five blocks behind: the five after it.
        state_store
            .save(&c.snapshot_at_depth(5).expect("snapshot"))
            .expect("snapshot written");
        run(5);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A restart on a block file with one damaged body, above the snapshot:
    /// the replay is cut there, and the headers above the cut are forgotten,
    /// so that a peer ahead is asked for the bodies and the node reaches its
    /// tip without waiting for a new block (live campaign of 0.6.6, KO-2).
    #[test]
    fn a_damaged_body_above_the_snapshot_is_downloaded_again() {
        let d = test_dir("damaged-body");
        let (archive, _, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let archive = Arc::new(archive);
        archive.append(&genesis_block(NETWORK)).unwrap();
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        mine(&mut c, &archive, 12);
        drop(archive);
        let state_store = state_store_in(&d);
        state_store
            .save(&c.snapshot_at_depth(5).expect("snapshot"))
            .expect("snapshot written");
        // One byte flipped at the end of the body of block 9: its header
        // still reads, its body no longer does.
        let damaged = c.block_at(9).unwrap();
        let bytes = damaged.encode();
        let mut file = std::fs::read(d.join("blocks.dat")).unwrap();
        let at = file
            .windows(bytes.len())
            .position(|w| w == bytes.as_slice())
            .expect("block 9 in the file");
        file[at + bytes.len() - 1] ^= 0x01;
        std::fs::write(d.join("blocks.dat"), &file).unwrap();

        let (archive, headers, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let archive = Arc::new(archive);
        let store = HeaderStore::new(d.join("headers.dat"));
        let r = resume_chain(NETWORK, &archive, headers, &store, &state_store).expect("starts");
        assert_eq!(r.height(), 8, "cut below the damaged body");
        for h in 9..=12 {
            let id = c.block_at(h).unwrap().header.block_id();
            assert!(!r.has_block(&id), "block {h} still passes for held");
        }

        // A peer at the real tip: the node asks it for the bodies and
        // reaches it, without a new block to wake it up.
        let peer = crate::net::Node::new(NETWORK, c);
        let addr = peer.listen("127.0.0.1:0").expect("listen");
        let node = crate::net::Node::new(NETWORK, r);
        node.connect(addr).expect("connect");
        let start = std::time::Instant::now();
        while node.height() < 12 {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(20),
                "stuck at {} while the peer is at 12",
                node.height()
            );
            node.maintain_peers();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A block file whose last body is dated at the end of time — a forged
    /// or damaged file — is read back without an overflow: the replay after
    /// the snapshot and the rebuild from the genesis both validated it
    /// against its own time plus `MAX_FUTURE_TIME`, computed unchecked, and
    /// an overflow-checked build stopped there (campaign 15).
    #[test]
    fn a_body_dated_at_the_end_of_time_is_read_back_without_overflow() {
        let d = test_dir("end-of-time");
        let (archive, _, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let archive = Arc::new(archive);
        archive.append(&genesis_block(NETWORK)).unwrap();
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        mine(&mut c, &archive, 30);
        let state_store = state_store_in(&d);
        state_store
            .save(&c.snapshot_at_depth(5).expect("snapshot"))
            .expect("snapshot written");
        let last = c
            .mine_block(
                Hash256([2u8; 32]),
                SchemeId::LamportOts,
                &[],
                u64::MAX - 1,
                5_000_000,
            )
            .expect("mining");
        archive.append(&last).unwrap();
        drop(archive);

        // The replay after the snapshot, then the rebuild from the genesis.
        for snapshot in [true, false] {
            if !snapshot {
                let _ = std::fs::remove_file(d.join("state.dat"));
            }
            let (archive, headers, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
            let archive = Arc::new(archive);
            let store = HeaderStore::new(d.join("headers.dat"));
            let r = resume_chain(NETWORK, &archive, headers, &store, &state_store);
            assert!(r.is_ok(), "snapshot {snapshot}: {:?}", r.err());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A pruned node restarts exactly where it was.
    ///
    /// We mine a chain, log it, prune it with a short policy; then we "restart"
    /// it as the binary does: snapshot, store headers completed by those of the
    /// remaining bodies, replay of the bodies after the snapshot from the
    /// pruned archive. The tip, the UTXO set and the emission must be those of
    /// the original chain — and the restarted chain must be able to continue.
    #[test]
    fn a_pruned_node_restarts_where_it_was() {
        let d = test_dir("restart");
        let (archive, _, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let archive = Arc::new(archive);
        let header_store = HeaderStore::new(d.join("headers.dat"));

        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        archive.append(&genesis_block(NETWORK)).unwrap();
        mine(&mut c, &archive, 120);
        let tip = c.height();
        let snapshot: Snapshot = c.snapshot_at_depth(20).expect("snapshot");
        assert_eq!(snapshot.height, tip - 20);
        let state_store = state_store_in(&d);
        state_store.save(&snapshot).expect("snapshot written");

        let policy = Policy {
            kept_bodies: 40,
            step: 10,
        };
        let mut last_pruned = 0;
        let summary = prune(
            &c,
            &archive,
            &header_store,
            &state_store,
            NETWORK,
            policy,
            &mut last_pruned,
        )
        .expect("pruning")
        .expect("there was something to prune");
        // Genesis + the bodies at heights 80..=120.
        assert_eq!(summary.kept, 1 + 41);
        assert_eq!(summary.removed, 120 - 41);
        assert_eq!(last_pruned, tip);

        // Too early to do it again.
        assert_eq!(
            prune(
                &c,
                &archive,
                &header_store,
                &state_store,
                NETWORK,
                policy,
                &mut last_pruned
            )
            .unwrap(),
            None
        );

        // The store covers the genesis up to the snapshot.
        let base = header_store.load(NETWORK).expect("readable store");
        assert_eq!(base.first().map(|h| h.height), Some(0));
        assert_eq!(base.last().map(|h| h.height), Some(snapshot.height));

        // --- The restart, as the binary does it.
        let (archive2, remaining, problem) =
            BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        assert!(problem.is_none());
        let snapshot_h = base.last().unwrap().height;
        let mut headers = base.clone();
        let mut later: Vec<BlockHeader> = remaining
            .iter()
            .copied()
            .filter(|h| h.height > snapshot_h)
            .collect();
        later.sort_by_key(|h| h.height);
        headers.extend(later);

        let r = Chain::from_snapshot(NETWORK, snapshot, &headers).expect("resume");
        let archive2 = Arc::new(archive2);
        let mut rc = r.chain;
        rc.set_body_source(archive2.clone());
        for id in &r.to_replay {
            let b = archive2.body(id).expect("body after the snapshot");
            rc.connect(&b, b.header.time + 1).expect("replay");
        }
        assert_eq!(rc.height(), c.height());
        assert_eq!(rc.tip_id(), c.tip_id());
        assert_eq!(rc.utxo, c.utxo);
        assert_eq!(rc.total_issued(), c.total_issued());

        // And it continues.
        mine(&mut rc, &archive2, 1);
        assert_eq!(rc.height(), tip + 1);

        // A second pruning, later, completes the store without rewriting it.
        mine(&mut rc, &archive2, 30);
        let snapshot2 = rc.snapshot_at_depth(5).expect("snapshot");
        state_store.save(&snapshot2).expect("snapshot written");
        let summary2 = prune(
            &rc,
            &archive2,
            &header_store,
            &state_store,
            NETWORK,
            policy,
            &mut last_pruned,
        )
        .expect("second pruning")
        .expect("there was something to prune");
        assert!(summary2.removed > 0);
        let base2 = header_store.load(NETWORK).expect("readable store");
        assert_eq!(base2.last().map(|h| h.height), Some(snapshot2.height));
        assert!(base2.windows(2).all(|w| w[1].height == w[0].height + 1));

        let _ = std::fs::remove_dir_all(&d);
    }

    /// A snapshot older than the kept window is refused: a body that would have
    /// to be replayed is never thrown away.
    #[test]
    fn a_snapshot_that_is_too_old_prevents_pruning() {
        let d = test_dir("too-old");
        let (archive, _, _) = BlockArchive::open(d.join("blocks.dat"), NETWORK).unwrap();
        let header_store = HeaderStore::new(d.join("headers.dat"));
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        archive.append(&genesis_block(NETWORK)).unwrap();
        mine(&mut c, &archive, 60);
        let policy = Policy {
            kept_bodies: 10,
            step: 1,
        };
        let mut last_pruned = 0;
        let before = archive.len();
        let state_store = state_store_in(&d);
        state_store
            .save(&c.snapshot_at_depth(40).expect("snapshot at 20"))
            .expect("snapshot written");
        let r = prune(
            &c,
            &archive,
            &header_store,
            &state_store,
            NETWORK,
            policy,
            &mut last_pruned,
        );
        assert!(
            r.is_err(),
            "a snapshot at height 20 does not cover bodies 21..50"
        );
        assert_eq!(last_pruned, 0, "a refusal does not count as a pruning");
        assert_eq!(archive.len(), before, "the file is intact");
        assert!(!header_store.exists(), "nothing was written");
        let _ = std::fs::remove_dir_all(&d);
    }
}
