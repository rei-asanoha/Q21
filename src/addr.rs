//! Address book and eclipse defense.
//!
//! # The attack this module targets
//!
//! An eclipse attack does not try to break the cryptography: it tries to
//! **isolate** a node. If all of its connections end up at machines
//! controlled by the same person, that node no longer sees the real
//! network. It can then be hidden blocks, shown a fabricated chain, made to
//! accept a payment already spent elsewhere. No proof of work protects it:
//! it perfectly verifies blocks that are addressed only to it.
//!
//! Eclipsing a node costs far less than attacking the network. It is the
//! most profitable attack against a small chain, and Q21 will be one.
//!
//! # The defense: count groups, not addresses
//!
//! An adversary easily obtains thousands of IP addresses, but rarely in
//! thousands of different ranges: they come from one or two hosting
//! providers, hence from a small number of `/16` blocks. The countermeasure
//! follows this asymmetry, as Bitcoin Core has done since 2015:
//!
//! - the book is **organized by network group** (`/16`), with a cap per
//!   group: flooding a range buys almost nothing;
//! - the selection **never returns two addresses from the same group**, nor
//!   an address from a group already represented among the connected peers.
//!
//! Holding 10,000 addresses in one `/16` therefore gives as much influence as
//! holding a single one. To carry weight, one must own entire ranges — which
//! is counted in money and administrative traces, not in scripts.
//!
//! # What this does not guarantee
//!
//! An adversary with truly diverse ranges — a large hosting provider, an
//! operator — remains dangerous. Diversity by group raises the cost, it does
//! not make it infinite. And a node whose **all** bootstrap addresses come
//! from the attacker is lost from the start: the bootstrap point remains the
//! weak link, here as elsewhere.

use crate::ser::{Reader, Writer};
use crate::sha256::sha256;
use crate::wire::NetAddr;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Addresses kept per `/16` group.
///
/// Beyond that, the oldest ones give way. This cap is what makes flooding
/// useless.
pub const MAX_PER_GROUP: usize = 32;

/// Distinct groups kept.
pub const MAX_GROUPS: usize = 512;

/// Age beyond which an address stops being proposed, in seconds.
///
/// Thirty days, as in Bitcoin. An older address has not disappeared from the
/// book: it simply comes after the ones that have shown signs of life.
pub const MAX_AGE: u64 = 30 * 24 * 3600;

/// File format magic. Frozen: changing it would orphan existing
/// `peers.dat` files.
const MAGIC: &[u8; 8] = b"Q21ADDRB";
const VERSION: u32 = 1;

/// Network group of an address: its first two bytes.
///
/// Coarse, and on purpose: the point is not to describe the Internet's
/// topology but to force an adversary to pay for distinct ranges.
pub fn group(ip: [u8; 4]) -> [u8; 2] {
    [ip[0], ip[1]]
}

/// An address routable on a public network?
///
/// Private and reserved ranges make no sense on a public network, and
/// propagating them would let someone make a node dial addresses on its own
/// local network — a port scan carried out on someone else's behalf.
///
/// Loopback remains accepted on test networks, where everything happens on a
/// single machine.
pub fn routable(ip: [u8; 4], allow_local: bool) -> bool {
    match ip {
        [127, ..] | [0, ..] => allow_local,
        [10, ..] => allow_local,
        [192, 168, ..] => allow_local,
        [169, 254, ..] => allow_local,
        [172, b, ..] if (16..32).contains(&b) => allow_local,
        [100, b, ..] if (64..128).contains(&b) => allow_local,
        [a, ..] if a >= 224 => false, // multicast and reserved
        [255, ..] => false,
        _ => true,
    }
}

/// A public address and port, as a reach announcement must name
/// ([`crate::wire::ReachTarget::Ipv4`]): [`routable`] with loopback refused
/// on every network, outside the ranges set aside for documentation and
/// benchmarks, and a port. Anything else would make the nodes that call it
/// dial into their own machine or local network.
pub fn public_endpoint(ip: [u8; 4], port: u16) -> bool {
    port != 0
        && routable(ip, false)
        && !matches!(
            ip,
            [192, 0, 0, _]
                | [192, 0, 2, _]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
                | [198, 18..=19, ..]
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddrEntry {
    pub addr: NetAddr,
    /// Consecutive connection attempts that failed.
    pub failures: u32,
    /// Last successful connection, in seconds since the epoch. Zero if never.
    pub last_success: u64,
}

/// Tolerance on a timestamp announced by a third party.
///
/// An address announced as "seen" in the future makes no sense. An audit
/// exploited it: by writing `last_seen = u64::MAX`, its addresses won **all**
/// freshness comparisons, forever. They could no longer be evicted and always
/// came out first in the selection. A timestamp coming from the network is a
/// claim, not a fact: it is bounded.
pub const FUTURE_TOLERANCE: u64 = 10 * 60;

/// Address book organized by network group.
#[derive(Debug)]
pub struct AddrBook {
    groups: HashMap<[u8; 2], Vec<AddrEntry>>,
    /// Allows loopback addresses: test networks only.
    local: bool,
    /// Salt specific to this node, drawn at startup.
    ///
    /// It orders the candidates for selection. Without it, the order was a
    /// public function of data the adversary supplies itself: announcing the
    /// right timestamp was enough to get ahead. With it, the order is
    /// unpredictable **to anyone who does not know the salt**, and the salt
    /// never leaves the process. It is the same idea as addrman's `nKey` in
    /// Bitcoin Core.
    salt: (u64, u64),
}

impl Default for AddrBook {
    fn default() -> AddrBook {
        AddrBook::new(false)
    }
}

impl AddrBook {
    /// Does this book accept local and private addresses (test networks)?
    pub fn allows_local(&self) -> bool {
        self.local
    }

    pub fn new(allow_local: bool) -> AddrBook {
        // An unpredictable salt if the system can provide one; failing that, a
        // fixed salt. A generator failure must not prevent a node from
        // starting: we lose the unpredictability of the order, not the
        // partitioning by group, which remains the main defense.
        let salt = match crate::rng::bytes::<16>() {
            Ok(o) => (
                u64::from_le_bytes(o[..8].try_into().unwrap()),
                u64::from_le_bytes(o[8..].try_into().unwrap()),
            ),
            Err(_) => (0x5171_2953_5f43_4152, 0x4e45_545f_5145_3231),
        };
        AddrBook::new_with_salt(allow_local, salt)
    }

    /// Book with an imposed salt: makes the selection reproducible for tests.
    pub fn new_with_salt(allow_local: bool, salt: (u64, u64)) -> AddrBook {
        AddrBook {
            groups: HashMap::new(),
            local: allow_local,
            salt,
        }
    }

    /// Rank of an address in this node's secret order.
    fn rank(&self, a: &NetAddr) -> u64 {
        let mut raw = [0u8; 6];
        raw[..4].copy_from_slice(&a.ip);
        raw[4..].copy_from_slice(&a.port.to_le_bytes());
        crate::siphash::siphash24(self.salt.0, self.salt.1, &raw)
    }

    /// A group none of whose addresses has ever answered.
    ///
    /// This is the raw material of an eclipse: an adversary can announce as
    /// many groups as it wants, but it cannot make a machine that does not
    /// exist answer.
    fn group_never_proven(v: &[AddrEntry]) -> bool {
        v.iter().all(|e| e.last_success == 0)
    }

    pub fn len(&self) -> usize {
        self.groups.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn groups(&self) -> usize {
        self.groups.len()
    }

    /// Whether this address is in the book already.
    pub fn contains(&self, a: &NetAddr) -> bool {
        self.groups
            .get(&group(a.ip))
            .is_some_and(|v| v.iter().any(|e| e.addr.ip == a.ip && e.addr.port == a.port))
    }

    /// Adds or refreshes an address.
    ///
    /// Returns `false` if the address is rejected: not routable, zero port, or
    /// group already full with no older candidate to replace.
    pub fn add(&mut self, a: NetAddr, now: u64) -> bool {
        if a.port == 0 || !routable(a.ip, self.local) {
            return false;
        }
        // An announced timestamp cannot be in the future.
        let mut a = a;
        a.last_seen = a.last_seen.min(now.saturating_add(FUTURE_TOLERANCE));
        let g = group(a.ip);

        if let Some(v) = self.groups.get_mut(&g) {
            if let Some(e) = v
                .iter_mut()
                .find(|e| e.addr.ip == a.ip && e.addr.port == a.port)
            {
                e.addr.last_seen = e.addr.last_seen.max(a.last_seen);
                return true;
            }
            if v.len() >= MAX_PER_GROUP {
                // The group is full: the new address only takes the place of
                // an older one. An adversary who floods a range therefore only
                // replaces its own addresses.
                let (pos, oldest) = v
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.addr.last_seen)
                    .map(|(i, e)| (i, e.addr.last_seen))
                    .expect("non-empty group");
                if a.last_seen <= oldest {
                    return false;
                }
                v[pos] = AddrEntry {
                    addr: a,
                    failures: 0,
                    last_success: 0,
                };
                return true;
            }
            v.push(AddrEntry {
                addr: a,
                failures: 0,
                last_success: 0,
            });
            return true;
        }

        if self.groups.len() >= MAX_GROUPS {
            // --- The group cap must not become a lock.
            //
            // An audit filled the 512 groups with its own addresses. No honest
            // address could get in anymore: the book was permanently frozen on
            // the attacker's view, and the selection only returned its
            // addresses. That is a complete eclipse, obtained without owning a
            // single reachable machine.
            //
            // A group none of whose addresses has **ever** answered has proven
            // nothing. It gives way. A group that contains a peer this node has
            // really talked to is kept: that one has paid the price of a
            // machine that exists.
            let victim = self
                .groups
                .iter()
                .filter(|(_, v)| Self::group_never_proven(v))
                .min_by_key(|(g, v)| {
                    let freshness = v.iter().map(|e| e.addr.last_seen).max().unwrap_or(0);
                    (freshness, **g)
                })
                .map(|(g, _)| *g);
            match victim {
                Some(g) => {
                    self.groups.remove(&g);
                }
                // Every group contains a proven peer: the book is full of real
                // peers, and there is nothing to gain by evicting one.
                None => return false,
            }
        }
        self.groups.insert(
            g,
            vec![AddrEntry {
                addr: a,
                failures: 0,
                last_success: 0,
            }],
        );
        true
    }

    pub fn mark_success(&mut self, ip: [u8; 4], port: u16, now: u64) {
        if let Some(e) = self.find(ip, port) {
            e.failures = 0;
            e.last_success = now;
            e.addr.last_seen = now;
        }
    }

    /// Puts back what an entry had earned, read from this node's own file:
    /// reloaded through [`Self::add`], every address had lost whether it
    /// ever answered, and the groups it proved with it (red-team campaign 9).
    pub fn restore_stats(&mut self, e: &AddrEntry) {
        if let Some(mine) = self.find(e.addr.ip, e.addr.port) {
            mine.failures = e.failures;
            mine.last_success = e.last_success;
        }
    }

    pub fn mark_failure(&mut self, ip: [u8; 4], port: u16) {
        if let Some(e) = self.find(ip, port) {
            e.failures = e.failures.saturating_add(1);
        }
    }

    fn find(&mut self, ip: [u8; 4], port: u16) -> Option<&mut AddrEntry> {
        self.groups
            .get_mut(&group(ip))?
            .iter_mut()
            .find(|e| e.addr.ip == ip && e.addr.port == port)
    }

    /// Chooses up to `count` addresses to try, **all from distinct groups**
    /// and different from those already connected.
    ///
    /// This is where the defense plays out: no matter how many addresses an
    /// adversary has managed to insert, it can only occupy one slot per group
    /// it really owns.
    pub fn select(&self, count: usize, already: &[[u8; 4]], now: u64) -> Vec<NetAddr> {
        let mut forbidden: HashSet<[u8; 2]> = already.iter().map(|ip| group(*ip)).collect();
        let connected: HashSet<[u8; 4]> = already.iter().copied().collect();

        // A stable order with no clock: by group, then by quality.
        let mut candidates: Vec<(&[u8; 2], &AddrEntry)> = Vec::new();
        for (g, v) in &self.groups {
            if forbidden.contains(g) {
                continue;
            }
            // The group's best representative: the fewest failures, then the
            // most recently seen.
            if let Some(e) = v
                .iter()
                .filter(|e| !connected.contains(&e.addr.ip))
                .min_by_key(|e| (e.failures, u64::MAX - e.last_success, self.rank(&e.addr)))
            {
                candidates.push((g, e));
            }
        }

        // The order must owe nothing to a value the adversary writes.
        //
        // It relied on `last_seen`, a field announced by the peer itself:
        // setting it to the maximum was enough to get ahead of everyone,
        // indefinitely. We keep what is **observed by this node** — failures,
        // successes, age beyond thirty days — and break the remaining ties
        // with the local salt, unpredictable from the outside.
        candidates.sort_by_key(|(g, e)| {
            let stale = u8::from(now.saturating_sub(e.addr.last_seen) > MAX_AGE);
            let never_proven = u8::from(e.last_success == 0);
            (stale, e.failures, never_proven, self.rank(&e.addr), **g)
        });

        let mut out = Vec::new();
        for (g, e) in candidates {
            if out.len() >= count {
                break;
            }
            if forbidden.insert(*g) {
                out.push(e.addr);
            }
        }
        out
    }

    /// Addresses to announce to a peer that sends `getaddr`.
    ///
    /// Spread across groups, so as not to propagate the biased view of a book
    /// that an adversary may have partially filled.
    pub fn to_announce(&self, count: usize) -> Vec<NetAddr> {
        let mut v: Vec<NetAddr> = Vec::new();
        let mut groups: Vec<&[u8; 2]> = self.groups.keys().collect();
        groups.sort();
        let mut rank = 0;
        while v.len() < count {
            let mut added = false;
            for g in &groups {
                if let Some(e) = self.groups[*g].get(rank) {
                    v.push(e.addr);
                    added = true;
                    if v.len() >= count {
                        break;
                    }
                }
            }
            if !added {
                break;
            }
            rank += 1;
        }
        v
    }

    pub fn all(&self) -> Vec<AddrEntry> {
        let mut v: Vec<AddrEntry> = self.groups.values().flatten().copied().collect();
        v.sort_by_key(|e| (e.addr.ip, e.addr.port));
        v
    }
}

/// Address book persisted on disk.
pub struct AddrStore {
    path: PathBuf,
}

impl AddrStore {
    pub fn new<P: AsRef<Path>>(path: P) -> AddrStore {
        AddrStore {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn save(&self, book: &AddrBook) -> std::io::Result<()> {
        self.save_entries(&book.all())
    }

    /// Writes entries as they are.
    ///
    /// The binary used to rebuild a fresh book from the addresses alone
    /// before writing: the failure counters and, above all, the date of the
    /// last success were reset to zero **at every shutdown**. A node therefore
    /// forgot at every restart which peers had really answered it — that is,
    /// exactly what distinguishes a real peer from an announced address.
    pub fn save_entries(&self, entries: &[AddrEntry]) -> std::io::Result<()> {
        let mut w = Writer::with_capacity(32 + entries.len() * 24);
        w.bytes(MAGIC);
        w.u32(VERSION);
        w.varint(entries.len() as u64);
        for e in entries {
            w.bytes(&e.addr.ip);
            w.u32(u32::from(e.addr.port));
            w.u64(e.addr.last_seen);
            w.u32(e.failures);
            w.u64(e.last_success);
        }
        let mut data = w.finish();
        data.extend_from_slice(&sha256(&data));

        let tmp = self.path.with_extension("tmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)
    }

    /// Reloads the book. A corrupted file yields an empty book, never a fatal
    /// error: we start over from the bootstrap.
    /// Reads the book back.
    ///
    /// `now` is used to bound the timestamps: a book coming from elsewhere
    /// could announce addresses "seen" and "proven" in the future, which would
    /// make them both unevictable and prioritized. These are claims from a
    /// file, not observations by this node.
    pub fn load(&self, allow_local: bool, now: u64) -> AddrBook {
        let mut book = AddrBook::new(allow_local);
        let Ok(data) = std::fs::read(&self.path) else {
            return book;
        };
        if data.len() < 32 {
            return book;
        }
        let (payload, checksum) = data.split_at(data.len() - 32);
        if sha256(payload) != checksum {
            return book;
        }
        let mut r = Reader::new(payload);
        let mut magic = [0u8; 8];
        for o in &mut magic {
            match r.u8() {
                Ok(v) => *o = v,
                Err(_) => return book,
            }
        }
        if &magic != MAGIC || r.u32().ok() != Some(VERSION) {
            return book;
        }
        let Ok(n) = r.varint() else { return book };
        for _ in 0..n.min(1_000_000) {
            let (Ok(a), Ok(b), Ok(c), Ok(d)) = (r.u8(), r.u8(), r.u8(), r.u8()) else {
                break;
            };
            let (Ok(port), Ok(last_seen), Ok(failures), Ok(success)) =
                (r.u32(), r.u64(), r.u32(), r.u64())
            else {
                break;
            };
            let addr = NetAddr {
                ip: [a, b, c, d],
                port: port as u16,
                last_seen,
            };
            if book.add(addr, now) {
                if let Some(e) = book.find(addr.ip, addr.port) {
                    e.failures = failures;
                    // A success cannot have happened in the future.
                    e.last_success = success.min(now);
                }
            }
        }
        book
    }
}

/// Onion service addresses learned from peers (protocol 4).
///
/// Kept apart from the IPv4 book: an onion name has no network group, and
/// it is only of use to a node that goes through Tor. Bounded, refreshed in
/// place, the stalest dropped first; a name that keeps failing is dropped
/// too, once it has not been seen for [`ONION_FORGET_AFTER`]. Written to
/// `onions.dat` at shutdown (see [`save_onion_entries`]): a node that
/// restarts while the entry points are down still knows where the onion
/// services are.
///
/// A name whose node completed a handshake with us (answered) is never
/// pushed out by a name nobody tried, and is passed on first; three failed
/// calls in a row and it is an untried name again. Dialing mixes the two:
/// one place in [`ONION_UNTRIED_EVERY`] goes to an untried name, of a
/// different source each time, so that names which answered once cannot
/// keep a node to themselves. The names one source wrote, and that never
/// answered, hold at most [`ONION_SHARE_PER_SOURCE`] places, its newer names
/// then replacing its older ones. Until 0.5.9 the stalest name went,
/// whoever had vouched for it: two address groups, or one peer we dialed,
/// replaced the whole book with names of their own, which the node then
/// dialed first and passed on to every peer (red-team campaign 8).
#[derive(Debug, Default)]
pub struct OnionBook {
    entries: Vec<OnionEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionEntry {
    pub addr: crate::wire::OnionAddr,
    pub failures: u32,
    /// A node completed a handshake with us at this name, and has not failed
    /// [`ONION_ANSWERED_FAILURES`] calls in a row since.
    pub answered: bool,
    /// When it last did, by our clock (0: never). Not a date a peer wrote.
    pub last_success: u64,
    /// Who wrote it: a key of the peer's address group, or
    /// [`ONION_SOURCE_LOCAL`] for this node's own file.
    pub source: u64,
}

/// Places the names one source wrote, and that never answered, hold at most.
pub const ONION_SHARE_PER_SOURCE: usize = MAX_ONIONS / 8;

/// The source of names read from this node's own `onions.dat`: no share.
pub const ONION_SOURCE_LOCAL: u64 = 0;

/// Failed calls in a row after which a name that answered is untried again.
pub const ONION_ANSWERED_FAILURES: u32 = 3;

/// One place in this many, in the order of dialing, goes to an untried name.
pub const ONION_UNTRIED_EVERY: usize = 4;

/// Onion names kept at most.
pub const MAX_ONIONS: usize = 1_000;

/// Failures after which an onion name may be forgotten.
pub const MAX_ONION_FAILURES: u32 = 5;

/// An onion name that keeps failing is forgotten only once it has not been
/// seen for this long: a Raspberry Pi unplugged for an afternoon must not
/// disappear from every book that knew it.
pub const ONION_FORGET_AFTER: u64 = 3 * 24 * 3600;

impl OnionBook {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds or refreshes a name, from this node itself. See [`Self::add_from`].
    pub fn add(&mut self, a: crate::wire::OnionAddr, now: u64) -> bool {
        self.add_from(a, now, ONION_SOURCE_LOCAL)
    }

    /// Adds or refreshes a name written by `source`. A timestamp from the
    /// future is brought back to `now`, as for IPv4 addresses.
    /// Returns whether the name is new to the book.
    pub fn add_from(&mut self, a: crate::wire::OnionAddr, now: u64, source: u64) -> bool {
        let mut a = a;
        a.last_seen = a.last_seen.min(now.saturating_add(FUTURE_TOLERANCE));
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.addr.name == a.name && e.addr.port == a.port)
        {
            e.addr.last_seen = e.addr.last_seen.max(a.last_seen);
            return false;
        }
        // The stalest name nobody has seen answer, among `pick`.
        let stalest = |entries: &[OnionEntry], pick: &dyn Fn(&OnionEntry) -> bool| {
            entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.answered && pick(e))
                .min_by_key(|(_, e)| e.addr.last_seen)
                .map(|(i, _)| i)
        };
        // A source past its share replaces its own names.
        if source != ONION_SOURCE_LOCAL
            && self
                .entries
                .iter()
                .filter(|e| !e.answered && e.source == source)
                .count()
                >= ONION_SHARE_PER_SOURCE
        {
            if let Some(pos) = stalest(&self.entries, &|e| e.source == source) {
                self.entries.swap_remove(pos);
            }
        } else if self.entries.len() >= MAX_ONIONS {
            // Full: a name that answered is never the one to go.
            match stalest(&self.entries, &|_| true) {
                Some(pos) => {
                    self.entries.swap_remove(pos);
                }
                None => return false,
            }
        }
        self.entries.push(OnionEntry {
            addr: a,
            failures: 0,
            answered: false,
            last_success: 0,
            source,
        });
        true
    }

    /// Every entry, those that answered first, then the freshest: the order
    /// in which they are passed on and written.
    pub fn entries(&self) -> Vec<OnionEntry> {
        let mut v = self.entries.clone();
        v.sort_by(|a, b| {
            b.answered
                .cmp(&a.answered)
                .then(b.last_success.cmp(&a.last_success))
                .then(b.addr.last_seen.cmp(&a.addr.last_seen))
                .then(a.addr.name.cmp(&b.addr.name))
        });
        v
    }

    /// Marks a name read back from this node's own file as having answered,
    /// last at `last_success`.
    pub fn mark_answered(&mut self, name: &str, port: u16, last_success: u64) {
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.addr.name == name && e.addr.port == port)
        {
            e.answered = true;
            e.last_success = last_success;
        }
    }

    /// A node completed a handshake with us at this name.
    pub fn note_handshake(&mut self, name: &str, port: u16, now: u64) {
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.addr.name == name && e.addr.port == port)
        {
            e.failures = 0;
            e.answered = true;
            e.last_success = now;
        }
    }

    /// The names whose stand-in address (see
    /// [`crate::socks::Target::label`]) is `label`.
    pub fn name_of_label(&self, label: std::net::SocketAddr) -> Option<(String, u16)> {
        self.entries
            .iter()
            .find(|e| crate::socks::Target::Name(e.addr.host(), e.addr.port).label() == label)
            .map(|e| (e.addr.name.clone(), e.addr.port))
    }

    /// The names that answered first, then the freshest, at most `count`.
    pub fn to_announce(&self, count: usize) -> Vec<crate::wire::OnionAddr> {
        self.entries()
            .into_iter()
            .take(count)
            .map(|e| e.addr)
            .collect()
    }

    pub fn note_failure(&mut self, name: &str, port: u16, now: u64) {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.addr.name == name && e.addr.port == port)
        {
            let e = &mut self.entries[pos];
            e.failures = e.failures.saturating_add(1);
            if e.failures >= ONION_ANSWERED_FAILURES {
                e.answered = false;
            }
            if e.failures >= MAX_ONION_FAILURES
                && now.saturating_sub(e.addr.last_seen) > ONION_FORGET_AFTER
            {
                self.entries.swap_remove(pos);
            }
        }
    }

    /// The names to dial, in order: those that answered, most recently
    /// first, with one place in [`ONION_UNTRIED_EVERY`] given to an untried
    /// name — the fewest failures, then the freshest, one source after the
    /// other.
    pub fn to_try(&self) -> Vec<crate::wire::OnionAddr> {
        let mut answered: Vec<&OnionEntry> = self.entries.iter().filter(|e| e.answered).collect();
        answered.sort_by(|a, b| {
            b.last_success
                .cmp(&a.last_success)
                .then(a.addr.name.cmp(&b.addr.name))
        });
        let mut untried: Vec<&OnionEntry> = self.entries.iter().filter(|e| !e.answered).collect();
        untried.sort_by(|a, b| {
            a.failures
                .cmp(&b.failures)
                .then(b.addr.last_seen.cmp(&a.addr.last_seen))
                .then(a.addr.name.cmp(&b.addr.name))
        });
        // One source after the other: the first of each, then the second...
        let mut rank: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        let mut keyed: Vec<(usize, usize, &OnionEntry)> = untried
            .into_iter()
            .enumerate()
            .map(|(i, e)| {
                let r = rank.entry(e.source).or_insert(0);
                *r += 1;
                (*r, i, e)
            })
            .collect();
        keyed.sort_by_key(|(r, i, _)| (*r, *i));
        let mut untried = keyed.into_iter().map(|(_, _, e)| e);
        let mut answered = answered.into_iter();
        let mut out = Vec::with_capacity(self.entries.len());
        loop {
            let slot_untried = out.len() % ONION_UNTRIED_EVERY == ONION_UNTRIED_EVERY - 1;
            let next = if slot_untried {
                untried.next().or_else(|| answered.next())
            } else {
                answered.next().or_else(|| untried.next())
            };
            match next {
                Some(e) => out.push(e.addr.clone()),
                None => break,
            }
        }
        out
    }

    pub fn note_success(&mut self, name: &str, port: u16, now: u64) {
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.addr.name == name && e.addr.port == port)
        {
            e.failures = 0;
            e.addr.last_seen = now;
        }
    }
}

/// Writes the onion names to `path`, one per line: name, port, last seen.
/// Through a temporary file and a rename: a shutdown in the middle leaves the
/// previous file, never half of one.
pub fn save_onions(path: &Path, names: &[crate::wire::OnionAddr]) -> std::io::Result<()> {
    let mut text = String::from("# q21 onion addresses: name port last_seen\n");
    for a in names.iter().take(MAX_ONIONS) {
        text.push_str(&format!("{} {} {}\n", a.host(), a.port, a.last_seen));
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// Writes the entries to `path`, as [`save_onions`], with a fourth field:
/// when the name last answered, by this node's clock (`0`: it has not), and
/// a fifth: who wrote it (see [`OnionEntry::source`]). Without the fifth, a
/// restart made every name this node's own, and one source took its share
/// of the book again at each restart (red-team campaign 9). A 0.5.8 node
/// reads the first three fields, a 0.5.9 node the first four.
pub fn save_onion_entries(path: &Path, entries: &[OnionEntry]) -> std::io::Result<()> {
    let mut text = String::from("# q21 onion addresses: name port last_seen answered source\n");
    for e in entries.iter().take(MAX_ONIONS) {
        text.push_str(&format!(
            "{} {} {} {} {}\n",
            e.addr.host(),
            e.addr.port,
            e.addr.last_seen,
            if e.answered { e.last_success.max(1) } else { 0 },
            e.source
        ));
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// Reads what [`save_onion_entries`] (or [`save_onions`]) wrote, with the
/// time each name last answered (`0`: it has not) and who wrote it
/// ([`ONION_SOURCE_LOCAL`] when the file does not say): see [`load_onions`].
pub fn load_onion_entries(path: &Path, now: u64) -> Vec<(crate::wire::OnionAddr, u64, u64)> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let name = it.next()?;
            let port: u16 = it.next()?.parse().ok()?;
            let seen: u64 = it.next()?.parse().ok()?;
            let answered: u64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0).min(now);
            let source: u64 = it
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(ONION_SOURCE_LOCAL);
            let mut a = crate::wire::OnionAddr::parse(name, port)?;
            if port == 0 {
                return None;
            }
            a.port = port;
            a.last_seen = seen.min(now);
            Some((a, answered, source))
        })
        .take(MAX_ONIONS)
        .collect()
}

/// Reads what [`save_onions`] wrote. A line that does not parse, a name that
/// is not a valid v3 onion address or a port of 0 is skipped: the file is
/// read back as the network would be, not trusted.
pub fn load_onions(path: &Path, now: u64) -> Vec<crate::wire::OnionAddr> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let name = it.next()?;
            let port: u16 = it.next()?.parse().ok()?;
            let seen: u64 = it.next()?.parse().ok()?;
            let mut a = crate::wire::OnionAddr::parse(name, port)?;
            if port == 0 {
                return None;
            }
            a.port = port;
            a.last_seen = seen.min(now);
            Some(a)
        })
        .take(MAX_ONIONS)
        .collect()
}

#[cfg(test)]
mod tests {
    /// Reference clock for the tests: well beyond the timestamps used below,
    /// so that none of them gets bounded by accident.
    const NOW: u64 = 2_000_000_000;

    /// Red-team campaign 15: a reach announcement names a public address,
    /// on every network, regtest included.
    #[test]
    fn a_reach_address_is_public_on_every_network() {
        for (ip, port) in [
            ([127, 0, 0, 1], 21121),
            ([0, 0, 0, 0], 21121),
            ([10, 1, 2, 3], 21121),
            ([192, 168, 1, 1], 21121),
            ([172, 16, 0, 1], 21121),
            ([169, 254, 1, 1], 21121),
            ([100, 64, 0, 1], 21121),
            ([224, 0, 0, 1], 21121),
            ([255, 255, 255, 255], 21121),
            ([192, 0, 2, 1], 21121),
            ([198, 51, 100, 1], 21121),
            ([203, 0, 113, 1], 21121),
            ([198, 18, 0, 1], 21121),
            ([192, 0, 0, 8], 21121),
            ([92, 0, 2, 1], 0),
        ] {
            assert!(!super::public_endpoint(ip, port), "{ip:?}:{port}");
        }
        assert!(super::public_endpoint([92, 0, 2, 1], 21121));
        assert!(super::public_endpoint([198, 20, 0, 1], 21121));
    }

    use super::*;

    fn a(ip: [u8; 4], port: u16, seen: u64) -> NetAddr {
        NetAddr {
            ip,
            port,
            last_seen: seen,
        }
    }

    #[test]
    fn private_ranges_are_rejected_on_a_public_network() {
        let mut b = AddrBook::new(false);
        for ip in [
            [127, 0, 0, 1],
            [10, 0, 0, 5],
            [192, 168, 1, 1],
            [172, 20, 0, 1],
            [169, 254, 1, 1],
            [100, 70, 0, 1],
            [0, 0, 0, 0],
            [239, 1, 1, 1],
        ] {
            assert!(
                !b.add(a(ip, 21021, 100), NOW),
                "{ip:?} should have been rejected"
            );
        }
        assert!(b.add(a([93, 184, 216, 34], 21021, 100), NOW));
    }

    #[test]
    fn loopback_remains_usable_on_a_test_network() {
        let mut b = AddrBook::new(true);
        assert!(b.add(a([127, 0, 0, 1], 21021, 100), NOW));
    }

    #[test]
    fn a_zero_port_is_rejected() {
        let mut b = AddrBook::new(true);
        assert!(!b.add(a([127, 0, 0, 1], 0, 100), NOW));
    }

    /// The heart of the defense: flooding a range buys almost nothing.
    #[test]
    fn flooding_a_group_gives_only_one_slot() {
        let mut b = AddrBook::new(false);

        // The adversary inserts ten thousand addresses, all in 203.0.x.x.
        for i in 0..10_000u32 {
            let ip = [203, 0, (i >> 8) as u8, i as u8];
            b.add(a(ip, 21021, 1_000 + u64::from(i)), NOW);
        }
        assert!(
            b.len() <= MAX_PER_GROUP,
            "{} addresses kept for a single group",
            b.len()
        );

        // Four honest peers, in four distinct ranges.
        for (i, ip) in [
            [93, 184, 216, 34],
            [8, 8, 8, 8],
            [1, 1, 1, 1],
            [198, 51, 100, 7],
        ]
        .into_iter()
        .enumerate()
        {
            b.add(a(ip, 21021, 900 + i as u64), NOW);
        }

        let choice = b.select(8, &[], 2_000);
        let from_adversary = choice.iter().filter(|x| x.ip[0] == 203).count();
        assert_eq!(
            from_adversary, 1,
            "ten thousand addresses are entitled to only one slot: {choice:?}"
        );
        assert_eq!(
            choice.len(),
            5,
            "the four honest ones plus one from the attacker"
        );
    }

    #[test]
    fn selection_never_returns_the_same_group_twice() {
        let mut b = AddrBook::new(false);
        for i in 0..40u8 {
            for j in 0..5u8 {
                b.add(a([50 + i, 10, j, 1], 21021, 100 + u64::from(j)), NOW);
            }
        }
        let choice = b.select(20, &[], 200);
        let groups: HashSet<[u8; 2]> = choice.iter().map(|x| group(x.ip)).collect();
        assert_eq!(groups.len(), choice.len(), "a group appeared twice");
    }

    /// A group already represented among the connected peers is excluded: this
    /// is what prevents an adversary from eventually occupying every slot.
    #[test]
    fn an_already_connected_group_is_excluded() {
        let mut b = AddrBook::new(false);
        b.add(a([93, 184, 216, 34], 21021, 100), NOW);
        b.add(a([93, 184, 9, 9], 21021, 100), NOW);
        b.add(a([8, 8, 8, 8], 21021, 100), NOW);

        let choice = b.select(5, &[[93, 184, 216, 34]], 200);
        assert_eq!(choice.len(), 1);
        assert_eq!(choice[0].ip, [8, 8, 8, 8]);
    }

    #[test]
    fn failures_push_an_address_back_without_erasing_it() {
        let mut b = AddrBook::new(false);
        b.add(a([93, 184, 216, 34], 21021, 100), NOW);
        b.add(a([93, 184, 216, 35], 21021, 100), NOW);
        b.mark_failure([93, 184, 216, 34], 21021);

        let choice = b.select(1, &[], 200);
        assert_eq!(
            choice[0].ip,
            [93, 184, 216, 35],
            "the healthy address goes first"
        );
        assert_eq!(b.len(), 2, "and the other one stays in the book");
    }

    #[test]
    fn the_number_of_groups_is_bounded() {
        let mut b = AddrBook::new(false);
        for i in 0..2_000u32 {
            let ip = [1 + (i / 256) as u8 % 200, (i % 256) as u8, 1, 1];
            b.add(a(ip, 21021, 100), NOW);
        }
        assert!(b.groups() <= MAX_GROUPS);
    }

    #[test]
    fn the_announcement_spreads_across_groups() {
        let mut b = AddrBook::new(false);
        for g in 0..10u8 {
            for k in 0..20u8 {
                b.add(a([100 + g, 1, k, 1], 21021, 100), NOW);
            }
        }
        let v = b.to_announce(10);
        let groups: HashSet<[u8; 2]> = v.iter().map(|x| group(x.ip)).collect();
        assert_eq!(groups.len(), 10, "the announcement must cover every group");
    }

    #[test]
    fn disk_round_trip() {
        let mut p = std::env::temp_dir();
        p.push(format!("q21-peers-{}.dat", std::process::id()));
        let _ = std::fs::remove_file(&p);

        let mut b = AddrBook::new(false);
        for i in 0..30u8 {
            b.add(a([50 + i, 10, 1, 1], 21021, 1_000 + u64::from(i)), NOW);
        }
        b.mark_success([50, 10, 1, 1], 21021, 4_242);
        b.mark_failure([51, 10, 1, 1], 21021);

        let s = AddrStore::new(&p);
        s.save(&b).unwrap();
        let reread = s.load(false, NOW);

        assert_eq!(reread.len(), b.len());
        assert_eq!(reread.all(), b.all());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_corrupted_book_reads_as_empty() {
        let mut p = std::env::temp_dir();
        p.push(format!("q21-peers-corrupted-{}.dat", std::process::id()));
        std::fs::write(&p, b"any old junk").unwrap();
        assert!(AddrStore::new(&p).load(false, NOW).is_empty());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_re_announced_address_is_not_duplicated() {
        let mut b = AddrBook::new(false);
        assert!(b.add(a([93, 184, 216, 34], 21021, 100), NOW));
        assert!(b.add(a([93, 184, 216, 34], 21021, 500), NOW));
        assert_eq!(b.len(), 1);
        assert_eq!(b.all()[0].addr.last_seen, 500);
    }

    fn onion(c: char, port: u16, seen: u64) -> crate::wire::OnionAddr {
        crate::wire::OnionAddr {
            name: format!("{}d", c.to_string().repeat(55)),
            port,
            last_seen: seen,
        }
    }

    #[test]
    fn onion_names_survive_a_restart_and_bad_lines_are_skipped() {
        let d = std::env::temp_dir().join(format!("q21-onions-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let p = d.join("onions.dat");
        save_onions(&p, &[onion('a', 21121, 50), onion('b', 21500, 70)]).expect("write");
        let mut text = std::fs::read_to_string(&p).unwrap();
        text.push_str("notanonion 21121 5\n");
        text.push_str(&format!("{} 0 5\n", onion('c', 0, 0).host()));
        text.push_str(&format!("{} 21121 99999999999\n", onion('e', 0, 0).host()));
        std::fs::write(&p, text).unwrap();
        let back = load_onions(&p, 1_000);
        assert_eq!(back.len(), 3, "{back:?}");
        assert_eq!(back[0], onion('a', 21121, 50));
        assert_eq!(back[1].port, 21500);
        assert_eq!(back[2].last_seen, 1_000, "no date from the future");
        assert!(load_onions(&d.join("absent.dat"), 1_000).is_empty());
        // The names that answered are written as such, and read back; a
        // file of 0.5.8 reads as names that never answered, and 0.5.8 reads
        // the new file's first three fields.
        let mut book = OnionBook::default();
        book.add(onion('a', 21121, 50), 1_000);
        book.add(onion('b', 21500, 70), 1_000);
        book.note_handshake(&onion('a', 0, 0).name, 21121, 900);
        save_onion_entries(&p, &book.entries()).expect("write");
        let back = load_onion_entries(&p, 1_000);
        assert_eq!(back.len(), 2);
        assert_eq!((back[0].0.port, back[0].1), (21121, 900));
        assert_eq!((back[1].0.port, back[1].1), (21500, 0));
        assert_eq!(
            (back[0].2, back[1].2),
            (ONION_SOURCE_LOCAL, ONION_SOURCE_LOCAL)
        );
        assert_eq!(load_onions(&p, 1_000).len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A name that answered is never pushed out by names nobody tried, and
    /// one source past its share replaces its own names (red-team campaign
    /// 8, third round).
    #[test]
    fn answered_onion_names_stay_and_a_source_replaces_its_own() {
        let mut book = OnionBook::default();
        for k in 0..MAX_ONIONS as u32 {
            let mut o = onion('a', 21121, 10);
            o.name = format!("{}{:0>5}d", &onion('a', 0, 0).name[..50], to_b32(k));
            book.add_from(o, 1_000, 7);
        }
        assert_eq!(book.len(), ONION_SHARE_PER_SOURCE, "one source, one share");
        let kept: Vec<String> = book.entries().iter().map(|e| e.addr.name.clone()).collect();
        book.note_handshake(&kept[0], 21121, 1_000);
        for k in 0..MAX_ONIONS as u32 {
            let mut o = onion('b', 21121, 999);
            o.name = format!("{}{:0>5}d", &onion('b', 0, 0).name[..50], to_b32(k));
            book.add_from(o, 1_000, 1_000 + u64::from(k % 16));
        }
        assert_eq!(book.len(), MAX_ONIONS);
        assert!(book
            .entries()
            .iter()
            .any(|e| e.addr.name == kept[0] && e.answered));
        assert_eq!(book.to_try()[0].name, kept[0], "dialed first");
    }

    /// Round 3b: a SOCKS connection proves nothing (any listener gives
    /// one); only a handshake makes a name answered, three failures in a row
    /// make it untried again, and one place in four goes to an untried name,
    /// one source after the other.
    #[test]
    fn only_a_handshake_proves_an_onion_name_and_untried_names_keep_a_place() {
        let mut book = OnionBook::default();
        let name = |c: char, k: u32| {
            let mut o = onion(c, 21121, 100);
            o.name = format!("{}{:0>5}d", &onion(c, 0, 0).name[..50], to_b32(k));
            o
        };
        for k in 0..6 {
            book.add_from(name('a', k), 1_000, 1);
        }
        for k in 0..3 {
            book.add_from(name('b', k), 1_000, 2);
            book.add_from(name('c', k), 1_000, 3);
        }
        let a0 = name('a', 0).name;
        book.note_success(&a0, 21121, 900);
        assert!(
            !book.entries().iter().any(|e| e.answered),
            "a connection is not a handshake"
        );
        for k in 0..6 {
            book.note_handshake(&name('a', k).name, 21121, 900 + u64::from(k));
        }
        let order: Vec<String> = book.to_try().into_iter().map(|a| a.name).collect();
        assert!(
            order[3].starts_with('b') || order[3].starts_with('c'),
            "{order:?}"
        );
        assert!(order[7].starts_with('b') || order[7].starts_with('c'));
        assert_ne!(
            order[3].chars().next(),
            order[7].chars().next(),
            "two sources"
        );
        assert_eq!(order[0], name('a', 5).name, "the latest handshake first");
        for _ in 0..ONION_ANSWERED_FAILURES {
            book.note_failure(&a0, 21121, 1_000);
        }
        assert!(book
            .entries()
            .iter()
            .any(|e| e.addr.name == a0 && !e.answered));
    }

    /// Red-team campaign 9: a restart made every name of `onions.dat` this
    /// node's own, and one source took its share of the book again at each
    /// restart, the whole book after eight. The source is kept: its share
    /// holds across restarts.
    #[test]
    fn a_restart_keeps_each_source_to_its_share() {
        let dir = std::env::temp_dir().join(format!("q21-onion-share-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("onions.dat");
        let mut now = 1_900_000_000u64;
        let start = now;
        let name = |tag: char, k: u32| {
            let mut o = onion(tag, 21121, start - 86_400);
            o.name = format!("{}{:0>5}d", &onion(tag, 0, 0).name[..50], to_b32(k));
            o
        };
        let mut book = OnionBook::default();
        for k in 0..MAX_ONIONS as u32 {
            book.add_from(name('h', k), now, 1000 + u64::from(k % 40));
        }
        let attacker = 7u64;
        let count = |b: &OnionBook| b.entries().iter().filter(|e| e.source == attacker).count();
        let mut k = 0u32;
        for _session in 0..9 {
            for _ in 0..400 {
                let mut a = name('x', k);
                a.last_seen = now;
                k += 1;
                book.add_from(a, now, attacker);
            }
            assert_eq!(count(&book), ONION_SHARE_PER_SOURCE);
            now += 3600;
            save_onion_entries(&p, &book.entries()).unwrap();
            let mut fresh = OnionBook::default();
            for (a, answered, source) in load_onion_entries(&p, now) {
                let (n, port) = (a.name.clone(), a.port);
                fresh.add_from(a, now, source);
                if answered > 0 {
                    fresh.mark_answered(&n, port, answered);
                }
            }
            book = fresh;
            assert_eq!(count(&book), ONION_SHARE_PER_SOURCE, "after the restart");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn to_b32(mut k: u32) -> String {
        const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
        let mut s = String::new();
        for _ in 0..5 {
            s.push(B32[(k % 32) as usize] as char);
            k /= 32;
        }
        s
    }

    #[test]
    fn the_onion_book_is_bounded_fresh_and_forgetful() {
        let mut b = OnionBook::default();
        b.add(onion('a', 21121, 10), 100);
        b.add(onion('a', 21121, 50), 100);
        assert_eq!(b.len(), 1, "refreshed in place");
        assert_eq!(b.to_announce(5)[0].last_seen, 50);
        b.add(onion('b', 21121, u64::MAX), 100);
        assert!(b.to_announce(5)[0].last_seen <= 100 + FUTURE_TOLERANCE);
        for _ in 0..MAX_ONION_FAILURES {
            b.note_failure(&onion('b', 0, 0).name, 21121, 200);
        }
        assert_eq!(
            b.len(),
            2,
            "a name seen recently is kept despite its failures"
        );
        assert_eq!(
            b.to_try()[0].name,
            onion('a', 0, 0).name,
            "the failing one comes last"
        );
        b.note_failure(&onion('b', 0, 0).name, 21121, 10_000_000);
        assert_eq!(
            b.len(),
            1,
            "a name that keeps failing, unseen for days, is forgotten"
        );
        for k in 0..(MAX_ONIONS as u64 + 10) {
            let mut o = onion('c', 1, k);
            o.name = format!("{:0>55}d", k)
                .replace('0', "a")
                .replace('1', "b")
                .replace('8', "c")
                .replace('9', "e");
            b.add(o, 10_000);
        }
        assert!(b.len() <= MAX_ONIONS);
    }

    /// Two hundred groups of addresses that never answered do not take every
    /// seat from one that did, whatever the secret drawn at a start: a node
    /// that restarts always calls one peer it had before.
    #[test]
    fn one_group_that_answered_keeps_a_seat_among_two_hundred_that_did_not() {
        for start in 0..500u64 {
            let salt = (
                start.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                start.rotate_left(17) ^ 0xD1B5_4A32_D192_ED03,
            );
            let mut b = AddrBook::new_with_salt(false, salt);
            for g in 1..=200u8 {
                b.add(a([50, g, 2, 1], 21021, NOW - 100), NOW);
            }
            let known = [80, 1, 2, 1];
            b.add(a(known, 21021, NOW - 100), NOW);
            b.mark_success(known, 21021, NOW - 50);
            let chosen = b.select(8, &[], NOW);
            assert_eq!(chosen.len(), 8);
            assert!(chosen.iter().any(|c| c.ip == known), "start {start}");
        }
    }
}
