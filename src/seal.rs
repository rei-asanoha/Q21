//! Sealed channels: the chain of secrets, and from which block one may open.
//!
//! In a classic channel ([`crate::channel`]) each side gives up its old
//! states by revealing secrets that only the other side can use: the penalty
//! needs that side's signature. In a **sealed** channel the penalty is a
//! [`Forfeit`](crate::policy::Policy::Forfeit): whoever shows the secret of a
//! state given up pays the whole of it to the person cheated. So the secrets
//! of a side are made to be told in very few bytes: they are one chain, each
//! the hash of the next, and **the latest one says all those before it**.
//!
//! # The chain
//!
//! `x[k-1] = H1(x[k])`, with `H1(x) = SHA-256("Q21/seal/chain/1" ‖ x)`, from
//! `k =` [`LAST`] down to 0. The secret of state `k` is `x[k]`, and what a
//! commitment shows of it is `SHA-256(x[k])`. The label makes the input of
//! `H1` 48 bytes long: no value of the chain is ever the SHA-256 of 32 bytes,
//! the only thing a condition can ask for. `x[0]`, the **start**, is public:
//! it stands in the condition of the funding output, where it ties the chain
//! to the channel for whoever checks a secret. No state is numbered 0.
//!
//! The first secret, `x[LAST]`, comes from the channel's revocation root,
//! which is salted with 32 random bytes for each channel. Were it derived
//! from the wallet's seed and a counter alone, a wallet restored from its
//! backup code would count from zero again, and open to a former peer a
//! channel whose secrets that peer already holds (campaign 14, T3-1).
//!
//! # Where it may open
//!
//! See [`is_open`]: no coin may depend on a rule that a reorganization could
//! still take away.

use crate::address::Network;
use crate::hash::{tagged_hash_parts, Hash256};
use crate::sha256::sha256;

/// The last number of a chain: 262,144 states.
///
/// A payment uses one number, so a channel can make about 262,000 of them:
/// seven years at a hundred a day. The start costs one hash a number, a tenth
/// of a second here, for each channel once per run, and as much for whoever
/// checks a secret from the start.
pub const LAST: u64 = 262_144;

/// The last number a payment may use.
///
/// The four that are left let what is under way end well: two payments that
/// cross take one number more for their merge, and every state announces the
/// points of the two after it. A channel that has come here is closed, by
/// agreement or alone, like any other.
pub const LAST_PAID: u64 = LAST - 4;

// The merge of two payments is the last state made, and the points of the
// two states after it are announced: each is a number of the chain.
const _: () = assert!(LAST_PAID + 1 + 2 < LAST);

/// [`LAST_PAID`]; a test may bring it nearer, for no test makes 262,000
/// payments.
pub fn last_paid() -> u64 {
    #[cfg(test)]
    if let Some(k) = tests::NEARER_END.with(|k| k.get()) {
        return k;
    }
    LAST_PAID
}

/// The label of [`step`]: sixteen bytes.
const LABEL: &[u8; 16] = b"Q21/seal/chain/1";

/// The tag under which the first secret of a chain derives from the root.
const TAG_FAR: &str = "Q21/seal/far/1";
/// And the values given for a number past the end, which no state has.
const TAG_PAST: &str = "Q21/seal/past/1";

/// How many numbers apart are the values a side keeps of its own chain: any
/// secret is then at most 511 hashes away, for 16 KiB held in memory.
const EVERY: u64 = 512;

const _: () = assert!(LAST % EVERY == 0);

/// `H1`: the value before `x` in its chain.
pub fn step(x: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 48];
    b[..16].copy_from_slice(LABEL);
    b[16..].copy_from_slice(x);
    let y = sha256(&b);
    crate::kdf::wipe(&mut b);
    y
}

/// The value `n` numbers before `x` in its chain.
pub fn down(x: &[u8; 32], n: u64) -> [u8; 32] {
    let mut y = *x;
    for _ in 0..n {
        let next = step(&y);
        crate::kdf::wipe(&mut y);
        y = next;
    }
    y
}

/// One's own chain, every value of it a secret but the start.
pub struct Chain {
    /// `x[0], x[EVERY], … x[LAST]`.
    marks: Vec<[u8; 32]>,
    root: [u8; 32],
}

impl Chain {
    /// The chain of a channel, from its salted revocation root: [`LAST`]
    /// hashes.
    pub fn new(root: &[u8; 32]) -> Chain {
        #[cfg(any(test, feature = "audit"))]
        if let Some(chain) = made::again(root) {
            return chain;
        }
        let chain = Chain::compute(root);
        #[cfg(any(test, feature = "audit"))]
        made::keep(&chain);
        chain
    }

    fn compute(root: &[u8; 32]) -> Chain {
        let mut marks = vec![[0u8; 32]; (LAST / EVERY + 1) as usize];
        let mut x = tagged_hash_parts(TAG_FAR, &[root]).0;
        for mark in marks.iter_mut().rev() {
            *mark = x;
            x = down(&x, EVERY);
        }
        crate::kdf::wipe(&mut x);
        Chain { marks, root: *root }
    }

    /// `x[0]`, the only value that is public from the opening on.
    pub fn start(&self) -> Hash256 {
        Hash256(self.marks[0])
    }

    /// `x[k]`. Past [`LAST`] there is none: what is returned then is as
    /// secret as the rest, and opens nothing.
    pub fn secret(&self, k: u64) -> [u8; 32] {
        let above = k.div_ceil(EVERY);
        match self.marks.get(above as usize) {
            Some(mark) => down(mark, above * EVERY - k),
            None => tagged_hash_parts(TAG_PAST, &[&self.root, &k.to_le_bytes()]).0,
        }
    }
}

/// No secret of a chain outlives it.
impl Drop for Chain {
    fn drop(&mut self) {
        for mark in &mut self.marks {
            crate::kdf::wipe(mark);
        }
        crate::kdf::wipe(&mut self.root);
    }
}

/// The chains this process has made, for the tests alone: they open and
/// reopen the same channels thousands of times. A node keeps none.
#[cfg(any(test, feature = "audit"))]
mod made {
    use super::Chain;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// A root, and the marks of its chain.
    type Marks = HashMap<[u8; 32], Vec<[u8; 32]>>;

    static MADE: Mutex<Option<Marks>> = Mutex::new(None);

    pub fn again(root: &[u8; 32]) -> Option<Chain> {
        let held = MADE.lock().ok()?;
        let marks = held.as_ref()?.get(root)?.clone();
        Some(Chain { marks, root: *root })
    }

    pub fn keep(chain: &Chain) {
        if let Ok(mut held) = MADE.lock() {
            let held = held.get_or_insert_with(HashMap::new);
            if held.len() >= 256 {
                held.clear();
            }
            held.insert(chain.root, chain.marks.clone());
        }
    }
}

/// A chain of the other side: its start, and the latest secret it revealed.
#[derive(Clone, Debug)]
pub struct Revealed {
    start: Hash256,
    latest: Option<(u64, [u8; 32])>,
}

impl Revealed {
    pub fn new(start: Hash256) -> Revealed {
        Revealed {
            start,
            latest: None,
        }
    }

    /// The number of the latest secret held, 0 for the start alone.
    pub fn number(&self) -> u64 {
        self.latest.map_or(0, |(k, _)| k)
    }

    /// The latest secret held, and its number.
    pub fn latest(&self) -> Option<(u64, [u8; 32])> {
        self.latest
    }

    /// Takes the secret of `k`, if it is a later value of the same chain: it
    /// must hash down to the one held, or to the start.
    pub fn take(&mut self, k: u64, secret: [u8; 32]) -> bool {
        let held = self.latest.map_or(self.start.0, |(_, x)| x);
        let ahead = match k.checked_sub(self.number()) {
            Some(n) if n > 0 && k <= LAST => n,
            _ => return false,
        };
        if down(&secret, ahead) != held {
            return false;
        }
        self.wipe();
        self.latest = Some((k, secret));
        true
    }

    /// The secret of `k`, if it was revealed, itself or by a later one.
    pub fn get(&self, k: u64) -> Option<[u8; 32]> {
        let (at, x) = self.latest?;
        (k > 0)
            .then(|| at.checked_sub(k))
            .flatten()
            .map(|n| down(&x, n))
    }

    fn wipe(&mut self) {
        if let Some((_, x)) = &mut self.latest {
            crate::kdf::wipe(x);
        }
    }
}

/// What a penalty is built from: no copy needs to outlive the channel.
impl Drop for Revealed {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// How many blocks past the height of the rule of [`crate::forfeit`] a sealed
/// channel may open.
///
/// Its states are spent under that rule, by either side and by whichever
/// branch: below the height nobody can spend one. A reorganization deeper than
/// this margin, right after the height, can put such a state back under it.
/// Its coins then wait for the height, on both sides: a cheater gains nothing
/// by it, since his own branch opens a delay after his old state, which is
/// past the height even from the deepest block a reorganization can change
/// (checked below).
///
/// What the wallet cheated must know: no pool holds its penalty before the
/// height. If the branch that won has more work but fewer blocks, and ends
/// under the height, that wallet has to run again past it, within the delay.
/// After any other reorganization it is as for every channel: the delay
/// starts again with the old state, and the wallet must run within it.
pub const MARGIN: u64 = 150;

const _: () = assert!(
    MARGIN + crate::channel::MIN_DELAY_TESTNET as u64 > crate::consensus::MAX_REORG_DEPTH,
    "an old state could be swept by the cheater before a penalty is valid"
);

/// May a sealed channel open on `network`, the tip being at `tip`? From
/// [`MARGIN`] blocks past the height of the rule. The funding output itself is
/// under no such rule: a close agreed by both sides is always possible.
pub fn is_open(network: Network, tip: u64) -> bool {
    crate::forfeit::may_appear_on(network)
        && (!crate::forfeit::has_transition(network)
            || tip >= crate::forfeit::activation_height(network).saturating_add(MARGIN))
}

/// This version opens and accepts sealed channels, and says so to its peers.
/// Off, every channel it opens is classic; those it has go on as they are.
pub const OFFERED: bool = true;

/// How many block rewards a sealed channel may hold at most.
const MOST_REWARDS: u64 = 1_000;

/// The most a sealed channel may hold on `network`, at `tip`.
///
/// A penalty may leave the miner one part in 10,000 of what it takes back
/// ([`crate::forfeit::most_fee`]). Held to a thousand block rewards, a
/// channel never puts in one transaction a fee that is worth undoing a block
/// for: a tenth of the reward at the most. Beyond, a channel is classic.
/// No limit on regtest, whose first blocks are worth almost nothing; a test
/// sets one.
pub fn most_capacity(network: Network, tip: u64) -> u64 {
    #[cfg(test)]
    if let Some(most) = tests::LESS_CAPACITY.with(|m| m.get()) {
        return most;
    }
    match network {
        Network::Regtest => u64::MAX,
        _ => crate::emission::block_subsidy(tip.saturating_add(1))
            .units()
            .saturating_mul(MOST_REWARDS),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::consensus::FORFEIT_ACTIVATION_TESTNET;
    use std::sync::OnceLock;

    thread_local! {
        /// See [`last_paid`].
        pub static NEARER_END: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
        /// See [`most_capacity`].
        pub static LESS_CAPACITY: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    }

    /// A chain costs [`LAST`] hashes: the tests share one.
    fn chain() -> &'static Chain {
        static C: OnceLock<Chain> = OnceLock::new();
        C.get_or_init(|| Chain::new(&[7; 32]))
    }

    /// Each value is the hash of the next, under the label, through every
    /// mark and to both ends.
    #[test]
    fn each_secret_hashes_to_the_one_before() {
        let c = chain();
        assert_eq!(Hash256(c.secret(0)), c.start());
        let mut near: Vec<u64> = vec![1, 2, 3, LAST - 1, LAST];
        for m in [EVERY, 2 * EVERY, LAST - EVERY] {
            near.extend([m - 1, m, m + 1]);
        }
        for k in near {
            assert_eq!(step(&c.secret(k)), c.secret(k - 1), "{k}");
        }
        let mut b = LABEL.to_vec();
        b.extend_from_slice(&c.secret(9));
        assert_eq!(b.len(), 48);
        assert_eq!(sha256(&b), c.secret(8));
        assert_eq!(down(&c.secret(LAST), LAST), c.start().0);
    }

    /// The bytes of the chain are part of what two wallets, and later every
    /// node, agree on.
    #[test]
    fn the_chain_is_frozen() {
        assert_eq!(
            Hash256(step(&[0; 32])).to_hex(),
            Hash256(sha256(
                b"Q21/seal/chain/1\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
            ))
            .to_hex()
        );
        assert_eq!(LAST, 262_144);
    }

    /// Another root, another chain; and past the end, nothing of it.
    #[test]
    fn a_number_past_the_end_opens_nothing() {
        let c = chain();
        let end = c.secret(LAST);
        for k in [LAST + 1, LAST + EVERY, u64::MAX] {
            let x = c.secret(k);
            assert_ne!(step(&x), end);
            assert_ne!(x, end);
        }
        assert_ne!(Chain::new(&[8; 32]).start(), c.start());
    }

    /// The latest secret gives every one before it, and none after.
    #[test]
    fn the_latest_secret_says_all_those_before() {
        let c = chain();
        let mut r = Revealed::new(c.start());
        assert_eq!((r.number(), r.get(0), r.get(1)), (0, None, None));
        for k in 1..=5 {
            assert!(r.take(k, c.secret(k)));
        }
        assert!(r.take(1_000, c.secret(1_000)), "a jump is checked whole");
        for k in [1, 4, 5, 6, 999, 1_000] {
            assert_eq!(r.get(k), Some(c.secret(k)), "{k}");
        }
        assert_eq!(r.get(1_001), None);
        assert_eq!(r.get(0), None, "the start is no secret of a state");
        assert_eq!(r.number(), 1_000);
    }

    /// What is not the next part of the same chain is refused, and changes
    /// nothing.
    #[test]
    fn a_secret_of_no_chain_is_refused() {
        let c = chain();
        let mut r = Revealed::new(c.start());
        assert!(!r.take(1, [9; 32]), "no chain at all");
        assert!(!r.take(1, c.secret(2)), "another number");
        assert!(!r.take(2, c.secret(1)));
        assert!(!r.take(0, c.start().0), "the start again");
        assert!(r.take(3, c.secret(3)));
        assert!(!r.take(3, c.secret(3)), "the same again");
        assert!(!r.take(2, c.secret(2)), "backwards");
        assert!(!r.take(4, c.secret(5)));
        let mut spoiled = c.secret(4);
        spoiled[31] ^= 1;
        assert!(!r.take(4, spoiled));
        assert!(!r.take(LAST + 1, c.secret(LAST + 1)));
        assert_eq!(r.get(3), Some(c.secret(3)));
        assert_eq!(r.number(), 3);
        assert!(r.take(LAST, c.secret(LAST)), "to the very end");
        // A false start is found at the first secret.
        // A chain longer than any channel's: nothing is taken past the end.
        let far = [7; 32];
        let mut long = Revealed::new(Hash256(down(&far, LAST + 1)));
        assert!(long.take(LAST, down(&far, 1)));
        assert!(!long.take(LAST + 1, far));
        let mut lied = Revealed::new(Hash256([1; 32]));
        assert!(!lied.take(1, c.secret(1)));
    }

    /// Never where the rule has no height, at once where it holds from the
    /// first block, and on testnet a margin after its height.
    #[test]
    fn a_sealed_channel_opens_only_past_the_height_and_its_margin() {
        assert!(!is_open(Network::Mainnet, u64::MAX));
        assert!(is_open(Network::Regtest, 0));
        let h = FORFEIT_ACTIVATION_TESTNET + MARGIN;
        assert!(!is_open(Network::Testnet, 0));
        assert!(!is_open(Network::Testnet, FORFEIT_ACTIVATION_TESTNET));
        assert!(!is_open(Network::Testnet, h - 1));
        assert!(is_open(Network::Testnet, h));
        // The rule is in force well before, and the last block a sealed
        // channel can fall back to leaves a cheater's delay past the height.
        assert!(crate::forfeit::is_active(Network::Testnet, h));
        let deepest = h - crate::consensus::MAX_REORG_DEPTH + 1;
        let delay = u64::from(crate::channel::MIN_DELAY_TESTNET);
        assert!(deepest + delay > FORFEIT_ACTIVATION_TESTNET + MARGIN);
        assert_eq!(h, 15_200);
    }

    /// The highest fee of a penalty stays below a tenth of the reward.
    #[test]
    fn a_sealed_channel_never_holds_a_fee_worth_a_block() {
        for tip in [15_800, 20_000, 100_000, 1_000_000] {
            let most = most_capacity(Network::Testnet, tip);
            let reward = crate::emission::block_subsidy(tip + 1).units();
            assert_eq!(most, 1_000 * reward);
            assert!(crate::forfeit::most_fee(most) <= reward / 10 + 1);
        }
        assert_eq!(most_capacity(Network::Regtest, 0), u64::MAX);
    }
}
