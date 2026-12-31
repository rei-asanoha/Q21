//! Atomic swaps with other chains: the Q21 side, a hash-time-locked output.
//!
//! # The lock
//!
//! A swap locks coins in one pay-to-policy output ([`crate::policy`]):
//!
//! ```text
//! Any[ All[ Key(claim),  Preimage(H) ],    branch 0: the claim
//!      All[ Key(refund), After(T)    ] ]   branch 1: the refund
//! ```
//!
//! - the claimer takes the coins with its key and the 32-byte secret `s`
//!   whose SHA-256 is `H`;
//! - the locker takes them back with its key, in a block at height `T` or
//!   above.
//!
//! Four leaves, depth three, 112 bytes: inside every bound of the policy rule
//! (depth 4, 8 leaves, 512 bytes). Nothing here changes a consensus rule: the
//! output is an ordinary policy output and its spends are checked as every
//! other one is. Both keys are ML-DSA-87, the channels' scheme.
//!
//! # Why an absolute time lock
//!
//! The refund waits for a height (`After`), not for an age (`Older`):
//!
//! - a swap orders two deadlines on two chains, `T_A > T_B + margin`. Both
//!   are fixed when the swap is agreed, before anything is locked, and each
//!   side checks the other's against a clock it can read. With `Older`, the
//!   deadline would only be known once the lock confirms, and would move with
//!   it: a lock left in the pools, or mined again at another height after a
//!   reorganization, would shift the refund by as many blocks;
//! - the height of the spending block is all `After` reads, so a
//!   reorganization never moves `T`, and the pools already recheck it after
//!   one ([`crate::policy::available_at`]);
//! - a height maps to a time at the target spacing, as the locks of Bitcoin
//!   and Litecoin do.
//!
//! # What consensus does not do
//!
//! The claim branch never expires: a claim mined after `T` is valid as long
//! as the output is unspent, and races the refund. The wallet refuses to
//! start that race with a secret it made itself ([`claim_open`]), since
//! revealing it late could hand the counterparty both sides; consensus does
//! not, and cannot without a new rule.
//!
//! # Keys and secrets
//!
//! Each swap has a random 16-byte id. Its key, and its secret when this
//! wallet makes one, derive from the wallet's swap seed
//! ([`crate::wallet::Wallet::swap_seed`]) and that id: neither is written to
//! disk, a restart derives them again, and two swaps never share one.
//!
//! # Records
//!
//! A swap's record is a small text file in the node's `swaps` folder,
//! written atomically **before** anything is broadcast: the signed lock, and,
//! for a claim or a refund, the destination and fee that fix its transaction
//! id. After a crash the record is enough to find the swap on the chain,
//! rebuild the very same claim or refund and send it again. A record holds
//! no private key and no secret this wallet made; it holds a preimage only
//! once that preimage is meant to be public (a claim this wallet sends with
//! it, or one it read on the chain).

use crate::address::Network;
use crate::amount::Amount;
use crate::channel::keys::{ChannelKey, Signer, CHANNEL_SCHEME};
use crate::consensus::{MAX_REORG_DEPTH, MIN_OUTPUT_VALUE, UNITS_PER_COIN, WITNESS_DISCOUNT};
use crate::hash::{tagged_hash_parts, Hash256};
use crate::policy::{self, Policy, Satisfaction};
use crate::sha256::sha256;
use crate::sig::SchemeId;
use crate::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// The scheme of every swap key: the channels' one, ML-DSA-87.
pub const SWAP_SCHEME: SchemeId = CHANNEL_SCHEME;
/// `Any` index of the claim branch.
pub const CLAIM_BRANCH: u8 = 0;
/// `Any` index of the refund branch.
pub const REFUND_BRANCH: u8 = 1;
/// Pre-order position of the claim key leaf (see [`Policy::key_leaves`]).
pub const CLAIM_LEAF: u8 = 0;
/// Pre-order position of the refund key leaf.
pub const REFUND_LEAF: u8 = 2;
/// Bytes of a swap id.
pub const ID_LEN: usize = 16;
/// Records a node keeps: far more than anyone runs at once, few enough that
/// listing them stays cheap.
pub const MAX_RECORDS: usize = 4_096;
/// The most one lock holds, in units: below 5 Q21, for as long as swaps run
/// on test networks only.
pub const MAX_UNITS: u64 = 5 * UNITS_PER_COIN - 1;
/// How the name of a record's file ends, after the swap's id.
const EXTENSION: &str = ".swap";
/// First line of every record, with its format version.
const RECORD_MAGIC: &str = "q21-swap=1";

const TAG_KEY: &str = "Q21/swap/key";
const TAG_SECRET: &str = "Q21/swap/secret";

/// The time terms of a network, in blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    /// The fewest blocks between the tip and the refund height of a new lock.
    pub min_lock_blocks: u64,
    /// The most: a refund height further away would freeze the coins for
    /// longer than any swap needs, which is what a griefing counterparty
    /// would like.
    pub max_lock_blocks: u64,
    /// The default distance when this wallet made the secret: it locks first,
    /// so its lock must outlast the counterparty's.
    pub initiator_lock_blocks: u64,
    /// The default distance when the hash comes from the counterparty: this
    /// wallet locks second, and its refund must come first.
    pub responder_lock_blocks: u64,
    /// Blocks a claim is given to confirm before the refund opens: the
    /// wallet sends a claim only while the next block and this many more all
    /// come before the refund height.
    pub claim_margin: u64,
}

/// The time terms of `network`; none on mainnet, where swaps are refused.
///
/// Regtest keeps short values so that a test runs in a few blocks. Testnet
/// uses values a public network needs: about a day between the two refunds
/// of a swap, an hour for a claim to confirm.
pub const fn terms(network: Network) -> Option<Terms> {
    match network {
        Network::Mainnet => None,
        Network::Regtest => Some(Terms {
            min_lock_blocks: 10,
            max_lock_blocks: 21_600,
            initiator_lock_blocks: 40,
            responder_lock_blocks: 20,
            claim_margin: 2,
        }),
        Network::Testnet => Some(Terms {
            min_lock_blocks: 360,
            max_lock_blocks: 21_600,
            initiator_lock_blocks: 1_440,
            responder_lock_blocks: 720,
            claim_margin: 30,
        }),
    }
}

/// Confirmations a lock of `units` needs before a wallet acts on it: before
/// it locks on the other chain in return, and before it reveals a secret it
/// made by claiming. The more the lock holds, the deeper a reorganization
/// that took it back would have to be. No reorganization goes deeper than
/// [`MAX_REORG_DEPTH`], the bound for the largest amounts.
pub fn required_confirmations(network: Network, units: u64) -> u64 {
    if network == Network::Regtest {
        return 1;
    }
    match units / UNITS_PER_COIN {
        0..=9 => 6,
        10..=999 => 30,
        1_000..=99_999 => 120,
        _ => MAX_REORG_DEPTH,
    }
}

/// The fewest blocks between the tip and the refund height of a lock of
/// `units`: the network's minimum, and never less than the confirmations the
/// claimer waits for plus the claim margin, so that a claimer holding the
/// secret can still claim once the lock is deep enough.
pub fn min_lock_blocks(t: &Terms, network: Network, units: u64) -> u64 {
    t.min_lock_blocks
        .max(required_confirmations(network, units) + t.claim_margin + 2)
}

/// Does the wallet send a claim with the tip at `tip`? Only while the next
/// block and `margin` more all come before the refund height.
pub fn claim_open(tip: u64, timeout: u32, margin: u64) -> bool {
    tip.saturating_add(1).saturating_add(margin) < u64::from(timeout)
}

/// The last tip at which [`claim_open`] holds; `None` when it never does.
pub fn last_claim_tip(timeout: u32, margin: u64) -> Option<u64> {
    u64::from(timeout).checked_sub(margin.checked_add(2)?)
}

/// Can the refund enter the next block, the tip being at `tip`?
pub fn refund_open(tip: u64, timeout: u32) -> bool {
    tip.saturating_add(1) >= u64::from(timeout)
}

/// The terms a lock commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    /// SHA-256 of the 32-byte secret.
    pub hash: Hash256,
    /// Hash of the claimer's ML-DSA-87 key.
    pub claim_key: Hash256,
    /// Hash of the locker's ML-DSA-87 key.
    pub refund_key: Hash256,
    /// The refund height (`After`).
    pub timeout: u32,
}

fn key_leaf(pubkey_hash: Hash256) -> Policy {
    Policy::Key {
        scheme: SWAP_SCHEME,
        pubkey_hash,
    }
}

impl Lock {
    /// The lock's policy.
    pub fn policy(&self) -> Policy {
        Policy::Any(vec![
            Policy::All(vec![key_leaf(self.claim_key), Policy::Preimage(self.hash)]),
            Policy::All(vec![key_leaf(self.refund_key), Policy::After(self.timeout)]),
        ])
    }

    /// The terms of a policy of exactly the swap shape, both keys ML-DSA-87;
    /// `None` for anything else, however close.
    pub fn from_policy(p: &Policy) -> Option<Lock> {
        let Policy::Any(branches) = p else {
            return None;
        };
        let [Policy::All(claim), Policy::All(refund)] = branches.as_slice() else {
            return None;
        };
        match (claim.as_slice(), refund.as_slice()) {
            (
                [Policy::Key {
                    scheme: claim_scheme,
                    pubkey_hash: claim_key,
                }, Policy::Preimage(hash)],
                [Policy::Key {
                    scheme: refund_scheme,
                    pubkey_hash: refund_key,
                }, Policy::After(timeout)],
            ) if *claim_scheme == SWAP_SCHEME && *refund_scheme == SWAP_SCHEME => Some(Lock {
                hash: *hash,
                claim_key: *claim_key,
                refund_key: *refund_key,
                timeout: *timeout,
            }),
            _ => None,
        }
    }

    /// The terms of a serialized policy, through the consensus decoder: a
    /// policy that decoder refuses is never a lock.
    pub fn decode(bytes: &[u8]) -> Option<Lock> {
        Policy::decode(bytes)
            .ok()
            .and_then(|p| Lock::from_policy(&p))
    }

    pub fn encode(&self) -> Vec<u8> {
        self.policy().encode()
    }

    /// What the output commits to.
    pub fn lock_hash(&self) -> Hash256 {
        self.policy().lock_hash()
    }

    /// The output that locks `units` under these terms.
    pub fn output(&self, units: u64) -> TxOut {
        self.policy().output(Amount::from_units(units))
    }
}

/// SHA-256 of a secret: the hash every chain of a swap locks to. Plain
/// SHA-256 over the 32 bytes, no tag, no length prefix, written in hex in
/// byte order: what `OP_SHA256` computes on Bitcoin and Litecoin.
pub fn hash_of(secret: &[u8; 32]) -> Hash256 {
    Hash256(sha256(secret))
}

/// The seed of the key of swap `id`.
fn key_seed(swap_seed: &[u8; 32], id: &[u8; ID_LEN]) -> [u8; 32] {
    tagged_hash_parts(TAG_KEY, &[swap_seed, id]).0
}

/// The ML-DSA-87 key of swap `id`: its claim key for a claimer, its refund
/// key for a locker.
pub fn key(swap_seed: &[u8; 32], id: &[u8; ID_LEN]) -> ChannelKey {
    let mut seed = key_seed(swap_seed, id);
    let key = ChannelKey::from_seed(&seed);
    crate::kdf::wipe(&mut seed);
    key
}

/// The secret of swap `id`, when this wallet makes it. Derived from private
/// material under a tag of its own: knowing the id and the key, as the
/// counterparty does, gives nothing about it.
pub fn secret(swap_seed: &[u8; 32], id: &[u8; ID_LEN]) -> [u8; 32] {
    tagged_hash_parts(TAG_SECRET, &[swap_seed, id]).0
}

/// A fresh random swap id.
pub fn new_id() -> Result<[u8; ID_LEN], crate::rng::RngError> {
    crate::rng::bytes::<ID_LEN>()
}

/// How a lock is spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendPath {
    /// With the claim key and the secret.
    Claim([u8; 32]),
    /// With the refund key, from the refund height.
    Refund,
}

/// Why a claim or a refund was not built. Nothing is signed in any case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// The signing key is not the one the chosen branch names.
    KeyNotInLock,
    /// The preimage does not hash to the lock's hash.
    WrongPreimage,
    /// What the lock holds, less the fee, would fall below the dust floor.
    BelowDust { value: u64, fee: u64 },
}

fn one_input(outpoint: OutPoint, output: TxOut) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prev_out: outpoint,
            witness: Witness::default(),
            sequence: u32::MAX,
        }],
        outputs: vec![output],
        lock_time: 0,
    }
}

fn satisfaction(path: &SpendPath, key: Satisfaction) -> Satisfaction {
    let (index, second) = match path {
        SpendPath::Claim(s) => (CLAIM_BRANCH, Satisfaction::Preimage(*s)),
        SpendPath::Refund => (REFUND_BRANCH, Satisfaction::After),
    };
    Satisfaction::Any {
        index,
        branch: Box::new(Satisfaction::All(vec![key, second])),
    }
}

/// A claim or a refund of the lock at `outpoint`, holding `locked`: one
/// input, one output paying what the lock holds less `fee` to `to` (a
/// wallet address of scheme `to_scheme`), signed by `signer` along `path`.
///
/// The transaction id depends only on the lock, `to` and `fee`: built again
/// from the same three, after a crash, it is the same transaction.
#[allow(clippy::too_many_arguments)]
pub fn spend_tx(
    lock: &Lock,
    outpoint: OutPoint,
    locked: &TxOut,
    path: &SpendPath,
    to_scheme: SchemeId,
    to: Hash256,
    fee: u64,
    network: Network,
    signer: &dyn Signer,
) -> Result<Transaction, BuildError> {
    let (leaf, branch, key) = match path {
        SpendPath::Claim(s) => {
            if hash_of(s) != lock.hash {
                return Err(BuildError::WrongPreimage);
            }
            (CLAIM_LEAF, CLAIM_BRANCH, lock.claim_key)
        }
        SpendPath::Refund => (REFUND_LEAF, REFUND_BRANCH, lock.refund_key),
    };
    if signer.pubkey_hash() != key {
        return Err(BuildError::KeyNotInLock);
    }
    let value = locked.value.units();
    let left = value
        .checked_sub(fee)
        .filter(|v| *v >= MIN_OUTPUT_VALUE)
        .ok_or(BuildError::BelowDust { value, fee })?;
    let mut tx = one_input(
        outpoint,
        TxOut {
            value: Amount::from_units(left),
            scheme: to_scheme,
            pubkey_hash: to,
        },
    );
    let p = lock.policy();
    let m = policy::sighash(&tx, 0, network, locked, &p, leaf, &[branch]);
    let key = Satisfaction::Key {
        pubkey: signer.pubkey().to_vec(),
        signature: signer.sign(&m),
    };
    tx.inputs[0].witness = policy::witness(&p, &satisfaction(path, key));
    Ok(tx)
}

/// The weight and the size of a claim (`claim`) or a refund of `lock`:
/// measured on the transaction itself, with a key and a signature of the
/// swap scheme's sizes. Neither depends on the amounts or the destination.
pub fn spend_weight_and_size(lock: &Lock, claim: bool) -> (u64, u64) {
    let path = if claim {
        SpendPath::Claim([0; 32])
    } else {
        SpendPath::Refund
    };
    let key = Satisfaction::Key {
        pubkey: vec![0; SWAP_SCHEME.pubkey_len()],
        signature: vec![0; SWAP_SCHEME.sig_len()],
    };
    let mut tx = one_input(
        OutPoint {
            txid: Hash256::ZERO,
            index: 0,
        },
        TxOut {
            value: Amount::ZERO,
            scheme: SWAP_SCHEME,
            pubkey_hash: Hash256::ZERO,
        },
    );
    tx.inputs[0].witness = policy::witness(&lock.policy(), &satisfaction(&path, key));
    (tx.weight(WITNESS_DISCOUNT), tx.encode().len() as u64)
}

/// The weight and the size of a transaction locking coins: `inputs` coins
/// of a wallet on `scheme`, the lock output and a change output.
pub fn lock_weight_and_size(inputs: usize, scheme: SchemeId) -> (u64, u64) {
    let input = TxIn {
        prev_out: OutPoint {
            txid: Hash256::ZERO,
            index: 0,
        },
        witness: Witness {
            pubkey: vec![0; scheme.pubkey_len()],
            signature: vec![0; scheme.sig_len()],
        },
        sequence: u32::MAX,
    };
    let out = TxOut {
        value: Amount::ZERO,
        scheme: SchemeId::Policy,
        pubkey_hash: Hash256::ZERO,
    };
    let tx = Transaction {
        version: 1,
        inputs: vec![input; inputs.max(1)],
        outputs: vec![out, out],
        lock_time: 0,
    };
    (tx.weight(WITNESS_DISCOUNT), tx.encode().len() as u64)
}

/// The fewest units a lock may hold: enough that a claim or a refund paying
/// the highest automatic fee rate still leaves an output above the dust
/// floor.
pub fn min_units() -> u64 {
    let any = Lock {
        hash: Hash256::ZERO,
        claim_key: Hash256::ZERO,
        refund_key: Hash256::ZERO,
        timeout: 1,
    };
    let (weight, _) = spend_weight_and_size(&any, true);
    let fee = weight
        .saturating_mul(crate::mempool::MAX_AUTOMATIC_FEE_RATE)
        .div_ceil(1000);
    // Rounded up to a thousand units, so that the bound reads simply.
    (MIN_OUTPUT_VALUE + fee).div_ceil(1_000) * 1_000
}

/// What a transaction did to a lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spent {
    /// Claimed: the secret, checked against the lock's hash.
    Claim([u8; 32]),
    /// Refunded.
    Refund,
    /// Spent in a way this wallet cannot read.
    Other,
}

/// What `tx` did to the lock at `outpoint`; `None` when it does not spend
/// it.
///
/// The preimage is read from the witness against the lock's policy and
/// checked against the hash: whatever a relaying node did to the bytes of a
/// signature, the 32 bytes that hash to `H` are the secret. Nothing else
/// about the witness is checked here; the transaction comes from the chain or
/// the pool, which validated it.
pub fn read_spend(tx: &Transaction, outpoint: &OutPoint, lock: &Lock) -> Option<Spent> {
    let input = tx.inputs.iter().find(|i| i.prev_out == *outpoint)?;
    let p = lock.policy();
    if input.witness.pubkey != p.encode() {
        return Some(Spent::Other);
    }
    Some(match Satisfaction::decode(&p, &input.witness.signature) {
        Ok(Satisfaction::Any {
            index: CLAIM_BRANCH,
            branch,
        }) => match *branch {
            Satisfaction::All(ref c) => match c.as_slice() {
                [_, Satisfaction::Preimage(s)] if hash_of(s) == lock.hash => Spent::Claim(*s),
                _ => Spent::Other,
            },
            _ => Spent::Other,
        },
        Ok(Satisfaction::Any {
            index: REFUND_BRANCH,
            ..
        }) => Spent::Refund,
        _ => Spent::Other,
    })
}

// --- Hex ---------------------------------------------------------------------

/// Lowercase hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

/// Bytes of a hex string, either case; `None` for anything else.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// 32 bytes from 64 hex characters.
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    from_hex(s).and_then(|v| v.try_into().ok())
}

/// A swap id from its 32 hex characters, lowercase only: the id names a file,
/// and one spelling per id keeps two names from meaning one swap.
pub fn parse_id(s: &str) -> Option<[u8; ID_LEN]> {
    if s.len() != 2 * ID_LEN || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    from_hex(s).and_then(|v| v.try_into().ok())
}

// --- Records -----------------------------------------------------------------

/// Which side of the lock this wallet is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// It locked the coins, and may take them back after the refund height.
    Locker,
    /// It may claim them with the secret.
    Claimer,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Locker => "locker",
            Role::Claimer => "claimer",
        }
    }

    fn parse(s: &str) -> Option<Role> {
        match s {
            "locker" => Some(Role::Locker),
            "claimer" => Some(Role::Claimer),
            _ => None,
        }
    }
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

fn parse_network(s: &str) -> Option<Network> {
    match s {
        "mainnet" => Some(Network::Mainnet),
        "testnet" => Some(Network::Testnet),
        "regtest" => Some(Network::Regtest),
        _ => None,
    }
}

/// A claim or a refund this wallet decided on: what fixes its transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intent {
    pub to_scheme: SchemeId,
    pub to: Hash256,
    pub fee: u64,
    pub txid: Hash256,
}

/// A spend of the lock seen in a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub txid: Hash256,
    pub height: u64,
    /// The block that held it: a reorganization that replaced the block is
    /// noticed, and the spend looked for again.
    pub block: Hash256,
}

/// Everything a wallet keeps about one swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: [u8; ID_LEN],
    pub network: Network,
    pub role: Role,
    /// The tip when the record was made: no spend of the lock can be older.
    pub created_height: u64,
    /// The hash of this wallet's key for the swap: the claim key of a
    /// claimer, the refund key of a locker.
    pub own_key: Hash256,
    /// Whether this wallet made the secret (derived, never stored).
    pub holds_secret: bool,
    /// The hash, once known.
    pub hash: Option<Hash256>,
    /// The terms, once the lock exists.
    pub lock: Option<Lock>,
    /// What the lock holds.
    pub units: u64,
    pub outpoint: Option<OutPoint>,
    /// The signed lock, for a locker: sent again after a crash.
    pub lock_tx: Option<Transaction>,
    /// Height of the block that holds the lock, as last seen.
    pub lock_height: Option<u64>,
    /// A preimage meant to be public: one this wallet's claim carries, or one
    /// read from the counterparty's claim. Never a secret this wallet made.
    pub preimage: Option<[u8; 32]>,
    pub claim: Option<Intent>,
    pub refund: Option<Intent>,
    /// The spend of the lock last seen in a block.
    pub spend: Option<Seen>,
    /// The last thing that went wrong, for the holder to read.
    pub note: Option<String>,
}

impl Record {
    /// A claimer's record, before any lock: its key, and its hash when it
    /// made the secret.
    pub fn claimer(
        id: [u8; ID_LEN],
        network: Network,
        created_height: u64,
        own_key: Hash256,
        hash: Option<Hash256>,
    ) -> Record {
        Record {
            id,
            network,
            role: Role::Claimer,
            created_height,
            own_key,
            holds_secret: hash.is_some(),
            hash,
            lock: None,
            units: 0,
            outpoint: None,
            lock_tx: None,
            lock_height: None,
            preimage: None,
            claim: None,
            refund: None,
            spend: None,
            note: None,
        }
    }

    pub fn id_hex(&self) -> String {
        to_hex(&self.id)
    }

    /// Is the record coherent? Every record is checked when read, so that a
    /// damaged or edited file is refused rather than acted on.
    pub fn check(&self) -> Result<(), String> {
        if let Some(lock) = &self.lock {
            if self.hash != Some(lock.hash) {
                return Err("the hash differs from the lock's".into());
            }
            let own = match self.role {
                Role::Claimer => lock.claim_key,
                Role::Locker => lock.refund_key,
            };
            if own != self.own_key {
                return Err("the lock does not name this wallet's key".into());
            }
            if self.outpoint.is_none() {
                return Err("a lock without its outpoint".into());
            }
        } else if self.outpoint.is_some() || self.claim.is_some() || self.refund.is_some() {
            return Err("a spend or an outpoint without a lock".into());
        }
        if let Some(tx) = &self.lock_tx {
            let (Some(op), Some(lock)) = (self.outpoint, self.lock) else {
                return Err("a lock transaction without its lock".into());
            };
            let pays = tx.txid() == op.txid
                && tx
                    .outputs
                    .get(op.index as usize)
                    .is_some_and(|o| *o == lock.output(self.units));
            if !pays {
                return Err("the lock transaction does not pay the lock".into());
            }
        }
        if self.role == Role::Claimer && (self.lock_tx.is_some() || self.refund.is_some()) {
            return Err("a claimer holds no lock transaction and sends no refund".into());
        }
        if self.role == Role::Locker && self.claim.is_some() {
            return Err("a locker sends no claim".into());
        }
        if let (Some(p), Some(h)) = (self.preimage, self.hash) {
            if hash_of(&p) != h {
                return Err("the preimage does not hash to the swap's hash".into());
            }
        }
        if self.holds_secret && self.preimage.is_some() {
            return Err("a secret this wallet made is never stored".into());
        }
        Ok(())
    }

    /// The record as text: one `key=value` per line, every value hex or an
    /// integer, so that no value can break the format.
    pub fn encode(&self) -> String {
        let mut lines = vec![
            RECORD_MAGIC.to_string(),
            format!("id={}", self.id_hex()),
            format!("network={}", network_name(self.network)),
            format!("role={}", self.role.name()),
            format!("created_height={}", self.created_height),
            format!("own_key={}", self.own_key.to_hex()),
            format!("holds_secret={}", u8::from(self.holds_secret)),
            format!("units={}", self.units),
        ];
        let mut opt = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                lines.push(format!("{k}={v}"));
            }
        };
        let intent = |i: &Intent| {
            format!(
                "{}:{}:{}:{}",
                i.to_scheme.as_u8(),
                i.to.to_hex(),
                i.fee,
                i.txid.to_hex()
            )
        };
        opt("hash", self.hash.map(|h| h.to_hex()));
        opt("policy", self.lock.map(|l| to_hex(&l.encode())));
        opt(
            "outpoint",
            self.outpoint
                .map(|o| format!("{}:{}", o.txid.to_hex(), o.index)),
        );
        opt(
            "lock_tx",
            self.lock_tx.as_ref().map(|t| to_hex(&t.encode())),
        );
        opt("lock_height", self.lock_height.map(|h| h.to_string()));
        opt("preimage", self.preimage.map(|p| to_hex(&p)));
        opt("claim", self.claim.as_ref().map(intent));
        opt("refund", self.refund.as_ref().map(intent));
        opt(
            "spend",
            self.spend
                .map(|s| format!("{}:{}:{}", s.txid.to_hex(), s.height, s.block.to_hex())),
        );
        opt("note", self.note.as_ref().map(|n| to_hex(n.as_bytes())));
        let mut s = lines.join("\n");
        s.push('\n');
        s
    }

    /// Reads a record back. Anything unexpected is refused: an unknown key
    /// (written by a later version, which may know of a state this one would
    /// act against), a key twice, a value that does not parse, a record that
    /// is not coherent.
    pub fn decode(text: &str) -> Result<Record, String> {
        let mut lines = text.lines();
        if lines.next() != Some(RECORD_MAGIC) {
            return Err("not a swap record of a version this program reads".into());
        }
        let mut fields = std::collections::BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("unreadable line: {line}"))?;
            const KNOWN: &[&str] = &[
                "id",
                "network",
                "role",
                "created_height",
                "own_key",
                "holds_secret",
                "units",
                "hash",
                "policy",
                "outpoint",
                "lock_tx",
                "lock_height",
                "preimage",
                "claim",
                "refund",
                "spend",
                "note",
            ];
            if !KNOWN.contains(&k) {
                return Err(format!("unknown field {k}"));
            }
            if fields.insert(k, v).is_some() {
                return Err(format!("field {k} twice"));
            }
        }
        let get = |k: &str| fields.get(k).copied();
        let need = |k: &str| get(k).ok_or_else(|| format!("missing field {k}"));
        let bad = |k: &str| format!("bad field {k}");
        let num = |k: &str, v: &str| v.parse::<u64>().map_err(|_| bad(k));
        let h32 = |k: &str, v: &str| Hash256::from_hex(v).ok_or_else(|| bad(k));
        let intent = |k: &str| -> Result<Option<Intent>, String> {
            let Some(v) = get(k) else {
                return Ok(None);
            };
            let parts: Vec<&str> = v.split(':').collect();
            let [scheme, to, fee, txid] = parts.as_slice() else {
                return Err(bad(k));
            };
            let to_scheme = scheme
                .parse::<u8>()
                .ok()
                .and_then(SchemeId::from_u8)
                .filter(|s| SchemeId::ALL.contains(s))
                .ok_or_else(|| bad(k))?;
            Ok(Some(Intent {
                to_scheme,
                to: h32(k, to)?,
                fee: num(k, fee)?,
                txid: h32(k, txid)?,
            }))
        };

        let id = parse_id(need("id")?).ok_or_else(|| bad("id"))?;
        let network = parse_network(need("network")?).ok_or_else(|| bad("network"))?;
        let role = Role::parse(need("role")?).ok_or_else(|| bad("role"))?;
        let holds_secret = match need("holds_secret")? {
            "0" => false,
            "1" => true,
            _ => return Err(bad("holds_secret")),
        };
        let lock = match get("policy") {
            Some(v) => Some(
                from_hex(v)
                    .and_then(|b| Lock::decode(&b))
                    .ok_or_else(|| bad("policy"))?,
            ),
            None => None,
        };
        let outpoint = match get("outpoint") {
            Some(v) => {
                let (t, i) = v.split_once(':').ok_or_else(|| bad("outpoint"))?;
                Some(OutPoint {
                    txid: h32("outpoint", t)?,
                    index: i.parse::<u32>().map_err(|_| bad("outpoint"))?,
                })
            }
            None => None,
        };
        let lock_tx = match get("lock_tx") {
            Some(v) => Some(
                from_hex(v)
                    .and_then(|b| Transaction::decode(&b).ok())
                    .ok_or_else(|| bad("lock_tx"))?,
            ),
            None => None,
        };
        let spend = match get("spend") {
            Some(v) => {
                let parts: Vec<&str> = v.split(':').collect();
                let [txid, height, block] = parts.as_slice() else {
                    return Err(bad("spend"));
                };
                Some(Seen {
                    txid: h32("spend", txid)?,
                    height: num("spend", height)?,
                    block: h32("spend", block)?,
                })
            }
            None => None,
        };
        let note = match get("note") {
            Some(v) => Some(
                from_hex(v)
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| bad("note"))?,
            ),
            None => None,
        };
        let r = Record {
            id,
            network,
            role,
            created_height: num("created_height", need("created_height")?)?,
            own_key: h32("own_key", need("own_key")?)?,
            holds_secret,
            hash: get("hash").map(|v| h32("hash", v)).transpose()?,
            lock,
            units: num("units", need("units")?)?,
            outpoint,
            lock_tx,
            lock_height: get("lock_height")
                .map(|v| num("lock_height", v))
                .transpose()?,
            preimage: get("preimage")
                .map(|v| hex32(v).ok_or_else(|| bad("preimage")))
                .transpose()?,
            claim: intent("claim")?,
            refund: intent("refund")?,
            spend,
            note,
        };
        r.check()?;
        Ok(r)
    }
}

/// The swap records of a node: one file per swap in one folder.
///
/// Every change to a record happens under [`SwapBook::hold`], so that two
/// calls about the same swap — two claims sent at once, a claim and a status
/// that rebroadcasts it — never interleave. The book is taken before the
/// wallet, the wallet before the chain.
pub struct SwapBook {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl SwapBook {
    /// The book kept in `dir`. The folder is created when the first record
    /// is written, if the node did not create it already.
    pub fn open(dir: impl Into<PathBuf>) -> SwapBook {
        SwapBook {
            dir: dir.into(),
            lock: Mutex::new(()),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Serializes every change to the records.
    pub fn hold(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn path(&self, id: &[u8; ID_LEN]) -> PathBuf {
        self.dir.join(format!("{}{EXTENSION}", to_hex(id)))
    }

    /// Writes a record, atomically and all the way to the disk: the
    /// write-ahead every broadcast of a swap waits for.
    pub fn save(&self, r: &Record) -> Result<(), String> {
        r.check()?;
        if !self.dir.is_dir() {
            std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        }
        crate::channel::journal::atomic_write(&self.path(&r.id), r.encode().as_bytes())
            .map_err(|e| e.to_string())
    }

    /// The record of swap `id`, if there is one.
    pub fn load(&self, id: &[u8; ID_LEN]) -> Result<Option<Record>, String> {
        let text = match std::fs::read_to_string(self.path(id)) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let r = Record::decode(&text)?;
        if r.id != *id {
            return Err("the record names another swap".into());
        }
        Ok(Some(r))
    }

    /// Is there any record, readable or not? Nothing is created to know.
    pub fn has_records(&self) -> bool {
        std::fs::read_dir(&self.dir).is_ok_and(|entries| {
            entries.flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(EXTENSION))
                    .is_some_and(|n| parse_id(n).is_some())
            })
        })
    }

    /// Every record, oldest first, and the files that could not be read,
    /// with why.
    pub fn list(&self) -> (Vec<Record>, Vec<(String, String)>) {
        let mut records = Vec::new();
        let mut unreadable = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return (records, unreadable);
        };
        for e in entries.flatten().take(MAX_RECORDS) {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(EXTENSION).and_then(parse_id) else {
                continue;
            };
            match self.load(&id) {
                Ok(Some(r)) => records.push(r),
                Ok(None) => {}
                Err(why) => unreadable.push((name, why)),
            }
        }
        records.sort_by(|a, b| {
            a.created_height
                .cmp(&b.created_height)
                .then(a.id.cmp(&b.id))
        });
        (records, unreadable)
    }

    /// Whether `key` is one of this wallet's own swap keys: a lock whose
    /// claim key is ours would pay ourselves.
    pub fn owns_key(&self, key: &Hash256) -> bool {
        self.list().0.iter().any(|r| r.own_key == *key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock() -> Lock {
        Lock {
            hash: hash_of(&[7; 32]),
            claim_key: Hash256([1; 32]),
            refund_key: Hash256([2; 32]),
            timeout: 1_000,
        }
    }

    /// The lock fits the policy bounds with room to spare, decodes through the
    /// consensus decoder, and its keys sit at the leaves the builders sign.
    #[test]
    fn the_lock_fits_the_policy_bounds() {
        let l = lock();
        let p = l.policy();
        let bytes = p.encode();
        assert_eq!(bytes.len(), 112);
        assert!(bytes.len() <= crate::consensus::MAX_POLICY_SIZE);
        assert_eq!(p.leaf_count(), 4);
        assert!(p.leaf_count() <= crate::consensus::MAX_POLICY_LEAVES);
        assert_eq!(Policy::decode(&bytes), Ok(p.clone()));
        assert_eq!(Lock::decode(&bytes), Some(l));
        assert_eq!(
            p.key_leaves(),
            vec![
                (CLAIM_LEAF, SWAP_SCHEME, l.claim_key),
                (REFUND_LEAF, SWAP_SCHEME, l.refund_key)
            ]
        );
        assert_eq!(p.choices_to(CLAIM_LEAF), vec![CLAIM_BRANCH]);
        assert_eq!(p.choices_to(REFUND_LEAF), vec![REFUND_BRANCH]);
        // The largest refund height still fits.
        let far = Lock {
            timeout: u32::MAX,
            ..l
        };
        assert_eq!(Lock::decode(&far.encode()), Some(far));
    }

    /// Only the exact shape is a lock: branches swapped, a relative lock, a
    /// key of another scheme, a third branch, are all refused.
    #[test]
    fn only_the_exact_shape_is_a_lock() {
        let l = lock();
        let k = |h: Hash256| key_leaf(h);
        let other_scheme = Policy::Key {
            scheme: SchemeId::MlDsa65,
            pubkey_hash: l.claim_key,
        };
        for p in [
            Policy::Any(vec![
                Policy::All(vec![k(l.refund_key), Policy::After(l.timeout)]),
                Policy::All(vec![k(l.claim_key), Policy::Preimage(l.hash)]),
            ]),
            Policy::Any(vec![
                Policy::All(vec![k(l.claim_key), Policy::Preimage(l.hash)]),
                Policy::All(vec![k(l.refund_key), Policy::Older(100)]),
            ]),
            Policy::Any(vec![
                Policy::All(vec![other_scheme, Policy::Preimage(l.hash)]),
                Policy::All(vec![k(l.refund_key), Policy::After(l.timeout)]),
            ]),
            Policy::Any(vec![
                Policy::All(vec![k(l.claim_key), Policy::Preimage(l.hash)]),
                Policy::All(vec![k(l.refund_key), Policy::After(l.timeout)]),
                k(l.refund_key),
            ]),
            Policy::All(vec![k(l.claim_key), Policy::Preimage(l.hash)]),
        ] {
            assert_eq!(Lock::from_policy(&p), None, "{p:?}");
        }
    }

    /// The hash is plain SHA-256 over the 32 bytes, in byte order: a vector
    /// the other chains of a swap can check against.
    #[test]
    fn the_hash_is_plain_sha256() {
        assert_eq!(
            hash_of(&[0; 32]).to_hex(),
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(
            hash_of(&s).to_hex(),
            "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"
        );
    }

    /// The claim window and the refund opening, at their edges.
    #[test]
    fn deadlines_at_their_edges() {
        // Refund height 100, margin 2: the last claim goes out at tip 96, so
        // that blocks 97, 98 and 99 can all take it before the refund can
        // enter block 100.
        assert!(claim_open(96, 100, 2));
        assert!(!claim_open(97, 100, 2));
        assert_eq!(last_claim_tip(100, 2), Some(96));
        assert_eq!(last_claim_tip(3, 2), None);
        assert!(!refund_open(98, 100));
        assert!(refund_open(99, 100));
        assert!(refund_open(1_000, 100));
        assert!(!claim_open(u64::MAX, 100, 2));
    }

    #[test]
    fn mainnet_has_no_terms() {
        assert_eq!(terms(Network::Mainnet), None);
        for n in [Network::Regtest, Network::Testnet] {
            let t = terms(n).unwrap();
            assert!(t.min_lock_blocks <= t.responder_lock_blocks);
            assert!(t.responder_lock_blocks < t.initiator_lock_blocks);
            assert!(t.initiator_lock_blocks <= t.max_lock_blocks);
            assert!(t.claim_margin + 2 < t.min_lock_blocks);
        }
        // The confirmations grow with the amount, up to the reorganization
        // bound.
        let c = |coins: u64| required_confirmations(Network::Testnet, coins * UNITS_PER_COIN);
        assert!(c(1) < c(10) && c(10) < c(1_000) && c(1_000) < c(100_000));
        assert_eq!(c(1_000_000), MAX_REORG_DEPTH);
        let t = terms(Network::Testnet).unwrap();
        assert_eq!(
            min_lock_blocks(&t, Network::Testnet, 1_000_000 * UNITS_PER_COIN),
            MAX_REORG_DEPTH + t.claim_margin + 2
        );
    }

    /// Keys and secrets derive from the swap seed and the id: the same pair
    /// gives the same, another id or another seed something else, and the
    /// secret is not the key's seed.
    #[test]
    fn keys_and_secrets_are_per_swap() {
        let seed = [3u8; 32];
        let (a, b) = ([1u8; ID_LEN], [2u8; ID_LEN]);
        assert_eq!(key(&seed, &a).pubkey_hash(), key(&seed, &a).pubkey_hash());
        assert_ne!(key(&seed, &a).pubkey_hash(), key(&seed, &b).pubkey_hash());
        assert_ne!(
            key(&seed, &a).pubkey_hash(),
            key(&[4u8; 32], &a).pubkey_hash()
        );
        assert_eq!(secret(&seed, &a), secret(&seed, &a));
        assert_ne!(secret(&seed, &a), secret(&seed, &b));
        assert_ne!(secret(&seed, &a), key_seed(&seed, &a));
    }

    #[test]
    fn ids_have_one_spelling() {
        let id = [0xab; ID_LEN];
        assert_eq!(parse_id(&to_hex(&id)), Some(id));
        assert_eq!(parse_id(&to_hex(&id).to_uppercase()), None);
        assert_eq!(parse_id("../../wallet.dat"), None);
        assert_eq!(parse_id(&"a".repeat(31)), None);
        assert_eq!(hex32(&"Ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(hex32(&"ab".repeat(31)), None);
        assert_eq!(from_hex("zz"), None);
    }

    fn full_record() -> Record {
        let l = lock();
        let lock_tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_out: OutPoint {
                    txid: Hash256([9; 32]),
                    index: 3,
                },
                witness: Witness {
                    pubkey: vec![1, 2],
                    signature: vec![3],
                },
                sequence: u32::MAX,
            }],
            outputs: vec![l.output(500_000)],
            lock_time: 0,
        };
        Record {
            id: [5; ID_LEN],
            network: Network::Regtest,
            role: Role::Locker,
            created_height: 7,
            own_key: l.refund_key,
            holds_secret: false,
            hash: Some(l.hash),
            lock: Some(l),
            units: 500_000,
            outpoint: Some(OutPoint {
                txid: lock_tx.txid(),
                index: 0,
            }),
            lock_tx: Some(lock_tx),
            lock_height: Some(9),
            preimage: Some([7; 32]),
            claim: None,
            refund: Some(Intent {
                to_scheme: SchemeId::MlDsa87,
                to: Hash256([4; 32]),
                fee: 12_345,
                txid: Hash256([6; 32]),
            }),
            spend: Some(Seen {
                txid: Hash256([8; 32]),
                height: 12,
                block: Hash256([10; 32]),
            }),
            note: Some("a note = with: odd\ncharacters".into()),
        }
    }

    #[test]
    fn a_record_round_trips() {
        let r = full_record();
        assert_eq!(Record::decode(&r.encode()), Ok(r.clone()));
        let c = Record::claimer(
            [6; ID_LEN],
            Network::Testnet,
            5_000,
            Hash256([1; 32]),
            Some(Hash256([2; 32])),
        );
        assert!(c.holds_secret);
        assert_eq!(Record::decode(&c.encode()), Ok(c));
    }

    /// A damaged, edited or newer record is refused, never acted on.
    #[test]
    fn a_damaged_record_is_refused() {
        let good = full_record().encode();
        let cases = [
            good.replacen("q21-swap=1", "q21-swap=2", 1),
            format!("{good}later_field=1\n"),
            format!("{good}units=1\n"),
            good.replacen("units=500000", "units=500001", 1),
            good.replacen("role=locker", "role=claimer", 1),
            good.replacen(
                &format!("preimage={}", to_hex(&[7; 32])),
                &format!("preimage={}", to_hex(&[8; 32])),
                1,
            ),
            good.replacen("holds_secret=0", "holds_secret=1", 1),
            good.replacen("network=regtest", "network=elsewhere", 1),
            good.replace("\nhash=", "\nhash=00"),
        ];
        for bad in cases {
            assert!(Record::decode(&bad).is_err(), "accepted:\n{bad}");
        }
    }

    #[test]
    fn the_book_keeps_records_by_id() {
        let dir = std::env::temp_dir().join(format!("q21-swap-book-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let book = SwapBook::open(&dir);
        assert_eq!(book.list().0, vec![]);
        let r = full_record();
        book.save(&r).unwrap();
        assert_eq!(book.load(&r.id), Ok(Some(r.clone())));
        assert_eq!(book.load(&[0; ID_LEN]), Ok(None));
        assert!(book.owns_key(&r.own_key));
        assert!(!book.owns_key(&Hash256([0xee; 32])));
        // A file that is not a record is reported, not taken for one.
        std::fs::write(dir.join(format!("{}.swap", to_hex(&[1; ID_LEN]))), "junk").unwrap();
        std::fs::write(dir.join("notes.txt"), "ignored").unwrap();
        let (records, unreadable) = book.list();
        assert_eq!(records, vec![r]);
        assert_eq!(unreadable.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Claims and refunds built here, checked end to end by consensus
/// ([`crate::validate::check_transaction`]) with real ML-DSA-87 keys.
#[cfg(test)]
mod spend_tests {
    use super::*;
    use crate::utxo::{UtxoEntry, UtxoSet};
    use crate::validate::{check_transaction, ValidationError};
    use std::collections::HashSet;

    const NET: Network = Network::Regtest;
    const BORN: u64 = 50;
    const TIMEOUT: u32 = 80;
    const VALUE: u64 = 2_000_000;
    const FEE: u64 = 30_000;

    struct Fixture {
        lock: Lock,
        claimer: ChannelKey,
        locker: ChannelKey,
        secret: [u8; 32],
        utxo: UtxoSet,
        outpoint: OutPoint,
        locked: TxOut,
    }

    fn fixture() -> Fixture {
        let seed_c = [0x31; 32];
        let seed_l = [0x32; 32];
        let id = [0x33; ID_LEN];
        let claimer = key(&seed_c, &id);
        let locker = key(&seed_l, &id);
        let secret = secret(&seed_l, &id);
        let lock = Lock {
            hash: hash_of(&secret),
            claim_key: claimer.pubkey_hash(),
            refund_key: locker.pubkey_hash(),
            timeout: TIMEOUT,
        };
        let outpoint = OutPoint {
            txid: Hash256([0x42; 32]),
            index: 1,
        };
        let locked = lock.output(VALUE);
        let mut utxo = UtxoSet::new();
        utxo.insert(
            outpoint,
            UtxoEntry {
                output: locked,
                height: BORN,
                is_coinbase: false,
            },
        );
        Fixture {
            lock,
            claimer,
            locker,
            secret,
            utxo,
            outpoint,
            locked,
        }
    }

    fn check(f: &Fixture, tx: &Transaction, height: u64) -> Result<Amount, ValidationError> {
        check_transaction(tx, &f.utxo, NET, height, &mut HashSet::new())
    }

    fn build(f: &Fixture, path: SpendPath, signer: &dyn Signer) -> Result<Transaction, BuildError> {
        spend_tx(
            &f.lock,
            f.outpoint,
            &f.locked,
            &path,
            SchemeId::MlDsa87,
            Hash256([0x55; 32]),
            FEE,
            NET,
            signer,
        )
    }

    /// The claim is valid from the next block on, and its witness gives the
    /// secret back to whoever reads it.
    #[test]
    fn a_claim_is_valid_and_reveals_the_secret() {
        let f = fixture();
        let tx = build(&f, SpendPath::Claim(f.secret), &f.claimer).unwrap();
        assert_eq!(check(&f, &tx, BORN + 1), Ok(Amount::from_units(FEE)));
        assert_eq!(
            read_spend(&tx, &f.outpoint, &f.lock),
            Some(Spent::Claim(f.secret))
        );
        let (weight, size) = spend_weight_and_size(&f.lock, true);
        assert_eq!(weight, tx.weight(WITNESS_DISCOUNT));
        assert_eq!(size, tx.encode().len() as u64);
        // Built again from the same terms, it is the same transaction.
        let again = build(&f, SpendPath::Claim(f.secret), &f.claimer).unwrap();
        assert_eq!(again.txid(), tx.txid());
    }

    /// Consensus does not close the claim branch at the refund height: a late
    /// claim is valid as long as the lock is unspent. Only the wallet refuses
    /// to send one with a secret it made.
    #[test]
    fn consensus_accepts_a_late_claim() {
        let f = fixture();
        let tx = build(&f, SpendPath::Claim(f.secret), &f.claimer).unwrap();
        assert!(check(&f, &tx, u64::from(TIMEOUT) + 100).is_ok());
    }

    /// A wrong preimage is refused by the builder, and by consensus when a
    /// claim carries one anyway.
    #[test]
    fn a_wrong_preimage_is_refused() {
        let f = fixture();
        let mut wrong = f.secret;
        wrong[31] ^= 1;
        assert_eq!(
            build(&f, SpendPath::Claim(wrong), &f.claimer).unwrap_err(),
            BuildError::WrongPreimage
        );
        // Forged by hand: the right key, the wrong secret.
        let mut tx = build(&f, SpendPath::Claim(f.secret), &f.claimer).unwrap();
        let p = f.lock.policy();
        let m = policy::sighash(&tx, 0, NET, &f.locked, &p, CLAIM_LEAF, &[CLAIM_BRANCH]);
        let s = satisfaction(
            &SpendPath::Claim(wrong),
            Satisfaction::Key {
                pubkey: f.claimer.pubkey().to_vec(),
                signature: f.claimer.sign(&m),
            },
        );
        tx.inputs[0].witness = policy::witness(&p, &s);
        assert_eq!(
            check(&f, &tx, BORN + 1),
            Err(ValidationError::Policy(policy::PolicyError::WrongPreimage))
        );
        assert_eq!(read_spend(&tx, &f.outpoint, &f.lock), Some(Spent::Other));
    }

    /// The refund is refused before the refund height and valid from it.
    #[test]
    fn the_refund_waits_for_its_height() {
        let f = fixture();
        let tx = build(&f, SpendPath::Refund, &f.locker).unwrap();
        assert_eq!(
            check(&f, &tx, u64::from(TIMEOUT) - 1),
            Err(ValidationError::Policy(policy::PolicyError::TooEarly {
                available_at: u64::from(TIMEOUT),
                height: u64::from(TIMEOUT) - 1
            }))
        );
        assert!(check(&f, &tx, u64::from(TIMEOUT)).is_ok());
        assert_eq!(read_spend(&tx, &f.outpoint, &f.lock), Some(Spent::Refund));
        let (weight, _) = spend_weight_and_size(&f.lock, false);
        assert_eq!(weight, tx.weight(WITNESS_DISCOUNT));
    }

    /// Neither party can take the other's branch: the claimer cannot refund,
    /// the locker cannot claim even with the secret.
    #[test]
    fn each_branch_needs_its_own_key() {
        let f = fixture();
        assert_eq!(
            build(&f, SpendPath::Refund, &f.claimer).unwrap_err(),
            BuildError::KeyNotInLock
        );
        assert_eq!(
            build(&f, SpendPath::Claim(f.secret), &f.locker).unwrap_err(),
            BuildError::KeyNotInLock
        );
        // Forged: the locker's key in the claim leaf.
        let mut tx = build(&f, SpendPath::Claim(f.secret), &f.claimer).unwrap();
        let p = f.lock.policy();
        let m = policy::sighash(&tx, 0, NET, &f.locked, &p, CLAIM_LEAF, &[CLAIM_BRANCH]);
        let s = satisfaction(
            &SpendPath::Claim(f.secret),
            Satisfaction::Key {
                pubkey: f.locker.pubkey().to_vec(),
                signature: f.locker.sign(&m),
            },
        );
        tx.inputs[0].witness = policy::witness(&p, &s);
        assert_eq!(
            check(&f, &tx, BORN + 1),
            Err(ValidationError::KeyDoesNotMatchLock)
        );
    }

    /// A relayer cannot redirect a claim: the signature covers the output.
    #[test]
    fn a_claim_cannot_be_redirected() {
        let f = fixture();
        let mut tx = build(&f, SpendPath::Claim(f.secret), &f.claimer).unwrap();
        tx.outputs[0].pubkey_hash = Hash256([0x66; 32]);
        assert!(matches!(
            check(&f, &tx, BORN + 1),
            Err(ValidationError::Signature(_))
        ));
    }

    #[test]
    fn a_fee_that_leaves_dust_is_refused() {
        let f = fixture();
        let fee = VALUE - MIN_OUTPUT_VALUE + 1;
        assert_eq!(
            spend_tx(
                &f.lock,
                f.outpoint,
                &f.locked,
                &SpendPath::Refund,
                SchemeId::MlDsa87,
                Hash256::ZERO,
                fee,
                NET,
                &f.locker
            )
            .unwrap_err(),
            BuildError::BelowDust { value: VALUE, fee }
        );
        assert!(min_units() > MIN_OUTPUT_VALUE);
    }

    /// A transaction that does not spend the lock is not read as a spend of
    /// it; one that spends it with another policy is read as unknown.
    #[test]
    fn unrelated_spends_are_not_misread() {
        let f = fixture();
        let tx = build(&f, SpendPath::Claim(f.secret), &f.claimer).unwrap();
        let elsewhere = OutPoint {
            txid: Hash256([1; 32]),
            index: 0,
        };
        assert_eq!(read_spend(&tx, &elsewhere, &f.lock), None);
        let other = Lock {
            timeout: TIMEOUT + 1,
            ..f.lock
        };
        assert_eq!(read_spend(&tx, &f.outpoint, &other), Some(Spent::Other));
    }
}
