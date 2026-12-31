//! The atomic swap methods of the JSON-RPC API (see [`crate::swap`]).
//!
//! # The two sides
//!
//! - The **claimer** asks for a claim key with `swapprepare` (and, with
//!   `secret`, for a secret this wallet makes and keeps), gives the key to
//!   the counterparty, checks the counterparty's lock with `swapimport`, and
//!   claims it with `swapclaim`.
//! - The **locker** locks coins to the claimer's key with `swaplock` (under a
//!   hash it is given, or under a secret it makes itself), and takes them
//!   back with `swaprefund` once the refund height is reached.
//!
//! `swapstatus` is the watcher: it reads where each lock stands on the chain
//! and in the pool, which branch spent it, and the preimage a claim revealed,
//! which the locker then uses on the other chain. It also sends again what a
//! crash interrupted: the lock, the claim or the refund the record decided.
//!
//! # As the sends do
//!
//! Amounts are integers of units. `swaplock`, `swapclaim` and `swaprefund`
//! answer a `preview` without signing or reserving anything, and refuse,
//! never pay, a fee above the `max_fee` the holder confirmed. Every record is
//! written to disk before anything is broadcast. On mainnet every method
//! refuses, first and whatever it is given ([`SWAP_MAINNET_REFUSAL`]).
//!
//! # Where they run
//!
//! On regtest, all six: they are tools for a chain on this computer. On a
//! public test network, no swap begins ([`SWAP_TOOLS_ONLY`]). Version 0.6.8
//! could make some there: when its records are in the wallet's folder, and
//! only then, `swapstatus`, `swaprefund` and `swapclaim` finish them by hand,
//! and the node says at its start what is still locked
//! ([`RpcContext::swaps_left`]). By hand, because those records do not say
//! whether the other side of the swap was paid.

use super::*;
use crate::channel::keys::Signer as _;
use crate::mempool::{MempoolError, Priority};
use crate::swap::{self, Intent, Lock, Record, Role, Seen, SpendPath, Spent, SwapBook};
use crate::tx::{OutPoint, TxOut};

/// The answer of every swap method on mainnet.
pub const SWAP_MAINNET_REFUSAL: &str =
    "atomic swaps are refused on mainnet: they run on test networks only (testnet and regtest)";

/// The answer of what would begin a swap, on a public test network: this
/// version begins none there.
pub const SWAP_TOOLS_ONLY: &str =
    "no new swap on this network: this method is a tool for a chain on this computer (regtest)";

/// The answer where this node keeps no swap record.
pub const NO_SWAP_RECORDS: &str =
    "this wallet holds no swap: nothing to read, to claim or to take back";

/// The most a claim or a refund pays past the wallet's automatic rate, as a
/// share of what the lock holds: one hundredth. See
/// [`RpcContext::swap_spend_fee`].
const URGENT_FEE_SHARE: u64 = 100;

/// How far back the watcher looks for the spend of a lock: further than any
/// lock can last, plus the deepest reorganization.
const SCAN_LIMIT: u64 = 21_600 + 2 * MAX_REORG_DEPTH;

/// Where a lock stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LockState {
    /// No lock yet: a claimer's record before `swapimport`.
    None,
    /// Neither in a block nor in the pool, and no spend of it found.
    Missing,
    /// Waiting in the pool.
    Pending,
    /// In the block at `height`, unspent there.
    Confirmed { height: u64, confirmations: u64 },
    /// Spent in a block.
    Spent,
}

impl LockState {
    fn word(self) -> &'static str {
        match self {
            LockState::None => "none",
            LockState::Missing => "missing",
            LockState::Pending => "pending",
            LockState::Confirmed { .. } => "confirmed",
            LockState::Spent => "spent",
        }
    }
}

/// A transaction spending the lock, waiting in the pool (`height` none) or in
/// a block.
#[derive(Clone, Copy, Debug)]
pub(super) struct SpendState {
    pub(super) txid: Hash256,
    pub(super) kind: Spent,
    pub(super) height: Option<u64>,
    pub(super) confirmations: u64,
}

/// What the watcher read for one swap.
pub(super) struct Observation {
    pub(super) tip: u64,
    pub(super) lock: LockState,
    pub(super) spend: Option<SpendState>,
}

impl Observation {
    /// One word for the swap as a whole: the field the wallet page reads.
    fn state(&self) -> &'static str {
        match (self.lock, self.spend) {
            (_, Some(s)) => match (s.kind, s.height) {
                (Spent::Claim(_), None) => "claim_pending",
                (Spent::Refund, None) => "refund_pending",
                (Spent::Other, None) => "spend_pending",
                (Spent::Claim(_), Some(_)) => "claimed",
                (Spent::Refund, Some(_)) => "refunded",
                (Spent::Other, Some(_)) => "spent",
            },
            (LockState::None, None) => "prepared",
            (LockState::Missing, None) => "lock_missing",
            (LockState::Pending, None) => "lock_pending",
            (LockState::Confirmed { .. }, None) => "locked",
            (LockState::Spent, None) => "spent",
        }
    }
}

fn swap_param_error(name: &str, what: &str) -> Json {
    rpc_error(ERR_PARAMS, &format!("parameter '{name}': {what}"))
}

/// The `id` of a swap: 32 lowercase hex characters.
fn id_param(params: &Json) -> Result<[u8; swap::ID_LEN], Json> {
    params
        .get("id")
        .and_then(Json::as_str)
        .and_then(swap::parse_id)
        .ok_or_else(|| {
            swap_param_error(
                "id",
                "the 32 lowercase hex characters swapprepare or swaplock answered",
            )
        })
}

/// An optional 32-byte value in hex: absent or null is `None`, anything else
/// that is not 64 hex characters is refused.
fn hex32_param(params: &Json, name: &str) -> Result<Option<[u8; 32]>, Json> {
    match params.get(name) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(swap::hex32)
            .map(Some)
            .ok_or_else(|| swap_param_error(name, "64 hex characters expected")),
    }
}

/// An optional boolean: absent or null is `None`, anything but a boolean is
/// refused (a string "true" asked nothing of what it seemed to).
fn bool_param(params: &Json, name: &str) -> Result<Option<bool>, Json> {
    match params.get(name) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(swap_param_error(name, "true or false expected")),
    }
}

/// The priority of a claim or a refund: `fast` unless asked otherwise. Both
/// race a deadline, and the network relays no replacement by fee.
fn spend_priority(params: &Json) -> Result<Priority, Json> {
    match params.get("priority") {
        None | Some(Json::Null) => Ok(Priority::Fast),
        Some(_) => read_priority(params),
    }
}

fn record_unsaved(e: &str) -> Json {
    rpc_error(
        ERR_WALLET,
        &format!("the swap record could not be written ({e}): nothing was signed or sent"),
    )
}

fn build_refusal(e: swap::BuildError) -> Json {
    rpc_error(
        ERR_REQUEST,
        &match e {
            swap::BuildError::KeyNotInLock => {
                "the lock does not name this wallet's key for this swap: nothing was signed"
                    .to_string()
            }
            swap::BuildError::WrongPreimage => {
                "wrong preimage: its SHA-256 is not the swap's hash. Nothing was signed".to_string()
            }
            swap::BuildError::BelowDust { value, fee } => format!(
                "the lock holds {} Q21, too little to pay a fee of {} Q21 and keep an output \
                 above the dust floor",
                Amount::from_units(value),
                Amount::from_units(fee)
            ),
        },
    )
}

/// Is this a refusal over the fee, after which a claim or a refund decided
/// earlier may be decided again at the current fee?
fn fee_refusal_of_pool(e: &MempoolError) -> bool {
    matches!(
        e,
        MempoolError::FeeRateTooLow { .. } | MempoolError::FullAndUnderpaid
    )
}

/// The refusal of a lock while the pool takes nothing at the rates the wallet
/// pays on its own. Said apart from a send's: a payment may be held until the
/// network has room, a lock may not. Every deadline of a swap is counted from
/// the lock, and one that left hours after it was decided would break them.
fn lock_no_room() -> Json {
    rpc_error(
        ERR_WALLET,
        "the mempool is full: a lock cannot get in now, and it must not leave later than it was \
         decided. Nothing was signed, nothing is locked. Wait for the next block, then lock again",
    )
}

/// The refusal of a lock the wallet's confirmed coins cannot pay: coins used
/// by sends waiting for a block are said as such, not as missing funds.
fn lock_funds_refusal(
    g: &Wallet,
    c: &crate::chain::Chain,
    m: &crate::mempool::Mempool,
    e: &crate::wallet::WalletError,
) -> Json {
    if let crate::wallet::WalletError::InsufficientFunds { requested, .. } = e {
        if waits_for_a_block(g, m, &g.spendable(&c.utxo, c.height()), *requested) {
            return rpc_error(ERR_WALLET, PENDING_FUNDS);
        }
    }
    rpc_error(ERR_WALLET, wallet_message(e))
}

fn hex_or_null(h: Option<Hash256>) -> Json {
    h.map(|h| Json::str(h.to_hex())).unwrap_or(Json::Null)
}

fn opt_u64_json(v: Option<u64>) -> Json {
    v.map(Json::u64).unwrap_or(Json::Null)
}

impl RpcContext {
    /// What `swapprepare`, `swaplock` and `swapimport` check first: a swap
    /// begins on a chain of this computer's own only.
    pub(super) fn swap_new(&self) -> Result<(), Json> {
        match self.network {
            Network::Testnet => Err(rpc_error(ERR_REQUEST, SWAP_TOOLS_ONLY)),
            _ => self.swap_known(),
        }
    }

    /// What `swapclaim`, `swaprefund` and `swapstatus` check first: they act
    /// on a swap this wallet has a record of, wherever it was made.
    pub(super) fn swap_known(&self) -> Result<(), Json> {
        self.swap_book().map(|_| ())
    }

    /// The network (mainnet refuses, before anything else), then the records.
    fn swap_book(&self) -> Result<(&Arc<SwapBook>, swap::Terms), Json> {
        let Some(terms) = swap::terms(self.network) else {
            return Err(rpc_error(ERR_REQUEST, SWAP_MAINNET_REFUSAL));
        };
        let book = self
            .swaps
            .as_ref()
            .ok_or_else(|| rpc_error(ERR_REQUEST, NO_SWAP_RECORDS))?;
        Ok((book, terms))
    }

    /// `swapstatus` called from outside: the secret of a swap is a tool of
    /// regtest. On a public test network, it was made for a swap with another
    /// person: whoever gets it can take the coins, so it is given to nobody.
    pub(super) fn swapstatus_tool(&self, params: &Json) -> Result<Json, Json> {
        self.swap_known()?;
        let reveal = bool_param(params, "reveal_secret")? == Some(true);
        if reveal && self.network != Network::Regtest {
            return Err(rpc_error(
                ERR_REQUEST,
                "the secret of this swap is not given: whoever knows it can take the coins",
            ));
        }
        self.swapstatus(params)
    }

    /// What every swap method checks before it acts: the network, the
    /// records, the activation of policy outputs, the wallet and its scheme.
    pub(super) fn swap_gate(&self) -> Result<(&Arc<SwapBook>, swap::Terms), Json> {
        let (book, terms) = self.swap_book()?;
        let st = crate::policy::status(self.network, self.node.height());
        if !st.active {
            return Err(rpc_error(
                ERR_REQUEST,
                &format!(
                    "atomic swaps open with policy outputs, at block {}; the tip is at {}: {} \
                     blocks to go. See channelstatus",
                    st.activation_height.unwrap_or(u64::MAX),
                    st.tip,
                    st.blocks_remaining.unwrap_or(u64::MAX)
                ),
            ));
        }
        let w = self.require_wallet()?;
        let one_time = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?
            .scheme()
            .is_one_time();
        if one_time {
            return Err(rpc_error(
                ERR_REQUEST,
                "atomic swaps need a wallet on a multi-use scheme (ML-DSA): this wallet's \
                 one-time keys cannot sign the lock and its change safely",
            ));
        }
        Ok((book, terms))
    }

    /// A lock the pool refused when it was made: never sent, never to be.
    pub(super) fn abandoned(r: &Record) -> bool {
        r.role == Role::Locker
            && r.lock_tx.is_none()
            && r.lock_height.is_none()
            && r.spend.is_none()
    }

    /// The wallet's swap seed. The caller wipes it.
    pub(super) fn swap_seed(&self) -> Result<[u8; 32], Json> {
        Ok(self
            .require_wallet()?
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?
            .swap_seed())
    }

    pub(super) fn load_swap(
        &self,
        book: &SwapBook,
        id: &[u8; swap::ID_LEN],
    ) -> Result<Record, Json> {
        match book.load(id) {
            Ok(Some(r)) if r.network == self.network => Ok(r),
            Ok(_) => Err(rpc_error(ERR_NOT_FOUND, "unknown swap")),
            Err(e) => Err(rpc_error(
                ERR_INTERNAL,
                &format!("the swap record cannot be read: {e}. Nothing was done"),
            )),
        }
    }

    /// The fee of a claim or a refund: the automatic one at `priority`, and
    /// when the pool asks more than the wallet pays on its own, just above
    /// what it asks, up to one hundredth of what the lock holds.
    ///
    /// A send refused over the cap waits, and costs nothing; a claim that
    /// waits past the refund height loses the whole lock. With the cap alone,
    /// whoever keeps the pools full decides who gets the coins. Beyond the
    /// share, it is refused as before, and tried again at the next block.
    fn swap_spend_fee(
        &self,
        lock: &Lock,
        claim: bool,
        priority: Priority,
        units: u64,
    ) -> Result<u64, Json> {
        let (weight, size) = swap::spend_weight_and_size(lock, claim);
        match self
            .node
            .with_mempool(|m| priority_fee(m, priority, weight, size))
        {
            Ok(fee) => Ok(fee),
            Err(crate::mempool::NoAutomaticRate::AboveCap { entry }) => {
                let fee = fee_at_rate(weight, entry.saturating_add(1));
                if fee <= units / URGENT_FEE_SHARE {
                    return Ok(fee);
                }
                Err(no_automatic_rate(
                    crate::mempool::NoAutomaticRate::AboveCap { entry },
                ))
            }
            Err(e) => Err(no_automatic_rate(e)),
        }
    }

    /// What this wallet's own swap locks hold, for `getbalance`: every lock
    /// it made that is not spent, and one its refund is taking back while
    /// that refund waits for a block. `None` without swap records.
    ///
    /// The records are read before the caller takes the wallet: the book
    /// comes first (see [`SwapBook`]).
    pub(super) fn in_swaps(&self) -> Option<u64> {
        let book = self.swaps.as_ref()?;
        let locks: Vec<(OutPoint, u64, Option<Hash256>)> = book
            .list()
            .0
            .iter()
            .filter(|r| r.role == Role::Locker && r.network == self.network && !Self::abandoned(r))
            .filter_map(|r| Some((r.outpoint?, r.units, r.refund.map(|i| i.txid))))
            .collect();
        Some(self.node.with_chain_and_mempool(|c, m| {
            let view = m.view(&c.utxo);
            locks
                .iter()
                .filter(|(o, _, refund)| match m.spender(o) {
                    Some(t) => Some(t) == *refund,
                    None => view.lookup(o).is_some(),
                })
                .fold(0u64, |a, (_, units, _)| a.saturating_add(*units))
        }))
    }

    /// What the swap records still leave to do, one sentence each, for the
    /// node to say at its start: a lock of this wallet that nothing spent, one
    /// the other side made for it, a record that cannot be read. Nothing when
    /// every swap is over.
    pub fn swaps_left(&self) -> Vec<String> {
        let (Some(book), Some(terms)) = (self.swaps.as_ref(), swap::terms(self.network)) else {
            return Vec::new();
        };
        let (records, unreadable) = book.list();
        let mut left: Vec<String> = self.node.with_chain_and_mempool(|c, m| {
            let view = m.view(&c.utxo);
            records
                .iter()
                .filter(|r| r.network == self.network)
                .filter_map(|r| {
                    let (lock, at) = (r.lock?, r.outpoint?);
                    if m.spender(&at).is_some() || view.lookup(&at).is_none() {
                        return None;
                    }
                    let amount = Amount::from_units(r.units);
                    Some(match r.role {
                        Role::Locker => format!(
                            "swap {}: {amount} Q21 of this wallet are still locked. If the other \
                             person does not take them, swaprefund takes them back once block {} \
                             is next (the tip is at {})",
                            r.id_hex(),
                            lock.timeout,
                            c.height()
                        ),
                        Role::Claimer => format!(
                            "swap {}: {amount} Q21 are locked for this wallet. swapclaim takes \
                             them with the secret of the swap, at the latest with the tip at {} \
                             (it is at {})",
                            r.id_hex(),
                            swap::last_claim_tip(lock.timeout, terms.claim_margin).unwrap_or(0),
                            c.height()
                        ),
                    })
                })
                .collect()
        });
        left.extend(unreadable.into_iter().map(|(file, why)| {
            format!(
                "{} cannot be read and is left as it is: {why}",
                book.dir().join(file).display()
            )
        }));
        left
    }

    /// Hands a transaction to the pool and announces it; one already there is
    /// announced again.
    ///
    /// Through [`crate::mempool::Mempool::accept_local`], as every send of the
    /// wallet: never pushed out of this pool, and written with the wallet's
    /// own pending payments before the caller answers.
    fn swap_broadcast(&self, tx: &Transaction) -> Result<Hash256, MempoolError> {
        let r = self
            .node
            .with_chain_and_mempool(|c, m| m.accept_local(tx, &c.utxo, self.network, c.height()));
        let txid = match r {
            Ok(t) => t,
            Err(MempoolError::AlreadyPresent) => tx.txid(),
            Err(e) => return Err(e),
        };
        self.node.announce_tx(txid);
        Ok(txid)
    }

    /// The block transaction that spends `op`: the one the record remembers,
    /// if its block is still in the chain, otherwise searched from the
    /// record's creation on.
    fn swap_find_spend(
        c: &crate::chain::Chain,
        rec: &Record,
        op: &OutPoint,
    ) -> Option<(Seen, Transaction)> {
        let in_block = |height: u64| -> Option<(Seen, Transaction)> {
            let b = c.block_at(height)?;
            let block = b.header.block_id();
            b.transactions
                .into_iter()
                .find(|t| t.inputs.iter().any(|i| i.prev_out == *op))
                .map(|t| {
                    (
                        Seen {
                            txid: t.txid(),
                            height,
                            block,
                        },
                        t,
                    )
                })
        };
        if let Some(s) = rec.spend {
            if let Some((seen, tx)) = in_block(s.height).filter(|(seen, _)| *seen == s) {
                return Some((seen, tx));
            }
        }
        let tip = c.height();
        let from = rec.created_height.max(tip.saturating_sub(SCAN_LIMIT));
        (from..=tip).find_map(in_block)
    }

    /// Reads where the swap stands, and updates what the record remembers of
    /// it: the lock's height, the spend seen in a block, a preimage revealed.
    /// Returns whether the record changed.
    pub(super) fn swap_observe(&self, rec: &mut Record) -> (Observation, bool) {
        self.node.with_chain_and_mempool(|c, m| {
            let tip = c.height();
            let (Some(op), Some(lock)) = (rec.outpoint, rec.lock) else {
                return (
                    Observation {
                        tip,
                        lock: LockState::None,
                        spend: None,
                    },
                    false,
                );
            };
            let mut changed = false;
            let pending = m.spender(&op).and_then(|t| {
                m.get(&t).map(|tx| SpendState {
                    txid: t,
                    kind: swap::read_spend(tx, &op, &lock).unwrap_or(Spent::Other),
                    height: None,
                    confirmations: 0,
                })
            });
            let (state, spend) = if let Some(e) = c.utxo.get(&op) {
                let height = e.height;
                if rec.lock_height != Some(height) {
                    rec.lock_height = Some(height);
                    changed = true;
                }
                // Unspent in the chain: a spend remembered was undone.
                if rec.spend.take().is_some() {
                    changed = true;
                }
                let confirmations = tip.saturating_add(1).saturating_sub(height);
                (
                    LockState::Confirmed {
                        height,
                        confirmations,
                    },
                    pending,
                )
            } else if m.contains(&op.txid) {
                if rec.spend.take().is_some() {
                    changed = true;
                }
                (LockState::Pending, pending)
            } else {
                match Self::swap_find_spend(c, rec, &op) {
                    Some((seen, tx)) => {
                        if rec.spend != Some(seen) {
                            rec.spend = Some(seen);
                            changed = true;
                        }
                        let kind = swap::read_spend(&tx, &op, &lock).unwrap_or(Spent::Other);
                        (
                            LockState::Spent,
                            Some(SpendState {
                                txid: seen.txid,
                                kind,
                                height: Some(seen.height),
                                confirmations: tip.saturating_add(1).saturating_sub(seen.height),
                            }),
                        )
                    }
                    None => {
                        if rec.spend.take().is_some() {
                            changed = true;
                        }
                        (LockState::Missing, None)
                    }
                }
            };
            // A preimage seen once stays known: a reorganization does not
            // make anyone forget it.
            if let Some(SpendState {
                kind: Spent::Claim(s),
                ..
            }) = spend
            {
                if !rec.holds_secret && rec.preimage != Some(s) {
                    rec.preimage = Some(s);
                    changed = true;
                }
            }
            (
                Observation {
                    tip,
                    lock: state,
                    spend,
                },
                changed,
            )
        })
    }

    /// The claim or the refund `intent` names, built and signed again: the
    /// same transaction, its id checked.
    fn swap_rebuild(
        &self,
        rec: &Record,
        intent: &Intent,
        claim: bool,
    ) -> Result<Transaction, String> {
        let (Some(lock), Some(op)) = (rec.lock, rec.outpoint) else {
            return Err("the swap has no lock".into());
        };
        let mut seed = self
            .swap_seed()
            .map_err(|_| "the wallet is not available")?;
        let key = swap::key(&seed, &rec.id);
        let path = if claim {
            let s = if rec.holds_secret {
                Some(swap::secret(&seed, &rec.id))
            } else {
                rec.preimage
            };
            s.map(SpendPath::Claim)
        } else {
            Some(SpendPath::Refund)
        };
        crate::kdf::wipe(&mut seed);
        let path = path.ok_or("the preimage of this claim is not known")?;
        let tx = swap::spend_tx(
            &lock,
            op,
            &lock.output(rec.units),
            &path,
            intent.to_scheme,
            intent.to,
            intent.fee,
            self.network,
            &key,
        )
        .map_err(|e| format!("{e:?}"))?;
        if tx.txid() != intent.txid {
            return Err("the rebuilt transaction is not the one decided".into());
        }
        Ok(tx)
    }

    /// Sends again what the record decided and neither the chain nor the
    /// pool holds: the lock, the claim or the refund. Within the rules the
    /// first sending followed: a claim revealing a secret this wallet made
    /// goes out again only inside the claim window, the lock deep enough.
    fn swap_resume(
        &self,
        rec: &Record,
        obs: &Observation,
        terms: &swap::Terms,
    ) -> Option<Result<Hash256, String>> {
        if obs.spend.is_some() {
            return None;
        }
        let lock = rec.lock?;
        let tx = match (rec.role, obs.lock) {
            // Elsewhere no swap begins: a lock that never reached the chain is
            // left there, its coins still the wallet's.
            (Role::Locker, LockState::Missing) if self.network == Network::Regtest => {
                Ok(rec.lock_tx.clone()?)
            }
            (Role::Claimer, LockState::Confirmed { confirmations, .. }) => {
                let intent = rec.claim?;
                let allowed = !rec.holds_secret
                    || (swap::claim_open(obs.tip, lock.timeout, terms.claim_margin)
                        && confirmations >= swap::required_confirmations(self.network, rec.units));
                if !allowed {
                    return None;
                }
                self.swap_rebuild(rec, &intent, true)
            }
            (Role::Locker, LockState::Confirmed { .. }) => {
                let intent = rec.refund?;
                if !swap::refund_open(obs.tip, lock.timeout) {
                    return None;
                }
                self.swap_rebuild(rec, &intent, false)
            }
            _ => return None,
        };
        Some(tx.and_then(|tx| self.swap_broadcast(&tx).map_err(|e| mempool_message(&e))))
    }

    /// What the holder does next, in a sentence.
    fn swap_next(&self, rec: &Record, obs: &Observation, terms: &swap::Terms) -> String {
        let Some(lock) = rec.lock else {
            return if rec.holds_secret {
                "give claim_key and hash to the counterparty; once it has locked, swapimport its \
                 lock"
                    .into()
            } else {
                "give claim_key to the counterparty; once it has locked, swapimport its lock".into()
            };
        };
        let (tip, t) = (obs.tip, lock.timeout);
        if let Some(s) = obs.spend {
            return match (s.kind, s.height, rec.role) {
                (Spent::Claim(_), None, _) => "a claim waits for a block".into(),
                (Spent::Refund, None, _) => "a refund waits for a block".into(),
                (Spent::Claim(_), Some(_), Role::Claimer) => "done: claimed".into(),
                (Spent::Claim(_), Some(_), Role::Locker) if rec.holds_secret => {
                    "done: the counterparty claimed".into()
                }
                (Spent::Claim(_), Some(_), Role::Locker) => {
                    "the counterparty claimed: use the preimage to claim on the other chain".into()
                }
                (Spent::Refund, Some(_), Role::Locker) => "done: refunded".into(),
                (Spent::Refund, Some(_), Role::Claimer) => {
                    "refunded to the counterparty: the claim came too late".into()
                }
                (Spent::Other, _, _) => {
                    "the lock was spent in a way this wallet cannot read".into()
                }
            };
        }
        let need = swap::required_confirmations(self.network, rec.units);
        match obs.lock {
            LockState::None | LockState::Spent => String::new(),
            LockState::Missing if Self::abandoned(rec) => {
                "nothing: the lock was refused when it was made and never sent".into()
            }
            LockState::Missing if rec.role == Role::Locker && self.network == Network::Regtest => {
                "the lock is neither in a block nor in the pool: swapstatus sends it again while \
                 its coins are unspent"
                    .into()
            }
            LockState::Missing => "the lock is neither in a block nor in the pool".into(),
            LockState::Pending => "wait for the lock to confirm".into(),
            LockState::Confirmed { confirmations, .. } => match rec.role {
                Role::Locker if swap::refund_open(tip, t) => "swaprefund now".into(),
                Role::Locker => format!(
                    "wait: the counterparty may claim until the refund opens at block {t}, in {} \
                     blocks",
                    u64::from(t).saturating_sub(tip + 1)
                ),
                Role::Claimer if !swap::claim_open(tip, t, terms.claim_margin) => {
                    if rec.holds_secret {
                        format!(
                            "the claim window has closed: do not claim, the secret would race the \
                             refund, which can enter block {t}"
                        )
                    } else {
                        "the claim window has closed: only a claim with race true is sent, \
                         before the counterparty refunds"
                            .into()
                    }
                }
                Role::Claimer => {
                    let last = swap::last_claim_tip(t, terms.claim_margin).unwrap_or(0);
                    if confirmations < need {
                        format!(
                            "wait for {} more confirmations of the lock",
                            need - confirmations
                        )
                    } else if rec.holds_secret || rec.preimage.is_some() {
                        format!("swapclaim now, at the latest with the tip at {last}")
                    } else {
                        format!(
                            "lock in return on the other chain if not done; once the counterparty \
                             reveals the secret there, swapclaim with it, at the latest with the \
                             tip at {last}"
                        )
                    }
                }
            },
        }
    }

    /// The status of one swap, as `swapstatus` and the other methods answer
    /// it. The field names are an interface: the wallet page will read them.
    fn swap_json(
        &self,
        rec: &Record,
        obs: &Observation,
        terms: &swap::Terms,
        secret: Option<[u8; 32]>,
        resent: Option<Hash256>,
    ) -> Json {
        let lock = rec.lock;
        let tip = obs.tip;
        let lock_json = match (rec.outpoint, lock) {
            (Some(op), Some(l)) => {
                let (height, confirmations) = match obs.lock {
                    LockState::Confirmed {
                        height,
                        confirmations,
                    } => (Some(height), confirmations),
                    _ => (None, 0),
                };
                Json::obj()
                    .set("txid", Json::str(op.txid.to_hex()))
                    .set("vout", Json::u64(u64::from(op.index)))
                    .set("policy", Json::str(swap::to_hex(&l.encode())))
                    .set("lock_hash", Json::str(l.lock_hash().to_hex()))
                    .set("refund_key", Json::str(l.refund_key.to_hex()))
                    .set("claim_key", Json::str(l.claim_key.to_hex()))
                    .set("state", Json::str(obs.lock.word()))
                    .set("height", opt_u64_json(height))
                    .set("confirmations", Json::u64(confirmations))
                    .build()
            }
            _ => Json::Null,
        };
        let spend_json = obs
            .spend
            .map(|s| {
                Json::obj()
                    .set("txid", Json::str(s.txid.to_hex()))
                    .set(
                        "path",
                        Json::str(match s.kind {
                            Spent::Claim(_) => "claim",
                            Spent::Refund => "refund",
                            Spent::Other => "other",
                        }),
                    )
                    .set("height", opt_u64_json(s.height))
                    .set("confirmations", Json::u64(s.confirmations))
                    .build()
            })
            .unwrap_or(Json::Null);
        let intent_json = |i: Option<Intent>| {
            i.map(|i| {
                Json::obj()
                    .set("txid", Json::str(i.txid.to_hex()))
                    .set("fee", amount_json(Amount::from_units(i.fee)))
                    .build()
            })
            .unwrap_or(Json::Null)
        };
        let mut j = Json::obj()
            .set("id", Json::str(rec.id_hex()))
            .set("role", Json::str(rec.role.name()))
            .set("network", Json::str(format!("{:?}", rec.network)))
            .set(
                "state",
                Json::str(if Self::abandoned(rec) && obs.lock == LockState::Missing {
                    "abandoned"
                } else {
                    obs.state()
                }),
            )
            .set("next", Json::str(self.swap_next(rec, obs, terms)))
            .set("holds_secret", Json::Bool(rec.holds_secret))
            .set("own_key", Json::str(rec.own_key.to_hex()))
            .set("hash", hex_or_null(rec.hash))
            .set("amount", amount_json(Amount::from_units(rec.units)))
            .set("tip", Json::u64(tip))
            .set(
                "timeout_height",
                opt_u64_json(lock.map(|l| u64::from(l.timeout))),
            )
            .set(
                "blocks_to_refund",
                opt_u64_json(lock.map(|l| u64::from(l.timeout).saturating_sub(tip + 1))),
            )
            .set(
                "last_claim_tip",
                opt_u64_json(
                    lock.and_then(|l| swap::last_claim_tip(l.timeout, terms.claim_margin)),
                ),
            )
            .set(
                "claim_open",
                lock.map(|l| Json::Bool(swap::claim_open(tip, l.timeout, terms.claim_margin)))
                    .unwrap_or(Json::Null),
            )
            .set(
                "refund_open",
                lock.map(|l| Json::Bool(swap::refund_open(tip, l.timeout)))
                    .unwrap_or(Json::Null),
            )
            .set(
                "required_confirmations",
                Json::u64(swap::required_confirmations(self.network, rec.units)),
            )
            .set("lock", lock_json)
            .set("spend", spend_json)
            .set(
                "preimage",
                rec.preimage
                    .map(|p| Json::str(swap::to_hex(&p)))
                    .unwrap_or(Json::Null),
            )
            .set("claim", intent_json(rec.claim))
            .set("refund", intent_json(rec.refund))
            .set("resent", hex_or_null(resent))
            .set(
                "note",
                rec.note.clone().map(Json::str).unwrap_or(Json::Null),
            );
        if let Some(s) = secret {
            j = j.set("secret", Json::str(swap::to_hex(&s)));
        }
        j.build()
    }

    /// Reads, resumes and answers one swap, saving what was learned. Nothing
    /// is sent again unless the caller holds a send (`sending`, see
    /// [`crate::shutdown::begin_send`]), taken before the records: taken
    /// after them, a shutdown beginning in between would wait for a send
    /// waiting for the records, held by a status waiting for the shutdown.
    fn swap_refresh(
        &self,
        book: &SwapBook,
        rec: &mut Record,
        terms: &swap::Terms,
        reveal: bool,
        sending: bool,
    ) -> Json {
        let (mut obs, mut changed) = self.swap_observe(rec);
        let mut resent = None;
        let resumed = if sending {
            self.swap_resume(rec, &obs, terms)
        } else {
            None
        };
        match resumed {
            Some(Ok(txid)) => {
                resent = Some(txid);
                changed |= rec.note.take().is_some();
                obs = self.swap_observe(rec).0;
            }
            Some(Err(e)) => {
                let note = Some(format!("sending again failed: {e}"));
                if rec.note != note {
                    rec.note = note;
                    changed = true;
                }
            }
            None => {}
        }
        if changed {
            if let Err(e) = book.save(rec) {
                eprintln!("WARNING: swap {} not saved: {e}", rec.id_hex());
            }
        }
        let secret = if reveal && rec.holds_secret {
            self.swap_seed().ok().map(|mut seed| {
                let s = swap::secret(&seed, &rec.id);
                crate::kdf::wipe(&mut seed);
                s
            })
        } else {
            None
        };
        self.swap_json(rec, &obs, terms, secret, resent)
    }

    /// `swapprepare`: a claimer's swap, before any lock — a fresh claim key,
    /// and with `secret` a secret this wallet makes and keeps.
    pub(super) fn swapprepare(&self, params: &Json) -> Result<Json, Json> {
        let (book, terms) = self.swap_gate()?;
        let with_secret = bool_param(params, "secret")?.unwrap_or(false);
        let id = swap::new_id().map_err(|_| {
            rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::RandomnessUnavailable),
            )
        })?;
        let mut seed = self.swap_seed()?;
        let key = swap::key(&seed, &id).pubkey_hash();
        let hash = with_secret.then(|| {
            let mut s = swap::secret(&seed, &id);
            let h = swap::hash_of(&s);
            crate::kdf::wipe(&mut s);
            h
        });
        crate::kdf::wipe(&mut seed);
        let mut rec = Record::claimer(id, self.network, self.node.height(), key, hash);
        let _hold = book.hold();
        book.save(&rec).map_err(|e| record_unsaved(&e))?;
        let (obs, _) = self.swap_observe(&mut rec);
        let mut j = self.swap_json(&rec, &obs, &terms, None, None);
        if let Json::Object(m) = &mut j {
            m.insert("claim_key".into(), Json::str(key.to_hex()));
        }
        Ok(j)
    }

    /// `swaplock`: locks coins of the wallet, claimable with the secret and
    /// the counterparty's key, refundable to this wallet from the refund
    /// height.
    pub(super) fn swaplock(&self, params: &Json) -> Result<Json, Json> {
        let (book, terms) = self.swap_gate()?;
        let w = self.require_wallet()?;
        let claim_key = hex32_param(params, "claim_key")?
            .map(Hash256)
            .ok_or_else(|| {
                swap_param_error(
                    "claim_key",
                    "the counterparty's claim key expected, as its swapprepare answered it",
                )
            })?;
        let units = params
            .get("units")
            .and_then(Json::as_u64)
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'units' expected (integer)"))?;
        let min = swap::min_units();
        if units < min {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "a lock holds at least {} Q21 ({min} units): enough for a claim or a refund \
                     at the highest automatic fee to leave an output above the dust floor",
                    Amount::from_units(min)
                ),
            ));
        }
        // The cap, where the lock is made: no caller gets around it.
        let most = swap::MAX_UNITS;
        if units > most {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "a swap lock holds at most {} Q21 for now",
                    Amount::from_units(most)
                ),
            ));
        }
        let given = hex32_param(params, "hash")?.map(Hash256);
        let priority = read_priority(params)?;
        let preview = read_preview(params)?;
        let max_fee = max_fee_param(params)?;
        let tip = self.node.height();
        let timeout = self.swap_timeout(params, tip, &terms, units, given.is_none())?;

        let _hold = book.hold();
        let (records, _) = book.list();
        if records.iter().any(|r| r.own_key == claim_key) {
            return Err(rpc_error(
                ERR_PARAMS,
                "this claim key is one of this wallet's own: a lock to it would pay this wallet \
                 back. Use the key the counterparty's swapprepare answered",
            ));
        }
        // A claim key serves one swap. A second lock to it — a call repeated
        // after a crash hid the first answer — would hand the counterparty
        // both locks for one secret.
        if let Some(r) = records.iter().find(|r| {
            r.role == Role::Locker
                && r.lock.is_some_and(|l| l.claim_key == claim_key)
                && !Self::abandoned(r)
        }) {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "this wallet already locked coins to this claim key: swap {} (see \
                     swapstatus). A new swap needs a new key from the counterparty",
                    r.id_hex()
                ),
            ));
        }
        // A preview derives nothing: the lock's keys and hash do not change
        // what it weighs or costs.
        let id = if preview {
            [0u8; swap::ID_LEN]
        } else {
            swap::new_id().map_err(|_| {
                rpc_error(
                    ERR_WALLET,
                    wallet_message(&crate::wallet::WalletError::RandomnessUnavailable),
                )
            })?
        };
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let mut seed = g.swap_seed();
        let refund_key = swap::key(&seed, &id).pubkey_hash();
        let hash = given.unwrap_or_else(|| {
            let mut s = swap::secret(&seed, &id);
            let h = swap::hash_of(&s);
            crate::kdf::wipe(&mut s);
            h
        });
        crate::kdf::wipe(&mut seed);
        let lock = Lock {
            hash,
            claim_key,
            refund_key,
            timeout,
        };
        let output = lock.output(units);
        let scheme = g.scheme();
        let before = g.next_index();

        // What held payments set aside, read with the wallet held and before
        // the node's lock, as every send does (0.6.7).
        let aside = self.aside();

        // The coins and the fee, under the chain lock: confirmed coins only,
        // so that the lock never rests on a payment that could vanish. A
        // different fee can take a different number of coins: a few passes.
        // What held payments set aside stays untouched, and the coins of one
        // leaving are never taken; a preview goes through the same checks, so
        // that a review never promises what the lock would refuse.
        let prepared = self.node.with_chain_and_mempool(|c, m| {
            let avoid = |o: &OutPoint| m.spends(o) || aside.avoid.contains(o);
            let mut inputs = 1usize;
            for _ in 0..4 {
                let (weight, size) = swap::lock_weight_and_size(inputs, scheme);
                let fee = priority_fee(m, priority, weight, size).map_err(|_| lock_no_room())?;
                leaves_set_aside(&aside, &g, c, m, units.saturating_add(fee_at_most(fee)))
                    .map_err(|e| rpc_error(ERR_WALLET, &e))?;
                let p = g
                    .prepare_funding(
                        &c.utxo,
                        c.height(),
                        output,
                        Amount::from_units(fee),
                        &avoid,
                        &[],
                    )
                    .map_err(|e| lock_funds_refusal(&g, c, m, &e))?;
                let n = p.indices().len();
                if n <= inputs {
                    return Ok(p);
                }
                g.cancel_spend(p);
                if g.next_index() > before {
                    g.rewind_addresses(before);
                }
                inputs = n;
            }
            Err(rpc_error(
                ERR_INTERNAL,
                "the fee of the lock could not be settled: try again",
            ))
        })?;
        let fee = prepared.fee_paid();
        let give_back = |g: &mut Wallet, p: crate::wallet::PreparedSpend| {
            g.cancel_spend(p);
            if g.next_index() > before {
                g.rewind_addresses(before);
            }
        };
        let last_claim = swap::last_claim_tip(timeout, terms.claim_margin);
        if preview {
            give_back(&mut g, prepared);
            return Ok(Json::obj()
                .set("preview", Json::Bool(true))
                .set("amount", amount_json(Amount::from_units(units)))
                .set("fee", amount_json(Amount::from_units(fee)))
                .set("timeout_height", Json::u64(u64::from(timeout)))
                .set("blocks", Json::u64(u64::from(timeout) - tip))
                .set("last_claim_tip", opt_u64_json(last_claim))
                .set("holds_secret", Json::Bool(given.is_none()))
                .set("hash", hex_or_null(given))
                .set(
                    "required_confirmations",
                    Json::u64(swap::required_confirmations(self.network, units)),
                )
                .build());
        }
        if let Some(limit) = max_fee.filter(|l| fee > *l) {
            give_back(&mut g, prepared);
            return Err(fee_rose(fee, limit));
        }
        // The change address reaches the disk before any signature.
        if self.save_wallet(&g).is_err() {
            give_back(&mut g, prepared);
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        let tx = self
            .node
            .with_chain_and_mempool(|c, m| g.sign_spend(&m.view(&c.utxo), prepared))
            .map_err(|e| rpc_error(ERR_WALLET, wallet_message(&e)))?;
        let txid = tx.txid();
        let vout = tx
            .outputs
            .iter()
            .position(|o| *o == output)
            .ok_or_else(|| rpc_error(ERR_INTERNAL, "the lock output is missing"))?;
        let mut rec = Record {
            id,
            network: self.network,
            role: Role::Locker,
            created_height: tip,
            own_key: refund_key,
            holds_secret: given.is_none(),
            hash: Some(hash),
            lock: Some(lock),
            units,
            outpoint: Some(OutPoint {
                txid,
                index: vout as u32,
            }),
            lock_tx: Some(tx.clone()),
            lock_height: None,
            preimage: None,
            claim: None,
            refund: None,
            spend: None,
            note: None,
        };
        // The record before the broadcast: a crash from here on leaves a
        // swap this wallet can find and finish.
        book.save(&rec).map_err(|e| record_unsaved(&e))?;
        // Under the wallet lock still: no other send takes these coins
        // between the signature and the pool.
        let sent = self.swap_broadcast(&tx);
        drop(g);
        if let Err(e) = sent {
            // Refused here, the lock reached no other node: it is given up
            // for good. Kept, it could be sent again later, when the pool
            // takes it, beside a new lock the holder made meanwhile, and the
            // counterparty would claim both with the same secret.
            let why = mempool_message(&e);
            rec.lock_tx = None;
            rec.note = Some(format!(
                "the lock was refused and never sent: {why}. This swap is abandoned"
            ));
            let _ = book.save(&rec);
            return Err(rpc_error(
                ERR_WALLET,
                &format!(
                    "the lock was refused: {why}. Nothing is locked and nothing will be: lock \
                     again once the cause is gone"
                ),
            ));
        }
        Ok(Json::obj()
            .set("id", Json::str(rec.id_hex()))
            .set("role", Json::str(Role::Locker.name()))
            .set("txid", Json::str(txid.to_hex()))
            .set("vout", Json::u64(vout as u64))
            .set("policy", Json::str(swap::to_hex(&lock.encode())))
            .set("lock_hash", Json::str(lock.lock_hash().to_hex()))
            .set("hash", Json::str(hash.to_hex()))
            .set("holds_secret", Json::Bool(rec.holds_secret))
            .set("claim_key", Json::str(claim_key.to_hex()))
            .set("refund_key", Json::str(refund_key.to_hex()))
            .set("timeout_height", Json::u64(u64::from(timeout)))
            .set("last_claim_tip", opt_u64_json(last_claim))
            .set("amount", amount_json(Amount::from_units(units)))
            .set("fee", amount_json(Amount::from_units(fee)))
            .set(
                "required_confirmations",
                Json::u64(swap::required_confirmations(self.network, units)),
            )
            .build())
    }

    /// The refund height of a new lock, from `timeout_blocks` (after the tip)
    /// or `timeout_height`, or the network's default for the side this
    /// wallet takes; within the network's bounds.
    fn swap_timeout(
        &self,
        params: &Json,
        tip: u64,
        t: &swap::Terms,
        units: u64,
        initiator: bool,
    ) -> Result<u32, Json> {
        let blocks = opt_u64_param(params, "timeout_blocks", "an integer, in blocks")?;
        let height = opt_u64_param(params, "timeout_height", "an integer, a block height")?;
        let timeout = match (blocks, height) {
            (Some(_), Some(_)) => {
                return Err(rpc_error(
                    ERR_PARAMS,
                    "give timeout_blocks or timeout_height, not both",
                ))
            }
            (Some(b), None) => tip.saturating_add(b),
            (None, Some(h)) => h,
            (None, None) => {
                tip + if initiator {
                    t.initiator_lock_blocks
                } else {
                    t.responder_lock_blocks
                }
            }
        };
        let min = swap::min_lock_blocks(t, self.network, units);
        let distance = timeout.saturating_sub(tip);
        if distance < min {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "the refund height {timeout} is too close: at least {min} blocks after the \
                     tip ({tip}), for the lock to confirm and a claim to go through before the \
                     refund opens"
                ),
            ));
        }
        if distance > t.max_lock_blocks {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "the refund height {timeout} is too far: at most {} blocks after the tip \
                     ({tip}), about {} days; no swap needs its coins frozen longer",
                    t.max_lock_blocks,
                    t.max_lock_blocks * TARGET_BLOCK_SECS / 86_400
                ),
            ));
        }
        u32::try_from(timeout).map_err(|_| swap_param_error("timeout_height", "out of range"))
    }

    /// `swapimport`: checks the counterparty's lock against a prepared swap
    /// — the policy names this swap's claim key, its hash is the one this
    /// wallet made if it made one, the output on the chain or in the pool is
    /// locked by that policy — and attaches it.
    pub(super) fn swapimport(&self, params: &Json) -> Result<Json, Json> {
        self.swap_gate()?;
        let id = id_param(params)?;
        let txid = hex32_param(params, "txid")?
            .map(Hash256)
            .ok_or_else(|| swap_param_error("txid", "the lock's transaction id expected"))?;
        let vout = params
            .get("vout")
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| swap_param_error("vout", "the lock's output index expected"))?;
        let policy_bytes = params
            .get("policy")
            .and_then(Json::as_str)
            .and_then(swap::from_hex)
            .ok_or_else(|| swap_param_error("policy", "the lock's policy, in hex, expected"))?;
        let expected = opt_u64_param(params, "units", "an integer, in units")?;
        let lock = Lock::decode(&policy_bytes).ok_or_else(|| {
            rpc_error(
                ERR_PARAMS,
                "this policy is not a swap lock: Any[All[Key, Preimage], All[Key, After]], both \
                 keys ML-DSA-87, is expected",
            )
        })?;
        let outpoint = OutPoint { txid, index: vout };
        self.swap_attach(&id, lock, outpoint, expected)
    }

    /// Attaches the lock at `outpoint` to the prepared swap `id`, on this
    /// node's own reading of the chain: the one place where the output itself
    /// is looked at. Everything after trusts that a record with a lock went
    /// through here.
    pub(super) fn swap_attach(
        &self,
        id: &[u8; swap::ID_LEN],
        lock: Lock,
        outpoint: OutPoint,
        expected: Option<u64>,
    ) -> Result<Json, Json> {
        let (book, terms) = self.swap_gate()?;
        let (txid, vout) = (outpoint.txid, outpoint.index);
        let _hold = book.hold();
        let mut rec = self.load_swap(book, id)?;
        if rec.role != Role::Claimer {
            return Err(rpc_error(
                ERR_REQUEST,
                "this wallet locked this swap: only the claimer imports a lock",
            ));
        }
        if let Some(existing) = rec.lock {
            if existing == lock && rec.outpoint == Some(outpoint) {
                let (obs, _) = self.swap_observe(&mut rec);
                return Ok(self.swap_json(&rec, &obs, &terms, None, None));
            }
            return Err(rpc_error(
                ERR_REQUEST,
                "this swap already has another lock: prepare a new swap for a new lock",
            ));
        }
        if lock.claim_key != rec.own_key {
            return Err(rpc_error(
                ERR_PARAMS,
                "this lock's claim key is not this swap's: the lock pays someone else",
            ));
        }
        if rec.hash.is_some_and(|h| h != lock.hash) {
            return Err(rpc_error(
                ERR_PARAMS,
                "this lock's hash is not the hash of the secret this wallet made for the swap: \
                 the secret would not open it",
            ));
        }
        if lock.refund_key == lock.claim_key {
            return Err(rpc_error(
                ERR_PARAMS,
                "this lock refunds to the claim key itself",
            ));
        }
        let found = self.node.with_chain_and_mempool(|c, m| {
            let tip = c.height();
            if let Some(e) = c.utxo.get(&outpoint) {
                return Some((e.output, Some(e.height), tip));
            }
            m.get(&txid)
                .and_then(|tx| tx.outputs.get(vout as usize).copied())
                .filter(|_| !m.spends(&outpoint))
                .map(|o| (o, None, tip))
        });
        let (output, height, tip): (TxOut, Option<u64>, u64) = found.ok_or_else(|| {
            rpc_error(
                ERR_NOT_FOUND,
                "no unspent output at this txid and vout, in a block or waiting in the pool",
            )
        })?;
        if output.scheme != SchemeId::Policy || output.pubkey_hash != lock.lock_hash() {
            return Err(rpc_error(
                ERR_PARAMS,
                "the output at this txid and vout is not locked by this policy",
            ));
        }
        let units = output.value.units();
        if let Some(e) = expected.filter(|e| *e != units) {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!("the lock holds {units} units, not the {e} expected"),
            ));
        }
        if units < swap::min_units() {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "the lock holds {units} units: too little for a claim to pay its fee and \
                     keep an output above the dust floor"
                ),
            ));
        }
        if !swap::claim_open(tip, lock.timeout, terms.claim_margin) {
            return Err(rpc_error(
                ERR_REQUEST,
                &format!(
                    "the claim window of this lock has already closed (refund height {}, tip \
                     {tip}): do not lock anything in return",
                    lock.timeout
                ),
            ));
        }
        rec.lock = Some(lock);
        rec.hash = Some(lock.hash);
        rec.units = units;
        rec.outpoint = Some(outpoint);
        rec.lock_height = height;
        book.save(&rec).map_err(|e| record_unsaved(&e))?;
        let (obs, _) = self.swap_observe(&mut rec);
        Ok(self.swap_json(&rec, &obs, &terms, None, None))
    }

    /// `swapclaim`: the claimer takes the lock with the secret — the one
    /// this wallet made, or the `preimage` the counterparty revealed.
    pub(super) fn swapclaim(&self, params: &Json) -> Result<Json, Json> {
        let (book, terms) = self.swap_gate()?;
        let w = self.require_wallet()?;
        let id = id_param(params)?;
        let supplied = hex32_param(params, "preimage")?;
        let race = bool_param(params, "race")?.unwrap_or(false);
        let priority = spend_priority(params)?;
        let preview = read_preview(params)?;
        let max_fee = max_fee_param(params)?;

        let _hold = book.hold();
        let mut rec = self.load_swap(book, &id)?;
        if rec.role != Role::Claimer {
            return Err(rpc_error(
                ERR_REQUEST,
                "this wallet locked this swap: it takes the coins back with swaprefund, from the \
                 refund height",
            ));
        }
        let (Some(lock), Some(outpoint)) = (rec.lock, rec.outpoint) else {
            return Err(rpc_error(
                ERR_REQUEST,
                "this swap has no lock yet: swapimport the counterparty's lock first",
            ));
        };
        let mut seed = self.swap_seed()?;
        let preimage = if rec.holds_secret {
            let s = swap::secret(&seed, &id);
            if supplied.is_some_and(|p| p != s) {
                crate::kdf::wipe(&mut seed);
                return Err(rpc_error(
                    ERR_PARAMS,
                    "this preimage is not the secret this wallet made for the swap: nothing was \
                     signed",
                ));
            }
            Some(s)
        } else {
            supplied.or(rec.preimage)
        };
        let Some(preimage) = preimage else {
            crate::kdf::wipe(&mut seed);
            return Err(rpc_error(
                ERR_PARAMS,
                "parameter 'preimage' expected: the 32-byte secret, as the counterparty revealed \
                 it on the other chain",
            ));
        };
        if swap::hash_of(&preimage) != lock.hash {
            crate::kdf::wipe(&mut seed);
            return Err(build_refusal(swap::BuildError::WrongPreimage));
        }

        let (obs, changed) = self.swap_observe(&mut rec);
        if changed {
            let _ = book.save(&rec);
        }
        let refused = |seed: &mut [u8; 32], message: String| {
            crate::kdf::wipe(seed);
            Err(rpc_error(ERR_REQUEST, &message))
        };
        if let Some(s) = obs.spend {
            let ours = rec.claim.is_some_and(|i| i.txid == s.txid);
            return refused(
                &mut seed,
                match s.kind {
                    _ if ours => format!(
                        "this claim is already sent: {} ({} confirmations)",
                        s.txid.to_hex(),
                        s.confirmations
                    ),
                    Spent::Claim(_) => format!("the lock is already claimed: {}", s.txid.to_hex()),
                    Spent::Refund => format!(
                        "the counterparty refunded the lock ({}): it cannot be claimed any more",
                        s.txid.to_hex()
                    ),
                    Spent::Other => format!("the lock is already spent: {}", s.txid.to_hex()),
                },
            );
        }
        let confirmations = match obs.lock {
            LockState::Confirmed { confirmations, .. } => confirmations,
            LockState::Pending => {
                return refused(
                    &mut seed,
                    "the lock is not confirmed yet: wait for a block".into(),
                )
            }
            _ => {
                return refused(
                    &mut seed,
                    "the lock is neither in a block nor in the pool".into(),
                )
            }
        };
        let need = swap::required_confirmations(self.network, rec.units);
        if rec.holds_secret && confirmations < need {
            return refused(
                &mut seed,
                format!(
                    "the lock has {confirmations} confirmations of the {need} needed before the \
                     secret this wallet made is revealed: claim again in {} blocks",
                    need - confirmations
                ),
            );
        }
        if !swap::claim_open(obs.tip, lock.timeout, terms.claim_margin) {
            if rec.holds_secret {
                return refused(
                    &mut seed,
                    format!(
                        "the claim window has closed (refund height {}, tip {}): a claim now \
                         would reveal the secret in a race with the refund, and the counterparty \
                         could take both sides. Nothing was signed",
                        lock.timeout, obs.tip
                    ),
                );
            }
            if !race {
                return refused(
                    &mut seed,
                    format!(
                        "the claim window has closed (refund height {}, tip {}): a claim now \
                         races the counterparty's refund. Nothing was signed; send it anyway \
                         with \"race\": true, the secret being public already",
                        lock.timeout, obs.tip
                    ),
                );
            }
        }
        let fee = match rec.claim {
            Some(i) => i.fee,
            None => match self.swap_spend_fee(&lock, true, priority, rec.units) {
                Ok(f) => f,
                Err(e) => {
                    crate::kdf::wipe(&mut seed);
                    return Err(e);
                }
            },
        };
        let Some(value) = rec
            .units
            .checked_sub(fee)
            .filter(|v| *v >= MIN_OUTPUT_VALUE)
        else {
            crate::kdf::wipe(&mut seed);
            return Err(build_refusal(swap::BuildError::BelowDust {
                value: rec.units,
                fee,
            }));
        };
        if preview {
            crate::kdf::wipe(&mut seed);
            return Ok(Json::obj()
                .set("preview", Json::Bool(true))
                .set("amount", amount_json(Amount::from_units(value)))
                .set("fee", amount_json(Amount::from_units(fee)))
                .set("timeout_height", Json::u64(u64::from(lock.timeout)))
                .set(
                    "last_claim_tip",
                    opt_u64_json(swap::last_claim_tip(lock.timeout, terms.claim_margin)),
                )
                .set("confirmations", Json::u64(confirmations))
                .build());
        }
        if let Some(limit) = max_fee.filter(|l| fee > *l) {
            crate::kdf::wipe(&mut seed);
            return Err(fee_rose(fee, limit));
        }
        // A claim decided before — sent, then dropped, or interrupted by a
        // crash — goes out again as it was: same destination, same fee, same
        // transaction.
        let reused = rec.claim.is_some();
        let (to_scheme, to) = match rec.claim {
            Some(i) => (i.to_scheme, i.to),
            None => match self.fresh_wallet_address(w) {
                Ok(a) => (a.scheme, a.hash),
                Err(e) => {
                    crate::kdf::wipe(&mut seed);
                    return Err(e);
                }
            },
        };
        let key = swap::key(&seed, &id);
        crate::kdf::wipe(&mut seed);
        let tx = swap::spend_tx(
            &lock,
            outpoint,
            &lock.output(rec.units),
            &SpendPath::Claim(preimage),
            to_scheme,
            to,
            fee,
            self.network,
            &key,
        )
        .map_err(build_refusal)?;
        if rec.claim.is_some_and(|i| i.txid != tx.txid()) {
            return Err(rpc_error(
                ERR_INTERNAL,
                "the claim built again is not the one decided: nothing was sent",
            ));
        }
        rec.claim = Some(Intent {
            to_scheme,
            to,
            fee,
            txid: tx.txid(),
        });
        if !rec.holds_secret {
            rec.preimage = Some(preimage);
        }
        book.save(&rec).map_err(|e| record_unsaved(&e))?;
        self.swap_send_spend(book, &mut rec, &tx, reused, true, value, fee)
    }

    /// `swaprefund`: the locker takes the lock back, from the refund height.
    pub(super) fn swaprefund(&self, params: &Json) -> Result<Json, Json> {
        let (book, _terms) = self.swap_gate()?;
        let w = self.require_wallet()?;
        let id = id_param(params)?;
        let priority = spend_priority(params)?;
        let preview = read_preview(params)?;
        let max_fee = max_fee_param(params)?;

        let _hold = book.hold();
        let mut rec = self.load_swap(book, &id)?;
        if rec.role != Role::Locker {
            return Err(rpc_error(
                ERR_REQUEST,
                "this wallet claims this swap: only the locker refunds",
            ));
        }
        let (Some(lock), Some(outpoint)) = (rec.lock, rec.outpoint) else {
            return Err(rpc_error(ERR_INTERNAL, "this swap has no lock"));
        };
        let (obs, changed) = self.swap_observe(&mut rec);
        if changed {
            let _ = book.save(&rec);
        }
        if let Some(s) = obs.spend {
            let ours = rec.refund.is_some_and(|i| i.txid == s.txid);
            return Err(rpc_error(
                ERR_REQUEST,
                &match s.kind {
                    _ if ours => format!(
                        "this refund is already sent: {} ({} confirmations)",
                        s.txid.to_hex(),
                        s.confirmations
                    ),
                    Spent::Claim(p) => format!(
                        "the counterparty claimed the lock ({}); the preimage it revealed is {}",
                        s.txid.to_hex(),
                        swap::to_hex(&p)
                    ),
                    Spent::Refund => format!("the lock is already refunded: {}", s.txid.to_hex()),
                    Spent::Other => format!("the lock is already spent: {}", s.txid.to_hex()),
                },
            ));
        }
        match obs.lock {
            LockState::Confirmed { .. } => {}
            LockState::Pending => {
                return Err(rpc_error(
                    ERR_REQUEST,
                    "the lock is not confirmed yet: wait for a block",
                ))
            }
            _ => {
                return Err(rpc_error(
                    ERR_REQUEST,
                    "the lock is neither in a block nor in the pool: nothing to refund",
                ))
            }
        }
        if !swap::refund_open(obs.tip, lock.timeout) {
            return Err(rpc_error(
                ERR_REQUEST,
                &format!(
                    "the refund opens at block {}: {} more blocks (the tip is at {}). Until then \
                     the counterparty may claim",
                    lock.timeout,
                    u64::from(lock.timeout).saturating_sub(obs.tip + 1),
                    obs.tip
                ),
            ));
        }
        let fee = match rec.refund {
            Some(i) => i.fee,
            None => self.swap_spend_fee(&lock, false, priority, rec.units)?,
        };
        let value = rec
            .units
            .checked_sub(fee)
            .filter(|v| *v >= MIN_OUTPUT_VALUE)
            .ok_or_else(|| {
                build_refusal(swap::BuildError::BelowDust {
                    value: rec.units,
                    fee,
                })
            })?;
        if preview {
            return Ok(Json::obj()
                .set("preview", Json::Bool(true))
                .set("amount", amount_json(Amount::from_units(value)))
                .set("fee", amount_json(Amount::from_units(fee)))
                .set("timeout_height", Json::u64(u64::from(lock.timeout)))
                .build());
        }
        if let Some(limit) = max_fee.filter(|l| fee > *l) {
            return Err(fee_rose(fee, limit));
        }
        let reused = rec.refund.is_some();
        let (to_scheme, to) = match rec.refund {
            Some(i) => (i.to_scheme, i.to),
            None => {
                let a = self.fresh_wallet_address(w)?;
                (a.scheme, a.hash)
            }
        };
        let mut seed = self.swap_seed()?;
        let key = swap::key(&seed, &id);
        crate::kdf::wipe(&mut seed);
        let tx = swap::spend_tx(
            &lock,
            outpoint,
            &lock.output(rec.units),
            &SpendPath::Refund,
            to_scheme,
            to,
            fee,
            self.network,
            &key,
        )
        .map_err(build_refusal)?;
        if rec.refund.is_some_and(|i| i.txid != tx.txid()) {
            return Err(rpc_error(
                ERR_INTERNAL,
                "the refund built again is not the one decided: nothing was sent",
            ));
        }
        rec.refund = Some(Intent {
            to_scheme,
            to,
            fee,
            txid: tx.txid(),
        });
        book.save(&rec).map_err(|e| record_unsaved(&e))?;
        self.swap_send_spend(book, &mut rec, &tx, reused, false, value, fee)
    }

    /// Sends a claim or a refund already recorded, and answers.
    ///
    /// Refused by the pool, a new decision forgets itself: nobody saw it,
    /// and the next call decides again. One decided earlier stays, since it
    /// may be out there, unless the pool refused it over its fee: a claim or
    /// a refund pays this wallet whichever version confirms, so the next call
    /// may decide one at the current fee.
    #[allow(clippy::too_many_arguments)]
    fn swap_send_spend(
        &self,
        book: &SwapBook,
        rec: &mut Record,
        tx: &Transaction,
        reused: bool,
        claim: bool,
        value: u64,
        fee: u64,
    ) -> Result<Json, Json> {
        let what = if claim { "claim" } else { "refund" };
        match self.swap_broadcast(tx) {
            Ok(txid) => {
                if rec.note.take().is_some() {
                    let _ = book.save(rec);
                }
                Ok(Json::obj()
                    .set("id", Json::str(rec.id_hex()))
                    .set("txid", Json::str(txid.to_hex()))
                    .set("path", Json::str(what))
                    .set("amount", amount_json(Amount::from_units(value)))
                    .set("fee", amount_json(Amount::from_units(fee)))
                    .set("again", Json::Bool(reused))
                    .build())
            }
            Err(e) => {
                let why = mempool_message(&e);
                if !reused || fee_refusal_of_pool(&e) {
                    if claim {
                        rec.claim = None;
                    } else {
                        rec.refund = None;
                    }
                }
                rec.note = Some(format!("the {what} was refused: {why}"));
                let _ = book.save(rec);
                Err(rpc_error(
                    ERR_WALLET,
                    &format!("the {what} was refused: {why}"),
                ))
            }
        }
    }

    /// `swapstatus`: one swap (`id`) or all of them, read on the chain and in
    /// the pool; what a crash interrupted is sent again.
    pub(super) fn swapstatus(&self, params: &Json) -> Result<Json, Json> {
        let (book, terms) = self.swap_gate()?;
        let reveal = bool_param(params, "reveal_secret")?.unwrap_or(false);
        let id = match params.get("id") {
            None | Some(Json::Null) => None,
            Some(_) => Some(id_param(params)?),
        };
        let sending = crate::shutdown::begin_send();
        let resume = sending.is_some();
        let _hold = book.hold();
        match id {
            Some(id) => {
                let mut rec = self.load_swap(book, &id)?;
                Ok(self.swap_refresh(book, &mut rec, &terms, reveal, resume))
            }
            None if reveal => Err(rpc_error(ERR_PARAMS, "reveal_secret needs the swap's id")),
            None => {
                let (records, unreadable) = book.list();
                let swaps: Vec<Json> = records
                    .into_iter()
                    .filter(|r| r.network == self.network)
                    .map(|mut r| self.swap_refresh(book, &mut r, &terms, false, resume))
                    .collect();
                let unreadable: Vec<Json> = unreadable
                    .into_iter()
                    .map(|(file, why)| {
                        Json::obj()
                            .set("file", Json::str(file))
                            .set("error", Json::str(why))
                            .build()
                    })
                    .collect();
                Ok(Json::obj()
                    .set("tip", Json::u64(self.node.height()))
                    .set("swaps", Json::array(swaps))
                    .set("unreadable", Json::array(unreadable))
                    .build())
            }
        }
    }
}

/// Two wallets on one regtest node, swapping through the JSON-RPC methods
/// alone: Alice has coins, Bob has none.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{genesis_block, Chain, GENESIS_TIME};
    use crate::json::parse as jparse;
    use std::path::{Path, PathBuf};

    pub(super) const NET: Network = Network::Regtest;
    /// What each lock holds: 0.005 Q21. The lab's coins are the first rewards
    /// of a chain, small during the slow start.
    pub(super) const LOCKED: u64 = 500_000;

    pub(super) struct Lab {
        pub(super) node: Arc<Node>,
        pub(super) alice: RpcContext,
        pub(super) bob: RpcContext,
        pub(super) dirs: [PathBuf; 2],
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            for d in &self.dirs {
                let _ = std::fs::remove_dir_all(d);
            }
        }
    }

    pub(super) fn context(node: Arc<Node>, wallet: Arc<Mutex<Wallet>>, dir: &Path) -> RpcContext {
        RpcContext {
            node,
            wallet: Some(wallet),
            network: NET,
            index: None,
            mining: None,
            on_change: None,
            scans: None,
            configured_bootstrap: 0,
            reachable: std::sync::atomic::AtomicBool::new(false),
            reachable_session: false,
            router_status: None,
            set_reachable: None,
            tor: None,
            channels: None,
            swaps: Some(Arc::new(SwapBook::open(dir))),
            backup_checks: BackupChecks::default(),
            held: Arc::default(),
        }
    }

    /// The same wallet and node, its records read again from the folder: what
    /// a restart of the node gives the methods.
    pub(super) fn restart(c: &RpcContext) -> RpcContext {
        let dir = c.swaps.as_ref().unwrap().dir().to_path_buf();
        context(c.node.clone(), c.wallet.clone().unwrap(), &dir)
    }

    pub(super) fn lab(name: &str) -> Lab {
        let mut w = Wallet::from_seed_scheme([0xa1; 32], NET, SchemeId::MlDsa87).unwrap();
        let mut c = Chain::new(NET, genesis_block(NET));
        for i in 1..=(COINBASE_MATURITY + 12) {
            let a = w.new_address();
            let t = GENESIS_TIME + i * TARGET_BLOCK_SECS;
            let b = c
                .mine_block(a.hash, a.scheme, &[], t, 5_000_000)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
        }
        let node = Arc::new(Node::new(NET, c));
        let dirs = ["alice", "bob"].map(|who| {
            let d = std::env::temp_dir()
                .join(format!("q21-swap-rpc-{name}-{who}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            d
        });
        let bob = Wallet::from_seed_scheme([0xb2; 32], NET, SchemeId::MlDsa87).unwrap();
        let bob = Arc::new(Mutex::new(bob));
        Lab {
            alice: context(node.clone(), Arc::new(Mutex::new(w)), &dirs[0]),
            bob: context(node.clone(), bob, &dirs[1]),
            node,
            dirs,
        }
    }

    /// Mines `n` blocks holding the pool, as a node does with blocks it
    /// accepts.
    pub(super) fn mine(node: &Node, n: u64) {
        for _ in 0..n {
            node.with_chain_and_mempool(|ch, m| {
                let txs = m.ordered_transactions();
                let h = ch.height() + 1;
                let t = GENESIS_TIME + h * TARGET_BLOCK_SECS;
                let b = ch
                    .mine_block(Hash256([0x77; 32]), SchemeId::MlDsa87, &txs, t, 5_000_000)
                    .expect("mining");
                ch.connect(&b, t + 1).expect("connect");
                m.on_block_connected(&b);
                m.revalidate(&ch.utxo, NET, ch.height());
            });
        }
    }

    pub(super) fn mine_to(node: &Node, tip: u64) {
        let h = node.height();
        assert!(h <= tip, "already at {h}, past {tip}");
        mine(node, tip - h);
    }

    pub(super) fn call(c: &RpcContext, method: &str, params: &str) -> Json {
        // A test raising the shutdown flag would have a send, or a status
        // sending again, refused meanwhile: they take the same lock.
        let _v = crate::shutdown::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        jparse(&c.handle(&body)).expect("valid JSON response")
    }

    pub(super) fn ok(c: &RpcContext, method: &str, params: &str) -> Json {
        let r = call(c, method, params);
        assert!(
            r.get("error").is_none(),
            "{method} {params}: {}",
            r.encode()
        );
        r.get("result").cloned().expect("a result")
    }

    pub(super) fn err(c: &RpcContext, method: &str, params: &str) -> String {
        let r = call(c, method, params);
        r.get("error")
            .and_then(|e| e.get("message"))
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("{method} {params} answered {}", r.encode()))
            .to_string()
    }

    pub(super) fn s(j: &Json, k: &str) -> String {
        j.get(k)
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("no string {k} in {}", j.encode()))
            .to_string()
    }

    pub(super) fn u(j: &Json, k: &str) -> u64 {
        j.get(k)
            .and_then(Json::as_u64)
            .unwrap_or_else(|| panic!("no integer {k} in {}", j.encode()))
    }

    pub(super) fn units(j: &Json, k: &str) -> u64 {
        u(j.get(k).unwrap_or_else(|| panic!("no {k}")), "units")
    }

    pub(super) fn status(c: &RpcContext, id: &str) -> Json {
        ok(c, "swapstatus", &format!(r#"{{"id":"{id}"}}"#))
    }

    pub(super) fn in_pool(node: &Node, txid: &str) -> bool {
        let t = Hash256::from_hex(txid).unwrap();
        node.with_mempool(|m| m.contains(&t))
    }

    /// Alice's secret, as she reveals it: in a swap, by claiming on the
    /// other chain, where Bob reads it.
    pub(super) fn secret_of(c: &RpcContext, id: &str) -> String {
        s(
            &ok(
                c,
                "swapstatus",
                &format!(r#"{{"id":"{id}","reveal_secret":true}}"#),
            ),
            "secret",
        )
    }

    pub(super) struct Locked {
        pub(super) alice_id: String,
        pub(super) bob_id: String,
        pub(super) timeout: u64,
    }

    /// Bob prepares, Alice locks `amount` to his key, Bob imports the lock.
    /// With `bob_secret`, the hash is Bob's; otherwise Alice makes the
    /// secret.
    pub(super) fn locked(l: &Lab, amount: u64, bob_secret: bool, extra: &str) -> Locked {
        let prep = ok(
            &l.bob,
            "swapprepare",
            &format!(r#"{{"secret":{bob_secret}}}"#),
        );
        assert_eq!(s(&prep, "state"), "prepared");
        let hash = if bob_secret {
            format!(r#","hash":"{}""#, s(&prep, "hash"))
        } else {
            String::new()
        };
        let lock = ok(
            &l.alice,
            "swaplock",
            &format!(
                r#"{{"claim_key":"{}","units":{amount}{hash}{extra}}}"#,
                s(&prep, "claim_key")
            ),
        );
        assert_eq!(lock.get("holds_secret"), Some(&Json::Bool(!bob_secret)));
        let imported = ok(
            &l.bob,
            "swapimport",
            &format!(
                r#"{{"id":"{}","txid":"{}","vout":{},"policy":"{}","units":{amount}}}"#,
                s(&prep, "id"),
                s(&lock, "txid"),
                u(&lock, "vout"),
                s(&lock, "policy")
            ),
        );
        assert_eq!(s(&imported, "state"), "lock_pending");
        Locked {
            alice_id: s(&lock, "id"),
            bob_id: s(&prep, "id"),
            timeout: u(&lock, "timeout_height"),
        }
    }

    /// Every swap method refuses on mainnet, first and whatever it is given,
    /// and writes nothing.
    #[test]
    fn every_swap_method_refuses_on_mainnet() {
        let dir = std::env::temp_dir().join(format!("q21-swap-rpc-mainnet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Arc::new(Node::new(NET, Chain::new(NET, genesis_block(NET))));
        let c = RpcContext {
            wallet: Some(Arc::new(Mutex::new(Wallet::from_seed([1; 32], NET)))),
            swaps: Some(Arc::new(SwapBook::open(&dir))),
            ..RpcContext::read_only(node, Network::Mainnet)
        };
        let id = "00112233445566778899aabbccddeeff";
        let h = "ab".repeat(32);
        for (method, params) in [
            ("swapprepare", "{}".to_string()),
            ("swapprepare", r#"{"secret":true}"#.to_string()),
            (
                "swaplock",
                format!(r#"{{"claim_key":"{h}","units":100000000,"preview":true}}"#),
            ),
            (
                "swapimport",
                format!(r#"{{"id":"{id}","txid":"{h}","vout":0,"policy":"00"}}"#),
            ),
            ("swapclaim", format!(r#"{{"id":"{id}","preimage":"{h}"}}"#)),
            ("swaprefund", format!(r#"{{"id":"{id}"}}"#)),
            ("swapstatus", "{}".to_string()),
            ("swapstatus", r#""nonsense""#.to_string()),
        ] {
            assert_eq!(err(&c, method, &params), SWAP_MAINNET_REFUSAL, "{method}");
        }
        assert!(!dir.exists(), "a refusal on mainnet wrote something");
        let names: Vec<&str> = RpcContext::methods().into_iter().map(|(n, _)| n).collect();
        for m in [
            "swapprepare",
            "swaplock",
            "swapimport",
            "swapclaim",
            "swaprefund",
            "swapstatus",
        ] {
            assert!(names.contains(&m), "{m} is not listed");
        }
        for m in ["swaplock", "swapclaim", "swaprefund"] {
            assert!(RpcContext::moves_funds(m), "{m} must wait for a shutdown");
        }
    }

    /// The happy path with Alice holding the secret (Q21 locked first): Bob
    /// claims with the preimage Alice revealed elsewhere, and Alice's
    /// watcher follows the claim from the pool to the chain.
    #[test]
    fn a_lock_is_claimed_with_the_secret() {
        let l = lab("claim");
        let prep = ok(&l.bob, "swapprepare", "{}");
        let claim_key = s(&prep, "claim_key");
        // A preview signs, reserves and records nothing.
        let before = l
            .alice
            .wallet
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .next_index();
        let p = ok(
            &l.alice,
            "swaplock",
            &format!(r#"{{"claim_key":"{claim_key}","units":{LOCKED},"preview":true}}"#),
        );
        assert_eq!(p.get("preview"), Some(&Json::Bool(true)));
        assert_eq!(units(&p, "amount"), LOCKED);
        let fee = units(&p, "fee");
        assert!(fee > 0);
        assert_eq!(l.node.mempool_len(), 0);
        assert_eq!(
            l.alice
                .wallet
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .next_index(),
            before
        );
        let none = ok(&l.alice, "swapstatus", "{}");
        assert_eq!(none.get("swaps"), Some(&Json::array(vec![])));
        // A fee above the one confirmed is refused, and nothing is recorded.
        let rose = err(
            &l.alice,
            "swaplock",
            &format!(
                r#"{{"claim_key":"{claim_key}","units":{LOCKED},"max_fee":{}}}"#,
                fee - 1
            ),
        );
        assert!(rose.contains("more than the"), "{rose}");
        assert_eq!(l.node.mempool_len(), 0);
        assert_eq!(
            ok(&l.alice, "swapstatus", "{}").get("swaps"),
            Some(&Json::array(vec![]))
        );

        let lock = ok(
            &l.alice,
            "swaplock",
            &format!(r#"{{"claim_key":"{claim_key}","units":{LOCKED},"max_fee":{fee}}}"#),
        );
        assert_eq!(units(&lock, "fee"), fee);
        let (alice_id, bob_id) = (s(&lock, "id"), s(&prep, "id"));
        let txid = s(&lock, "txid");
        assert!(in_pool(&l.node, &txid));
        let lock_policy = s(&lock, "policy");
        assert_eq!(
            Lock::decode(&swap::from_hex(&lock_policy).unwrap())
                .unwrap()
                .claim_key
                .to_hex(),
            claim_key
        );
        ok(
            &l.bob,
            "swapimport",
            &format!(
                r#"{{"id":"{bob_id}","txid":"{txid}","vout":{},"policy":"{lock_policy}"}}"#,
                u(&lock, "vout")
            ),
        );
        let secret = secret_of(&l.alice, &alice_id);
        assert_eq!(
            swap::hash_of(&swap::hex32(&secret).unwrap()).to_hex(),
            s(&lock, "hash")
        );
        // Not before the lock confirms.
        let early = err(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{bob_id}","preimage":"{secret}"}}"#),
        );
        assert!(early.contains("not confirmed"), "{early}");
        mine(&l.node, 1);
        let st = status(&l.bob, &bob_id);
        assert_eq!(s(&st, "state"), "locked");
        assert_eq!(st.get("claim_open"), Some(&Json::Bool(true)));
        assert_eq!(st.get("preimage"), Some(&Json::Null));
        assert_eq!(s(&status(&l.alice, &alice_id), "state"), "locked");

        // A claim preview, then the claim.
        let cp = ok(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{bob_id}","preimage":"{secret}","preview":true}}"#),
        );
        let claim_fee = units(&cp, "fee");
        assert_eq!(units(&cp, "amount"), LOCKED - claim_fee);
        assert_eq!(l.node.mempool_len(), 0);
        let claim = ok(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{bob_id}","preimage":"{secret}","max_fee":{claim_fee}}}"#),
        );
        let claim_txid = s(&claim, "txid");
        assert!(in_pool(&l.node, &claim_txid));
        let st = status(&l.alice, &alice_id);
        assert_eq!(s(&st, "state"), "claim_pending");
        assert_eq!(s(st.get("spend").unwrap(), "txid"), claim_txid);
        mine(&l.node, 1);
        let st = status(&l.alice, &alice_id);
        assert_eq!(s(&st, "state"), "claimed");
        assert_eq!(s(st.get("spend").unwrap(), "path"), "claim");
        assert_eq!(s(&st, "next"), "done: the counterparty claimed");
        let st = status(&l.bob, &bob_id);
        assert_eq!(s(&st, "state"), "claimed");
        assert_eq!(s(&st, "next"), "done: claimed");
        // The claim pays Bob's wallet.
        let paid = l.node.with_chain(|c| {
            let op = OutPoint {
                txid: Hash256::from_hex(&claim_txid).unwrap(),
                index: 0,
            };
            c.utxo.get(&op).map(|e| e.output)
        });
        let paid = paid.expect("the claim output");
        assert_eq!(paid.value.units(), LOCKED - claim_fee);
        assert!(l
            .bob
            .wallet
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .owns_output(&paid));
        // Neither a second claim nor a refund.
        let again = err(&l.bob, "swapclaim", &format!(r#"{{"id":"{bob_id}"}}"#));
        assert!(again.contains("already sent"), "{again}");
        let refund = err(&l.alice, "swaprefund", &format!(r#"{{"id":"{alice_id}"}}"#));
        assert!(refund.contains("claimed the lock"), "{refund}");
    }

    /// The happy path with Bob holding the secret (Q21 locked second): Alice
    /// locks under Bob's hash, Bob claims with his own secret, and Alice's
    /// watcher reads it from the claim — in the pool already — and keeps it
    /// across a restart.
    #[test]
    fn the_locker_reads_the_secret_from_the_claim() {
        let l = lab("extract");
        let x = locked(&l, 300_000, true, "");
        // The default refund height of the side that locks second.
        assert_eq!(
            x.timeout,
            l.node.height() + swap::terms(NET).unwrap().responder_lock_blocks
        );
        mine(&l.node, 1);
        assert_eq!(
            status(&l.alice, &x.alice_id).get("preimage"),
            Some(&Json::Null)
        );
        let bob_secret = secret_of(&l.bob, &x.bob_id);
        // Bob's claim needs no preimage: the wallet derives its own secret.
        let claim = ok(&l.bob, "swapclaim", &format!(r#"{{"id":"{}"}}"#, x.bob_id));
        let st = status(&l.alice, &x.alice_id);
        assert_eq!(s(&st, "state"), "claim_pending");
        assert_eq!(s(&st, "preimage"), bob_secret);
        mine(&l.node, 1);
        let st = status(&l.alice, &x.alice_id);
        assert_eq!(s(&st, "state"), "claimed");
        assert_eq!(s(&st, "preimage"), bob_secret);
        assert!(
            s(&st, "next").contains("use the preimage"),
            "{}",
            st.encode()
        );
        assert_eq!(s(st.get("spend").unwrap(), "txid"), s(&claim, "txid"));
        // Bob's record never holds his secret; Alice's keeps the preimage.
        let bob_file =
            std::fs::read_to_string(l.dirs[1].join(format!("{}.swap", x.bob_id))).unwrap();
        assert!(!bob_file.contains(&bob_secret));
        let alice2 = restart(&l.alice);
        assert_eq!(s(&status(&alice2, &x.alice_id), "preimage"), bob_secret);
        // Only the holder of the secret may have it revealed.
        let st = ok(
            &l.alice,
            "swapstatus",
            &format!(r#"{{"id":"{}","reveal_secret":true}}"#, x.alice_id),
        );
        assert!(st.get("secret").is_none());
    }

    /// The refund is refused until the next block can take it, then returns
    /// the coins to Alice's wallet; Bob can claim no more.
    #[test]
    fn the_refund_opens_at_its_height_and_not_before() {
        let l = lab("refund");
        let x = locked(&l, LOCKED, false, r#","timeout_blocks":12"#);
        assert_eq!(x.timeout, l.node.height() + 12);
        mine(&l.node, 1);
        let early = err(
            &l.alice,
            "swaprefund",
            &format!(r#"{{"id":"{}"}}"#, x.alice_id),
        );
        assert!(
            early.contains(&format!("the refund opens at block {}", x.timeout)),
            "{early}"
        );
        // Still refused with the tip two blocks short: the next block is not
        // at the refund height.
        mine_to(&l.node, x.timeout - 2);
        assert!(err(
            &l.alice,
            "swaprefund",
            &format!(r#"{{"id":"{}"}}"#, x.alice_id)
        )
        .contains("the refund opens"));
        let st = status(&l.alice, &x.alice_id);
        assert_eq!(st.get("refund_open"), Some(&Json::Bool(false)));
        mine(&l.node, 1);
        let st = status(&l.alice, &x.alice_id);
        assert_eq!(st.get("refund_open"), Some(&Json::Bool(true)));
        assert_eq!(s(&st, "next"), "swaprefund now");
        let refund = ok(
            &l.alice,
            "swaprefund",
            &format!(r#"{{"id":"{}"}}"#, x.alice_id),
        );
        let refund_txid = s(&refund, "txid");
        assert_eq!(s(&status(&l.alice, &x.alice_id), "state"), "refund_pending");
        mine(&l.node, 1);
        let st = status(&l.alice, &x.alice_id);
        assert_eq!(s(&st, "state"), "refunded");
        assert_eq!(s(&st, "next"), "done: refunded");
        let back = l.node.with_chain(|c| {
            c.utxo
                .get(&OutPoint {
                    txid: Hash256::from_hex(&refund_txid).unwrap(),
                    index: 0,
                })
                .map(|e| e.output)
        });
        let back = back.expect("the refund output");
        assert_eq!(back.value.units(), LOCKED - units(&refund, "fee"));
        assert!(l
            .alice
            .wallet
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .owns_output(&back));
        // Bob, even with the secret and racing, finds the lock refunded.
        let secret = secret_of(&l.alice, &x.alice_id);
        let late = err(
            &l.bob,
            "swapclaim",
            &format!(
                r#"{{"id":"{}","preimage":"{secret}","race":true}}"#,
                x.bob_id
            ),
        );
        assert!(late.contains("refunded"), "{late}");
        let st = status(&l.bob, &x.bob_id);
        assert_eq!(s(&st, "state"), "refunded");
        assert!(s(&st, "next").contains("too late"));
    }

    /// Past the claim window, a claim with a secret this wallet made is
    /// refused whatever it is asked, and nothing reveals the secret; one
    /// with a public preimage is refused unless the holder asks for the
    /// race, which consensus then accepts.
    #[test]
    fn a_claim_after_the_window_is_refused() {
        let l = lab("late");
        let margin = swap::terms(NET).unwrap().claim_margin;
        let mine_past_window = |x: &Locked| {
            let last = swap::last_claim_tip(x.timeout as u32, margin).unwrap();
            mine_to(&l.node, last + 1);
        };

        let x = locked(&l, LOCKED, true, r#","timeout_blocks":12"#);
        mine_past_window(&x);
        let st = status(&l.bob, &x.bob_id);
        assert_eq!(st.get("claim_open"), Some(&Json::Bool(false)));
        assert!(s(&st, "next").contains("do not claim"));
        for extra in ["", r#","race":true"#] {
            let e = err(
                &l.bob,
                "swapclaim",
                &format!(r#"{{"id":"{}"{extra}}}"#, x.bob_id),
            );
            assert!(e.contains("claim window has closed"), "{e}");
        }
        assert_eq!(l.node.mempool_len(), 0, "something revealed the secret");
        assert_eq!(
            status(&l.alice, &x.alice_id).get("preimage"),
            Some(&Json::Null)
        );

        let y = locked(&l, LOCKED, false, r#","timeout_blocks":12"#);
        mine_past_window(&y);
        let secret = secret_of(&l.alice, &y.alice_id);
        let e = err(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"{secret}"}}"#, y.bob_id),
        );
        assert!(e.contains("\"race\": true"), "{e}");
        assert_eq!(l.node.mempool_len(), 0);
        let raced = ok(
            &l.bob,
            "swapclaim",
            &format!(
                r#"{{"id":"{}","preimage":"{secret}","race":true}}"#,
                y.bob_id
            ),
        );
        mine(&l.node, 1);
        let st = status(&l.bob, &y.bob_id);
        assert_eq!(s(&st, "state"), "claimed");
        assert_eq!(s(st.get("spend").unwrap(), "txid"), s(&raced, "txid"));
    }

    /// A wrong preimage is refused before anything is signed: no claim in
    /// the pool, none in the record.
    #[test]
    fn a_wrong_preimage_is_refused() {
        let l = lab("wrong");
        let x = locked(&l, LOCKED, false, "");
        mine(&l.node, 1);
        let zero = "00".repeat(32);
        let e = err(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"{zero}"}}"#, x.bob_id),
        );
        assert!(e.contains("wrong preimage"), "{e}");
        let e = err(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"abc"}}"#, x.bob_id),
        );
        assert!(e.contains("64 hex characters"), "{e}");
        let e = err(&l.bob, "swapclaim", &format!(r#"{{"id":"{}"}}"#, x.bob_id));
        assert!(e.contains("'preimage' expected"), "{e}");
        assert_eq!(l.node.mempool_len(), 0);
        let st = status(&l.bob, &x.bob_id);
        assert_eq!(st.get("claim"), Some(&Json::Null));
        assert_eq!(st.get("preimage"), Some(&Json::Null));
        // Holding the secret, another preimage is refused too.
        let y = locked(&l, LOCKED, true, "");
        mine(&l.node, 1);
        let e = err(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"{zero}"}}"#, y.bob_id),
        );
        assert!(e.contains("not the secret this wallet made"), "{e}");
        assert_eq!(l.node.mempool_len(), 0);
    }

    /// A crash between the record and the pool, on either side: after the
    /// restart, the status sends the same transaction again, and a claim
    /// decided again is the same transaction.
    #[test]
    fn a_restart_finishes_what_a_crash_interrupted() {
        let l = lab("restart");
        let prep = ok(&l.bob, "swapprepare", "{}");
        let lock = ok(
            &l.alice,
            "swaplock",
            &format!(
                r#"{{"claim_key":"{}","units":{LOCKED}}}"#,
                s(&prep, "claim_key")
            ),
        );
        let (alice_id, bob_id, txid) = (s(&lock, "id"), s(&prep, "id"), s(&lock, "txid"));
        // The lock never reached the pool.
        l.node
            .with_mempool(|m| m.remove(&Hash256::from_hex(&txid).unwrap()));
        assert!(!in_pool(&l.node, &txid));
        let alice = restart(&l.alice);
        let st = status(&alice, &alice_id);
        assert_eq!(s(&st, "resent"), txid);
        assert_eq!(s(&st, "state"), "lock_pending");
        assert!(in_pool(&l.node, &txid));
        ok(
            &l.bob,
            "swapimport",
            &format!(
                r#"{{"id":"{bob_id}","txid":"{txid}","vout":{},"policy":"{}"}}"#,
                u(&lock, "vout"),
                s(&lock, "policy")
            ),
        );
        mine(&l.node, 1);
        let secret = secret_of(&alice, &alice_id);
        let claim = ok(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{bob_id}","preimage":"{secret}"}}"#),
        );
        let claim_txid = s(&claim, "txid");
        // The claim never reached the pool either.
        l.node
            .with_mempool(|m| m.remove(&Hash256::from_hex(&claim_txid).unwrap()));
        let bob = restart(&l.bob);
        let st = status(&bob, &bob_id);
        assert_eq!(s(&st, "resent"), claim_txid);
        assert_eq!(s(&st, "state"), "claim_pending");
        // Dropped again, and claimed again by hand: the same transaction,
        // with no preimage given, the record holding it.
        l.node
            .with_mempool(|m| m.remove(&Hash256::from_hex(&claim_txid).unwrap()));
        let again = ok(&bob, "swapclaim", &format!(r#"{{"id":"{bob_id}"}}"#));
        assert_eq!(s(&again, "txid"), claim_txid);
        assert_eq!(again.get("again"), Some(&Json::Bool(true)));
        mine(&l.node, 1);
        assert_eq!(s(&status(&alice, &alice_id), "state"), "claimed");
        assert_eq!(s(&status(&bob, &bob_id), "state"), "claimed");
        // Nothing is resent once the lock is spent.
        assert_eq!(status(&bob, &bob_id).get("resent"), Some(&Json::Null));
    }

    /// An import refuses a lock that does not pay the prepared swap: another
    /// claim key, another hash, another amount, another output, another
    /// shape.
    #[test]
    fn an_import_refuses_a_lock_that_does_not_pay_this_swap() {
        let l = lab("import");
        let with_secret = ok(&l.bob, "swapprepare", r#"{"secret":true}"#);
        let plain = ok(&l.bob, "swapprepare", "{}");
        let lock = ok(
            &l.alice,
            "swaplock",
            &format!(
                r#"{{"claim_key":"{}","units":{LOCKED}}}"#,
                s(&plain, "claim_key")
            ),
        );
        let import = |id: &str, vout: u64, policy: &str, extra: &str| {
            format!(
                r#"{{"id":"{id}","txid":"{}","vout":{vout},"policy":"{policy}"{extra}}}"#,
                s(&lock, "txid")
            )
        };
        let (vout, policy) = (u(&lock, "vout"), s(&lock, "policy"));
        let e = err(
            &l.bob,
            "swapimport",
            &import(&s(&with_secret, "id"), vout, &policy, ""),
        );
        assert!(e.contains("claim key is not this swap's"), "{e}");
        let other_hash = ok(
            &l.alice,
            "swaplock",
            &format!(
                r#"{{"claim_key":"{}","units":{LOCKED},"hash":"{}"}}"#,
                s(&with_secret, "claim_key"),
                "cd".repeat(32)
            ),
        );
        let e = err(
            &l.bob,
            "swapimport",
            &format!(
                r#"{{"id":"{}","txid":"{}","vout":{},"policy":"{}"}}"#,
                s(&with_secret, "id"),
                s(&other_hash, "txid"),
                u(&other_hash, "vout"),
                s(&other_hash, "policy")
            ),
        );
        assert!(e.contains("hash of the secret this wallet made"), "{e}");
        let plain_id = s(&plain, "id");
        let e = err(
            &l.bob,
            "swapimport",
            &import(&plain_id, vout, &policy, r#","units":5"#),
        );
        assert!(e.contains("not the 5 expected"), "{e}");
        let e = err(
            &l.bob,
            "swapimport",
            &import(&plain_id, 1 - vout, &policy, ""),
        );
        assert!(e.contains("not locked by this policy"), "{e}");
        let e = err(&l.bob, "swapimport", &import(&plain_id, vout, "0102", ""));
        assert!(e.contains("not a swap lock"), "{e}");
        let e = err(&l.bob, "swapimport", &import(&plain_id, 7, &policy, ""));
        assert!(e.contains("no unspent output"), "{e}");
        // The right one, twice: the second changes nothing.
        ok(&l.bob, "swapimport", &import(&plain_id, vout, &policy, ""));
        ok(&l.bob, "swapimport", &import(&plain_id, vout, &policy, ""));
        let e = err(
            &l.alice,
            "swapimport",
            &import(&s(&lock, "id"), vout, &policy, ""),
        );
        assert!(e.contains("only the claimer"), "{e}");
        let e = err(&l.bob, "swaprefund", &format!(r#"{{"id":"{plain_id}"}}"#));
        assert!(e.contains("only the locker"), "{e}");
        let e = err(&l.bob, "swapstatus", r#"{"id":"../../wallet"}"#);
        assert!(e.contains("parameter 'id'"), "{e}");
        let e = err(
            &l.bob,
            "swapstatus",
            r#"{"id":"00000000000000000000000000000000"}"#,
        );
        assert_eq!(e, "unknown swap");
    }

    /// A lock's terms are checked before anything is prepared: the claim key
    /// is not the wallet's own, the refund height is within the network's
    /// bounds, the amount can pay a claim.
    #[test]
    fn a_lock_outside_its_bounds_is_refused() {
        let l = lab("bounds");
        let own = ok(&l.alice, "swapprepare", "{}");
        let bob = ok(&l.bob, "swapprepare", "{}");
        let lock =
            |key: &str, extra: &str| format!(r#"{{"claim_key":"{key}","units":{LOCKED}{extra}}}"#);
        let e = err(&l.alice, "swaplock", &lock(&s(&own, "claim_key"), ""));
        assert!(e.contains("one of this wallet's own"), "{e}");
        let key = s(&bob, "claim_key");
        let t = swap::terms(NET).unwrap();
        let tip = l.node.height();
        for (extra, says) in [
            (
                format!(r#","timeout_blocks":{}"#, t.min_lock_blocks - 1),
                "too close",
            ),
            (
                format!(r#","timeout_blocks":{}"#, t.max_lock_blocks + 1),
                "too far",
            ),
            (format!(r#","timeout_height":{tip}"#), "too close"),
            (
                r#","timeout_blocks":20,"timeout_height":500"#.to_string(),
                "not both",
            ),
            (r#","hash":"12""#.to_string(), "64 hex characters"),
            (r#","preview":"true""#.to_string(), "true or false"),
        ] {
            let e = err(&l.alice, "swaplock", &lock(&key, &extra));
            assert!(e.contains(says), "{extra}: {e}");
        }
        let e = err(
            &l.alice,
            "swaplock",
            &format!(
                r#"{{"claim_key":"{key}","units":{}}}"#,
                swap::min_units() - 1
            ),
        );
        assert!(e.contains("a lock holds at least"), "{e}");
        let e = err(&l.bob, "swaplock", &lock(&s(&own, "claim_key"), ""));
        assert_eq!(e, "insufficient funds");
        assert_eq!(l.node.mempool_len(), 0);
        // Only the two prepared swaps were recorded.
        let all = ok(&l.alice, "swapstatus", "{}");
        assert_eq!(
            all.get("swaps").and_then(Json::as_array).map(|v| v.len()),
            Some(1)
        );
        let e = err(&l.alice, "swapstatus", r#"{"reveal_secret":true}"#);
        assert!(e.contains("needs the swap's id"), "{e}");
    }
}

/// One claim key, one lock; a lock the pool refused is never sent again.
#[cfg(test)]
mod duplicate_tests {
    use super::*;
    use crate::chain::{genesis_block, Chain, GENESIS_TIME};
    use crate::json::parse as jparse;

    const NET: Network = Network::Regtest;

    fn call(c: &RpcContext, method: &str, params: &str) -> Json {
        let _v = crate::shutdown::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        jparse(&c.handle(&body)).expect("valid JSON response")
    }

    fn get(r: &Json, k: &str) -> String {
        r.get("result")
            .and_then(|v| v.get(k))
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("no {k} in {}", r.encode()))
            .to_string()
    }

    fn message(r: &Json) -> String {
        r.get("error")
            .and_then(|e| e.get("message"))
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("not refused: {}", r.encode()))
            .to_string()
    }

    #[test]
    fn a_claim_key_serves_one_lock_and_a_refused_lock_is_never_sent() {
        let mut w = Wallet::from_seed_scheme([0xc3; 32], NET, SchemeId::MlDsa87).unwrap();
        let mut c = Chain::new(NET, genesis_block(NET));
        for i in 1..=(COINBASE_MATURITY + 12) {
            let a = w.new_address();
            let t = GENESIS_TIME + i * TARGET_BLOCK_SECS;
            let b = c
                .mine_block(a.hash, a.scheme, &[], t, 5_000_000)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
        }
        let dir = std::env::temp_dir().join(format!("q21-swap-rpc-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Arc::new(Node::new(NET, c));
        let ctx = RpcContext {
            wallet: Some(Arc::new(Mutex::new(w))),
            swaps: Some(Arc::new(SwapBook::open(&dir))),
            ..RpcContext::read_only(node.clone(), NET)
        };
        let key = "5e".repeat(32);
        let lock = format!(r#"{{"claim_key":"{key}","units":500000}}"#);
        let first = call(&ctx, "swaplock", &lock);
        let (id, txid) = (get(&first, "id"), get(&first, "txid"));
        // The same call again, as after a crash that hid the first answer.
        let again = message(&call(&ctx, "swaplock", &lock));
        assert!(
            again.contains(&format!(
                "already locked coins to this claim key: swap {id}"
            )),
            "{again}"
        );
        assert_eq!(node.mempool_len(), 1);

        // As if the pool had refused the first lock when it was made: never
        // sent, given up. The status neither sends it nor counts it.
        let txid = Hash256::from_hex(&txid).unwrap();
        node.with_mempool(|m| m.remove(&txid));
        let book = ctx.swaps.as_ref().unwrap();
        let mut rec = book.load(&swap::parse_id(&id).unwrap()).unwrap().unwrap();
        rec.lock_tx = None;
        book.save(&rec).unwrap();
        let st = call(&ctx, "swapstatus", &format!(r#"{{"id":"{id}"}}"#));
        assert_eq!(get(&st, "state"), "abandoned");
        assert_eq!(
            st.get("result").and_then(|r| r.get("resent")),
            Some(&Json::Null)
        );
        assert_eq!(node.mempool_len(), 0);
        // Its claim key may then serve a new lock.
        let second = call(&ctx, "swaplock", &lock);
        assert_ne!(get(&second, "id"), id);
        assert_eq!(node.mempool_len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The swap methods beside what 0.6.7 added to the wallet: held payments and
/// what they set aside, the wallet's own pending payments on disk, a full
/// pool, channels, the shutdown. Each test fails without the guard it names.
#[cfg(test)]
mod guard_tests {
    use super::tests::*;
    use super::*;

    fn balance(c: &RpcContext, field: &str) -> u64 {
        units(&ok(c, "getbalance", "{}"), field)
    }

    /// The wallet's confirmed coins, the largest first.
    fn coins(c: &RpcContext) -> Vec<(OutPoint, u64)> {
        let g = c.wallet.as_ref().unwrap().lock().unwrap();
        let mut v: Vec<(OutPoint, u64)> = c.node.with_chain(|ch| {
            g.spendable(&ch.utxo, ch.height())
                .iter()
                .map(|(o, t, _)| (*o, t.value.units()))
                .collect()
        });
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v
    }

    fn lock_params(key: &str, units: u64, extra: &str) -> String {
        format!(r#"{{"claim_key":"{key}","units":{units}{extra}}}"#)
    }

    /// A payment of `units` held with `max_fee`, as the page holds one.
    fn hold(c: &RpcContext, units: u64, max_fee: u64) -> String {
        let to = Wallet::from_seed([0x34; 32], NET)
            .new_address()
            .to_string_bech32();
        s(
            &ok(
                c,
                "holdpayment",
                &format!(
                    r#"{{"address":"{to}","units":{units},"max_fee":{max_fee},"request_id":"{}","accept":true}}"#,
                    "17".repeat(16)
                ),
            ),
            "id",
        )
    }

    /// A payment written as leaving, whose transaction spends `coin`: what a
    /// crash just after its leaving was written leaves behind.
    fn leaving_on(c: &RpcContext, coin: OutPoint) {
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out: coin,
                witness: crate::tx::Witness::default(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOut {
                value: Amount::from_units(10_000),
                scheme: SchemeId::MlDsa87,
                pubkey_hash: Hash256([0x51; 32]),
            }],
            lock_time: 0,
        };
        let now = c.held.now();
        c.held
            .add(crate::held::HeldPayment {
                id: [0x51; 16],
                request_id: "51".repeat(16),
                destinations: vec![("leaving".to_string(), 10_000)],
                max_fee: 1_000,
                priority: Priority::Normal,
                created: now,
                deadline: now + crate::held::HOLD_SECONDS,
                state: crate::held::HeldState::Departing {
                    tx,
                    height: c.node.height(),
                },
            })
            .unwrap();
    }

    /// The node's pool replaced by one full of strangers paying `fee` each.
    fn full_pool(node: &Node, fee: u64) {
        node.with_mempool(|m| {
            let mut probe = crate::mempool::Mempool::new();
            let one = probe.insert_unchecked(0, None, fee, 7_300);
            let size = probe.get(&one).unwrap().encode().len();
            *m = crate::mempool::Mempool::with_capacity(8 * size);
            for k in 0..8 {
                m.insert_unchecked(k, None, fee, 7_300);
            }
        });
    }

    /// The six methods, by name.
    const NEW: [&str; 3] = ["swapprepare", "swaplock", "swapimport"];
    const KNOWN: [&str; 3] = ["swapclaim", "swaprefund", "swapstatus"];

    /// Without records, every swap method says so, whatever it is given, and
    /// no folder appears; on a public test network, what would begin a swap
    /// says that first; on mainnet the refusal of mainnet comes before all.
    #[test]
    fn without_records_every_swap_method_refuses() {
        let l = lab("off");
        let wallet = || l.alice.wallet.clone();
        let on = |n| RpcContext {
            wallet: wallet(),
            ..RpcContext::read_only(l.node.clone(), n)
        };
        let (off, testnet, mainnet) = (
            on(NET),
            on(Network::Testnet),
            // With records either: no folder of another network matters.
            RpcContext {
                swaps: Some(Arc::new(SwapBook::open(&l.dirs[0]))),
                ..on(Network::Mainnet)
            },
        );
        let mut seen = 0;
        for (name, _) in RpcContext::methods() {
            if !name.contains("swap") {
                continue;
            }
            seen += 1;
            let new = NEW.contains(&name);
            assert!(new || KNOWN.contains(&name), "another method: {name}");
            for params in ["{}", r#"{"id":"zz"}"#, r#""nonsense""#] {
                assert_eq!(err(&off, name, params), NO_SWAP_RECORDS, "{name}");
                assert_eq!(
                    err(&testnet, name, params),
                    if new {
                        SWAP_TOOLS_ONLY
                    } else {
                        NO_SWAP_RECORDS
                    },
                    "{name}"
                );
                assert_eq!(err(&mainnet, name, params), SWAP_MAINNET_REFUSAL, "{name}");
            }
        }
        assert_eq!(seen, 6);
        assert!(!l.dirs[0].exists(), "a folder appeared");
        // Nothing about swaps in the balance either, and nothing to say.
        assert!(ok(&off, "getbalance", "{}").get("in_swaps").is_none());
        assert!(off.swaps_left().is_empty() && mainnet.swaps_left().is_empty());
        assert!(ok(&off, "getinfo", "{}").get("swaps").is_none());
    }

    /// The cap is where the lock is made, whoever asks.
    #[test]
    fn a_lock_above_the_cap_is_refused() {
        let l = lab("cap");
        let key = s(&ok(&l.bob, "swapprepare", "{}"), "claim_key");
        let e = err(
            &l.alice,
            "swaplock",
            &lock_params(&key, swap::MAX_UNITS + 1, ""),
        );
        assert!(e.contains("at most 4.99999999 Q21"), "{e}");
    }

    /// What the node says at its start: the lock of this wallet, the one made
    /// for it, a file it cannot read; nothing once the swap is over.
    #[test]
    fn the_start_says_what_is_still_locked() {
        let l = lab("left");
        assert!(l.alice.swaps_left().is_empty() && l.bob.swaps_left().is_empty());
        let k = locked(&l, LOCKED, false, "");
        for confirmed in [false, true] {
            let (a, b) = (l.alice.swaps_left(), l.bob.swaps_left());
            assert_eq!((a.len(), b.len()), (1, 1), "{confirmed} {a:?} {b:?}");
            assert!(a[0].contains(&k.alice_id) && a[0].contains("0.00500000 Q21"));
            assert!(a[0].contains("swaprefund"), "{a:?}");
            assert!(
                b[0].contains(&k.bob_id) && b[0].contains("swapclaim"),
                "{b:?}"
            );
            if !confirmed {
                mine(&l.node, 1);
            }
        }
        let secret = secret_of(&l.alice, &k.alice_id);
        ok(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"{secret}"}}"#, k.bob_id),
        );
        for _ in 0..2 {
            let (a, b) = (l.alice.swaps_left(), l.bob.swaps_left());
            assert!(a.is_empty() && b.is_empty(), "over: {a:?} {b:?}");
            mine(&l.node, 1);
        }
        let file = l.dirs[0].join(format!("{}.swap", "ab".repeat(16)));
        std::fs::write(&file, "damaged").unwrap();
        let a = l.alice.swaps_left();
        assert_eq!(a.len(), 1);
        assert!(a[0].contains(&file.display().to_string()), "{a:?}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "damaged");
    }

    /// Interactions 1 and 2: a lock, and its preview, leave what held
    /// payments set aside, and say how much can be locked.
    #[test]
    fn a_lock_and_its_preview_leave_what_is_set_aside() {
        let l = lab("aside");
        let key = s(&ok(&l.bob, "swapprepare", "{}"), "claim_key");
        let all = balance(&l.alice, "spendable");
        let held = hold(&l.alice, all / 2, 30_000);
        let too_much = all - all / 2 - 30_000;
        for extra in [r#","preview":true"#, ""] {
            let e = err(&l.alice, "swaplock", &lock_params(&key, too_much, extra));
            assert!(
                e.contains("set aside for payments waiting to leave"),
                "{extra}: {e}"
            );
        }
        assert_eq!(l.node.mempool_len(), 0);
        assert_eq!(
            ok(&l.alice, "swapstatus", "{}").get("swaps"),
            Some(&Json::array(vec![])),
            "a refused lock was recorded"
        );
        // What leaves it whole is locked, and the held payment can still go.
        let fine = too_much - 200_000;
        ok(
            &l.alice,
            "swaplock",
            &lock_params(&key, fine, r#","preview":true"#),
        );
        ok(&l.alice, "swaplock", &lock_params(&key, fine, ""));
        assert!(balance(&l.alice, "spendable") >= balance(&l.alice, "held"));
        ok(
            &l.alice,
            "cancelheldpayment",
            &format!(r#"{{"id":"{held}"}}"#),
        );
    }

    /// Interaction 1: the coins of a held payment already leaving are never
    /// taken by a lock: its transaction is offered again as it is.
    #[test]
    fn a_lock_never_takes_the_coins_of_a_payment_leaving() {
        let l = lab("leaving");
        let key = s(&ok(&l.bob, "swapprepare", "{}"), "claim_key");
        let (coin, value) = coins(&l.alice)[0];
        leaving_on(&l.alice, coin);
        let lock = ok(&l.alice, "swaplock", &lock_params(&key, value / 4, ""));
        let txid = Hash256::from_hex(&s(&lock, "txid")).unwrap();
        let spends = l.node.with_mempool(|m| {
            m.get(&txid)
                .unwrap()
                .inputs
                .iter()
                .any(|i| i.prev_out == coin)
        });
        assert!(!spends, "the lock took a coin of a payment leaving");
    }

    /// Interaction 3: a claim waiting for a block, or a refund, is not money
    /// yet: the other branch of the lock can still win. It enters neither
    /// what can be spent nor what a send chooses from.
    #[test]
    fn a_pending_claim_or_refund_is_not_money_yet() {
        let l = lab("pending");
        let to = Wallet::from_seed([0x35; 32], NET)
            .new_address()
            .to_string_bech32();
        let k = locked(&l, LOCKED, false, "");
        mine(&l.node, 1);
        let secret = secret_of(&l.alice, &k.alice_id);
        ok(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"{secret}"}}"#, k.bob_id),
        );
        assert_eq!(l.node.mempool_len(), 1);
        assert_eq!(balance(&l.bob, "spendable"), 0, "a pending claim counted");
        let send = format!(r#"{{"address":"{to}","units":20000}}"#);
        err(&l.bob, "preparesend", &send);
        err(&l.bob, "sendtoaddress", &send);
        mine(&l.node, 1);
        assert!(balance(&l.bob, "spendable") > 0, "a confirmed claim counts");

        // The same for a refund.
        let k = locked(&l, LOCKED, false, r#","timeout_blocks":10"#);
        mine_to(&l.node, k.timeout - 1);
        let before = balance(&l.alice, "spendable");
        ok(
            &l.alice,
            "swaprefund",
            &format!(r#"{{"id":"{}"}}"#, k.alice_id),
        );
        assert_eq!(
            balance(&l.alice, "spendable"),
            before,
            "a pending refund counted"
        );
        mine(&l.node, 1);
        assert!(balance(&l.alice, "spendable") > before);
    }

    /// Interaction 7: what the wallet's own locks hold is said by
    /// `getbalance`, until they are claimed or taken back.
    #[test]
    fn the_balance_says_what_the_locks_hold() {
        let l = lab("in-swaps");
        assert_eq!(balance(&l.alice, "in_swaps"), 0);
        let k = locked(&l, LOCKED, false, r#","timeout_blocks":10"#);
        assert_eq!(balance(&l.alice, "in_swaps"), LOCKED, "waiting in the pool");
        assert_eq!(balance(&l.bob, "in_swaps"), 0, "not the claimer's");
        mine_to(&l.node, k.timeout - 1);
        assert_eq!(balance(&l.alice, "in_swaps"), LOCKED);
        ok(
            &l.alice,
            "swaprefund",
            &format!(r#"{{"id":"{}"}}"#, k.alice_id),
        );
        assert_eq!(balance(&l.alice, "in_swaps"), LOCKED, "its refund waits");
        mine(&l.node, 1);
        assert_eq!(balance(&l.alice, "in_swaps"), 0);
        // Claimed by the other side: gone at once.
        let k = locked(&l, LOCKED, false, "");
        mine(&l.node, 1);
        let secret = secret_of(&l.alice, &k.alice_id);
        ok(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"{secret}"}}"#, k.bob_id),
        );
        assert_eq!(balance(&l.alice, "in_swaps"), 0);
    }

    /// Interaction 4: a full pool refuses a lock plainly, without proposing
    /// to keep it waiting; a claim and a refund, whose deadlines do not wait,
    /// pay past the automatic cap up to one hundredth of the lock, no more.
    #[test]
    fn a_full_pool_refuses_a_lock_and_never_keeps_a_claim_out() {
        let l = lab("full");
        // As large a lock as may be.
        let amount = swap::MAX_UNITS.min(balance(&l.alice, "spendable") / 2);
        let k = locked(&l, amount, false, "");
        mine(&l.node, 1);
        let secret = secret_of(&l.alice, &k.alice_id);
        let (weight, _) = swap::spend_weight_and_size(
            &Lock {
                hash: Hash256::ZERO,
                claim_key: Hash256::ZERO,
                refund_key: Hash256::ZERO,
                timeout: 1,
            },
            true,
        );
        let stranger = l.node.with_mempool(|m| {
            let mut probe = crate::mempool::Mempool::new();
            let id = probe.insert_unchecked(0, None, 1, 7_300);
            let w = probe.get(&id).unwrap().weight(WITNESS_DISCOUNT);
            assert_eq!(m.len(), 0);
            w
        });
        // Strangers paying just above what the wallet pays on its own.
        let above = crate::mempool::MAX_AUTOMATIC_FEE_RATE * 11 / 10;
        full_pool(&l.node, stranger * above / 1_000);
        let key = s(&ok(&l.bob, "swapprepare", "{}"), "claim_key");
        for extra in [r#","preview":true"#, ""] {
            let e = err(&l.alice, "swaplock", &lock_params(&key, LOCKED, extra));
            assert!(e.contains("it must not leave later"), "{e}");
        }
        let claim = format!(r#"{{"id":"{}","preimage":"{secret}""#, k.bob_id);
        let p = ok(&l.bob, "swapclaim", &format!(r#"{claim},"preview":true}}"#));
        let fee = units(&p, "fee");
        assert!(fee > weight, "the automatic cap was enough: {fee}");
        assert!(fee <= amount / URGENT_FEE_SHARE, "{fee} of {amount}");
        // Dearer than one hundredth of the lock: refused, tried again later.
        full_pool(&l.node, stranger * (amount / 50) / weight);
        let e = err(&l.bob, "swapclaim", &format!("{claim}}}"));
        assert!(e.contains("the mempool is full"), "{e}");
        assert_eq!(status(&l.bob, &k.bob_id).get("claim"), Some(&Json::Null));
        full_pool(&l.node, stranger * above / 1_000);
        let sent = ok(&l.bob, "swapclaim", &format!("{claim}}}"));
        assert!(in_pool(&l.node, &s(&sent, "txid")), "the claim is not in");
    }

    /// Interaction 5: a lock, a claim and a refund are written with the
    /// wallet's own pending payments before the call answers, and their
    /// record is on disk before the pool sees them.
    #[test]
    fn a_lock_is_recorded_then_written_with_the_own_payments() {
        let l = lab("sink");
        let seen: Arc<Mutex<Vec<(Hash256, bool)>>> = Arc::default();
        let (log, dirs) = (seen.clone(), l.dirs.clone());
        l.node.with_mempool(|m| {
            m.set_local_sink(Box::new(move |_, new| {
                for tx in new {
                    let id = tx.txid();
                    let recorded = dirs.iter().any(|d| {
                        SwapBook::open(d).list().0.iter().any(|r| {
                            r.lock_tx.as_ref().is_some_and(|t| t.txid() == id)
                                || [r.claim, r.refund].iter().flatten().any(|i| i.txid == id)
                        })
                    });
                    log.lock().unwrap().push((id, recorded));
                }
                true
            }));
        });
        let k = locked(&l, LOCKED, false, "");
        mine(&l.node, 1);
        let secret = secret_of(&l.alice, &k.alice_id);
        let claim = ok(
            &l.bob,
            "swapclaim",
            &format!(r#"{{"id":"{}","preimage":"{secret}"}}"#, k.bob_id),
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "written with the own payments: {seen:?}");
        assert!(seen.iter().all(|(_, recorded)| *recorded), "{seen:?}");
        assert_eq!(seen[1].0.to_hex(), s(&claim, "txid"));
    }

    /// Interaction 8: a channel's funding never takes a lock's coins, and a
    /// lock never takes the coins a funding holds back.
    #[test]
    fn a_lock_and_a_channel_never_share_a_coin() {
        let l = lab("channel");
        let mine_all = balance(&l.alice, "spendable");
        locked(&l, LOCKED, false, "");
        let taken: Vec<OutPoint> = l.node.with_mempool(|m| {
            m.ordered_transactions()
                .iter()
                .flat_map(|t| t.inputs.iter().map(|i| i.prev_out))
                .collect()
        });
        let left = mine_all - balance(&l.alice, "spendable");
        assert!(left > 0);
        let output = |units: u64| TxOut {
            value: Amount::from_units(units),
            scheme: SchemeId::Policy,
            pubkey_hash: Hash256([0x42; 32]),
        };
        {
            let mut g = l.alice.wallet.as_ref().unwrap().lock().unwrap();
            let funding =
                sign_channel_funding(&l.node, &l.alice.held, &mut g, output(LOCKED), 50_000)
                    .expect("other coins pay it");
            assert!(funding.inputs.iter().all(|i| !taken.contains(&i.prev_out)));
        }
        // The other order: every coin but the smallest is held back.
        let l = lab("channel-2");
        let all = coins(&l.alice);
        let (last, small) = *all.last().unwrap();
        {
            let mut g = l.alice.wallet.as_ref().unwrap().lock().unwrap();
            for (o, _) in &all[..all.len() - 1] {
                g.lock_coins(&[*o]);
            }
        }
        let key = s(&ok(&l.bob, "swapprepare", "{}"), "claim_key");
        let e = err(&l.alice, "swaplock", &lock_params(&key, small, ""));
        assert_eq!(e, "insufficient funds");
        let lock = ok(&l.alice, "swaplock", &lock_params(&key, small / 2, ""));
        let txid = Hash256::from_hex(&s(&lock, "txid")).unwrap();
        l.node.with_mempool(|m| {
            let tx = m.get(&txid).unwrap();
            assert!(tx.inputs.iter().all(|i| i.prev_out == last));
        });
    }

    /// Interaction 10: the time terms the lab tested are the ones that ship.
    #[test]
    fn the_terms_of_the_lab_are_unchanged() {
        assert_eq!(
            swap::terms(Network::Testnet),
            Some(swap::Terms {
                min_lock_blocks: 360,
                max_lock_blocks: 21_600,
                initiator_lock_blocks: 1_440,
                responder_lock_blocks: 720,
                claim_margin: 30,
            })
        );
        assert_eq!(swap::terms(Network::Mainnet), None);
        for (units, needed) in [
            (1, 6),
            (10 * UNITS_PER_COIN - 1, 6),
            (10 * UNITS_PER_COIN, 30),
        ] {
            assert_eq!(
                swap::required_confirmations(Network::Testnet, units),
                needed
            );
        }
    }

    /// A lock the pool refuses at the last moment is given up for good, by the
    /// call itself: nothing sends it later, beside the new one its key may
    /// then serve.
    #[test]
    fn a_lock_refused_by_the_pool_is_given_up() {
        let mut l = lab("refused");
        let key = s(&ok(&l.bob, "swapprepare", "{}"), "claim_key");
        // Between the choice of the fee and the pool: the wallet is written,
        // and the pool fills up with strangers far dearer.
        let node = l.node.clone();
        let fill = std::sync::atomic::AtomicBool::new(true);
        l.alice.on_change = Some(Arc::new(move |_| {
            if fill.swap(false, std::sync::atomic::Ordering::SeqCst) {
                full_pool(&node, 50_000_000);
            }
            Ok(())
        }));
        let e = err(&l.alice, "swaplock", &lock_params(&key, LOCKED, ""));
        assert!(e.contains("the lock was refused"), "{e}");
        let all = ok(&l.alice, "swapstatus", "{}");
        let one = &all.get("swaps").and_then(Json::as_array).unwrap()[0];
        assert_eq!(s(one, "state"), "abandoned");
        let kept = l.alice.swaps.as_ref().unwrap().list().0;
        assert!(kept[0].lock_tx.is_none(), "it could be sent again");
        // Room again: the status sends nothing, and the key serves a new lock.
        l.node.with_mempool(|m| *m = crate::mempool::Mempool::new());
        ok(&l.alice, "swapstatus", "{}");
        assert_eq!(l.node.mempool_len(), 0);
        ok(&l.alice, "swaplock", &lock_params(&key, LOCKED, ""));
        assert_eq!(l.node.mempool_len(), 1);
    }

    /// A lock still in the pool and already spent there is not taken by an
    /// import.
    #[test]
    fn an_import_refuses_a_lock_already_spent_in_the_pool() {
        let l = lab("spent-pool");
        let prep = ok(&l.bob, "swapprepare", "{}");
        let lock = ok(
            &l.alice,
            "swaplock",
            &lock_params(&s(&prep, "claim_key"), LOCKED, ""),
        );
        let terms = Lock::decode(&swap::from_hex(&s(&lock, "policy")).unwrap()).unwrap();
        let at = OutPoint {
            txid: Hash256::from_hex(&s(&lock, "txid")).unwrap(),
            index: u(&lock, "vout") as u32,
        };
        let seed = |c: &RpcContext| c.wallet.as_ref().unwrap().lock().unwrap().swap_seed();
        let id = swap::parse_id(&s(&lock, "id")).unwrap();
        let claim = swap::spend_tx(
            &terms,
            at,
            &terms.output(LOCKED),
            &SpendPath::Claim(swap::secret(&seed(&l.alice), &id)),
            SchemeId::MlDsa87,
            Hash256([0x44; 32]),
            2_000,
            NET,
            &swap::key(&seed(&l.bob), &swap::parse_id(&s(&prep, "id")).unwrap()),
        )
        .unwrap();
        l.node.with_chain_and_mempool(|c, m| {
            m.accept_local(&claim, &c.utxo, NET, c.height()).unwrap();
        });
        let e = err(
            &l.bob,
            "swapimport",
            &format!(
                r#"{{"id":"{}","txid":"{}","vout":{},"policy":"{}"}}"#,
                s(&prep, "id"),
                s(&lock, "txid"),
                at.index,
                s(&lock, "policy")
            ),
        );
        assert!(e.contains("no unspent output"), "{e}");
    }
}
