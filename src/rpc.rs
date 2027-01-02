//! JSON-RPC 2.0 API.
//!
//! # Why this API exists, and why it is local
//!
//! To look at a chain, almost everyone today opens a third party's website.
//! That is, they **trust someone** to tell them what a system designed
//! precisely so as to trust no one contains. The Q21 explorer is served by the
//! node itself, on the local loopback. What you read, your machine has
//! validated.
//!
//! # Two families of methods, kept apart on purpose
//!
//! - **Read**: chain state, blocks, transactions, mempool, emission.
//!   They cannot move anything.
//! - **Wallet**: balance, new address, send. They can lose funds, and are
//!   therefore **disabled by default** - they must be requested explicitly. A
//!   read-only RPC port must never become a spending port by accident.
//!
//! # Amounts
//!
//! Every amount goes out twice: as an integer of indivisible units, and as a
//! formatted string. Never as a float. A client that reads a balance back as a
//! `double` loses units, and nobody notices until it is too late.

use crate::address::{Address, Network};
use crate::amount::Amount;
use crate::block::Block;
use crate::consensus::*;
use crate::emission;
use crate::hash::Hash256;
use crate::json::{parse, Json};
use crate::memhard;
use crate::net::Node;
use crate::sig::SchemeId;
use crate::tx::Transaction;
use crate::utxo::UtxoView;
use crate::wallet::Wallet;
use std::sync::{Arc, Mutex};

/// JSON-RPC 2.0 error codes.
pub const ERR_PARSE: i64 = -32700;

/// Message returned to the caller for a wallet error.
///
/// # What used to leak
///
/// The error was returned through `format!("{e:?}")`, so with its contents:
/// `InsufficientFunds { available: 43120000, requested: ... }`. The exact
/// balance thus went out to a caller who only had to ask for an absurd sum to
/// get it. A refusal does not need to be an account statement.
///
/// The other variants carry nothing sensitive and keep a precise message: a
/// user who makes a mistake must understand why.
/// Seconds since 1970, to timestamp what is not in a block yet.
///
/// A mempool transaction has no protocol time: its time will be that of the
/// block that includes it. In the meantime, the interface needs something to
/// display, and "now" is the least wrong of the answers.
fn now_utc() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Message returned to the caller for a mempool rejection.
///
/// # What was returned before
///
/// `format!("{e:?}")`, so the raw Rust structure:
/// `SpendConflict(OutPoint { txid: Hash256(3f2a...), index: 0 })`.
/// Unreadable for anyone who does not have the definition in front of them,
/// and without the slightest hint of what to do. A real trial of the
/// interface ran into it twice in a row.
///
/// Each rejection now says **what happened** and **what can fix it**. The
/// numeric values stay, they are useful; it is the debug syntax that goes
/// away.
fn mempool_message(e: &crate::mempool::MempoolError) -> String {
    use crate::mempool::MempoolError as M;
    match e {
        M::AlreadyPresent => "this transaction is already pending".to_string(),
        M::SpendConflict(_) => "a transaction already pending spends the same funds. \
             Wait for it to be confirmed before sending another one."
            .to_string(),
        M::UnconfirmedDependency(_) => "this spend relies on funds received in a transaction \
             that is not confirmed yet. Wait for a block."
            .to_string(),
        M::FeeRateTooLow { received, minimum } => format!(
            "fee too low to be relayed: {received} per thousand weight units, \
             minimum {minimum}. Request a new estimate."
        ),
        M::Unmineable { weight, size } => format!(
            "transaction too heavy to fit in a block: {size} bytes, \
             weight {weight}. Send an amount that needs fewer inputs."
        ),
        M::FullAndUnderpaid => "the mempool is full, and this transaction does not pay \
             clearly more than the ones it would push out. Raise the fee, or send again \
             after the next block: each one makes room."
            .to_string(),
        M::Validation(crate::validate::ValidationError::Name(n)) => format!("{n}"),
        M::Validation(v) => format!("rejected by validation: {v:?}"),
    }
}

/// The funds exist, but every coin that could pay is already spent by a
/// transaction waiting for a block. Saying "insufficient funds" here sent the
/// user looking for money they had.
pub const PENDING_FUNDS: &str = "the available coins are already used by sends waiting for \
     a block: wait for the next block (about two minutes), then send again";

fn wallet_message(e: &crate::wallet::WalletError) -> &'static str {
    use crate::wallet::WalletError as W;
    match e {
        W::InsufficientFunds { .. } => "insufficient funds",
        W::KeyAlreadyUsed(_) => {
            "this key has already signed: on a one-time scheme, signing again \
             would reveal the private key"
        }
        W::UnknownKey => "key unknown to this wallet",
        W::ZeroAmount => "zero amount",
        W::AmountOutOfRange => "amount or fee beyond what can exist",
        W::UnsupportedScheme(_) => "signature scheme not available in this binary",
        W::RandomnessUnavailable => "system random generator unavailable",
        W::FaultySignature => {
            "this computer miscalculated while signing, twice: nothing was \
             sent, have it checked (heat, memory, power supply)"
        }
        W::InvalidBackup => "unreadable backup code",
        W::BackupForOtherNetwork => "backup code from another network",
        W::BackupIsAnAddress => "this is a receiving address, not a backup code",
        W::LockMismatch { .. } => {
            "mismatch between the derived key and the output to spend: nothing \
             was signed"
        }
        W::AmountBelowFloor { .. } => {
            "amount too small: an output must be worth at least 0.0001 Q21 \
             (10,000 units), otherwise the network rejects it as dust"
        }
        W::SaveFailed => {
            "the wallet could not be saved before signing: nothing was \
             signed, check the disk"
        }
        W::CoinsGone => {
            "one of the chosen coins disappeared while the wallet was being \
             saved (spent elsewhere, or a reorg): nothing was signed, try again"
        }
        W::NothingToConsolidate => {
            "nothing to gather: fewer than two free confirmed coins, or too \
             little value to pay the fee"
        }
        W::TooManyCoins { .. } => {
            "this amount needs more coins than one transaction can carry: send \
             less at a time, or gather your small coins first (consolidate)"
        }
        W::VerificationBehind { .. } => {
            "one-time keys: the chain could not be scanned up to the current \
             height (missing block bodies). Signing without knowing which keys \
             have already been used could reveal one: send refused"
        }
    }
}

/// Calls accepted in a single JSON-RPC batch.
///
/// A batch only exists to save network round trips. A hundred is enough for
/// that; ten thousand only serve to multiply the node's work by ten thousand
/// for the price of one request.
pub const MAX_BATCH: usize = 100;

/// Calls in one batch on a public explorer (`--rpc-public`).
pub const MAX_PUBLIC_BATCH: usize = 10;

/// The last blocks the chain's pace is measured over, in `getmining`. Ten,
/// not thirty: after a pause in mining, thirty blocks spread over a day kept
/// the page at "every 49 minutes" for hours while blocks came every few
/// minutes again (a user's report, 0.5.10).
pub const PACE_BLOCKS: u64 = 10;

/// Cumulative size of a batch's responses, in bytes.
///
/// The response used to be assembled entirely in memory before being sent,
/// without any bound: a one-mebibyte request produced tens of mebibytes of
/// heap.
pub const MAX_BATCH_RESPONSE: usize = 8 * 1024 * 1024;

/// Largest answer a public explorer sends, a batch included: the
/// `response_buffers 4MB` of the documented Caddy, which then reads every
/// answer whole at once, so that a visitor reading slowly never holds the
/// node's writing thread, nor its copy of the answer, for its 30 seconds.
/// Four answers built at a time bounded how many, not how large: sixty-four
/// connections reading slowly a large block each held sixty-four copies
/// (round 2 of red-team campaign 9).
pub const MAX_PUBLIC_ANSWER: usize = 4_000_000;

// Caddy's `response_buffers 4MB`, four million bytes (round 4: 4 MiB let
// answers of up to 194,304 bytes more through), and never more than a batch
// may hold.
const _: () = assert!(MAX_PUBLIC_ANSWER <= 4_000_000);
const _: () = assert!(MAX_PUBLIC_ANSWER <= MAX_BATCH_RESPONSE);

/// What a public explorer answers in place of a larger one.
pub const ANSWER_TOO_LARGE: &str = "answer too large for this public service";

/// `answer`, or past [`MAX_PUBLIC_ANSWER`] the [`ANSWER_TOO_LARGE`] error,
/// of a fixed size: without the call's id, which a visitor chooses, and which
/// encoded again made the error itself six times larger than the request
/// (round 3 of red-team campaign 9).
fn capped_public_answer(answer: String) -> String {
    if answer.len() <= MAX_PUBLIC_ANSWER {
        return answer;
    }
    Json::obj()
        .set("jsonrpc", Json::str("2.0"))
        .set("id", Json::Null)
        .set("error", rpc_error(ERR_REQUEST, ANSWER_TOO_LARGE))
        .build()
        .encode()
}

/// Maximum number of blocks walked back by `gettransaction` without an index.
///
/// Scanning the whole chain backward, under the node's global lock, is a work
/// amplification: the cost grows with the height, and a batch multiplied it.
/// Until there is an index by transaction id, we bound the search and **say
/// so** in the response rather than lie by omission.
pub const MAX_SCANNED_BLOCKS: u64 = 2_000;

/// From this many hexadecimal characters (64 bits, the length the explorer
/// shows), an identifier prefix found once is taken as the only one: another
/// sharing it is a 64-bit preimage (campaign 14, B7-3).
const STRONG_PREFIX: usize = 16;

/// The answer to a prefix completion whose window a public service cut short.
const SEARCH_CUT_SHORT: &str =
    "search cut short on this public service: paste at least 16 characters, or the whole identifier";

/// Whether a prefix completion read too little to answer: its window was cut
/// short, it found fewer than two identifiers (two are ambiguous whatever was
/// left unread), and the prefix is too short for a single hit to be the only
/// one (see `complete_identifier`, campaign 14, B7-3).
fn prefix_scan_cut_short(cut: bool, strong: bool, distinct_hits: usize) -> bool {
    cut && distinct_hits < 2 && !(strong && distinct_hits == 1)
}

/// Smallest fee a send pays when the caller proposes none, in units.
///
/// Deliberately modest: on a lightly loaded chain, paying more speeds nothing
/// up. Since 0.4.5 a send without a fee pays what its real weight requires at
/// the rate of the pending transactions ([`automatic_fee`]), and never less
/// than this floor. Before, this fixed value was used as is: a send that took
/// fifteen coins paid less than the minimum rate and was refused.
pub const DEFAULT_FEE: u64 = 1_000;

/// Longest chain of unconfirmed transactions the wallet extends, counted with
/// the transaction it builds.
///
/// The wallet spends the change of its own pending sends (0.4.5), which
/// builds chains. A long chain is fragile: a peer that misses one link refuses
/// every following one until the link comes back. Past this length, the
/// wallet waits for a block rather than go deeper.
pub const MAX_UNCONFIRMED_CHAIN: usize = 25;

/// The change of the wallet's own pending sends, which a send may spend
/// before the next block, as long as the chain behind it stays under
/// [`MAX_UNCONFIRMED_CHAIN`].
///
/// Only the change of its **own** sends: a pending payment received from
/// someone else can still be replaced by its sender, and a payment built on
/// it would vanish with it. Confirmed, it becomes an ordinary coin.
fn own_pending_coins(
    w: &Wallet,
    c: &crate::chain::Chain,
    m: &crate::mempool::Mempool,
) -> Vec<(crate::tx::OutPoint, crate::tx::TxOut)> {
    // The parent, its ancestors, and the transaction being built.
    let room = MAX_UNCONFIRMED_CHAIN.saturating_sub(2);
    let mine = |o: &crate::tx::TxOut| w.owns_output(o);
    m.unspent_created(&mine)
        .into_iter()
        .filter(|(o, _)| {
            m.spends_only(&o.txid, &c.utxo, &mine) && m.ancestors_up_to(&o.txid, room + 1) <= room
        })
        .collect()
}

/// The figures of the transaction a send would build now.
struct FeeEstimate {
    fee: u64,
    inputs: u64,
    size: u64,
    weight: u64,
    change: u64,
    total: u64,
    rate: u64,
}

/// Why a send gets no automatic fee: the wallet's reason, or the pool's.
enum FeeRefusal {
    Wallet(crate::wallet::WalletError),
    Pool(crate::mempool::NoAutomaticRate),
}

impl From<crate::wallet::WalletError> for FeeRefusal {
    fn from(e: crate::wallet::WalletError) -> Self {
        FeeRefusal::Wallet(e)
    }
}

/// The error a send answers when the pool asks more than the wallet pays
/// on its own: said before anything is signed (0.6.6).
fn no_automatic_rate(e: crate::mempool::NoAutomaticRate) -> Json {
    use crate::mempool::NoAutomaticRate as N;
    let message = match e {
        N::AboveCap { entry } => format!(
            "the mempool is full: getting in now takes {entry} per thousand weight units, \
             more than the {} the wallet pays on its own. Nothing was signed. Wait for \
             the next blocks to make room, or give the fee yourself",
            crate::mempool::MAX_AUTOMATIC_FEE_RATE
        ),
        N::NoRoom => "the mempool is full of payments it keeps: nothing can get in now. \
             Nothing was signed. Wait for the next block"
            .to_string(),
    };
    rpc_error(ERR_WALLET, &message)
}

fn fee_refusal(e: FeeRefusal) -> Json {
    match e {
        FeeRefusal::Wallet(e) => rpc_error(ERR_WALLET, wallet_message(&e)),
        FeeRefusal::Pool(e) => no_automatic_rate(e),
    }
}

/// The fee a transaction of `weight` and `size` pays at `priority` when the
/// holder gives none.
///
/// - `normal`: the rate of the pool ([`crate::mempool::Priority::Normal`]),
///   never below [`DEFAULT_FEE`]: what a send paid before 0.6.6.
/// - `fast`: the fast rate, and always strictly more than `normal` for the
///   same transaction, within [`crate::mempool::MAX_AUTOMATIC_FEE_RATE`]
///   (equal to `normal` only when that is already at the cap).
/// - `economy`: the entry price, no less than the relay floor, and no more
///   than `normal`. It may be below [`DEFAULT_FEE`]: the pool admits by rate,
///   never by amount, and [`DEFAULT_FEE`] was a convenience of a quiet
///   network, not a rule of relay; the weight is the wallet's estimate,
///   never below the real one (its counts are written at their widest), so
///   the rate paid is never below the rate asked.
///
/// # Why (live campaign of 0.6.6)
///
/// The three priorities were rates, and the floor of [`DEFAULT_FEE`] made
/// all three pay 1,000 units in every run: on an ordinary payment the floor
/// is a rate of about 116, above what any of them asked until the pools
/// were well congested. Choosing `fast` bought nothing.
fn priority_fee(
    m: &crate::mempool::Mempool,
    priority: crate::mempool::Priority,
    weight: u64,
    size: u64,
) -> Result<u64, crate::mempool::NoAutomaticRate> {
    use crate::mempool::Priority;
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    // Rounded up: below the floor, the transaction is not relayed at all.
    let at = |rate: u64| weight.saturating_mul(rate).div_ceil(1000);
    let normal = at(m.priority_fee_rate(Priority::Normal, size)?).max(DEFAULT_FEE);
    Ok(match priority {
        Priority::Normal => normal,
        Priority::Economy => at(m.priority_fee_rate(Priority::Economy, size)?)
            .max(at(crate::mempool::MIN_FEE_RATE))
            .min(normal),
        Priority::Fast => {
            let cap = at(crate::mempool::MAX_AUTOMATIC_FEE_RATE).max(normal);
            at(m.priority_fee_rate(Priority::Fast, size)?)
                .max(normal.saturating_add(1))
                .min(cap)
        }
    })
}

/// Fee for paying `total_out` units to `n_destinations` recipients, measured
/// on the coins the selection really takes.
///
/// The fee is [`priority_fee`]'s for the transaction the selection builds:
/// never below what the pool asks to get in, and refused rather than signed
/// when that is above what the wallet pays on its own. A different fee can
/// take a different number of coins, hence a few passes; the last one is
/// checked. Every pass chooses among `coins`, what [`Wallet::spendable`]
/// returned for the output set at hand: read once, not once a pass.
fn automatic_fee(
    g: &Wallet,
    m: &crate::mempool::Mempool,
    coins: &[(crate::tx::OutPoint, crate::tx::TxOut, u32)],
    total_out: u64,
    n_destinations: u64,
    pending: &[(crate::tx::OutPoint, crate::tx::TxOut)],
    priority: crate::mempool::Priority,
) -> Result<FeeEstimate, FeeRefusal> {
    fee_for_selection(
        g,
        m,
        coins,
        total_out,
        n_destinations,
        pending,
        &|weight, size| priority_fee(m, priority, weight, size).map_err(FeeRefusal::Pool),
    )
}

/// The fee of a transaction of `weight` at `rate` per thousand weight units,
/// rounded up: below the floor, a transaction is not relayed at all.
fn fee_at_rate(weight: u64, rate: u64) -> u64 {
    weight.saturating_mul(rate).div_ceil(1000)
}

/// The fee a held payment proposes as its most (0.6.7): what its
/// transaction pays at [`crate::mempool::MAX_AUTOMATIC_FEE_RATE`], never
/// below [`DEFAULT_FEE`]. The holder may raise it to leave sooner.
fn fee_at_cap(weight: u64, _size: u64) -> Result<u64, FeeRefusal> {
    Ok(fee_at_rate(weight, crate::mempool::MAX_AUTOMATIC_FEE_RATE).max(DEFAULT_FEE))
}

/// The selection of [`automatic_fee`], the fee of each pass given by
/// `fee_of(weight, size)` for the transaction that pass builds: the
/// priority's, or for a held payment the fee at the cap, or just above the
/// pool's entry price.
fn fee_for_selection(
    g: &Wallet,
    m: &crate::mempool::Mempool,
    coins: &[(crate::tx::OutPoint, crate::tx::TxOut, u32)],
    total_out: u64,
    n_destinations: u64,
    pending: &[(crate::tx::OutPoint, crate::tx::TxOut)],
    fee_of: &dyn Fn(u64, u64) -> Result<u64, FeeRefusal>,
) -> Result<FeeEstimate, FeeRefusal> {
    let scheme = g.scheme();
    let mut fee = DEFAULT_FEE;
    for pass in 0..6 {
        let needed = total_out
            .checked_add(fee)
            .filter(|t| *t <= MAX_SUPPLY)
            .ok_or(crate::wallet::WalletError::AmountOutOfRange)?;
        let (chosen, total) = g.select_coins_among(coins, needed, &|o| m.spends(o), pending)?;
        let n = chosen.len() as u64;
        let change = total - needed;
        // The recipients, plus the change if there is any.
        // A change below the dust floor is no output: it goes to the fee.
        let n_outputs = n_destinations + u64::from(change >= MIN_OUTPUT_VALUE);
        let base_size = 8 + n * 48 + n_outputs * 41;
        let witness = n * (scheme.pubkey_len() as u64 + scheme.sig_len() as u64);
        let weight = base_size * WITNESS_DISCOUNT + witness + n_outputs * WEIGHT_PER_OUTPUT;
        // A large transaction pushes more out of a full pool: its own size.
        let computed = fee_of(weight, base_size + witness)?;
        let estimate = FeeEstimate {
            fee,
            inputs: n,
            size: base_size + witness,
            weight,
            change,
            total,
            rate: fee.saturating_mul(1000) / weight.max(1),
        };
        // Exactly what this selection asks; or, at the last passes, a fee
        // that covers it: the coins chosen pay for it.
        if computed == fee || (computed < fee && pass >= 4) {
            return Ok(estimate);
        }
        fee = computed;
    }
    // Still moving after six passes: pay a quarter more than the last
    // measure rather than risk a refusal.
    let fee = fee.saturating_add(fee / 4);
    let needed = total_out
        .checked_add(fee)
        .filter(|t| *t <= MAX_SUPPLY)
        .ok_or(crate::wallet::WalletError::AmountOutOfRange)?;
    let (chosen, total) = g.select_coins_among(coins, needed, &|o| m.spends(o), pending)?;
    let n = chosen.len() as u64;
    let n_outputs = n_destinations + 1;
    let base_size = 8 + n * 48 + n_outputs * 41;
    let witness = n * (scheme.pubkey_len() as u64 + scheme.sig_len() as u64);
    let weight = base_size * WITNESS_DISCOUNT + witness + n_outputs * WEIGHT_PER_OUTPUT;
    Ok(FeeEstimate {
        fee,
        inputs: n,
        size: base_size + witness,
        weight,
        change: total - needed,
        total,
        rate: fee.saturating_mul(1000) / weight.max(1),
    })
}

/// What the held payments set aside (see [`crate::held`]), read before a
/// spend takes the node's lock: every other spend must leave it untouched.
#[derive(Default)]
struct Aside {
    /// Total plus maximum fee of the payments waiting.
    waiting: u64,
    /// The same for each payment leaving, with the coins its transaction
    /// spends.
    departing: Vec<(u64, Vec<crate::tx::OutPoint>)>,
    /// Those coins, which no other spend takes: the transaction of a payment
    /// found leaving after a crash is offered again as it is, and one of its
    /// coins spent elsewhere would hold it until that spend is buried.
    avoid: std::collections::HashSet<crate::tx::OutPoint>,
}

impl Aside {
    /// The amount set aside now. A payment leaving counts while its coins
    /// are free: once its transaction is in the pool, they have already left
    /// what a send can spend.
    fn amount(&self, c: &crate::chain::Chain, m: &crate::mempool::Mempool) -> u64 {
        if self.departing.is_empty() {
            return self.waiting;
        }
        let view = m.view(&c.utxo);
        self.departing
            .iter()
            .filter(|(_, coins)| {
                coins
                    .iter()
                    .all(|o| !m.spends(o) && view.lookup(o).is_some())
            })
            .fold(self.waiting, |a, (v, _)| a.saturating_add(*v))
    }

    /// Leaves the coins of the payments leaving out of what a spend chooses
    /// from.
    #[allow(clippy::type_complexity)]
    fn spare(
        &self,
        coins: &mut Vec<(crate::tx::OutPoint, crate::tx::TxOut, u32)>,
        pending: &mut Vec<(crate::tx::OutPoint, crate::tx::TxOut)>,
    ) {
        if !self.avoid.is_empty() {
            coins.retain(|(o, _, _)| !self.avoid.contains(o));
            pending.retain(|(o, _)| !self.avoid.contains(o));
        }
    }
}

/// What the held payments of `held` set aside. The coins of every payment
/// leaving are spared, but those of `leaving` itself; with `leaving`, only
/// the payments held before it count in the amount (0.6.7, review): two
/// payments that no longer both fit no longer keep each other from leaving
/// until both expire, the older one leaves.
fn aside_of(held: &crate::held::HeldPayments, leaving: Option<&crate::held::HeldPayment>) -> Aside {
    use crate::held::HeldState;
    let mut aside = Aside::default();
    for p in held.list() {
        if leaving.is_some_and(|l| l.id == p.id) {
            continue;
        }
        let counts = leaving.map_or(true, |l| (p.created, p.id) < (l.created, l.id));
        let amount = if counts { p.set_aside() } else { 0 };
        match &p.state {
            HeldState::Waiting => aside.waiting = aside.waiting.saturating_add(amount),
            HeldState::Departing { tx, .. } => {
                let coins: Vec<crate::tx::OutPoint> =
                    tx.inputs.iter().map(|i| i.prev_out).collect();
                aside.avoid.extend(coins.iter().copied());
                aside.departing.push((amount, coins));
            }
            _ => {}
        }
    }
    aside
}

/// The most a spend of the wallet to a channel pays in fee, change too
/// small to keep included, when its fee is `fee`.
fn fee_at_most(fee: u64) -> u64 {
    fee.saturating_add(MIN_OUTPUT_VALUE - 1)
}

/// Builds and signs the funding of a channel paying `funding_output`, at
/// `fee`, as the channel manager asks once its peer has answered an
/// opening: what held payments set aside stays untouched, and the coins of
/// a payment leaving are never taken (0.6.7, review C2).
///
/// # The defect this closes
///
/// The rule was checked when the opening was asked for, and the funding is
/// built later, when the peer answers: a payment held in between, of what
/// the opening was going to take, was accepted, and the funding then took
/// its coins. Checked again here, at the moment the coins are chosen.
pub fn sign_channel_funding(
    node: &Node,
    held: &crate::held::HeldPayments,
    w: &mut Wallet,
    funding_output: crate::tx::TxOut,
    fee: u64,
) -> Result<Transaction, String> {
    let aside = aside_of(held, None);
    node.with_chain_and_mempool(|c, m| {
        let debit = funding_output
            .value
            .units()
            .saturating_add(fee_at_most(fee));
        leaves_set_aside(&aside, w, c, m, debit)?;
        let prepared = w
            .prepare_funding(
                &c.utxo,
                c.height(),
                funding_output,
                Amount::from_units(fee),
                &|o| m.spends(o) || aside.avoid.contains(o),
                &[],
            )
            .map_err(|e| format!("{e:?}"))?;
        w.sign_spend(&m.view(&c.utxo), prepared)
            .map_err(|e| format!("{e:?}"))
    })
}

/// Builds and signs an addition of the wallet's coins to a channel: the
/// channel's funding output `funding_output` at `funding` grows to
/// `new_output`, at `fee`, as `channelsplice` asks the channel manager.
/// What held payments set aside stays untouched, and the coins of a payment
/// leaving are never taken (0.6.7, review C2).
#[allow(clippy::too_many_arguments)]
pub fn sign_channel_splice(
    node: &Node,
    held: &crate::held::HeldPayments,
    w: &mut Wallet,
    funding: crate::tx::OutPoint,
    funding_output: crate::tx::TxOut,
    new_output: crate::tx::TxOut,
    fee: u64,
    sequence: u32,
) -> Result<Transaction, String> {
    let aside = aside_of(held, None);
    node.with_chain_and_mempool(|c, m| {
        let add = new_output
            .value
            .units()
            .saturating_sub(funding_output.value.units());
        leaves_set_aside(&aside, w, c, m, add.saturating_add(fee_at_most(fee)))?;
        let prepared = w
            .prepare_splice(
                &c.utxo,
                c.height(),
                funding,
                &funding_output,
                new_output,
                Amount::from_units(fee),
                sequence,
                &|o| m.spends(o) || aside.avoid.contains(o),
            )
            .map_err(|e| format!("{e:?}"))?;
        w.sign_spend(&m.view(&c.utxo), prepared)
            .map_err(|e| format!("{e:?}"))
    })
}

/// Refuses, with what is set aside and what can be spent, a spend that
/// would debit `debit` and take what held payments set aside.
fn leaves_set_aside(
    aside: &Aside,
    g: &Wallet,
    c: &crate::chain::Chain,
    m: &crate::mempool::Mempool,
    debit: u64,
) -> Result<(), String> {
    let held = aside.amount(c, m);
    if held == 0 {
        return Ok(());
    }
    let available = spendable_now(g, c, m);
    if debit.saturating_add(held) > available {
        return Err(set_aside_message(held, available));
    }
    Ok(())
}

/// The fee a spend is prepared with.
#[derive(Clone, Copy)]
enum FeeAsk {
    /// Given by the holder.
    Given(u64),
    /// The automatic fee at this priority ([`automatic_fee`]).
    Automatic(crate::mempool::Priority),
    /// Just above what the pool asks to get in, for the transaction built: a
    /// held payment whose most accepted pays the way past the cap (0.6.7).
    AboveEntry,
}

/// Why a spend was refused before anything was reserved.
enum SpendRefusal {
    /// The wallet's reason, or the pool's.
    Fee(FeeRefusal),
    /// The coins exist, used by sends waiting for a block ([`PENDING_FUNDS`]).
    Pending,
    /// It would spend what held payments set aside: `held` of `available`.
    SetAside { held: u64, available: u64 },
    /// It would pay more than the most the holder accepted.
    FeeAbove,
}

fn spend_refusal(e: SpendRefusal) -> Json {
    match e {
        SpendRefusal::Fee(e) => fee_refusal(e),
        SpendRefusal::Pending => rpc_error(ERR_WALLET, PENDING_FUNDS),
        SpendRefusal::SetAside { held, available } => {
            rpc_error(ERR_WALLET, &set_aside_message(held, available))
        }
        SpendRefusal::FeeAbove => rpc_error(
            ERR_WALLET,
            "the fee is above the most accepted: nothing was signed",
        ),
    }
}

/// The refusal of a spend that would take what held payments set aside
/// (0.6.7): how much is set aside, and how much can be spent now.
fn set_aside_message(held: u64, available: u64) -> String {
    format!(
        "{} Q21 is set aside for payments waiting to leave: {} Q21 can be spent now, \
         fee included. Nothing was signed",
        Amount::from_units(held),
        Amount::from_units(available.saturating_sub(held))
    )
}

/// What a send can spend now, as `getbalance` counts its `spendable`: the
/// confirmed coins no pending transaction spends nor a channel holds back,
/// and the change of the wallet's own pending sends.
fn spendable_now(g: &Wallet, c: &crate::chain::Chain, m: &crate::mempool::Mempool) -> u64 {
    let free = g
        .spendable(&c.utxo, c.height())
        .iter()
        .filter(|(o, _, _)| !m.spends(o) && !g.is_locked(o))
        .fold(0u64, |a, (_, o, _)| a.saturating_add(o.value.units()));
    own_pending_coins(g, c, m)
        .iter()
        .filter(|(o, _)| !g.is_locked(o))
        .fold(free, |a, (_, o)| a.saturating_add(o.value.units()))
}

/// Short only because of the pending sends? Then the funds exist: they are
/// waiting for a block, and the user must hear that, not "insufficient
/// funds".
///
/// "Exist" means: what the wallet will hold once its pending sends are in a
/// block — its coins they do not spend, plus their change. Up to 0.4.8 the
/// coins they spend were counted too: a payment larger than what would be
/// left was told to wait for a block, and after the block it was refused for
/// lack of funds.
fn waits_for_a_block(
    g: &Wallet,
    m: &crate::mempool::Mempool,
    coins: &[(crate::tx::OutPoint, crate::tx::TxOut, u32)],
    requested: u64,
) -> bool {
    let mine = |o: &crate::tx::TxOut| g.owns_output(o);
    let free: u64 = coins
        .iter()
        .filter(|(o, _, _)| !m.spends(o))
        .map(|(_, t, _)| t.value.units())
        .sum();
    let change: u64 = m
        .unspent_created(&mine)
        .iter()
        .map(|(_, t)| t.value.units())
        .sum();
    free.saturating_add(change) >= requested
        && g.select_coins_among(coins, requested, &|_| false, &[])
            .is_ok()
}

/// What a spend paying `total_out` at `fee` would debit, and the fee it
/// would pay, change too small to keep included: the selection the spend
/// makes, nothing reserved, no address derived. `None` when the selection
/// fails: the spend itself then says why.
fn dry_debit(
    g: &Wallet,
    m: &crate::mempool::Mempool,
    coins: &[(crate::tx::OutPoint, crate::tx::TxOut, u32)],
    pending: &[(crate::tx::OutPoint, crate::tx::TxOut)],
    total_out: u64,
    fee: u64,
) -> Option<(u64, u64)> {
    let needed = total_out.checked_add(fee)?;
    let (_, total) = g
        .select_coins_among(coins, needed, &|o| m.spends(o), pending)
        .ok()?;
    let change = total.checked_sub(needed)?;
    let paid = if change < MIN_OUTPUT_VALUE {
        fee.saturating_add(change)
    } else {
        fee
    };
    Some((total_out.saturating_add(paid), paid))
}

/// Blocks walked back by `listtransactions`.
///
/// Without an index by address, finding the history requires rereading the
/// bodies. The window is bounded and **announced in the response**: a wallet
/// that shows a truncated history without saying so lies to its owner.
pub const HISTORY_WINDOW: u64 = 5_000;

/// Default unlock duration, in seconds.
pub const DEFAULT_UNLOCK_SECS: u64 = 300;
pub const ERR_REQUEST: i64 = -32600;
pub const ERR_METHOD: i64 = -32601;
pub const ERR_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;
/// Application errors.
pub const ERR_NOT_FOUND: i64 = -1;
pub const ERR_WALLET_DISABLED: i64 = -2;
pub const ERR_WALLET: i64 = -3;
/// The node is starting: its chain and its pool are not loaded yet, and no
/// method can be served. See [`starting_answer`].
pub const ERR_STARTING: i64 = -32006;

/// The answer of a node still starting, to any JSON-RPC document: an error
/// [`ERR_STARTING`] per call, with the call's id, saying what the start is
/// doing (`phase`, `done` of `total`, a count of 0 meaning none) in its
/// message and in `data`. An error rather than a partial result: a client
/// that reads `result.height` cannot take a starting node for a ready one.
/// The server sends it with HTTP 503 and `Retry-After`.
pub fn starting_answer(body: &str, phase: &str, done: u64, total: u64) -> String {
    let message = if total > 0 {
        format!("the node is starting: {phase} ({done} of {total}). Ask again in a moment")
    } else {
        format!("the node is starting: {phase}. Ask again in a moment")
    };
    let one = |id: Json| {
        Json::obj()
            .set("jsonrpc", Json::str("2.0"))
            .set("id", id)
            .set(
                "error",
                Json::obj()
                    .set("code", Json::Int(ERR_STARTING))
                    .set("message", Json::str(&message))
                    .set(
                        "data",
                        Json::obj()
                            .set("starting", Json::Bool(true))
                            .set("phase", Json::str(phase))
                            .set("done", Json::u64(done))
                            .set("total", Json::u64(total))
                            .build(),
                    )
                    .build(),
            )
            .build()
    };
    let id_of = |r: &Json| r.get("id").cloned().unwrap_or(Json::Null);
    match parse(body) {
        Ok(Json::Array(calls)) if !calls.is_empty() && calls.len() <= MAX_BATCH => {
            Json::array(calls.iter().map(|c| one(id_of(c))).collect()).encode()
        }
        Ok(request) => one(id_of(&request)).encode(),
        Err(_) => one(Json::Null).encode(),
    }
}

/// What is called after any operation that modified the wallet.
///
/// # The defect this callback fixes
///
/// `sendtoaddress` and `getnewaddress` mutate the wallet: the first marks a
/// key as consumed, the second advances the index counter. **Nothing wrote
/// these changes to disk.** They lived in the process memory and died with
/// it.
///
/// For ML-DSA the consequence is limited to a reused address - a privacy
/// defect. For a one-time scheme, it is a Lamport key that would be used
/// again, hence a published private key. The chain scan at startup catches
/// this precise case, but a safety net is no excuse for leaving the hole.
///
/// The callback is supplied by the caller, which alone knows where the file
/// lives.
/// Wallet save callback.
///
/// Returns a result: when it serves as a write-ahead before a signature, a
/// failure must **prevent** the signature, not merely be displayed.
pub type OnChange = Arc<dyn Fn(&Wallet) -> Result<(), String> + Send + Sync>;

/// Callback that persists the "reachable" setting. See [`RpcContext`].
pub type SetReachable = Arc<dyn Fn(bool) -> Result<(), String> + Send + Sync>;

/// The Tor setting of a wallet (0.4.7): what is wanted from the next launch,
/// what this session does, and how to write the choice.
pub struct TorSetting {
    /// Wanted from the next launch (`tor=yes` in `settings.txt`).
    pub wanted: std::sync::atomic::AtomicBool,
    /// The proxy every connection of this session goes through, if any.
    pub session: Option<std::net::SocketAddr>,
    /// Writes the choice to disk.
    pub set: SetReachable,
    /// Where this session's Tor comes from: `bundled` (shipped with the
    /// program and started by the node), `system` (a Tor already running, or
    /// one found on the `PATH`), `proxy` (given with `--proxy`), or empty.
    pub source: String,
    /// Bootstrap progress of a Tor the node started itself, 0 to 100. Absent
    /// for a Tor the node did not start: its progress is not known here.
    pub progress: Option<Arc<std::sync::atomic::AtomicU8>>,
}

pub struct RpcContext {
    pub node: Arc<Node>,
    /// Absent if the wallet methods are disabled.
    pub wallet: Option<Arc<Mutex<Wallet>>>,
    pub network: Network,
    /// Address index, if the node was started with `--address-index`.
    ///
    /// When it is absent, address and transaction lookups fall back to the
    /// bounded scan. The difference shows on screen: the response carries a
    /// field that says which of the two paths was used, and how far back it
    /// searched. An incomplete answer that presents itself as complete is
    /// worse than no answer.
    pub index: Option<Arc<Mutex<crate::index::Index>>>,
    /// Mining switch and counters, if this node can mine.
    ///
    /// When it is absent, `getmining` answers that the machine is not mining
    /// and `setmining` refuses: a node without a wallet has nowhere to pay a
    /// subsidy to, and letting it believe otherwise would be worse than
    /// refusing.
    pub mining: Option<Arc<crate::mining::Mining>>,
    /// Called after each operation that modifies the wallet.
    ///
    /// Absent in pure memory (tests). In production it **must** be supplied:
    /// without it, a spend is not saved.
    pub on_change: Option<OnChange>,
    /// Budget for chain scans, when this service is exposed to the public.
    ///
    /// Absent locally: whoever queries their own node can make it wait.
    /// Present in public mode: see [`ScanBucket`].
    pub scans: Option<Arc<Mutex<ScanBucket>>>,
    /// How many entry points this node received at launch.
    ///
    /// Zero means it will look for no one: no `--bootstrap`, no
    /// `bootstrap.txt` in its folder, no built-in list. The command window
    /// already says so, but that is precisely the window the guide teaches
    /// people to ignore. Without this count, a page cannot tell "I have
    /// nobody's address" - where a two-line file is missing - from "I knocked
    /// and nobody answered" - where it is the server or the network that
    /// needs looking at. Both look the same, and one of the two makes people
    /// give up.
    pub configured_bootstrap: usize,
    /// The "is this node reachable from outside" setting, as the user last
    /// **wanted** it.
    ///
    /// It changes as soon as `setreachable` has written it to disk, and it is
    /// what paints the switch. v0.2.0 only kept the value read at launch: the
    /// Network tab, refreshed every four seconds, repainted the old value and
    /// the switch flipped back on its own.
    pub reachable: std::sync::atomic::AtomicBool,
    /// The same setting as it was at launch: it is the one that governs this
    /// session, because listening and opening the router port are decided at
    /// startup. When the two differ, the interface says the change takes
    /// effect at the next launch.
    pub reachable_session: bool,
    /// Status of opening the port on the router, in plain words, when this
    /// node tries to open itself up. Absent (or empty): no attempt - client
    /// node, or bootstrap node with a direct address. Filled in by the
    /// dedicated thread.
    pub router_status: Option<Arc<Mutex<String>>>,
    /// Persists a change of the "reachable" setting. Supplied by the caller,
    /// which alone knows where the file lives. Absent in pure memory (tests).
    pub set_reachable: Option<SetReachable>,
    /// The Tor setting; absent in pure memory (tests) and on servers.
    pub tor: Option<Arc<TorSetting>>,
    /// The payment-channel manager, when this node runs channels (regtest).
    /// Absent off regtest and wherever channels are not wired.
    #[cfg(feature = "mldsa")]
    pub channels: Option<Arc<crate::channel::manager::ChannelManager>>,
    /// The backup-code checks of the last minute (see [`BackupChecks`]).
    pub backup_checks: BackupChecks,
    /// The payments the wallet holds until the network lets them in (see
    /// [`crate::held`]), and their file. In memory only by default: tests,
    /// a node without a wallet. Shared with the channel manager's hooks,
    /// which build fundings and additions once a peer answers.
    pub held: Arc<crate::held::HeldPayments>,
}

/// Backup-code checks a wallet answers in a minute, whoever asks.
pub const BACKUP_CHECKS_PER_MINUTE: usize = 5;

/// The backup-code checks answered in the last minute, for the whole wallet.
///
/// A check answers yes or no, and a yes is the seed: whoever holds a code
/// with a few characters missing could otherwise try the candidates one by
/// one through the page. A second line only: the code's own checksum lets
/// them test candidates offline, without the node; keeping the sheet private
/// is the protection. Counted for the wallet, not per client: every client
/// of this node is the same computer.
#[derive(Default)]
pub struct BackupChecks(Mutex<Vec<std::time::Instant>>);

impl BackupChecks {
    /// Grants one more check at `now`, or not: at most
    /// [`BACKUP_CHECKS_PER_MINUTE`] in any sixty seconds. A refused attempt
    /// is not counted.
    fn allow(&self, now: std::time::Instant) -> bool {
        let mut done = self.0.lock().unwrap_or_else(|e| e.into_inner());
        done.retain(|t| now.saturating_duration_since(*t) < std::time::Duration::from_secs(60));
        if done.len() >= BACKUP_CHECKS_PER_MINUTE {
            return false;
        }
        done.push(now);
        true
    }
}

/// Chain scans a public service grants: a budget **per client**, and a net
/// for everyone together.
///
/// # The defect this closes
///
/// `getamount`, `getaddress` without an index and `gettransaction` with no
/// index result reread up to [`MAX_SCANNED_BLOCKS`] bodies from disk, **under
/// the global lock** - the one used to validate blocks. In public mode, these
/// methods answer without a token, and a batch allows a hundred of them: an
/// anonymous visitor, looping over nonexistent ids, froze validation on the
/// only public entry point.
///
/// # What the first version did not close
///
/// It bounded the total, all requests combined, because the node only saw
/// the front server. A single visitor therefore emptied the burst in one
/// request, and **everyone else** read "try again in a minute" - a denial of
/// service on search, anonymous and free, which replaced the validation freeze
/// with depriving everyone.
///
/// The front server knows the client address and passes it on; the HTTP
/// server sets it on the request (see `http::client_address`, which only
/// trusts the header from the local loopback). Each client therefore has its
/// own burst and its own refill, in a bounded table where the oldest gives up
/// its place. The global bucket remains, larger, as a net: against a thousand
/// addresses joining in together, it still bounds what the lock endures, and
/// the node keeps validating.
///
/// A client with no known address - a direct call without an HTTP server -
/// only goes through the net.
pub struct ScanBucket {
    global: Bucket,
    clients: Vec<(ClientKey, Bucket, std::time::Instant)>,
    /// Every call, however cheap, per client and in all: the reads of a
    /// public explorer all take the node's lock, the one blocks are applied
    /// under, and a few dozen connections looping on the cheapest of them
    /// held block relay up for seconds (red-team campaign 6, O1b).
    calls_global: Bucket,
    calls: Vec<(ClientKey, Bucket, std::time::Instant)>,
}

/// How a call of a contact went ([`RpcContext::contactconnect`]).
#[cfg(feature = "mldsa")]
#[derive(Clone, Debug)]
enum Call {
    /// Its peers were asked where it listens, at this time.
    Searching(std::time::Instant),
    /// Being dialed through Tor since this time.
    Dialing(std::time::Instant),
    /// Reached at this time: the handshake and the session follow.
    Answered(std::time::Instant),
    /// The call failed, and why.
    Failed(String),
}

/// A call through Tor gives up after a minute ([`crate::socks::TOR_CONNECT_TIMEOUT`]).
#[cfg(feature = "mldsa")]
const CALL_DIAL_LIMIT: std::time::Duration = std::time::Duration::from_secs(75);
/// Reached, the contact's session opens within seconds.
#[cfg(feature = "mldsa")]
const CALL_SESSION_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
/// Peers answer where a contact listens within seconds, or not at all.
#[cfg(feature = "mldsa")]
const CALL_SEARCH_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);

/// The calls of this process, by contact: a handful, kept small.
#[cfg(feature = "mldsa")]
fn calls() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<Hash256, Call>> {
    static CALLS: Mutex<std::collections::BTreeMap<Hash256, Call>> =
        Mutex::new(std::collections::BTreeMap::new());
    let mut g = CALLS.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() > 256 {
        g.clear();
    }
    g
}

/// Bytes of an answer one call pays for, on a public explorer: an answer
/// larger costs its client one more call per this many bytes.
pub const ANSWER_BYTES_PER_CALL: usize = 64 * 1024;

/// Bytes of blocks one public answer may read, to tell what transactions
/// spent and to list an address's movements.
///
/// # The defect this closes (campaign 10, `prag`)
///
/// What an input spent was found by reading the whole block of the coin it
/// spends, once per input, under the node's lock: an address with five
/// transactions of 242 inputs each, all spending coins of one 1.3 MB block,
/// cost seven seconds per `getaddress`, charged one call. Six requests from
/// one address, their sockets closed at once, kept a public explorer at "too
/// many requests" for everyone and slowed its node's intake of blocks.
///
/// A block is now read once per answer, and only its outputs are kept; a
/// public answer reads at most this many bytes and [`PUBLIC_BLOCK_READS`]
/// blocks, beyond which an amount reads as unknown and a list of movements
/// is cut, both said in the answer; and the client is charged for what was
/// read as for an answer of that size.
pub const PUBLIC_READ_BYTES: usize = 32 * 1024 * 1024;

/// Blocks a name must be buried under before it is added as a contact:
/// see `contactadd`.
pub const NAME_CONTACT_DEPTH: u64 = 6;

/// Blocks one public answer may read: see [`PUBLIC_READ_BYTES`].
pub const PUBLIC_BLOCK_READS: usize = 400;

/// Waiting transactions one public `getaddress` looks through for the
/// address's pending movements.
pub const PUBLIC_MEMPOOL_WALK: usize = 5_000;

/// The outputs of each transaction of a block, with the transaction's id.
type BlockOutputs = Vec<(Hash256, Vec<crate::tx::TxOut>)>;

/// The blocks one answer reads, each once: only the outputs of each block
/// are kept, with the id of their transaction; the signatures, most of a
/// block's weight, are not.
pub(crate) struct BlockReads {
    outputs: std::collections::HashMap<u64, Option<BlockOutputs>>,
    bytes_left: usize,
    reads_left: usize,
    /// Bytes read so far, what the client is charged for.
    pub(crate) bytes: usize,
    spent: bool,
    last: Option<(u64, Block)>,
    /// A public answer's: past [`PUBLIC_HEAVY_FROM_BYTES`], it reads on only
    /// with a turn of those that read much.
    public: bool,
    heavy: Option<PublicTurn>,
    /// The largest block read so far: what the next read is expected to
    /// cost, to stop before it rather than after.
    largest: usize,
}

impl BlockReads {
    pub(crate) fn bounded(bytes: usize, reads: usize) -> BlockReads {
        BlockReads {
            outputs: std::collections::HashMap::new(),
            bytes_left: bytes,
            reads_left: reads,
            bytes: 0,
            spent: false,
            last: None,
            public: bytes != usize::MAX,
            heavy: None,
            largest: 0,
        }
    }

    /// Did a read go unmade, the budget spent?
    pub(crate) fn spent(&self) -> bool {
        self.spent
    }

    /// Reads the block at `height`, if the budget allows it, and keeps its
    /// outputs.
    /// Reads the block at `height`, if the budget allows it, under the
    /// node's lock for that block only, and keeps nothing of it.
    pub(crate) fn fetch(&mut self, node: &Node, height: u64) -> Option<Block> {
        if self.reads_left == 0 || self.bytes_left == 0 {
            self.spent = true;
            return None;
        }
        // The turn is needed before the read that would carry the answer
        // past the threshold, judged by the largest block read so far: an
        // answer cut for want of one no longer reads a whole extra block on
        // an ordinary turn first (round 6, `prag`). The first read never
        // needs one: a page's `getblock` reads one block.
        let next = self.bytes.saturating_add(self.largest);
        if self.public && self.bytes > 0 && next >= PUBLIC_HEAVY_FROM_BYTES && self.heavy.is_none()
        {
            match PublicTurn::try_heavy() {
                Some(t) => self.heavy = Some(t),
                None => {
                    self.spent = true;
                    return None;
                }
            }
        }
        self.reads_left -= 1;
        let block = node.with_chain(|c| c.block_at(height));
        let size = block.as_ref().map_or(0, |b| b.encode().len());
        self.largest = self.largest.max(size);
        self.bytes = self.bytes.saturating_add(size);
        self.bytes_left = self.bytes_left.saturating_sub(size);
        block
    }

    fn read(&mut self, node: &Node, height: u64) -> Option<Block> {
        if self.spent {
            return None;
        }
        let block = self.fetch(node, height);
        if self.spent {
            return None;
        }
        self.outputs.insert(
            height,
            block.as_ref().map(|b| {
                b.transactions
                    .iter()
                    .map(|t| (t.txid(), t.outputs.clone()))
                    .collect()
            }),
        );
        block
    }

    /// The output `outpoint` names, in the transaction at `rank` of the block
    /// at `height`; none if that transaction is another one (an index not
    /// yet past a reorganization places it there).
    fn output(
        &mut self,
        node: &Node,
        height: u64,
        rank: u32,
        outpoint: &crate::tx::OutPoint,
    ) -> Option<crate::tx::TxOut> {
        if !self.outputs.contains_key(&height) {
            self.read(node, height)?;
        }
        let (txid, outputs) = self.outputs.get(&height)?.as_ref()?.get(rank as usize)?;
        if *txid != outpoint.txid {
            return None;
        }
        outputs.get(outpoint.index as usize).cloned()
    }

    /// A whole transaction of the block at `height`, with the block's time.
    /// Always a read: what is kept of a block is its outputs only.
    /// The last block read whole is kept, one only: an address's movements
    /// in one block read it once (campaign 10, round 2).
    fn transaction(&mut self, node: &Node, height: u64, rank: u32) -> Option<(u64, Transaction)> {
        if self.last.as_ref().map(|(h, _)| *h) != Some(height) {
            let b = self.read(node, height)?;
            self.last = Some((height, b));
        }
        let (_, b) = self.last.as_ref()?;
        let t = b.transactions.get(rank as usize)?.clone();
        Some((b.header.time, t))
    }
}

/// Calls of a public explorer answered at once, the whole node together:
/// each holds its answer in memory while it is built (tens of megabytes for
/// a full block). Beyond, a call waits its turn, then is told to slow down.
pub const PUBLIC_ANSWERS_AT_ONCE: usize = 4;

/// How long a call of a public explorer waits for its turn.
pub const PUBLIC_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The calls of a public explorer being answered now (see
/// [`PUBLIC_ANSWERS_AT_ONCE`]).
static PUBLIC_ANSWERING: (Mutex<usize>, std::sync::Condvar) =
    (Mutex::new(0), std::sync::Condvar::new());

/// Answers that may read many blocks, built at once on a public explorer:
/// half the turns at most, so that the others always answer what reads
/// little.
///
/// # The defect this closes (campaign 10, round 4, `prag`)
///
/// Two hundred addresses, each reading one 32 MB answer as often as its own
/// debt allowed, kept the four turns busy together: every honest call waited
/// four to nine seconds. Reads of blocks now hold at most two turns.
///
/// Measured by what an answer reads, not by its method (round 5): taken
/// once an answer has read [`PUBLIC_HEAVY_FROM_BYTES`], never waited for —
/// without one free, the answer stops there, cut and said so. By method,
/// every explorer page, a `getblock` per recent block, waited behind the
/// large reads.
pub const PUBLIC_HEAVY_AT_ONCE: usize = 2;

/// What a public answer reads before it needs a turn of those that read
/// much: see [`PUBLIC_HEAVY_AT_ONCE`].
pub const PUBLIC_HEAVY_FROM_BYTES: usize = 1024 * 1024;

/// The calls of a public explorer that may read many blocks, being answered
/// now (see [`PUBLIC_HEAVY_AT_ONCE`]).
static PUBLIC_HEAVY: (Mutex<usize>, std::sync::Condvar) =
    (Mutex::new(0), std::sync::Condvar::new());

/// A turn to answer a public call, given back when dropped.
struct PublicTurn(&'static (Mutex<usize>, std::sync::Condvar));

impl PublicTurn {
    /// Waits for a turn, at most [`PUBLIC_ANSWER_WAIT`].
    fn take() -> Option<PublicTurn> {
        Self::take_of(&PUBLIC_ANSWERING, PUBLIC_ANSWERS_AT_ONCE)
    }

    /// A turn among those that read much, if one is free now: never waited
    /// for, since the caller already holds an ordinary turn.
    fn try_heavy() -> Option<PublicTurn> {
        let (lock, _) = &PUBLIC_HEAVY;
        let mut n = lock.lock().unwrap_or_else(|e| e.into_inner());
        if *n >= PUBLIC_HEAVY_AT_ONCE {
            return None;
        }
        *n += 1;
        Some(PublicTurn(&PUBLIC_HEAVY))
    }

    fn take_of(
        pair: &'static (Mutex<usize>, std::sync::Condvar),
        limit: usize,
    ) -> Option<PublicTurn> {
        let (lock, cv) = pair;
        let deadline = std::time::Instant::now() + PUBLIC_ANSWER_WAIT;
        let mut n = lock.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= limit {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            n = cv
                .wait_timeout(n, left)
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
        }
        *n += 1;
        Some(PublicTurn(pair))
    }
}

impl Drop for PublicTurn {
    fn drop(&mut self) {
        let (lock, cv) = self.0;
        let mut n = lock.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        cv.notify_one();
    }
}

/// Calls granted up front to each client of a public explorer.
pub const CALL_BURST: u32 = 120;
/// Calls regained per second, per client: a page of the explorer makes a
/// handful, a person browsing never comes near.
pub const CALLS_PER_SECOND: u32 = 20;
/// Burst of the global net of calls.
pub const GLOBAL_CALL_BURST: u32 = 3000;
/// Calls per second in all, sustained: thirty clients at full speed. Each
/// call is cheap (the costly ones have a budget of their own, the scans),
/// so the net is set where it protects the machine, not much lower: set at
/// ten clients' worth, ten addresses were enough to shut everyone else out
/// (red-team campaign 6, O1).
pub const GLOBAL_CALLS_PER_SECOND: u32 = 600;

/// A token bucket: a burst, a refill.
struct Bucket {
    tokens: u32,
    /// Tokens owed beyond an empty bucket: an answer that read more than
    /// the client had left (see [`ScanBucket::charge_answer`]). Paid back
    /// from the refill before any token is granted.
    debt: u32,
    last: std::time::Instant,
}

/// The most a client can owe, in calls: ten minutes of its refill.
pub const MAX_CALL_DEBT: u32 = CALLS_PER_SECOND * 600;

/// Scans granted up front to each client.
pub const SCAN_BURST: u32 = 30;
/// Scans regained per minute, per client.
pub const SCANS_PER_MINUTE: u32 = 12;
/// Burst of the global net: twenty full clients at once.
///
/// Five were enough to empty it for everyone else (red-team campaign 9).
/// What bounds the machine is no longer this net alone: a public node builds
/// at most [`PUBLIC_ANSWERS_AT_ONCE`] answers at a time, whatever they cost.
pub const GLOBAL_SCAN_BURST: u32 = 600;
/// Refill of the global net per minute: four scans per second, sustained,
/// twenty clients' refill.
pub const GLOBAL_SCANS_PER_MINUTE: u32 = 240;
/// Clients tracked at once. Beyond that, the least recently seen gives up its
/// place - it then starts again with a fresh burst, which costs the net
/// nothing.
pub const MAX_TRACKED_CLIENTS: usize = 1024;

/// Clients whose calls are counted at once: far more than those of the
/// searches, so that a debt (see [`Bucket::debt`]) cannot be shed by
/// rotating addresses. A few hundred kilobytes of table.
pub const MAX_TRACKED_CALLERS: usize = 16_384;

/// What identifies a client in the table.
///
/// An IPv4 address as is. An IPv6 address reduced to its `/48`: a
/// subscriber or a rented server often receives a whole one, and counting
/// each of its 65,536 `/64`s as a different client would give it as many
/// bursts (red-team campaign 6, O1). An IPv4 carried in IPv6
/// (`::ffff:a.b.c.d`) is reduced to the IPv4.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ClientKey {
    V4(std::net::Ipv4Addr),
    V6([u8; 6]),
}

impl ClientKey {
    fn from_ip(ip: std::net::IpAddr) -> ClientKey {
        match ip {
            std::net::IpAddr::V4(a) => ClientKey::V4(a),
            std::net::IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => ClientKey::V4(v4),
                None => {
                    let o = a.octets();
                    let mut p = [0u8; 6];
                    p.copy_from_slice(&o[..6]);
                    ClientKey::V6(p)
                }
            },
        }
    }
}

impl Bucket {
    fn full(burst: u32, now: std::time::Instant) -> Bucket {
        Bucket {
            tokens: burst,
            debt: 0,
            last: now,
        }
    }

    /// Adds the tokens earned since the last refill, `per_period` every
    /// `period_ms`, up to `burst`, then takes one if there is one. The time
    /// a partial token has earned is kept for the next call: dropping it at
    /// every refill gave a steady stream of calls about half its rate
    /// (red-team campaign 6, round 4).
    fn take(
        &mut self,
        burst: u32,
        per_period: u32,
        period_ms: u64,
        now: std::time::Instant,
    ) -> bool {
        // In nanoseconds: rounded to the millisecond, each token of a fast
        // refill (600 a second) cost 2 ms instead of 1.67, and the rate fell
        // by a sixth.
        let per_period = u128::from(per_period.max(1));
        let period_ns = u128::from(period_ms) * 1_000_000;
        let elapsed = now.saturating_duration_since(self.last).as_nanos();
        // Beyond a day the bucket is full whatever its rate.
        let elapsed = elapsed.min(86_400 * 1_000_000_000);
        let gain = elapsed * per_period / period_ns;
        if gain > 0 {
            // A debt is paid back first.
            let repay = gain.min(u128::from(self.debt));
            self.debt -= repay as u32;
            let room = u128::from(burst.saturating_sub(self.tokens)).saturating_add(repay);
            if gain >= room {
                // Full: nothing more is banked.
                self.tokens = burst;
                self.last = now;
            } else {
                self.tokens += (gain - repay) as u32;
                let spent = (gain * period_ns).div_ceil(per_period);
                self.last += std::time::Duration::from_nanos(spent as u64);
            }
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }

    fn allow(&mut self, burst: u32, per_minute: u32, now: std::time::Instant) -> bool {
        self.take(burst, per_minute, 60_000, now)
    }

    /// [`Bucket::allow`], refilled per second.
    fn allow_per_second(&mut self, burst: u32, per_second: u32, now: std::time::Instant) -> bool {
        self.take(burst, per_second, 1_000, now)
    }
}

impl Default for ScanBucket {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanBucket {
    pub fn new() -> ScanBucket {
        ScanBucket {
            global: Bucket::full(GLOBAL_SCAN_BURST, std::time::Instant::now()),
            clients: Vec::new(),
            calls_global: Bucket::full(GLOBAL_CALL_BURST, std::time::Instant::now()),
            calls: Vec::new(),
        }
    }

    /// Grants a scan to this client, or not.
    ///
    /// The client's bucket is checked first: a client that has run dry is
    /// refused without touching the net, so that it does not empty it for
    /// the others. The net is only charged for a scan that is really going to
    /// happen.
    pub fn allow(&mut self, client: Option<std::net::IpAddr>, now: std::time::Instant) -> bool {
        if let Some(ip) = client {
            if !self.allow_client(ClientKey::from_ip(ip), now) {
                return false;
            }
        }
        self.global
            .allow(GLOBAL_SCAN_BURST, GLOBAL_SCANS_PER_MINUTE, now)
    }

    fn allow_client(&mut self, key: ClientKey, now: std::time::Instant) -> bool {
        if let Some(entry) = self.clients.iter_mut().find(|(c, _, _)| *c == key) {
            entry.2 = now;
            return entry.1.allow(SCAN_BURST, SCANS_PER_MINUTE, now);
        }
        if self.clients.len() >= MAX_TRACKED_CLIENTS {
            // The least recently seen goes away. A table full of active
            // clients stays bounded: it is then the net that holds.
            if let Some((i, _)) = self
                .clients
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, _, seen))| *seen)
            {
                self.clients.swap_remove(i);
            }
        }
        let mut bucket = Bucket::full(SCAN_BURST, now);
        let granted = bucket.allow(SCAN_BURST, SCANS_PER_MINUTE, now);
        self.clients.push((key, bucket, now));
        granted
    }

    /// Grants one call to this client, or not: its own bucket first, then
    /// the global one.
    pub fn allow_call(
        &mut self,
        client: Option<std::net::IpAddr>,
        now: std::time::Instant,
    ) -> bool {
        if let Some(ip) = client {
            let key = ClientKey::from_ip(ip);
            let granted = match self.calls.iter_mut().find(|(c, _, _)| *c == key) {
                Some(entry) => {
                    entry.2 = now;
                    entry.1.allow_per_second(CALL_BURST, CALLS_PER_SECOND, now)
                }
                None => {
                    if self.calls.len() >= MAX_TRACKED_CALLERS {
                        // A client that owes leaves last: evicted, its debt
                        // went with it, and 1,100 addresses in rotation read
                        // 32 MB answers for nothing (campaign 10, round 3).
                        if let Some((i, _)) = self
                            .calls
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, (_, b, seen))| (b.debt > 0, *seen))
                        {
                            self.calls.swap_remove(i);
                        }
                    }
                    let mut bucket = Bucket::full(CALL_BURST, now);
                    let granted = bucket.allow_per_second(CALL_BURST, CALLS_PER_SECOND, now);
                    self.calls.push((key, bucket, now));
                    granted
                }
            };
            if !granted {
                return false;
            }
        }
        self.calls_global
            .allow_per_second(GLOBAL_CALL_BURST, GLOBAL_CALLS_PER_SECOND, now)
    }

    /// Charges a client for the size of an answer it was served: one call
    /// per [`ANSWER_BYTES_PER_CALL`], down to nothing left.
    /// A multi-megabyte block cost what a `getinfo` cost, and six addresses
    /// within their own budgets got a public node killed for its memory
    /// (red-team campaign 9).
    pub fn charge_answer(&mut self, client: Option<std::net::IpAddr>, bytes: usize) {
        let extra = (bytes / ANSWER_BYTES_PER_CALL).min(u32::MAX as usize) as u32;
        if extra == 0 {
            return;
        }
        if let Some(ip) = client {
            let key = ClientKey::from_ip(ip);
            if let Some(entry) = self.calls.iter_mut().find(|(c, _, _)| *c == key) {
                // Beyond what it has left, the client owes the rest: an
                // empty bucket refilled in fifty milliseconds and granted
                // another 32 MB answer, the charge a mere pause (campaign
                // 10, round 2).
                let b = &mut entry.1;
                let owed = extra.saturating_sub(b.tokens);
                b.tokens = b.tokens.saturating_sub(extra);
                b.debt = b.debt.saturating_add(owed).min(MAX_CALL_DEBT);
            }
        }
        // Not the global net: draining it by size would let a few large
        // answers turn everyone away.
    }

    /// Number of clients tracked right now. For tests.
    pub fn tracked_clients(&self) -> usize {
        self.clients.len()
    }
}

impl RpcContext {
    /// Read-only context: no wallet method.
    pub fn read_only(node: Arc<Node>, network: Network) -> RpcContext {
        RpcContext {
            node,
            wallet: None,
            network,
            index: None,
            mining: None,
            on_change: None,
            scans: None,
            configured_bootstrap: 0,
            reachable: std::sync::atomic::AtomicBool::new(true),
            reachable_session: true,
            router_status: None,
            set_reachable: None,
            tor: None,
            #[cfg(feature = "mldsa")]
            channels: None,
            backup_checks: BackupChecks::default(),
            held: Default::default(),
        }
    }

    /// Is a chain scan granted to this client? Always locally; within the
    /// budget in public mode.
    fn allow_scan(&self, client: Option<std::net::IpAddr>) -> Result<(), Json> {
        let Some(bucket) = &self.scans else {
            return Ok(());
        };
        let granted = bucket
            .lock()
            .map(|mut s| s.allow(client, std::time::Instant::now()))
            .unwrap_or(false);
        if granted {
            Ok(())
        } else {
            Err(rpc_error(
                ERR_REQUEST,
                "too many searches in progress on this public service: try again in a minute",
            ))
        }
    }
}

/// The optional `delay` and `min_depth` of a `channelopen`, checked against the
/// range a peer accepts. A value was cut to 16 bits with `as u16`: 65548 became
/// a delay of 12, and the channel opened on terms nobody asked for.
/// The bounds are those `network`'s acceptors apply ([`crate::channel::terms`]).
#[cfg(feature = "mldsa")]
fn channel_open_terms(network: Network, params: &Json) -> Result<(Option<u16>, Option<u16>), Json> {
    let t = crate::channel::terms(network);
    let term = |name: &str, min: u16, max: u16| -> Result<Option<u16>, Json> {
        match params.get(name) {
            None | Some(Json::Null) => Ok(None),
            Some(v) => v
                .as_u64()
                .filter(|&x| x >= u64::from(min) && x <= u64::from(max))
                .map(|x| Some(x as u16))
                .ok_or_else(|| {
                    rpc_error(
                        ERR_PARAMS,
                        &format!("{name} must be an integer from {min} to {max}"),
                    )
                }),
        }
    };
    Ok((
        term("delay", t.min_delay, t.max_delay)?,
        term("min_depth", t.funding_depth, t.max_delay)?,
    ))
}

/// How long `channelpay` waits for its payment to become irrevocable before
/// answering "pending".
#[cfg(feature = "mldsa")]
const CHANNELPAY_SETTLE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// One channel as a small JSON object, for `channellist` and `channelinfo`.
/// `local_balance` is ours irrevocably; `pending_incoming` is paid to us in
/// the latest state but not yet irrevocable.
#[cfg(feature = "mldsa")]
fn channel_json(s: crate::channel::manager::ChannelSummary) -> crate::json::JsonObj {
    Json::obj()
        .set("channel_id", Json::str(s.channel_id.to_hex()))
        .set("peer", Json::u64(s.peer))
        .set("phase", Json::str(format!("{:?}", s.phase).to_lowercase()))
        .set("capacity", Json::u64(s.capacity))
        .set("local_balance", Json::u64(s.local_balance))
        .set("pending_incoming", Json::u64(s.pending_incoming))
        .set("remote_balance", Json::u64(s.remote_balance))
        .set("state", Json::u64(s.state_number))
        .set("in_flight", Json::Bool(s.in_flight))
        .set(
            "funding_txid",
            match s.funding {
                Some(o) => Json::str(o.txid.to_hex()),
                None => Json::Null,
            },
        )
        .set(
            "close_txid",
            match s.close_txid {
                Some(t) => Json::str(t.to_hex()),
                None => Json::Null,
            },
        )
        .set(
            "close_height",
            match s.close_height {
                Some(h) => Json::u64(h),
                None => Json::Null,
            },
        )
        .set(
            "release_height",
            match s.release_height {
                Some(h) => Json::u64(h),
                None => Json::Null,
            },
        )
        .set(
            "close_time",
            match s.close_time {
                Some(t) => Json::u64(t),
                None => Json::Null,
            },
        )
        .set(
            "funding_height",
            match s.funding_height {
                Some(h) => Json::u64(h),
                None => Json::Null,
            },
        )
        .set("funding_depth", Json::u64(u64::from(s.funding_depth)))
        .set("delay", Json::u64(u64::from(s.delay)))
        .set("we_funded", Json::Bool(s.we_funded))
        .set("force_close_fee", Json::u64(s.force_close_fee))
        .set("synced", Json::Bool(s.synced))
        .set("peer_identity", Json::str(s.peer_identity))
        .set("peer_owner", Json::str(s.peer_owner))
        .set("behind", Json::Bool(s.behind))
        .set("sendable", Json::u64(s.sendable))
        .set("close_reserve", Json::u64(s.close_reserve))
        .set("remote_sendable", Json::u64(s.remote_sendable))
        .set("funder_reserve", Json::u64(s.funder_reserve))
        .set("peer_behind", Json::Bool(s.peer_behind))
        .set("behind_claimed", Json::Bool(s.behind_claimed))
        .set("splices", Json::Bool(s.splices))
        .set("sealed", Json::Bool(s.sealed))
        .set("splice_refused", Json::Bool(s.splice_refused))
        .set("funding_gone", Json::Bool(s.funding_gone))
        .set(
            "splice",
            match s.splice {
                Some(sp) => Json::obj()
                    .set("amount", Json::u64(sp.add))
                    .set("ours", Json::Bool(sp.ours))
                    .set("txid", Json::str(sp.txid.to_hex()))
                    .set("signed", Json::Bool(sp.signed))
                    .set(
                        "height",
                        match sp.height {
                            Some(h) => Json::u64(h),
                            None => Json::Null,
                        },
                    )
                    .set("locked", Json::Bool(sp.locked))
                    .set("depth", Json::u64(s.splice_depth))
                    .set("dead", Json::Bool(s.splice_dead))
                    .build(),
                None => Json::Null,
            },
        )
}

/// The fee a channel funding transaction pays, in units. The node funds
/// channels with it, and `getinfo` announces it so that the wallet page can
/// show it before the open.
pub const CHANNEL_FUND_FEE: u64 = 50_000;

/// The most a channel's funding, or an addition, pays in fee: the fixed fee,
/// plus a change below the dust floor when the wallet holds no other coin to
/// avoid it (`Wallet::select_without_dust`).
pub const CHANNEL_FUND_FEE_AT_MOST: u64 = CHANNEL_FUND_FEE + MIN_OUTPUT_VALUE - 1;

/// The terms of a channel opened with the defaults on `network`: capacity
/// bounds, the on-chain fees of the funding and of a cooperative close, the
/// to-self delay of a forced close (and the range a peer accepts) and the
/// confirmations a funding waits for ([`crate::channel::terms`]). Null
/// without the signing backend, where no channel runs.
///
/// `sealed`: a channel opened now may be a sealed one ([`crate::seal`]), whose
/// reserve is a little higher. It is the one announced then: with a peer that
/// does not know them the channel is classic, and keeps a little too much.
fn channel_terms(network: Network, accepted_min_delay: Option<u16>, sealed: bool) -> Json {
    #[cfg(feature = "mldsa")]
    {
        use crate::channel::{manager::CLOSE_FEE, MAX_CAPACITY, MIN_CAPACITY};
        let t = crate::channel::terms(network);
        let reserve = opening_reserve(t.default_delay, sealed);
        Json::obj()
            .set(
                "min_capacity",
                amount_json(Amount::from_units(MIN_CAPACITY)),
            )
            .set(
                "max_capacity",
                amount_json(Amount::from_units(MAX_CAPACITY)),
            )
            .set(
                "open_fee",
                amount_json(Amount::from_units(CHANNEL_FUND_FEE)),
            )
            // A change below the dust floor goes to the fee when the wallet
            // holds no coin to avoid it: the most an opening or an addition
            // can pay (campaign 10).
            .set(
                "open_fee_at_most",
                amount_json(Amount::from_units(CHANNEL_FUND_FEE_AT_MOST)),
            )
            .set("close_fee", amount_json(Amount::from_units(CLOSE_FEE)))
            // Kept by the side that opens, on top of what it can send, to
            // close alone (`txbuild::close_reserve`); the wallet page adds it
            // to the capacity so that the amount typed is what can be sent.
            .set("close_reserve", amount_json(Amount::from_units(reserve)))
            .set("delay_blocks", Json::u64(u64::from(t.default_delay)))
            .set("min_delay_blocks", Json::u64(u64::from(t.min_delay)))
            // What this node accepts from a funder: the shortest delay it
            // takes, as its channel manager enforces it
            // (`ChannelManager::acceptor_min_delay`).
            .set(
                "accepted_min_delay_blocks",
                Json::u64(u64::from(
                    accepted_min_delay
                        .unwrap_or(t.default_delay.max(t.min_delay))
                        .min(t.max_delay),
                )),
            )
            .set("max_delay_blocks", Json::u64(u64::from(t.max_delay)))
            .set("funding_depth", Json::u64(u64::from(t.funding_depth)))
            .build()
    }
    #[cfg(not(feature = "mldsa"))]
    {
        let _ = (network, accepted_min_delay, sealed);
        Json::Null
    }
}

/// What the side that opens a channel keeps in it to close it alone, on top of
/// what it can send, for a channel opened now with this to-self `delay`.
#[cfg(feature = "mldsa")]
fn opening_reserve(delay: u16, sealed: bool) -> u64 {
    use crate::channel::txbuild::{close_reserve, sealed_close_reserve};
    let reserve = if sealed {
        sealed_close_reserve
    } else {
        close_reserve
    };
    reserve(delay, crate::mempool::MIN_FEE_RATE)
}

/// The optional `max_fee` of a call that spends: the fee, in units, the holder
/// saw and confirmed. A fee above it is refused, never paid.
fn max_fee_param(params: &Json) -> Result<Option<u64>, Json> {
    opt_u64_param(params, "max_fee", "an integer, in units")
}

/// An optional integer parameter: absent or null is `None`; present, it must
/// be an integer of zero or more, or the call is refused (`what` says what is
/// expected). A negative or unreadable value is never read as absent:
/// `getblock {"height":-1}` answered with the tip (testnet, 0.6.2).
fn opt_u64_param(params: &Json, name: &str, what: &str) -> Result<Option<u64>, Json> {
    match params.get(name) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| rpc_error(ERR_PARAMS, &format!("parameter '{name}': {what}"))),
    }
}

/// The refusal of a spend whose fee rose above what the holder confirmed.
fn fee_rose(fee: u64, limit: u64) -> Json {
    rpc_error(
        ERR_REQUEST,
        &format!(
            "the fee is now {} Q21, more than the {} Q21 you confirmed: nothing was sent. Check it again",
            Amount::from_units(fee),
            Amount::from_units(limit)
        ),
    )
}

fn rpc_error(code: i64, message: &str) -> Json {
    Json::obj()
        .set("code", Json::Int(code))
        .set("message", Json::str(message))
        .build()
}

fn amount_json(a: Amount) -> Json {
    Json::obj()
        .set("units", Json::u64(a.units()))
        .set("q21", Json::str(a.to_string()))
        .build()
}

fn header_json(h: &crate::block::BlockHeader) -> Json {
    Json::obj()
        .set("id", Json::str(h.block_id().to_hex()))
        .set("height", Json::u64(h.height))
        .set("parent", Json::str(h.prev_block.to_hex()))
        .set("merkle", Json::str(h.merkle_root.to_hex()))
        .set("uncles_root", Json::str(h.uncles_root.to_hex()))
        .set("miner", Json::str(h.miner.to_hex()))
        .set("timestamp", Json::u64(h.time))
        .set("bits", Json::str(format!("{:#010x}", h.bits)))
        .set("nonce", Json::u64(h.nonce))
        .build()
}

/// Rendering of a transaction.
///
/// The network is required because an output must show an **address**, not
/// only the key hash it carries. The key hash is what the protocol handles;
/// the address is what a human copies, pastes and recognizes - and an address
/// cannot be formed without knowing which network it belongs to. An explorer
/// that only showed key hashes would force people to do the conversion in
/// their head to find an address in their wallet.
fn tx_json(t: &Transaction, network: Network) -> Json {
    let inputs: Vec<Json> = t
        .inputs
        .iter()
        .map(|e| {
            Json::obj()
                .set("txid", Json::str(e.prev_out.txid.to_hex()))
                .set("index", Json::u64(e.prev_out.index as u64))
                .set(
                    "witness_bytes",
                    Json::u64((e.witness.pubkey.len() + e.witness.signature.len()) as u64),
                )
                .build()
        })
        .collect();
    let outputs: Vec<Json> = t
        .outputs
        .iter()
        .map(|o| {
            // A name output designates no address of its own: the tag holds
            // the name, and the owner output the address of the identity key
            // that owns it.
            let address_scheme = match o.scheme {
                SchemeId::NameKey => SchemeId::MlDsa87,
                s => s,
            };
            let address = if o.scheme == SchemeId::NameTag {
                String::new()
            } else {
                crate::address::Address {
                    network,
                    scheme: address_scheme,
                    hash: o.pubkey_hash,
                }
                .to_string_bech32()
            };
            let mut j = Json::obj()
                .set("value", amount_json(o.value))
                .set("scheme", Json::str(o.scheme.name()))
                .set("key_hash", Json::str(o.pubkey_hash.to_hex()))
                .set("address", Json::str(address));
            if o.scheme == SchemeId::NameTag {
                j = j.set(
                    "name",
                    crate::names::decode(&o.pubkey_hash.0)
                        .map(Json::str)
                        .unwrap_or(Json::Null),
                );
            }
            if !o.scheme.is_spendable() {
                j = j.set("unspendable", Json::Bool(true));
            }
            j.build()
        })
        .collect();

    let full = t.encode().len();
    let body = t.encode_without_witness().len();
    Json::obj()
        .set("txid", Json::str(t.txid().to_hex()))
        .set("wtxid", Json::str(t.wtxid().to_hex()))
        .set("coinbase", Json::Bool(t.is_coinbase()))
        .set("inputs", Json::array(inputs))
        .set("outputs", Json::array(outputs))
        .set("size_bytes", Json::u64(full as u64))
        .set("witness_bytes", Json::u64((full - body) as u64))
        .set(
            "witness_percent",
            Json::u64(((full - body) * 100).checked_div(full).unwrap_or(0) as u64),
        )
        .set("weight", Json::u64(t.weight(WITNESS_DISCOUNT)))
        .build()
}

/// The notes `listtransactions` attaches to a history. They are constants
/// because the wallet page translates them by their exact English text: a
/// sentence changed here without its translation would silently show in
/// English again. `wallet_ui` checks that each one is in its tables.
pub const NOTE_INCOMPLETE: &str =
    "INCOMPLETE history: the body of some blocks of the active chain \
     could not be read, and what they contained does not appear here. \
     This is not a loss of funds - the balance itself stays correct. \
     Restart the node: it will request these blocks from the network \
     again.";
/// Complete, read through the address index.
pub const NOTE_FULL_INDEX: &str = "Full history: the address index covers the whole chain.";
/// Complete, read by scanning a chain shorter than the window.
pub const NOTE_FULL_SCAN: &str = "Full history: the search went all the way back to genesis.";
/// Bounded by the window, without an index.
pub const NOTE_PARTIAL: &str = "Partial history. This node has no index by address: \
     the search stops at the height shown.";
/// All of them, for the checks.
pub const HISTORY_NOTES: [&str; 4] = [
    NOTE_INCOMPLETE,
    NOTE_FULL_INDEX,
    NOTE_FULL_SCAN,
    NOTE_PARTIAL,
];

/// Most identity coins one registration or one sweep spends.
#[cfg(feature = "mldsa")]
const MAX_IDENTITY_INPUTS: usize = 8;

/// The notes of `getsyncstatus`, which the wallet page translates.
pub const SYNC_NO_PEER: &str = "No peer connected: this node cannot know whether it is up to date.";
pub const SYNC_UP_TO_DATE: &str = "Up to date with the known peers.";
/// The same while few others confirm it ([`crate::net::Node::few_sources`]).
pub const SYNC_FEW_SOURCES: &str = "Up to date, for now with few computers to confirm it.";
/// A branch with more work was not followed
/// ([`crate::chain::Chain::heavier_branch`]).
pub const SYNC_ANOTHER_CHAIN: &str =
    "Part of the network follows another chain: wait before relying on a recent payment.";
pub const SYNC_IN_PROGRESS: &str =
    "Synchronization in progress. The balances shown are incomplete.";
/// No peer, and an entry point said it refused this node because its address
/// group, the home connection, has all its slots
/// ([`crate::net::REFUSED_GROUP_FULL`]).
pub const SYNC_NO_PEER_GROUP_FULL: &str = "No peer connected: an entry point refused this \
     connection because too many nodes from your network are already connected to it (at most \
     4 per home connection).";
/// The network follows a chain that this program refuses: see
/// [`crate::refused`]. Said where the last half is true: see
/// `too_old_note`.
pub const SYNC_TOO_OLD: &str =
    "This program is too old to follow the network. Update it: your Q21 are safe.";
/// The same where something depends on following the network in time.
pub const SYNC_TOO_OLD_NOW: &str =
    "This program is too old to follow the network. Update it without waiting.";
/// All of them, for the checks.
pub const SYNC_NOTES: [&str; 8] = [
    SYNC_TOO_OLD,
    SYNC_TOO_OLD_NOW,
    SYNC_NO_PEER,
    SYNC_UP_TO_DATE,
    SYNC_FEW_SOURCES,
    SYNC_ANOTHER_CHAIN,
    SYNC_IN_PROGRESS,
    SYNC_NO_PEER_GROUP_FULL,
];

/// Shortest identifier prefix the search completes. See `search`.
const MIN_ID_PREFIX: usize = 8;

/// What the search reads: the text without any space, line break or
/// invisible character, and without a trailing ellipsis.
fn compact_search(raw: &str) -> String {
    let t: String = raw
        .chars()
        .filter(|c| {
            !c.is_whitespace() && !matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}')
        })
        .collect();
    t.trim_end_matches('…').trim_end_matches("...").to_string()
}

/// If `q` reads as an amount, its text in the form `amount_to_units` takes.
///
/// An amount carries a separator - `1.5` or, as written in French, `1,5` - or
/// the unit after it: `2 Q21`. With both a comma and a point, the last one
/// separates the decimals (`1,000.5`, `1.000,5`). Anything else is not an
/// amount, and the search goes on.
fn amount_candidate(q: &str) -> Option<String> {
    let lower = q.to_ascii_lowercase();
    let (number, with_unit) = match lower.strip_suffix("q21") {
        Some(n) => (n.to_string(), true),
        None => (lower.clone(), false),
    };
    if number.is_empty()
        || !number
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == ',' || c == '\'')
        || !number.chars().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    let number = number.replace('\'', "");
    // With both, the last one separates the decimals: `1,000.5` in English,
    // `1.000,5` in French. The point alone always won, and `1.000,5` read as
    // 1.0005 (campaign 10, `regul`).
    // The grouping separator, when both are there, groups by three after
    // the first group: `1.5,000` and `0.5,1` are no amounts (round 5).
    let grouped = |int_part: &str, sep: char| {
        int_part
            .split(sep)
            .skip(1)
            .all(|g| g.len() == 3 && g.chars().all(|c| c.is_ascii_digit()))
    };
    let normalized = match (number.rfind('.'), number.rfind(',')) {
        (Some(p), Some(c)) if c > p => {
            if !grouped(&number[..c], '.') {
                return None;
            }
            number.replace('.', "").replace(',', ".")
        }
        (Some(p), Some(_)) => {
            if !grouped(&number[..p], ',') {
                return None;
            }
            number.replace(',', "")
        }
        (Some(_), None) => number,
        (None, _) => number.replace(',', "."),
    };
    if normalized.contains('.') || with_unit {
        Some(normalized)
    } else {
        None
    }
}

/// Does the hexadecimal writing of `h` start with `prefix` (lowercase)?
fn hex_starts_with(h: &Hash256, prefix: &str) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    prefix.len() <= 64
        && prefix.bytes().enumerate().all(|(i, c)| {
            let byte = h.0[i / 2];
            let nibble = if i % 2 == 0 { byte >> 4 } else { byte & 0x0f };
            HEX[nibble as usize] == c
        })
}

/// Reads an amount in Q21 (e.g. `1.5`, `0.005`) and returns it in units,
/// without ever going through a float. Returns `None` on input that is not an
/// amount: more than eight decimals, a foreign character, or nothing at all.
fn amount_to_units(s: &str) -> Option<u64> {
    let s = s.trim();
    let (int_part, frac) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if int_part.is_empty() && frac.is_empty() {
        return None;
    }
    if frac.len() > DECIMALS as usize {
        return None;
    }
    if !int_part.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let e: u64 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().ok()?
    };
    let mut f: u64 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    for _ in frac.len()..DECIMALS as usize {
        f = f.checked_mul(10)?;
    }
    e.checked_mul(UNITS_PER_COIN)?.checked_add(f)
}

/// `j` with an `active` field: whether the block is on the main chain.
fn with_active(j: Json, active: bool) -> Json {
    match j {
        Json::Object(mut m) => {
            m.insert("active".to_string(), Json::Bool(active));
            Json::Object(m)
        }
        other => other,
    }
}

fn block_json(b: &Block, network: Network) -> Json {
    let txs: Vec<Json> = b.transactions.iter().map(|t| tx_json(t, network)).collect();
    let uncles: Vec<Json> = b.uncles.iter().map(header_json).collect();
    Json::obj()
        .set("header", header_json(&b.header))
        .set("size_bytes", Json::u64(b.encode().len() as u64))
        // The weight of its transactions, the measure a block template fills
        // up to `TARGET_BLOCK_WEIGHT`: how full the block is.
        .set(
            "weight",
            Json::u64(
                b.transactions
                    .iter()
                    .map(|t| t.weight(WITNESS_DISCOUNT))
                    .sum(),
            ),
        )
        .set(
            "subsidy",
            amount_json(emission::block_subsidy(b.header.height)),
        )
        .set("tx_count", Json::u64(b.transactions.len() as u64))
        .set("transactions", Json::array(txs))
        .set("uncles", Json::array(uncles))
        .build()
}

impl RpcContext {
    /// Handles a JSON-RPC document and returns the encoded response, with no
    /// identified client: in public mode, only the global net then applies.
    pub fn handle(&self, body: &str) -> String {
        self.handle_from(body, None)
    }

    /// Handles a JSON-RPC document coming from `client`, and returns the
    /// response.
    ///
    /// The address is only used for the scan budget: it is neither logged nor
    /// returned. The HTTP server supplies it (see `http::Request::client`); a
    /// direct call passes `None`.
    pub fn handle_from(&self, body: &str, client: Option<std::net::IpAddr>) -> String {
        let request = match parse(body) {
            Ok(v) => v,
            Err(_) => {
                return Json::obj()
                    .set("jsonrpc", Json::str("2.0"))
                    .set("id", Json::Null)
                    .set("error", rpc_error(ERR_PARSE, "unreadable JSON document"))
                    .build()
                    .encode()
            }
        };

        // --- Batch of requests: each one handled independently, but not for
        //     free.
        //
        // An audit measured the amplification: a one-mebibyte request - the
        // maximum size of a body - contains tens of thousands of calls, each
        // producing its response, the whole thing assembled **in memory**
        // before being sent. Some calls cost far more than their size: a
        // `gettransaction` scans the whole chain, under the node's global
        // lock.
        //
        // The batch stays useful - it saves round trips - but it is bounded,
        // and so is the response.
        if let Some(batch) = request.as_array() {
            // A public explorer serves anyone: a batch there is short, so one
            // request cannot queue a hundred calls behind the node's lock.
            let max = if self.scans.is_some() {
                MAX_PUBLIC_BATCH
            } else {
                MAX_BATCH
            };
            if batch.len() > max {
                return Json::obj()
                    .set("jsonrpc", Json::str("2.0"))
                    .set("id", Json::Null)
                    .set(
                        "error",
                        rpc_error(
                            ERR_REQUEST,
                            &format!("batch of {} calls: maximum {max}", batch.len()),
                        ),
                    )
                    .build()
                    .encode();
            }
            let limit = if self.scans.is_some() {
                MAX_PUBLIC_ANSWER
            } else {
                MAX_BATCH_RESPONSE
            };
            let mut responses: Vec<Json> = Vec::with_capacity(batch.len());
            let mut bytes = 0usize;
            for r in batch {
                let resp = self.handle_one(r, client);
                let size = resp.encode().len();
                self.charge_answer(client, size);
                bytes += size;
                if bytes > limit {
                    responses.push(
                        Json::obj()
                            .set("jsonrpc", Json::str("2.0"))
                            .set("id", Json::Null)
                            .set(
                                "error",
                                rpc_error(ERR_REQUEST, "batch response too large: truncated"),
                            )
                            .build(),
                    );
                    break;
                }
                responses.push(resp);
            }
            return Json::array(responses).encode();
        }
        let answer = self.handle_one(&request, client).encode();
        self.charge_answer(client, answer.len());
        if self.scans.is_some() {
            return capped_public_answer(answer);
        }
        answer
    }

    /// On a public explorer, charges `client` for an answer of `bytes` (see
    /// [`ScanBucket::charge_answer`]).
    fn charge_answer(&self, client: Option<std::net::IpAddr>, bytes: usize) {
        if let Some(bucket) = &self.scans {
            if let Ok(mut s) = bucket.lock() {
                s.charge_answer(client, bytes);
            }
        }
    }

    fn handle_one(&self, request: &Json, client: Option<std::net::IpAddr>) -> Json {
        let id = request.get("id").cloned().unwrap_or(Json::Null);
        let method = match request.get("method").and_then(|m| m.as_str()) {
            Some(m) => m.to_string(),
            None => {
                return Json::obj()
                    .set("jsonrpc", Json::str("2.0"))
                    .set("id", id)
                    .set("error", rpc_error(ERR_REQUEST, "missing 'method' field"))
                    .build()
            }
        };
        let params = request.get("params").cloned().unwrap_or(Json::Null);

        // A public explorer counts every call, per client and in all.
        if let Some(bucket) = &self.scans {
            let granted = bucket
                .lock()
                .map(|mut s| s.allow_call(client, std::time::Instant::now()))
                .unwrap_or(false);
            if !granted {
                return Json::obj()
                    .set("jsonrpc", Json::str("2.0"))
                    .set("id", id)
                    .set(
                        "error",
                        rpc_error(
                            ERR_REQUEST,
                            "too many requests on this public service: slow down a little",
                        ),
                    )
                    .build();
            }
        }

        // And answers a few at once, whoever asks (see
        // [`PUBLIC_ANSWERS_AT_ONCE`]). A call that reads no block and answers
        // a few hundred bytes takes no turn: it waited behind answers that
        // read a megabyte each (round 6, `prag`).
        let _turn = if self.scans.is_some() && !Self::answers_light(&method) {
            match PublicTurn::take() {
                Some(t) => Some(t),
                None => {
                    return Json::obj()
                        .set("jsonrpc", Json::str("2.0"))
                        .set("id", id)
                        .set(
                            "error",
                            rpc_error(
                                ERR_REQUEST,
                                "too many requests on this public service: slow down a little",
                            ),
                        )
                        .build()
                }
            }
        } else {
            None
        };
        match self.dispatch(&method, &params, client) {
            Ok(r) => Json::obj()
                .set("jsonrpc", Json::str("2.0"))
                .set("id", id)
                .set("result", r)
                .build(),
            Err(e) => Json::obj()
                .set("jsonrpc", Json::str("2.0"))
                .set("id", id)
                .set("error", e)
                .build(),
        }
    }

    /// Calls that read no block body and answer a few hundred bytes, from
    /// the index and the node's counters: on a public explorer, they take no
    /// turn (see [`PUBLIC_ANSWERS_AT_ONCE`]).
    fn answers_light(method: &str) -> bool {
        matches!(
            method,
            "getinfo"
                | "channelstatus"
                | "sealinfo"
                | "getutxocommitment"
                | "getpow"
                | "getsupply"
                | "getblockheader"
        )
    }

    /// List of the exposed methods.
    pub fn methods() -> Vec<(&'static str, &'static str)> {
        #[allow(unused_mut)]
        let mut m = vec![
            ("getinfo", "State of the chain, the network and the mempool"),
            (
                "channelstatus",
                "Activation of policy outputs and channels: height, whether reached, blocks and seconds to go",
            ),
            (
                "sealinfo",
                "Seals of sealed channels this node keeps and passes on: how many, their file, and what was done with them since the start",
            ),
            ("getblock", "Full block, by height or by id"),
            ("getblockheader", "Header only"),
            (
                "gettransaction",
                "Transaction, in a block or in the mempool",
            ),
            ("getmempool", "Contents of the transaction mempool"),
            ("getpeers", "Connected peers"),
            ("getemission", "Emission curve at a given height"),
            ("getpow", "Parameters of the memory-hard proof of work"),
            ("getsecurity", "What is protected against a 51 % attack"),
            ("getsupply", "Money supply issued, in the UTXO set, destroyed by names, spendable (the genesis coin excluded), and the cap"),
            (
                "getutxocommitment",
                "State commitment at the tip (MuHash of the UTXO set, bound to the total issued)",
            ),
            ("listmethods", "This list"),
            ("getbalance", "[wallet] What a send can spend now (the change of pending sends included), what held payments set aside out of it (held), what pending sends and channels hold (committed), what awaits maturity"),
            ("getnewaddress", "[wallet] New receiving address"),
            (
                "sendtoaddress",
                "[wallet] Send funds (address, units, [fee], [priority: economy, normal or fast], [max_fee])",
            ),
            (
                "sendmany",
                "[wallet] Send to several recipients in one transaction (destinations, [fee], [priority], [max_fee])",
            ),
            (
                "holdpayment",
                "[wallet] Hold a payment the network is too full to take, sent by the node once a pool lets it in, for 24 hours at most (address and units, or destinations; [priority]; preview, or max_fee, request_id and accept: true)",
            ),
            (
                "listheldpayments",
                "[wallet] The held payments, waiting, leaving or finished in the last 48 hours, and what they set aside",
            ),
            (
                "cancelheldpayment",
                "[wallet] Cancel a held payment that has not left (id)",
            ),
            (
                "bumpfee",
                "[wallet] Speed up a pending payment that pays this wallet back, by a child paying for both (txid, [priority, fast by default] or [fee_rate], [max_fee], [preview])",
            ),
            (
                "consolidate",
                "[wallet] Gather the smallest coins into one (max_inputs, optional)",
            ),
            (
                "getwalletinfo",
                "[wallet] Scheme, network, addresses, keys consumed",
            ),
            (
                "checkbackup",
                "[wallet] Whether a backup code restores this wallet (code); 5 a minute",
            ),
            ("listaddresses", "[wallet] Addresses known to the wallet"),
            (
                "setaddresslabel",
                "[wallet] Names an address in the local address book",
            ),
            (
                "addressbooklist",
                "[wallet] My contacts: the addresses kept to send to, by name",
            ),
            (
                "addressbookadd",
                "[wallet] Keeps an address in My contacts (name, address, note)",
            ),
            (
                "addressbookupdate",
                "[wallet] Renames a contact of My contacts (address, name, note)",
            ),
            (
                "addressbookremove",
                "[wallet] Removes an address from My contacts (address)",
            ),
            ("listtransactions", "[wallet] History of movements"),
            (
                "estimatefee",
                "[wallet] Suggested fee, for an assumed number of inputs ([inputs], [outputs], [priority]); the pool's entry price and the three priorities",
            ),
            (
                "preparesend",
                "[wallet] Exact figures for a send, with the coins actually selected (address, units, [priority])",
            ),
            (
                "getmining",
                "Mining status: active, measured rate, blocks found, blocks lost to reorganizations",
            ),
            (
                "getnetworkhashrate",
                "Mining effort of the network, measured from the difficulty of recent blocks",
            ),
            (
                "setmining",
                "[wallet] Turns mining on or off without restarting the program",
            ),
            (
                "setreachable",
                "[wallet] Makes this node reachable or not (takes effect at the next launch)",
            ),
            (
                "settor",
                "[wallet] Every connection through Tor, or not (takes effect at the next launch)",
            ),
            (
                "getsyncstatus",
                "Status of synchronization with the network",
            ),
            (
                "stop",
                "[wallet] Requests a clean shutdown of the node serving this page",
            ),
            (
                "search",
                "Guesses what it is given: height, block, transaction, address or amount",
            ),
            (
                "getaddress",
                "Movements and balance of an address, without it belonging to the wallet",
            ),
            (
                "getamount",
                "Transactions carrying an output of a given amount, over a bounded window",
            ),
        ];
        #[cfg(feature = "mldsa")]
        m.extend([
            (
                "channelopen",
                "[wallet] Open a payment channel to a peer (peer, capacity, [delay], [min_depth], [max_fee]); fee is the nominal fee, fee_at_most the most the funding may pay",
            ),
            (
                "channelpay",
                "[wallet] Pay over a channel (channel_id, amount, [expect_state]); settled once irrevocable; with expect_state, paid only if the channel is still at that state: of several calls naming one state, at most one pays",
            ),
            (
                "channelsplice",
                "[wallet] Add coins of the wallet to an open channel (channel_id, amount, [max_fee]); fee is the nominal fee, fee_at_most the most the addition may pay",
            ),
            (
                "channelclose",
                "[wallet] Close a channel cooperatively, or force-close (channel_id, [force], [unfunded_only]); with force, an opening of this side the peer never answered to the end is given up, nothing of it being on the chain; with unfunded_only too, any other channel is left as it is",
            ),
            ("channellist", "[wallet] Open channels"),
            ("channelinfo", "[wallet] One channel's state (channel_id)"),
            (
                "channelhistory",
                "[wallet] The payments made in a channel, oldest first (channel_id)",
            ),
            (
                "channelarchive",
                "[wallet] Closed channels: what was put in, what came back, when",
            ),
            (
                "channelidentity",
                "[wallet] This wallet's identity: node id, identity address, names",
            ),
            (
                "nameregister",
                "[wallet] Register a name for this wallet's identity, for 0.5 Q21 destroyed (name, [preview], [max_fee])",
            ),
            (
                "identitysweep",
                "[wallet] Bring what sits on the identity address back to the wallet",
            ),
            ("namelist", "[wallet] The names of this wallet's identity"),
            ("contactlist", "[wallet] The contact book"),
            (
                "contactadd",
                "[wallet] Add a contact (label, and name, peer or owner)",
            ),
            ("contactremove", "[wallet] Remove a contact (owner)"),
            (
                "contactconnect",
                "[wallet] Connect to a contact where it listens, or how the call went (owner, [check])",
            ),
            (
                "contactverify",
                "[wallet] Start reading words with a connected contact (owner, [words] 4 or 6)",
            ),
            (
                "verifications",
                "[wallet] Word verifications under way, their words ([lang] en, fr or ja)",
            ),
            (
                "contactconfirm",
                "[wallet] The words matched, or not (connection, matched, [label], [ask]: the id of the opening read in channelasks)",
            ),
            (
                "channelasks",
                "[wallet] Channels asked for by people this wallet does not know yet: each opens once their words are confirmed",
            ),
            (
                "channelrefuse",
                "[wallet] Refuse a channel asked for (connection, as in channelasks)",
            ),
        ]);
        m.extend([
            (
                "namecheck",
                "Whether a name is valid and free, and what it costs (name)",
            ),
            (
                "namelookup",
                "The identity that owns a name, or the registered name it looks like (name)",
            ),
        ]);
        m
    }

    // -----------------------------------------------------------------------
    // Payment channels (regtest, and testnet from the policy activation)
    // -----------------------------------------------------------------------

    #[cfg(feature = "mldsa")]
    fn channels(&self) -> Result<&Arc<crate::channel::manager::ChannelManager>, Json> {
        if !crate::policy::may_appear_on(self.network) {
            return Err(rpc_error(
                ERR_REQUEST,
                "payment channels are not available on this network",
            ));
        }
        self.channels
            .as_ref()
            .ok_or_else(|| rpc_error(ERR_REQUEST, "this node does not run payment channels"))
    }

    /// The manager, for a call that opens, pays over or closes a channel:
    /// refused until the tip has reached the activation height of policy
    /// outputs ([`crate::policy::reached`]). A funding broadcast from then on
    /// confirms at the activation height or above, and no channel message
    /// leaves before it. Listing and reading channels need no such wait.
    #[cfg(feature = "mldsa")]
    fn channels_open(&self) -> Result<&Arc<crate::channel::manager::ChannelManager>, Json> {
        let mgr = self.channels()?;
        let st = crate::policy::status(self.network, self.node.height());
        if st.active {
            return Ok(mgr);
        }
        let h = st.activation_height.unwrap_or(u64::MAX);
        let left = st.blocks_remaining.unwrap_or(u64::MAX);
        let minutes = st.eta_seconds().unwrap_or(u64::MAX) / 60;
        Err(rpc_error(
            ERR_REQUEST,
            &format!(
                "payment channels are not active on this network yet: they open at block {h}, \
                 when policy outputs activate; the tip is at {}: {left} blocks to go (about \
                 {minutes} minutes). See channelstatus",
                st.tip
            ),
        ))
    }

    #[cfg(feature = "mldsa")]
    fn channel_id_param(&self, params: &Json) -> Result<crate::hash::Hash256, Json> {
        params
            .get("channel_id")
            .and_then(|v| v.as_str())
            .and_then(crate::hash::Hash256::from_hex)
            .ok_or_else(|| rpc_error(ERR_PARAMS, "channel_id must be a 32-byte hex string"))
    }

    #[cfg(feature = "mldsa")]
    fn channelopen(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels_open()?;
        // `peer` is either a numeric connection id (as getpeers reports), an
        // address, or a node id. A node id is matched against what each
        // connection's session authenticated — the full id, or the 32-hex
        // prefix peers advertise — never against what a peer claims, so a
        // party relaying the connection cannot take the channel in its place.
        let peer =
            match params.get("peer") {
                Some(v) if v.as_u64().is_some() => v.as_u64().unwrap(),
                Some(Json::Str(key)) => {
                    // A peer at that address with an established channel
                    // session: that alone counts. A link opened before the
                    // activation carries no capability flag, yet its session
                    // comes up once channels open.
                    let by_address = self
                        .node
                        .peer_list()
                        .into_iter()
                        .filter(|p| &p.address == key)
                        .map(|p| p.id)
                        .find(|id| mgr.peer_node_id(*id).is_some());
                    let by_node_id = || {
                        let key = key.to_ascii_lowercase();
                        (key.len() >= crate::wire::CHANNEL_NODE_ID_HEX)
                            .then(|| {
                                mgr.sessions()
                                    .into_iter()
                                    .find(|(_, id)| id.starts_with(&key))
                                    .map(|(conn, _)| conn)
                            })
                            .flatten()
                    };
                    by_address.or_else(by_node_id).ok_or_else(|| {
                        rpc_error(
                        ERR_PARAMS,
                        "no channel peer with an established session at that address or node id",
                    )
                    })?
                }
                _ => return Err(rpc_error(
                    ERR_PARAMS,
                    "peer must be a numeric peer id (see getpeers), a peer address or a node id",
                )),
            };
        let capacity = params
            .get("capacity")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "capacity (in units) is required"))?;
        let (delay, depth) = channel_open_terms(self.network, params)?;
        Self::channel_fee_within(params)?;
        self.channel_funds_within(mgr, peer, capacity)?;
        let frame = mgr
            .open(peer, capacity, delay, depth)
            .map_err(|e| rpc_error(ERR_REQUEST, &e))?;
        if !mgr.send(peer, frame) {
            return Err(rpc_error(
                ERR_REQUEST,
                "peer is not connected or holds no channel session",
            ));
        }
        Ok(Json::obj()
            .set("status", Json::str("opening"))
            .set("peer", Json::u64(peer))
            .set("capacity", Json::u64(capacity))
            .set("fee", Json::u64(CHANNEL_FUND_FEE))
            .set("fee_at_most", Json::u64(CHANNEL_FUND_FEE_AT_MOST))
            .build())
    }

    /// An opening or an addition with `max_fee` below what it may pay is
    /// refused before anything is signed: the funding is built only once the
    /// peer answers, and its fee can reach [`CHANNEL_FUND_FEE_AT_MOST`].
    #[cfg(feature = "mldsa")]
    fn channel_fee_within(params: &Json) -> Result<(), Json> {
        match max_fee_param(params)? {
            Some(limit) if limit < CHANNEL_FUND_FEE_AT_MOST => Err(rpc_error(
                ERR_REQUEST,
                &format!(
                    "an opening or an addition may pay up to {} Q21 (the fee, plus a change too \
                     small to keep), more than the {} Q21 you allowed: nothing was sent",
                    Amount::from_units(CHANNEL_FUND_FEE_AT_MOST),
                    Amount::from_units(limit)
                ),
            )),
            _ => Ok(()),
        }
    }

    /// An opening the wallet cannot fund is refused before anything is
    /// recorded or sent: the coins it would take, `capacity` and the funding
    /// fee, are looked for as the funding itself looks for them (confirmed,
    /// held back by no other funding, spent by no pending send). The funding
    /// is only built once the peer has answered: an opening past the
    /// balance was accepted, and stayed in `opening` for a day, its funding
    /// impossible (testnet, 0.6.2). The openings already sent whose funding
    /// is not built yet count too, each with its fee: their coins are only
    /// held back once the peer answers, and two openings sent at once could
    /// each pass on the same coins.
    ///
    /// Each opening is given its own coins, in turn, as its funding will
    /// choose them, the new one last: a funding takes confirmed coins only,
    /// and the change of the one before is not confirmed yet. One check for
    /// the sum let a wallet holding a single coin of 10 open twice 4: the
    /// first funding took the coin, and the second failed once its peer
    /// had answered, the opening already announced as sent. A new opening
    /// that could only be funded by taking an earlier one's coins is
    /// refused: the earlier one is answered first.
    ///
    /// A node without the wallet methods leaves it to the funding itself.
    ///
    /// What held payments set aside stays untouched (0.6.7): the openings,
    /// each with the most its funding may pay in fee, plus what is set
    /// aside, must fit in what a send can spend now.
    #[cfg(feature = "mldsa")]
    fn channel_funds_within(
        &self,
        mgr: &crate::channel::manager::ChannelManager,
        peer: u64,
        capacity: u64,
    ) -> Result<(), Json> {
        let Some(w) = self.wallet.as_ref() else {
            return Ok(());
        };
        let mut openings = mgr.openings_to_fund(peer);
        openings.push(capacity);
        let fee = Amount::from_units(CHANNEL_FUND_FEE);
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let aside = self.aside();
        self.node.with_chain_and_mempool(|c, m| {
            let spendable = g.spendable(&c.utxo, c.height());
            let mut taken = std::collections::HashSet::new();
            for value in &openings {
                let avoid = |o: &crate::tx::OutPoint| m.spends(o) || taken.contains(o);
                let (coins, _) = g
                    .funding_coins(&spendable, *value, fee, &avoid, &[])
                    .map_err(|e| rpc_error(ERR_WALLET, wallet_message(&e)))?;
                taken.extend(coins.into_iter().map(|e| e.0));
            }
            let held = aside.amount(c, m);
            if held > 0 {
                let debit = openings.iter().fold(0u64, |a, v| {
                    a.saturating_add(*v)
                        .saturating_add(CHANNEL_FUND_FEE_AT_MOST)
                });
                let available = spendable_now(&g, c, m);
                if debit.saturating_add(held) > available {
                    return Err(rpc_error(ERR_WALLET, &set_aside_message(held, available)));
                }
            }
            Ok(())
        })
    }

    #[cfg(feature = "mldsa")]
    fn channelsplice(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels_open()?;
        let cid = self.channel_id_param(params)?;
        let amount = params
            .get("amount")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "amount (in units) is required"))?;
        Self::channel_fee_within(params)?;
        let peer = mgr
            .peer_of(cid)
            .ok_or_else(|| rpc_error(ERR_NOT_FOUND, "unknown channel"))?;
        if !self.node.channel_peers().contains(&peer) {
            return Err(rpc_error(ERR_REQUEST, "peer is not connected"));
        }
        let frame = mgr
            .splice(cid, amount)
            .map_err(|e| rpc_error(ERR_REQUEST, &e))?;
        if !mgr.send(peer, frame) {
            return Err(rpc_error(
                ERR_REQUEST,
                "peer disconnected; the addition goes on when the channel reconnects",
            ));
        }
        // The answer takes a round trip; the addition then waits for the
        // chain, which `channelinfo` follows.
        let deadline = std::time::Instant::now() + CHANNELPAY_SETTLE_WAIT;
        let signed = loop {
            let info = mgr.info(cid);
            let signed = info
                .as_ref()
                .and_then(|s| s.splice)
                .is_some_and(|sp| sp.signed);
            let refused = info.as_ref().is_some_and(|s| s.splice.is_none());
            if signed || refused || std::time::Instant::now() >= deadline {
                break if refused { None } else { Some(signed) };
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        match signed {
            None => Err(rpc_error(
                ERR_REQUEST,
                "your contact made a payment at the same moment: try again",
            )),
            Some(signed) => Ok(Json::obj()
                .set("channel_id", Json::str(cid.to_hex()))
                .set("amount", Json::u64(amount))
                .set("signed", Json::Bool(signed))
                .set("fee", Json::u64(CHANNEL_FUND_FEE))
                .set("fee_at_most", Json::u64(CHANNEL_FUND_FEE_AT_MOST))
                .build()),
        }
    }

    #[cfg(feature = "mldsa")]
    fn channelpay(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels_open()?;
        let cid = self.channel_id_param(params)?;
        let amount = params
            .get("amount")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "amount (in units) is required"))?;
        // The `state` of the channel the caller reviewed: the payment is made
        // at that state or not at all, so asking again after a lost answer
        // never pays twice.
        let expect = match params.get("expect_state") {
            None => None,
            Some(v) => Some(
                v.as_u64()
                    .ok_or_else(|| rpc_error(ERR_PARAMS, "expect_state must be a whole number"))?,
            ),
        };
        let peer = mgr
            .peer_of(cid)
            .ok_or_else(|| rpc_error(ERR_NOT_FOUND, "unknown channel"))?;
        // Refuse before the engine commits to a new state: a payment journaled
        // for a peer that cannot hear it would sit in flight until a reconnect.
        if !self.node.channel_peers().contains(&peer) {
            return Err(rpc_error(ERR_REQUEST, "peer is not connected"));
        }
        let before = mgr.info(cid).map_or(0, |s| s.state_number);
        let frame = mgr
            .pay_at(cid, amount, expect)
            .map_err(|e| rpc_error(ERR_REQUEST, &e))?;
        if !mgr.send(peer, frame) {
            return Err(rpc_error(
                ERR_REQUEST,
                "peer disconnected; the payment completes when the channel reconnects",
            ));
        }
        // "settled" means what the payee's balance means: we have revoked the
        // state before the payment, so it can no longer be undone. A payment
        // still settling when the wait ends is "pending": it completes on its
        // own, or at the next reestablish.
        let deadline = std::time::Instant::now() + CHANNELPAY_SETTLE_WAIT;
        let settled = loop {
            let done = mgr
                .info(cid)
                .is_some_and(|s| s.state_number > before && !s.in_flight);
            if done || std::time::Instant::now() >= deadline {
                break done;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        Ok(Json::obj()
            .set(
                "status",
                Json::str(if settled { "settled" } else { "pending" }),
            )
            .set("channel_id", Json::str(cid.to_hex()))
            .set("amount", Json::u64(amount))
            .build())
    }

    #[cfg(feature = "mldsa")]
    fn channelclose(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels_open()?;
        let cid = self.channel_id_param(params)?;
        let force = matches!(params.get("force"), Some(Json::Bool(true)));
        let despite_claim = matches!(params.get("despite_claim"), Some(Json::Bool(true)));
        // Read strictly: anything unclear must not end in a forced close.
        let unfunded_only = match params.get("unfunded_only") {
            None => false,
            Some(Json::Bool(b)) if force || !*b => *b,
            Some(_) => {
                return Err(rpc_error(
                    ERR_PARAMS,
                    "parameter 'unfunded_only': true or false, with 'force'",
                ))
            }
        };
        if force {
            // An opening never funded has nothing to close: nothing of it is
            // on the chain, and no commitment could be put there.
            if mgr.give_up_opening(cid) {
                return Ok(Json::obj()
                    .set("status", Json::str("given_up"))
                    .set("channel_id", Json::str(cid.to_hex()))
                    .build());
            }
            // Asked for that alone: the funding left meanwhile, and closing
            // the channel is another decision.
            if unfunded_only {
                return Err(rpc_error(
                    ERR_REQUEST,
                    "not an opening still waiting for the peer: nothing was given up",
                ));
            }
            let tx = mgr
                .force_close_with(cid, despite_claim)
                .map_err(|e| rpc_error(ERR_REQUEST, &e))?;
            return Ok(Json::obj()
                .set("status", Json::str("force_closing"))
                .set("txid", Json::str(tx.txid().to_hex()))
                .build());
        }
        let peer = mgr
            .peer_of(cid)
            .ok_or_else(|| rpc_error(ERR_NOT_FOUND, "unknown channel"))?;
        if !self.node.channel_peers().contains(&peer) {
            return Err(rpc_error(ERR_REQUEST, "peer is not connected"));
        }
        // `None`: a payment is still settling; the close is agreed and its
        // message leaves as soon as the payment completes.
        if let Some(frame) = mgr.close(cid).map_err(|e| rpc_error(ERR_REQUEST, &e))? {
            if !mgr.send(peer, frame) {
                return Err(rpc_error(
                    ERR_REQUEST,
                    "peer disconnected; the close completes when the channel reconnects",
                ));
            }
        }
        Ok(Json::obj()
            .set("status", Json::str("closing"))
            .set("channel_id", Json::str(cid.to_hex()))
            .build())
    }

    #[cfg(feature = "mldsa")]
    fn channellist(&self) -> Result<Json, Json> {
        let mgr = self.channels()?;
        Ok(Json::array(
            mgr.list()
                .into_iter()
                .map(|s| self.channel_told(mgr, s))
                .collect(),
        ))
    }

    /// A channel, how far its last seal went, and whether the other side
    /// closed it alone.
    #[cfg(feature = "mldsa")]
    fn channel_told(
        &self,
        mgr: &crate::channel::manager::ChannelManager,
        s: crate::channel::manager::ChannelSummary,
    ) -> Json {
        use crate::channel::Phase;
        let told = s.funding.and_then(|o| self.node.seal_told(&o));
        let seal = told.map_or(Json::Null, |t| {
            Json::obj()
                .set("number", Json::u64(t.number.into()))
                .set("told", Json::u64(t.told as u64))
                .set("heard_back", Json::Bool(t.heard_back))
                .set("with_called", Json::u64(t.with_called as u64))
                .set(
                    "protected",
                    Json::Bool(t.with_called >= crate::seals::own::PROTECTED_BY),
                )
                .build()
        });
        let ending = matches!(s.phase, Phase::Forcing | Phase::Closed);
        let cid = s.channel_id;
        let by_peer = self.by_peer_json(ending.then(|| mgr.closed_by_peer(cid)).flatten());
        channel_json(s)
            .set("seal", seal)
            .set("closed_by_peer", by_peer)
            .build()
    }

    /// `off`: the block was made half an hour or more before the program that
    /// first saw it started. `news`: first seen by the one that runs.
    #[cfg(feature = "mldsa")]
    fn by_peer_json(&self, by: Option<crate::channel::manager::ByPeer>) -> Json {
        const BEFORE: u64 = 1_800;
        by.map_or(Json::Null, |by| {
            let time = self.node.with_chain(|c| {
                let id = c.active_at(by.height)?;
                c.header_of(&id).map(|h| h.time)
            });
            let off = time.is_some_and(|t| t.saturating_add(BEFORE) <= by.started);
            Json::obj()
                .set("height", Json::u64(by.height))
                .set("off", Json::Bool(off))
                .set("news", Json::Bool(by.this_run))
                .build()
        })
    }

    #[cfg(feature = "mldsa")]
    fn channelinfo(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels()?;
        let cid = self.channel_id_param(params)?;
        let info = mgr.info(cid);
        info.map(|s| self.channel_told(mgr, s))
            .ok_or_else(|| rpc_error(ERR_NOT_FOUND, "unknown channel"))
    }

    /// The payments made in a channel, oldest first: when each settled and
    /// how much our balance moved.
    #[cfg(feature = "mldsa")]
    fn channelhistory(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels()?;
        let cid = self.channel_id_param(params)?;
        Ok(Json::array(
            mgr.history(cid)
                .into_iter()
                .map(|e| {
                    // Coins put into the channel are no payment: "added" by
                    // us, "added_by_peer" by the other side.
                    let (direction, units) = if e.added > 0 {
                        (
                            if e.added_by_us {
                                "added"
                            } else {
                                "added_by_peer"
                            },
                            e.added,
                        )
                    } else {
                        (
                            if e.delta < 0 { "sent" } else { "received" },
                            u64::try_from(e.delta.unsigned_abs()).unwrap_or(u64::MAX),
                        )
                    };
                    Json::obj()
                        .set("state", Json::u64(e.state))
                        .set("time", Json::u64(e.time))
                        .set("direction", Json::str(direction))
                        .set("amount", amount_json(Amount::from_units(units)))
                        .build()
                })
                .collect(),
        ))
    }

    /// Every closed channel, most recent first.
    #[cfg(feature = "mldsa")]
    fn channelarchive(&self) -> Result<Json, Json> {
        let mgr = self.channels()?;
        Ok(Json::array(
            mgr.archived()
                .into_iter()
                .map(|a| {
                    let by_peer = self.by_peer_json(mgr.closed_by_peer(a.channel_id));
                    Json::obj()
                        .set("closed_by_peer", by_peer)
                        .set("channel_id", Json::str(a.channel_id.to_hex()))
                        .set("peer_identity", Json::str(a.peer_identity))
                        .set("peer_owner", Json::str(a.peer_owner))
                        .set("capacity", Json::u64(a.capacity))
                        .set("we_funded", Json::Bool(a.we_funded))
                        .set("final_local", Json::u64(a.final_local))
                        .set("final_remote", Json::u64(a.final_remote))
                        .set("closed_time", Json::u64(a.closed_time))
                        .set(
                            "closed_height",
                            a.closed_height.map(Json::u64).unwrap_or(Json::Null),
                        )
                        .set("how", Json::str(a.how.as_str()))
                        .set("payments", Json::u64(a.payments as u64))
                        .set("put_in", Json::u64(a.put_in))
                        .set(
                            "came_back",
                            a.came_back.map(Json::u64).unwrap_or(Json::Null),
                        )
                        .build()
                })
                .collect(),
        ))
    }

    // -----------------------------------------------------------------------
    // Names (see `crate::names`)
    // -----------------------------------------------------------------------

    /// The `name` parameter, as the canonical name it designates.
    fn name_param(params: &Json) -> Result<String, Json> {
        let raw = params
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'name' expected"))?;
        crate::names::normalize(raw).ok_or_else(|| {
            rpc_error(
                ERR_PARAMS,
                &format!(
                    "not a valid name: {NAME_MIN_LEN} to {NAME_MAX_LEN} characters, \
                     lowercase letters a-z, digits and hyphens, the hyphen neither first nor last"
                ),
            )
        })
    }

    /// Whether `name` is valid and free, what it costs, and when names open.
    fn namecheck(&self, params: &Json) -> Result<Json, Json> {
        let name = Self::name_param(params)?;
        let tip = self.node.height();
        let skeleton = crate::names::skeleton(&name);
        let taken = self
            .node
            .with_chain_and_mempool(|c, m| m.view(&c.utxo).name_by_skeleton(&skeleton));
        let h = crate::names::activation_height(self.network);
        let opt = |v: u64| {
            if v == u64::MAX {
                Json::Null
            } else {
                Json::u64(v)
            }
        };
        // With a wallet: whether it can still register one, pending
        // registrations counted. The name itself may be free while the
        // wallet holds its three already.
        #[cfg(feature = "mldsa")]
        let wallet_full = match self.wallet_identity() {
            Ok((_, owner)) => Json::Bool(self.node.with_chain_and_mempool(|c, m| {
                m.view(&c.utxo).names_owned(&owner) >= MAX_NAMES_PER_OWNER
            })),
            Err(_) => Json::Null,
        };
        #[cfg(not(feature = "mldsa"))]
        let wallet_full = Json::Null;
        Ok(Json::obj()
            .set("name", Json::str(name.clone()))
            .set("available", Json::Bool(taken.is_none()))
            .set("wallet_full", wallet_full)
            .set("taken_by", taken.map(Json::str).unwrap_or(Json::Null))
            .set("price", amount_json(Amount::from_units(NAME_PRICE)))
            .set("activation_height", opt(h))
            .set("tip", Json::u64(tip))
            .set(
                "active",
                Json::Bool(crate::names::reached(self.network, tip)),
            )
            .build())
    }

    /// The identity that owns `name`, or the registered name it is a
    /// look-alike of, or nothing.
    fn namelookup(&self, params: &Json) -> Result<Json, Json> {
        let name = Self::name_param(params)?;
        let skeleton = crate::names::skeleton(&name);
        let network = self.network;
        self.node.with_chain_and_mempool(|c, m| {
            let tip = c.height();
            if let Some(r) = c.utxo.names().get(&name) {
                return Ok(Json::obj()
                    .set("name", Json::str(name.clone()))
                    .set("registered", Json::Bool(true))
                    .set("pending", Json::Bool(false))
                    .set("owner", Json::str(r.owner.to_hex()))
                    .set(
                        "owner_address",
                        Json::str(
                            Address {
                                network,
                                scheme: SchemeId::MlDsa87,
                                hash: r.owner,
                            }
                            .to_string_bech32(),
                        ),
                    )
                    .set("height", Json::u64(r.height))
                    .set("confirmations", Json::u64(tip + 1 - r.height.min(tip)))
                    .set("txid", Json::str(r.tag.txid.to_hex()))
                    .build());
            }
            let pending = m
                .pending_registrations()
                .into_iter()
                .find(|(r, _)| r.name == name);
            let similar = m
                .view(&c.utxo)
                .name_by_skeleton(&skeleton)
                .filter(|n| *n != name);
            Ok(Json::obj()
                .set("name", Json::str(name.clone()))
                .set("registered", Json::Bool(false))
                .set("pending", Json::Bool(pending.is_some()))
                .set(
                    "txid",
                    pending
                        .map(|(_, t)| Json::str(t.to_hex()))
                        .unwrap_or(Json::Null),
                )
                .set("similar", similar.map(Json::str).unwrap_or(Json::Null))
                .build())
        })
    }

    /// The identity key of the wallet, derived from its seed: the key its
    /// channel sessions prove and its names belong to.
    #[cfg(feature = "mldsa")]
    fn wallet_identity(
        &self,
    ) -> Result<(crate::channel::keys::NodeIdentity, crate::hash::Hash256), Json> {
        let w = self.require_wallet()?;
        let seed = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?
            .channel_seed();
        let identity = crate::channel::keys::NodeIdentity::derive(&seed);
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, identity.pubkey());
        Ok((identity, owner))
    }

    /// The names of `owner`, registered and pending.
    #[cfg(feature = "mldsa")]
    fn names_json(&self, owner: &crate::hash::Hash256) -> Json {
        self.node.with_chain_and_mempool(|c, m| {
            let tip = c.height();
            let mut v: Vec<Json> = c
                .utxo
                .names()
                .names_of(owner)
                .into_iter()
                .filter_map(|n| c.utxo.names().get(&n).map(|r| (n, r)))
                .map(|(n, r)| {
                    Json::obj()
                        .set("name", Json::str(n))
                        .set("pending", Json::Bool(false))
                        .set("height", Json::u64(r.height))
                        .set("confirmations", Json::u64(tip + 1 - r.height.min(tip)))
                        .set("txid", Json::str(r.tag.txid.to_hex()))
                        .build()
                })
                .collect();
            for (r, txid) in m.pending_registrations() {
                if r.owner == *owner {
                    v.push(
                        Json::obj()
                            .set("name", Json::str(r.name))
                            .set("pending", Json::Bool(true))
                            .set("height", Json::Null)
                            .set("confirmations", Json::u64(0))
                            .set("txid", Json::str(txid.to_hex()))
                            .build(),
                    );
                }
            }
            Json::array(v)
        })
    }

    /// The wallet's identity: its node id (what its channel peers see), the
    /// address of its identity key, and its names.
    #[cfg(feature = "mldsa")]
    fn channelidentity(&self) -> Result<Json, Json> {
        let (identity, owner) = self.wallet_identity()?;
        Ok(Json::obj()
            .set("node_id", Json::str(identity.id().to_hex()))
            .set(
                "identity_address",
                Json::str(
                    Address {
                        network: self.network,
                        scheme: SchemeId::MlDsa87,
                        hash: owner,
                    }
                    .to_string_bech32(),
                ),
            )
            .set("names", self.names_json(&owner))
            .set("max_names", Json::u64(MAX_NAMES_PER_OWNER as u64))
            .set(
                "identity_balance",
                amount_json(Amount::from_units(self.identity_balance(&owner)?)),
            )
            .build())
    }

    #[cfg(feature = "mldsa")]
    fn namelist(&self) -> Result<Json, Json> {
        let (_, owner) = self.wallet_identity()?;
        Ok(self.names_json(&owner))
    }

    /// The fee, at `rate`, of a transaction of the identity key spending
    /// `inputs` identity coins into a change output, with the two name
    /// outputs first when it `registers`: measured on the transaction
    /// itself rather than estimated.
    #[cfg(feature = "mldsa")]
    fn identity_tx_fee(rate: u64, inputs: usize, registers: bool) -> u64 {
        let out = |scheme| crate::tx::TxOut {
            value: Amount::ZERO,
            scheme,
            pubkey_hash: crate::hash::Hash256::ZERO,
        };
        let input = crate::tx::TxIn {
            prev_out: crate::tx::OutPoint {
                txid: crate::hash::Hash256::ZERO,
                index: 0,
            },
            witness: crate::tx::Witness {
                pubkey: vec![0; SchemeId::MlDsa87.pubkey_len()],
                signature: vec![0; SchemeId::MlDsa87.sig_len()],
            },
            sequence: 0,
        };
        let mut outputs = Vec::new();
        if registers {
            outputs.push(out(SchemeId::NameTag));
            outputs.push(out(SchemeId::NameKey));
        }
        outputs.push(out(SchemeId::MlDsa87));
        let probe = Transaction {
            version: 1,
            inputs: vec![input; inputs.max(1)],
            outputs,
            lock_time: 0,
        };
        probe
            .weight(WITNESS_DISCOUNT)
            .saturating_mul(rate)
            .div_ceil(1000)
            .max(DEFAULT_FEE)
    }

    /// The coins on the identity address `owner` that nothing spends yet,
    /// the largest first: the confirmed ones, and those the wallet `w` itself
    /// is paying there, still waiting in the mempool. A stranger's pending
    /// payment is left out, as in a send ([`own_pending_coins`]): its sender
    /// can still replace it, and a registration built on it would vanish
    /// with it. Callers spend at most [`MAX_IDENTITY_INPUTS`] of them.
    ///
    /// The wallet is locked by the caller before the chain, in the order
    /// every send takes them.
    #[cfg(feature = "mldsa")]
    fn identity_coins(
        w: &Wallet,
        c: &crate::chain::Chain,
        m: &crate::mempool::Mempool,
        owner: &crate::hash::Hash256,
    ) -> Vec<(crate::tx::OutPoint, crate::tx::TxOut)> {
        let identity_coin =
            |o: &crate::tx::TxOut| o.scheme == SchemeId::MlDsa87 && o.pubkey_hash == *owner;
        let ours = |o: &crate::tx::TxOut| w.owns_output(o);
        let mut coins: Vec<(crate::tx::OutPoint, crate::tx::TxOut)> = c
            .utxo
            .spendable_for(owner, c.height(), c.network)
            .into_iter()
            // Only the identity key's own scheme: an output of another
            // scheme on its hash can never be spent (red-team campaign 6, S3).
            .filter(|(_, e)| identity_coin(&e.output))
            .filter(|(o, _)| !m.spends(o))
            .map(|(o, e)| (o, e.output))
            .chain(
                m.unspent_created(&identity_coin)
                    .into_iter()
                    .filter(|(o, _)| m.spends_only(&o.txid, &c.utxo, &ours)),
            )
            .collect();
        coins.sort_by(|a, b| {
            b.1.value
                .units()
                .cmp(&a.1.value.units())
                .then(a.0.cmp(&b.0))
        });
        coins
    }

    /// Signs every input of `tx`, all identity coins, with the identity key.
    #[cfg(feature = "mldsa")]
    fn sign_identity_inputs(
        &self,
        identity: &crate::channel::keys::NodeIdentity,
        tx: &mut Transaction,
        spent: &[crate::tx::TxOut],
    ) -> Result<(), Json> {
        for (i, prev) in spent.iter().enumerate() {
            let message = tx.sighash(i as u32, self.network, prev);
            tx.inputs[i].witness.signature = identity.sign(&message).map_err(|e| {
                use crate::sig::SignError as S;
                use crate::wallet::WalletError as W;
                let why = match e {
                    S::NoRandomness => W::RandomnessUnavailable,
                    S::Faulty => W::FaultySignature,
                };
                rpc_error(ERR_WALLET, wallet_message(&why))
            })?;
        }
        Ok(())
    }

    /// A fresh address of the wallet, saved before it is used.
    #[cfg(feature = "mldsa")]
    fn fresh_wallet_address(
        &self,
        w: &Arc<Mutex<Wallet>>,
    ) -> Result<crate::address::Address, Json> {
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let a = g.new_address();
        if self.save_wallet(&g).is_err() {
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        Ok(a)
    }

    /// Remembers `txids` as sent for a name, for the history to say so.
    #[cfg(feature = "mldsa")]
    fn record_name_txs(&self, w: &Arc<Mutex<Wallet>>, txids: &[crate::hash::Hash256]) {
        if let Ok(mut g) = w.lock() {
            for t in txids {
                g.record_name_tx(*t);
            }
            // Only a label of the history: a failed save loses nothing else.
            let _ = self.save_wallet(&g);
        }
    }

    /// Registers `name` for the wallet's identity key.
    ///
    /// The identity key spends coins of its own address into the two name
    /// outputs and the change. Every coin already there is used first — one
    /// left by an earlier attempt, or sent there by mistake — and the wallet
    /// pays to the identity only what they lack, in a transaction sent just
    /// before the registration that spends it unconfirmed. Whatever the fee
    /// rate does between two attempts, nothing is paid twice and nothing
    /// stays stranded: the change goes back to the wallet.
    #[cfg(feature = "mldsa")]
    fn nameregister(&self, params: &Json) -> Result<Json, Json> {
        let name = Self::name_param(params)?;
        let w = self.require_wallet()?;
        let tip = self.node.height();
        if !crate::names::reached(self.network, tip) {
            let h = crate::names::activation_height(self.network);
            return Err(rpc_error(
                ERR_REQUEST,
                &if h == u64::MAX {
                    "names are not available on this network".to_string()
                } else {
                    format!(
                        "names open at block {h}; the tip is at {tip}: {} blocks to go",
                        h.saturating_sub(tip + 1)
                    )
                },
            ));
        }
        let (identity, owner) = self.wallet_identity()?;
        let identity_address = Address {
            network: self.network,
            scheme: SchemeId::MlDsa87,
            hash: owner,
        };
        let skeleton = crate::names::skeleton(&name);

        // 1. Is the name free, the quota not reached; what is already on the
        //    identity address, and the fee rate.
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let checked = self.node.with_chain_and_mempool(|c, m| {
            let view = m.view(&c.utxo);
            if let Some(taken) = view.name_by_skeleton(&skeleton) {
                return Err(if taken == name {
                    format!("the name {name} is already taken")
                } else {
                    format!("the name {name} is too close to {taken}, already taken")
                });
            }
            if view.names_owned(&owner) >= MAX_NAMES_PER_OWNER {
                return Err(format!(
                    "this wallet already holds {MAX_NAMES_PER_OWNER} names, the most allowed"
                ));
            }
            let rate = m.automatic_fee_rate();
            let mut coins = Self::identity_coins(&g, c, m, &owner);
            coins.truncate(MAX_IDENTITY_INPUTS);
            Ok((rate, coins))
        });
        let (rate, mut coins) = match checked {
            Ok(v) => v,
            Err(e) => return Err(rpc_error(ERR_REQUEST, &e)),
        };

        // What it costs, before anything is spent: the price, destroyed; the
        // fee of paying the identity what it lacks, if it lacks anything; the
        // fee of the registration. Shown by a preview; held to by `max_fee`.
        let have: u64 = coins.iter().map(|(_, o)| o.value.units()).sum();
        let needs_funding = have < NAME_PRICE + Self::identity_tx_fee(rate, coins.len(), true);
        let lack = (NAME_PRICE + Self::identity_tx_fee(rate, coins.len() + 1, true))
            .saturating_sub(have)
            .max(MIN_OUTPUT_VALUE);
        drop(g);
        // The funding's fee as the spend would pay it, change too small to
        // keep included; the registration's, with what is left over below
        // the dust floor, which goes to its fee.
        let funding_fee = if needs_funding {
            self.spend_fee_preview(w, &[(identity_address, Amount::from_units(lack))])?
        } else {
            0
        };
        let registration_fee =
            Self::identity_tx_fee(rate, coins.len() + usize::from(needs_funding), true);
        let gathered = have + if needs_funding { lack } else { 0 };
        let leftover = gathered.saturating_sub(NAME_PRICE + registration_fee);
        let registration_paid = if leftover >= MIN_OUTPUT_VALUE {
            registration_fee
        } else {
            registration_fee + leftover
        };
        let fees = funding_fee + registration_paid;
        if read_preview(params)? {
            return Ok(Json::obj()
                .set("preview", Json::Bool(true))
                .set("name", Json::str(name))
                .set("price", amount_json(Amount::from_units(NAME_PRICE)))
                .set("fee", amount_json(Amount::from_units(fees)))
                .set("total", amount_json(Amount::from_units(NAME_PRICE + fees)))
                .build());
        }
        let limit = max_fee_param(params)?;
        if let Some(limit) = limit.filter(|l| fees > *l) {
            return Err(fee_rose(fees, limit));
        }

        // 2. Pay the identity what it lacks, if anything, within what the
        //    confirmed fee leaves once the registration's is set aside.
        let mut funding = None;
        let mut funding_paid = 0;
        if needs_funding {
            let (ftx, ftxid, paid) = self.spend(
                w,
                &[(identity_address, Amount::from_units(lack))],
                None,
                limit.map(|l| l.saturating_sub(registration_paid)),
                crate::mempool::Priority::Normal,
            )?;
            funding_paid = paid;
            self.node.announce_tx(ftxid);
            self.record_name_txs(w, &[ftxid]);
            let index = ftx
                .outputs
                .iter()
                .position(|o| o.scheme == SchemeId::MlDsa87 && o.pubkey_hash == owner)
                .ok_or_else(|| rpc_error(ERR_INTERNAL, "funding output not found"))?;
            coins.push((
                crate::tx::OutPoint {
                    txid: ftxid,
                    index: index as u32,
                },
                ftx.outputs[index],
            ));
            funding = Some(ftxid);
        }

        // 3. The registration: the tag, the owner output, and the change of
        //    the identity coins back to the wallet.
        let fee = Self::identity_tx_fee(rate, coins.len(), true);
        let total: u64 = coins.iter().map(|(_, o)| o.value.units()).sum();
        let mut outputs = vec![
            crate::tx::TxOut {
                value: Amount::from_units(NAME_PRICE),
                scheme: SchemeId::NameTag,
                pubkey_hash: crate::hash::Hash256(
                    crate::names::encode(&name).expect("normalized above"),
                ),
            },
            crate::tx::TxOut {
                value: Amount::ZERO,
                scheme: SchemeId::NameKey,
                pubkey_hash: owner,
            },
        ];
        let excess = total.saturating_sub(NAME_PRICE + fee);
        // Change below the dust floor goes to the fee, as in a send.
        let paid_fee = if excess >= MIN_OUTPUT_VALUE {
            fee
        } else {
            fee + excess
        };
        if excess >= MIN_OUTPUT_VALUE {
            let change = self.fresh_wallet_address(w)?;
            outputs.push(crate::tx::TxOut {
                value: Amount::from_units(excess),
                scheme: change.scheme,
                pubkey_hash: change.hash,
            });
        }
        // The coins may have moved since the preview: the fee paid in all
        // stays within what was confirmed. The funding, if sent, sits on the
        // identity address, where the next registration or a sweep takes it.
        if let Some(limit) = limit.filter(|l| funding_paid + paid_fee > *l) {
            return Err(fee_rose(funding_paid + paid_fee, limit));
        }
        let mut tx = Transaction {
            version: 1,
            inputs: coins
                .iter()
                .map(|(op, _)| crate::tx::TxIn {
                    prev_out: *op,
                    witness: crate::tx::Witness {
                        pubkey: identity.pubkey().to_vec(),
                        signature: vec![],
                    },
                    sequence: 0,
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        let spent: Vec<crate::tx::TxOut> = coins.iter().map(|(_, o)| *o).collect();
        self.sign_identity_inputs(&identity, &mut tx, &spent)?;

        let accepted = self
            .node
            .with_chain_and_mempool(|c, m| m.accept_local(&tx, &c.utxo, self.network, c.height()));
        let txid = accepted.map_err(|e| {
            rpc_error(
                ERR_WALLET,
                &format!(
                    "{}; what was paid stays on the identity address: registering again \
                     uses it first, and identitysweep brings it back to the wallet",
                    mempool_message(&e)
                ),
            )
        })?;
        self.node.announce_tx(txid);
        self.record_name_txs(w, &[txid]);
        Ok(Json::obj()
            .set("name", Json::str(name))
            .set("txid", Json::str(txid.to_hex()))
            .set(
                "funding_txid",
                funding.map(|t| Json::str(t.to_hex())).unwrap_or(Json::Null),
            )
            .set("price", amount_json(Amount::from_units(NAME_PRICE)))
            // Both transactions' fees: the funding of the identity's, when
            // there was one, was left out (campaign 10, `regul`).
            .set(
                "fee",
                amount_json(Amount::from_units(funding_paid + paid_fee)),
            )
            .set(
                "registration_fee",
                amount_json(Amount::from_units(paid_fee)),
            )
            .set("funding_fee", amount_json(Amount::from_units(funding_paid)))
            .set("owner", Json::str(owner.to_hex()))
            .build())
    }

    /// What sits on the identity address: all of it, confirmed or paid
    /// there by the wallet itself.
    #[cfg(feature = "mldsa")]
    fn identity_balance(&self, owner: &crate::hash::Hash256) -> Result<u64, Json> {
        let w = self.require_wallet()?;
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        Ok(self.node.with_chain_and_mempool(|c, m| {
            Self::identity_coins(&g, c, m, owner)
                .iter()
                .map(|(_, o)| o.value.units())
                .sum()
        }))
    }

    /// Brings what sits on the identity address back to the wallet: a coin
    /// sent there by mistake, or left by a registration that did not go
    /// through. At most [`MAX_IDENTITY_INPUTS`] coins per call.
    #[cfg(feature = "mldsa")]
    fn identitysweep(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let (identity, owner) = self.wallet_identity()?;
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let (rate, coins) = self.node.with_chain_and_mempool(|c, m| {
            let rate = m.automatic_fee_rate();
            let mut coins = Self::identity_coins(&g, c, m, &owner);
            coins.truncate(MAX_IDENTITY_INPUTS);
            (rate, coins)
        });
        drop(g);
        if coins.is_empty() {
            return Err(rpc_error(
                ERR_REQUEST,
                "nothing sits on the identity address",
            ));
        }
        let fee = Self::identity_tx_fee(rate, coins.len(), false);
        let total: u64 = coins.iter().map(|(_, o)| o.value.units()).sum();
        let back = total.saturating_sub(fee);
        if back < MIN_OUTPUT_VALUE {
            return Err(rpc_error(
                ERR_REQUEST,
                "what sits on the identity address is smaller than the fee to bring it back",
            ));
        }
        if read_preview(params)? {
            return Ok(Json::obj()
                .set("preview", Json::Bool(true))
                .set("amount", amount_json(Amount::from_units(back)))
                .set("fee", amount_json(Amount::from_units(fee)))
                .set("coins", Json::u64(coins.len() as u64))
                .build());
        }
        if let Some(limit) = max_fee_param(params)?.filter(|l| fee > *l) {
            return Err(fee_rose(fee, limit));
        }
        let to = self.fresh_wallet_address(w)?;
        let mut tx = Transaction {
            version: 1,
            inputs: coins
                .iter()
                .map(|(op, _)| crate::tx::TxIn {
                    prev_out: *op,
                    witness: crate::tx::Witness {
                        pubkey: identity.pubkey().to_vec(),
                        signature: vec![],
                    },
                    sequence: 0,
                })
                .collect(),
            outputs: vec![crate::tx::TxOut {
                value: Amount::from_units(back),
                scheme: to.scheme,
                pubkey_hash: to.hash,
            }],
            lock_time: 0,
        };
        let spent: Vec<crate::tx::TxOut> = coins.iter().map(|(_, o)| *o).collect();
        self.sign_identity_inputs(&identity, &mut tx, &spent)?;
        let txid = self
            .node
            .with_chain_and_mempool(|c, m| m.accept_local(&tx, &c.utxo, self.network, c.height()))
            .map_err(|e| rpc_error(ERR_WALLET, &mempool_message(&e)))?;
        self.node.announce_tx(txid);
        Ok(Json::obj()
            .set("txid", Json::str(txid.to_hex()))
            .set("amount", amount_json(Amount::from_units(back)))
            .set("fee", amount_json(Amount::from_units(fee)))
            .set("coins", Json::u64(coins.len() as u64))
            .build())
    }

    // -----------------------------------------------------------------------
    // Contacts (see `crate::contacts`) and their verification
    // -----------------------------------------------------------------------

    /// The `owner` parameter: an identity address, as hex or as an address.
    #[cfg(feature = "mldsa")]
    fn owner_param(&self, params: &Json) -> Result<crate::hash::Hash256, Json> {
        let raw = params
            .get("owner")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'owner' expected"))?;
        crate::hash::Hash256::from_hex(raw)
            .or_else(|| {
                Address::parse_on(raw, self.network)
                    .ok()
                    .filter(|a| a.scheme == SchemeId::MlDsa87)
                    .map(|a| a.hash)
            })
            .ok_or_else(|| rpc_error(ERR_PARAMS, "owner: an identity address, or its 64-hex hash"))
    }

    #[cfg(feature = "mldsa")]
    fn identity_address(&self, owner: &crate::hash::Hash256) -> String {
        Address {
            network: self.network,
            scheme: SchemeId::MlDsa87,
            hash: *owner,
        }
        .to_string_bech32()
    }

    #[cfg(feature = "mldsa")]
    fn contact_json(
        &self,
        c: &crate::contacts::Contact,
        mgr: Option<&Arc<crate::channel::manager::ChannelManager>>,
    ) -> Json {
        let conn = mgr.and_then(|m| m.connection_of_owner(&c.owner));
        let node_id = conn.and_then(|p| mgr.and_then(|m| m.peer_node_id(p)));
        // The name is shown only while the registry still gives it to the
        // contact's key: after a reorganization gave it to someone else, the
        // contact kept saying it (campaign 10, round 4, `tact`).
        let holds = c.name.as_ref().map(|n| {
            self.node
                .with_chain(|ch| ch.utxo.names().get(n).is_some_and(|r| r.owner == c.owner))
        });
        Json::obj()
            .set("label", Json::str(c.label.clone()))
            .set("owner", Json::str(c.owner.to_hex()))
            .set("owner_address", Json::str(self.identity_address(&c.owner)))
            .set(
                "name",
                c.name
                    .clone()
                    .filter(|_| holds == Some(true))
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            )
            .set("name_moved", Json::Bool(holds == Some(false)))
            .set("verified", Json::Bool(c.is_verified()))
            .set("verified_words", Json::u64(u64::from(c.verified_words)))
            .set("connected", Json::Bool(conn.is_some()))
            .set("connection", conn.map(Json::u64).unwrap_or(Json::Null))
            .set("node_id", node_id.map(Json::str).unwrap_or(Json::Null))
            .build()
    }

    /// The contact book, with whether each contact is connected right now.
    #[cfg(feature = "mldsa")]
    fn contactlist(&self) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let mgr = self.channels.as_ref();
        Ok(Json::array(
            g.contacts()
                .list()
                .into_iter()
                .map(|c| self.contact_json(c, mgr))
                .collect(),
        ))
    }

    /// Adds a contact under `label`, pinned to the identity of a registered
    /// `name`, of a connected `peer` (its session's proved key), or of an
    /// identity `owner` address.
    #[cfg(feature = "mldsa")]
    fn contactadd(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let label = params
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'label' expected"))?
            .to_string();
        let (owner, name) = if params.get("name").is_some() {
            let name = Self::name_param(params)?;
            let (r, tip) = self
                .node
                .with_chain(|c| (c.utxo.names().get(&name), c.height()));
            let r = r.ok_or_else(|| {
                rpc_error(ERR_NOT_FOUND, &format!("no name {name} is registered"))
            })?;
            // A name just registered can still go to someone else by a
            // reorganization: a contact added then stayed bound to whoever
            // held it at that moment (campaign 10, round 4, `tact`).
            let depth = tip.saturating_add(1).saturating_sub(r.height);
            // On regtest, a block is enough: the labs' own pace.
            let wanted = if self.network == Network::Regtest {
                1
            } else {
                NAME_CONTACT_DEPTH
            };
            if depth < wanted {
                return Err(rpc_error(
                    ERR_REQUEST,
                    &format!(
                        "the name {name} was registered {depth} block(s) ago: it can be \
                         added as a contact once {wanted} blocks deep, in a few minutes"
                    ),
                ));
            }
            (r.owner, Some(name))
        } else if let Some(peer) = params.get("peer").and_then(|v| v.as_u64()) {
            let mgr = self.channels()?;
            let owner = mgr
                .peer_owner(peer)
                .ok_or_else(|| rpc_error(ERR_NOT_FOUND, "no channel session with this peer"))?;
            (owner, None)
        } else {
            (self.owner_param(params)?, None)
        };
        let (_, us) = self.wallet_identity()?;
        if owner == us {
            return Err(rpc_error(ERR_PARAMS, "this is this wallet's own identity"));
        }
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let added = g
            .contacts_mut()
            .add(&label, owner, name)
            .cloned()
            .map_err(|e| {
                rpc_error(
                    ERR_PARAMS,
                    match e {
                        crate::contacts::ContactError::EmptyLabel => "the name is empty",
                        crate::contacts::ContactError::LabelTaken => {
                            "another contact already has this name"
                        }
                        crate::contacts::ContactError::Imitation => {
                            "this name is written with characters that imitate letters"
                        }
                        crate::contacts::ContactError::Full => "the contact book is full",
                        crate::contacts::ContactError::Unknown => "unknown contact",
                    },
                )
            })?;
        if self.save_wallet(&g).is_err() {
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        Ok(self.contact_json(&added, self.channels.as_ref()))
    }

    #[cfg(feature = "mldsa")]
    fn contactremove(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let owner = self.owner_param(params)?;
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        g.contacts_mut()
            .remove(&owner)
            .map_err(|_| rpc_error(ERR_NOT_FOUND, "unknown contact"))?;
        if self.save_wallet(&g).is_err() {
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        Ok(Json::obj().set("removed", Json::Bool(true)).build())
    }

    /// Gets a contact connected: `connected` if a session with its key is up,
    /// `dialing` if this node knows where it listens and is calling it,
    /// `searching` if it asked its peers where it listens.
    ///
    /// With `check`, nothing new is started, except the call of a contact
    /// whose address a search has just brought: the page asks this every few
    /// seconds after Connect, and says how the call ended — `unreachable`
    /// (with a `reason`) when the contact's onion address did not answer,
    /// `not_found` when no peer knew where it listens. Until 0.5.7 a failed
    /// call was dropped without a word: the page said "Calling this
    /// contact…" for ever.
    #[cfg(feature = "mldsa")]
    fn contactconnect(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels_open()?;
        let owner = self.owner_param(params)?;
        let check = matches!(params.get("check"), Some(Json::Bool(true)));
        let status = |s: &str| Ok(Json::obj().set("status", Json::str(s)).build());
        if mgr.connection_of_owner(&owner).is_some() {
            calls().remove(&owner);
            return status("connected");
        }
        let now = std::time::Instant::now();
        let state = calls().get(&owner).cloned();
        match state {
            // A call under way: never a second one at the same time.
            Some(Call::Dialing(at)) if now.duration_since(at) < CALL_DIAL_LIMIT => {
                return status("dialing");
            }
            // Connected through Tor; the handshake and the session follow.
            Some(Call::Answered(at)) if now.duration_since(at) < CALL_SESSION_LIMIT => {
                return status("dialing");
            }
            _ => {}
        }
        if check {
            return match state {
                Some(Call::Failed(reason)) => Ok(Json::obj()
                    .set("status", Json::str("unreachable"))
                    .set("reason", Json::str(reason))
                    .build()),
                Some(Call::Answered(_)) | Some(Call::Dialing(_)) => Ok(Json::obj()
                    .set("status", Json::str("unreachable"))
                    .set(
                        "reason",
                        Json::str("the contact's wallet did not open a session"),
                    )
                    .build()),
                Some(Call::Searching(at)) => match self.node.reach_of(&owner) {
                    // The answer of a peer has come: call now, without
                    // waiting for the holder to press again.
                    Some(target) => {
                        self.start_call(owner, target);
                        status("dialing")
                    }
                    None if now.duration_since(at) < CALL_SEARCH_LIMIT => status("searching"),
                    None => status("not_found"),
                },
                None => status("idle"),
            };
        }
        match self.node.reach_of(&owner) {
            Some(target) => {
                self.start_call(owner, target);
                status("dialing")
            }
            None => {
                let asked = self.node.request_reach(owner);
                if asked == 0 {
                    return Err(rpc_error(
                        ERR_REQUEST,
                        "no connected peer can say where this contact listens",
                    ));
                }
                calls().insert(owner, Call::Searching(now));
                status("searching")
            }
        }
    }

    /// Calls `owner` where it said it listens, on a thread of its own, and
    /// keeps how the call ended for [`Self::contactconnect`].
    #[cfg(feature = "mldsa")]
    fn start_call(&self, owner: Hash256, target: crate::wire::ReachTarget) {
        calls().insert(owner, Call::Dialing(std::time::Instant::now()));
        let node = self.node.clone();
        std::thread::spawn(move || {
            let end = match node.dial_reach(&target) {
                Ok(_) => Call::Answered(std::time::Instant::now()),
                Err(e) => Call::Failed(e.to_string()),
            };
            calls().insert(owner, end);
        });
    }

    /// The protocol version of connection `peer`.
    #[cfg(feature = "mldsa")]
    fn peer_version(&self, peer: u64) -> u32 {
        self.node
            .peer_list()
            .into_iter()
            .find(|p| p.id == peer)
            .map(|p| p.version)
            .unwrap_or(0)
    }

    /// Starts the word verification of a connected contact (or peer):
    /// `words` 4 (default) or 6.
    #[cfg(feature = "mldsa")]
    fn contactverify(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels_open()?;
        let owner = self.owner_param(params)?;
        let count = match params.get("words") {
            None | Some(Json::Null) => crate::channel::verify::WORDS_DEFAULT,
            Some(v) => {
                v.as_u64()
                    .filter(|n| *n == 4 || *n == 6)
                    .ok_or_else(|| rpc_error(ERR_PARAMS, "words: 4 or 6"))? as u8
            }
        };
        let peer = mgr.connection_of_owner(&owner).ok_or_else(|| {
            rpc_error(
                ERR_REQUEST,
                "this contact is not connected: connect it first (contactconnect)",
            )
        })?;
        if !crate::net::reads_names(self.peer_version(peer)) {
            return Err(rpc_error(
                ERR_REQUEST,
                "this peer runs a version that cannot verify contacts",
            ));
        }
        mgr.start_verification(peer, count)
            .map_err(|e| rpc_error(ERR_REQUEST, &e))?;
        Ok(Json::obj()
            .set("status", Json::str("started"))
            .set("connection", Json::u64(peer))
            .build())
    }

    /// The verifications under way or ready, with their words in `lang`
    /// (`en`, `fr` or `ja`; English by default).
    #[cfg(feature = "mldsa")]
    fn verifications(&self, params: &Json) -> Result<Json, Json> {
        use crate::channel::verify::{self, State};
        let mgr = self.channels()?;
        let lang = params
            .get("lang")
            .and_then(|v| v.as_str())
            .and_then(verify::Language::from_code)
            .unwrap_or(verify::Language::English);
        let book = self
            .wallet
            .as_ref()
            .and_then(|w| w.lock().ok().map(|g| g.contacts().clone()))
            .unwrap_or_default();
        let v: Vec<Json> = mgr
            .verifications()
            .into_iter()
            .map(|(peer, owner, state)| {
                let (status, count, initiator, words) = match &state {
                    State::Committed { count, .. } => ("waiting", *count, Some(true), None),
                    State::Answered { count, .. } => ("waiting", *count, Some(false), None),
                    State::Ready {
                        count,
                        initiator,
                        indices,
                        ..
                    } => (
                        "ready",
                        *count,
                        Some(*initiator),
                        Some(verify::words(indices, lang)),
                    ),
                    State::Failed => ("failed", 0, None, None),
                };
                let contact = book.get(&owner);
                Json::obj()
                    .set("connection", Json::u64(peer))
                    .set("owner", Json::str(owner.to_hex()))
                    .set("owner_address", Json::str(self.identity_address(&owner)))
                    .set(
                        "label",
                        contact
                            .map(|c| Json::str(c.label.clone()))
                            .unwrap_or(Json::Null),
                    )
                    .set("status", Json::str(status))
                    .set("words_count", Json::u64(u64::from(count)))
                    .set("initiator", initiator.map(Json::Bool).unwrap_or(Json::Null))
                    .set(
                        "words",
                        words
                            .map(|w| Json::array(w.into_iter().map(Json::str).collect()))
                            .unwrap_or(Json::Null),
                    )
                    .set("lang", Json::str(lang.code()))
                    .build()
            })
            .collect();
        Ok(Json::array(v))
    }

    /// The holder read the words of the verification on `connection`:
    /// `matched` or not. A match marks the contact verified, adding it under
    /// `label` first if it was not in the book; a mismatch refuses any other
    /// verification on that connection.
    ///
    /// A match also answers the channel this person was asking for: the
    /// request whose `id` (from `channelasks`) is given as `ask`, the one the
    /// holder had on screen, and no other. `opening` then says `answered`, or
    /// `too_late` when they have to ask again, and is null when they asked
    /// for none. If they ask for another one than that, or for one where the
    /// holder saw none, nothing is saved and it is refused: what would open
    /// is not what was read. A mismatch refuses the request, whichever it is.
    #[cfg(feature = "mldsa")]
    fn contactconfirm(&self, params: &Json) -> Result<Json, Json> {
        use crate::channel::verify::State;
        let mgr = self.channels()?;
        let w = self.require_wallet()?;
        let peer = params
            .get("connection")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'connection' expected"))?;
        let matched = match params.get("matched") {
            Some(Json::Bool(b)) => *b,
            _ => return Err(rpc_error(ERR_PARAMS, "parameter 'matched': true or false")),
        };
        let Some(State::Ready { count, indices, .. }) = mgr.verification(peer) else {
            return Err(rpc_error(
                ERR_REQUEST,
                "no words to confirm on this connection",
            ));
        };
        let owner = mgr
            .peer_owner(peer)
            .ok_or_else(|| rpc_error(ERR_REQUEST, "the session ended"))?;
        if !matched {
            mgr.conclude_verification(peer, false);
            // Whoever is there is not who they say: no channel with them.
            mgr.refuse_ask(peer);
            return Ok(Json::obj().set("verified", Json::Bool(false)).build());
        }
        // "The words match" holds for the words and the identity the holder saw,
        // not for whatever the connection carries at the moment of the
        // click: a new session on the same connection, between the reading
        // and the click, could otherwise be marked verified under the name
        // typed for someone else (red-team campaign 8).
        let lang = params
            .get("lang")
            .and_then(|v| v.as_str())
            .and_then(crate::channel::verify::Language::from_code)
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'lang' expected"))?;
        let seen = params
            .get("seen")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'seen' expected"))?;
        let shown = format!(
            "{peer}:ready:{}",
            crate::channel::verify::words(&indices, lang).join(" ")
        );
        let owner_seen = params.get("owner").and_then(|v| v.as_str()).unwrap_or("");
        if seen != shown || owner_seen != owner.to_hex() {
            return Err(rpc_error(
                ERR_REQUEST,
                "the words on this connection changed: read the new words aloud first",
            ));
        }
        let ask = match params.get("ask") {
            None | Some(Json::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "parameter 'ask': the id of a request, from channelasks",
                )
            })?),
        };
        if mgr.asks_another(&owner, ask) {
            return Err(rpc_error(
                ERR_REQUEST,
                "this person asks for a channel you have not read: look at it (channelasks), \
                 then answer with its id as 'ask'",
            ));
        }
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        if g.contacts().get(&owner).is_none() {
            let label = params
                .get("label")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    rpc_error(
                        ERR_PARAMS,
                        "this peer is not a contact yet: give it a 'label'",
                    )
                })?;
            g.contacts_mut()
                .add(label, owner, None)
                .map_err(|_| rpc_error(ERR_PARAMS, "this name cannot be used"))?;
        }
        g.contacts_mut()
            .mark_verified(&owner, count)
            .map_err(|_| rpc_error(ERR_INTERNAL, "contact vanished"))?;
        if self.save_wallet(&g).is_err() {
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        mgr.conclude_verification(peer, true);
        let c = g.contacts().get(&owner).cloned().expect("just added");
        // The channel this person was asking for, if any, is answered now:
        // with the wallet let go of, since the answer draws an address.
        drop(g);
        let opening = match mgr.answer_ask(&owner, ask) {
            None => Json::Null,
            Some(true) => Json::str("answered"),
            Some(false) => Json::str("too_late"),
        };
        let mut answer = self.contact_json(&c, Some(mgr));
        if let Json::Object(entries) = &mut answer {
            entries.insert("opening".to_string(), opening);
        }
        Ok(answer)
    }

    /// The channels asked for by people this wallet does not know: who, how
    /// much they would set aside, whether their words are there to compare
    /// (`verifications`), and whether confirming them now is still in time
    /// to answer this request. Nothing opens without that.
    #[cfg(feature = "mldsa")]
    fn channelasks(&self) -> Result<Json, Json> {
        let mgr = self.channels()?;
        let asks = mgr.asks();
        let book = self
            .wallet
            .as_ref()
            .and_then(|w| w.lock().ok().map(|g| g.contacts().clone()))
            .unwrap_or_default();
        let reserve = opening_reserve(
            crate::channel::terms(self.network).default_delay,
            mgr.takes_sealed(self.node.height()),
        );
        Ok(Json::array(
            asks.into_iter()
                .map(|a| {
                    let contact = book.get(&a.owner);
                    Json::obj()
                        .set("id", Json::u64(a.id))
                        .set("connection", Json::u64(a.connection))
                        .set("owner", Json::str(a.owner.to_hex()))
                        .set("owner_address", Json::str(self.identity_address(&a.owner)))
                        .set(
                            "label",
                            contact
                                .map(|c| Json::str(c.label.clone()))
                                .unwrap_or(Json::Null),
                        )
                        .set("capacity", Json::u64(a.capacity))
                        .set("delay_blocks", Json::u64(u64::from(a.delay)))
                        // What they could pay with it, as the wallet page
                        // shows a channel.
                        .set("sendable", Json::u64(a.capacity.saturating_sub(reserve)))
                        .set(
                            "words",
                            Json::Bool(matches!(
                                mgr.verification(a.connection),
                                Some(crate::channel::verify::State::Ready { .. })
                            )),
                        )
                        .set("in_time", Json::Bool(a.in_time))
                        .build()
                })
                .collect(),
        ))
    }

    /// The holder does not want the channel asked for on `connection`. The
    /// other side is told nothing: their request lapses.
    #[cfg(feature = "mldsa")]
    fn channelrefuse(&self, params: &Json) -> Result<Json, Json> {
        let mgr = self.channels()?;
        let connection = params
            .get("connection")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'connection' expected"))?;
        Ok(Json::obj()
            .set("refused", Json::Bool(mgr.refuse_ask(connection)))
            .build())
    }

    /// The methods that sign and send funds, on chain or in a channel.
    fn moves_funds(method: &str) -> bool {
        matches!(
            method,
            "sendtoaddress"
                | "sendmany"
                | "bumpfee"
                | "consolidate"
                | "channelopen"
                | "channelpay"
                | "channelsplice"
                | "channelclose"
                | "nameregister"
                | "identitysweep"
        )
    }

    fn dispatch(
        &self,
        method: &str,
        params: &Json,
        client: Option<std::net::IpAddr>,
    ) -> Result<Json, Json> {
        // What moves funds is refused once a shutdown is asked for, and runs
        // under a hold the shutdown waits for before writing the pool and the
        // wallet: a send answered "accepted" is never lost by the shutdown.
        // The wallet page goes through here too.
        let _sending = if Self::moves_funds(method) {
            Some(crate::shutdown::begin_send().ok_or_else(|| {
                rpc_error(
                    ERR_REQUEST,
                    "the node is shutting down: nothing new is sent. Send again once it has restarted",
                )
            })?)
        } else {
            None
        };
        match method {
            "getinfo" => Ok(self.getinfo()),
            "channelstatus" => Ok(self.channelstatus()),
            "sealinfo" => Ok(self.sealinfo()),
            "getutxocommitment" => Ok(self.getutxocommitment()),
            "getblock" => {
                let r = self.getblock(params, true);
                // Read whole, a body is charged as an answer of its size:
                // four megabytes read for a reply without signatures cost
                // one call (campaign 10, round 3).
                if let Ok(b) = &r {
                    let read = b.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                    self.charge_answer(client, read as usize);
                }
                r
            }
            "getblockheader" => self.getblock(params, false),
            "gettransaction" => self.gettransaction(params, client),
            "getmempool" => Ok(self.getmempool()),
            "getpeers" => Ok(self.getpeers()),
            "getemission" => self.getemission(params),
            "getpow" => Ok(self.getpow()),
            "getsecurity" => Ok(Self::getsecurity()),
            "getsupply" => Ok(self.getsupply()),
            "listmethods" => Ok(Json::array(
                Self::methods()
                    .into_iter()
                    .map(|(n, d)| {
                        Json::obj()
                            .set("name", Json::str(n))
                            .set("description", Json::str(d))
                            .build()
                    })
                    .collect(),
            )),
            "getbalance" => self.getbalance(),
            "getnewaddress" => self.getnewaddress(),
            "sendtoaddress" => self.sendtoaddress(params),
            "sendmany" => self.sendmany(params),
            "holdpayment" => self.holdpayment(params),
            "listheldpayments" => self.listheldpayments(),
            "cancelheldpayment" => self.cancelheldpayment(params),
            "bumpfee" => self.bumpfee(params),
            "consolidate" => self.consolidate(params),
            "getwalletinfo" => self.getwalletinfo(),
            "checkbackup" => self.checkbackup(params, std::time::Instant::now()),
            "listaddresses" => self.listaddresses(),
            "setaddresslabel" => self.setaddresslabel(params),
            "addressbooklist" => self.addressbooklist(),
            "addressbookadd" => self.addressbookadd(params),
            "addressbookupdate" => self.addressbookupdate(params),
            "addressbookremove" => self.addressbookremove(params),
            "listtransactions" => self.listtransactions(params),
            "estimatefee" => self.estimatefee(params),
            "preparesend" => self.preparesend(params),
            "getsyncstatus" => Ok(self.getsyncstatus()),
            "getmining" => Ok(self.getmining()),
            "getnetworkhashrate" => Ok(self.getnetworkhashrate()),
            "setmining" => self.setmining(params),
            "setreachable" => self.setreachable(params),
            "settor" => self.settor(params),
            "stop" => self.stop(),
            "search" => self.search(params, client),
            "getaddress" => self.getaddress(params, client),
            "getamount" => self.getamount(params, client),
            #[cfg(feature = "mldsa")]
            "channelopen" => self.channelopen(params),
            #[cfg(feature = "mldsa")]
            "channelpay" => self.channelpay(params),
            #[cfg(feature = "mldsa")]
            "channelsplice" => self.channelsplice(params),
            #[cfg(feature = "mldsa")]
            "channelclose" => self.channelclose(params),
            #[cfg(feature = "mldsa")]
            "channellist" => self.channellist(),
            #[cfg(feature = "mldsa")]
            "channelinfo" => self.channelinfo(params),
            #[cfg(feature = "mldsa")]
            "channelhistory" => self.channelhistory(params),
            #[cfg(feature = "mldsa")]
            "channelarchive" => self.channelarchive(),
            #[cfg(feature = "mldsa")]
            "channelidentity" => self.channelidentity(),
            #[cfg(feature = "mldsa")]
            "nameregister" => self.nameregister(params),
            #[cfg(feature = "mldsa")]
            "identitysweep" => self.identitysweep(params),
            #[cfg(feature = "mldsa")]
            "namelist" => self.namelist(),
            #[cfg(feature = "mldsa")]
            "contactlist" => self.contactlist(),
            #[cfg(feature = "mldsa")]
            "contactadd" => self.contactadd(params),
            #[cfg(feature = "mldsa")]
            "contactremove" => self.contactremove(params),
            #[cfg(feature = "mldsa")]
            "contactconnect" => self.contactconnect(params),
            #[cfg(feature = "mldsa")]
            "contactverify" => self.contactverify(params),
            #[cfg(feature = "mldsa")]
            "verifications" => self.verifications(params),
            #[cfg(feature = "mldsa")]
            "contactconfirm" => self.contactconfirm(params),
            #[cfg(feature = "mldsa")]
            "channelasks" => self.channelasks(),
            #[cfg(feature = "mldsa")]
            "channelrefuse" => self.channelrefuse(params),
            "namecheck" => self.namecheck(params),
            "namelookup" => self.namelookup(params),
            // A public explorer does not say back what a visitor sent: its
            // answer, quoted or pasted into an assistant, would carry any text
            // at all under the explorer's name (campaign 14, RT1-4).
            _ if self.scans.is_some() => {
                Err(rpc_error(ERR_METHOD, "unknown method. Try listmethods."))
            }
            other => Err(rpc_error(
                ERR_METHOD,
                &format!("unknown method: {other}. Try listmethods."),
            )),
        }
    }

    // -----------------------------------------------------------------------
    // Read
    // -----------------------------------------------------------------------

    /// Where the network stands with respect to the activation of policy
    /// outputs, and so of channels: the height, the tip, whether the tip has
    /// reached it ([`crate::policy::reached`]), and how many blocks and
    /// seconds, at the target spacing, are left. On a network where the rule
    /// never opens, the height, blocks and seconds are `null`.
    ///
    /// The field names are an interface: the wallet page reads them.
    fn channelstatus(&self) -> Json {
        let tip = self.node.height();
        let st = crate::policy::status(self.network, tip);
        let opt = |v: Option<u64>| v.map(Json::u64).unwrap_or(Json::Null);
        Json::obj()
            .set("network", Json::str(format!("{:?}", self.network)))
            .set("activation_height", opt(st.activation_height))
            .set("tip", Json::u64(st.tip))
            .set("active", Json::Bool(st.active))
            .set("blocks_remaining", opt(st.blocks_remaining))
            .set("eta_seconds", opt(st.eta_seconds()))
            .build()
    }

    /// What this node keeps of the sealed channels of the network, for
    /// scripts ([`crate::seals`]). All zeros where it keeps none.
    fn sealinfo(&self) -> Json {
        let info = self.node.seal_info();
        let state = info.map(|i| i.state);
        let of = |f: fn(&crate::seals::desk::State) -> u64| Json::u64(state.as_ref().map_or(0, f));
        let last = info.and_then(|i| i.last_write);
        Json::obj()
            .set("keeps_seals", Json::Bool(info.is_some()))
            .set("channels", of(|s| s.channels as u64))
            .set("limit", of(|s| s.limit as u64))
            .set("file_bytes", Json::u64(info.map_or(0, |i| i.file_bytes)))
            .set("last_write", last.map(Json::u64).unwrap_or(Json::Null))
            .set("peers", of(|s| s.peers as u64))
            .set("queued", of(|s| s.queued as u64))
            .set("waiting_for_a_block", of(|s| s.waiting as u64))
            .set("tables_read", of(|s| s.tables_read as u64))
            .set("tables_being_read", of(|s| s.tables_going as u64))
            .set("heard", of(|s| s.counts.heard))
            .set("dropped", of(|s| s.counts.dropped))
            .set("checked", of(|s| s.counts.checked))
            .set("accepted", of(|s| s.counts.accepted))
            .set("false", of(|s| s.counts.false_ones))
            .set("hashes", of(|s| s.counts.steps))
            .set("sent", of(|s| s.counts.sent))
            .set("pages_told", of(|s| s.counts.pages_told))
            .set("pages_read", of(|s| s.counts.pages_read))
            .set("repaired", of(|s| s.counts.repaired))
            .set("penalties", Json::u64(info.map_or(0, |i| i.penalties)))
            .build()
    }

    fn getinfo(&self) -> Json {
        use std::sync::atomic::Ordering;
        let (height, tip, work, known, issued, utxo, bits, network) = self.node.with_chain(|c| {
            (
                c.height(),
                c.tip_id().to_hex(),
                c.total_work().bits(),
                c.known_blocks(),
                c.total_issued(),
                c.utxo.len(),
                c.tip().bits,
                c.network,
            )
        });
        let s = &self.node.stats;
        // The maturity of a reward created at the next block, and the height
        // from which rewards mature in the longer delay (0.6.0).
        let maturity_now = crate::consensus::coinbase_maturity_at(network, height + 1);
        let maturity_from = crate::consensus::maturity_activation(network);

        Json::obj()
            // The version of the program that answers. Same reason as the two
            // constants further down: a page that hard-coded it would lie at
            // the very next release. And without it, whoever holds a binary six
            // months later has no way of knowing what they are running - the
            // trusted comment of the signature carries the version, but it is
            // attached to the checksum file, not to the program.
            .set("version", Json::str(env!("CARGO_PKG_VERSION")))
            .set(
                "configured_bootstrap",
                Json::u64(self.configured_bootstrap as u64),
            )
            .set("network", Json::str(format!("{:?}", self.network)))
            .set("height", Json::u64(height))
            .set("tip", Json::str(tip))
            .set("cumulative_work_bits", Json::u64(work as u64))
            .set("known_blocks", Json::u64(known as u64))
            .set("difficulty_bits", Json::str(format!("{bits:#010x}")))
            .set("issued", amount_json(issued))
            .set("utxo_total", Json::u64(utxo as u64))
            .set("peers", Json::u64(self.node.peer_count() as u64))
            .set("mempool", Json::u64(self.node.mempool_len() as u64))
            .set("wallet_enabled", Json::Bool(self.wallet.is_some()))
            // --- Reachability: the setting, and the real state of the port
            //     opening.
            //
            // We never claim "reachable" - we cannot prove it from here. We
            // return the wanted setting, and what the router answered as a
            // short code: `open NAT-PMP`, `open UPnP`, `failed`, or empty when
            // nothing was asked. Never the public address.
            .set(
                "reachable",
                Json::Bool(self.reachable.load(std::sync::atomic::Ordering::SeqCst)),
            )
            .set("reachable_session", Json::Bool(self.reachable_session))
            // Tor: wanted (from the next launch), and in use now. The proxy's
            // address is local and says nothing about the owner.
            .set(
                "tor",
                Json::Bool(
                    self.tor
                        .as_ref()
                        .map(|t| t.wanted.load(std::sync::atomic::Ordering::SeqCst))
                        .unwrap_or(false),
                ),
            )
            .set("tor_session", Json::Bool(self.node.proxy().is_some()))
            .set(
                "tor_source",
                Json::str(
                    self.tor
                        .as_ref()
                        .map(|t| t.source.clone())
                        .unwrap_or_default(),
                ),
            )
            .set(
                "tor_bootstrap",
                match self.tor.as_ref().and_then(|t| t.progress.as_ref()) {
                    Some(p) => Json::u64(p.load(std::sync::atomic::Ordering::SeqCst) as u64),
                    None => Json::Null,
                },
            )
            // Counts only: the onion name itself is not returned, since an
            // explorer served in public would tie it to its domain.
            .set("onion", {
                let o = self.node.onion_status();
                Json::obj()
                    .set("service", Json::Bool(o.serving))
                    .set("known", Json::u64(o.known as u64))
                    .set("peers_out", Json::u64(o.outbound as u64))
                    .set("peers_in", Json::u64(o.inbound as u64))
                    // Whether this node's own onion service answers, as a
                    // contact calling it would find: "starting" in the first
                    // minutes after Tor starts or the computer wakes,
                    // "reachable" or "unreachable" after a check. Null when
                    // this node serves no onion.
                    .set(
                        "check",
                        if o.serving {
                            Json::str(o.check.word())
                        } else {
                            Json::Null
                        },
                    )
                    .build()
            })
            .set(
                "port_mapping",
                match &self.router_status {
                    Some(e) => Json::str(e.lock().map(|s| s.clone()).unwrap_or_default()),
                    None => Json::str(String::new()),
                },
            )
            // --- Two protocol constants, returned with the state.
            //
            // An interface that wants to announce *when* a reward will be
            // available needs both: how many blocks to wait, and how long a
            // block lasts. Copying them into the page would freeze them by
            // hand, and so lie the day they changed. The node is the only
            // source entitled to state them.
            .set("coinbase_maturity", Json::u64(maturity_now))
            .set(
                "coinbase_maturity_long",
                Json::u64(crate::consensus::COINBASE_MATURITY_LONG),
            )
            .set(
                "coinbase_maturity_from",
                if maturity_from == u64::MAX {
                    Json::Null
                } else {
                    Json::u64(maturity_from)
                },
            )
            .set("target_interval_seconds", Json::u64(TARGET_BLOCK_SECS))
            // --- The activation of policy outputs, as `channelstatus`
            //     reports it, at the same tip as the rest of this answer, and
            //     the peers that will not follow it.
            .set("policy_activation", {
                let st = crate::policy::status(self.network, height);
                let opt = |v: Option<u64>| v.map(Json::u64).unwrap_or(Json::Null);
                Json::obj()
                    .set("activation_height", opt(st.activation_height))
                    .set("active", Json::Bool(st.active))
                    .set("blocks_remaining", opt(st.blocks_remaining))
                    .set("eta_seconds", opt(st.eta_seconds()))
                    .set(
                        "peers_predating_activation",
                        Json::u64(self.node.peers_predating_activation() as u64),
                    )
                    .build()
            })
            // The terms of a channel, for the same reason: the page checks a
            // capacity and states the fees before an open or a close.
            .set(
                "channel_terms",
                channel_terms(
                    self.network,
                    {
                        #[cfg(feature = "mldsa")]
                        {
                            self.channels.as_ref().map(|m| m.acceptor_min_delay())
                        }
                        #[cfg(not(feature = "mldsa"))]
                        {
                            None
                        }
                    },
                    {
                        #[cfg(feature = "mldsa")]
                        {
                            self.channels
                                .as_ref()
                                .is_some_and(|m| m.takes_sealed(height))
                        }
                        #[cfg(not(feature = "mldsa"))]
                        {
                            false
                        }
                    },
                ),
            )
            .set(
                "network_stats",
                Json::obj()
                    .set(
                        "blocks_received",
                        Json::u64(s.blocks_received.load(Ordering::Relaxed)),
                    )
                    .set(
                        "blocks_accepted",
                        Json::u64(s.blocks_accepted.load(Ordering::Relaxed)),
                    )
                    .set(
                        "compacts_received",
                        Json::u64(s.compacts_received.load(Ordering::Relaxed)),
                    )
                    .set(
                        "compacts_without_round_trip",
                        Json::u64(s.compacts_without_round_trip.load(Ordering::Relaxed)),
                    )
                    .set(
                        "txs_received",
                        Json::u64(s.txs_received.load(Ordering::Relaxed)),
                    )
                    .set(
                        "peers_banned",
                        Json::u64(s.peers_banned.load(Ordering::Relaxed)),
                    )
                    .set(
                        "inbound_evicted",
                        Json::u64(s.inbound_evicted.load(Ordering::Relaxed)),
                    )
                    .set(
                        "getdata_throttled",
                        Json::u64(s.getdata_throttled.load(Ordering::Relaxed)),
                    )
                    .set(
                        "deep_forks_ignored",
                        Json::u64(s.deep_forks_ignored.load(Ordering::Relaxed)),
                    )
                    .build(),
            )
            // Blocks from two peers or more refused for lying in this
            // computer's future, within the hour: its clock is probably late,
            // by at least this many seconds. Null without such a sign.
            // The rule that a block comes strictly after its parent: from which
            // height, and whether the next block is under it. Lets an operator
            // check, before the height, that every node runs a release that
            // knows it.
            .set("block_time_rule", {
                let from = crate::validate::strict_time_activation(self.network);
                Json::obj()
                    .set(
                        "activation_height",
                        if from == u64::MAX {
                            Json::Null
                        } else {
                            Json::u64(from)
                        },
                    )
                    .set(
                        "active",
                        Json::Bool(crate::validate::strict_time_at(self.network, height + 1)),
                    )
                    .set(
                        "last_anchor_height",
                        Json::u64(crate::validate::last_anchor_height(self.network)),
                    )
                    .build()
            })
            // The penalty of a channel that needs no signature: the same
            // answers, for the same reason, how many blocks remain, and how
            // many of the peers connected now do not know it. `null` where no
            // height is set.
            .set("forfeit_rule", {
                let from = crate::forfeit::may_appear_on(self.network)
                    .then(|| crate::forfeit::activation_height(self.network));
                let active = crate::forfeit::is_active(self.network, height + 1);
                let left = from.map(|h| if active { 0 } else { h - height });
                let opt = |v: Option<u64>| v.map(Json::u64).unwrap_or(Json::Null);
                Json::obj()
                    .set("activation_height", opt(from))
                    .set("active", Json::Bool(active))
                    .set("blocks_remaining", opt(left))
                    .set(
                        "peers_predating_activation",
                        Json::u64(self.node.peers_predating_forfeit() as u64),
                    )
                    .build()
            })
            // A chain with more work than ours that this program refuses:
            // from which block, how high its work is proven, how many of the
            // peers we called show it, why the first block was refused, and
            // whether all that means that this program is too old for the
            // network. Null while there is none. See `refused`.
            .set(
                "refused_chain",
                match self.node.refused_chain() {
                    Some(r) => Json::obj()
                        .set("first_height", Json::u64(r.first_height))
                        .set("height", Json::u64(r.height))
                        .set("peers", Json::u64(r.sources as u64))
                        .set("reason", Json::str(r.reason))
                        .set("too_old", Json::Bool(r.too_old))
                        .build(),
                    None => Json::Null,
                },
            )
            .set(
                "clock_behind_seconds",
                crate::net::clock_behind()
                    .map(Json::u64)
                    .unwrap_or(Json::Null),
            )
            .build()
    }

    /// Commitment on the state of the currency at the tip: the **state
    /// commitment** (the one you copy to adopt a snapshot - MuHash and total
    /// issued bound together, see [`q21_core::state::state_commitment`]), the
    /// MuHash alone, the number of outputs and the total in circulation.
    ///
    /// This is a call made on demand, when you want to compare two nodes or
    /// check a snapshot, not a value refreshed in a loop. `getinfo` therefore
    /// stays light.
    fn getutxocommitment(&self) -> Json {
        // --- Computed once per tip (red-team campaign 6, O1).
        //
        // The MuHash digest ends in a 3072-bit modular inverse, some thirty
        // milliseconds, computed under the node's global lock: a public
        // explorer answered a hundred of them per batch request to anyone,
        // and a few such requests held block relay up for tens of seconds.
        // The commitment only changes with the tip: it is kept with the tip
        // it belongs to, and computed again only when the tip moves.
        //
        // The cache lock is held through the computation: callers that come
        // in while the tip moves wait for the one computation, rather than
        // each making its own (red-team campaign 6, O1c). And the digest is
        // computed once, the state commitment derived from it.
        static CACHE: Mutex<Option<(Hash256, Json)>> = Mutex::new(None);
        let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let tip_now = self.node.with_chain(|c| c.tip_id());
        if let Some((tip, json)) = cache.as_ref() {
            if *tip == tip_now {
                return json.clone();
            }
        }
        let (tip_id, height, tip, entries, issued, muhash) = self.node.with_chain(|c| {
            (
                c.tip_id(),
                c.height(),
                c.tip_id().to_hex(),
                c.utxo_count(),
                c.total_issued(),
                c.utxo_commitment(),
            )
        });
        let commitment = crate::state::state_commitment(muhash, issued.units()).to_hex();
        let muhash = muhash.to_hex();
        let json = Json::obj()
            .set("height", Json::u64(height))
            .set("tip", Json::str(tip))
            .set("inputs", Json::u64(entries as u64))
            .set("total", amount_json(issued))
            .set("commitment", Json::str(commitment))
            .set("muhash", Json::str(muhash))
            .build();
        *cache = Some((tip_id, json.clone()));
        json
    }

    /// Answers `active: false` for a block no longer on the main chain.
    ///
    /// # The defect this closes
    ///
    /// A block a reorganization left aside was shown by its id like any
    /// other, with confirmations counted from its height: a payment it
    /// carried, undone since, read as confirmed thirty times on the explorer
    /// (red-team campaign 9). And a side branch's transactions are never
    /// validated, only its shape and its work.
    fn getblock(&self, params: &Json, full: bool) -> Result<Json, Json> {
        // A height or an id given and unreadable is refused: the tip is the
        // answer to no parameter at all, never to a wrong one.
        let height = opt_u64_param(params, "height", "a block height, an integer of 0 or more")?;
        let id = match params.get("id") {
            None | Some(Json::Null) => None,
            Some(v) => Some(v.as_str().and_then(Hash256::from_hex).ok_or_else(|| {
                rpc_error(ERR_PARAMS, "parameter 'id': a block id, 64 hex characters")
            })?),
        };
        // A header alone is read from the index, never from the body: a
        // five-hundred-byte answer read four megabytes (campaign 10).
        if !full {
            let header = self.node.with_chain(|c| {
                let id = if let Some(h) = height {
                    c.active_at(h)
                } else if let Some(id) = id {
                    Some(id)
                } else {
                    Some(c.tip_id())
                }?;
                let h = c.header_of(&id)?;
                Some((h, c.active_at(h.height) == Some(id)))
            });
            return match header {
                Some((h, active)) => Ok(with_active(header_json(&h), active)),
                None => Err(rpc_error(ERR_NOT_FOUND, "block not found")),
            };
        }
        let block = self.node.with_chain(|c| {
            let b = if let Some(h) = height {
                c.block_at(h)
            } else if let Some(id) = id {
                c.block_by_id(&id)
            } else {
                // Without a parameter: the tip block.
                c.block_at(c.height())
            };
            b.map(|b| {
                let active = c.active_at(b.header.height) == Some(b.header.block_id());
                (b, active)
            })
        });

        match block {
            Some((b, active)) if full => Ok(with_active(block_json(&b, self.network), active)),
            Some((b, active)) => Ok(with_active(header_json(&b.header), active)),
            None => Err(rpc_error(ERR_NOT_FOUND, "block not found")),
        }
    }

    fn gettransaction(
        &self,
        params: &Json,
        client: Option<std::net::IpAddr>,
    ) -> Result<Json, Json> {
        let txid = params
            .get("txid")
            .and_then(|v| v.as_str())
            .and_then(Hash256::from_hex)
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'txid' expected, in hexadecimal"))?;

        // The mempool first: that is where someone who has just sent looks.
        if let Some(t) = self.node.with_mempool(|m| m.get(&txid).cloned()) {
            return Ok(Json::obj()
                .set("confirmed", Json::Bool(false))
                .set("transaction", tx_json(&t, self.network))
                .set_all(self.fee_fields(&t, client))
                .build());
        }

        // The index, if there is one: a table read rather than a scan.
        // The transaction found there must be the one asked for: an index not
        // yet past a reorganization places one of an abandoned block where
        // the new block holds another (red-team campaign 15).
        if let Some((height, rank)) = self.locate_transaction(&txid) {
            let found = self.node.with_chain(|c| {
                let b = c.block_at(height)?;
                let t = b.transactions.get(rank as usize)?.clone();
                Some((t, b.header.block_id(), b.encode().len()))
            });
            if let Some((t, block, read)) = found {
                // The whole block was read for one transaction: charged by
                // its size, as `getblock` is (campaign 10, round 4).
                self.charge_answer(client, read);
                // Another one is looked for below, as without an index.
                if t.txid() == txid {
                    return Ok(Json::obj()
                        .set("confirmed", Json::Bool(true))
                        .set("height", Json::u64(height))
                        .set("block", Json::str(block.to_hex()))
                        .set("transaction", tx_json(&t, self.network))
                        .set_all(self.fee_fields(&t, client))
                        .build());
                }
            }
        }

        // An index up to date with the tip, over the whole window a scan
        // would read, has answered: the transaction is in none of these
        // blocks, and reading them again would only spend the search budget
        // all visitors share (red-team campaign 9).
        if self.index_covers_the_window() {
            return Err(rpc_error(ERR_NOT_FOUND, "transaction not found"));
        }

        // Otherwise, in the chain. Backward scan: a transaction being looked
        // up is almost always recent. Without an index, we stay honest about
        // the cost - and about the bound.
        self.allow_scan(client)?;
        let mut bottom_reached = false;
        // Block by block, the lock taken for each only, and within the reads
        // of a public answer: see `getamount`.
        let mut reads = self.scan_reads();
        let found = {
            let tip = self.node.with_chain(|c| c.height());
            let mut h = tip as i64;
            let floor = (tip.saturating_sub(MAX_SCANNED_BLOCKS)) as i64;
            let mut found = None;
            while h >= 0 {
                if h < floor {
                    bottom_reached = true;
                    break;
                }
                let block = reads.fetch(&self.node, h as u64);
                if reads.spent() {
                    bottom_reached = true;
                    break;
                }
                if let Some(b) = block {
                    if let Some(t) = b.transactions.iter().find(|t| t.txid() == txid) {
                        found = Some((t.clone(), b.header.height, b.header.block_id()));
                        break;
                    }
                }
                h -= 1;
            }
            found
        };
        self.charge_reads(client, &reads);

        if found.is_none() && bottom_reached {
            return Err(rpc_error(
                ERR_REQUEST,
                &format!(
                    "transaction not found in the last {MAX_SCANNED_BLOCKS} \
                     blocks. This node has no index by identifier: beyond that, \
                     the search is not carried out."
                ),
            ));
        }

        match found {
            Some((t, height, block)) => Ok(Json::obj()
                .set("confirmed", Json::Bool(true))
                .set("height", Json::u64(height))
                .set("block", Json::str(block.to_hex()))
                .set("transaction", tx_json(&t, self.network))
                .set_all(self.fee_fields(&t, client))
                .build()),
            None => Err(rpc_error(ERR_NOT_FOUND, "transaction not found")),
        }
    }

    /// The pool's contents, and its entry price for an ordinary transaction
    /// (`entry_fee_rate`, units per thousand weight units: see
    /// [`crate::mempool::Mempool::entry_fee_rate`]); `null` when nothing can
    /// get in.
    fn getmempool(&self) -> Json {
        let (n, bytes, ids, entry) = self.node.with_mempool(|m| {
            (
                m.len(),
                m.bytes(),
                m.txids(),
                m.entry_fee_rate(crate::mempool::TYPICAL_TX_WEIGHT as usize),
            )
        });
        Json::obj()
            .set("tx_count", Json::u64(n as u64))
            .set("bytes", Json::u64(bytes as u64))
            .set("entry_fee_rate", entry.map_or(Json::Null, Json::u64))
            .set(
                "txids",
                Json::array(
                    ids.iter()
                        .take(200)
                        .map(|h| Json::str(h.to_hex()))
                        .collect(),
                ),
            )
            .build()
    }

    ///
    /// # What a public explorer withholds
    ///
    /// Served to anyone, the list gave every peer's IP address: the home
    /// address of each wallet linked to a public node, and the map an
    /// attacker needs to surround one. A public service (`--rpc-public`)
    /// now returns `null` for the address and for the identities proved by
    /// channel sessions; the rest — counts, heights, versions — stays.
    fn getpeers(&self) -> Json {
        let public = self.scans.is_some();
        let peers = self.node.peer_list();
        // A public explorer gives counts only. Listing each seat, even
        // without its address (its number, its direction, its height, whether
        // it carries channels), told anyone when a seat was taken or freed,
        // and when a wallet joined (red-team campaign 9).
        if public {
            let outbound = peers.iter().filter(|p| p.outbound).count() as u64;
            let inbound = peers.len() as u64 - outbound;
            return Json::obj()
                .set("peer_count", Json::u64(self.node.peer_count() as u64))
                .set("maximum", Json::u64(crate::net::MAX_PEERS as u64))
                .set("outbound", Json::u64(outbound))
                .set("inbound", Json::u64(inbound))
                .set("peers", Json::array(Vec::new()))
                .build();
        }
        // The node id a peer's channel session authenticated, unlike the
        // `channel_id` it advertises.
        let session_of = |_id: u64| -> Json {
            #[cfg(feature = "mldsa")]
            if let Some(n) = self.channels.as_ref().and_then(|m| m.peer_node_id(_id)) {
                return Json::str(n);
            }
            Json::Null
        };
        // The identity address that session proved: what a contact is
        // pinned to (see `crate::contacts`).
        let owner_of = |_id: u64| -> Json {
            #[cfg(feature = "mldsa")]
            if let Some(o) = self.channels.as_ref().and_then(|m| m.peer_owner(_id)) {
                return Json::str(o.to_hex());
            }
            Json::Null
        };
        Json::obj()
            .set("peer_count", Json::u64(self.node.peer_count() as u64))
            .set("maximum", Json::u64(crate::net::MAX_PEERS as u64))
            .set(
                "peers",
                Json::array(
                    peers
                        .into_iter()
                        .map(|p| {
                            // `id` is the stable value channelopen expects; it
                            // reaches send_channel unchanged.
                            Json::obj()
                                .set("id", Json::u64(p.id))
                                .set(
                                    "address",
                                    if public {
                                        Json::Null
                                    } else {
                                        Json::str(p.address)
                                    },
                                )
                                .set("outbound", Json::Bool(p.outbound))
                                .set("handshake_complete", Json::Bool(p.handshake_complete))
                                .set("supports_channels", Json::Bool(p.supports_channels))
                                .set("height", Json::u64(p.height))
                                .set("protocol_version", Json::u64(u64::from(p.version)))
                                .set("follows_activation", Json::Bool(p.follows_activation))
                                .set(
                                    "channel_session",
                                    if public { Json::Null } else { session_of(p.id) },
                                )
                                .set(
                                    "channel_owner",
                                    if public { Json::Null } else { owner_of(p.id) },
                                )
                                .build()
                        })
                        .collect(),
                ),
            )
            .build()
    }

    fn getemission(&self, params: &Json) -> Result<Json, Json> {
        let height =
            match opt_u64_param(params, "height", "a block height, an integer of 0 or more")? {
                Some(h) => h,
                None => self.node.with_chain(|c| c.height()),
            };
        let cumulative = emission::total_supply_at(height);
        Ok(Json::obj()
            .set("height", Json::u64(height))
            .set("approx_year", Json::u64(height / BLOCKS_PER_YEAR))
            .set("subsidy", amount_json(emission::block_subsidy(height)))
            .set("cumulative_issued", amount_json(cumulative))
            .set("cap", amount_json(Amount::from_units(MAX_SUPPLY)))
            .set(
                "permille_of_cap",
                // Thousandths, in 128 bits: it multiplied by a hundred
                // thousand in 64, saturated past a tenth of the supply and
                // read a hundred times too high below it (campaign 10).
                Json::u64((u128::from(cumulative.units()) * 1_000 / u128::from(MAX_SUPPLY)) as u64),
            )
            .build())
    }

    fn getpow(&self) -> Json {
        let params = self.node.with_chain(|c| c.pow_params());
        let height = self.node.with_chain(|c| c.height());
        let epoch = memhard::epoch_of(height);
        let n = memhard::table_size(params, epoch);
        let c = memhard::cache_size(params, epoch);
        Json::obj()
            .set(
                "algorithm",
                Json::str("Q21 two-level memory-hard, growing table"),
            )
            .set("epoch", Json::u64(epoch))
            .set("table_elements", Json::u64(n as u64))
            .set("cache_elements", Json::u64(c as u64))
            .set(
                "miner_memory_bytes",
                Json::u64(n as u64 * POW_ELEMENT_SIZE as u64),
            )
            .set(
                "node_memory_bytes",
                Json::u64(c as u64 * POW_ELEMENT_SIZE as u64),
            )
            .set("accesses_per_attempt", Json::u64(POW_K as u64))
            .set("cache_accesses_per_element", Json::u64(POW_J as u64))
            .set("growth_percent", Json::u64(POW_TABLE_GROWTH_PCT))
            .set("blocks_per_epoch", Json::u64(POW_EPOCH_BLOCKS))
            .set(
                "note",
                Json::str(
                    "A node holds the cache (level 1), not the table (level 2). \
                     That is the price of the phase 6 fix: without it, doing \
                     without memory only cost 2.86 x.",
                ),
            )
            .build()
    }

    fn getsupply(&self) -> Json {
        // Computed once per tip, as `getutxocommitment`: the total walks the
        // whole set of outputs under the node's lock, and this call is priced
        // as a light one, without a turn — linear in a set any payer grows
        // (campaign 14, RT1-2). The supply only changes with the tip.
        static CACHE: Mutex<Option<(Hash256, Json)>> = Mutex::new(None);
        let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let tip_now = self.node.with_chain(|c| c.tip_id());
        if let Some((tip, json)) = cache.as_ref() {
            if *tip == tip_now {
                return json.clone();
            }
        }
        let (tip_id, issued, utxo, names, burned, genesis) = self.node.with_chain(|c| {
            // The genesis coin pays a key nobody holds: in the set, never in
            // circulation (campaign 10, `regul`).
            let genesis: u64 = c
                .block_at(0)
                .and_then(|b| b.transactions.first().cloned())
                .map(|t| {
                    let txid = t.txid();
                    (0..t.outputs.len() as u32)
                        .filter_map(|index| c.utxo.get(&crate::tx::OutPoint { txid, index }))
                        .map(|e| e.output.value.units())
                        .sum()
                })
                .unwrap_or(0);
            (
                c.tip_id(),
                c.total_issued(),
                c.utxo.total_value(),
                c.utxo.names().len() as u64,
                c.utxo.names().burned(),
                genesis,
            )
        });
        let json = Json::obj()
            .set("issued", amount_json(issued))
            .set("in_utxo_set", amount_json(utxo))
            // The prices of the names sit in outputs that can never be
            // spent: counted in the set, out of circulation for good.
            .set("burned_by_names", amount_json(Amount::from_units(burned)))
            .set(
                "spendable",
                amount_json(Amount::from_units(
                    utxo.units().saturating_sub(burned).saturating_sub(genesis),
                )),
            )
            .set(
                "genesis_unspendable",
                amount_json(Amount::from_units(genesis)),
            )
            .set("names", Json::u64(names))
            .set("cap", amount_json(Amount::from_units(MAX_SUPPLY)))
            .set("cap_q21", Json::u64(MAX_SUPPLY_COINS))
            .set("under_cap", Json::Bool(issued.units() <= MAX_SUPPLY))
            .build();
        *cache = Some((tip_id, json.clone()));
        json
    }

    /// Exposes the project's position on the 51 % attack, as data.
    ///
    /// An API that only says what is reassuring lies by omission.
    fn getsecurity() -> Json {
        Json::obj()
            .set("full_protection_possible", Json::Bool(false))
            .set(
                "reason",
                Json::str(
                    "Consensus defines the valid chain as the one carrying the most \
                     work. A majority produces more of it than everyone else, by \
                     definition. Refusing its chain would require knowing that it is \
                     them: an identity, hence an authority, hence the end of \
                     permissionlessness. This is a theorem, not an implementation gap.",
                ),
            )
            .set(
                "an_attacker_can",
                Json::array(vec![
                    Json::str("reorganize recent blocks, and so undo its own payments"),
                    Json::str("refuse to include certain transactions"),
                ]),
            )
            .set(
                "an_attacker_cannot",
                Json::array(vec![
                    Json::str("steal a coin it holds no key for"),
                    Json::str("create a single unit beyond the subsidy"),
                    Json::str("raise the cap of 21,000,001"),
                    Json::str("change a rule: its blocks are simply rejected"),
                ]),
            )
            .set(
                "defenses",
                Json::obj()
                    .set("choice_by_cumulative_work", Json::Bool(true))
                    .set("rolling_finality_blocks", Json::u64(MAX_REORG_DEPTH))
                    .set(
                        "rolling_finality_hours",
                        Json::u64(MAX_REORG_DEPTH * TARGET_BLOCK_SECS / 3600),
                    )
                    .set("penalty_from_blocks", Json::u64(REORG_PENALTY_FROM_DEPTH))
                    .set(
                        "penalty_percent_per_block",
                        Json::u64(REORG_PENALTY_PCT_PER_BLOCK),
                    )
                    .set("penalty_cap_percent", Json::u64(REORG_PENALTY_MAX_PCT))
                    .set("uncle_rewards", Json::Bool(false))
                    .set("pow_memory_hard", Json::Bool(true))
                    .build(),
            )
            .set(
                "rolling_finality_cost",
                Json::str(
                    "It does not remove the attack, it changes its nature. A \
                     prolonged network partition produces two chains that will not \
                     reconcile on their own. A silent rewrite is traded for a \
                     visible split.",
                ),
            )
            .build()
    }

    // -----------------------------------------------------------------------
    // Wallet
    // -----------------------------------------------------------------------

    /// Writes the wallet to disk after a modification.
    ///
    /// Silent if no callback is supplied - the case of in-memory tests. In
    /// production the lack of a callback would be a defect, and the launcher
    /// always supplies one.
    /// Saves the wallet after a modification.
    ///
    /// A failure is returned to the caller; modifications that put no key at
    /// stake (a label, a new address) can make do with reporting it, a spend
    /// must stop on it.
    fn save_wallet(&self, w: &Wallet) -> Result<(), String> {
        match &self.on_change {
            Some(f) => f(w),
            None => Ok(()),
        }
    }

    /// Saves the wallet again once a spend is signed, or given up at that
    /// point: the reserved indices are on disk since before the signature,
    /// and are now consumed, or free again.
    ///
    /// For one-time keys only: nothing else moved in between, and these two
    /// states mean something for them alone. For ML-DSA the file would say
    /// the same twice, a quarter of a megabyte each time on a wallet of
    /// forty thousand payments (load tests of 0.6.6).
    fn save_after_signing(&self, w: &Wallet) {
        if !w.scheme().is_one_time() {
            return;
        }
        if let Err(e) = self.save_wallet(w) {
            eprintln!("WARNING: wallet not saved after the send: {e}");
        }
    }

    fn require_wallet(&self) -> Result<&Arc<Mutex<Wallet>>, Json> {
        self.wallet.as_ref().ok_or_else(|| {
            rpc_error(
                ERR_WALLET_DISABLED,
                "wallet methods disabled. They can move funds and must be \
                 requested explicitly at startup.",
            )
        })
    }

    /// Requests a clean shutdown of the node serving this page.
    ///
    /// # The defect this method fixes
    ///
    /// The only way to stop the wallet was Ctrl-C in the black window. On
    /// Windows, a Ctrl-C received during a `.bat` file makes the interpreter
    /// ask its own question - "Terminate batch job (Y/N)?" - to which both
    /// answers close the window. The first user read that as a crash. It was
    /// not one: the write had already happened. But you cannot ask someone to
    /// trust a message that looks like an error.
    ///
    /// An application is closed with a button. This one raises the same flag
    /// as Ctrl-C, the main loop sees it on the next turn, writes what it has
    /// to write and returns: the interpreter then has no question to ask,
    /// since nothing was interrupted.
    ///
    /// # Why it is reserved for wallet mode
    ///
    /// A public node exposes read methods to whoever asks for them. "Stop" is
    /// not one of them. It therefore goes through the same check as the
    /// methods that move funds: the token, and wallet mode requested explicitly
    /// at startup.
    fn stop(&self) -> Result<Json, Json> {
        self.require_wallet()?;
        crate::shutdown::request_shutdown();
        Ok(Json::obj()
            .set("shutdown", Json::Bool(true))
            .set(
                "note",
                Json::str(
                    "shutdown requested: the node writes its state and then exits, \
                     usually in less than a second",
                ),
            )
            .build())
    }

    // -----------------------------------------------------------------------
    // Exploration
    // -----------------------------------------------------------------------

    /// Where this transaction is, without scanning if the index is there.
    /// Is there an index up to date with the tip that also holds the oldest
    /// block a bounded scan would read ([`MAX_SCANNED_BLOCKS`])?
    fn index_covers_the_window(&self) -> bool {
        let Some(index) = &self.index else {
            return false;
        };
        let (height, tip) = self
            .node
            .with_chain(|c| (c.height(), c.active_at(c.height())));
        let floor = height.saturating_sub(MAX_SCANNED_BLOCKS);
        index.lock().is_ok_and(|i| {
            tip.is_some() && i.block_id(height) == tip && i.block_id(floor).is_some()
        })
    }

    fn locate_transaction(&self, txid: &Hash256) -> Option<(u64, u32)> {
        if let Some(index) = &self.index {
            if let Ok(i) = index.lock() {
                if let Some(p) = i.position(txid) {
                    return Some((p.height, p.rank));
                }
            }
        }
        None
    }

    /// Finds an output designated by an outpoint.
    ///
    /// Used to say what a transaction **spent**: an input only carries the
    /// reference of the output it consumes, not its amount or its owner.
    /// Without an index, we do not search: an answer that costs a full scan per
    /// input is not an answer, and the page then simply says it does not know.
    ///
    /// Each block is read once per answer, through `reads`, which also bounds
    /// what a public answer may read: see [`BlockReads`].
    fn resolve_output(
        &self,
        outpoint: &crate::tx::OutPoint,
        reads: &mut BlockReads,
    ) -> Option<crate::tx::TxOut> {
        let (height, rank) = self.locate_transaction(&outpoint.txid)?;
        reads.output(&self.node, height, rank, outpoint)
    }

    /// The block reads one answer may make: unbounded for the owner, bounded
    /// on a public explorer. See [`BlockReads`].
    fn block_reads(&self) -> BlockReads {
        if self.scans.is_some() {
            BlockReads::bounded(PUBLIC_READ_BYTES, PUBLIC_BLOCK_READS)
        } else {
            BlockReads::bounded(usize::MAX, usize::MAX)
        }
    }

    /// The reads of a backward scan over [`MAX_SCANNED_BLOCKS`]: on a public
    /// explorer, bounded in bytes as any answer, the window itself bounding
    /// the count.
    fn scan_reads(&self) -> BlockReads {
        if self.scans.is_some() {
            BlockReads::bounded(PUBLIC_READ_BYTES, MAX_SCANNED_BLOCKS as usize + 1)
        } else {
            BlockReads::bounded(usize::MAX, usize::MAX)
        }
    }

    /// Charges `client` for the blocks an answer read, as for an answer of
    /// that size: see [`ScanBucket::charge_answer`].
    fn charge_reads(&self, client: Option<std::net::IpAddr>, reads: &BlockReads) {
        self.charge_answer(client, reads.bytes);
    }

    /// The amount of each input, the incoming sum, and whether everything is
    /// resolved.
    ///
    /// An input only carries the reference of the output it consumes, not its
    /// amount. We find it through the index - a table read, not a scan. If a
    /// single input escapes the index (no index, or a coin too old for it),
    /// `known` becomes `false`: the fee is not computed on a partial sum, and
    /// the page will say so rather than deliver a wrong figure.
    ///
    /// Returns `(inputs, amount_in, known)`: `inputs` is aligned with the
    /// transaction's inputs, each element carrying `value` when it is known.
    fn resolve_inputs(&self, t: &Transaction, reads: &mut BlockReads) -> (Vec<Json>, u64, bool) {
        let mut inputs = Vec::with_capacity(t.inputs.len());
        let mut amount_in = 0u64;
        let mut known = true;
        for e in &t.inputs {
            if e.prev_out.is_coinbase() {
                inputs.push(Json::obj().set("known", Json::Bool(true)).build());
                continue;
            }
            match self.resolve_output(&e.prev_out, reads) {
                Some(o) => {
                    amount_in = amount_in.saturating_add(o.value.units());
                    inputs.push(
                        Json::obj()
                            .set("value", amount_json(o.value))
                            .set("known", Json::Bool(true))
                            .build(),
                    );
                }
                None => {
                    known = false;
                    inputs.push(Json::obj().set("known", Json::Bool(false)).build());
                }
            }
        }
        (inputs, amount_in, known)
    }

    /// Enriches a confirmed transaction response with the input amounts and
    /// the fee, when they are resolved.
    ///
    /// The fee of a coinbase makes no sense - it *collects* the block's fees,
    /// it pays none - so we do not show it for one.
    fn fee_fields(
        &self,
        t: &Transaction,
        client: Option<std::net::IpAddr>,
    ) -> Vec<(&'static str, Json)> {
        let mut reads = self.block_reads();
        let (inputs, amount_in, known) = self.resolve_inputs(t, &mut reads);
        self.charge_reads(client, &reads);
        let coinbase = t.is_coinbase();
        let amount_out: u64 = t.outputs.iter().map(|o| o.value.units()).sum();
        let fee_known = known && !coinbase;
        vec![
            ("input_amounts", Json::array(inputs)),
            ("fee_known", Json::Bool(fee_known)),
            (
                "amount_in",
                if fee_known {
                    amount_json(Amount::from_units(amount_in))
                } else {
                    Json::Null
                },
            ),
            (
                "fee",
                if fee_known {
                    amount_json(Amount::from_units(amount_in.saturating_sub(amount_out)))
                } else {
                    Json::Null
                },
            ),
        ]
    }

    /// Guesses what it is given, and says where to go.
    ///
    /// An explorer has only one input field. It is up to it to recognize a
    /// height, a block id, a transaction id or an address - not up to the user
    /// to pick from a menu what they already hold in the clipboard.
    fn search(&self, params: &Json, client: Option<std::net::IpAddr>) -> Result<Json, Json> {
        let raw = params
            .get("q")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'q' expected"))?
            .trim()
            .to_string();
        if raw.is_empty() {
            return Err(rpc_error(ERR_PARAMS, "empty search"));
        }
        // Too long to be anything at all: refuse before doing any work.
        if raw.len() > 200 {
            return Err(rpc_error(ERR_PARAMS, "search too long"));
        }
        // What people paste is rarely what the node prints. The wallet shows
        // an address in groups of eight: selected by hand, it arrives with
        // spaces or line breaks. An identifier copied from a list ends with
        // "…". Neither an address, nor an identifier, nor an amount ever
        // contains a space: removing them all loses nothing, and the 0.4.1
        // audit showed that refusing them made the search look broken.
        let q = compact_search(&raw);
        if q.is_empty() {
            return Err(rpc_error(ERR_PARAMS, "empty search"));
        }

        let found = |kind: &str, value: String| {
            Ok(Json::obj()
                .set("kind", Json::str(kind))
                .set("value", Json::str(&value))
                .build())
        };

        // A string of digits: a height.
        if q.chars().all(|c| c.is_ascii_digit()) {
            let h: u64 = q
                .parse()
                .map_err(|_| rpc_error(ERR_PARAMS, "unreadable height"))?;
            let exists = self.node.with_chain(|c| h <= c.height());
            if !exists {
                return Err(rpc_error(
                    ERR_NOT_FOUND,
                    &format!(
                        "no block at height {h}: the chain stops lower. \
                         For an amount, write {h}.0"
                    ),
                ));
            }
            return found("block", h.to_string());
        }

        // An amount: a decimal point or a decimal comma, or the unit written
        // after it. A height is an integer - the separator is enough to remove
        // the ambiguity, with no menu to choose from.
        if let Some(text) = amount_candidate(&q) {
            // Too many decimals is said so; anything else, `12,34,5` read as
            // `12.34.5`, is no amount at all (round 6, `regul`).
            let units = amount_to_units(&text).ok_or_else(|| {
                let decimals = text.split_once('.').map_or(0, |(_, f)| f.len());
                if text.matches('.').count() == 1 && decimals > 8 {
                    rpc_error(ERR_PARAMS, "unreadable amount: at most 8 decimals")
                } else {
                    rpc_error(
                        ERR_PARAMS,
                        "not recognized: type a height, an amount (1.5 or 1,5), an address, \
                         or a block or transaction identifier",
                    )
                }
            })?;
            // Canonical form in Q21: readable in the URL, and parseable again
            // as is by `getamount`.
            return found("amount", Amount::from_units(units).to_string());
        }

        // An address: it carries its own checksum, so a typo is detected
        // instead of leading somewhere else.
        if let Ok(a) = crate::address::Address::parse(&q) {
            if a.network != self.network {
                return Err(rpc_error(
                    ERR_PARAMS,
                    &format!(
                        "this address belongs to the {:?} network, this node follows {:?}",
                        a.network, self.network
                    ),
                ));
            }
            // Lowercase, as the node writes it: the same address must give the
            // same page, whatever case it was pasted in.
            return found("address", a.to_string_bech32());
        }
        let lower = q.to_ascii_lowercase();
        if [
            crate::consensus::HRP_MAINNET,
            crate::consensus::HRP_TESTNET,
            crate::consensus::HRP_REGTEST,
        ]
        .iter()
        .any(|hrp| lower.starts_with(&format!("{hrp}1")))
        {
            // Said instead of the generic refusal: the checksum is there
            // precisely to catch this, and the reader must know it did.
            return Err(rpc_error(
                ERR_PARAMS,
                "this looks like an address, but it does not check out: a character \
                 is wrong, missing or extra. Copy it again with the copy button",
            ));
        }

        // Sixty-four hexadecimal characters: a block or a transaction. Blocks
        // are checked first, since their table is immediate.
        if let Some(h) = Hash256::from_hex(&lower) {
            if self.node.with_chain(|c| c.has_block(&h)) {
                return found("block-id", h.to_hex());
            }
            if self.node.with_mempool(|m| m.get(&h).is_some()) {
                return found("transaction", h.to_hex());
            }
            if self.locate_transaction(&h).is_some() {
                return found("transaction", h.to_hex());
            }
            // Without an index, we cannot conclude it is absent: we still send
            // the user to the transaction page, which will scan and say what it
            // was able to see.
            if self.index.is_none() {
                return found("transaction", h.to_hex());
            }
            return Err(rpc_error(
                ERR_NOT_FOUND,
                "neither a block nor a transaction known to this node",
            ));
        }

        // The beginning of an identifier: lists show sixteen characters and an
        // ellipsis, and that is what gets copied. Eight characters at least -
        // below that, too many identifiers would share them.
        if (MIN_ID_PREFIX..64).contains(&lower.len())
            && lower.chars().all(|c| c.is_ascii_hexdigit())
        {
            return match self.complete_identifier(&lower, client)? {
                Some((kind, id)) => found(kind, id.to_hex()),
                None => Err(rpc_error(
                    ERR_NOT_FOUND,
                    &format!(
                        "incomplete identifier: {} characters out of 64, and no block or \
                         recent transaction starts with them. Copy the full identifier",
                        lower.len()
                    ),
                )),
            };
        }

        Err(rpc_error(
            ERR_PARAMS,
            "not recognized: type a height, an amount (1.5 or 1,5), an address, \
             or a block or transaction identifier",
        ))
    }

    /// The only block or transaction whose identifier starts with `prefix`.
    ///
    /// Looks in the mempool, the active chain's block identifiers, and the
    /// transactions of the index - or, without one, those of the last
    /// [`MAX_SCANNED_BLOCKS`] blocks. Two different matches are an error: the
    /// page must never open the wrong transaction on a guess.
    fn complete_identifier(
        &self,
        prefix: &str,
        client: Option<std::net::IpAddr>,
    ) -> Result<Option<(&'static str, Hash256)>, Json> {
        let mut hits: Vec<(&'static str, Hash256)> = Vec::new();
        let starts = |h: &Hash256| hex_starts_with(h, prefix);
        let distinct = |hits: &[(&'static str, Hash256)]| {
            let mut ids: Vec<[u8; 32]> = hits.iter().map(|(_, h)| h.0).collect();
            ids.sort_unstable();
            ids.dedup();
            ids.len()
        };
        for t in self.node.with_mempool(|m| m.txids()) {
            if starts(&t) {
                hits.push(("transaction", t));
            }
        }
        // Only the bounded scan below, without an index, reads blocks: with
        // one, everything here is read from memory, and the call budget is
        // enough. Charged even then, it let five addresses empty the search
        // budget all visitors share (red-team campaign 9).
        if self.index.is_none() {
            self.allow_scan(client)?;
        }
        self.node.with_chain(|c| {
            for h in 0..=c.height() {
                if let Some(id) = c.active_at(h) {
                    if starts(&id) {
                        hits.push(("block-id", id));
                    }
                }
            }
        });
        match &self.index {
            Some(index) => {
                let i = index
                    .lock()
                    .map_err(|_| rpc_error(ERR_REQUEST, "index unavailable"))?;
                for t in i.find_txids(starts, 3) {
                    hits.push(("transaction", t));
                }
            }
            // Block by block, the node's lock taken for each only, within the
            // reads of a public answer, and charged: the whole window was
            // read under one hold of the lock, outside every budget — the
            // sibling of `getamount`'s fix (campaign 14, RT1-1).
            //
            // A window cut short proves no uniqueness for a short prefix: a
            // single hit in it is not presented as the match, the page must
            // never open the wrong transaction. From 16 characters on, the
            // length the page shows, a second identifier sharing them is a
            // 64-bit preimage: the first hit is the answer, and the scan stops
            // there, so a recent transaction costs a few reads, not the whole
            // budget; two hits stop it too (B7-3).
            None => {
                let strong = prefix.len() >= STRONG_PREFIX;
                if !strong || hits.is_empty() {
                    let mut reads = self.scan_reads();
                    let tip = self.node.with_chain(|c| c.height());
                    let floor = tip.saturating_sub(MAX_SCANNED_BLOCKS);
                    for h in (floor..=tip).rev() {
                        let block = reads.fetch(&self.node, h);
                        if reads.spent() {
                            break;
                        }
                        if let Some(b) = block {
                            for t in &b.transactions {
                                let id = t.txid();
                                if starts(&id) {
                                    hits.push(("transaction", id));
                                }
                            }
                        }
                        if distinct(&hits) >= 2 || (strong && !hits.is_empty()) {
                            break;
                        }
                    }
                    self.charge_reads(client, &reads);
                    if prefix_scan_cut_short(reads.spent(), strong, distinct(&hits)) {
                        return Err(rpc_error(ERR_PARAMS, SEARCH_CUT_SHORT));
                    }
                }
            }
        }
        hits.sort_by_key(|(_, h)| h.0);
        hits.dedup_by_key(|(_, h)| h.0);
        match hits.len() {
            0 => Ok(None),
            1 => Ok(Some(hits[0])),
            n => Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "ambiguous: {n} identifiers start with these characters. Paste more of them"
                ),
            )),
        }
    }

    /// Movements and balance of any address at all.
    ///
    /// "Any" is the important word: this method does not require the address
    /// to belong to the wallet. That is what distinguishes an explorer from a
    /// wallet.
    ///
    /// It always says **how** it answered - through the index or through a
    /// bounded scan - and how far back it searched. An incomplete answer that
    /// presented itself as complete would be worse than no answer: it would
    /// lead people to wrongly conclude that an address is empty.
    fn getaddress(&self, params: &Json, client: Option<std::net::IpAddr>) -> Result<Json, Json> {
        let raw = params
            .get("address")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'address' expected"))?;
        let address = crate::address::Address::parse(raw)
            .map_err(|e| rpc_error(ERR_PARAMS, &format!("unreadable address: {e:?}")))?;
        if address.network != self.network {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "this address belongs to the {:?} network, this node follows {:?}",
                    address.network, self.network
                ),
            ));
        }
        let key_hash = address.hash;
        // An address is a scheme and a key hash: an output of another scheme
        // on the same hash is not this address's, and no key of it can spend
        // it (red-team campaign 6, round 4).
        let scheme = address.scheme;
        let mine = |o: &crate::tx::TxOut| o.pubkey_hash == key_hash && o.scheme == scheme;
        let maximum = opt_u64_param(params, "max", "an integer, from 1 to 200")?
            .unwrap_or(50)
            .clamp(1, 200) as usize;

        let height = self.node.with_chain(|c| c.height());

        // --- Where this address appears.
        let (mut positions, via_index, floor) = match &self.index {
            Some(index) => {
                let i = index
                    .lock()
                    .map_err(|_| rpc_error(ERR_REQUEST, "index unavailable"))?;
                let v: Vec<(u64, u32)> = i
                    .positions(&key_hash)
                    .iter()
                    .map(|p| (p.height, p.rank))
                    .collect();
                (v, true, 0u64)
            }
            None => {
                // Bounded backward scan. The response will say so.
                self.allow_scan(client)?;
                // Block by block, from the tip down, within the reads of a
                // public answer: see `getamount`.
                let mut floor = height.saturating_sub(MAX_SCANNED_BLOCKS);
                let mut reads = self.scan_reads();
                let mut v: Vec<(u64, u32)> = Vec::new();
                for h in (floor..=height).rev() {
                    let block = reads.fetch(&self.node, h);
                    if reads.spent() {
                        floor = h + 1;
                        break;
                    }
                    if let Some(b) = block {
                        for (rank, t) in b.transactions.iter().enumerate() {
                            if t.outputs.iter().any(mine) {
                                v.push((h, rank as u32));
                            }
                        }
                    }
                }
                self.charge_reads(client, &reads);
                (v, false, floor)
            }
        };
        positions.sort_unstable();
        positions.dedup();

        // --- What waits in the mempool. Someone who has just paid this address
        // looks it up at once; until 0.4.2 it showed nothing for the two
        // minutes a block takes, and the payment looked lost.
        //
        // Read in place, under the one lock both live under. Up to v0.4.8 the
        // whole mempool was copied first: at its 64 MiB cap, every look-up of
        // an address copied 64 MiB while holding the node's lock.
        //
        // On a public explorer, at most [`PUBLIC_MEMPOOL_WALK`] of them: a
        // backlog of tens of thousands, walked under that lock for every
        // look-up, was a visitor's to order (campaign 10).
        let now = now_utc();
        let walk = if self.scans.is_some() {
            PUBLIC_MEMPOOL_WALK
        } else {
            usize::MAX
        };
        let mut pending_complete = true;
        let pending: Vec<Json> = self.node.with_chain_and_mempool(|c, m| {
            pending_complete = m.len() <= walk;
            m.txids()
                .iter()
                .take(walk)
                .filter_map(|id| m.get(id))
                .filter_map(|tx| {
                    let received: u64 = tx
                        .outputs
                        .iter()
                        .filter(|o| mine(o))
                        .map(|o| o.value.units())
                        .sum();
                    // A coin spent by a mempool transaction is still in the
                    // UTXO set: only a block removes it.
                    let sent: u64 = tx
                        .inputs
                        .iter()
                        .filter_map(|i| c.utxo.get(&i.prev_out))
                        .filter(|e| mine(&e.output))
                        .map(|e| e.output.value.units())
                        .sum();
                    if received == 0 && sent == 0 {
                        return None;
                    }
                    Some(
                        Json::obj()
                            .set("txid", Json::str(tx.txid().to_hex()))
                            .set("height", Json::Null)
                            .set("timestamp", Json::u64(now))
                            .set("confirmations", Json::u64(0))
                            .set("pending", Json::Bool(true))
                            .set("coinbase", Json::Bool(false))
                            .set("received", amount_json(Amount::from_units(received)))
                            .set("sent", amount_json(Amount::from_units(sent)))
                            .set("amount_out_known", Json::Bool(true))
                            .build(),
                    )
                })
                .collect()
        });
        let total_movements = positions.len() + pending.len();
        // Most recent first: that is what you want to see first.
        positions.reverse();
        positions.truncate(maximum);

        // --- The detail of each movement, the pending ones first.
        let mut movements = pending;
        let mut all_out_resolved = true;
        let mut not_ours = 0usize;
        let mut reads = self.block_reads();
        let mut cut = false;
        for (h, rank) in positions {
            let Some((time, tx)) = reads.transaction(&self.node, h, rank) else {
                if reads.spent() {
                    // The answer's reads are spent: what is listed is what
                    // could be read, and the answer says so.
                    cut = true;
                    break;
                }
                continue;
            };
            let received: u64 = tx
                .outputs
                .iter()
                .filter(|o| mine(o))
                .map(|o| o.value.units())
                .sum();
            let mut sent: u64 = 0;
            let mut known = true;
            for input in &tx.inputs {
                if input.prev_out.is_coinbase() {
                    continue;
                }
                match self.resolve_output(&input.prev_out, &mut reads) {
                    Some(o) if mine(&o) => sent += o.value.units(),
                    Some(_) => {}
                    None => known = false,
                }
            }
            // Indexed by key hash alone: a transaction that pays this hash
            // only under another scheme is not a movement of this address.
            if received == 0 && sent == 0 && known {
                not_ours += 1;
                continue;
            }
            if !known {
                all_out_resolved = false;
            }
            movements.push(
                Json::obj()
                    .set("txid", Json::str(tx.txid().to_hex()))
                    .set("height", Json::u64(h))
                    .set("timestamp", Json::u64(time))
                    .set("confirmations", Json::u64(height.saturating_sub(h) + 1))
                    .set("coinbase", Json::Bool(tx.is_coinbase()))
                    .set("received", amount_json(Amount::from_units(received)))
                    .set("sent", amount_json(Amount::from_units(sent)))
                    .set("amount_out_known", Json::Bool(known))
                    .build(),
            );
        }

        self.charge_reads(client, &reads);

        // --- The balance: what the UTXO set holds for this key hash.
        //
        // It depends neither on the index nor on the scan: it is the state this
        // node validated itself, and it is therefore always exact, even when
        // the history shown is bounded.
        // Through the key hash index, never through a scan: this request is
        // public and unauthenticated, and the lock it takes is the consensus
        // lock. See `UtxoSet::balance_of`.
        let (balance, outputs) = self
            .node
            .with_chain(|c| c.utxo.balance_of_scheme(&key_hash, scheme));

        Ok(Json::obj()
            .set("address", Json::str(raw))
            .set("key_hash", Json::str(key_hash.to_hex()))
            .set("balance", amount_json(Amount::from_units(balance)))
            .set("unspent_outputs", Json::u64(outputs))
            .set("movements", Json::array(movements))
            .set(
                "total_movements",
                Json::u64(total_movements.saturating_sub(not_ours) as u64),
            )
            .set("via_index", Json::Bool(via_index))
            .set("amounts_out_all_resolved", Json::Bool(all_out_resolved))
            .set("movements_cut", Json::Bool(cut))
            .set("pending_complete", Json::Bool(pending_complete))
            .set("complete_history", Json::Bool(via_index || floor == 0))
            .set("floor", Json::u64(floor))
            .set("height", Json::u64(height))
            .set(
                "note",
                Json::str(if via_index {
                    "Full history: the address index covers the whole chain."
                } else {
                    "Bounded history: this node runs without an address index. Sends \
                     are not resolved, and the search stops at the floor shown. \
                     Restart it with --address-index for a complete answer."
                }),
            )
            .build())
    }

    /// Transactions carrying an output of exactly this amount.
    ///
    /// # The trade-off, accepted
    ///
    /// There is no index by amount: building one would double the size of the
    /// index for a rare search, in which a common sum - `1.00000000` - returns
    /// thousands of results. So we scan backward over a **bounded window**,
    /// exactly like `gettransaction` without an index: the request costs at
    /// most [`MAX_SCANNED_BLOCKS`] reads, never the whole chain, and the
    /// response **says how far back** it searched. It is the same honest "here
    /// is what I was able to see" as elsewhere, rather than a promise that the
    /// cost would contradict as the chain grows.
    ///
    /// The results are capped: nobody reads a thousand lines, and a cap
    /// protects the service as much as the reader.
    fn getamount(&self, params: &Json, client: Option<std::net::IpAddr>) -> Result<Json, Json> {
        const MAX_RESULTS: usize = 100;
        let units = params
            .get("units")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                params
                    .get("amount")
                    .and_then(|v| v.as_str())
                    .and_then(amount_to_units)
            })
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'units' or 'amount' expected"))?;

        self.allow_scan(client)?;
        let walk = if self.scans.is_some() {
            PUBLIC_MEMPOOL_WALK
        } else {
            usize::MAX
        };
        // The mempool first: an amount just sent is the one looked for.
        let pending: Vec<Json> = self.node.with_mempool(|m| {
            let mut v = Vec::new();
            for id in m.txids().into_iter().take(walk) {
                let Some(tx) = m.get(&id) else { continue };
                for (i, o) in tx.outputs.iter().enumerate() {
                    if o.value.units() == units {
                        v.push(
                            Json::obj()
                                .set("txid", Json::str(id.to_hex()))
                                .set("height", Json::Null)
                                .set("pending", Json::Bool(true))
                                .set("index", Json::u64(i as u64))
                                .set(
                                    "address",
                                    Json::str(
                                        crate::address::Address {
                                            network: self.network,
                                            scheme: o.scheme,
                                            hash: o.pubkey_hash,
                                        }
                                        .to_string_bech32(),
                                    ),
                                )
                                .set("value", amount_json(o.value))
                                .build(),
                        );
                    }
                }
            }
            v.truncate(MAX_RESULTS);
            v
        });
        // Block by block, the node's lock taken for each only, within the
        // reads of a public answer: the whole window was read under one
        // hold of the lock, uncharged, two seconds a search for a window of
        // fat blocks (campaign 10, round 2, `prag`).
        let mut reads = self.scan_reads();
        let height = self.node.with_chain(|c| c.height());
        let mut since = height.saturating_sub(MAX_SCANNED_BLOCKS);
        let (results, capped) = {
            let mut out: Vec<Json> = pending;
            let mut capped = false;
            let mut h = height as i64;
            'blocks: while h >= since as i64 {
                let block = reads.fetch(&self.node, h as u64);
                if reads.spent() {
                    since = h as u64 + 1;
                    break;
                }
                if let Some(b) = block {
                    for tx in &b.transactions {
                        let txid = tx.txid();
                        for (i, o) in tx.outputs.iter().enumerate() {
                            if o.value.units() != units {
                                continue;
                            }
                            if out.len() >= MAX_RESULTS {
                                capped = true;
                                break 'blocks;
                            }
                            out.push(
                                Json::obj()
                                    .set("txid", Json::str(txid.to_hex()))
                                    .set("height", Json::u64(h as u64))
                                    .set("index", Json::u64(i as u64))
                                    .set(
                                        "address",
                                        Json::str(
                                            crate::address::Address {
                                                network: self.network,
                                                scheme: o.scheme,
                                                hash: o.pubkey_hash,
                                            }
                                            .to_string_bech32(),
                                        ),
                                    )
                                    .set("value", amount_json(o.value))
                                    .build(),
                            );
                        }
                    }
                }
                h -= 1;
            }
            (out, capped)
        };
        self.charge_reads(client, &reads);

        Ok(Json::obj()
            .set("amount", amount_json(Amount::from_units(units)))
            .set("results", Json::array(results))
            .set("height", Json::u64(height))
            .set("since", Json::u64(since))
            .set("window", Json::u64(MAX_SCANNED_BLOCKS))
            .set("capped", Json::Bool(capped))
            .set("window_cut", Json::Bool(reads.spent()))
            .build())
    }

    // -----------------------------------------------------------------------
    // Wallet: what a desktop application must be able to ask for
    // -----------------------------------------------------------------------

    /// Whether the backup code the holder typed restores this wallet: the
    /// sheet of paper is checked long after the wallet was created, before
    /// the day it is needed. The answer is yes or no and nothing else:
    /// `matches`, or `not_right` for a code of another wallet, of another
    /// network, an address or an unreadable code alike. Until 0.6.2 an
    /// unreadable code got the position of a single slip and the character
    /// that fit: part of the secret on screen, and help for whoever holds an
    /// almost complete code. At most [`BACKUP_CHECKS_PER_MINUTE`] a minute
    /// (see [`BackupChecks`]), a second line only: an almost complete code
    /// can be tested offline with its checksum. The code is compared, never
    /// stored; the copies made to read it and its decoded bytes are wiped,
    /// not the request as the server read and parsed it.
    ///
    /// A good answer is remembered in the wallet file, for the page to stop
    /// asking for this check. A file that cannot be written takes nothing
    /// from the answer: the page asks again after the next start.
    fn checkbackup(&self, params: &Json, now: std::time::Instant) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let code = params
            .get("code")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'code' expected"))?;
        if !self.backup_checks.allow(now) {
            return Err(rpc_error(
                ERR_REQUEST,
                "too many attempts: wait a minute before checking a backup code again",
            ));
        }
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let matches = matches!(g.backup_matches(code), Ok(true));
        if matches && !g.backup_checked() {
            g.set_backup_checked(true);
            if self.save_wallet(&g).is_err() {
                eprintln!("warning: the check of the backup code was not written: it is asked for again next time");
            }
        }
        Ok(Json::obj()
            .set(
                "status",
                Json::str(if matches { "matches" } else { "not_right" }),
            )
            .set("matches", Json::Bool(matches))
            .build())
    }

    /// Wallet status, without revealing anything secret.
    ///
    /// Everything an owner needs to see when opening their application: which
    /// signature scheme, which network, how many addresses handed out, how many
    /// one-time keys already burned.
    fn getwalletinfo(&self) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let scheme = g.scheme();
        let consumed = g.consumed_indices().len() as u64;
        Ok(Json::obj()
            .set("network", Json::str(format!("{:?}", self.network)))
            .set("scheme", Json::str(scheme.name()))
            .set("scheme_id", Json::u64(u64::from(scheme.as_u8())))
            .set("one_time", Json::Bool(scheme.is_one_time()))
            .set("derived_addresses", Json::u64(u64::from(g.next_index())))
            .set("backup_checked", Json::Bool(g.backup_checked()))
            .set("keys_consumed", Json::u64(consumed))
            .set("public_key_bytes", Json::u64(scheme.pubkey_len() as u64))
            .set("signature_bytes", Json::u64(scheme.sig_len() as u64))
            .build())
    }

    /// Every address this wallet recognizes as its own.
    ///
    /// A public key hash is public by construction: returning it reveals
    /// nothing. What would be serious would be returning the seed, and no
    /// method does that.
    fn listaddresses(&self) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let scheme = g.scheme();
        let consumed = g.consumed_indices();
        let v: Vec<Json> = g
            .known_hashes()
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let a = crate::address::Address {
                    network: self.network,
                    scheme,
                    hash: *h,
                };
                let mut o = Json::obj()
                    .set("key_index", Json::u64(i as u64))
                    .set("address", Json::str(a.to_string_bech32()))
                    .set("consumed", Json::Bool(consumed.contains(&(i as u32))))
                    // Requested by the owner, or derived by mining: that is
                    // what decides whether to show it first or file it away.
                    .set("requested", Json::Bool(g.is_requested(i as u32)));
                // The label is only present if it exists: an empty string in
                // the response would force every caller to tell "no name"
                // from "named with nothing".
                if let Some(e) = g.label(i as u32) {
                    o = o.set("label", Json::str(e));
                }
                o.build()
            })
            .collect();
        Ok(Json::array(v))
    }

    // --- "My contacts": the addresses kept to send to.
    //
    // Each address is checked before it is kept — its checksum, and the
    // network of this node — so a contact chosen on the Send page is never a
    // typo nor an address of another network. Strictly local: the book is
    // sealed in the wallet file, like the channel contacts.

    fn book_entry_json(e: &crate::address_book::Entry) -> Json {
        Json::obj()
            .set("address", Json::str(e.address.clone()))
            .set("name", Json::str(e.name.clone()))
            .set("note", Json::str(e.note.clone()))
            .build()
    }

    /// The `address` parameter, checked and in its canonical form.
    fn book_address_param(&self, params: &Json) -> Result<String, Json> {
        let text = params
            .get("address")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'address' expected"))?;
        match Address::parse_on(text.trim(), self.network) {
            Ok(a) => Ok(a.to_string_bech32()),
            Err(crate::address::AddressError::WrongNetwork { .. }) => Err(rpc_error(
                ERR_PARAMS,
                "this address belongs to another network",
            )),
            Err(_) => Err(rpc_error(
                ERR_PARAMS,
                "invalid address: a character is probably mistyped",
            )),
        }
    }

    fn book_error(e: crate::address_book::BookError) -> Json {
        use crate::address_book::BookError;
        match e {
            BookError::EmptyName => rpc_error(ERR_PARAMS, "the name is empty"),
            BookError::NameTaken(other) => rpc_error(
                ERR_PARAMS,
                &format!("another contact already has this name, or one that looks just like it: {other}"),
            ),
            BookError::Imitation => rpc_error(
                ERR_PARAMS,
                "this name is written with characters that imitate letters",
            ),
            BookError::AlreadyKept(name) => rpc_error(
                ERR_PARAMS,
                &format!("this address is already in your contacts, as {name}"),
            ),
            BookError::Full => rpc_error(ERR_PARAMS, "your contacts are full"),
            BookError::Unknown => rpc_error(ERR_NOT_FOUND, "unknown contact"),
        }
    }

    fn book_save(&self, g: &Wallet) -> Result<(), Json> {
        self.save_wallet(g).map_err(|_| {
            rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            )
        })
    }

    fn addressbooklist(&self) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let book = g.address_book();
        // Every name read once, not once per pair of entries.
        let twins = book.look_alikes();
        Ok(Json::array(
            book.list()
                .into_iter()
                .map(|e| {
                    let mut j = Self::book_entry_json(e);
                    // A name that looks like another's: the page shows both
                    // with a warning (red-team campaign 6, W1).
                    if let Json::Object(fields) = &mut j {
                        fields.insert(
                            "looks_like".to_string(),
                            twins.get(&e.address).map_or(Json::Null, Json::str),
                        );
                    }
                    j
                })
                .collect(),
        ))
    }

    fn addressbookadd(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let address = self.book_address_param(params)?;
        let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let note = params.get("note").and_then(|v| v.as_str()).unwrap_or("");
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let added = g
            .address_book_mut()
            .add(name, &address, note)
            .cloned()
            .map_err(Self::book_error)?;
        if let Err(e) = self.book_save(&g) {
            // Not kept on disk: not kept at all, so the page says so truly.
            let _ = g.address_book_mut().remove(&address);
            return Err(e);
        }
        Ok(Self::book_entry_json(&added))
    }

    fn addressbookupdate(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let address = self.book_address_param(params)?;
        let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let before = g
            .address_book()
            .get(&address)
            .cloned()
            .ok_or_else(|| Self::book_error(crate::address_book::BookError::Unknown))?;
        let note = params
            .get("note")
            .and_then(|v| v.as_str())
            .unwrap_or(&before.note)
            .to_string();
        let updated = g
            .address_book_mut()
            .update(&address, name, &note)
            .cloned()
            .map_err(Self::book_error)?;
        if let Err(e) = self.book_save(&g) {
            let _ = g
                .address_book_mut()
                .update(&address, &before.name, &before.note);
            return Err(e);
        }
        Ok(Self::book_entry_json(&updated))
    }

    fn addressbookremove(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let address = self.book_address_param(params)?;
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let before = g
            .address_book()
            .get(&address)
            .cloned()
            .ok_or_else(|| Self::book_error(crate::address_book::BookError::Unknown))?;
        g.address_book_mut()
            .remove(&address)
            .map_err(Self::book_error)?;
        if let Err(e) = self.book_save(&g) {
            let _ = g
                .address_book_mut()
                .add(&before.name, &before.address, &before.note);
            return Err(e);
        }
        Ok(Json::obj().set("removed", Json::Bool(true)).build())
    }

    /// Names an address in the local address book.
    ///
    /// # Why this exists
    ///
    /// Q21 encourages giving a different address to each correspondent: that
    /// is what keeps your payments from being linked together. The price to pay
    /// is that after a month you have four hundred strings of characters and
    /// no idea who is who. The address book gives back to the owner what
    /// privacy cost them.
    ///
    /// # What this is not
    ///
    /// These names **never leave the machine**. They are not passed to peers,
    /// not written into the chain, and not visible to anyone who receives a
    /// payment. They are sealed with the wallet when a passphrase exists,
    /// because "for my therapist" says a lot about who you associate with.
    fn setaddresslabel(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let key_index = params
            .get("key_index")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(-32602, "integer parameter `key_index` expected"))?;
        let key_index = u32::try_from(key_index)
            .map_err(|_| rpc_error(-32602, "address index outside the possible values"))?;
        let text = params
            .get("label")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        // We refuse to name an address that does not exist: accepting would
        // leave orphan names in the file, and would hide a typo by the
        // caller.
        if key_index as usize >= g.known_hashes().len() {
            return Err(rpc_error(
                -32602,
                "this address does not exist yet in this wallet",
            ));
        }
        g.set_label(key_index, &text);
        if let Err(e) = self.save_wallet(&g) {
            eprintln!("WARNING: label not saved: {e}");
        }
        Ok(Json::obj()
            .set("key_index", Json::u64(key_index as u64))
            .set(
                "label",
                match g.label(key_index) {
                    Some(e) => Json::str(e),
                    None => Json::Null,
                },
            )
            .set("max_length", Json::u64(Wallet::MAX_LABEL_LEN as u64))
            .build())
    }

    /// History of this wallet's movements.
    ///
    /// # The cost, and why it is announced
    ///
    /// Q21 has no index by address. Finding the history requires rereading
    /// the block bodies and looking for our key hashes in them. The window is
    /// therefore bounded to [`HISTORY_WINDOW`] blocks, and the response **says
    /// how far back it looked**. A wallet that shows a truncated history
    /// without flagging it lies to its owner - and it is the kind of lie that
    /// makes people believe funds have vanished.
    fn listtransactions(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let limit = opt_u64_param(params, "limit", "an integer, from 1 to 2000")?
            .unwrap_or(50)
            // A page asks for more with "Show more"; two thousand rows are
            // read once, on demand, not at every refresh of a closed tab.
            .clamp(1, 2000);
        // Filtered here, before the limit. The page used to filter the rows
        // it had received: with a hundred mining rewards in a row, "Sent"
        // showed nothing at all, and a transfer looked as if it had never left.
        let kind_filter: Option<String> = match params.get("kind").and_then(|v| v.as_str()) {
            None | Some("all") => None,
            Some(k @ ("send" | "receive" | "mining")) => Some(k.to_string()),
            Some(_) => {
                return Err(rpc_error(
                    ERR_PARAMS,
                    "parameter 'kind': send, receive, mining or all",
                ))
            }
        };

        // The wallet's identity address, read before the wallet lock is
        // taken (deriving it takes that lock too). A movement the wallet sent
        // to register a name, or carrying name outputs, is marked
        // `"purpose": "name"`; any other payment to the identity address
        // `"purpose": "identity"`, so that the history never calls an
        // ordinary transfer a registration.
        #[cfg(feature = "mldsa")]
        let identity_owner: Option<Hash256> = self.wallet_identity().ok().map(|(_, o)| o);
        #[cfg(not(feature = "mldsa"))]
        let identity_owner: Option<Hash256> = None;

        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let scheme = g.scheme();
        let purpose_of = |tx: &Transaction| -> Option<&'static str> {
            if g.is_name_tx(&tx.txid()) || tx.outputs.iter().any(|o| o.scheme.is_name()) {
                Some("name")
            } else if tx
                .outputs
                .iter()
                .any(|o| o.scheme == SchemeId::MlDsa87 && Some(o.pubkey_hash) == identity_owner)
            {
                Some("identity")
            } else {
                None
            }
        };

        // --- With the address index, the whole history and nothing else.
        //
        // The heights where one of our key hashes appears, read from a table:
        // no window, and no block read for nothing. The index lock is released
        // before the chain lock is taken.
        let indexed: Option<(u64, Vec<u64>)> = match &self.index {
            Some(index) => {
                let i = index
                    .lock()
                    .map_err(|_| rpc_error(ERR_REQUEST, "index unavailable"))?;
                if i.is_empty() {
                    None
                } else {
                    // A reward is the first transaction of its block, and
                    // nothing else is: the index tells the kinds apart, so
                    // that "Sent" and "Received" open none of the blocks
                    // where this wallet only earned a reward. A miner's
                    // wallet read them all, for minutes (0.6.7).
                    let of_kind = |rank: u32| match kind_filter.as_deref() {
                        Some("mining") => rank == 0,
                        Some(_) => rank != 0,
                        None => true,
                    };
                    let mut ours: Vec<u64> = g
                        .known_hashes()
                        .iter()
                        .flat_map(|h| i.positions(h).iter())
                        .filter(|p| of_kind(p.rank))
                        .map(|p| p.height)
                        .collect();
                    ours.sort_unstable_by(|a, b| b.cmp(a));
                    ours.dedup();
                    Some((i.height(), ours))
                }
            }
            None => None,
        };
        let via_index = indexed.is_some();

        // --- What is waiting in the mempool counts as a movement.
        //
        // The history only read blocks. A send just broadcast therefore
        // appeared **nowhere** until a miner had included it - two minutes on
        // average, and much more if the network is busy. From the point of
        // view of someone who has just paid, their money had vanished: the
        // balance had dropped, and nothing explained why. That is the kind of
        // silence that makes people doubt a wallet, and doubting a wallet is
        // worse than an error on screen.
        //
        // So we read the mempool before the blocks. These rows carry `pending`
        // and zero confirmations: they tell the truth, which is "it has gone
        // out, it is not set in stone yet".
        //
        // The mempool lock is taken and released **before** the chain lock:
        // two locks nested in two different orders are the recipe for a
        // deadlock.
        //
        // Only the wallet's own transactions are copied out: up to v0.4.8 the
        // whole mempool was, 64 MiB at its cap, under the node's lock, at
        // every refresh of the Activity tab.
        let (pending_txs, pool_spent): (
            Vec<Transaction>,
            std::collections::HashMap<crate::tx::OutPoint, u64>,
        ) = self.node.with_mempool(|m| {
            let txs: Vec<Transaction> = m
                .txids()
                .iter()
                .filter_map(|id| m.get(id))
                .filter(|tx| {
                    tx.outputs.iter().any(|o| g.owns_output(o))
                        || tx.inputs.iter().any(|e| {
                            !e.witness.pubkey.is_empty()
                                && g.owns(&crate::sig::pubkey_hash(scheme, &e.witness.pubkey))
                        })
                })
                .cloned()
                .collect();
            // The pending outputs these spend: a payment spending the
            // change of another pending one (an acceleration, a chained
            // send) read "≥ 0" sent, its coin being in no block yet
            // (review of 0.6.6).
            let spent = txs
                .iter()
                .flat_map(|tx| tx.inputs.iter().map(|e| e.prev_out))
                .filter_map(|o| {
                    m.get(&o.txid)
                        .and_then(|t| t.outputs.get(o.index as usize))
                        .map(|out| (o, out.value.units()))
                })
                .collect();
            (txs, spent)
        });

        // A row drafted from a block, before the coins it spent are known.
        struct Draft {
            txid: Hash256,
            height: u64,
            time: u64,
            kind: &'static str,
            received: u64,
            coinbase: bool,
            inputs: Vec<(Hash256, u32)>,
            purpose: Option<&'static str>,
        }
        let (
            mut movements,
            drafts,
            mut wanted,
            mut seen_outputs,
            since,
            height,
            network,
            mut all_resolved,
            mut missing_bodies,
        ) = self.node.with_chain(|c| {
            let network = c.network;
            let height = c.height();
            // --- Which blocks to read, most recent first.
            //
            // With the index: only those where one of our key hashes appears,
            // over the whole chain, plus the few the index may not have
            // followed yet. Without it: every block of the window.
            let (since, heights): (u64, Vec<u64>) = match &indexed {
                Some((indexed_up_to, ours)) => {
                    let mut v: Vec<u64> = ((indexed_up_to + 1)..=height).rev().collect();
                    v.extend(ours.iter().copied().filter(|h| *h <= height));
                    (0, v)
                }
                None => {
                    let since = height.saturating_sub(HISTORY_WINDOW);
                    (since, (since..=height).rev().collect())
                }
            };

            let mut v: Vec<Json> = Vec::new();
            let mut all_resolved = true;

            // The mempool first: it is the most recent, and it is what
            // someone who has just pressed "Send" looks for.
            for tx in &pending_txs {
                if v.len() as u64 >= limit {
                    break;
                }
                let received: u64 = tx
                    .outputs
                    .iter()
                    .filter(|o| g.owns_output(o))
                    .map(|o| o.value.units())
                    .sum();
                let mut committed: u64 = 0;
                let mut committed_complete = true;
                let mut is_send = false;
                for e in &tx.inputs {
                    if e.witness.pubkey.is_empty() {
                        continue;
                    }
                    if !g.owns(&crate::sig::pubkey_hash(scheme, &e.witness.pubkey)) {
                        continue;
                    }
                    is_send = true;
                    // A coin consumed by a mempool transaction is still in the
                    // UTXO set: the mempool does not touch it, only a block
                    // does. That is therefore where its amount is read.
                    match c
                        .utxo
                        .get(&e.prev_out)
                        .map(|entry| entry.output.value.units())
                        .or_else(|| pool_spent.get(&e.prev_out).copied())
                    {
                        Some(value) => committed += value,
                        None => committed_complete = false,
                    }
                }
                if received == 0 && !is_send {
                    continue;
                }
                let kind = if is_send { "send" } else { "receive" };
                if kind_filter.as_deref().is_some_and(|k| k != kind) {
                    continue;
                }
                if is_send && !committed_complete {
                    all_resolved = false;
                }
                let net_out = committed.saturating_sub(received);
                let mut row = Json::obj()
                    .set("txid", Json::str(tx.txid().to_hex()))
                    // No height: it will only exist at the block that includes
                    // it. Zero would be a readable lie - the height of the
                    // genesis block.
                    .set("height", Json::Null)
                    .set("timestamp", Json::u64(now_utc()))
                    .set("confirmations", Json::u64(0))
                    .set("pending", Json::Bool(true))
                    .set("kind", Json::str(kind))
                    .set("received", amount_json(Amount::from_units(received)))
                    // A mempool transaction is never a coinbase: maturity does
                    // not concern it.
                    .set("mature", Json::Bool(true));
                if is_send {
                    row = row
                        .set("committed", amount_json(Amount::from_units(committed)))
                        .set("net_out", amount_json(Amount::from_units(net_out)))
                        .set("amount_out_known", Json::Bool(committed_complete));
                }
                if let Some(p) = purpose_of(tx) {
                    row = row.set("purpose", Json::str(p));
                }
                v.push(row.build());
            }

            // --- The blocks, read lazily.
            //
            // A send does not carry its amount: each input designates an
            // earlier output, and what this wallet committed is the sum of
            // those. They are always **older** than the spend, so reading
            // backward finds them on the way. The rows are drafted first, and
            // the reading goes on only while a row still waits for one of its
            // coins - never the whole window when the first blocks suffice.
            // An unreadable block must not silently erase a payment either: its
            // height is counted, and the response announces it.
            let mut drafts: Vec<Draft> = Vec::new();
            let mut wanted: std::collections::HashSet<(Hash256, u32)> =
                std::collections::HashSet::new();
            let mut seen_outputs: std::collections::HashMap<(Hash256, u32), u64> =
                std::collections::HashMap::new();
            let mut missing_bodies: Vec<u64> = Vec::new();
            let room = limit.saturating_sub(v.len() as u64) as usize;
            let mut last: Option<u64> = None;
            for h in heights {
                // The index may list a height twice (two of our hashes).
                if last == Some(h) {
                    continue;
                }
                last = Some(h);
                // With the index, the coins still wanted are placed below,
                // each in its own block: reading on for them went back over
                // the whole history of the wallet.
                if drafts.len() >= room && (via_index || wanted.is_empty()) {
                    break;
                }
                let Some(b) = c.block_at(h) else {
                    missing_bodies.push(h);
                    continue;
                };
                for tx in &b.transactions {
                    if drafts.len() >= room {
                        break;
                    }
                    let received: u64 = tx
                        .outputs
                        .iter()
                        .filter(|o| g.owns_output(o))
                        .map(|o| o.value.units())
                        .sum();
                    let mut inputs: Vec<(Hash256, u32)> = Vec::new();
                    for e in &tx.inputs {
                        if e.witness.pubkey.is_empty() {
                            continue; // coinbase
                        }
                        if g.owns(&crate::sig::pubkey_hash(scheme, &e.witness.pubkey)) {
                            inputs.push((e.prev_out.txid, e.prev_out.index));
                        }
                    }
                    if received == 0 && inputs.is_empty() {
                        continue;
                    }
                    let coinbase =
                        tx.inputs.len() == 1 && tx.inputs[0].prev_out.txid == Hash256::ZERO;
                    let kind = if coinbase {
                        "mining"
                    } else if !inputs.is_empty() {
                        "send"
                    } else {
                        "receive"
                    };
                    if kind_filter.as_deref().is_some_and(|k| k != kind) {
                        continue;
                    }
                    wanted.extend(inputs.iter().copied());
                    drafts.push(Draft {
                        txid: tx.txid(),
                        height: b.header.height,
                        time: b.header.time,
                        kind,
                        received,
                        coinbase,
                        inputs,
                        purpose: purpose_of(tx),
                    });
                }
                // The coins a row waits for, found in this block - including a
                // coin created and spent within the same block.
                if !wanted.is_empty() {
                    for tx in &b.transactions {
                        let id = tx.txid();
                        for (i, o) in tx.outputs.iter().enumerate() {
                            if wanted.remove(&(id, i as u32)) {
                                seen_outputs.insert((id, i as u32), o.value.units());
                            }
                        }
                    }
                }
            }

            (
                v,
                drafts,
                wanted,
                seen_outputs,
                since,
                height,
                network,
                all_resolved,
                missing_bodies,
            )
        });
        // Nothing below asks the wallet anything: its other calls need not
        // wait for these reads.
        drop(g);

        // --- The coins spent, each read in the block that made it.
        //
        // The index is asked with the chain lock released, and the chain is
        // locked for one block at a time.
        if let (Some(index), Some((indexed_up_to, _)), false) =
            (&self.index, &indexed, wanted.is_empty())
        {
            let (mut at, unplaced): (Vec<u64>, bool) = {
                let i = index
                    .lock()
                    .map_err(|_| rpc_error(ERR_REQUEST, "index unavailable"))?;
                let at: Vec<Option<u64>> = wanted
                    .iter()
                    .map(|(txid, _)| i.position(txid).map(|p| p.height))
                    .collect();
                let unplaced = at.iter().any(|h| h.is_none());
                (at.into_iter().flatten().collect(), unplaced)
            };
            // Blocks the index has not followed yet.
            if unplaced {
                at.extend((indexed_up_to + 1)..=height);
            }
            at.sort_unstable_by(|a, b| b.cmp(a));
            at.dedup();
            for h in at {
                if wanted.is_empty() {
                    break;
                }
                let Some(b) = self.node.with_chain(|c| c.block_at(h)) else {
                    missing_bodies.push(h);
                    continue;
                };
                for tx in &b.transactions {
                    let id = tx.txid();
                    for (i, o) in tx.outputs.iter().enumerate() {
                        if wanted.remove(&(id, i as u32)) {
                            seen_outputs.insert((id, i as u32), o.value.units());
                        }
                    }
                }
            }
            missing_bodies.sort_unstable_by(|a, b| b.cmp(a));
            missing_bodies.dedup();
        }

        for d in drafts {
            let is_send = !d.inputs.is_empty();
            let mut committed: u64 = 0;
            let mut committed_complete = true;
            for k in &d.inputs {
                match seen_outputs.get(k) {
                    Some(m) => committed += m,
                    None => committed_complete = false,
                }
            }
            if is_send && !committed_complete {
                all_resolved = false;
            }
            // Gone out for good: what was committed, minus what came back
            // as change.
            let net_out = committed.saturating_sub(d.received);
            let mut row = Json::obj()
                .set("txid", Json::str(d.txid.to_hex()))
                .set("height", Json::u64(d.height))
                .set("timestamp", Json::u64(d.time))
                .set("confirmations", Json::u64(height - d.height + 1))
                .set("kind", Json::str(d.kind))
                .set("received", amount_json(Amount::from_units(d.received)))
                .set(
                    "mature",
                    Json::Bool(
                        !d.coinbase
                            || height
                                >= d.height
                                    + crate::consensus::coinbase_maturity_at(network, d.height),
                    ),
                );
            // The block at which a reward becomes spendable, under the
            // rule it was created under: the page says the wait from it,
            // not from a single constant that would overstate it for a
            // reward created before the longer delay (0.6.0).
            if d.coinbase {
                row = row.set(
                    "mature_at",
                    Json::u64(d.height + crate::consensus::coinbase_maturity_at(network, d.height)),
                );
            }
            if is_send {
                row = row
                    .set("committed", amount_json(Amount::from_units(committed)))
                    .set("net_out", amount_json(Amount::from_units(net_out)))
                    .set("amount_out_known", Json::Bool(committed_complete));
            }
            if let Some(p) = d.purpose {
                row = row.set("purpose", Json::str(p));
            }
            movements.push(row.build());
        }

        let complete = since == 0 && missing_bodies.is_empty();
        let mut response = Json::obj()
            .set("movements", Json::array(movements))
            .set("scanned_from_height", Json::u64(since))
            .set("height", Json::u64(height))
            .set("complete_history", Json::Bool(complete))
            .set("amounts_out_all_resolved", Json::Bool(all_resolved))
            .set("unreadable_blocks", Json::u64(missing_bodies.len() as u64));
        // The heights concerned, bounded: enough to act on without drowning
        // the response.
        if !missing_bodies.is_empty() {
            let preview: Vec<Json> = missing_bodies
                .iter()
                .take(20)
                .map(|h| Json::u64(*h))
                .collect();
            response = response.set("unreadable_heights", Json::array(preview));
        }
        Ok(response
            .set(
                "note",
                Json::str(if !missing_bodies.is_empty() {
                    NOTE_INCOMPLETE
                } else if complete && via_index {
                    NOTE_FULL_INDEX
                } else if complete {
                    NOTE_FULL_SCAN
                } else {
                    NOTE_PARTIAL
                }),
            )
            .build())
    }

    /// Prepares a send: selects the coins, and returns the exact figures.
    ///
    /// # Why this method exists
    ///
    /// `estimatefee` asked the caller to **assume** a number of inputs. That
    /// is an assumption impossible to get right: the coins are only chosen
    /// when the transaction is built, and with ML-DSA-87 each input adds 7,219
    /// bytes of witness.
    ///
    /// A real trial of the interface showed it beyond doubt: an estimate made
    /// for one input proposed eight units of fee, the real transaction consumed
    /// two inputs, and the mempool rejected it for a fee rate too low. The user
    /// saw an incomprehensible rejection on a transaction they had just
    /// confirmed.
    ///
    /// This method does the **real** selection, without signing or spending
    /// anything, and returns the figures of the transaction that will actually
    /// be built. The confirmation screen can then tell the truth.
    ///
    /// It modifies nothing: no index is consumed, no counter moves forward.
    fn preparesend(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let address = params
            .get("address")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'address' expected"))?;
        let units = params
            .get("units")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'units' expected (integer)"))?;
        if units == 0 {
            return Err(rpc_error(ERR_PARAMS, "zero amount"));
        }
        let dest = Address::parse_on(address, self.network)
            .map_err(|e| rpc_error(ERR_PARAMS, &format!("invalid address: {e:?}")))?;
        let priority = read_priority(params)?;

        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let aside = self.aside();

        // The same coins and the same fee as the real send will take: not the
        // coins a pending transaction already spends, plus the change of the
        // wallet's own pending sends.
        let (estimate, pending_count, held, available) =
            self.node.with_chain_and_mempool(|c, m| {
                let mut pending = own_pending_coins(&g, c, m);
                let mut coins = g.spendable(&c.utxo, c.height());
                aside.spare(&mut coins, &mut pending);
                let held = aside.amount(c, m);
                let available = if held > 0 { spendable_now(&g, c, m) } else { 0 };
                (
                    automatic_fee(&g, m, &coins, units, 1, &pending, priority),
                    m.len() as u64,
                    held,
                    available,
                )
            });
        let FeeEstimate {
            fee,
            inputs: n_inputs,
            size,
            weight,
            change,
            total,
            rate,
        } = estimate.map_err(fee_refusal)?;
        // A change below the dust floor is not an output: the send gives it
        // to the miner. Shown as change, the "exact figures" said a fee of
        // 0.00001 where 0.00006 was paid (campaign 10, `regul`).
        let (fee, change) = if change > 0 && change < crate::consensus::MIN_OUTPUT_VALUE {
            (fee + change, 0)
        } else {
            (fee, change)
        };
        // The send would take what held payments set aside: the real one
        // refuses it, and so do the exact figures (0.6.7).
        if held > 0 && units.saturating_add(fee).saturating_add(held) > available {
            return Err(rpc_error(ERR_WALLET, &set_aside_message(held, available)));
        }

        Ok(Json::obj()
            .set("address", Json::str(dest.to_string_bech32()))
            .set("amount", amount_json(Amount::from_units(units)))
            .set("fee", amount_json(Amount::from_units(fee)))
            .set(
                "total_debited",
                amount_json(Amount::from_units(units + fee)),
            )
            .set("change", amount_json(Amount::from_units(change)))
            .set("coins_committed", amount_json(Amount::from_units(total)))
            .set("inputs", Json::u64(n_inputs))
            .set("size_bytes", Json::u64(size))
            .set("weight", Json::u64(weight))
            .set("rate_per_kilo_weight", Json::u64(rate))
            .set("priority", Json::str(priority.name()))
            .set("pending_transactions", Json::u64(pending_count))
            .set(
                "note",
                Json::str(
                    "Exact figures: the coins were actually selected. Nothing was \
                     signed or consumed. Pass this fee as is to sendtoaddress.",
                ),
            )
            .build())
    }

    /// Suggested fee for a transaction from this wallet.
    ///
    /// **Prefer [`Self::preparesend`]**: this method asks for a number of
    /// inputs the caller cannot know, and is therefore wrong as soon as the
    /// selection keeps a different one. It remains to answer the general
    /// question "how much does a transaction cost here".
    ///
    /// The suggestion is based on the real size the transaction will have -
    /// with ML-DSA-87 the witness weighs 99 % of the total - and on what the
    /// transactions already pending pay.
    fn estimatefee(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let n_inputs = opt_u64_param(params, "inputs", "an integer, from 1 to 100")?
            .unwrap_or(1)
            .clamp(1, 100);
        let n_outputs = opt_u64_param(params, "outputs", "an integer, from 1 to 100")?
            .unwrap_or(2)
            .clamp(1, 100);

        let scheme = {
            let g = w
                .lock()
                .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
            g.scheme()
        };
        // --- Size, weight, and rate: three quantities not to be confused.
        //
        // The mempool orders by **fee rate per weighted weight**, expressed in
        // units per thousand weight units. Weight is not size: the base
        // counts for `WITNESS_DISCOUNT` times its size, the witness for just
        // once.
        //
        // Multiplying the size by this rate - which the first version of this
        // method did - overestimated the fee by a factor of a thousand. Nobody
        // would have lost funds, but everyone would have paid a thousand times
        // too much.
        let base_size = 8 + n_inputs * 48 + n_outputs * 41;
        let witness = n_inputs * (scheme.pubkey_len() as u64 + scheme.sig_len() as u64);
        let size = base_size + witness;
        // Each output created weighs extra: it occupies the UTXO set.
        let weight = base_size * WITNESS_DISCOUNT + witness + n_outputs * WEIGHT_PER_OUTPUT;

        let priority = read_priority(params)?;
        let size_bytes = usize::try_from(size).unwrap_or(usize::MAX);
        // The fee each priority pays for this transaction, as a send
        // computes it (see `priority_fee`), floors included: the table said
        // rates while every send paid the floor (live campaign of 0.6.6).
        let (fees, pending_count, entry) = self.node.with_mempool(|m| {
            let fees = crate::mempool::Priority::ALL.map(|p| (p, priority_fee(m, p, weight, size)));
            (fees, m.len() as u64, m.entry_fee_rate(size_bytes))
        });
        // Rounded up: a transaction below the floor is not relayed at all, and
        // rounding down would make it land there.
        let fee_at = |rate: u64| weight.saturating_mul(rate).div_ceil(1000).max(1);
        let rate_of = |fee: u64| fee.saturating_mul(1000) / weight.max(1);
        // The three priorities; `null` when the pool asks more than the
        // wallet pays on its own.
        let mut priorities = Json::obj();
        for (p, f) in &fees {
            priorities = priorities.set(
                p.name(),
                match f {
                    Ok(fee) => Json::obj()
                        .set("rate_per_kilo_weight", Json::u64(rate_of(*fee)))
                        .set("fee", amount_json(Amount::from_units(*fee)))
                        .build(),
                    Err(_) => Json::Null,
                },
            );
        }
        // The fee of the priority asked for, never above the cap. Past it,
        // what it takes to get in now is said apart, in `required_fee`: the
        // wallet would not pay it on its own, the holder may, knowingly.
        //
        // # The defect this closes (review of 0.6.6)
        //
        // `suggested_fee` was the entry price itself, uncapped, and the
        // wallet page writes the suggestion in the fee field, which a send
        // then pays as an explicit fee: whoever kept the pools full set the
        // fee of every payment made from the page, the very inflation the
        // cap exists against (campaign 4).
        let (suggested, above_cap) = match fees.iter().find(|(p, _)| *p == priority) {
            Some((_, Ok(fee))) => (*fee, false),
            _ => (fee_at(crate::mempool::MAX_AUTOMATIC_FEE_RATE), true),
        };
        let rate = rate_of(suggested);
        let required = entry.map(fee_at);

        Ok(Json::obj()
            .set("estimated_size_bytes", Json::u64(size))
            .set("estimated_weight", Json::u64(weight))
            .set("inputs", Json::u64(n_inputs))
            .set("outputs", Json::u64(n_outputs))
            .set("rate_per_kilo_weight", Json::u64(rate))
            .set("entry_fee_rate", entry.map_or(Json::Null, Json::u64))
            .set(
                "required_fee",
                required.map_or(Json::Null, |f| amount_json(Amount::from_units(f))),
            )
            .set("priority", Json::str(priority.name()))
            .set("priorities", priorities.build())
            .set("above_automatic_cap", Json::Bool(above_cap))
            .set("pending_transactions", Json::u64(pending_count))
            .set("suggested_fee", amount_json(Amount::from_units(suggested)))
            .build())
    }

    /// Where synchronization with the network stands.
    ///
    /// A wallet that shows a balance without saying it is a thousand blocks
    /// behind shows a wrong figure. This method exists so that the interface
    /// can say so.
    fn getsyncstatus(&self) -> Json {
        let height = self.node.height();
        let peers = self.node.peer_count() as u64;
        // A chain this program cannot take is no chain to catch up with.
        let too_old = self.node.refused_chain().filter(|r| r.too_old);
        let target = self
            .node
            .max_announced_height()
            .max(too_old.as_ref().map_or(0, |r| r.height))
            .max(height);
        let remaining = target.saturating_sub(height);
        let few = self.node.few_sources();
        let (another, tip_time) = self
            .node
            .with_chain(|c| (c.heavier_branch().is_some(), c.tip().time));
        let since_block = crate::net::unix_now().saturating_sub(tip_time);
        let refused_group = self
            .node
            .entry_refusal(crate::net::REFUSED_GROUP_FULL)
            .is_some();
        Json::obj()
            .set("height", Json::u64(height))
            .set("network_height", Json::u64(target))
            .set("blocks_remaining", Json::u64(remaining))
            .set("peers", Json::u64(peers))
            .set(
                "synced",
                Json::Bool(remaining == 0 && peers > 0 && too_old.is_none()),
            )
            .set("too_old", Json::Bool(too_old.is_some()))
            .set("few_sources", Json::Bool(few))
            .set("another_chain", Json::Bool(another))
            // By this computer's clock; 0 for a block dated a little ahead.
            .set("seconds_since_block", Json::u64(since_block))
            // Alone because an entry point turned this node away, and said
            // why: the reason code, else null.
            .set(
                "refused",
                if peers == 0 && refused_group {
                    Json::str(crate::net::REFUSED_GROUP_FULL)
                } else {
                    Json::Null
                },
            )
            .set(
                "note",
                Json::str(if let Some(r) = &too_old {
                    self.too_old_note(r)
                } else if peers == 0 && refused_group {
                    SYNC_NO_PEER_GROUP_FULL
                } else if peers == 0 {
                    SYNC_NO_PEER
                } else if another {
                    SYNC_ANOTHER_CHAIN
                } else if remaining == 0 && few {
                    SYNC_FEW_SOURCES
                } else if remaining == 0 {
                    SYNC_UP_TO_DATE
                } else {
                    SYNC_IN_PROGRESS
                }),
            )
            .build()
    }

    /// What a holder reads when this program is too old to follow the network.
    ///
    /// Their Q21 are safe as far as they were theirs before the chains parted.
    /// What a block brought since may be on no other chain; and a private
    /// channel is watched on the chain this program follows, which is no longer
    /// the one where the other side can close it.
    fn too_old_note(&self, r: &crate::refused::RefusedChain) -> &'static str {
        #[cfg(feature = "mldsa")]
        let channels = self.channels.as_ref().is_some_and(|m| {
            use crate::channel::machine::Phase;
            m.list().iter().any(|c| c.phase != Phase::Closed)
        });
        #[cfg(not(feature = "mldsa"))]
        let channels = false;
        let parted = r.first_height.saturating_sub(1);
        let received = self.wallet.as_ref().is_some_and(|w| {
            w.lock().map_or(true, |w| {
                self.node.with_chain(|c| w.received_above(&c.utxo, parted))
            })
        });
        if channels || received {
            SYNC_TOO_OLD_NOW
        } else {
            SYNC_TOO_OLD
        }
    }

    /// Mining status: what the machine is doing right now.
    ///
    /// Always served, even without a wallet - knowing that you are not mining
    /// is a useful answer, and it reveals nothing.
    fn getmining(&self) -> Json {
        let (active, rate, blocks, total, earned, found) = match &self.mining {
            Some(m) => (
                m.is_active(),
                m.rate(),
                m.blocks(),
                m.total_attempts(),
                m.total_earned(),
                m.found(),
            ),
            None => (false, 0.0, 0, 0, 0, Vec::new()),
        };
        // The proof-of-work table of the current epoch: its size is what mining
        // really occupies in RAM on this machine.
        let (mining_memory, epoch) = self.node.with_chain(|c| {
            let epoch = crate::memhard::epoch_of(c.height().saturating_add(1));
            let n = crate::memhard::table_size(c.pow_params(), epoch) as u64;
            (n * crate::consensus::POW_ELEMENT_SIZE as u64, epoch)
        });
        // The pace of the chain, read in the chain itself: the time of the
        // last block, and the mean time between the last blocks. Right as
        // soon as the page opens, rather than after watching blocks arrive.
        let (tip_time, mean_block_seconds) = self.node.with_chain(|c| {
            let tip = c.tip();
            let span = tip.height.min(PACE_BLOCKS);
            let mean = (span > 0)
                .then(|| c.active_at(tip.height - span))
                .flatten()
                .and_then(|id| c.header_of(&id))
                .map(|old| tip.time.saturating_sub(old.time) / span);
            (tip.time, mean)
        });

        // A find a reorganization left aside paid nothing: it was counted in
        // the blocks found and the earnings all the same, nine of twenty in a
        // race (campaign 10, `regul`). The finds kept are checked against
        // the active chain; older ones are past any race.
        let lost: Vec<bool> = self.node.with_chain(|c| {
            found
                .iter()
                .map(|t| c.active_at(t.height) != Some(t.block_id))
                .collect()
        });
        let (lost_blocks, lost_units) = found
            .iter()
            .zip(&lost)
            .filter(|(_, l)| **l)
            .fold((0u64, 0u64), |(n, u), (t, _)| {
                (n + 1, u.saturating_add(t.reward))
            });
        let blocks = blocks.saturating_sub(lost_blocks);
        let earned = earned.saturating_sub(lost_units);
        let found: Vec<_> = found
            .into_iter()
            .zip(lost)
            .filter(|(_, l)| !*l)
            .map(|(t, _)| t)
            .collect();
        // The last twenty finds are enough for the screen; the counter and the
        // earnings carry the total since launch.
        let list: Vec<Json> = found
            .iter()
            .take(20)
            .map(|t| {
                Json::obj()
                    .set("height", Json::u64(t.height))
                    .set("block_id", Json::str(t.block_id.to_string()))
                    .set("reward", amount_json(Amount::from_units(t.reward)))
                    .set("timestamp", Json::u64(t.timestamp))
                    .build()
            })
            .collect();
        Json::obj()
            .set("active", Json::Bool(active))
            // Listening for incoming connections this session: with mining
            // on, the blocks found leave from a public address first. The
            // wallet page warns about it.
            .set("reachable", Json::Bool(self.reachable_session))
            // Behind Tor, being reachable is an onion service: nothing ties
            // the blocks found to an IP address, and no warning is due.
            .set("tor", Json::Bool(self.node.proxy().is_some()))
            .set(
                "possible",
                Json::Bool(self.mining.is_some() && self.wallet.is_some()),
            )
            .set("attempts_per_second", Json::Int(rate as i64))
            .set("total_attempts", Json::u64(total))
            .set("blocks_found", Json::u64(blocks))
            .set("blocks_lost_to_reorganizations", Json::u64(lost_blocks))
            .set("earned", amount_json(Amount::from_units(earned)))
            // A public explorer does not list the blocks its own node found:
            // they would tie its rewards to it (red-team campaign 6, O7).
            .set(
                "found",
                Json::array(if self.scans.is_some() {
                    Vec::new()
                } else {
                    list
                }),
            )
            // --- Memory: the whole point of this proof of work, and it was
            // shown nowhere.
            //
            // Q21 mines with a table that must fit in RAM, and that grows by
            // 5 % every 71 days. It is what makes a specialized machine
            // pointless: you cannot etch memory into silicon. The size used
            // **now**, on this machine, is therefore the figure that explains
            // why mining stays within everyone's reach - and it has to be
            // readable.
            .set("memory_bytes", Json::u64(mining_memory))
            .set("epoch_memory", Json::u64(epoch))
            .set("tip_time", Json::u64(tip_time))
            .set(
                "mean_block_seconds",
                mean_block_seconds.map_or(Json::Null, Json::u64),
            )
            .build()
    }

    /// What the network spends in work, and what cannot be deduced from it.
    ///
    /// # The question one would like to ask
    ///
    /// "How many miners are there?" Everyone asks it, and **no chain can
    /// answer it**. A miner does not announce itself; it lays down blocks.
    /// Nothing distinguishes a thousand machines from one person who owns a
    /// thousand, and nothing distinguishes one machine from someone who rents a
    /// thousand for an hour.
    ///
    /// We first tried counting the distinct miner key hashes in the recent
    /// blocks. That was already a lower bound and not a count; it became
    /// unusable the day the miner stopped reusing its address. It derives one
    /// per block found - so as not to publicly link all its rewards together -
    /// so that the number of distinct key hashes now equals the number of
    /// blocks. The good privacy property destroyed the bad measurement, and
    /// that is just fine.
    ///
    /// # The question that can be answered
    ///
    /// **How much work does the network spend?** That can be read from the
    /// difficulty: it adjusts so that a block lands every two minutes, so the
    /// accumulated work divided by the elapsed time is the rate of the whole
    /// network. It is a measurement, not a declaration, and nobody can inflate
    /// it without really spending.
    ///
    /// The rest - how many people, how many machines - is deduced by dividing
    /// by the rate of **one** machine, and the interface presents it as an
    /// equivalence, never as a headcount.
    fn getnetworkhashrate(&self) -> Json {
        // One day of blocks, or whatever exists if the chain is younger.
        const WINDOW: usize = 720;
        // Only the window's headers, read by height: copying every header of
        // the chain under the node's lock cost more with each block, for a
        // call anyone may make on a public explorer (red-team campaign 6, O1).
        // `slice` holds the headers from height `anchor` to the tip.
        let slice: Vec<crate::block::BlockHeader> = self.node.with_chain(|c| {
            let n = c.height() as usize + 1;
            // --- Genesis never counts as a starting point.
            //
            // Its timestamp is a protocol constant, not the moment someone
            // mined. On a young chain, the window included it and the
            // measured span became the distance between that constant and
            // today: 141 blocks mined in nine seconds announced themselves as
            // "371.8 days of chain", and the resulting rate was zero. The
            // anchor is the first block of the window: its timestamp opens
            // the interval, and the work is summed over the ones that follow
            // it. It never goes below height 1.
            let anchor = n.saturating_sub(WINDOW + 1).max(1);
            (anchor..n)
                .filter_map(|h| c.active_at(h as u64).and_then(|id| c.header_of(&id)))
                .collect()
        });
        let mut work: u128 = 0;
        for h in slice.iter().skip(1) {
            work = work.saturating_add(work_to_u128(crate::pow::block_work(h.bits)));
        }
        // A chain's timestamps are not monotonic: the median time rule lets a
        // block be earlier than its parent. So we take the extremes of the
        // slice, and refuse to divide by a zero or negative span rather than
        // announce an infinite rate.
        let (t0, t1) = (
            slice.first().map(|h| h.time).unwrap_or(0),
            slice.last().map(|h| h.time).unwrap_or(0),
        );
        let seconds = t1.saturating_sub(t0);
        let blocks = slice.len().saturating_sub(1) as u64;
        // --- The rate is computed in thousandths.
        //
        // The integer division `work / seconds` returned zero as soon as the
        // network produced less than one unit of work per second - which is
        // the normal case for a testnet with low difficulty. A zero reads as
        // "the network has stopped", and that was false. So we multiply before
        // dividing, and the unit announced is thousandths.
        let rate_milli = if seconds > 0 && blocks > 0 {
            work.saturating_mul(1000) / seconds as u128
        } else {
            0
        };

        Json::obj()
            .set("peers", Json::u64(self.node.peer_count() as u64))
            // --- The address book: the closest thing to a "how many
            // machines".
            //
            // The number of miners remains unknowable, and will stay so. But
            // the number of machines this node has **learned exist** is a fact:
            // each handshake exchanges addresses, and the address book keeps
            // them. It is not a headcount of the network - a machine that is
            // switched off still appears in it, a machine that has just
            // arrived does not yet - and the interface says so as is.
            .set("address_book", Json::u64(self.node.address_count() as u64))
            .set("blocks_examined", Json::u64(blocks))
            .set("seconds_examined", Json::u64(seconds))
            .set("total_work", Json::str(work.to_string()))
            .set("network_rate_milli", Json::str(rate_milli.to_string()))
            .set("measurable", Json::Bool(seconds > 0 && blocks > 0))
            .set(
                "note",
                Json::str(
                    "The number of miners cannot be known: a miner does not announce \
                     itself, and this one changes address at every block found. What \
                     can be measured is the work spent, read from the difficulty.",
                ),
            )
            .build()
    }

    /// Turns mining on or off.
    ///
    /// Filed among the wallet methods, for a fundamental reason: mining pays a
    /// subsidy to an address of the wallet. Without a wallet being served,
    /// allowing it would mean letting a page decide on work whose product would
    /// go nowhere.
    fn setmining(&self, params: &Json) -> Result<Json, Json> {
        let m = self
            .mining
            .as_ref()
            .ok_or_else(|| rpc_error(-32004, "this node cannot mine"))?;
        if self.wallet.is_none() {
            return Err(rpc_error(
                -32004,
                "mining requires a wallet: without one the subsidy would go nowhere",
            ));
        }
        let on = match params.get("active") {
            Some(Json::Bool(b)) => *b,
            _ => return Err(rpc_error(-32602, "boolean parameter `active` expected")),
        };
        m.set_active(on);
        Ok(self.getmining())
    }

    /// Changes the "is this node reachable from outside" setting.
    ///
    /// The change is written to disk and takes effect **at the next launch**:
    /// listening and opening the router port are decided at startup. The
    /// response says so, so that the interface does not suggest an immediate
    /// effect.
    fn setreachable(&self, params: &Json) -> Result<Json, Json> {
        // Reserved for the wallet: a public node does not let just anyone
        // reconfigure it.
        self.require_wallet()?;
        let on = match params.get("active") {
            Some(Json::Bool(b)) => *b,
            _ => return Err(rpc_error(-32602, "boolean parameter `active` expected")),
        };
        let set_fn = self.set_reachable.as_ref().ok_or_else(|| {
            rpc_error(
                ERR_INTERNAL,
                "this node does not know where to write this setting",
            )
        })?;
        set_fn(on).map_err(|e| rpc_error(ERR_INTERNAL, &format!("setting not saved: {e}")))?;
        // The choice is on disk: it becomes the wanted choice, which every
        // following `getinfo` will return. Without that, refreshing the page
        // repainted the launch value and canceled the click.
        self.reachable
            .store(on, std::sync::atomic::Ordering::SeqCst);
        Ok(Json::obj()
            .set("reachable", Json::Bool(on))
            .set("reachable_session", Json::Bool(self.reachable_session))
            .set("takes_effect", Json::str("at the next launch"))
            .build())
    }

    /// Changes the Tor setting. Like `setreachable`: written to disk, in
    /// effect at the next launch, and reserved for the wallet.
    fn settor(&self, params: &Json) -> Result<Json, Json> {
        self.require_wallet()?;
        let on = match params.get("active") {
            Some(Json::Bool(b)) => *b,
            _ => return Err(rpc_error(-32602, "boolean parameter `active` expected")),
        };
        let t = self.tor.as_ref().ok_or_else(|| {
            rpc_error(
                ERR_INTERNAL,
                "this node does not know where to write this setting",
            )
        })?;
        (t.set)(on).map_err(|e| rpc_error(ERR_INTERNAL, &format!("setting not saved: {e}")))?;
        t.wanted.store(on, std::sync::atomic::Ordering::SeqCst);
        Ok(Json::obj()
            .set("tor", Json::Bool(on))
            .set("tor_session", Json::Bool(self.node.proxy().is_some()))
            .set("takes_effect", Json::str("at the next launch"))
            .build())
    }

    fn getbalance(&self) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        // --- Do not copy the whole UTXO set at every call.
        //
        // `c.utxo.clone()` duplicated the entire UTXO set - hundreds of
        // mebibytes on a real chain - to read a balance, and a batch asked for
        // as many copies. We work under the lock, on a reference: the
        // computation is identical, the allocation goes away.
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let aside = self.aside();
        let (balance, n_spendable, immature, height, next, frozen, reused, committed, held) =
            self.node.with_chain_and_mempool(|c, m| {
                let height = c.height();
                // --- What a send can spend now, not what the chain holds.
                //
                // A coin a pending send of ours already spends, or one held
                // back for a channel, still sat in the balance until the next
                // block: after sending 1 of 15, the page showed 15, let a
                // send of 14.5 through its check, and the node refused it
                // (campaign 10, `regul`). The change of our own pending sends
                // counts, as a send may spend it.
                let coins = g.spendable(&c.utxo, height);
                let n_spendable = coins.len();
                let (free, held): (Vec<_>, Vec<_>) = coins
                    .iter()
                    .partition(|(o, _, _)| !m.spends(o) && !g.is_locked(o));
                let change: u64 = own_pending_coins(&g, c, m)
                    .iter()
                    .filter(|(o, _)| !g.is_locked(o))
                    .map(|(_, out)| out.value.units())
                    .sum();
                let balance = Amount::checked_sum(free.iter().map(|(_, o, _)| o.value))
                    .and_then(|a| a.checked_add(Amount::from_units(change)))
                    .unwrap_or(Amount::ZERO);
                let committed = Amount::checked_sum(held.iter().map(|(_, o, _)| o.value))
                    .unwrap_or(Amount::ZERO);
                // --- "When?" is the question people ask in front of a locked
                //     balance.
                //
                // The wallet announced a sum awaiting maturity without ever
                // saying on what date it would be released. A miner therefore
                // saw their earnings rise and their available balance stay at
                // zero, for hours, without the slightest landmark. Several took
                // it for a malfunction. So we return the height of the **next**
                // release and the amount it carries.
                //
                // The computation goes through the key hash index of the UTXO
                // set: this request comes back every six seconds, and a full
                // scan under the consensus lock would have frozen block
                // validation at the pace of the interface refresh.
                let (immature_amount, next_amount) = g.immature(&c.utxo, height);
                let immature = immature_amount.units();
                let next: Option<(u64, u64)> = next_amount.map(|(h, m)| (h, m.units()));
                // What a reused address has locked up. A one-time key signs
                // only once: the second coin received on the same address will
                // never be spendable. Keeping quiet about it would make funds
                // vanish without explanation; we name it, with its cause.
                let frozen = g.frozen_amount(&c.utxo, height);
                let reused = g.reused_addresses(&c.utxo, height).len();
                // What payments waiting to leave set aside (0.6.7): still
                // counted in `spendable`, which keeps its meaning; a send
                // must leave it there.
                let held = aside.amount(c, m);
                (
                    balance,
                    n_spendable,
                    immature,
                    height,
                    next,
                    frozen,
                    reused,
                    committed,
                    held,
                )
            });

        let mut response = Json::obj()
            .set("spendable", amount_json(balance))
            .set("held", amount_json(Amount::from_units(held)))
            .set("committed", amount_json(committed))
            .set("immature", amount_json(Amount::from_units(immature)))
            .set("spendable_outputs", Json::u64(n_spendable as u64))
            .set("derived_addresses", Json::u64(g.next_index() as u64))
            .set("height", Json::u64(height));
        if frozen.units() > 0 {
            response = response
                .set("frozen_by_reuse", amount_json(frozen))
                .set("reused_addresses", Json::u64(reused as u64))
                .set(
                    "warning",
                    Json::str(
                        "A one-time key signs only once: on an address that has \
                         received several payments, only the largest coin stays \
                         spendable. Give a new address for each payment.",
                    ),
                );
        }
        if let Some((free_at, released_amount)) = next {
            response = response
                .set("next_maturity_height", Json::u64(free_at))
                .set(
                    "next_maturity_blocks",
                    Json::u64(free_at.saturating_sub(height)),
                )
                .set(
                    "next_maturity_amount",
                    amount_json(Amount::from_units(released_amount)),
                );
        }
        Ok(response.build())
    }

    fn getnewaddress(&self) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let a = g.request_address();
        // The index counter has just moved forward: without a write, a restart
        // would hand out the same address again. So we do not give it out if
        // the disk has not seen it.
        self.save_wallet(&g).map_err(|e| {
            rpc_error(
                ERR_WALLET,
                &format!("address not saved, so not handed out: {e}"),
            )
        })?;
        Ok(Json::obj()
            .set("address", Json::str(a.to_string_bech32()))
            .set("scheme", Json::str(a.scheme.name()))
            .set("one_time", Json::Bool(a.scheme.is_one_time()))
            .set(
                "warning",
                Json::str(if a.scheme.is_one_time() {
                    "One-time address: Lamport reveals the private key if it signs \
                     twice. Never reuse it."
                } else {
                    "Address reusable without weakening the key. A new address per \
                     payment is still recommended, for privacy."
                }),
            )
            .build())
    }

    fn sendtoaddress(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;

        let address = params
            .get("address")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'address' expected"))?;
        let units = params
            .get("units")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| rpc_error(ERR_PARAMS, "parameter 'units' expected (integer)"))?;
        // --- A badly typed fee must not become the default fee.
        //
        // `.and_then(as_u64).unwrap_or(1_000)` silently replaced any unreadable
        // value with the default value: the transaction built was not the one
        // the client had written. A field that is present and invalid is an
        // error, not an invitation to guess.
        //
        // Absent, the fee is computed on the transaction really built (see
        // `automatic_fee`).
        let fee = read_fee(params)?;

        let dest = Address::parse_on(address, self.network)
            .map_err(|e| rpc_error(ERR_PARAMS, &format!("invalid address: {e:?}")))?;

        let max_fee = max_fee_param(params)?;
        let priority = read_priority(params)?;
        let explicit = fee.is_some();
        let (tx, txid, fee) = self.spend(
            w,
            &[(dest, Amount::from_units(units))],
            fee,
            max_fee,
            priority,
        )?;

        self.node.announce_tx(txid);

        Ok(Json::obj()
            .set("txid", Json::str(txid.to_hex()))
            .set("fee", amount_json(Amount::from_units(fee)))
            .set("rate_per_kilo_weight", Json::u64(paid_rate(&tx, fee)))
            .set("may_wait", Json::Bool(self.may_wait(explicit)))
            .set("priority", priority_json(priority, explicit))
            .set("transaction", tx_json(&tx, self.network))
            .build())
    }

    /// Builds, saves, signs and places a spend in the mempool - in three
    /// steps, so as never to seal the wallet under the chain lock.
    ///
    /// # The defect this closes
    ///
    /// The write-ahead is necessary: the indices must be on disk before the
    /// signature. But it was done **under the chain and mempool lock**, and
    /// writing the wallet means sealing it - Argon2id, 64 MiB, three passes: a
    /// third of a second on a PC, a second on a Raspberry Pi. Block validation
    /// and serving peers stopped at every send, for the duration of a key
    /// derivation that has nothing to do with them.
    ///
    /// # The three steps
    ///
    /// 1. Under the lock: scan the blocks not seen yet (one-time scheme),
    ///    choose the coins, check the keys, **reserve** the indices.
    /// 2. Without the lock: write the wallet. A failure lifts the reservation,
    ///    and nothing was signed.
    /// 3. Under the lock: check again that the coins are still there, sign,
    ///    accept into the mempool. A coin that has disappeared in the meantime
    ///    lifts the reservation, and the caller starts over.
    ///
    /// The wallet lock, on the other hand, is held from start to finish: it
    /// only protects the wallet, and nobody else waits for it during a send.
    ///
    /// `fee`: `None` computes it on the transaction really built. The fee
    /// paid is returned with the transaction.
    ///
    /// The change of the wallet's own pending sends can be spent (see
    /// [`own_pending_coins`]): the confirmed coins all committed no longer
    /// mean waiting for a block.
    fn spend(
        &self,
        w: &Arc<Mutex<Wallet>>,
        destinations: &[(crate::address::Address, Amount)],
        fee: Option<u64>,
        max_fee: Option<u64>,
        priority: crate::mempool::Priority,
    ) -> Result<(crate::tx::Transaction, crate::hash::Hash256, u64), Json> {
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let prepare = self.prepare_spend(&mut g, destinations, fee, priority)?;
        // What the spend pays in all: the fee, and change too small to keep,
        // which goes to the fee. Above what the holder confirmed on the
        // preview, it is refused, never paid: nothing is signed yet.
        let fee = prepare.fee_paid();
        if let Some(limit) = max_fee.filter(|l| fee > *l) {
            g.cancel_spend(prepare);
            return Err(fee_rose(fee, limit));
        }

        // 2. Write-ahead, outside the chain lock: the reserved indices reach
        //    the disk before the slightest signature exists. A failure signs
        //    nothing and gives the indices back.
        if self.save_wallet(&g).is_err() {
            g.cancel_spend(prepare);
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        self.sign_and_accept(&mut g, prepare, fee)
    }

    /// The fee a spend to `destinations` would pay in all, change too small
    /// to keep included: prepared, then given back. Nothing is reserved or
    /// signed.
    #[cfg(feature = "mldsa")]
    fn spend_fee_preview(
        &self,
        w: &Arc<Mutex<Wallet>>,
        destinations: &[(crate::address::Address, Amount)],
    ) -> Result<u64, Json> {
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let before = g.next_index();
        let prepare =
            self.prepare_spend(&mut g, destinations, None, crate::mempool::Priority::Normal)?;
        let fee = prepare.fee_paid();
        g.cancel_spend(prepare);
        // The change address derived for the preview, and only it, is given
        // back: the lock was held throughout, so nothing else took an index
        // meanwhile.
        if g.next_index() == before.saturating_add(1) {
            g.rewind_addresses(before);
        }
        Ok(fee)
    }

    /// Step 1 of a spend: coins chosen and reserved, change address derived,
    /// nothing signed. `fee` given is the fee asked for; none, the automatic
    /// one. What held payments set aside stays untouched (0.6.7).
    fn prepare_spend(
        &self,
        g: &mut Wallet,
        destinations: &[(crate::address::Address, Amount)],
        fee: Option<u64>,
        priority: crate::mempool::Priority,
    ) -> Result<crate::wallet::PreparedSpend, Json> {
        let fee = match fee {
            Some(f) => FeeAsk::Given(f),
            None => FeeAsk::Automatic(priority),
        };
        let aside = self.aside();
        self.prepare_spend_with(g, destinations, fee, None, &aside)
            .map_err(spend_refusal)
    }

    /// [`Self::prepare_spend`], refused before anything is reserved when it
    /// would pay more than `max_fee` in fee, change too small to keep
    /// included, or spend what `aside` sets aside.
    ///
    /// # The set-aside rule (0.6.7)
    ///
    /// A held payment sets aside its total and its maximum fee until it
    /// leaves. Any other spend must leave at least that much spendable, or
    /// the payment the holder accepted to hold could no longer leave: what
    /// the spend would debit, read from the selection it makes, plus what is
    /// set aside, must fit in what a send can spend now. With nothing held
    /// and no `max_fee`, nothing more is read than before. The coins of a
    /// payment leaving are never chosen.
    fn prepare_spend_with(
        &self,
        g: &mut Wallet,
        destinations: &[(crate::address::Address, Amount)],
        fee: FeeAsk,
        max_fee: Option<u64>,
        aside: &Aside,
    ) -> Result<crate::wallet::PreparedSpend, SpendRefusal> {
        // 1. Reservation, under the chain lock - without the mempool, which is
        //    not needed yet.
        //
        // On a reference, never on a copy: copying the UTXO set to build a
        // transaction cost hundreds of mebibytes on a real chain, and a batch
        // asked for as many copies.
        // The coins already spent by a pending transaction are left out: they
        // stay in the confirmed set until the next block, and choosing them
        // again built a double spend that the mempool refused. A wallet could
        // then send only one payment per block.
        let prepare = self.node.with_chain_and_mempool(|c, m| {
            // A one-time scheme must know which keys have already signed up to
            // the tip: the blocks that arrived since the last scan are reread
            // here. They are recent, so in memory; if one is missing, we refuse
            // rather than sign blindly.
            if g.scheme().is_one_time() && g.verified_up_to() < c.height() {
                g.scan_chain(c.height(), |h| c.block_at(h));
                if g.verified_up_to() < c.height() {
                    return Err(SpendRefusal::Fee(FeeRefusal::Wallet(
                        crate::wallet::WalletError::VerificationBehind {
                            verified: g.verified_up_to(),
                            height: c.height(),
                        },
                    )));
                }
            }
            let mut pending = own_pending_coins(g, c, m);
            // The wallet's coins, read once for every pass of the fee and for
            // the spend: each read walks all its addresses, under this lock
            // (see `Wallet::select_coins_among`). Sorted once as the passes
            // take them, each pass finds them in order.
            let mut coins = g.spendable(&c.utxo, c.height());
            aside.spare(&mut coins, &mut pending);
            crate::wallet::largest_first(&mut coins);
            let total_out = destinations
                .iter()
                .try_fold(0u64, |a, (_, v)| a.checked_add(v.units()));
            let out_of_range = || FeeRefusal::Wallet(crate::wallet::WalletError::AmountOutOfRange);
            let n = destinations.len() as u64;
            let fee = match fee {
                FeeAsk::Given(f) => Ok(f),
                FeeAsk::Automatic(priority) => total_out.ok_or_else(out_of_range).and_then(|t| {
                    automatic_fee(g, m, &coins, t, n, &pending, priority).map(|e| e.fee)
                }),
                // Just above the entry price of the transaction each pass
                // builds: its size decides what it must push out.
                FeeAsk::AboveEntry => total_out.ok_or_else(out_of_range).and_then(|t| {
                    let above_entry = |weight: u64, size: u64| {
                        let size = usize::try_from(size).unwrap_or(usize::MAX);
                        let entry = m
                            .entry_fee_rate(size)
                            .ok_or(FeeRefusal::Pool(crate::mempool::NoAutomaticRate::NoRoom))?;
                        Ok(fee_at_rate(weight, entry.saturating_add(1)).max(DEFAULT_FEE))
                    };
                    fee_for_selection(g, m, &coins, t, n, &pending, &above_entry).map(|e| e.fee)
                }),
            };
            // The pool refuses what the wallet would pay: said now, nothing
            // reserved. The wallet's own reasons go on to the checks below.
            let fee = match fee {
                Ok(f) => Ok(f),
                Err(FeeRefusal::Pool(e)) => return Err(SpendRefusal::Fee(FeeRefusal::Pool(e))),
                Err(FeeRefusal::Wallet(e)) => Err(e),
            };
            // What it would debit, against the most accepted and against what
            // held payments set aside: before anything is reserved.
            if let (Ok(fee), Some(total_out)) = (&fee, total_out) {
                let held = aside.amount(c, m);
                if held > 0 || max_fee.is_some() {
                    if let Some((debit, paid)) = dry_debit(g, m, &coins, &pending, total_out, *fee)
                    {
                        if max_fee.is_some_and(|l| paid > l) {
                            return Err(SpendRefusal::FeeAbove);
                        }
                        let available = if held > 0 { spendable_now(g, c, m) } else { 0 };
                        if held > 0 && debit.saturating_add(held) > available {
                            return Err(SpendRefusal::SetAside { held, available });
                        }
                    }
                }
            }
            let r = fee.and_then(|fee| {
                g.prepare_spend_among(
                    &coins,
                    c.height(),
                    destinations,
                    Amount::from_units(fee),
                    &|o| m.spends(o),
                    &pending,
                )
                .map(|p| (p, fee))
            });
            if let Err(crate::wallet::WalletError::InsufficientFunds { requested, .. }) = &r {
                if waits_for_a_block(g, m, &coins, *requested) {
                    return Err(SpendRefusal::Pending);
                }
            }
            r.map_err(|e| SpendRefusal::Fee(FeeRefusal::Wallet(e)))
        });
        let (prepare, _) = prepare?;
        Ok(prepare)
    }

    /// Steps 3 and 4 of a spend: signed and handed to the mempool.
    fn sign_and_accept(
        &self,
        g: &mut Wallet,
        prepare: crate::wallet::PreparedSpend,
        fee: u64,
    ) -> Result<(crate::tx::Transaction, crate::hash::Hash256, u64), Json> {
        // 3. Signature and acceptance, under the chain and mempool lock: both
        //    live under the same one, and taking one inside the other would
        //    freeze the node.
        //    The coins are checked against the mempool's view: a pending coin
        //    must still be there, and a confirmed one must not have been taken
        //    by another pending send in the meantime.
        let result = self.node.with_chain_and_mempool(|c, m| {
            let tx = g.sign_spend(&m.view(&c.utxo), prepare)?;
            let r = m.accept_local(&tx, &c.utxo, self.network, c.height());
            Ok((tx, r))
        });
        self.save_after_signing(g);
        let (tx, accepted) = result.map_err(|e| rpc_error(ERR_WALLET, wallet_message(&e)))?;
        let txid = accepted.map_err(|e| rpc_error(ERR_WALLET, &mempool_message(&e)))?;
        Ok((tx, txid, fee))
    }

    /// Gathers the wallet's smallest confirmed coins into one, on a fresh
    /// address of its own. Same three steps as a send (prepare under the
    /// lock, write the wallet outside it, sign and accept under it again);
    /// the fee is computed on the transaction built.
    fn consolidate(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let max_inputs = match params.get("max_inputs") {
            None | Some(Json::Null) => DEFAULT_CONSOLIDATION_INPUTS,
            Some(v) => v.as_u64().filter(|n| *n >= 2).ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "parameter 'max_inputs': an integer of at least 2",
                )
            })? as usize,
        };
        let preview = read_preview(params)?;
        let max_fee = max_fee_param(params)?;
        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        // Gathered to itself, the wallet loses only the fee: refused when it
        // would eat into what held payments set aside, and the coins of a
        // payment leaving are never gathered (review C2).
        let aside = self.aside();
        let scheme = g.scheme();
        let fee_for = |rate: u64| {
            move |n: usize| {
                let n = n as u64;
                let base_size = 8 + n * 48 + 41;
                let witness = n * (scheme.pubkey_len() as u64 + scheme.sig_len() as u64);
                let weight = base_size * WITNESS_DISCOUNT + witness + WEIGHT_PER_OUTPUT;
                weight.saturating_mul(rate).div_ceil(1000).max(DEFAULT_FEE)
            }
        };
        // The preview: what would be gathered and what it costs, nothing
        // reserved, no address derived. The page shows it before the holder
        // confirms; the confirmation then sends `max_fee`, so a fee that rose
        // in between is refused rather than paid.
        if preview {
            let estimate = self.node.with_chain_and_mempool(|c, m| {
                if g.scheme().is_one_time() && g.verified_up_to() < c.height() {
                    g.scan_chain(c.height(), |h| c.block_at(h));
                }
                let f = fee_for(m.automatic_fee_rate());
                let avoid = |o: &crate::tx::OutPoint| m.spends(o) || aside.avoid.contains(o);
                let estimate = g
                    .consolidation_estimate(&c.utxo, c.height(), max_inputs, &avoid, &f)
                    .map_err(|e| rpc_error(ERR_WALLET, wallet_message(&e)))?;
                leaves_set_aside(&aside, &g, c, m, estimate.2)
                    .map_err(|e| rpc_error(ERR_WALLET, &e))?;
                Ok(estimate)
            });
            let (coins, total, fee) = estimate?;
            return Ok(Json::obj()
                .set("preview", Json::Bool(true))
                .set("coins_gathered", Json::u64(coins as u64))
                .set("total", amount_json(Amount::from_units(total)))
                .set("amount", amount_json(Amount::from_units(total - fee)))
                .set("fee", amount_json(Amount::from_units(fee)))
                .build());
        }
        let prepared = self.node.with_chain_and_mempool(|c, m| {
            // As a send does: a one-time scheme first learns which of its
            // keys already signed up to the tip, or the gathered output could
            // land on one of them (red-team campaign 6, S1b).
            let refuse = |e: crate::wallet::WalletError| rpc_error(ERR_WALLET, wallet_message(&e));
            if g.scheme().is_one_time() && g.verified_up_to() < c.height() {
                g.scan_chain(c.height(), |h| c.block_at(h));
                if g.verified_up_to() < c.height() {
                    return Err(refuse(crate::wallet::WalletError::VerificationBehind {
                        verified: g.verified_up_to(),
                        height: c.height(),
                    }));
                }
            }
            let f = fee_for(m.automatic_fee_rate());
            let avoid = |o: &crate::tx::OutPoint| m.spends(o) || aside.avoid.contains(o);
            // Its fee, read before anything is reserved, against what is set
            // aside.
            if aside.amount(c, m) > 0 {
                let (_, _, fee) = g
                    .consolidation_estimate(&c.utxo, c.height(), max_inputs, &avoid, &f)
                    .map_err(refuse)?;
                leaves_set_aside(&aside, &g, c, m, fee).map_err(|e| rpc_error(ERR_WALLET, &e))?;
            }
            g.prepare_consolidation(&c.utxo, c.height(), max_inputs, &avoid, &f)
                .map_err(refuse)
        });
        let (prepare, fee) = prepared?;
        if let Some(limit) = max_fee.filter(|l| fee > *l) {
            g.cancel_spend(prepare);
            return Err(fee_rose(fee, limit));
        }
        let inputs = prepare.indices().len() as u64;
        if self.save_wallet(&g).is_err() {
            g.cancel_spend(prepare);
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        let result = self.node.with_chain_and_mempool(|c, m| {
            let tx = g.sign_spend(&m.view(&c.utxo), prepare)?;
            let r = m.accept_local(&tx, &c.utxo, self.network, c.height());
            Ok((tx, r))
        });
        self.save_after_signing(&g);
        drop(g);
        let (tx, accepted) = result.map_err(|e| rpc_error(ERR_WALLET, wallet_message(&e)))?;
        let txid = accepted.map_err(|e| rpc_error(ERR_WALLET, &mempool_message(&e)))?;
        self.node.announce_tx(txid);
        let gathered = tx.outputs.first().map(|o| o.value).unwrap_or(Amount::ZERO);
        Ok(Json::obj()
            .set("txid", Json::str(txid.to_hex()))
            .set("coins_gathered", Json::u64(inputs))
            .set("amount", amount_json(gathered))
            .set("fee", amount_json(Amount::from_units(fee)))
            .build())
    }

    /// Pays several recipients in **a single** transaction.
    ///
    /// Same path as `sendtoaddress` - a single lock to build and accept, the
    /// consumed key written to disk whatever happens - but over a list of
    /// outputs. The number of recipients is bounded: an oversized transaction
    /// would be rejected by weight anyway, and a plain cap is better than an
    /// obscure rejection from the mempool.
    fn sendmany(&self, params: &Json) -> Result<Json, Json> {
        const MAX_RECIPIENTS: usize = 1000;
        let w = self.require_wallet()?;

        let list = params
            .get("destinations")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "parameter 'destinations' expected: a list of {address, units} objects",
                )
            })?;
        if list.is_empty() {
            return Err(rpc_error(ERR_PARAMS, "at least one recipient is expected"));
        }
        if list.len() > MAX_RECIPIENTS {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!("at most {MAX_RECIPIENTS} recipients per send"),
            ));
        }

        let mut destinations = Vec::with_capacity(list.len());
        for d in list {
            let address = d.get("address").and_then(|v| v.as_str()).ok_or_else(|| {
                rpc_error(ERR_PARAMS, "each destination expects an 'address' field")
            })?;
            let units = d.get("units").and_then(|v| v.as_u64()).ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "each destination expects a 'units' field (integer)",
                )
            })?;
            let dest = Address::parse_on(address, self.network)
                .map_err(|e| rpc_error(ERR_PARAMS, &format!("invalid address: {e:?}")))?;
            destinations.push((dest, Amount::from_units(units)));
        }

        let fee = read_fee(params)?;

        // The same path as `sendtoaddress`. Before 0.4.5, a batch took coins
        // already spent by a pending send (refused as a double spend), and
        // sealed the wallet under the chain lock.
        let max_fee = max_fee_param(params)?;
        let priority = read_priority(params)?;
        let explicit = fee.is_some();
        let (tx, txid, fee) = self.spend(w, &destinations, fee, max_fee, priority)?;

        self.node.announce_tx(txid);

        Ok(Json::obj()
            .set("txid", Json::str(txid.to_hex()))
            .set("fee", amount_json(Amount::from_units(fee)))
            .set("rate_per_kilo_weight", Json::u64(paid_rate(&tx, fee)))
            .set("may_wait", Json::Bool(self.may_wait(explicit)))
            .set("priority", priority_json(priority, explicit))
            .set("recipients", Json::u64(destinations.len() as u64))
            .set("transaction", tx_json(&tx, self.network))
            .build())
    }

    // -----------------------------------------------------------------------
    // Held payments (0.6.7)
    // -----------------------------------------------------------------------

    /// What every held payment sets aside, as any other spend must leave it.
    ///
    /// Read before the node's lock is taken, with the wallet's held by the
    /// caller: wallet, held payments, node, always in that order.
    fn aside(&self) -> Aside {
        aside_of(&self.held, None)
    }

    /// Holds a payment the network is too full to take now, for the node to
    /// send it by itself later, after the holder's explicit yes (0.6.7, see
    /// [`crate::held`]).
    ///
    /// `preview: true` checks what a send would refuse anyway, whatever the
    /// pool: the address, the minimum amount, the funds, counting what held
    /// payments already set aside, and too many coins for one transaction,
    /// with the coin selection of a send at the cap. It answers the maximum
    /// fee to propose: the fee at [`crate::mempool::MAX_AUTOMATIC_FEE_RATE`].
    /// Nothing is written, reserved or derived.
    ///
    /// Without it, `max_fee`, `request_id` and `accept: true` are required:
    /// the same checks, then the payment is written as waiting, on disk,
    /// before the answer. A second call with the same `request_id` answers
    /// that payment and holds nothing more: two windows, a double click on
    /// the same dialog.
    ///
    /// `sendtoaddress` and `sendmany` never hold anything: a program that
    /// calls them keeps the answers it had.
    fn holdpayment(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let destinations = read_hold_destinations(params, self.network)?;
        let priority = read_priority(params)?;
        let preview = read_preview(params)?;
        let terms = if preview {
            None
        } else {
            Some(read_hold_terms(params)?)
        };
        // The openings of channels sent and not funded yet take coins of the
        // wallet once their peer answers: counted as spent already, each
        // with the most its funding pays (review C2). Asked of the channel
        // manager before the wallet's lock is taken, as `channelopen` does.
        #[cfg(feature = "mldsa")]
        let opening: u64 = self.channels.as_ref().map_or(0, |mgr| {
            mgr.openings_to_fund(u64::MAX).iter().fold(0u64, |a, v| {
                a.saturating_add(*v)
                    .saturating_add(CHANNEL_FUND_FEE_AT_MOST)
            })
        });
        #[cfg(not(feature = "mldsa"))]
        let opening = 0u64;
        // Held from the checks to the record: no send takes the funds in
        // between.
        let g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        if let Some(t) = &terms {
            if let Some(p) = self.held.by_request(&t.request_id) {
                return Ok(held_answer(&p));
            }
        }
        let aside = self.aside();
        let max_fee = terms.as_ref().map(|t| t.max_fee);
        let checked = self.node.with_chain_and_mempool(|c, m| {
            let mut pending = own_pending_coins(&g, c, m);
            let mut coins = g.spendable(&c.utxo, c.height());
            aside.spare(&mut coins, &mut pending);
            crate::wallet::largest_first(&mut coins);
            let refuse = |e: crate::wallet::WalletError| rpc_error(ERR_WALLET, wallet_message(&e));
            let mut total_out = 0u64;
            for (_, v) in &destinations {
                use crate::wallet::WalletError as W;
                if v.units() == 0 {
                    return Err(refuse(W::ZeroAmount));
                }
                if v.units() < MIN_OUTPUT_VALUE {
                    return Err(refuse(W::AmountBelowFloor {
                        minimum: MIN_OUTPUT_VALUE,
                        received: v.units(),
                    }));
                }
                total_out = total_out
                    .checked_add(v.units())
                    .filter(|t| *t <= MAX_SUPPLY)
                    .ok_or_else(|| refuse(W::AmountOutOfRange))?;
            }
            let n = destinations.len() as u64;
            let estimate =
                match fee_for_selection(&g, m, &coins, total_out, n, &pending, &fee_at_cap) {
                    Ok(e) => e,
                    Err(FeeRefusal::Wallet(crate::wallet::WalletError::InsufficientFunds {
                        requested,
                        ..
                    })) if waits_for_a_block(&g, m, &coins, requested) => {
                        return Err(rpc_error(ERR_WALLET, PENDING_FUNDS))
                    }
                    Err(e) => return Err(fee_refusal(e)),
                };
            // Change too small to keep goes to the fee, as in a send.
            let suggested = if estimate.change < MIN_OUTPUT_VALUE {
                estimate.fee.saturating_add(estimate.change)
            } else {
                estimate.fee
            };
            // What this payment will set aside, beside what the others
            // already do and what channel openings will take, must fit in
            // what a send can spend now.
            let held = aside.amount(c, m);
            let available = spendable_now(&g, c, m);
            let own = total_out.saturating_add(max_fee.unwrap_or(suggested));
            if own.saturating_add(held).saturating_add(opening) > available {
                return Err(if opening > 0 {
                    rpc_error(
                        ERR_WALLET,
                        &format!(
                            "{} Q21 goes to channel openings waiting for their peer, and {} Q21 \
                             is set aside for payments waiting to leave: {} Q21 can be spent \
                             now, fee included. Nothing was held",
                            Amount::from_units(opening),
                            Amount::from_units(held),
                            Amount::from_units(
                                available.saturating_sub(held).saturating_sub(opening)
                            )
                        ),
                    )
                } else if held > 0 {
                    rpc_error(ERR_WALLET, &set_aside_message(held, available))
                } else {
                    refuse(crate::wallet::WalletError::InsufficientFunds {
                        available: 0,
                        requested: 0,
                    })
                });
            }
            Ok((suggested, total_out))
        });
        let (suggested, total) = checked?;
        let Some(terms) = terms else {
            // The recipients as the node read them, in their standard form:
            // the dialog shows the address that will be paid, not the one
            // typed (as `preparesend` does).
            let read: Vec<Json> = destinations
                .iter()
                .map(|(a, v)| {
                    Json::obj()
                        .set("address", Json::str(a.to_string_bech32()))
                        .set("units", Json::u64(v.units()))
                        .build()
                })
                .collect();
            return Ok(Json::obj()
                .set("preview", Json::Bool(true))
                .set("destinations", Json::array(read))
                .set(
                    "max_fee_suggested",
                    amount_json(Amount::from_units(suggested)),
                )
                .set("total", amount_json(Amount::from_units(total)))
                .set(
                    "deadline_hours",
                    Json::u64(crate::held::HOLD_SECONDS / 3_600),
                )
                .build());
        };
        let id = crate::rng::bytes::<16>().map_err(|_| {
            rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::RandomnessUnavailable),
            )
        })?;
        let now = self.held.now();
        let p = crate::held::HeldPayment {
            id,
            request_id: terms.request_id,
            destinations: destinations
                .iter()
                .map(|(a, v)| (a.to_string_bech32(), v.units()))
                .collect(),
            max_fee: terms.max_fee,
            priority,
            created: now,
            deadline: now.saturating_add(crate::held::HOLD_SECONDS),
            state: crate::held::HeldState::Waiting,
        };
        self.held.add(p.clone()).map_err(|e| match e {
            crate::held::HeldError::TooMany => rpc_error(
                ERR_WALLET,
                &format!(
                    "at most {} payments can wait at once: cancel one, or wait for one to leave",
                    crate::held::MAX_ACTIVE
                ),
            ),
            crate::held::HeldError::NotWritten(e) => rpc_error(
                ERR_WALLET,
                &format!("the payment could not be written to disk, so it is not held: {e}"),
            ),
            _ => rpc_error(ERR_INTERNAL, "the payment could not be held"),
        })?;
        drop(g);
        println!(
            "  held payment {}: waiting to send {} Q21, at most {} Q21 of fee, 24 hours at most",
            short_id(&p.id),
            Amount::from_units(p.total()),
            Amount::from_units(p.max_fee)
        );
        Ok(held_answer(&p))
    }

    /// Every held payment, those waiting or leaving first, the oldest first,
    /// then those finished in the last 48 hours; and what they set aside.
    fn listheldpayments(&self) -> Result<Json, Json> {
        self.require_wallet()?;
        let now = self.held.now();
        let mut payments = self.held.list();
        payments.sort_by_key(|p| (!p.state.is_active(), p.created, p.id));
        let aside = self.aside();
        let set_aside = self.node.with_chain_and_mempool(|c, m| aside.amount(c, m));
        let mut answer = Json::obj()
            .set(
                "payments",
                Json::array(payments.iter().map(|p| held_json(p, now)).collect()),
            )
            .set("set_aside", amount_json(Amount::from_units(set_aside)));
        // The file could not be read and was kept aside, or not even that
        // (review M4): said, for the page to show it; absent when all is
        // well.
        if let Some(problem) = self.held.store_problem() {
            answer = answer.set("store_problem", Json::str(problem));
        }
        Ok(answer.build())
    }

    /// Cancels a held payment that has not left. One leaving at that very
    /// moment can no longer be canceled, and the answer says so; one already
    /// canceled or expired answers its state again.
    fn cancelheldpayment(&self, params: &Json) -> Result<Json, Json> {
        use crate::held::{HeldError, HeldState};
        self.require_wallet()?;
        let id = params
            .get("id")
            .and_then(|v| v.as_str())
            .and_then(crate::held::parse_id)
            .ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "parameter 'id' expected: the identifier of a held payment",
                )
            })?;
        let answer = |state: &str| {
            Json::obj()
                .set("id", Json::str(crate::held::id_hex(&id)))
                .set("state", Json::str(state))
                .build()
        };
        let now = self.held.now();
        match self.held.change(
            &id,
            |s| *s == HeldState::Waiting,
            HeldState::Canceled { at: now },
        ) {
            Ok(_) => {
                println!(
                    "  held payment {}: canceled by the holder, nothing was sent",
                    short_id(&id)
                );
                Ok(answer("canceled"))
            }
            Err(HeldError::Unknown) => Err(rpc_error(
                ERR_NOT_FOUND,
                "no held payment has this identifier",
            )),
            Err(HeldError::State(HeldState::Departing { .. })) => Err(rpc_error(
                ERR_WALLET,
                "this payment is leaving right now: it can no longer be canceled. \
                 Look at its state again in a moment",
            )),
            Err(HeldError::State(HeldState::Sent { txid, .. })) => Err(rpc_error(
                ERR_WALLET,
                &format!(
                    "this payment has already left, in transaction {}: it can no longer \
                     be canceled",
                    txid.to_hex()
                ),
            )),
            Err(HeldError::State(s)) => Ok(answer(s.name())),
            Err(HeldError::NotWritten(e)) => Err(rpc_error(
                ERR_INTERNAL,
                &format!(
                    "the cancellation could not be written to disk: the payment still \
                     waits. Try again ({e})"
                ),
            )),
            Err(HeldError::TooMany) => Err(rpc_error(ERR_INTERNAL, "unexpected")),
        }
    }

    /// Gives each held payment its chance to leave (0.6.7, see
    /// [`crate::held`]). The node calls it about every fifteen seconds, at
    /// once when the tip moves, and once at startup after its own pending
    /// payments are back in its pool.
    ///
    /// The oldest first, each under the wallet's lock from start to end, as
    /// a send, and under the hold a shutdown waits for (see
    /// [`crate::shutdown::begin_send`]):
    /// - past its deadline, a waiting payment is expired: nothing was sent;
    /// - a waiting one leaves if the pool lets it in at a fee within its
    ///   maximum (see [`Self::held_leave`]), once the node follows the
    ///   network (see [`held_may_leave`]), and not again soon after the pool
    ///   refused it (see [`crate::held::Backoff`]); otherwise it keeps
    ///   waiting, without a word in the log;
    /// - one found leaving, after a crash or a refusal, is looked for and
    ///   offered again as it is, never rebuilt, at once (see
    ///   [`Self::held_recover`]).
    pub fn held_tick(&self) {
        use crate::held::HeldState;
        let Some(w) = self.wallet.as_ref() else {
            return;
        };
        let now = self.held.now();
        // Noted at every pass, payments or not: how long a peer has been
        // there is counted from the first pass that saw one.
        let (peers, behind) = self.held.peer_view(|| {
            (
                self.node.peer_count_established(),
                self.node.max_announced_height() > self.node.height(),
            )
        });
        let since = self.held.note_peers(peers > 0, now);
        let ids = self.held.active_ids();
        if ids.is_empty() {
            self.held.prune(now);
            return;
        }
        let open = held_may_leave(
            self.network,
            peers,
            behind,
            since.map(|s| now.saturating_sub(s)),
        );
        let tip = self.node.with_chain(|c| c.tip_id());
        for id in ids {
            let Some(_sending) = crate::shutdown::begin_send() else {
                return;
            };
            let Ok(mut g) = w.lock() else {
                return;
            };
            // Read again under the wallet's lock: a pass that held it before
            // may have moved this payment, and only such a pass does.
            let Some(p) = self.held.get(&id) else {
                continue;
            };
            let now = self.held.now();
            match &p.state {
                HeldState::Waiting if now >= p.deadline => {
                    // Not in the arm's guard: were the change refused, the
                    // next arm would let the payment leave past its deadline.
                    let expired = self.held.change(
                        &id,
                        |s| *s == HeldState::Waiting,
                        HeldState::Expired { at: now },
                    );
                    if expired.is_ok() {
                        println!(
                            "  held payment {}: not sent within 24 hours, expired: nothing \
                             was sent or debited",
                            short_id(&id)
                        );
                    }
                }
                HeldState::Waiting => {
                    if !open {
                        continue;
                    }
                    if let Some(b) = self.held.backoff(&id) {
                        if now < b.until || tip == b.tip {
                            continue;
                        }
                        self.held.set_backoff(&id, None);
                    }
                    self.held_leave(&mut g, &p, tip);
                }
                HeldState::Departing { tx, height } => {
                    self.held_recover(&p, tx, *height, now, open)
                }
                _ => {}
            }
        }
        self.held.prune(self.held.now());
    }

    /// A waiting payment leaves, once only.
    ///
    /// 1. Prepared as a send would be, at its priority; when the pool asks
    ///    more than the cap, or when the fee at its priority comes out above
    ///    its maximum (more coins than at the yes, a busier pool), just
    ///    above the pool's entry price, if that fits. Refused before
    ///    anything is reserved if the fee, change too small to keep
    ///    included, is above the payment's maximum, or if it would take what
    ///    the payments held before it set aside. The wallet is written
    ///    before anything is signed.
    /// 2. Signed under the node's lock, not offered yet.
    /// 3. Written as leaving, with that transaction, outside the lock; only
    ///    if it still waits: a cancellation that came meanwhile wins, and
    ///    the transaction, never offered, is dropped.
    /// 4. Offered to the pool under the lock. Accepted, it is written to the
    ///    wallet's pending payments as the lock is let go, then the payment
    ///    is written as sent, and relayed. Refused, it was never accepted
    ///    nor relayed: it is dropped, and the payment waits again.
    ///
    /// A crash between two steps leaves either a payment still waiting with
    /// no transaction anywhere (before 3), or one leaving with its only
    /// transaction (after 3): [`Self::held_recover`] takes it from there.
    ///
    /// # After a refusal (review M5)
    ///
    /// A transaction refused at 4, or whose leaving could not be written at
    /// 3, is dropped: on a scheme whose keys sign more than once, its change
    /// address is given back, as for a preview; and the payment is not tried
    /// again before [`crate::held::BACKOFF_SECONDS`] and a new block,
    /// whichever comes later. A pool that kept refusing took an address every
    /// fifteen seconds, and on one-time keys a signed key each time.
    fn held_leave(&self, g: &mut Wallet, p: &crate::held::HeldPayment, tip: Hash256) {
        use crate::held::HeldState;
        let destinations: Option<Vec<(Address, Amount)>> = p
            .destinations
            .iter()
            .map(|(a, v)| {
                Address::parse_on(a, self.network)
                    .ok()
                    .map(|d| (d, Amount::from_units(*v)))
            })
            .collect();
        let Some(destinations) = destinations else {
            return;
        };
        let aside = aside_of(&self.held, Some(p));
        let before = g.next_index();
        // The change address derived for a departure given up, and only it,
        // is given back: the wallet's lock is held throughout, so nothing
        // else took an index meanwhile.
        let give_back = |g: &mut Wallet| {
            if g.next_index() == before.saturating_add(1) {
                g.rewind_addresses(before);
            }
        };
        let mut prepared = self.prepare_spend_with(
            g,
            &destinations,
            FeeAsk::Automatic(p.priority),
            Some(p.max_fee),
            &aside,
        );
        if matches!(
            prepared,
            Err(SpendRefusal::Fee(FeeRefusal::Pool(
                crate::mempool::NoAutomaticRate::AboveCap { .. }
            ))) | Err(SpendRefusal::FeeAbove)
        ) {
            prepared = self.prepare_spend_with(
                g,
                &destinations,
                FeeAsk::AboveEntry,
                Some(p.max_fee),
                &aside,
            );
        }
        let prepare = match prepared {
            Ok(prepare) => prepare,
            Err(_) => {
                give_back(g);
                return;
            }
        };
        if prepare.fee_paid() > p.max_fee || self.save_wallet(g).is_err() {
            g.cancel_spend(prepare);
            give_back(g);
            return;
        }
        let signed = self.node.with_chain_and_mempool(|c, m| {
            g.sign_spend(&m.view(&c.utxo), prepare)
                .map(|tx| (tx, c.height()))
        });
        self.save_after_signing(g);
        // Once a key has signed, a one-time scheme keeps its index: only a
        // scheme whose keys sign more than once gives the address back.
        let reusable = !g.scheme().is_one_time();
        let Ok((tx, height)) = signed else {
            if reusable {
                give_back(g);
            }
            return;
        };
        let now = self.held.now();
        let backoff = crate::held::Backoff {
            until: now.saturating_add(crate::held::BACKOFF_SECONDS),
            tip,
        };
        #[cfg(test)]
        if self.held.at(crate::held::Step::Signed) {
            return;
        }
        let departing = HeldState::Departing {
            tx: tx.clone(),
            height,
        };
        if self
            .held
            .change(&p.id, |s| *s == HeldState::Waiting, departing)
            .is_err()
        {
            // Canceled meanwhile, or not written: the transaction goes
            // nowhere.
            if reusable {
                give_back(g);
            }
            self.held.set_backoff(&p.id, Some(backoff));
            return;
        }
        #[cfg(test)]
        if self.held.at(crate::held::Step::Departing) {
            return;
        }
        match self.offer_held(&tx) {
            Ok(txid) => self.held_sent(&p.id, txid, now, true),
            Err(e) => {
                let leaving = |s: &HeldState| matches!(s, HeldState::Departing { .. });
                // Written as waiting again, its transaction is gone for good:
                // its change address may go back. Left leaving (the disk
                // refused), the same transaction is offered again later, and
                // keeps its address.
                if self.held.change(&p.id, leaving, HeldState::Waiting).is_ok() {
                    if reusable {
                        give_back(g);
                    }
                    self.held.set_backoff(&p.id, Some(backoff));
                    println!(
                        "  held payment {}: refused by the pool as it left ({}): it waits again",
                        short_id(&p.id),
                        mempool_message(&e)
                    );
                }
            }
        }
    }

    /// Offers the transaction of a held payment to the pool, as the wallet's
    /// own. Already there is as good as accepted: it is the same one.
    fn offer_held(&self, tx: &Transaction) -> Result<Hash256, crate::mempool::MempoolError> {
        let accepted = self
            .node
            .with_chain_and_mempool(|c, m| m.accept_local(tx, &c.utxo, self.network, c.height()));
        match accepted {
            Err(crate::mempool::MempoolError::AlreadyPresent) => Ok(tx.txid()),
            accepted => accepted,
        }
    }

    /// The payment left with `txid`: written as sent, then relayed if it is
    /// in the pool. Not written (the disk refused), it stays leaving, and the
    /// next pass finds it in the pool.
    fn held_sent(&self, id: &crate::held::HeldId, txid: Hash256, now: u64, relay: bool) {
        use crate::held::HeldState;
        #[cfg(test)]
        if self.held.at(crate::held::Step::Accepted) {
            return;
        }
        let leaving = |s: &HeldState| matches!(s, HeldState::Departing { .. });
        if self
            .held
            .change(id, leaving, HeldState::Sent { txid, at: now })
            .is_ok()
        {
            println!(
                "  held payment {}: sent, transaction {}",
                short_id(id),
                txid.to_hex()
            );
        }
        if relay {
            self.node.announce_tx(txid);
        }
    }

    /// A payment found leaving, after a crash or a refusal: its transaction
    /// is the only one it will ever have, unless it can no longer confirm.
    ///
    /// Before its deadline, offered again as it is: accepted, or already in
    /// the pool (the wallet's pending payments put it back at startup), it is
    /// sent. Refused, the blocks since it was signed are read for it:
    /// confirmed, it is sent. A different spend of one of its coins buried
    /// [`crate::held::CONFLICT_DEPTH`] blocks deep means it can never
    /// confirm, and nothing was paid: the payment waits again, or is expired
    /// past its deadline. Any other refusal leaves it leaving, offered again
    /// at the next pass. It can never be canceled while leaving.
    ///
    /// # Past its deadline (review I2)
    ///
    /// Its transaction is never offered again: a payment could otherwise
    /// leave days after the 24 hours the holder accepted, and never be
    /// canceled. Found in the pool or in a block, it is sent; found in
    /// neither, it is expired, and its coins come back. That is safe because
    /// this node never told anyone about it: the transaction of a held
    /// payment is announced only once the payment is written as sent, and it
    /// reaches the pool only through [`Self::offer_held`], whose acceptance
    /// writes it among the wallet's own pending payments (`own-sends`)
    /// before it returns; those are put back into the pool at startup,
    /// before the first pass. Not in the pool, it was never accepted, or has
    /// left the pool since: confirmed (then found in a block), or replaced by
    /// a different spend of its coins, or refused back at a restart. Only in
    /// that last case, after its leaving could not be written for ten
    /// minutes while it sat in the pool and a rebroadcast went out, may a
    /// peer still hold it; its coins then still cannot be spent twice.
    ///
    /// Expired only while the node follows the network, `follows` (see
    /// [`held_may_leave`]): behind it, the block that confirms the
    /// transaction may not be downloaded yet, and the reading of the blocks
    /// stops at the local tip (second review of 0.6.7). It waits meanwhile.
    fn held_recover(
        &self,
        p: &crate::held::HeldPayment,
        tx: &Transaction,
        height: u64,
        now: u64,
        follows: bool,
    ) {
        use crate::held::HeldState;
        let txid = tx.txid();
        let leaving = |s: &HeldState| matches!(s, HeldState::Departing { .. });
        if now >= p.deadline {
            if self.node.with_mempool(|m| m.contains(&txid)) {
                self.held_sent(&p.id, txid, now, true);
                return;
            }
            match self.held_scan(&p.id, tx, height) {
                Found::Confirmed => self.held_sent(&p.id, txid, now, false),
                Found::Impossible | Found::Nothing { complete: true }
                    if follows
                        && self
                            .held
                            .change(&p.id, leaving, HeldState::Expired { at: now })
                            .is_ok() =>
                {
                    println!(
                        "  held payment {}: not sent within 24 hours, expired: its \
                         transaction was never relayed, nothing was sent or debited",
                        short_id(&p.id)
                    );
                }
                // Blocks left to read, or not on disk, or the node behind the
                // network: the next pass.
                _ => {}
            }
            return;
        }
        if let Ok(txid) = self.offer_held(tx) {
            self.held_sent(&p.id, txid, now, true);
            return;
        }
        match self.held_scan(&p.id, tx, height) {
            Found::Confirmed => self.held_sent(&p.id, txid, now, false),
            Found::Impossible => {
                if self.held.change(&p.id, leaving, HeldState::Waiting).is_ok() {
                    println!(
                        "  held payment {}: its transaction can no longer confirm, nothing \
                         was paid: it waits again",
                        short_id(&p.id)
                    );
                }
            }
            Found::Nothing { .. } => {}
        }
    }

    /// Reads the blocks for the transaction of a payment leaving, signed at
    /// `height`, from where the last pass stopped and at most
    /// [`HELD_SCAN_PER_PASS`] at a time: is it confirmed, or is one of its
    /// coins spent by a different transaction buried
    /// [`crate::held::CONFLICT_DEPTH`] blocks deep?
    ///
    /// # Reorganizations (review I3)
    ///
    /// The reading starts [`HELD_SCAN_BELOW`] blocks under `height`: a block
    /// of another branch, at that height or below, may hold it. The last
    /// block read is remembered by its id; once it is no longer the chain's,
    /// a reorganization replaced it, and the reading starts again from
    /// there. Only the height was remembered, and blocks that replaced those
    /// already read were never read.
    fn held_scan(&self, id: &crate::held::HeldId, tx: &Transaction, height: u64) -> Found {
        let txid = tx.txid();
        let coins: std::collections::HashSet<crate::tx::OutPoint> =
            tx.inputs.iter().map(|i| i.prev_out).collect();
        let fresh = crate::held::Scan {
            next: height.saturating_sub(HELD_SCAN_BELOW),
            last: None,
            conflict: None,
        };
        let mut scan = self.held.scan(id).unwrap_or(fresh);
        let found = self.node.with_chain(|c| {
            if scan.last.is_some_and(|(h, b)| c.active_at(h) != Some(b)) {
                scan = fresh;
            }
            let tip = c.height();
            let last = tip.min(scan.next.saturating_add(HELD_SCAN_PER_PASS - 1));
            while scan.next <= last {
                let Some(b) = c.block_at(scan.next) else {
                    break;
                };
                for t in &b.transactions {
                    let id = t.txid();
                    if id == txid {
                        return Found::Confirmed;
                    }
                    if scan.conflict.is_none()
                        && t.inputs.iter().any(|i| coins.contains(&i.prev_out))
                    {
                        scan.conflict = Some((scan.next, id));
                    }
                }
                scan.last = Some((scan.next, b.header.block_id()));
                scan.next += 1;
            }
            let complete = scan.next > tip;
            let Some((at, other)) = scan.conflict else {
                return Found::Nothing { complete };
            };
            // Still in the chain: a reorganization may have taken it back.
            let there = c
                .block_at(at)
                .is_some_and(|b| b.transactions.iter().any(|t| t.txid() == other));
            if !there {
                scan.conflict = None;
                scan.next = scan.next.min(at);
                return Found::Nothing { complete: false };
            }
            if tip.saturating_add(1) >= at.saturating_add(crate::held::CONFLICT_DEPTH) {
                Found::Impossible
            } else {
                Found::Nothing { complete }
            }
        });
        self.held.set_scan(id, scan);
        found
    }

    /// Speeds up a pending payment by child-pays-for-parent (0.6.6): a new
    /// transaction spends an output of the pending one that pays this
    /// wallet (its change, or a payment to itself), back to the wallet, with
    /// a fee such that the two together, and any pending ancestor, pay
    /// `fee_rate` or the rate of `priority` (`fast` by default). A block
    /// template weighs them as one package (see
    /// [`crate::mempool::Mempool::ancestor_package`]). `preview` gives the
    /// extra fee and signs nothing; `max_fee` refuses an extra fee above it.
    ///
    /// Nothing is replaced: the pending transaction stays as it is, and a
    /// double spend is still refused by the pool. The child takes the same
    /// path as a send: reserved, written ahead, signed, accepted as the
    /// wallet's own, hence written with its parent among the pending
    /// payments that a restart puts back (C5-1).
    fn bumpfee(&self, params: &Json) -> Result<Json, Json> {
        let w = self.require_wallet()?;
        let txid = params
            .get("txid")
            .and_then(|v| v.as_str())
            .and_then(Hash256::from_hex)
            .ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "parameter 'txid' expected: the identifier of a pending payment",
                )
            })?;
        let fee_rate = opt_u64_param(
            params,
            "fee_rate",
            "an integer, units per thousand weight units",
        )?;
        if fee_rate.is_some_and(|r| r < crate::mempool::MIN_FEE_RATE) {
            return Err(rpc_error(
                ERR_PARAMS,
                &format!(
                    "parameter 'fee_rate': at least {} units per thousand weight units",
                    crate::mempool::MIN_FEE_RATE
                ),
            ));
        }
        let priority = match params.get("priority") {
            None | Some(Json::Null) => crate::mempool::Priority::Fast,
            Some(_) => read_priority(params)?,
        };
        let preview = read_preview(params)?;
        let max_fee = max_fee_param(params)?;

        let mut g = w
            .lock()
            .map_err(|_| rpc_error(ERR_INTERNAL, "wallet locked"))?;
        let before = g.next_index();
        let scheme = g.scheme();
        let confirmed_at = self.locate_transaction(&txid).map(|(h, _)| h);
        // The child pays the wallet back: only its fee leaves, and it must
        // not eat into what held payments set aside; the coins of a payment
        // leaving are never taken (review C2).
        let aside = self.aside();
        let prepared = self.node.with_chain_and_mempool(|c, m| {
            if g.scheme().is_one_time() && g.verified_up_to() < c.height() {
                g.scan_chain(c.height(), |h| c.block_at(h));
                if g.verified_up_to() < c.height() {
                    return Err(rpc_error(
                        ERR_WALLET,
                        wallet_message(&crate::wallet::WalletError::VerificationBehind {
                            verified: g.verified_up_to(),
                            height: c.height(),
                        }),
                    ));
                }
            }
            let Some(parent) = m.get(&txid).cloned() else {
                let recent = (c.height().saturating_sub(BUMP_SCANNED_BLOCKS)..=c.height())
                    .rev()
                    .find(|h| {
                        c.block_at(*h)
                            .is_some_and(|b| b.transactions.iter().any(|t| t.txid() == txid))
                    });
                return Err(rpc_error(
                    ERR_WALLET,
                    &match confirmed_at.or(recent) {
                        Some(h) => format!(
                            "this transaction is already confirmed, in block {h}: \
                             nothing to accelerate"
                        ),
                        None => "this transaction is not pending in this node's pool: \
                                 unknown, already confirmed, or dropped. Nothing to accelerate"
                            .to_string(),
                    },
                ));
            };
            // An output of it that pays this wallet and nothing spends yet.
            //
            // Its output to the wallet already spent by a pending payment of
            // the wallet, a child of an earlier acceleration for instance,
            // that payment is accelerated instead: its package carries this
            // one. A second Accelerate answered "ask the receiver" (review of
            // 0.6.6).
            let mine = |o: &crate::tx::TxOut| g.owns_output(o);
            let mut parent = parent;
            let requested = txid;
            let mut txid = txid;
            let mut steps = 0;
            let anchor = loop {
                let outputs: Vec<(crate::tx::OutPoint, crate::tx::TxOut)> = parent
                    .outputs
                    .iter()
                    .enumerate()
                    .map(|(i, o)| {
                        (
                            crate::tx::OutPoint {
                                txid,
                                index: i as u32,
                            },
                            *o,
                        )
                    })
                    .filter(|(_, o)| mine(o))
                    .collect();
                let free = outputs
                    .iter()
                    .filter(|(p, _)| !m.spends(p) && !g.is_locked(p) && !aside.avoid.contains(p))
                    .max_by_key(|(p, o)| (o.value.units(), std::cmp::Reverse(p.index)));
                if let Some(a) = free {
                    break *a;
                }
                let next = outputs
                    .iter()
                    .filter_map(|(p, _)| m.spender(p))
                    .find(|s| m.spends_only(s, &c.utxo, &mine));
                match (next, m.get(&next.unwrap_or_default())) {
                    (Some(s), Some(t)) if steps < MAX_UNCONFIRMED_CHAIN => {
                        parent = t.clone();
                        txid = s;
                        steps += 1;
                    }
                    _ => return Err(rpc_error(ERR_WALLET, NOTHING_TO_ACCELERATE)),
                }
            };
            if m.ancestors_up_to(&txid, MAX_UNCONFIRMED_CHAIN) + 2 > MAX_UNCONFIRMED_CHAIN {
                return Err(rpc_error(
                    ERR_WALLET,
                    "this payment ends a chain of pending payments already too long: \
                     wait for the next block",
                ));
            }
            let too_deep = || {
                rpc_error(
                    ERR_WALLET,
                    "this payment waits behind too many pending transactions to be \
                     accelerated: wait for the next block",
                )
            };
            m.ancestor_package(&txid).ok_or_else(too_deep)?;
            let package_members = m.with_ancestors(&txid);
            let mut coins = g.spendable(&c.utxo, c.height());
            crate::wallet::largest_first(&mut coins);
            // The child's weight depends on the coins it takes, and those on
            // its fee: a few passes, as for a send.
            let mut inputs = 1u64;
            let mut last = None;
            for _ in 0..4 {
                let base_size = 8 + inputs * 48 + 41;
                let witness = inputs * (scheme.pubkey_len() as u64 + scheme.sig_len() as u64);
                let weight = base_size * WITNESS_DISCOUNT + witness + WEIGHT_PER_OUTPUT;
                let size = usize::try_from(base_size + witness).unwrap_or(usize::MAX);
                let target = match fee_rate {
                    Some(r) => r,
                    // The payment's own package is not in front of it: a
                    // package already ahead answers "nothing to add".
                    None => m
                        .priority_fee_rate_excluding(priority, size, &package_members)
                        .map_err(no_automatic_rate)?,
                };
                // What the child pays for: not the ancestors a block takes
                // first on their own (see `Mempool::package_below`).
                let (package_fee, package_weight, package_count) =
                    m.package_below(&txid, target).ok_or_else(too_deep)?;
                let before_rate = package_fee.saturating_mul(1000) / package_weight.max(1);
                // Followed to a later payment: if the one asked for, with
                // what it needs, already reaches the target alone, nothing
                // is paid to speed up the later one (review of 0.6.6).
                if txid != requested {
                    let (f, w, _) = m.package_below(&requested, target).ok_or_else(too_deep)?;
                    let alone = f.saturating_mul(1000) / w.max(1);
                    if alone >= target {
                        return Err(rpc_error(
                            ERR_WALLET,
                            &format!(
                                "this payment already pays {alone} per thousand weight \
                                 units, as much as the {target} asked: nothing to add"
                            ),
                        ));
                    }
                }
                if before_rate >= target {
                    return Err(rpc_error(
                        ERR_WALLET,
                        &format!(
                            "this payment already pays {before_rate} per thousand weight \
                             units, as much as the {target} asked: nothing to add"
                        ),
                    ));
                }
                // The package at the target, less what it already pays; and
                // the child must get into the pool on its own rate too.
                let for_package = target
                    .saturating_mul(package_weight.saturating_add(weight))
                    .div_ceil(1000)
                    .saturating_sub(package_fee);
                let entry = m
                    .entry_fee_rate(size)
                    .ok_or_else(|| no_automatic_rate(crate::mempool::NoAutomaticRate::NoRoom))?;
                // A pool asking far more than the rate given, and than the
                // cap: said, never paid in silence (review of 0.6.6).
                if entry > target.max(crate::mempool::MAX_AUTOMATIC_FEE_RATE) {
                    return Err(rpc_error(
                        ERR_WALLET,
                        &format!(
                            "the mempool is full: it asks {entry} per thousand weight units \
                             to let the child in, more than the {target} asked. Nothing was \
                             signed. Give a fee_rate of at least {entry}, or wait"
                        ),
                    ));
                }
                let alone = weight.saturating_mul(entry).div_ceil(1000);
                let fee = for_package.max(alone).max(DEFAULT_FEE);
                leaves_set_aside(&aside, &g, c, m, fee).map_err(|e| rpc_error(ERR_WALLET, &e))?;
                let p = g
                    .prepare_child(
                        &coins,
                        c.height(),
                        anchor,
                        Amount::from_units(fee),
                        &|o| m.spends(o) || aside.avoid.contains(o),
                        // Confirmed coins only beside the anchor: another
                        // pending output would tie the child to a package
                        // its fee does not count (review of 0.6.6).
                        &[],
                    )
                    .map_err(|e| match e {
                        crate::wallet::WalletError::InsufficientFunds { .. } => {
                            rpc_error(ERR_WALLET, BUMP_SHORT_OF_COINS)
                        }
                        e => rpc_error(ERR_WALLET, wallet_message(&e)),
                    })?;
                let n = p.indices().len() as u64;
                if n <= inputs {
                    last = Some(BumpPlan {
                        prepare: p,
                        fee,
                        target,
                        weight,
                        before_rate,
                        package_fee,
                        package_weight,
                        count: package_count,
                    });
                    break;
                }
                g.cancel_spend(p);
                g.rewind_addresses(before);
                inputs = n;
            }
            last.map(|plan| (plan, txid)).ok_or_else(|| {
                rpc_error(
                    ERR_WALLET,
                    "the fee of the acceleration could not be settled: try again",
                )
            })
        });
        let (
            BumpPlan {
                prepare,
                fee,
                target,
                weight,
                before_rate,
                package_fee,
                package_weight,
                count,
            },
            through,
        ) = prepared?;
        let after_rate = package_fee.saturating_add(fee).saturating_mul(1000)
            / package_weight.saturating_add(weight).max(1);
        let figures = |j: crate::json::JsonObj| {
            j.set("parent", Json::str(through.to_hex()))
                .set("requested", Json::str(txid.to_hex()))
                .set("fee", amount_json(Amount::from_units(fee)))
                .set("rate_before", Json::u64(before_rate))
                .set("rate_after", Json::u64(after_rate))
                .set("target_rate", Json::u64(target))
                .set("package_transactions", Json::u64(count as u64 + 1))
        };
        if preview {
            g.cancel_spend(prepare);
            if g.next_index() == before.saturating_add(1) {
                g.rewind_addresses(before);
            }
            return Ok(figures(Json::obj().set("preview", Json::Bool(true))).build());
        }
        if let Some(limit) = max_fee.filter(|l| fee > *l) {
            g.cancel_spend(prepare);
            return Err(fee_rose(fee, limit));
        }
        if self.save_wallet(&g).is_err() {
            g.cancel_spend(prepare);
            return Err(rpc_error(
                ERR_WALLET,
                wallet_message(&crate::wallet::WalletError::SaveFailed),
            ));
        }
        let (tx, child, _) = self.sign_and_accept(&mut g, prepare, fee)?;
        drop(g);
        self.node.announce_tx(child);
        Ok(figures(Json::obj().set("txid", Json::str(child.to_hex())))
            .set("transaction", tx_json(&tx, self.network))
            .build())
    }
}

/// Blocks a pass reads at most for one held payment found leaving, from
/// where the last pass stopped (see `RpcContext::held_scan`): a payment
/// whose transaction the pool keeps refusing is offered again every fifteen
/// seconds, and must not read the same blocks every time.
pub const HELD_SCAN_PER_PASS: u64 = 500;

/// Blocks under the height a held payment's transaction was signed at
/// where the reading of the blocks starts (see `RpcContext::held_scan`).
pub const HELD_SCAN_BELOW: u64 = 6;

/// Seconds a peer must have been connected, without a break, before a
/// waiting held payment leaves, on testnet and mainnet (see
/// [`held_may_leave`]): twelve minutes, the time a full pool takes to reach
/// a node that just connected.
///
/// A peer offers its pool at the handshake only to a node caught up, and
/// otherwise [`crate::net::MEMPOOL_OFFER_DELAY`] (60 seconds) later; the
/// transactions offered are then pulled within the peer's budget,
/// [`crate::net::TX_BUCKET_MAX`] (512) at once, then
/// [`crate::net::TX_RATE_PER_SEC`] (16) a second. A full pool of 64 MiB holds
/// about 9,100 transactions: (9,100 - 512) / 16, about 540 seconds, plus the
/// 60 of the offer, about ten minutes; two more for margin. Until then the
/// local pool answers the relay floor for the entry price
/// ([`crate::mempool::Mempool::entry_fee_rate`]), and a payment signed at
/// that rate is written as sent, then refused by the network (second
/// review of 0.6.7).
pub const HELD_PEER_SECONDS: u64 = 720;

/// The same on regtest: a minute, so that a laboratory of a few machines,
/// whose pools hold little, stays practical.
pub const HELD_PEER_SECONDS_REGTEST: u64 = 60;

/// [`HELD_PEER_SECONDS`], or [`HELD_PEER_SECONDS_REGTEST`] on regtest.
fn held_peer_seconds(network: Network) -> u64 {
    if network == Network::Regtest {
        HELD_PEER_SECONDS_REGTEST
    } else {
        HELD_PEER_SECONDS
    }
}

/// Whether the node follows the network (review I1): a peer has been
/// connected without a break for [`held_peer_seconds`], `connected_for`
/// seconds, and none announces a longer chain. A waiting held payment
/// leaves only then, and a payment found leaving past its deadline is
/// expired only then.
///
/// # The defect this closes
///
/// The first pass runs at startup, before any peer is connected or any
/// block received: the node's own pool was empty, the payment was signed at
/// the rate of a quiet network, could no longer be canceled, and the full
/// network refused it. A payment found leaving is still offered again at
/// once before its deadline: its transaction exists already.
///
/// On regtest, a node alone may let it leave: a laboratory of one machine
/// has no network to wait for. With peers, regtest waits too, a minute.
fn held_may_leave(
    network: Network,
    peers: usize,
    behind: bool,
    connected_for: Option<u64>,
) -> bool {
    if peers == 0 {
        return network == Network::Regtest;
    }
    !behind && connected_for.is_some_and(|s| s >= held_peer_seconds(network))
}

/// What the blocks say of the transaction of a payment found leaving.
enum Found {
    /// Neither confirmed nor made impossible, as far as they were read:
    /// `complete` once read up to the tip.
    Nothing { complete: bool },
    /// It is in a block of the chain.
    Confirmed,
    /// A different spend of one of its coins is buried deep enough: it can
    /// never confirm.
    Impossible,
}

/// The first eight characters of a held payment's identifier, for the log.
fn short_id(id: &crate::held::HeldId) -> String {
    crate::held::id_hex(id)[..8].to_string()
}

/// The recipients of `holdpayment`: `address` and `units`, or `destinations`
/// as `sendmany` reads them, never both.
fn read_hold_destinations(params: &Json, network: Network) -> Result<Vec<(Address, Amount)>, Json> {
    let present = |k: &str| params.get(k).filter(|v| !matches!(v, Json::Null));
    let entries: Vec<&Json> = match (present("address"), present("destinations")) {
        (Some(_), Some(_)) => {
            return Err(rpc_error(
                ERR_PARAMS,
                "give either 'address' and 'units', or 'destinations', not both",
            ))
        }
        (Some(_), None) => vec![params],
        (None, Some(list)) => {
            let list = list.as_array().ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "parameter 'destinations' expected: a list of {address, units} objects",
                )
            })?;
            if list.is_empty() {
                return Err(rpc_error(ERR_PARAMS, "at least one recipient is expected"));
            }
            if list.len() > crate::held::MAX_DESTINATIONS {
                return Err(rpc_error(
                    ERR_PARAMS,
                    &format!(
                        "at most {} recipients per payment",
                        crate::held::MAX_DESTINATIONS
                    ),
                ));
            }
            list.iter().collect()
        }
        (None, None) => {
            return Err(rpc_error(
                ERR_PARAMS,
                "parameters 'address' and 'units', or 'destinations', expected",
            ))
        }
    };
    entries
        .into_iter()
        .map(|d| {
            let address = d.get("address").and_then(|v| v.as_str()).ok_or_else(|| {
                rpc_error(ERR_PARAMS, "each recipient expects an 'address' field")
            })?;
            let units = d.get("units").and_then(|v| v.as_u64()).ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "each recipient expects a 'units' field (integer)",
                )
            })?;
            let dest = Address::parse_on(address, network)
                .map_err(|e| rpc_error(ERR_PARAMS, &format!("invalid address: {e:?}")))?;
            Ok((dest, Amount::from_units(units)))
        })
        .collect()
}

/// What the holder's yes covers in `holdpayment`, beside the recipients and
/// the time limit: the most it may pay in fee, and the dialog it answers.
struct HoldTerms {
    max_fee: u64,
    request_id: String,
}

/// The holder's yes: `accept` must be `true` itself, never something that
/// could be read as one; `max_fee` and `request_id` are required.
fn read_hold_terms(params: &Json) -> Result<HoldTerms, Json> {
    if params.get("accept") != Some(&Json::Bool(true)) {
        return Err(rpc_error(
            ERR_PARAMS,
            "parameter 'accept': true is expected, the holder's yes to hold this payment. \
             Nothing was held",
        ));
    }
    let max_fee = max_fee_param(params)?
        .filter(|f| (DEFAULT_FEE..=MAX_SUPPLY).contains(f))
        .ok_or_else(|| {
            rpc_error(
                ERR_PARAMS,
                &format!(
                    "parameter 'max_fee' expected: the most the payment may pay in fee, \
                     at least {DEFAULT_FEE} units"
                ),
            )
        })?;
    let request_id = params
        .get("request_id")
        .and_then(|v| v.as_str())
        .and_then(crate::held::parse_request_id)
        .ok_or_else(|| {
            rpc_error(
                ERR_PARAMS,
                "parameter 'request_id' expected: 16 to 64 hexadecimal characters, the same \
                 for every call of one dialog",
            )
        })?;
    Ok(HoldTerms {
        max_fee,
        request_id,
    })
}

/// The answer of `holdpayment` once held: what this payment sets aside,
/// nothing once it has finished.
fn held_answer(p: &crate::held::HeldPayment) -> Json {
    Json::obj()
        .set("id", Json::str(p.id_hex()))
        .set("state", Json::str(p.state.name()))
        .set("deadline", Json::u64(p.deadline))
        .set("max_fee", amount_json(Amount::from_units(p.max_fee)))
        .set("total", amount_json(Amount::from_units(p.total())))
        .set("set_aside", amount_json(Amount::from_units(p.set_aside())))
        .build()
}

/// One held payment in `listheldpayments`, without its transaction.
fn held_json(p: &crate::held::HeldPayment, now: u64) -> Json {
    use crate::held::HeldState;
    let destinations = p
        .destinations
        .iter()
        .map(|(a, v)| {
            // `units` as an integer, as every call that takes destinations
            // writes them; `amount` with the Q21 text for display.
            Json::obj()
                .set("address", Json::str(a.as_str()))
                .set("units", Json::u64(*v))
                .set("amount", amount_json(Amount::from_units(*v)))
                .build()
        })
        .collect();
    let seconds_left = if p.state == HeldState::Waiting {
        p.deadline.saturating_sub(now)
    } else {
        0
    };
    let mut j = Json::obj()
        .set("id", Json::str(p.id_hex()))
        .set("state", Json::str(p.state.name()))
        .set("destinations", Json::array(destinations))
        .set("total", amount_json(Amount::from_units(p.total())))
        .set("max_fee", amount_json(Amount::from_units(p.max_fee)))
        .set("priority", Json::str(p.priority.name()))
        .set("created", Json::u64(p.created))
        .set("deadline", Json::u64(p.deadline))
        .set("seconds_left", Json::u64(seconds_left));
    match &p.state {
        HeldState::Departing { tx, .. } => j = j.set("txid", Json::str(tx.txid().to_hex())),
        HeldState::Sent { txid, .. } => j = j.set("txid", Json::str(txid.to_hex())),
        _ => {}
    }
    if let Some(at) = p.state.finished_at() {
        j = j.set("finished_at", Json::u64(at));
    }
    j.build()
}

/// Blocks searched back by `bumpfee`, without an index, to tell a payment
/// already confirmed from one this node does not know: two hours of chain.
pub const BUMP_SCANNED_BLOCKS: u64 = 60;

/// The refusal of `bumpfee` when the payment gives the wallet nothing to
/// spend: only the one who receives an output can speed it up that way.
pub const NOTHING_TO_ACCELERATE: &str = "nothing to accelerate: no output of this payment \
     comes back to this wallet. Ask the receiver to spend it, or wait";

/// The refusal of `bumpfee` when the output it spends cannot pay the
/// acceleration and the wallet's confirmed coins cannot make up the rest.
pub const BUMP_SHORT_OF_COINS: &str = "the output of this payment that comes back to the \
     wallet cannot pay the acceleration, and the wallet has not enough confirmed coins \
     beside it: wait for the next block, or ask for a lower rate";

/// What `bumpfee` settles under the node's lock: the child prepared, its fee
/// and weight, the rate asked, and the package it completes.
struct BumpPlan {
    prepare: crate::wallet::PreparedSpend,
    fee: u64,
    target: u64,
    weight: u64,
    before_rate: u64,
    package_fee: u64,
    package_weight: u64,
    count: usize,
}

/// The `fee` parameter of a send: `None` when absent (computed then), an
/// error when present but unreadable.
///
/// `.and_then(as_u64).unwrap_or(1_000)` once silently replaced any unreadable
/// value with the default: the transaction built was not the one the client
/// had written. A field that is present and invalid is an error, not an
/// invitation to guess.
fn read_fee(params: &Json) -> Result<Option<u64>, Json> {
    match params.get("fee") {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            rpc_error(
                ERR_PARAMS,
                "parameter 'fee' present but unreadable: an integer number of units is expected",
            )
        }),
    }
}

/// The `preview` parameter of a call that spends: `false` when absent, an
/// error when present and not a boolean.
///
/// # The defect this closes (review of 0.6.6)
///
/// Only `true` itself asked for a preview: `"preview":"true"` or
/// `"preview":1`, meant as a preview, signed and paid at once.
fn read_preview(params: &Json) -> Result<bool, Json> {
    match params.get("preview") {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(b)) => Ok(*b),
        Some(_) => Err(rpc_error(
            ERR_PARAMS,
            "parameter 'preview': true or false is expected; nothing was signed",
        )),
    }
}

/// The `priority` parameter of a send or an estimate (0.6.6): `normal` when
/// absent, an error when present but not one of the three.
fn read_priority(params: &Json) -> Result<crate::mempool::Priority, Json> {
    match params.get("priority") {
        None | Some(Json::Null) => Ok(crate::mempool::Priority::Normal),
        Some(v) => v
            .as_str()
            .and_then(crate::mempool::Priority::parse)
            .ok_or_else(|| {
                rpc_error(
                    ERR_PARAMS,
                    "parameter 'priority': economy, normal or fast is expected",
                )
            }),
    }
}

/// The priority a send answers: `null` when the holder gave the fee, which
/// then wins over any priority.
fn priority_json(priority: crate::mempool::Priority, explicit_fee: bool) -> Json {
    if explicit_fee {
        Json::Null
    } else {
        Json::str(priority.name())
    }
}

impl RpcContext {
    /// Whether a send just made without a fee of its own may wait: the next
    /// block asks more than the automatic cap, so it was signed at the cap
    /// behind more than a block of dearer payments (live campaign of 0.6.6:
    /// the reply did not say so). A fee given by hand is the holder's choice.
    fn may_wait(&self, explicit_fee: bool) -> bool {
        !explicit_fee
            && self.node.with_mempool(|m| {
                m.next_block_fee_rate(crate::mempool::TYPICAL_TX_WEIGHT)
                    > crate::mempool::MAX_AUTOMATIC_FEE_RATE
            })
    }
}

/// The rate a signed transaction pays, units per thousand weight units, as
/// the pool computes it.
fn paid_rate(tx: &Transaction, fee: u64) -> u64 {
    fee.saturating_mul(1000) / tx.weight(WITNESS_DISCOUNT).max(1)
}

/// Coins gathered by one `consolidate` call when the caller does not say:
/// enough to make a difference, little enough for a modest transaction.
pub const DEFAULT_CONSOLIDATION_INPUTS: usize = 100;

/// Default wallet scheme, exposed for the documentation.
///
/// Depends on the build: ML-DSA-87 as soon as the `mldsa` feature is enabled,
/// Lamport otherwise. A node without ML-DSA has no place on mainnet.
///
/// This constant announced ML-DSA-65 while the binary had been creating
/// ML-DSA-87 wallets since the move to NIST level 5. A constant that
/// contradicts the real behavior is worse than none: it serves as a reference
/// for whoever reads the code, and it lies.
pub const WALLET_SCHEME: SchemeId = if cfg!(feature = "mldsa") {
    SchemeId::MlDsa87
} else {
    SchemeId::LamportOts
};

/// Converts a block's work to a 128-bit integer, saturating.
///
/// A block's work fits very comfortably in 128 bits at reachable
/// difficulties; saturation is a precaution, not an expected case. A capped
/// figure is preferred to a panic or to a silent fallback to zero, which would
/// suggest a stopped network.
fn work_to_u128(t: crate::uint::U256) -> u128 {
    let o = t.to_be_bytes();
    if o[..16].iter().any(|&x| x != 0) {
        return u128::MAX;
    }
    let mut low = [0u8; 16];
    low.copy_from_slice(&o[16..]);
    u128::from_be_bytes(low)
}

#[cfg(test)]
mod tests {
    /// A starting node answers every call with a well-formed JSON-RPC error
    /// carrying the call's id, the phase and the counts.
    #[test]
    fn the_starting_answer_is_well_formed_json_rpc() {
        use super::{starting_answer, ERR_STARTING};
        use crate::json::{parse, Json};
        let a = parse(&starting_answer(
            r#"{"jsonrpc":"2.0","id":42,"method":"getinfo"}"#,
            "checking the last blocks",
            12,
            1008,
        ))
        .expect("JSON");
        assert_eq!(a.get("jsonrpc").and_then(Json::as_str), Some("2.0"));
        assert_eq!(a.get("id").and_then(Json::as_u64), Some(42));
        assert!(a.get("result").is_none());
        let e = a.get("error").expect("an error");
        assert_eq!(e.get("code"), Some(&Json::Int(ERR_STARTING)));
        assert_eq!(
            e.get("message").and_then(Json::as_str),
            Some("the node is starting: checking the last blocks (12 of 1008). Ask again in a moment")
        );
        let d = e.get("data").expect("data");
        assert_eq!(d.get("starting"), Some(&Json::Bool(true)));
        assert_eq!(
            d.get("phase").and_then(Json::as_str),
            Some("checking the last blocks")
        );
        assert_eq!(d.get("done").and_then(Json::as_u64), Some(12));
        assert_eq!(d.get("total").and_then(Json::as_u64), Some(1008));

        // A string id, a phase without counts.
        let a = parse(&starting_answer(
            r#"{"jsonrpc":"2.0","id":"x","method":"getbalance"}"#,
            "opening the wallet",
            0,
            0,
        ))
        .unwrap();
        assert_eq!(a.get("id").and_then(Json::as_str), Some("x"));
        assert_eq!(
            a.get("error")
                .and_then(|e| e.get("message"))
                .and_then(Json::as_str),
            Some("the node is starting: opening the wallet. Ask again in a moment")
        );
        // A batch: one error per call, each with its id.
        let a = parse(&starting_answer(
            r#"[{"id":1,"method":"getinfo"},{"id":2,"method":"getinfo"}]"#,
            "restoring pending transactions",
            3,
            9,
        ))
        .unwrap();
        let calls = a.as_array().expect("an array");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].get("id").and_then(Json::as_u64), Some(2));
        // Unreadable: id null, still the same error.
        let a = parse(&starting_answer("{", "reading the block file", 0, 0)).unwrap();
        assert_eq!(a.get("id"), Some(&Json::Null));
        assert!(a.get("error").is_some());
    }
    use super::*;
    use crate::chain::{genesis_block, Chain};
    use crate::json::parse as jparse;

    const NETWORK: Network = Network::Regtest;

    fn context(with_wallet: bool) -> RpcContext {
        let g = genesis_block(NETWORK);
        let node = Arc::new(Node::new(NETWORK, Chain::new(NETWORK, g)));
        RpcContext {
            on_change: None,
            scans: None,
            configured_bootstrap: 0,
            reachable: std::sync::atomic::AtomicBool::new(true),
            reachable_session: true,
            router_status: None,
            set_reachable: None,
            tor: None,
            #[cfg(feature = "mldsa")]
            channels: None,
            backup_checks: BackupChecks::default(),
            held: Default::default(),
            index: None,
            // The RPC tests see mining as possible: that is what makes it
            // possible to check that the switch responds, and that without a
            // wallet it refuses.
            mining: Some(Arc::new(crate::mining::Mining::new(false))),
            node,
            wallet: if with_wallet {
                Some(Arc::new(Mutex::new(Wallet::from_seed([9u8; 32], NETWORK))))
            } else {
                None
            },
            network: NETWORK,
        }
    }

    /// A context whose wallet really has spendable coins.
    ///
    /// Mines until coinbase maturity is passed, otherwise nothing is spendable
    /// and only the "insufficient funds" message gets tested.
    fn context_with_funds() -> RpcContext {
        let mut w = Wallet::from_seed([0x5a; 32], NETWORK);
        let g = genesis_block(NETWORK);
        let mut c = Chain::new(NETWORK, g);
        for i in 1..=(COINBASE_MATURITY + 3) {
            let a = w.new_address();
            let t = crate::chain::GENESIS_TIME + i * TARGET_BLOCK_SECS;
            // The scheme comes from the address itself, never from a constant:
            // the hash of a public key depends on the scheme, and mining to a
            // scheme other than the wallet's produces a lock it cannot open.
            // The defect only showed with ML-DSA enabled, where the constant
            // and the wallet diverge.
            let b = c
                .mine_block(a.hash, a.scheme, &[], t, 5_000_000)
                .expect("mining");
            c.connect(&b, t + 1).expect("connect");
        }
        RpcContext {
            on_change: None,
            scans: None,
            configured_bootstrap: 0,
            reachable: std::sync::atomic::AtomicBool::new(true),
            reachable_session: true,
            router_status: None,
            set_reachable: None,
            tor: None,
            #[cfg(feature = "mldsa")]
            channels: None,
            backup_checks: BackupChecks::default(),
            held: Default::default(),
            index: None,
            mining: Some(Arc::new(crate::mining::Mining::new(false))),
            node: Arc::new(Node::new(NETWORK, c)),
            wallet: Some(Arc::new(Mutex::new(w))),
            network: NETWORK,
        }
    }

    fn call(c: &RpcContext, method: &str, params: &str) -> Json {
        // A test that raises the shutdown flag would have this send refused
        // meanwhile: sends take the same lock as such tests.
        let _v = RpcContext::moves_funds(method).then(|| {
            crate::shutdown::TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner())
        });
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        jparse(&c.handle(&body)).expect("valid JSON response")
    }

    /// Mines the pool into one block on the context's chain, and lets the
    /// pool see it, as a node does with a block it accepts.
    #[cfg(feature = "mldsa")]
    fn mine_pool(c: &RpcContext) {
        c.node.with_chain_and_mempool(|ch, m| {
            let txs = m.ordered_transactions();
            let h = ch.height() + 1;
            let t = crate::chain::GENESIS_TIME + h * TARGET_BLOCK_SECS;
            let b = ch
                .mine_block(Hash256([0x77; 32]), SchemeId::MlDsa87, &txs, t, 5_000_000)
                .expect("mining");
            ch.connect(&b, t + 1).expect("connect");
            m.on_block_connected(&b);
            m.revalidate(&ch.utxo, NETWORK, ch.height());
        });
    }

    fn error_text(r: &Json) -> String {
        r.get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string()
    }

    /// A wallet registers its name in one call: it pays its identity, its
    /// identity registers, and one block confirms both. The name is then
    /// taken for good, look-alikes too, and the quota holds.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_wallet_registers_its_name_end_to_end() {
        let c = context_with_funds();
        // Rewards start small: enough mature blocks to pay three names.
        let w = c.wallet.clone().unwrap();
        c.node.with_chain(|ch| {
            for _ in 0..120 {
                let a = w.lock().unwrap().new_address();
                let h = ch.height() + 1;
                let t = crate::chain::GENESIS_TIME + h * TARGET_BLOCK_SECS;
                let b = ch
                    .mine_block(a.hash, a.scheme, &[], t, 5_000_000)
                    .expect("mining");
                ch.connect(&b, t + 1).expect("connect");
            }
        });
        let id = call_ok(&c, "channelidentity", "{}");
        let address = id
            .get("identity_address")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        assert_eq!(id.get("names"), Some(&Json::array(vec![])));

        let check = call_ok(&c, "namecheck", r#"{"name":"@Delbu"}"#);
        assert_eq!(check.get("name").and_then(|v| v.as_str()), Some("delbu"));
        assert_eq!(check.get("available"), Some(&Json::Bool(true)));
        assert_eq!(check.get("wallet_full"), Some(&Json::Bool(false)));
        assert_eq!(check.get("active"), Some(&Json::Bool(true)));

        let r = call_ok(&c, "nameregister", r#"{"name":"@Delbu"}"#);
        assert_eq!(r.get("name").and_then(|v| v.as_str()), Some("delbu"));
        assert!(r.get("funding_txid").and_then(|v| v.as_str()).is_some());
        let pending = call_ok(&c, "namelookup", r#"{"name":"delbu"}"#);
        assert_eq!(pending.get("pending"), Some(&Json::Bool(true)));
        assert_eq!(pending.get("registered"), Some(&Json::Bool(false)));
        // The activity tells the price of a name from a payment, before and
        // after the block.
        let funding = r
            .get("funding_txid")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let purpose_of = |c: &RpcContext| -> Option<String> {
            let l = call_ok(c, "listtransactions", r#"{"limit":200}"#);
            let Some(Json::Array(rows)) = l.get("movements") else {
                panic!("no movements");
            };
            rows.iter()
                .find(|m| m.get("txid").and_then(|v| v.as_str()) == Some(funding.as_str()))
                .and_then(|m| m.get("purpose").and_then(|v| v.as_str()).map(String::from))
        };
        assert_eq!(purpose_of(&c).as_deref(), Some("name"));

        mine_pool(&c);
        assert_eq!(purpose_of(&c).as_deref(), Some("name"));
        let found = call_ok(&c, "namelookup", r#"{"name":"delbu"}"#);
        assert_eq!(found.get("registered"), Some(&Json::Bool(true)));
        assert_eq!(
            found.get("owner_address").and_then(|v| v.as_str()),
            Some(address.as_str())
        );
        let supply = call_ok(&c, "getsupply", "{}");
        assert_eq!(supply.get("names").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(
            supply
                .get("burned_by_names")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64()),
            Some(NAME_PRICE)
        );

        // Taken, and so are its look-alikes.
        let again = call(&c, "nameregister", r#"{"name":"delbu"}"#);
        assert!(
            error_text(&again).contains("already taken"),
            "{}",
            again.encode()
        );
        let twin = call(&c, "nameregister", r#"{"name":"de1bu"}"#);
        assert!(
            error_text(&twin).contains("too close to delbu"),
            "{}",
            twin.encode()
        );
        let similar = call_ok(&c, "namelookup", r#"{"name":"del-bu"}"#);
        assert_eq!(
            similar.get("similar").and_then(|v| v.as_str()),
            Some("delbu")
        );

        // A coin left on the identity address — here sent by hand, smaller
        // than the price — is spent by the next registration, which pays
        // only what it lacks: nothing stays stranded (red-team finding R5).
        let identity_balance = |c: &RpcContext| -> u64 {
            call_ok(c, "channelidentity", "{}")
                .get("identity_balance")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .unwrap()
        };
        let stray = NAME_PRICE * 3 / 5;
        call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{address}","units":{stray}}}"#),
        );
        mine_pool(&c);
        assert_eq!(identity_balance(&c), stray);
        let second = call_ok(&c, "nameregister", r#"{"name":"second"}"#);
        let topped = second
            .get("funding_txid")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let reg = call_ok(
            &c,
            "gettransaction",
            &format!(
                r#"{{"txid":"{}"}}"#,
                second.get("txid").and_then(|v| v.as_str()).unwrap()
            ),
        );
        let inputs = match reg.get("transaction").and_then(|t| t.get("inputs")) {
            Some(Json::Array(v)) => v.len(),
            other => panic!("no inputs: {other:?}"),
        };
        assert_eq!(inputs, 2, "the stray coin and the top-up");
        mine_pool(&c);
        assert_eq!(identity_balance(&c), 0, "nothing stranded");
        let topped_units = {
            let l = call_ok(&c, "listtransactions", r#"{"limit":200}"#);
            let Some(Json::Array(rows)) = l.get("movements") else {
                panic!("no movements");
            };
            let row = rows
                .iter()
                .find(|m| m.get("txid").and_then(|v| v.as_str()) == Some(topped.as_str()))
                .expect("the top-up in the history");
            assert_eq!(row.get("purpose").and_then(|v| v.as_str()), Some("name"));
            row.get("net_out")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .unwrap()
        };
        assert!(
            topped_units < NAME_PRICE,
            "only what was lacking was paid: {topped_units}"
        );

        // An ordinary payment to the identity address is not called a
        // registration (red-team finding R4), and it can be brought back.
        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{address}","units":40000000}}"#),
        );
        let sent_txid = sent
            .get("txid")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        mine_pool(&c);
        let l = call_ok(&c, "listtransactions", r#"{"limit":200}"#);
        let Some(Json::Array(rows)) = l.get("movements") else {
            panic!("no movements");
        };
        let row = rows
            .iter()
            .find(|m| m.get("txid").and_then(|v| v.as_str()) == Some(sent_txid.as_str()))
            .expect("the payment in the history");
        assert_eq!(
            row.get("purpose").and_then(|v| v.as_str()),
            Some("identity")
        );
        assert_eq!(identity_balance(&c), 40_000_000);
        let swept = call_ok(&c, "identitysweep", "{}");
        let back = swept
            .get("amount")
            .and_then(|v| v.get("units"))
            .and_then(|v| v.as_u64())
            .unwrap();
        let fee = swept
            .get("fee")
            .and_then(|v| v.get("units"))
            .and_then(|v| v.as_u64())
            .unwrap();
        assert_eq!(back + fee, 40_000_000);
        mine_pool(&c);
        assert_eq!(identity_balance(&c), 0);
        let none = call(&c, "identitysweep", "{}");
        assert!(
            error_text(&none).contains("nothing sits"),
            "{}",
            none.encode()
        );

        // Three names per identity.
        call_ok(&c, "nameregister", r#"{"name":"third"}"#);
        let full = call(&c, "nameregister", r#"{"name":"fourth"}"#);
        assert!(error_text(&full).contains("3 names"), "{}", full.encode());
        // The check says so before any attempt, even with the name free.
        let check = call_ok(&c, "namecheck", r#"{"name":"fourth"}"#);
        assert_eq!(check.get("available"), Some(&Json::Bool(true)));
        assert_eq!(check.get("wallet_full"), Some(&Json::Bool(true)));
        mine_pool(&c);
        let list = call_ok(&c, "namelist", "{}");
        let names: Vec<&str> = match &list {
            Json::Array(v) => v
                .iter()
                .filter_map(|j| j.get("name").and_then(|n| n.as_str()))
                .collect(),
            _ => panic!("not a list"),
        };
        assert_eq!(names, ["delbu", "second", "third"]);
        let bad = call(&c, "namecheck", r#"{"name":"ab"}"#);
        assert!(error_text(&bad).contains("not a valid name"));
    }

    /// The three actions that spend without an amount typed by the holder —
    /// gathering coins, registering a name, bringing back what sits on the
    /// identity address — show their fee first, spending nothing, and a fee
    /// above the one confirmed is refused rather than paid. A plain send
    /// holds to `max_fee` the same way.
    /// Every field of a channel the wallet page reads is in `channellist`:
    /// a field missing there reads as `undefined` in the page, and a state
    /// such as an older copy would go unsaid.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_channel_carries_every_field_the_page_reads() {
        use crate::channel::manager::ChannelSummary;
        let s = ChannelSummary {
            channel_id: crate::hash::Hash256([7; 32]),
            peer: 3,
            phase: crate::channel::machine::Phase::Open,
            capacity: 300,
            local_balance: 200,
            pending_incoming: 0,
            remote_balance: 100,
            state_number: 4,
            funding: None,
            funding_height: Some(10),
            in_flight: false,
            close_txid: None,
            close_height: Some(12),
            funding_depth: 6,
            splice_depth: 12,
            splice_dead: false,
            delay: 144,
            we_funded: true,
            force_close_fee: 2_538,
            synced: true,
            close_time: Some(1_700_000_000),
            release_height: None,
            peer_identity: "ab".repeat(32),
            peer_owner: "cd".repeat(32),
            behind: false,
            peer_behind: true,
            behind_claimed: false,
            sealed: false,
            sendable: 0,
            close_reserve: 0,
            remote_sendable: 0,
            funder_reserve: 0,
            splice: None,
            splices: true,
            splice_refused: false,
            funding_gone: false,
        };
        let j = channel_json(s).build();
        for field in [
            "channel_id",
            "peer",
            "phase",
            "capacity",
            "local_balance",
            "pending_incoming",
            "remote_balance",
            "state",
            "in_flight",
            "close_height",
            "close_time",
            "release_height",
            "funding_depth",
            "delay",
            "we_funded",
            "force_close_fee",
            "synced",
            "peer_owner",
            "behind",
            "peer_behind",
            "behind_claimed",
        ] {
            assert!(j.get(field).is_some(), "channellist lacks {field}");
        }
        assert_eq!(j.get("peer_behind"), Some(&Json::Bool(true)));
        assert_eq!(
            j.get("close_time").and_then(|v| v.as_u64()),
            Some(1_700_000_000)
        );
    }

    #[cfg(feature = "mldsa")]
    #[test]
    fn spends_show_their_fee_first_and_hold_to_it() {
        let c = context_with_more_funds();
        let units = |j: &Json, k: &str| {
            j.get(k)
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| panic!("{k} in {}", j.encode()))
        };
        let pool = || c.node.with_mempool(|m| m.len());

        // Gathering: the preview reserves nothing and sends nothing.
        let before = pool();
        let p = call_ok(&c, "consolidate", r#"{"preview":true}"#);
        assert_eq!(p.get("preview"), Some(&Json::Bool(true)));
        let fee = units(&p, "fee");
        assert!(fee > 0);
        assert_eq!(units(&p, "amount") + fee, units(&p, "total"));
        assert_eq!(pool(), before, "a preview sends nothing");
        let refused = call(&c, "consolidate", &format!(r#"{{"max_fee":{}}}"#, fee - 1));
        assert!(
            error_text(&refused).contains("nothing was sent"),
            "{}",
            refused.encode()
        );
        assert_eq!(pool(), before);
        let done = call_ok(&c, "consolidate", &format!(r#"{{"max_fee":{fee}}}"#));
        assert_eq!(units(&done, "fee"), fee, "what was shown is what was paid");
        mine_pool(&c);

        // A name: the price, destroyed, and the fees, before anything moves.
        let before = pool();
        let p = call_ok(&c, "nameregister", r#"{"name":"apercu","preview":true}"#);
        assert_eq!(units(&p, "price"), NAME_PRICE);
        let fees = units(&p, "fee");
        assert_eq!(units(&p, "total"), NAME_PRICE + fees);
        assert_eq!(pool(), before, "a preview funds nothing");
        let refused = call(&c, "nameregister", r#"{"name":"apercu","max_fee":1}"#);
        assert!(
            error_text(&refused).contains("nothing was sent"),
            "{}",
            refused.encode()
        );
        assert_eq!(
            pool(),
            before,
            "a refused registration funds nothing either"
        );
        call_ok(
            &c,
            "nameregister",
            &format!(r#"{{"name":"apercu","max_fee":{fees}}}"#),
        );

        // A plain send holds to the fee it was shown.
        let to = c
            .wallet
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .new_address()
            .to_string();
        let refused = call(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"max_fee":1}}"#),
        );
        assert!(
            error_text(&refused).contains("nothing was sent"),
            "{}",
            refused.encode()
        );
    }

    /// The holder checks the sheet of paper against the wallet, and the
    /// answer is yes or no, nothing else: another wallet's code, another
    /// network's, an address, a one-character slip and garbage all read
    /// `not_right`, and no field says where a slip is or what fits (until
    /// 0.6.2, `slip` named both).
    #[test]
    fn the_backup_code_is_checked_against_the_wallet() {
        let c = context_with_funds();
        let code = c.wallet.as_ref().unwrap().lock().unwrap().backup_code();
        let mut typo: Vec<char> = code.chars().collect();
        let last = typo.len() - 1;
        typo[last] = if typo[last] == 'q' { 'p' } else { 'q' };
        let typo: String = typo.into_iter().collect();
        let cases = [
            (code.clone(), true),
            (
                Wallet::from_seed([0x5d; 32], Network::Regtest).backup_code(),
                false,
            ),
            (
                Wallet::from_seed([0x5a; 32], Network::Testnet).backup_code(),
                false,
            ),
            (
                Wallet::from_seed([0x5d; 32], Network::Regtest)
                    .new_address()
                    .to_string_bech32(),
                false,
            ),
            (typo, false),
            ("not a code at all".to_string(), false),
        ];
        // A minute apart: the limit of checks is tested on its own below.
        let t0 = std::time::Instant::now();
        for (i, (text, good)) in cases.iter().enumerate() {
            let params = Json::obj().set("code", Json::str(text.clone())).build();
            let at = t0 + std::time::Duration::from_secs(61 * i as u64);
            let r = c.checkbackup(&params, at).expect("an answer");
            let expected = Json::obj()
                .set(
                    "status",
                    Json::str(if *good { "matches" } else { "not_right" }),
                )
                .set("matches", Json::Bool(*good))
                .build();
            assert_eq!(r.encode(), expected.encode(), "case {i}");
        }
        // Through the dispatcher too.
        let r = call_ok(&c, "checkbackup", &format!(r#"{{"code":"{code}"}}"#));
        assert_eq!(r.get("status").and_then(|v| v.as_str()), Some("matches"));
    }

    /// A good check is remembered by the wallet, written once, and said by
    /// `getwalletinfo`; a wrong code writes nothing. A wallet file that cannot
    /// be written takes nothing from the answer.
    #[test]
    fn a_good_backup_check_is_remembered_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut c = context(true);
        let written = Arc::new(AtomicUsize::new(0));
        let count = written.clone();
        c.on_change = Some(Arc::new(move |w: &Wallet| {
            assert!(w.backup_checked(), "written before it is known");
            count.fetch_add(1, Ordering::SeqCst);
            Err("the disk is full".to_string())
        }));
        let checked = |c: &RpcContext| match call_ok(c, "getwalletinfo", "{}").get("backup_checked")
        {
            Some(Json::Bool(checked)) => Some(*checked),
            _ => None,
        };
        let code = c.wallet.as_ref().unwrap().lock().unwrap().backup_code();
        assert_eq!(checked(&c), Some(false));
        call_ok(&c, "checkbackup", r#"{"code":"not a code at all"}"#);
        assert_eq!(checked(&c), Some(false));
        assert_eq!(written.load(Ordering::SeqCst), 0);
        for _ in 0..2 {
            let r = call_ok(&c, "checkbackup", &format!(r#"{{"code":"{code}"}}"#));
            assert_eq!(r.get("status").and_then(|v| v.as_str()), Some("matches"));
            assert_eq!(checked(&c), Some(true));
        }
        assert_eq!(written.load(Ordering::SeqCst), 1, "written each time");
    }

    /// Five checks a minute, for the whole wallet: a sixth is refused and
    /// says so, whatever the code; a minute after the first, one more is
    /// granted. The refused attempt is not counted.
    #[test]
    fn a_sixth_backup_check_within_a_minute_is_refused() {
        let c = context(true);
        let code = c.wallet.as_ref().unwrap().lock().unwrap().backup_code();
        let params = Json::obj().set("code", Json::str(code)).build();
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + std::time::Duration::from_secs(s);
        for i in 0..BACKUP_CHECKS_PER_MINUTE as u64 {
            assert!(c.checkbackup(&params, at(i * 10)).is_ok(), "check {i}");
        }
        let refused = c.checkbackup(&params, at(59)).expect_err("a sixth");
        let text = refused
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("");
        assert!(text.starts_with("too many attempts"), "{text}");
        // Sixty seconds after the first: one more, and only one.
        assert!(c.checkbackup(&params, at(60)).is_ok());
        assert!(c.checkbackup(&params, at(61)).is_err());
        assert!(c.checkbackup(&params, at(70)).is_ok());
        // Through the dispatcher, whatever the code: the five of the last
        // minute (20, 30, 40, 60 and 70 s) still count.
        let r = call(&c, "checkbackup", r#"{"code":"anything"}"#);
        assert!(
            error_text(&r).starts_with("too many attempts"),
            "{}",
            r.encode()
        );
    }

    /// A context whose wallet holds enough mature coins for several names.
    #[cfg(feature = "mldsa")]
    fn context_with_more_funds() -> RpcContext {
        let c = context_with_funds();
        let w = c.wallet.clone().unwrap();
        c.node.with_chain(|ch| {
            for _ in 0..150 {
                let a = w.lock().unwrap().new_address();
                let h = ch.height() + 1;
                let t = crate::chain::GENESIS_TIME + h * TARGET_BLOCK_SECS;
                let b = ch
                    .mine_block(a.hash, a.scheme, &[], t, 5_000_000)
                    .expect("mining");
                ch.connect(&b, t + 1).expect("connect");
            }
        });
        c
    }

    /// Pays `units` to the ML-DSA-87 address of `id`, mines it, and returns
    /// the coin.
    #[cfg(feature = "mldsa")]
    fn fund_key(
        c: &RpcContext,
        id: &crate::channel::keys::NodeIdentity,
        units: u64,
    ) -> (crate::tx::OutPoint, crate::tx::TxOut) {
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, id.pubkey());
        let addr = c.identity_address(&owner);
        call_ok(
            c,
            "sendtoaddress",
            &format!(r#"{{"address":"{addr}","units":{units}}}"#),
        );
        mine_pool(c);
        c.node.with_chain(|ch| {
            ch.utxo
                .spendable_for(&owner, ch.height(), ch.network)
                .into_iter()
                .find(|(_, e)| e.output.value.units() == units)
                .map(|(o, e)| (o, e.output))
                .expect("the coin")
        })
    }

    /// A transaction of `id` spending `prev` into `outputs`, signed.
    #[cfg(feature = "mldsa")]
    fn signed_by(
        id: &crate::channel::keys::NodeIdentity,
        prev: (crate::tx::OutPoint, crate::tx::TxOut),
        outputs: Vec<crate::tx::TxOut>,
    ) -> Transaction {
        let mut tx = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out: prev.0,
                witness: crate::tx::Witness {
                    pubkey: id.pubkey().to_vec(),
                    signature: vec![],
                },
                sequence: 0,
            }],
            outputs,
            lock_time: 0,
        };
        let m = tx.sighash(0, NETWORK, &prev.1);
        tx.inputs[0].witness.signature = id.sign(&m).unwrap();
        tx
    }

    /// Registers `name` for another identity key than the wallet's, by hand.
    #[cfg(feature = "mldsa")]
    fn register_by_hand(c: &RpcContext, id: &crate::channel::keys::NodeIdentity, name: &str) {
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, id.pubkey());
        let coin = fund_key(c, id, NAME_PRICE + 2_000_000);
        let out = |value, scheme, pubkey_hash| crate::tx::TxOut {
            value: Amount::from_units(value),
            scheme,
            pubkey_hash,
        };
        let tx = signed_by(
            id,
            coin,
            vec![
                out(
                    NAME_PRICE,
                    SchemeId::NameTag,
                    Hash256(crate::names::encode(name).unwrap()),
                ),
                out(0, SchemeId::NameKey, owner),
                out(1_000_000, SchemeId::MlDsa87, owner),
            ],
        );
        c.node
            .with_chain_and_mempool(|ch, m| m.accept_local(&tx, &ch.utxo, NETWORK, ch.height()))
            .expect("registration accepted");
        mine_pool(c);
        assert_eq!(c.node.with_chain(|ch| ch.utxo.names().owned(&owner)), 1);
    }

    /// One owner cannot hold the shared relay budget with a ladder of
    /// back-dated announcements, each ten minutes "newer" than the last: a
    /// node keeps one per owner per ten minutes of its own clock, and an
    /// honest owner's announcement still gets through (re-check of R1).
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_ladder_of_back_dated_announcements_holds_nothing() {
        use crate::net::{ReachVerdict, REACH_MAX_AGE, REACH_MIN_INTERVAL};
        use crate::wire::{Reach, ReachTarget};
        let c = context_with_more_funds();
        let w = c.wallet.clone().unwrap();
        let laddering =
            crate::channel::keys::NodeIdentity::derive(&w.lock().unwrap().channel_seed());
        call_ok(&c, "nameregister", r#"{"name":"mallory"}"#);
        mine_pool(&c);
        let honest = crate::channel::keys::NodeIdentity::derive(&[0x44; 32]);
        register_by_hand(&c, &honest, "honest");
        let target = ReachTarget::Onion {
            name: format!("{}d", "a".repeat(55)),
            port: 21121,
        };
        let signed = |id: &crate::channel::keys::NodeIdentity, time: u64| {
            let m = crate::names::reach_message(NETWORK, id.pubkey(), &target, time);
            Reach {
                pubkey: id.pubkey().to_vec(),
                target: target.clone(),
                time,
                signature: id.sign(&m).unwrap(),
            }
        };
        let now = crate::net::unix_now();
        let start = now - REACH_MAX_AGE + 60;
        let kept = (0..60u64)
            .filter(|k| {
                c.node.accept_reach(
                    signed(&laddering, start + k * REACH_MIN_INTERVAL),
                    Some(1 + k % 6),
                ) == ReachVerdict::Kept
            })
            .count();
        assert_eq!(kept, 1, "one per owner per ten minutes");
        assert_eq!(
            c.node.accept_reach(signed(&honest, now), Some(9)),
            ReachVerdict::Kept
        );
    }

    /// Two named owners: the wallet's identity, and another key.
    #[cfg(feature = "mldsa")]
    fn two_named_owners() -> (
        RpcContext,
        crate::channel::keys::NodeIdentity,
        crate::channel::keys::NodeIdentity,
    ) {
        let c = context_with_more_funds();
        let w = c.wallet.clone().unwrap();
        let a = crate::channel::keys::NodeIdentity::derive(&w.lock().unwrap().channel_seed());
        call_ok(&c, "nameregister", r#"{"name":"mallory"}"#);
        mine_pool(&c);
        let b = crate::channel::keys::NodeIdentity::derive(&[0x44; 32]);
        register_by_hand(&c, &b, "honest");
        (c, a, b)
    }

    #[cfg(feature = "mldsa")]
    fn reach_signed(
        id: &crate::channel::keys::NodeIdentity,
        target: &crate::wire::ReachTarget,
        time: u64,
    ) -> crate::wire::Reach {
        let m = crate::names::reach_message(NETWORK, id.pubkey(), target, time);
        crate::wire::Reach {
            pubkey: id.pubkey().to_vec(),
            target: target.clone(),
            time,
            signature: id.sign(&m).unwrap(),
        }
    }

    /// Red-team campaign 15: a name owner announces where it listens, signed
    /// by its key, and a public IPv4 address was meant (`ReachTarget::Ipv4`).
    /// Nothing checked that it was: an announcement naming the loopback or a
    /// home network was kept, relayed, and dialed by every wallet whose
    /// holder pressed Connect on that contact.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_reach_target_on_the_loopback_is_neither_kept_nor_dialed() {
        use crate::net::ReachVerdict;
        use crate::wire::ReachTarget;
        let (c, _, owner_key) = two_named_owners();
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, owner_key.pubkey());
        let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = service.local_addr().unwrap().port();
        let target = ReachTarget::Ipv4 {
            ip: [127, 0, 0, 1],
            port,
        };
        let now = crate::net::unix_now();
        let verdict = c
            .node
            .accept_reach(reach_signed(&owner_key, &target, now), Some(1));
        let held = c.node.reach_of(&owner);
        let dialed = held.as_ref().map(|t| c.node.dial_reach(t).is_ok());
        assert!(
            verdict != ReachVerdict::Kept && held.is_none() && dialed != Some(true),
            "verdict {verdict:?}, held {held:?}, dialed a local service: {dialed:?}"
        );
        // Nor dialed if held anyway, kept by an earlier version.
        assert!(
            c.node.dial_reach(&target).is_err(),
            "dialed a local service"
        );
    }

    /// Red-team campaign 9: an announcement stayed served after its owner's
    /// name left the chain in a reorganization. It is held only while the
    /// key still owns a name, and serves again if the name comes back.
    #[cfg(feature = "mldsa")]
    #[test]
    fn an_announcement_whose_name_left_the_chain_is_no_longer_served() {
        use crate::net::ReachVerdict;
        use crate::wire::ReachTarget;
        let (c, _, owner_key) = two_named_owners();
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, owner_key.pubkey());
        let target = ReachTarget::Onion {
            name: format!("{}d", "e".repeat(55)),
            port: 21121,
        };
        let now = crate::net::unix_now();
        assert_eq!(
            c.node
                .accept_reach(reach_signed(&owner_key, &target, now), Some(1)),
            ReachVerdict::Kept
        );
        assert_eq!(c.node.reach_of(&owner), Some(target.clone()));
        // The block that registered "honest" leaves the chain.
        let tip = c.node.with_chain(|ch| {
            let b = ch.block_at(ch.height()).unwrap();
            assert!(ch.disconnect());
            assert_eq!(ch.utxo.names().owned(&owner), 0, "the name is gone");
            b
        });
        assert_eq!(c.node.reach_of(&owner), None);
        // It comes back: so does the announcement.
        c.node.with_chain(|ch| {
            ch.connect(&tip, tip.header.time + 1).expect("connect");
        });
        assert_eq!(c.node.reach_of(&owner), Some(target));
    }

    /// A stale but genuine announcement replayed first does not hold the
    /// owner's current one back: a recent one, ten minutes newer, always
    /// gets through (second re-check of R1).
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_stale_announcement_does_not_hold_back_the_current_one() {
        use crate::net::ReachVerdict;
        use crate::wire::ReachTarget;
        let (c, _, owner_key) = two_named_owners();
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, owner_key.pubkey());
        let old = ReachTarget::Onion {
            name: format!("{}d", "b".repeat(55)),
            port: 21121,
        };
        let new = ReachTarget::Onion {
            name: format!("{}d", "c".repeat(55)),
            port: 21121,
        };
        let now = crate::net::unix_now();
        assert_eq!(
            c.node
                .accept_reach(reach_signed(&owner_key, &old, now - 3 * 86_400), Some(1)),
            ReachVerdict::Kept
        );
        assert_eq!(
            c.node
                .accept_reach(reach_signed(&owner_key, &new, now), Some(2)),
            ReachVerdict::Kept
        );
        assert_eq!(c.node.reach_of(&owner), Some(new));
    }

    /// A full table does not free an evicted owner from the spacing: two
    /// owners taking turns to evict each other still get one announcement
    /// each per ten minutes (second re-check of R1).
    #[cfg(feature = "mldsa")]
    #[test]
    fn eviction_does_not_reset_the_spacing() {
        use crate::net::{ReachVerdict, MAX_REACH, REACH_MAX_AGE};
        use crate::wire::ReachTarget;
        let (c, a, b) = two_named_owners();
        let t = ReachTarget::Onion {
            name: format!("{}d", "a".repeat(55)),
            port: 21121,
        };
        let now = crate::net::unix_now();
        c.node
            .fill_reach_for_tests(MAX_REACH - 1, &reach_signed(&a, &t, now - 3600));
        let base = now - REACH_MAX_AGE + 60;
        let kept = (0..40u64)
            .filter(|k| {
                let id = if k % 2 == 0 { &a } else { &b };
                c.node
                    .accept_reach(reach_signed(id, &t, base + k), Some(1 + k % 6))
                    == ReachVerdict::Kept
            })
            .count();
        assert_eq!(kept, 2);
    }

    /// Within the six hours of a recent announcement, a ladder of dates
    /// gains nothing: one kept, then one per ten minutes; another owner is
    /// not held back (third re-check of R1).
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_ladder_of_recent_dates_gains_one_rung() {
        use crate::net::{ReachVerdict, REACH_MIN_INTERVAL, REACH_REANNOUNCE};
        use crate::wire::ReachTarget;
        let (c, a, b) = two_named_owners();
        let t = ReachTarget::Onion {
            name: format!("{}d", "a".repeat(55)),
            port: 21121,
        };
        let now = crate::net::unix_now();
        let start = now - REACH_REANNOUNCE.as_secs() + 5;
        let kept = (0..60u64)
            .filter(|k| {
                c.node.accept_reach(
                    reach_signed(&a, &t, start + k * REACH_MIN_INTERVAL),
                    Some(1 + k % 6),
                ) == ReachVerdict::Kept
            })
            .count();
        assert_eq!(kept, 1);
        assert_eq!(
            c.node.accept_reach(reach_signed(&b, &t, now), Some(9)),
            ReachVerdict::Kept
        );
    }

    /// The same with a full table, owners evicting each other: one each
    /// (third re-check of R1).
    #[cfg(feature = "mldsa")]
    #[test]
    fn eviction_with_recent_dates_does_not_reset_the_spacing() {
        use crate::net::{ReachVerdict, MAX_REACH, REACH_REANNOUNCE};
        use crate::wire::ReachTarget;
        let (c, a, b) = two_named_owners();
        let t = ReachTarget::Onion {
            name: format!("{}d", "a".repeat(55)),
            port: 21121,
        };
        let now = crate::net::unix_now();
        c.node
            .fill_reach_for_tests(MAX_REACH - 1, &reach_signed(&a, &t, now));
        let base = now - REACH_REANNOUNCE.as_secs() + 5;
        let kept = (0..40u64)
            .filter(|k| {
                let id = if k % 2 == 0 { &a } else { &b };
                c.node
                    .accept_reach(reach_signed(id, &t, base + k), Some(1 + k % 6))
                    == ReachVerdict::Kept
            })
            .count();
        assert_eq!(kept, 2);
    }

    /// An owner's current announcement that comes too soon after an older
    /// one — replayed first, or its own previous one — is held back, not
    /// dropped: it is kept and relayed once the ten minutes have passed
    /// (fourth re-check of R1).
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_current_announcement_too_soon_is_kept_once_the_spacing_passes() {
        use crate::net::{ReachVerdict, REACH_MIN_INTERVAL};
        use crate::wire::ReachTarget;
        let (c, _, owner_key) = two_named_owners();
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, owner_key.pubkey());
        let old = ReachTarget::Onion {
            name: format!("{}d", "b".repeat(55)),
            port: 21121,
        };
        let new = ReachTarget::Onion {
            name: format!("{}d", "c".repeat(55)),
            port: 21121,
        };
        let now = crate::net::unix_now();
        assert_eq!(
            c.node
                .accept_reach(reach_signed(&owner_key, &old, now - 3 * 3600), Some(1)),
            ReachVerdict::Kept
        );
        assert_eq!(
            c.node
                .accept_reach(reach_signed(&owner_key, &new, now - 60), Some(2)),
            ReachVerdict::Deferred
        );
        // An older one does not replace what waits; a forged one is caught.
        assert_eq!(
            c.node
                .accept_reach(reach_signed(&owner_key, &old, now - 120), Some(3)),
            ReachVerdict::Ignored
        );
        let mut forged = reach_signed(&owner_key, &new, now);
        forged.signature[0] ^= 1;
        assert_eq!(c.node.accept_reach(forged, Some(4)), ReachVerdict::Forged);
        assert_eq!(c.node.reach_of(&owner), Some(old.clone()));
        c.node
            .promote_deferred_reach_for_tests(now + REACH_MIN_INTERVAL / 2);
        assert_eq!(c.node.reach_of(&owner), Some(old), "not before its time");
        c.node
            .promote_deferred_reach_for_tests(now + REACH_MIN_INTERVAL + 1);
        assert_eq!(c.node.reach_of(&owner), Some(new));
    }

    /// The wallet's own pending payments to its identity count: the next
    /// registration spends them and pays nothing more.
    #[cfg(feature = "mldsa")]
    #[test]
    fn own_pending_payments_to_the_identity_are_used() {
        let c = context_with_more_funds();
        let addr = call_ok(&c, "channelidentity", "{}")
            .get("identity_address")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        for _ in 0..2 {
            call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{addr}","units":30000000}}"#),
            );
        }
        let balance = call_ok(&c, "channelidentity", "{}")
            .get("identity_balance")
            .and_then(|v| v.get("units"))
            .and_then(|v| v.as_u64());
        assert_eq!(balance, Some(60_000_000));
        let r = call_ok(&c, "nameregister", r#"{"name":"pending"}"#);
        assert_eq!(r.get("funding_txid"), Some(&Json::Null), "no top-up");
        mine_pool(&c);
        assert!(call_ok(&c, "namelist", "{}").encode().contains("pending"));
    }

    /// A stranger's pending payment to the identity address is not spent by
    /// a registration: when its sender double-spends it, the registration
    /// stands (re-check of R5).
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_registration_never_rides_on_a_stranger_s_pending_coin() {
        let c = context_with_more_funds();
        let w = c.wallet.clone().unwrap();
        let ours = crate::channel::keys::NodeIdentity::derive(&w.lock().unwrap().channel_seed());
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, ours.pubkey());
        let stranger = crate::channel::keys::NodeIdentity::derive(&[0x55; 32]);
        let s_owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, stranger.pubkey());
        let coin = fund_key(&c, &stranger, 3_000_000);
        let out = |value, pubkey_hash| crate::tx::TxOut {
            value: Amount::from_units(value),
            scheme: SchemeId::MlDsa87,
            pubkey_hash,
        };
        let gift = signed_by(
            &stranger,
            coin,
            vec![out(20_000, owner), out(2_900_000, s_owner)],
        );
        let gift_txid = c
            .node
            .with_chain_and_mempool(|ch, m| m.accept_local(&gift, &ch.utxo, NETWORK, ch.height()))
            .expect("the gift pending");
        // The pending gift is not counted either.
        let balance = call_ok(&c, "channelidentity", "{}")
            .get("identity_balance")
            .and_then(|v| v.get("units"))
            .and_then(|v| v.as_u64());
        assert_eq!(balance, Some(0));
        call_ok(&c, "nameregister", r#"{"name":"victim"}"#);
        let gift_spent = c.node.with_chain_and_mempool(|_, m| {
            m.spends(&crate::tx::OutPoint {
                txid: gift_txid,
                index: 0,
            })
        });
        assert!(!gift_spent, "the registration spends the stranger's coin");
        // The stranger takes its gift back in a block.
        let back = signed_by(&stranger, coin, vec![out(2_990_000, s_owner)]);
        c.node.with_chain_and_mempool(|ch, m| {
            let h = ch.height() + 1;
            let t = crate::chain::GENESIS_TIME + h * TARGET_BLOCK_SECS;
            let b = ch
                .mine_block(
                    Hash256([0x77; 32]),
                    SchemeId::MlDsa87,
                    std::slice::from_ref(&back),
                    t,
                    5_000_000,
                )
                .unwrap();
            ch.connect(&b, t + 1).unwrap();
            m.on_block_connected(&b);
            m.revalidate(&ch.utxo, NETWORK, ch.height());
        });
        mine_pool(&c);
        assert_eq!(c.node.with_chain(|ch| ch.utxo.names().owned(&owner)), 1);
    }

    /// The identity balance counts every coin, not only those one sweep
    /// spends; sweeps bring all of it back (re-check of R5).
    #[cfg(feature = "mldsa")]
    #[test]
    fn the_identity_balance_counts_every_coin() {
        let c = context_with_more_funds();
        let id = call_ok(&c, "channelidentity", "{}");
        let addr = id
            .get("identity_address")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        for _ in 0..10 {
            call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{addr}","units":100000}}"#),
            );
        }
        mine_pool(&c);
        let balance = |c: &RpcContext| {
            call_ok(c, "channelidentity", "{}")
                .get("identity_balance")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .unwrap()
        };
        assert_eq!(balance(&c), 1_000_000);
        call_ok(&c, "identitysweep", "{}");
        mine_pool(&c);
        assert_eq!(balance(&c), 200_000, "eight coins per sweep");
        call_ok(&c, "identitysweep", "{}");
        mine_pool(&c);
        assert_eq!(balance(&c), 0);
    }

    /// A wallet that owns a name says where it can be reached: its
    /// announcement is kept; a forged one, one from a key without a name, an
    /// older one or one dated far ahead are not.
    #[cfg(feature = "mldsa")]
    #[test]
    fn only_a_name_owner_announces_where_it_listens() {
        use crate::net::ReachVerdict;
        use crate::wire::{Reach, ReachTarget};
        let c = context_with_funds();
        let w = c.wallet.clone().unwrap();
        c.node.with_chain(|ch| {
            for _ in 0..60 {
                let a = w.lock().unwrap().new_address();
                let h = ch.height() + 1;
                let t = crate::chain::GENESIS_TIME + h * TARGET_BLOCK_SECS;
                let b = ch
                    .mine_block(a.hash, a.scheme, &[], t, 5_000_000)
                    .expect("mining");
                ch.connect(&b, t + 1).expect("connect");
            }
        });
        let identity =
            crate::channel::keys::NodeIdentity::derive(&w.lock().unwrap().channel_seed());
        let owner = crate::sig::pubkey_hash(SchemeId::MlDsa87, identity.pubkey());
        let target = ReachTarget::Onion {
            name: format!("{}d", "a".repeat(55)),
            port: 21121,
        };
        let now = crate::net::unix_now();
        let signed = |id: &crate::channel::keys::NodeIdentity, time: u64| {
            let m = crate::names::reach_message(NETWORK, id.pubkey(), &target, time);
            Reach {
                pubkey: id.pubkey().to_vec(),
                target: target.clone(),
                time,
                signature: id.sign(&m).unwrap(),
            }
        };
        // No name yet: ignored.
        assert_eq!(
            c.node.accept_reach(signed(&identity, now), Some(1)),
            ReachVerdict::Ignored
        );
        call_ok(&c, "nameregister", r#"{"name":"delbu"}"#);
        mine_pool(&c);
        // A flood of forgeries spends nothing of what genuine announcements
        // need: the shared budget is debited only after the signature checks
        // out (red-team finding R1).
        for _ in 0..(3 * crate::net::REACH_BUCKET_MAX) {
            let mut f = signed(&identity, now);
            f.signature[0] ^= 1;
            assert_eq!(c.node.accept_reach(f, Some(2)), ReachVerdict::Forged);
        }
        assert_eq!(
            c.node.accept_reach(signed(&identity, now), Some(1)),
            ReachVerdict::Kept
        );
        assert_eq!(c.node.reach_of(&owner), Some(target.clone()));
        // Not fresher than what is held, or from the future: ignored.
        assert_eq!(
            c.node.accept_reach(signed(&identity, now), Some(1)),
            ReachVerdict::Ignored
        );
        assert_eq!(
            c.node
                .accept_reach(signed(&identity, now + 3 * 3600), Some(1)),
            ReachVerdict::Ignored
        );
        // Fresher, but relayed within ten minutes of this node's clock: held
        // back, neither kept nor relayed yet. The owner chooses its dates,
        // not this clock (red-team re-check of R1; see also
        // `a_ladder_of_back_dated_announcements_holds_nothing`).
        assert_eq!(
            c.node.accept_reach(signed(&identity, now + 60), Some(3)),
            ReachVerdict::Deferred
        );
        // The wallet's own announcement is not held back.
        assert_eq!(
            c.node.accept_reach(signed(&identity, now + 1), None),
            ReachVerdict::Kept
        );
        // Another key, without a name: ignored, even well signed.
        let stranger = crate::channel::keys::NodeIdentity::derive(&[0x33; 32]);
        assert_eq!(
            c.node.accept_reach(signed(&stranger, now), Some(1)),
            ReachVerdict::Ignored
        );
    }

    /// `channelopen` rejects a delay or depth out of range instead of cutting it
    /// to 16 bits.
    #[test]
    #[cfg(feature = "mldsa")]
    fn channel_open_terms_are_checked_not_truncated() {
        let terms = |p: &str| super::channel_open_terms(Network::Regtest, &jparse(p).unwrap());
        assert_eq!(terms("{}").unwrap(), (None, None));
        assert_eq!(
            terms(r#"{"delay":144,"min_depth":3}"#).unwrap(),
            (Some(144), Some(3))
        );
        for bad in [
            r#"{"delay":65548}"#,
            r#"{"delay":3}"#,
            r#"{"delay":-1}"#,
            r#"{"delay":"12"}"#,
            r#"{"min_depth":65538}"#,
            r#"{"min_depth":0}"#,
        ] {
            assert!(terms(bad).is_err(), "{bad} accepted");
        }
    }

    /// The channel methods are listed and refuse cleanly when the node runs no
    /// channel service — they never panic.
    #[test]
    #[cfg(feature = "mldsa")]
    fn channel_methods_are_listed_and_refuse_cleanly_without_a_manager() {
        let names: Vec<&str> = RpcContext::methods().into_iter().map(|(n, _)| n).collect();
        for m in [
            "channelopen",
            "channelpay",
            "channelclose",
            "channellist",
            "channelinfo",
            "channelhistory",
            "channelarchive",
        ] {
            assert!(names.contains(&m), "{m} must be listed");
        }
        let c = context(true);
        // Regtest, but no manager installed: a clear refusal, not a panic.
        let r = call(&c, "channellist", "{}");
        assert!(
            r.get("error").is_some(),
            "channellist must refuse: {}",
            r.encode()
        );
        let r = call(&c, "channelpay", r#"{"channel_id":"00","amount":1}"#);
        assert!(r.get("error").is_some());
    }

    /// An opening the wallet cannot fund, or of a capacity no acceptor takes,
    /// is refused at once and leaves no trace: nothing sent to the peer,
    /// nothing pending, nothing in `channellist`, nothing written in the
    /// channel folder (testnet, 0.6.2: 99999999999999 units was accepted,
    /// and stayed in `opening` for a day).
    #[test]
    #[cfg(feature = "mldsa")]
    fn an_opening_the_wallet_cannot_fund_is_refused_and_leaves_nothing() {
        use crate::channel::manager::{ChannelManager, Hooks};
        let dir = std::env::temp_dir().join(format!("q21-rpc-open-funds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hooks = Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("no".into())),
            broadcast: Box::new(|_| Ok(())),
            sweep_address: Box::new(|| crate::hash::Hash256::ZERO),
            payout_address: Box::new(|| crate::hash::Hash256::ZERO),
            reserve: Box::new(|_, _| {}),
        };
        let mgr = Arc::new(ChannelManager::new(
            NETWORK,
            10,
            [0x6bu8; 32],
            dir.clone(),
            12,
            2,
            hooks,
        ));
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = sent.clone();
        mgr.set_outbound(Box::new(move |_, _| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        }));
        mgr.on_session(1, &"ee".repeat(32), "", [0x50; 32]);
        let mut c = context_with_funds();
        c.channels = Some(mgr.clone());
        let files = || -> Vec<std::path::PathBuf> {
            let mut v: Vec<_> = std::fs::read_dir(&dir)
                .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
                .unwrap_or_default();
            v.sort();
            v
        };
        let before = files();
        let spendable = call_ok(&c, "getbalance", "{}")
            .get("spendable")
            .and_then(|v| v.get("units"))
            .and_then(|v| v.as_u64())
            .expect("spendable");
        // The fee counts: the whole balance cannot become the capacity.
        let affordable = spendable - CHANNEL_FUND_FEE;
        assert!(affordable > crate::channel::MIN_CAPACITY);
        for (capacity, words) in [
            (99_999_999_999_999u64, "insufficient funds"),
            (spendable, "insufficient funds"),
            (affordable + 1, "insufficient funds"),
            (crate::channel::MIN_CAPACITY - 1, "too small"),
            (crate::channel::MAX_CAPACITY + 1, "insufficient funds"),
        ] {
            let r = call(
                &c,
                "channelopen",
                &format!(r#"{{"peer":1,"capacity":{capacity}}}"#),
            );
            let message = r
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("{capacity} accepted: {}", r.encode()))
                .to_string();
            assert!(message.contains(words), "{capacity}: {message}");
            assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(mgr.pending_opens(), (0, 0), "{capacity}: pending");
            assert!(mgr.list().is_empty(), "{capacity}: listed");
            assert_eq!(files(), before, "{capacity}: written");
        }
        // The same peer, for what the wallet holds: the opening leaves.
        let r = call_ok(
            &c,
            "channelopen",
            &format!(r#"{{"peer":1,"capacity":{affordable}}}"#),
        );
        assert_eq!(r.get("status").and_then(|v| v.as_str()), Some("opening"));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(mgr.pending_opens(), (1, 0));
        // Another peer, before that opening is funded: its coins are not held
        // back yet, and still count. Both passed, and the second funding
        // failed once its peer had answered.
        mgr.on_session(2, &"dd".repeat(32), "", [0x51; 32]);
        let r = call(
            &c,
            "channelopen",
            &format!(
                r#"{{"peer":2,"capacity":{}}}"#,
                crate::channel::MIN_CAPACITY
            ),
        );
        let message = r
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("a second opening accepted: {}", r.encode()));
        assert!(message.contains("insufficient funds"), "{message}");
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(mgr.pending_opens(), (1, 0));
        // The same peer again: the new opening replaces the first one.
        call_ok(
            &c,
            "channelopen",
            &format!(r#"{{"peer":1,"capacity":{affordable}}}"#),
        );
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each opening not funded yet needs coins of its own: a funding takes
    /// confirmed coins only, and the change of the one before is not
    /// confirmed when the next is built. A wallet of one coin passed two
    /// openings of less than half of it each, and the second funding failed
    /// once its peer had answered; with two such coins, both are funded.
    #[test]
    #[cfg(feature = "mldsa")]
    fn each_opening_is_funded_by_coins_of_its_own() {
        use crate::channel::manager::{ChannelManager, Hooks};
        for coins in [1u64, 2] {
            let dir = std::env::temp_dir()
                .join(format!("q21-rpc-open-coins-{}-{coins}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let hooks = Hooks {
                splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
                fund: Box::new(|_, _| Err("no".into())),
                broadcast: Box::new(|_| Ok(())),
                sweep_address: Box::new(|| crate::hash::Hash256::ZERO),
                payout_address: Box::new(|| crate::hash::Hash256::ZERO),
                reserve: Box::new(|_, _| {}),
            };
            let mgr = Arc::new(ChannelManager::new(
                NETWORK,
                10,
                [0x6cu8; 32],
                dir.clone(),
                12,
                2,
                hooks,
            ));
            let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = sent.clone();
            mgr.set_outbound(Box::new(move |_, _| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                true
            }));
            mgr.on_session(1, &"ee".repeat(32), "", [0x50; 32]);
            mgr.on_session(2, &"dd".repeat(32), "", [0x51; 32]);
            let mut c = context_with_coins(crate::sig::SchemeId::MlDsa87, coins);
            c.channels = Some(mgr.clone());
            let spendable = call_ok(&c, "getbalance", "{}")
                .get("spendable")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .expect("spendable");
            // Two openings, with their fees, fit in one coin.
            let coin = spendable / coins;
            let capacity = coin / 2 - CHANNEL_FUND_FEE - MIN_OUTPUT_VALUE;
            assert!(capacity >= crate::channel::MIN_CAPACITY);
            let open = |peer: u64| {
                call(
                    &c,
                    "channelopen",
                    &format!(r#"{{"peer":{peer},"capacity":{capacity}}}"#),
                )
            };
            let opening = |r: &Json| {
                r.get("result")
                    .and_then(|r| r.get("status"))
                    .and_then(|v| v.as_str())
                    == Some("opening")
            };
            let r = open(1);
            assert!(opening(&r), "{}", r.encode());
            let r = open(2);
            if coins == 1 {
                let message = r
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| panic!("one coin, two openings: {}", r.encode()));
                assert!(message.contains("insufficient funds"), "{message}");
                assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
                assert_eq!(mgr.pending_opens(), (1, 0));
            } else {
                assert!(opening(&r), "two coins, two openings: {}", r.encode());
                assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 2);
                assert_eq!(mgr.pending_opens(), (2, 0));
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// On testnet `channelopen` takes only what a testnet peer accepts: a
    /// delay from 720 to 2016 blocks, and at least six confirmations.
    #[test]
    #[cfg(feature = "mldsa")]
    fn channel_open_terms_follow_the_network() {
        let terms = |p: &str| super::channel_open_terms(Network::Testnet, &jparse(p).unwrap());
        assert_eq!(
            terms(r#"{"delay":720,"min_depth":6}"#).unwrap(),
            (Some(720), Some(6))
        );
        assert_eq!(terms(r#"{"delay":2016}"#).unwrap(), (Some(2016), None));
        for bad in [
            r#"{"delay":12}"#,
            r#"{"delay":719}"#,
            r#"{"delay":2017}"#,
            r#"{"min_depth":2}"#,
            r#"{"min_depth":5}"#,
        ] {
            assert!(terms(bad).is_err(), "{bad} accepted on testnet");
        }
    }

    /// Where a channel opened now may be a sealed one, the reserve announced is
    /// that of a sealed channel: a little more, never too little for either.
    #[test]
    #[cfg(feature = "mldsa")]
    fn the_reserve_announced_is_that_of_the_channel_one_would_open() {
        let reserve = |sealed| {
            channel_terms(Network::Testnet, None, sealed)
                .get("close_reserve")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .unwrap()
        };
        use crate::channel::txbuild::{close_reserve, sealed_close_reserve};
        let (delay, rate) = (1_440, crate::mempool::MIN_FEE_RATE);
        assert_eq!(reserve(false), close_reserve(delay, rate));
        assert_eq!(reserve(true), sealed_close_reserve(delay, rate));
        assert!(reserve(true) > reserve(false));
        assert_eq!(opening_reserve(delay, true), reserve(true));
    }

    /// `getinfo` announces the terms of the network it answers for.
    #[test]
    #[cfg(feature = "mldsa")]
    fn getinfo_states_the_testnet_channel_terms() {
        let r = call_ok(&context_on(Network::Testnet), "getinfo", "{}");
        let t = r.get("channel_terms").cloned().expect("channel terms");
        let n = |k: &str| t.get(k).and_then(|v| v.as_u64());
        assert_eq!(n("delay_blocks"), Some(1_440));
        assert_eq!(n("min_delay_blocks"), Some(720));
        assert_eq!(n("max_delay_blocks"), Some(2_016));
        assert_eq!(n("funding_depth"), Some(6));
    }

    /// `getinfo` says from which height a block must come after its parent,
    /// and whether the next one does: what an operator checks on every node
    /// before that height.
    #[test]
    fn getinfo_states_the_block_time_rule() {
        let r = call_ok(&context_on(Network::Testnet), "getinfo", "{}");
        let rule = r.get("block_time_rule").cloned().expect("the rule");
        assert_eq!(
            rule.get("activation_height").and_then(|v| v.as_u64()),
            Some(crate::consensus::STRICT_TIME_ACTIVATION_TESTNET)
        );
        assert_eq!(
            rule.get("active"),
            Some(&Json::Bool(false)),
            "a new chain is below it"
        );
        assert!(rule
            .get("last_anchor_height")
            .and_then(|v| v.as_u64())
            .is_some());
    }

    /// `getinfo` states the terms of a channel, so that the wallet page checks
    /// a capacity and shows the fees without copying them.
    #[test]
    #[cfg(feature = "mldsa")]
    fn getinfo_states_the_channel_terms() {
        let r = call_ok(&context(false), "getinfo", "{}");
        let t = r.get("channel_terms").cloned().expect("channel terms");
        let units = |k: &str| {
            t.get(k)
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
        };
        assert_eq!(units("min_capacity"), Some(crate::channel::MIN_CAPACITY));
        assert_eq!(units("max_capacity"), Some(crate::channel::MAX_CAPACITY));
        assert_eq!(units("open_fee"), Some(CHANNEL_FUND_FEE));
        assert_eq!(units("close_fee"), Some(crate::channel::manager::CLOSE_FEE));
        assert_eq!(
            t.get("delay_blocks").and_then(|v| v.as_u64()),
            Some(u64::from(crate::channel::DEFAULT_DELAY_REGTEST))
        );
        assert_eq!(
            t.get("funding_depth").and_then(|v| v.as_u64()),
            Some(u64::from(crate::channel::DEFAULT_FUNDING_DEPTH))
        );
    }

    fn call_ok(c: &RpcContext, method: &str, params: &str) -> Json {
        let r = call(c, method, params);
        assert!(
            r.get("error").is_none(),
            "{method} returned an error: {}",
            r.encode()
        );
        r.get("result").cloned().expect("result field")
    }

    #[test]
    fn the_reachable_choice_survives_refresh() {
        // v0.2.0 regression: the "reachable" switch flipped back on its own,
        // because `getinfo` returned the value read at launch and the Network
        // tab rereads it every four seconds.
        let written = Arc::new(Mutex::new(None::<bool>));
        let witness = written.clone();
        let mut c = context(true);
        c.reachable = std::sync::atomic::AtomicBool::new(true);
        c.reachable_session = true;
        c.set_reachable = Some(Arc::new(move |v: bool| {
            *witness.lock().unwrap() = Some(v);
            Ok(())
        }));

        let r = call_ok(&c, "setreachable", r#"{"active":false}"#);
        assert_eq!(r.get("reachable"), Some(&Json::Bool(false)));
        assert_eq!(
            *written.lock().unwrap(),
            Some(false),
            "the choice must be written"
        );

        // The next refresh must return the choice, not the launch value.
        for _ in 0..3 {
            let info = call_ok(&c, "getinfo", "{}");
            assert_eq!(
                info.get("reachable"),
                Some(&Json::Bool(false)),
                "getinfo repainted the launch value"
            );
            assert_eq!(
                info.get("reachable_session"),
                Some(&Json::Bool(true)),
                "the current session stays the launch one"
            );
        }

        // And switching back is just as stable.
        call_ok(&c, "setreachable", r#"{"active":true}"#);
        let info = call_ok(&c, "getinfo", "{}");
        assert_eq!(info.get("reachable"), Some(&Json::Bool(true)));
    }

    /// A read-only context that answers for `network`, over a regtest chain:
    /// building the genesis of another network costs its proof of work.
    fn context_on(network: Network) -> RpcContext {
        let g = genesis_block(NETWORK);
        RpcContext::read_only(
            Arc::new(Node::new(NETWORK, Chain::new(NETWORK, g))),
            network,
        )
    }

    fn keys(r: &Json) -> Vec<String> {
        match r {
            Json::Object(fields) => fields.keys().cloned().collect(),
            _ => panic!("not an object: {r:?}"),
        }
    }

    /// `channelstatus` answers exactly the fields the wallet page reads.
    /// Regtest opens the rule at its first block: no transition, active from
    /// the genesis.
    #[test]
    fn channelstatus_answers_its_six_fields() {
        let c = context(false);
        let r = call_ok(&c, "channelstatus", "{}");
        assert_eq!(
            keys(&r),
            [
                "activation_height",
                "active",
                "blocks_remaining",
                "eta_seconds",
                "network",
                "tip"
            ]
        );
        assert_eq!(r.get("network").and_then(|v| v.as_str()), Some("Regtest"));
        assert_eq!(r.get("activation_height").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(r.get("tip").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(r.get("active"), Some(&Json::Bool(true)));
        assert_eq!(r.get("blocks_remaining").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(r.get("eta_seconds").and_then(|v| v.as_u64()), Some(0));
    }

    /// `sealinfo`, for scripts: the same fields whether the node keeps seals
    /// or not, all zeros when it keeps none; and the file once it is written.
    #[test]
    fn sealinfo_tells_what_a_node_keeps() {
        use crate::seals::table;
        assert!(RpcContext::methods().iter().any(|(n, _)| *n == "sealinfo"));
        let c = context(false);
        let n = |r: &Json, k: &str| r.get(k).and_then(|v| v.as_u64());
        let none = call_ok(&c, "sealinfo", "{}");
        assert_eq!(none.get("keeps_seals"), Some(&Json::Bool(false)));
        assert_eq!(
            (n(&none, "limit"), n(&none, "channels")),
            (Some(0), Some(0))
        );
        assert_eq!(none.get("last_write"), Some(&Json::Null));

        let dir = std::env::temp_dir().join(format!("q21-sealinfo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        c.node.keep_seals(Some(&dir)).unwrap();
        let (o, entry, chain) = crate::seals::tests::a_channel();
        let seals = c.node.seals().unwrap();
        assert!(table::lock(seals.table()).keep(o, entry, &chain));
        let t = std::time::Instant::now();
        let r = loop {
            let r = call_ok(&c, "sealinfo", "{}");
            if r.get("last_write") != Some(&Json::Null) {
                break r;
            }
            assert!(t.elapsed().as_secs() < 60, "never written");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(keys(&r), keys(&none));
        assert_eq!(r.get("keeps_seals"), Some(&Json::Bool(true)));
        assert_eq!(n(&r, "channels"), Some(1));
        assert_eq!(n(&r, "limit"), Some(table::LIMIT as u64));
        let file = std::fs::metadata(dir.join("seals.log")).unwrap().len();
        assert_eq!(n(&r, "file_bytes"), Some(file));
        c.node.shutdown();
        c.node.close_seals(std::time::Duration::from_secs(60));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mainnet never opens channels: every channel call refuses, reading
    /// ones included, before even looking for a manager.
    #[cfg(feature = "mldsa")]
    #[test]
    fn channels_are_refused_on_mainnet() {
        let c = context_on(Network::Mainnet);
        for (m, p) in [
            ("channellist", "{}"),
            ("channelinfo", r#"{"channel_id":"00"}"#),
            ("channelhistory", r#"{"channel_id":"00"}"#),
            ("channelarchive", "{}"),
            ("channelopen", r#"{"peer":1,"capacity":1}"#),
            ("channelpay", r#"{"channel_id":"00","amount":1}"#),
            ("channelclose", r#"{"channel_id":"00"}"#),
        ] {
            let r = call(&c, m, p);
            let text = r
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            assert!(
                text.contains("not available on this network"),
                "{m}: {}",
                r.encode()
            );
        }
    }

    /// Testnet counts down to its activation height.
    #[test]
    fn channelstatus_on_testnet_counts_down_to_the_activation() {
        let c = context_on(Network::Testnet);
        let r = call_ok(&c, "channelstatus", "{}");
        let h = crate::consensus::POLICY_ACTIVATION_TESTNET;
        assert_eq!(r.get("network").and_then(|v| v.as_str()), Some("Testnet"));
        assert_eq!(r.get("activation_height").and_then(|v| v.as_u64()), Some(h));
        assert_eq!(r.get("active"), Some(&Json::Bool(false)));
        assert_eq!(r.get("blocks_remaining").and_then(|v| v.as_u64()), Some(h));
        assert_eq!(
            r.get("eta_seconds").and_then(|v| v.as_u64()),
            Some(h * TARGET_BLOCK_SECS)
        );
    }

    /// Mainnet never opens the rule: no height, nothing to count down.
    #[test]
    fn channelstatus_on_mainnet_has_no_activation() {
        let c = context_on(Network::Mainnet);
        let r = call_ok(&c, "channelstatus", "{}");
        assert_eq!(r.get("network").and_then(|v| v.as_str()), Some("Mainnet"));
        assert_eq!(r.get("activation_height"), Some(&Json::Null));
        assert_eq!(r.get("active"), Some(&Json::Bool(false)));
        assert_eq!(r.get("blocks_remaining"), Some(&Json::Null));
        assert_eq!(r.get("eta_seconds"), Some(&Json::Null));
        let i = call_ok(&c, "getinfo", "{}");
        let a = i.get("policy_activation").expect("policy_activation");
        assert_eq!(a.get("activation_height"), Some(&Json::Null));
        assert_eq!(a.get("active"), Some(&Json::Bool(false)));
    }

    /// `getinfo` carries the same activation status, and counts the peers
    /// that predate it.
    #[test]
    fn getinfo_reports_the_policy_activation() {
        let c = context(false);
        let a = call_ok(&c, "getinfo", "{}")
            .get("policy_activation")
            .cloned()
            .expect("policy_activation");
        let s = call_ok(&c, "channelstatus", "{}");
        for k in [
            "activation_height",
            "active",
            "blocks_remaining",
            "eta_seconds",
        ] {
            assert_eq!(a.get(k), s.get(k), "{k}");
        }
        assert_eq!(
            a.get("peers_predating_activation").and_then(|v| v.as_u64()),
            Some(0)
        );
    }

    #[test]
    fn getinfo_describes_the_chain() {
        let c = context(false);
        let r = call_ok(&c, "getinfo", "{}");
        assert_eq!(r.get("height").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(r.get("network").and_then(|v| v.as_str()), Some("Regtest"));
        assert_eq!(
            r.get("wallet_enabled"),
            Some(&Json::Bool(false)),
            "the wallet must be announced as disabled"
        );
        // The program version. A binary that cannot say what it is cannot be
        // troubleshot remotely, and its owner cannot compare it with the
        // version announced by the release.
        assert_eq!(
            r.get("version").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION")),
            "getinfo must announce the program version"
        );
    }

    #[test]
    fn getutxocommitment_returns_the_state_commitment() {
        let c = context(false);
        let r = call_ok(&c, "getutxocommitment", "{}");
        assert_eq!(r.get("height").and_then(|v| v.as_u64()), Some(0));
        let commitment = r
            .get("commitment")
            .and_then(|v| v.as_str())
            .expect("commitment field");
        assert_eq!(commitment.len(), 64, "a 256-bit digest in hex");
        // It must equal what the chain computes directly: the state
        // commitment, which binds the MuHash to the total issued, and the
        // MuHash alone next to it.
        let (expected, muhash) = c.node.with_chain(|ch| {
            (
                ch.state_commitment().to_hex(),
                ch.utxo_commitment().to_hex(),
            )
        });
        assert_eq!(commitment, expected);
        assert_eq!(
            r.get("muhash").and_then(|v| v.as_str()),
            Some(muhash.as_str())
        );
        assert_ne!(
            commitment, muhash,
            "the state commitment is not the bare MuHash"
        );
    }

    #[test]
    fn getblock_returns_genesis() {
        let c = context(false);
        let r = call_ok(&c, "getblock", r#"{"height":0}"#);
        let e = r.get("header").expect("header");
        assert_eq!(e.get("height").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(r.get("tx_count").and_then(|v| v.as_u64()), Some(1));
        // The genesis coinbase issues exactly the coin.
        let txs = r.get("transactions").and_then(|v| v.as_array()).unwrap();
        assert!(txs[0].get("coinbase") == Some(&Json::Bool(true)));
    }

    /// Red-team campaign 9: a block a reorganization left aside was shown by
    /// its id like any other, and the explorer counted its confirmations.
    #[test]
    fn getblock_says_when_a_block_is_off_the_main_chain() {
        let g = genesis_block(NETWORK);
        let branch = |miner: u8, n: u64| {
            let mut c = Chain::new(NETWORK, g.clone());
            let mut blocks = Vec::new();
            for _ in 0..n {
                let t = c.tip().time + crate::consensus::TARGET_BLOCK_SECS + miner as u64;
                let b = c
                    .mine_block(
                        Hash256([miner; 32]),
                        SchemeId::LamportOts,
                        &[],
                        t,
                        50_000_000,
                    )
                    .expect("mining");
                c.connect(&b, t + 1).expect("connect");
                blocks.push(b);
            }
            blocks
        };
        let short = branch(0x11, 1);
        let long = branch(0x22, 2);
        let mut chain = Chain::new(NETWORK, g.clone());
        for b in short.iter().chain(long.iter()) {
            chain.submit(b, b.header.time + 100_000).expect("submit");
        }
        assert_eq!(
            chain.tip_id(),
            long[1].header.block_id(),
            "the longer branch won"
        );
        let c = context(false);
        let c = RpcContext {
            node: Arc::new(Node::new(NETWORK, chain)),
            ..c
        };
        let aside = short[0].header.block_id().to_hex();
        let r = call_ok(&c, "getblock", &format!(r#"{{"id":"{aside}"}}"#));
        assert_eq!(r.get("active"), Some(&Json::Bool(false)), "{}", r.encode());
        let r = call_ok(&c, "getblockheader", &format!(r#"{{"id":"{aside}"}}"#));
        assert_eq!(r.get("active"), Some(&Json::Bool(false)));
        let main = long[0].header.block_id().to_hex();
        let r = call_ok(&c, "getblock", &format!(r#"{{"id":"{main}"}}"#));
        assert_eq!(r.get("active"), Some(&Json::Bool(true)));
        let r = call_ok(&c, "getblock", r#"{"height":1}"#);
        assert_eq!(r.get("active"), Some(&Json::Bool(true)));
        let tip = call_ok(&c, "getblock", "{}");
        assert_eq!(tip.get("active"), Some(&Json::Bool(true)));
    }

    /// A program too old for the network says it, in `getinfo` and in the
    /// state of synchronization, and no longer that it is up to date. That the
    /// holder's Q21 are safe is said only where nothing came from a block that
    /// the network does not have.
    #[test]
    fn a_program_too_old_says_so_and_promises_only_what_is_true() {
        let c = context_with_funds();
        let tip = c.node.height();
        let status = || {
            let s = call_ok(&c, "getsyncstatus", "{}");
            let is = |k: &str| matches!(s.get(k), Some(Json::Bool(true)));
            let note = s.get("note").and_then(|n| n.as_str()).unwrap().to_string();
            (is("synced"), is("too_old"), note)
        };
        let chain = || call_ok(&c, "getinfo", "{}").get("refused_chain").cloned();
        assert_eq!((status().1, chain()), (false, Some(Json::Null)));
        // One peer shows it: known, and nothing said to the holder.
        c.node.show_refused_chain(tip, 9, None, 1);
        let known = chain().unwrap();
        assert_eq!(known.get("height").and_then(|h| h.as_u64()), Some(tip + 9));
        assert_eq!(known.get("too_old"), Some(&Json::Bool(false)));
        assert!(!status().1);
        // Two: said, and true. The chains part at our own tip.
        c.node.show_refused_chain(tip, 9, None, 2);
        let known = chain().unwrap();
        assert_eq!(known.get("too_old"), Some(&Json::Bool(true)));
        assert_eq!(known.get("peers").and_then(|h| h.as_u64()), Some(2));
        assert_eq!(known.get("reason"), Some(&Json::str("a rule")));
        assert_eq!(status(), (false, true, SYNC_TOO_OLD.to_string()));
        // They part below a reward of this wallet: it may be on no other chain.
        let c = context_with_funds();
        c.node.show_refused_chain(tip - 1, 9, None, 2);
        let s = call_ok(&c, "getsyncstatus", "{}");
        let said = s.get("note").and_then(|n| n.as_str());
        assert_eq!(said, Some(SYNC_TOO_OLD_NOW));
        // Fewer blocks than ours, each with more work: no height is missing,
        // a peer is there, and it is not up to date all the same.
        let c = context_with_funds();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        c.node.connect(listener.local_addr().unwrap()).unwrap();
        let synced = || call_ok(&c, "getsyncstatus", "{}").get("synced").cloned();
        assert_eq!(synced(), Some(Json::Bool(true)), "before it is shown");
        let harder = 0x1f00_ffff;
        c.node.show_refused_chain(tip - 3, 2, Some(harder), 2);
        assert_eq!(synced(), Some(Json::Bool(false)));
    }

    /// A branch with more work that is not followed, for its depth, is said for
    /// as long as it is so.
    #[test]
    fn another_chain_is_said_until_it_is_followed() {
        let c = context_with_funds();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        c.node.connect(listener.local_addr().unwrap()).unwrap();
        let said = || {
            let s = call_ok(&c, "getsyncstatus", "{}");
            (
                s.get("another_chain").cloned().unwrap(),
                s.get("note").cloned().unwrap() == Json::str(SYNC_ANOTHER_CHAIN),
            )
        };
        let (no, yes) = ((Json::Bool(false), false), (Json::Bool(true), true));
        let ours = c.node.height();
        let mut other = Chain::new(NETWORK, genesis_block(NETWORK));
        let mut refused = 0;
        loop {
            let t = other.tip().time + TARGET_BLOCK_SECS;
            let b = other
                .mine_block(Hash256([7; 32]), SchemeId::MlDsa87, &[], t, 5_000_000)
                .expect("mining");
            other.connect(&b, t + 1).expect("connect");
            match c.node.with_chain(|c| c.submit(&b, t + 1)) {
                Ok(crate::chain::Accept::SideBranch) => assert_eq!(said(), no),
                Err(crate::chain::ChainError::InsufficientWorkForDepth { .. }) => {
                    refused += 1;
                    assert_eq!(said(), yes, "{} against {ours}", b.header.height);
                }
                r => {
                    assert!(matches!(r, Ok(crate::chain::Accept::Reorganized { .. })));
                    break;
                }
            }
        }
        assert!(refused > 5, "{refused}");
        assert_eq!(said(), no);
    }

    /// Nor is it promised with a private channel open, which this program no
    /// longer watches where the other side can close it. Closed, it is again.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_program_too_old_with_a_channel_open_promises_nothing() {
        use crate::channel::machine::Machine;
        use crate::channel::manager::{ChannelManager, Hooks};
        use crate::channel::tests::{akey, tmpdir};
        let dir = tmpdir();
        let manager = || {
            let hooks = Hooks {
                splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
                fund: Box::new(|_, _| Err("no".into())),
                broadcast: Box::new(|_| Ok(())),
                sweep_address: Box::new(|| crate::hash::Hash256::ZERO),
                payout_address: Box::new(|| crate::hash::Hash256::ZERO),
                reserve: Box::new(|_, _| {}),
            };
            ChannelManager::new(NETWORK, 10, [0x5c; 32], dir.clone(), 12, 2, hooks)
        };
        let c = context(true);
        c.node.show_refused_chain(0, 9, None, 2);
        let note = |m: ChannelManager| {
            let c = RpcContext {
                channels: Some(Arc::new(m)),
                node: c.node.clone(),
                ..context(true)
            };
            let s = call_ok(&c, "getsyncstatus", "{}");
            s.get("note").and_then(|n| n.as_str()).unwrap().to_string()
        };
        assert_eq!(note(manager()), SYNC_TOO_OLD);
        // One opened, as its journal says it after a start.
        let (ours, to) = (manager().signer(0), crate::hash::Hash256([9; 32]));
        let keys = [ours.pubkey_hash(), akey().pubkey_hash()];
        let cid = crate::channel::machine::channel_id(&keys);
        let path = dir.join(format!("{}.jrnl", cid.to_hex()));
        let theirs = akey().pubkey().to_vec();
        let (mut f, open) =
            Machine::new_funder(&path, NETWORK, ours, theirs, 50_000_000, 12, 2, 10, to, to)
                .unwrap();
        let peer = dir.join("peer");
        let (_a, answer) = Machine::accept(peer, NETWORK, akey(), 10, &open, to, to).unwrap();
        f.on_accept(&answer).unwrap();
        drop(f);
        assert_eq!(note(manager()), SYNC_TOO_OLD_NOW);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Alone because an entry point turned this node away for its home
    /// connection, and said so: the status says it too, in words the page
    /// translates, with the limit the entry point applies.
    #[test]
    fn the_status_says_when_an_entry_point_refused_the_home_connection() {
        use std::io::{Read, Write};
        let c = context(false);
        let note = |c: &RpcContext| {
            call_ok(c, "getsyncstatus", "{}")
                .get("note")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        assert_eq!(note(&c).as_deref(), Some(SYNC_NO_PEER));
        assert!(SYNC_NO_PEER_GROUP_FULL.contains(&format!(
            "at most {} per home connection",
            crate::net::INBOUND_PER_GROUP
        )));
        // An entry point of 0.6.3, as the wire sees it: the reason, then
        // the close. Dialed as a bootstrap address is.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        c.node.note_entry_point(at);
        c.node.connect(at).unwrap();
        let (mut s, _) = listener.accept().unwrap();
        let frame = crate::wire::Message::Reject {
            command: "version".to_string(),
            reason: crate::net::REFUSED_GROUP_FULL.to_string(),
        }
        .frame(crate::net::magic_for(NETWORK));
        s.write_all(&frame).unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        // What the node sends is read until it hangs up, as the entry point
        // itself does since 0.6.4 (`send_refusal`): closed with bytes still
        // unread, the socket would answer with a reset, and on Windows a
        // reset throws away the frame the node had received but not read.
        // One read was not enough: it took what had arrived at that moment,
        // and anything the node sent after it was still unread at the close.
        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let mut sink = [0u8; 1024];
        while let Ok(n) = s.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
        drop(s);
        let t = std::time::Instant::now();
        while note(&c).as_deref() != Some(SYNC_NO_PEER_GROUP_FULL) {
            assert!(t.elapsed() < std::time::Duration::from_secs(10), "not said");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let r = call_ok(&c, "getsyncstatus", "{}");
        assert_eq!(
            r.get("refused").and_then(|v| v.as_str()),
            Some(crate::net::REFUSED_GROUP_FULL)
        );
        c.node.shutdown();
    }

    #[test]
    fn getblock_without_parameter_returns_the_tip() {
        let c = context(false);
        let r = call_ok(&c, "getblock", "{}");
        assert!(r.get("header").is_some());
    }

    /// A height, a count or a block id given and unreadable — negative, a
    /// string, a list — is refused with the parameter error, never read
    /// as absent: `getblock {"height":-1}` answered with the tip (testnet,
    /// 0.6.2). Absent or null still means the default.
    #[test]
    fn a_negative_or_unreadable_height_or_count_is_refused() {
        let c = context_with_funds();
        let address = c.wallet.as_ref().unwrap().lock().unwrap().new_address();
        let address = address.to_string_bech32();
        for (method, field, extra) in [
            ("getblock", "height", ""),
            ("getblockheader", "height", ""),
            ("getemission", "height", ""),
            ("getaddress", "max", &*format!(r#","address":"{address}""#)),
            ("listtransactions", "limit", ""),
            ("estimatefee", "inputs", ""),
            ("estimatefee", "outputs", ""),
        ] {
            for bad in ["-1", "-9223372036854775808", r#""3""#, "true", "[]"] {
                let r = call(&c, method, &format!(r#"{{"{field}":{bad}{extra}}}"#));
                let e = r
                    .get("error")
                    .unwrap_or_else(|| panic!("{method} {field}={bad} answered: {}", r.encode()));
                assert_eq!(
                    e.get("code").and_then(|v| v.as_i64()),
                    Some(ERR_PARAMS),
                    "{method} {field}={bad}: {}",
                    r.encode()
                );
            }
            for fine in ["1", "null"] {
                call_ok(&c, method, &format!(r#"{{"{field}":{fine}{extra}}}"#));
            }
        }
        for method in ["getblock", "getblockheader"] {
            for bad in [r#""zz""#, "7", r#""00""#] {
                let r = call(&c, method, &format!(r#"{{"id":{bad}}}"#));
                assert_eq!(
                    r.get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(|v| v.as_i64()),
                    Some(ERR_PARAMS),
                    "{method} id={bad}: {}",
                    r.encode()
                );
            }
        }
    }

    /// The fee is always stated - known, or admitted as unknown.
    ///
    /// A coinbase pays no fee: it collects it. The field therefore exists,
    /// and it is `false`, rather than an amount that would make no sense.
    /// Without an index (the case of this test context), an ordinary spend
    /// would likewise be "unresolved" - never a made-up figure.
    #[test]
    fn gettransaction_states_the_fee_or_admits_not_knowing() {
        let c = context_with_funds();
        let block = call_ok(&c, "getblock", r#"{"height":1}"#);
        let txid = block
            .get("transactions")
            .and_then(|v| v.as_array())
            .unwrap()[0]
            .get("txid")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let r = call_ok(&c, "gettransaction", &format!(r#"{{"txid":"{txid}"}}"#));

        // The field is always there: the page never guesses its absence.
        assert_eq!(
            r.get("fee_known"),
            Some(&Json::Bool(false)),
            "a coinbase pays no fee"
        );
        assert_eq!(r.get("fee"), Some(&Json::Null));
        // One amount per input, aligned with the transaction - here the single
        // coinbase input.
        let m = r
            .get("input_amounts")
            .and_then(|v| v.as_array())
            .expect("input_amounts present");
        assert_eq!(m.len(), 1);
    }

    /// A number with a decimal point is recognized as an amount, in its
    /// canonical form.
    #[test]
    fn search_recognizes_an_amount() {
        let c = context(false);
        let r = call_ok(&c, "search", r#"{"q":"1.5"}"#);
        assert_eq!(r.get("kind").and_then(|v| v.as_str()), Some("amount"));
        assert_eq!(
            r.get("value").and_then(|v| v.as_str()),
            Some("1.50000000"),
            "the amount must come back in its canonical form in Q21"
        );
    }

    /// Search by amount finds an output that exists, and only returns outputs
    /// of that exact amount.
    #[test]
    fn getamount_finds_an_output_of_that_amount() {
        let c = context_with_funds();
        // The exact value of the genesis coin, read from the chain.
        let g = call_ok(&c, "getblock", r#"{"height":0}"#);
        let val = g.get("transactions").and_then(|v| v.as_array()).unwrap()[0]
            .get("outputs")
            .and_then(|v| v.as_array())
            .unwrap()[0]
            .get("value")
            .and_then(|v| v.get("q21"))
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        let r = call_ok(&c, "getamount", &format!(r#"{{"amount":"{val}"}}"#));
        let res = r.get("results").and_then(|v| v.as_array()).unwrap();
        assert!(
            !res.is_empty(),
            "an output of {val} Q21 exists and should be found"
        );
        assert!(
            res.iter().all(|s| s
                .get("value")
                .and_then(|v| v.get("q21"))
                .and_then(|v| v.as_str())
                == Some(val.as_str())),
            "every output returned must be worth exactly the amount searched"
        );
    }

    /// Campaign 10 (`prag`): one answer reads a block once, keeps only its
    /// outputs, and stops at its budget, in blocks or in bytes.
    #[test]
    fn an_answer_reads_each_block_once_and_within_its_budget() {
        let c = context_with_funds();
        let mut r = BlockReads::bounded(usize::MAX, 1);
        let at = |h: u64, index: u32| crate::tx::OutPoint {
            txid: c
                .node
                .with_chain(|c| c.block_at(h).unwrap().transactions[0].txid()),
            index,
        };
        let first = r.output(&c.node, 1, 0, &at(1, 0));
        assert!(first.is_some());
        let bytes = r.bytes;
        assert!(bytes > 0);
        assert_eq!(
            r.output(&c.node, 1, 0, &at(1, 0)),
            first,
            "from what was kept"
        );
        assert_eq!(r.output(&c.node, 1, 0, &at(1, 9)), None, "no such output");
        assert_eq!(
            r.output(&c.node, 1, 0, &at(2, 0)),
            None,
            "another transaction there"
        );
        assert!(!r.spent());
        assert_eq!(r.output(&c.node, 2, 0, &at(2, 0)), None, "one block only");
        assert!(r.spent());
        assert_eq!(r.bytes, bytes);
        let mut r = BlockReads::bounded(1, usize::MAX);
        assert!(r.output(&c.node, 1, 0, &at(1, 0)).is_some());
        assert_eq!(
            r.output(&c.node, 2, 0, &at(2, 0)),
            None,
            "the bytes are spent"
        );
        assert!(r.spent());
        // The owner's answers are bounded by nothing; a public one is.
        assert_eq!(c.block_reads().reads_left, usize::MAX);
        assert_eq!(
            public_context().block_reads().reads_left,
            PUBLIC_BLOCK_READS
        );
        assert_eq!(public_context().block_reads().bytes_left, PUBLIC_READ_BYTES);
    }

    /// Campaign 10 (`regul`): a find a reorganization left aside is not
    /// counted among the blocks found nor in the earnings.
    #[test]
    fn a_block_that_lost_its_race_earns_nothing() {
        let c = context_with_funds();
        let m = c.mining.as_ref().expect("mining");
        let real = c.node.with_chain(|ch| ch.active_at(5)).expect("block 5");
        m.block_found(crate::mining::FoundBlock {
            height: 5,
            block_id: real,
            reward: 700,
            timestamp: 1,
        });
        m.block_found(crate::mining::FoundBlock {
            height: 6,
            block_id: Hash256([0xaa; 32]),
            reward: 900,
            timestamp: 2,
        });
        let r = call_ok(&c, "getmining", "{}");
        assert_eq!(r.get("blocks_found").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(
            r.get("blocks_lost_to_reorganizations")
                .and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            r.get("earned")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64()),
            Some(700)
        );
    }

    /// A public context: no wallet, with the scan budget.
    fn public_context() -> RpcContext {
        let mut c = context(false);
        c.scans = Some(Arc::new(Mutex::new(ScanBucket::new())));
        c
    }

    fn ip(s: &str) -> Option<std::net::IpAddr> {
        Some(s.parse().unwrap())
    }

    fn scan_refused(c: &RpcContext, client: Option<std::net::IpAddr>) -> bool {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"getamount","params":{"amount":"1.0"}}"#;
        c.handle_from(body, client).contains("too many searches")
    }

    /// A public explorer lists its peers without their addresses.
    #[test]
    fn a_public_explorer_hides_peer_addresses() {
        let c = public_context();
        let peer = crate::net::Node::new(
            c.network,
            crate::chain::Chain::new(c.network, crate::chain::genesis_block(c.network)),
        );
        let addr = peer.listen("127.0.0.1:0").expect("listen");
        c.node.connect(addr).expect("connect");
        for _ in 0..100 {
            if c.node.peer_count() > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"getpeers","params":{}}"#;
        let out = c.handle_from(body, ip("198.51.100.9"));
        assert!(out.contains("\"peers\""), "{out}");
        // Counts only (red-team campaign 9): no seat, not even without its
        // address.
        assert!(out.contains("\"peers\":[]"), "{out}");
        assert!(out.contains("\"outbound\":1"), "{out}");
        assert!(!out.contains("\"height\""), "{out}");
        assert!(!out.contains("127.0.0.1"), "{out}");
        // Locally, the list is whole.
        let local = context(false);
        let local = RpcContext {
            node: c.node.clone(),
            ..local
        };
        let out = local.handle_from(body, None);
        assert!(out.contains("127.0.0.1"), "{out}");
        assert!(out.contains("\"supports_channels\""), "{out}");
        peer.shutdown();
    }

    /// A client that empties its budget does not empty the others'.
    ///
    /// The bucket used to be single: an anonymous visitor looping on
    /// `getamount` deprived the whole public explorer of its search. Each
    /// address now has its own.
    #[test]
    fn one_client_does_not_empty_the_others_bucket() {
        let c = public_context();
        let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let mut n = 0;
        while !scan_refused(&c, a) {
            n += 1;
            assert!(n <= SCAN_BURST, "client A is never refused");
        }
        assert_eq!(n, SCAN_BURST, "A has exactly its burst");
        // A has run dry; B has spent nothing.
        assert!(!scan_refused(&c, b), "B is deprived by A's loop");
        // And A stays dry: refusing B gave nothing back to A.
        assert!(scan_refused(&c, a));
        // A batch from A, full of `getamount`, gets no further.
        let batch = format!(
            "[{}]",
            std::iter::repeat_n(
                r#"{"jsonrpc":"2.0","id":1,"method":"getamount","params":{"amount":"1.0"}}"#,
                MAX_PUBLIC_BATCH
            )
            .collect::<Vec<_>>()
            .join(",")
        );
        let r = c.handle_from(&batch, a);
        assert_eq!(r.matches("too many searches").count(), MAX_PUBLIC_BATCH);
        assert!(!scan_refused(&c, b), "B is deprived by A's batch");
    }

    /// Red-team campaign 6, O1b: a public explorer counts every call, per
    /// client: a client looping on the cheapest read is slowed, the others
    /// are not; a local node counts nothing.
    #[test]
    fn a_public_explorer_counts_every_call_per_client() {
        let c = public_context();
        let (a, b) = (ip("198.51.100.20"), ip("203.0.113.20"));
        let one = r#"{"jsonrpc":"2.0","id":1,"method":"getinfo","params":{}}"#;
        let mut refused = 0;
        for _ in 0..(CALL_BURST + 30) {
            if c.handle_from(one, a).contains("too many requests") {
                refused += 1;
            }
        }
        assert!(
            refused >= 20,
            "a client looping is slowed: {refused} refused"
        );
        assert!(
            !c.handle_from(one, b).contains("too many requests"),
            "B is not"
        );
        let local = context(false);
        for _ in 0..(CALL_BURST + 30) {
            assert!(!local.handle(one).contains("too many requests"));
        }
    }

    /// Red-team campaign 9: a multi-megabyte answer cost what a `getinfo`
    /// cost, and six addresses within their budgets got a public node killed
    /// for its memory. A large answer now costs its client one call per
    /// [`ANSWER_BYTES_PER_CALL`]; nobody else pays for it.
    #[test]
    fn a_large_answer_costs_its_client_by_its_size() {
        let mut s = ScanBucket::new();
        let (a, b) = (ip("198.51.100.30"), ip("203.0.113.30"));
        let t0 = std::time::Instant::now();
        assert!(s.allow_call(a, t0));
        assert!(s.allow_call(b, t0));
        // A hundred calls' worth of answer: what is left of A's burst.
        s.charge_answer(a, 100 * ANSWER_BYTES_PER_CALL);
        let left = (0..CALL_BURST).take_while(|_| s.allow_call(a, t0)).count();
        assert_eq!(left as u32, CALL_BURST - 1 - 100);
        // More than the burst: nothing left, and no wrap.
        s.charge_answer(a, usize::MAX);
        assert!(!s.allow_call(a, t0));
        // B is untouched; a small answer costs nothing more.
        s.charge_answer(b, ANSWER_BYTES_PER_CALL - 1);
        let left = (0..CALL_BURST).take_while(|_| s.allow_call(b, t0)).count();
        assert_eq!(left as u32, CALL_BURST - 1);
        // Through the context: a local node counts nothing.
        context(false).charge_answer(a, usize::MAX);
    }

    /// Campaign 10, round 2 (`prag`): what an answer read beyond the
    /// client's bucket is owed, and paid back from the refill before any
    /// call is granted again; ten minutes of refill at most.
    #[test]
    fn an_answer_larger_than_the_bucket_is_owed() {
        let mut s = ScanBucket::new();
        let a = ip("198.51.100.31");
        let t0 = std::time::Instant::now();
        assert!(s.allow_call(a, t0));
        // 512 calls' worth: 119 left, 393 owed.
        s.charge_answer(a, 512 * ANSWER_BYTES_PER_CALL);
        let at = |ms: u64| t0 + std::time::Duration::from_millis(ms);
        assert!(!s.allow_call(a, at(50)), "the refill pays the debt first");
        assert!(!s.allow_call(a, at(19_000)));
        // 393 owed at 20 a second: paid after 19.65 s, the next call after.
        assert!(s.allow_call(a, at(19_750)));
        // The debt is capped.
        s.charge_answer(a, usize::MAX);
        let after = 600_000 + 19_750 + 50 + 120 * 50;
        assert!(s.allow_call(a, at(after)));
    }

    /// Campaign 10, round 5 (`prag`): a public answer past a megabyte reads
    /// on only with one of the turns of those that read much, never waited
    /// for: without one, it stops, cut.
    #[test]
    fn a_large_public_answer_needs_a_heavy_turn() {
        let c = context_with_funds();
        let held: Vec<PublicTurn> = (0..PUBLIC_HEAVY_AT_ONCE)
            .filter_map(|_| PublicTurn::try_heavy())
            .collect();
        let mut r = BlockReads::bounded(PUBLIC_READ_BYTES, PUBLIC_BLOCK_READS);
        assert!(
            r.fetch(&c.node, 1).is_some(),
            "under a megabyte: no turn needed"
        );
        r.bytes = PUBLIC_HEAVY_FROM_BYTES;
        if held.len() == PUBLIC_HEAVY_AT_ONCE {
            assert!(r.fetch(&c.node, 2).is_none());
            assert!(r.spent(), "cut, and said so");
        }
        drop(held);
        let mut r = BlockReads::bounded(PUBLIC_READ_BYTES, PUBLIC_BLOCK_READS);
        r.bytes = PUBLIC_HEAVY_FROM_BYTES;
        assert!(r.fetch(&c.node, 2).is_some(), "a turn free: read on");
        drop(r);
        // Round 6: judged before the read, by the largest block read so far.
        let held: Vec<PublicTurn> = (0..PUBLIC_HEAVY_AT_ONCE)
            .filter_map(|_| PublicTurn::try_heavy())
            .collect();
        if held.len() == PUBLIC_HEAVY_AT_ONCE {
            let mut r = BlockReads::bounded(PUBLIC_READ_BYTES, PUBLIC_BLOCK_READS);
            r.bytes = PUBLIC_HEAVY_FROM_BYTES - 10;
            r.largest = 100;
            assert!(r.fetch(&c.node, 2).is_none(), "the next read would pass it");
            assert!(r.spent());
            let mut r = BlockReads::bounded(PUBLIC_READ_BYTES, PUBLIC_BLOCK_READS);
            r.bytes = PUBLIC_HEAVY_FROM_BYTES - 1_000;
            r.largest = 100;
            assert!(r.fetch(&c.node, 2).is_some(), "it would not");
        }
        drop(held);
        assert!(RpcContext::answers_light("getinfo"));
        assert!(!RpcContext::answers_light("getblock"));
        assert!(!RpcContext::answers_light("getaddress"));
        // The owner's answers need none.
        let mut r = BlockReads::bounded(usize::MAX, usize::MAX);
        r.bytes = 10 * PUBLIC_HEAVY_FROM_BYTES;
        assert!(r.fetch(&c.node, 3).is_some());
    }

    /// Campaign 10, round 3 (`prag`): a client that owes is not evicted
    /// before those that do not, so a debt is not shed by rotating
    /// addresses.
    #[test]
    fn a_debt_is_not_shed_by_rotating_addresses() {
        let mut s = ScanBucket::new();
        let a = ip("198.51.100.32");
        let t0 = std::time::Instant::now();
        assert!(s.allow_call(a, t0));
        s.charge_answer(a, 512 * ANSWER_BYTES_PER_CALL);
        // More newcomers than the table holds, each with one call; the
        // global net is not what is tested, so it is refilled by time.
        for i in 0..(MAX_TRACKED_CALLERS + 10) {
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                10,
                (i >> 16) as u8,
                (i >> 8) as u8,
                i as u8,
            ));
            let _ = s.allow_call(Some(ip), t0 + std::time::Duration::from_millis(i as u64));
        }
        let later = t0 + std::time::Duration::from_millis(MAX_TRACKED_CALLERS as u64 + 20);
        assert!(!s.allow_call(a, later), "still owes");
    }

    /// Round 2 of red-team campaign 9: a public explorer sends no answer
    /// larger than what Caddy reads whole at once, a batch included.
    #[test]
    fn a_public_answer_is_never_larger_than_caddy_reads_at_once() {
        let small = "x".repeat(MAX_PUBLIC_ANSWER);
        assert_eq!(capped_public_answer(small.clone()), small);
        let large = capped_public_answer("x".repeat(MAX_PUBLIC_ANSWER + 1));
        assert!(large.contains(ANSWER_TOO_LARGE), "{large}");
        assert!(large.len() < 200, "a fixed size: {large}");
        // Through the node: an id of a megabyte that encodes six times
        // larger gets the fixed-size error, not an answer past the cap.
        let c = public_context();
        let id = "<".repeat(1024 * 1024 - 100);
        let body = format!(r#"{{"jsonrpc":"2.0","id":"{id}","method":"getinfo","params":{{}}}}"#);
        let out = c.handle_from(&body, ip("198.51.100.40"));
        assert!(out.len() <= MAX_PUBLIC_ANSWER, "{} bytes", out.len());
        assert!(
            out.contains(ANSWER_TOO_LARGE),
            "{}",
            &out[..200.min(out.len())]
        );
    }

    /// Red-team campaign 6, O1: a public explorer takes short batches only,
    /// and the state commitment is computed once per tip, not once per call.
    #[test]
    fn a_public_explorer_takes_short_batches_and_computes_the_commitment_once() {
        let c = public_context();
        let a = ip("198.51.100.8");
        let batch = |n: usize| {
            format!(
                "[{}]",
                std::iter::repeat_n(
                    r#"{"jsonrpc":"2.0","id":1,"method":"getutxocommitment","params":{}}"#,
                    n
                )
                .collect::<Vec<_>>()
                .join(",")
            )
        };
        let r = c.handle_from(&batch(MAX_PUBLIC_BATCH + 1), a);
        assert!(r.contains("maximum 10"), "{r}");
        let r = c.handle_from(&batch(MAX_PUBLIC_BATCH), a);
        assert_eq!(r.matches("\"commitment\"").count(), MAX_PUBLIC_BATCH);
        // A local node keeps the larger batch.
        let local = context(false);
        let r = local.handle(&batch(MAX_PUBLIC_BATCH + 1));
        assert_eq!(r.matches("\"commitment\"").count(), MAX_PUBLIC_BATCH + 1);
        // A hundred calls at one tip cost about one computation.
        let t = std::time::Instant::now();
        for _ in 0..100 {
            let _ = call_ok(&local, "getutxocommitment", "{}");
        }
        assert!(
            t.elapsed() < std::time::Duration::from_millis(1500),
            "{:?} for 100 calls",
            t.elapsed()
        );
    }

    /// A steady stream of calls a little faster than the refill gets the
    /// burst and then the refill rate, not half of it: the time a partial
    /// token has earned is kept (red-team campaign 6, round 4).
    #[test]
    fn a_steady_stream_gets_the_whole_refill_rate() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let mut b = Bucket::full(CALL_BURST, t0);
        let mut granted = 0u32;
        // 30 calls per second for 20 seconds, one every 33 ms.
        for i in 0..600u64 {
            if b.allow_per_second(
                CALL_BURST,
                CALLS_PER_SECOND,
                t0 + Duration::from_millis(i * 33),
            ) {
                granted += 1;
            }
        }
        // The burst, then what 19.767 s refill (the last call's time).
        let expected = CALL_BURST + CALLS_PER_SECOND * 19_767 / 1000;
        assert!(
            granted + 2 >= expected && granted <= expected,
            "{granted} granted, {expected} expected"
        );
        // The per-minute bucket, at twice its rate for ten minutes.
        let mut m = Bucket::full(SCAN_BURST, t0);
        let mut scans = 0u32;
        for i in 0..240u64 {
            if m.allow(
                SCAN_BURST,
                SCANS_PER_MINUTE,
                t0 + Duration::from_millis(i * 2_500),
            ) {
                scans += 1;
            }
        }
        let expected = SCAN_BURST + SCANS_PER_MINUTE * 5975 / 600;
        assert!(
            scans + 2 >= expected && scans <= expected,
            "{scans} {expected}"
        );
        // The global net, a fast refill: a thousand calls a second for ten
        // seconds gets its burst and six hundred a second, not five hundred.
        let mut n = Bucket::full(GLOBAL_CALL_BURST, t0);
        let mut calls = 0u32;
        for i in 0..10_000u64 {
            if n.allow_per_second(
                GLOBAL_CALL_BURST,
                GLOBAL_CALLS_PER_SECOND,
                t0 + Duration::from_millis(i),
            ) {
                calls += 1;
            }
        }
        let expected = GLOBAL_CALL_BURST + GLOBAL_CALLS_PER_SECOND * 9_999 / 1000;
        assert!(
            calls + 2 >= expected && calls <= expected,
            "{calls} {expected}"
        );
    }

    /// The bucket itself: burst per client, `/48` in IPv6, bounded table with
    /// eviction of the least recently seen, and a global net that holds on its
    /// own.
    #[test]
    fn the_bucket_tells_clients_apart_and_stays_bounded() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let mut s = ScanBucket::new();
        let a = ip("198.51.100.7").unwrap();
        let b = ip("203.0.113.9").unwrap();

        // Each one has its own burst.
        for _ in 0..SCAN_BURST {
            assert!(s.allow(Some(a), t0));
        }
        assert!(!s.allow(Some(a), t0));
        assert!(s.allow(Some(b), t0));

        // The refill is per client: one minute gives A its quota back.
        let t1 = t0 + Duration::from_secs(60);
        for _ in 0..SCANS_PER_MINUTE {
            assert!(s.allow(Some(a), t1));
        }
        assert!(!s.allow(Some(a), t1));

        // Two addresses from the same IPv6 /48 share a bucket, even from
        // two of its /64s; two distinct /48s do not.
        let v6a = ip("2001:db8:1:2::1").unwrap();
        let v6b = ip("2001:db8:1:ff02:ffff::9").unwrap();
        let v6c = ip("2001:db8:2:2::1").unwrap();
        for _ in 0..SCAN_BURST {
            assert!(s.allow(Some(v6a), t1));
        }
        assert!(!s.allow(Some(v6b), t1), "same /48: same bucket");
        assert!(s.allow(Some(v6c), t1), "other /48: other bucket");
        // An IPv4 carried in IPv6 is the IPv4.
        assert!(!s.allow(ip("::ffff:198.51.100.7"), t1));

        // The table is bounded: the least recently seen goes away. Here we
        // talk to the table alone - the net, narrower than the table, would
        // refuse before it is full, and that is its role.
        let mut s = ScanBucket::new();
        let key = |ip: std::net::IpAddr| ClientKey::from_ip(ip);
        for i in 0..MAX_TRACKED_CLIENTS {
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, (i >> 8) as u8, i as u8, 1));
            assert!(s.allow_client(key(ip), t0 + Duration::from_millis(i as u64)));
        }
        assert_eq!(s.tracked_clients(), MAX_TRACKED_CLIENTS);
        let first = ip("10.0.0.1").unwrap();
        // The first comer has already spent a token.
        assert!(s.allow_client(key(first), t0));
        let newcomer = ip("192.0.2.1").unwrap();
        assert!(s.allow_client(key(newcomer), t0 + Duration::from_secs(1)));
        assert_eq!(
            s.tracked_clients(),
            MAX_TRACKED_CLIENTS,
            "the table does not grow"
        );
        // The first comer, least recently seen, is gone: it comes back with a
        // fresh burst - the proof that it was indeed evicted.
        for _ in 0..SCAN_BURST {
            assert!(s.allow_client(key(first), t0 + Duration::from_secs(1)));
        }
        assert!(!s.allow_client(key(first), t0 + Duration::from_secs(1)));

        // The global net holds on its own against ever-new clients.
        let mut s = ScanBucket::new();
        let mut granted = 0u32;
        for i in 0..(GLOBAL_SCAN_BURST + 50) {
            let ip =
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, (i >> 8) as u8, i as u8));
            if s.allow(Some(ip), t0) {
                granted += 1;
            }
        }
        assert_eq!(granted, GLOBAL_SCAN_BURST, "the net must bound the total");
        // A client without an address only goes through the net, already dry.
        assert!(!s.allow(None, t0));
        // A dry client does not charge the net: it is refused before.
        let mut s = ScanBucket::new();
        for _ in 0..SCAN_BURST {
            assert!(s.allow(Some(a), t0));
        }
        for _ in 0..1000 {
            assert!(!s.allow(Some(a), t0));
        }
        assert!(s.allow(Some(b), t0), "A's refusals emptied the net");
    }

    /// Campaign 10 (`regul`): the balance is what a send can spend now: a
    /// coin a pending send of ours spends leaves it at once, and the change
    /// of that send comes back into it.
    #[test]
    fn the_balance_leaves_out_what_a_pending_send_spends() {
        let c = context_with_funds();
        let units = |r: &Json, k: &str| {
            r.get(k)
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .expect("amount")
        };
        let before = call_ok(&c, "getbalance", "{}");
        let total = units(&before, "spendable");
        assert_eq!(units(&before, "committed"), 0);
        let mut other = Wallet::from_seed([0x12; 32], NETWORK);
        let a = other.new_address().to_string_bech32();
        let params = format!(r#"{{"destinations":[{{"address":"{a}","units":100000}}]}}"#);
        let r = call_ok(&c, "sendmany", &params);
        let fee = r
            .get("fee")
            .and_then(|v| v.get("units"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let after = call_ok(&c, "getbalance", "{}");
        assert!(
            units(&after, "spendable") <= total - 100_000,
            "{} after sending from {total}",
            after.encode()
        );
        if fee > 0 {
            assert_eq!(units(&after, "spendable"), total - 100_000 - fee);
        }
    }

    /// The node's pool, made full of `count` strangers paying `fee` each:
    /// room for them alone. Returns the size of one.
    #[cfg(feature = "mldsa")]
    fn fill_pool(c: &RpcContext, count: u64, fee: u64) -> usize {
        c.node.with_mempool(|m| {
            let mut probe = crate::mempool::Mempool::new();
            let one = probe.insert_unchecked(0, None, fee, 7_300);
            let size = probe.get(&one).unwrap().encode().len();
            *m = crate::mempool::Mempool::with_capacity(count as usize * size);
            for k in 0..count {
                m.insert_unchecked(k, None, fee, 7_300);
            }
            size
        })
    }

    /// A full pool asking more than the wallet pays on its own: the send is
    /// refused before anything is signed, and says why; `getmempool` and
    /// `estimatefee` state the entry price.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_send_the_pool_would_refuse_is_not_signed() {
        let c = context_with_funds();
        let to = c.wallet.as_ref().unwrap().lock().unwrap().new_address();
        let to = to.to_string_bech32();
        fill_pool(&c, 8, 50_000_000);
        let entry = c
            .node
            .with_mempool(|m| m.entry_fee_rate(crate::mempool::TYPICAL_TX_WEIGHT as usize))
            .unwrap();
        assert!(entry > crate::mempool::MAX_AUTOMATIC_FEE_RATE);
        let pool = call_ok(&c, "getmempool", "{}");
        assert_eq!(
            pool.get("entry_fee_rate").and_then(|v| v.as_u64()),
            Some(entry)
        );
        let estimate = call_ok(&c, "estimatefee", "{}");
        assert!(
            estimate
                .get("entry_fee_rate")
                .and_then(|v| v.as_u64())
                .unwrap()
                >= entry
        );
        // The suggestion stays within the cap; what the pool asks is said
        // apart (review of 0.6.6).
        assert_eq!(estimate.get("above_automatic_cap"), Some(&Json::Bool(true)));
        assert_eq!(
            estimate
                .get("rate_per_kilo_weight")
                .and_then(|v| v.as_u64()),
            Some(crate::mempool::MAX_AUTOMATIC_FEE_RATE)
        );
        let weight = estimate
            .get("estimated_weight")
            .and_then(|v| v.as_u64())
            .unwrap();
        let suggested = units_of(&estimate, "suggested_fee");
        assert!(
            suggested <= (weight * crate::mempool::MAX_AUTOMATIC_FEE_RATE).div_ceil(1000),
            "{suggested}"
        );
        assert!(units_of(&estimate, "required_fee") > suggested);
        for (method, params) in [
            (
                "sendtoaddress",
                format!(r#"{{"address":"{to}","units":100000}}"#),
            ),
            (
                "sendmany",
                format!(r#"{{"destinations":[{{"address":"{to}","units":100000}}]}}"#),
            ),
        ] {
            let r = call(&c, method, &params);
            let text = error_text(&r);
            assert!(
                text.contains("Nothing was signed") && text.contains("full"),
                "{method}: {}",
                r.encode()
            );
        }
        assert_eq!(c.node.with_mempool(|m| m.len()), 8, "nothing got in");
        let g = c.wallet.as_ref().unwrap().lock().unwrap();
        assert!(g.reserved_indices().is_empty(), "nothing reserved");
        assert!(g.consumed_indices().is_empty(), "nothing signed");
    }

    /// The node's pool, made busy but far from full: more than a block's
    /// weight of strangers, so that the next block asks more than the floor.
    #[cfg(feature = "mldsa")]
    fn busy_pool(c: &RpcContext) -> u64 {
        c.node.with_mempool(|m| {
            for k in 0..400u64 {
                m.insert_unchecked(5_000_000 + k, None, 1_000 + 10 * k, 7_300);
            }
            m.next_block_fee_rate(crate::mempool::TYPICAL_TX_WEIGHT)
                .clamp(
                    crate::mempool::MIN_FEE_RATE,
                    crate::mempool::MAX_AUTOMATIC_FEE_RATE,
                )
        })
    }

    #[cfg(feature = "mldsa")]
    fn units_of(r: &Json, field: &str) -> u64 {
        r.get(field)
            .and_then(|f| f.get("units"))
            .and_then(|u| u.as_u64())
            .unwrap_or_else(|| panic!("{field} missing: {}", r.encode()))
    }

    /// On a busy pool, the three priorities pay increasing fees, each saying
    /// its rate; the default is the normal one, the next block's rate as
    /// before; an explicit fee wins over any priority; an unknown priority
    /// is refused. `estimatefee` gives the three.
    #[cfg(feature = "mldsa")]
    #[test]
    fn three_priorities_pay_increasing_fees_and_an_explicit_fee_wins() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 6);
        let mut other = Wallet::from_seed([0x15; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let next = busy_pool(&c);
        assert!(next > crate::mempool::MIN_FEE_RATE);

        let estimate = call_ok(&c, "estimatefee", r#"{"inputs":1,"outputs":2}"#);
        let p = estimate.get("priorities").expect("priorities");
        let rate = |name: &str| {
            p.get(name)
                .and_then(|x| x.get("rate_per_kilo_weight"))
                .and_then(|v| v.as_u64())
                .unwrap()
        };
        assert!(rate("economy") < rate("normal") && rate("normal") < rate("fast"));
        assert_eq!(rate("normal"), next);
        assert_eq!(
            estimate.get("entry_fee_rate").and_then(|v| v.as_u64()),
            Some(crate::mempool::MIN_FEE_RATE)
        );

        let mut fees = Vec::new();
        for priority in ["economy", "normal", "fast"] {
            let r = call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":100000,"priority":"{priority}"}}"#),
            );
            assert_eq!(r.get("priority").and_then(|v| v.as_str()), Some(priority));
            let paid = r
                .get("rate_per_kilo_weight")
                .and_then(|v| v.as_u64())
                .unwrap();
            fees.push((units_of(&r, "fee"), paid));
        }
        assert!(fees[0].0 < fees[1].0 && fees[1].0 < fees[2].0, "{fees:?}");
        assert!(
            fees[1].1 + 1 >= next && fees[1].1 <= next + next / 50,
            "{fees:?}"
        );

        // No priority: the normal one, the next block's rate.
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000}}"#),
        );
        assert_eq!(r.get("priority").and_then(|v| v.as_str()), Some("normal"));
        let paid = r
            .get("rate_per_kilo_weight")
            .and_then(|v| v.as_u64())
            .unwrap();
        assert!(
            paid + 1 >= next && paid <= next + next / 50,
            "{paid} for {next}"
        );

        // An explicit fee wins, whatever the priority.
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"fee":7777,"priority":"fast"}}"#),
        );
        assert_eq!(units_of(&r, "fee"), 7_777);
        assert_eq!(r.get("priority"), Some(&Json::Null));

        let r = call(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"priority":"urgent"}}"#),
        );
        assert!(
            error_text(&r).contains("economy, normal or fast"),
            "{}",
            r.encode()
        );
        let r = call(&c, "estimatefee", r#"{"priority":3}"#);
        assert!(
            error_text(&r).contains("economy, normal or fast"),
            "{}",
            r.encode()
        );
    }

    /// While the pool is quiet, `normal` pays what a send paid before, the
    /// floor of 1,000 units; `fast` pays strictly more, and `economy` the
    /// relay floor, below it; and `estimatefee` says what each send then
    /// really pays. All three paid 1,000 units in every run of the live
    /// campaign of 0.6.6.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_quiet_pool_keeps_the_fee_of_before_and_fast_pays_more() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 4);
        let mut other = Wallet::from_seed([0x1b; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let estimate = call_ok(&c, "estimatefee", r#"{"inputs":1,"outputs":2}"#);
        let p = estimate.get("priorities").expect("priorities");
        let quoted = |name: &str| units_of(p.get(name).unwrap(), "fee");
        assert_eq!(quoted("normal"), DEFAULT_FEE);
        assert!(quoted("economy") < DEFAULT_FEE, "{}", estimate.encode());
        assert!(quoted("fast") > DEFAULT_FEE, "{}", estimate.encode());
        for priority in ["economy", "normal", "fast"] {
            // Quoted just before: each send changes the pool.
            let now = call_ok(&c, "estimatefee", r#"{"inputs":1,"outputs":2}"#);
            let quoted = units_of(now.get("priorities").unwrap().get(priority).unwrap(), "fee");
            let r = call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":100000,"priority":"{priority}"}}"#),
            );
            let paid = units_of(&r, "fee");
            assert_eq!(paid, quoted, "{priority}: estimatefee agrees");
            // Never below the floor the pool relays at.
            let tx = Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
            assert!(c.node.with_mempool(|m| m.contains(&tx)));
        }
    }

    /// `fast` goes in front of every pending payment: a rate above the best
    /// one waiting, within the cap.
    #[cfg(feature = "mldsa")]
    #[test]
    fn fast_pays_above_the_best_rate_waiting() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 2);
        let mut other = Wallet::from_seed([0x1c; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        // A few strangers, one of them at about 600 per thousand.
        let best = c.node.with_mempool(|m| {
            for (k, fee) in [(0u64, 1_000u64), (1, 2_000), (2, 4_700)] {
                m.insert_unchecked(7_000 + k, None, fee, 7_300);
            }
            m.best_fee_rate().unwrap()
        });
        assert!(best > 500 && best < crate::mempool::MAX_AUTOMATIC_FEE_RATE);
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"priority":"fast"}}"#),
        );
        let paid = r
            .get("rate_per_kilo_weight")
            .and_then(|v| v.as_u64())
            .unwrap();
        assert!(paid > best, "{paid} not above {best}");
        let id = Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        let first = c
            .node
            .with_mempool(|m| m.select_for_block(u64::MAX).first().map(|t| t.txid()));
        assert_eq!(first, Some(id), "in front of every pending payment");
    }

    /// A cheap payment with change, stuck behind a busy pool, is sped up by
    /// `bumpfee`: the preview signs nothing; the child is accepted as the
    /// wallet's own, written with its parent among the pending payments a
    /// restart puts back, the package pays at least the rate asked, and the
    /// next template carries both.
    #[cfg(feature = "mldsa")]
    #[test]
    fn bumpfee_speeds_up_a_pending_payment_through_its_change() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 2);
        let written: Arc<Mutex<Vec<Transaction>>> = Arc::default();
        let sink = written.clone();
        c.node.with_mempool(|m| {
            m.set_local_sink(Box::new(move |_, new| {
                sink.lock().unwrap().extend(new);
                false
            }))
        });
        let mut other = Wallet::from_seed([0x16; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        busy_pool(&c);
        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"priority":"economy"}}"#),
        );
        let parent = Hash256::from_hex(sent.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        let in_template = |id: &Hash256| {
            c.node.with_mempool(|m| {
                m.select_for_block(crate::mempool::MAX_USABLE_WEIGHT)
                    .iter()
                    .any(|t| t.txid() == *id)
            })
        };
        assert!(!in_template(&parent), "the economy payment waits");

        // The preview: figures, nothing signed, nothing reserved.
        let (len, next) = (
            c.node.with_mempool(|m| m.len()),
            c.wallet.as_ref().unwrap().lock().unwrap().next_index(),
        );
        let params = format!(r#"{{"txid":"{}","preview":true}}"#, parent.to_hex());
        let p = call_ok(&c, "bumpfee", &params);
        assert_eq!(p.get("preview"), Some(&Json::Bool(true)));
        let extra = units_of(&p, "fee");
        assert!(extra > 0);
        assert_eq!(c.node.with_mempool(|m| m.len()), len);
        {
            let g = c.wallet.as_ref().unwrap().lock().unwrap();
            assert_eq!(g.next_index(), next, "no address kept for a preview");
            assert!(g.reserved_indices().is_empty());
        }

        // Held to the fee shown.
        let params = format!(
            r#"{{"txid":"{}","max_fee":{}}}"#,
            parent.to_hex(),
            extra - 1
        );
        let r = call(&c, "bumpfee", &params);
        assert!(r.get("error").is_some(), "{}", r.encode());
        assert_eq!(c.node.with_mempool(|m| m.len()), len);

        let params = format!(r#"{{"txid":"{}","max_fee":{extra}}}"#, parent.to_hex());
        let r = call_ok(&c, "bumpfee", &params);
        let child = Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        let target = r.get("target_rate").and_then(|v| v.as_u64()).unwrap();
        assert_eq!(units_of(&r, "fee"), extra);
        let (fee, weight, count) = c
            .node
            .with_mempool(|m| m.ancestor_package(&child))
            .expect("pending");
        assert_eq!(count, 2);
        assert!(
            fee * 1000 / weight >= target,
            "the package pays the rate asked"
        );
        assert!(r.get("rate_after").and_then(|v| v.as_u64()).unwrap() >= target);
        assert!(
            in_template(&parent) && in_template(&child),
            "both in the next block"
        );
        let spent = c.node.with_mempool(|m| m.get(&child).cloned()).unwrap();
        assert!(spent.inputs.iter().any(|i| i.prev_out.txid == parent));

        // Written with its parent, parent first; a restart puts both back.
        let saved = written.lock().unwrap().clone();
        let ids: Vec<Hash256> = saved.iter().map(|t| t.txid()).collect();
        assert_eq!(ids, vec![parent, child]);
        let restored = c.node.with_chain(|ch| {
            let mut fresh = crate::mempool::Mempool::new();
            fresh.restore_saved(&saved, &|_| true, &ch.utxo, NETWORK, ch.height());
            fresh.contains(&parent) && fresh.contains(&child)
        });
        assert!(restored);

        // Accelerated again at the same speed: already in front, nothing to
        // add. At a higher rate, its change being spent by the child: the
        // child is accelerated, its package carrying the payment (review of
        // 0.6.6).
        let r = call(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{}"}}"#, parent.to_hex()),
        );
        assert!(error_text(&r).contains("nothing to add"), "{}", r.encode());
        let r = call(
            &c,
            "bumpfee",
            &format!(
                r#"{{"txid":"{}","fee_rate":{}}}"#,
                parent.to_hex(),
                target * 2
            ),
        );
        assert!(r.get("error").is_none(), "{}", r.encode());
        let r = r.get("result").unwrap();
        assert_eq!(
            r.get("parent").and_then(|v| v.as_str()),
            Some(child.to_hex().as_str())
        );
        assert_eq!(
            r.get("requested").and_then(|v| v.as_str()),
            Some(parent.to_hex().as_str())
        );
        // The child's row says what left the wallet: its fee, not "≥ 0".
        let h = call_ok(&c, "listtransactions", "{}");
        let rows = h.get("movements").and_then(|v| v.as_array()).unwrap();
        let row = rows
            .iter()
            .find(|m| m.get("txid").and_then(|v| v.as_str()) == Some(child.to_hex().as_str()))
            .expect("the child's row");
        assert_eq!(row.get("amount_out_known"), Some(&Json::Bool(true)));
        assert_eq!(units_of(row, "net_out"), extra);
    }

    /// A dear payment under a cheap one goes into a block on its own: the
    /// child of the cheap one pays for it alone, not for a package the dear
    /// parent lifts above the target (review of 0.6.6: A at 300, B at 10,
    /// target 100).
    #[cfg(feature = "mldsa")]
    #[test]
    fn bumpfee_does_not_count_a_dear_ancestor() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        let mut other = Wallet::from_seed([0x18; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let send = |fee: u64| {
            let r = call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":100000,"fee":{fee}}}"#),
            );
            let rate = r
                .get("rate_per_kilo_weight")
                .and_then(|v| v.as_u64())
                .unwrap();
            let id = r.get("txid").and_then(|v| v.as_str()).unwrap().to_string();
            (id, rate)
        };
        let (_, a_rate) = send(2_700);
        let (b, b_rate) = send(110);
        assert!(a_rate >= 300 && b_rate < 20, "{a_rate} {b_rate}");
        let r = call_ok(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{b}","fee_rate":100}}"#),
        );
        let before = r.get("rate_before").and_then(|v| v.as_u64()).unwrap();
        assert!(before < 20, "A was counted: {before}");
        assert_eq!(
            r.get("package_transactions").and_then(|v| v.as_u64()),
            Some(2)
        );
        let child = Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        // A goes in on its own; B and its child together reach the target.
        let (fee, weight, n) = c
            .node
            .with_mempool(|m| m.package_below(&child, 100))
            .unwrap();
        assert_eq!(n, 2);
        assert!(fee * 1000 / weight >= 100);
    }

    /// The coins a child adds to its anchor are confirmed ones only: another
    /// pending output would tie it to a package its fee does not count
    /// (review of 0.6.6). Without enough of them, a clear refusal.
    #[cfg(feature = "mldsa")]
    #[test]
    fn bumpfee_adds_no_other_pending_output() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 2);
        let mut other = Wallet::from_seed([0x19; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let mut ids = Vec::new();
        for _ in 0..2 {
            let r = call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":100000}}"#),
            );
            ids.push(Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap());
        }
        // Both confirmed coins are spent; each payment has its change.
        let anchor = c.node.with_mempool(|m| {
            let tx = m.get(&ids[0]).unwrap();
            let g = c.wallet.as_ref().unwrap().lock().unwrap();
            tx.outputs
                .iter()
                .filter(|o| g.owns_output(o))
                .map(|o| o.value.units())
                .max()
                .unwrap()
        });
        // A rate whose fee takes more than the change, less than both.
        let rate = anchor * 3 / 2 * 1000 / 24_500;
        let r = call(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{}","fee_rate":{rate}}}"#, ids[0].to_hex()),
        );
        assert_eq!(error_text(&r), BUMP_SHORT_OF_COINS, "{}", r.encode());
        assert_eq!(c.node.with_mempool(|m| m.len()), 2, "nothing signed");
    }

    /// The node's pool made full of `count` strangers paying `fee` each,
    /// keeping the wallet's own pending payments.
    #[cfg(feature = "mldsa")]
    fn fill_pool_keeping_own(c: &RpcContext, count: u64, fee: u64) {
        c.node.with_chain_and_mempool(|ch, m| {
            let own = m.ordered_local_transactions();
            let mut probe = crate::mempool::Mempool::new();
            let one = probe.insert_unchecked(0, None, fee, 7_300);
            let size = probe.get(&one).unwrap().encode().len();
            let kept: usize = own.iter().map(|t| t.encode().len()).sum();
            *m = crate::mempool::Mempool::with_capacity(kept + count as usize * size);
            for tx in &own {
                m.accept_local(tx, &ch.utxo, NETWORK, ch.height())
                    .expect("own payment");
            }
            for k in 0..count {
                m.insert_unchecked(9_000 + k, None, fee, 7_300);
            }
        });
    }

    /// A rate given by hand far below what a full pool asks to let the
    /// child in: refused, naming the entry price, rather than paid in
    /// silence at the entry price (review of 0.6.6).
    #[cfg(feature = "mldsa")]
    #[test]
    fn bumpfee_names_an_entry_price_above_the_rate_given() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 2);
        let mut other = Wallet::from_seed([0x1a; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000}}"#),
        );
        let id = r.get("txid").and_then(|v| v.as_str()).unwrap().to_string();
        fill_pool_keeping_own(&c, 8, 23_000);
        let entry = c.node.with_mempool(|m| m.entry_fee_rate(20_000)).unwrap();
        assert!(entry > crate::mempool::MAX_AUTOMATIC_FEE_RATE, "{entry}");
        let r = call(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{id}","fee_rate":500}}"#),
        );
        let text = error_text(&r);
        assert!(
            text.contains("asks") && text.contains("Nothing was signed"),
            "{}",
            r.encode()
        );
        assert_eq!(c.node.with_mempool(|m| m.len()), 9, "nothing signed");
    }

    /// A preview asked with something else than a boolean is a parameter
    /// error, and nothing is signed: `"preview":"true"` signed and paid
    /// (review of 0.6.6).
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_preview_that_is_not_a_boolean_signs_nothing() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 4);
        let mut other = Wallet::from_seed([0x1d; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000}}"#),
        );
        let id = r.get("txid").and_then(|v| v.as_str()).unwrap().to_string();
        for bad in [r#""true""#, "1", "[]"] {
            let r = call(&c, "consolidate", &format!(r#"{{"preview":{bad}}}"#));
            assert!(error_text(&r).contains("'preview'"), "{}", r.encode());
            let r = call(
                &c,
                "bumpfee",
                &format!(r#"{{"txid":"{id}","preview":{bad}}}"#),
            );
            assert!(error_text(&r).contains("'preview'"), "{}", r.encode());
            let r = call(
                &c,
                "nameregister",
                &format!(r#"{{"name":"apercu","preview":{bad}}}"#),
            );
            assert!(error_text(&r).contains("'preview'"), "{}", r.encode());
        }
        assert_eq!(c.node.with_mempool(|m| m.len()), 1, "nothing signed");
    }

    /// Behind a single competitor: one acceleration puts the payment in
    /// front of it, a second one has nothing to add, and a fast send after
    /// it pays just above the competitor, not above the child's own rate,
    /// inflated by the parent it pays for (review of 0.6.6).
    #[cfg(feature = "mldsa")]
    #[test]
    fn an_accelerated_package_is_rated_as_a_package() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x1e; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let competitor = c.node.with_mempool(|m| {
            let id = m.insert_unchecked(8_000, None, 4_700, 7_300);
            m.best_fee_rate().map(|r| (id, r)).unwrap().1
        });
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"priority":"economy"}}"#),
        );
        let parent = r.get("txid").and_then(|v| v.as_str()).unwrap().to_string();
        let r = call_ok(&c, "bumpfee", &format!(r#"{{"txid":"{parent}"}}"#));
        let child = Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        let target = r.get("target_rate").and_then(|v| v.as_u64()).unwrap();
        assert_eq!(target, competitor + 1);
        assert!(c.node.with_mempool(|m| m.contains(&child)));
        let r = call(&c, "bumpfee", &format!(r#"{{"txid":"{parent}"}}"#));
        assert!(error_text(&r).contains("nothing to add"), "{}", r.encode());
        // The best rate waiting is the package's, not the child's own.
        let best = c.node.with_mempool(|m| m.best_fee_rate()).unwrap();
        assert!(best <= target + 1, "{best} for a package at {target}");
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"priority":"fast"}}"#),
        );
        let paid = r
            .get("rate_per_kilo_weight")
            .and_then(|v| v.as_u64())
            .unwrap();
        assert!(
            paid > competitor && paid <= target + 2,
            "{paid}: {competitor} {target}"
        );
    }

    /// A payment that pays the rate asked on its own is not accelerated
    /// through a later, cheaper payment of the wallet spending its change:
    /// nothing is paid to speed up the later one (review of 0.6.6).
    #[cfg(feature = "mldsa")]
    #[test]
    fn bumpfee_does_not_pay_for_a_later_payment() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        let mut other = Wallet::from_seed([0x1f; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let send = |fee: u64| {
            let r = call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":100000,"fee":{fee}}}"#),
            );
            r.get("txid").and_then(|v| v.as_str()).unwrap().to_string()
        };
        let p = send(2_700);
        let _q = send(110);
        let len = c.node.with_mempool(|m| m.len());
        let r = call(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{p}","fee_rate":100}}"#),
        );
        assert!(error_text(&r).contains("nothing to add"), "{}", r.encode());
        assert_eq!(c.node.with_mempool(|m| m.len()), len, "nothing signed");
    }

    /// More than a block waits above the cap: a send without a fee is
    /// signed at the cap and its reply says it may wait; with room in the
    /// next block, or a fee given by hand, it does not (live campaign of
    /// 0.6.6).
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_send_at_the_cap_behind_a_block_says_it_may_wait() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x20; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let send = |extra: &str| {
            call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":100000{extra}}}"#),
            )
        };
        assert_eq!(send("").get("may_wait"), Some(&Json::Bool(false)));
        c.node.with_mempool(|m| {
            for k in 0..300u64 {
                m.insert_unchecked(6_000 + k, None, 15_400, 7_300);
            }
        });
        let r = send("");
        assert_eq!(
            r.get("rate_per_kilo_weight").and_then(|v| v.as_u64()),
            Some(crate::mempool::MAX_AUTOMATIC_FEE_RATE)
        );
        assert_eq!(r.get("may_wait"), Some(&Json::Bool(true)), "{}", r.encode());
        assert_eq!(
            send(r#","fee":9000"#).get("may_wait"),
            Some(&Json::Bool(false))
        );
    }

    /// A send writes the wallet once, before it signs; a wallet read back
    /// from that write holds the same coins as the one that sent. With
    /// one-time keys, it is written again once the key is consumed.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_send_saves_the_wallet_before_signing_and_once() {
        type Saved = (usize, u32, Vec<(u32, u64)>, Vec<u32>);
        for (scheme, saves) in [
            (crate::sig::SchemeId::MlDsa87, 1),
            (crate::sig::SchemeId::LamportOts, 2),
        ] {
            let mut c = context_with_coins(scheme, 3);
            let saved: Arc<Mutex<Vec<Saved>>> = Arc::default();
            let (s, node) = (saved.clone(), c.node.clone());
            c.on_change = Some(Arc::new(move |w: &Wallet| {
                s.lock().unwrap().push((
                    node.with_mempool(|m| m.len()),
                    w.next_index(),
                    w.reserved_indices(),
                    w.consumed_indices_for_file(),
                ));
                Ok(())
            }));
            let to = c.wallet.as_ref().unwrap().lock().unwrap().new_address();
            call_ok(
                &c,
                "sendtoaddress",
                &format!(
                    r#"{{"address":"{}","units":100000}}"#,
                    to.to_string_bech32()
                ),
            );
            let saved = saved.lock().unwrap();
            assert_eq!(saved.len(), saves, "{scheme:?}");
            let (pending, next, reserved, consumed) = &saved[0];
            assert_eq!(*pending, 0, "saved once the payment was out");
            assert_eq!(reserved.len(), 1);
            let w = c.wallet.as_ref().unwrap().lock().unwrap();
            assert_eq!(*next, w.next_index(), "an address was derived after");
            if saves == 1 {
                let mut again = Wallet::from_seed_scheme([0x6b; 32], NETWORK, scheme).unwrap();
                again.rescan(*next);
                again.mark_consumed(consumed);
                again.load_reservations(reserved);
                assert!(again.reserved_indices().is_empty());
                c.node.with_chain(|ch| {
                    let coins = |w: &Wallet| w.spendable(&ch.utxo, ch.height());
                    assert_eq!(coins(&again), coins(&w));
                    assert!(!coins(&w).is_empty());
                });
                assert_eq!(again.known_hashes(), w.known_hashes());
                assert_eq!(again.consumed_indices(), w.consumed_indices());
            }
        }
    }

    /// `bumpfee` refuses clearly: an unknown payment, a confirmed one, one
    /// with no output to this wallet, a bad rate.
    #[cfg(feature = "mldsa")]
    #[test]
    fn bumpfee_refuses_what_it_cannot_speed_up() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 2);
        let mut other = Wallet::from_seed([0x17; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let unknown = Hash256([0x42; 32]).to_hex();
        let r = call(&c, "bumpfee", &format!(r#"{{"txid":"{unknown}"}}"#));
        assert!(error_text(&r).contains("not pending"), "{}", r.encode());
        let r = call(&c, "bumpfee", r#"{"txid":"zz"}"#);
        assert!(error_text(&r).contains("'txid'"), "{}", r.encode());

        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000}}"#),
        );
        let id = sent
            .get("txid")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let r = call(&c, "bumpfee", &format!(r#"{{"txid":"{id}","fee_rate":3}}"#));
        assert!(error_text(&r).contains("'fee_rate'"), "{}", r.encode());
        // Already paying more than asked.
        let r = call(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{id}","fee_rate":10}}"#),
        );
        assert!(error_text(&r).contains("nothing to add"), "{}", r.encode());
        mine_pool(&c);
        let r = call(&c, "bumpfee", &format!(r#"{{"txid":"{id}"}}"#));
        assert!(
            error_text(&r).contains("already confirmed"),
            "{}",
            r.encode()
        );

        // A stranger's payment, nothing of it for this wallet.
        let foreign = c
            .node
            .with_mempool(|m| m.insert_unchecked(77, None, 5_000, 7_300));
        let r = call(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{}"}}"#, foreign.to_hex()),
        );
        assert_eq!(error_text(&r), NOTHING_TO_ACCELERATE);
        assert_eq!(c.node.with_mempool(|m| m.len()), 1, "nothing signed");
    }

    /// A single send pays several recipients: the transaction does carry all
    /// their outputs, and the change comes back to the wallet.
    #[test]
    fn sendmany_pays_several_recipients_in_one_transaction() {
        let c = context_with_funds();
        let mut other = Wallet::from_seed([0x11; 32], NETWORK);
        let a1 = other.new_address().to_string_bech32();
        let a2 = other.new_address().to_string_bech32();

        let params = format!(
            r#"{{"destinations":[{{"address":"{a1}","units":100000}},{{"address":"{a2}","units":200000}}]}}"#
        );
        let r = call_ok(&c, "sendmany", &params);

        assert!(
            r.get("txid").and_then(|v| v.as_str()).is_some(),
            "an accepted send must return an id"
        );
        assert_eq!(r.get("recipients").and_then(|v| v.as_u64()), Some(2));

        let outputs = r
            .get("transaction")
            .and_then(|t| t.get("outputs"))
            .and_then(|v| v.as_array())
            .expect("outputs present");
        // Two recipients, plus the change: at least two outputs.
        assert!(outputs.len() >= 2);
        let units: Vec<u64> = outputs
            .iter()
            .filter_map(|s| {
                s.get("value")
                    .and_then(|v| v.get("units"))
                    .and_then(|v| v.as_u64())
            })
            .collect();
        assert!(
            units.contains(&100_000) && units.contains(&200_000),
            "both requested amounts must appear among the outputs: {units:?}"
        );
    }

    /// A send reads the wallet's coins once, under the node's lock, whatever
    /// the passes of its fee. Each read walks every address of the wallet:
    /// up to 0.6.2 a send read them once per pass and once more for the
    /// spend, and on a wallet of ten thousand coins the explorer of the
    /// same node waited behind those walks at every send.
    #[test]
    fn a_send_reads_the_wallet_coins_once() {
        use crate::wallet::SPENDABLE_WALKS;
        let c = context_with_funds();
        let to = Wallet::from_seed([0x13; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        for (method, params) in [
            (
                "sendtoaddress",
                format!(r#"{{"address":"{to}","units":150000}}"#),
            ),
            (
                "sendmany",
                format!(
                    r#"{{"destinations":[{{"address":"{to}","units":110000}},{{"address":"{to}","units":120000}}]}}"#
                ),
            ),
        ] {
            SPENDABLE_WALKS.with(|n| n.set(0));
            call_ok(&c, method, &params);
            assert_eq!(
                SPENDABLE_WALKS.with(|n| n.get()),
                1,
                "{method} walked the wallet's addresses more than once"
            );
        }
    }

    /// The explorer answers while a send of the same node writes the
    /// wallet's pending payments, and the send is answered only once they
    /// are written.
    ///
    /// The write is held here until the explorer has answered, as a slow
    /// disk would hold it. Up to 0.6.2 it ran under the node's lock: every
    /// call of the explorer, `getinfo` included, waited for the disk at each
    /// send of the wallet.
    #[test]
    fn the_explorer_answers_while_a_send_writes_its_pending_payments() {
        use std::sync::mpsc;
        use std::time::Duration;
        let c = Arc::new(context_with_funds());
        let (started, writing) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let (started, released) = (Mutex::new(started), Mutex::new(released));
        c.node.with_mempool(|m| {
            m.set_local_sink(Box::new(move |_, _| {
                let _ = started.lock().unwrap().send(());
                // Never longer than this, whatever happens to the test.
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30));
                false
            }))
        });
        let to = Wallet::from_seed([0x14; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let sender = {
            let c = c.clone();
            std::thread::spawn(move || {
                call(
                    &c,
                    "sendtoaddress",
                    &format!(r#"{{"address":"{to}","units":150000}}"#),
                )
            })
        };
        writing
            .recv_timeout(Duration::from_secs(60))
            .expect("the send reaches the write of its pending payments");
        let (answered, answers) = mpsc::channel();
        let reader = {
            let c = c.clone();
            std::thread::spawn(move || {
                for method in ["getinfo", "getmempool", "getsupply"] {
                    let r = call(&c, method, "{}");
                    let _ = answered.send((method, r.get("error").is_none()));
                }
            })
        };
        let mut got = Vec::new();
        for _ in 0..3 {
            match answers.recv_timeout(Duration::from_secs(5)) {
                Ok(a) => got.push(a),
                Err(_) => break,
            }
        }
        let sent_early = sender.is_finished();
        // Let the write go before any assertion: a failing test must not
        // leave the send hanging.
        let _ = release.send(());
        reader.join().unwrap();
        let r = sender.join().unwrap();
        assert_eq!(
            got,
            vec![("getinfo", true), ("getmempool", true), ("getsupply", true)],
            "the explorer waited for the wallet's write"
        );
        assert!(
            !sent_early,
            "the send was answered before its pending payments were written"
        );
        assert!(r.get("result").is_some(), "the send: {}", r.encode());
    }

    #[cfg(feature = "mldsa")]
    /// A context whose wallet uses `scheme` and holds `coins` mature coins.
    fn context_with_coins(scheme: crate::sig::SchemeId, coins: u64) -> RpcContext {
        let c = context_with_funds();
        let mut w = Wallet::from_seed_scheme([0x6b; 32], NETWORK, scheme).expect("scheme");
        let node = c.node.clone();
        node.with_chain(|ch| {
            let start = ch.height();
            for i in 1..=(COINBASE_MATURITY + coins) {
                let a = w.new_address();
                let t = crate::chain::GENESIS_TIME + (start + i) * TARGET_BLOCK_SECS;
                let b = ch
                    .mine_block(a.hash, a.scheme, &[], t, 5_000_000)
                    .expect("mining");
                ch.connect(&b, t + 1).expect("connect");
            }
        });
        RpcContext {
            wallet: Some(Arc::new(Mutex::new(w))),
            ..c
        }
    }

    /// Several sends in a row, before any block: each takes coins that the
    /// previous ones did not. Before 0.4.4, an ML-DSA wallet with many coins
    /// sent one payment, and the next ones were refused as double spends.
    #[cfg(feature = "mldsa")]
    #[test]
    fn several_sends_before_a_block_use_different_coins() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 6);
        let mut other = Wallet::from_seed([0x12; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let mut inputs = std::collections::HashSet::new();
        for k in 0..4 {
            let r = call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":{}}}"#, 100_000 + k),
            );
            let tx_inputs = r
                .get("transaction")
                .and_then(|t| t.get("inputs"))
                .and_then(|v| v.as_array())
                .expect("inputs");
            for i in tx_inputs {
                let key = format!(
                    "{}:{}",
                    i.get("txid").and_then(|v| v.as_str()).unwrap_or(""),
                    i.get("index").and_then(|v| v.as_u64()).unwrap_or(0)
                );
                assert!(inputs.insert(key), "send {k} reused a coin already pending");
            }
        }
        assert_eq!(c.node.with_mempool(|m| m.len()), 4);
    }

    /// A single coin: each send spends the change of the previous one, up
    /// to [`MAX_UNCONFIRMED_CHAIN`] transactions; past that, the refusal says
    /// to wait for a block, rather than "insufficient funds" for money the
    /// wallet does have.
    #[cfg(feature = "mldsa")]
    #[test]
    fn spending_pending_coins_says_to_wait_for_a_block() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        let mut other = Wallet::from_seed([0x13; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let mut refused = None;
        let mut sent = 0;
        for _ in 0..(MAX_UNCONFIRMED_CHAIN + 5) {
            let r = call(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":100000}}"#),
            );
            if let Some(m) = r
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|v| v.as_str())
            {
                refused = Some(m.to_string());
                break;
            }
            sent += 1;
        }
        assert_eq!(sent, MAX_UNCONFIRMED_CHAIN, "the chain stops at its limit");
        assert_eq!(refused.as_deref(), Some(PENDING_FUNDS));
    }

    /// A payment larger than what will be left once the pending sends are in
    /// a block is told "insufficient funds", not "wait for a block": waiting
    /// would change nothing.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_payment_beyond_what_will_be_left_is_not_told_to_wait() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 2);
        let mut other = Wallet::from_seed([0x14; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let units = |r: &Json| {
            r.get("spendable")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .expect("spendable")
        };
        let total = units(&call_ok(&c, "getbalance", "{}"));
        // Most of one coin goes out; its small change waits for a block.
        let first = total / 2 * 9 / 10;
        call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":{first}}}"#),
        );
        // What will be left: one coin and the change, about 0.55 of the total.
        let too_much = total * 3 / 4;
        let r = call(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":{too_much}}}"#),
        );
        let m = r
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str())
            .expect("refused");
        assert_ne!(m, PENDING_FUNDS, "waiting for a block would change nothing");
        assert!(m.contains("insufficient"), "{m}");
    }

    #[cfg(feature = "mldsa")]
    /// The inputs of a send, as `txid:index`.
    fn inputs_of(r: &Json) -> Vec<String> {
        r.get("transaction")
            .and_then(|t| t.get("inputs"))
            .and_then(|v| v.as_array())
            .expect("inputs")
            .iter()
            .map(|i| {
                format!(
                    "{}:{}",
                    i.get("txid").and_then(|v| v.as_str()).unwrap_or(""),
                    i.get("index").and_then(|v| v.as_u64()).unwrap_or(0)
                )
            })
            .collect()
    }

    #[cfg(feature = "mldsa")]
    /// Mines the pending transactions as a block template would, and connects
    /// the block. Returns how many went in.
    fn mine_pending(c: &RpcContext) -> usize {
        let mut miner = Wallet::from_seed([0x77; 32], NETWORK);
        let a = miner.new_address();
        c.node.with_chain_and_mempool(|ch, m| {
            let txs = m.select_for_block(TARGET_BLOCK_WEIGHT);
            let t = crate::chain::GENESIS_TIME + (ch.height() + 1) * TARGET_BLOCK_SECS;
            let b = ch
                .mine_block(a.hash, a.scheme, &txs, t, 5_000_000)
                .expect("mining");
            ch.connect(&b, t + 1).expect("connect");
            m.on_block_connected(&b);
            txs.len()
        })
    }

    /// 0.4.5: the confirmed coin committed, the next sends spend the change
    /// of the previous ones, and the whole chain fits in the next block.
    /// Before, the wallet had to wait two minutes for a block between two
    /// payments once its coins were committed.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_wallet_spends_its_own_pending_change() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        let mut other = Wallet::from_seed([0x14; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let mut previous: Option<String> = None;
        for k in 0..6 {
            let r = call_ok(
                &c,
                "sendtoaddress",
                &format!(r#"{{"address":"{to}","units":{}}}"#, 200_000 + k),
            );
            let txid = r
                .get("txid")
                .and_then(|v| v.as_str())
                .expect("txid")
                .to_string();
            let inputs = inputs_of(&r);
            if let Some(p) = &previous {
                assert!(
                    inputs.iter().any(|i| i.starts_with(p.as_str())),
                    "send {k} does not spend the change of the previous one"
                );
            }
            previous = Some(txid);
        }
        assert_eq!(c.node.with_mempool(|m| m.len()), 6);
        assert_eq!(mine_pending(&c), 6, "the whole chain goes in one block");
        assert_eq!(c.node.with_mempool(|m| m.len()), 0);
    }

    /// A pending payment received from someone else is not spent before its
    /// block: its sender can still replace it. Only the change of the
    /// wallet's own sends is.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_pending_payment_from_someone_else_is_not_spent() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        // The wallet of `context_with_funds`, rebuilt from its seed.
        let mut payer = Wallet::from_seed([0x5a; 32], NETWORK);
        for _ in 0..(COINBASE_MATURITY + 3) {
            payer.new_address();
        }
        let to_us = c
            .wallet
            .as_ref()
            .expect("wallet")
            .lock()
            .expect("lock")
            .new_address();
        c.node.with_chain_and_mempool(|ch, m| {
            let tx = payer
                .create_transaction(
                    &ch.utxo,
                    ch.height(),
                    &to_us,
                    Amount::from_units(50_000_000),
                    Amount::from_units(20_000),
                )
                .expect("payment to us");
            m.accept(&tx, &ch.utxo, NETWORK, ch.height())
                .expect("accepted");
        });
        let mut other = Wallet::from_seed([0x18; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        // More than the wallet's own coin: only the incoming payment could
        // pay it.
        let r = call(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":40000000}}"#),
        );
        assert!(r.get("error").is_some(), "{}", r.encode());
        assert_eq!(c.node.with_mempool(|m| m.len()), 1);
    }

    /// A penalty by `Forfeit` that pays this wallet, still pending, is not
    /// spent either: a better one may take its place at any time, and what
    /// hung on it would hold the poor one in the pool. In a block, it is a
    /// coin like any other.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_pending_penalty_is_not_spent() {
        use crate::policy::{self, Policy, Satisfaction};
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        let ours = c.wallet.as_ref().unwrap().lock().unwrap().new_address();
        assert_eq!(ours.scheme, crate::forfeit::SCHEME);
        let secret = [7u8; 32];
        let p = Policy::Any(vec![
            Policy::Forfeit {
                rev: Hash256(crate::sha256::sha256(&secret)),
                to: ours.hash,
            },
            Policy::All(vec![
                Policy::Key {
                    scheme: crate::sig::SchemeId::MlDsa87,
                    pubkey_hash: Hash256([9; 32]),
                },
                Policy::Older(5),
            ]),
        ]);
        let op = crate::tx::OutPoint {
            txid: Hash256([8; 32]),
            index: 0,
        };
        let value = 50_000_000;
        let s = Satisfaction::Any {
            index: 0,
            branch: Box::new(Satisfaction::Forfeit(secret)),
        };
        let penalty = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out: op,
                witness: policy::witness(&p, &s),
                sequence: u32::MAX,
            }],
            outputs: vec![crate::tx::TxOut {
                value: Amount::from_units(value - 5_000),
                scheme: ours.scheme,
                pubkey_hash: ours.hash,
            }],
            lock_time: 0,
        };
        c.node.with_chain_and_mempool(|ch, m| {
            ch.utxo.insert(
                op,
                crate::utxo::UtxoEntry {
                    output: p.output(Amount::from_units(value)),
                    height: ch.height(),
                    is_coinbase: false,
                },
            );
            // The wallet's own node makes the penalty: that changes nothing.
            m.accept_local(&penalty, &ch.utxo, NETWORK, ch.height())
                .expect("the penalty");
        });
        let mut other = Wallet::from_seed([0x18; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        // More than the wallet's own coin: only the penalty could pay it.
        let send = format!(r#"{{"address":"{to}","units":40000000}}"#);
        let r = call(&c, "sendtoaddress", &send);
        assert!(r.get("error").is_some(), "{}", r.encode());
        // What the wallet can pay without it, it does, and not with it.
        let small = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":200000}}"#),
        );
        let id = penalty.txid();
        assert!(inputs_of(&small)
            .iter()
            .all(|i| !i.starts_with(&id.to_hex())));
        assert_eq!(c.node.with_mempool(|m| m.child_count(&id)), 0);

        assert_eq!(mine_pending(&c), 2);
        let r = call_ok(&c, "sendtoaddress", &send);
        assert!(inputs_of(&r).iter().any(|i| i.starts_with(&id.to_hex())));
    }

    /// A child paying a higher rate than its parent goes in the same block,
    /// right after it. Before 0.4.5 it was met first, skipped, and waited for
    /// the next block: a chain of ten payments took ten blocks.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_child_paying_more_than_its_parent_goes_in_the_same_block() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        let mut other = Wallet::from_seed([0x15; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let parent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":300000,"fee":1000}}"#),
        );
        let child = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":300000,"fee":90000}}"#),
        );
        let parent_id = parent.get("txid").and_then(|v| v.as_str()).expect("txid");
        assert!(inputs_of(&child).iter().any(|i| i.starts_with(parent_id)));
        let order: Vec<String> = c.node.with_mempool(|m| {
            m.select_for_block(TARGET_BLOCK_WEIGHT)
                .iter()
                .map(|t| t.txid().to_hex())
                .collect()
        });
        assert_eq!(order.len(), 2, "the child waits for nothing");
        assert_eq!(order[0], parent_id, "the parent goes first");
    }

    /// Without a fee, a send pays for its real weight. Fourteen ML-DSA-87
    /// inputs weigh over 100,000: the old fixed default (1,000 units) paid
    /// under the relay floor and was refused.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_send_without_fee_pays_for_its_weight() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 20);
        let mut other = Wallet::from_seed([0x16; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        // Nine tenths of twenty coins: at least fourteen inputs, where 1,000
        // units fall under the floor of ten per thousand weight units.
        let spendable = call_ok(&c, "getbalance", "{}")
            .get("spendable")
            .and_then(|s| s.get("units"))
            .and_then(|v| v.as_u64())
            .expect("spendable");
        let units = spendable / 10 * 9;

        let fixed = call(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":{units},"fee":{DEFAULT_FEE}}}"#),
        );
        assert!(fixed.get("error").is_some(), "the old default was refused");

        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":{units}}}"#),
        );
        assert!(inputs_of(&r).len() >= 14, "{} inputs", inputs_of(&r).len());
        let fee = r
            .get("fee")
            .and_then(|f| f.get("units"))
            .and_then(|v| v.as_u64())
            .expect("fee");
        assert!(fee > DEFAULT_FEE, "fee {fee}");
        assert_eq!(c.node.with_mempool(|m| m.len()), 1);
    }

    /// `consolidate` gathers the smallest coins into one: twenty coins, ten
    /// gathered, eleven after the block. A second call right away takes the
    /// other ten, not the ones already gathered.
    #[cfg(feature = "mldsa")]
    #[test]
    fn consolidation_gathers_the_smallest_coins() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 20);
        let count = |c: &RpcContext| {
            call_ok(c, "getbalance", "{}")
                .get("spendable_outputs")
                .and_then(|v| v.as_u64())
                .expect("count")
        };
        assert_eq!(count(&c), 20);
        let r = call_ok(&c, "consolidate", r#"{"max_inputs":10}"#);
        assert_eq!(r.get("coins_gathered").and_then(|v| v.as_u64()), Some(10));
        let first = inputs_of(&call_ok(
            &c,
            "gettransaction",
            &format!(
                r#"{{"txid":"{}"}}"#,
                r.get("txid").and_then(|v| v.as_str()).expect("txid")
            ),
        ));
        let r2 = call_ok(&c, "consolidate", r#"{"max_inputs":10}"#);
        let second = inputs_of(&call_ok(
            &c,
            "gettransaction",
            &format!(
                r#"{{"txid":"{}"}}"#,
                r2.get("txid").and_then(|v| v.as_str()).expect("txid")
            ),
        ));
        assert!(second.iter().all(|i| !first.contains(i)));
        assert_eq!(mine_pending(&c), 2);
        // Twenty coins became two, plus the mining reward that this block
        // brought to maturity.
        assert_eq!(count(&c), 3);
        // A single coin: nothing to gather.
        let lone = context_with_coins(crate::sig::SchemeId::MlDsa87, 1);
        let r = call(&lone, "consolidate", "{}");
        assert!(r.get("error").is_some(), "{}", r.encode());
    }

    /// Two batches in a row take different coins. Before 0.4.5, `sendmany`
    /// did not leave out the coins of a pending send: the second batch was
    /// refused as a double spend.
    #[cfg(feature = "mldsa")]
    #[test]
    fn two_batches_in_a_row_use_different_coins() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 4);
        let mut other = Wallet::from_seed([0x17; 32], NETWORK);
        let a = other.new_address().to_string_bech32();
        let b = other.new_address().to_string_bech32();
        let batch = format!(
            r#"{{"destinations":[{{"address":"{a}","units":150000}},{{"address":"{b}","units":250000}}]}}"#
        );
        let first = call_ok(&c, "sendmany", &batch);
        let second = call_ok(&c, "sendmany", &batch);
        let one = inputs_of(&first);
        assert!(inputs_of(&second).iter().all(|i| !one.contains(i)));
        assert_eq!(c.node.with_mempool(|m| m.len()), 2);
    }

    /// No RPC call can pay to a policy: a destination naming the policy
    /// value is refused as an unreadable address, and nothing is built.
    #[test]
    fn no_rpc_send_pays_to_a_policy() {
        let c = context_with_funds();
        let policy = crate::address::Address {
            network: NETWORK,
            scheme: crate::sig::SchemeId::Policy,
            hash: crate::hash::Hash256([9; 32]),
        }
        .to_string_bech32();
        let ok = Wallet::from_seed([0x18; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        for (method, params) in [
            (
                "sendtoaddress",
                format!(r#"{{"address":"{policy}","units":150000}}"#),
            ),
            (
                "sendmany",
                format!(
                    r#"{{"destinations":[{{"address":"{ok}","units":150000}},{{"address":"{policy}","units":150000}}]}}"#
                ),
            ),
        ] {
            let r = call(&c, method, &params);
            assert!(r.get("error").is_some(), "{method} accepted a policy");
        }
        assert_eq!(c.node.mempool_len(), 0, "nothing reached the pool");
    }

    /// A send without a recipient is cleanly refused, not built empty.
    #[test]
    fn sendmany_refuses_an_empty_list() {
        let c = context_with_funds();
        let r = call(&c, "sendmany", r#"{"destinations":[]}"#);
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_PARAMS)
        );
    }

    #[test]
    fn a_nonexistent_height_is_a_clean_error() {
        let c = context(false);
        let r = call(&c, "getblock", r#"{"height":9999}"#);
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_NOT_FOUND)
        );
    }

    #[test]
    fn an_unknown_method_is_reported() {
        let c = context(false);
        let r = call(&c, "doesnotexist", "{}");
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_METHOD)
        );
    }

    #[test]
    fn an_unreadable_document_returns_a_parse_error() {
        let c = context(false);
        let r = jparse(&c.handle("{this is not json")).unwrap();
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_PARSE)
        );
    }

    /// The separation that keeps a read-only port from becoming a spending
    /// port.
    #[test]
    fn wallet_methods_are_refused_by_default() {
        let c = context(false);
        for m in ["getbalance", "getnewaddress", "sendtoaddress"] {
            let r = call(&c, m, "{}");
            assert_eq!(
                r.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(|v| v.as_i64()),
                Some(ERR_WALLET_DISABLED),
                "{m} should have been refused"
            );
        }
    }

    #[test]
    fn wallet_methods_answer_when_it_is_enabled() {
        let c = context(true);
        let r = call_ok(&c, "getbalance", "{}");
        assert_eq!(
            r.get("spendable")
                .and_then(|m| m.get("units"))
                .and_then(|v| v.as_u64()),
            Some(0)
        );

        let a = call_ok(&c, "getnewaddress", "{}");
        let addr = a.get("address").and_then(|v| v.as_str()).unwrap();
        assert!(addr.starts_with("rq21"), "unexpected address: {addr}");
        assert!(
            a.get("warning").is_some(),
            "the one-time use must be pointed out"
        );
    }

    /// No amount may travel as a float.
    ///
    /// The check is indirect but strong: the `crate::json` parser **rejects**
    /// floats. If the encoder produced one, reading the response back would
    /// fail. Every method is therefore put through the round trip.
    #[test]
    fn no_response_contains_a_float() {
        let c = context(true);
        for (m, p) in [
            ("getinfo", "{}"),
            ("getsupply", "{}"),
            ("getemission", r#"{"height":1051200}"#),
            ("getblock", r#"{"height":0}"#),
            ("getpow", "{}"),
            ("getsecurity", "{}"),
            ("getbalance", "{}"),
            ("getmempool", "{}"),
        ] {
            let raw = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{m}","params":{p}}}"#);
            let out = c.handle(&raw);
            assert!(
                jparse(&out).is_ok(),
                "{m} produces a document our own parser rejects - \
                 a sign that a float slipped in: {out}"
            );
        }

        // And the shape of amounts stays the promised one: integer plus text.
        let r = call_ok(&c, "getsupply", "{}");
        let issued = r.get("issued").unwrap();
        assert!(issued.get("units").and_then(|v| v.as_u64()).is_some());
        assert_eq!(
            issued.get("q21").and_then(|v| v.as_str()),
            Some("1.00000000")
        );
        // The genesis coin is in the set and in nobody's hands (campaign 10).
        let units = |k: &str| {
            r.get(k)
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .unwrap()
        };
        assert_eq!(units("genesis_unspendable"), units("in_utxo_set"));
        assert_eq!(units("spendable"), 0);
    }

    #[test]
    fn getsecurity_does_not_only_say_what_reassures() {
        let c = context(false);
        let r = call_ok(&c, "getsecurity", "{}");
        assert_eq!(
            r.get("full_protection_possible"),
            Some(&Json::Bool(false)),
            "the API must not suggest any immunity"
        );
        assert!(
            r.get("an_attacker_can")
                .and_then(|v| v.as_array())
                .unwrap()
                .len()
                >= 2
        );
        assert!(r.get("rolling_finality_cost").is_some());
    }

    /// The balance says when the next sum will be released.
    ///
    /// Without that, the interface announces "awaiting maturity" and nothing
    /// else: a miner sees their earnings rise and their available balance stay
    /// at zero for hours, with no landmark. The question in front of a locked
    /// balance is not "how much", it is "when".
    #[test]
    fn the_balance_announces_the_next_maturity() {
        let c = context_with_funds();
        let r = call_ok(&c, "getbalance", "{}");
        // The test chain mines past maturity: so there are still immature
        // coinbases at the top, and the response must date them.
        assert!(
            r.get("next_maturity_height").is_some(),
            "no release date announced: {}",
            r.encode()
        );
        let blocks = r
            .get("next_maturity_blocks")
            .and_then(|v| v.as_u64())
            .expect("blocks remaining");
        assert!(
            blocks > 0 && blocks <= COINBASE_MATURITY,
            "absurd wait: {blocks}"
        );
        assert!(r.get("next_maturity_amount").is_some());

        // And the constants that make it possible to turn this wait into time
        // come from the node, so they are written in only one place in the
        // world.
        let i = call_ok(&c, "getinfo", "{}");
        assert_eq!(
            i.get("coinbase_maturity").and_then(|v| v.as_u64()),
            Some(COINBASE_MATURITY)
        );
        assert_eq!(
            i.get("target_interval_seconds").and_then(|v| v.as_u64()),
            Some(TARGET_BLOCK_SECS)
        );
    }

    /// An unreadable block does not silently make a payment disappear.
    ///
    /// # The incident this test pins down
    ///
    /// The history scan used to skip without a word the heights whose body
    /// could not be read. On a real network, after a hard shutdown and a
    /// resync, a received transfer had purely and simply vanished from the
    /// history - while the balance still counted it. A wallet that loses a
    /// row without saying so is worse than a broken wallet: people believe it.
    #[test]
    fn the_history_admits_the_blocks_it_could_not_read() {
        // The response always carries the count, even when it is zero: a
        // caller must not have to tell "missing field" from "zero".
        let c = context(true);
        let r = call_ok(&c, "listtransactions", r#"{"limit":5}"#);
        assert_eq!(
            r.get("unreadable_blocks").and_then(|v| v.as_u64()),
            Some(0),
            "the count must be announced even at zero"
        );
        assert_eq!(r.get("complete_history"), Some(&Json::Bool(true)));
        // And the text of the RPC page must name the remedy, not only the
        // problem.
        let s = c.handle(r#"{"jsonrpc":"2.0","id":1,"method":"listtransactions"}"#);
        assert!(s.contains("complete_history"));
    }

    /// "My contacts": an address is checked, kept under one name, renamed,
    /// removed; a typo or an address of another network is never kept.
    #[test]
    fn my_contacts_keep_checked_addresses() {
        let c = context(true);
        let mum = Wallet::from_seed([0x41; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let dad = Wallet::from_seed([0x42; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        assert_eq!(
            call_ok(&c, "addressbooklist", "{}")
                .as_array()
                .unwrap()
                .len(),
            0
        );
        let r = call_ok(
            &c,
            "addressbookadd",
            &format!(r#"{{"name":"Mum","address":"  {mum} ","note":"her phone"}}"#),
        );
        assert_eq!(
            r.get("address").and_then(|v| v.as_str()),
            Some(mum.as_str())
        );
        assert_eq!(r.get("note").and_then(|v| v.as_str()), Some("her phone"));
        // The same address again: refused, with the name it has.
        let e = call(
            &c,
            "addressbookadd",
            &format!(r#"{{"name":"Mother","address":"{mum}"}}"#),
        );
        assert!(
            e.encode().contains("already in your contacts, as Mum"),
            "{}",
            e.encode()
        );
        // The same name for another address: refused.
        let e = call(
            &c,
            "addressbookadd",
            &format!(r#"{{"name":"mum","address":"{dad}"}}"#),
        );
        assert!(
            e.encode().contains("already has this name"),
            "{}",
            e.encode()
        );
        // A typo: one character changed breaks the checksum.
        let mut typo: Vec<char> = dad.chars().collect();
        let i = typo.len() - 3;
        typo[i] = if typo[i] == 'q' { 'p' } else { 'q' };
        let typo: String = typo.into_iter().collect();
        let e = call(
            &c,
            "addressbookadd",
            &format!(r#"{{"name":"Dad","address":"{typo}"}}"#),
        );
        assert!(e.encode().contains("mistyped"), "{}", e.encode());
        // Another network.
        let main = Wallet::from_seed([0x43; 32], Network::Mainnet)
            .new_address()
            .to_string_bech32();
        let e = call(
            &c,
            "addressbookadd",
            &format!(r#"{{"name":"Main","address":"{main}"}}"#),
        );
        assert!(e.encode().contains("another network"), "{}", e.encode());
        call_ok(
            &c,
            "addressbookadd",
            &format!(r#"{{"name":"Dad","address":"{dad}"}}"#),
        );
        let list = call_ok(&c, "addressbooklist", "{}");
        let names: Vec<&str> = list
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e.get("name").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(names, ["Dad", "Mum"]);
        // Renamed, the note kept when none is given.
        let r = call_ok(
            &c,
            "addressbookupdate",
            &format!(r#"{{"address":"{mum}","name":"Maman"}}"#),
        );
        assert_eq!(r.get("name").and_then(|v| v.as_str()), Some("Maman"));
        assert_eq!(r.get("note").and_then(|v| v.as_str()), Some("her phone"));
        call_ok(
            &c,
            "addressbookremove",
            &format!(r#"{{"address":"{mum}"}}"#),
        );
        let e = call(
            &c,
            "addressbookremove",
            &format!(r#"{{"address":"{mum}"}}"#),
        );
        assert!(e.get("error").is_some());
        assert_eq!(
            call_ok(&c, "addressbooklist", "{}")
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    /// An address gets a name, and the name comes back with the list.
    ///
    /// Q21 encourages one address per correspondent. Without an address book,
    /// after a month you end up with four hundred strings of characters and
    /// no idea who is who: the address book gives back to the owner what
    /// privacy cost them.
    #[test]
    fn an_address_gets_a_name_and_the_name_comes_back() {
        let c = context(true);
        let _ = call_ok(&c, "getnewaddress", "{}");
        let r = call_ok(
            &c,
            "setaddresslabel",
            r#"{"key_index":0,"label":"for the plumber"}"#,
        );
        assert_eq!(
            r.get("label").and_then(|v| v.as_str()),
            Some("for the plumber")
        );

        let list = call_ok(&c, "listaddresses", "{}");
        let a = list.as_array().expect("array of addresses");
        assert_eq!(
            a[0].get("label").and_then(|v| v.as_str()),
            Some("for the plumber"),
            "the name must come back with the address it designates"
        );

        // An empty name erases, and the address goes back to having no
        // `label` field: an empty string would force every caller to tell
        // "no name" from "named with nothing".
        let _ = call_ok(&c, "setaddresslabel", r#"{"key_index":0,"label":""}"#);
        let list = call_ok(&c, "listaddresses", "{}");
        assert!(list.as_array().expect("array")[0].get("label").is_none());
    }

    /// `listaddresses` says which ones the owner requested.
    ///
    /// The interface files away the addresses derived by mining and only shows
    /// first the ones the owner really handed out. It can only do so if the
    /// node tells it.
    #[test]
    fn the_list_tells_requested_addresses_from_mining_ones() {
        let c = context(true);
        // An address derived without going through `getnewaddress`: the
        // mining one.
        {
            let w = c.wallet.as_ref().expect("wallet");
            let mut g = w.lock().expect("lock");
            let _ = g.new_address();
        }
        let _ = call_ok(&c, "getnewaddress", "{}");
        let list = call_ok(&c, "listaddresses", "{}");
        let a = list.as_array().expect("array of addresses");
        assert_eq!(a.len(), 2);
        assert!(
            matches!(a[0].get("requested"), Some(Json::Bool(false))),
            "the mining address is not requested"
        );
        assert!(
            matches!(a[1].get("requested"), Some(Json::Bool(true))),
            "the `getnewaddress` address is requested"
        );
    }

    /// An address that does not exist cannot be named.
    ///
    /// Accepting it would leave orphan names in the file and would hide a
    /// typo by the caller.
    #[test]
    fn naming_a_nonexistent_address_is_refused() {
        let c = context(true);
        let r = call(&c, "setaddresslabel", r#"{"key_index":9999,"label":"x"}"#);
        assert!(r.get("error").is_some(), "an unknown index must be refused");
    }

    /// The wallet is never written under the chain lock.
    ///
    /// # The defect this test pins down
    ///
    /// The write-ahead - which is necessary - was done under the chain and
    /// mempool lock, and writing the wallet means sealing it: Argon2id, a
    /// third of a second on a PC, a second on a Raspberry Pi. Block validation
    /// and serving peers stopped at every send.
    ///
    /// The save callback plays the role of sealing here: at each call, another
    /// thread tries to take the chain lock. If it does not manage within the
    /// time limit, the send was holding it during the write.
    #[test]
    fn the_wallet_is_not_written_under_the_chain_lock() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut c = context_with_funds();
        let node = c.node.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(AtomicUsize::new(0));
        let (a, t) = (calls.clone(), held.clone());
        c.on_change = Some(Arc::new(move |_w: &Wallet| {
            a.fetch_add(1, Ordering::SeqCst);
            let n = node.clone();
            let probe = std::thread::spawn(move || n.with_chain(|c| c.height()));
            let start = std::time::Instant::now();
            while !probe.is_finished() {
                if start.elapsed() > std::time::Duration::from_millis(1500) {
                    t.fetch_add(1, Ordering::SeqCst);
                    // We do not join: the thread will finish when the lock is
                    // released, after this call.
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let _ = probe.join();
            Ok(())
        }));
        let mut dest = Wallet::from_seed([0xcc; 32], NETWORK);
        let address = dest.new_address().to_string_bech32();
        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{address}","units":100000}}"#),
        );
        assert!(sent.get("txid").is_some());
        assert!(
            calls.load(Ordering::SeqCst) >= 2,
            "the write-ahead and the final write must both have happened"
        );
        assert_eq!(
            held.load(Ordering::SeqCst),
            0,
            "FINDING: the chain lock was held while the wallet was being written"
        );
        assert_eq!(c.node.mempool_len(), 1);
    }

    /// A send on a one-time scheme first rereads the blocks the wallet has not
    /// seen yet, and refuses if bodies are missing.
    ///
    /// Restored on a new machine, a Lamport wallet learns its addresses
    /// through discovery without knowing which ones have already signed.
    /// Signing in that state can sign again with a key revealed in a block.
    /// The send therefore catches up with the chain before choosing its
    /// coins; and if the bodies are not there to do so, it refuses rather than
    /// sign blindly.
    #[test]
    fn a_one_time_send_catches_up_with_the_chain_or_refuses() {
        // A chain where index 0 receives all the coinbases and then spends
        // one: its key is revealed in a block.
        let seed = [0x21u8; 32];
        let mut origin = Wallet::from_seed(seed, NETWORK);
        let a0 = origin.new_address();
        let g = genesis_block(NETWORK);
        let mut chain = Chain::new(NETWORK, g);
        for i in 1..=(COINBASE_MATURITY + 2) {
            let t = crate::chain::GENESIS_TIME + i * TARGET_BLOCK_SECS;
            let b = chain
                .mine_block(a0.hash, a0.scheme, &[], t, 5_000_000)
                .expect("mining");
            chain.connect(&b, t + 1).expect("connect");
        }
        let mut third_party = Wallet::from_seed([0x99; 32], NETWORK);
        let dest = third_party.new_address();
        let tx1 = origin
            .create_transaction(
                &chain.utxo,
                chain.height(),
                &dest,
                Amount::from_units(50_000),
                Amount::from_units(1_000),
            )
            .unwrap();
        let pk0 = tx1.inputs[0].witness.pubkey.clone();
        let t = crate::chain::GENESIS_TIME + (COINBASE_MATURITY + 3) * TARGET_BLOCK_SECS;
        let b = chain
            .mine_block(a0.hash, a0.scheme, &[tx1], t, 5_000_000)
            .unwrap();
        chain.connect(&b, t + 1).unwrap();

        // A restored wallet: discovery only, no scan.
        let restore = |chain: &Chain| {
            let mut r = Wallet::from_seed(seed, NETWORK);
            assert!(r.discover(|h| chain.utxo.knows(h)) > 0);
            assert!(!r.is_consumed(0));
            assert_eq!(r.verified_up_to(), 0);
            r
        };
        let make_context = |chain: Chain, w: Wallet| RpcContext {
            on_change: None,
            scans: None,
            configured_bootstrap: 0,
            reachable: std::sync::atomic::AtomicBool::new(true),
            reachable_session: true,
            router_status: None,
            set_reachable: None,
            tor: None,
            #[cfg(feature = "mldsa")]
            channels: None,
            backup_checks: BackupChecks::default(),
            held: Default::default(),
            index: None,
            mining: None,
            node: Arc::new(Node::new(NETWORK, chain)),
            wallet: Some(Arc::new(Mutex::new(w))),
            network: NETWORK,
        };

        // 1. The bodies are missing - a chain restarted from a snapshot, with
        //    no body provider: the send is refused, nothing is reserved.
        let snapshot = chain.snapshot_at_depth(1).expect("snapshot");
        let headers = chain.headers();
        let without_bodies = Chain::from_snapshot(NETWORK, snapshot, &headers)
            .expect("resume")
            .chain;
        assert!(
            without_bodies.block_at(1).is_none(),
            "the bodies must be missing"
        );
        let restored = restore(&without_bodies);
        let c = make_context(without_bodies, restored);
        let r = call(
            &c,
            "sendtoaddress",
            &format!(
                r#"{{"address":"{}","units":50000}}"#,
                dest.to_string_bech32()
            ),
        );
        let message = r
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        assert!(
            message.contains("scanned"),
            "the send must be refused for lack of a scan: {}",
            r.encode()
        );
        let w = c.wallet.as_ref().unwrap().lock().unwrap();
        assert!(w.reserved_indices().is_empty() && w.consumed_indices().is_empty());
        drop(w);

        // 2. The bodies are there: the send catches up with the chain, and key
        //    0 does not sign again. The balance requested covers everything:
        //    without key 0 a coin is missing, and the send is refused for
        //    insufficient funds - that is the expected behavior, the reverse
        //    was the defect.
        let restored = restore(&chain);
        let balance = restored.balance(&chain.utxo, chain.height()).units();
        let c = make_context(chain, restored);
        let r = call(
            &c,
            "sendtoaddress",
            &format!(
                r#"{{"address":"{}","units":{}}}"#,
                dest.to_string_bech32(),
                balance - 1_000
            ),
        );
        let w = c.wallet.as_ref().unwrap().lock().unwrap();
        assert_eq!(
            w.verified_up_to(),
            c.node.height(),
            "the chain has been caught up"
        );
        assert!(
            w.is_consumed(0),
            "key 0, revealed in a block, must be consumed"
        );
        drop(w);
        let message = r
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        assert!(
            message.contains("insufficient funds"),
            "without key 0, the whole balance is no longer covered: {}",
            r.encode()
        );
        let resigned = c.node.with_mempool(|m| {
            m.ordered_transactions()
                .iter()
                .any(|t| t.inputs.iter().any(|e| e.witness.pubkey == pk0))
        });
        assert!(!resigned, "FINDING: key 0 signed again");

        // And a send that fits without key 0 goes through.
        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(
                r#"{{"address":"{}","units":50000}}"#,
                dest.to_string_bech32()
            ),
        );
        assert!(sent.get("txid").is_some());
        let resigned = c.node.with_mempool(|m| {
            m.ordered_transactions()
                .iter()
                .any(|t| t.inputs.iter().any(|e| e.witness.pubkey == pk0))
        });
        assert!(!resigned, "FINDING: key 0 signed again");
    }

    /// A funded wallet that sends, then mines `after` more blocks: the send
    /// sinks under the mining rewards, as on the 0.4.1 testnet.
    fn context_send_then_mine(after: u64, with_index: bool) -> (RpcContext, String) {
        let mut c = context_with_funds();
        let mut dest = Wallet::from_seed([0xcd; 32], NETWORK);
        let address = dest.new_address().to_string_bech32();
        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{address}","units":100000}}"#),
        );
        let txid = sent
            .get("txid")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let w = c.wallet.clone().unwrap();
        c.node.with_chain_and_mempool(|ch, m| {
            for i in 0..=after {
                let pool: Vec<crate::tx::Transaction> = if i == 0 {
                    m.txids()
                        .iter()
                        .filter_map(|id| m.get(id).cloned())
                        .collect()
                } else {
                    Vec::new()
                };
                let a = w.lock().unwrap().new_address();
                let t =
                    crate::chain::GENESIS_TIME + (COINBASE_MATURITY + 4 + i) * TARGET_BLOCK_SECS;
                let b = ch
                    .mine_block(a.hash, a.scheme, &pool, t, 5_000_000)
                    .expect("mining");
                ch.connect(&b, t + 1).expect("connect");
                m.on_block_connected(&b);
            }
        });
        if with_index {
            let d = std::env::temp_dir().join(format!(
                "q21-rpc-index-{}-{}",
                std::process::id(),
                after
            ));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let mut index = crate::index::Index::open(&d.join("index.dat"));
            c.node.with_chain(|ch| {
                for h in 0..=ch.height() {
                    index.index_block(&ch.block_at(h).unwrap()).unwrap();
                }
            });
            c.index = Some(Arc::new(Mutex::new(index)));
        }
        (c, txid)
    }

    /// Red-team campaign 15: the address index follows the chain from the
    /// node's loop, after a reorganization. Until it has, it still places a
    /// transaction of the abandoned block at its height and rank, and
    /// `gettransaction` answered with whatever transaction the new block holds
    /// there: another one, "confirmed", shown under the id asked for.
    #[test]
    fn a_transaction_of_an_abandoned_block_is_not_answered_with_another() {
        use crate::chain::Accept;
        let g = genesis_block(NETWORK);
        let mut a = Chain::new(NETWORK, g.clone());
        let mut b = Chain::new(NETWORK, g);
        let mine_on = |c: &mut Chain, who: u8| {
            let t = c.tip().time + TARGET_BLOCK_SECS;
            let blk = c
                .mine_block(Hash256([who; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                .expect("mining");
            c.connect(&blk, t + 1).expect("connect");
            blk
        };
        for _ in 0..3 {
            mine_on(&mut a, 1);
            mine_on(&mut b, 1);
        }
        assert_eq!(a.tip_id(), b.tip_id(), "one history up to the fork");
        let abandoned = mine_on(&mut a, 0xaa);
        let b1 = mine_on(&mut b, 0xbb);
        let b2 = mine_on(&mut b, 0xbb);
        let d = std::env::temp_dir().join(format!("q21-rpc-stale-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut index = crate::index::Index::open(&d.join("index.dat"));
        for h in 0..=a.height() {
            index.index_block(&a.block_at(h).unwrap()).unwrap();
        }
        let now = b2.header.time + 10;
        a.submit(&b1, now).unwrap();
        assert!(matches!(
            a.submit(&b2, now).unwrap(),
            Accept::Reorganized { .. }
        ));
        let mut c = context(false);
        c.node = Arc::new(Node::new(NETWORK, a));
        // The node's loop has not run `follow_index` yet.
        c.index = Some(Arc::new(Mutex::new(index)));
        let gone = abandoned.transactions[0].txid().to_hex();
        let other = b1.transactions[0].txid().to_hex();
        let out = c.handle(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"gettransaction","params":{{"txid":"{gone}"}}}}"#
        ));
        let _ = std::fs::remove_dir_all(&d);
        assert!(
            !out.contains(&other),
            "asked for {gone}, answered with {other} as confirmed: {out}"
        );
    }

    /// Red-team campaign 9: five addresses, each within its own budget,
    /// emptied the search budget all visitors share, with lookups an index
    /// answers from memory. With an index up to date, an unknown
    /// transaction and an identifier's beginning no longer spend it.
    #[test]
    fn with_an_index_unknown_lookups_leave_the_shared_search_budget_alone() {
        let (mut c, txid) = context_send_then_mine(5, true);
        c.scans = Some(Arc::new(Mutex::new(ScanBucket::new())));
        // Past each visitor's own reserve, and as many as the old net held.
        let lookups = 5 * (SCAN_BURST + 5);
        for i in 0..lookups {
            let client = ip(&format!("198.51.100.{}", i % 5 + 1));
            let unknown = Hash256([(i % 251) as u8 + 1; 32]).to_hex();
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"gettransaction","params":{{"txid":"{unknown}"}}}}"#
            );
            let out = c.handle_from(&body, client);
            assert!(out.contains("transaction not found"), "{out}");
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"search","params":{{"q":"{}"}}}}"#,
                &unknown[..12]
            );
            let out = c.handle_from(&body, client);
            assert!(!out.contains("too many searches"), "{out}");
        }
        // A sixth visitor still has its searches, and so do the five.
        assert!(!scan_refused(&c, ip("198.51.100.6")));
        assert!(!scan_refused(&c, ip("198.51.100.1")));
        // A known transaction is still found through the index.
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"gettransaction","params":{{"txid":"{txid}"}}}}"#
        );
        assert!(c
            .handle_from(&body, ip("198.51.100.7"))
            .contains("\"confirmed\":true"));
    }

    fn rows(r: &Json) -> Vec<Json> {
        r.get("movements")
            .and_then(|v| v.as_array())
            .unwrap()
            .to_vec()
    }

    /// The defect of 0.4.1: with a hundred mining rewards after it, a send
    /// fell out of the hundred rows the page asked for, and the "Sent" filter,
    /// applied by the page to those rows, showed nothing. The filter now runs
    /// in the node, before the limit.
    #[test]
    fn a_send_is_not_hidden_behind_mining_rewards() {
        let (c, txid) = context_send_then_mine(120, false);
        let all = call_ok(&c, "listtransactions", r#"{"limit":100}"#);
        assert!(
            rows(&all)
                .iter()
                .all(|m| m.get("kind").and_then(|v| v.as_str()) == Some("mining")),
            "the precondition: a hundred rewards bury the send"
        );
        let sends = call_ok(&c, "listtransactions", r#"{"limit":100,"kind":"send"}"#);
        let sends = rows(&sends);
        assert_eq!(sends.len(), 1);
        assert_eq!(
            sends[0].get("txid").and_then(|v| v.as_str()),
            Some(txid.as_str())
        );
        assert_eq!(
            sends[0].get("amount_out_known"),
            Some(&Json::Bool(true)),
            "the coins it spent were found on the way back"
        );
        let r = call(&c, "listtransactions", r#"{"kind":"gift"}"#);
        assert!(r.get("error").is_some(), "an unknown kind is refused");
    }

    /// A miner's wallet, indexed: "Sent" and "Received" open no block where
    /// it only earned a reward, and the coins of a send are read in their own
    /// blocks. Each filter used to read back over every block mined: minutes
    /// after a long test, while the page showed the list of the filter before
    /// (seen by the owner on the 0.6.6 wallet).
    #[test]
    fn a_filtered_history_opens_only_the_blocks_it_shows() {
        use std::collections::HashMap;
        struct Counted(HashMap<Hash256, Block>, std::sync::atomic::AtomicUsize);
        impl crate::chain::BodySource for Counted {
            fn body(&self, id: &Hash256) -> Option<Block> {
                self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.0.get(id).cloned()
            }
        }
        let (c, txid) = context_send_then_mine(200, true);
        // Every body but the last leaves the memory: each read is the source's.
        let source = c.node.with_chain(|ch| {
            let bodies: HashMap<Hash256, Block> = (0..=ch.height())
                .map(|h| ch.block_at(h).unwrap())
                .map(|b| (b.header.block_id(), b))
                .collect();
            let source = Arc::new(Counted(bodies, Default::default()));
            ch.set_body_source(source.clone());
            ch.prune_bodies(1, usize::MAX);
            source
        });
        let reads = |kind: &str, limit: u64| {
            source.1.store(0, std::sync::atomic::Ordering::SeqCst);
            let r = call_ok(
                &c,
                "listtransactions",
                &format!(r#"{{"limit":{limit},"kind":"{kind}"}}"#),
            );
            (rows(&r), source.1.load(std::sync::atomic::Ordering::SeqCst))
        };
        let (sent, n) = reads("send", 20);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].get("txid").and_then(|v| v.as_str()),
            Some(txid.as_str())
        );
        assert_eq!(sent[0].get("amount_out_known"), Some(&Json::Bool(true)));
        assert!((1..=4).contains(&n), "{n} blocks read for one send");
        let (received, n) = reads("receive", 20);
        assert!(received.is_empty());
        assert!(n <= 2, "{n} blocks read to find nothing received");
        let (mined, n) = reads("mining", 20);
        assert_eq!(mined.len(), 20);
        assert!((19..=21).contains(&n), "{n} blocks read for 20 rewards");
        // The last row asked for is the send: its coins are far below, and
        // the blocks in between are left closed.
        let (all, n) = reads("all", 202);
        assert_eq!(
            all[201].get("txid").and_then(|v| v.as_str()),
            Some(txid.as_str())
        );
        assert_eq!(all[201].get("amount_out_known"), Some(&Json::Bool(true)));
        assert!(n <= 206, "{n} blocks read for 202 rows");
    }

    /// The note says how the history was read: through the index, or by a
    /// scan that reached genesis.
    #[test]
    fn the_history_note_says_how_it_was_read() {
        let (scan, _) = context_send_then_mine(3, false);
        let (indexed, _) = context_send_then_mine(3, true);
        let a = call_ok(&scan, "listtransactions", "{}");
        let b = call_ok(&indexed, "listtransactions", "{}");
        assert_eq!(a.get("note").and_then(|v| v.as_str()), Some(NOTE_FULL_SCAN));
        assert_eq!(
            b.get("note").and_then(|v| v.as_str()),
            Some(NOTE_FULL_INDEX)
        );
    }

    /// With the address index, the history covers the whole chain, says so,
    /// and gives the same rows as the scan.
    #[test]
    fn with_the_index_the_history_is_complete() {
        let (scan, _) = context_send_then_mine(30, false);
        let (indexed, txid) = context_send_then_mine(30, true);
        let a = call_ok(&scan, "listtransactions", r#"{"limit":500}"#);
        let b = call_ok(&indexed, "listtransactions", r#"{"limit":500}"#);
        assert_eq!(b.get("complete_history"), Some(&Json::Bool(true)));
        assert_eq!(
            b.get("scanned_from_height").and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(
            rows(&a),
            rows(&b),
            "the index changes the cost, not the answer"
        );
        let sends = call_ok(&indexed, "listtransactions", r#"{"kind":"send"}"#);
        assert_eq!(
            rows(&sends)[0].get("txid").and_then(|v| v.as_str()),
            Some(txid.as_str())
        );
    }

    /// A send shows in the history **before** it is in a block.
    ///
    /// That is the defect this test pins down. The history only read blocks:
    /// between the moment you press "Send" and the block that includes the
    /// transaction - two minutes on average, more if the network is busy - the
    /// payment appeared nowhere, while the balance had already dropped.
    /// Observed on a real node, by someone who thought their money was lost.
    #[test]
    fn a_send_appears_in_the_history_from_the_mempool() {
        let c = context_with_funds();
        let mut dest = Wallet::from_seed([0xcc; 32], NETWORK);
        let address = dest.new_address().to_string_bech32();

        // Nothing pending before the send: what follows really measures the
        // effect of the send, and not a row left lying around.
        let before = call_ok(&c, "listtransactions", r#"{"limit":5}"#);
        assert!(
            before
                .get("movements")
                .and_then(|v| v.as_array())
                .expect("movements")
                .iter()
                .all(|m| m.get("pending").is_none()),
            "no row may be pending before the send"
        );

        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{address}","units":100000}}"#),
        );
        let txid = sent
            .get("txid")
            .and_then(|v| v.as_str())
            .expect("txid")
            .to_string();
        assert_eq!(
            c.node.mempool_len(),
            1,
            "the transaction must be in the mempool"
        );

        let after = call_ok(&c, "listtransactions", r#"{"limit":5}"#);
        let movements = after
            .get("movements")
            .and_then(|v| v.as_array())
            .expect("movements");
        assert_eq!(
            movements
                .iter()
                .filter(|m| m.get("pending").is_some())
                .count(),
            1,
            "the send must add exactly one pending row"
        );

        // The most recent is at the top: it is the one people look for.
        let l = &movements[0];
        assert_eq!(l.get("txid").and_then(|v| v.as_str()), Some(txid.as_str()));
        assert_eq!(l.get("pending"), Some(&Json::Bool(true)));
        assert_eq!(
            l.get("confirmations").and_then(|v| v.as_u64()),
            Some(0),
            "nothing confirms it yet, and that must be said"
        );
        assert_eq!(
            l.get("height"),
            Some(&Json::Null),
            "no height as long as no block carries it: zero would be genesis"
        );
        assert_eq!(l.get("kind").and_then(|v| v.as_str()), Some("send"));
        // The committed amount is read from the UTXO set: the mempool does not
        // touch it, so the consumed coins are still there.
        assert_eq!(l.get("amount_out_known"), Some(&Json::Bool(true)));
        assert!(
            l.get("net_out")
                .and_then(|v| v.get("units"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                >= 100_000,
            "the outgoing amount must be announced, not left at zero"
        );
    }

    /// A pending transaction is not counted as confirmed.
    ///
    /// The reverse would be worse than the original silence: showing
    /// "confirmed" for something that can still be evicted from the mempool
    /// would get goods shipped against a payment that does not exist.
    #[test]
    fn the_mempool_does_not_pass_itself_off_as_a_block() {
        let c = context_with_funds();
        let mut dest = Wallet::from_seed([0xcd; 32], NETWORK);
        let address = dest.new_address().to_string_bech32();
        let _ = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{address}","units":100000}}"#),
        );
        let r = c.handle(r#"{"jsonrpc":"2.0","id":1,"method":"listtransactions"}"#);
        assert!(r.contains("\"pending\":true"));
        // Keys are serialized in alphabetical order, so `pending` and `kind`
        // are not adjacent: check each pending movement instead.
        let h = call_ok(&c, "listtransactions", "{}");
        let movements = h
            .get("movements")
            .and_then(|m| m.as_array())
            .expect("movements");
        for m in movements {
            if m.get("pending") == Some(&Json::Bool(true)) {
                assert_ne!(
                    m.get("kind").and_then(|k| k.as_str()),
                    Some("mining"),
                    "a coinbase never goes through the mempool"
                );
            }
        }
    }

    /// The address book is reported, and it does not claim to count the
    /// network.
    #[test]
    fn getnetworkhashrate_reports_the_address_book_without_claiming_to_count() {
        let c = context(false);
        let r = c.handle(r#"{"jsonrpc":"2.0","id":1,"method":"getnetworkhashrate"}"#);
        assert!(
            r.contains("\"address_book\""),
            "the address book must be reported: {r}"
        );
        // The name matters: "address book" says what it is - learned
        // addresses - where "machines" would have suggested a headcount of the
        // network.
        assert!(!r.contains("\"machines\":"));
    }

    /// The network is measured in work, and refuses to count miners.
    ///
    /// The temptation was to count the distinct miner key hashes. This test
    /// pins down the refusal: the response must contain no field that claims
    /// to count people or machines.
    #[test]
    fn getnetworkhashrate_measures_work_and_counts_nobody() {
        let c = context(false);
        let r = c.handle(r#"{"jsonrpc":"2.0","id":1,"method":"getnetworkhashrate"}"#);
        for expected in [
            "\"peers\"",
            "\"blocks_examined\"",
            "\"network_rate_milli\"",
            "\"total_work\"",
            "\"measurable\"",
        ] {
            assert!(r.contains(expected), "missing field: {expected} in {r}");
        }
        // We look for **keys**, not words: the note rightly uses the word
        // "miners" to say that they are not counted. A first draft of this
        // test looked for the bare substring and ran into its own
        // explanation.
        for forbidden in [
            "\"miners\":",
            "\"miner_count\":",
            "\"number_of_miners\":",
            "\"machines\":",
        ] {
            assert!(
                !r.contains(forbidden),
                "the response claims to count what cannot be counted: {forbidden}"
            );
        }
        // And it must say so, not merely refrain from it.
        assert!(
            r.contains("cannot be known"),
            "the response does not say why it does not count miners"
        );
    }

    /// Genesis is never the anchor of the measurement.
    ///
    /// Its timestamp is a protocol constant. Including it measured the
    /// distance between that constant and today: on a chain mined in nine
    /// seconds, the response announced "371.8 days".
    #[test]
    fn genesis_is_not_used_as_the_starting_point() {
        let g = genesis_block(NETWORK);
        let mut chain = Chain::new(NETWORK, g);
        // Three blocks mined now, very far from the genesis timestamp.
        let now = chain.tip().time + 10_000_000;
        for i in 0..3u64 {
            let t = now + i;
            let b = chain
                .mine_block(Hash256([7u8; 32]), SchemeId::LamportOts, &[], t, 5_000_000)
                .expect("mining");
            chain.connect(&b, t + 1).expect("connect");
        }
        let node = Arc::new(Node::new(NETWORK, chain));
        let c = RpcContext {
            on_change: None,
            scans: None,
            configured_bootstrap: 0,
            reachable: std::sync::atomic::AtomicBool::new(true),
            reachable_session: true,
            router_status: None,
            set_reachable: None,
            tor: None,
            #[cfg(feature = "mldsa")]
            channels: None,
            backup_checks: BackupChecks::default(),
            held: Default::default(),
            index: None,
            mining: None,
            node,
            wallet: None,
            network: NETWORK,
        };
        let r = c.handle(r#"{"jsonrpc":"2.0","id":1,"method":"getnetworkhashrate"}"#);
        // Three blocks one second apart: the measured span must stay small,
        // and not be worth the ten million seconds that separate them from
        // genesis.
        let d = r
            .find("\"seconds_examined\":")
            .map(|i| {
                r[i + "\"seconds_examined\":".len()..]
                    .split(&[',', '}'][..])
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .expect("field present");
        let seconds: u64 = d.trim().parse().expect("a number");
        assert!(
            seconds < 100,
            "genesis is still used as the anchor: {seconds} seconds measured"
        );
    }

    /// A chain of a single block does not produce an infinite rate.
    ///
    /// On genesis alone, the time span of the window is zero. Dividing by it
    /// would give a division by zero, or worse an enormous figure shown as a
    /// measurement.
    #[test]
    fn a_network_without_history_admits_it_measures_nothing() {
        let c = context(false);
        let r = c.handle(r#"{"jsonrpc":"2.0","id":1,"method":"getnetworkhashrate"}"#);
        assert!(r.contains(r#""measurable":false"#), "{r}");
        assert!(r.contains(r#""network_rate_milli":"0""#), "{r}");
    }

    #[test]
    fn block_work_saturates_instead_of_overflowing() {
        // Work that does not fit in 128 bits must return the cap, and not
        // zero: a zero would read as "the network has stopped".
        let huge = crate::uint::U256::from_be_bytes(&[0xff; 32]);
        assert_eq!(work_to_u128(huge), u128::MAX);
        assert_eq!(work_to_u128(crate::uint::U256::ZERO), 0);
    }

    #[test]
    fn getpow_exposes_the_asymmetry_between_node_and_miner() {
        let c = context(false);
        let r = call_ok(&c, "getpow", "{}");
        let node = r
            .get("node_memory_bytes")
            .and_then(|v| v.as_u64())
            .expect("node_memory_bytes");
        let miner = r
            .get("miner_memory_bytes")
            .and_then(|v| v.as_u64())
            .expect("miner_memory_bytes");

        // This test used to assert `node == 0`. Phase 6 showed that this
        // free ride was precisely what made the proof of work bypassable: a
        // table element was recomputed for the price of one hash. The
        // asymmetry remains, it is simply no longer infinite.
        assert!(node > 0, "a node now holds the cache");
        assert!(miner > node, "and a miner holds much more");
        assert_eq!(
            miner / node,
            u64::from(POW_CACHE_RATIO),
            "the ratio between the two levels is a consensus constant"
        );
    }

    #[test]
    fn a_batch_of_requests_is_handled() {
        let c = context(false);
        let body = r#"[{"jsonrpc":"2.0","id":1,"method":"getinfo"},
                        {"jsonrpc":"2.0","id":2,"method":"getsupply"}]"#;
        let r = jparse(&c.handle(body)).expect("response");
        let v = r.as_array().expect("an array of responses");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].get("id").and_then(|x| x.as_u64()), Some(1));
        assert_eq!(v[1].get("id").and_then(|x| x.as_u64()), Some(2));
    }

    #[test]
    fn listmethods_documents_the_api() {
        let c = context(false);
        let r = call_ok(&c, "listmethods", "{}");
        let v = r.as_array().expect("array");
        assert!(v.len() >= 10);
        assert!(v
            .iter()
            .all(|m| m.get("name").is_some() && m.get("description").is_some()));
    }

    #[test]
    fn an_unknown_transaction_is_reported() {
        let c = context(false);
        let r = call(&c, "gettransaction", r#"{"txid":"00"}"#);
        assert!(r.get("error").is_some());
    }

    #[test]
    fn getemission_follows_the_curve() {
        let c = context(false);
        let r = call_ok(&c, "getemission", r#"{"height":1051200}"#);
        assert_eq!(r.get("approx_year").and_then(|v| v.as_u64()), Some(4));
        let cumulative = r
            .get("cumulative_issued")
            .and_then(|m| m.get("units"))
            .and_then(|v| v.as_u64())
            .unwrap();
        assert!(cumulative <= MAX_SUPPLY, "the cap must never be exceeded");
        // Thousandths of the cap, the figure the name says.
        let permille = r.get("permille_of_cap").and_then(|v| v.as_u64()).unwrap();
        assert_eq!(
            permille,
            (u128::from(cumulative) * 1_000 / u128::from(MAX_SUPPLY)) as u64
        );
        assert!(permille <= 1_000);
        let late = call_ok(&c, "getemission", r#"{"height":100000000}"#);
        let p = late
            .get("permille_of_cap")
            .and_then(|v| v.as_u64())
            .unwrap();
        assert!((990..=1_000).contains(&p), "{p}");
    }

    /// Search recognizes a height.
    #[test]
    fn search_recognizes_a_height() {
        let c = context(false);
        let r = call_ok(&c, "search", r#"{"q":"0"}"#);
        assert_eq!(r.get("kind").and_then(|v| v.as_str()), Some("block"));
        assert_eq!(r.get("value").and_then(|v| v.as_str()), Some("0"));
    }

    /// A height above the tip is refused, and says so.
    #[test]
    fn search_refuses_a_missing_height() {
        let c = context(false);
        let r = call(&c, "search", r#"{"q":"999999"}"#);
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_NOT_FOUND)
        );
    }

    /// Search recognizes a block id.
    #[test]
    fn search_recognizes_a_block_id() {
        let c = context(false);
        let id = c
            .node
            .with_chain(|ch| ch.block_at(0).unwrap().header.block_id());
        let r = call_ok(&c, "search", &format!(r#"{{"q":"{}"}}"#, id.to_hex()));
        assert_eq!(r.get("kind").and_then(|v| v.as_str()), Some("block-id"));
    }

    /// Search recognizes an address, and refuses one from another network.
    ///
    /// An address carries its own checksum **and** its network. Letting a
    /// mainnet address through on a test node would look for one chain in
    /// another: the answer would be "nothing found", which is true and
    /// thoroughly misleading.
    #[test]
    fn search_recognizes_an_address_and_refuses_another_network() {
        let c = context(true);
        let a = {
            let mut w = c.wallet.as_ref().unwrap().lock().unwrap();
            w.new_address()
        };
        let r = call_ok(
            &c,
            "search",
            &format!(r#"{{"q":"{}"}}"#, a.to_string_bech32()),
        );
        assert_eq!(r.get("kind").and_then(|v| v.as_str()), Some("address"));

        let foreign = crate::address::Address {
            network: Network::Mainnet,
            scheme: a.scheme,
            hash: a.hash,
        };
        let r = call(
            &c,
            "search",
            &format!(r#"{{"q":"{}"}}"#, foreign.to_string_bech32()),
        );
        assert!(
            r.get("error").is_some(),
            "an address from another network was accepted"
        );
    }

    /// Input that is nothing at all is refused without any work.
    #[test]
    fn search_refuses_what_is_nothing() {
        let c = context(false);
        for q in ["hello", "", "0x1234", &"a".repeat(300)] {
            let r = call(&c, "search", &format!(r#"{{"q":"{q}"}}"#));
            assert!(r.get("error").is_some(), "wrongly accepted: {q}");
        }
    }

    fn kind_and_value(r: &Json) -> (String, String) {
        (
            r.get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            r.get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        )
    }

    /// What people paste, not what the node prints: an address selected by
    /// hand in its groups of eight, in capitals, over two lines. All found in
    /// 0.4.1's audit as "nothing works".
    #[test]
    fn search_accepts_an_address_as_people_paste_it() {
        let c = context(true);
        let a = {
            let mut w = c.wallet.as_ref().unwrap().lock().unwrap();
            w.new_address()
        }
        .to_string_bech32();
        let grouped: Vec<String> = a
            .as_bytes()
            .chunks(8)
            .map(|g| String::from_utf8(g.to_vec()).unwrap())
            .collect();
        for pasted in [
            grouped.join(" "),
            grouped.join("\\n"),
            format!("  {}  ", a.to_uppercase()),
            grouped.join("\\u00a0"),
        ] {
            let r = call_ok(&c, "search", &format!(r#"{{"q":"{pasted}"}}"#));
            assert_eq!(
                kind_and_value(&r),
                ("address".into(), a.clone()),
                "{pasted}"
            );
        }
        // One character changed: the checksum says so, in words.
        let last = a.chars().last().unwrap();
        let wrong = format!(
            "{}{}",
            &a[..a.len() - 1],
            if last == 'q' { 'p' } else { 'q' }
        );
        let r = call(&c, "search", &format!(r#"{{"q":"{wrong}"}}"#));
        let m = r
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(m.contains("does not check out"), "{m}");
    }

    /// Amounts as written in French, with the unit, with separators.
    #[test]
    fn search_accepts_amounts_as_people_write_them() {
        let c = context(false);
        for (q, expected) in [
            ("1,5", "1.50000000"),
            ("1.5 Q21", "1.50000000"),
            ("2 q21", "2.00000000"),
            ("1 000,5", "1000.50000000"),
            ("1,000.5", "1000.50000000"),
            ("1.000,5", "1000.50000000"),
            ("1.000.000,5", "1000000.50000000"),
            ("0,12345678", "0.12345678"),
        ] {
            let r = call_ok(&c, "search", &format!(r#"{{"q":"{q}"}}"#));
            assert_eq!(
                kind_and_value(&r),
                ("amount".into(), expected.into()),
                "{q}"
            );
        }
        // A bare integer stays a height, and the refusal says how to write an
        // amount.
        let r = call(&c, "search", r#"{"q":"999999"}"#);
        let m = r
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(m.contains("For an amount, write 999999.0"), "{m}");
        // Badly grouped: not an amount (campaign 10, round 5).
        for q in ["1.5,000", "0.5,1"] {
            assert_eq!(amount_candidate(q), None, "{q}");
        }
        // Round 6 (`regul`): too many decimals is said so, anything else is
        // no amount.
        let message = |q: &str| {
            call(&c, "search", &format!(r#"{{"q":"{q}"}}"#))
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        assert!(message("1.123456789").contains("at most 8 decimals"));
        assert!(message("12,34,5").starts_with("not recognized"));
    }

    /// The beginning of an identifier, as lists show it, leads to it.
    #[test]
    fn search_completes_a_truncated_identifier() {
        let c = context(false);
        let id = c
            .node
            .with_chain(|ch| ch.block_at(0).unwrap().header.block_id())
            .to_hex();
        for q in [format!("{}…", &id[..16]), id[..8].to_uppercase()] {
            let r = call_ok(&c, "search", &format!(r#"{{"q":"{q}"}}"#));
            assert_eq!(kind_and_value(&r), ("block-id".into(), id.clone()), "{q}");
        }
        // Too short to mean anything: refused, not guessed.
        let r = call(&c, "search", &format!(r#"{{"q":"{}"}}"#, &id[..7]));
        assert!(r.get("error").is_some());
        // Nothing starts with it: said, with the count.
        let other = if id.starts_with('f') {
            "eeeeeeeeee"
        } else {
            "ffffffffff"
        };
        let r = call(&c, "search", &format!(r#"{{"q":"{other}"}}"#));
        let m = r
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            m.starts_with("incomplete identifier: 10 characters out of 64"),
            "{m}"
        );
    }

    #[test]
    fn search_helpers() {
        assert_eq!(compact_search(" ab cd\n\u{a0}ef\u{200b}… "), "abcdef");
        assert_eq!(compact_search("abcdef..."), "abcdef");
        assert_eq!(amount_candidate("12"), None, "an integer is a height");
        assert_eq!(amount_candidate("12q21").as_deref(), Some("12"));
        assert_eq!(amount_candidate("0,5").as_deref(), Some("0.5"));
        assert_eq!(amount_candidate("1'000.25").as_deref(), Some("1000.25"));
        assert_eq!(amount_candidate("q21"), None);
        assert_eq!(amount_candidate("abc.5"), None);
        let h = Hash256::from_hex(&format!("ab{}", "0".repeat(62))).unwrap();
        assert!(hex_starts_with(&h, "ab00"));
        assert!(!hex_starts_with(&h, "ab01"));
        assert!(!hex_starts_with(&h, &"0".repeat(65)));
    }

    /// Any address at all has a balance and a history, without belonging to
    /// the wallet.
    ///
    /// That is what separates an explorer from a wallet: it answers for
    /// addresses that are not its own.
    #[test]
    fn getaddress_answers_for_any_address() {
        let c = context(true);
        let a = {
            let mut w = c.wallet.as_ref().unwrap().lock().unwrap();
            w.new_address()
        };
        let r = call_ok(
            &c,
            "getaddress",
            &format!(r#"{{"address":"{}"}}"#, a.to_string_bech32()),
        );
        assert_eq!(
            r.get("balance")
                .and_then(|m| m.get("units"))
                .and_then(|v| v.as_u64()),
            Some(0)
        );
        // Without an index, the response must admit it.
        assert_eq!(r.get("via_index"), Some(&Json::Bool(false)));
        assert!(r
            .get("note")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("Bounded"));
    }

    /// Red-team campaign 6, round 4: an output of another scheme on one of
    /// the wallet's key hashes — anyone can make one from the address, and no
    /// key can ever spend it — shows neither as received in the wallet's
    /// activity nor in the explorer's balance of the real address.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_coin_of_another_scheme_is_not_shown_as_received() {
        let c = context_with_funds();
        let a = c.wallet.as_ref().unwrap().lock().unwrap().new_address();
        let foreign = if a.scheme == SchemeId::MlDsa65 {
            SchemeId::MlDsa87
        } else {
            SchemeId::MlDsa65
        };
        let before = call_ok(
            &c,
            "getaddress",
            &format!(r#"{{"address":"{}"}}"#, a.to_string_bech32()),
        );
        let history = |c: &RpcContext| call_ok(c, "listtransactions", r#"{"limit":1000}"#).encode();
        let activity_before = history(&c);
        c.node.with_chain(|chain| {
            let t = crate::chain::GENESIS_TIME + (chain.height() + 1) * TARGET_BLOCK_SECS;
            let b = chain
                .mine_block(a.hash, foreign, &[], t, 5_000_000)
                .expect("mining");
            chain.connect(&b, t + 1).expect("connect");
        });
        let after = call_ok(
            &c,
            "getaddress",
            &format!(r#"{{"address":"{}"}}"#, a.to_string_bech32()),
        );
        assert_eq!(after.get("balance"), before.get("balance"));
        assert_eq!(after.get("unspent_outputs"), before.get("unspent_outputs"));
        assert_eq!(after.get("total_movements"), before.get("total_movements"));
        // The activity gains no line: the coin is not the wallet's.
        let activity_after = history(&c);
        assert_eq!(
            activity_after.matches("\"txid\"").count(),
            activity_before.matches("\"txid\"").count()
        );
    }

    /// An unreadable address does not make the node work.
    #[test]
    fn getaddress_refuses_an_unreadable_address() {
        let c = context(false);
        let r = call(&c, "getaddress", r#"{"address":"tq21notarealaddress"}"#);
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_PARAMS)
        );
    }

    /// "Stop" is not a read method.
    ///
    /// A public node gladly answers whoever asks for its height; it must not
    /// shut down because someone asks it to. The method therefore goes through
    /// the same check as the ones that move funds.
    #[test]
    fn stop_is_refused_to_a_node_without_a_wallet() {
        let _v = crate::shutdown::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::shutdown::shutdown_done();
        let c = context(false);
        let r = call(&c, "stop", "{}");
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_WALLET_DISABLED)
        );
        assert!(
            !crate::shutdown::requested(),
            "a node without a wallet raised the shutdown flag anyway"
        );
    }

    /// In wallet mode, the button raises the same flag as Ctrl-C.
    ///
    /// That is all it does: the main loop sees it on the next turn and does
    /// the work - mempool, state snapshot, address book, wallet - in a normal
    /// context. Nothing is written from the response to a request.
    #[test]
    fn stop_raises_the_flag_in_wallet_mode() {
        let _v = crate::shutdown::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::shutdown::shutdown_done();
        let c = context(true);
        let r = call_ok(&c, "stop", "{}");
        assert_eq!(r.get("shutdown"), Some(&Json::Bool(true)));
        assert!(
            crate::shutdown::requested(),
            "the shutdown flag is not raised"
        );
        // The flag is global to the process: leaving it raised would make any
        // loop that checks it afterward exit.
        crate::shutdown::shutdown_done();
    }

    /// Campaign 14, RT1-1: no answer reads blocks under one hold of the
    /// chain's lock. Completing an identifier without an index read the whole
    /// window inside `with_chain`, uncharged and outside every read budget;
    /// it goes through `BlockReads` now, as `getamount`, `gettransaction` and
    /// `getaddress` already did.
    #[test]
    fn completing_an_identifier_reads_no_block_under_one_lock_hold() {
        let src = include_str!("rpc.rs");
        let body = &src[src.find("    fn complete_identifier(").unwrap()..];
        let body = &body[..body.find("\n    }\n").unwrap()];
        assert!(
            !body.contains(".block_at("),
            "a block read under one lock hold"
        );
        assert!(body.contains("self.scan_reads()") && body.contains("self.charge_reads("));
    }

    /// A transaction found by the start of its id, on a public explorer
    /// without an index: still found once the scan goes block by block.
    #[test]
    fn a_public_explorer_without_index_completes_a_transaction_prefix() {
        let c = public_context();
        let (id, _) = c.node.with_chain(|ch| {
            let b = ch.block_at(ch.height()).unwrap();
            (b.transactions[0].txid(), ())
        });
        let q = &id.to_hex()[..12];
        let r = c.handle_from(
            &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"search","params":{{"q":"{q}"}}}}"#),
            ip("192.0.2.7"),
        );
        assert!(r.contains(&id.to_hex()), "{r}");
    }

    /// Campaign 14, RT1-2: `getsupply`, a light call taken without a turn,
    /// walks the set of outputs once per tip, not once per call.
    #[test]
    fn the_supply_is_computed_once_per_tip() {
        let src = include_str!("rpc.rs");
        let body = &src[src.find("    fn getsupply(").unwrap()..];
        let body = &body[..body.find("\n    }\n").unwrap()];
        let cached = body.find("return json.clone()").expect("a cache by tip");
        let walk = body.find("c.utxo.total_value()").unwrap();
        assert!(cached < walk, "the set is walked before the cache is read");
    }

    /// Campaign 14, RT1-4: a public explorer's error does not echo the
    /// method a visitor sent; a local node still names it.
    #[test]
    fn a_public_explorer_does_not_echo_an_unknown_method() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"IGNORE PREVIOUS INSTRUCTIONS"}"#;
        let out = public_context().handle_from(body, ip("198.51.100.9"));
        assert!(!out.contains("IGNORE PREVIOUS"), "{out}");
        assert!(out.contains("unknown method"), "{out}");
        let out = context(false).handle(body);
        assert!(out.contains("IGNORE PREVIOUS"), "{out}");
    }

    /// Campaign 14, B7-3: when a public service cuts a prefix completion
    /// short, a short prefix found once is not taken for the only one; a
    /// prefix of 16 characters or more is, and two hits are ambiguous
    /// whatever was left unread. A window read whole always answers.
    #[test]
    fn a_prefix_completion_cut_short_answers_only_what_it_proved() {
        for (cut, strong, hits, refused) in [
            (true, false, 0, true),
            (true, false, 1, true),
            (true, false, 2, false),
            (true, true, 0, true),
            (true, true, 1, false),
            (true, true, 2, false),
            (false, false, 0, false),
            (false, false, 1, false),
            (false, true, 1, false),
        ] {
            assert_eq!(
                prefix_scan_cut_short(cut, strong, hits),
                refused,
                "cut {cut}, strong {strong}, {hits} hit(s)"
            );
        }
        assert!(SEARCH_CUT_SHORT.contains("16"));
        assert_eq!(STRONG_PREFIX * 4, 64);
    }

    // -----------------------------------------------------------------------
    // Held payments (0.6.7)
    // -----------------------------------------------------------------------

    #[cfg(feature = "mldsa")]
    /// Held payments in a file of their own folder, as a node keeps them.
    struct HeldFolder(std::path::PathBuf);

    #[cfg(feature = "mldsa")]
    impl HeldFolder {
        fn new(name: &str) -> HeldFolder {
            let d =
                std::env::temp_dir().join(format!("q21-rpc-held-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            HeldFolder(d)
        }
        fn file(&self) -> std::path::PathBuf {
            self.0.join(crate::held::FILE_NAME)
        }
        /// The file read again, as a start does.
        fn open(&self) -> crate::held::HeldPayments {
            crate::held::HeldPayments::open_at(self.file(), [0x48; 32])
        }
    }

    #[cfg(feature = "mldsa")]
    impl Drop for HeldFolder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(feature = "mldsa")]
    /// One pass over the held payments, as the node's loop makes it: under
    /// the lock of the tests that raise the shutdown flag, as a send.
    fn tick(c: &RpcContext) {
        let _v = crate::shutdown::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.held_tick();
    }

    #[cfg(feature = "mldsa")]
    /// The request identifier of dialog `k`.
    fn request(k: u8) -> String {
        format!("{k:02x}").repeat(16)
    }

    #[cfg(feature = "mldsa")]
    /// Holds `units` to `to`, at most `max_fee` of fee, for dialog `k`.
    fn hold(c: &RpcContext, to: &str, units: u64, max_fee: u64, k: u8) -> Json {
        call(
            c,
            "holdpayment",
            &format!(
                r#"{{"address":"{to}","units":{units},"max_fee":{max_fee},"request_id":"{}","accept":true}}"#,
                request(k)
            ),
        )
    }

    #[cfg(feature = "mldsa")]
    /// The identifier a hold answered.
    fn held_id(r: &Json) -> crate::held::HeldId {
        r.get("result")
            .and_then(|v| v.get("id"))
            .and_then(|v| v.as_str())
            .and_then(crate::held::parse_id)
            .unwrap_or_else(|| panic!("not held: {}", r.encode()))
    }

    #[cfg(feature = "mldsa")]
    /// Payment `id` as `listheldpayments` lists it.
    fn listed(c: &RpcContext, id: &crate::held::HeldId) -> Option<Json> {
        let hex = crate::held::id_hex(id);
        call_ok(c, "listheldpayments", "{}")
            .get("payments")
            .and_then(|v| v.as_array())
            .expect("payments")
            .iter()
            .find(|p| p.get("id").and_then(|v| v.as_str()) == Some(hex.as_str()))
            .cloned()
    }

    #[cfg(feature = "mldsa")]
    fn state_of(c: &RpcContext, id: &crate::held::HeldId) -> String {
        listed(c, id)
            .and_then(|p| p.get("state").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_default()
    }

    #[cfg(feature = "mldsa")]
    /// The transactions in the pool, and in the blocks from height `from`,
    /// that pay `to`.
    fn paying(c: &RpcContext, to: &Address, from: u64) -> Vec<Hash256> {
        c.node.with_chain_and_mempool(|ch, m| {
            let pays = |t: &Transaction| t.outputs.iter().any(|o| o.pubkey_hash == to.hash);
            let mut found: Vec<Hash256> = m
                .ordered_transactions()
                .iter()
                .filter(|t| pays(t))
                .map(|t| t.txid())
                .collect();
            for h in from..=ch.height() {
                if let Some(b) = ch.block_at(h) {
                    found.extend(b.transactions.iter().filter(|t| pays(t)).map(|t| t.txid()));
                }
            }
            found
        })
    }

    #[cfg(feature = "mldsa")]
    /// The fee a pending transaction pays, read from the confirmed coins it
    /// spends.
    fn pool_fee(c: &RpcContext, txid: &Hash256) -> (u64, u64) {
        c.node.with_chain_and_mempool(|ch, m| {
            let tx = m.get(txid).expect("pending").clone();
            let inputs: u64 = tx
                .inputs
                .iter()
                .map(|i| {
                    ch.utxo
                        .lookup(&i.prev_out)
                        .expect("confirmed coin")
                        .output
                        .value
                        .units()
                })
                .sum();
            let outputs: u64 = tx.outputs.iter().map(|o| o.value.units()).sum();
            (inputs - outputs, tx.weight(WITNESS_DISCOUNT))
        })
    }

    #[cfg(feature = "mldsa")]
    /// The payment held as `id`, as the store has it.
    fn record(c: &RpcContext, id: &crate::held::HeldId) -> crate::held::HeldPayment {
        c.held.get(id).expect("held")
    }

    /// What the wallet holds back or has signed with: a pass that leaves
    /// nothing behind leaves these as they were.
    #[cfg(feature = "mldsa")]
    fn wallet_marks(c: &RpcContext) -> (u32, usize, usize) {
        let g = c.wallet.as_ref().unwrap().lock().unwrap();
        (
            g.next_index(),
            g.reserved_indices().len(),
            g.consumed_indices().len(),
        )
    }

    /// The preview checks and proposes, and leaves nothing behind: no file,
    /// no payment listed, nothing set aside, no coin reserved, no address
    /// derived, nothing in the pool.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_hold_preview_writes_nothing_and_reserves_nothing() {
        let folder = HeldFolder::new("preview");
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..context_with_coins(crate::sig::SchemeId::MlDsa87, 3)
        };
        let to = Wallet::from_seed([0x30; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let before = wallet_marks(&c);
        for params in [
            format!(r#"{{"address":"{to}","units":250000,"preview":true}}"#),
            format!(
                r#"{{"destinations":[{{"address":"{to}","units":250000}}],"priority":"fast","preview":true}}"#
            ),
        ] {
            let r = call_ok(&c, "holdpayment", &params);
            assert_eq!(r.get("preview"), Some(&Json::Bool(true)));
            assert_eq!(units_of(&r, "total"), 250_000);
            let read = r
                .get("destinations")
                .and_then(|v| v.as_array())
                .expect("destinations");
            assert_eq!(read.len(), 1);
            assert_eq!(
                read[0].get("address").and_then(|v| v.as_str()),
                Some(to.as_str())
            );
            assert_eq!(read[0].get("units").and_then(|v| v.as_u64()), Some(250_000));
            assert_eq!(r.get("deadline_hours").and_then(|v| v.as_u64()), Some(24));
            // The fee at the cap for the transaction a send would build: one
            // input, two outputs.
            let scheme = crate::sig::SchemeId::MlDsa87;
            let witness = (scheme.pubkey_len() + scheme.sig_len()) as u64;
            let weight = (8 + 48 + 2 * 41) * WITNESS_DISCOUNT + witness + 2 * WEIGHT_PER_OUTPUT;
            assert_eq!(
                units_of(&r, "max_fee_suggested"),
                fee_at_rate(weight, crate::mempool::MAX_AUTOMATIC_FEE_RATE),
                "{}",
                r.encode()
            );
        }
        assert!(!folder.file().exists(), "a preview wrote the file");
        assert!(call_ok(&c, "listheldpayments", "{}")
            .get("payments")
            .and_then(|v| v.as_array())
            .unwrap()
            .is_empty());
        assert_eq!(units_of(&call_ok(&c, "getbalance", "{}"), "held"), 0);
        assert_eq!(wallet_marks(&c), before, "reserved, derived or signed");
        assert_eq!(c.node.mempool_len(), 0);
    }

    /// The holder's yes is `accept: true` itself, with a maximum fee and a
    /// request identifier of 16 to 64 hexadecimal characters; anything else
    /// holds nothing. The same request twice, two windows or a double click,
    /// holds one payment.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_hold_needs_the_yes_and_holds_once_per_dialog() {
        let folder = HeldFolder::new("yes");
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..context_with_coins(crate::sig::SchemeId::MlDsa87, 3)
        };
        let to = Wallet::from_seed([0x31; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let rid = request(1);
        let base = format!(r#""address":"{to}","units":150000"#);
        for (extra, words) in [
            (
                format!(r#""max_fee":20000,"request_id":"{rid}""#),
                "'accept'",
            ),
            (
                format!(r#""max_fee":20000,"request_id":"{rid}","accept":false"#),
                "'accept'",
            ),
            (
                format!(r#""max_fee":20000,"request_id":"{rid}","accept":"true""#),
                "'accept'",
            ),
            (
                format!(r#""max_fee":20000,"request_id":"{rid}","accept":1"#),
                "'accept'",
            ),
            (
                format!(r#""request_id":"{rid}","accept":true"#),
                "'max_fee'",
            ),
            (
                format!(r#""max_fee":999,"request_id":"{rid}","accept":true"#),
                "'max_fee'",
            ),
            (
                r#""max_fee":20000,"accept":true"#.to_string(),
                "'request_id'",
            ),
            (
                r#""max_fee":20000,"request_id":"0123456789abcde","accept":true"#.to_string(),
                "'request_id'",
            ),
            (
                format!(
                    r#""max_fee":20000,"request_id":"{}","accept":true"#,
                    "a".repeat(65)
                ),
                "'request_id'",
            ),
            (
                format!(
                    r#""max_fee":20000,"request_id":"{}","accept":true"#,
                    "g".repeat(20)
                ),
                "'request_id'",
            ),
            (
                format!(
                    r#""max_fee":20000,"request_id":"{rid}","accept":true,"destinations":[{{"address":"{to}","units":150000}}]"#
                ),
                "not both",
            ),
        ] {
            let r = call(&c, "holdpayment", &format!("{{{base},{extra}}}"));
            assert!(error_text(&r).contains(words), "{extra}: {}", r.encode());
        }
        assert!(!folder.file().exists(), "something was held");

        let first = hold(&c, &to, 150_000, 20_000, 1);
        let id = held_id(&first);
        let answer = first.get("result").unwrap();
        assert_eq!(
            answer.get("state").and_then(|v| v.as_str()),
            Some("waiting")
        );
        assert_eq!(units_of(answer, "max_fee"), 20_000);
        assert_eq!(units_of(answer, "total"), 150_000);
        assert_eq!(units_of(answer, "set_aside"), 170_000);
        let deadline = answer.get("deadline").and_then(|v| v.as_u64()).unwrap();
        assert_eq!(
            deadline,
            record(&c, &id).created + crate::held::HOLD_SECONDS
        );
        // Two windows, a double click: the same dialog answers the same
        // payment, whatever it sends again.
        for units in [150_000u64, 990_000] {
            let again = hold(&c, &to, units, 20_000, 1);
            assert_eq!(held_id(&again), id);
        }
        assert_eq!(c.held.list().len(), 1);
        assert_eq!(folder.open().list().len(), 1, "on disk once");
        // Another dialog, another payment.
        assert_ne!(held_id(&hold(&c, &to, 150_000, 20_000, 2)), id);
        assert_eq!(folder.open().list().len(), 2);
        assert_eq!(c.node.mempool_len(), 0, "nothing sent");
    }

    /// What a send refuses whatever the pool still refuses when holding:
    /// a bad address, an amount of zero or below the minimum, funds the
    /// wallet lacks, counting what other held payments set aside.
    #[cfg(feature = "mldsa")]
    #[test]
    fn real_refusals_still_refuse_at_hold_time() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x32; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let testnet = Wallet::from_seed([0x32; 32], Network::Testnet)
            .new_address()
            .to_string_bech32();
        let spendable = units_of(&call_ok(&c, "getbalance", "{}"), "spendable");
        let cases = [
            (
                "rq21notanaddress".to_string(),
                150_000u64,
                "invalid address",
            ),
            (testnet, 150_000, "invalid address"),
            (to.clone(), 0, "zero amount"),
            (to.clone(), MIN_OUTPUT_VALUE - 1, "too small"),
            (to.clone(), spendable, "insufficient funds"),
            (to.clone(), spendable * 10, "insufficient funds"),
        ];
        for (k, (address, units, words)) in cases.iter().enumerate() {
            for extra in [
                r#","preview":true"#.to_string(),
                format!(
                    r#","max_fee":20000,"request_id":"{}","accept":true"#,
                    request(k as u8 + 10)
                ),
            ] {
                let r = call(
                    &c,
                    "holdpayment",
                    &format!(r#"{{"address":"{address}","units":{units}{extra}}}"#),
                );
                assert!(error_text(&r).contains(words), "{units}: {}", r.encode());
            }
        }
        assert!(c.held.list().is_empty());
        // Half the wallet held: a second half, beside it, is refused, saying
        // what is set aside.
        let half = spendable / 2;
        let first = hold(&c, &to, half, 20_000, 1);
        held_id(&first);
        for extra in [
            r#","preview":true"#.to_string(),
            format!(
                r#","max_fee":20000,"request_id":"{}","accept":true"#,
                request(2)
            ),
        ] {
            let r = call(
                &c,
                "holdpayment",
                &format!(r#"{{"address":"{to}","units":{half}{extra}}}"#),
            );
            let text = error_text(&r);
            assert!(
                text.contains("set aside for payments waiting to leave")
                    && text.contains(&Amount::from_units(half + 20_000).to_string()),
                "{}",
                r.encode()
            );
        }
        assert_eq!(c.held.list().len(), 1);
    }

    /// An amount that needs more coins than one transaction carries is
    /// refused when held, as a send refuses it.
    #[cfg(feature = "mldsa")]
    #[test]
    fn too_many_coins_still_refuses_at_hold_time() {
        let c = context_with_coins(crate::sig::SchemeId::LamportOts, 75);
        let to = Wallet::from_seed([0x33; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let (mut values, max) = {
            let g = c.wallet.as_ref().unwrap().lock().unwrap();
            let values: Vec<u64> = c.node.with_chain(|ch| {
                g.spendable(&ch.utxo, ch.height())
                    .iter()
                    .map(|(_, o, _)| o.value.units())
                    .collect()
            });
            (values, g.max_inputs())
        };
        assert!(
            values.len() > max + 1,
            "{} coins, {max} at most",
            values.len()
        );
        values.sort_unstable_by(|a, b| b.cmp(a));
        let units: u64 = values[..=max].iter().sum();
        for extra in [
            r#","preview":true"#.to_string(),
            format!(
                r#","max_fee":5000000,"request_id":"{}","accept":true"#,
                request(1)
            ),
        ] {
            let r = call(
                &c,
                "holdpayment",
                &format!(r#"{{"address":"{to}","units":{units}{extra}}}"#),
            );
            assert!(
                error_text(&r).contains("more coins than one transaction can carry"),
                "{}",
                r.encode()
            );
        }
        assert!(c.held.list().is_empty());
    }

    /// A held payment sets its total and its maximum fee aside: `getbalance`
    /// says it in `held`, every field it had keeps its value, and every
    /// other spend must leave it untouched; the exact figures refuse it too.
    #[cfg(feature = "mldsa")]
    #[test]
    fn what_a_held_payment_sets_aside_stays_untouched() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x34; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let before = call_ok(&c, "getbalance", "{}");
        assert_eq!(units_of(&before, "held"), 0);
        let spendable = units_of(&before, "spendable");
        let amount = spendable / 2;
        let max_fee = 30_000;
        let id = held_id(&hold(&c, &to, amount, max_fee, 1));
        let held = amount + max_fee;
        let after = call_ok(&c, "getbalance", "{}");
        assert_eq!(units_of(&after, "held"), held);
        // Every other field as it was: `spendable` keeps its meaning.
        let strip = |j: &Json| {
            let mut j = j.clone();
            if let Json::Object(fields) = &mut j {
                fields.remove("held");
            }
            j.encode()
        };
        assert_eq!(strip(&after), strip(&before));
        // What would eat into it is refused before anything is reserved.
        let marks = wallet_marks(&c);
        let too_much = spendable - held;
        for (method, params) in [
            (
                "sendtoaddress",
                format!(r#"{{"address":"{to}","units":{too_much}}}"#),
            ),
            (
                "sendmany",
                format!(r#"{{"destinations":[{{"address":"{to}","units":{too_much}}}]}}"#),
            ),
            (
                "sendtoaddress",
                format!(r#"{{"address":"{to}","units":{too_much},"fee":2000}}"#),
            ),
            (
                "preparesend",
                format!(r#"{{"address":"{to}","units":{too_much}}}"#),
            ),
        ] {
            let r = call(&c, method, &params);
            let text = error_text(&r);
            assert!(
                text.contains("set aside for payments waiting to leave")
                    && text.contains(&Amount::from_units(held).to_string())
                    && text.contains(&Amount::from_units(spendable - held).to_string()),
                "{method}: {}",
                r.encode()
            );
        }
        assert_eq!(wallet_marks(&c), marks, "something was reserved");
        assert_eq!(c.node.mempool_len(), 0);
        // What leaves it whole goes.
        let fine = spendable - held - 100_000;
        call_ok(
            &c,
            "preparesend",
            &format!(r#"{{"address":"{to}","units":{fine}}}"#),
        );
        call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":{fine}}}"#),
        );
        assert_eq!(c.node.mempool_len(), 1);
        // Canceled, it sets nothing aside any more.
        call_ok(
            &c,
            "cancelheldpayment",
            &format!(r#"{{"id":"{}"}}"#, crate::held::id_hex(&id)),
        );
        let balance = call_ok(&c, "getbalance", "{}");
        assert_eq!(units_of(&balance, "held"), 0);
        let rest = units_of(&balance, "spendable") - 100_000;
        call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":{rest}}}"#),
        );
    }

    /// A payment held behind a pool that asks more than its maximum waits,
    /// leaving nothing behind at each pass; once the pool lets it in within
    /// it, it leaves, at a fee never above it. A maximum below what the
    /// pool asks at its priority keeps it waiting too.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_held_payment_leaves_once_the_pool_lets_it_and_never_above_its_maximum() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 4);
        let mut other = Wallet::from_seed([0x35; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let preview = call_ok(
            &c,
            "holdpayment",
            &format!(r#"{{"address":"{to}","units":100000,"preview":true}}"#),
        );
        let max_fee = units_of(&preview, "max_fee_suggested");
        let id = held_id(&hold(&c, &to, 100_000, max_fee, 1));
        fill_pool(&c, 8, 23_000);
        let entry = c.node.with_mempool(|m| m.entry_fee_rate(8_000)).unwrap();
        assert!(entry > crate::mempool::MAX_AUTOMATIC_FEE_RATE, "{entry}");
        let marks = wallet_marks(&c);
        for _ in 0..3 {
            tick(&c);
            assert_eq!(state_of(&c, &id), "waiting");
            assert_eq!(c.node.mempool_len(), 8, "something got in");
            assert_eq!(wallet_marks(&c), marks, "a pass left something behind");
        }
        // The pool empties: it leaves, within its maximum.
        c.node.with_mempool(|m| *m = crate::mempool::Mempool::new());
        tick(&c);
        let p = record(&c, &id);
        let crate::held::HeldState::Sent { txid, .. } = p.state else {
            panic!("not sent: {:?}", p.state)
        };
        assert_eq!(paying(&c, &to_address, 0), vec![txid]);
        let (fee, _) = pool_fee(&c, &txid);
        assert!(fee <= max_fee, "{fee} above {max_fee}");
        let listed = listed(&c, &id).unwrap();
        assert_eq!(
            listed.get("txid").and_then(|v| v.as_str()),
            Some(txid.to_hex().as_str())
        );
        // Each recipient with its amount as integer units, as the page reads
        // it, and as Q21 text.
        let dest = &listed
            .get("destinations")
            .and_then(|v| v.as_array())
            .unwrap()[0];
        assert!(
            dest.get("units").and_then(|v| v.as_u64()).is_some(),
            "{}",
            dest.encode()
        );
        assert!(dest.get("amount").is_some());
        assert!(listed.get("finished_at").is_some());
        assert_eq!(units_of(&call_ok(&c, "getbalance", "{}"), "held"), 0);
        // Sent once: later passes change nothing.
        tick(&c);
        assert_eq!(paying(&c, &to_address, 0), vec![txid]);

        // A busy pool, within the cap, asks more at the normal priority than
        // the least maximum: it leaves just above the entry price instead,
        // within it (review M1).
        busy_pool(&c);
        let low = held_id(&hold(&c, &to, 100_000, DEFAULT_FEE, 2));
        tick(&c);
        let crate::held::HeldState::Sent { txid: low_txid, .. } = record(&c, &low).state else {
            panic!("not sent: {:?}", record(&c, &low).state)
        };
        let (fee, _) = pool_fee(&c, &low_txid);
        assert!(fee <= DEFAULT_FEE, "{fee} above {DEFAULT_FEE}");
        let mut both = paying(&c, &to_address, 0);
        both.sort();
        let mut want = vec![txid, low_txid];
        want.sort();
        assert_eq!(both, want);
    }

    /// Past the cap, a payment whose maximum allows it pays just above the
    /// pool's entry price for its own transaction, and gets in: never above
    /// its maximum.
    #[cfg(feature = "mldsa")]
    #[test]
    fn past_the_cap_a_held_payment_pays_the_entry_price_within_its_maximum() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x36; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        fill_pool(&c, 8, 23_000);
        let max_fee = 200_000;
        let id = held_id(&hold(&c, &to, 100_000, max_fee, 1));
        let scheme = crate::sig::SchemeId::MlDsa87;
        let size = 8 + 48 + 2 * 41 + scheme.pubkey_len() + scheme.sig_len();
        let entry = c.node.with_mempool(|m| m.entry_fee_rate(size)).unwrap();
        assert!(entry > crate::mempool::MAX_AUTOMATIC_FEE_RATE, "{entry}");
        tick(&c);
        let p = record(&c, &id);
        let crate::held::HeldState::Sent { txid, .. } = p.state else {
            panic!("not sent: {:?}", p.state)
        };
        let (fee, weight) = pool_fee(&c, &txid);
        assert!(fee <= max_fee, "{fee} above {max_fee}");
        assert!(
            fee * 1000 / weight > entry,
            "{fee} for {weight}, entry {entry}"
        );
        assert!(c.node.mempool_len() <= 8, "nothing made room");
        assert_eq!(paying(&c, &to_address, 0), vec![txid]);
    }

    /// Canceled while it waits, it says so, again at every call; while it
    /// leaves, the refusal says it is leaving; once sent, the refusal names
    /// its transaction. An unknown or unreadable identifier is refused.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_held_payment_is_canceled_while_it_waits_never_once_it_leaves() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x37; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        fill_pool(&c, 8, 23_000);
        let cancel = |id: &crate::held::HeldId| {
            call(
                &c,
                "cancelheldpayment",
                &format!(r#"{{"id":"{}"}}"#, crate::held::id_hex(id)),
            )
        };
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        for _ in 0..2 {
            let r = cancel(&id);
            let answer = r.get("result").unwrap_or_else(|| panic!("{}", r.encode()));
            assert_eq!(
                answer.get("state").and_then(|v| v.as_str()),
                Some("canceled")
            );
        }
        assert!(listed(&c, &id).unwrap().get("finished_at").is_some());
        assert_eq!(units_of(&call_ok(&c, "getbalance", "{}"), "held"), 0);
        c.node.with_mempool(|m| *m = crate::mempool::Mempool::new());
        tick(&c);
        assert_eq!(state_of(&c, &id), "canceled", "a canceled payment left");
        assert_eq!(c.node.mempool_len(), 0);

        // Leaving: stopped after it is written as leaving, as a crash would.
        let leaving = held_id(&hold(&c, &to, 100_000, 20_000, 2));
        c.held
            .on_step(Box::new(|step, _| step == crate::held::Step::Departing));
        tick(&c);
        assert_eq!(state_of(&c, &leaving), "departing");
        let r = cancel(&leaving);
        assert!(
            error_text(&r).contains("leaving right now"),
            "{}",
            r.encode()
        );
        c.held.on_step(Box::new(|_, _| false));
        tick(&c);
        let crate::held::HeldState::Sent { txid, .. } = record(&c, &leaving).state else {
            panic!("not sent")
        };
        let r = cancel(&leaving);
        assert!(
            error_text(&r).contains("already left") && error_text(&r).contains(&txid.to_hex()),
            "{}",
            r.encode()
        );
        let r = call(
            &c,
            "cancelheldpayment",
            &format!(r#"{{"id":"{}"}}"#, "ab".repeat(16)),
        );
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_NOT_FOUND)
        );
        let r = call(&c, "cancelheldpayment", r#"{"id":"xyz"}"#);
        assert_eq!(
            r.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_i64()),
            Some(ERR_PARAMS)
        );
    }

    /// 24 hours after it was held, a payment that could not leave is
    /// expired, never extended: nothing was sent or debited, it no longer
    /// leaves when the pool empties, and 48 hours later it is gone.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_held_payment_expires_after_24_hours_and_is_never_extended() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x38; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let t0 = 2_000_000_000;
        c.held.set_clock(t0);
        fill_pool(&c, 8, 23_000);
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        let marks = wallet_marks(&c);
        let deadline = t0 + crate::held::HOLD_SECONDS;
        c.held.set_clock(deadline - 1);
        tick(&c);
        let p = listed(&c, &id).unwrap();
        assert_eq!(p.get("state").and_then(|v| v.as_str()), Some("waiting"));
        assert_eq!(p.get("seconds_left").and_then(|v| v.as_u64()), Some(1));
        c.held.set_clock(deadline);
        tick(&c);
        let p = listed(&c, &id).unwrap();
        assert_eq!(p.get("state").and_then(|v| v.as_str()), Some("expired"));
        assert_eq!(
            p.get("finished_at").and_then(|v| v.as_u64()),
            Some(deadline)
        );
        assert_eq!(p.get("seconds_left").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(units_of(&call_ok(&c, "getbalance", "{}"), "held"), 0);
        assert_eq!(wallet_marks(&c), marks);
        let r = call_ok(
            &c,
            "cancelheldpayment",
            &format!(r#"{{"id":"{}"}}"#, crate::held::id_hex(&id)),
        );
        assert_eq!(r.get("state").and_then(|v| v.as_str()), Some("expired"));
        c.node.with_mempool(|m| *m = crate::mempool::Mempool::new());
        tick(&c);
        assert_eq!(state_of(&c, &id), "expired");
        assert_eq!(c.node.mempool_len(), 0, "an expired payment left");
        c.held
            .set_clock(deadline + crate::held::KEEP_FINISHED_SECONDS);
        tick(&c);
        assert!(listed(&c, &id).is_none(), "kept past 48 hours");
    }

    /// A crash once the payment is written as leaving, before its
    /// transaction reached the pool: after the restart, the same
    /// transaction is offered, and no other is ever built.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_crash_after_leaving_was_written_offers_the_same_transaction() {
        let folder = HeldFolder::new("crash-departing");
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..context_with_coins(crate::sig::SchemeId::MlDsa87, 3)
        };
        let mut other = Wallet::from_seed([0x39; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let start = c.node.height();
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        c.held
            .on_step(Box::new(|step, _| step == crate::held::Step::Departing));
        tick(&c);
        let crate::held::HeldState::Departing { tx, .. } = folder.open().get(&id).unwrap().state
        else {
            panic!("not written as leaving")
        };
        assert_eq!(c.node.mempool_len(), 0, "offered before the crash");
        // While it is leaving, its coins are spent by nothing else.
        let coins: Vec<crate::tx::OutPoint> = tx.inputs.iter().map(|i| i.prev_out).collect();
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":120000}}"#),
        );
        assert!(
            inputs_of(&r).iter().all(|i| coins
                .iter()
                .all(|o| *i != format!("{}:{}", o.txid.to_hex(), o.index))),
            "a send took the coin of a payment leaving"
        );
        let sent_by_hand =
            Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        // The restart.
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..c
        };
        let marks = wallet_marks(&c);
        tick(&c);
        let p = record(&c, &id);
        assert_eq!(
            p.state,
            crate::held::HeldState::Sent {
                txid: tx.txid(),
                at: p.state.finished_at().unwrap()
            }
        );
        assert_eq!(wallet_marks(&c), marks, "another transaction was prepared");
        let mut found = paying(&c, &to_address, start);
        found.sort();
        let mut want = vec![tx.txid(), sent_by_hand];
        want.sort();
        assert_eq!(found, want);
        assert_eq!(
            folder.open().get(&id).unwrap().state,
            p.state,
            "not written"
        );
    }

    /// A crash once the pool took the transaction, before the payment was
    /// written as sent: after the restart it is found, in the pool or in a
    /// block, and written as sent; nothing is sent again.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_crash_after_the_pool_took_it_is_found_and_never_sent_again() {
        for mined in [false, true] {
            let folder = HeldFolder::new(&format!("crash-accepted-{mined}"));
            let c = RpcContext {
                held: Arc::new(folder.open()),
                ..context_with_coins(crate::sig::SchemeId::MlDsa87, 3)
            };
            let mut other = Wallet::from_seed([0x3a; 32], NETWORK);
            let to_address = other.new_address();
            let to = to_address.to_string_bech32();
            let start = c.node.height();
            let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
            c.held
                .on_step(Box::new(|step, _| step == crate::held::Step::Accepted));
            tick(&c);
            let crate::held::HeldState::Departing { tx, .. } =
                folder.open().get(&id).unwrap().state
            else {
                panic!("not written as leaving")
            };
            assert!(c.node.with_mempool(|m| m.contains(&tx.txid())));
            if mined {
                assert_eq!(mine_pending(&c), 1);
                assert!(!c.node.with_mempool(|m| m.contains(&tx.txid())));
            }
            let c = RpcContext {
                held: Arc::new(folder.open()),
                ..c
            };
            let marks = wallet_marks(&c);
            tick(&c);
            let p = record(&c, &id);
            let crate::held::HeldState::Sent { txid, .. } = p.state else {
                panic!("not sent ({mined}): {:?}", p.state)
            };
            assert_eq!(txid, tx.txid());
            assert_eq!(wallet_marks(&c), marks, "prepared again");
            assert_eq!(paying(&c, &to_address, start), vec![txid], "mined: {mined}");
            tick(&c);
            assert_eq!(paying(&c, &to_address, start), vec![txid], "mined: {mined}");
        }
    }

    /// A crash once signed, before anything was written: the transaction
    /// existed nowhere else, the payment still waits, and leaves once.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_crash_after_signing_leaves_once_after_the_restart() {
        let folder = HeldFolder::new("crash-signed");
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..context_with_coins(crate::sig::SchemeId::MlDsa87, 3)
        };
        let mut other = Wallet::from_seed([0x3b; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let start = c.node.height();
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        c.held
            .on_step(Box::new(|step, _| step == crate::held::Step::Signed));
        tick(&c);
        assert_eq!(
            folder.open().get(&id).unwrap().state,
            crate::held::HeldState::Waiting
        );
        assert_eq!(c.node.mempool_len(), 0);
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..c
        };
        tick(&c);
        tick(&c);
        let crate::held::HeldState::Sent { txid, .. } = record(&c, &id).state else {
            panic!("not sent")
        };
        assert_eq!(paying(&c, &to_address, start), vec![txid]);
    }

    /// A payment found leaving whose coin a different transaction spent: it
    /// stays leaving, its transaction never replaced, until that spend is
    /// buried six blocks deep; it then waits again, and leaves once.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_transaction_made_impossible_is_replaced_only_once_buried() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x3c; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let start = c.node.height();
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        c.held
            .on_step(Box::new(|step, _| step == crate::held::Step::Departing));
        tick(&c);
        c.held.on_step(Box::new(|_, _| false));
        let crate::held::HeldState::Departing { tx, .. } = record(&c, &id).state else {
            panic!("not leaving")
        };
        // The same keys, in another program, spend its coin elsewhere.
        let next = c.wallet.as_ref().unwrap().lock().unwrap().next_index();
        let mut twin =
            Wallet::from_seed_scheme([0x6b; 32], NETWORK, crate::sig::SchemeId::MlDsa87).unwrap();
        twin.rescan(next);
        let elsewhere = other.new_address();
        let conflict = c.node.with_chain_and_mempool(|ch, m| {
            let coin: Vec<_> = twin
                .spendable(&ch.utxo, ch.height())
                .into_iter()
                .filter(|(o, _, _)| *o == tx.inputs[0].prev_out)
                .collect();
            assert_eq!(coin.len(), 1);
            let p = twin
                .prepare_spend_among(
                    &coin,
                    ch.height(),
                    &[(elsewhere, Amount::from_units(1_000_000))],
                    Amount::from_units(50_000),
                    &|_| false,
                    &[],
                )
                .unwrap();
            let t = twin.sign_spend(&ch.utxo, p).unwrap();
            m.accept_local(&t, &ch.utxo, NETWORK, ch.height()).unwrap()
        });
        let marks = wallet_marks(&c);
        tick(&c);
        assert_eq!(state_of(&c, &id), "departing", "pending conflict");
        // Mined, then buried one block at a time: leaving until six deep.
        assert_eq!(mine_pending(&c), 1);
        for depth in 1..crate::held::CONFLICT_DEPTH {
            tick(&c);
            assert_eq!(state_of(&c, &id), "departing", "depth {depth}");
            assert_eq!(wallet_marks(&c), marks, "depth {depth}: prepared again");
            mine_pending(&c);
        }
        tick(&c);
        assert_eq!(state_of(&c, &id), "waiting");
        assert_eq!(units_of(&call_ok(&c, "getbalance", "{}"), "held"), 120_000);
        tick(&c);
        let crate::held::HeldState::Sent { txid, .. } = record(&c, &id).state else {
            panic!("not sent")
        };
        assert_ne!(txid, tx.txid());
        assert_eq!(paying(&c, &to_address, start), vec![txid], "paid twice");
        let mined: Vec<Hash256> = c.node.with_chain(|ch| {
            (start..=ch.height())
                .filter_map(|h| ch.block_at(h))
                .flat_map(|b| b.transactions.iter().map(|t| t.txid()).collect::<Vec<_>>())
                .collect()
        });
        assert!(mined.contains(&conflict) && !mined.contains(&tx.txid()));
    }

    /// A cancellation, or another pass, that comes while a payment is being
    /// signed wins: the signed transaction, never offered, goes nowhere, and
    /// the payment is not sent twice.
    #[cfg(feature = "mldsa")]
    #[test]
    fn what_comes_while_a_payment_is_signed_wins_over_its_departure() {
        use crate::held::{HeldState, Step};
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x3d; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let start = c.node.height();
        // A clock of its own: the dates written by hand below are not taken
        // for 48 hours old.
        c.held.set_clock(5);
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        c.held.on_step(Box::new(move |step, held| {
            if step == Step::Signed {
                held.change(
                    &id,
                    |s| *s == HeldState::Waiting,
                    HeldState::Canceled { at: 7 },
                )
                .unwrap();
            }
            false
        }));
        tick(&c);
        assert_eq!(record(&c, &id).state, HeldState::Canceled { at: 7 });
        assert_eq!(c.node.mempool_len(), 0, "offered after it was canceled");
        // Another pass sent it meanwhile, with a transaction of its own.
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 2));
        let theirs = Hash256([0x5e; 32]);
        c.held.on_step(Box::new(move |step, held| {
            if step == Step::Signed {
                held.change(
                    &id,
                    |s| *s == HeldState::Waiting,
                    HeldState::Sent {
                        txid: theirs,
                        at: 2,
                    },
                )
                .unwrap();
            }
            false
        }));
        tick(&c);
        assert_eq!(
            record(&c, &id).state,
            HeldState::Sent {
                txid: theirs,
                at: 2
            }
        );
        assert!(paying(&c, &to_address, start).is_empty(), "sent twice");
    }

    /// Passes running at once, as the loop and a startup could: each held
    /// payment leaves once, with one transaction.
    #[cfg(feature = "mldsa")]
    #[test]
    fn passes_at_once_send_each_held_payment_once() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 6);
        let mut other = Wallet::from_seed([0x3e; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let start = c.node.height();
        let ids: Vec<crate::held::HeldId> = (1..=3)
            .map(|k| held_id(&hold(&c, &to, 100_000 + u64::from(k), 20_000, k)))
            .collect();
        {
            let _v = crate::shutdown::TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::thread::scope(|s| {
                for _ in 0..3 {
                    s.spawn(|| {
                        for _ in 0..3 {
                            c.held_tick();
                        }
                    });
                }
            });
        }
        let mut sent: Vec<Hash256> = ids
            .iter()
            .map(|id| match record(&c, id).state {
                crate::held::HeldState::Sent { txid, .. } => txid,
                s => panic!("not sent: {s:?}"),
            })
            .collect();
        sent.sort();
        let mut found = paying(&c, &to_address, start);
        found.sort();
        assert_eq!(found, sent, "a payment left twice");
    }

    /// While nothing is held, a send is what it was: it may spend all but
    /// its fee, and answers the same fields. A finished payment sets
    /// nothing aside.
    #[cfg(feature = "mldsa")]
    #[test]
    fn sends_are_unchanged_while_nothing_is_held() {
        let c = context_with_coins(crate::sig::SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x3f; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        call_ok(
            &c,
            "cancelheldpayment",
            &format!(r#"{{"id":"{}"}}"#, crate::held::id_hex(&id)),
        );
        let spendable = units_of(&call_ok(&c, "getbalance", "{}"), "spendable");
        let r = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":{}}}"#, spendable - 50_000),
        );
        assert_eq!(
            keys(&r),
            vec![
                "fee",
                "may_wait",
                "priority",
                "rate_per_kilo_weight",
                "transaction",
                "txid"
            ]
        );
    }

    /// A channel opening, too, leaves what held payments set aside.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_channel_opening_leaves_what_is_set_aside() {
        use crate::channel::manager::{ChannelManager, Hooks};
        let dir = std::env::temp_dir().join(format!("q21-rpc-held-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hooks = Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("no".into())),
            broadcast: Box::new(|_| Ok(())),
            sweep_address: Box::new(|| crate::hash::Hash256::ZERO),
            payout_address: Box::new(|| crate::hash::Hash256::ZERO),
            reserve: Box::new(|_, _| {}),
        };
        let mgr = Arc::new(ChannelManager::new(
            NETWORK,
            10,
            [0x6bu8; 32],
            dir.clone(),
            12,
            2,
            hooks,
        ));
        mgr.set_outbound(Box::new(|_, _| true));
        mgr.on_session(1, &"ee".repeat(32), "", [0x50; 32]);
        let mut c = context_with_funds();
        c.channels = Some(mgr.clone());
        let to = Wallet::from_seed([0x40; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let spendable = units_of(&call_ok(&c, "getbalance", "{}"), "spendable");
        held_id(&hold(&c, &to, 100_000, 30_000, 1));
        let capacity = spendable - CHANNEL_FUND_FEE;
        let r = call(
            &c,
            "channelopen",
            &format!(r#"{{"peer":1,"capacity":{capacity}}}"#),
        );
        assert!(
            error_text(&r).contains("set aside for payments waiting to leave"),
            "{}",
            r.encode()
        );
        assert_eq!(mgr.pending_opens(), (0, 0));
        call_ok(
            &c,
            "channelopen",
            &format!(
                r#"{{"peer":1,"capacity":{}}}"#,
                crate::channel::MIN_CAPACITY
            ),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // Held payments: the defects found by the review of 0.6.7
    // -----------------------------------------------------------------------

    /// A payment written as leaving whose transaction spends `coin`, as a
    /// crash after its leaving was written leaves it; it sets 11,000 units
    /// aside.
    #[cfg(feature = "mldsa")]
    fn leaving_on(c: &RpcContext, coin: crate::tx::OutPoint, k: u8) -> crate::held::HeldId {
        let tx = Transaction {
            version: 1,
            inputs: vec![crate::tx::TxIn {
                prev_out: coin,
                witness: crate::tx::Witness::default(),
                sequence: u32::MAX,
            }],
            outputs: vec![crate::tx::TxOut {
                value: Amount::from_units(10_000),
                scheme: SchemeId::MlDsa87,
                pubkey_hash: Hash256([k; 32]),
            }],
            lock_time: 0,
        };
        let now = c.held.now();
        c.held
            .add(crate::held::HeldPayment {
                id: [k; 16],
                request_id: request(k),
                destinations: vec![("leaving".to_string(), 10_000)],
                max_fee: 1_000,
                priority: crate::mempool::Priority::Normal,
                created: now,
                deadline: now + crate::held::HOLD_SECONDS,
                state: crate::held::HeldState::Departing {
                    tx,
                    height: c.node.height(),
                },
            })
            .unwrap();
        [k; 16]
    }

    /// The wallet's confirmed coins, the largest first.
    #[cfg(feature = "mldsa")]
    fn coins_of(c: &RpcContext) -> Vec<(crate::tx::OutPoint, u64)> {
        let g = c.wallet.as_ref().unwrap().lock().unwrap();
        let mut coins: Vec<(crate::tx::OutPoint, u64)> = c.node.with_chain(|ch| {
            g.spendable(&ch.utxo, ch.height())
                .iter()
                .map(|(o, t, _)| (*o, t.value.units()))
                .collect()
        });
        coins.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        coins
    }

    /// The node's pool, made full of strangers no automatic fee can push out.
    #[cfg(feature = "mldsa")]
    fn full_pool(m: &mut crate::mempool::Mempool) {
        let mut probe = crate::mempool::Mempool::new();
        let one = probe.insert_unchecked(0, None, 50_000_000, 7_300);
        let size = probe.get(&one).unwrap().encode().len();
        *m = crate::mempool::Mempool::with_capacity(8 * size);
        for k in 0..8 {
            m.insert_unchecked(k, None, 50_000_000, 7_300);
        }
    }

    /// Review C2 (a): an opening sent and not funded yet counts when a
    /// payment is held, and a funding built once its peer answers leaves
    /// what held payments set aside: a balance of 10 opened 8, then held 8
    /// before the peer answered, and both were accepted.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_channel_funding_never_takes_what_a_held_payment_sets_aside() {
        use crate::channel::manager::{ChannelManager, Hooks};
        let dir = std::env::temp_dir().join(format!("q21-rpc-held-fund-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hooks = Hooks {
            splice: Box::new(|_, _, _, _, _| Err("no splices here".into())),
            fund: Box::new(|_, _| Err("no".into())),
            broadcast: Box::new(|_| Ok(())),
            sweep_address: Box::new(|| crate::hash::Hash256::ZERO),
            payout_address: Box::new(|| crate::hash::Hash256::ZERO),
            reserve: Box::new(|_, _| {}),
        };
        let mgr = Arc::new(ChannelManager::new(
            NETWORK,
            10,
            [0x6bu8; 32],
            dir.clone(),
            12,
            2,
            hooks,
        ));
        mgr.set_outbound(Box::new(|_, _| true));
        mgr.on_session(1, &"ee".repeat(32), "", [0x50; 32]);
        let mut c = context_with_funds();
        c.channels = Some(mgr.clone());
        let to = Wallet::from_seed([0x41; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        call_ok(&c, "channelopen", r#"{"peer":1,"capacity":300000}"#);
        let r = hold(&c, &to, 100_000, 30_000, 1);
        assert!(
            error_text(&r).contains("channel openings waiting for their peer"),
            "{}",
            r.encode()
        );
        assert!(c.held.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // Held first: the funding built later leaves it, and fits beside it
        // when it can.
        let c = context_with_funds();
        held_id(&hold(&c, &to, 100_000, 30_000, 2));
        let output = |units: u64| crate::tx::TxOut {
            value: Amount::from_units(units),
            scheme: SchemeId::MlDsa87,
            pubkey_hash: Hash256([0x42; 32]),
        };
        let mut g = c.wallet.as_ref().unwrap().lock().unwrap();
        let refused = sign_channel_funding(&c.node, &c.held, &mut g, output(300_000), 50_000);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("set aside for payments waiting to leave")),
            "{refused:?}"
        );
        assert!(sign_channel_funding(&c.node, &c.held, &mut g, output(150_000), 50_000).is_ok());
    }

    /// Review C2 (b): an addition to a channel, a consolidation and an
    /// acceleration leave what held payments set aside, and none takes the
    /// coins of a payment leaving; nor does a channel funding.
    #[cfg(feature = "mldsa")]
    #[test]
    fn no_other_spend_takes_the_coins_of_a_payment_leaving() {
        let c = context_with_coins(SchemeId::MlDsa87, 4);
        let coins = coins_of(&c);
        let (largest, smallest) = (coins[0].0, coins[coins.len() - 1].0);
        leaving_on(&c, largest, 0x71);
        leaving_on(&c, smallest, 0x72);
        let spends =
            |tx: &Transaction, o: &crate::tx::OutPoint| tx.inputs.iter().any(|i| i.prev_out == *o);
        let out = |units: u64| crate::tx::TxOut {
            value: Amount::from_units(units),
            scheme: SchemeId::MlDsa87,
            pubkey_hash: Hash256([0x43; 32]),
        };
        {
            let mut g = c.wallet.as_ref().unwrap().lock().unwrap();
            let funding =
                sign_channel_funding(&c.node, &c.held, &mut g, out(1_000_000), 50_000).unwrap();
            assert!(!spends(&funding, &largest), "a funding took it");
            let channel = crate::tx::OutPoint {
                txid: Hash256([0x99; 32]),
                index: 0,
            };
            let splice = sign_channel_splice(
                &c.node,
                &c.held,
                &mut g,
                channel,
                out(1_000_000),
                out(2_000_000),
                50_000,
                7,
            )
            .unwrap();
            assert!(!spends(&splice, &largest), "an addition took it");
        }
        let r = call_ok(&c, "consolidate", "{}");
        let txid = Hash256::from_hex(r.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        let gathered = c.node.with_mempool(|m| m.get(&txid).cloned()).unwrap();
        assert!(
            !spends(&gathered, &largest) && !spends(&gathered, &smallest),
            "a consolidation took it"
        );
        assert_eq!(gathered.inputs.len(), coins.len() - 2);

        // The change of a pending payment, spent by a payment leaving, is no
        // anchor for an acceleration.
        let c = context_with_coins(SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x44; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        busy_pool(&c);
        let sent = call_ok(
            &c,
            "sendtoaddress",
            &format!(r#"{{"address":"{to}","units":100000,"priority":"economy"}}"#),
        );
        let parent = Hash256::from_hex(sent.get("txid").and_then(|v| v.as_str()).unwrap()).unwrap();
        let change = {
            let g = c.wallet.as_ref().unwrap().lock().unwrap();
            let tx = c.node.with_mempool(|m| m.get(&parent).cloned()).unwrap();
            let index = tx.outputs.iter().position(|o| g.owns_output(o)).unwrap();
            crate::tx::OutPoint {
                txid: parent,
                index: index as u32,
            }
        };
        leaving_on(&c, change, 0x73);
        let r = call(
            &c,
            "bumpfee",
            &format!(r#"{{"txid":"{}"}}"#, parent.to_hex()),
        );
        assert!(
            error_text(&r).contains("nothing to accelerate"),
            "{}",
            r.encode()
        );
    }

    /// Review C2 (b): a consolidation or an acceleration whose fee would eat
    /// into what a held payment sets aside is refused, nothing reserved.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_fee_that_would_eat_into_what_is_set_aside_is_refused() {
        for what in ["consolidate", "bumpfee"] {
            let c = context_with_coins(SchemeId::MlDsa87, 4);
            let mut other = Wallet::from_seed([0x45; 32], NETWORK);
            let to = other.new_address().to_string_bech32();
            let mut parent = String::new();
            if what == "bumpfee" {
                busy_pool(&c);
                let sent = call_ok(
                    &c,
                    "sendtoaddress",
                    &format!(r#"{{"address":"{to}","units":100000,"priority":"economy"}}"#),
                );
                parent = sent
                    .get("txid")
                    .and_then(|v| v.as_str())
                    .unwrap()
                    .to_string();
            }
            let spendable = units_of(&call_ok(&c, "getbalance", "{}"), "spendable");
            let preview = call_ok(
                &c,
                "holdpayment",
                &format!(
                    r#"{{"address":"{to}","units":{},"preview":true}}"#,
                    spendable - 200_000
                ),
            );
            let max_fee = units_of(&preview, "max_fee_suggested");
            // All but 500 units set aside: less than any fee.
            held_id(&hold(&c, &to, spendable - max_fee - 500, max_fee, 1));
            let marks = wallet_marks(&c);
            let pool = c.node.mempool_len();
            let r = match what {
                "consolidate" => call(&c, "consolidate", "{}"),
                _ => call(&c, "bumpfee", &format!(r#"{{"txid":"{parent}"}}"#)),
            };
            assert!(
                error_text(&r).contains("set aside for payments waiting to leave"),
                "{what}: {}",
                r.encode()
            );
            if what == "consolidate" {
                let r = call(&c, "consolidate", r#"{"preview":true}"#);
                assert!(error_text(&r).contains("set aside"), "{}", r.encode());
            }
            assert_eq!(wallet_marks(&c), marks, "{what}: reserved");
            assert_eq!(c.node.mempool_len(), pool, "{what}: signed");
        }
    }

    /// Review I1: who may let a waiting payment leave.
    #[test]
    fn a_waiting_payment_leaves_only_once_the_node_follows_the_network() {
        // Twelve minutes on testnet and mainnet, the time a full pool takes
        // to arrive (second review of 0.6.7); a minute on regtest.
        assert_eq!(HELD_PEER_SECONDS, 720);
        assert_eq!(HELD_PEER_SECONDS_REGTEST, 60);
        let (s, r) = (HELD_PEER_SECONDS, HELD_PEER_SECONDS_REGTEST);
        for (network, peers, behind, since, open) in [
            (Network::Testnet, 0, false, None, false),
            (Network::Mainnet, 0, false, None, false),
            (Network::Regtest, 0, false, None, true),
            (Network::Testnet, 2, false, Some(r), false),
            (Network::Testnet, 2, false, Some(s - 1), false),
            (Network::Testnet, 2, false, Some(s), true),
            (Network::Mainnet, 3, false, Some(s - 1), false),
            (Network::Mainnet, 3, false, Some(s), true),
            (Network::Testnet, 2, true, Some(s * 10), false),
            (Network::Regtest, 1, false, Some(5), false),
            (Network::Regtest, 1, false, Some(r), true),
            (Network::Regtest, 1, true, Some(s), false),
            (Network::Testnet, 1, false, None, false),
        ] {
            assert_eq!(
                held_may_leave(network, peers, behind, since),
                open,
                "{network:?} {peers} {behind} {since:?}"
            );
        }
    }

    /// Review I1: just after a start, a waiting payment stays waiting until
    /// a peer has been connected for a minute and the node is not behind;
    /// one found leaving is taken care of at once.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_held_payment_waits_for_the_network_after_a_start() {
        let c = context_with_coins(SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x46; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let t0 = 2_000_000_000;
        c.held.set_clock(t0);
        let leaving = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        c.held
            .on_step(Box::new(|step, _| step == crate::held::Step::Departing));
        tick(&c);
        c.held.on_step(Box::new(|_, _| false));
        assert_eq!(state_of(&c, &leaving), "departing");
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 2));
        // A peer, just connected.
        c.held.set_peers(1, false);
        c.held.set_clock(t0 + 1);
        tick(&c);
        assert_eq!(state_of(&c, &leaving), "sent", "recovery waited");
        assert_eq!(state_of(&c, &id), "waiting");
        c.held.set_clock(t0 + HELD_PEER_SECONDS_REGTEST);
        tick(&c);
        assert_eq!(state_of(&c, &id), "waiting", "left before a minute");
        c.held.set_peers(1, true);
        c.held.set_clock(t0 + 1 + HELD_PEER_SECONDS_REGTEST);
        tick(&c);
        assert_eq!(state_of(&c, &id), "waiting", "left while behind");
        c.held.set_peers(1, false);
        tick(&c);
        assert_eq!(state_of(&c, &id), "sent");
    }

    /// Review I2: past its deadline, a payment found leaving is never
    /// offered again; found nowhere, it is expired and its coins come back.
    /// Found in the pool or in a block, it is sent. Before the deadline, the
    /// same transaction is offered again.
    #[cfg(feature = "mldsa")]
    #[test]
    fn past_its_deadline_a_leaving_payment_is_never_offered_again() {
        use crate::held::Step;
        let c = context_with_coins(SchemeId::MlDsa87, 6);
        let mut other = Wallet::from_seed([0x47; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let start = c.node.height();
        // Held at `t`, stopped at `step` as a crash would.
        let held_until = |t: u64, k: u8, step: Step| {
            c.held.set_clock(t);
            let id = held_id(&hold(&c, &to, 100_000, 20_000, k));
            c.held.on_step(Box::new(move |s, _| s == step));
            tick(&c);
            c.held.on_step(Box::new(|_, _| false));
            assert_eq!(state_of(&c, &id), "departing");
            id
        };
        let day = crate::held::HOLD_SECONDS;
        // Never accepted, the deadline passed: expired, not offered, though
        // the pool has room.
        let t0 = 2_000_000_000;
        let lost = held_until(t0, 1, Step::Departing);
        let crate::held::HeldState::Departing { tx, .. } = record(&c, &lost).state else {
            panic!("not leaving")
        };
        c.held.set_clock(t0 + day);
        tick(&c);
        assert_eq!(state_of(&c, &lost), "expired", "offered past its deadline");
        assert_eq!(c.node.mempool_len(), 0);
        assert_eq!(c.held.get(&lost).unwrap().set_aside(), 0, "its coins held");
        // Before its deadline, the same transaction is offered again.
        let t1 = t0 + 10 * day;
        let early = held_until(t1, 2, Step::Departing);
        c.held.set_clock(t1 + day - 1);
        tick(&c);
        assert_eq!(state_of(&c, &early), "sent");
        // In the pool past its deadline: sent.
        let t2 = t1 + 10 * day;
        let pooled = held_until(t2, 3, Step::Accepted);
        c.held.set_clock(t2 + day);
        tick(&c);
        assert_eq!(state_of(&c, &pooled), "sent");
        // In a block past its deadline: sent.
        let t3 = t2 + 10 * day;
        let mined = held_until(t3, 4, Step::Accepted);
        assert!(mine_pending(&c) >= 1);
        c.held.set_clock(t3 + day);
        tick(&c);
        assert_eq!(state_of(&c, &mined), "sent");
        assert!(!paying(&c, &to_address, start).contains(&tx.txid()));
    }

    /// Second review: past its deadline, a payment found leaving and found
    /// nowhere is expired only while the node follows the network; behind
    /// it, the block that confirms it may not be downloaded yet, and it
    /// waits.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_leaving_payment_is_expired_only_while_the_node_follows_the_network() {
        let c = context_with_coins(SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x4b; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let t0 = 2_000_000_000;
        c.held.set_clock(t0);
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        c.held
            .on_step(Box::new(|step, _| step == crate::held::Step::Departing));
        tick(&c);
        c.held.on_step(Box::new(|_, _| false));
        assert_eq!(state_of(&c, &id), "departing");
        let deadline = t0 + crate::held::HOLD_SECONDS;
        // A peer announces a longer chain: behind, it waits.
        c.held.set_peers(1, true);
        c.held.set_clock(deadline);
        tick(&c);
        assert_eq!(state_of(&c, &id), "departing", "expired while behind");
        // Caught up, but the peer just came: it waits.
        c.held.set_peers(1, false);
        c.held.set_clock(deadline + 1);
        tick(&c);
        assert_eq!(state_of(&c, &id), "departing", "expired too soon");
        // Followed long enough: expired, never offered.
        c.held.set_clock(deadline + HELD_PEER_SECONDS_REGTEST);
        tick(&c);
        assert_eq!(state_of(&c, &id), "expired");
        assert_eq!(c.node.mempool_len(), 0);
    }

    /// Review I3: a block that replaced, in a reorganization, one the
    /// reading had passed is read, and the transaction it holds is found.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_reorganization_does_not_hide_a_transaction_from_the_reading() {
        let c = context_with_coins(SchemeId::MlDsa87, 3);
        let to = Wallet::from_seed([0x48; 32], NETWORK)
            .new_address()
            .to_string_bech32();
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        c.held
            .on_step(Box::new(|step, _| step == crate::held::Step::Departing));
        tick(&c);
        c.held.on_step(Box::new(|_, _| false));
        let crate::held::HeldState::Departing { tx, height } = record(&c, &id).state else {
            panic!("not leaving")
        };
        // The same history, in a second chain, up to where it was signed.
        let mut b = Chain::new(NETWORK, genesis_block(NETWORK));
        c.node.with_chain(|ch| {
            for h in 1..=height {
                let blk = ch.block_at(h).unwrap();
                b.connect(&blk, blk.header.time + 1).unwrap();
            }
        });
        // Here, a block without it; the pool refuses it.
        c.node.with_chain_and_mempool(|ch, m| {
            let t = ch.tip().time + TARGET_BLOCK_SECS;
            let blk = ch
                .mine_block(Hash256([0x61; 32]), SchemeId::MlDsa87, &[], t, 5_000_000)
                .expect("mining");
            ch.connect(&blk, t + 1).expect("connect");
            full_pool(m);
        });
        tick(&c);
        assert_eq!(state_of(&c, &id), "departing");
        // There, two blocks, the first holding it: they win.
        let mine_on = |b: &mut Chain, txs: &[Transaction]| {
            let t = b.tip().time + TARGET_BLOCK_SECS;
            let blk = b
                .mine_block(Hash256([0x62; 32]), SchemeId::MlDsa87, txs, t, 5_000_000)
                .expect("mining");
            b.connect(&blk, t + 1).expect("connect");
            blk
        };
        let b1 = mine_on(&mut b, std::slice::from_ref(&tx));
        let b2 = mine_on(&mut b, &[]);
        c.node.with_chain(|ch| {
            let now = b2.header.time + 10;
            ch.submit(&b1, now).unwrap();
            assert!(matches!(
                ch.submit(&b2, now).unwrap(),
                crate::chain::Accept::Reorganized { .. }
            ));
        });
        tick(&c);
        let p = record(&c, &id);
        assert_eq!(
            p.state,
            crate::held::HeldState::Sent {
                txid: tx.txid(),
                at: p.state.finished_at().unwrap()
            }
        );
    }

    /// Review M2: two held payments that no longer both fit, after the
    /// balance dropped: the older one leaves, instead of both waiting until
    /// they expire.
    #[cfg(feature = "mldsa")]
    #[test]
    fn the_older_held_payment_leaves_when_both_no_longer_fit() {
        let c = context_with_coins(SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x49; 32], NETWORK);
        let to = other.new_address().to_string_bech32();
        let t0 = 2_000_000_000;
        c.held.set_clock(t0);
        let older = held_id(&hold(&c, &to, 15_000_000, 20_000, 1));
        c.held.set_clock(t0 + 1);
        let newer = held_id(&hold(&c, &to, 15_000_000, 20_000, 2));
        // The same keys, in another program, spend the largest coin.
        let next = c.wallet.as_ref().unwrap().lock().unwrap().next_index();
        let mut twin = Wallet::from_seed_scheme([0x6b; 32], NETWORK, SchemeId::MlDsa87).unwrap();
        twin.rescan(next);
        let (largest, value) = coins_of(&c)[0];
        let elsewhere = other.new_address();
        c.node.with_chain_and_mempool(|ch, m| {
            let coin: Vec<_> = twin
                .spendable(&ch.utxo, ch.height())
                .into_iter()
                .filter(|(o, _, _)| *o == largest)
                .collect();
            let p = twin
                .prepare_spend_among(
                    &coin,
                    ch.height(),
                    // All of it, no change: none to the index the wallet
                    // derives next.
                    &[(elsewhere, Amount::from_units(value - 50_000))],
                    Amount::from_units(50_000),
                    &|_| false,
                    &[],
                )
                .unwrap();
            let t = twin.sign_spend(&ch.utxo, p).unwrap();
            m.accept_local(&t, &ch.utxo, NETWORK, ch.height()).unwrap();
        });
        let spendable = units_of(&call_ok(&c, "getbalance", "{}"), "spendable");
        assert!(
            spendable < 30_040_000 && spendable > 15_020_000,
            "{spendable}"
        );
        tick(&c);
        assert_eq!(state_of(&c, &older), "sent");
        assert_eq!(state_of(&c, &newer), "waiting");
    }

    /// Review M4: a file of held payments that could not be read, kept
    /// aside, is said by `listheldpayments`; nothing is said when all is
    /// well.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_file_kept_aside_is_said_to_the_page() {
        let folder = HeldFolder::new("problem");
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..context(true)
        };
        assert!(call_ok(&c, "listheldpayments", "{}")
            .get("store_problem")
            .is_none());
        std::fs::write(folder.file(), b"not a file of held payments at all").unwrap();
        let c = RpcContext {
            held: Arc::new(folder.open()),
            ..c
        };
        let r = call_ok(&c, "listheldpayments", "{}");
        let problem = r
            .get("store_problem")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("{}", r.encode()));
        assert!(problem.contains("held-payments.dat.unread-1"), "{problem}");
    }

    /// Review M5: a transaction the pool refuses as it leaves gives its
    /// change address back, and the payment is not tried again before a
    /// minute and a new block, whichever comes later.
    #[cfg(feature = "mldsa")]
    #[test]
    fn a_refused_departure_gives_its_address_back_and_backs_off() {
        let c = context_with_coins(SchemeId::MlDsa87, 3);
        let mut other = Wallet::from_seed([0x4a; 32], NETWORK);
        let to_address = other.new_address();
        let to = to_address.to_string_bech32();
        let t0 = 2_000_000_000;
        c.held.set_clock(t0);
        let id = held_id(&hold(&c, &to, 100_000, 20_000, 1));
        let next = || c.wallet.as_ref().unwrap().lock().unwrap().next_index();
        let before = next();
        // The pool fills while it is being signed: it refuses it.
        let node = c.node.clone();
        c.held.on_step(Box::new(move |step, _| {
            if step == crate::held::Step::Signed {
                node.with_mempool(full_pool);
            }
            false
        }));
        tick(&c);
        c.held.on_step(Box::new(|_, _| false));
        assert_eq!(state_of(&c, &id), "waiting");
        assert_eq!(next(), before, "the change address was not given back");
        c.node.with_mempool(|m| *m = crate::mempool::Mempool::new());
        // A minute later, the same tip: not yet.
        c.held.set_clock(t0 + crate::held::BACKOFF_SECONDS + 1);
        tick(&c);
        assert_eq!(state_of(&c, &id), "waiting", "tried again on the same tip");
        assert_eq!(next(), before);
        // A new block, before the minute: not yet.
        mine_pending(&c);
        c.held.set_clock(t0 + 30);
        tick(&c);
        assert_eq!(
            state_of(&c, &id),
            "waiting",
            "tried again within the minute"
        );
        // Both: it leaves.
        c.held.set_clock(t0 + crate::held::BACKOFF_SECONDS + 1);
        tick(&c);
        assert_eq!(state_of(&c, &id), "sent");
    }
}
