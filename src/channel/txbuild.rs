//! Every transaction a channel produces, built from real policy outputs and
//! signed through the existing ML-DSA path.
//!
//! The shapes are those of `examples/channel_sim.rs`, pinned here so both
//! sides of a channel — and the watcher — compute byte-for-byte the same
//! transactions. Nothing in this file touches the chain: it builds and weighs,
//! and leaves broadcasting to a caller.
//!
//! A channel is classic or sealed ([`ChannelParams::seal`], [`crate::seal`]).
//! The two differ in their conditions, in the number a commitment carries and
//! in the penalty; everything here reads the kind from the parameters.

use crate::amount::Amount;
use crate::channel::keys::{Signer, CHANNEL_SCHEME};
use crate::consensus::{MIN_OUTPUT_VALUE, WITNESS_DISCOUNT};
use crate::hash::Hash256;
use crate::policy::{self, Nodes, Policy, Satisfaction};
use crate::sha256::sha256;
use crate::sig::SignError;
use crate::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};

/// Index of the funder in every `[_; 2]` the channel carries.
pub const FUNDER: usize = 0;
/// Index of the acceptor.
pub const ACCEPTOR: usize = 1;

/// The three fee tiers every commitment state is signed at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FeeTier {
    Low = 0,
    Medium = 1,
    High = 2,
}

impl FeeTier {
    pub const ALL: [FeeTier; 3] = [FeeTier::Low, FeeTier::Medium, FeeTier::High];

    /// The multiplier this tier applies to the base rate: 1, 4, 16.
    pub const fn multiplier(self) -> u64 {
        match self {
            FeeTier::Low => 1,
            FeeTier::Medium => 4,
            FeeTier::High => 16,
        }
    }

    pub fn from_index(i: u8) -> Option<FeeTier> {
        match i {
            0 => Some(FeeTier::Low),
            1 => Some(FeeTier::Medium),
            2 => Some(FeeTier::High),
            _ => None,
        }
    }
}

/// Upper bound on a commitment fee rate, per thousand weight units. The ×16
/// tier multiplies a congested median, and without a cap a transient spike
/// would let the ladder eat an unbounded slice of the channel. Far above
/// [`crate::mempool::MIN_FEE_RATE`]; reaching it would already be an extreme
/// market.
pub const MAX_COMMIT_FEE_RATE: u64 = 10_000;

/// The fee reserved to sweep a `to_local`, penalty, or `to_remote` output. A
/// sweep's output is `value - fee`, but the fee is capped so that output never
/// falls below the dust floor (see [`capped_fee`]); otherwise a cheater could
/// pick a revoked balance that made the victim's penalty dust-invalid.
pub const SWEEP_FEE: u64 = 20_000;

/// A `to_local` output is created only when it clears the dust floor *plus* the
/// sweep fee, so any to_local that exists can always be swept to an output at or
/// above dust. A smaller holder balance is dropped into the miner fee — which
/// still denies a cheating counterparty, and costs an honest holder only a dust
/// amount on a tiny channel.
pub const TO_LOCAL_DUST: u64 = MIN_OUTPUT_VALUE + SWEEP_FEE;

// Whatever a miner takes of a penalty by `Forfeit`, the smallest revocable
// output a channel makes leaves the person cheated a valid one.
const _: () = assert!(TO_LOCAL_DUST >= MIN_OUTPUT_VALUE + crate::consensus::FORFEIT_FEE_MOST);

/// The fee to charge a sweep of `value`, capped so the swept output stays at or
/// above the dust floor. With `TO_LOCAL_DUST` trimming, a created to_local pays
/// the full `SWEEP_FEE`; a smaller *revoked* output (shape chosen by a cheater)
/// pays less rather than producing a dust-invalid, unconfirmable sweep.
pub fn capped_fee(value: u64, fee: u64) -> u64 {
    fee.min(value.saturating_sub(MIN_OUTPUT_VALUE))
}

/// The fee rate of `tier`, from a base rate (itself at least the relay
/// minimum), multiplied and then capped.
pub fn tier_rate(base_rate: u64, tier: FeeTier) -> u64 {
    base_rate
        .max(crate::mempool::MIN_FEE_RATE)
        .saturating_mul(tier.multiplier())
        .min(MAX_COMMIT_FEE_RATE)
}

/// A plain key output to `hash` of `CHANNEL_SCHEME`.
pub fn key_output(hash: Hash256, value: u64) -> TxOut {
    TxOut {
        value: Amount::from_units(value),
        scheme: CHANNEL_SCHEME,
        pubkey_hash: hash,
    }
}

fn key_leaf(hash: Hash256) -> Policy {
    Policy::Key {
        scheme: CHANNEL_SCHEME,
        pubkey_hash: hash,
    }
}

fn one_input(op: OutPoint, outputs: Vec<TxOut>, lock_time: u64) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            prev_out: op,
            witness: Witness::default(),
            sequence: u32::MAX,
        }],
        outputs,
        lock_time,
    }
}

/// The static parameters of one channel: who the two parties are, how much the
/// funding holds, and the to-self delay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelParams {
    /// Pubkey hashes, `[FUNDER, ACCEPTOR]`; also their funding leaf positions.
    pub funding: [Hash256; 2],
    pub capacity: Amount,
    /// The `Older(D)` delay on a holder's own output.
    pub delay: u16,
    /// Of a sealed channel, the starts of both sides' chains of secrets,
    /// `[FUNDER, ACCEPTOR]` ([`crate::seal`]); `None`, a classic one.
    pub seal: Option<[Hash256; 2]>,
}

/// A built commitment: the transaction, the `to_local` policy a holder (or a
/// watcher) rebuilds to spend it, and how many units dust trimming moved into
/// the fee.
pub struct Commitment {
    pub tx: Transaction,
    pub to_local: Policy,
    pub trimmed_units: u64,
    pub trimmed_outputs: u32,
}

impl ChannelParams {
    /// The 2-of-2 funding policy, `All[Key F, Key A]`. In a sealed channel,
    ///
    /// ```text
    /// Any[ All[Key F, Key A],
    ///      All[Key F, Key A, Preimage(x_F[0]), Preimage(x_A[0]), Older(D)] ]
    /// ```
    ///
    /// Only branch 0 is ever used. Branch 1 carries, under the lock of the
    /// output, what a seal is checked with: the start of each chain and the
    /// delay. It cannot be satisfied: a start is a hash of 48 bytes, never of
    /// the 32 a `Preimage` takes, and a side that made its own start from 32
    /// bytes would still need the other's, and both keys.
    pub fn funding_policy(&self) -> Policy {
        let keys = || vec![key_leaf(self.funding[0]), key_leaf(self.funding[1])];
        let Some(starts) = self.seal else {
            return Policy::All(keys());
        };
        let mut carried = keys();
        carried.extend(starts.map(Policy::Preimage));
        carried.push(Policy::Older(self.delay));
        Policy::Any(vec![Policy::All(keys()), Policy::All(carried)])
    }

    /// The branches a spend of the funding output takes, which its signatures
    /// cover: none in the classic condition, the first in a sealed one.
    pub fn funding_choices(&self) -> &'static [u8] {
        match self.seal {
            None => &[],
            Some(_) => &[0],
        }
    }

    /// The number a commitment of state `n` carries. In a sealed channel,
    /// that of its secret in the chain, which starts at 1.
    fn number(&self, n: u64) -> u64 {
        n + u64::from(self.seal.is_some())
    }

    /// The funding output, locked to the funding policy.
    pub fn funding_output(&self) -> TxOut {
        self.funding_policy().output(self.capacity)
    }

    /// Are the conditions of this channel read back as they were written, by
    /// whoever will judge a spend? An output only shows the hash of its
    /// condition: one that no reader takes would hold its coins for good.
    pub fn reads_back(&self) -> bool {
        let same = |p: Policy, nodes: Nodes| {
            Policy::decode_with(&p.encode(), nodes).is_ok_and(|read| read == p)
        };
        same(self.funding_policy(), Nodes::Original)
            && (0..2).all(|holder| {
                let p = self.to_local_policy(holder, Hash256::ZERO);
                same(p, Nodes::WithForfeit)
            })
    }

    /// The 48-bit mask that obscures the state number in a commitment's
    /// `lock_time`, derived from both funding keys as BOLT 3 does.
    pub fn obscurer(&self) -> u64 {
        let mut b = self.funding[0].0.to_vec();
        b.extend_from_slice(self.funding[1].as_bytes());
        let h = sha256(&b);
        u64::from_le_bytes(h[..8].try_into().unwrap()) & crate::shachain::MAX_INDEX
    }

    /// The state whose number a commitment's `lock_time` carries, obscured.
    /// Number 0 is no state of a sealed channel: read as one that never is.
    pub fn state_of(&self, tx: &Transaction) -> u64 {
        let number = tx.lock_time ^ self.obscurer();
        match self.seal {
            None => number,
            Some(_) => number.checked_sub(1).unwrap_or(crate::shachain::MAX_INDEX),
        }
    }

    /// The `to_local` policy of `holder`'s commitment at revocation point
    /// `rev` (the SHA-256 of the holder's secret for that state):
    /// `Any[ All[Key other, Preimage(rev)], All[Key holder, Older(D)] ]`.
    ///
    /// Branch 0 is the revocation path (the counterparty, with the secret);
    /// branch 1 is the delayed path (the holder, after `D` blocks).
    ///
    /// In a sealed channel branch 0 is `Forfeit(rev, key other)`: whoever has
    /// the secret pays the counterparty.
    pub fn to_local_policy(&self, holder: usize, rev: Hash256) -> Policy {
        let other = 1 - holder;
        let revoked = match self.seal {
            None => Policy::All(vec![key_leaf(self.funding[other]), Policy::Preimage(rev)]),
            Some(_) => Policy::Forfeit {
                rev,
                to: self.funding[other],
            },
        };
        Policy::Any(vec![
            revoked,
            Policy::All(vec![
                key_leaf(self.funding[holder]),
                Policy::Older(self.delay),
            ]),
        ])
    }

    /// Builds `holder`'s commitment for state `n` at balances `bal` (before
    /// the fee), paying commitment fee `fee` from the funder's side, with
    /// revocation point `rev`. Outputs below the dust floor are dropped and
    /// their value counted into the trim.
    ///
    /// `bal` is `[funder, acceptor]` and must already sum to the capacity.
    pub fn commitment(
        &self,
        holder: usize,
        n: u64,
        bal: [u64; 2],
        fee: u64,
        rev: Hash256,
    ) -> Commitment {
        let other = 1 - holder;
        let mut side = bal;
        // The funder pays the commitment fee, as in Lightning. A saturating
        // subtraction keeps a build from panicking on a pathological balance;
        // the state machine never lets the funder fall below the fee.
        side[FUNDER] = side[FUNDER].saturating_sub(fee);

        let to_local = self.to_local_policy(holder, rev);
        let mut outs = Vec::new();
        let mut trimmed_units = 0u64;
        let mut trimmed_outputs = 0u32;

        // The holder's own output is delayed/revocable and must later be swept,
        // so it is created only when it clears dust *and* the sweep fee; a
        // smaller balance goes to the miner fee (see [`TO_LOCAL_DUST`]).
        if side[holder] >= TO_LOCAL_DUST {
            outs.push(to_local.output(Amount::from_units(side[holder])));
        } else if side[holder] > 0 {
            trimmed_units += side[holder];
            trimmed_outputs += 1;
        }
        if side[other] >= MIN_OUTPUT_VALUE {
            outs.push(key_output(self.funding[other], side[other]));
        } else if side[other] > 0 {
            trimmed_units += side[other];
            trimmed_outputs += 1;
        }

        let lock_time = self.number(n) ^ self.obscurer();
        let tx = one_input(self.funding_outpoint_placeholder(), outs, lock_time);
        Commitment {
            tx,
            to_local,
            trimmed_units,
            trimmed_outputs,
        }
    }

    // The funding outpoint is injected by the caller once the funding txid is
    // known; the builder leaves a placeholder so a commitment can be shaped
    // before funding is broadcast, then its input rewritten.
    fn funding_outpoint_placeholder(&self) -> OutPoint {
        OutPoint {
            txid: Hash256::ZERO,
            index: 0,
        }
    }

    /// The message the key at funding leaf `signer` signs over a spend of the
    /// funding output (a commitment or a cooperative close), by the branch of
    /// [`ChannelParams::funding_choices`].
    pub fn funding_sighash(
        &self,
        tx: &Transaction,
        network: crate::address::Network,
        signer: usize,
    ) -> Hash256 {
        self.funding_sighash_at(tx, 0, network, signer)
    }

    /// [`ChannelParams::funding_sighash`] for the funding spent by input
    /// `input`: a splice spends it beside the adder's own coins.
    pub fn funding_sighash_at(
        &self,
        tx: &Transaction,
        input: u32,
        network: crate::address::Network,
        signer: usize,
    ) -> Hash256 {
        policy::sighash(
            tx,
            input,
            network,
            &self.funding_output(),
            &self.funding_policy(),
            signer as u8,
            self.funding_choices(),
        )
    }

    /// Fills the witness of a funding spend with both signatures.
    pub fn complete_funding_spend(
        &self,
        tx: &mut Transaction,
        sigs: [&[u8]; 2],
        pubkeys: [&[u8]; 2],
    ) {
        self.complete_funding_spend_at(tx, 0, sigs, pubkeys);
    }

    /// [`ChannelParams::complete_funding_spend`] for input `input`.
    pub fn complete_funding_spend_at(
        &self,
        tx: &mut Transaction,
        input: usize,
        sigs: [&[u8]; 2],
        pubkeys: [&[u8]; 2],
    ) {
        let keys = [0, 1].map(|i| Satisfaction::Key {
            pubkey: pubkeys[i].to_vec(),
            signature: sigs[i].to_vec(),
        });
        tx.inputs[input].witness = funding_witness(&self.funding_policy(), keys);
    }

    /// A cooperative close paying each party its final balance, the side of
    /// `payer` (the party that proposed the close) less the close fee, dropping
    /// dust into the fee.
    ///
    /// Each output pays the party's **wallet** payout address (`payout[i]`),
    /// not its channel key: a channel key is not in any wallet's address space,
    /// so a close that paid it would leave the funds unspendable. Both sides
    /// build this transaction identically from the payout addresses they
    /// exchanged at open, so their signatures match.
    pub fn cooperative_close(
        &self,
        funding: OutPoint,
        bal: [u64; 2],
        fee: u64,
        payout: [Hash256; 2],
        payer: usize,
    ) -> Commitment {
        let mut side = bal;
        side[payer] = side[payer].saturating_sub(fee);
        let mut outs = Vec::new();
        let mut trimmed_units = 0u64;
        let mut trimmed_outputs = 0u32;
        for (i, &v) in side.iter().enumerate() {
            if v >= MIN_OUTPUT_VALUE {
                outs.push(key_output(payout[i], v));
            } else if v > 0 {
                trimmed_units += v;
                trimmed_outputs += 1;
            }
        }
        let tx = one_input(funding, outs, 0);
        Commitment {
            tx,
            // A close has no to_local; the funding policy is what it spends.
            to_local: self.funding_policy(),
            trimmed_units,
            trimmed_outputs,
        }
    }
}

/// The witness of a spend of the funding output under `policy`: both keys, by
/// the first branch where the condition has several.
fn funding_witness(policy: &Policy, keys: [Satisfaction; 2]) -> Witness {
    let both = Satisfaction::All(keys.into());
    let s = match policy {
        Policy::Any(_) => Satisfaction::Any {
            index: 0,
            branch: Box::new(both),
        },
        _ => both,
    };
    policy::witness(policy, &s)
}

/// The witness size of a spend is counted from both witness fields; a
/// commitment or close spends the funding output under the 2-of-2 policy. This
/// fills a *representative* witness of the right sizes so a fee can be
/// computed before the real signatures exist.
pub fn dummy_funding_witness(policy: &Policy) -> Witness {
    let key = Satisfaction::Key {
        pubkey: vec![0u8; CHANNEL_SCHEME.pubkey_len()],
        signature: vec![0u8; CHANNEL_SCHEME.sig_len()],
    };
    funding_witness(policy, [key.clone(), key])
}

/// The weight of a two-output commitment once fully witnessed: the figure the
/// commitment fee is computed from, so the fee does not depend on which side
/// happens to be dust.
pub fn standard_commitment_weight(params: &ChannelParams) -> u64 {
    // A representative two-output commitment: both balances above dust.
    let half = params.capacity.units() / 2;
    let c = params.commitment(
        FUNDER,
        0,
        [half, params.capacity.units() - half],
        0,
        Hash256::ZERO,
    );
    let mut tx = c.tx;
    tx.inputs[0].witness = dummy_funding_witness(&params.funding_policy());
    tx.weight(WITNESS_DISCOUNT)
}

/// The weight of a two-output cooperative close once fully witnessed.
pub fn standard_close_weight(params: &ChannelParams) -> u64 {
    let half = params.capacity.units() / 2;
    let c = params.cooperative_close(
        OutPoint {
            txid: Hash256::ZERO,
            index: 0,
        },
        [half, params.capacity.units() - half],
        0,
        [Hash256::ZERO, Hash256([1u8; 32])],
        FUNDER,
    );
    let mut tx = c.tx;
    tx.inputs[0].witness = dummy_funding_witness(&params.funding_policy());
    tx.weight(WITNESS_DISCOUNT)
}

/// The fee a penalty pays: the highest fee rate a commitment may pay
/// ([`MAX_COMMIT_FEE_RATE`]) over the penalty's own weight, and never less
/// than the sweep fee. [`penalty_tx`] still caps it at the dust floor.
///
/// The highest rate from the first broadcast, because it cannot be raised
/// later: the network relays no replacement by fee, so a cheaper first
/// version, once in other nodes' pools, would keep any better-paying one out
/// until it confirmed or was evicted. Whatever fee level gets the channel's
/// commitments mined gets the penalty mined too.
pub fn penalty_fee(penalty: &Transaction) -> u64 {
    (MAX_COMMIT_FEE_RATE.saturating_mul(penalty.weight(WITNESS_DISCOUNT)) / 1000).max(SWEEP_FEE)
}

/// The range of cooperative-close fees a party accepts, in units: from the
/// relay minimum rate to [`MAX_COMMIT_FEE_RATE`] over the close's weight, and
/// never less than the sweep fee at the top, which every node proposes.
pub fn close_fee_bounds(params: &ChannelParams) -> (u64, u64) {
    let w = standard_close_weight(params);
    let min = (crate::mempool::MIN_FEE_RATE.saturating_mul(w)).div_ceil(1000);
    let max = (MAX_COMMIT_FEE_RATE.saturating_mul(w) / 1000).max(SWEEP_FEE);
    (min, max)
}

/// The commitment fee, in units, at fee rate `rate` (per thousand weight
/// units), computed from the standard two-output commitment weight.
pub fn commitment_fee(params: &ChannelParams, rate: u64) -> u64 {
    rate.saturating_mul(standard_commitment_weight(params)) / 1000
}

/// What the side that opens a channel keeps in it, on top of what it can
/// send, to pay the highest-tier fee of a close without the other side
/// (the funder pays every commitment's fee): the highest-tier commitment fee
/// of a channel with this to-self `delay` at `base_rate`. It comes back to
/// the funder at a close agreed by both. The weight depends on neither the
/// keys nor the capacity, beyond a capacity too small for two outputs (which
/// [`crate::channel::MIN_CAPACITY`] rules out): only on their sizes and on
/// the delay.
pub fn close_reserve(delay: u16, base_rate: u64) -> u64 {
    reserve(delay, base_rate, None)
}

/// The same in a sealed channel: its condition is 142 units heavier to show.
pub fn sealed_close_reserve(delay: u16, base_rate: u64) -> u64 {
    reserve(delay, base_rate, Some([Hash256::ZERO; 2]))
}

fn reserve(delay: u16, base_rate: u64, seal: Option<[Hash256; 2]>) -> u64 {
    let params = ChannelParams {
        funding: [Hash256::ZERO, Hash256::ZERO],
        // Large enough that no output of the representative commitment is
        // trimmed: the weight is that of a commitment with both outputs.
        capacity: Amount::from_units(crate::consensus::UNITS_PER_COIN),
        delay,
        seal,
    };
    commitment_fee(&params, tier_rate(base_rate, FeeTier::High))
}

/// A penalty transaction: the counterparty broadcast a revoked commitment, and
/// we sweep its `to_local` output through the revocation branch, which needs
/// our key and the revocation secret.
///
/// Built and signed at broadcast time: it needs only our own key.
#[allow(clippy::too_many_arguments)]
pub fn penalty_tx(
    to_local_outpoint: OutPoint,
    to_local_output: &TxOut,
    to_local_policy: &Policy,
    secret: [u8; 32],
    sweep_to: Hash256,
    fee: u64,
    network: crate::address::Network,
    signer: &dyn Signer,
) -> Result<Transaction, SignError> {
    let fee = capped_fee(to_local_output.value.units(), fee);
    let value = to_local_output.value.units().saturating_sub(fee);
    let mut tx = one_input(to_local_outpoint, vec![key_output(sweep_to, value)], 0);
    // Revocation path: choice 0 of the to_local `Any`, leaf 0 (the key),
    // the preimage at leaf 1.
    let m = policy::sighash(&tx, 0, network, to_local_output, to_local_policy, 0, &[0]);
    let s = Satisfaction::Any {
        index: 0,
        branch: Box::new(Satisfaction::All(vec![
            Satisfaction::Key {
                pubkey: signer.pubkey().to_vec(),
                signature: signer.sign(&m)?,
            },
            Satisfaction::Preimage(secret),
        ])),
    };
    tx.inputs[0].witness = policy::witness(to_local_policy, &s);
    Ok(tx)
}

/// The penalty of a sealed channel: the counterparty broadcast a revoked
/// commitment, and whoever has its secret pays the person cheated.
///
/// No key signs it. It pays the channel key that the condition names, and the
/// rule fixes everything else of it but the fee ([`crate::forfeit`]): held
/// here to what the rule lets a miner have.
pub fn forfeit_tx(
    to_local_outpoint: OutPoint,
    to_local_output: &TxOut,
    to_local_policy: &Policy,
    secret: [u8; 32],
    to: Hash256,
    fee: u64,
) -> Transaction {
    let value = to_local_output.value.units();
    let left = value
        .saturating_sub(fee)
        .max(crate::forfeit::least_output(value));
    let mut tx = Transaction {
        version: crate::forfeit::VERSION,
        inputs: vec![TxIn {
            prev_out: to_local_outpoint,
            witness: Witness::default(),
            sequence: crate::forfeit::SEQUENCE,
        }],
        outputs: vec![key_output(to, left)],
        lock_time: crate::forfeit::LOCK_TIME,
    };
    let s = Satisfaction::Any {
        index: 0,
        branch: Box::new(Satisfaction::Forfeit(secret)),
    };
    tx.inputs[0].witness = policy::witness(to_local_policy, &s);
    tx
}

/// The fee of the penalty of a revoked output of `value` that has waited
/// `blocks` blocks since the first one that could take it.
///
/// It starts where the penalty of a classic channel does, at the highest rate
/// a commitment may pay: a thousand times what a pool asks, and still less
/// than ten thousand units, for it weighs little. It can be raised, unlike a
/// signed one: once a block by the step the pools ask
/// ([`crate::mempool::forfeit_replace_step`]), up to the most the rule
/// allows. Computed from the blocks waited, so that a restart goes on.
pub fn forfeit_fee(penalty: &Transaction, value: u64, blocks: u64) -> u64 {
    let most = crate::forfeit::most_fee(value);
    let mut fee = MAX_COMMIT_FEE_RATE.saturating_mul(penalty.weight(WITNESS_DISCOUNT)) / 1000;
    for _ in 0..blocks {
        if fee >= most {
            break;
        }
        fee = fee.saturating_add(crate::mempool::forfeit_replace_step(fee));
    }
    fee.min(most)
}

/// A local sweep: we broadcast our own commitment, and after the delay we take
/// our `to_local` output through the delayed branch, which needs only our key.
///
/// The spend carries the `Older(D)` branch; the chain enforces the age, so the
/// transaction is only valid once the commitment is `D` blocks deep.
pub fn local_sweep_tx(
    to_local_outpoint: OutPoint,
    to_local_output: &TxOut,
    to_local_policy: &Policy,
    sweep_to: Hash256,
    fee: u64,
    network: crate::address::Network,
    signer: &dyn Signer,
) -> Result<Transaction, SignError> {
    let fee = capped_fee(to_local_output.value.units(), fee);
    let value = to_local_output.value.units().saturating_sub(fee);
    let mut tx = one_input(to_local_outpoint, vec![key_output(sweep_to, value)], 0);
    // Delayed path: choice 1 of the `Any`, leaf is the holder's key (leaf 2
    // in the whole tree: other-key=0, preimage=1, holder-key=2; leaf 1 in a
    // sealed channel, whose branch 0 is one leaf).
    let holder_leaf = match to_local_policy {
        Policy::Any(b) if matches!(b.first(), Some(Policy::Forfeit { .. })) => 1u8,
        _ => 2u8,
    };
    let m = policy::sighash(
        &tx,
        0,
        network,
        to_local_output,
        to_local_policy,
        holder_leaf,
        &[1],
    );
    let s = Satisfaction::Any {
        index: 1,
        branch: Box::new(Satisfaction::All(vec![
            Satisfaction::Key {
                pubkey: signer.pubkey().to_vec(),
                signature: signer.sign(&m)?,
            },
            Satisfaction::Older,
        ])),
    };
    tx.inputs[0].witness = policy::witness(to_local_policy, &s);
    Ok(tx)
}

/// A claim of a `to_remote` output: it is a plain key output to us, so we spend
/// it with an ordinary key witness.
pub fn to_remote_claim_tx(
    to_remote_outpoint: OutPoint,
    to_remote_output: &TxOut,
    sweep_to: Hash256,
    fee: u64,
    network: crate::address::Network,
    signer: &dyn Signer,
) -> Result<Transaction, SignError> {
    let fee = capped_fee(to_remote_output.value.units(), fee);
    let value = to_remote_output.value.units().saturating_sub(fee);
    let mut tx = one_input(to_remote_outpoint, vec![key_output(sweep_to, value)], 0);
    let m = tx.sighash(0, network, to_remote_output);
    tx.inputs[0].witness = Witness {
        pubkey: signer.pubkey().to_vec(),
        signature: signer.sign(&m)?,
    };
    Ok(tx)
}

/// Whether a `to_remote` of `value` can be claimed by a transaction the
/// pools relay: its fee, capped so that the claimed output stays at the dust
/// floor (see [`capped_fee`]), must still reach the relay minimum for a key
/// spend.
///
/// # The defect this closes (campaign 10, round 2, `regul`)
///
/// A share of 10,000 to about 10,080 units, created as an output since it
/// clears the dust floor, could pay its claim only a few units of fee: the
/// claim was refused by every pool, again at every block, and the channel
/// stayed closing for good. Such a share is left on chain as dust, the
/// channel settled; it is worth less than the claim would cost.
pub fn claimable(value: u64) -> bool {
    let minimum = crate::mempool::MIN_FEE_RATE
        .saturating_mul(key_spend_weight())
        .div_ceil(1000);
    capped_fee(value, SWEEP_FEE) >= minimum
}

/// The weight of a single ML-DSA-87 key spend, the shape of a funding input
/// and of a `to_remote` claim: base of one input and one output, plus one key
/// witness.
pub fn key_spend_weight() -> u64 {
    let mut tx = one_input(
        OutPoint {
            txid: Hash256::ZERO,
            index: 0,
        },
        vec![key_output(Hash256::ZERO, MIN_OUTPUT_VALUE)],
        0,
    );
    tx.inputs[0].witness = Witness {
        pubkey: vec![0u8; CHANNEL_SCHEME.pubkey_len()],
        signature: vec![0u8; CHANNEL_SCHEME.sig_len()],
    };
    tx.weight(WITNESS_DISCOUNT)
}
