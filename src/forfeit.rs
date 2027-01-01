//! `Forfeit`: the penalty of a payment channel that needs no signature.
//!
//! A person who publishes a balance he gave up loses what that old balance
//! left him: the other side takes it, with the secret received when the
//! balance was given up. Until this rule, the taking needed the **signature**
//! of the person cheated, hence that person's own program, awake in time.
//! [`Policy::Forfeit`] replaces the signature by a rule: whoever knows the
//! secret may publish the spend, and the spend can do nothing but pay the
//! person cheated.
//!
//! # What the rule demands
//!
//! `Forfeit { rev, to }` is satisfied by 32 bytes whose SHA-256 is `rev`, in
//! a transaction that ([`check`]):
//!
//! 1. has exactly one input and one output;
//! 2. pays that output to the key hash `to`, under [`SCHEME`];
//! 3. for at least [`least_output`]: the value spent minus [`most_fee`]
//!    (20,000 units, or 0.01 % of an output above 2 Q21), and never less
//!    than the dust floor;
//! 4. carries the version, sequence and lock time that every payment of this
//!    program carries: [`VERSION`], [`SEQUENCE`], [`LOCK_TIME`].
//!
//! No time lock and no age: the spend is valid as soon as the output exists,
//! in the same block too.
//!
//! # What anyone can change in it
//!
//! With no signature, anyone who sees the spend can rewrite it: its fee, up
//! to [`most_fee`], and nothing else. Not who is paid. For one fee
//! there is one transaction and one id, whoever builds it. A miner that
//! rewrites it to keep the whole fee is expected, and is the reward for
//! publishing it. **Nothing may be built on the id of such a spend before it
//! is in a block.** The mempool holds one per output, and trades it for one
//! that pays clearly more ([`crate::mempool::forfeit_replace_step`]).
//!
//! # Why three fields no rule reads are fixed
//!
//! Version, sequence and lock time mean nothing today, and a signature
//! covers them everywhere else: whoever signs answers for them. Here nobody
//! signs. The day one of them means something, a lock time that is enforced
//! or a version read another way, whoever relays a penalty would choose that
//! meaning for the person cheated: one that is valid in a year only, say,
//! sitting in every pool. Fixed from the first block that reads a `Forfeit`,
//! they can never be used so, and a later rule can still say otherwise for
//! the transactions that are signed.
//!
//! # Where it may stand
//!
//! Directly under the `Any` at the top of a policy, once: see
//! [`Policy::decode_with`]. Inside an `All` its transaction shape would bind
//! conditions it was not written for; deeper, or twice, it adds nothing a
//! channel needs.
//!
//! # When
//!
//! From [`activation_height`] on. Below it, in a block and in the mempool,
//! the tag is an unknown node, as it was before this rule existed. A policy
//! is only revealed by the spend: an output locked to one that holds a
//! `Forfeit` looks like any other, and one made below the height is stuck
//! until the height, whatever branch its owner wants.
//!
//! [`Policy::Forfeit`]: crate::policy::Policy::Forfeit
//! [`Policy::decode_with`]: crate::policy::Policy::decode_with

use crate::address::Network;
use crate::consensus::{
    FORFEIT_ACTIVATION_MAINNET, FORFEIT_ACTIVATION_REGTEST, FORFEIT_ACTIVATION_TESTNET,
    FORFEIT_FEE_MOST, FORFEIT_FEE_PART, MIN_OUTPUT_VALUE,
};
use crate::hash::Hash256;
use crate::policy::PolicyError;
use crate::sig::SchemeId;
use crate::tx::Transaction;

/// The scheme of the output a `Forfeit` pays: the only one the keys of a
/// channel use. Part of consensus: `to` is a key hash and says nothing of its
/// scheme, and under another one the same 32 bytes could be nobody's.
pub const SCHEME: SchemeId = SchemeId::MlDsa87;

/// The version of a `Forfeit` spend: the one of every transaction this
/// program makes.
pub const VERSION: u32 = 1;

/// The sequence of its input: the largest, the one of every payment and of
/// every transaction of a channel. Read as a relative delay one day, it
/// would be the value that asks for none.
pub const SEQUENCE: u32 = u32::MAX;

/// Its lock time: none.
pub const LOCK_TIME: u64 = 0;

/// The most a `Forfeit` spend of an output of `value` units may leave to the
/// miner: [`FORFEIT_FEE_MOST`], or one part in [`FORFEIT_FEE_PART`] of the
/// value when that is more.
pub const fn most_fee(value: u64) -> u64 {
    let part = value / FORFEIT_FEE_PART;
    if part > FORFEIT_FEE_MOST {
        part
    } else {
        FORFEIT_FEE_MOST
    }
}

/// The least an output of a `Forfeit` spend may hold, for a spent output of
/// `value` units.
///
/// The dust floor wins for a small output: one of 25,000 units may leave
/// 15,000 to the miner, not 20,000.
pub const fn least_output(value: u64) -> u64 {
    let least = value.saturating_sub(most_fee(value));
    if least > MIN_OUTPUT_VALUE {
        least
    } else {
        MIN_OUTPUT_VALUE
    }
}

/// Does `tx` do nothing but pay `to`, for a spent output of `value` units?
///
/// Everything a `Forfeit` demands of the transaction. The secret is checked
/// where it is read, in the policy.
pub fn check(tx: &Transaction, value: u64, to: &Hash256) -> Result<(), PolicyError> {
    let ([input], [output]) = (tx.inputs.as_slice(), tx.outputs.as_slice()) else {
        return Err(PolicyError::ForfeitShape {
            inputs: tx.inputs.len(),
            outputs: tx.outputs.len(),
        });
    };
    if (tx.version, input.sequence, tx.lock_time) != (VERSION, SEQUENCE, LOCK_TIME) {
        return Err(PolicyError::ForfeitField);
    }
    if output.scheme != SCHEME || output.pubkey_hash != *to {
        return Err(PolicyError::ForfeitPaysAnother);
    }
    let minimum = least_output(value);
    let received = output.value.units();
    if received < minimum {
        return Err(PolicyError::ForfeitPaysTooLittle { minimum, received });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Activation
// ---------------------------------------------------------------------------

/// Is the rule in force at `height` on `network`? `height` is that of the
/// block that would contain the spend: its own in block validation, the tip
/// plus one in the mempool.
pub fn is_active(network: Network, height: u64) -> bool {
    height >= activation_height(network)
}

/// Has `network` a height for the rule? False on mainnet.
pub fn may_appear_on(network: Network) -> bool {
    activation_height(network) != u64::MAX
}

/// Height from which the rule is in force; `u64::MAX` means never. The
/// compiled-in [`scheduled_activation`], except in an audit build whose tests
/// moved it with `audit_set_activation_height`.
pub fn activation_height(network: Network) -> u64 {
    #[cfg(feature = "audit")]
    if let Some(h) = audit_activation::get(network) {
        return h;
    }
    scheduled_activation(network)
}

/// The activation height compiled into this binary for `network`.
pub const fn scheduled_activation(network: Network) -> u64 {
    match network {
        Network::Mainnet => FORFEIT_ACTIVATION_MAINNET,
        Network::Testnet => FORFEIT_ACTIVATION_TESTNET,
        Network::Regtest => FORFEIT_ACTIVATION_REGTEST,
    }
}

/// Does `network` have a height before which the rule is closed and after
/// which it is open? False on regtest, open from block 1, and where it never
/// opens. Only where there is one must the peers be told apart: see
/// [`crate::net::reads_forfeits`].
pub fn has_transition(network: Network) -> bool {
    let h = activation_height(network);
    h > 1 && h != u64::MAX
}

/// Moves the activation height of `network` for this process. Audit builds
/// only, never mainnet; set once per process and network, exactly as
/// [`crate::policy::audit_set_activation_height`].
#[cfg(feature = "audit")]
pub fn audit_set_activation_height(network: Network, height: u64) {
    audit_activation::set(network, height);
}

#[cfg(feature = "audit")]
mod audit_activation {
    use crate::address::Network;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Zero means not moved: the genesis holds no transaction.
    static MAINNET: AtomicU64 = AtomicU64::new(0);
    static TESTNET: AtomicU64 = AtomicU64::new(0);
    static REGTEST: AtomicU64 = AtomicU64::new(0);

    fn slot(network: Network) -> &'static AtomicU64 {
        match network {
            Network::Mainnet => &MAINNET,
            Network::Testnet => &TESTNET,
            Network::Regtest => &REGTEST,
        }
    }

    pub fn get(network: Network) -> Option<u64> {
        match slot(network).load(Ordering::SeqCst) {
            0 => None,
            h => Some(h),
        }
    }

    pub fn set(network: Network, height: u64) {
        assert!(height >= 1, "the genesis cannot carry a spend");
        assert!(network != Network::Mainnet, "mainnet never opens the rule");
        match slot(network).compare_exchange(0, height, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => {}
            Err(h) if h == height => {}
            Err(h) => panic!("{network:?} forfeit activation already moved to {h}, not {height}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amount::Amount;
    use crate::tx::{OutPoint, TxIn, TxOut, Witness};

    const TO: Hash256 = Hash256([7; 32]);

    fn tx(inputs: usize, outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: 1,
            inputs: (0..inputs)
                .map(|i| TxIn {
                    prev_out: OutPoint {
                        txid: Hash256([1; 32]),
                        index: i as u32,
                    },
                    witness: Witness::default(),
                    sequence: u32::MAX,
                })
                .collect(),
            outputs,
            lock_time: 0,
        }
    }

    fn pays(value: u64) -> TxOut {
        TxOut {
            value: Amount::from_units(value),
            scheme: SCHEME,
            pubkey_hash: TO,
        }
    }

    #[test]
    fn the_least_output_is_the_value_minus_the_fee_and_never_dust() {
        assert_eq!(least_output(1_000_000), 980_000);
        assert_eq!(least_output(30_001), 10_001);
        assert_eq!(least_output(30_000), 10_000);
        assert_eq!(least_output(29_999), 10_000);
        assert_eq!(least_output(10_000), 10_000);
        assert_eq!(least_output(0), 10_000);
        // Two Q21 is where the part takes over from the fixed amount.
        assert_eq!(most_fee(200_009_999), 20_000);
        assert_eq!(most_fee(200_010_000), 20_001);
        assert_eq!(least_output(200_010_000), 200_010_000 - 20_001);
        // The largest channel, every unit there will ever be, and past it.
        assert_eq!(most_fee(crate::channel::MAX_CAPACITY), 2_100_000_000);
        assert_eq!(most_fee(crate::consensus::MAX_SUPPLY), 210_000_010_000);
        assert_eq!(least_output(u64::MAX), u64::MAX - u64::MAX / 10_000);
    }

    /// A larger output never has a smaller least: no value where splitting or
    /// growing an output by a unit takes from the person cheated.
    #[test]
    fn the_least_output_grows_with_the_value() {
        let around = [
            0u64,
            10_000,
            30_000,
            200_000_000,
            200_010_000,
            21_000_000_000_000,
        ];
        for a in around {
            for v in a.saturating_sub(3)..a + 3 {
                assert!(least_output(v) <= least_output(v + 1), "{v}");
            }
        }
    }

    #[test]
    fn the_spend_does_nothing_but_pay_the_person_cheated() {
        let v = 1_000_000;
        assert_eq!(check(&tx(1, vec![pays(980_000)]), v, &TO), Ok(()));
        assert_eq!(check(&tx(1, vec![pays(v)]), v, &TO), Ok(()));
        for (i, o) in [(0, 1), (1, 0), (2, 1), (1, 2), (2, 2)] {
            assert_eq!(
                check(&tx(i, vec![pays(980_000); o]), v, &TO),
                Err(PolicyError::ForfeitShape {
                    inputs: i,
                    outputs: o
                })
            );
        }
        assert_eq!(
            check(&tx(1, vec![pays(979_999)]), v, &TO),
            Err(PolicyError::ForfeitPaysTooLittle {
                minimum: 980_000,
                received: 979_999
            })
        );
        let mut other = pays(980_000);
        other.pubkey_hash.0[31] ^= 1;
        assert_eq!(
            check(&tx(1, vec![other]), v, &TO),
            Err(PolicyError::ForfeitPaysAnother)
        );
        for scheme in (0..=u8::MAX).filter_map(SchemeId::from_u8) {
            let mut o = pays(980_000);
            o.scheme = scheme;
            assert_eq!(
                check(&tx(1, vec![o]), v, &TO).is_ok(),
                scheme == SCHEME,
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn the_fields_nobody_signs_have_one_value() {
        let good = tx(1, vec![pays(980_000)]);
        let changes: [fn(&mut Transaction); 6] = [
            |t| t.version = 0,
            |t| t.version = 2,
            |t| t.inputs[0].sequence = 0,
            |t| t.inputs[0].sequence = u32::MAX - 1,
            |t| t.lock_time = 1,
            |t| t.lock_time = u64::MAX,
        ];
        for change in changes {
            let mut t = good.clone();
            change(&mut t);
            assert_eq!(check(&t, 1_000_000, &TO), Err(PolicyError::ForfeitField));
        }
        assert_eq!(check(&good, 1_000_000, &TO), Ok(()));
    }

    /// Never on mainnet, open from block 1 on regtest, and on testnet from
    /// the height every node must be upgraded before.
    #[test]
    fn each_network_has_its_height() {
        for h in [0, 1, 1_000_000, u64::MAX - 1] {
            assert!(!is_active(Network::Mainnet, h));
        }
        assert_eq!(scheduled_activation(Network::Mainnet), u64::MAX);
        assert_eq!(scheduled_activation(Network::Testnet), 15_050);
        assert!(!is_active(Network::Testnet, 15_049));
        assert!(is_active(Network::Testnet, 15_050));
        assert!(has_transition(Network::Testnet));
        assert!(!is_active(Network::Regtest, 0));
        assert!(is_active(Network::Regtest, 1));
        assert!(!has_transition(Network::Mainnet));
        assert!(!has_transition(Network::Regtest));
    }
}

/// The pool and the relay, where only the inside of the crate can look. The
/// rest is in `tests/forfeit.rs`.
#[cfg(test)]
pub(crate) mod testing {
    use crate::amount::Amount;
    use crate::hash::Hash256;
    use crate::policy::{self, Policy, Satisfaction};
    use crate::sha256::sha256;
    use crate::sig::SchemeId;
    use crate::tx::{OutPoint, Transaction, TxIn, TxOut};
    use crate::utxo::UtxoEntry;

    pub const SECRET: [u8; 32] = [0x5e; 32];
    pub const VALUE: u64 = 1_000_000;

    /// The revocable output of a channel. The owner's key is nobody's: these
    /// tests take the other branch.
    pub fn condition() -> Policy {
        Policy::Any(vec![
            Policy::Forfeit {
                rev: Hash256(sha256(&SECRET)),
                to: Hash256([3; 32]),
            },
            Policy::All(vec![
                Policy::Key {
                    scheme: SchemeId::MlDsa87,
                    pubkey_hash: Hash256([2; 32]),
                },
                Policy::Older(5),
            ]),
        ])
    }

    /// An output of [`VALUE`] under [`condition`], as `n` says.
    pub fn output(n: u8) -> (OutPoint, UtxoEntry) {
        (
            OutPoint {
                txid: Hash256([n; 32]),
                index: 0,
            },
            UtxoEntry {
                output: condition().output(Amount::from_units(VALUE)),
                height: 1,
                is_coinbase: false,
            },
        )
    }

    pub fn penalty(op: OutPoint, fee: u64) -> Transaction {
        let s = Satisfaction::Any {
            index: 0,
            branch: Box::new(Satisfaction::Forfeit(SECRET)),
        };
        Transaction {
            version: 1,
            inputs: vec![TxIn {
                prev_out: op,
                witness: policy::witness(&condition(), &s),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOut {
                value: Amount::from_units(VALUE - fee),
                scheme: super::SCHEME,
                pubkey_hash: Hash256([3; 32]),
            }],
            lock_time: 0,
        }
    }

    /// A pool filled by others with what pays as much refuses an ordinary
    /// penalty; the one this node makes for somebody else goes in, and no
    /// richer one pushes it out. It is not the node's own.
    #[test]
    fn a_full_pool_does_not_keep_a_penalty_out() {
        use crate::address::Network;
        use crate::mempool::{Mempool, MempoolError};
        let net = Network::Regtest;
        let mut utxo = crate::utxo::UtxoSet::new();
        for n in 1..=9 {
            let (op, e) = output(n);
            utxo.insert(op, e);
        }
        let of = |n: u8, fee| penalty(output(n).0, fee);
        let mut pool = Mempool::with_capacity(4 * of(1, 0).encode().len());
        for n in 1..=4 {
            pool.accept(&of(n, 19_000), &utxo, net, 1).unwrap();
        }
        let real = of(5, 19_000);
        let refused = pool.accept(&real, &utxo, net, 1);
        assert_eq!(refused, Err(MempoolError::FullAndUnderpaid));
        let id = pool.accept_penalty(&real, &utxo, net, 1).unwrap();
        for n in 6..=9 {
            let _ = pool.accept(&of(n, 20_000), &utxo, net, 1);
        }
        assert!(pool.contains(&id), "pushed out");
        assert!(pool.ordered_local_transactions().is_empty());
        let again = pool.accept_penalty(&real, &utxo, net, 1);
        assert_eq!(again, Err(MempoolError::AlreadyPresent));
    }

    /// The whole of the rule through the validator and the pool, with no
    /// signature anywhere: it holds in a build without ML-DSA too, where the
    /// attacks of `tests/forfeit.rs`, which need real coins, are not built.
    #[test]
    fn the_rule_holds_in_a_build_that_verifies_no_signature() {
        use crate::address::Network;
        use crate::mempool::{Mempool, MempoolError};
        use crate::policy::PolicyError as P;
        use crate::validate::{check_transaction, ValidationError as V};
        let net = Network::Regtest;
        let (op, e) = output(1);
        let mut utxo = crate::utxo::UtxoSet::new();
        utxo.insert(op, e);
        let judge = |t: &Transaction, height: u64| {
            let block = check_transaction(t, &utxo, net, height, &mut Default::default());
            let pool = Mempool::new().accept(t, &utxo, net, height - 1);
            assert_eq!(
                pool.err(),
                block.clone().err().map(MempoolError::Validation),
                "the pool and a block disagree"
            );
            block
        };
        let good = penalty(op, 20_000);
        assert_eq!(judge(&good, 2), Ok(Amount::from_units(20_000)));
        type Change = fn(&mut Transaction);
        let wrong: [(Change, P); 6] = [
            (|t| t.inputs[0].witness.signature[1] ^= 1, P::WrongPreimage),
            (
                |t| t.inputs[0].witness.signature.push(0),
                P::ExtraWitnessData(1),
            ),
            (|t| t.lock_time = 1, P::ForfeitField),
            (
                |t| t.outputs[0].pubkey_hash = Hash256([4; 32]),
                P::ForfeitPaysAnother,
            ),
            (
                |t| {
                    let half = Amount::from_units(400_000);
                    t.outputs[0].value = half;
                    let o = t.outputs[0];
                    t.outputs.push(o);
                },
                P::ForfeitShape {
                    inputs: 1,
                    outputs: 2,
                },
            ),
            (
                |t| t.outputs[0].value = Amount::from_units(VALUE - 20_001),
                P::ForfeitPaysTooLittle {
                    minimum: VALUE - 20_000,
                    received: VALUE - 20_001,
                },
            ),
        ];
        for (change, why) in wrong {
            let mut t = good.clone();
            change(&mut t);
            assert_eq!(judge(&t, 2), Err(V::Policy(why)));
        }
    }

    /// A full pool still trades a penalty for a better one, and pushes
    /// nothing out for it: the two have the same size, to the byte.
    #[test]
    fn a_full_pool_takes_a_better_penalty_and_pushes_nothing_out() {
        use crate::address::Network;
        use crate::mempool::{Mempool, MempoolError};
        let net = Network::Regtest;
        let mut utxo = crate::utxo::UtxoSet::new();
        let ops: Vec<OutPoint> = (1..=3)
            .map(|n| {
                let (op, e) = output(n);
                utxo.insert(op, e);
                op
            })
            .collect();
        let size = penalty(ops[0], 100).encode().len();
        let mut m = Mempool::with_capacity(2 * size);
        // The cheapest of all, and the one that is raised.
        let poor = penalty(ops[1], 50);
        m.accept(&poor, &utxo, net, 10).unwrap();
        m.accept(&penalty(ops[0], 100), &utxo, net, 10).unwrap();
        assert_eq!(m.bytes(), 2 * size, "full");
        for fee in [1_100, 2_100, 20_000] {
            let better = penalty(ops[0], fee);
            assert_eq!(m.accept(&better, &utxo, net, 10), Ok(better.txid()));
            assert_eq!((m.len(), m.bytes()), (2, 2 * size));
            assert!(m.contains(&poor.txid()), "the cheapest is still there");
        }
        // The first penalty of a third output gets in as anyone does.
        assert_eq!(
            m.accept(&penalty(ops[2], 50), &utxo, net, 10),
            Err(MempoolError::FullAndUnderpaid)
        );
        let third = penalty(ops[2], 5_000);
        m.accept(&third, &utxo, net, 10).unwrap();
        assert!(!m.contains(&poor.txid()), "the cheapest made room");
        assert_eq!(m.len(), 2);
    }

    /// What was replaced can still be asked for by whom it was announced to;
    /// the oldest give way, and nothing of it is pending any more.
    #[test]
    fn a_replaced_penalty_is_kept_for_those_who_ask_and_the_oldest_give_way() {
        use crate::address::Network;
        use crate::mempool::{forfeit_replace_step, Mempool, OUTBID_MAX};
        let net = Network::Regtest;
        let mut utxo = crate::utxo::UtxoSet::new();
        let mut m = Mempool::new();
        let mut replaced = Vec::new();
        for n in 0..33u8 {
            let (op, e) = output(n);
            utxo.insert(op, e);
            let mut held = penalty(op, 1_000);
            m.accept(&held, &utxo, net, 10).unwrap();
            let mut fee = 1_000 + forfeit_replace_step(1_000);
            while fee <= 20_000 {
                let next = penalty(op, fee);
                m.on_block_connected(&crate::chain::genesis_block(net));
                m.accept(&next, &utxo, net, 10).unwrap();
                replaced.push(std::mem::replace(&mut held, next));
                fee += forfeit_replace_step(fee);
            }
            assert_eq!(m.announced(&held.txid()), Some(&held));
        }
        assert_eq!((m.len(), replaced.len()), (33, 528));
        let (old, kept) = replaced.split_at(replaced.len() - OUTBID_MAX);
        assert!(old.iter().all(|t| m.announced(&t.txid()).is_none()));
        for t in kept {
            assert_eq!(m.announced(&t.txid()), Some(t));
            assert!(m.get(&t.txid()).is_none() && !m.contains(&t.txid()));
        }
        assert_eq!(m.select_for_block(u64::MAX).len(), 33);
    }

    /// One raised by a stranger does not become easier to push out of the
    /// node that submitted it.
    #[test]
    fn the_node_s_own_penalty_is_never_pushed_out_even_once_raised() {
        use crate::address::Network;
        use crate::mempool::{Mempool, MempoolError};
        let net = Network::Regtest;
        let mut utxo = crate::utxo::UtxoSet::new();
        let ops: Vec<OutPoint> = (1..=2)
            .map(|n| {
                let (op, e) = output(n);
                utxo.insert(op, e);
                op
            })
            .collect();
        let size = penalty(ops[0], 100).encode().len();
        let mut m = Mempool::with_capacity(size);
        m.accept_local(&penalty(ops[0], 100), &utxo, net, 10)
            .unwrap();
        let raised = penalty(ops[0], 1_100);
        m.accept(&raised, &utxo, net, 10).unwrap();
        assert_eq!(
            m.accept(&penalty(ops[1], 20_000), &utxo, net, 10),
            Err(MempoolError::FullAndUnderpaid)
        );
        assert!(m.contains(&raised.txid()));
    }
}
