//! From an old state in a block to the penalty that answers it.
//!
//! Nothing here waits, sends or reads a clock: what a node has is an entry,
//! what the chain shows is the transaction that spent the funding of its
//! channel, and there is one answer to both.
//!
//! # One penalty, whoever makes it
//!
//! A penalty carries no signature, and the rule fixes everything of it but
//! its fee ([`crate::forfeit`]). The fee is always **the most the rule lets a
//! miner have**: it depends on the output alone, not on a clock, a height or a
//! number of tries. So every node that answers a cheat makes the same
//! transaction, byte for byte, and there is nothing to bid for between them.
//!
//! It is built by the functions of the channels themselves
//! ([`crate::channel::txbuild`]): the wallet of the person cheated, if it is
//! running, makes the same one.

use super::{Entry, Side};
use crate::amount::Amount;
use crate::channel::txbuild::{forfeit_tx, ChannelParams};
use crate::hash::Hash256;
use crate::seal::{step, LAST};
use crate::sha256::sha256;
use crate::sig::SchemeId;
use crate::tx::{OutPoint, Transaction, TxOut};

/// The state that spent the funding of a channel.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Spent {
    /// The height of its block.
    pub height: u64,
    /// The number of its secret, from 1 on.
    pub k: u32,
    txid: Hash256,
    /// Its outputs under a condition: that of its holder, who waits for it.
    delayed: Vec<(u32, TxOut)>,
}

/// An old state's output that the person cheated can have, and the penalty
/// that gives it to them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Target {
    /// The side that cheated, and the state it had given up.
    pub side: Side,
    pub k: u32,
    /// What it must spend.
    pub output: OutPoint,
    /// The height of its block.
    pub height: u64,
    pub penalty: Transaction,
    /// The first height at which the one who cheated can take it.
    pub deadline: u64,
}

impl Entry {
    /// The channel, as its two wallets have it.
    fn params(&self) -> ChannelParams {
        ChannelParams {
            funding: self.keys,
            capacity: Amount::from_units(self.value),
            delay: self.delay,
            seal: Some(self.starts),
        }
    }

    /// Reads the transaction `tx`, of a block at `height`, that spends the
    /// funding of this channel. `None` if it is no state of it: an agreed
    /// close, or an addition, carry no number.
    pub fn read_spend(&self, tx: &Transaction, height: u64) -> Option<Spent> {
        let k = self.params().state_of(tx).checked_add(1)?;
        if k > LAST {
            return None;
        }
        let delayed = (0..).zip(&tx.outputs);
        let delayed = delayed.filter(|(_, o)| o.scheme == SchemeId::Policy);
        Some(Spent {
            height,
            k: k as u32,
            txid: tx.txid(),
            delayed: delayed.map(|(i, o)| (i, *o)).collect(),
        })
    }

    /// Has a side given up the state `spent`, as far as this entry knows?
    /// Whether that side is the one who published it is for
    /// [`Entry::answer`].
    pub fn may_answer(&self, spent: &Spent) -> bool {
        !spent.delayed.is_empty() && Side::BOTH.iter().any(|s| self.number(*s) >= spent.k)
    }

    /// The penalty for `spent`, if it is a state that its holder had given up
    /// and this entry knows it. `steps` counts the hashes of the chain of
    /// secrets: at most twice [`LAST`].
    pub fn answer(&self, spent: &Spent, steps: &mut u64) -> Option<Target> {
        if !self.may_answer(spent) {
            return None;
        }
        // The nearest secret first: whose state it is, nothing says.
        let mut sides = Side::BOTH.map(|side| (self.number(side), side));
        sides.sort_unstable();
        for (_, side) in sides {
            let Some((latest, x)) = self.latest(side).filter(|(k, _)| *k >= spent.k) else {
                continue;
            };
            let mut x = x;
            for _ in spent.k..latest {
                x = step(&x);
                *steps += 1;
            }
            let lock = self.lock_of(side, &x);
            let found = spent.delayed.iter().find(|(_, o)| o.pubkey_hash == lock);
            if let Some((index, output)) = found {
                let output = (
                    OutPoint {
                        txid: spent.txid,
                        index: *index,
                    },
                    output,
                );
                return Some(self.target(side, spent.k, &x, output, spent.height));
            }
        }
        None
    }

    /// The lock of the delayed output of a state of `side` whose secret is `x`.
    fn lock_of(&self, side: Side, x: &[u8; 32]) -> Hash256 {
        let revoked = Hash256(sha256(x));
        self.params()
            .to_local_policy(side.at(), revoked)
            .lock_hash()
    }

    /// The states that `side` gave up, as far as this entry knows, the latest
    /// first: for a node that has not the block that spent the funding, and
    /// looks for an old state among the outputs not spent.
    pub fn given_up(&self, side: Side) -> GivenUp<'_> {
        self.given_up_from(side, self.latest(side))
    }

    /// The same, from the state `next` on.
    pub fn given_up_from(&self, side: Side, next: Option<(u32, [u8; 32])>) -> GivenUp<'_> {
        GivenUp {
            entry: self,
            side,
            next,
        }
    }

    /// The penalty for the state `old`, its delayed output being `output`, in
    /// a block at `height`.
    pub fn answer_to(&self, old: &Old, outpoint: OutPoint, output: &TxOut, height: u64) -> Target {
        self.target(old.side, old.k, &old.x, (outpoint, output), height)
    }

    /// The penalty for the state `k` of `side`, whose secret is `x`, its
    /// delayed output being there since `height`.
    fn target(
        &self,
        side: Side,
        k: u32,
        x: &[u8; 32],
        (outpoint, output): (OutPoint, &TxOut),
        height: u64,
    ) -> Target {
        let policy = self.params().to_local_policy(side.at(), Hash256(sha256(x)));
        let fee = crate::forfeit::most_fee(output.value.units());
        let cheated = self.keys[1 - side.at()];
        Target {
            side,
            k,
            output: outpoint,
            height,
            penalty: forfeit_tx(outpoint, output, &policy, *x, cheated, fee),
            deadline: height.saturating_add(self.delay.into()),
        }
    }
}

/// A state given up, and the lock of its delayed output.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Old {
    pub side: Side,
    pub k: u32,
    pub lock: Hash256,
    x: [u8; 32],
}

/// What [`Entry::given_up`] walks: four hashes a state.
pub struct GivenUp<'a> {
    entry: &'a Entry,
    side: Side,
    next: Option<(u32, [u8; 32])>,
}

impl GivenUp<'_> {
    /// Where it stands: the next state, and its secret.
    pub fn rest(self) -> Option<(u32, [u8; 32])> {
        self.next
    }
}

impl Iterator for GivenUp<'_> {
    type Item = Old;

    fn next(&mut self) -> Option<Old> {
        let (k, x) = self.next.take()?;
        self.next = (k > 1).then(|| (k - 1, step(&x)));
        Some(Old {
            side: self.side,
            k,
            lock: self.entry.lock_of(self.side, &x),
            x,
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{entry_of, x};
    use super::*;
    use crate::address::Network;
    use crate::channel::keys::{ChannelKey, Signer};
    use crate::channel::txbuild::{self, ACCEPTOR, FUNDER};
    use crate::consensus::WITNESS_DISCOUNT;
    use crate::utxo::{UtxoEntry, UtxoSet};
    use std::collections::HashSet;
    use std::sync::OnceLock;

    const NET: Network = Network::Regtest;
    pub const CAP: u64 = 50_000_000;
    const DELAY: u16 = 144;
    const FUNDING: OutPoint = OutPoint {
        txid: Hash256([9; 32]),
        index: 0,
    };

    fn keys() -> &'static [ChannelKey; 2] {
        static K: OnceLock<[ChannelKey; 2]> = OnceLock::new();
        K.get_or_init(|| [1u8, 2].map(|n| ChannelKey::from_seed(&[n; 32])))
    }

    fn params() -> ChannelParams {
        waiting(DELAY)
    }

    /// The channel of these tests, a side waiting `delay` blocks.
    pub fn waiting(delay: u16) -> ChannelParams {
        ChannelParams {
            funding: [0, 1].map(|i| keys()[i].pubkey_hash()),
            capacity: Amount::from_units(CAP),
            delay,
            seal: Some(Side::BOTH.map(|s| Hash256(x(s, 0)))),
        }
    }

    /// The entry of a channel whose sides gave up these states.
    pub fn given_up(p: &ChannelParams, latest: [u32; 2]) -> Entry {
        let condition = p.funding_policy().encode().try_into().unwrap();
        entry_of(&condition, CAP, latest)
    }

    fn knowing(funder: u32, acceptor: u32) -> Entry {
        given_up(&params(), [funder, acceptor])
    }

    /// The state `n` of `holder`, in the channel `p` of `funding`, as the
    /// wallets build it.
    pub fn state(
        p: &ChannelParams,
        funding: OutPoint,
        (holder, n): (usize, u64),
        bal: [u64; 2],
        fee: u64,
    ) -> txbuild::Commitment {
        let rev = Hash256(sha256(&x(Side::BOTH[holder], n as u32 + 1)));
        let mut c = p.commitment(holder, n, bal, fee, rev);
        c.tx.inputs[0].prev_out = funding;
        c
    }

    fn commitment(holder: usize, n: u64, bal: [u64; 2], fee: u64) -> txbuild::Commitment {
        state(&params(), FUNDING, (holder, n), bal, fee)
    }

    fn answer(e: &Entry, tx: &Transaction) -> (Option<Target>, u64) {
        let mut steps = 0;
        let spent = e.read_spend(tx, 500);
        let found = spent.and_then(|s| e.answer(&s, &mut steps));
        (found, steps)
    }

    /// The rules of a block at `next` on a penalty of `target`, whose output
    /// is `output`.
    fn judge(target: &Target, output: &TxOut, next: u64) -> Result<Amount, String> {
        let mut u = UtxoSet::new();
        let held = UtxoEntry {
            output: *output,
            height: 500,
            is_coinbase: false,
        };
        u.insert(target.output, held);
        crate::validate::check_transaction(&target.penalty, &u, NET, next, &mut HashSet::new())
            .map_err(|e| format!("{e:?}"))
    }

    /// Every state given up, of both sides and at each level of fee, has its
    /// penalty: the one the wallets' own function makes, and the rules take
    /// it, at the most they let a miner have. The state in force has none.
    #[test]
    fn every_old_state_has_its_penalty_and_the_last_one_has_none() {
        let e = knowing(7, 6);
        let bal = [CAP - 9_000_000, 9_000_000];
        for (holder, given_up) in [(FUNDER, 7u64), (ACCEPTOR, 6)] {
            let victim = params().funding[1 - holder];
            for n in 0..10 {
                for fee in [20_000, 200_000, 2_000_000] {
                    let c = commitment(holder, n, bal, fee);
                    let (found, steps) = answer(&e, &c.tx);
                    // State n is given up by the secret n + 1.
                    if n + 1 > given_up {
                        assert_eq!(found, None, "state {n} of {holder} is in force");
                        continue;
                    }
                    let t = found.unwrap_or_else(|| panic!("state {n} of {holder}"));
                    assert!(steps <= 13);
                    let own = c.tx.outputs[0];
                    let most = crate::forfeit::most_fee(own.value.units());
                    let secret = x(Side::BOTH[holder], n as u32 + 1);
                    let op = OutPoint {
                        txid: c.tx.txid(),
                        index: 0,
                    };
                    let same = txbuild::forfeit_tx(op, &own, &c.to_local, secret, victim, most);
                    assert_eq!(t.penalty.encode(), same.encode());
                    assert_eq!((t.output, t.side.at(), u64::from(t.k)), (op, holder, n + 1));
                    assert_eq!(t.deadline, 500 + u64::from(DELAY));
                    assert_eq!(t.penalty.weight(WITNESS_DISCOUNT), 919);
                    assert_eq!(judge(&t, &own, 501), Ok(Amount::from_units(most)));
                }
            }
        }
    }

    /// What spends a funding without being an old state is left alone: a close
    /// agreed by both, a state whose delayed output was too small to exist, a
    /// number past the end of the chain, a state of another channel.
    #[test]
    fn what_is_no_old_state_is_left_alone() {
        let e = knowing(7, 7);
        let to = [Hash256([7; 32]); 2];
        let bal = [CAP - 9_000_000, 9_000_000];
        let close = params().cooperative_close(FUNDING, bal, 20_000, to, FUNDER);
        assert_eq!(e.read_spend(&close.tx, 500), None);

        let poor = commitment(ACCEPTOR, 2, [CAP, 0], 20_000);
        let spent = e.read_spend(&poor.tx, 500).unwrap();
        assert!(!e.may_answer(&spent));
        assert_eq!(answer(&e, &poor.tx), (None, 0));

        let good = commitment(FUNDER, 2, bal, 20_000);
        assert!(e.may_answer(&e.read_spend(&good.tx, 500).unwrap()));
        let mut far = good.tx.clone();
        for (number, read) in [(0, false), (1, true), (LAST, true), (LAST + 1, false)] {
            far.lock_time = number ^ params().obscurer();
            assert_eq!(e.read_spend(&far, 500).is_some(), read, "{number}");
        }

        let mut other = good.tx;
        other.outputs[0].pubkey_hash = Hash256([8; 32]);
        assert_eq!(answer(&e, &other).0, None);
    }

    /// The last units of a side: under the least output that can be taken
    /// back, its old state has none, and they are the miner's. At it, the
    /// penalty leaves the least an output may hold.
    #[test]
    fn the_last_units_of_a_side_are_lost() {
        let (e, fee) = (knowing(7, 7), 20_000);
        let dust = txbuild::TO_LOCAL_DUST;
        for left in [dust - 1, dust] {
            let bal = [CAP - left, left];
            let c = commitment(ACCEPTOR, 2, bal, fee);
            let all: u64 = c.tx.outputs.iter().map(|o| o.value.units()).sum();
            let found = answer(&e, &c.tx).0;
            if left < dust {
                assert_eq!((found, all), (None, CAP - fee - left));
                continue;
            }
            assert_eq!(all, CAP - fee);
            let paid = found.unwrap().penalty.outputs[0].value.units();
            assert_eq!(paid, crate::forfeit::least_output(dust));
            assert_eq!(paid, 10_000);
        }
    }

    /// A node that knows an older state than the one published waits: the
    /// seal that answers may still come.
    #[test]
    fn a_later_seal_answers_what_an_older_one_could_not() {
        let bal = [CAP - 9_000_000, 9_000_000];
        let tx = commitment(FUNDER, 5, bal, 20_000).tx;
        let before = knowing(5, 5);
        let spent = before.read_spend(&tx, 500).unwrap();
        assert!(!before.may_answer(&spent));
        assert_eq!(before.answer(&spent, &mut 0), None);
        let after = knowing(6, 5);
        assert!(after.may_answer(&spent));
        assert_eq!(after.answer(&spent, &mut 0).unwrap().k, 6);
    }

    /// Without the block, the lock alone finds the state, and the penalty is
    /// the same to the byte.
    #[test]
    fn the_lock_of_an_output_finds_its_state() {
        let e = knowing(40, 12);
        let bal = [CAP - 9_000_000, 9_000_000];
        for (side, n) in [(Side::Funder, 0), (Side::Funder, 39), (Side::Acceptor, 11)] {
            let c = commitment(side.at(), n, bal, 20_000);
            let out = c.tx.outputs[0];
            let old: Vec<_> = Side::BOTH
                .iter()
                .flat_map(|s| e.given_up(*s))
                .filter(|o| o.lock == out.pubkey_hash)
                .collect();
            let [old] = &old[..] else {
                panic!("{} states for one lock", old.len());
            };
            let op = OutPoint {
                txid: c.tx.txid(),
                index: 0,
            };
            let found = e.answer_to(old, op, &out, 500);
            assert_eq!(Some(found), answer(&e, &c.tx).0);
        }
        let all = |s| e.given_up(s).map(|o| o.k).collect::<Vec<_>>();
        assert_eq!(all(Side::Acceptor), (1..=12).rev().collect::<Vec<_>>());
        assert_eq!(knowing(0, 3).given_up(Side::Funder).count(), 0);
    }

    /// How long a search by lock lasts at the far end of a channel, both
    /// sides. Run by hand: `--ignored --nocapture`.
    #[test]
    #[ignore = "a measure, for a release build"]
    fn measure_the_search_by_lock() {
        let e = knowing(LAST as u32, LAST as u32);
        let mut u = UtxoSet::new();
        for i in 0..1_000_000u32 {
            let mut h = [0; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            let output = txbuild::key_output(Hash256(sha256(&h)), 20_000);
            let (height, is_coinbase) = (1, false);
            let op = OutPoint {
                txid: Hash256(h),
                index: 0,
            };
            u.insert(
                op,
                UtxoEntry {
                    output,
                    height,
                    is_coinbase,
                },
            );
        }
        let start = std::time::Instant::now();
        let states = Side::BOTH.iter().flat_map(|s| e.given_up(*s));
        let locks: Vec<_> = states.map(|o| o.lock).collect();
        let hashed = start.elapsed();
        let found = locks.iter().filter(|l| u.knows(l)).count();
        let looked = start.elapsed() - hashed;
        println!(
            "{} states: {hashed:?} of hashes, {looked:?} of lookups",
            locks.len()
        );
        assert_eq!(found, 0);
    }
}
