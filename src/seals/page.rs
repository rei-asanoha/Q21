//! `getseals` and its answer: whole entries, in the order of their outputs.
//!
//! A node that knows nothing yet asks for what comes after an output, and so
//! walks through the table of another, page by page.
//!
//! | `getseals` | Bytes |
//! |---|---|
//! | after which output: 1 and the output, or 0 for the first | 1 + 36, or 1 |
//! | how many entries at the most, from 1 to 500 | 2 |
//!
//! | `seals` | Bytes |
//! |---|---|
//! | the `after` of the question | 1 + 36, or 1 |
//! | 1 if more follow, else 0 | 1 |
//! | how many entries | 2 |
//! | each: output, the two keys, the two starts, the delay, then for each side `k` and `x[k]`, zeros for none | 36 + 64 + 64 + 2 + 72 |
//!
//! An entry carries all that its condition is made of, and not the condition:
//! whoever gets it builds that again, and looks for it in its own chain. What
//! the output holds is not said either: the chain does.

use super::{Entry, Latest, Seal, Side, LAST};
use crate::hash::Hash256;
use crate::ser::{ReadError, Reader, Writer};
use crate::tx::OutPoint;

/// The most entries of a page: 119 kB.
pub const MOST: u16 = 500;
/// The size of an entry in a page.
const TOLD_LEN: usize = 36 + 2 * 32 + 2 * 32 + 2 + 2 * 36;

/// What is asked of a peer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Question {
    pub after: Option<OutPoint>,
    pub most: u16,
}

impl Question {
    /// For one entry alone, if the peer has it; else the next one.
    pub fn only(o: &OutPoint) -> Question {
        let mut before = *o;
        // The output just before this one, in the order of a table.
        if before.index > 0 {
            before.index -= 1;
        } else {
            before.index = u32::MAX;
            for b in before.txid.0.iter_mut().rev() {
                let (less, none) = b.overflowing_sub(1);
                *b = less;
                if !none {
                    break;
                }
            }
        }
        Question {
            after: (before < *o).then_some(before),
            most: 1,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(40);
        write_after(&mut w, &self.after);
        w.bytes(&self.most.to_le_bytes());
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Question, ReadError> {
        let mut r = Reader::new(data);
        let after = read_after(&mut r)?;
        let most = read_u16(&mut r)?;
        r.expect_end()?;
        if !(1..=MOST).contains(&most) {
            return Err(ReadError::InvalidValue);
        }
        Ok(Question { after, most })
    }
}

/// An entry as one node tells it to another.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Told {
    funding: OutPoint,
    /// Its value is not told: 0 here.
    entry: Entry,
}

impl Told {
    pub fn new(funding: OutPoint, entry: &Entry) -> Told {
        Told {
            funding,
            entry: Entry {
                value: 0,
                ..entry.clone()
            },
        }
    }

    pub fn funding(&self) -> OutPoint {
        self.funding
    }

    /// The states given up, each as a seal with its condition: an entry is
    /// worth what its seals are, and they are checked like any other.
    pub fn seals(&self) -> impl Iterator<Item = Seal> + '_ {
        let of = |side| self.entry.seal(self.funding, side, true);
        Side::BOTH.into_iter().filter_map(of)
    }
}

/// The answer to a [`Question`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Page {
    pub after: Option<OutPoint>,
    pub more: bool,
    pub entries: Vec<Told>,
}

impl Page {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(40 + self.entries.len() * TOLD_LEN);
        write_after(&mut w, &self.after);
        w.u8(self.more.into());
        w.bytes(&(self.entries.len() as u16).to_le_bytes());
        for Told { funding, entry } in &self.entries {
            write_output(&mut w, funding);
            for h in entry.keys.iter().chain(&entry.starts) {
                w.bytes(h.as_bytes());
            }
            w.bytes(&entry.delay.to_le_bytes());
            entry.write_latest(&mut w);
        }
        w.finish()
    }

    /// Reads an answer. What no node that follows the format sends is an
    /// error, its sender's fault: entries out of order, or at or before the
    /// output they should follow; an entry without any state given up; more
    /// to come after nothing.
    pub fn decode(data: &[u8]) -> Result<Page, ReadError> {
        let mut r = Reader::new(data);
        let after = read_after(&mut r)?;
        let more = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(ReadError::InvalidValue),
        };
        let n = usize::from(read_u16(&mut r)?);
        if n > usize::from(MOST) || n * TOLD_LEN != r.remaining() || (more && n == 0) {
            return Err(ReadError::InvalidValue);
        }
        let mut entries: Vec<Told> = Vec::with_capacity(n);
        let mut last = after;
        for _ in 0..n {
            let funding = read_output(&mut r)?;
            let mut two = || Ok([Hash256(r.array32()?), Hash256(r.array32()?)]);
            let (keys, starts) = (two()?, two()?);
            let delay = read_u16(&mut r)?;
            let latest = Entry::read_latest(&mut r)?;
            let some = latest.iter().any(|l| l.is_some());
            if last.is_some_and(|l| funding <= l) || delay == 0 || !some {
                return Err(ReadError::InvalidValue);
            }
            last = Some(funding);
            entries.push(Told {
                funding,
                entry: Entry {
                    keys,
                    starts,
                    delay,
                    value: 0,
                    latest,
                },
            });
        }
        r.expect_end()?;
        Ok(Page {
            after,
            more,
            entries,
        })
    }
}

impl Entry {
    /// For each side, `k` and `x[k]`, or zeros.
    pub(super) fn write_latest(&self, w: &mut Writer) {
        for latest in &self.latest {
            let (k, x) = latest.unwrap_or_default();
            w.u32(k).bytes(&x);
        }
    }

    pub(super) fn read_latest(r: &mut Reader<'_>) -> Result<Latest, ReadError> {
        let mut latest = [None; 2];
        for of_side in &mut latest {
            let (k, x) = (r.u32()?, r.array32()?);
            if u64::from(k) > LAST || (k == 0 && x != [0; 32]) {
                return Err(ReadError::InvalidValue);
            }
            *of_side = (k > 0).then_some((k, x));
        }
        Ok(latest)
    }
}

fn write_output(w: &mut Writer, o: &OutPoint) {
    w.bytes(o.txid.as_bytes()).u32(o.index);
}

fn read_output(r: &mut Reader<'_>) -> Result<OutPoint, ReadError> {
    Ok(OutPoint {
        txid: Hash256(r.array32()?),
        index: r.u32()?,
    })
}

fn write_after(w: &mut Writer, after: &Option<OutPoint>) {
    w.u8(after.is_some().into());
    if let Some(o) = after {
        write_output(w, o);
    }
}

fn read_after(r: &mut Reader<'_>) -> Result<Option<OutPoint>, ReadError> {
    match r.u8()? {
        0 => Ok(None),
        1 => read_output(r).map(Some),
        _ => Err(ReadError::InvalidValue),
    }
}

fn read_u16(r: &mut Reader<'_>) -> Result<u16, ReadError> {
    Ok(u16::from_le_bytes([r.u8()?, r.u8()?]))
}

#[cfg(test)]
mod tests {
    use super::super::table::tests::{entry, out};
    use super::*;

    fn told(n: u64, funder: u32, acceptor: u32) -> Told {
        Told::new(out(n), &entry(77, funder, acceptor))
    }

    fn page(after: Option<u64>, more: bool, entries: Vec<Told>) -> Page {
        Page {
            after: after.map(out),
            more,
            entries,
        }
    }

    /// The bytes that nodes exchange, against another program.
    #[test]
    fn the_bytes_of_a_page_are_frozen() {
        let hex = |b: &[u8]| Hash256(crate::sha256::sha256(b)).to_hex();
        let asked = Question {
            after: Some(out(7)),
            most: 500,
        };
        assert_eq!(asked.encode().len(), 39);
        assert_eq!(
            hex(&asked.encode()),
            "8d3910de77c9b438a4f19c02e270eed117e96848b3551eb77e5f5e2c2e04f342"
        );
        let first = Question {
            after: None,
            most: 1,
        };
        assert_eq!(first.encode(), [0, 1, 0]);
        let answer = page(Some(7), true, vec![told(8, 5, 0), told(9, 3, 262_144)]);
        let bytes = answer.encode();
        assert_eq!(bytes.len(), 37 + 1 + 2 + 2 * 238);
        assert_eq!(
            hex(&bytes),
            "abcee6427c589e9d9e41c9540f741db7a508d294bb8ee960b5a5195380cf6013"
        );
    }

    #[test]
    fn questions_and_pages_read_back() {
        for after in [None, Some(out(0)), Some(out(u64::MAX))] {
            for most in [1, 2, 499, 500] {
                let asked = Question { after, most };
                assert_eq!(Question::decode(&asked.encode()), Ok(asked));
            }
        }
        let many = (1..=500).map(|n| told(n, n as u32, 1)).collect();
        for p in [
            page(None, false, vec![]),
            page(Some(3), false, vec![]),
            page(None, true, vec![told(1, 0, 4)]),
            page(Some(0), true, many),
        ] {
            assert_eq!(Page::decode(&p.encode()), Ok(p));
        }
    }

    /// Everything no honest node sends.
    #[test]
    fn a_page_that_breaks_the_format_is_refused() {
        for most in [0, 501, u16::MAX] {
            let asked = Question { after: None, most };
            assert_eq!(
                Question::decode(&asked.encode()),
                Err(ReadError::InvalidValue)
            );
        }
        let bad = [
            ("more after nothing", page(None, true, vec![])),
            (
                "out of order",
                page(None, false, vec![told(2, 1, 0), told(1, 1, 0)]),
            ),
            (
                "twice the same",
                page(None, false, vec![told(2, 1, 0), told(2, 1, 0)]),
            ),
            (
                "before the question",
                page(Some(2), false, vec![told(1, 1, 0)]),
            ),
            (
                "the very one of the question",
                page(Some(2), false, vec![told(2, 1, 0)]),
            ),
            ("no state given up", page(None, false, vec![told(2, 0, 0)])),
            (
                "a number past the end",
                page(None, false, vec![told(2, 1, 262_145)]),
            ),
            (
                "too many",
                page(None, false, (0..501).map(|n| told(n, 1, 0)).collect()),
            ),
        ];
        for (what, p) in bad {
            assert_eq!(
                Page::decode(&p.encode()),
                Err(ReadError::InvalidValue),
                "{what}"
            );
        }
        let good = page(Some(0), true, vec![told(1, 1, 0), told(2, 1, 0)]).encode();
        assert!(Page::decode(&good).is_ok());
        for n in 0..good.len() {
            let read = Page::decode(&good[..n]);
            assert!(read.is_err(), "cut at {n}");
            // What is announced and not there is refused before it is read.
            if n >= 40 {
                assert_eq!(read, Err(ReadError::InvalidValue), "cut at {n}");
            }
        }
        let mut longer = good.clone();
        longer.push(0);
        assert!(Page::decode(&longer).is_err());
        // One place changed: the flags, no delay, a secret under number 0.
        for (at, byte) in [(0, 2), (37, 2), (good.len() - 1, 1)] {
            let mut other = good.clone();
            other[at] = byte;
            assert!(Page::decode(&other).is_err(), "{at}");
        }
        let mut other = good;
        other[40 + 36 + 128..][..2].copy_from_slice(&[0, 0]);
        assert!(Page::decode(&other).is_err(), "no delay");
    }

    /// The question for one entry begins just before it, whatever its bytes.
    #[test]
    fn a_question_for_one_entry_is_answered_by_it() {
        let low = |b: u8, index: u32| {
            let mut txid = [0u8; 32];
            txid[30] = b;
            OutPoint {
                txid: Hash256(txid),
                index,
            }
        };
        for (o, before) in [
            (low(1, 5), Some(low(1, 4))),
            (low(1, 0), {
                let mut o = low(0, u32::MAX);
                o.txid.0[31] = 0xff;
                Some(o)
            }),
            (low(0, 0), None),
        ] {
            let asked = Question::only(&o);
            assert_eq!((asked.after, asked.most), (before, 1));
            assert!(asked.after < Some(o));
        }
    }

    /// An entry told is worth its seals, each with the condition.
    #[test]
    fn an_entry_told_is_its_seals() {
        let e = entry(77, 5, 9);
        let all: Vec<Seal> = Told::new(out(1), &e).seals().collect();
        let of = |side| e.seal(out(1), side, true).unwrap();
        assert_eq!(all, Side::BOTH.map(of));
        assert_eq!(told(1, 0, 9).seals().count(), 1);
    }
}
