//! The per-channel append-only journal: the durable record of everything the
//! state machine must never lose across a crash.
//!
//! # The shape of the guarantee
//!
//! Each fact is a [`Record`] appended to one file, framed with its length and
//! a checksum, and the file is `fsync`ed before [`Journal::append`] returns. A
//! caller that waits for `append` to return therefore knows the record is on
//! stable storage before it does anything a crash could not take back — reveal
//! a secret, acknowledge an update, broadcast. That ordering is where the
//! safety invariants live (see [`crate::channel::machine`]).
//!
//! # Surviving a torn write
//!
//! A crash can stop a write anywhere, but only in the last frame. Opening reads
//! records in order; a frame that runs past the end of the file, a bad
//! checksum on the very last frame, or zeros running to the end of the file
//! (what a power cut leaves on many file systems) is the half-written tail of
//! the interrupted append, cut off before anything is appended after it. Anything
//! else — a bad checksum with frames after it, or a record that passes its
//! checksum but does not decode — is corruption or a newer version's record:
//! the journal is refused and left untouched (see [`scan`]). The truncation
//! tests cut the file at every byte offset and check that replay always yields
//! a clean prefix of the records.
//!
//! The initial creation of the file uses the atomic tmp+fsync+rename+dir-fsync
//! dance ([`atomic_write`]), so a crash during creation leaves either no file
//! or a complete empty one, never a directory entry pointing at nothing.

use crate::channel::txbuild::ChannelParams;
use crate::hash::Hash256;
use crate::ser::{ReadError, Reader, Writer};
use crate::sha256::sha256;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// A balance pair, `[funder, acceptor]`.
pub type Balances = [u64; 2];

/// One durable fact. Appended in the order the machine must persist them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// The channel's parameters, written once at creation.
    Opened {
        channel_id: Hash256,
        /// Our own index: `0` funder, `1` acceptor.
        our_index: u8,
        funding: [Hash256; 2],
        capacity: u64,
        delay: u16,
        funding_depth: u16,
        our_pubkey: Vec<u8>,
        their_pubkey: Vec<u8>,
        /// Each party's wallet payout address, `[funder, acceptor]`, exchanged
        /// at open and used to build a cooperative close that pays spendable
        /// wallet outputs.
        payout: [Hash256; 2],
        /// The wallet key index our channel key derives from, written with
        /// the rest so no crash can leave a journal without it. `None` in
        /// journals written before it was (see [`Record::KeyIndex`]).
        key_index: Option<u32>,
        /// A random salt drawn when the channel was created and mixed into
        /// our revocation root, so that no two channel instances share a
        /// revocation secret — not even two channels on the same key and the
        /// same channel id, as a wallet restored from its backup code opens
        /// again (campaign 14, T3-1). `None` in journals written before it
        /// was: those keep the unsalted root they announced their points from.
        revocation_salt: Option<[u8; 32]>,
        /// Of a sealed channel, the start of our own chain of secrets
        /// ([`crate::seal`]): it derives from the salted root, by many hashes
        /// a start of the node need not make again. `None`, a classic one.
        seal: Option<Hash256>,
    },
    /// Of a sealed channel, the start of the other side's chain. Written
    /// before the points that come with it, and never followed by another.
    Start { start: Hash256 },
    /// The funding outpoint is known (funding transaction built).
    Funded {
        funding_txid: Hash256,
        funding_index: u32,
    },
    /// We hold a counterparty-signed commitment at `state`: we can enforce it.
    /// The three tier signatures are the counterparty's, over our commitment.
    LocalCommit {
        state: u64,
        balances: Balances,
        their_tier_sigs: [Vec<u8>; 3],
    },
    /// We have signed the counterparty's commitment at `state`.
    RemoteCommit { state: u64, balances: Balances },
    /// We have revealed our revocation secret for `state`.
    RevocationSent { state: u64 },
    /// We hold the counterparty's revocation secret for `state`.
    RevocationRecv { state: u64, secret: [u8; 32] },
    /// The counterparty announced its revocation point for `state`. Persisted
    /// so a resend after a crash can rebuild the counterparty's commitment.
    TheirPoint { state: u64, point: Hash256 },
    /// The funding is buried to the agreed depth; the channel is open.
    Ready,
    /// A cooperative close was agreed at `fee`, charged to the funder (the
    /// record of journals written before the payer was recorded).
    ClosingCoop { fee: u64 },
    /// A cooperative close was agreed at `fee`, charged to `payer` — the
    /// party that proposed it.
    ClosingCoopBy { fee: u64, payer: u8 },
    /// The funder's signed funding transaction, kept until it confirms: it is
    /// broadcast only once the acceptor's signature over our first commitment
    /// is held, and again after a crash that lost it from the mempool.
    FundingTx { tx: Vec<u8> },
    /// The wallet key index our channel key derives from, so a restart finds
    /// the key directly instead of searching for it. Written by 0.4.10
    /// candidates after the opening record, and still for a journal found by
    /// search; the opening record now carries the index itself.
    KeyIndex { index: u32 },
    /// We moved to force-close (we or the peer will broadcast a commitment).
    Forcing,
    /// We punished a revoked broadcast.
    Penalised,
    /// The channel is settled on chain.
    Closed,
    /// The counterparty's revealed secrets in compact form, written by a
    /// compaction in place of every [`Record::RevocationRecv`]: the highest
    /// revoked state and the few shachain entries that derive every secret
    /// revealed so far (see [`crate::shachain::Store::entries`]).
    Revocations {
        state: u64,
        entries: Vec<([u8; 32], u64)>,
    },
    /// The block height at which the funding transaction confirmed: where a
    /// restarted node starts looking for a spend of the funding output it may
    /// have missed while it was down.
    Confirmed { height: u64 },
    /// The counterparty's signature over the cooperative close at `fee`. With
    /// it the close can be rebuilt and broadcast again until it confirms, after
    /// a crash that lost it from the mempool.
    CloseSigned { fee: u64, signature: Vec<u8> },
    /// Both sides proposed `state` at once. The peer's proposal follows as our
    /// LocalCommit at that state; neither becomes the channel's state: both
    /// are merged into the next one (see [`crate::channel::machine`]).
    Crossed { state: u64 },
    /// The sequence number of the last signed control message we sent: never
    /// signed again (see [`crate::channel::messages::control_message`]).
    ControlSent { seq: u64 },
    /// The sequence number of the last signed control message accepted from
    /// the peer: one at or below it is a replay.
    ControlRecv { seq: u64 },
    /// We gave the channel up: our funding can never confirm, a coin it
    /// spends being spent on chain by another transaction, buried. Settled
    /// like [`Record::Closed`]; the journal is kept, never deleted.
    Abandoned,
    /// A splice: `adder` puts `add` more units into the channel with `tx`,
    /// which spends the funding output at `old_funding` (for `old_capacity`)
    /// in its input `funding_input` and pays the new funding output in its
    /// output 0. From `state` on, commitments spend the new funding. The
    /// adder keeps its own coins' witnesses in `tx`; the other side, the
    /// stripped transaction it received.
    Splice {
        state: u64,
        adder: u8,
        add: u64,
        old_capacity: u64,
        old_funding: (Hash256, u32),
        funding_input: u32,
        tx: Vec<u8>,
    },
    /// The adder: the other side's signature of the splice's funding input.
    SpliceSig { signature: Vec<u8> },
    /// The adder: the splice, fully signed and ready for the chain.
    SpliceTx { tx: Vec<u8> },
    /// The splice is buried to the funding depth, and we revealed the secret
    /// of the last state on the old funding.
    SpliceLocked,
}

const R_OPENED: u8 = 1;
const R_FUNDED: u8 = 2;
const R_LOCAL_COMMIT: u8 = 3;
const R_REMOTE_COMMIT: u8 = 4;
const R_REVOCATION_SENT: u8 = 5;
const R_REVOCATION_RECV: u8 = 6;
const R_READY: u8 = 7;
const R_CLOSING_COOP: u8 = 8;
const R_FORCING: u8 = 9;
const R_PENALISED: u8 = 10;
const R_CLOSED: u8 = 11;
const R_THEIR_POINT: u8 = 12;
const R_REVOCATIONS: u8 = 13;
const R_CONFIRMED: u8 = 14;
const R_CLOSE_SIGNED: u8 = 15;
const R_CROSSED: u8 = 16;
const R_CLOSING_COOP_BY: u8 = 17;
const R_FUNDING_TX: u8 = 18;
const R_KEY_INDEX: u8 = 19;
/// [`Record::Opened`] with its key index.
const R_OPENED_INDEXED: u8 = 20;
const R_CONTROL_SENT: u8 = 21;
const R_CONTROL_RECV: u8 = 22;
const R_ABANDONED: u8 = 23;
const R_SPLICE: u8 = 24;
const R_SPLICE_SIG: u8 = 25;
const R_SPLICE_TX: u8 = 26;
const R_SPLICE_LOCKED: u8 = 27;
/// [`Record::Opened`] with its revocation salt (and its key index, if any).
/// A version that cannot read it refuses the journal and leaves it untouched.
const R_OPENED_SALTED: u8 = 28;
/// [`Record::Opened`] of a sealed channel: the same, salt compulsory, then the
/// start of our chain. An earlier version cannot read it either, and leaves
/// the journal of a sealed channel untouched, its channel not loaded.
const R_OPENED_SEALED: u8 = 29;
const R_START: u8 = 30;

/// Most shachain entries a [`Record::Revocations`] may carry.
const MAX_STORE_ENTRIES: usize = crate::shachain::MAX_ENTRIES;

impl Record {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(64);
        match self {
            Record::Opened {
                channel_id,
                our_index,
                funding,
                capacity,
                delay,
                funding_depth,
                our_pubkey,
                their_pubkey,
                payout,
                key_index,
                revocation_salt,
                seal,
            } => {
                let tag = if seal.is_some() {
                    R_OPENED_SEALED
                } else if revocation_salt.is_some() {
                    R_OPENED_SALTED
                } else if key_index.is_some() {
                    R_OPENED_INDEXED
                } else {
                    R_OPENED
                };
                w.u8(tag).bytes(channel_id.as_bytes()).u8(*our_index);
                w.bytes(funding[0].as_bytes()).bytes(funding[1].as_bytes());
                w.u64(*capacity);
                w.bytes(&delay.to_le_bytes())
                    .bytes(&funding_depth.to_le_bytes());
                w.var_bytes(our_pubkey).var_bytes(their_pubkey);
                w.bytes(payout[0].as_bytes()).bytes(payout[1].as_bytes());
                // A sealed channel always has its salt: see `Machine::bootstrap`.
                let salt = revocation_salt.or(seal.map(|_| [0; 32]));
                if let Some(salt) = &salt {
                    match key_index {
                        Some(index) => {
                            w.u8(1).u32(*index);
                        }
                        None => {
                            w.u8(0);
                        }
                    }
                    w.bytes(salt);
                } else if let Some(index) = key_index {
                    w.u32(*index);
                }
                if let Some(start) = seal {
                    w.bytes(start.as_bytes());
                }
            }
            Record::Start { start } => {
                w.u8(R_START).bytes(start.as_bytes());
            }
            Record::Funded {
                funding_txid,
                funding_index,
            } => {
                w.u8(R_FUNDED)
                    .bytes(funding_txid.as_bytes())
                    .u32(*funding_index);
            }
            Record::LocalCommit {
                state,
                balances,
                their_tier_sigs,
            } => {
                w.u8(R_LOCAL_COMMIT)
                    .u64(*state)
                    .u64(balances[0])
                    .u64(balances[1]);
                for s in their_tier_sigs {
                    w.var_bytes(s);
                }
            }
            Record::RemoteCommit { state, balances } => {
                w.u8(R_REMOTE_COMMIT)
                    .u64(*state)
                    .u64(balances[0])
                    .u64(balances[1]);
            }
            Record::RevocationSent { state } => {
                w.u8(R_REVOCATION_SENT).u64(*state);
            }
            Record::RevocationRecv { state, secret } => {
                w.u8(R_REVOCATION_RECV).u64(*state).bytes(secret);
            }
            Record::TheirPoint { state, point } => {
                w.u8(R_THEIR_POINT).u64(*state).bytes(point.as_bytes());
            }
            Record::Ready => {
                w.u8(R_READY);
            }
            Record::ClosingCoop { fee } => {
                w.u8(R_CLOSING_COOP).u64(*fee);
            }
            Record::Forcing => {
                w.u8(R_FORCING);
            }
            Record::Penalised => {
                w.u8(R_PENALISED);
            }
            Record::Closed => {
                w.u8(R_CLOSED);
            }
            Record::Revocations { state, entries } => {
                w.u8(R_REVOCATIONS).u64(*state).u8(entries.len() as u8);
                for (secret, index) in entries {
                    w.bytes(secret).u64(*index);
                }
            }
            Record::Confirmed { height } => {
                w.u8(R_CONFIRMED).u64(*height);
            }
            Record::CloseSigned { fee, signature } => {
                w.u8(R_CLOSE_SIGNED).u64(*fee).var_bytes(signature);
            }
            Record::Crossed { state } => {
                w.u8(R_CROSSED).u64(*state);
            }
            Record::ClosingCoopBy { fee, payer } => {
                w.u8(R_CLOSING_COOP_BY).u64(*fee).u8(*payer);
            }
            Record::FundingTx { tx } => {
                w.u8(R_FUNDING_TX).var_bytes(tx);
            }
            Record::KeyIndex { index } => {
                w.u8(R_KEY_INDEX).u32(*index);
            }
            Record::ControlSent { seq } => {
                w.u8(R_CONTROL_SENT).u64(*seq);
            }
            Record::ControlRecv { seq } => {
                w.u8(R_CONTROL_RECV).u64(*seq);
            }
            Record::Abandoned => {
                w.u8(R_ABANDONED);
            }
            Record::Splice {
                state,
                adder,
                add,
                old_capacity,
                old_funding,
                funding_input,
                tx,
            } => {
                w.u8(R_SPLICE).u64(*state).u8(*adder).u64(*add);
                w.u64(*old_capacity)
                    .bytes(old_funding.0.as_bytes())
                    .u32(old_funding.1);
                w.u32(*funding_input).var_bytes(tx);
            }
            Record::SpliceSig { signature } => {
                w.u8(R_SPLICE_SIG).var_bytes(signature);
            }
            Record::SpliceTx { tx } => {
                w.u8(R_SPLICE_TX).var_bytes(tx);
            }
            Record::SpliceLocked => {
                w.u8(R_SPLICE_LOCKED);
            }
        }
        w.finish()
    }

    fn decode(data: &[u8]) -> Result<Record, ReadError> {
        let mut r = Reader::new(data);
        let tag = r.u8()?;
        let rec = match tag {
            R_OPENED | R_OPENED_INDEXED | R_OPENED_SALTED | R_OPENED_SEALED => {
                let channel_id = Hash256(r.array32()?);
                let our_index = r.u8()?;
                let funding = [Hash256(r.array32()?), Hash256(r.array32()?)];
                let capacity = r.u64()?;
                let delay = u16::from_le_bytes([r.u8()?, r.u8()?]);
                let funding_depth = u16::from_le_bytes([r.u8()?, r.u8()?]);
                let our_pubkey = r.var_bytes()?.to_vec();
                let their_pubkey = r.var_bytes()?.to_vec();
                let payout = [Hash256(r.array32()?), Hash256(r.array32()?)];
                let (key_index, revocation_salt) = match tag {
                    R_OPENED_INDEXED => (Some(r.u32()?), None),
                    R_OPENED_SALTED | R_OPENED_SEALED => {
                        let key_index = match r.u8()? {
                            0 => None,
                            1 => Some(r.u32()?),
                            _ => return Err(ReadError::InvalidValue),
                        };
                        (key_index, Some(r.array32()?))
                    }
                    _ => (None, None),
                };
                let seal = match tag {
                    R_OPENED_SEALED => Some(Hash256(r.array32()?)),
                    _ => None,
                };
                Record::Opened {
                    channel_id,
                    our_index,
                    funding,
                    capacity,
                    delay,
                    funding_depth,
                    our_pubkey,
                    their_pubkey,
                    payout,
                    key_index,
                    revocation_salt,
                    seal,
                }
            }
            R_START => Record::Start {
                start: Hash256(r.array32()?),
            },
            R_FUNDED => Record::Funded {
                funding_txid: Hash256(r.array32()?),
                funding_index: r.u32()?,
            },
            R_LOCAL_COMMIT => {
                let state = r.u64()?;
                let balances = [r.u64()?, r.u64()?];
                let their_tier_sigs = [
                    r.var_bytes()?.to_vec(),
                    r.var_bytes()?.to_vec(),
                    r.var_bytes()?.to_vec(),
                ];
                Record::LocalCommit {
                    state,
                    balances,
                    their_tier_sigs,
                }
            }
            R_REMOTE_COMMIT => Record::RemoteCommit {
                state: r.u64()?,
                balances: [r.u64()?, r.u64()?],
            },
            R_REVOCATION_SENT => Record::RevocationSent { state: r.u64()? },
            R_REVOCATION_RECV => Record::RevocationRecv {
                state: r.u64()?,
                secret: r.array32()?,
            },
            R_THEIR_POINT => Record::TheirPoint {
                state: r.u64()?,
                point: Hash256(r.array32()?),
            },
            R_READY => Record::Ready,
            R_CLOSING_COOP => Record::ClosingCoop { fee: r.u64()? },
            R_FORCING => Record::Forcing,
            R_PENALISED => Record::Penalised,
            R_CLOSED => Record::Closed,
            R_REVOCATIONS => {
                let state = r.u64()?;
                let n = r.u8()? as usize;
                if n > MAX_STORE_ENTRIES {
                    return Err(ReadError::InvalidValue);
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    entries.push((r.array32()?, r.u64()?));
                }
                Record::Revocations { state, entries }
            }
            R_CONFIRMED => Record::Confirmed { height: r.u64()? },
            R_CROSSED => Record::Crossed { state: r.u64()? },
            R_KEY_INDEX => Record::KeyIndex { index: r.u32()? },
            R_CONTROL_SENT => Record::ControlSent { seq: r.u64()? },
            R_CONTROL_RECV => Record::ControlRecv { seq: r.u64()? },
            R_ABANDONED => Record::Abandoned,
            R_FUNDING_TX => Record::FundingTx {
                tx: r.var_bytes()?.to_vec(),
            },
            R_CLOSING_COOP_BY => Record::ClosingCoopBy {
                fee: r.u64()?,
                payer: r.u8()?,
            },
            R_CLOSE_SIGNED => Record::CloseSigned {
                fee: r.u64()?,
                signature: r.var_bytes()?.to_vec(),
            },
            R_SPLICE => Record::Splice {
                state: r.u64()?,
                adder: r.u8()?,
                add: r.u64()?,
                old_capacity: r.u64()?,
                old_funding: (Hash256(r.array32()?), r.u32()?),
                funding_input: r.u32()?,
                tx: r.var_bytes()?.to_vec(),
            },
            R_SPLICE_SIG => Record::SpliceSig {
                signature: r.var_bytes()?.to_vec(),
            },
            R_SPLICE_TX => Record::SpliceTx {
                tx: r.var_bytes()?.to_vec(),
            },
            R_SPLICE_LOCKED => Record::SpliceLocked,
            _ => return Err(ReadError::InvalidValue),
        };
        r.expect_end()?;
        Ok(rec)
    }
}

/// Reconstructs the parameters of a classic channel from the opening record.
/// That of a sealed one lacks the start of the other side.
impl Record {
    pub fn params(&self) -> Option<ChannelParams> {
        if let Record::Opened {
            funding,
            capacity,
            delay,
            seal: None,
            ..
        } = self
        {
            Some(ChannelParams {
                funding: *funding,
                capacity: crate::amount::Amount::from_units(*capacity),
                delay: *delay,
                seal: None,
            })
        } else {
            None
        }
    }
}

/// A 4-byte checksum: the first four bytes of the record's SHA-256. Enough to
/// catch a torn tail; the journal is not an adversarial setting, the writer is
/// ourselves.
fn checksum(bytes: &[u8]) -> [u8; 4] {
    sha256(bytes)[..4].try_into().unwrap()
}

/// Writes `bytes` to `path` atomically: a temporary file, flushed and
/// `fsync`ed, renamed over the target, then the directory `fsync`ed so the
/// rename itself is durable.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Cuts the file at `path` back to `len` and `fsync`s, through a handle of
/// its own: one opened to append writes at the end and nothing else, and on
/// Windows it may not change the length of its file (as in
/// [`Journal::open`], which cuts a torn tail the same way).
pub(crate) fn cut(path: &Path, len: u64) -> io::Result<()> {
    let f = OpenOptions::new().write(true).open(path)?;
    f.set_len(len)?;
    f.sync_all()
}

/// Appends `bytes` to `file`, the file at `path` opened to append, through
/// `write`. On an error the file is cut back to the length it had: the part
/// a full disk let through would otherwise stay, and whatever is appended
/// next would sit behind it. Gives back the error, with that length if the
/// cut failed too.
pub(crate) fn append_whole(
    path: &Path,
    file: &mut File,
    bytes: &[u8],
    write: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
) -> Result<(), (io::Error, Option<u64>)> {
    let len = file.metadata().map_err(|e| (e, None))?.len();
    write(file, bytes).map_err(|e| {
        let stuck = cut(path, len).is_err();
        (e, stuck.then_some(len))
    })
}

/// The append-only journal of one channel. It holds no open file between
/// writes: a node may track many idle channels, and each would otherwise
/// keep a file handle for its whole life.
pub struct Journal {
    path: PathBuf,
    /// Records in the file: replayed at open, then appended or rewritten.
    records: usize,
    /// The length the file had before an append that failed and whose bytes
    /// could not be cut off then: they are cut before the next append.
    cut_to: Option<u64>,
}

/// One record, framed: its length, its checksum, its body.
fn frame(record: &Record) -> Vec<u8> {
    let body = record.encode();
    let mut frame = Vec::with_capacity(body.len() + 8);
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&checksum(&body));
    frame.extend_from_slice(&body);
    frame
}

impl Journal {
    /// Opens the journal at `path`, creating an empty one atomically if it
    /// does not exist, and returns it with every intact record replayed.
    pub fn open(path: impl AsRef<Path>) -> io::Result<(Journal, Vec<Record>)> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            atomic_write(&path, &[])?;
        }
        let mut raw = Vec::new();
        File::open(&path)?.read_to_end(&mut raw)?;
        // Corruption anywhere but the tail, or a record this version cannot
        // read, refuses the journal and writes nothing: cutting there would
        // destroy every record after it, the secrets that enforce the channel
        // among them. The file stays as it is, for a newer version or a
        // backup to recover.
        let (records, good) = scan(&raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("channel journal {}: {e}; left untouched", path.display()),
            )
        })?;
        // A torn tail — the half-written frame of an interrupted append — is
        // cut off before anything is appended after it. Left in place, every
        // record appended later would sit behind it, invisible to the next
        // replay: lost at the next restart.
        if good < raw.len() {
            let f = OpenOptions::new().write(true).open(&path)?;
            f.set_len(good as u64)?;
            f.sync_all()?;
            eprintln!(
                "notice: channel journal {}: the last {} bytes, an interrupted write, were cut; \
                 {} records kept",
                path.display(),
                raw.len() - good,
                records.len()
            );
        }
        let count = records.len();
        Ok((
            Journal {
                path,
                records: count,
                cut_to: None,
            },
            records,
        ))
    }

    /// Appends one record and `fsync`s before returning: on return, the record
    /// is durable. On an error the file is cut back to its length before the
    /// append: the part of the frame a full disk let through would otherwise
    /// stay, and every record appended after it would sit behind a corrupt
    /// frame, the whole journal refused at the next start.
    pub fn append(&mut self, record: &Record) -> io::Result<()> {
        self.append_with(&frame(record), |file, bytes| file.write_all(bytes))
    }

    /// [`Journal::append`] of the framed `bytes`, written by `write`.
    fn append_with(
        &mut self,
        bytes: &[u8],
        write: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(len) = self.cut_to {
            cut(&self.path, len)?;
            self.cut_to = None;
        }
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        let durable = |f: &mut File, b: &[u8]| {
            write(f, b)?;
            f.flush()?;
            f.sync_all()
        };
        if let Err((e, stuck)) = append_whole(&self.path, &mut file, bytes, durable) {
            self.cut_to = stuck;
            return Err(e);
        }
        self.records += 1;
        Ok(())
    }

    /// Replaces the whole journal with `records`, atomically: a crash leaves
    /// either the old file or the new one, complete ([`atomic_write`]). Used to
    /// compact a long journal into the few records that rebuild the same state.
    pub fn rewrite(&mut self, records: &[Record]) -> io::Result<()> {
        let bytes: Vec<u8> = records.iter().flat_map(frame).collect();
        atomic_write(&self.path, &bytes)?;
        self.records = records.len();
        self.cut_to = None;
        Ok(())
    }

    /// Records in the journal file.
    pub fn records(&self) -> usize {
        self.records
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Reads every intact record from the raw journal bytes, stopping at the first
/// torn or corrupt frame. A diagnostic reading: [`Journal::open`] tells a
/// torn tail from corruption and refuses the latter.
pub fn replay(raw: &[u8]) -> Vec<Record> {
    replay_prefix(raw).0
}

/// Why a journal is refused rather than repaired.
#[derive(Debug, PartialEq, Eq)]
pub enum Corruption {
    /// A frame before the last fails its checksum: not a torn append.
    BadChecksum { offset: usize },
    /// A frame passes its checksum but holds no record this version reads:
    /// written by a newer version, or corrupt in a way a checksum missed.
    Undecodable { offset: usize },
}

impl std::fmt::Display for Corruption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Corruption::BadChecksum { offset } => {
                write!(
                    f,
                    "a record at byte {offset} is corrupt, with records after it"
                )
            }
            Corruption::Undecodable { offset } => write!(
                f,
                "the record at byte {offset} cannot be read (written by a newer version?)"
            ),
        }
    }
}

/// Whether every byte of `raw` from `from` on is zero.
fn zeros_to_end(raw: &[u8], from: usize) -> bool {
    raw.get(from..)
        .is_some_and(|rest| rest.iter().all(|b| *b == 0))
}

/// The longest run of zeros an interrupted append can leave: its frame, at
/// most a block's size, rounded up by the file system. Longer, the zeros
/// cover records that were written: the journal is refused, not cut back to
/// an older copy of the channel (round 2 of red-team campaign 9).
pub const TORN_ZEROS_MAX: usize = crate::consensus::MAX_BLOCK_SIZE + 64 * 1024;

/// Zeros from `from` to the end of `raw`, no more than an interrupted append
/// leaves: `Ok(true)`; more: corruption; not only zeros: `Ok(false)`.
fn torn_zeros(raw: &[u8], from: usize) -> Result<bool, Corruption> {
    if !zeros_to_end(raw, from) {
        return Ok(false);
    }
    if raw.len() - from > TORN_ZEROS_MAX {
        return Err(Corruption::BadChecksum { offset: from });
    }
    Ok(true)
}

/// The records of a journal and the length of the bytes they occupy; what
/// follows is a torn tail. Only an append cut short can tear: a frame running
/// past the end of the file, a bad checksum on the very last frame, or zeros
/// running to the end of the file — a power cut during an append leaves the
/// file extended with zeros on many file systems (NTFS, APFS, ext4 with
/// delayed allocation), which refused the whole journal, and the channel with
/// it, for good (red-team campaign 9). Any other fault is [`Corruption`].
pub fn scan(raw: &[u8]) -> Result<(Vec<Record>, usize), Corruption> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= raw.len() {
        // No record starts with eight zeros (a frame holds at least a tag):
        // zeros from here to the end are what an interrupted append left.
        if torn_zeros(raw, pos)? {
            break;
        }
        let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let crc: [u8; 4] = raw[pos + 4..pos + 8].try_into().unwrap();
        let body_start = pos + 8;
        let body_end = match body_start.checked_add(len) {
            Some(e) if e <= raw.len() => e,
            _ => break,
        };
        let body = &raw[body_start..body_end];
        if checksum(body) != crc {
            // The last frame, torn: alone at the end, or followed by zeros
            // only.
            if body_end == raw.len() || torn_zeros(raw, body_end)? {
                break;
            }
            return Err(Corruption::BadChecksum { offset: pos });
        }
        match Record::decode(body) {
            Ok(rec) => out.push(rec),
            Err(_) => return Err(Corruption::Undecodable { offset: pos }),
        }
        pos = body_end;
    }
    // Zeros where not a single record survives: the journal of a channel
    // was there, and nothing of it is left to load. Refused, so that the
    // holder is told, rather than the channel silently gone.
    if out.is_empty() && pos < raw.len() && zeros_to_end(raw, pos) {
        return Err(Corruption::BadChecksum { offset: 0 });
    }
    Ok((out, pos))
}

/// [`replay`], with the length of the intact prefix those records occupy.
fn replay_prefix(raw: &[u8]) -> (Vec<Record>, usize) {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= raw.len() {
        let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let crc: [u8; 4] = raw[pos + 4..pos + 8].try_into().unwrap();
        let body_start = pos + 8;
        let body_end = match body_start.checked_add(len) {
            Some(e) if e <= raw.len() => e,
            // The frame claims more than the file holds: a torn tail.
            _ => break,
        };
        let body = &raw[body_start..body_end];
        if checksum(body) != crc {
            break;
        }
        match Record::decode(body) {
            Ok(rec) => out.push(rec),
            // A frame that passed the checksum but does not decode is beyond
            // what a torn write can explain; stop rather than guess.
            Err(_) => break,
        }
        pos = body_end;
    }
    (out, pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("q21-journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("j.jrnl")
    }

    /// A journal holds no open file between writes: a node tracking many idle
    /// channels must not hold a file handle for each.
    #[test]
    #[cfg(target_os = "linux")]
    fn an_idle_journal_holds_no_file_open() {
        let path = tmp("idle");
        let (mut j, _) = Journal::open(&path).unwrap();
        j.append(&Record::Ready).unwrap();
        let held = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter_map(|e| std::fs::read_link(e.path()).ok())
            .any(|target| target == path);
        assert!(!held, "the journal file is still open");
        drop(j);
    }

    /// Red-team campaign 15: a full disk let half of a record's frame through
    /// and the bytes stayed. Once space came back the next record was
    /// appended after them, and at the next start the journal was refused,
    /// corrupt in the middle: the channel was not loaded. A failed append
    /// leaves the file as it was.
    #[test]
    fn an_append_cut_short_by_a_full_disk_leaves_the_journal_as_it_was() {
        let path = tmp("disk-full");
        let (mut j, _) = Journal::open(&path).unwrap();
        j.append(&Record::Ready).unwrap();
        let before = std::fs::metadata(&path).unwrap().len();
        let half_then_full = |f: &mut File, b: &[u8]| {
            f.write_all(&b[..b.len() / 2])?;
            Err(io::Error::from_raw_os_error(28))
        };
        let frame = frame(&Record::ClosingCoop { fee: 7 });
        assert!(j.append_with(&frame, half_then_full).is_err());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), before);
        assert_eq!(j.records(), 1);
        j.append(&Record::Forcing).unwrap();
        drop(j);
        let (_, recs) = Journal::open(&path).unwrap();
        assert_eq!(recs, vec![Record::Ready, Record::Forcing]);
    }

    /// The same, when the bytes of the failed append could not be cut off
    /// either: they are cut before the next append.
    #[test]
    fn bytes_of_a_failed_append_left_in_place_are_cut_before_the_next() {
        let path = tmp("disk-full-stuck");
        let (mut j, _) = Journal::open(&path).unwrap();
        j.append(&Record::Ready).unwrap();
        let before = std::fs::metadata(&path).unwrap().len();
        let half = frame(&Record::ClosingCoop { fee: 7 });
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&half[..half.len() / 2]).unwrap();
        drop(f);
        j.cut_to = Some(before);
        j.append(&Record::Forcing).unwrap();
        drop(j);
        let (_, recs) = Journal::open(&path).unwrap();
        assert_eq!(recs, vec![Record::Ready, Record::Forcing]);
    }

    /// A crash cut the last append in the middle of its frame. Reopening must
    /// drop that torn tail, so records appended afterwards are replayed at the
    /// next restart instead of hiding behind it.
    #[test]
    fn records_appended_after_a_torn_tail_survive_the_next_restart() {
        let path = tmp("torn");
        {
            let (mut j, _) = Journal::open(&path).unwrap();
            j.append(&Record::Ready).unwrap();
            j.append(&Record::ClosingCoop { fee: 7 }).unwrap();
        }
        // Tear the second frame in its middle.
        let full = std::fs::read(&path).unwrap();
        let cut = full.len() - 5;
        std::fs::write(&path, &full[..cut]).unwrap();
        {
            let (mut j, recs) = Journal::open(&path).unwrap();
            assert_eq!(recs, vec![Record::Ready]);
            j.append(&Record::Forcing).unwrap();
        }
        let (_, recs) = Journal::open(&path).unwrap();
        assert_eq!(recs, vec![Record::Ready, Record::Forcing]);
    }

    /// A raw frame around `body`, with a valid checksum.
    fn raw_frame(body: &[u8]) -> Vec<u8> {
        let mut f = (body.len() as u32).to_le_bytes().to_vec();
        f.extend_from_slice(&checksum(body));
        f.extend_from_slice(body);
        f
    }

    /// A record this version cannot read — one a newer version wrote, before
    /// a downgrade — sits in the middle of the journal. The journal is refused
    /// and left byte for byte as it was: cutting it there would destroy every
    /// record after it.
    #[test]
    fn an_unreadable_record_refuses_the_journal_and_writes_nothing() {
        let path = tmp("unknown");
        {
            let (mut j, _) = Journal::open(&path).unwrap();
            j.append(&Record::Ready).unwrap();
        }
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend(raw_frame(&[0xee, 1, 2, 3]));
        bytes.extend(frame(&Record::RevocationRecv {
            state: 3,
            secret: [7; 32],
        }));
        std::fs::write(&path, &bytes).unwrap();
        let e = Journal::open(&path).err().expect("refused");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "nothing written");
        // Even when the unreadable record is the last one.
        let mut last = bytes.clone();
        let tail = frame(&Record::RevocationRecv {
            state: 3,
            secret: [7; 32],
        });
        last.truncate(last.len() - tail.len());
        std::fs::write(&path, &last).unwrap();
        assert!(Journal::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), last);
    }

    /// A power cut during an append leaves the file extended with zeros on
    /// many file systems (NTFS, APFS, ext4 with delayed allocation), alone or
    /// after part of the frame. Until 0.5.10 nine zeros or more refused the
    /// journal for good, and the channel was neither loaded nor watched
    /// (red-team campaign 9). They are a torn tail, cut like any other.
    #[test]
    fn zeros_left_by_a_power_cut_are_a_torn_tail() {
        let path = tmp("zeros");
        {
            let (mut j, _) = Journal::open(&path).unwrap();
            j.append(&Record::Ready).unwrap();
            j.append(&Record::ClosingCoop { fee: 7 }).unwrap();
        }
        let good = std::fs::read(&path).unwrap();
        let second = frame(&Record::ClosingCoop { fee: 7 }).len();
        for zeros in [1usize, 8, 9, 512, 4096] {
            // The whole frame written, then zeros.
            let mut z = good.clone();
            z.extend(std::iter::repeat(0u8).take(zeros));
            std::fs::write(&path, &z).unwrap();
            let (_, recs) = Journal::open(&path).unwrap();
            assert_eq!(recs.len(), 2, "{zeros} zeros after the frame");
            assert_eq!(std::fs::read(&path).unwrap(), good, "cut back");
            // Part of the frame, then zeros where the rest should be.
            let mut p = good.clone();
            let keep = p.len() - second + 5;
            p.truncate(keep);
            p.extend(std::iter::repeat(0u8).take(zeros + second));
            std::fs::write(&path, &p).unwrap();
            let (_, recs) = Journal::open(&path).unwrap();
            assert_eq!(recs, vec![Record::Ready], "{zeros} zeros in the frame");
            assert_eq!(
                std::fs::read(&path).unwrap().len(),
                good.len() - second,
                "the torn frame cut"
            );
            std::fs::write(&path, &good).unwrap();
        }
        // Zeros followed by anything else are still corruption.
        let mut rot = good.clone();
        rot.extend([0u8; 16]);
        rot.extend(frame(&Record::Forcing));
        std::fs::write(&path, &rot).unwrap();
        assert!(Journal::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), rot, "nothing written");
    }

    /// Round 2 of red-team campaign 9: zeros of any length were cut, a
    /// journal of zeros only was emptied without a word, and committed
    /// records replaced by zeros loaded an older copy of the channel. Zeros
    /// longer than an append can leave, or where no record survives, refuse
    /// the journal and leave it as it is.
    #[test]
    fn zeros_beyond_an_append_or_with_no_record_left_are_refused() {
        let path = tmp("zeros-bound");
        {
            let (mut j, _) = Journal::open(&path).unwrap();
            j.append(&Record::Ready).unwrap();
        }
        let good = std::fs::read(&path).unwrap();
        // As long as an append can leave: cut.
        let mut z = good.clone();
        z.resize(good.len() + TORN_ZEROS_MAX, 0);
        std::fs::write(&path, &z).unwrap();
        let (_, recs) = Journal::open(&path).unwrap();
        assert_eq!(recs, vec![Record::Ready]);
        // Longer: refused, untouched.
        let mut z = good.clone();
        z.resize(good.len() + TORN_ZEROS_MAX + 1, 0);
        std::fs::write(&path, &z).unwrap();
        assert!(Journal::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), z, "nothing written");
        // Only zeros, short or long: refused, untouched.
        for n in [5usize, 9, 4096] {
            let zeros = vec![0u8; n];
            std::fs::write(&path, &zeros).unwrap();
            assert!(Journal::open(&path).is_err(), "{n} zeros");
            assert_eq!(std::fs::read(&path).unwrap(), zeros);
        }
        // A first append torn before any zero: nothing was ever kept, as
        // before.
        let mut torn = frame(&Record::Ready);
        torn.truncate(torn.len() - 1);
        std::fs::write(&path, &torn).unwrap();
        let (_, recs) = Journal::open(&path).unwrap();
        assert!(recs.is_empty());
        // A new journal is empty, not refused.
        let fresh = tmp("zeros-fresh");
        let _ = std::fs::remove_file(&fresh);
        assert!(Journal::open(&fresh).unwrap().1.is_empty());
    }

    /// A bad checksum in the middle of the file is not a torn append: bit rot
    /// is refused, not cut away with the records behind it. On the final
    /// frame it is a torn tail, and is cut.
    #[test]
    fn a_bad_checksum_is_cut_only_on_the_final_frame() {
        let path = tmp("rot");
        {
            let (mut j, _) = Journal::open(&path).unwrap();
            j.append(&Record::Ready).unwrap();
            j.append(&Record::RevocationRecv {
                state: 1,
                secret: [9; 32],
            })
            .unwrap();
            j.append(&Record::Forcing).unwrap();
        }
        let good = std::fs::read(&path).unwrap();
        let mut rot = good.clone();
        rot[8] ^= 0x01; // the first frame's body
        std::fs::write(&path, &rot).unwrap();
        assert!(Journal::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), rot, "nothing written");

        let mut torn = good.clone();
        let n = torn.len();
        torn[n - 1] ^= 0x01; // the last frame's body
        std::fs::write(&path, &torn).unwrap();
        let (_, recs) = Journal::open(&path).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(
            std::fs::read(&path).unwrap().len(),
            n - frame(&Record::Forcing).len()
        );
    }

    /// Campaign 14, T3-1: the opening record in its three forms — plain
    /// (oldest journals), indexed, and salted with or without an index —
    /// reads back exactly as written, so a journal of an earlier version keeps
    /// its unsalted root and a new one keeps its salt.
    #[test]
    fn every_form_of_the_opening_record_reads_back_as_written() {
        let base = |key_index: Option<u32>, revocation_salt: Option<[u8; 32]>| Record::Opened {
            channel_id: Hash256([1; 32]),
            our_index: 1,
            funding: [Hash256([2; 32]), Hash256([3; 32])],
            capacity: 5_000_000,
            delay: 1_440,
            funding_depth: 6,
            our_pubkey: vec![4; 40],
            their_pubkey: vec![5; 40],
            payout: [Hash256([6; 32]), Hash256([7; 32])],
            key_index,
            revocation_salt,
            seal: None,
        };
        for (r, tag) in [
            (base(None, None), R_OPENED),
            (base(Some(9), None), R_OPENED_INDEXED),
            (base(None, Some([8; 32])), R_OPENED_SALTED),
            (base(Some(9), Some([8; 32])), R_OPENED_SALTED),
        ] {
            let bytes = r.encode();
            assert_eq!(bytes[0], tag, "{r:?}");
            assert_eq!(Record::decode(&bytes).unwrap(), r);
        }
    }
}
