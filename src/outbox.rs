//! A peer's outgoing queue, drained by a thread of its own.
//!
//! # The defect this closes
//!
//! Up to v0.4.8, every message to a peer was written by the thread that
//! produced it, under the mutex of the peer's socket. A broadcast — a block, a
//! transaction, an address — wrote to each peer **in turn**, and a peer that
//! stopped reading (a stalled Tor circuit, a laptop gone to sleep) held the
//! writer for up to [`WRITE_TIMEOUT`](crate::net::WRITE_TIMEOUT) on every
//! message. Several such peers, and the thread was gone for minutes: the
//! mining loop could not announce its block, the RPC server could not return
//! from `sendtoaddress`, and the read loop that was relaying a block stopped
//! reading its own peer. Worse, `disconnect` took the socket's mutex to close
//! it — while holding the node's global lock — and so froze the whole node
//! behind the stalled write. That is what the 2-hour endurance test showed:
//! nodes silent for several minutes, every wallet answering "no response" at
//! the same time.
//!
//! # What replaces it
//!
//! Each peer has an [`Outbox`]: a FIFO of ready-made frames and one writer
//! thread that takes them out and writes them. Producers never touch the
//! socket:
//!
//! - [`Outbox::push`] never waits. It is what broadcasts use: one slow peer
//!   costs the others nothing. If that peer's queue is already full, the
//!   message is dropped **for that peer only** — it is not reading anyway, and
//!   the write timeout of its own thread will soon drop the connection.
//! - [`Outbox::push_wait`] waits for room. It is what a peer's **own** read
//!   loop uses to answer it: a peer asking for more than it reads is slowed
//!   down, as it was before, but now it only slows itself. It has no deadline
//!   of its own: a slow peer that keeps reading is served at its pace, and one
//!   that stops reading is dropped by the write timeout of its writer, which
//!   only fires when **no byte** moved for that long — as in v0.4.8.
//! - [`Outbox::push_force`] never waits and never drops: for the few small
//!   frames whose sending is recorded — requests, whose answer is then
//!   expected, and pings. Dropping one of those while noting it as sent would
//!   later hold an honest peer responsible for an answer to a question it
//!   never received. They go to the [control lane](self#two-lanes).
//! - [`Outbox::push_control`] never waits: the control lane for a frame that
//!   may be lost (a `pong`), dropped when that lane already holds
//!   [`CONTROL_MAX_BYTES`].
//! - [`Outbox::close`] never waits either: it marks the queue closed and shuts
//!   the socket down through a clone of its own, without any mutex a writer
//!   could be holding.
//!
//! Frames are shared (`Arc<[u8]>`): a block relayed to twenty peers is
//! serialized once and stored once.
//!
//! # Two lanes
//!
//! Up to 0.6.4 the queue was one FIFO: a ping, a request whose answer we
//! await, or a pong, waited behind every megabyte of relayed transactions
//! queued before it. On a slow link that was minutes, and the peer at the
//! other end judged us silent, or charged us with a body we had not even
//! asked for yet (the 30-hour load test of 0.6.4, December 2026). The writer
//! now takes the small control frames first, then the bulk ones; never in the
//! middle of a frame, which is always written whole. The control lane only
//! holds frames this node originates at its own pace, and pongs, which are
//! bounded by the peer's ping budget and by [`CONTROL_MAX_BYTES`]: no peer
//! can make it starve the bulk lane.
//!
//! # Writing in bounded pieces
//!
//! The writer hands each frame to the system [`WRITE_CHUNK`] bytes at a time.
//! The write timeout does not mean the same thing everywhere: Linux and
//! macOS return a partial count when it fires, so a `write_all` only fails
//! after a full timeout with no byte moved; Windows fails the **whole** call
//! if it could not hand over the whole buffer in time, and leaves the socket
//! in an undefined state. Written in one call, a block of four mebibytes to a
//! peer reading below 140 KB/s was therefore cut on Windows, while it went
//! through on Linux. In pieces of [`WRITE_CHUNK`] bytes, the timeout means
//! "no progress for that long" on every system.
//!
//! # Memory
//!
//! A frame is accepted when the queue is empty, whatever its size — a single
//! message always gets through — or when the queue stays within
//! [`OUTBOX_MAX_BYTES`]. A peer therefore pins at most one frame being written
//! plus that bound, a few mebibytes.

use std::collections::VecDeque;
use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex};

/// Bytes a peer's queue may hold beyond the frame being written.
///
/// Broadcasts are small (inventories of 36 bytes per item, compact
/// announcements): four mebibytes is tens of thousands of them, far more than
/// a reading peer ever lets pile up. A peer that does pile them up is not
/// reading.
pub const OUTBOX_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Largest slice handed to the system in one write. See the
/// [module documentation](self#writing-in-bounded-pieces): with it, a peer is
/// cut only if it reads less than this in a whole write timeout — about
/// 550 bytes a second with the node's thirty seconds.
pub const WRITE_CHUNK: usize = 16 * 1024;

/// Bytes the control lane may hold before [`Outbox::push_control`] refuses a
/// frame: thousands of pongs, far more than a peer's ping budget lets in.
/// Forced frames ([`Outbox::push_force`]) count toward it but are never
/// refused.
pub const CONTROL_MAX_BYTES: usize = 64 * 1024;

/// Bytes of forced frames the control lane may hold before the connection is
/// closed: a peer that lets a mebibyte of our requests and pings pile up is
/// not reading. Forced frames are never dropped, so without this bound they
/// were bounded only by our own pace.
pub const CONTROL_FORCED_MAX: usize = 1024 * 1024;

/// Stack of a writer thread. It does nothing but `write_all` on a slice.
const WRITER_STACK: usize = 256 * 1024;

/// Outcome of a push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    /// The frame will be written.
    Queued,
    /// The queue was full: the frame was dropped for this peer.
    Full,
    /// The connection is closed.
    Closed,
}

struct State {
    /// The bulk lane.
    queue: VecDeque<Arc<[u8]>>,
    bytes: usize,
    /// The control lane, written before the bulk one: see
    /// [two lanes](self#two-lanes).
    control: VecDeque<Arc<[u8]>>,
    control_bytes: usize,
    closed: bool,
}

/// A peer's outgoing queue. See the [module documentation](self).
pub struct Outbox {
    state: Mutex<State>,
    /// Signals the writer: a frame arrived, or the queue closed.
    ready: Condvar,
    /// Signals waiting producers: room was made, or the queue closed.
    room: Condvar,
    /// A clone of the socket, used only to shut it down.
    socket: TcpStream,
}

impl Outbox {
    /// Starts the writer thread of `stream`. The stream's write timeout must
    /// already be set: it is what ends a write to a peer that reads nothing.
    pub fn start(stream: TcpStream) -> std::io::Result<Arc<Outbox>> {
        let socket = stream.try_clone()?;
        let outbox = Arc::new(Outbox {
            state: Mutex::new(State {
                queue: VecDeque::new(),
                bytes: 0,
                control: VecDeque::new(),
                control_bytes: 0,
                closed: false,
            }),
            ready: Condvar::new(),
            room: Condvar::new(),
            socket,
        });
        let o = outbox.clone();
        std::thread::Builder::new()
            .name("q21-peer-writer".into())
            .stack_size(WRITER_STACK)
            .spawn(move || o.write_loop(stream))?;
        Ok(outbox)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // Nothing panics while holding this lock; recovering keeps a poisoned
        // queue usable rather than taking the node down with it.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Room for a bulk frame: the control lane counts toward
    /// [`OUTBOX_MAX_BYTES`] too.
    fn fits(s: &State, len: usize) -> bool {
        s.queue.is_empty()
            || s.bytes.saturating_add(s.control_bytes).saturating_add(len) <= OUTBOX_MAX_BYTES
    }

    fn enqueue(&self, s: &mut State, frame: Arc<[u8]>) {
        s.bytes += frame.len();
        s.queue.push_back(frame);
        self.ready.notify_one();
    }

    /// Queues `frame` without ever waiting.
    pub fn push(&self, frame: Arc<[u8]>) -> Push {
        let mut s = self.lock();
        if s.closed {
            return Push::Closed;
        }
        if !Self::fits(&s, frame.len()) {
            return Push::Full;
        }
        self.enqueue(&mut s, frame);
        Push::Queued
    }

    /// Queues `frame`, waiting for room as long as the connection lasts.
    ///
    /// No deadline here: a fixed one cut a slow peer that was still reading —
    /// a block of four mebibytes takes more than thirty seconds below
    /// 140 KB/s, which a Tor circuit often is. The writer's own timeout is
    /// the judge: it fires only when no byte moved for
    /// [`WRITE_TIMEOUT`](crate::net::WRITE_TIMEOUT), and its `close` wakes
    /// this wait.
    pub fn push_wait(&self, frame: Arc<[u8]>) -> Push {
        let mut s = self.lock();
        loop {
            if s.closed {
                return Push::Closed;
            }
            if Self::fits(&s, frame.len()) {
                self.enqueue(&mut s, frame);
                return Push::Queued;
            }
            s = self.room.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn enqueue_control(&self, s: &mut State, frame: Arc<[u8]>) {
        s.control_bytes += frame.len();
        s.control.push_back(frame);
        self.ready.notify_one();
    }

    /// Queues `frame` whatever the queue holds, on the control lane: it is
    /// written before any bulk frame not yet started. Only for small frames
    /// whose sending is recorded: see the [module documentation](self).
    ///
    /// Past [`CONTROL_FORCED_MAX`] waiting, the connection is closed instead.
    pub fn push_force(&self, frame: Arc<[u8]>) -> Push {
        let mut s = self.lock();
        if s.closed {
            return Push::Closed;
        }
        if s.control_bytes.saturating_add(frame.len()) > CONTROL_FORCED_MAX {
            drop(s);
            self.close();
            return Push::Closed;
        }
        self.enqueue_control(&mut s, frame);
        Push::Queued
    }

    /// Queues `frame` on the control lane without ever waiting, or drops it
    /// when that lane already holds [`CONTROL_MAX_BYTES`]. For a small reply
    /// that must not wait behind bulk data and that the peer asks for again
    /// if it is lost: a `pong`.
    pub fn push_control(&self, frame: Arc<[u8]>) -> Push {
        let mut s = self.lock();
        if s.closed {
            return Push::Closed;
        }
        if s.control_bytes.saturating_add(frame.len()) > CONTROL_MAX_BYTES {
            return Push::Full;
        }
        self.enqueue_control(&mut s, frame);
        Push::Queued
    }

    /// Closes the connection: pending frames are dropped, the socket is shut
    /// down in both directions — which also ends the peer's read loop. Never
    /// waits for a write in progress.
    pub fn close(&self) {
        {
            let mut s = self.lock();
            if s.closed {
                return;
            }
            s.closed = true;
            s.queue.clear();
            s.bytes = 0;
            s.control.clear();
            s.control_bytes = 0;
        }
        self.ready.notify_all();
        self.room.notify_all();
        let _ = self.socket.shutdown(Shutdown::Both);
    }

    /// Is the connection closed?
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Bytes waiting in both lanes, not counting the frame being written.
    pub fn queued_bytes(&self) -> usize {
        let s = self.lock();
        s.bytes + s.control_bytes
    }

    fn write_loop(&self, mut stream: TcpStream) {
        loop {
            let frame = {
                let mut s = self.lock();
                loop {
                    if s.closed {
                        return;
                    }
                    // The control lane first: see [two lanes](self#two-lanes).
                    if let Some(f) = s.control.pop_front() {
                        s.control_bytes -= f.len();
                        break f;
                    }
                    if let Some(f) = s.queue.pop_front() {
                        s.bytes -= f.len();
                        break f;
                    }
                    s = self.ready.wait(s).unwrap_or_else(|e| e.into_inner());
                }
            };
            self.room.notify_all();
            // The write happens with no lock held: a stalled peer stalls this
            // thread, and nothing else.
            if write_in_pieces(&mut stream, &frame).is_err() {
                self.close();
                return;
            }
        }
    }
}

/// Writes `frame` [`WRITE_CHUNK`] bytes at a time, so that each system call
/// is bounded and the write timeout measures progress on every system.
fn write_in_pieces<W: Write>(stream: &mut W, frame: &[u8]) -> std::io::Result<()> {
    for piece in frame.chunks(WRITE_CHUNK) {
        stream.write_all(piece)?;
    }
    stream.flush()
}

impl Drop for Outbox {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    fn frame(n: usize, byte: u8) -> Arc<[u8]> {
        vec![byte; n].into()
    }

    #[test]
    fn frames_arrive_in_order() {
        let (a, mut b) = pair();
        let o = Outbox::start(a).unwrap();
        for i in 0..100u8 {
            assert_eq!(o.push(frame(1000, i)), Push::Queued);
        }
        let mut got = vec![0u8; 100 * 1000];
        b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        b.read_exact(&mut got).unwrap();
        for i in 0..100usize {
            assert!(got[i * 1000..(i + 1) * 1000].iter().all(|x| *x == i as u8));
        }
    }

    /// The defect itself: a peer that reads nothing must not hold the thread
    /// that writes to it — nor, through it, everyone else.
    #[test]
    fn a_peer_that_reads_nothing_never_blocks_the_producer() {
        let (a, _b) = pair(); // `_b` is never read
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        let start = Instant::now();
        let mut full = 0;
        // Far more than the socket buffers and the queue together can hold.
        for _ in 0..400 {
            if o.push(frame(256 * 1024, 7)) == Push::Full {
                full += 1;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert!(full > 0, "the queue must have filled up");
        assert!(o.queued_bytes() <= OUTBOX_MAX_BYTES);
    }

    /// A single frame larger than the bound still goes through.
    #[test]
    fn one_oversized_frame_is_accepted_when_the_queue_is_empty() {
        let (a, mut b) = pair();
        let o = Outbox::start(a).unwrap();
        let big = OUTBOX_MAX_BYTES + 1000;
        assert_eq!(o.push(frame(big, 3)), Push::Queued);
        let mut got = vec![0u8; big];
        b.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        b.read_exact(&mut got).unwrap();
        assert!(got.iter().all(|x| *x == 3));
    }

    /// Closing never waits for a write that is stuck, and ends the reading
    /// side too.
    #[test]
    fn close_is_immediate_even_with_a_stuck_write() {
        let (a, _b) = pair();
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut reader = a.try_clone().unwrap();
        // Set before the close: macOS refuses any option on a socket that is
        // already shut down (EINVAL).
        reader
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let o = Outbox::start(a).unwrap();
        for _ in 0..100 {
            o.push(frame(256 * 1024, 1));
        }
        std::thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        o.close();
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(o.is_closed());
        assert_eq!(o.push(frame(10, 1)), Push::Closed);
        // The read side of our own socket sees the shutdown.
        let mut buf = [0u8; 16];
        assert!(matches!(reader.read(&mut buf), Ok(0) | Err(_)));
    }

    /// The write timeout of the slow-reader tests. Short, so that the transfers
    /// last longer than it; not so short that a busy test machine, pausing the
    /// reader thread, stalls the writer that long. Two seconds proved too
    /// short on a loaded macOS Intel build machine: five leave a wide margin,
    /// and the reader's pace below keeps every transfer longer still.
    const SHORT_TIMEOUT: Duration = Duration::from_secs(5);

    /// The pause between two reads of the slow reader.
    const READ_PAUSE: Duration = Duration::from_millis(50);

    /// Reads `total` bytes slowly — 32 KiB every 50 ms, at most 0.66 MB/s —
    /// and returns how many arrived.
    ///
    /// Far below what the writer could send, yet every read moves more than a
    /// [`WRITE_CHUNK`]: the writer always progresses, never quickly.
    fn slow_reader(mut b: TcpStream, total: usize) -> std::thread::JoinHandle<(usize, TcpStream)> {
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 32 * 1024];
            let mut got = 0usize;
            b.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            while got < total {
                match b.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
                std::thread::sleep(READ_PAUSE);
            }
            (got, b)
        })
    }

    /// Records the size of every write it is handed.
    struct Recorder {
        data: Vec<u8>,
        calls: Vec<usize>,
    }

    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.calls.push(buf.len());
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// No system call is ever handed more than `WRITE_CHUNK` bytes: that is
    /// what makes the write timeout mean "no progress" on Windows too.
    #[test]
    fn a_frame_is_written_in_bounded_pieces() {
        let big: Vec<u8> = (0..OUTBOX_MAX_BYTES + 777).map(|i| i as u8).collect();
        let mut r = Recorder {
            data: Vec::new(),
            calls: Vec::new(),
        };
        write_in_pieces(&mut r, &big).unwrap();
        assert_eq!(r.data, big, "every byte, in order");
        assert!(r.calls.iter().all(|n| *n <= WRITE_CHUNK), "{:?}", r.calls);
        assert_eq!(r.calls.len(), big.len().div_ceil(WRITE_CHUNK));
        let mut r = Recorder {
            data: Vec::new(),
            calls: Vec::new(),
        };
        write_in_pieces(&mut r, &[]).unwrap();
        assert!(r.data.is_empty());
    }

    /// The case Windows cut: one block of four mebibytes, a peer that reads
    /// it far more slowly than the write timeout, and keeps reading.
    #[test]
    fn a_whole_block_reaches_a_slow_reader_beyond_the_write_timeout() {
        let (a, b) = pair();
        a.set_write_timeout(Some(SHORT_TIMEOUT)).unwrap();
        let o = Outbox::start(a).unwrap();
        let reader = slow_reader(b, OUTBOX_MAX_BYTES);
        let start = Instant::now();
        assert_eq!(o.push(frame(OUTBOX_MAX_BYTES, 8)), Push::Queued);
        let (got, b) = reader.join().unwrap();
        assert_eq!(got, OUTBOX_MAX_BYTES, "the whole block arrived");
        assert!(start.elapsed() > SHORT_TIMEOUT, "slower than the timeout");
        assert!(!o.is_closed(), "a peer that keeps reading is never cut");
        drop(b);
    }

    /// A reply waits for room as long as the peer reads, however slowly.
    #[test]
    fn push_wait_serves_a_slow_reader() {
        let (a, b) = pair();
        // A short write timeout: what is tested is that a slow reader that
        // keeps reading is never cut, even far beyond it.
        a.set_write_timeout(Some(SHORT_TIMEOUT)).unwrap();
        let o = Outbox::start(a).unwrap();
        let total = 2 * OUTBOX_MAX_BYTES;
        let reader = slow_reader(b, total);
        let start = Instant::now();
        let mut sent = 0;
        while sent < total {
            assert_eq!(o.push_wait(frame(OUTBOX_MAX_BYTES / 2, 4)), Push::Queued);
            sent += OUTBOX_MAX_BYTES / 2;
        }
        let (got, b) = reader.join().unwrap();
        assert_eq!(got, total, "every byte reached the slow reader");
        assert!(start.elapsed() > SHORT_TIMEOUT, "slower than the timeout");
        assert!(
            !o.is_closed(),
            "a slow reader that keeps reading is never cut"
        );
        drop(b);
    }

    /// A reply waiting for room is woken by a close at once.
    #[test]
    fn a_close_wakes_a_waiting_reply() {
        let (a, _b) = pair(); // never read
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        // Full and staying full: the socket buffers no longer take anything,
        // so the queue cannot empty itself behind the test's back.
        loop {
            while o.push(frame(256 * 1024, 2)) == Push::Queued {}
            std::thread::sleep(Duration::from_millis(100));
            if o.push(frame(256 * 1024, 2)) == Push::Full {
                break;
            }
        }
        let o2 = o.clone();
        let waiter = std::thread::spawn(move || o2.push_wait(frame(OUTBOX_MAX_BYTES, 2)));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished(), "the reply waits for room");
        let start = Instant::now();
        o.close();
        assert_eq!(waiter.join().unwrap(), Push::Closed);
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    /// A peer that stops reading is dropped by its writer's timeout, and a
    /// reply waiting for room is woken by it.
    #[test]
    fn a_stalled_reader_is_dropped_by_the_write_timeout() {
        let (a, _b) = pair(); // never read
        a.set_write_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let o = Outbox::start(a).unwrap();
        let start = Instant::now();
        let mut r = Push::Queued;
        while r == Push::Queued && start.elapsed() < Duration::from_secs(20) {
            r = o.push_wait(frame(256 * 1024, 5));
        }
        assert_eq!(r, Push::Closed);
        assert!(o.is_closed());
    }

    /// A forced frame goes in even when the queue is full.
    #[test]
    fn a_forced_frame_is_never_dropped() {
        let (a, _b) = pair();
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        loop {
            while o.push(frame(256 * 1024, 6)) == Push::Queued {}
            std::thread::sleep(Duration::from_millis(100));
            if o.push(frame(256 * 1024, 6)) == Push::Full {
                break;
            }
        }
        assert_eq!(o.push(frame(24, 1)), Push::Full);
        assert_eq!(o.push_force(frame(24, 1)), Push::Queued);
        o.close();
        assert_eq!(o.push_force(frame(24, 1)), Push::Closed);
    }

    /// Fills the bulk lane of an outbox whose reader reads nothing, until the
    /// socket buffers take nothing more and the queue refuses a frame.
    /// Returns how many frames of `len` bytes were accepted.
    fn fill(o: &Outbox, len: usize, byte: u8) -> usize {
        let mut accepted = 0;
        loop {
            while o.push(frame(len, byte)) == Push::Queued {
                accepted += 1;
            }
            std::thread::sleep(Duration::from_millis(100));
            match o.push(frame(len, byte)) {
                Push::Queued => accepted += 1,
                _ => return accepted,
            }
        }
    }

    /// Reads `total` bytes from `b`.
    fn read_all(mut b: TcpStream, total: usize) -> Vec<u8> {
        b.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut got = vec![0u8; total];
        b.read_exact(&mut got).unwrap();
        got
    }

    /// Splits what a reader got into frames: runs of `len` bytes of `bulk`,
    /// and the small frames between them, each a run of one other byte value.
    /// Returns the sequence as (byte, length) pairs.
    fn frames_seen(data: &[u8], len: usize, bulk: u8) -> Vec<(u8, usize)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let b = data[at];
            let n = if b == bulk {
                len
            } else {
                data[at..].iter().take_while(|x| **x == b).count()
            };
            assert!(at + n <= data.len(), "a frame cut short");
            assert!(
                data[at..at + n].iter().all(|x| *x == b),
                "a frame interleaved"
            );
            out.push((b, n));
            at += n;
        }
        out
    }

    /// A forced frame does not wait behind the bulk frames queued before it:
    /// it is the first whole frame after the one being written. Up to 0.6.4
    /// it came after all of them, four mebibytes later.
    #[test]
    fn a_forced_frame_overtakes_queued_bulk() {
        let (a, b) = pair();
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        let len = 256 * 1024;
        let bulk = fill(&o, len, 6);
        let queued = o.queued_bytes() / len;
        assert!(queued >= 2, "bulk frames are waiting");
        assert_eq!(o.push_force(frame(24, 1)), Push::Queued);
        let seen = frames_seen(&read_all(b, bulk * len + 24), len, 6);
        let at = seen
            .iter()
            .position(|f| *f == (1, 24))
            .expect("the forced frame");
        assert_eq!(
            seen.len() - 1 - at,
            queued,
            "every bulk frame queued before it comes after it: {seen:?}"
        );
        o.close();
    }

    /// Control frames keep their order among themselves: a `version`, then a
    /// `verack`, then a ping, as they were queued.
    #[test]
    fn control_frames_keep_their_order() {
        let (a, b) = pair();
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        let len = 256 * 1024;
        let bulk = fill(&o, len, 6);
        assert_eq!(o.push_force(frame(30, 1)), Push::Queued);
        assert_eq!(o.push_control(frame(31, 2)), Push::Queued);
        assert_eq!(o.push_force(frame(32, 3)), Push::Queued);
        let seen = frames_seen(&read_all(b, bulk * len + 93), len, 6);
        let small: Vec<(u8, usize)> = seen.into_iter().filter(|f| f.0 != 6).collect();
        assert_eq!(small, vec![(1, 30), (2, 31), (3, 32)]);
        o.close();
    }

    /// A pong is dropped, not queued, when the control lane is full; a forced
    /// frame still goes in.
    #[test]
    fn a_pong_is_dropped_when_the_control_lane_is_full() {
        let (a, _b) = pair(); // never read
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        fill(&o, 256 * 1024, 6);
        while o.lock().control_bytes + 4000 <= CONTROL_MAX_BYTES {
            assert_eq!(o.push_force(frame(4000, 1)), Push::Queued);
        }
        assert_eq!(o.push_control(frame(32, 2)), Push::Queued, "room for one");
        assert_eq!(o.push_control(frame(4096, 2)), Push::Full);
        assert_eq!(o.push_force(frame(4096, 3)), Push::Queued, "never refused");
        assert!(o.lock().control_bytes > CONTROL_MAX_BYTES);
        assert_eq!(o.push_control(frame(32, 2)), Push::Full);
        o.close();
        assert_eq!(o.push_control(frame(32, 2)), Push::Closed);
    }

    /// The control lane counts toward the bulk bound, and in what is queued.
    #[test]
    fn control_bytes_count_toward_the_bound() {
        let (a, _b) = pair(); // never read
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        fill(&o, 300_000, 6);
        let bulk = o.queued_bytes();
        let room = OUTBOX_MAX_BYTES - bulk;
        assert!(room > 1000, "{room}");
        assert_eq!(o.push_force(frame(room - 500, 1)), Push::Queued);
        assert_eq!(o.queued_bytes(), bulk + room - 500);
        assert_eq!(
            o.push(frame(1000, 2)),
            Push::Full,
            "the control lane is room taken"
        );
        o.close();
    }

    /// A peer that lets a mebibyte of forced frames pile up is closed.
    #[test]
    fn a_peer_that_takes_no_forced_frame_is_closed() {
        let (a, _b) = pair(); // never read
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        fill(&o, 256 * 1024, 6);
        let mut queued = 0;
        while o.push_force(frame(4096, 1)) == Push::Queued {
            queued += 4096;
            assert!(queued <= CONTROL_FORCED_MAX, "forced frames without bound");
        }
        assert!(o.is_closed());
        assert!(queued > CONTROL_FORCED_MAX - 4096);
    }

    /// A close drops what both lanes hold.
    #[test]
    fn close_empties_both_lanes() {
        let (a, _b) = pair(); // never read
        a.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
        let o = Outbox::start(a).unwrap();
        fill(&o, 256 * 1024, 6);
        assert_eq!(o.push_force(frame(24, 1)), Push::Queued);
        assert_eq!(o.push_control(frame(24, 2)), Push::Queued);
        o.close();
        let s = o.lock();
        assert!(s.queue.is_empty() && s.control.is_empty());
        assert_eq!((s.bytes, s.control_bytes), (0, 0));
    }

    /// A write that fails closes the outbox: the peer's read loop then ends,
    /// and the node drops it.
    #[test]
    fn a_failed_write_closes_the_outbox() {
        let (a, b) = pair();
        let o = Outbox::start(a).unwrap();
        drop(b);
        let start = Instant::now();
        while !o.is_closed() && start.elapsed() < Duration::from_secs(5) {
            o.push(frame(64 * 1024, 9));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(o.is_closed());
    }
}
