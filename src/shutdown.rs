//! Clean shutdown on Ctrl-C.
//!
//! # The defect this module fixes
//!
//! A Q21 node writes several things when it stops: the state snapshot of the
//! monetary state, the peer address book, the wallet, and, recently, the
//! mempool of pending transactions.
//!
//! None of this was happening. The only planned exit was the expiry of
//! `--seconds`, used by the tests; **a Ctrl-C killed the process on the
//! spot**, and everything that should have been written was not.
//!
//! In other words, the tested path was not the path taken. An early user sent
//! a transaction and then stopped the wallet with Ctrl-C to start mining: the
//! transaction was gone. At first this was blamed on the mempool not being
//! persisted — it indeed was not — then it turned out that even once that
//! persistence was written, the mempool would never have been saved, since
//! the shutdown code was never reached.
//!
//! # How
//!
//! The handler does only one thing: raise a flag. It is the only operation a
//! signal handler is allowed to perform — allocating, writing a file or taking
//! a lock from a handler is a sure way to block a process forever. The main
//! loop sees the flag on its next turn, exits, and does the work in a normal
//! context.
//!
//! Two systems, two mechanisms, no dependency: `signal` on POSIX systems,
//! `SetConsoleCtrlHandler` on Windows. These are exactly the functions the
//! library we could have imported would call.
//!
//! # Closing the window (0.4.5)
//!
//! Closing a Terminal window on macOS or Linux sends `SIGHUP`, which was not
//! handled: the node died on the spot and its pending transactions with it.
//! A load test lost them that way. `SIGHUP` now asks for the same clean
//! shutdown, with one more step: the terminal is gone, and the first message
//! printed to it would fail — a failed print stops a Rust program. The
//! handler therefore points the output at `/dev/null` first, with `open` and
//! `dup2`, two calls POSIX allows in a handler. A node started with `nohup`,
//! which asked to ignore the signal, keeps ignoring it.
//!
//! # What remains true
//!
//! A second Ctrl-C, a power cut or a `kill -9` leaves no chance: that is why
//! nothing vital depends on this write. The block file is written **as blocks
//! come in**, and the state snapshot and the mempool are only time-savers —
//! losing them costs a slower startup and transactions to resend, never
//! funds.

use std::cell::Cell;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Has the user asked for a shutdown?
pub fn requested() -> bool {
    REQUESTED.load(Ordering::Relaxed)
}

/// Raises the flag. Exposed for the tests and for a deliberate shutdown.
pub fn request_shutdown() {
    REQUESTED.store(true, Ordering::Relaxed);
}

/// Sends in progress, against the writes of the shutdown.
///
/// # The defect this closes
///
/// The RPC kept serving while the node wrote its state: a send answered
/// "accepted" after the pool had been written went into a pool about to
/// vanish, and was gone at the next start, though the wallet had been told it
/// was sent. A send now runs under a read hold of this lock, taken only while
/// no shutdown is asked for; the shutdown takes the lock for writing before
/// it writes the pool, so every send already answered is in it.
static SENDS: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// A send in progress: while one is held, the shutdown waits before writing
/// the pool and the wallet. See [`begin_send`].
pub struct SendInProgress {
    _hold: std::sync::RwLockReadGuard<'static, ()>,
}

/// Starts a send — a payment, a consolidation, a channel open or payment —
/// or refuses it with `None` once a shutdown is asked for. Hold the result
/// until the transaction is in the pool and the wallet written.
pub fn begin_send() -> Option<SendInProgress> {
    if requested() {
        return None;
    }
    let hold = SENDS.read().unwrap_or_else(|e| e.into_inner());
    // Checked again under the hold: once `drain_sends` has passed, the flag is
    // visible here and nothing new starts.
    if requested() {
        return None;
    }
    Some(SendInProgress { _hold: hold })
}

/// Refuses every new send and waits for those in progress to finish. The
/// shutdown calls it before writing the pool and the wallet.
pub fn drain_sends() {
    request_shutdown();
    drop(SENDS.write().unwrap_or_else(|e| e.into_inner()));
}

/// Tries a lock once: does it come free?
pub type Probe = Box<dyn Fn() -> bool + Send + Sync>;

/// The [`Probe`] of `lock`.
pub fn probe<T: Send + 'static>(lock: &std::sync::Arc<std::sync::Mutex<T>>) -> Probe {
    let lock = lock.clone();
    Box::new(move || lock.try_lock().is_ok())
}

/// What no request may leave half changed: see [`not_left_half_changed`].
static WATCHED: Mutex<Vec<Probe>> = Mutex::new(Vec::new());

/// From now on, a request that dies with one of `locks` held stops the
/// process, as any other thread that dies does: see
/// [`stop_when_a_thread_dies`].
pub fn not_left_half_changed(locks: Vec<Probe>) {
    let mut watched = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
    watched.extend(locks);
}

thread_local! {
    /// Does this thread serve one request, and nothing else?
    static SERVES_A_REQUEST: Cell<bool> = const { Cell::new(false) };
}

/// Serves a request: if `f` panics, the request is lost, `None`, and the
/// thread goes on. See [`stop_when_a_thread_dies`].
pub fn serving_a_request<R>(f: impl FnOnce() -> R) -> Option<R> {
    SERVES_A_REQUEST.set(true);
    let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    SERVES_A_REQUEST.set(false);
    served.ok()
}

/// How long the locks are tried before the thread that dies is taken for the
/// one that holds them.
const LOCK_TRIED_FOR: Duration = Duration::from_secs(10);

/// From now on, a thread that dies stops the process, with one line that says
/// so. A page or a command served by it does not, if it held none of the locks
/// given to [`not_left_half_changed`]. To be called once, before any thread.
///
/// # Why stop
///
/// Every thread is needed, and one that dies while it changes the chain, the
/// pool or the wallet leaves them half changed. To go on would follow that
/// state, or write it. What is on disk is whole: the service, or the user,
/// starts the program again from there.
///
/// # How
///
/// The hook runs on the dying thread before it lets go of anything. If it
/// holds a lock nobody gets it, not even itself: no other thread sees what it
/// left. A lock that somebody else holds comes free within [`LOCK_TRIED_FOR`].
///
/// A lock that is not watched, left by a request that died with it, stops the
/// process where the next one to need it does `lock().unwrap()`. Elsewhere the
/// lock is taken as it is, and the program goes on: only what bears a change
/// cut short is to be guarded so, and the rest is to be watched.
pub fn stop_when_a_thread_dies() {
    let said = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        said(info);
        let text = info.payload();
        let poisoned = text
            .downcast_ref::<String>()
            .is_some_and(|t| t.contains("PoisonError"));
        let end = Instant::now() + LOCK_TRIED_FOR;
        let comes_free = |lock: &Probe| loop {
            if lock() {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        // The output may be gone: a print that fails must not panic here.
        let mut out = std::io::stderr();
        if SERVES_A_REQUEST.get() && !poisoned {
            let watched = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
            if watched.iter().all(comes_free) {
                let _ = writeln!(out, "warning: a request failed (above). The node goes on.");
                return;
            }
        }
        let _ = writeln!(
            out,
            "error: a part of this program failed (above), and it stops rather than go on \
             half changed. What is on disk is whole: start it again."
        );
        std::process::exit(101);
    }));
}

/// Installs the handler. To be called once, at startup.
///
/// Returns `false` if the system refused: the program stays usable, it will
/// simply lose what it had to write in case of Ctrl-C. We do not stop because
/// of it — a node that refuses to start because it does not know how to die
/// well would be a bad trade.
pub fn install() -> bool {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
            fn open(path: *const u8, flags: i32, ...) -> i32;
            fn dup2(from: i32, to: i32) -> i32;
            fn close(fd: i32) -> i32;
        }
        const SIGHUP: i32 = 1;
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        const SIG_IGN: usize = 1;
        const SIG_ERR: usize = usize::MAX;
        const O_WRONLY: i32 = 1;

        extern "C" fn handler(_sig: i32) {
            // One atomic write, and nothing else. Everything else happens in
            // the main loop, where allocating and blocking are allowed.
            REQUESTED.store(true, Ordering::Relaxed);
        }

        extern "C" fn hangup(_sig: i32) {
            // The terminal is gone: printing to it would now fail, and a
            // failed print stops the program before it writes anything. The
            // output goes to /dev/null. `open`, `dup2` and `close` are
            // async-signal-safe (POSIX.1-2008, 2.4.3).
            // SAFETY: a static NUL-terminated path; file descriptors only.
            unsafe {
                let fd = open(b"/dev/null\0".as_ptr(), O_WRONLY);
                if fd >= 0 {
                    dup2(fd, 1);
                    dup2(fd, 2);
                    if fd > 2 {
                        close(fd);
                    }
                }
            }
            REQUESTED.store(true, Ordering::Relaxed);
        }

        // SAFETY: we install handlers that call nothing but an atomic store,
        // and for SIGHUP, async-signal-safe calls. `signal` returns the
        // previous handler, or SIG_ERR.
        unsafe {
            let h = handler as *const () as usize;
            let installed = signal(SIGINT, h) != SIG_ERR && signal(SIGTERM, h) != SIG_ERR;
            // `nohup` set SIGHUP to "ignore": the user asked for the node to
            // outlive the terminal, and it must.
            let previous = signal(SIGHUP, hangup as *const () as usize);
            if previous == SIG_IGN {
                signal(SIGHUP, SIG_IGN);
            }
            installed
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn SetConsoleCtrlHandler(handler: Option<ConsoleHandler>, add: i32) -> i32;
        }
        type ConsoleHandler = unsafe extern "system" fn(u32) -> i32;

        // Ctrl-C, Ctrl-Break, window close, logoff, shutdown. The last three
        // leave a short delay — a few seconds — before the system settles
        // the matter.
        const CTRL_C_EVENT: u32 = 0;
        const CTRL_BREAK_EVENT: u32 = 1;
        const CTRL_CLOSE_EVENT: u32 = 2;
        const CTRL_LOGOFF_EVENT: u32 = 5;
        const CTRL_SHUTDOWN_EVENT: u32 = 6;

        unsafe extern "system" fn handler(event: u32) -> i32 {
            match event {
                CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT
                | CTRL_SHUTDOWN_EVENT => {
                    REQUESTED.store(true, Ordering::Relaxed);
                    // Windows calls this handler on a thread of its own and
                    // kills the process as soon as it returns on a window
                    // close. So we wait until the main loop has finished
                    // writing — a few seconds at most, which the system
                    // tolerates.
                    for _ in 0..100 {
                        if !REQUESTED.load(Ordering::Relaxed) {
                            break; // the loop has finished and lowered the flag
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    1 // event handled
                }
                _ => 0,
            }
        }

        // SAFETY: we register a handler that is valid for the lifetime of the
        // process.
        unsafe { SetConsoleCtrlHandler(Some(handler), 1) != 0 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Signals that the shutdown is complete.
///
/// On Windows, this releases the console handler, which waits for the
/// writing work to be finished before letting the system kill the process.
/// Elsewhere, it has no effect.
pub fn shutdown_done() {
    REQUESTED.store(false, Ordering::Relaxed);
}

/// Mutual exclusion lock between the tests that touch the flag.
///
/// The flag is global to the process, and the test runner runs tests in
/// parallel: two tests that handle it at the same time would steal each
/// other's state. Any test that calls `request_shutdown` or `shutdown_done`
/// must take this lock first.
#[cfg(test)]
pub static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    /// The flag goes up and comes back down.
    ///
    /// We cannot send a real signal to ourselves in a test without risking
    /// interrupting the test runner: so we check the mechanism, not the
    /// system.
    #[test]
    fn the_flag_goes_up_and_down() {
        let _v = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shutdown_done();
        assert!(!requested());
        request_shutdown();
        assert!(requested());
        shutdown_done();
        assert!(!requested());
    }

    /// Installing must never make a startup fail.
    #[test]
    fn install_does_not_panic() {
        let _v = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The result depends on the system and on how the tests are run; what
        // matters is that no path panics.
        let _ = install();
        shutdown_done();
    }
}
