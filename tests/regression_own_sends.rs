//! REGRESSION — a payment answered "accepted" outlives the node, whatever
//! kills it, and costs the disk its own size.
//!
//! The wallet's pending payments were written whole at each send: with a few
//! thousand pending, tens of megabytes each time, and a few sends a second.
//! They are now appended to a journal (`own-sends.log`). A real node is
//! killed in the middle of a stream of sends, several times over: every
//! payment it answered is pending again at the next start.

#![cfg(feature = "mldsa")]

use q21_core::json::{parse, Json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn q21(d: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_q21"));
    c.arg("--datadir").arg(d).stdin(Stdio::null());
    c.env("Q21_PASSPHRASE", "a passphrase for this test alone");
    c
}

/// Stops the node when the test ends, even when it fails.
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One call; `None` when the node gave no whole answer.
fn call(addr: SocketAddr, method: &str, params: &str) -> Option<Json> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(60))).ok()?;
    let body = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#);
    let raw = format!(
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Authorization: Bearer {TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(raw.as_bytes()).ok()?;
    let mut answer = String::new();
    s.read_to_string(&mut answer).ok()?;
    let (_, body) = answer.split_once("\r\n\r\n")?;
    parse(body).ok()?.get("result").cloned()
}

fn start(d: &Path) -> (Running, SocketAddr) {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = q21(d)
        .args(["node", "--network", "regtest", "--no-bootstrap"])
        .args(["--rpc", &format!("127.0.0.1:{port}"), "--rpc-wallet"])
        .args(["--rpc-token", TOKEN, "--seconds", "600"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let running = Running(child);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let since = Instant::now();
    while call(addr, "getinfo", "{}").is_none() {
        assert!(since.elapsed() < Duration::from_secs(120), "never ready");
        std::thread::sleep(Duration::from_millis(100));
    }
    (running, addr)
}

fn text(j: &Json, field: &str) -> String {
    j.get(field)
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("{field} missing: {}", j.encode()))
        .to_string()
}

#[test]
fn every_payment_answered_before_a_kill_is_pending_again() {
    let d = std::env::temp_dir().join(format!("q21-own-sends-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for args in [&["init", "regtest"][..], &["mine", "240"][..]] {
        let o = q21(&d).args(args).output().unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let answered: Arc<Mutex<Vec<String>>> = Arc::default();
    for round in 0..3u64 {
        let (node, addr) = start(&d);
        let to = text(&call(addr, "getnewaddress", "{}").unwrap(), "address");
        let list = std::fs::metadata(d.join("own-sends.dat")).map_or(0, |m| m.len());
        let stop = Arc::new(AtomicBool::new(false));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (to, stop, answered) = (to.clone(), stop.clone(), answered.clone());
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let params = format!(r#"{{"address":"{to}","units":10000}}"#);
                        match call(addr, "sendtoaddress", &params) {
                            Some(r) => answered.lock().unwrap().push(text(&r, "txid")),
                            None => break,
                        }
                    }
                })
            })
            .collect();
        // Killed between two bytes of whatever it is writing.
        let before = answered.lock().unwrap().len();
        let since = Instant::now();
        while answered.lock().unwrap().len() < before + 20 {
            assert!(
                since.elapsed() < Duration::from_secs(60),
                "no send answered"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(137 * round));
        // The full list was not written again for those sends.
        assert_eq!(
            std::fs::metadata(d.join("own-sends.dat")).map_or(0, |m| m.len()),
            list
        );
        assert!(d.join("own-sends.log").exists());
        drop(node);
        stop.store(true, Ordering::Relaxed);
        for t in threads {
            t.join().unwrap();
        }
        let (_node, addr) = start(&d);
        let answered = answered.lock().unwrap();
        for id in answered.iter() {
            let r = call(addr, "gettransaction", &format!(r#"{{"txid":"{id}"}}"#));
            assert!(r.is_some(), "round {round}: {id} answered, then forgotten");
        }
        println!("round {round}: {} answered, all pending", answered.len());
    }
    let _ = std::fs::remove_dir_all(&d);
}
