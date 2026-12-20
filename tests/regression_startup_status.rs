//! REGRESSION — the RPC of a node answers whatever happens to its listener.
//!
//! The listener of the RPC server ended for good on the first error of
//! `accept`: one moment without a free file descriptor, and the node answered
//! nobody again until it was restarted.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn q21() -> &'static str {
    env!("CARGO_BIN_EXE_q21")
}

fn folder(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("q21-start-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A loopback port free a moment ago.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Stops the node when the test ends, even when it fails.
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One JSON-RPC call: the status line and the body, or `None` when nothing
/// answered (refused, reset, silent).
fn call(addr: SocketAddr, method: &str) -> Option<(String, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let body = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}"}}"#);
    let raw = format!(
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(raw.as_bytes()).ok()?;
    let mut answer = String::new();
    s.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    Some((head.lines().next()?.to_string(), body.to_string()))
}

fn wait_for_answer(addr: SocketAddr, within: Duration) -> Option<(String, String)> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if let Some(a) = call(addr, "getinfo") {
            return Some(a);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// The node runs out of file descriptors while connections pile up at its
/// RPC port; once they are gone, the RPC answers again. Linux only: the limit
/// is set by the shell (`ulimit -n`).
#[cfg(target_os = "linux")]
#[test]
fn the_rpc_listener_survives_running_out_of_file_descriptors() {
    let d = folder("fds");
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let child = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "ulimit -n 64 && exec \"$0\" --datadir \"$1\" node --network regtest \
             --no-bootstrap --rpc 127.0.0.1:{port} --seconds 120"
        ))
        .arg(q21())
        .arg(&d)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("launch");
    let node = Running(child);
    let ready = wait_for_answer(addr, Duration::from_secs(60)).expect("the node answers");
    assert!(ready.0.contains("200"), "{ready:?}");

    // Far more connections than the node has descriptors: its `accept`
    // fails with "too many open files" while they are held.
    let held: Vec<TcpStream> = (0..120)
        .filter_map(|_| TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok())
        .collect();
    assert!(held.len() > 64, "only {} connections opened", held.len());
    std::thread::sleep(Duration::from_millis(1500));
    drop(held);

    let again = wait_for_answer(addr, Duration::from_secs(30));
    let again = again.expect("the RPC answers again once descriptors are free");
    assert!(again.0.contains("200"), "{again:?}");
    let _ = std::fs::remove_dir_all(&d);
}
