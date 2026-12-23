//! REGRESSION — the RPC of a node answers from its first second, and
//! whatever happens to its listener.
//!
//! A start replays up to a whole window of blocks and restores the saved
//! pool before anything listened: with full blocks, four to six minutes in
//! which the RPC refused every connection, and a test script killed a wallet
//! that was only starting. The node now answers at once that it is starting,
//! and what it is doing.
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

/// One JSON-RPC call: the head of the answer (status line and headers) and
/// its body, or `None` when nothing answered (refused, reset, silent).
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
    Some((head.to_string(), body.to_string()))
}

/// The first answer with HTTP 200, a node ready to serve. Only the Linux
/// test below waits for it: elsewhere it would be dead code.
#[cfg(target_os = "linux")]
fn wait_until_ready(addr: SocketAddr, within: Duration) -> Option<(String, String)> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if let Some(a) = call(addr, "getinfo").filter(|a| a.0.starts_with("HTTP/1.1 200")) {
            return Some(a);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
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
    let _node = Running(child);
    let ready = wait_until_ready(addr, Duration::from_secs(60)).expect("the node answers");
    assert!(ready.0.starts_with("HTTP/1.1 200"), "{ready:?}");

    // Far more connections than the node has descriptors: its `accept`
    // fails with "too many open files" while they are held.
    let held: Vec<TcpStream> = (0..120)
        .filter_map(|_| TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok())
        .collect();
    assert!(held.len() > 64, "only {} connections opened", held.len());
    std::thread::sleep(Duration::from_millis(1500));
    drop(held);

    let again = wait_until_ready(addr, Duration::from_secs(30));
    let again = again.expect("the RPC answers again once descriptors are free");
    assert!(again.0.starts_with("HTTP/1.1 200"), "{again:?}");
    drop(_node);
    let _ = std::fs::remove_dir_all(&d);
}

/// Within two seconds of its launch, a node paused before loading its chain
/// answers `getinfo` with HTTP 503, `Retry-After` and the JSON-RPC error
/// -32006 naming the phase; once loaded, with its result. Before 0.6.5 the
/// connection was refused for the whole start.
#[cfg(feature = "audit")]
#[test]
fn a_starting_node_says_so_then_answers() {
    use q21_core::json::{parse, Json};
    let d = folder("status");
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let launched = Instant::now();
    let child = Command::new(q21())
        .args([
            "--datadir",
            d.to_str().unwrap(),
            "node",
            "--network",
            "regtest",
            "--no-bootstrap",
            "--rpc",
            &format!("127.0.0.1:{port}"),
            "--seconds",
            "120",
        ])
        .env("Q21_AUDIT_START_PAUSE_MS", "20000")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("launch");
    let _node = Running(child);

    // Well within the pause of twenty seconds. On Windows a connection to a
    // port nobody listens on yet fails only after about two seconds, and a
    // fresh executable may be scanned before it runs: the margin is wide,
    // and an answer naming the first phase proves it came during the pause.
    let (head, body) =
        wait_for_answer(addr, Duration::from_secs(15)).expect("an answer during the pause");
    assert!(
        launched.elapsed() < Duration::from_secs(18),
        "{:?}",
        launched.elapsed()
    );
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(head.contains("\r\nRetry-After: 2"), "{head}");
    let j = parse(&body).expect("JSON");
    assert_eq!(j.get("id").and_then(Json::as_u64), Some(7));
    assert!(j.get("result").is_none(), "{body}");
    let e = j.get("error").expect("an error");
    assert_eq!(e.get("code"), Some(&Json::Int(-32006)));
    let message = e.get("message").and_then(Json::as_str).unwrap_or("");
    assert!(message.starts_with("the node is starting: "), "{message}");
    let data = e.get("data").expect("data");
    assert_eq!(data.get("starting"), Some(&Json::Bool(true)));
    assert_eq!(
        data.get("phase").and_then(Json::as_str),
        Some("opening the wallet")
    );

    // After the pause: the node itself answers.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let Some((head, body)) = call(addr, "getinfo") else {
            assert!(Instant::now() < deadline, "never ready");
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        if head.starts_with("HTTP/1.1 200") {
            let j = parse(&body).expect("JSON");
            assert!(
                j.get("result")
                    .and_then(|r| r.get("height"))
                    .and_then(Json::as_u64)
                    .is_some(),
                "{body}"
            );
            break;
        }
        assert!(head.starts_with("HTTP/1.1 503"), "{head}");
        assert!(Instant::now() < deadline, "never ready");
        std::thread::sleep(Duration::from_millis(200));
    }
    drop(_node);
    let _ = std::fs::remove_dir_all(&d);
}
