//! REGRESSION — a node under a file-size limit stays up.
//!
//! Under a limit on the size of the files a process writes (`ulimit -f`,
//! systemd's `LimitFSIZE=`), the first write past it sends the process
//! `SIGXFSZ`, whose default action ends it: the node vanished with no line in
//! any log (campaign 15, exit status 153). It now ignores that signal; the
//! write fails with `EFBIG` and goes the way of a full disk: a warning, and
//! the node keeps running and answering.
//!
//! The test mines on regtest under a limit of 100 KiB and waits for the
//! warning of a block not written: the node must still be running then, and
//! its RPC must answer.
//!
//! Linux only. The limit this guards against is systemd's `LimitFSIZE=` on
//! the servers, which run Linux. On the macOS runner of the continuous
//! integration the node mined under `ulimit -f` for 150 s, neither stopped
//! nor refused a write, so the test proved nothing there (why the limit did
//! not reach its block file on that runner was not established). The fix
//! itself (`SIGXFSZ` ignored) is built on every Unix.

#![cfg(all(target_os = "linux", feature = "mldsa"))]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn q21() -> &'static str {
    env!("CARGO_BIN_EXE_q21")
}

/// A node process, stopped whatever happens to the test.
struct NodeProcess(Child);

impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("q21-file-size-limit-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Does the node answer `getinfo`?
fn answers(port: u16) -> bool {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"getinfo"}"#;
    let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    if write!(
        s,
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .is_err()
    {
        return false;
    }
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    resp.contains("\"height\"")
}

/// Reads a stream of the node to its end, raising `flag` at a block not
/// written. Pipes are not files: the limit does not apply to them.
fn watch(stream: impl Read + Send + 'static, flag: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else { break };
            if line.contains("not written to disk") {
                flag.store(true, Ordering::SeqCst);
            }
        }
    });
}

fn init(d: &Path, passphrase: &Path) {
    let out = Command::new(q21())
        .arg("--datadir")
        .arg(d)
        .arg("--passphrase-file")
        .arg(passphrase)
        .args(["init", "regtest"])
        .stdin(Stdio::null())
        .output()
        .expect("starting q21 init");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_write_past_the_file_size_limit_does_not_kill_the_node() {
    let root = dir("node");
    let d = root.join("data");
    let passphrase = root.join("passphrase.txt");
    std::fs::write(&passphrase, "file size limit test passphrase\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&passphrase, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    init(&d, &passphrase);
    let rpc = free_port();

    // `ulimit -f` counts in units of 512 bytes under `sh`: 200 of them are
    // 100 KiB. A regtest block takes 272 bytes in `blocks.dat`, so the limit
    // is reached at about the 376th block, which mining on regtest passes
    // within seconds.
    let mut child = Command::new("sh")
        .arg("-c")
        .arg("ulimit -f 200 && exec \"$0\" \"$@\"")
        .arg(q21())
        .arg("--datadir")
        .arg(&d)
        .arg("--passphrase-file")
        .arg(&passphrase)
        .args(["node", "--network", "regtest", "--no-bootstrap", "--mine"])
        .args(["--threads", "1", "--rpc", &format!("127.0.0.1:{rpc}")])
        .args(["--seconds", "180"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launching the node");
    let refused = Arc::new(AtomicBool::new(false));
    watch(child.stdout.take().unwrap(), refused.clone());
    watch(child.stderr.take().unwrap(), refused.clone());
    let mut node = NodeProcess(child);

    let start = Instant::now();
    while !refused.load(Ordering::SeqCst) {
        if let Some(status) = node.0.try_wait().unwrap() {
            panic!(
                "the node stopped under the file-size limit: {status:?} (signal {:?})",
                status.signal()
            );
        }
        assert!(
            start.elapsed() < Duration::from_secs(150),
            "the node never reached the file-size limit"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // A few more blocks past the limit.
    std::thread::sleep(Duration::from_secs(2));
    if let Some(status) = node.0.try_wait().unwrap() {
        panic!(
            "the node died at the file-size limit: {status:?} (signal {:?})",
            status.signal()
        );
    }
    assert!(answers(rpc), "the node no longer answers");
    drop(node);
    let _ = std::fs::remove_dir_all(&root);
}
