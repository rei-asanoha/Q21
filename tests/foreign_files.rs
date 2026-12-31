//! A data folder may hold what this program did not write, or no longer
//! writes: another program's folder, keys of `settings.txt` from another
//! version. A node starts with them as without them, says the same, and
//! leaves every one of them as it was: name, bytes, date and permissions. It
//! makes none of its own either.

#![cfg(feature = "mldsa")]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const TOKEN: &str = "foreign-files-test-token";
/// Far above what a start or a stop takes, even on a busy machine.
const LIMIT: Duration = Duration::from_secs(180);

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

fn private_file(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Calls one RPC method: the body of the answer, or `None` while the node
/// does not serve yet.
fn rpc(port: u16, method: &str) -> Option<String> {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    write!(
        s,
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Authorization: Bearer {TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut answer = String::new();
    s.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    head.starts_with("HTTP/1.1 200").then(|| body.to_string())
}

/// The names of the fields an answer holds.
fn names(answer: &str) -> Vec<String> {
    match q21_core::json::parse(answer)
        .expect("valid JSON")
        .get("result")
    {
        Some(q21_core::json::Json::Object(fields)) => fields.keys().cloned().collect(),
        other => panic!("no object in {other:?}"),
    }
}

/// One entry of a folder: its path, its bytes, its date, and, on Unix, its
/// permissions.
type Entry = (PathBuf, Vec<u8>, SystemTime, u32);

/// Everything under `d`, `d` itself included.
fn everything(d: &Path) -> Vec<Entry> {
    let meta = std::fs::metadata(d).unwrap();
    #[cfg(unix)]
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    #[cfg(not(unix))]
    let mode = u32::from(meta.permissions().readonly());
    let bytes = if meta.is_dir() {
        Vec::new()
    } else {
        std::fs::read(d).unwrap()
    };
    let mut all = vec![(d.to_path_buf(), bytes, meta.modified().unwrap(), mode)];
    if meta.is_dir() {
        let mut inside: Vec<PathBuf> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        inside.sort();
        all.extend(inside.iter().flat_map(|p| everything(p)));
    }
    all
}

/// Starts a node on `d`, asks it what it is and what it can do, stops it
/// cleanly, and returns the fields of its answers.
fn run(d: &Path, passphrase: &Path, token: &Path) -> Vec<Vec<String>> {
    let port = free_port();
    let mut node = NodeProcess(
        Command::new(q21())
            .arg("--datadir")
            .arg(d)
            .arg("--passphrase-file")
            .arg(passphrase)
            .args(["node", "--network", "regtest", "--no-bootstrap"])
            .args(["--rpc", &format!("127.0.0.1:{port}"), "--rpc-wallet"])
            .arg("--rpc-token-file")
            .arg(token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("launching the node"),
    );
    let start = Instant::now();
    let info = loop {
        if let Some(answer) = rpc(port, "getinfo") {
            break answer;
        }
        assert!(node.0.try_wait().unwrap().is_none(), "the node gave up");
        assert!(start.elapsed() < LIMIT, "the node does not start");
        std::thread::sleep(Duration::from_millis(100));
    };
    let answers = vec![
        names(&info),
        names(&rpc(port, "getbalance").expect("the balance")),
        vec![rpc(port, "listmethods").expect("the methods")],
    ];
    rpc(port, "stop").expect("the stop");
    let start = Instant::now();
    let status = loop {
        if let Some(status) = node.0.try_wait().unwrap() {
            break status;
        }
        assert!(start.elapsed() < LIMIT, "the node does not stop");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success(), "{status}");
    answers
}

#[test]
fn a_folder_and_settings_of_another_program_or_version_are_left_alone() {
    let base = std::env::temp_dir().join(format!("q21-foreign-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (with, without) = (base.join("with"), base.join("without"));
    std::fs::create_dir_all(&base).unwrap();
    let (passphrase, token) = (base.join("passphrase.txt"), base.join("token.txt"));
    private_file(&passphrase, "foreign files passphrase\n");
    private_file(&token, TOKEN);
    for d in [&with, &without] {
        std::fs::create_dir_all(d).unwrap();
        let made = Command::new(q21())
            .arg("--datadir")
            .arg(d)
            .arg("--passphrase-file")
            .arg(&passphrase)
            .args(["init", "regtest"])
            .stdin(Stdio::null())
            .output()
            .expect("starting q21 init");
        assert!(made.status.success(), "{made:?}");
    }

    // What another program or version left: files it could have damaged, one
    // more folder, and two keys this version does not know.
    let folder = with.join("swaps");
    std::fs::create_dir_all(folder.join("more")).unwrap();
    for (name, bytes) in [
        (format!("{}.swap", "5a".repeat(16)), &b"damaged"[..]),
        ("account.key".to_string(), &[7u8; 60][..]),
        ("more/note.txt".to_string(), &b"kept\n"[..]),
    ] {
        std::fs::write(folder.join(name), bytes).unwrap();
    }
    let settings = with.join("settings.txt");
    let keys = "swaps=yes\nswaps_without_tor=yes\n";
    let own = std::fs::read_to_string(&settings).unwrap_or_default();
    private_file(&settings, &format!("{own}{keys}"));
    let (before, set) = (everything(&folder), everything(&settings));

    // Twice: a start may only prepare what the next one would use.
    for _ in 0..2 {
        assert_eq!(
            run(&with, &passphrase, &token),
            run(&without, &passphrase, &token),
            "the node answers something else with them"
        );
        assert_eq!(everything(&folder), before);
        assert_eq!(everything(&settings), set);
    }
    // Nothing of the kind where there was none.
    assert!(!without.join("swaps").exists());
    let written = std::fs::read_to_string(without.join("settings.txt")).unwrap_or_default();
    assert!(!written.contains("swaps"), "{written}");
    let _ = std::fs::remove_dir_all(&base);
}
