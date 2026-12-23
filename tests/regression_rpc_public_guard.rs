//! REGRESSION — publishing an explorer is never publishing a wallet.
//!
//! `--rpc-public` must be refused for a folder that carries a wallet, and
//! accepted for a wallet-less folder: that is how a public explorer is
//! started. While the check was moved ahead of the chain's loading, its
//! condition was inverted for a moment: the wallet-less folder of an explorer
//! was refused, and a folder with a wallet was published.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn q21() -> &'static str {
    env!("CARGO_BIN_EXE_q21")
}

fn folder(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("q21-public-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs `node --rpc-public` for fifteen seconds at most; its exit status and
/// what it wrote on stderr, or `None` if it was still running (accepted).
fn run_public(d: &Path) -> Option<(bool, String)> {
    let port = free_port();
    let mut child = Command::new(q21())
        .arg("--datadir")
        .arg(d)
        .args([
            "node",
            "--network",
            "regtest",
            "--no-bootstrap",
            "--rpc",
            &format!("127.0.0.1:{port}"),
            "--rpc-public",
            "explorer.example",
            "--seconds",
            "30",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch");
    // A refusal comes at once; a cold start on Windows or macOS can still
    // take seconds before it.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if child.try_wait().expect("wait").is_some() {
            let out = child.wait_with_output().expect("output");
            return Some((
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

#[test]
fn a_wallet_less_folder_may_publish_an_explorer() {
    let d = folder("bare");
    if let Some((_, err)) = run_public(&d) {
        assert!(
            !err.contains("refused: --rpc-public"),
            "an explorer's wallet-less folder was refused: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_folder_with_a_wallet_is_never_published() {
    let d = folder("wallet");
    let passphrase = d.join("passphrase.txt");
    std::fs::write(&passphrase, "correct horse battery staple 21").unwrap();
    let wallet = d.join("data");
    let out = Command::new(q21())
        .arg("--datadir")
        .arg(&wallet)
        .arg("--passphrase-file")
        .arg(&passphrase)
        .args(["init", "regtest"])
        .stdin(Stdio::null())
        .output()
        .expect("q21 init");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (ok, err) = run_public(&wallet).expect("a folder with a wallet was published");
    assert!(!ok);
    assert!(err.contains("refused: --rpc-public"), "{err}");
    let _ = std::fs::remove_dir_all(&d);
}
