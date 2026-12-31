//! Two real wallet nodes verify each other by words, end to end.
//!
//! The second node dials the first; their channel session proves each one's
//! identity key. The first adds the second as a contact by its connection,
//! starts a verification, and both screens — the `verifications` call of each
//! node — must show the same four words. Both holders confirm, and each
//! contact book holds the other, verified. A mismatch then refuses any new
//! verification on that connection.

#![cfg(feature = "mldsa")]

use q21_core::json::{parse, Json};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn q21() -> &'static str {
    env!("CARGO_BIN_EXE_q21")
}

struct NodeProcess(Child);

impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("q21-contacts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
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

const TOKEN: &str = "contact-verification-test-token";

/// Calls `method` with `params` (a JSON object text); the parsed response,
/// or `None` while the node does not answer.
fn rpc(port: u16, method: &str, params: &str) -> Option<Json> {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        s,
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Authorization: Bearer {TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).ok()?;
    let at = resp.find("\r\n\r\n")?;
    parse(&resp[at + 4..]).ok()
}

fn result(port: u16, method: &str, params: &str) -> Json {
    let r = rpc(port, method, params).expect("the node answers");
    assert!(r.get("error").is_none(), "{method}: {}", r.encode());
    r.get("result").cloned().expect("result")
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

fn launch(d: &Path, passphrase: &Path, token: &Path, args: &[String]) -> NodeProcess {
    NodeProcess(
        Command::new(q21())
            .arg("--datadir")
            .arg(d)
            .arg("--passphrase-file")
            .arg(passphrase)
            .args([
                "node",
                "--network",
                "regtest",
                "--no-bootstrap",
                "--rpc-wallet",
            ])
            .arg("--rpc-token-file")
            .arg(token)
            .args(args)
            .args(["--seconds", "120"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("launching the node"),
    )
}

fn wait<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(secs),
            "timed out: {what}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn list(j: &Json) -> Vec<Json> {
    match j {
        Json::Array(v) => v.clone(),
        other => panic!("not a list: {other:?}"),
    }
}

fn str_of(j: &Json, k: &str) -> String {
    j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// The connection id, on `port`'s node, of the peer holding a channel session.
fn session_peer(port: u16) -> u64 {
    wait("a channel session", 60, || {
        let peers = rpc(port, "getpeers", "{}")?
            .get("result")?
            .get("peers")?
            .clone();
        list(&peers)
            .into_iter()
            .find(|p| !str_of(p, "channel_session").is_empty())
            .and_then(|p| p.get("id").and_then(|v| v.as_u64()))
    })
}

/// The ready words of the only verification of `port`'s node, in `lang`.
fn ready_words(port: u16, lang: &str) -> (u64, Vec<String>) {
    wait("ready words", 30, || {
        let v = list(
            &rpc(port, "verifications", &format!(r#"{{"lang":"{lang}"}}"#))?
                .get("result")?
                .clone(),
        );
        let r = v.into_iter().find(|x| str_of(x, "status") == "ready")?;
        let words = list(r.get("words")?)
            .iter()
            .filter_map(|w| w.as_str().map(String::from))
            .collect();
        Some((r.get("connection")?.as_u64()?, words))
    })
}

/// The answer of a holder on the words of `lang` they read on `conn`, with
/// what they saw (red-team campaign 8: an answer is bound to its words and
/// identity).
fn seen(port: u16, conn: u64, lang: &str) -> String {
    let v = list(
        &rpc(port, "verifications", &format!(r#"{{"lang":"{lang}"}}"#))
            .unwrap()
            .get("result")
            .unwrap()
            .clone(),
    );
    let r = v
        .into_iter()
        .find(|x| x.get("connection").and_then(|c| c.as_u64()) == Some(conn))
        .expect("the verification");
    let words: Vec<String> = list(r.get("words").unwrap())
        .iter()
        .filter_map(|w| w.as_str().map(String::from))
        .collect();
    format!(
        r#""seen":"{conn}:ready:{}","owner":"{}","lang":"{lang}""#,
        words.join(" "),
        str_of(&r, "owner")
    )
}

#[test]
fn two_wallets_read_the_same_words_and_verify_each_other() {
    let base = dir("pair");
    let (dx, dy) = (base.join("x"), base.join("y"));
    std::fs::create_dir_all(&dx).unwrap();
    std::fs::create_dir_all(&dy).unwrap();
    let passphrase = base.join("passphrase.txt");
    private_file(&passphrase, "contact verification passphrase\n");
    let token = base.join("token.txt");
    private_file(&token, TOKEN);
    init(&dx, &passphrase);
    init(&dy, &passphrase);

    let (p2p_x, rpc_x, rpc_y) = (free_port(), free_port(), free_port());
    let _x = launch(
        &dx,
        &passphrase,
        &token,
        &[
            "--listen".into(),
            format!("127.0.0.1:{p2p_x}"),
            "--rpc".into(),
            format!("127.0.0.1:{rpc_x}"),
        ],
    );
    wait("the first node", 60, || {
        rpc(rpc_x, "getinfo", "{}").filter(|r| r.get("result").is_some())
    });
    let _y = launch(
        &dy,
        &passphrase,
        &token,
        &[
            "--connect".into(),
            format!("127.0.0.1:{p2p_x}"),
            "--rpc".into(),
            format!("127.0.0.1:{rpc_y}"),
        ],
    );
    let peer_on_x = session_peer(rpc_x);
    let peer_on_y = session_peer(rpc_y);

    // X adds Y by the key its session proved, then asks for six words.
    let y_id = result(rpc_y, "channelidentity", "{}");
    let added = result(
        rpc_x,
        "contactadd",
        &format!(r#"{{"label":"Yann","peer":{peer_on_x}}}"#),
    );
    assert_eq!(
        str_of(&added, "owner_address"),
        str_of(&y_id, "identity_address")
    );
    assert_eq!(added.get("verified"), Some(&Json::Bool(false)));
    assert_eq!(added.get("connected"), Some(&Json::Bool(true)));
    let owner = str_of(&added, "owner");
    // The peer list names the same identity, for the page to show the
    // contact behind the peer.
    let peers = result(rpc_x, "getpeers", "{}");
    let p = list(peers.get("peers").unwrap())
        .into_iter()
        .find(|p| p.get("id").and_then(|v| v.as_u64()) == Some(peer_on_x))
        .expect("the peer");
    assert_eq!(str_of(&p, "channel_owner"), owner);
    result(
        rpc_x,
        "contactverify",
        &format!(r#"{{"owner":"{owner}","words":6}}"#),
    );

    // Both screens, the same six words: in French on both, and the same
    // indices read in English on one side give the English list's words.
    let (cx, wx) = ready_words(rpc_x, "fr");
    let (cy, wy) = ready_words(rpc_y, "fr");
    assert_eq!(cx, peer_on_x);
    assert_eq!(cy, peer_on_y);
    assert_eq!(wx.len(), 6);
    assert_eq!(wx, wy, "the two screens differ");
    let (_, wy_en) = ready_words(rpc_y, "en");
    assert_ne!(wy_en, wy);

    // Both holders confirm. Y did not know X yet: it names it.
    // An answer for other words than those on the connection is refused.
    let stale = rpc(
        rpc_x,
        "contactconfirm",
        &format!(
            r#"{{"connection":{cx},"matched":true,"seen":"{cx}:ready:a b c","owner":"{owner}","lang":"fr"}}"#
        ),
    )
    .unwrap();
    assert!(
        str_of(stale.get("error").unwrap(), "message").contains("changed"),
        "{}",
        stale.encode()
    );
    let sx = seen(rpc_x, cx, "fr");
    result(
        rpc_x,
        "contactconfirm",
        &format!(r#"{{"connection":{cx},"matched":true,{sx}}}"#),
    );
    let sy = seen(rpc_y, cy, "fr");
    let on_y = result(
        rpc_y,
        "contactconfirm",
        &format!(r#"{{"connection":{cy},"matched":true,"label":"Xavier",{sy}}}"#),
    );
    assert_eq!(on_y.get("verified"), Some(&Json::Bool(true)));
    let book_x = list(&result(rpc_x, "contactlist", "{}"));
    assert_eq!(book_x.len(), 1);
    assert_eq!(
        book_x[0].get("verified_words").and_then(|v| v.as_u64()),
        Some(6)
    );
    let book_y = list(&result(rpc_y, "contactlist", "{}"));
    assert_eq!(str_of(&book_y[0], "label"), "Xavier");
    let x_id = result(rpc_x, "channelidentity", "{}");
    assert_eq!(
        str_of(&book_y[0], "owner_address"),
        str_of(&x_id, "identity_address")
    );

    // A second round, which X's holder declares different: no third one on
    // this connection.
    result(rpc_x, "contactverify", &format!(r#"{{"owner":"{owner}"}}"#));
    let (cx, w4) = ready_words(rpc_x, "en");
    assert_eq!(w4.len(), 4);
    let s4 = seen(rpc_x, cx, "en");
    result(
        rpc_x,
        "contactconfirm",
        &format!(r#"{{"connection":{cx},"matched":false,{s4}}}"#),
    );
    let refused = rpc(rpc_x, "contactverify", &format!(r#"{{"owner":"{owner}"}}"#)).unwrap();
    assert!(
        str_of(refused.get("error").unwrap(), "message").contains("did not match"),
        "{}",
        refused.encode()
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// A node started as usual opens no channel with someone whose words its
/// holder never confirmed: the request waits (`channelasks`), can be refused
/// (`channelrefuse`), and opens by itself when the words are confirmed
/// (`contactconfirm`). With `--accept-channels-from-anyone`, for a node with
/// nobody in front of it, it opens at once.
#[test]
fn a_node_opens_with_a_stranger_only_once_the_words_are_confirmed() {
    let base = dir("asks");
    let passphrase = base.join("passphrase.txt");
    private_file(&passphrase, "contact verification passphrase\n");
    let token = base.join("token.txt");
    private_file(&token, TOKEN);
    for n in ["x", "y", "z"] {
        std::fs::create_dir_all(base.join(n)).unwrap();
        init(&base.join(n), &passphrase);
    }
    // X has coins to put in a channel.
    let mined = Command::new(q21())
        .arg("--datadir")
        .arg(base.join("x"))
        .arg("--passphrase-file")
        .arg(&passphrase)
        .args(["mine", "210"])
        .stdin(Stdio::null())
        .output()
        .expect("mining");
    assert!(mined.status.success());

    let node = |name: &str, args: &[String]| {
        let port = free_port();
        let mut all = vec!["--rpc".to_string(), format!("127.0.0.1:{port}")];
        all.extend_from_slice(args);
        let process = launch(&base.join(name), &passphrase, &token, &all);
        wait("a node", 90, || {
            rpc(port, "getinfo", "{}").filter(|r| r.get("result").is_some())
        });
        (process, port)
    };
    let p2p_x = free_port();
    let (_x, rpc_x) = node("x", &["--listen".into(), format!("127.0.0.1:{p2p_x}")]);
    let to_x = ["--connect".to_string(), format!("127.0.0.1:{p2p_x}")];
    let level = |port: u16| {
        wait("the same chain", 90, || {
            let tip = |p| Some(str_of(rpc(p, "getinfo", "{}")?.get("result")?, "tip"));
            (tip(port)? == tip(rpc_x)?).then_some(())
        })
    };
    let channels = |port: u16| list(&result(port, "channellist", "{}"));
    let asks = |port: u16| list(&result(port, "channelasks", "{}"));
    let capacity = q21_core::channel::MIN_CAPACITY;
    let open = |peer: u64| {
        result(
            rpc_x,
            "channelopen",
            &format!(r#"{{"peer":{peer},"capacity":{capacity}}}"#),
        )
    };

    {
        let (_y, rpc_y) = node("y", &to_x);
        level(rpc_y);
        let on_y = session_peer(rpc_y);
        let on_x = session_peer(rpc_x);
        let x_id = str_of(&result(rpc_x, "channelidentity", "{}"), "identity_address");
        assert!(asks(rpc_y).is_empty());

        // Asked: shown, and nothing opens. Refused: gone.
        open(on_x);
        let a = wait("the request", 30, || asks(rpc_y).into_iter().next());
        assert_eq!(a.get("connection").and_then(|v| v.as_u64()), Some(on_y));
        assert_eq!(str_of(&a, "owner_address"), x_id);
        assert_eq!(a.get("label"), Some(&Json::Null));
        assert_eq!(a.get("capacity").and_then(|v| v.as_u64()), Some(capacity));
        assert!(a.get("sendable").and_then(|v| v.as_u64()).unwrap() < capacity);
        assert_eq!(a.get("words"), Some(&Json::Bool(false)));
        assert_eq!(a.get("in_time"), Some(&Json::Bool(true)));
        assert!(channels(rpc_y).is_empty() && channels(rpc_x).is_empty());
        let refuse = format!(r#"{{"connection":{on_y}}}"#);
        for was in [true, false] {
            let r = result(rpc_y, "channelrefuse", &refuse);
            assert_eq!(r.get("refused"), Some(&Json::Bool(was)));
        }
        assert!(asks(rpc_y).is_empty());

        // The words, drawn from the receiving side. Confirmed with no request
        // waiting, they answer none; the next request opens at once.
        let owner = str_of(&a, "owner");
        result(
            rpc_y,
            "contactverify",
            &format!(r#"{{"owner":"{owner}","words":6}}"#),
        );
        let (conn, words) = ready_words(rpc_y, "en");
        assert_eq!(words, ready_words(rpc_x, "en").1);
        let said = seen(rpc_y, conn, "en");
        let r = result(
            rpc_y,
            "contactconfirm",
            &format!(r#"{{"connection":{conn},"matched":true,"label":"Xavier",{said}}}"#),
        );
        assert_eq!(r.get("opening"), Some(&Json::Null));
        open(on_x);
        wait("a channel with someone known", 60, || {
            (channels(rpc_y).len() == 1 && channels(rpc_x).len() == 1).then_some(())
        });
        assert!(asks(rpc_y).is_empty());
        // Forgotten as a contact, asked by someone with a channel here: known
        // all the same.
        result(rpc_y, "contactremove", &format!(r#"{{"owner":"{owner}"}}"#));
        open(on_x);
        wait("a second channel", 60, || {
            (channels(rpc_y).len() == 2).then_some(())
        });
    }

    // Another wallet: the request comes first, and the words answer it.
    let gone = || {
        wait("the first node to be gone", 60, || {
            let peers = rpc(rpc_x, "getpeers", "{}")?
                .get("result")?
                .get("peers")?
                .clone();
            list(&peers).is_empty().then_some(())
        })
    };
    gone();
    {
        let (_z, rpc_z) = node("z", &to_x);
        level(rpc_z);
        let on_z = session_peer(rpc_z);
        let on_x = session_peer(rpc_x);
        let had = channels(rpc_x).len();
        open(on_x);
        let a = wait("the request", 30, || asks(rpc_z).into_iter().next());
        result(
            rpc_z,
            "contactverify",
            &format!(r#"{{"owner":"{}","words":6}}"#, str_of(&a, "owner")),
        );
        let (conn, _) = ready_words(rpc_z, "en");
        assert_eq!(conn, on_z);
        assert_eq!(asks(rpc_z)[0].get("words"), Some(&Json::Bool(true)));
        let said = seen(rpc_z, conn, "en");
        // Answered with the request that was read, and with no other: one of
        // before, or none, is refused and saves nothing.
        let read = asks(rpc_z)[0].get("id").and_then(|v| v.as_u64()).unwrap();
        for unread in ["", r#","ask":null"#, &format!(r#","ask":{}"#, read + 1)] {
            let r = rpc(
                rpc_z,
                "contactconfirm",
                &format!(
                    r#"{{"connection":{conn},"matched":true,"label":"Xavier",{said}{unread}}}"#
                ),
            )
            .unwrap();
            let why = str_of(r.get("error").expect("refused"), "message");
            assert!(why.contains("a channel you have not read"), "{why}");
        }
        assert!(list(&result(rpc_z, "contactlist", "{}")).is_empty());
        assert_eq!(asks(rpc_z).len(), 1);
        let r = result(
            rpc_z,
            "contactconfirm",
            &format!(
                r#"{{"connection":{conn},"matched":true,"label":"Xavier",{said},"ask":{read}}}"#
            ),
        );
        assert_eq!(str_of(&r, "opening"), "answered");
        assert_eq!(str_of(&r, "label"), "Xavier");
        assert!(asks(rpc_z).is_empty());
        wait("the channel that was asked for", 60, || {
            (channels(rpc_z).len() == 1 && channels(rpc_x).len() == had + 1).then_some(())
        });
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// Words that differ open nothing, and take the request away; a node that
/// accepts from anyone asks its holder nothing.
#[test]
fn words_that_differ_take_the_request_away_and_a_server_accepts_anyone() {
    let base = dir("asks-server");
    let passphrase = base.join("passphrase.txt");
    private_file(&passphrase, "contact verification passphrase\n");
    let token = base.join("token.txt");
    private_file(&token, TOKEN);
    for n in ["x", "y"] {
        std::fs::create_dir_all(base.join(n)).unwrap();
        init(&base.join(n), &passphrase);
    }
    let mined = Command::new(q21())
        .arg("--datadir")
        .arg(base.join("x"))
        .arg("--passphrase-file")
        .arg(&passphrase)
        .args(["mine", "210"])
        .stdin(Stdio::null())
        .output()
        .expect("mining");
    assert!(mined.status.success());
    for (round, extra) in [&[][..], &["--accept-channels-from-anyone"][..]]
        .iter()
        .enumerate()
    {
        let (p2p_x, rpc_x, rpc_y) = (free_port(), free_port(), free_port());
        let args = |port: u16, how: &str, extra: &[&str]| -> Vec<String> {
            let mut v = vec![
                how.to_string(),
                format!("127.0.0.1:{p2p_x}"),
                "--rpc".to_string(),
                format!("127.0.0.1:{port}"),
            ];
            v.extend(extra.iter().map(|x| x.to_string()));
            v
        };
        let up = |port: u16| {
            wait("a node", 90, || {
                rpc(port, "getinfo", "{}").filter(|r| r.get("result").is_some())
            })
        };
        let _x = launch(
            &base.join("x"),
            &passphrase,
            &token,
            &args(rpc_x, "--listen", &[]),
        );
        up(rpc_x);
        let _y = launch(
            &base.join("y"),
            &passphrase,
            &token,
            &args(rpc_y, "--connect", extra),
        );
        up(rpc_y);
        wait("the same chain", 90, || {
            let tip = |p| Some(str_of(rpc(p, "getinfo", "{}")?.get("result")?, "tip"));
            (tip(rpc_y)? == tip(rpc_x)?).then_some(())
        });
        let on_x = session_peer(rpc_x);
        session_peer(rpc_y);
        result(
            rpc_x,
            "channelopen",
            &format!(
                r#"{{"peer":{on_x},"capacity":{}}}"#,
                q21_core::channel::MIN_CAPACITY
            ),
        );
        let channels = || list(&result(rpc_y, "channellist", "{}"));
        let asks = || list(&result(rpc_y, "channelasks", "{}"));
        if round == 1 {
            wait("a channel accepted at once", 60, || {
                (channels().len() == 1).then_some(())
            });
            assert!(asks().is_empty());
            continue;
        }
        let a = wait("the request", 30, || asks().into_iter().next());
        result(
            rpc_y,
            "contactverify",
            &format!(r#"{{"owner":"{}","words":6}}"#, str_of(&a, "owner")),
        );
        let (conn, _) = ready_words(rpc_y, "en");
        let said = seen(rpc_y, conn, "en");
        let r = result(
            rpc_y,
            "contactconfirm",
            &format!(r#"{{"connection":{conn},"matched":false,{said}}}"#),
        );
        assert_eq!(r.get("verified"), Some(&Json::Bool(false)));
        assert!(asks().is_empty(), "still asked after words that differ");
        assert!(channels().is_empty());
    }
    let _ = std::fs::remove_dir_all(&base);
}
