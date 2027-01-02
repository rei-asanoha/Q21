//! What a process that runs a node does when one of its threads dies. Each
//! case is a process of its own: this test again, with the name of the case in
//! its environment.

use q21_core::address::Network;
use q21_core::chain::{genesis_block, Chain};
use q21_core::held::{HeldPayment, HeldPayments, HeldState};
use q21_core::http::{serve, Response};
use q21_core::mempool::Priority;
use q21_core::net::Node;
use q21_core::shutdown::{not_left_half_changed, probe, stop_when_a_thread_dies};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CASE: &str = "Q21_TEST_THREAD_DEATH";

/// The code it ended with and what it said.
fn run(case: &str) -> (Option<i32>, String) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["a_process_that_runs_a_node", "--exact", "--nocapture"])
        .env(CASE, case)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), text)
}

#[test]
fn a_process_that_runs_a_node() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    // Before any lock is known: a command that is not a node, or a start.
    stop_when_a_thread_dies();
    if case == "command" {
        let _ = std::thread::spawn(|| panic!("injected")).join();
        eprintln!("still here");
        return;
    }
    let net = Network::Regtest;
    let node = Arc::new(Node::new(net, Chain::new(net, genesis_block(net))));
    let (wallet, other) = (Arc::new(Mutex::new(0)), Arc::new(Mutex::new(0)));
    let held = Arc::new(HeldPayments::default());
    not_left_half_changed(vec![node.lock_probe(), probe(&wallet)]);
    not_left_half_changed(vec![held.lock_probe()]);
    let payment = HeldPayment {
        id: [3; 16],
        request_id: String::new(),
        destinations: Vec::new(),
        max_fee: 0,
        priority: Priority::Normal,
        created: 0,
        deadline: 0,
        state: HeldState::Waiting,
    };
    held.add(payment).unwrap();
    let h = held.clone();
    let (n, w, o) = (node.clone(), wallet.clone(), other.clone());
    let server = serve("127.0.0.1:0", None, move |req| match req.path.as_str() {
        "/nothing" => panic!("injected"),
        "/node" => n.with_chain(|_| panic!("injected")),
        "/wallet" => {
            let _held = w.lock().unwrap();
            panic!("injected")
        }
        // Asked under the lock of the list.
        "/held" => {
            let _ = h.change(&[3; 16], |_| panic!("injected"), HeldState::Waiting);
            Response::text(200, "")
        }
        "/other" => {
            let _held = o.lock().unwrap();
            panic!("injected")
        }
        _ => Response::text(200, "here"),
    })
    .unwrap();
    let ask = |path: &str| {
        let mut s = std::net::TcpStream::connect(server.addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut said = String::new();
        let _ = s.read_to_string(&mut said);
        said
    };
    match case.as_str() {
        "thread" => drop(std::thread::spawn(|| panic!("injected")).join()),
        // Somebody else holds the lock for a while: the page is not to blame.
        "busy" => {
            let n = node.clone();
            let (held, holds) = std::sync::mpsc::channel();
            let t = std::thread::spawn(move || {
                n.with_chain(|_| {
                    held.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(500));
                })
            });
            holds.recv().unwrap();
            assert_eq!(ask("/nothing"), "");
            t.join().unwrap();
        }
        #[cfg(feature = "audit")]
        "frame" => {
            use q21_core::net::READING_FAILS;
            use std::sync::atomic::Ordering;
            let addr = node.listen("127.0.0.1:0").unwrap();
            READING_FAILS.store(true, Ordering::SeqCst);
            let mut peer = std::net::TcpStream::connect(addr).unwrap();
            peer.write_all(&[7; 64]).unwrap();
            // It is let go: what this node had to say to it, then the end.
            let _ = peer.set_read_timeout(Some(Duration::from_secs(60)));
            let mut said = Vec::new();
            let end = peer.read_to_end(&mut said);
            let waited = |e: &std::io::Error| {
                use std::io::ErrorKind::{TimedOut, WouldBlock};
                matches!(e.kind(), TimedOut | WouldBlock)
            };
            assert!(!end.as_ref().is_err_and(waited), "still connected");
            READING_FAILS.store(false, Ordering::SeqCst);
        }
        path => assert_eq!(ask(path), ""),
    }
    // More than the server takes at once: none of those that died counts.
    if case == "/nothing" {
        for _ in 0..200 {
            assert_eq!(ask("/nothing"), "");
        }
    }
    assert!(ask("/").ends_with("here"));
    assert_eq!(node.height(), 0);
    if case == "/other" {
        // The first to need what was left half changed.
        let _ = std::thread::spawn(move || *other.lock().unwrap()).join();
    }
    eprintln!("still here");
}

#[test]
fn a_page_that_dies_alone_does_not_stop_the_node() {
    for case in ["/nothing", "busy"] {
        let (code, said) = run(case);
        assert_eq!(code, Some(0), "{case}: {said}");
        assert!(said.contains("still here") && said.contains("The node goes on"));
        assert!(!said.contains("it stops rather than"), "{said}");
    }
}

/// What a stranger sends is read with nothing held: that peer is lost, and
/// the node goes on.
#[test]
#[cfg(feature = "audit")]
fn a_frame_this_node_fails_to_read_costs_the_peer_not_the_node() {
    let (code, said) = run("frame");
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("still here") && said.contains("The node goes on"));
}

#[test]
fn a_thread_that_dies_with_what_others_need_stops_the_process() {
    for case in ["command", "/node", "/wallet", "/held", "/other", "thread"] {
        let (code, said) = run(case);
        assert_eq!(code, Some(101), "{case}: {said}");
        assert_eq!(
            said.matches("it stops rather than").count(),
            1,
            "{case}: {said}"
        );
        assert!(!said.contains("still here"), "{case}: {said}");
    }
}
