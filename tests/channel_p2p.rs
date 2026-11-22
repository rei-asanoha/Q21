//! Channel transport over the real network: capability gating and the promise
//! that a node which does not speak the protocol never receives a channel
//! message and is never banned for lacking it.

use q21_core::address::Network;
use q21_core::chain::{genesis_block, Chain};
use q21_core::net::{ChannelLink, ChannelOutcome, ChannelSink, Node};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NET: Network = Network::Regtest;

/// A sink that records how many frames it received.
struct Recorder {
    count: AtomicU64,
    last: std::sync::Mutex<Vec<u8>>,
}

impl ChannelSink for Recorder {
    fn deliver(&self, _peer: u64, _link: &ChannelLink, bytes: &[u8]) -> ChannelOutcome {
        self.count.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().unwrap() = bytes.to_vec();
        ChannelOutcome::default()
    }
}

fn node() -> Node {
    Node::new(NET, Chain::new(NET, genesis_block(NET)))
}

fn wait_established(a: &Node, b: &Node) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10)
        && !(a.peer_count_established() == 1 && b.peer_count_established() == 1)
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(a.peer_count_established(), 1, "a did not establish");
    assert_eq!(b.peer_count_established(), 1, "b did not establish");
}

#[test]
fn a_peer_without_the_capability_is_never_sent_a_channel_message_nor_banned() {
    // `a` speaks the channel protocol; `b` is a plain node (as a v0.4.9 peer
    // would be) and installs no sink.
    let a = node();
    let b = node();
    a.set_channel_sink(Arc::new(Recorder {
        count: AtomicU64::new(0),
        last: Default::default(),
    }));
    assert!(a.channels_enabled());
    assert!(!b.channels_enabled());

    let addr = a.listen("127.0.0.1:0").expect("listen");
    b.connect(addr).expect("connect");
    wait_established(&a, &b);

    // `b` never advertised the capability, so from `a`'s side it is not a
    // channel peer: `a` has nobody to send a channel message to.
    assert!(
        a.channel_peers().is_empty(),
        "a must not treat a non-advertising peer as channel-capable"
    );
    // The handshake completed and stayed up: `b` did not ban `a` for carrying
    // the capability token, and `a` did not ban `b` for lacking it.
    assert_eq!(a.peer_count_established(), 1);
    assert_eq!(b.peer_count_established(), 1);
}

#[test]
fn two_capable_nodes_exchange_a_channel_frame() {
    let a = node();
    let b = node();
    a.set_channel_sink(Arc::new(Recorder {
        count: AtomicU64::new(0),
        last: Default::default(),
    }));
    let b_sink = Arc::new(Recorder {
        count: AtomicU64::new(0),
        last: Default::default(),
    });
    b.set_channel_sink(b_sink.clone());

    let addr = a.listen("127.0.0.1:0").expect("listen");
    b.connect(addr).expect("connect");
    wait_established(&a, &b);

    // Each sees the other as channel-capable.
    let peers = a.channel_peers();
    assert_eq!(peers.len(), 1, "a should see b as channel-capable");
    let b_from_a = peers[0];

    // `a` sends `b` a channel frame; `b`'s sink receives exactly those bytes.
    let payload = vec![0xa5u8; 64];
    assert!(a.send_channel(b_from_a, payload.clone()));
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) && b_sink.count.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        b_sink.count.load(Ordering::SeqCst),
        1,
        "b received the frame"
    );
    assert_eq!(*b_sink.last.lock().unwrap(), payload, "bytes match");
}

#[test]
fn getpeers_lists_a_channel_capable_peer_with_a_usable_id() {
    let a = node();
    let b = node();
    a.set_channel_sink(Arc::new(Recorder {
        count: AtomicU64::new(0),
        last: Default::default(),
    }));
    b.set_channel_sink(Arc::new(Recorder {
        count: AtomicU64::new(0),
        last: Default::default(),
    }));

    let addr = a.listen("127.0.0.1:0").expect("listen");
    b.connect(addr).expect("connect");
    wait_established(&a, &b);

    // `a`'s peer view names `b` with a stable id, the handshake done, the
    // channel capability advertised, and a height.
    let listed = a.peer_list();
    assert_eq!(listed.len(), 1, "exactly one peer listed");
    let b_entry = &listed[0];
    assert!(b_entry.handshake_complete, "handshake reported complete");
    assert!(b_entry.supports_channels, "channel capability reported");

    // The id getpeers reports is exactly the one send_channel (and thus
    // channelopen) takes, and it reaches the capable peer.
    assert!(
        a.send_channel(b_entry.id, vec![0x11u8; 8]),
        "the listed id is the one channelopen would use"
    );
    // It matches what channel_peers reports, too.
    assert_eq!(a.channel_peers(), vec![b_entry.id]);
}

/// The user agent a node sends a peer that dials it.
fn introduced_as(node: &Node, network: Network) -> String {
    use q21_core::net::magic_for;
    use q21_core::wire::{Message, WireError, PROTOCOL_VERSION};
    use std::io::{Read, Write};
    let addr = node.listen("127.0.0.1:0").expect("listen");
    let mut s = std::net::TcpStream::connect(addr).expect("connect");
    let magic = magic_for(network);
    let hello = Message::Version {
        version: PROTOCOL_VERSION,
        timestamp: 0,
        nonce: 0x7e57_0001,
        user_agent: "q21:0.4".into(),
        start_height: 0,
    };
    s.write_all(&hello.frame(magic)).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok(n) = s.read(&mut chunk) {
            buf.extend_from_slice(&chunk[..n]);
        }
        match Message::parse(&buf, magic) {
            Ok((Message::Version { user_agent, .. }, _)) => return user_agent,
            Ok((_, used)) => {
                buf.drain(..used);
            }
            Err(WireError::Incomplete) => {}
            Err(e) => panic!("unreadable frame: {e:?}"),
        }
    }
    panic!("no Version");
}

/// A node with channels advertises the capability, alone: no id rides with
/// it. The node id is what a channel session authenticates; a stable one in
/// the user agent linked every address the wallet connected from. Splices
/// (0.5.5) add their own token after it.
#[test]
fn the_channel_capability_travels_without_an_id() {
    let a = node();
    a.set_channel_sink(Arc::new(Recorder {
        count: AtomicU64::new(0),
        last: Default::default(),
    }));
    let base = format!("q21:{}", env!("CARGO_PKG_VERSION"));
    let ua = introduced_as(&a, NET);
    assert_eq!(
        ua,
        format!(
            "{base}{}{}",
            q21_core::wire::CHANNELS_CAPABILITY,
            q21_core::wire::SPLICE_CAPABILITY
        )
    );
    assert!(q21_core::wire::user_agent_advertises_channels(&ua));
    assert!(q21_core::wire::user_agent_advertises_splices(&ua));
    a.shutdown();
    let plain = node();
    assert_eq!(introduced_as(&plain, NET), base);
    plain.shutdown();
}

/// A sink that records the number each frame carries, in arrival order.
struct Sequence {
    got: std::sync::Mutex<Vec<u32>>,
}

impl ChannelSink for Sequence {
    fn deliver(&self, _peer: u64, _link: &ChannelLink, bytes: &[u8]) -> ChannelOutcome {
        let n = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        self.got.lock().unwrap().push(n);
        ChannelOutcome::default()
    }
}

/// Channel messages past the receiver's budget are taken later, never
/// dropped: they are records of a session, numbered, and one dropped ended
/// the session, or, last of its exchange, left a payment in flight for good.
/// The budget still holds: past its burst, a sender is served at the steady
/// rate, however fast it sends.
#[test]
fn channel_messages_past_the_budget_are_slowed_never_dropped() {
    use q21_core::net::{CHAN_BUCKET_MAX, CHAN_RATE_PER_SEC};
    let a = node();
    let b = node();
    a.set_channel_sink(Arc::new(Recorder {
        count: AtomicU64::new(0),
        last: Default::default(),
    }));
    let b_sink = Arc::new(Sequence {
        got: Default::default(),
    });
    b.set_channel_sink(b_sink.clone());
    let addr = a.listen("127.0.0.1:0").expect("listen");
    b.connect(addr).expect("connect");
    wait_established(&a, &b);
    let to_b = a.channel_peers()[0];

    // Twice the burst, all at once.
    let sent = 2 * CHAN_BUCKET_MAX as u32;
    let start = Instant::now();
    for n in 0..sent {
        let mut frame = n.to_le_bytes().to_vec();
        frame.resize(64, 0);
        assert!(a.send_channel(to_b, frame));
    }
    let deadline = Duration::from_secs(2 * u64::from(sent) / CHAN_RATE_PER_SEC + 10);
    loop {
        let got = b_sink.got.lock().unwrap().len() as u64;
        // What the budget lets through by now, with one step of slack.
        let allowed =
            CHAN_BUCKET_MAX + (start.elapsed().as_millis() as u64) * CHAN_RATE_PER_SEC / 1000 + 1;
        assert!(got <= allowed, "{got} taken, past the budget of {allowed}");
        if got == u64::from(sent) || start.elapsed() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        *b_sink.got.lock().unwrap(),
        (0..sent).collect::<Vec<u32>>(),
        "every message taken, in order"
    );
    assert_eq!(b.peer_count_established(), 1, "the link stayed up");
    a.shutdown();
    b.shutdown();
}
