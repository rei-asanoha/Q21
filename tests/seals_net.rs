//! The seals of sealed channels between real nodes, on local sockets: who is
//! told, who is never told, and what a liar gains.
//!
//! What is decided, and every budget, is tested in `src/seals`, where the
//! time is given by hand. Here are the wires, the threads and the chain.

use q21_core::address::Network;
use q21_core::amount::Amount;
use q21_core::block::Block;
use q21_core::chain::{genesis_block, Chain};
use q21_core::consensus::TARGET_BLOCK_SECS;
use q21_core::hash::Hash256;
use q21_core::net::{magic_for, Node};
use q21_core::policy::Policy;
use q21_core::seal;
use q21_core::seals::page::{Page, Question, Told};
use q21_core::seals::table::lock;
use q21_core::seals::{Seal, Side, CONDITION_LEN};
use q21_core::sha256::sha256;
use q21_core::sig::SchemeId;
use q21_core::tx::{OutPoint, Transaction};
#[cfg(feature = "mldsa")]
use q21_core::tx::{TxIn, TxOut, Witness};
use q21_core::utxo::UtxoEntry;
use q21_core::wire::{Message, WireError, FORFEIT_VERSION, SEALS_VERSION};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const NET: Network = Network::Regtest;
const VALUE: u64 = 5_000_000;

fn x(side: Side, k: u32) -> [u8; 32] {
    static C: OnceLock<[seal::Chain; 2]> = OnceLock::new();
    let c = C.get_or_init(|| [3u8, 4].map(|n| seal::Chain::new(&[n; 32])));
    c[side as usize].secret(k.into())
}

/// The funding condition of a sealed channel. All the channels here have the
/// same keys and the same secrets.
fn policy() -> Policy {
    let key = |b: u8| Policy::Key {
        scheme: SchemeId::MlDsa87,
        pubkey_hash: Hash256([b; 32]),
    };
    let start = |s| Policy::Preimage(Hash256(x(s, 0)));
    Policy::Any(vec![
        Policy::All(vec![key(0xf1), key(0xa1)]),
        Policy::All(vec![
            key(0xf1),
            key(0xa1),
            start(Side::Funder),
            start(Side::Acceptor),
            Policy::Older(12),
        ]),
    ])
}

fn condition() -> [u8; CONDITION_LEN] {
    policy().encode().try_into().unwrap()
}

/// The funding of channel `n`, put straight into the unspent outputs of every
/// chain of these tests.
fn made(n: u32) -> OutPoint {
    OutPoint {
        txid: Hash256(sha256(&n.to_le_bytes())),
        index: 0,
    }
}

fn of(o: OutPoint, side: Side, k: u32, whole: bool) -> Seal {
    Seal::new(o, side, k, x(side, k), whole.then(condition)).unwrap()
}

fn false_one(n: u32, k: u32) -> Seal {
    Seal::new(made(n), Side::Funder, k, [1; 32], Some(condition())).unwrap()
}

fn candidate(c: &Chain, txs: &[Transaction], miner: u8) -> Block {
    let t = c.tip().time + TARGET_BLOCK_SECS;
    c.mine_block(Hash256([miner; 32]), SchemeId::MlDsa87, txs, t, 5_000_000)
        .expect("mining")
}

/// The blocks everybody starts from.
fn shared() -> &'static [Block] {
    static B: OnceLock<Vec<Block>> = OnceLock::new();
    B.get_or_init(|| {
        let mut c = Chain::new(NET, genesis_block(NET));
        (0..3)
            .map(|_| {
                let b = candidate(&c, &[], 0xaa);
                c.connect(&b, b.header.time + 1).unwrap();
                b
            })
            .collect()
    })
}

/// The chain of these tests, with the fundings of `channels` channels.
fn chain(channels: u32) -> Chain {
    let mut c = Chain::new(NET, genesis_block(NET));
    for b in shared() {
        c.connect(b, b.header.time + 1).expect("the shared chain");
    }
    for n in 0..channels {
        let output = policy().output(Amount::from_units(VALUE));
        c.utxo.insert(
            made(n),
            UtxoEntry {
                output,
                height: 1,
                is_coinbase: false,
            },
        );
    }
    c
}

struct Alive(Node);

impl std::ops::Deref for Alive {
    type Target = Node;
    fn deref(&self) -> &Node {
        &self.0
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// A node that keeps seals, on the shared chain.
fn node(channels: u32) -> Alive {
    let n = Node::new(NET, chain(channels));
    n.keep_seals(None).unwrap();
    Alive(n)
}

/// The state that a node holds for a side.
fn number(n: &Node, o: OutPoint, side: Side) -> u32 {
    let table = lock(n.seals().unwrap().table());
    table.get(&o).map_or(0, |e| e.number(side))
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(90), "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `b` calls `a`.
fn link(a: &Node, b: &Node) {
    let addr = a.listen("127.0.0.1:0").expect("listen");
    let before = (a.peer_count_established(), b.peer_count_established());
    b.connect(addr).expect("connect");
    wait("both sides established", || {
        a.peer_count_established() > before.0 && b.peer_count_established() > before.1
    });
}

/// A peer made by hand, that says and hears what the test wants.
struct Raw {
    link: TcpStream,
    unread: Vec<u8>,
}

impl Raw {
    fn on(link: TcpStream) -> Raw {
        link.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        Raw {
            link,
            unread: Vec::new(),
        }
    }

    fn hello(&mut self, version: u32, nonce: u64) {
        self.hello_at(version, nonce, 3);
    }

    fn hello_at(&mut self, version: u32, nonce: u64, start_height: u64) {
        self.send(&Message::Version {
            version,
            timestamp: 0,
            nonce,
            user_agent: "q21:test".into(),
            start_height,
        });
        self.send(&Message::VerAck);
    }

    /// Calls `node`, as a peer of that version.
    fn to(node: &Node, version: u32, nonce: u64) -> Raw {
        let addr = node.listen("127.0.0.1:0").expect("listen");
        let before = node.peer_count_established();
        let mut raw = Raw::on(TcpStream::connect(addr).expect("connect"));
        raw.hello(version, nonce);
        wait("handshake", || node.peer_count_established() > before);
        raw
    }

    fn send(&mut self, m: &Message) {
        // A link that was cut is seen when reading.
        let _ = self.link.write_all(&m.frame(magic_for(NET)));
    }

    fn seal(&mut self, seal: &Seal) {
        self.send(&Message::Seal(seal.clone()));
    }

    /// What has come, without waiting for more than a moment; `None`, the
    /// link is cut.
    fn heard(&mut self) -> Option<Vec<Message>> {
        let mut chunk = [0u8; 64 * 1024];
        match self.link.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => self.unread.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return None,
        }
        let mut all = Vec::new();
        loop {
            match Message::parse(&self.unread, magic_for(NET)) {
                Ok((m, used)) => {
                    self.unread.drain(..used);
                    all.push(m);
                }
                Err(WireError::Incomplete) => return Some(all),
                Err(e) => panic!("unreadable frame: {e:?}"),
            }
        }
    }

    /// All that comes until a ping, sent now, is answered: whatever the node
    /// had to say before is in it.
    fn until_pong(&mut self, n: u64) -> Option<Vec<Message>> {
        self.send(&Message::Ping(n));
        let mut all = Vec::new();
        let t = Instant::now();
        while !all.iter().any(|m| matches!(m, Message::Pong(p) if *p == n)) {
            assert!(t.elapsed() < Duration::from_secs(60), "no answer");
            all.extend(self.heard()?);
        }
        Some(all)
    }

    fn cut(&mut self) {
        let t = Instant::now();
        while self.heard().is_some() {
            assert!(t.elapsed() < Duration::from_secs(60), "the link is not cut");
        }
    }
}

fn is_about_seals(m: &Message) -> bool {
    matches!(
        m,
        Message::Seal(_) | Message::GetSeals(_) | Message::Seals(_)
    )
}

/// Five nodes in a line: a seal told to the first reaches the last, then the
/// next ones do, and the two sides.
#[test]
fn a_seal_crosses_a_line_of_five_nodes() {
    let nodes: Vec<Alive> = (0..5).map(|_| node(3)).collect();
    for pair in nodes.windows(2) {
        link(&pair[0], &pair[1]);
    }
    let mut source = Raw::to(&nodes[0], SEALS_VERSION, 1);
    for (k, side) in [(40, Side::Funder), (7, Side::Acceptor), (41, Side::Funder)] {
        source.seal(&of(made(1), side, k, true));
        wait("the last node has it", || {
            number(&nodes[4], made(1), side) == k
        });
        for n in &nodes {
            assert_eq!(number(n, made(1), side), k);
        }
    }
    // Checked once by each, whatever came to it.
    for n in &nodes {
        let counts = n.seal_info().unwrap().state.counts;
        assert_eq!((counts.accepted, counts.steps), (3, 48));
        assert_eq!(counts.false_ones, 0);
    }
}

/// A peer of protocol 7 is never sent any of the three messages, keeps its
/// link, and misses nothing else. One of protocol 8 beside it is told.
#[test]
fn an_older_peer_hears_nothing_and_stays() {
    let n = node(50);
    let mut old = Raw::to(&n, FORFEIT_VERSION, 1);
    let mut new = Raw::to(&n, SEALS_VERSION, 2);
    let mut source = Raw::to(&n, SEALS_VERSION, 3);
    for c in 0..50 {
        source.seal(&of(made(c), Side::Funder, 1 + c, true));
    }
    let mut told = 0;
    wait("the new one is told", || {
        let all = new.heard().expect("the link of the new one");
        told += all.iter().filter(|m| matches!(m, Message::Seal(_))).count();
        told == 50
    });
    let all = old.until_pong(77).expect("the link of the old one");
    assert!(!all.iter().any(is_about_seals), "{all:?}");
    // A block comes to it as before.
    let b = n.with_chain(|c| candidate(c, &[], 1));
    n.with_chain(|c| c.connect(&b, b.header.time + 1)).unwrap();
    n.announce_block(&b);
    let mut seen = false;
    wait("the block is announced to the old one", || {
        let all = old.heard().expect("the link of the old one");
        assert!(!all.iter().any(is_about_seals));
        seen |= all.iter().any(|m| matches!(m, Message::Inv(_)));
        seen
    });
    assert_eq!(n.peer_count_established(), 3);
    assert_eq!(n.seal_info().unwrap().state.peers, 2);
}

/// An older peer that sends one of them all the same has done what any
/// unknown command does; before its handshake, nobody is listened to.
#[test]
fn an_older_peer_that_sends_a_seal_is_let_go() {
    let n = node(3);
    let mut old = Raw::to(&n, FORFEIT_VERSION, 1);
    old.seal(&of(made(1), Side::Funder, 5, true));
    old.cut();
    let addr = n.listen("127.0.0.1:0").unwrap();
    let mut early = Raw::on(TcpStream::connect(addr).unwrap());
    early.seal(&of(made(1), Side::Funder, 5, true));
    early.hello(SEALS_VERSION, 2);
    wait("the handshake", || n.peer_count_established() == 1);
    early.until_pong(1).expect("its link");
    assert_eq!(n.seal_info().unwrap().state.counts.heard, 0);
}

/// Two false secrets and a peer is out; the seals it sent are nobody's. A
/// malformed one is a malformed frame.
#[test]
fn a_liar_is_out_at_its_second_lie() {
    let n = node(3);
    let mut liar = Raw::to(&n, SEALS_VERSION, 1);
    let mut honest = Raw::to(&n, SEALS_VERSION, 2);
    liar.seal(&false_one(1, 5));
    wait("the lie is seen", || {
        n.seal_info().unwrap().state.counts.false_ones == 1
    });
    liar.until_pong(1).expect("one lie does not cut the link");
    liar.seal(&false_one(1, 6));
    liar.cut();
    // Nothing is kept of a link that is over.
    wait("one peer is left", || {
        n.seal_info().unwrap().state.peers == 1
    });
    honest.seal(&of(made(1), Side::Funder, 6, true));
    wait("the true one is kept", || {
        number(&n, made(1), Side::Funder) == 6
    });
    // An answer nobody asked for, ten times.
    let mut bored = Raw::to(&n, SEALS_VERSION, 3);
    for _ in 0..10 {
        bored.send(&Message::Seals(Page {
            after: None,
            more: false,
            entries: Vec::new(),
        }));
    }
    bored.cut();
    let mut broken = Raw::to(&n, SEALS_VERSION, 4);
    let mut frame = Message::Seal(false_one(1, 1)).frame(magic_for(NET));
    // Side 2, and the checksum of the frame right.
    frame[24 + 36] = 2;
    let sum = sha256(&frame[24..]);
    frame[20..24].copy_from_slice(&sum[..4]);
    broken.link.write_all(&frame).unwrap();
    broken.cut();
    assert!(honest.until_pong(5).is_some());
}

/// A wallet that tells its seals and is turned off at once: every one of them
/// is taken, and passed on. It closes its side and reads the other to its
/// end: a socket closed with something unread in it throws away what it had
/// still to send.
#[test]
fn who_tells_and_leaves_at_once_is_heard() {
    const TOLD: u32 = 300;
    let (a, b) = (node(TOLD), node(TOLD));
    link(&a, &b);
    let mut wallet = Raw::to(&a, SEALS_VERSION, 1);
    let all: Vec<u8> = (0..TOLD)
        .flat_map(|c| {
            let seal = of(made(c), Side::Funder, 200, true);
            Message::Seal(seal).frame(magic_for(NET))
        })
        .collect();
    wallet.link.write_all(&all).unwrap();
    wallet.link.shutdown(std::net::Shutdown::Write).unwrap();
    wallet.cut();
    let has = |n: &Node| {
        (0..TOLD)
            .filter(|c| number(n, made(*c), Side::Funder) == 200)
            .count()
    };
    wait("the link is over", || a.peer_count() == 1);
    wait("the first node has all", || has(&a) == TOLD as usize);
    wait("and the second", || has(&b) == TOLD as usize);
}

/// What one answers to a question about its table.
type Teller = fn(&Question) -> Option<Vec<Told>>;

/// A peer that waits to be called, and answers questions as it likes. Gives
/// its address.
fn teller(tell: Teller, nonce: u64) -> SocketAddr {
    teller_at(tell, nonce, 3)
}

/// The same, that says it is at that height.
fn teller_at(tell: Teller, nonce: u64, height: u64) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let Ok((link, _)) = listener.accept() else {
            return;
        };
        let mut raw = Raw::on(link);
        raw.hello_at(SEALS_VERSION, nonce, height);
        while let Some(all) = raw.heard() {
            for m in all {
                match m {
                    Message::Ping(n) => raw.send(&Message::Pong(n)),
                    Message::GetSeals(q) => {
                        if let Some(entries) = tell(&q) {
                            raw.send(&Message::Seals(Page {
                                after: q.after,
                                more: false,
                                entries,
                            }));
                        }
                    }
                    _ => {}
                }
            }
        }
    });
    addr
}

const CHANNELS: u32 = 60;

/// The state of channel `n` in these tests.
fn latest(n: u32) -> u32 {
    10 + n
}

/// Entries of the channels whose number passes `which`, at the state `k`
/// gives, in the order of a table.
fn entries(which: fn(u32) -> bool, k: fn(u32) -> u32, secret: Option<[u8; 32]>) -> Vec<Told> {
    let n = node(CHANNELS);
    let mut source = Raw::to(&n, SEALS_VERSION, 9);
    let all: Vec<u32> = (0..CHANNELS).filter(|c| which(*c)).collect();
    for c in &all {
        source.seal(&of(made(*c), Side::Funder, k(*c), true));
    }
    let count = || n.seal_info().unwrap().state.channels;
    wait("the table is made", || count() == all.len());
    let (told, more) = lock(n.seals().unwrap().table()).told(None, 500);
    assert!(!more);
    let Some(secret) = secret else {
        return told;
    };
    // The same, with a false secret: changed in the bytes of the page.
    let page = Page {
        after: None,
        more: false,
        entries: told,
    };
    let mut bytes = page.encode();
    for at in (0..all.len()).map(|i| 4 + i * 238 + 36 + 128 + 2 + 4) {
        bytes[at..at + 32].copy_from_slice(&secret);
    }
    Page::decode(&bytes).unwrap().entries
}

/// A node that knows nothing calls three peers: one leaves most channels out
/// and tells old states, one lies, one is honest. It learns all there is,
/// and nothing else; the liar is counted one fault at the least.
#[test]
fn a_newcomer_learns_all_from_one_honest_peer() {
    let honest = node(CHANNELS);
    let mut source = Raw::to(&honest, SEALS_VERSION, 1);
    for c in 0..CHANNELS {
        source.seal(&of(made(c), Side::Funder, latest(c), true));
        source.seal(&of(made(c), Side::Acceptor, 1 + c % 7, true));
    }
    let all = |n: &Node| {
        (0..CHANNELS).all(|c| {
            number(n, made(c), Side::Funder) == latest(c)
                && number(n, made(c), Side::Acceptor) == 1 + c % 7
        })
    };
    wait("the honest one has all", || all(&honest));

    static PARTIAL: OnceLock<Vec<Told>> = OnceLock::new();
    static LIES: OnceLock<Vec<Told>> = OnceLock::new();
    PARTIAL.get_or_init(|| entries(|c| c % 5 == 0, |_| 2, None));
    LIES.get_or_init(|| entries(|_| true, |c| 90 + c, Some([8; 32])));
    let partial = teller(
        |q| q.after.is_none().then(|| PARTIAL.get().unwrap().clone()),
        101,
    );
    let liar = teller(
        |q| q.after.is_none().then(|| LIES.get().unwrap().clone()),
        102,
    );

    let newcomer = node(CHANNELS);
    newcomer.connect(partial).unwrap();
    newcomer.connect(liar).unwrap();
    link(&honest, &newcomer);
    wait("the newcomer has all", || all(&newcomer));
    wait("both honest tables are read", || {
        newcomer.seal_info().unwrap().state.tables_read == 2
    });
    let state = newcomer.seal_info().unwrap().state;
    assert_eq!(state.channels as u32, CHANNELS);
    assert!(state.counts.false_ones >= 1);
    assert_eq!(state.counts.sent, 0, "what is asked for is not passed on");
}

/// Only peers that the node has called are asked: one that called it may be
/// anybody.
#[test]
fn who_called_us_is_not_asked() {
    let n = node(3);
    let mut caller = Raw::to(&n, SEALS_VERSION, 1);
    // It looks for somebody to ask once a second.
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(4) {
        let all = caller.heard().unwrap();
        assert!(!all.iter().any(is_about_seals), "{all:?}");
    }
    let called = teller(|_| Some(Vec::new()), 7);
    n.connect(called).unwrap();
    wait("the one it called is asked", || {
        n.seal_info().unwrap().state.tables_read == 1
    });
    // And a caller that shows a channel nobody knows is asked for that one.
    caller.seal(&of(made(1), Side::Funder, 4, false));
    let mut question = None;
    wait("the question", || {
        let all = caller.heard().unwrap();
        question = question.or(all.into_iter().find_map(|m| match m {
            Message::GetSeals(q) => Some(q),
            _ => None,
        }));
        question.is_some()
    });
    assert_eq!(question, Some(Question::only(&made(1))));
}

/// A node that lacks blocks can check no channel: it takes no seal and asks
/// for none, until it has them.
#[test]
fn a_node_that_catches_up_leaves_the_seals_alone() {
    let n = node(3);
    let ahead = teller_at(|_| Some(Vec::new()), 7, 4);
    n.connect(ahead).unwrap();
    wait("the one ahead", || n.peer_count_established() == 1);
    // It looks where it stands once a second.
    std::thread::sleep(Duration::from_secs(3));
    let mut source = Raw::to(&n, SEALS_VERSION, 1);
    source.seal(&of(made(1), Side::Funder, 5, true));
    std::thread::sleep(Duration::from_secs(3));
    let state = n.seal_info().unwrap().state;
    assert_eq!((state.channels, state.queued), (0, 1));
    assert_eq!((state.tables_read, state.tables_going), (0, 0));
    // The block it lacked.
    let b = n.with_chain(|c| candidate(c, &[], 1));
    n.with_chain(|c| c.connect(&b, b.header.time + 1)).unwrap();
    wait("the seal is taken", || {
        number(&n, made(1), Side::Funder) == 5
    });
    wait("the one it called is asked", || {
        n.seal_info().unwrap().state.tables_read == 1
    });
}

/// The funding of a channel in a block, then a longer branch without it, then
/// that branch with it: the entry is marked, and is whole again. Spent, it is
/// marked again; and through all of it, a later seal is taken.
#[cfg(feature = "mldsa")]
#[test]
fn a_reorganization_passes_through_the_seals() {
    use q21_core::channel::{ChannelKey, Signer};
    let key = ChannelKey::from_seed(&[5; 32]);
    let coin = TxOut {
        value: Amount::from_units(2 * VALUE),
        scheme: SchemeId::MlDsa87,
        pubkey_hash: key.pubkey_hash(),
    };
    let from = made(1_000);
    let with_coin = |c: &mut Chain| {
        let entry = UtxoEntry {
            output: coin,
            height: 1,
            is_coinbase: false,
        };
        c.utxo.insert(from, entry);
    };
    let mut funding = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prev_out: from,
            witness: Witness::default(),
            sequence: u32::MAX,
        }],
        outputs: vec![policy().output(Amount::from_units(VALUE))],
        lock_time: 0,
    };
    let signature = key.sign(&funding.sighash(0, NET, &coin)).unwrap();
    funding.inputs[0].witness = Witness {
        pubkey: key.pubkey().to_vec(),
        signature,
    };
    let o = OutPoint {
        txid: funding.txid(),
        index: 0,
    };

    let n = node(0);
    n.with_chain(with_coin);
    let gone = |n: &Node| lock(n.seals().unwrap().table()).gone(&o);
    let submit = |n: &Node, b: &Block| {
        n.with_chain(|c| c.submit(b, b.header.time + 1))
            .expect("a block");
    };
    let mine = |n: &Node, txs: &[Transaction]| {
        let b = n.with_chain(|c| candidate(c, txs, 1));
        submit(n, &b);
    };
    mine(&n, std::slice::from_ref(&funding));
    let mut source = Raw::to(&n, SEALS_VERSION, 1);
    // A block too early: it waits for the next one.
    source.seal(&of(o, Side::Funder, 5, true));
    wait("it waits", || n.seal_info().unwrap().state.waiting == 1);
    mine(&n, &[]);
    wait("the entry", || number(&n, o, Side::Funder) == 5);
    assert_eq!(gone(&n), None);

    // A longer branch, from the shared blocks, that does not have it.
    let mut other = chain(0);
    with_coin(&mut other);
    for _ in 0..3 {
        let b = candidate(&other, &[], 2);
        other.connect(&b, b.header.time + 1).unwrap();
        submit(&n, &b);
    }
    assert!(n.with_chain(|c| !c.utxo.contains(&o)), "reorganized");
    wait("it is marked", || gone(&n) == Some(6));
    source.seal(&of(o, Side::Funder, 9, false));
    wait("a later seal is taken", || number(&n, o, Side::Funder) == 9);
    // The same transaction again.
    mine(&n, std::slice::from_ref(&funding));
    assert!(n.with_chain(|c| c.utxo.contains(&o)));
    wait("it is whole again", || gone(&n).is_none());
    assert_eq!(number(&n, o, Side::Funder), 9);
    // Spent: seen here as its output gone.
    n.with_chain(|c| c.utxo.remove(&o));
    mine(&n, &[]);
    wait("it is marked again", || gone(&n) == Some(8));
}

/// What a node has learned is there at its next start; its file is written
/// when it stops, whatever the time.
#[test]
fn what_was_learned_is_there_after_a_restart() {
    let dir = std::env::temp_dir().join(format!("q21-seals-net-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for round in 0..3u32 {
        let n = Node::new(NET, chain(3));
        n.keep_seals(Some(&dir)).unwrap();
        assert_eq!(number(&n, made(1), Side::Funder), 5 * round);
        let mut source = Raw::to(&n, SEALS_VERSION, 1);
        source.seal(&of(made(1), Side::Funder, 5 * round + 5, true));
        wait("it is learned", || {
            number(&n, made(1), Side::Funder) == 5 * round + 5
        });
        n.shutdown();
        n.close_seals(Duration::from_secs(60));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
