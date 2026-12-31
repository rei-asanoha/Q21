//! What the explorer costs on a node whose own wallet is busy.
//!
//! A regtest node in one process: a wallet holding many small coins, each on
//! its own address, a mempool of a few hundred pending transactions of
//! another wallet, and an address index. One thread sends from the wallet
//! through the RPC, about once a second, a simple payment and a payment to
//! five recipients in turn; another browses the explorer as its page does
//! (`getinfo`, a block by height and by id, a search, a transaction, an
//! address, the mempool, the supply, the security note, the proof of work,
//! the commitment), each call timed. A block is found every minute, as on
//! the test network.
//!
//! The wallet is written as the node writes it (`write_wallet` of the
//! binary: sealed with the session key, synced, renamed, the serial, the
//! address cache), and the wallet's own pending payments as the node writes
//! them (`own-sends.log`), in a directory of the scratch disk.
//!
//! Run: `cargo run --release --locked --features mldsa --example
//! explorer_contention -- [coins,coins,...] [seconds] [pending]` (default
//! `1000,5000,10000,20000 60 600`). `LOCAL=n` sets how many payments of the
//! wallet already wait for a block when the measure starts (default 100);
//! `BUSY=n` keeps `n` threads computing meanwhile, as a computer that mines
//! (default 0). `BENCH_DIR` sets where the files are written.

#[cfg(feature = "mldsa")]
fn main() {
    bench::main();
}

#[cfg(not(feature = "mldsa"))]
fn main() {
    eprintln!("Needs real signatures: run with --features mldsa.");
}

#[cfg(feature = "mldsa")]
mod bench {
    use q21_core::address::{Address, Network};
    use q21_core::amount::Amount;
    use q21_core::chain::{genesis_block, Chain};
    use q21_core::consensus::{COINBASE_MATURITY, TARGET_BLOCK_SECS};
    use q21_core::index::{Index, Step};
    use q21_core::json::{parse, Json};
    use q21_core::net::Node;
    use q21_core::rpc::{BackupChecks, RpcContext};
    use q21_core::wallet::Wallet;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const NETWORK: Network = Network::Regtest;

    /// Coins created per fan-out transaction.
    const FAN_OUT: usize = 1000;

    /// Values of the coins, in units: small change, as a busy wallet holds.
    const LOWEST_COIN: u64 = 20_000;
    const HIGHEST_COIN: u64 = 1_000_000;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn between(&mut self, low: u64, high: u64) -> u64 {
            low + self.next() % (high - low)
        }
    }

    fn ms(d: Duration) -> f64 {
        d.as_secs_f64() * 1000.0
    }

    /// Average, 95th percentile and maximum, in milliseconds.
    fn stats(v: &[f64]) -> (f64, f64, f64) {
        if v.is_empty() {
            return (0.0, 0.0, 0.0);
        }
        let mut s = v.to_vec();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let avg = s.iter().sum::<f64>() / s.len() as f64;
        let p95 = s[(s.len() * 95 / 100).min(s.len() - 1)];
        (avg, p95, s[s.len() - 1])
    }

    /// The wallet written the way the node writes it: the same lines, sealed
    /// with a session key, a temporary file synced then renamed, the
    /// directory synced, the serial, the address cache.
    fn write_wallet(d: &Path, w: &Wallet, key: &q21_core::kdf::SealingKey, serial: &Mutex<u64>) {
        let mut serial = serial.lock().unwrap();
        *serial += 1;
        let list = |v: Vec<u32>| {
            v.iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let reserved: Vec<String> = w
            .reserved_indices()
            .iter()
            .map(|(i, h)| format!("{i}:{h}"))
            .collect();
        let content = format!(
            "seed={}\nnext_index={}\nnetwork=regtest\nscheme={}\nserial={}\nverified_up_to={}\nconsumed={}\nlabels=\nrequested={}\nreserved={}\ncontacts={}\naddress_book={}\nname_txs={}\n",
            w.seed_hex(),
            w.next_index(),
            w.scheme().as_u8(),
            *serial,
            w.verified_up_to(),
            list(w.consumed_indices_for_file()),
            list(w.requested_indices()),
            reserved.join(","),
            w.contacts().to_line(),
            w.address_book().to_line(),
            w.name_txs_line()
        );
        let sealed = q21_core::kdf::seal_with(key, content.as_bytes()).unwrap();
        let path = d.join("wallet.dat");
        let tmp = path.with_extension("tmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp).unwrap();
            f.write_all(&sealed).unwrap();
            f.sync_all().unwrap();
        }
        std::fs::rename(&tmp, &path).unwrap();
        if let Ok(dir) = std::fs::File::open(d) {
            let _ = dir.sync_all();
        }
        let seq = d.join("wallet.seq");
        std::fs::write(seq.with_extension("seq.tmp"), serial.to_string()).unwrap();
        std::fs::rename(seq.with_extension("seq.tmp"), &seq).unwrap();
        q21_core::state::AddressCache::new(d.join("addresses.dat"))
            .save(w.scheme(), &w.known_hashes(), &w.cache_key())
            .unwrap();
    }

    /// A wallet of the scheme every new wallet uses, ML-DSA-87.
    fn wallet(seed: u8) -> Wallet {
        Wallet::from_seed_scheme([seed; 32], NETWORK, q21_core::sig::SchemeId::MlDsa87)
            .expect("ML-DSA-87 wallet")
    }

    /// Mines the next block on `c` with `txs`, paying `to`.
    fn mine(c: &mut Chain, to: &Address, txs: &[q21_core::tx::Transaction]) {
        let t = c.tip().time + TARGET_BLOCK_SECS;
        let b = c
            .mine_block(to.hash, to.scheme, txs, t, 50_000_000)
            .expect("mining");
        c.connect(&b, t + 1).expect("connect");
    }

    /// A chain where `w` holds `coins` coins of varied value, each on an
    /// address of its own, and `x` the coins its background payments spend.
    fn build(coins: usize, background: usize) -> (Chain, Wallet, Wallet) {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut w = wallet(0x01);
        let mut x = wallet(0x02);
        let mut c = Chain::new(NETWORK, genesis_block(NETWORK));
        // The rewards start small (the slow start): mined until the mature
        // ones pay for every coin, with room for the fees.
        let needed = (coins + background) as u64 * HIGHEST_COIN / 2 * 11 / 10 + 50_000_000;
        for _ in 0..COINBASE_MATURITY {
            let a = x.new_address();
            mine(&mut c, &a, &[]);
        }
        while x.balance(&c.utxo, c.height()).units() < needed {
            for _ in 0..25 {
                let a = x.new_address();
                mine(&mut c, &a, &[]);
            }
        }
        let mut left = coins;
        let mut other = background;
        while left > 0 || other > 0 {
            let (n, to_w) = if left > 0 {
                (left.min(FAN_OUT), true)
            } else {
                (other.min(FAN_OUT), false)
            };
            let dests: Vec<(Address, Amount)> = (0..n)
                .map(|_| {
                    let a = if to_w {
                        w.new_address()
                    } else {
                        x.new_address()
                    };
                    (
                        a,
                        Amount::from_units(rng.between(LOWEST_COIN, HIGHEST_COIN)),
                    )
                })
                .collect();
            let tx = x
                .create_transaction_multi(&c.utxo, c.height(), &dests, Amount::from_units(500_000))
                .expect("fan-out");
            let a = x.new_address();
            mine(&mut c, &a, &[tx]);
            if to_w {
                left -= n;
            } else {
                other -= n;
            }
        }
        (c, w, x)
    }

    fn follow(index: &Mutex<Index>, node: &Node) {
        loop {
            let mut i = index.lock().unwrap();
            let step = node.with_chain(|c| i.plan(c, 16));
            if matches!(step, Step::UpToDate | Step::Missing(_)) {
                return;
            }
            i.apply(step).expect("index");
        }
    }

    fn call(c: &RpcContext, method: &str, params: &str) -> Json {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        parse(&c.handle(&body)).expect("valid JSON response")
    }

    const PAGE: [&str; 11] = [
        "getinfo",
        "getblock/height",
        "getblock/id",
        "search",
        "gettransaction",
        "getaddress",
        "getmempool",
        "getsupply",
        "getsecurity",
        "getpow",
        "getutxocommitment",
    ];

    struct Run {
        calls: Vec<Vec<f64>>,
        pages: Vec<f64>,
        sends: Vec<f64>,
        refused: usize,
        saves: Vec<f64>,
        sink: Vec<f64>,
        coins: usize,
        mempool: usize,
    }

    fn scenario(coins: usize, seconds: u64, pending: usize, root: &Path) -> Run {
        let t = Instant::now();
        let background = pending;
        let (chain, w, mut x) = build(coins, background);
        eprintln!(
            "  {coins} coins: chain of {} blocks built in {:.1} s",
            chain.height(),
            t.elapsed().as_secs_f64()
        );
        let dir: PathBuf = root.join(format!("coins-{coins}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let node = Arc::new(Node::new(NETWORK, chain));
        let index = Arc::new(Mutex::new(Index::open(&dir.join("index.dat"))));
        follow(&index, &node);

        // The background: payments of another wallet, waiting for a block.
        let payee = wallet(0x03).new_address();
        for _ in 0..background {
            node.with_chain_and_mempool(|c, m| {
                let p = x
                    .prepare_spend_avoiding(
                        &c.utxo,
                        c.height(),
                        &[(payee, Amount::from_units(15_000))],
                        Amount::from_units(20_000),
                        &|o| m.spends(o),
                        &[],
                    )
                    .expect("background spend");
                let tx = x.sign_spend(&m.view(&c.utxo), p).expect("sign");
                m.accept(&tx, &c.utxo, NETWORK, c.height()).expect("accept");
            });
        }

        // The wallet's own pending payments, written at each acceptance as
        // the node writes them.
        let sink_times = Arc::new(Mutex::new(Vec::new()));
        {
            let key = q21_core::state::datadir_key(&dir).unwrap();
            let mut store = q21_core::own_sends::OwnSends::new(
                &dir.join("own-sends.dat"),
                &dir.join("own-sends.log"),
                key,
            );
            let times = sink_times.clone();
            node.with_mempool(|m| {
                m.set_local_sink(Box::new(move |all, new| {
                    let t = Instant::now();
                    let all = store.write(all, new);
                    times.lock().unwrap().push(ms(t.elapsed()));
                    all
                }))
            });
        }
        let save_times = Arc::new(Mutex::new(Vec::new()));
        let on_change: q21_core::rpc::OnChange = {
            let key =
                q21_core::kdf::SealingKey::derive(b"bench", q21_core::kdf::DEFAULT_COST).unwrap();
            let serial = Mutex::new(0u64);
            let dir = dir.clone();
            let times = save_times.clone();
            Arc::new(move |w: &Wallet| {
                let t = Instant::now();
                write_wallet(&dir, w, &key, &serial);
                times.lock().unwrap().push(ms(t.elapsed()));
                Ok(())
            })
        };
        let ctx = Arc::new(RpcContext {
            on_change: Some(on_change),
            scans: None,
            configured_bootstrap: 0,
            reachable: AtomicBool::new(true),
            reachable_session: true,
            router_status: None,
            set_reachable: None,
            tor: None,
            channels: None,
            swaps: None,
            backup_checks: BackupChecks::default(),
            held: Default::default(),
            index: Some(index.clone()),
            mining: None,
            node: node.clone(),
            wallet: Some(Arc::new(Mutex::new(w))),
            network: NETWORK,
        });
        let external = wallet(0x04);
        let mut ext = external;
        let targets: Vec<String> = (0..16)
            .map(|_| ext.new_address().to_string_bech32())
            .collect();

        // The wallet's own payments already waiting for a block, as on a
        // network whose blocks are full.
        let t = Instant::now();
        for k in 0..options().local {
            call(
                &ctx,
                "sendtoaddress",
                &format!(
                    r#"{{"address":"{}","units":{}}}"#,
                    targets[k % targets.len()],
                    13_000 + k as u64
                ),
            );
        }
        eprintln!(
            "  {} payments of the wallet waiting, sent in {:.1} s",
            options().local,
            t.elapsed().as_secs_f64()
        );
        // Every core taken, as on a computer that mines.
        let idle = Arc::new(AtomicBool::new(false));
        let busy: Vec<_> = (0..options().busy)
            .map(|_| {
                let idle = idle.clone();
                std::thread::spawn(move || {
                    let mut v = 1u64;
                    while !idle.load(Ordering::Relaxed) {
                        for _ in 0..1_000_000 {
                            v = v.wrapping_mul(6364136223846793005).wrapping_add(1);
                        }
                    }
                    v
                })
            })
            .collect();

        let stop = Arc::new(AtomicBool::new(false));
        let last_txid = Arc::new(Mutex::new(String::new()));

        // Blocks: one a minute, assembled under the lock, mined outside,
        // connected under it, as the node's miner does.
        let miner = {
            let (node, stop, index) = (node.clone(), stop.clone(), index.clone());
            std::thread::spawn(move || {
                let to = wallet(0x05).new_address();
                let mut next = Instant::now() + Duration::from_secs(60);
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                    if Instant::now() < next {
                        continue;
                    }
                    next += Duration::from_secs(60);
                    let selection = node.with_mempool(|m| m.select_for_block(2_000_000));
                    let mut b = node.with_chain(|c| {
                        let t = c.tip().time + TARGET_BLOCK_SECS;
                        c.mining_candidate(to.hash, to.scheme, &selection, t)
                    });
                    let epoch = q21_core::memhard::epoch_of(b.header.height);
                    let table = node
                        .with_chain(|c| c.table_if_ready(epoch))
                        .expect("table of the epoch");
                    q21_core::pow::mine_with_table_parallel(&mut b.header, &table, 50_000_000, 1)
                        .expect("mined");
                    node.with_chain_and_mempool(|c, m| {
                        let t = b.header.time + 1;
                        c.connect(&b, t).expect("connect");
                        m.on_block_connected(&b);
                    });
                    follow(&index, &node);
                }
            })
        };

        // The wallet: a send a second, simple and to five in turn.
        let sender = {
            let (ctx, stop, last, targets) = (
                ctx.clone(),
                stop.clone(),
                last_txid.clone(),
                targets.clone(),
            );
            std::thread::spawn(move || {
                let mut times = Vec::new();
                let mut refused = 0;
                let mut k = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    let started = Instant::now();
                    let r = if k % 2 == 0 {
                        call(
                            &ctx,
                            "sendtoaddress",
                            &format!(
                                r#"{{"address":"{}","units":{}}}"#,
                                targets[k % targets.len()],
                                12_000 + k as u64
                            ),
                        )
                    } else {
                        let d: Vec<String> = (0..5)
                            .map(|j| {
                                format!(
                                    r#"{{"address":"{}","units":{}}}"#,
                                    targets[(k + j) % targets.len()],
                                    11_000 + j as u64
                                )
                            })
                            .collect();
                        call(
                            &ctx,
                            "sendmany",
                            &format!(r#"{{"destinations":[{}]}}"#, d.join(",")),
                        )
                    };
                    times.push(ms(started.elapsed()));
                    match r
                        .get("result")
                        .and_then(|x| x.get("txid"))
                        .and_then(Json::as_str)
                    {
                        Some(id) => *last.lock().unwrap() = id.to_string(),
                        None => refused += 1,
                    }
                    k += 1;
                    let spent = started.elapsed();
                    if spent < Duration::from_secs(1) {
                        std::thread::sleep(Duration::from_secs(1) - spent);
                    }
                }
                (times, refused)
            })
        };

        // The explorer, a page after another, each call timed.
        let mut calls: Vec<Vec<f64>> = vec![Vec::new(); PAGE.len()];
        let mut pages = Vec::new();
        let address = targets[0].clone();
        let end = Instant::now() + Duration::from_secs(seconds);
        // The first send has to land before the first page asks for it.
        std::thread::sleep(Duration::from_millis(1500));
        while Instant::now() < end {
            let page = Instant::now();
            let (height, tip) = node.with_chain(|c| (c.height(), c.tip_id().to_hex()));
            let txid = last_txid.lock().unwrap().clone();
            for (i, what) in PAGE.iter().enumerate() {
                let started = Instant::now();
                let r = match *what {
                    "getblock/height" => {
                        call(&ctx, "getblock", &format!(r#"{{"height":{height}}}"#))
                    }
                    "getblock/id" => call(&ctx, "getblock", &format!(r#"{{"id":"{tip}"}}"#)),
                    "search" => call(&ctx, "search", &format!(r#"{{"q":"{height}"}}"#)),
                    "gettransaction" => {
                        call(&ctx, "gettransaction", &format!(r#"{{"txid":"{txid}"}}"#))
                    }
                    "getaddress" => call(
                        &ctx,
                        "getaddress",
                        &format!(r#"{{"address":"{address}","max":25}}"#),
                    ),
                    m => call(&ctx, m, "{}"),
                };
                calls[i].push(ms(started.elapsed()));
                if r.get("error").is_some() && *what != "gettransaction" {
                    eprintln!("  {what}: {}", r.encode());
                }
            }
            pages.push(ms(page.elapsed()));
            std::thread::sleep(Duration::from_millis(250));
        }
        stop.store(true, Ordering::Relaxed);
        idle.store(true, Ordering::Relaxed);
        for b in busy {
            b.join().unwrap();
        }
        let (sends, refused) = sender.join().unwrap();
        miner.join().unwrap();
        let held = ctx
            .wallet
            .as_ref()
            .map(|w| {
                let g = w.lock().unwrap();
                node.with_chain(|c| g.spendable(&c.utxo, c.height()).len())
            })
            .unwrap_or(0);
        let saves = save_times.lock().unwrap().clone();
        let sink = sink_times.lock().unwrap().clone();
        let _ = std::fs::remove_dir_all(&dir);
        Run {
            calls,
            pages,
            sends,
            refused,
            saves,
            sink,
            coins: held,
            mempool: node.mempool_len(),
        }
    }

    /// Read from the environment: `LOCAL`, the wallet's own payments waiting
    /// before the measure starts (default 100); `BUSY`, threads that keep
    /// the processor busy meanwhile, as mining does (default 0).
    struct Options {
        local: usize,
        busy: usize,
    }

    fn options() -> Options {
        let read = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(default)
        };
        Options {
            local: read("LOCAL", 100),
            busy: read("BUSY", 0),
        }
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().collect();
        let coins: Vec<usize> = args
            .get(1)
            .map(|s| s.split(',').filter_map(|n| n.parse().ok()).collect())
            .unwrap_or_else(|| vec![1000, 5000, 10000, 20000]);
        let seconds: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
        let pending: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(600);
        let root = std::env::var_os("BENCH_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("q21-explorer-contention"));
        std::fs::create_dir_all(&root).unwrap();
        println!(
            "explorer page under wallet load: {seconds} s per row, {pending} pending of another wallet, {} of this one, {} busy threads\n",
            options().local,
            options().busy
        );
        let mut rows = Vec::new();
        for n in coins {
            let r = scenario(n, seconds, pending, &root);
            let (pa, pp, pm) = stats(&r.pages);
            let (sa, sp, sm) = stats(&r.sends);
            let (wa, _, wm) = stats(&r.saves);
            let (ka, _, km) = stats(&r.sink);
            println!(
                "coins {n:>6} (left {:>6}, pool {:>5}): page avg {pa:7.1} p95 {pp:7.1} max {pm:7.1} ms ({} pages) | send avg {sa:6.1} p95 {sp:6.1} max {sm:6.1} ms ({} sends, {} refused) | wallet write avg {wa:5.1} max {wm:5.1} | own-sends write avg {ka:5.1} max {km:5.1}",
                r.coins,
                r.mempool,
                r.pages.len(),
                r.sends.len(),
                r.refused
            );
            for (i, what) in PAGE.iter().enumerate() {
                let (a, p, m) = stats(&r.calls[i]);
                println!("    {what:<18} avg {a:7.2} p95 {p:7.2} max {m:7.2} ms");
            }
            rows.push((n, pa, pp, pm, sa));
        }
        println!("\n| coins | page avg (ms) | page p95 (ms) | page max (ms) | send avg (ms) |");
        println!("|---|---|---|---|---|");
        for (n, pa, pp, pm, sa) in rows {
            println!("| {n} | {pa:.0} | {pp:.0} | {pm:.0} | {sa:.0} |");
        }
    }
}
