//! `q21` — command-line node and wallet.
//!
//! Single-machine local node: no peer-to-peer network yet, that will be
//! phase 4. You can already initialize a chain, mine, check a balance,
//! send funds and inspect blocks.

use q21_core::addr::AddrStore;
use q21_core::address::{Address, Network};
use q21_core::amount::Amount;
use q21_core::chain::{genesis_block, Chain};
use q21_core::consensus::*;
use q21_core::emission;
use q21_core::hash::Hash256;
use q21_core::pow;
use q21_core::sig::SchemeId;
use q21_core::state::{AddressCache, StateStore};
use q21_core::store::BlockArchive;
use q21_core::tx::Transaction;
use q21_core::wallet::Wallet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const HELP: &str = "\
q21 — node and wallet for the Q21 protocol (phase 2)

USAGE
    q21 [--datadir <path>] [--passphrase-file <path>] [--backup-code-file <path>]
        [--accept-other-seed] <command> [arguments]

    --passphrase-file <f>   passphrase read from f (a file only you can read)
    --backup-code-file <f>  backup code read from f, for `restore`
    --accept-other-seed     opens a wallet.dat from a seed other than the one
                            this folder has known (see WALLET.md)

COMMANDS
    init [regtest|testnet] [lamport|mldsa65|mldsa87]
                            Creates a chain and a wallet
                            (default scheme: mldsa87 if compiled in, else lamport)
    restore [network] [scheme]
                            Restores a wallet from its Bech32m backup
                            code. The code is asked for at the terminal,
                            without echo, or read with --backup-code-file:
                            it is NEVER passed as an argument
    info                     Chain status
    address                  Produces a new receiving address
    balance                  Spendable balance of the wallet
    mine [n]                 Mines n blocks (default: 1)
    send <address> <amount>  Sends funds (the amount is in Q21)
    block <height>           Shows the details of a block
    utxo                     Summary of the unspent output set
    emission [year]          Theoretical emission curve
    revalidate [--blocks <f>] [--network <n>]
                             Replays the whole history from genesis and checks
                             that it reproduces the adopted state. Makes a node
                             that started from a snapshot fully self-reliant.

    snapshot <action>        Portable snapshot of the state of the currency
                             export <file> [--network <name>]
                                                  writes a portable snapshot
                                                  (the node must be stopped;
                                                  --network for a wallet-less
                                                  node)
                             verify <file> [--commitment <hex>]
                                                  checks a snapshot, and compares
                                                  it to a trusted commitment
                                                  if one is given
                             export-sync <folder> [--network <name>]
                                                  writes a fast-sync snapshot
                                                  (snapshot + headers + window
                                                  of block bodies)
                             adopt <folder> --tip <hex> --commitment <hex>
                                                  starts an empty folder from
                                                  a fast-sync snapshot, after
                                                  anchoring tip and commitment
                                                  to a trusted source: the node
                                                  resumes at the snapshot height
    wallet [options]         Opens the wallet in the browser
                             --port <n>           listening port (default: free)
                             --no-browser         does not open the browser,
                                                  prints the address
                             --no-index           without the address index
                                                  (explorer and history then
                                                  bounded to recent blocks)
    node [options]           Starts a network node
                             --network <name>     testnet or regtest. Allows
                                                  starting WITHOUT a wallet:
                                                  only the genesis is written
                                                  and no key is kept
                             --listen <port>      accepts connections. A bare
                                                  number listens everywhere;
                                                  a full address targets one
                                                  interface
                             --bootstrap <host>   entry point. A name is enough,
                                                  the network port is used by
                                                  default. Repeatable
                             --no-bootstrap       use only what the command
                                                  line gives
                             --connect <ip:port>  synonym for --bootstrap
                             --assume-commitment <hex>
                                                  fast sync: in an empty
                                                  folder, downloads a peer's
                                                  snapshot and adopts it if
                                                  its commitment matches
                                                  (requires --network and
                                                  --assume-tip)
                             --assume-tip <hex>   the trusted tip that goes
                                                  with the commitment
                             --tor                every outgoing connection
                                                  through Tor, never in the
                                                  clear: the one shipped in
                                                  tor/ next to the program
                                                  (started by the node), else
                                                  one running on 9050 or 9150.
                                                  With --listen 127.0.0.1, a
                                                  hidden node. See TOR.md
                             --proxy <ip:port>    same, through this SOCKS5
                                                  proxy
                             --onion <name.onion> announces an onion service
                                                  set up by hand (requires
                                                  --tor, or a public --listen)
                             --address-index      search index (see
                                                  EXPLORER.md)
                             --prune              keeps only recent block bodies
                                                  on disk (~8 days); the rest
                                                  is summarized in the
                                                  snapshot. Incompatible
                                                  with an explorer
                             --mine               mines continuously
                             --rpc <ip:port>      JSON-RPC API + web explorer
                             --rpc-token <token>  requires a token (mandatory
                                                  off the loopback, and with
                                                  --rpc-wallet)
                             --rpc-token-file <path>
                                                  the token, read from a file
                                                  rather than the command line
                             --accept-channels-from-anyone
                                                  for a node with nobody in
                                                  front of it: accepts the
                                                  channels opened to it by
                                                  people it does not know.
                                                  Without it, the words are
                                                  compared first
                             --rpc-wallet         enables the wallet methods
                                                  (they can move funds)
                             --rpc-public <name>  publishes the explorer under
                                                  this domain name, behind a
                                                  reverse proxy. Refused if a
                                                  wallet is served
                             --seconds <n>        stops after n seconds
                             --threads <n>        mining threads (default: all
                                                  cores)
                             --peers <n>          target outbound connections
                                                  (default: 8, all from distinct
                                                  network groups)
                             --block-memory <MiB> recent block bodies kept in
                                                  memory, 16 to 4096 (default:
                                                  128). The block file keeps
                                                  them all; see SERVER.md
    pow [regtest|testnet|mainnet]
                            Proof-of-work benchmark.
                            `mainnet` builds the real 2 GiB table and
                            plots the time-memory tradeoff curve.
    explorer                 Chain explorer in the browser.
                            Search by height, block, transaction or address.
                            The address index is enabled: address search
                            is then complete, and unbounded.
                            --no-index           do without it
                            --port <n>           force the port
                            --no-browser         open nothing
    genesis [network]        Identifier of the genesis block, and the network port.
                            Check it before joining: two nodes that do not have
                            the same genesis are not on the same chain.
    security                 What is protected, and what is not
    version                  Version of this program. Also --version and -V
    diagnostic [--network n] Why this node does not connect: bootstrap, name,
                            port, handshake. Run it while the wallet
                            is running
    help                     This help

EXAMPLE
    q21 init regtest
    q21 mine 205

    # join a testnet, without a wallet
    q21 genesis testnet
    q21 --datadir n node --network testnet --bootstrap seed.example.org

    # two nodes that sync with each other, in two terminals
    q21 --datadir a node --listen 127.0.0.1:21021 --mine
    q21 --datadir b node --connect 127.0.0.1:21021

    # local explorer, in a browser: http://127.0.0.1:21080
    q21 --datadir a node --rpc 127.0.0.1:21080 --mine
    q21 balance
    q21 address
    q21 send rq21... 1.5

WARNING
    Research code, not audited. The proof of work is memory-hard but
    has received no external cryptanalysis. ML-DSA signatures rely on the
    RustCrypto `ml-dsa` crate, itself not formally audited.
    Run `q21 security` for what is protected and what is not.
";

/// Libraries loaded by name, once the program runs, are looked for in
/// `System32` only.
///
/// # The defect this closes (campaign 10, round 3, `compl`)
///
/// The build flag of `build.rs` covers the libraries the program links; one
/// loaded by name later (`dbghelp.dll` for a backtrace, say) was still looked
/// for in the program's own folder first, where a planted one ran as the
/// user.
#[cfg(windows)]
fn restrict_dll_search() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetDefaultDllDirectories(flags: u32) -> i32;
    }
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    // Safe: a flag set on the process, no pointer.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

fn main() {
    #[cfg(windows)]
    restrict_dll_search();
    // No core dumps: a process that holds a seed must not be able to write
    // it into a `core` file at the first crash.
    disable_core_dumps();
    // A write past a file-size limit returns an error, which the node
    // handles, rather than killing it without a word.
    ignore_file_size_signal();
    // Before any thread, and for every command: see
    // `shutdown::not_left_half_changed` for what a running node adds.
    q21_core::shutdown::stop_when_a_thread_dies();
    // The environment variable is read once, then removed: it must neither
    // pass to child processes nor stay readable in `/proc/<pid>/environ` by
    // another account on the machine.
    let _ = passphrase_from_env();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut datadir = PathBuf::from("q21-data");
    let mut rest: Vec<String> = Vec::new();

    let mut passphrase_option: Option<String> = None;
    let mut code_option: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--datadir" && i + 1 < args.len() {
            datadir = PathBuf::from(&args[i + 1]);
            i += 2;
        } else if args[i] == "--passphrase-file" && i + 1 < args.len() {
            passphrase_option = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--backup-code-file" && i + 1 < args.len() {
            code_option = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--accept-other-seed" {
            ACCEPT_OTHER_SEED.store(true, std::sync::atomic::Ordering::Relaxed);
            i += 1;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }

    // A passphrase given by file or by environment variable applies to the
    // whole command.
    //
    // The variable used to be consulted too late: the terminal check added
    // to stop creating unprotected wallets ran before it, and then refused a
    // perfectly legitimate command — precisely the one used when there is no
    // terminal.
    match get_passphrase(passphrase_option.as_deref(), false) {
        Ok(Some(p)) => remember_passphrase(Some(p)),
        Ok(None) => {}
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }

    // --- The double-click that opened nothing.
    //
    // Started without arguments, this program printed its help and returned.
    // On Windows, a double-click then opens a window that closes within half
    // a second: nothing can be read, and the user concludes — rightly — that
    // the software does not work. It happened to the first person who tried
    // it, after following the procedure to the end.
    //
    // A program started from a terminal has received a command; a program
    // that was double-clicked has none. The distinction is therefore clear,
    // and the answer obvious: without arguments, it is the wallet you want.
    //
    // The fallback remains the help, but followed by a pause: a window that
    // closes before anyone could read it never taught anybody anything.
    // --- Only one q21 at a time on a data directory.
    //
    // Nothing prevented it, and the case is common: the wallet runs in its
    // window, and you start `q21 mine` in another one to confirm a
    // transaction. Two processes then write the same `wallet.dat`, the same
    // `blocks.dat` and the same `wallet.seq`. The wallet comes out of it with
    // an inconsistent serial number, and refuses to open at the next start,
    // announcing a restore from an old backup.
    //
    // Commands that do not touch the directory — the help, the emission
    // curve, the security note — do not lock it: refusing `q21 help` because
    // a wallet is running would be absurd.
    let first_command = rest.first().map(|s| s.as_str()).unwrap_or("help");
    let no_datadir = matches!(
        first_command,
        "emission"
            | "security"
            | "genesis"
            | "version"
            | "diagnostic"
            | "--version"
            | "-V"
            | "help"
            | "--help"
            | "-h"
    );
    // Whose the directory is, before anything is created or opened in it:
    // the lock file was made in a directory then refused, through a link
    // planted there if there was one (campaign 10, round 3).
    if !no_datadir && datadir.is_dir() {
        if let Err(e) = check_own_dir(&datadir) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
    let _lock = if no_datadir {
        None
    } else {
        match q21_core::lock::acquire(&datadir) {
            Ok(v) => Some(v),
            Err(e) => {
                // The wallet launched a second time: the running one opens
                // its page again, and that is all the user wanted.
                if first_command == "wallet" && ask_running_wallet_to_reopen(&datadir) {
                    println!("  The wallet is already open: its page opens again in your browser.");
                    std::process::exit(0);
                }
                eprintln!("error: {e}");
                if std::env::var_os("Q21_NO_WINDOW").is_some() {
                    q21_core::dialog::alert(
                        "Another Q21 program is already using the wallet's folder (q21-data): \
                         a node, or a wallet opened another way.\n\nClose it, then open the \
                         wallet again.",
                    );
                } else if q21_core::prompt::is_interactive() {
                    println!();
                    println!("  Press Enter to close.");
                    let mut _l = String::new();
                    let _ = std::io::stdin().read_line(&mut _l);
                }
                std::process::exit(1);
            }
        }
    };

    // --- Upgrade of a 0.3.x data directory: legacy file names, settings keys
    // and values become English. Runs under the lock, before anything else
    // reads the directory. `diagnostic` takes no lock (it runs next to a
    // live wallet): it upgrades only a directory nobody else holds.
    let _diagnostic_lock = if first_command == "diagnostic" {
        q21_core::lock::acquire(&datadir).ok()
    } else {
        None
    };
    if _lock.is_some() || _diagnostic_lock.is_some() {
        match q21_core::legacy::migrate_data_dir(&datadir) {
            Ok(done) => {
                for f in &done {
                    eprintln!("  data directory upgraded: {f}");
                }
            }
            // `diagnostic` must still run next to an older q21: it only
            // reports, and the directory was left untouched.
            Err(e) if _diagnostic_lock.is_some() => eprintln!("  warning: {e}"),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
    drop(_diagnostic_lock);

    let no_argument = rest.is_empty();
    if no_argument {
        println!("Q21 — wallet");
        println!();
        println!("  Started without a command: opening the wallet.");
        println!("  For the list of commands: q21 help");
        println!();
        let r = cmd_wallet(&datadir, &[]);
        if let Err(e) = r {
            eprintln!("error: {e}");
            if std::env::var_os("Q21_NO_WINDOW").is_some() {
                q21_core::dialog::alert(&format!("The wallet stopped with an error:\n\n{e}"));
            }
            if q21_core::prompt::is_interactive() {
                println!();
                println!("  Press Enter to close.");
                let mut _l = String::new();
                let _ = std::io::stdin().read_line(&mut _l);
            }
            std::process::exit(1);
        }
        return;
    }

    let command = rest.first().map(|s| s.as_str()).unwrap_or("help");
    let r = match command {
        "init" => cmd_init(
            &datadir,
            rest.get(1).map(|s| s.as_str()),
            rest.get(2).map(|s| s.as_str()),
            passphrase_option.as_deref(),
        ),
        "restore" => cmd_restore(
            &datadir,
            &rest[1..],
            code_option.as_deref(),
            passphrase_option.as_deref(),
        ),
        "info" => cmd_info(&datadir),
        "address" => cmd_address(&datadir),
        "balance" => cmd_balance(&datadir),
        "mine" => cmd_mine(&datadir, rest.get(1).map(|s| s.as_str())),
        "send" => cmd_send(&datadir, rest.get(1), rest.get(2)),
        "block" => cmd_block(&datadir, rest.get(1).map(|s| s.as_str())),
        "utxo" => cmd_utxo(&datadir),
        "emission" => cmd_emission(rest.get(1).map(|s| s.as_str())),
        "snapshot" => cmd_snapshot(&datadir, &rest[1..]),
        "node" => cmd_node(&datadir, &rest[1..]),
        "wallet" => cmd_wallet(&datadir, &rest[1..]),
        "explorer" => cmd_explorer(&datadir, &rest[1..]),
        "pow" => cmd_pow(
            &datadir,
            rest.get(1).map(|s| s.as_str()),
            rest.iter().any(|a| a == "--no-table"),
        ),
        "genesis" => cmd_genesis(rest.get(1).map(|s| s.as_str())),
        "revalidate" => cmd_revalidate(&datadir, &rest[1..]),
        "security" => cmd_security(),
        "diagnostic" => cmd_diagnostic(&datadir, &rest[1..]),
        "version" | "--version" | "-V" => {
            println!("q21 {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(())
        }
        other => Err(format!("unknown command: {other}\n\n{HELP}")),
    };

    if let Err(e) = r {
        eprintln!("error: {e}");
        // Without a window, the launcher has usually left by now: the error
        // is shown here, before the process ends (not on another thread).
        if std::env::var_os("Q21_NO_WINDOW").is_some() {
            q21_core::dialog::alert(&format!(
                "The wallet stopped with an error:\n\n{e}\n\nThe details are in \
                 q21-data/wallet.log."
            ));
        }
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// State on disk
// ---------------------------------------------------------------------------

struct DiskState {
    chain: Chain,
    wallet: Wallet,
    /// This node runs without a wallet file.
    ///
    /// The in-memory wallet is then only a shell: it is never written, none
    /// of its addresses is handed out, and the methods that move funds are not
    /// served. This is what a bootstrap node must be — a server that restarts
    /// on its own after an outage cannot wait for a human to type a
    /// passphrase, and has no reason to keep keys.
    wallet_less: bool,
    /// The block file **and** the index of their positions. Both together,
    /// never one without the other: a block written but not indexed is a
    /// block this node will no longer be able to serve to its peers.
    archive: std::sync::Arc<BlockArchive>,
    datadir: PathBuf,
    /// The tip that was active when the node stopped, as it recorded it.
    last_tip: Option<q21_core::hash::Hash256>,
}

fn wallet_path(d: &Path) -> PathBuf {
    d.join("wallet.dat")
}
fn blocks_path(d: &Path) -> PathBuf {
    d.join("blocks.dat")
}

/// The passphrase given by `Q21_PASSPHRASE`, read only once at startup
/// then removed from the process environment.
fn passphrase_from_env() -> Option<String> {
    static ENV: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    ENV.get_or_init(|| {
        let p = std::env::var("Q21_PASSPHRASE")
            .ok()
            .filter(|p| !p.is_empty());
        // Safe: called at the very start of `main`, before any thread.
        unsafe { std::env::remove_var("Q21_PASSPHRASE") };
        p
    })
    .clone()
}

/// Forbids core dump files for this process.
///
/// On Unix, the `RLIMIT_CORE` limit is set to zero. A crash then writes
/// nothing to disk: no seed, no passphrase, no derived key. On Windows, there
/// is no simple equivalent; the protection remains the encryption of the
/// wallet file and the wiping of buffers.
fn disable_core_dumps() {
    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // Safe: `rlimit` is a plain C structure, passed by reference, and
        // `setrlimit` does not keep the pointer.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &zero);
        }
    }
}

/// Ignores `SIGXFSZ`, the signal a write past the file-size limit sends.
///
/// Under such a limit (`ulimit -f`, systemd's `LimitFSIZE=`), its default
/// action ended the node at its first write past the limit, with no line in
/// any log (campaign 15). Ignored, the write fails with `EFBIG` instead and
/// goes through the same path as a full disk: a warning, the node stays up.
/// No equivalent on Windows.
fn ignore_file_size_signal() {
    #[cfg(unix)]
    {
        // Safe: called at the very start of `main`, before any thread, and
        // `SIG_IGN` runs no code of ours.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
    }
}

/// The wallet passphrase, as the user provided it.
///
/// Three sources, in this order: the explicit option, a file, the
/// environment variable. Interactive input comes only as a last resort, and
/// only if a terminal is available.
fn get_passphrase(from_file: Option<&str>, interactive: bool) -> Result<Option<String>, String> {
    if let Some(path) = from_file {
        let p = read_secret_from_file(path, "passphrase")?;
        return Ok(Some(p));
    }
    if let Some(p) = passphrase_from_env() {
        return Ok(Some(p));
    }
    if !interactive {
        return Ok(None);
    }
    let (p, masked) =
        q21_core::prompt::read_passphrase("Wallet passphrase: ").map_err(|e| e.to_string())?;
    if !masked {
        eprintln!("  warning: terminal echo could not be turned off.");
    }
    Ok(if p.is_empty() { None } else { Some(p) })
}

/// Reads a secret — passphrase or backup code — from a file.
///
/// A file readable by other accounts is as good as a displayed secret: we say
/// so, without refusing — refusing would block a service that starts with
/// nobody around to fix it, and the file does not become any more secret
/// because we did not read it. Only the line ending is removed: a passphrase
/// is allowed to start or end with a space.
fn read_secret_from_file(path: &str, what: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(path) {
            if m.permissions().mode() & 0o077 != 0 {
                eprintln!(
                    "  warning: {path} is readable by other accounts on this \
                     machine (mode {:o}). Restrict it: chmod 600 {path}",
                    m.permissions().mode() & 0o777
                );
            }
        }
    }
    let mut raw =
        std::fs::read_to_string(path).map_err(|e| format!("{what} unreadable in {path}: {e}"))?;
    let p = raw.trim_end_matches(['\n', '\r']).to_string();
    // The raw read is wiped: only the trimmed copy survives, in a type that
    // is wiped in turn (`Secret`) by the caller.
    // Safe: only zeros are written, which are valid UTF-8.
    q21_core::kdf::wipe(unsafe { raw.as_bytes_mut() });
    if p.is_empty() {
        return Err(format!("the file {path} is empty"));
    }
    Ok(p)
}

/// Minimum length of a NON-EMPTY passphrase, at creation.
///
/// A passphrase of one to a few characters is sealed with all the strength of
/// Argon2id — and is still guessed from a short list, whatever the cost per
/// attempt. It therefore gives a false sense of security, worse than a
/// deliberate absence of passphrase. Empty remains an explicit choice (no
/// protection, loud warning); a *real* passphrase must reach this floor.
/// Red-team 8b.
const MIN_PASSPHRASE_LEN: usize = 8;

/// A `wallet.dat` from a seed other than the one the folder has known is
/// accepted: set by `--accept-other-seed`. See [`read_wallet`].
static ACCEPT_OTHER_SEED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Restricts the file to its owner.
///
/// Without this, `wallet.dat` was written with the default permissions —
/// often readable by everyone on a shared machine. Encrypting a file that
/// anyone can copy only protects against laziness.
/// The account name to pass to `icacls`, from the Windows environment
/// variables.
///
/// On a machine joined to a domain, the user name alone can designate two
/// different accounts; it is therefore qualified with the domain when that is
/// known. Without a user name, access cannot be granted to anyone — and it is
/// better to say so than to set a rule at random.
///
/// This function is not specific to Windows: it is string manipulation, and
/// it can therefore be tested everywhere, including where the rest does not
/// compile. It is compiled only where it is used — on Windows, and under test.
#[cfg(any(windows, test))]
fn windows_account_name(user: Option<&str>, domain: Option<&str>) -> Option<String> {
    let u = user?.trim();
    if u.is_empty() {
        return None;
    }
    match domain.map(str::trim) {
        Some(d) if !d.is_empty() => Some(format!("{d}\\{u}")),
        _ => Some(u.to_string()),
    }
}

/// Restricts access to a file to its owner alone. Returns `false` if the
/// restriction could not be set.
///
/// # The hole this function had
///
/// On Unix, it set mode `0600` — readable by the owner alone. On Windows, it
/// did **nothing at all**: the file inherited the permissions of its folder,
/// hence everything that folder lets through. Yet that is the system of most
/// users, and this file carries the seed: the one that rebuilds the entire
/// wallet, funds included. When the user has moreover declined a passphrase,
/// the seed is in it in plaintext.
///
/// Windows has no "mode 0600": permissions there are access control lists.
/// The equivalent takes two steps — **cut the inheritance** from the folder,
/// then grant access only to the **current account**. That is what `icacls`
/// does, present on every version of Windows since Vista.
///
/// # Why the result is returned rather than ignored
///
/// The restriction can legitimately fail: a wallet placed on a FAT32 USB
/// stick has no ACL at all. Silence would then be the worst choice — the user
/// would believe the file protected. The failure is therefore returned, so
/// that the caller can say so.
#[must_use]
fn restrict_access(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).is_ok()
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Without this flag, a black console window flashes at every save:
        // the wallet is started from a user interface, not from a terminal.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // The account to grant access to.
        let Some(account) = windows_account_name(
            std::env::var("USERNAME").ok().as_deref(),
            std::env::var("USERDOMAIN").ok().as_deref(),
        ) else {
            return false;
        };

        std::process::Command::new(windows_system32("icacls.exe"))
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("{account}:F"))
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|s| s.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// Creates a temporary file **already** restricted to its owner.
///
/// # The defect this closes
///
/// The wallet's temporary file was created with the `umask` permissions —
/// 0644 with the usual 022 — filled, synced to disk, and only then switched to
/// 0600. Between creation and restriction, any account on the machine could
/// open it, and an open descriptor survives the `chmod`. The window included
/// the `fsync`, slow on an SD card, and opened at every write: every block
/// mined, every send, every address requested. Plaintext wallet: the seed;
/// sealed: enough to attack the passphrase offline.
///
/// On Unix, the mode is set by `O_CREAT` itself: the file never exists under
/// another one. `create_new` refuses a temporary file that would already be
/// there; a leftover from an interrupted write is removed first, never
/// reopened in place. On Windows, there is no mode at creation: the file is
/// created **empty**, restricted by `icacls`, and the first byte is written
/// only afterwards.
fn create_private_temp(tmp: &Path) -> Result<std::fs::File, String> {
    let _ = std::fs::remove_file(tmp);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp)
            .map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    {
        let f = std::fs::File::create(tmp).map_err(|e| e.to_string())?;
        if !restrict_access(tmp) {
            eprintln!(
                "warning: the access permissions of {} could not be restricted.",
                tmp.display()
            );
        }
        Ok(f)
    }
}

/// Creates the data directory, private from birth.
///
/// The directory was created with the default permissions — 0755 — and stayed
/// that way. A directory readable by others shows the names and sizes of
/// everything it contains, and it is the first link of all the windows this
/// file closes: a 0600 file in a 0700 directory is no longer within reach of
/// another account's `inotify`. The parent directories are created with the
/// ordinary permissions: they are not ours.
fn create_private_dir(d: &Path) -> Result<(), String> {
    if d.is_dir() {
        check_own_dir(d)?;
        tighten_dir(d);
        return Ok(());
    }
    if let Some(parent) = d.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(d)
            .map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(d).map_err(|e| e.to_string())
    }
}

/// Refuses a data directory another account owns, or reached through a
/// link another account owns. `root` may use any.
///
/// # The defect this closes (campaign 10, round 2, `compl`)
///
/// A directory created first by another account — in `/tmp`, a shared
/// folder, a USB drive — was used after a warning only: its owner could not
/// be kept out by permissions it set itself, replaced the files the node
/// reads back at startup (`bootstrap.txt`, chosen peers; `settings.txt`;
/// `onions.dat`), moved the wallet away, or held the lock. A link to one's
/// own directory, on an external disk say, is still followed.
fn check_own_dir(d: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Safe: `geteuid` cannot fail.
        let me = unsafe { libc::geteuid() };
        if me == 0 {
            return Ok(());
        }
        if let Ok(link) = std::fs::symlink_metadata(d) {
            if link.file_type().is_symlink() && link.uid() != me && link.uid() != 0 {
                return Err(format!(
                    "the data directory {} is a link that belongs to another account: \
                     refused. Use a directory of your own.",
                    d.display()
                ));
            }
        }
        // `root` owns a disk mounted without an owner (FAT, exFAT on a
        // Raspberry Pi), and is trusted anyway (campaign 10, round 3).
        if let Ok(m) = std::fs::metadata(d) {
            if m.uid() != me && m.uid() != 0 {
                return Err(format!(
                    "the data directory {} belongs to another account: refused. \
                     Its owner could replace what this node reads back at startup. \
                     Use a directory of your own.",
                    d.display()
                ));
            }
        }
        // What lies in it too: a directory that was once open to others
        // still held what another account put there, and the node read it
        // at its next start, a peer list among it (campaign 10, round 3,
        // `compl`). The `channels` and `tor` folders are looked into as
        // well: the onion service's key lives in the latter.
        // `depth`: how many levels below `dir` are looked into too.
        fn foreign(dir: &Path, depth: u32, me: u32) -> Option<PathBuf> {
            std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
                let m = std::fs::symlink_metadata(e.path()).ok()?;
                // A second name for one of our files, made while the
                // directory was open: whoever made it writes through it
                // still (round 4). The node never makes hard links.
                let linked = m.is_file() && m.nlink() > 1;
                if (m.uid() != me && m.uid() != 0) || linked {
                    return Some(e.path());
                }
                if depth > 0 && m.is_dir() {
                    return foreign(&e.path(), depth - 1, me);
                }
                None
            })
        }
        // `tor/` to its bottom: the onion service's key lies in `tor/onion/`
        // (round 5, `perse`).
        if let Some(f) = foreign(d, 0, me)
            .or_else(|| foreign(&d.join("channels"), 0, me))
            .or_else(|| foreign(&d.join("tor"), 3, me))
        {
            return Err(format!(
                "{} belongs to another account, or has a second name elsewhere: \
                 refused. Another account could write in this data directory; move \
                 that file out, check what else changed, and start again.",
                f.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = d;
    Ok(())
}

/// Tightens a data directory that is wider than 0700, and says so.
///
/// A directory created by an earlier version, or by a manual `mkdir`, is
/// brought back to its owner at the next start. A failure — a file system
/// without permissions, a FAT32 USB stick — is reported, never fatal:
/// refusing to open the wallet would not make the directory any more private.
/// On Windows, the permissions are those of the files, set one by one by
/// `icacls`.
fn tighten_dir(d: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(d) {
            if m.is_dir() && m.permissions().mode() & 0o077 != 0 {
                match std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)) {
                    Ok(()) => println!(
                        "  permissions of the directory {} restricted to its owner alone (0700)",
                        d.display()
                    ),
                    Err(e) => eprintln!(
                        "warning: the directory {} remains readable by other accounts \
                         (mode {:o}) and could not be restricted: {e}",
                        d.display(),
                        m.permissions().mode() & 0o777
                    ),
                }
            }
        }
    }
    // On Windows, a data directory outside the user's profile — `C:\Q21`, a
    // USB disk — inherits what its parent lets every account do: it is
    // restricted to the current account, the files and folders created in
    // it after that too. Inside the profile, Windows keeps others out
    // already, and nothing is changed (campaign 10).
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let profile = std::env::var("USERPROFILE").ok();
        let dir = std::fs::canonicalize(d)
            .ok()
            .map(|p| p.display().to_string());
        let account = windows_account_name(
            std::env::var("USERNAME").ok().as_deref(),
            std::env::var("USERDOMAIN").ok().as_deref(),
        );
        if dir.is_none() {
            eprintln!(
                "warning: the directory {} could not be resolved, and was not checked \
                 against your profile",
                d.display()
            );
        }
        if let (Some(profile), Some(dir), Some(account)) = (profile, dir, account) {
            if outside_profile(&dir, &profile) {
                let ok = std::process::Command::new(windows_system32("icacls.exe"))
                    .arg(d)
                    .arg("/inheritance:r")
                    .arg("/grant:r")
                    .arg(format!("{account}:(OI)(CI)F"))
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map(|s| s.status.success())
                    .unwrap_or(false);
                if !ok {
                    eprintln!(
                        "warning: the directory {} is outside your profile and could not \
                         be restricted to your account",
                        d.display()
                    );
                }
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = d;
}

/// Whether the directory `dir` lies outside the profile `profile`, both as
/// Windows writes them (a canonical path may start with `\\?\`). Text only:
/// tested everywhere.
#[cfg(any(windows, test))]
fn outside_profile(dir: &str, profile: &str) -> bool {
    let norm = |s: &str| {
        let s = s.trim_start_matches(r"\\?\").replace('/', "\\");
        let s = s.trim_end_matches('\\').to_lowercase();
        format!("{s}\\")
    };
    !norm(dir).starts_with(&norm(profile))
}

/// Restricts a file wider than 0600 to its owner, quietly: the directory
/// above it already keeps others out (see [`tighten_dir`]).
fn tighten_file(f: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(f) {
            if m.is_file() && m.permissions().mode() & 0o077 != 0 {
                let _ = std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = f;
}

/// The directory anchor: what it has known of its wallet.
///
/// # The defect this closes
///
/// The only link between a directory and *its* wallet was `wallet.seq`, an
/// integer. Nothing recorded that this directory was protected by a
/// passphrase, nor which seed it belonged to. A plaintext `wallet.dat`, from
/// another seed, carrying the current serial number, was read, believed, and
/// the process switched to "no passphrase" mode: mining and the displayed
/// balance became those of the foreign seed, the following writes were made
/// in plaintext, and nothing reported it. Anyone who writes into the
/// directory without running code under the account — a share, a restored
/// backup, a sync client — could divert an unattended miner.
///
/// The directory therefore records two facts, in `wallet.anchor`: "this
/// directory has seen a sealed wallet" — and that is never forgotten — and a
/// **public** fingerprint of the seed, `HMAC(seed, "Q21-DATADIR-v1")`, which
/// says nothing about the seed but is enough to recognize another one. A
/// non-sealed file in a directory that has seen a sealed one is refused;
/// another seed is refused unless `--accept-other-seed`. This is not a
/// defense against someone who can also erase the anchor: it is the same
/// limit, already accepted, as the anti-replay by serial number.
///
/// An older directory, without an anchor, acquires one at its first write.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
struct Anchor {
    /// This directory has already held a wallet sealed by a passphrase.
    sealed: bool,
    /// Public fingerprint of the seed this directory has known.
    seed: Option<[u8; 32]>,
}

fn anchor_path(d: &Path) -> PathBuf {
    d.join(q21_core::legacy::ANCHOR_FILE)
}

/// The public fingerprint of a seed, for the anchor.
fn dir_fingerprint(w: &Wallet) -> [u8; 32] {
    // Frozen label: the fingerprint it produces is stored in `wallet.anchor`.
    // Renaming it would make every existing directory refuse its own wallet.
    w.public_fingerprint(b"Q21-DATADIR-v1")
}

/// Is `known`, read from `wallet.anchor`, the fingerprint of this wallet?
///
/// An anchor written by 0.3.x holds the fingerprint under the legacy label:
/// it is accepted too, and the next wallet write records the new one. Both
/// are keyed by the seed, so accepting either opens nothing to someone who
/// does not hold it.
fn anchor_matches(known: &[u8; 32], w: &Wallet) -> bool {
    let current = dir_fingerprint(w);
    let legacy = w.public_fingerprint(q21_core::legacy::LEGACY_DATADIR_LABEL);
    q21_core::kdf::constant_time_eq(known, &current)
        | q21_core::kdf::constant_time_eq(known, &legacy)
}

fn read_anchor(d: &Path) -> Option<Anchor> {
    let text = std::fs::read_to_string(anchor_path(d)).ok()?;
    let mut a = Anchor::default();
    for line in text.lines() {
        match line.split_once('=') {
            Some(("sealed", v)) => a.sealed = v.trim() == "1",
            Some(("seed", v)) => {
                a.seed = hex_to_bytes(v.trim()).filter(|o| o.len() == 32).map(|o| {
                    let mut g = [0u8; 32];
                    g.copy_from_slice(&o);
                    g
                })
            }
            _ => {}
        }
    }
    Some(a)
}

fn write_anchor(d: &Path, a: &Anchor) {
    let path = anchor_path(d);
    let tmp = path.with_extension("anchor.tmp");
    let seed: String = a
        .seed
        .map(|g| g.iter().map(|o| format!("{o:02x}")).collect())
        .unwrap_or_default();
    let content = format!("sealed={}\nseed={seed}\n", u8::from(a.sealed));
    let written = create_private_temp(&tmp).and_then(|mut f| {
        use std::io::Write;
        f.write_all(content.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| e.to_string())
    });
    if written.is_ok() && std::fs::rename(&tmp, &path).is_ok() {
        let _ = restrict_access(&path);
    }
}

/// Serial number of the wallet file, kept separately.
///
/// # The replay it prevents
///
/// The sealed format carried neither a version nor a counter: two successive
/// sealings of the same wallet were interchangeable. Putting back an earlier
/// copy of `wallet.dat` moved `next_index` backwards **and** erased the list
/// of keys already used. On a one-time scheme, that means signing again with
/// an already revealed Lamport key: the private key becomes public.
///
/// The counter grows at every write and its high-water mark is kept in a
/// separate file. A `wallet.dat` older than what has already been seen is
/// refused, with a message that says what to do.
/// Saved transactions restored under one hold of the chain and mempool lock
/// at a start (see `Mempool::restore_saved`): 32 of the largest take about
/// half a second to check.
const RESTORE_SLICE: usize = 32;

fn mempool_path(d: &Path) -> PathBuf {
    d.join("mempool.dat")
}

/// The wallet's own pending payments, written each time one is accepted (see
/// `Mempool::set_local_sink`): `mempool.dat` is written at a clean shutdown
/// only. The full list, and the payments accepted since it was written: see
/// `q21_core::own_sends`.
fn own_sends_path(d: &Path) -> PathBuf {
    d.join("own-sends.dat")
}

fn own_sends_journal_path(d: &Path) -> PathBuf {
    d.join("own-sends.log")
}

fn own_sends(datadir: &Path) -> Option<q21_core::own_sends::OwnSends> {
    let key = q21_core::state::datadir_key(datadir).ok()?;
    Some(q21_core::own_sends::OwnSends::new(
        &own_sends_path(datadir),
        &own_sends_journal_path(datadir),
        key,
    ))
}

/// The tip this node was on when it last wrote it: kept at the next start over
/// any other tip of equal work, and the start of what a tip change gives back
/// to the pool. See `Chain::block_tree_from`.
fn active_tip_path(d: &Path) -> PathBuf {
    d.join("tip.dat")
}

fn read_active_tip(d: &Path) -> Option<q21_core::hash::Hash256> {
    let text = std::fs::read_to_string(active_tip_path(d)).ok()?;
    q21_core::hash::Hash256::from_hex(text.trim())
}

/// Written whole or not at all, and durable once it returns: the temporary
/// file is synced before the rename and the directory after it, so a power
/// cut leaves the old record or the new one, never an empty file that would
/// send the start back to the deterministic rule. Two syncs of 64 bytes, once
/// per tip change.
fn write_active_tip(d: &Path, tip: &q21_core::hash::Hash256) {
    let _ = q21_core::channel::journal::atomic_write(&active_tip_path(d), tip.to_hex().as_bytes());
}

fn serial_path(d: &Path) -> PathBuf {
    d.join("wallet.seq")
}

/// Whether rolling finality binds this node, for good, or the node is still
/// catching up: see `q21_core::chain::FINALITY_HOLD_SECS`. A word, written
/// once at the first start and again when the node becomes bound.
fn finality_path(d: &Path) -> PathBuf {
    d.join("finality.dat")
}

/// What the record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Finality {
    /// Never bound; the seconds its tip has been recent so far.
    CatchingUp(u64),
    /// Bound.
    Bound,
    /// Bound once, back after a while away with this tip, which it has held
    /// again for so many seconds: see `Chain::note_start`.
    Returning(u64, q21_core::hash::Hash256),
}

/// `None`: no record. Anything but a clear word binds: the rule that held
/// before is the safe side.
fn read_finality(d: &Path) -> Option<Finality> {
    let text = match std::fs::read_to_string(finality_path(d)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(Finality::Bound),
    };
    let words: Vec<&str> = text.split_whitespace().collect();
    Some(match words[..] {
        ["catching-up"] => Finality::CatchingUp(0),
        ["catching-up", secs] => secs.parse().map_or(Finality::Bound, Finality::CatchingUp),
        ["returning", secs, tip] => match (secs.parse(), q21_core::hash::Hash256::from_hex(tip)) {
            (Ok(secs), Some(tip)) => Finality::Returning(secs, tip),
            _ => Finality::Bound,
        },
        _ => Finality::Bound,
    })
}

/// The tip to start from, and what finality holds of it. On a network
/// without a hold, finality always binds.
fn read_last_tip(d: &Path, network: Network) -> Option<q21_core::chain::LastTip> {
    let id = read_active_tip(d)?;
    let held = match read_finality(d) {
        _ if network == Network::Regtest => Some(id),
        Some(Finality::Bound) => Some(id),
        Some(Finality::Returning(_, tip)) => Some(tip),
        Some(Finality::CatchingUp(_)) | None => None,
    };
    Some(q21_core::chain::LastTip { id, held })
}

/// Whether the record reached the disk.
fn write_finality(d: &Path, bound: bool) -> bool {
    let word: &[u8] = if bound { b"bound" } else { b"catching-up" };
    q21_core::channel::journal::atomic_write(&finality_path(d), word).is_ok()
}

/// Records a node still catching up with the seconds its tip has been
/// recent so far (see `Chain::held_secs`): `catching-up <seconds>`. A 0.5.10
/// reading it binds, the safe side. So does a 0.6.13 reading `returning
/// <seconds> <tip>`, written for a node back after a while away; it leaves the
/// word there, and this version, started again after it, ends that hour.
fn write_finality_held(d: &Path, secs: u64, back_with: Option<q21_core::hash::Hash256>) -> bool {
    let text = match back_with {
        Some(tip) => format!("returning {secs} {tip}"),
        None => format!("catching-up {secs}"),
    };
    q21_core::channel::journal::atomic_write(&finality_path(d), text.as_bytes()).is_ok()
}

/// Applies what the directory recorded about finality.
///
/// A directory without the record was used by an earlier version: if its
/// chain is past the finality depth, it has been following a network, and
/// finality binds at once — as it always did for it, however long it was
/// stopped. A new directory gets the record at its first start, so a node
/// stopped while catching up is still catching up when it starts again,
/// whatever the dates of the chain it was handed. Anything but a clear
/// "catching-up" — an unreadable record, unknown content — binds: the rule
/// that held before is the safe side.
fn apply_finality_record(d: &Path, chain: &q21_core::chain::Chain) {
    match read_finality(d) {
        // The seconds earlier runs held a recent tip.
        Some(Finality::CatchingUp(secs)) => chain.set_held_before(secs),
        Some(Finality::Bound) => chain.bind_finality(),
        Some(Finality::Returning(secs, tip)) => chain.resume_return(tip, secs),
        None => {
            let followed = chain.height() > q21_core::consensus::MAX_REORG_DEPTH;
            if followed {
                chain.bind_finality();
            }
            write_finality(d, followed);
        }
    }
}

/// Name of a network as it is written on the command line.
fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

/// Why a main network is refused wherever one is named: on the command line,
/// in a wallet file, in a snapshot.
const MAINNET_CLOSED: &str = "mainnet does not exist: the protocol is not \
                              ready, and saying otherwise would be a lie.";

fn network_from_name(s: &str) -> Result<Network, String> {
    match s {
        "regtest" => Ok(Network::Regtest),
        "testnet" => Ok(Network::Testnet),
        "mainnet" => Err(MAINNET_CLOSED.into()),
        other => Err(format!(
            "unknown network: {other}. Expected: regtest or testnet."
        )),
    }
}

fn index_path(d: &Path) -> PathBuf {
    d.join("index.dat")
}

fn known_serial(d: &Path) -> u64 {
    std::fs::read_to_string(serial_path(d))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn record_serial(d: &Path, serial: u64) {
    let path = serial_path(d);
    // `wallet.seq.tmp`, not `wallet.tmp`: the latter is the temporary file of
    // the wallet itself. The two writes follow each other without overlapping,
    // but a temporary file created as 0644 under the name of the one that
    // carries the seed is exactly what a watcher is waiting to see.
    let tmp = path.with_extension("seq.tmp");
    let written = create_private_temp(&tmp).and_then(|mut f| {
        use std::io::Write;
        f.write_all(serial.to_string().as_bytes())
            .map_err(|e| e.to_string())
    });
    if written.is_ok() && std::fs::rename(&tmp, &path).is_ok() {
        // This file only carries a counter: its failure does not deserve a
        // warning, unlike the one that carries the seed.
        let _ = restrict_access(&path);
    }
}

/// Only one thread writes the wallet at a time.
///
/// # The defect this lock repairs
///
/// `write_wallet` reads the serial number, seals the content, writes
/// `wallet.dat`, then writes `wallet.seq`. Sealing costs an Argon2id
/// derivation: a few hundred milliseconds during which the serial number read
/// at the start gets stale.
///
/// Two concurrent writes — the RPC thread after a spend, the main thread at
/// shutdown — then interleave like this:
///
/// ```text
///   thread A  reads seq=5, serial=6, starts sealing ......................
///   thread B  reads seq=5, serial=6, seals, writes wallet(6), writes seq=6
///   thread B  reads seq=6, serial=7, seals, writes wallet(7), writes seq=7
///   thread A  ..... finishes and writes wallet(6)   <-- overwrites version 7
/// ```
///
/// What remains is a `wallet.seq` at 7 and a `wallet.dat` at 6. At the next
/// start, the anti-replay protection does exactly what it is asked to: it
/// refuses to open the wallet, announcing a restore from an old backup. The
/// wallet is intact, but the user reads that they may have revealed their
/// one-time keys.
///
/// The lock covers the whole sequence: reading the serial, sealing, writing
/// both files. Between processes, the directory lock of `q21_core::lock`
/// takes care of it.
static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn write_wallet(d: &Path, w: &Wallet) -> Result<(), String> {
    // A thread that panics while holding this lock poisons the mutex. We
    // carry on anyway: the protected data is the disk, not an in-memory
    // structure that a panic could have left half modified.
    let _serialized = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let network = match w.network() {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    };
    let serial = known_serial(d).saturating_add(1);
    // The indices already used are part of the wallet just as much as the
    // seed: losing them costs a private key.
    //
    // Indices that are only reserved are listed too: a binary that ignores
    // the `reserved=` line will treat them as consumed, which is the cautious
    // reading. See `Wallet::consumed_indices_for_file`.
    let consumed: Vec<String> = w
        .consumed_indices_for_file()
        .iter()
        .map(|i| i.to_string())
        .collect();
    // The reservations in progress, with the height of their reservation: this
    // is what makes it possible, at restart, to give back a coin that a
    // shutdown between the reservation and the broadcast would otherwise have
    // frozen forever.
    let reserved: Vec<String> = w
        .reserved_indices()
        .iter()
        .map(|(i, h)| format!("{i}:{h}"))
        .collect();
    // --- The address book labels.
    //
    // The text is hex-encoded, and that is not fussiness: the file format is
    // "one key, an equals sign, one value, per line", and a label is typed by a
    // human. A line break, a comma or an equals sign in "Marie = bakery"
    // would be enough to shift the reading of everything that follows — that
    // is, one day, the seed. Hexadecimal contains none of those characters,
    // by construction.
    let labels = labels_to_text(w.labels());
    // The addresses the holder requested themselves, to tell them apart from
    // the hundreds that mining derives. It is only a display order: losing
    // this line loses neither a key nor any funds.
    let requested: Vec<String> = w
        .requested_indices()
        .iter()
        .map(|i| i.to_string())
        .collect();
    // The plaintext is wiped when this function returns, whether it succeeds
    // or not: it carries the seed.
    //
    // The keys are written under their 0.4 names. A file written by 0.3.x
    // carries other names (see `q21_core::legacy::LEGACY_WALLET_KEYS`): it is
    // read under either, and this write converts it. The conversion cannot
    // happen at startup, since the file is sealed by the passphrase.
    let content = Secret(format!(
        "seed={}\nnext_index={}\nnetwork={}\nscheme={}\nserial={}\nverified_up_to={}\nconsumed={}\nlabels={}\nrequested={}\nreserved={}\ncontacts={}\naddress_book={}\nname_txs={}\nbackup_checked={}\n",
        w.seed_hex(),
        w.next_index(),
        network,
        w.scheme().as_u8(),
        serial,
        w.verified_up_to(),
        consumed.join(","),
        labels,
        requested.join(","),
        reserved.join(","),
        w.contacts().to_line(),
        w.address_book().to_line(),
        w.name_txs_line(),
        u8::from(w.backup_checked())
    ));
    // The wallet is sealed if a passphrase is known to this session. The seed
    // must never touch the disk in plaintext when the user asked otherwise.
    let path = wallet_path(d);
    let passphrase = current_passphrase();
    // On mainnet, the seed NEVER touches the disk in plaintext. Elsewhere
    // (testnet, regtest), the choice remains the user's, with a warning. A
    // virtual machine snapshot, a cloud backup or a resold disk would expose
    // a seed written in plaintext — unacceptable for real value. This write
    // point is the only one through which the seed reaches the disk: the
    // guard here covers init, restore and mining.
    if w.network() == Network::Mainnet && passphrase.is_none() {
        return Err("mainnet wallet without a passphrase: refused.\n  \
             On mainnet, the seed must be encrypted by a passphrase,\n  \
             never written in plaintext. Provide a passphrase and run again:\n  \
             q21 --passphrase-file <path> ...   (a file only you can read, chmod 600)\n  \
             or   read -rs Q21_PASSPHRASE && export Q21_PASSPHRASE   then the command."
            .into());
    }
    let sealed = passphrase.is_some();
    let bytes = match &passphrase {
        Some(passphrase) => seal_for_session(passphrase.as_bytes(), content.as_bytes())?,
        // Plaintext: a copy, wiped like the original on return.
        None => content.as_bytes().to_vec(),
    };
    // Wiped on drop: in plaintext, these bytes are the seed.
    let bytes = SecretBytes(bytes);
    // --- The write goes through a temporary file, then a rename.
    //
    // `std::fs::write` truncates the existing file **before** writing the new
    // content. An interruption between the two — out of space, flat battery,
    // hard shutdown — left an empty or incomplete `wallet.dat`, that is, a
    // lost seed. The rename, on the other hand, is atomic: the file contains
    // the old version or the new one, never a mix.
    //
    // `wallet.seq` already had this precaution; the file that carries the
    // funds did not.
    //
    // The temporary file carries the seed: it is born already restricted to
    // its owner, it never exists at any moment under another mode. See
    // `create_private_temp` for the window this closes.
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = create_private_temp(&tmp)?;
        f.write_all(&bytes.0).map_err(|e| e.to_string())?;
        // All the way to the disk, not just to the system cache: this file
        // serves as a write-ahead record before a one-time signature, and a
        // power cut just after the rename must not give back an index that
        // was just consumed.
        f.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    // The rename itself must reach the disk: without this, the directory may
    // still point to the old file after a power cut.
    if let Ok(dir) = std::fs::File::open(d) {
        let _ = dir.sync_all();
    }

    // --- The file that carries the funds.
    //
    // If its permissions could not be restricted, keeping quiet about it
    // would be the worst choice: the user would believe bytes protected that
    // are not. The case happens for real — a FAT32 USB stick has no ACL.
    if !restrict_access(&path) {
        eprintln!(
            "warning: the access permissions of {} could not be restricted.",
            path.display()
        );
        eprintln!("  This file carries the seed of your wallet. Avoid leaving it");
        eprintln!("  on a shared disk or a USB stick, and protect it with a");
        eprintln!("  passphrase if that is not already done.");
    }
    // The serial mark is set only after the successful write: otherwise an
    // interruption between the two would make the real wallet "too old".
    record_serial(d, serial);
    // The directory anchor follows: "has seen a sealed one" never becomes
    // false again, and the fingerprint is that of the seed just written — an
    // older directory, without an anchor, acquires it here.
    let previous = read_anchor(d).unwrap_or_default();
    let anchor = Anchor {
        sealed: previous.sealed || sealed,
        seed: Some(dir_fingerprint(w)),
    };
    if anchor != previous {
        write_anchor(d, &anchor);
    }

    // The address cache follows the wallet, from afar (see
    // `address_cache_due`). Its failure is not fatal: it costs startup time,
    // never funds.
    write_address_cache(d, w, false);
    Ok(())
}

/// Is the address cache worth writing again, for `known` addresses, when the
/// last one written held `written`?
///
/// # The defect this closes (load tests of 0.6.6)
///
/// Each payment derives an address for its change, and each wrote the whole
/// cache again: 1.9 MB a payment, and most of its time, with 43,000
/// addresses. What the cache lacks is derived again from the seed at the next
/// start, up to the index `wallet.dat` holds, which is written before every
/// signature: no address can be missed, and the cost is that of the missing
/// ones, a sixteenth of the wallet at most. Only a crash leaves any: a clean
/// stop writes it whole.
fn address_cache_due(known: usize, written: usize) -> bool {
    known.saturating_sub(written) >= (written / 16).max(256)
}

/// How many addresses the cache this process last wrote or read holds, and
/// of which wallet: its folder and its fingerprint.
static CACHE_WRITTEN: std::sync::Mutex<Option<(PathBuf, [u8; 32], usize)>> =
    std::sync::Mutex::new(None);

/// Writes the address cache if it is due, or, `now`, if it lacks anything.
fn write_address_cache(d: &Path, w: &Wallet, now: bool) {
    let cache = AddressCache::new(addresses_path(d));
    let whose = dir_fingerprint(w);
    let mut written = CACHE_WRITTEN.lock().unwrap_or_else(|e| e.into_inner());
    let held = match &*written {
        Some((path, of, n)) if path == d && *of == whose && cache.exists() => Some(*n),
        _ => None,
    };
    let known = w.known_count();
    if held.is_some_and(|n| known <= n || !(now || address_cache_due(known, n))) {
        return;
    }
    *written = None;
    match cache.save(w.scheme(), &w.known_hashes(), &w.cache_key()) {
        Ok(()) => *written = Some((d.to_path_buf(), whose, known)),
        Err(e) => eprintln!("warning: address cache not written: {e}"),
    }
}

/// Passphrase kept for the lifetime of the process.
///
/// It is used to reopen the wallet **and** to seal it again after each
/// change. Asking for it twice per command would be an invitation to choose a
/// short passphrase.
///
/// # Why this is no longer a `OnceLock`
///
/// It used to be a `OnceLock`, and that held as long as the passphrase was
/// typed in a terminal: it arrived once, before everything else, and a wrong
/// passphrase ended the program. Once it is typed in a page — `setup.rs` —,
/// the user can make a mistake and try again. A `OnceLock` would have kept
/// the first value forever: the second attempt, even a correct one, would
/// have failed with the message of the first. The defect would have been
/// invisible in tests and permanent in use.
///
/// The outer value distinguishes "nobody has said anything yet" from "we know
/// there is no passphrase", which are not the same thing: the second allows
/// writing a plaintext wallet, the first does not.
static PASSPHRASE: std::sync::Mutex<Option<Option<Secret>>> = std::sync::Mutex::new(None);

/// The session's sealing key, and the SHA-256 of the passphrase it was
/// derived from. Argon2id runs once per session instead of at every write of
/// the wallet (twice per payment): see `q21_core::kdf::SealingKey`. A new
/// passphrase, a new key.
static SEALING_KEY: std::sync::Mutex<Option<([u8; 32], q21_core::kdf::SealingKey)>> =
    std::sync::Mutex::new(None);

/// Seals with the session key, deriving it on first use or when the
/// passphrase changed.
fn seal_for_session(passphrase: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let fingerprint = q21_core::sha256::sha256(passphrase);
    let mut g = SEALING_KEY.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().map(|(f, _)| f != &fingerprint).unwrap_or(true) {
        let key = q21_core::kdf::SealingKey::derive(passphrase, q21_core::kdf::DEFAULT_COST)
            .map_err(|e| e.to_string())?;
        *g = Some((fingerprint, key));
    }
    let (_, key) = g.as_ref().expect("set just above");
    q21_core::kdf::seal_with(key, plaintext).map_err(|e| e.to_string())
}

/// A string wiped on drop: the passphrase must not survive in the heap when
/// it is forgotten or replaced — nor the plaintext of the wallet, which
/// carries the seed.
///
/// # The defect this closes
///
/// `current_passphrase()` returned an ordinary `String`, cloned at every
/// wallet write and never wiped; the plaintext of the wallet, before sealing
/// and after unsealing, likewise lived in a bare `String`. The wiping promised
/// by the comments — "no seed, no passphrase, no derived key" — only covered
/// the seed. Everything that goes through this type is wiped when it goes out
/// of scope.
struct Secret(String);

impl Secret {
    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Clone for Secret {
    fn clone(&self) -> Self {
        Secret(self.0.clone())
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Safe: only zeros are written, which are valid UTF-8.
        q21_core::kdf::wipe(unsafe { self.0.as_bytes_mut() });
    }
}

/// Bytes wiped on drop: the wallet ready to be written, which is the seed
/// itself when there is no passphrase.
struct SecretBytes(Vec<u8>);

impl Drop for SecretBytes {
    fn drop(&mut self) {
        q21_core::kdf::wipe(&mut self.0);
    }
}

/// The kept passphrase, in a type that wipes itself on drop. Each call
/// returns a copy; the copy is wiped when the caller lets go of it.
fn current_passphrase() -> Option<Secret> {
    PASSPHRASE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|p| p.as_ref().cloned())
}

fn remember_passphrase(p: Option<String>) {
    *PASSPHRASE.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.map(Secret));
}

/// The launch token of the node's server, when a launcher has drawn one.
///
/// # Why it does not go through the arguments of `cmd_node`
///
/// The launcher (`wallet`, `explorer`) opens the browser on an address whose
/// fragment is this token, then calls `cmd_node` in the same process. It
/// could have passed it as a pseudo-argument, like the session token; but a
/// pseudo-argument one day becomes a real documented argument, and a launch
/// token that you can supply yourself on a command line makes no sense — it
/// exists precisely so that it never appears there. It therefore lives here,
/// set once before startup, read once when the server is set up. See
/// `q21_core::http::serve_with_launch_token`.
static NODE_LAUNCH_TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// A launch token: sixteen bytes from the generator, in hexadecimal.
///
/// It is valid only once and for ten minutes; sixteen bytes are enough for it
/// not to be guessed within that time, and it stays short in a terminal.
fn draw_launch_token() -> Result<String, String> {
    let raw: [u8; 16] =
        q21_core::rng::bytes().map_err(|_| "system random generator unavailable".to_string())?;
    Ok(raw.iter().map(|o| format!("{o:02x}")).collect())
}

/// Forgets the kept passphrase, without deciding that there is none.
///
/// Used only in the case where a passphrase turned out to be wrong: we go
/// back to the "nothing has been said" state, and not to the "there is no
/// passphrase" state, which would allow writing a seed in plaintext.
fn forget_passphrase() {
    *PASSPHRASE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Encodes the address book for the `labels=` line of the wallet (a
/// frozen key name).
///
/// The text goes out in hexadecimal, and that is not fussiness: the file
/// format is "one key, an equals sign, one value, per line", and a label is
/// typed by a human. A line break, a comma or an equals sign in
/// "Marie = bakery" would be enough to shift the reading of everything that
/// follows — that is, one day, the seed. Hexadecimal contains none of those
/// characters, by construction.
fn labels_to_text(e: &std::collections::HashMap<u32, String>) -> String {
    let mut v: Vec<(&u32, &String)> = e.iter().collect();
    // Sorted: two writes of the same wallet must produce the same file,
    // otherwise an incremental backup copies everything every time for
    // nothing.
    v.sort_by_key(|(i, _)| **i);
    v.iter()
        .map(|(i, t)| {
            let hex: String = t.as_bytes().iter().map(|o| format!("{o:02x}")).collect();
            format!("{i}:{hex}")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Reads back the `labels=` line.
///
/// A malformed entry is ignored **on its own**, without taking the others
/// with it: losing a name is annoying, losing the wallet is far worse. A
/// file written before the address book existed has no such line at all, and
/// simply yields an empty address book.
fn text_to_labels(value: &str) -> std::collections::HashMap<u32, String> {
    let mut m = std::collections::HashMap::new();
    for entry in value.split(',').filter(|s| !s.is_empty()) {
        let Some((i, hex)) = entry.split_once(':') else {
            continue;
        };
        let Ok(index) = i.parse::<u32>() else {
            continue;
        };
        let Some(bytes) = hex_to_bytes(hex) else {
            continue;
        };
        if let Ok(text) = String::from_utf8(bytes) {
            m.insert(index, text);
        }
    }
    m
}

/// Decodes a hexadecimal sequence. Returns `None` at the slightest anomaly.
///
/// Used for the address book labels. One half-byte too many, a character that
/// is not hexadecimal: that entry is given up rather than guessed. A lost
/// label is an inconvenience; a label guessed wrong is an address book that
/// can no longer be trusted.
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut v = Vec::with_capacity(s.len() / 2);
    let o = s.as_bytes();
    for p in o.chunks(2) {
        let pair = std::str::from_utf8(p).ok()?;
        v.push(u8::from_str_radix(pair, 16).ok()?);
    }
    Some(v)
}

fn read_wallet(d: &Path) -> Result<Wallet, String> {
    let raw = std::fs::read(wallet_path(d))
        .map_err(|_| "no wallet here. Run `q21 init` first.".to_string())?;
    // The directory that carries the wallet belongs to its owner, and to them
    // alone. A wider directory — earlier version, manual `mkdir` — is
    // tightened here, on the first pass; so is the file.
    check_own_dir(d)?;
    tighten_dir(d);
    tighten_file(&wallet_path(d));

    // --- The directory anchor, BEFORE believing the file.
    //
    // A non-sealed file in a directory that has known a sealed one is not the
    // wallet of this directory: it is a substitution, or a manipulation that
    // must be owned up to explicitly. We refuse before even deciding that
    // there is no passphrase — otherwise the next write would be made in
    // plaintext. See `Anchor`.
    let anchor = read_anchor(d).unwrap_or_default();
    let sealed = q21_core::kdf::is_sealed(&raw);
    if !sealed && anchor.sealed {
        return Err(format!(
            "this directory was protected by a passphrase; this file is not.\n             \
             The wallet.dat of {} is not the one this directory has known: it was\n             \
             replaced, or restored from a copy written without a passphrase. We refuse\n             \
             to open it rather than silently switch to plaintext.\n\n             \
             If this is intended — a wallet you moved here yourself —\n             \
             delete {} after checking that this file really is yours.",
            d.display(),
            anchor_path(d).display()
        ));
    }

    // A sealed wallet is recognized by its magic. We never guess: either the
    // file announces that it is encrypted, or it is not.
    let old_format = q21_core::kdf::is_legacy_format(&raw);
    // A sealed file below the default cost — 8 KiB and one pass, for example —
    // opens in a few microseconds: the passphrase is protected only by its
    // length. We say so, and reseal at the default once the passphrase is
    // verified, by the same path as the old format.
    let below_cost = sealed && q21_core::kdf::is_below_default_cost(&raw);
    // A wallet written by 0.3.x (sealed format 2, or the old key names) is
    // converted as soon as it is open, by the same path.
    let mut legacy_names = sealed && !q21_core::kdf::is_current_format(&raw);
    if below_cost && !old_format {
        let c = q21_core::kdf::stored_cost(&raw).unwrap_or(q21_core::kdf::DEFAULT_COST);
        eprintln!(
            "warning: this wallet is sealed with an Argon2id cost of {} KiB \
             and {} pass(es), below the default ({} KiB, {} passes): a short passphrase is \
             guessed quickly. It will be resealed at the default cost.",
            c.memory_kib,
            c.passes,
            q21_core::kdf::DEFAULT_COST.memory_kib,
            q21_core::kdf::DEFAULT_COST.passes
        );
    }
    // The plaintext carries the seed: it is wiped on return.
    let content: Secret = if sealed {
        let passphrase = match current_passphrase() {
            Some(p) => p,
            None => {
                let p = get_passphrase(None, true)?
                    .ok_or("this wallet is encrypted: a passphrase is required")?;
                remember_passphrase(Some(p));
                current_passphrase().ok_or("passphrase not kept")?
            }
        };
        let plaintext =
            q21_core::kdf::unseal(passphrase.as_bytes(), &raw).map_err(|e| e.to_string())?;
        Secret(String::from_utf8(plaintext).map_err(|_| "wallet unreadable after decryption")?)
    } else {
        remember_passphrase(None);
        Secret(String::from_utf8(raw).map_err(|_| "wallet unreadable")?)
    };

    let mut seed = None;
    let mut next_index = 0u32;
    let mut serial = 0u64;
    let mut consumed: Vec<u32> = Vec::new();
    let mut reserved: Vec<(u32, u64)> = Vec::new();
    let mut labels: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    let mut contacts = q21_core::contacts::ContactBook::default();
    let mut address_book = String::new();
    let mut name_txs = String::new();
    let mut backup_checked = false;
    let mut requested: Vec<u32> = Vec::new();
    let mut verified_up_to = 0u64;
    let mut network = Network::Regtest;
    // Absent from wallets written before ML-DSA arrived: we fall back to
    // Lamport, which is what they contained.
    let mut scheme = SchemeId::LamportOts;
    // A file written by 0.3.x carries other key names: they are read as their
    // 0.4 equivalents (`q21_core::legacy::wallet_key`), and the next write
    // converts the file.
    for line in content.as_str().lines() {
        let (key, value) = match line.split_once('=') {
            Some(p) => p,
            None => continue,
        };
        let name = q21_core::legacy::wallet_key(key);
        legacy_names |= name != key;
        match name {
            "seed" => seed = Wallet::seed_from_hex(value),
            "next_index" => next_index = value.parse().unwrap_or(0),
            "serial" => serial = value.parse().unwrap_or(0),
            "verified_up_to" => verified_up_to = value.parse().unwrap_or(0),
            "consumed" => {
                consumed = value
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| s.parse().ok())
                    .collect()
            }
            // Absent from earlier wallets: no reservation in progress, and the
            // indices of `consumed=` stay consumed, which is the cautious
            // reading. A malformed entry is ignored on its own.
            "reserved" => {
                reserved = value
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| {
                        let (i, h) = s.split_once(':')?;
                        Some((i.parse().ok()?, h.parse().ok()?))
                    })
                    .collect()
            }
            // Absent from wallets written before the address book: reading
            // them simply gives an empty address book, never an error. A
            // malformed entry is ignored on its own, without taking the others
            // with it — losing a name is annoying, losing the wallet is far
            // worse.
            "labels" => labels = text_to_labels(value),
            // Absent from wallets written before 0.5.0: an empty book. The
            // texts are in hexadecimal, as the labels are.
            "contacts" => contacts = q21_core::contacts::ContactBook::from_line(value),
            // Absent before 0.5.6: an empty "My contacts". Read once the
            // network is known, since each address is checked against it.
            "address_book" => address_book = value.to_string(),
            // Absent before 0.5.0, and only a label of the history.
            "name_txs" => name_txs = value.to_string(),
            // Absent from earlier wallets, and dropped by an earlier version:
            // the page then asks for the check once more.
            "backup_checked" => backup_checked = value == "1",
            // Absent from earlier wallets: their addresses all count as
            // derived by mining, which is only a display order.
            "requested" => {
                requested = value
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| s.parse().ok())
                    .collect()
            }
            // Key schemes only, as for an address: the policy value (5) names
            // no key, and no wallet derives from it.
            "scheme" => {
                scheme = value
                    .parse::<u8>()
                    .ok()
                    .and_then(SchemeId::from_u8)
                    .filter(|s| SchemeId::ALL.contains(s))
                    .ok_or_else(|| format!("wallet unreadable: unknown scheme ({value})"))?
            }
            // A wallet file that names a main network — written by hand, or
            // tampered with — is refused like `--network mainnet`, before
            // anything is opened: it went past every refusal and started a
            // mainnet node (campaign 14, T2-2). An unknown value is an
            // error, not regtest under another prefix.
            "network" => {
                network = match value {
                    "mainnet" => return Err(MAINNET_CLOSED.into()),
                    "testnet" => Network::Testnet,
                    "regtest" => Network::Regtest,
                    other => return Err(format!("wallet unreadable: unknown network ({other})")),
                }
            }
            _ => {}
        }
    }

    let seed = seed.ok_or("wallet unreadable: seed missing or malformed")?;

    // --- A seed other than the one this directory has known.
    //
    // The file is readable — it is sealed by the right passphrase, or in
    // plaintext in a directory that has never seen a sealed one — but it is
    // not *the* wallet of this directory. On an unattended miner, adopting it
    // would send the rewards elsewhere until someone compares an address. We
    // refuse, unless explicitly confirmed.
    if let Some(known) = anchor.seed {
        if !anchor_matches(&known, &Wallet::from_seed(seed, network))
            && !ACCEPT_OTHER_SEED.load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(format!(
                "this wallet.dat carries a seed other than the one the directory {} has known.\n             \
                 This is the signature of a replaced file: a backup of another wallet,\n             \
                 a shared folder, a substitution. Opened without a word, it would divert mining\n             \
                 and show someone else's balance.\n\n             \
                 If this replacement is intended, run again with --accept-other-seed: the\n             \
                 directory will then remember this seed instead.",
                d.display()
            ));
        }
    }

    // --- Replay of an earlier file.
    //
    // A `wallet.dat` put back from a backup moves `next_index` backwards and
    // erases the indices already used. With Lamport, signing again with an
    // already revealed key publishes the private key. We refuse, and say how
    // to get out of the situation — never a silent refusal on a wallet.
    let expected = known_serial(d);
    if serial < expected {
        return Err(format!(
            "this wallet carries serial number {serial}, whereas this\n             directory has already seen a more recent one ({expected}).\n             This is the signature of a restore from an old backup.\n             Reusing such a file would sign again with one-time keys\n             already used, which reveals their private key.\n\n             If this restore is intended and you know that no key\n             has been used since, delete {}.",
            serial_path(d).display()
        ));
    }

    let cache = AddressCache::new(addresses_path(d));
    let mut w = Wallet::from_seed_scheme(seed, network, scheme).map_err(|_| {
        format!(
            "this wallet uses {}, which this binary cannot handle.\n             This binary was built with `--no-default-features`: rebuild it with `cargo build --release` (ML-DSA is included by default).",
            scheme.name()
        )
    })?;
    // Recovers the addresses already handed out. The cache avoids deriving
    // every key again; it is probed again by the wallet before being adopted,
    // and any anomaly falls back to the full derivation.
    // A cache written by 0.3.x is authenticated under the legacy key; it is
    // rewritten under the current one at the next wallet write.
    //
    // It may hold fewer addresses than the wallet has: it is not written at
    // every payment (see `address_cache_due`). Those it holds are adopted,
    // the others derived.
    let held = match cache
        .load(scheme, &w.cache_key())
        .or_else(|e| cache.load(scheme, &w.legacy_cache_key()).map_err(|_| e))
    {
        Ok(h) => {
            let held = h.len().min(next_index as usize);
            if w.adopt_hashes(&h[..held]) {
                held as u32
            } else {
                0
            }
        }
        Err(e) => {
            if cache.exists() {
                eprintln!("warning: address cache ignored ({e})");
            }
            0
        }
    };
    w.mark_consumed(&consumed);
    w.load_reservations(&reserved);
    w.load_labels(labels);
    w.load_contacts(contacts);
    w.load_address_book(q21_core::address_book::AddressBook::from_line(
        &address_book,
        |a| {
            q21_core::address::Address::parse_on(a, network)
                .ok()
                .map(|a| a.to_string_bech32())
        },
    ));
    w.load_name_txs(&name_txs);
    w.set_backup_checked(backup_checked);
    w.load_requested(&requested);
    w.record_verification(verified_up_to);
    if held < next_index {
        w.derive_range(held, next_index);
        write_address_cache(d, &w, true);
    }
    // A file sealed by the old derivation (PBKDF2), or by Argon2id below the
    // default cost, is resealed right away at the default, with the passphrase
    // just verified: the content does not change, only the lock is replaced.
    // A failure does not prevent opening — the file stays as it was.
    if old_format || below_cost {
        match write_wallet(d, &w) {
            Ok(()) => println!("  Wallet resealed with the default protection (Argon2id)."),
            Err(e) => eprintln!("warning: wallet not resealed ({e})"),
        }
    } else if legacy_names {
        match write_wallet(d, &w) {
            Ok(()) => println!("  Wallet converted to the current file format."),
            Err(e) => eprintln!("warning: wallet not converted to the current file format ({e})"),
        }
    }
    Ok(w)
}

/// Prunes the block file if enough blocks have accumulated.
///
/// The policy and its proof are in [`q21_core::pruning`]; here, we only plug
/// it into the directory and report on it on screen. The snapshot height is
/// not passed: pruning reads it again itself from the `state.dat` file, seal
/// verified, and refuses if it does not cover the window — that is what
/// prevents a snapshot whose write failed from vouching for the removal of
/// block bodies.
fn prune_if_useful(
    datadir: &Path,
    network: Network,
    node: &q21_core::net::Node,
    archive: &q21_core::store::BlockArchive,
    last: &mut u64,
) {
    let headers = q21_core::store::HeaderStore::new(headers_path(datadir));
    let key = match q21_core::state::datadir_key(datadir) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("warning: no pruning ({e}) — the file is intact");
            return;
        }
    };
    let snapshot = StateStore::new_sealed(state_path(datadir), key);
    let policy = q21_core::pruning::DEFAULT_POLICY;
    let result = node.with_chain(|c| {
        q21_core::pruning::prune(c, archive, &headers, &snapshot, network, policy, last)
    });
    match result {
        Ok(Some(report)) if report.removed > 0 => println!(
            "  pruning: {} bodies removed, {} kept, {} MiB freed",
            report.removed,
            report.kept,
            report.bytes_freed / (1024 * 1024)
        ),
        Ok(_) => {}
        Err(e) => eprintln!("warning: no pruning ({e}) — the file is intact"),
    }
}

/// Completes the header store of a pruned node up to the snapshot that was
/// just written. See [`q21_core::pruning::complete_header_store`]: this is
/// what makes a damaged header in the block file, between two prunings, no
/// longer cost the snapshot.
///
/// Only if the store already exists: its presence marks an adopted or
/// pruned directory, and a full node that has not pruned yet must be able to
/// revalidate from its block bodies.
fn complete_store_if_pruned(datadir: &Path, node: &q21_core::net::Node, up_to: u64) {
    let headers = q21_core::store::HeaderStore::new(headers_path(datadir));
    if !headers.exists() {
        return;
    }
    let r = node.with_chain(|c| q21_core::pruning::complete_header_store(c, &headers, up_to));
    if let Err(e) = r {
        eprintln!("warning: header store not completed ({e})");
    }
}

/// Moves the files of a chain from another genesis into a subfolder.
///
/// Nothing is deleted. The wallet, its serial, its address cache and the
/// node key stay in place: those are the person's files, not the chain's.
fn set_aside_old_chain(datadir: &Path, seen_genesis: Hash256) -> Result<(), String> {
    let hex = seen_genesis.to_hex();
    let folder = datadir.join(format!(
        "{}{}",
        q21_core::legacy::OLD_CHAIN_PREFIX,
        &hex[..12]
    ));
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let to_move = [
        blocks_path(datadir),
        state_path(datadir),
        headers_path(datadir),
        index_path(datadir),
        peers_path(datadir),
        mempool_path(datadir),
        own_sends_path(datadir),
        own_sends_journal_path(datadir),
        adoption_path(datadir),
    ];
    let mut moved = 0;
    for f in to_move {
        if f.exists() {
            let name = f.file_name().ok_or("empty file name")?;
            std::fs::rename(&f, folder.join(name)).map_err(|e| {
                format!("cannot move {} into {}: {e}", f.display(), folder.display())
            })?;
            moved += 1;
        }
    }
    println!();
    println!("  The network has restarted from a new genesis.");
    println!(
        "  The {moved} file(s) of the old chain ({}...) have been moved to",
        &hex[..12]
    );
    println!("      {}", folder.display());
    println!("  Your wallet has not moved. The new chain is syncing");
    println!("  from the network; the old balance belonged to the old chain.");
    println!();
    Ok(())
}

fn state_path(d: &Path) -> PathBuf {
    d.join("state.dat")
}

/// Adoption record: what the node **took on trust**, and whether it has
/// verified it itself since.
///
/// # Why this file exists
///
/// A node that started from a snapshot has not validated the history before
/// the snapshot: it trusted a commitment. It is a deliberate tradeoff — it is
/// usable in minutes instead of days — but a node that trusted and a node that
/// verified are not the same thing, and nothing told them apart. The second
/// omission is the most serious: without a written trace, the trust granted
/// one day becomes invisible forever.
///
/// It is therefore recorded, and the node says so as long as it is not
/// verified.
fn adoption_path(d: &Path) -> PathBuf {
    d.join("adoption.txt")
}

struct AdoptionRecord {
    height: u64,
    tip: Hash256,
    commitment: Hash256,
    /// The commitment was recorded by 0.3.x under the old labels
    /// (`legacy_commitment=`): compare it with
    /// [`q21_core::legacy::legacy_state_commitment`].
    legacy_commitment: bool,
    revalidated: bool,
}

fn write_adoption_record(d: &Path, f: &AdoptionRecord) -> Result<(), String> {
    let text = format!(
        "height={}\ntip={}\n{}={}\nrevalidated={}\n",
        f.height,
        f.tip.to_hex(),
        if f.legacy_commitment {
            "legacy_commitment"
        } else {
            "commitment"
        },
        f.commitment.to_hex(),
        if f.revalidated { "yes" } else { "no" }
    );
    std::fs::write(adoption_path(d), text).map_err(|e| e.to_string())
}

fn read_adoption_record(d: &Path) -> Option<AdoptionRecord> {
    let text = std::fs::read_to_string(adoption_path(d)).ok()?;
    let field = |key: &str| -> Option<String> {
        text.lines()
            .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
    };
    let hash = |key: &str| -> Option<Hash256> {
        let v = field(key)?;
        let o = hex_to_bytes(&v)?;
        if o.len() != 32 {
            return None;
        }
        let mut t = [0u8; 32];
        t.copy_from_slice(&o);
        Some(Hash256(t))
    };
    let (commitment, legacy_commitment) = match hash("commitment=") {
        Some(e) => (e, false),
        None => (hash("legacy_commitment=")?, true),
    };
    Some(AdoptionRecord {
        height: field("height=")?.parse().ok()?,
        tip: hash("tip=")?,
        commitment,
        legacy_commitment,
        revalidated: field("revalidated=").as_deref() == Some("yes"),
    })
}

/// The warning a non-revalidated node must display — everywhere, as long as
/// it has not verified things itself.
fn warn_if_not_revalidated(datadir: &Path) {
    if let Some(f) = read_adoption_record(datadir) {
        if !f.revalidated {
            eprintln!(
                "  ! state adopted at height {} and NOT revalidated: the history before\n    \
                 this height was taken on trust, not verified. To verify it:\n    \
                 q21 --datadir <here> revalidate --blocks <blocks.dat of a full node>",
                f.height
            );
        }
    }
}

/// Header store. Its presence marks an **adopted** directory: a node that
/// started from a snapshot, and whose header chain cannot be rebuilt from the
/// block file — since it does not have the block bodies from before the
/// snapshot.
fn headers_path(d: &Path) -> PathBuf {
    d.join(q21_core::legacy::HEADERS_FILE)
}

fn addresses_path(d: &Path) -> PathBuf {
    d.join("addresses.dat")
}

/// The request a second launch leaves for the running wallet.
fn reopen_path(d: &Path) -> PathBuf {
    d.join("wallet.reopen")
}

/// The page a second launch opens again: the server that serves it, and its
/// path (`/welcome` while setup runs, `/wallet` once the node does).
type ReopenTarget = (std::sync::Arc<q21_core::http::ServerHandle>, &'static str);

/// Set by `start_reopen_watcher`, hence only in `wallet`.
static REOPEN: std::sync::OnceLock<std::sync::Mutex<Option<ReopenTarget>>> =
    std::sync::OnceLock::new();

/// Names the page a second launch must open again, or none for now.
fn reopen_target(target: Option<ReopenTarget>) {
    if let Some(slot) = REOPEN.get() {
        if let Ok(mut g) = slot.lock() {
            *g = target;
        }
    }
}

/// Watches for a second launch, from the start of `wallet` to its end.
///
/// Without a window, a wallet whose browser tab was closed keeps running out
/// of sight — on the passphrase screen, while the chain loads, or once open.
/// Launched again, it used to answer "another q21 is already using this data
/// directory", an error with nothing to act on. The second launch now leaves
/// a request file (see `ask_running_wallet_to_reopen`); this thread takes it
/// at once, so that the second launch knows it was heard, and opens the
/// current page with a new one-time launch token — as soon as there is a
/// page to open. The data directory belongs to its owner alone: nobody else
/// can leave the request.
fn start_reopen_watcher(datadir: &Path) {
    if REOPEN.set(std::sync::Mutex::new(None)).is_err() {
        return;
    }
    // A request already there is kept: a second launch may have come between
    // the folder lock and this point. At worst, the page opens once more.
    let request = reopen_path(datadir);
    let _ = std::thread::Builder::new()
        .name("wallet-reopen".into())
        .spawn(move || {
            let mut pending = false;
            loop {
                std::thread::sleep(std::time::Duration::from_millis(500));
                if request.exists() {
                    let _ = std::fs::remove_file(&request);
                    pending = true;
                }
                if !pending {
                    continue;
                }
                let target = REOPEN
                    .get()
                    .and_then(|slot| slot.lock().ok().and_then(|g| g.clone()));
                let Some((server, page)) = target else {
                    continue;
                };
                pending = false;
                let Ok(secret) = draw_launch_token() else {
                    continue;
                };
                if server.rearm_launch_token(secret.clone()) {
                    let url = format!("http://{}{page}#{secret}", server.addr);
                    match open_browser(&url) {
                        Ok(()) => println!("  launched again: the page is open once more"),
                        Err(e) => tell_user(&format!(
                            "The browser could not be opened ({e}).\n\n\
                             Open this address in your browser:\n{url}"
                        )),
                    }
                }
            }
        });
}

/// A message the user must see. Without a window (`Q21 Wallet.exe`,
/// `Q21 Wallet.app`), in a dialog box; otherwise in the window.
fn tell_user(text: &str) {
    eprintln!("  {}", text.replace('\n', "\n  "));
    if std::env::var_os("Q21_NO_WINDOW").is_some() {
        let text = text.to_string();
        // On its own thread: a dialog waits for a click, the wallet does not.
        std::thread::spawn(move || q21_core::dialog::alert(&text));
    }
}

/// Asks the wallet that holds `datadir` to open its page again, and says
/// whether it did: the request file is taken within a few seconds by a
/// running wallet, and stays where something else holds the folder (a node,
/// a wallet of an older version). Then it is removed, and the usual message
/// about the folder in use is given.
fn ask_running_wallet_to_reopen(datadir: &Path) -> bool {
    let request = reopen_path(datadir);
    if std::fs::write(&request, b"open the page again\n").is_err() {
        return false;
    }
    for _ in 0..30 {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if !request.exists() {
            return true;
        }
    }
    let _ = std::fs::remove_file(&request);
    false
}

fn onions_path(d: &Path) -> PathBuf {
    d.join("onions.dat")
}

fn peers_path(d: &Path) -> PathBuf {
    d.join("peers.dat")
}

/// Sleeps `seconds`, but wakes up every second to see whether shutdown has
/// been requested. Returns true if shutdown is requested. We never block long
/// on a `sleep`: a Ctrl-C must cut things short.
fn watched_sleep(seconds: u64) -> bool {
    for _ in 0..seconds {
        if q21_core::shutdown::requested() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    q21_core::shutdown::requested()
}

/// The thread that keeps the port open on the router.
///
/// It opens, announces the external address to peers, sleeps half the lease,
/// then renews — a cycle that survives a router that restarts, without ever
/// lingering if the program dies. At shutdown, it removes the mapping.
///
/// A failure never stops the node: it remains a client that connects out to
/// the network, exactly as before this version. It tries again later.
fn port_mapping_loop(
    port: u16,
    node: std::sync::Arc<q21_core::net::Node>,
    state: std::sync::Arc<std::sync::Mutex<String>>,
    mapping: std::sync::Arc<std::sync::Mutex<Option<q21_core::nat::PortMapping>>>,
) {
    while !q21_core::shutdown::requested() {
        match q21_core::nat::open_port(port) {
            Ok(o) => {
                // The interface gets a short code, not the sentence: it
                // translates the code, and it never shows the public address
                // (a screenshot of the Network tab must not reveal it). The
                // full text stays in this window, for diagnosis.
                if let Ok(mut e) = state.lock() {
                    *e = format!("open {}", o.method);
                }
                println!(
                    "  router port mapping: succeeded via {} — external address {}:{}",
                    o.method, o.external_address, o.external_port
                );
                // We announce our external address: it enters the peers'
                // address books, then spreads. The address was already
                // verified to be public by `nat::open_port`.
                node.announce_address(q21_core::wire::NetAddr {
                    ip: o.external_address.octets(),
                    port: o.external_port,
                    last_seen: unix_now(),
                });
                let lease = if o.lease_seconds == 0 {
                    q21_core::nat::LEASE_SECONDS
                } else {
                    o.lease_seconds
                };
                if let Ok(mut g) = mapping.lock() {
                    *g = Some(o);
                }
                // Renewal at half-life, never less than one minute.
                if watched_sleep((lease as u64 / 2).max(60)) {
                    break;
                }
            }
            Err(e) => {
                if let Ok(mut g) = state.lock() {
                    *g = "failed".to_string();
                }
                println!(
                    "  router port mapping impossible: {e}\n  \
                     This node remains a client: it connects out to the network, but is not \
                     reachable from outside. Nothing is broken."
                );
                // We try again in five minutes: a router can come back, or the
                // user can enable NAT-PMP in the meantime.
                if watched_sleep(300) {
                    break;
                }
            }
        }
    }
    // Shutdown: we remove the mapping. Without guarantee, and without
    // importance — a lease that is not renewed expires on its own.
    if let Ok(mut g) = mapping.lock() {
        if let Some(o) = g.take() {
            q21_core::nat::close_port(&o, port);
        }
    }
}

/// The "is this node reachable from outside" setting: see
/// [`q21_core::settings::reachable`].
fn read_reachable(d: &Path) -> bool {
    q21_core::settings::reachable(d)
}

/// Writes the "reachable" setting: see [`q21_core::settings::set_reachable`].
fn write_reachable(d: &Path, reachable: bool) -> Result<(), String> {
    q21_core::settings::set_reachable(d, reachable)
}

/// Writes a snapshot of the monetary state, if the chain is long enough.
///
/// Failure is never fatal: a missing snapshot costs a slow start, not a lost
/// chain.
fn write_snapshot(datadir: &Path, chain: &Chain) {
    if let Some(i) = chain.snapshot() {
        let _ = write_taken_snapshot(datadir, &i);
    }
}

/// Writes a snapshot already taken: encoding, sealing and writing happen
/// **outside the chain lock**. Only taking the snapshot — a copy of the UTXO
/// set and the replay of the undo records — needs the lock; the rest, which
/// costs the most as the state grows, only needs the copy.
///
/// Returns the error in addition to displaying it: the caller that prunes
/// afterwards must know that the snapshot **is not** on disk. A first version
/// returned nothing, and the snapshot loop recorded the height as written and
/// then pruned on that belief — the block bodies between the old snapshot and
/// the window disappeared, and the node went backwards at restart.
fn write_taken_snapshot(datadir: &Path, i: &q21_core::state::Snapshot) -> Result<(), String> {
    let key = q21_core::state::datadir_key(datadir).map_err(|e| e.to_string());
    let written = key.and_then(|k| {
        StateStore::new_sealed(state_path(datadir), k)
            .save(i)
            .map_err(|e| e.to_string())
    });
    if let Err(e) = &written {
        eprintln!("warning: snapshot not written: {e}");
    }
    written
}

/// Bounds of the node option `--block-memory`, in MiB. The lower one keeps
/// a few full blocks (and is above `Chain::MIN_BODY_BUDGET`), the upper one
/// is four times the 1 GiB that 0.6.4 kept.
const BLOCK_MEMORY_MIN_MIB: usize = 16;
const BLOCK_MEMORY_MAX_MIB: usize = 4096;

/// Reads the value of `--block-memory`: an integer number of MiB within
/// [`BLOCK_MEMORY_MIN_MIB`, `BLOCK_MEMORY_MAX_MIB`].
fn parse_block_memory(text: &str) -> Result<usize, String> {
    text.trim()
        .parse::<usize>()
        .ok()
        .filter(|m| (BLOCK_MEMORY_MIN_MIB..=BLOCK_MEMORY_MAX_MIB).contains(m))
        .ok_or_else(|| {
            format!(
                "--block-memory: a number of MiB from {BLOCK_MEMORY_MIN_MIB} to \
                 {BLOCK_MEMORY_MAX_MIB} (default {})",
                q21_core::consensus::BODY_BUDGET_BYTES / (1024 * 1024)
            )
        })
}

/// The phases of a start the RPC reports while the node is not ready (see
/// [`StartStatus`]), by index in [`START_PHASES`].
const START_OPENING_WALLET: usize = 0;
const START_READING_BLOCKS: usize = 1;
const START_CHECKING_BLOCKS: usize = 2;
const START_RESTORING_POOL: usize = 3;
const START_PHASES: [&str; 4] = [
    "opening the wallet",
    "reading the block file",
    "checking the last blocks",
    "restoring pending transactions",
];

/// How far a start is, for the RPC server that runs before the node is
/// ready. A start replays up to a whole window of blocks, signatures
/// included, then restores the saved pool: minutes on a busy machine with
/// full blocks, during which nothing answered at all, and a test script
/// killed a wallet that was only starting. The server now answers from the
/// first second, every call with an error that says what the start is doing
/// (see `q21_core::rpc::starting_answer`).
struct StartStatus {
    phase: std::sync::atomic::AtomicUsize,
    done: std::sync::atomic::AtomicU64,
    total: std::sync::atomic::AtomicU64,
}

impl StartStatus {
    fn new() -> StartStatus {
        StartStatus {
            phase: std::sync::atomic::AtomicUsize::new(START_OPENING_WALLET),
            done: std::sync::atomic::AtomicU64::new(0),
            total: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn set(&self, phase: usize, done: u64, total: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.phase.store(phase.min(START_PHASES.len() - 1), Relaxed);
        self.total.store(total, Relaxed);
        self.done.store(done.min(total), Relaxed);
    }

    /// The answer to an RPC call while the node starts: HTTP 503, ask again
    /// in two seconds, and a JSON-RPC error per call.
    fn answer(&self, body: &str) -> q21_core::http::Response {
        use std::sync::atomic::Ordering::Relaxed;
        let phase = START_PHASES[self.phase.load(Relaxed).min(START_PHASES.len() - 1)];
        let total = self.total.load(Relaxed);
        let done = self.done.load(Relaxed).min(total);
        let mut r = q21_core::http::Response::json(q21_core::rpc::starting_answer(
            body, phase, done, total,
        ))
        .retry_after(2);
        r.status = 503;
        r
    }
}

fn load_state(datadir: &Path) -> Result<DiskState, String> {
    load_state_with(datadir, None)
}

/// Can this binary verify everything this network can carry?
///
/// A binary built with `--no-default-features` does not have ML-DSA. Faced
/// with a chain that carries it, it would not say "I cannot verify": it would
/// say "this block is invalid" — for every block, hence for every peer, which
/// it would ban at the second one; and when replaying its own directory, it
/// would cut the archive as corrupted. Software that is not equipped to judge
/// must refuse to judge, not condemn.
///
/// On regtest, we warn without refusing: it is a local test bed, and that is
/// where Lamport is tested without ML-DSA.
fn scheme_guard(network: Network) -> Result<(), String> {
    let available = SchemeId::MlDsa87.is_available() && SchemeId::MlDsa65.is_available();
    scheme_guard_with(network, available).map(|warning| {
        if let Some(a) = warning {
            eprintln!("warning: {a}");
        }
    })
}

/// The judgment of [`scheme_guard`], separated from compilation so it can be
/// tested: `Ok(None)` starts, `Ok(Some(_))` starts with a warning, `Err`
/// refuses.
fn scheme_guard_with(network: Network, mldsa_available: bool) -> Result<Option<String>, String> {
    if mldsa_available {
        return Ok(None);
    }
    let explanation = "this binary was built without ML-DSA (`--no-default-features`): \
         it cannot verify the signatures this network carries. It could neither \
         follow the chain, nor reopen a directory that already contains some.";
    match network {
        Network::Regtest => Ok(Some(format!(
            "{explanation}\n               Regtest is tolerated: only Lamport \
             keys will work on it."
        ))),
        _ => Err(format!(
            "{explanation}\n\n                   Rebuild it:   cargo build --release   (ML-DSA \
             is included by default)\n                   or install the signed release \
             (see SIGNING.md)."
        )),
    }
}

/// Loads the state of the directory.
///
/// `forced_network` serves the wallet-less node: it is then the only source
/// of the answer to "which chain does this directory contain". With a wallet,
/// the answer comes from it, and a disagreement is an error — not something
/// settled silently.
fn load_state_with(datadir: &Path, forced_network: Option<Network>) -> Result<DiskState, String> {
    load_state_reporting(datadir, forced_network, None)
}

/// [`load_state_with`], telling `status` what it is doing (see
/// [`StartStatus`]).
fn load_state_reporting(
    datadir: &Path,
    forced_network: Option<Network>,
    status: Option<&StartStatus>,
) -> Result<DiskState, String> {
    let timing = std::env::var("Q21_TIMING").is_ok();
    let report = |phase: usize, done: u64, total: u64| {
        if let Some(s) = status {
            s.set(phase, done, total);
        }
    };
    report(START_OPENING_WALLET, 0, 0);
    let t0 = std::time::Instant::now();
    // Every data directory, a wallet in it or not: a node's alone kept the
    // 0755 of a `sudo mkdir` or of an earlier version (campaign 10, round 2).
    if datadir.is_dir() {
        check_own_dir(datadir)?;
        tighten_dir(datadir);
    }

    let has_wallet = wallet_path(datadir).exists();
    let (mut wallet, wallet_less) = if has_wallet {
        (read_wallet(datadir)?, false)
    } else {
        match forced_network {
            Some(n) => {
                // Shell: never written, never handed out. Its seed keeps
                // nothing, and mining is refused further up precisely so that
                // no coin lands on a key that will die with the process.
                (Wallet::from_seed([0u8; 32], n), true)
            }
            None => {
                return Err(
                    "no wallet here.\n\n                       To create one:        q21 init testnet\n                       For a wallet-less node: q21 node --network testnet"
                        .into(),
                )
            }
        }
    };
    if timing {
        eprintln!("[timing] wallet {:.2} s", t0.elapsed().as_secs_f64());
    }
    report(START_READING_BLOCKS, 0, 0);
    let network = wallet.network();
    if let Some(n) = forced_network {
        if n != network {
            return Err(format!(
                "this directory contains a {network:?} chain, and you are asking for {n:?}.\n                   Use another directory: q21 --datadir <other> node --network {}",
                network_name(n)
            ));
        }
    }
    // Before touching any block file: can this binary verify what this
    // network carries? A replay that cannot verify would cut the archive as
    // corrupted.
    scheme_guard(network)?;

    // 1. Header scan: a sequential read, no block body decoded.
    //
    // A directory without a block file is not an error when we know which
    // network it is: the genesis is deterministic, so anyone can write it
    // themselves. This is what allows someone to join the network without
    // receiving a file from anybody — and therefore without having to trust
    // anybody for the root of the chain. The network is known here in every
    // case: from the wallet, or from the option.

    // --- A chain from another genesis: the network has restarted from zero.
    //
    // The test network changes its genesis at every rule change. The block
    // file found here then belongs to the old chain: we do not delete it, we
    // move it, with everything that depended on it, into a subfolder named
    // after its genesis. The wallet — seed, indices, address book — is not
    // touched; only its verification counter is reset to zero, since the
    // heights of the old chain no longer designate anything.
    if blocks_path(datadir).exists() {
        if let Err(q21_core::store::StoreError::ForeignGenesis { seen: seen_id, .. }) =
            BlockArchive::open(blocks_path(datadir), network)
        {
            set_aside_old_chain(datadir, seen_id)?;
            wallet.forget_verification();
            if !wallet_less {
                write_wallet(datadir, &wallet)?;
            }
        }
    }
    if !blocks_path(datadir).exists() {
        create_private_dir(datadir)?;
        let genesis = genesis_block(network);
        q21_core::store::BlockStore::new(blocks_path(datadir))
            .append(&genesis)
            .map_err(|e| e.to_string())?;
        println!("  genesis written: {}", genesis.header.block_id());
    }

    let (archive, headers_only, issue) =
        BlockArchive::open(blocks_path(datadir), network).map_err(|e| e.to_string())?;
    if headers_only.is_empty() {
        return Err(
            "the block file contains no readable block, not even the genesis: \
             this is the only loss that prevents starting. First put the wallet \
             somewhere safe (wallet.dat, wallet.seq, addresses.dat). Then, either move \
             blocks.dat, state.dat and headers.dat out of the directory — the genesis will be \
             rewritten and the network will supply the chain again —, or resync into an empty directory."
                .into(),
        );
    }
    if let Some(s) = issue {
        eprintln!("warning: {s}");
    }
    if timing {
        eprintln!("[timing] header scan {:.2} s", t0.elapsed().as_secs_f64());
    }
    let archive = std::sync::Arc::new(archive);

    // 2. The chain, rebuilt from what the disk allows: header store of an
    // adopted or pruned directory, snapshot and replay, or revalidation from
    // genesis. The path is in the library — `q21_core::pruning::resume_chain`
    // — so that it can be tested; its rule is that a local corruption costs
    // network traffic, never a refusal to start, as long as the genesis can be
    // read back.
    //
    // The directory seal: a snapshot from elsewhere will not be adopted.
    let key = q21_core::state::datadir_key(datadir).map_err(|e| e.to_string())?;
    let state = StateStore::new_sealed(state_path(datadir), key);
    let store = q21_core::store::HeaderStore::new(headers_path(datadir));
    // The tip this node stopped on wins a tie of equal work: see
    // `Chain::block_tree_from`.
    let last_tip = read_last_tip(datadir, network);
    report(START_CHECKING_BLOCKS, 0, 0);
    let mut chain = q21_core::pruning::resume_chain_reporting(
        network,
        &archive,
        headers_only,
        &store,
        &state,
        last_tip,
        &|done, total| report(START_CHECKING_BLOCKS, done, total),
    )?;

    if timing {
        eprintln!("[timing] chain ready {:.2} s", t0.elapsed().as_secs_f64());
    }
    chain.set_body_source(archive.clone());
    apply_finality_record(datadir, &chain);
    chain.note_start(unix_now());

    // --- A restore finds its addresses again, or it restores nothing.
    //
    // A wallet only recognizes the addresses it has derived. Restored from its
    // backup code, it has derived none: it therefore displayed a balance of
    // **zero** on a chain that held its funds, and the promise "this code is
    // enough to recover everything" was false. The test that showed it takes
    // three commands: create, mine, restore elsewhere.
    //
    // We apply the gap rule: derive in windows of two hundred indices as long
    // as something is found, stop when a whole window finds nothing.
    //
    // The trigger does not look at the number of derived addresses — it looks
    // at what the wallet RECOGNIZES. The old test `next_index <= 1` believed
    // it meant "freshly restored"; it does not. The home page draws an address
    // on opening, a click on "New address" draws another, and from the second
    // index on discovery no longer triggered. A holder restored, opened, and
    // saw zero on a chain that held their funds — the very defect this
    // function was meant to close stayed wide open as soon as the wallet was
    // touched.
    //
    // The right signal is simple: if the wallet sees NONE of its funds on a
    // chain that holds some, it must search. Once its addresses are found
    // again, it sees them, and discovery no longer triggers again — without
    // depending on a counter that the slightest action makes lie.
    let to_discover = !wallet_less
        && chain.height() > 0
        && !chain.utxo.is_empty()
        && !wallet.sees_funds(&chain.utxo);
    if to_discover {
        let before = wallet.next_index();
        let found = {
            let u = &chain.utxo;
            wallet.discover(|h| u.knows(h))
        };
        if found > 0 {
            println!(
                "  restore: {found} output(s) found on the chain, \n               {} address(es) derived again",
                wallet.next_index().saturating_sub(before)
            );
            // New addresses for this file: the one-time key scan, further
            // down, must cover them.
            if wallet.scheme().is_one_time() {
                wallet.forget_verification();
            }
            let _ = write_wallet(datadir, &wallet);
        }
    }

    // --- Catching up: what was handed out after the last write.
    //
    // See `Wallet::catch_up`. It is not enough to search when nothing is
    // seen; we must also search **beyond** what we believe we handed out,
    // because a hard shutdown during mining leaves the file behind the chain.
    if !wallet_less && !chain.utxo.is_empty() {
        let before = wallet.next_index();
        let caught_up = {
            let u = &chain.utxo;
            wallet.catch_up(|h| u.knows(h))
        };
        if caught_up > 0 {
            println!(
                "  catch-up: {caught_up} output(s) found beyond the recorded \n               addresses, {} address(es) recognized",
                wallet.next_index().saturating_sub(before)
            );
            if wallet.scheme().is_one_time() {
                wallet.forget_verification();
            }
            let _ = write_wallet(datadir, &wallet);
        }
    }

    // --- One-time keys: the chain has the last word.
    //
    // A wallet file can be replaced by an earlier version; the chain cannot.
    // If this wallet announces handed-out addresses but no consumed key, the
    // state is suspect — restore from a backup code, old backup, lost file.
    // On a one-time scheme, starting again from a clean slate amounts to
    // publishing a private key at the first payment.
    //
    // We then scan the chain to find the signatures already issued. It is
    // costly, and that is exactly why it is not done at every start — only
    // when the slate is clean while it should not be.
    //
    // This scan comes **after** discovery and catch-up: it marks as consumed
    // only indices the wallet knows, and it is discovery that teaches it
    // those. In the reverse order, a recovered address that had already
    // signed once could sign again.
    if wallet.scheme().is_one_time()
        && wallet.next_index() > 0
        && wallet.verified_up_to() < chain.height()
    {
        eprintln!(
            "checking one-time keys: no known consumption \n             for {} handed-out address(es). Scanning the chain...",
            wallet.next_index()
        );
        let (found, checked) = startup_one_time_scan(&mut wallet, chain.height(), |h| {
            chain.active_at(h).and_then(|id| archive.read(&id))
        });
        if checked < chain.height() {
            eprintln!(
                "             this node does not hold block {} (started from a snapshot, or \n             \
                 pruned): the keys are checked up to block {checked} only, and this wallet \n             \
                 sends nothing until the rest is checked. Open it once on a node that holds \n             \
                 the whole chain.",
                checked + 1
            );
        }
        if found > 0 {
            eprintln!(
                "             {found} already used key(s) found in the chain: \n             they will not be used again."
            );
        } else {
            eprintln!("             no signature from this wallet in the chain.");
        }
        // The scan is recorded (inside `startup_one_time_scan`): it will only
        // start again from there. Without this, a wallet that never spends
        // reread the whole chain at every command — a cost that grows with
        // the height, paid for nothing.
        if !wallet_less {
            let _ = write_wallet(datadir, &wallet);
        }
    }

    // --- Reservations left by a shutdown between reservation and broadcast.
    //
    // A reserved index carries the coin being spent. If the process died
    // before broadcasting, the chain will never carry the signature: once the
    // delay has passed, the index becomes free again. See
    // `Wallet::recheck_reservations`.
    if !wallet_less && reexamine_reservations(&mut wallet, &chain, &archive) {
        let _ = write_wallet(datadir, &wallet);
    }

    Ok(DiskState {
        chain,
        wallet,
        archive,
        datadir: datadir.to_path_buf(),
        wallet_less,
        last_tip: last_tip.map(|t| t.id),
    })
}

/// Reexamines the wallet's reservations in the light of the chain, and says
/// what changed. Returns `true` if the wallet must be written again.
fn reexamine_reservations(wallet: &mut Wallet, chain: &Chain, archive: &BlockArchive) -> bool {
    if wallet.reserved_indices().is_empty() {
        return false;
    }
    let (confirmed, freed) = wallet.recheck_reservations(chain.height(), |h| {
        chain.active_at(h).and_then(|id| archive.read(&id))
    });
    if confirmed > 0 {
        println!("  {confirmed} reservation(s) confirmed by the chain: key(s) used.");
    }
    if freed > 0 {
        println!(
            "  {freed} reservation(s) released: no signature in the chain after \
             {} blocks, the coin is spendable again.",
            Wallet::RESERVATION_TIMEOUT
        );
    }
    confirmed + freed > 0
}

/// Address discovery as the node loop does it, followed by the one-time key
/// scan.
///
/// # The defect this closes
///
/// The spend scan only existed at load time. On a new machine, the order is
/// reversed — you restore, *then* the chain arrives — and discovery happened
/// here, in the loop, without rereading a single block. Until the next
/// restart, a Lamport key already revealed in a block was announced as
/// spendable, and the wallet signed a second time: both preimages of every
/// bit became public.
///
/// After a successful discovery on a one-time scheme, the chain is reread
/// from genesis **before** any write: the recovered addresses are new for
/// this file, and the earlier verification did not cover them. Returns the
/// number of recovered outputs.
///
/// With the address index, an address counts as used when it ever appeared
/// in the chain, not only while it still holds a coin. See [`address_used`].
fn discover_in_loop(w: &mut Wallet, c: &Chain, history: Option<&q21_core::index::Index>) -> usize {
    let found = {
        let u = &c.utxo;
        if u.is_empty() {
            return 0;
        }
        w.discover(|e| address_used(e, c, history))
    };
    rescan_one_time_keys(w, c, found);
    found
}

/// Has this address been used? It holds a coin today, or - when the address
/// index is there - it appears anywhere in the chain.
///
/// # The defect this closes
///
/// Discovery used to ask the first question only. A restore that received a
/// long chain at once, from a wallet that had emptied its first two hundred
/// addresses, found nothing in the first window and stopped: balance and
/// history incomplete, with nothing on screen to say so. The gap rule of
/// deterministic wallets is about **used** addresses, and a spent address
/// was used.
fn address_used(h: &Hash256, c: &Chain, history: Option<&q21_core::index::Index>) -> bool {
    c.utxo.knows(h) || history.is_some_and(|i| !i.positions(h).is_empty())
}

/// Addresses handed out beyond the recorded index, found again through their
/// history. Same rule as at load time (`Wallet::catch_up`), with the index's
/// answer, which the load-time pass does not have yet.
fn catch_up_in_loop(w: &mut Wallet, c: &Chain, history: &q21_core::index::Index) -> usize {
    if c.utxo.is_empty() {
        return 0;
    }
    let found = w.catch_up(|e| address_used(e, c, Some(history)));
    rescan_one_time_keys(w, c, found);
    found
}

/// After recovering addresses on a one-time scheme, the chain is reread
/// before any write: see `discover_in_loop`.
fn rescan_one_time_keys(w: &mut Wallet, c: &Chain, found: usize) {
    if found > 0 && w.scheme().is_one_time() {
        w.forget_verification();
        let marked = w.scan_chain(c.height(), |h| c.block_at(h));
        if marked > 0 {
            println!(
                "  {marked} already used one-time key(s) found in the \
                 chain: they will not be used again."
            );
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parses an amount in Q21 without ever going through a float.
fn parse_amount(s: &str) -> Result<Amount, String> {
    let (whole, frac) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if frac.len() > DECIMALS as usize {
        return Err(format!("at most {DECIMALS} decimals"));
    }
    // Digits only, as the page and the RPC read an amount: `u64::from_str`
    // also takes a sign, and "1.+5" read as 1.05 (C6-2).
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid amount: {s}"));
    }
    let e: u64 = whole.parse().map_err(|_| format!("invalid amount: {s}"))?;
    let mut f: u64 = 0;
    if !frac.is_empty() {
        f = frac
            .parse()
            .map_err(|_| format!("invalid decimal part: {frac}"))?;
        for _ in frac.len()..DECIMALS as usize {
            f *= 10;
        }
    }
    e.checked_mul(UNITS_PER_COIN)
        .and_then(|v| v.checked_add(f))
        .map(Amount::from_units)
        .ok_or_else(|| "amount out of range".into())
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// Translates the name of a scheme given on the command line.
///
/// Explicitly refuses what is not compiled in: better to fail here than to
/// derive addresses this binary will never be able to spend.
fn scheme_from_name(name: &str) -> Result<SchemeId, String> {
    let s = match name {
        "lamport" => SchemeId::LamportOts,
        "mldsa65" => SchemeId::MlDsa65,
        "mldsa87" => SchemeId::MlDsa87,
        other => {
            return Err(format!(
                "unknown scheme: {other}\n  expected: lamport, mldsa65, mldsa87"
            ))
        }
    };
    if !s.is_available() {
        return Err(format!(
            "{} is not compiled into this binary.\n  This binary was built with `--no-default-features`: rebuild it with `cargo build --release` (ML-DSA is included by default).",
            s.name()
        ));
    }
    Ok(s)
}

/// Does this string look like a backup code?
///
/// The human-readable prefix of the code is `q21seed`, preceded by a network
/// letter, followed by the Bech32 separator `1`. That is what we refuse to
/// see on a command line.
fn looks_like_backup_code(s: &str) -> bool {
    s.to_ascii_lowercase().contains("q21seed1")
}

/// Restores a wallet from its backup code.
///
/// The counterpart of the Bech32m code: a code that cannot be replayed is
/// useless. The chain will resync from the network; only the keys are
/// restored here.
///
/// # The defect this closes
///
/// `q21 restore <code>` received the seed — since the code *is* the seed —
/// as a process argument. It went into the terminal history
/// (`~/.bash_history`, in plaintext, often backed up), into
/// `/proc/<pid>/cmdline` readable by any account on the machine for the whole
/// run, into `ps`, into the audit logs, and on Windows into event 4688. This
/// is not a single-run secret: it is the entire wallet, permanently.
///
/// The code is therefore no longer accepted as an argument. It is read at the
/// terminal without echo, or from a file only you can read
/// (`--backup-code-file`, with the same permission check as
/// `--passphrase-file`). An argument that looks like a code is refused with
/// an explanation of why and what to do — it is already in the history, the
/// user might as well know.
fn cmd_restore(
    datadir: &Path,
    arguments: &[String],
    code_file: Option<&str>,
    passphrase_file: Option<&str>,
) -> Result<(), String> {
    if arguments.iter().any(|a| looks_like_backup_code(a)) {
        // The code is not repeated here, not even in part: the error may end
        // up in a log, and there is already enough of it in the history.
        return Err(
            "the backup code must not be given as an argument.\n\n             \
             A command argument is written to the terminal history, readable\n             \
             by any account on this machine in /proc/<pid>/cmdline for the whole\n             \
             run, and recorded by the audit logs. Yet this code IS the\n             \
             seed: whoever reads it holds the funds, with no time limit.\n\n             \
             This code is probably already in your terminal history:\n             \
             erase it (`history -d`, or the history file), then:\n\n                 \
             q21 restore [network] [scheme]\n                     \
             (the code is asked for at the terminal, without echo)\n\n                 \
             q21 --backup-code-file <file> restore [network] [scheme]\n                     \
             (a file only you can read: chmod 600, deleted afterwards)"
                .to_string(),
        );
    }
    let network = arguments.first().map(|s| s.as_str());
    let scheme = arguments.get(1).map(|s| s.as_str());
    let chosen_network = match network.unwrap_or("regtest") {
        "regtest" => Network::Regtest,
        "testnet" => Network::Testnet,
        other => return Err(format!("unknown network: {other}")),
    };
    let code = match code_file {
        Some(path) => Secret(read_secret_from_file(path, "backup code")?),
        None => {
            if !q21_core::prompt::is_interactive() {
                return Err(
                    "no terminal to ask for the backup code.\n\n                   \
                     Without a terminal, provide it in a file only you can read:\n\n                       \
                     q21 --backup-code-file <file> restore [network] [scheme]\n                           \
                     (chmod 600 on the file, and delete it afterwards)\n\n                   \
                     Never as an argument: it would stay in the terminal history."
                        .to_string(),
                );
            }
            // Said where the code is typed (campaign 14, B4-4).
            eprintln!(
                "  Nobody else ever needs your backup code: anyone who asks for it, \
                 even to help you, is trying to take your funds."
            );
            let (typed, masked) =
                q21_core::prompt::read_passphrase("Backup code: ").map_err(|e| e.to_string())?;
            if !masked {
                eprintln!("  warning: terminal echo could not be turned off.");
            }
            if typed.trim().is_empty() {
                return Err("no backup code entered".to_string());
            }
            Secret(typed)
        }
    };
    let seed = Wallet::seed_from_backup(code.as_str(), chosen_network)
        .map_err(|e| backup_code_refusal(e, chosen_network))?;
    cmd_init_with(datadir, network, scheme, passphrase_file, Some(seed))
}

/// Why a backup code does not restore, in the words the holder reads (the
/// command line and the first-run screen alike).
///
/// An unreadable code is only said to be not right. Until 0.6.2 a single
/// slip was located — its group, the character typed and the one that fit:
/// part of the secret written on screen or in a log, and help for whoever
/// holds an almost complete code. The holder checks the whole code against
/// the sheet instead.
fn backup_code_refusal(e: q21_core::wallet::WalletError, network: Network) -> String {
    match e {
        q21_core::wallet::WalletError::BackupForOtherNetwork => {
            "this backup code belongs to another network".to_string()
        }
        q21_core::wallet::WalletError::BackupIsAnAddress => {
            address_instead_of_code_message(network)
        }
        _ => "this backup code is not right".to_string(),
    }
}

/// `q21 diagnostic` — why this node does not connect.
///
/// # What it repairs
///
/// A wallet that cannot reach the network displays "waiting for a
/// computer". That is true and useless: the cause can be a name that does not
/// resolve, a port closed by a firewall, an entry point that is down, an
/// entry point that is full, or two different chains. Five failures, a single
/// message — and nobody, not even the person who wrote the program, can tell
/// them apart without a tool.
///
/// This command runs the four tests in order, on each bootstrap address, and
/// names the one that fails:
///
/// 1. is the bootstrap file there, and what does it contain;
/// 2. does the name resolve to addresses;
/// 3. does the port accept a TCP connection;
/// 4. does the Q21 handshake succeed — same network, same genesis.
///
/// It does not take the data directory lock: we diagnose while the wallet is
/// running, that is the whole point.
fn cmd_diagnostic(datadir: &Path, args: &[String]) -> Result<(), String> {
    use std::io::Write;
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    let network = match args.iter().position(|a| a == "--network") {
        Some(i) => network_from_name(args.get(i + 1).map(|s| s.as_str()).unwrap_or(""))?,
        None => Network::Testnet,
    };

    println!("Q21 diagnostic");
    println!();
    println!("  network          {}", network_name(network));
    let genesis = q21_core::chain::genesis_block(network);
    println!("  computed genesis {}", genesis.header.block_id());
    println!("  directory        {}", datadir.display());
    println!();

    // --- 1. The bootstrap addresses, and where they come from.
    let file = datadir.join(q21_core::bootstrap::FILE_NAME);
    let in_file = q21_core::bootstrap::bootstrap_from_datadir(datadir);
    let built_in: Vec<String> = q21_core::bootstrap::builtin_bootstrap(network)
        .iter()
        .map(|s| s.to_string())
        .collect();

    if file.exists() {
        println!("  {}: {} address(es)", file.display(), in_file.len());
    } else {
        println!("  {}: MISSING", file.display());
    }
    if !built_in.is_empty() {
        println!("  built into the binary: {}", built_in.len());
    }

    let next_to_program = q21_core::bootstrap::bootstrap_next_to_program();
    match std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.join(q21_core::bootstrap::FILE_NAME)))
    {
        Some(c) if c.exists() => {
            println!("  {}: {} address(es)", c.display(), next_to_program.len())
        }
        Some(c) => match q21_core::bootstrap::legacy_bootstrap_next_to_program() {
            Some(old) => println!(
                "  {}: MISSING, the 0.3.x file {} is read instead: {} address(es)",
                c.display(),
                old.display(),
                next_to_program.len()
            ),
            None => println!("  {}: MISSING", c.display()),
        },
        None => {}
    }

    let mut targets = in_file;
    targets.extend(next_to_program);
    targets.extend(built_in);
    targets.sort();
    targets.dedup();

    if targets.is_empty() {
        println!();
        println!("  VERDICT: no bootstrap address. This node will not look for anyone.");
        println!();
        println!("  Create {} and write one line into it:", file.display());
        println!("      bootstrap.q21.dev:21121");
        return Ok(());
    }

    // --- A throwaway in-memory node, with the genesis of this network. It is
    //     the one that will do the real handshakes: a protocol is not tested
    //     by reimplementing it on the side, it is tested with its own code.
    let chain = q21_core::chain::Chain::new(network, genesis);
    let node = std::sync::Arc::new(q21_core::net::Node::new(network, chain));

    let mut one_works = false;
    for target in &targets {
        println!();
        println!("  --- {target}");

        // An onion address is reached through Tor only; the diagnostic
        // connects directly, on purpose, and does not hand it to the system
        // resolver either.
        if is_onion_target(target) {
            println!("      onion        reachable through Tor only — not tested here");
            continue;
        }

        // --- 2. Resolution.
        let addresses = match q21_core::bootstrap::resolve(target, network) {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => {
                println!("      name         NO ADDRESS — the name yields nothing");
                continue;
            }
            Err(e) => {
                println!("      name         UNRESOLVED: {e}");
                println!("      -> check the spelling, and your internet access");
                continue;
            }
        };
        println!(
            "      name         resolved: {}",
            addresses
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );

        for sa in &addresses {
            // --- 3. Does the port answer?
            let t0 = Instant::now();
            match TcpStream::connect_timeout(sa, Duration::from_secs(5)) {
                Ok(f) => {
                    println!("      port {sa}  OPEN in {} ms", t0.elapsed().as_millis());
                    drop(f);
                }
                Err(e) => {
                    println!("      port {sa}  CLOSED: {e}");
                    println!("      -> entry point down, or a firewall between you and it");
                    continue;
                }
            }

            // --- 4. The Q21 handshake.
            if node.is_connected_to(*sa) {
                continue;
            }
            node.note_entry_point(*sa);
            if node.connect(*sa).is_err() {
                println!("      handshake    REFUSED at opening");
                continue;
            }
            let before = node.peer_count_established();
            let mut done = false;
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(8) {
                if node.peer_count_established() > before {
                    done = true;
                    break;
                }
                if node.refusal_from(*sa).is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if done {
                println!(
                    "      handshake    DONE — the peer announces height {}",
                    node.max_announced_height()
                );
                // The handshake does not carry the genesis: two nodes on
                // different chains complete it, then part ways at the header
                // exchange. We therefore look at whether the link HOLDS,
                // instead of announcing a chain identity we have not verified.
                // What this command knows, it says; what it does not know, it
                // does not make up.
                let t = Instant::now();
                while t.elapsed() < Duration::from_secs(6) {
                    if node.peer_count_established() <= before {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                if node.peer_count_established() > before {
                    println!("      link         HELD — the peer keeps us");
                    one_works = true;
                } else {
                    println!("      link         BROKEN right after the handshake");
                    println!("      -> different chains, most often: compare");
                    println!(
                        "         `q21 genesis {}` with the value published by the operator",
                        network_name(network)
                    );
                }
            } else if let Some(why) = node
                .refusal_from(*sa)
                .and_then(q21_core::net::refusal_explanation)
            {
                // The entry point said why (0.6.3 and later).
                println!("      handshake    REFUSED by the entry point: {why}");
                if node.refusal_from(*sa) == Some(q21_core::net::REFUSED_GROUP_FULL) {
                    println!(
                        "      -> it counts every node behind the same home connection: stop \
                         one of the others, then try again"
                    );
                }
            } else {
                println!("      handshake    FAILED — the port answers but the peer turns us away");
                println!(
                    "      -> entry point full, or a different network; or too many nodes from \
                     your network already connected to it (at most {} per home connection: an \
                     entry point before 0.6.3 does not say so)",
                    q21_core::net::INBOUND_PER_GROUP
                );
            }
            let _ = std::io::stdout().flush();
        }
    }

    println!();
    if one_works {
        println!("  VERDICT: at least one entry point answers and keeps the link.");
        println!();
        println!("  The path is therefore open. If the wallet stays \"waiting\":");
        println!("  close it completely — only one instance at a time per directory —");
        println!(
            "  then start it again. And compare `q21 genesis {}` with the value",
            network_name(network)
        );
        println!("  published by the operator: it is the only check nothing automates.");
    } else {
        println!("  VERDICT: no reachable entry point.");
        println!("  The network cannot be joined while this lasts. It is not");
        println!("  your machine: the tests above say at which step it breaks.");
    }
    Ok(())
}

/// The message for someone who pasted an address where a code was expected.
///
/// It names both objects, says why one cannot do the job of the other, and
/// gives the prefix to look for. An address restores nothing, and that is a
/// property of the system, not a limitation: if it could, anyone with your
/// address would have your funds.
fn address_instead_of_code_message(network: Network) -> String {
    format!(
        "this is a receiving address ({}…), not a backup code.\n\n                \
         An address is for receiving; it cannot restore any wallet — otherwise\n                \
         anyone who knows it would have your funds. The backup code is the one displayed\n                \
         only once at creation, to be copied on paper: it starts with {}1…\n                \
         If you did not write it down, the wallet still exists where it was created:\n                \
         open it from that folder, the Info tab displays its backup code.",
        network.hrp(),
        q21_core::wallet::backup_code_hrp(network)
    )
}

fn cmd_init(
    datadir: &Path,
    network: Option<&str>,
    scheme: Option<&str>,
    passphrase_file: Option<&str>,
) -> Result<(), String> {
    cmd_init_with(datadir, network, scheme, passphrase_file, None)
}

/// Creates the chain and the wallet in a new directory.
///
/// This is the core of `init` and `restore`, extracted so that the setup page
/// can call it without going through a terminal. The function prints nothing
/// and asks for nothing: the passphrase must already be established — it is
/// [`write_wallet`] that uses it to seal.
///
/// The order matters, and it is the same as in the command-line version: the
/// wallet is written only after the genesis, so that a directory can never
/// contain a seed without the chain that goes with it.
fn write_new_chain(
    datadir: &Path,
    network: Network,
    scheme: SchemeId,
    given_seed: Option<[u8; 32]>,
) -> Result<(Wallet, q21_core::address::Address, q21_core::block::Block), String> {
    let mut wallet = match given_seed {
        Some(g) => Wallet::from_seed_scheme(g, network, scheme)
            .map_err(|_| format!("scheme unavailable: {}", scheme.name()))?,
        None => Wallet::generate_scheme(network, scheme).map_err(|e| match e {
            q21_core::wallet::WalletError::RandomnessUnavailable => {
                "the system random generator is unavailable: no key was created. \
                 Better no wallet than a predictable wallet."
                    .to_string()
            }
            _ => format!("scheme unavailable: {}", scheme.name()),
        })?,
    };
    // Restored: the code was given back a moment ago, and this wallet is what
    // it says.
    wallet.set_backup_checked(given_seed.is_some());
    let payee = wallet.new_address();
    let genesis = genesis_block(network);

    let store = q21_core::store::BlockStore::new(blocks_path(datadir));
    store.append(&genesis).map_err(|e| e.to_string())?;
    write_wallet(datadir, &wallet)?;
    Ok((wallet, payee, genesis))
}

/// The startup check of one-time keys: every block past the ones already
/// verified (all of them after a restore or a catch-up, which forget the
/// verification), the keys that already signed marked consumed. Verified only
/// as far as the blocks were read: a body this node does not hold (a node
/// started from a snapshot, or pruned) ends the check there. Declaring the
/// whole chain verified lifted the send-time guard, and a key that had signed
/// in an unread block could sign again (campaign 14, RT2-3). It is
/// `Wallet::scan_chain`, which the send-time check also uses (B6-7). Returns
/// the keys found and the height verified up to.
fn startup_one_time_scan<R>(wallet: &mut Wallet, height: u64, read: R) -> (usize, u64)
where
    R: Fn(u64) -> Option<q21_core::block::Block>,
{
    let found = wallet.scan_chain(height, read);
    (found, wallet.verified_up_to())
}

fn cmd_init_with(
    datadir: &Path,
    network: Option<&str>,
    scheme: Option<&str>,
    passphrase_file: Option<&str>,
    given_seed: Option<[u8; 32]>,
) -> Result<(), String> {
    let restored = given_seed.is_some();
    let network = match network.unwrap_or("regtest") {
        "regtest" => Network::Regtest,
        "testnet" => Network::Testnet,
        "mainnet" => {
            return Err("mainnet does not exist: the protocol is not ready, \
                        and saying otherwise would be a lie."
                .into())
        }
        other => return Err(format!("unknown network: {other}")),
    };

    if blocks_path(datadir).exists() {
        return Err(format!(
            "a chain already exists in {}. Delete the directory to start from scratch.",
            datadir.display()
        ));
    }
    create_private_dir(datadir)?;

    // By default, the best scheme this binary can handle.
    let scheme = match scheme {
        Some(n) => scheme_from_name(n)?,
        // The highest level the standard defines, because it costs nothing:
        // fifteen more milliseconds per full block, against a target of one
        // hundred and twenty seconds. See the documentation of
        // `SchemeId::MlDsa87`.
        None if SchemeId::MlDsa87.is_available() => SchemeId::MlDsa87,
        None => SchemeId::LamportOts,
    };
    if !scheme.allowed_on(network) {
        return Err(format!("{} is not allowed on this network.", scheme.name()));
    }

    // The passphrase is established BEFORE creating anything: a wallet
    // written in plaintext and then encrypted would have left a plaintext
    // trace on the disk, and a deleted file is not a destroyed file.
    if passphrase_file.is_none() && current_passphrase().is_none() {
        // --- A choice that was not made is not a choice.
        //
        // Without a terminal — double-clicked application, scheduled task,
        // redirected stream — `read_line` returns an empty line immediately.
        // The program understood "no passphrase" when nobody had chosen
        // anything, and created a wallet whose seed went to the disk in
        // plaintext.
        //
        // We refuse, and say how to do it otherwise. Both suggested ways work
        // without a terminal.
        if !q21_core::prompt::is_interactive() {
            return Err(
                "no terminal to ask for a passphrase.\n\n                   Creating a wallet without protection would write the seed in plaintext\n                   to the disk, and that is not a decision to make on your behalf.\n\n                   Two ways to provide the passphrase without a terminal:\n\n                       q21 --passphrase-file <path> init testnet\n                           (a file only you can read: chmod 600)\n\n                       read -rs Q21_PASSPHRASE && export Q21_PASSPHRASE\n                       q21 init testnet\n                           (never `Q21_PASSPHRASE=... q21` on a single line:\n                            the passphrase would stay in the terminal history)\n\n                   And if you really want a wallet without protection —\n                   on a test network, for example — run this command from\n                   a terminal and leave the passphrase empty."
                    .to_string(),
            );
        }
        // An input error (confirmations that never match, terminal closed)
        // stops the creation: turning it into "no passphrase" would write the
        // seed in plaintext on the user's behalf.
        let typed = q21_core::prompt::read_passphrase_confirmed(
            "Wallet passphrase (empty = no protection): ",
        )
        .map_err(|e| format!("passphrase: {e}"))?;
        // A non-empty passphrase below the floor is refused: better to stop
        // and let the user choose a real one, or choose empty knowingly, than
        // to seal a seed behind a guessable secret. See MIN_PASSPHRASE_LEN.
        if let Some(ref p) = typed {
            let n = p.chars().count();
            if n < MIN_PASSPHRASE_LEN {
                return Err(format!(
                    "passphrase too short ({n} character(s)): at least \
                     {MIN_PASSPHRASE_LEN} are needed, or none (leave it empty) for a wallet without \
                     protection, chosen knowingly. Run `init` again."
                ));
            }
        }
        remember_passphrase(typed);
    }
    if current_passphrase().is_none() {
        println!();
        println!("  WARNING: no passphrase.");
        println!("  The seed will be written IN PLAINTEXT in wallet.dat. Anyone who reads this");
        println!("  file — backup, resold disk, shared folder — will hold the funds");
        println!("  for good.");
        println!();
    }

    let (wallet, payee, genesis) = write_new_chain(datadir, network, scheme, given_seed)?;

    println!();
    println!("  Chain initialized in {}", datadir.display());
    println!("  Network           {network:?}");
    println!("  Scheme            {}", scheme.name());
    println!("  Genesis           {}", genesis.header.block_id());
    println!(
        "  Message           {}",
        String::from_utf8_lossy(&genesis.transactions[0].inputs[0].witness.signature)
    );
    println!(
        "  Genesis coin      {} Q21",
        Amount::from_units(GENESIS_PREMINT)
    );
    println!("  Payee             {payee}");
    println!();
    if restored {
        // The code the wallet was restored from is not printed again: the
        // holder has it, and a restore is what a script or a service runs,
        // whose output ends up in logs (campaign 14, RT2-2).
        println!("  Backup code       the one you restored from — not shown again");
        println!();
        println!("  Payment channels are not in the code. If this wallet had any open,");
        println!("  the other side holds every past state and could close at an older one;");
        println!("  this wallet can no longer contest it. Ask each person to close the");
        println!("  channel on their side: it needs nothing from you, no payment, no code,");
        println!("  nothing to install. Your share of their close comes back here by");
        println!("  itself. Open no new channel with them before that close is confirmed.");
        println!();
    } else {
        println!("  BACKUP CODE");
        println!();
        println!("    {}", wallet.backup_code());
        println!();
        println!("  Copy it on paper, away from this machine. It is the only way");
        println!("  to recover the funds if the file disappears — and it carries a");
        println!("  checksum: a typo will be detected, not suffered.");
        println!();
    }
    let genesis_maturity = q21_core::consensus::coinbase_maturity_at(network, 0);
    println!(
        "  The genesis coin is a coinbase: it becomes spendable\n  \
         after {genesis_maturity} blocks. Run `q21 mine {}`.",
        genesis_maturity + 1
    );
    Ok(())
}

fn cmd_info(datadir: &Path) -> Result<(), String> {
    let e = load_state(datadir)?;
    let tip = e.chain.tip();
    let target = pow::target_from_compact(tip.bits).map_err(|x| format!("{x:?}"))?;

    println!("Chain");
    println!("  Network           {:?}", e.chain.network);
    println!("  Height            {}", e.chain.height());
    println!("  Tip               {}", e.chain.tip_id());
    println!(
        "  Timestamp         {} ({})",
        tip.time,
        if tip.time > unix_now() {
            "future"
        } else {
            "past"
        }
    );
    println!("  Difficulty        {:#010x}", tip.bits);
    println!("  Target            {}", short_hex(&target.to_be_bytes()));
    println!("  Cumulative work   {}", format_work(e.chain.total_work()));
    println!("  Known blocks      {}", e.chain.known_blocks());
    println!();
    println!("Currency");
    println!("  Issued            {} Q21", e.chain.total_issued());
    println!("  In the UTXO set   {} Q21", e.chain.utxo.total_value());
    println!("  Cap               {} Q21", Amount::from_units(MAX_SUPPLY));
    println!(
        "  Share issued      {:.6} %",
        100.0 * e.chain.total_issued().units() as f64 / MAX_SUPPLY as f64
    );
    println!(
        "  Next block        {} Q21",
        emission::block_subsidy(e.chain.height() + 1)
    );
    println!();
    println!("Wallet");
    println!(
        "  Spendable balance {} Q21",
        e.wallet.balance(&e.chain.utxo, e.chain.height())
    );
    println!("  Derived addresses {}", e.wallet.next_index());
    println!("  Tracked outputs   {}", e.chain.utxo.len());
    Ok(())
}

fn cmd_address(datadir: &Path) -> Result<(), String> {
    let mut e = load_state(datadir)?;
    let a = e.wallet.request_address();
    write_wallet(&e.datadir, &e.wallet)?;
    println!("{a}");
    println!();
    println!("Scheme: {}", a.scheme.name());
    if a.scheme.is_one_time() {
        println!(
            "One-time address: Lamport reveals the private key if it signs\n\
             twice. Each `q21 address` produces a new one, and that is\n\
             mandatory, not a privacy precaution."
        );
    } else {
        println!(
            "Reusable address: ML-DSA signs as many times as you like without\n\
             weakening the key. Each `q21 address` still produces a new one\n\
             — for privacy, this time, and not out of necessity."
        );
    }
    Ok(())
}

fn cmd_balance(datadir: &Path) -> Result<(), String> {
    let e = load_state(datadir)?;
    let h = e.chain.height();
    let balance = e.wallet.balance(&e.chain.utxo, h);
    let outputs = e.wallet.spendable(&e.chain.utxo, h);

    println!("{balance} Q21 spendable ({} outputs)", outputs.len());

    // What exists but is not mature yet, and the nearest block at which
    // some of it matures: the wallet's own figure, as the page shows it. The
    // loop this replaces also counted a coinbase on a one-time key that has
    // already signed — frozen for good, announced as maturing (challenge
    // after campaign 14, C5-3).
    let (immature, next_free) = e.wallet.immature(&e.chain.utxo, h);
    if immature.units() > 0 {
        println!(
            "{immature} Q21 still immature (the first part in {} blocks)",
            next_free.map_or(0, |(at, _)| at.saturating_sub(h))
        );
    }

    // --- What a reused address has locked up.
    //
    // With a one-time signature, a key signs only once: if an address
    // receives two payments, only one of the two coins is spendable. Keeping
    // quiet about the second would make funds disappear without explanation.
    // We name it, and say what to do so that it does not happen again.
    warn_if_not_revalidated(datadir);

    let frozen = e.wallet.frozen_amount(&e.chain.utxo, h);
    if frozen.units() > 0 {
        let reused = e.wallet.reused_addresses(&e.chain.utxo, h);
        println!("{frozen} Q21 locked up by address reuse");
        println!(
            "  {} address(es) received more than one payment. A one-time key",
            reused.len()
        );
        println!("  signs only once: only the largest coin remains spendable.");
        println!("  Give a new address for each payment (q21 address).");
    }
    Ok(())
}

fn cmd_mine(datadir: &Path, n: Option<&str>) -> Result<(), String> {
    let n: u64 = n.unwrap_or("1").parse().map_err(|_| "invalid number")?;
    let mut e = load_state(datadir)?;

    // --- Pending transactions go into the blocks we mine.
    //
    // `q21 mine` ignored the mempool and mined empty blocks. A transaction
    // sent and then followed by a `mine` therefore stayed pending
    // indefinitely, even though the command seemed made to confirm it. That
    // is exactly the sequence the first user followed.
    let mut mempool = q21_core::mempool::Mempool::new();
    let store = q21_core::state::datadir_key(datadir)
        .ok()
        .map(|key| q21_core::state::MempoolStore::new(mempool_path(datadir), key));
    if let Some(m) = &store {
        if m.exists() {
            if let Ok(pending) = m.load() {
                let height = e.chain.height();
                let mut restored = 0usize;
                for tx in &pending {
                    if mempool
                        .accept(tx, &e.chain.utxo, e.chain.network, height)
                        .is_ok()
                    {
                        restored += 1;
                    }
                }
                if restored > 0 {
                    println!("mempool: {restored} transaction(s) to confirm");
                }
            }
        }
    }

    let start = std::time::Instant::now();
    let mut total_attempts = 0u64;

    let mut last_write = std::time::Instant::now();
    for i in 0..n {
        let addr = e.wallet.new_address();
        // The payee's scheme must be the one of its address, otherwise the
        // hash written into the output will match no key and the coin will be
        // lost.
        let scheme = addr.scheme;
        let t = unix_now().max(e.chain.tip().time + 1);

        let selection = mempool.select_for_block(q21_core::consensus::TARGET_BLOCK_WEIGHT);
        let block = e
            .chain
            .mine_block(addr.hash, scheme, &selection, t, 200_000_000)
            .ok_or_else(|| format!("no nonce found for block {}", e.chain.height() + 1))?;
        total_attempts += block.header.nonce;

        // Validation clock.
        //
        // A timestamp cannot exceed the current time by more than
        // MAX_FUTURE_TIME. Since the test network mines much faster than one
        // second per block, a burst ran into this bound after ~7,200 blocks —
        // which made any test on a long chain impossible.
        //
        // On Regtest **only**, we validate against a simulated clock that
        // follows the block. It is the equivalent of Bitcoin Core's
        // `setmocktime`, and it is confined to the network that has no value:
        // on testnet as on mainnet, the bound applies as is.
        let clock = if e.chain.network == Network::Regtest {
            block.header.time + 1
        } else {
            unix_now()
        };

        e.chain
            .connect(&block, clock)
            .map_err(|x| format!("block refused by our own validator: {x:?}"))?;
        e.archive.append(&block).map_err(|x| x.to_string())?;
        mempool.on_block_connected(&block);

        let reward = block.transactions[0].outputs[0].value;
        // Beyond a few hundred blocks, one line per block drowns the output
        // without teaching anyone anything.
        let verbose = n <= 200 || i + 1 == n || (i + 1) % 1_000 == 0;
        if verbose {
            println!(
                "block {:>6}  {}  +{} Q21",
                block.header.height,
                short_hex(block.header.block_id().as_bytes()),
                reward
            );
        }

        // The wallet follows the chain on disk: at the last block, and along
        // the way every thirty seconds. A hard shutdown then leaves only a few
        // addresses behind — which the catch-up at load time finds anyway.
        if i + 1 == n || last_write.elapsed() >= std::time::Duration::from_secs(30) {
            write_wallet(&e.datadir, &e.wallet)?;
            last_write = std::time::Instant::now();
        }
    }
    write_snapshot(&e.datadir, &e.chain);
    // The tip moved here too: the node keeps it at its next start, on a tie.
    write_active_tip(&e.datadir, &e.chain.tip_id());

    // What remains pending is written again; what was just confirmed
    // disappears. Leaving the file as is would bring back to life, at the
    // next start, transactions already in a block.
    if let Some(m) = &store {
        let remaining = mempool.ordered_transactions();
        if remaining.is_empty() {
            let _ = m.remove();
        } else if let Err(x) = m.save(&remaining) {
            eprintln!("warning: mempool not written again: {x}");
        }
    }

    let seconds = start.elapsed().as_secs_f64();
    println!();
    println!(
        "{n} block(s) in {seconds:.2} s — {:.0} hashes/s",
        total_attempts as f64 / seconds.max(0.001)
    );
    println!("Height: {}", e.chain.height());
    println!("Issued: {} Q21", e.chain.total_issued());
    Ok(())
}

fn cmd_send(
    datadir: &Path,
    address: Option<&String>,
    amount: Option<&String>,
) -> Result<(), String> {
    let address = address.ok_or("usage: q21 send <address> <amount>")?;
    let amount = amount.ok_or("usage: q21 send <address> <amount>")?;
    let mut e = load_state(datadir)?;

    let dest = Address::parse_on(address, e.chain.network)
        .map_err(|x| format!("invalid address: {x:?}"))?;
    let value = parse_amount(amount)?;
    let fee = Amount::from_units(1_000);

    let datadir = e.datadir.clone();
    let tx = e
        .wallet
        .create_transaction_multi_guarded(
            &e.chain.utxo,
            e.chain.height(),
            &[(dest, value)],
            fee,
            &mut |w| write_wallet(&datadir, w),
        )
        .map_err(|x| match x {
            q21_core::wallet::WalletError::InsufficientFunds {
                available: avail,
                requested: req,
            } => format!(
                "insufficient funds: {} Q21 available, {} Q21 requested",
                Amount::from_units(avail),
                Amount::from_units(req)
            ),
            other => format!("{other:?}"),
        })?;

    println!("Transaction  {}", tx.txid());
    println!("  to         {dest}");
    println!("  amount     {value} Q21");
    println!("  fee        {fee} Q21");
    println!("  inputs     {}", tx.inputs.len());
    println!("  size       {} bytes", tx.encode().len());
    println!(
        "  of which witness {} bytes ({} %)",
        tx.encode().len() - tx.encode_without_witness().len(),
        100 * (tx.encode().len() - tx.encode_without_witness().len()) / tx.encode().len().max(1)
    );

    // No mempool yet in phase 2: the transaction goes directly into a block
    // that we mine on the spot.
    println!();
    println!("Mining the block that contains it...");
    let addr = e.wallet.new_address();
    let t = unix_now().max(e.chain.tip().time + 1);
    let mempool: Vec<Transaction> = vec![tx];

    let block = e
        .chain
        .mine_block(addr.hash, addr.scheme, &mempool, t, 200_000_000)
        .ok_or("no nonce found")?;

    let fees_collected = e
        .chain
        .connect(&block, unix_now())
        .map_err(|x| format!("block refused: {x:?}"))?;
    e.archive.append(&block).map_err(|x| x.to_string())?;
    write_wallet(&e.datadir, &e.wallet)?;
    write_snapshot(&e.datadir, &e.chain);
    write_active_tip(&e.datadir, &e.chain.tip_id());

    println!(
        "block {} mined — fees collected by the miner: {} Q21",
        block.header.height, fees_collected
    );
    println!(
        "Remaining balance: {} Q21",
        e.wallet.balance(&e.chain.utxo, e.chain.height())
    );
    Ok(())
}

fn cmd_block(datadir: &Path, height: Option<&str>) -> Result<(), String> {
    let h: u64 = height
        .ok_or("usage: q21 block <height>")?
        .parse()
        .map_err(|_| "invalid height")?;
    let e = load_state(datadir)?;
    // Through the chain, which knows how to fetch a pruned body from the
    // archive.
    let b = e
        .chain
        .block_at(h)
        .ok_or_else(|| format!("height {h} unknown (tip: {})", e.chain.height()))?;
    let b = &b;

    println!("Block {h}");
    println!("  Identifier    {}", b.header.block_id());
    println!("  Parent        {}", b.header.prev_block);
    println!("  Merkle        {}", b.header.merkle_root);
    println!("  Timestamp     {}", b.header.time);
    println!("  Difficulty    {:#010x}", b.header.bits);
    println!("  Nonce         {}", b.header.nonce);
    println!("  Uncles        {}", b.uncles.len());
    println!("  Size          {} bytes", b.encode().len());
    println!("  Subsidy       {} Q21", emission::block_subsidy(h));
    println!();
    println!("  {} transaction(s)", b.transactions.len());
    for (i, t) in b.transactions.iter().enumerate() {
        let label = if t.is_coinbase() {
            "coinbase"
        } else {
            "spend   "
        };
        println!(
            "    {i:>3} {label} {}  {} input(s) -> {} output(s)  {} Q21",
            short_hex(t.txid().as_bytes()),
            t.inputs.len(),
            t.outputs.len(),
            t.total_output().map(|a| a.to_string()).unwrap_or_default()
        );
    }
    Ok(())
}

fn cmd_utxo(datadir: &Path) -> Result<(), String> {
    let e = load_state(datadir)?;
    let h = e.chain.height();
    let mut ours = 0u64;
    let mut immature = 0u64;
    let mut n_ours = 0usize;

    for (_, entry) in e.chain.utxo.iter() {
        if e.wallet.owns_output(&entry.output) {
            n_ours += 1;
            if entry.is_coinbase
                && h < entry.height
                    + q21_core::consensus::coinbase_maturity_at(e.chain.network, entry.height)
            {
                immature += entry.output.value.units();
            } else {
                ours += entry.output.value.units();
            }
        }
    }

    println!("UTXO set");
    println!("  Total outputs     {}", e.chain.utxo.len());
    println!("  Total value       {} Q21", e.chain.utxo.total_value());
    println!("  Ours              {n_ours} outputs");
    println!("  Spendable         {} Q21", Amount::from_units(ours));
    println!("  Immature          {} Q21", Amount::from_units(immature));
    println!();
    println!(
        "  Anti-inflation check: {}",
        if e.chain.utxo.total_value().units() <= MAX_SUPPLY {
            "supply under the cap, OK"
        } else {
            "CAP EXCEEDED — consensus bug"
        }
    );
    Ok(())
}

/// `snapshot <export|verify> ...`
///
/// A portable snapshot is the state of the currency that can be given to
/// another machine to spare it from revalidating everything. It does not
/// carry its own trust: whoever adopts it compares its commitment with a
/// trusted value — the one displayed by their explorer. `export` writes it,
/// `verify` checks it.
/// Loads the state for a snapshot command, accepting an explicit
/// `--network`.
///
/// A bootstrap node — like the explorer server — runs **without a wallet**:
/// it then has no source to say which chain it is, and `load_state` would
/// fail for lack of a wallet. `--network` gives it that. With a wallet, the
/// option is superfluous: the chain comes from the wallet.
fn load_for_snapshot(datadir: &Path, options: &[String]) -> Result<DiskState, String> {
    let mut network = None;
    let mut i = 0;
    while i < options.len() {
        if options[i] == "--network" {
            network = Some(network_from_name(
                options.get(i + 1).ok_or("--network requires a value")?,
            )?);
            i += 2;
        } else {
            i += 1;
        }
    }
    match network {
        Some(r) => load_state_with(datadir, Some(r)),
        None => load_state(datadir),
    }
}

fn cmd_snapshot(datadir: &Path, args: &[String]) -> Result<(), String> {
    use q21_core::state::Snapshot;
    use q21_core::store::{BlockStore, HeaderStore};

    match args.first().map(|s| s.as_str()) {
        Some("export-sync") => {
            let folder = args
                .get(1)
                .ok_or("usage: q21 snapshot export-sync <folder> [--network <name>]")?;
            let e = load_for_snapshot(datadir, &args[2..])?;
            let network = e.chain.network;
            let s = e
                .chain
                .snapshot()
                .ok_or("the chain is too short for a snapshot: several blocks are needed")?;
            let h = s.height;

            // The headers from genesis up to the snapshot height: the header
            // chain that an adopting node cannot rebuild, for lack of the
            // block bodies from before the snapshot.
            let all = e.chain.headers();
            if h as usize >= all.len() {
                return Err("snapshot height inconsistent with the headers".into());
            }
            let headers = &all[..=h as usize];

            // A bounded window of block bodies around the snapshot: the uncle
            // double-payment rule rereads the few blocks preceding each
            // replayed block, up to MAX_UNCLE_AGE back. Without them, the first
            // block above the snapshot could not be validated.
            let margin = MAX_UNCLE_AGE + 2;
            let start = h.saturating_sub(margin);

            let d = Path::new(folder);
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;

            std::fs::write(d.join("snapshot.q21snap"), s.to_portable_bytes())
                .map_err(|err| format!("writing the snapshot: {err}"))?;

            let hs = HeaderStore::new(d.join("headers.q21hdr"));
            let _ = hs.remove();
            hs.append(headers).map_err(|e| e.to_string())?;

            // The body file starts with the genesis — a constant of the
            // network — so that the root check of the block file is satisfied
            // at adoption, then the window around the snapshot.
            let bs = BlockStore::new(d.join("bodies.dat"));
            let _ = bs.remove();
            bs.append(&genesis_block(network))
                .map_err(|e| e.to_string())?;
            for hh in start..=h {
                if hh == 0 {
                    continue; // the genesis is already written
                }
                let b = e
                    .chain
                    .block_at(hh)
                    .ok_or_else(|| format!("body of block {hh} missing"))?;
                bs.append(&b).map_err(|e| e.to_string())?;
            }

            let notice = format!(
                "Q21 fast-sync snapshot\n\
                 Network     {network:?}\n\
                 Height      {h}\n\
                 Tip         {}\n\
                 Commitment  {}\n\n\
                 To adopt it on a new machine, in an empty folder:\n  \
                 q21 --datadir <folder> snapshot adopt {folder} \\\n    \
                 --tip {} --commitment {}\n\n\
                 First compare the tip and the commitment with those displayed by a\n\
                 trusted source (your explorer).\n",
                s.tip,
                s.commitment(),
                s.tip,
                s.commitment()
            );
            std::fs::write(d.join("snapshot.txt"), &notice)
                .map_err(|err| format!("writing the notice: {err}"))?;

            println!("Snapshot written to: {folder}");
            print!("{notice}");
            Ok(())
        }
        Some("adopt") => {
            let folder = args
                .get(1)
                .ok_or("usage: q21 snapshot adopt <folder> --tip <hex> --commitment <hex>")?;
            let (mut tip_hex, mut commitment_hex) = (None, None);
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--tip" => {
                        tip_hex = Some(args.get(i + 1).ok_or("--tip requires a value")?.clone());
                        i += 2;
                    }
                    "--commitment" => {
                        commitment_hex = Some(
                            args.get(i + 1)
                                .ok_or("--commitment requires a value")?
                                .clone(),
                        );
                        i += 2;
                    }
                    other => return Err(format!("unknown option: {other}")),
                }
            }
            let tip = Hash256::from_hex(
                tip_hex
                    .ok_or("--tip <hex> is mandatory: the trusted tip")?
                    .trim(),
            )
            .ok_or("--tip: 64 hexadecimal characters expected")?;
            let commitment = Hash256::from_hex(
                commitment_hex
                    .ok_or("--commitment <hex> is mandatory: the trusted commitment")?
                    .trim(),
            )
            .ok_or("--commitment: 64 hexadecimal characters expected")?;

            // We only adopt into a blank folder: never on top of an existing
            // chain.
            if blocks_path(datadir).exists()
                || state_path(datadir).exists()
                || headers_path(datadir).exists()
            {
                return Err(format!(
                    "the folder {} already contains a chain: adoption is done \
                     only into an empty folder",
                    datadir.display()
                ));
            }

            let d = Path::new(folder);
            let bytes = std::fs::read(d.join("snapshot.q21snap"))
                .map_err(|e| format!("snapshot unreadable: {e}"))?;
            let mut snap = None;
            let mut last = None;
            // No main network yet: a mainnet snapshot is refused as one of
            // another network (campaign 14, T2-2).
            for network in [Network::Testnet, Network::Regtest] {
                match Snapshot::from_portable_bytes(&bytes, network) {
                    Ok(s) => {
                        snap = Some(s);
                        break;
                    }
                    Err(q21_core::state::StateError::WrongNetwork) => continue,
                    Err(e) => last = Some(e),
                }
            }
            let snap = snap.ok_or_else(|| {
                format!(
                    "invalid snapshot: {}",
                    last.map(|e| e.to_string()).unwrap_or_default()
                )
            })?;
            let network = snap.network;

            let hs = HeaderStore::new(d.join("headers.q21hdr"));
            let headers = hs
                .load(network)
                .map_err(|e| format!("headers unreadable: {e}"))?;

            // Validation, before writing anything: trust anchors and
            // authentication of the tip by the headers.
            Chain::adopt_snapshot(network, snap.clone(), &headers, tip, commitment)
                .map_err(|e| format!("adoption refused: {e}"))?;

            // The block bodies too, exactly as on the network path: a snapshot
            // folder supplied by a third party could carry the real headers,
            // the real snapshot — and arbitrary bodies, copied as is. The node
            // served them, and ran into them at the first reorg near the tip.
            // We only copy what matches, block by block, the header at the
            // same height.
            let (bodies, issue) = BlockStore::new(d.join("bodies.dat"))
                .load_all()
                .map_err(|e| format!("block bodies unreadable: {e}"))?;
            if let Some(s) = issue {
                return Err(format!(
                    "adoption refused: the body file is incomplete or damaged ({s})"
                ));
            }
            // Only the authenticated path, and the bodies up to its tip: see
            // `adopted_part`. Written anew rather than copied, so that
            // nothing past the tip comes along.
            let (headers, bodies) = q21_core::fast_sync::adopted_part(&headers, &bodies, tip);
            q21_core::fast_sync::check_bodies(network, &headers, &bodies)
                .map_err(|e| format!("adoption refused: {e}"))?;

            // Set up the adopted folder.
            create_private_dir(datadir)?;
            let bs = BlockStore::new(blocks_path(datadir));
            for b in &bodies {
                bs.append(b)
                    .map_err(|e| format!("writing the block bodies: {e}"))?;
            }
            HeaderStore::new(headers_path(datadir))
                .append(&headers)
                .map_err(|e| format!("writing the headers: {e}"))?;
            let key = q21_core::state::datadir_key(datadir).map_err(|e| e.to_string())?;
            StateStore::new_sealed(state_path(datadir), key)
                .save(&snap)
                .map_err(|e| format!("writing the state: {e}"))?;

            // The trace of what was just taken on trust — as for adoption
            // from a peer. Both paths must leave it: an adopted folder without
            // a record would be a folder that forgot it had trusted.
            write_adoption_record(
                datadir,
                &AdoptionRecord {
                    height: snap.height,
                    tip,
                    commitment,
                    legacy_commitment: false,
                    revalidated: false,
                },
            )?;

            println!(
                "Snapshot adopted in {} at height {}.",
                datadir.display(),
                snap.height
            );
            println!("  Tip         {}", snap.tip);
            println!("  Commitment  {}", snap.commitment());
            println!();
            println!(
                "Start the node: it joins the network and catches up with the tip from there."
            );
            println!(
                "  q21 --datadir {} node --network {}",
                datadir.display(),
                network_name(network)
            );
            Ok(())
        }
        Some("export") => {
            let file = args
                .get(1)
                .ok_or("usage: q21 snapshot export <file> [--network <name>]")?;
            // The node must be stopped: the directory lock, taken at startup,
            // already enforces it. We rebuild the state at the tip from the
            // blocks, then take the snapshot a little behind (replayable).
            let e = load_for_snapshot(datadir, &args[2..])?;
            let s = e
                .chain
                .snapshot()
                .ok_or("the chain is too short for a snapshot: several blocks are needed")?;
            std::fs::write(file, s.to_portable_bytes())
                .map_err(|err| format!("cannot write: {err}"))?;

            println!("Portable snapshot written: {file}");
            println!("  Network     {:?}", s.network);
            println!("  Height      {}", s.height);
            println!("  Tip         {}", s.tip);
            println!("  Outputs     {}", s.utxo.len());
            println!("  Commitment  {}", s.commitment());
            println!();
            println!("To adopt it on another machine, the person compares this");
            println!("commitment with the one displayed by a trusted source (the explorer),");
            println!("then checks it:");
            println!(
                "  q21 snapshot verify <file> --commitment {}",
                s.commitment()
            );
            Ok(())
        }
        Some("verify") => {
            let file = args
                .get(1)
                .ok_or("usage: q21 snapshot verify <file> [--commitment <hex>]")?;
            let mut expected: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--commitment" => {
                        expected = Some(
                            args.get(i + 1)
                                .ok_or("--commitment requires a value")?
                                .clone(),
                        );
                        i += 2;
                    }
                    other => return Err(format!("unknown option: {other}")),
                }
            }

            let bytes = std::fs::read(file).map_err(|err| format!("cannot read: {err}"))?;

            // The file carries its own network: we find it by trying all
            // three. Only one is valid, the others fail with "wrong network".
            let mut found = None;
            let mut last = None;
            // No main network yet: a mainnet snapshot is refused as one of
            // another network (campaign 14, T2-2).
            for network in [Network::Testnet, Network::Regtest] {
                match Snapshot::from_portable_bytes(&bytes, network) {
                    Ok(s) => {
                        found = Some(s);
                        break;
                    }
                    Err(q21_core::state::StateError::WrongNetwork) => continue,
                    Err(e) => last = Some(e),
                }
            }
            let s = found.ok_or_else(|| {
                format!(
                    "invalid snapshot: {}",
                    last.map(|e| e.to_string())
                        .unwrap_or_else(|| "unknown network".into())
                )
            })?;

            println!("Portable snapshot consistent.");
            println!("  Network     {:?}", s.network);
            println!("  Height      {}", s.height);
            println!("  Tip         {}", s.tip);
            println!("  Outputs     {}", s.utxo.len());
            println!("  Total       {} Q21", Amount::from_units(s.issued));
            println!("  Commitment  {}", s.commitment());
            println!();

            match expected {
                Some(exp) => {
                    let exp = exp.trim().to_lowercase();
                    if exp == s.commitment().to_hex() {
                        println!("  ✓ The commitment matches the trusted value provided.");
                        println!("    This snapshot does represent the expected state: it can");
                        println!("    be adopted.");
                        Ok(())
                    } else {
                        Err(format!(
                            "The commitment does NOT match the value provided — do not adopt.\n  \
                             expected: {exp}\n  got:      {}",
                            s.commitment().to_hex()
                        ))
                    }
                }
                None => {
                    println!("  No trusted commitment provided: the file is consistent");
                    println!("  with itself, but nothing proves yet that it describes the real");
                    println!(
                        "  chain. Before adopting it, compare the commitment above with the one"
                    );
                    println!(
                        "  displayed by a trusted source (your explorer), then run again with"
                    );
                    println!("  --commitment <hex>.");
                    Ok(())
                }
            }
        }
        _ => Err("usage: q21 snapshot <export|verify|export-sync|adopt> ...".to_string()),
    }
}

fn cmd_emission(year: Option<&str>) -> Result<(), String> {
    if let Some(a) = year {
        let a: u64 = a.parse().map_err(|_| "invalid year")?;
        let h = BLOCKS_PER_YEAR * a;
        println!("Year {a} (block {h})");
        println!("  Reward          {} Q21", emission::block_subsidy(h));
        println!("  Cumulative      {} Q21", emission::cumulative_emission(h));
        println!("  Total supply    {} Q21", emission::total_supply_at(h));
        println!(
            "  Share of cap    {:.4} %",
            100.0 * emission::total_supply_at(h).units() as f64 / MAX_SUPPLY as f64
        );
        return Ok(());
    }

    println!("Emission curve — cap {} Q21", MAX_SUPPLY_COINS);
    println!();
    println!("  Year  Reward/block           Cumulative      % of cap");
    for a in [1u64, 2, 4, 8, 12, 16, 20, 30, 45, 60, 100] {
        let h = BLOCKS_PER_YEAR * a;
        let cumulative = emission::total_supply_at(h);
        println!(
            "  {a:>3}    {:>14}    {:>15}    {:>6.2} %",
            emission::block_subsidy(h).to_string(),
            cumulative.to_string(),
            100.0 * cumulative.units() as f64 / MAX_SUPPLY as f64
        );
    }
    println!();
    println!("The curve is asymptotic: it approaches the cap without reaching it.");
    Ok(())
}

/// Displays a cumulative work in readable form.
///
/// Work is counted in expected attempts. As long as it fits in 64 bits it is
/// written out in full; beyond that, its order of magnitude in bits is given,
/// because lining up seventy digits helps nobody.
fn format_work(w: q21_core::uint::U256) -> String {
    let b = w.to_be_bytes();
    if b[..24] == [0u8; 24] {
        let mut low = [0u8; 8];
        low.copy_from_slice(&b[24..]);
        format!("{} expected attempts", u64::from_be_bytes(low))
    } else {
        format!("~2^{} expected attempts", w.bits())
    }
}

fn short_hex(b: &[u8]) -> String {
    let h: String = b.iter().take(8).map(|x| format!("{x:02x}")).collect();
    format!("{h}...")
}

fn cmd_pow(datadir: &Path, requested_network: Option<&str>, no_table: bool) -> Result<(), String> {
    use q21_core::consensus as k;
    use q21_core::memhard::{self, PartialTable, PowTable, TableParams};
    use std::io::Write;

    let network = match requested_network {
        Some("regtest") => Network::Regtest,
        Some("testnet") => Network::Testnet,
        Some("mainnet") => Network::Mainnet,
        Some(other) => return Err(format!("unknown network: {other}")),
        None => read_wallet(datadir)
            .map(|w| w.network())
            .unwrap_or(Network::Regtest),
    };
    let params = TableParams::for_network(network);
    let n = memhard::table_size(params, 0);
    let c = memhard::cache_size(params, 0);
    let mib = |elements: u64| elements as f64 * 32.0 / 1024.0 / 1024.0;

    println!("Two-level memory-hard proof of work — network {network:?}");
    println!();
    println!(
        "  Cache  (level 1)    {c} elements   {:>9.1} MiB   held by every node",
        mib(u64::from(c))
    );
    println!(
        "  Table  (level 2)    {n} elements   {:>9.1} MiB   held by miners",
        mib(u64::from(n))
    );
    println!("  Accesses/attempt    {}", k::POW_K);
    println!(
        "  Cache acc./element  {}   (theoretical penalty for refusing the table)",
        k::POW_J
    );
    println!(
        "  Growth              +{} % every {} blocks",
        k::POW_TABLE_GROWTH_PCT,
        k::POW_EPOCH_BLOCKS
    );
    println!();

    let header = q21_core::block::BlockHeader {
        version: 1,
        prev_block: q21_core::hash::Hash256::ZERO,
        merkle_root: q21_core::hash::Hash256([3u8; 32]),
        uncles_root: q21_core::hash::Hash256::ZERO,
        miner: q21_core::hash::Hash256([4u8; 32]),
        time: 1_755_000_000,
        bits: k::INITIAL_BITS,
        height: 1,
        nonce: 0,
    };

    print!("  Building the cache... ");
    let _ = std::io::stdout().flush();
    let t0 = std::time::Instant::now();
    let cache = memhard::cache_for(params, 0);
    println!("{:.2} s", t0.elapsed().as_secs_f64());

    if no_table {
        // Node mode: we only measure what verification costs, without ever
        // materializing the miner's 2 GiB.
        let without_table = fast_rate(std::time::Duration::from_secs(3), |i| {
            let mut h = header;
            h.nonce = i;
            std::hint::black_box(memhard::hash_verify_with_cache(&h, params, &cache));
        });
        println!();
        println!(
            "  Verification    {without_table:>12.0} blocks/s   ({:.0} us per block)",
            1e6 / without_table.max(1e-9)
        );
        println!(
            "  Catch-up        {:>12.0} s for 10 years of chain ({} blocks)",
            (10.0 * 365.25 * 86400.0 / k::TARGET_BLOCK_SECS as f64) / without_table.max(1e-9),
            (10.0 * 365.25 * 86400.0 / k::TARGET_BLOCK_SECS as f64) as u64
        );
        return Ok(());
    }

    print!("  Building the table... ");
    let _ = std::io::stdout().flush();
    let t0 = std::time::Instant::now();
    let table = PowTable::build_with_cache(&cache, params, 0);
    println!("{:.1} s", t0.elapsed().as_secs_f64());

    /// Measurement with a constant time budget.
    ///
    /// A fixed number of attempts is unusable here: between the fastest and
    /// the slowest strategy there are two orders of magnitude, and one of the
    /// two would end either in microseconds or in hours.
    fn rate(budget: std::time::Duration, attempt: impl FnMut(u64)) -> f64 {
        fast_rate(budget, attempt)
    }

    fn fast_rate(budget: std::time::Duration, mut attempt: impl FnMut(u64)) -> f64 {
        let t0 = std::time::Instant::now();
        let mut n = 0u64;
        loop {
            for _ in 0..16 {
                attempt(n);
                n += 1;
            }
            if t0.elapsed() >= budget {
                break;
            }
        }
        n as f64 / t0.elapsed().as_secs_f64()
    }

    let budget = std::time::Duration::from_secs(3);

    let with_table = rate(budget, |i| {
        let mut h = header;
        h.nonce = i;
        std::hint::black_box(memhard::hash_mining(&h, &table));
    });
    let without_table = rate(budget, |i| {
        let mut h = header;
        h.nonce = i;
        std::hint::black_box(memhard::hash_verify_with_cache(&h, params, &cache));
    });

    println!();
    println!("  With table      {with_table:>12.0} attempts/s");
    println!("  Without table   {without_table:>12.0} attempts/s");
    println!(
        "  Table advantage {:>12.1} x",
        with_table / without_table.max(1e-9)
    );

    // -----------------------------------------------------------------------
    // Time-memory tradeoff curve
    // -----------------------------------------------------------------------
    //
    // The ratio above compares two extremes that no circuit designer picks.
    // The real question is: what does an attempt cost when only a fraction of
    // the table is held? We reuse the table already built and simply ignore
    // its end — which is exactly what a miner who bought less memory would do.
    println!();
    println!("  Time-memory tradeoff");
    println!("  fraction    memory         attempts/s     relative cost");
    println!("  --------------------------------------------------------");

    let mut partial = PartialTable::from_table(table, cache.clone());
    let fractions: &[(u32, u32)] = &[(1, 1), (1, 2), (1, 4), (1, 8), (1, 16), (1, 64), (0, 1)];
    let mut reference = 0.0f64;

    for &(num, den) in fractions {
        partial.restrict(num, den);
        let d = rate(budget, |i| {
            let mut h = header;
            h.nonce = i;
            std::hint::black_box(memhard::hash_mining_partial(&h, &partial));
        });
        if num == 1 && den == 1 {
            reference = d;
        }
        println!(
            "  {:<10} {:>8.0} MiB  {:>12.0}   {:>8.1} x",
            format!("{num}/{den}"),
            partial.memory_bytes() as f64 / 1024.0 / 1024.0,
            d,
            reference / d.max(1e-9)
        );
    }

    println!();
    println!("  Reading");
    println!();
    println!("  The relative cost of the last line is the factor that a circuit");
    println!("  without a table must make up for. It is not made up only with");
    println!(
        "  computation: refusing the table multiplies by {} the number of memory",
        k::POW_J
    );
    println!("  accesses, hence the bandwidth — which silicon does not manufacture.");
    println!();
    println!("  The details of the measurement and its verdict are in PHASE6.md.");
    Ok(())
}

/// Identifier of the genesis block, for checking before joining.
///
/// # Why this command exists
///
/// Joining a network means deciding which chain you believe in. This decision
/// is made once, and it comes down to a single number: the identifier of the
/// genesis block. Two nodes that do not share it will never talk to each
/// other usefully — and it is better to find that out in three seconds than
/// after an hour of syncing that goes nowhere.
///
/// The Q21 genesis is distributed by nobody: it is **deterministic**. Everyone
/// computes it at home from the code, and compares. There is therefore nothing
/// to download, and nobody to believe — that is exactly the property you want
/// for the root of a chain.
fn cmd_genesis(network: Option<&str>) -> Result<(), String> {
    let networks: Vec<Network> = match network {
        Some(n) => vec![network_from_name(n)?],
        None => vec![Network::Regtest, Network::Testnet],
    };
    println!("Genesis");
    println!();
    for r in networks {
        let g = genesis_block(r);
        println!("  {}", network_name(r));
        println!("    identifier    {}", g.header.block_id());
        println!("    timestamp     {}", g.header.time);
        println!("    difficulty    {:#010x}", g.header.bits);
        println!(
            "    message       {}",
            String::from_utf8_lossy(&g.transactions[0].inputs[0].witness.signature)
        );
        println!("    P2P port      {}", q21_core::bootstrap::default_port(r));
        let bootstrap = q21_core::bootstrap::builtin_bootstrap(r);
        if bootstrap.is_empty() {
            println!("    bootstrap     none (network not open)");
        } else {
            println!("    bootstrap     {}", bootstrap.join(", "));
        }
        println!();
    }
    println!("  This value comes from no server: it is recomputed from the code.");
    println!("  If yours differs from someone else's, you are not on the same");
    println!("  chain — and no amount of syncing will change that.");
    Ok(())
}

fn cmd_security() -> Result<(), String> {
    use q21_core::consensus as k;
    println!("51 % attack — what Q21 protects, and what it does not");
    println!();
    println!("IMPOSSIBLE TO PREVENT, AND THAT IS A THEOREM");
    println!();
    println!("  Consensus defines the valid chain as the one that carries the most");
    println!("  work. A majority adversary produces more of it than all the others");
    println!("  combined, by definition. Refusing its chain would require knowing");
    println!("  that it is them: an identity, hence an authority, hence the end of");
    println!("  being permissionless.");
    println!();
    println!("  Anyone who sells immunity to 51 % is selling a disguised authority.");
    println!();
    println!("WHAT A 51 % ATTACKER CAN DO");
    println!();
    println!("  - reorganize recent blocks, hence cancel their own payments");
    println!("  - refuse to include certain transactions (censorship)");
    println!();
    println!("WHAT THEY CANNOT DO, EVEN WITH 99 % OF THE POWER");
    println!();
    println!("  - steal a coin whose key they do not have");
    println!("      protected by the signature, not by consensus");
    println!("  - create a single unit beyond the subsidy");
    println!("      every node checks the coinbase, alone, without trusting anyone");
    println!("  - raise the cap of 21,000,001");
    println!("  - change a rule: their blocks are rejected and they mine a chain");
    println!("      that nobody looks at");
    println!();
    println!("WHAT Q21 ADDS TO LIMIT ITS REACH");
    println!();
    println!("  - choice by cumulative work, never by chain length");
    println!(
        "  - rolling finality: no reorg beyond {} blocks ({} h)",
        k::MAX_REORG_DEPTH,
        k::MAX_REORG_DEPTH * k::TARGET_BLOCK_SECS / 3600
    );
    println!(
        "  - beyond {} blocks of depth, a fork must show +{} %",
        k::REORG_PENALTY_FROM_DEPTH,
        k::REORG_PENALTY_PCT_PER_BLOCK
    );
    println!("      work per additional block");
    println!("  - memory-hard proof of work: no hashpower rental market");
    println!("      exists for a new algorithm, and that is the real");
    println!("      protection of a small chain in its early days");
    println!("  - uncle rewards: the large miner loses their super-linear");
    println!("      advantage in propagation races");
    println!();
    println!("THE COST OF ROLLING FINALITY, STATED FRANKLY");
    println!();
    println!("  It does not remove the attack, it changes its nature. A network");
    println!(
        "  partition lasting more than {} blocks produces two chains that will",
        k::MAX_REORG_DEPTH
    );
    println!("  never reconcile on their own. A risk of silent rewriting is traded");
    println!("  for a risk of visible split. A split can be diagnosed and repaired;");
    println!("  a deep rewrite robs people without a sound.");
    Ok(())
}

/// Sets up an adopted state in a blank folder: validates the snapshot
/// (commitment, tip, authentication by the headers), then writes the header
/// store, the block bodies, and the sealed snapshot. Returns (height,
/// commitment).
///
/// A single implementation, shared by adoption from files
/// (`snapshot adopt`) and by peer-to-peer adoption (`node
/// --assume-commitment`).
fn stage_adopted_snapshot(
    datadir: &Path,
    network: Network,
    snapshot: &[u8],
    headers: &[q21_core::block::BlockHeader],
    bodies: &[q21_core::block::Block],
    tip: Hash256,
    commitment: Hash256,
) -> Result<(u64, Hash256), String> {
    use q21_core::state::{Snapshot, StateStore};
    use q21_core::store::{BlockStore, HeaderStore};

    let snap = Snapshot::from_portable_bytes(snapshot, network)
        .map_err(|e| format!("invalid snapshot: {e}"))?;
    Chain::adopt_snapshot(network, snap.clone(), headers, tip, commitment)
        .map_err(|e| format!("adoption refused: {e}"))?;
    // Only the authenticated path is kept, and the bodies up to its tip: see
    // `adopted_part`.
    let (headers, bodies) = q21_core::fast_sync::adopted_part(headers, bodies, tip);
    // The block bodies too, before the slightest byte on disk: a snapshot
    // server could deliver the real headers and arbitrary bodies.
    q21_core::fast_sync::check_bodies(network, &headers, &bodies)
        .map_err(|e| format!("adoption refused: {e}"))?;

    if blocks_path(datadir).exists()
        || state_path(datadir).exists()
        || headers_path(datadir).exists()
    {
        return Err(format!(
            "the folder {} already contains a chain: adoption is done only \
             into an empty folder",
            datadir.display()
        ));
    }
    create_private_dir(datadir)?;
    HeaderStore::new(headers_path(datadir))
        .append(&headers)
        .map_err(|e| e.to_string())?;
    let bs = BlockStore::new(blocks_path(datadir));
    for b in &bodies {
        bs.append(b).map_err(|e| e.to_string())?;
    }
    let key = q21_core::state::datadir_key(datadir).map_err(|e| e.to_string())?;
    StateStore::new_sealed(state_path(datadir), key)
        .save(&snap)
        .map_err(|e| e.to_string())?;

    // The trace of what was just taken on trust. Without it, the trust
    // granted today would be invisible tomorrow.
    write_adoption_record(
        datadir,
        &AdoptionRecord {
            height: snap.height,
            tip,
            commitment,
            legacy_commitment: false,
            revalidated: false,
        },
    )?;
    Ok((snap.height, snap.commitment()))
}

/// Revalidates an adopted folder: replays the whole history from genesis and
/// compares the result with the commitment that was taken on trust.
///
/// # What this command brings
///
/// Adopting a snapshot is a loan of trust. Rechecking the work and the
/// compiled-in anchors make it very hard to betray, but they do not replace
/// the only proof that really counts: doing the computation yourself. That is
/// what this command does — and it is what makes fast sync honest. It is no
/// longer a permanent act of faith, only a shortcut that ends up being
/// verified.
///
/// A disagreement is never silent: the record is not marked, and the command
/// fails loudly. A node whose adopted state cannot be reproduced is a node
/// that was deceived.
fn cmd_revalidate(datadir: &Path, args: &[String]) -> Result<(), String> {
    use q21_core::store::BlockArchive;

    let Some(record) = read_adoption_record(datadir) else {
        println!(
            "This folder does not come from an adoption: it has validated its whole\n\
             history itself. Nothing to revalidate."
        );
        return Ok(());
    };
    if record.revalidated {
        println!(
            "Already revalidated: the history up to height {} was replayed and\n\
             does reproduce the adopted commitment.",
            record.height
        );
        return Ok(());
    }

    // The block bodies: those of the folder, or the ones we are pointed to. An
    // adopted node precisely lacks the history from before the snapshot; it
    // has to be given to it.
    let bodies = match args.iter().position(|a| a == "--blocks") {
        Some(i) => PathBuf::from(
            args.get(i + 1)
                .ok_or("usage: q21 revalidate [--blocks <path/blocks.dat>]")?,
        ),
        None => blocks_path(datadir),
    };
    let network = match args.iter().position(|a| a == "--network") {
        Some(i) => network_from_name(
            args.get(i + 1)
                .ok_or("usage: --network <mainnet|testnet|regtest>")?,
        )?,
        // Without an indication, we ask the folder itself — which assumes a
        // wallet. A wallet-less node must name its network.
        None => load_state_with(datadir, None)
            .map(|e| e.chain.network)
            .map_err(|_| {
                "cannot deduce the network of this folder: specify \
                 --network <mainnet|testnet|regtest>"
                    .to_string()
            })?,
    };

    println!("Revalidation from genesis, with {}", bodies.display());
    let (archive, headers, _) =
        BlockArchive::open(&bodies, network).map_err(|e| format!("block file: {e:?}"))?;
    let archive = std::sync::Arc::new(archive);

    let order =
        Chain::block_tree(&headers).map_err(|e| format!("block index unreadable: {e:?}"))?;
    if (order.active.len() as u64) <= record.height {
        return Err(format!(
            "these block bodies only go up to height {}: at least {} are needed to\n\
             revalidate. Provide the block file of a full node with\n\
             --blocks.",
            order.active.len().saturating_sub(1),
            record.height
        ));
    }

    let genesis = archive
        .read(&order.active[0])
        .ok_or("the genesis block is missing from the file")?;
    let mut c = Chain::new(network, genesis);
    c.set_body_source(archive.clone());
    for id in order.active.iter().skip(1).take(record.height as usize) {
        let b = archive
            .read(id)
            .ok_or_else(|| format!("missing body for {}", id.to_hex()))?;
        let t = b.header.time;
        c.connect(&b, t + 1)
            .map_err(|e| format!("block {} refused at revalidation: {e:?}", b.header.height))?;
    }

    // The verdict: the recomputed state must reproduce, to the bit, the one
    // that was adopted on trust.
    let tip = c.tip_id();
    let commitment = if record.legacy_commitment {
        q21_core::legacy::legacy_state_commitment(&c)
    } else {
        c.state_commitment()
    };
    if tip != record.tip || commitment != record.commitment {
        return Err(format!(
            "REVALIDATION FAILED — the adopted state cannot be reproduced.\n\
             \n  height       {}\n  tip    expected {}\n         got      {}\n\
             \n  commitment expected {}\n             got      {}\n\
             \nThis node was deceived during its adoption: its monetary state does\n\
             not match the real history. Do not use it. Start again\n\
             from an empty folder, with a trusted snapshot and commitment.",
            record.height,
            record.tip.to_hex(),
            tip.to_hex(),
            record.commitment.to_hex(),
            commitment.to_hex()
        ));
    }

    write_adoption_record(
        datadir,
        &AdoptionRecord {
            // Verified: from now on the record holds the commitment under
            // the current labels.
            commitment: c.state_commitment(),
            legacy_commitment: false,
            revalidated: true,
            ..record
        },
    )?;
    println!(
        "Revalidation succeeded: the history replayed from genesis reproduces\n\
         exactly the state adopted at height {}.\n\
         This node no longer trusts anyone for its state.",
        c.height()
    );
    Ok(())
}

/// Downloads a snapshot from one of the given peers, the first one that
/// answers and whose commitment matches, then adopts it into the folder.
fn adopt_from_peers(
    datadir: &Path,
    network: Network,
    targets: &[String],
    tip: Hash256,
    commitment: Hash256,
) -> Result<(), String> {
    let magic = q21_core::net::magic_for(network);
    let mut last = String::from("no peer contacted");
    for target in targets {
        let addresses = match q21_core::bootstrap::resolve(target, network) {
            Ok(a) => a,
            Err(e) => {
                last = e;
                continue;
            }
        };
        for addr in addresses {
            println!("  downloading the snapshot from {addr}...");
            match q21_core::fast_sync::download_sync_snapshot(
                addr,
                magic,
                0,
                commitment,
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(600),
            ) {
                Ok(fetched) => {
                    let (h, emp) = stage_adopted_snapshot(
                        datadir,
                        network,
                        &fetched.snapshot,
                        &fetched.headers,
                        &fetched.bodies,
                        tip,
                        commitment,
                    )?;
                    println!("  snapshot adopted at height {h}, commitment {emp}.");
                    return Ok(());
                }
                Err(e) => {
                    eprintln!("  {addr}: {e}");
                    last = e;
                }
            }
        }
    }
    Err(format!(
        "no peer provided an adoptable snapshot. Last reason: {last}"
    ))
}

/// Minimum length of a token that guards spending methods.
///
/// Sixteen characters: beyond what can be guessed online, even without a
/// limit on attempts. The wallet launchers draw sixty-four.
const MIN_WALLET_TOKEN_LEN: usize = 16;

/// Can the RPC start with this token?
///
/// # The defect this closes
///
/// `--rpc-wallet` without `--rpc-token` started: the methods that move funds
/// answered without authentication on the loopback. The server's guards —
/// `Host` header, origin, `Content-Type` — stop a hostile web page, not
/// another program or another account on the same machine: a shared server,
/// a container, unprivileged malware. Any of them could call
/// `sendtoaddress`. The desktop wallet already drew a token; the command
/// line, on the other hand, left the option of not setting one.
///
/// An empty token is refused everywhere: it guards nothing and suggests the
/// opposite. A token that is too short is refused when it guards funds.
fn check_rpc_token(rpc_wallet: bool, token: Option<&str>) -> Result<(), String> {
    if let Some(j) = token {
        if j.trim().is_empty() {
            return Err("refused: the RPC token is empty.".into());
        }
    }
    if !rpc_wallet {
        return Ok(());
    }
    match token {
        None => Err(
            "refused: --rpc-wallet without a token. The wallet methods move funds,\n\
             \x20      and any program on this machine could call them.\n\
             \x20      Add --rpc-token-file <path> (a file readable only by you),\n\
             \x20      or use `q21 wallet`, which draws a token at every launch."
                .into(),
        ),
        Some(j) if j.trim().chars().count() < MIN_WALLET_TOKEN_LEN => Err(format!(
            "refused: with --rpc-wallet, the token must be at least \
             {MIN_WALLET_TOKEN_LEN} characters long."
        )),
        Some(_) => Ok(()),
    }
}

/// Reads an RPC token from a file: first line, whitespace removed.
///
/// On Unix, a file readable by other accounts is reported: the token is no
/// better guarded there than on the command line.
fn read_rpc_token(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("--rpc-token-file {}: {e}", path.display()))?;
    let token = text.lines().next().unwrap_or("").trim().to_string();
    if token.is_empty() {
        return Err(format!(
            "--rpc-token-file {}: the file is empty",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(path) {
            if m.permissions().mode() & 0o077 != 0 {
                eprintln!(
                    "warning: {} is readable by other accounts. chmod 600 {}",
                    path.display(),
                    path.display()
                );
            }
        }
    }
    Ok(token)
}

fn cmd_node(datadir: &Path, args: &[String]) -> Result<(), String> {
    use q21_core::net::Node;
    use std::sync::atomic::Ordering;

    let mut listen_on: Option<String> = None;
    // Set by the wallet for its listen through Tor: see below.
    let mut listen_any_free = false;
    let mut connect_to: Vec<String> = Vec::new();
    let mut mine = false;
    let mut duration = 0u64;
    let mut rpc: Option<String> = None;
    let mut rpc_token: Option<String> = None;
    // Domain name under which this node is published. See below: it is only
    // accepted on a wallet-less node.
    let mut rpc_public: Option<String> = None;
    let mut rpc_wallet = false;
    #[cfg(feature = "mldsa")]
    let mut accept_anyone = false;
    let mut threads: usize = 0;
    let mut target_peers: usize = 8;
    let mut quiet = false;
    let mut address_index = false;
    let mut prune = false;
    let mut forced_network: Option<Network> = None;
    // Audit builds only: the lab's activation height of policy outputs.
    #[cfg(feature = "audit")]
    let mut audit_activation: Option<u64> = None;
    // And that of `Forfeit` (see `q21_core::forfeit`).
    #[cfg(feature = "audit")]
    let mut audit_forfeit: Option<u64> = None;
    let mut no_bootstrap = false;
    let mut upnp = false;
    // Tor (0.4.7): `--tor` finds the local Tor, `--proxy` names any SOCKS5
    // proxy. See `q21_core::socks`.
    let mut tor = false;
    let mut proxy_arg: Option<String> = None;
    let mut onion_arg: Option<String> = None;
    let mut assume_commitment: Option<String> = None;
    let mut assume_tip: Option<String> = None;
    let mut block_memory: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--assume-commitment" if i + 1 < args.len() => {
                assume_commitment = Some(args[i + 1].clone());
                i += 2;
            }
            "--assume-tip" if i + 1 < args.len() => {
                assume_tip = Some(args[i + 1].clone());
                i += 2;
            }
            "--listen" if i + 1 < args.len() => {
                listen_on = Some(args[i + 1].clone());
                i += 2;
            }
            "--connect" | "--bootstrap" if i + 1 < args.len() => {
                connect_to.push(args[i + 1].clone());
                i += 2;
            }
            // A public node does not want the built-in bootstrap list: it
            // **is** the bootstrap. Without this, two entry points of the same
            // network would spend their time calling each other.
            "--no-bootstrap" => {
                no_bootstrap = true;
                i += 1;
            }
            "--upnp" => {
                upnp = true;
                i += 1;
            }
            "--listen-any-free" => {
                listen_any_free = true;
                i += 1;
            }
            "--tor" => {
                tor = true;
                i += 1;
            }
            "--proxy" if i + 1 < args.len() => {
                proxy_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--onion" if i + 1 < args.len() => {
                onion_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--rpc" if i + 1 < args.len() => {
                rpc = Some(args[i + 1].clone());
                i += 2;
            }
            "--rpc-token" if i + 1 < args.len() => {
                rpc_token = Some(args[i + 1].clone());
                i += 2;
            }
            // The token read from a file. On the command line, it is readable
            // by any account on the machine in `/proc/<pid>/cmdline` — exactly
            // the ones it protects against.
            "--rpc-token-file" if i + 1 < args.len() => {
                rpc_token = Some(read_rpc_token(Path::new(&args[i + 1]))?);
                i += 2;
            }
            #[cfg(feature = "mldsa")]
            "--accept-channels-from-anyone" => {
                accept_anyone = true;
                i += 1;
            }
            #[cfg(not(feature = "mldsa"))]
            "--accept-channels-from-anyone" => {
                return Err(
                    "--accept-channels-from-anyone: this program was built without private \
                     channels, so nobody can open one to it"
                        .to_string(),
                )
            }
            "--rpc-wallet" => {
                rpc_wallet = true;
                i += 1;
            }
            "--rpc-public" if i + 1 < args.len() => {
                rpc_public = Some(args[i + 1].clone());
                i += 2;
            }
            "--mine" => {
                mine = true;
                i += 1;
            }
            // The status report every two seconds is valuable when running a
            // node, and harmful in a wallet: it drowned the address to open
            // under dozens of identical lines, to the point that a user
            // believed nothing was happening.
            "--quiet" => {
                quiet = true;
                i += 1;
            }
            "--seconds" if i + 1 < args.len() => {
                duration = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--peers" if i + 1 < args.len() => {
                target_peers = args[i + 1].parse().unwrap_or(8);
                i += 2;
            }
            // The byte bound of the block bodies kept in memory. A refusal
            // rather than a guess: a typo must not leave a small machine
            // with the bound of a large one.
            "--block-memory" if i + 1 < args.len() => {
                block_memory = Some(parse_block_memory(&args[i + 1])?);
                i += 2;
            }
            // The address index is paid for in disk space and in writes at
            // every block. A bare node has no need for it; the wallet turns it
            // on (see `cmd_wallet`), because its explorer and its history
            // depend on it. See `q21_core::index`.
            "--address-index" => {
                address_index = true;
                i += 1;
            }
            // Pruning keeps on disk what the node may still need to reread —
            // the reorg window and the history window — and summarizes the
            // rest in the snapshot. See `prune_if_useful`.
            "--prune" => {
                prune = true;
                i += 1;
            }
            // A bootstrap node has no wallet: it must therefore be told which
            // chain it is. With a wallet, the wallet carries the answer and
            // this option becomes a check.
            "--network" if i + 1 < args.len() => {
                forced_network = Some(network_from_name(&args[i + 1])?);
                i += 2;
            }
            // A lab that must cross a real activation height of policy
            // outputs, on regtest or testnet. Not in a release build: there,
            // this option does not exist.
            #[cfg(feature = "audit")]
            "--audit-policy-activation" if i + 1 < args.len() => {
                audit_activation = Some(
                    args[i + 1]
                        .parse()
                        .ok()
                        .filter(|h| *h >= 1)
                        .ok_or("--audit-policy-activation: a height of 1 or more")?,
                );
                i += 2;
            }
            #[cfg(feature = "audit")]
            "--audit-forfeit-activation" if i + 1 < args.len() => {
                audit_forfeit = Some(
                    args[i + 1]
                        .parse()
                        .ok()
                        .filter(|h| *h >= 1)
                        .ok_or("--audit-forfeit-activation: a height of 1 or more")?,
                );
                i += 2;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }

    check_rpc_token(rpc_wallet, rpc_token.as_deref())?;
    // Before anything is loaded: replaying the chain already validates.
    #[cfg(feature = "audit")]
    if let Some(h) = audit_activation {
        let network = forced_network
            .filter(|n| *n != Network::Mainnet)
            .ok_or("--audit-policy-activation requires --network regtest or testnet")?;
        q21_core::policy::audit_set_activation_height(network, h);
        eprintln!(
            "warning: audit build: policy outputs activate at block {h} on {network:?} \
             in this process, not at the height this release schedules"
        );
    }
    #[cfg(feature = "audit")]
    if let Some(h) = audit_forfeit {
        let network = forced_network
            .filter(|n| *n != Network::Mainnet)
            .ok_or("--audit-forfeit-activation requires --network regtest or testnet")?;
        q21_core::forfeit::audit_set_activation_height(network, h);
        eprintln!(
            "warning: audit build: penalties without a signature activate at block {h} on \
             {network:?} in this process, not at the height this release schedules"
        );
    }
    if rpc_wallet && std::env::args().any(|a| a == "--rpc-token") && cfg!(unix) {
        eprintln!(
            "warning: --rpc-token on the command line is readable by any\n\
             \x20              account on this machine (ps, /proc). With --rpc-wallet, prefer\n\
             \x20              --rpc-token-file <path>, a file readable only by you."
        );
    }

    // The shutdown handler is installed before anything else: a Ctrl-C
    // during loading must already be heard.
    if !q21_core::shutdown::install() {
        eprintln!(
            "warning: the system refused the shutdown handler.\n               A Ctrl-C will kill the process without writing the snapshot or the mempool."
        );
    }

    // --- Fast sync: adopt a peer's snapshot before loading.
    //
    // If the operator provides a trusted commitment and tip, and the folder
    // is blank, we download a snapshot from a peer and adopt it — after
    // checking that its commitment matches the given value. The loading that
    // follows then resumes from the adopted state, and ordinary sync catches
    // up with the tip. A folder that is already populated is never touched.
    if let (Some(ch), Some(th)) = (&assume_commitment, &assume_tip) {
        // The snapshot download connects directly: through Tor it would
        // reveal the very address the person asked to hide.
        if tor || proxy_arg.is_some() {
            return Err("--assume-commitment does not go through Tor: sync from \
                        genesis with --tor, or adopt the snapshot first without it"
                .into());
        }
        let network = forced_network.ok_or(
            "--assume-commitment requires --network: a new node has no \
             wallet to infer the chain from",
        )?;
        if blocks_path(datadir).exists() {
            eprintln!("  this folder already contains a chain: adoption is ignored.");
        } else {
            let commitment = Hash256::from_hex(ch.trim())
                .ok_or("--assume-commitment: 64 hexadecimal characters expected")?;
            let tip = Hash256::from_hex(th.trim())
                .ok_or("--assume-tip: 64 hexadecimal characters expected")?;
            let mut targets: Vec<String> = connect_to.clone();
            if targets.is_empty() && !no_bootstrap {
                targets = q21_core::bootstrap::builtin_bootstrap(network)
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
            }
            if targets.is_empty() {
                return Err(
                    "no peer to download the snapshot from: give --bootstrap <host>".into(),
                );
            }
            adopt_from_peers(datadir, network, &targets, tip, commitment)?;
        }
    }

    // --- The RPC does not leave the machine unless you have said so twice.
    //
    // The `Host` header check already refuses any request that does not
    // present itself as local, and the token guards each method. But binding
    // the service to a public interface remains a decision that can be made
    // absent-mindedly — by copying the P2P listening address, for example —
    // and its consequences are not visible: the service answers, it simply
    // answers everyone.
    //
    // On a bootstrap server, P2P must be reachable and RPC must not. The two
    // options look too much alike to let the confusion pass silently.
    if let Some(address) = &rpc {
        let local = address.starts_with("127.")
            || address.starts_with("localhost:")
            || address.starts_with("[::1]");
        if !local {
            if rpc_token.is_none() {
                return Err(format!(
                    "refused: --rpc {address} leaves the loopback and no token \n                       is provided. Any machine that can reach you could query\n                       this node.\n\n                       Stay local:   --rpc 127.0.0.1:21080\n                       Or require a token: --rpc-token <secret>"
                ));
            }
            eprintln!(
                "WARNING: the RPC listens on {address}, off the loopback.\n\
                 \x20              The Host header check will refuse requests that do not\n\
                 \x20              present themselves as local, but the service is reachable.\n\
                 \x20              A bootstrap node has no reason to expose its RPC."
            );
        }
    }

    // --- Publishing an explorer is never publishing a wallet.
    //
    // `--rpc-public` makes the server accept a domain name in the `Host`
    // header, which disarms the anti-DNS-rebinding guard for that name. That
    // is exactly what is needed for an explorer behind a reverse proxy, and
    // exactly what must never be done when funds are served on the same port.
    // The refusal is here, before anything starts, and it is not negotiable.
    if let Some(name) = &rpc_public {
        if rpc_wallet || wallet_path(datadir).exists() {
            return Err(format!(
                "refused: --rpc-public {name} publishes this node on the Internet, and this folder
                       carries a wallet. A public explorer is started from a
                       wallet-less folder:

                       q21 --datadir <wallet-less-folder> node --network testnet \\
                           --rpc 127.0.0.1:21080 --rpc-public {name}"
            ));
        }
        if rpc.is_none() {
            return Err("--rpc-public requires --rpc <address>".to_string());
        }
    }

    // --- The RPC answers from the first second.
    //
    // Its server starts before anything is loaded: a start replays up to a
    // whole window of blocks and restores the saved pool, minutes on a busy
    // machine with full blocks, and nothing answered meanwhile, not even to
    // say the node was starting (a test script killed a wallet that was only
    // starting). Until the node is ready, the two pages are served as always
    // and every RPC call gets HTTP 503 with what the start is doing (see
    // `StartStatus`); no method runs, so nothing is served from a chain or a
    // pool half loaded. The checks of the token and of the account run
    // first, as always.
    let start_status = std::sync::Arc::new(StartStatus::new());
    let rpc_ready: std::sync::Arc<std::sync::OnceLock<q21_core::rpc::RpcContext>> =
        std::sync::Arc::new(std::sync::OnceLock::new());
    let _server = if let Some(address) = &rpc {
        let ready = rpc_ready.clone();
        let start = start_status.clone();
        let handler = move |req: q21_core::http::Request, public: bool| {
            serve(ready.get(), &start, req, public)
        };
        // The explorer shell is served without a token: it carries no data,
        // and it is the one that asks the user for the token. Every RPC
        // method stays behind authentication.
        // The two static shells. They carry no data: it is the JavaScript that
        // queries the RPC, and the RPC requires the token.
        const PUBLICS: &[&str] = &["/", "/index.html", "/wallet", "/wallet.html"];
        let h = match &rpc_public {
            // Public explorer: no token — it is meant to be read by anyone —
            // but a declared name, and no wallet served, which the refusal
            // above has already guaranteed.
            Some(name) => q21_core::http::serve_public_web(address, name.clone(), move |req| {
                handler(req, true)
            })
            .map_err(|e| e.to_string())?,
            // Started by `wallet` or `explorer`: the browser received a
            // launch token, not the session token. The server exchanges it
            // once, after which it is worth nothing.
            None => match (rpc_token.clone(), NODE_LAUNCH_TOKEN.get()) {
                (Some(token), Some(launch_token)) => q21_core::http::serve_with_launch_token(
                    address,
                    token,
                    launch_token.clone(),
                    PUBLICS,
                    move |req| handler(req, false),
                )
                .map_err(|e| e.to_string())?,
                (token, _) => {
                    q21_core::http::serve_with_public(address, token, PUBLICS, move |req| {
                        handler(req, false)
                    })
                    .map_err(|e| e.to_string())?
                }
            },
        };

        // In quiet mode, the launcher has already said everything: repeating
        // the address and the warnings would only lengthen what the user
        // must read to find the link.
        if !quiet {
            println!("  RPC and explorer on http://{}", h.addr);
            if rpc_wallet {
                println!("  WARNING: wallet methods enabled on this port.");
            } else {
                println!("  Wallet disabled (--rpc-wallet to enable it).");
            }
            if rpc_token.is_some() {
                // --- This message used to suggest the token in the address.
                //
                // `?token=...` stopped opening anything — an address ends up
                // in the browser history, in the logs of a reverse proxy and
                // in the `Referer` header — but this piece of advice survived
                // the fix, and thus invited people to do exactly what had
                // just been forbidden.
                println!("  Token required. The pages ask for it when opened.");
            }
        }
        Some(std::sync::Arc::new(h))
    } else {
        None
    };

    // Audit builds only: a pause between the start of the RPC server and the
    // loading of the chain, so that a test can see what a starting node
    // answers. Not in a release build.
    #[cfg(feature = "audit")]
    if let Some(ms) = std::env::var("Q21_AUDIT_START_PAUSE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        std::thread::sleep(std::time::Duration::from_millis(ms.min(60_000)));
    }

    let mut state = load_state_reporting(datadir, forced_network, Some(&start_status))?;
    let wallet_less = state.wallet_less;

    // --- What a wallet-less node does not do.
    //
    // Mining on a shell would send the subsidy to a key derived from a seed
    // that is written nowhere: the coin would be created, valid, and lost at
    // the first restart. Better to refuse loudly than to produce money that
    // nobody will ever be able to spend.
    if wallet_less {
        if mine {
            return Err("--mine requires a wallet: without one, the subsidy \
                        would go to a key that will die with the process.\n                          Create one (q21 init testnet), or remove --mine."
                .into());
        }
        if rpc_wallet {
            return Err("--rpc-wallet requires a wallet.".into());
        }
        println!("  wallet-less: no wallet method served");
    }
    let network = state.chain.network;
    let start_height = state.chain.height();
    if let Some(mib) = block_memory {
        state.chain.set_body_budget(mib * 1024 * 1024);
        if mib * 1024 * 1024 != q21_core::consensus::BODY_BUDGET_BYTES {
            println!("  block memory: {mib} MiB of recent block bodies kept in memory");
        }
    }
    state.chain.set_mining_threads(threads);
    let effective_threads = state.chain.mining_threads();
    let last_tip = state.last_tip;
    let node = std::sync::Arc::new(Node::new(network, state.chain));
    // The seals of the sealed channels of the network, kept and passed on by
    // every node, whether its own wallet has such a channel or not. Nothing
    // depends on them: a node that cannot start their threads runs without.
    if let Err(e) = node.keep_seals(Some(datadir)) {
        eprintln!("warning: this node keeps no seals: {e}");
    }
    let wallet = std::sync::Arc::new(std::sync::Mutex::new(state.wallet));
    q21_core::shutdown::not_left_half_changed(vec![
        node.lock_probe(),
        q21_core::shutdown::probe(&wallet),
    ]);
    let archive = state.archive.clone();
    // The journal is plugged in before a single block can come in: every
    // accepted block — including those received from the network, and those
    // of side branches — is written to disk at the moment it is accepted.
    node.set_journal(archive.clone());

    // Payment channels run where policy outputs can appear — regtest, and
    // testnet — on a node that serves its wallet over RPC: the manager owns
    // the engines, the node routes channel messages to it, and these hooks
    // move funding, closes and penalties through the ordinary mempool and
    // relay. On testnet it is installed at once, before the activation height:
    // until the tip reaches it the channel RPC that opens, pays or closes
    // refuses, and no channel message is sent (see `policy::reached`). On
    // mainnet, or without a wallet, no manager is installed and the channel
    // RPC refuses cleanly.
    //
    // Installed before the node listens or dials anyone. The capability and
    // the stable channel node id travel in our `Version`, and a peer that
    // completed its handshake before the manager existed was never told we
    // speak channels nor offered the reestablish of a reloaded channel: after
    // a restart, every reloaded channel stayed unbound from its peer.
    // The payments the holder asked to hold until the network lets them in,
    // read back from their file: only where the wallet methods are served,
    // the only place they can be held. Shared by the RPC and by the channel
    // hooks below, which must leave what they set aside untouched.
    let held_payments: std::sync::Arc<q21_core::held::HeldPayments> =
        std::sync::Arc::new(if rpc_wallet && !wallet_less {
            q21_core::held::HeldPayments::open(datadir)
        } else {
            Default::default()
        });
    q21_core::shutdown::not_left_half_changed(vec![held_payments.lock_probe()]);

    #[cfg(feature = "mldsa")]
    let channel_manager: Option<std::sync::Arc<q21_core::channel::manager::ChannelManager>> =
        if q21_core::policy::may_appear_on(network) && rpc_wallet && rpc.is_some() {
            use q21_core::channel::manager::{ChannelManager, Hooks};
            use q21_core::rpc::CHANNEL_FUND_FEE;
            use q21_core::tx::{Transaction, TxOut};

            let folder = datadir.to_path_buf();
            let mut seed = wallet.lock().unwrap().channel_seed();
            // A wallet on another scheme than the channels' could never
            // spend an output of the channel scheme paid to one of its own
            // addresses. Its channels — opened before such wallets were
            // refused — pay the node's identity address instead, an address
            // of the channel scheme that `identitysweep` brings back to the
            // wallet.
            let channel_scheme = q21_core::channel::keys::CHANNEL_SCHEME;
            let off_scheme = wallet.lock().unwrap().scheme() != channel_scheme;
            let identity_address = q21_core::sig::pubkey_hash(
                channel_scheme,
                q21_core::channel::keys::NodeIdentity::derive(&seed).pubkey(),
            );
            let jdir = datadir.join("channels");
            let _ = create_private_dir(&jdir);

            let w_fund = wallet.clone();
            let n_fund = node.clone();
            let h_fund = held_payments.clone();
            let folder_fund = folder.clone();
            let fund = Box::new(
                move |_cid: q21_core::hash::Hash256,
                      funding_output: TxOut|
                      -> Result<Transaction, String> {
                    // No new funding once a shutdown is asked for: it would be
                    // signed after the wallet and the pool are written.
                    let _sending = q21_core::shutdown::begin_send()
                        .ok_or_else(|| "the node is shutting down".to_string())?;
                    // Built and signed only: the manager broadcasts it once the
                    // acceptor has signed our first commitment.
                    let mut w = w_fund.lock().map_err(|_| "wallet locked".to_string())?;
                    // What held payments set aside stays untouched, now
                    // that the coins are chosen (see `sign_channel_funding`).
                    let tx = q21_core::rpc::sign_channel_funding(
                        &n_fund,
                        &h_fund,
                        &mut w,
                        funding_output,
                        CHANNEL_FUND_FEE,
                    )?;
                    // Held back under the same wallet lock that chose them:
                    // the funding goes out only after the peer's FundingSigned.
                    let coins: Vec<_> = tx.inputs.iter().map(|i| i.prev_out).collect();
                    w.lock_coins(&coins);
                    let _ = write_wallet(&folder_fund, &w);
                    Ok(tx)
                },
            );

            // A splice: the wallet's coins for the addition and its fee, beside
            // the channel's funding output, which the channel signs itself.
            let w_splice = wallet.clone();
            let n_splice = node.clone();
            let h_splice = held_payments.clone();
            let folder_splice = folder.clone();
            let splice = Box::new(
                move |_cid: q21_core::hash::Hash256,
                      funding: q21_core::tx::OutPoint,
                      funding_output: TxOut,
                      new_output: TxOut,
                      sequence: u32|
                      -> Result<Transaction, String> {
                    let _sending = q21_core::shutdown::begin_send()
                        .ok_or_else(|| "the node is shutting down".to_string())?;
                    let mut w = w_splice.lock().map_err(|_| "wallet locked".to_string())?;
                    let tx = q21_core::rpc::sign_channel_splice(
                        &n_splice,
                        &h_splice,
                        &mut w,
                        funding,
                        funding_output,
                        new_output,
                        CHANNEL_FUND_FEE,
                        sequence,
                    )?;
                    let coins: Vec<_> = tx.inputs.iter().map(|i| i.prev_out).collect();
                    w.lock_coins(&coins);
                    let _ = write_wallet(&folder_splice, &w);
                    Ok(tx)
                },
            );

            let n_b = node.clone();
            // A penalty is rebroadcast at every block until it confirms: one
            // already in our pool is announced again rather than refused, so
            // peers that missed it (or dropped it) get another chance at it.
            let broadcast = Box::new(move |tx: &Transaction| -> Result<(), String> {
                let txid = match n_b
                    .with_chain_and_mempool(|c, m| m.accept_local(tx, &c.utxo, network, c.height()))
                {
                    Ok(txid) => txid,
                    Err(q21_core::mempool::MempoolError::AlreadyPresent) => tx.txid(),
                    Err(e) => return Err(format!("{e:?}")),
                };
                n_b.announce_tx(txid);
                Ok(())
            });

            let w_sweep = wallet.clone();
            let folder_sweep = folder.clone();
            // A sweep, penalty or claim pays a fresh wallet address at broadcast
            // time; persist it at once so a crash cannot leave the recovered
            // funds paying an address the reloaded wallet has forgotten.
            let sweep_address = Box::new(move || {
                if off_scheme {
                    return identity_address;
                }
                let mut w = w_sweep.lock().unwrap();
                let h = w.new_address().hash;
                let _ = write_wallet(&folder_sweep, &w);
                h
            });
            // A cooperative close pays this address; it must be a real wallet
            // address so the funds are scanned and spendable, not a channel key.
            let w_payout = wallet.clone();
            let folder_payout = folder.clone();
            let payout_address = Box::new(move || {
                if off_scheme {
                    return identity_address;
                }
                let mut w = w_payout.lock().unwrap();
                let h = w.new_address().hash;
                // Persist at once: a fresh address must survive a crash, or the
                // close output would pay an address the reloaded wallet forgot.
                let _ = write_wallet(&folder_payout, &w);
                h
            });

            // The coins of a funding signed and not yet confirmed, held back
            // from every other spend of the wallet.
            let w_reserve = wallet.clone();
            let reserve = Box::new(move |tx: &Transaction, hold: bool| {
                let coins: Vec<_> = tx.inputs.iter().map(|i| i.prev_out).collect();
                if let Ok(mut w) = w_reserve.lock() {
                    if hold {
                        w.lock_coins(&coins);
                    } else {
                        w.unlock_coins(&coins);
                    }
                }
            });

            let mgr = std::sync::Arc::new(ChannelManager::new(
                network,
                q21_core::mempool::MIN_FEE_RATE,
                seed,
                jdir,
                // The network's terms: short on regtest, days on testnet.
                q21_core::channel::terms(network).default_delay,
                q21_core::channel::terms(network).funding_depth,
                Hooks {
                    fund,
                    splice,
                    broadcast,
                    sweep_address,
                    payout_address,
                    reserve,
                },
            ));
            // The manager holds its own copy, wiped when it is dropped.
            q21_core::kdf::wipe(&mut seed);
            // An opening is accepted by itself only from someone whose words
            // the holder confirmed; the others wait for that on the page.
            if accept_anyone {
                println!("  Channels: accepted from anyone (--accept-channels-from-anyone).");
            } else {
                let book = wallet.clone();
                mgr.set_known(Box::new(move |owner| {
                    let book = book.lock().unwrap_or_else(|e| e.into_inner());
                    book.contacts().get(owner).is_some_and(|c| c.is_verified())
                }));
            }
            // A close, a sweep or a penalty pays a wallet address as an
            // output of the channel scheme: a wallet on another scheme could
            // never spend it. Such a wallet opens and accepts no channel.
            if off_scheme {
                let wallet_scheme = wallet.lock().unwrap().scheme();
                mgr.refuse_opens(&format!(
                    "payment channels need a wallet on {}; this wallet is on {}",
                    channel_scheme.name(),
                    wallet_scheme.name()
                ));
                let journaled = mgr.list().len();
                if journaled > 0 {
                    eprintln!(
                        "  note: this wallet is on {}: close its {journaled} payment channel(s) \
                         alone (channelclose with force); the funds come back to the identity \
                         address, and identitysweep brings them to the wallet.",
                        wallet_scheme.name()
                    );
                }
            }
            // Every channel frame travels in an authenticated session: the
            // transport is what the node talks to, the manager behind it.
            node.set_channel_sink(q21_core::channel::link::ChannelTransport::new(mgr.clone()));
            // The same identity signs where this wallet can be reached, once
            // it owns a name: see `Node::announce_reach`.
            let signer = mgr.clone();
            node.set_reach_signer(q21_core::net::ReachSigner {
                pubkey: mgr.identity().pubkey().to_vec(),
                sign: std::sync::Arc::new(move |m: &q21_core::hash::Hash256| {
                    signer.identity().sign(m)
                }),
            });
            // Channels reloaded from the journal may already be funded to depth
            // (the funding confirmed while this node was down): confirm them now
            // so they open without waiting for the next block.
            node.rescan_channels();
            let st = q21_core::policy::status(network, node.height());
            if !st.active {
                println!(
                    "  channels: open at block {} ({} blocks to go)",
                    st.activation_height.unwrap_or(u64::MAX),
                    st.blocks_remaining.unwrap_or(u64::MAX)
                );
            }
            Some(mgr)
        } else {
            None
        };

    // --- Tor: every outgoing connection through the proxy, or none.
    //
    // Set before the first connection. If Tor cannot be found or started,
    // the node still uses the usual port and every connection fails:
    // connecting in the clear instead would reveal exactly what the person
    // wanted to hide.
    //
    // Where `--tor` takes its Tor from, in this order (see
    // `q21_core::tor_process`):
    //
    // 1. the one shipped in the archive (`tor/` next to the program), started
    //    by the node: nothing to install, nothing to keep open;
    // 2. a Tor already running on this machine (the Tor service on 9050, Tor
    //    Browser on 9150);
    // 3. a `tor` on the PATH, started by the node.
    // The wallet's listen through Tor: the network's port when it is free on
    // this computer, otherwise one the system picks. A program of another
    // account on that port, a second wallet, or a node kept the wallet from
    // starting at all (red-team campaign 8, third round). Tor forwards the
    // onion address to whichever port is used: the address does not change.
    if listen_any_free {
        let wanted: Option<std::net::SocketAddr> = listen_on
            .as_deref()
            .and_then(|a| q21_core::bootstrap::listen_address(a, network).parse().ok());
        if let Some(s) = wanted.filter(|s| s.ip().is_loopback()) {
            if std::net::TcpListener::bind(s).is_err() {
                if let Ok(free) =
                    std::net::TcpListener::bind((s.ip(), 0)).and_then(|l| l.local_addr())
                {
                    println!(
                        "  port {} is taken on this computer: listening on {} instead, \
                         behind Tor",
                        s.port(),
                        free.port()
                    );
                    listen_on = Some(free.to_string());
                }
            }
        }
    }
    let listen_socket: Option<std::net::SocketAddr> = listen_on
        .as_deref()
        .and_then(|a| q21_core::bootstrap::listen_address(a, network).parse().ok());
    let listens_publicly = listen_socket
        .map(|s| !s.ip().is_loopback())
        .unwrap_or(false);
    let mut managed_tor: Option<std::sync::Arc<q21_core::tor_process::ManagedTor>> = None;
    let mut tor_source = String::new();
    let tor_unreachable =
        std::net::SocketAddr::from(([127, 0, 0, 1], q21_core::socks::TOR_SERVICE_PORT));
    let proxy: Option<std::net::SocketAddr> = match (&proxy_arg, tor) {
        (Some(p), _) => {
            tor_source = "proxy".to_string();
            Some(
                p.parse().map_err(|_| {
                    format!("--proxy {p}: expected an address such as 127.0.0.1:9050")
                })?,
            )
        }
        (None, true) => {
            let bundled = q21_core::tor_process::find_bundled_next_to_program();
            let running = if bundled.is_none() {
                q21_core::socks::find_local_tor()
            } else {
                None
            };
            let executable = match (&bundled, running) {
                (Some(b), _) => Some(b.clone()),
                (None, None) => q21_core::tor_process::find_on_path(),
                (None, Some(_)) => None,
            };
            if let Some(a) = running {
                tor_source = "system".to_string();
                println!("  Tor: using the Tor already running on {a}");
                Some(a)
            } else if let Some(exe) = executable {
                // A node that listens gets an onion service of its own, unless
                // it was given one by hand (`--onion`): the network reaches it
                // through Tor, and nobody edits a configuration file.
                // Tor forwards to where this node listens: the loopback when
                // it listens everywhere (or on the loopback), its own address
                // otherwise.
                let hidden_service = if onion_arg.is_none() {
                    listen_socket.map(|s| {
                        let target = if s.ip().is_unspecified() {
                            std::net::SocketAddr::from(([127, 0, 0, 1], s.port()))
                        } else {
                            s
                        };
                        (q21_core::bootstrap::default_port(network), target)
                    })
                } else {
                    None
                };
                let options = q21_core::tor_process::Options {
                    executable: exe.clone(),
                    data_dir: datadir.join("tor"),
                    hidden_service,
                };
                match q21_core::tor_process::ManagedTor::start(&options) {
                    Ok(t) => {
                        tor_source = if bundled.is_some() {
                            "bundled"
                        } else {
                            "system"
                        }
                        .to_string();
                        println!(
                            "  Tor: started {} — it takes from a few seconds to a minute to connect",
                            exe.display()
                        );
                        let a = t.socks();
                        managed_tor = Some(std::sync::Arc::new(t));
                        Some(a)
                    }
                    Err(e) => {
                        // An antivirus that blocks the bundled Tor must not
                        // also hide a Tor Browser left open.
                        match q21_core::socks::find_local_tor() {
                            Some(a) => {
                                tor_source = "system".to_string();
                                eprintln!(
                                    "  Tor could not be started ({}): {e}. Using the Tor already \
                                     running on {a}.",
                                    exe.display()
                                );
                                Some(a)
                            }
                            None => {
                                eprintln!(
                                    "  Tor could not be started ({}): {e}. This node will not \
                                     connect in the clear: it waits for Tor.",
                                    exe.display()
                                );
                                Some(tor_unreachable)
                            }
                        }
                    }
                }
            } else {
                eprintln!(
                    "  Tor not found: no tor/ folder next to the program, no Tor of this account \
                     or of the system listening on 127.0.0.1:9050 nor 9150, no tor on the PATH. \
                     This node will not connect in the clear: it waits for Tor on 127.0.0.1:9050."
                );
                Some(tor_unreachable)
            }
        }
        (None, false) => None,
    };
    // --- The onion service a started Tor creates, announced once Tor has
    // written its name (at once on a known key, a few seconds on a new one).
    // A weak reference: the thread must not keep Tor alive when the node
    // stops or fails early.
    if let Some(t) = managed_tor.as_ref().filter(|t| t.serves_onion()) {
        let weak = std::sync::Arc::downgrade(t);
        let node = node.clone();
        let port = q21_core::bootstrap::default_port(network);
        let _ = std::thread::Builder::new()
            .name("tor-onion".to_string())
            .spawn(move || {
                for _ in 0..180 {
                    let Some(t) = weak.upgrade() else {
                        return;
                    };
                    if let Some(name) = t.onion_name() {
                        if let Some(own) = q21_core::wire::OnionAddr::parse(&name, port) {
                            println!(
                                "  Tor: this node is reachable as {}:{}",
                                own.host(),
                                own.port
                            );
                            node.set_own_onion(Some(own));
                        }
                        return;
                    }
                    // A Tor that stopped before writing its name is started
                    // again by the maintenance loop: keep waiting for it.
                    drop(t);
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            });
    }
    // --- This node's own onion service, given by hand, announced to
    // protocol-4 peers.
    //
    // Tor creates the address (HiddenServiceDir) and forwards to the port
    // this node listens on; the node only needs to know its name. A node
    // that connects in the clear and listens only on the loopback would tie
    // the onion name to this machine's IP address in every peer's eyes:
    // refused. An entry point that listens on a public address is a
    // different case: its address is public anyway, and its onion name is
    // meant to be published next to it.
    if let Some(raw) = &onion_arg {
        let port = q21_core::bootstrap::default_port(network);
        let own = q21_core::wire::OnionAddr::parse(raw, port)
            .ok_or_else(|| format!("--onion {raw}: not a Tor v3 onion address"))?;
        if proxy.is_none() && !listens_publicly {
            return Err(
                "--onion needs --tor (or --proxy): announcing an onion service \
                        from a node that connects in the clear would link it to this \
                        machine's address. An entry point that listens on a public \
                        address (--listen 21121) may announce one without Tor."
                    .to_string(),
            );
        }
        println!(
            "  Tor: this node announces its onion service {}:{}",
            own.host(),
            own.port
        );
        node.set_own_onion(Some(own));
    }
    if let Some(p) = proxy {
        node.set_proxy(Some(p));
        println!("  Tor: every outgoing connection goes through {p}");
        if upnp {
            // Asking the router to open a port and announcing the public
            // address would undo everything Tor hides.
            println!("  Tor: the router port and the address announcement stay off");
            upnp = false;
        }
    }

    // --- The address index, if requested.
    //
    // Invariant held here, and it is deliberately coarse: **the index matches
    // the top of the chain exactly, or else it is rebuilt from zero**.
    // Nothing in between.
    //
    // The reason lies in the table of output owners, which answers "who owned
    // the output that this input spends". It is reloaded from the node's UTXO
    // set, which only knows the outputs **still alive**. If the index lagged a
    // few blocks behind, the outputs created before that lag and spent during
    // it would have disappeared from the UTXO set: the corresponding spends
    // would be attributed to nobody, and an address's screen would show its
    // receipts without its sends.
    //
    // Keeping a table that survives the lag would require journaling the
    // consumed outputs too, hence more disk and a new way of being wrong.
    // Rebuilding costs the price of a scan — the one the wallet already pays
    // — and cannot lie.
    // A pruned node cannot serve as an explorer: the address index and the
    // search point to block bodies it no longer has. We refuse at startup,
    // rather than serve answers full of holes.
    if prune && (address_index || rpc_public.is_some()) {
        return Err(
            "--prune can be combined neither with --address-index nor with --rpc-public: \
                    an explorer must keep the whole history."
                .into(),
        );
    }
    let index = if address_index {
        let mut i = q21_core::index::Index::open(&index_path(datadir));
        let (height, top_id) = node.with_chain(|c| (c.height(), c.active_at(c.height())));
        let in_sync = !i.is_empty() && i.height() == height && i.block_id(height) == top_id;
        if in_sync {
            node.with_chain(|c| i.prime(&c.utxo));
            println!("  address index: {} block(s) resumed", i.indexed_blocks());
            Some(std::sync::Arc::new(std::sync::Mutex::new(i)))
        } else {
            // Behind, ahead, or on another branch: the same steps as in the
            // node's loop take it back to the tip — from the last common
            // block, not from genesis, whenever the undo window allows it.
            if !i.is_empty() {
                println!(
                    "  address index: at block {}, the chain at {height}: catching up",
                    i.height()
                );
            }
            let start = std::time::Instant::now();
            let i = std::sync::Arc::new(std::sync::Mutex::new(i));
            while !follow_index(&i, &node, std::time::Duration::from_secs(10)) {
                if let Ok(g) = i.lock() {
                    println!("  address index: block {} of {}", g.height(), node.height());
                }
            }
            if let Ok(g) = i.lock() {
                println!(
                    "  address index: {} block(s), {} address(es), in {:.2} s",
                    g.indexed_blocks(),
                    g.known_addresses(),
                    start.elapsed().as_secs_f64()
                );
            }
            Some(i)
        }
    } else {
        None
    };

    // --- The mempool from the previous session.
    //
    // Each transaction goes through `accept` again, which revalidates it
    // against the chain as it is **now**. The chain may have moved on during
    // the shutdown: some are already confirmed, others have become
    // impossible. A mempool read back is never taken on trust.
    //
    // --- A tip change at startup is a reorganization.
    //
    // The node may come back on another tip than the one it stopped on: an
    // equal-work tie decided without a record, a damaged tail cut, a better
    // branch found on disk. No live reorganization happens then, and the
    // transactions of the blocks it left went back nowhere: every saved
    // payment chained on them was dropped below, and the wallet took their
    // coins for spendable again. They go back first, through the door of a
    // live reorganization (see `Mempool::return_abandoned`), and the saved pool
    // after them.
    let abandoned = match last_tip {
        Some(t) if t != node.with_chain(|c| c.tip_id()) => {
            node.with_chain(|c| c.abandoned_since(&t, &|id| archive.read(id)))
        }
        _ => Vec::new(),
    };
    let mut saved = q21_core::state::datadir_key(datadir)
        .ok()
        .map(|key| q21_core::state::MempoolStore::new(mempool_path(datadir), key))
        .filter(|store| store.exists())
        .and_then(|store| match store.load() {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("warning: mempool ignored ({e})");
                None
            }
        })
        .unwrap_or_default();
    // The wallet's own payments, written at each send: after a crash they are
    // all that is left of the pool, and without them a payment already
    // broadcast was forgotten — its coins shown free again, the payment gone
    // from the history, and a second payment could confirm beside the first
    // (challenge after campaign 14, C5-1). Replayed like the rest: one the
    // chain confirmed or made impossible meanwhile is refused.
    let mut own_sends = own_sends(datadir);
    if let Some(store) = &mut own_sends {
        let (own, warnings) = store.load();
        for w in warnings {
            eprintln!("warning: {w}");
        }
        let known: std::collections::HashSet<q21_core::hash::Hash256> =
            saved.iter().map(|t| t.txid()).collect();
        saved.extend(own.into_iter().filter(|t| !known.contains(&t.txid())));
    }
    if !abandoned.is_empty() || !saved.is_empty() {
        // The wallet's own payments are its own again: a full pool never
        // pushes them out of this node (see `Mempool::accept_local`). The flag
        // is not written with the pool; the wallet recognizes its keys in the
        // inputs.
        let own = |tx: &q21_core::tx::Transaction| -> bool {
            if wallet_less {
                return false;
            }
            let Ok(w) = wallet.lock() else {
                return false;
            };
            let scheme = w.scheme();
            tx.inputs.iter().any(|i| {
                !i.witness.pubkey.is_empty()
                    && w.owns(&q21_core::sig::pubkey_hash(scheme, &i.witness.pubkey))
            })
        };
        // The blocks left first, under one lock hold (see
        // `Mempool::restore_at_startup`); then the saved pool in slices, one
        // short hold each: the signatures of a full pool take seconds to
        // check, more on a busy machine, and nothing else could take the
        // lock meanwhile. Still before the listener, the first dial and the
        // file of the wallet's own payments.
        let returned = node.with_chain_and_mempool(|c, m| {
            m.return_abandoned(&abandoned, &c.utxo, network, c.height())
        });
        let mut restored = 0;
        let mut done = 0u64;
        start_status.set(START_RESTORING_POOL, 0, saved.len() as u64);
        for slice in saved.chunks(RESTORE_SLICE) {
            restored += node.with_chain_and_mempool(|c, m| {
                m.restore_saved(slice, &own, &c.utxo, network, c.height())
            });
            done += slice.len() as u64;
            start_status.set(START_RESTORING_POOL, done, saved.len() as u64);
        }
        if !abandoned.is_empty() {
            println!(
                "  tip changed while stopped: {} block(s) left, {returned} transaction(s) \
                 back in the pool",
                abandoned.len()
            );
        }
        if !saved.is_empty() {
            println!(
                "  mempool: {restored} transaction(s) restored out of {}",
                saved.len()
            );
        }
    }
    write_active_tip(datadir, &node.with_chain(|c| c.tip_id()));
    // From here on, each payment of this wallet is on disk the moment the
    // pool takes it; the file is brought up to date with what was restored.
    if let Some(mut store) = own_sends.filter(|_| !wallet_less) {
        node.with_mempool(|m| {
            m.set_local_sink(Box::new(move |all, new| store.write(all, new)));
            m.write_all_local();
        });
    }

    if !quiet {
        println!("Q21 node — network {network:?}, height {start_height}");
        // A node that started from a snapshot says so as long as it has not
        // verified things itself. Keeping quiet would let people believe it
        // validated a history it only trusted.
        warn_if_not_revalidated(datadir);
    }

    // State of the router port mapping, shared with the dedicated thread and
    // read by the RPC to display it honestly in the interface.
    let router_state: std::sync::Arc<std::sync::Mutex<String>> =
        std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let port_mapping: std::sync::Arc<std::sync::Mutex<Option<q21_core::nat::PortMapping>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));

    if let Some(a) = &listen_on {
        match node.listen(&q21_core::bootstrap::listen_address(a, network)) {
            Ok(local) => {
                println!("  listening on {local}");
                // Reachable and mining from the start: the blocks found leave
                // from this public address first, and can be linked to their
                // rewards. Said once, at launch; the wallet page says it too.
                if mine && !local.ip().is_loopback() {
                    eprintln!(
                        "  warning: this node is reachable and mines. The blocks it finds leave \
                         from its public address first: anyone watching the network can link \
                         that address to the rewards. To mine privately, mine from a node \
                         that does not listen."
                    );
                }
                // Layer 2: ask the router to open this port, in a dedicated
                // thread that renews the lease and announces our address.
                // Reserved for the wallet (`--upnp`): the public bootstrap
                // node has a direct address and does not need it.
                if upnp {
                    let port = local.port();
                    let node_for_router = node.clone();
                    let state = router_state.clone();
                    let mapping = port_mapping.clone();
                    let _ = std::thread::Builder::new()
                        .name("upnp".to_string())
                        .spawn(move || port_mapping_loop(port, node_for_router, state, mapping));
                }
            }
            // A bind failure must not prevent the WALLET from starting:
            // listening is a bonus there, not a requirement. We fall back to
            // client mode, which works exactly as before this version. But
            // when the user explicitly asked for `--listen` (a bootstrap
            // node), the failure stays fatal: that is precisely what they
            // wanted.
            Err(e) if upnp || listen_any_free => {
                println!(
                    "  cannot listen ({e}): this wallet starts in client mode. \
                     It connects out to the network, but is not reachable. Nothing is broken."
                );
                if let Ok(mut g) = router_state.lock() {
                    *g = format!("cannot listen ({e})");
                }
            }
            Err(e) => return Err(format!("cannot listen: {e}")),
        }
    }
    // --- Where we try to connect out to.
    //
    // Three sources, in this order: what the command line asks for, the
    // `bootstrap.txt` file of the folder, then the list built into the
    // binary. The first two win, because they come from the operator and the
    // third comes from me.
    let mut targets: Vec<String> = connect_to.clone();
    if !no_bootstrap {
        targets.extend(q21_core::bootstrap::bootstrap_from_datadir(datadir));
        // The file shipped with the program, flat next to the binary. It
        // comes after the data directory: what the user writes at home always
        // wins over what the release dropped there.
        targets.extend(q21_core::bootstrap::bootstrap_next_to_program());
        if let Some(old) = q21_core::bootstrap::legacy_bootstrap_next_to_program() {
            println!(
                "  bootstrap: reading the 0.3.x file {}. Rename it to {} next to the program.",
                old.display(),
                q21_core::bootstrap::FILE_NAME
            );
        }
        targets.extend(
            q21_core::bootstrap::builtin_bootstrap(network)
                .iter()
                .map(|s| s.to_string()),
        );
    }
    targets.sort();
    targets.dedup();
    // Through Tor, the links to the configured addresses are the ones a
    // later link to the same node is compared with (see `q21_core::net`).
    if proxy.is_some() {
        let port = q21_core::bootstrap::default_port(network);
        node.set_configured_targets(
            targets
                .iter()
                .filter_map(|a| q21_core::socks::Target::parse(a, port).ok())
                .map(|t| t.label())
                .collect(),
        );
    }
    let onion_targets = targets.iter().filter(|a| is_onion_target(a)).count();
    // The onion addresses of the bootstrap file go into the onion book too:
    // they are then counted, kept in `onions.dat`, and passed on to peers
    // like those learned from the network.
    let port = q21_core::bootstrap::default_port(network);
    let from_file: Vec<(q21_core::wire::OnionAddr, u64)> = targets
        .iter()
        .filter(|a| is_onion_target(a))
        .filter_map(|a| q21_core::wire::OnionAddr::parse(a, port))
        .map(|mut o| {
            o.last_seen = unix_now();
            (o, 0)
        })
        .collect();
    if !from_file.is_empty() {
        node.seed_onions(from_file);
    }
    if proxy.is_none() && onion_targets > 0 {
        println!(
            "  bootstrap: {onion_targets} onion address(es) kept for Tor (the Network tab turns it on)"
        );
    }
    if proxy.is_some() && !targets.is_empty() {
        println!(
            "  Tor: {} bootstrap address(es), dialed in the background",
            targets.len()
        );
    }
    if targets.is_empty() && listen_on.is_none() {
        println!(
            "  no bootstrap: this node will not look for anyone. Give it\n               --bootstrap <host>, or a bootstrap.txt file in {}\n               (the program also looks for one next to itself)",
            datadir.display()
        );
    }
    for a in &targets {
        // Through Tor, a name goes to the proxy as a name: resolving it here
        // would send a DNS query from this machine.
        //
        // A connection through Tor can take a minute to fail. These
        // are left to the maintenance loop, which dials on a thread of its
        // own from its first turn (see `dial_missing`): startup, and the
        // wallet's page, do not wait for the slowest, and the same peer is
        // never dialed twice at once.
        if proxy.is_some() {
            continue;
        }
        // An onion address in the shipped bootstrap file is for nodes that go
        // through Tor. Without it, it is skipped without a word per line (and
        // never handed to the system resolver, which would ask a DNS server
        // about it in the clear); one line sums them up below.
        if is_onion_target(a) {
            continue;
        }
        match q21_core::bootstrap::resolve(a, network) {
            Ok(addresses) => {
                // A name can yield several addresses. We stop at the first one
                // that answers: the others will serve if this one goes down,
                // and the address book will have kept them.
                let mut opened = false;
                for sa in &addresses {
                    // --- The same machine written twice.
                    //
                    // The shipped file gives the bootstrap node under its name
                    // AND under its address, on purpose: a name can expire.
                    // Duplicates were removed by comparing the text, not the
                    // real address; both lines survived, and each node opened
                    // two connections to the same bootstrap node. Yet that one
                    // only gives four slots per address group, and a whole
                    // household goes out through the same one: two devices
                    // filled it, and the third stayed "waiting" forever. The
                    // reconnection loop already had this guard; startup did
                    // not.
                    if node.is_connected_to(*sa) {
                        println!("  {a}: already connected ({sa}), same machine");
                        opened = true;
                        break;
                    }
                    // An entry point: its refusal, if it says why, is
                    // recorded for the status.
                    node.note_entry_point(*sa);
                    match node.connect(*sa) {
                        Ok(_) => {
                            println!("  connecting to {a} ({sa})");
                            opened = true;
                            break;
                        }
                        Err(e) => eprintln!("  failed to reach {a} ({sa}): {e}"),
                    }
                }
                if !opened && addresses.len() > 1 {
                    eprintln!("  {a}: none of the {} addresses answered", addresses.len());
                }
            }
            Err(e) => eprintln!("  unreadable bootstrap: {e}"),
        }
    }
    // Address book: what was learned during previous sessions.
    let address_book = AddrStore::new(peers_path(datadir));
    let learned: Vec<q21_core::addr::AddrEntry> = address_book
        .load(network != Network::Mainnet, unix_now())
        .all();
    if !learned.is_empty() {
        let n = node.seed_address_entries(&learned);
        println!("  address book: {n} addresses reloaded");
    }
    // The onion names learned before: a node through Tor finds the onion
    // services again even when the entry points are down.
    let onions = q21_core::addr::load_onion_entries(&onions_path(datadir), unix_now());
    if !onions.is_empty() {
        let n = node.seed_onion_file(onions);
        println!("  onion addresses: {n} reloaded");
    }
    // The mining switch. It starts from the value of the `--mine` flag, but
    // no longer stops there: the interface can turn it on and off without
    // restarting anything. The flag becomes a starting preference.
    let mining = std::sync::Arc::new(q21_core::mining::Mining::new(mine));
    // Current mining payee. `None` means "a new one is needed".
    let mut mining_payee: Option<(q21_core::hash::Hash256, SchemeId)> = None;
    // Height at which the last discovery attempt took place.
    let mut last_discovery: u64 = 0;
    // In the past: the first pass runs as soon as the loop starts.
    let mut last_history_height: u64 = u64::MAX;
    let mut last_history_catch_up = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(60))
        .unwrap_or_else(std::time::Instant::now);
    if mine {
        println!("  mining enabled on {effective_threads} thread(s)");
    }

    if rpc.is_some() {
        // Any operation that modifies the wallet is written to disk
        // immediately. A spend recorded only in memory would disappear at the
        // next shutdown — and on a one-time scheme, the corresponding key
        // would be used again.
        let folder = datadir.to_path_buf();

        let ctx = q21_core::rpc::RpcContext {
            node: node.clone(),
            wallet: if rpc_wallet {
                Some(wallet.clone())
            } else {
                None
            },
            network,
            index: index.clone(),
            // The wallet-less node does not get the switch: it has nowhere to
            // pay a subsidy to, and refusing is more honest than a button
            // that would do nothing.
            mining: if wallet_less {
                None
            } else {
                Some(mining.clone())
            },
            on_change: if wallet_less {
                None
            } else {
                Some(std::sync::Arc::new(move |w: &Wallet| {
                    write_wallet(&folder, w).map_err(|e| {
                        eprintln!("ALERT: wallet not saved after a change: {e}");
                        e
                    })
                }))
            },
            // The scan budget only applies to a public service.
            scans: rpc_public.as_ref().map(|_| {
                std::sync::Arc::new(std::sync::Mutex::new(q21_core::rpc::ScanBucket::new()))
            }),
            // What the page needs to know to distinguish "I have nobody's
            // address" from "nobody let me in".
            configured_bootstrap: targets.len(),
            // `reachable=onion` (the wallet's own default) holds through Tor
            // only: with Tor off, the page must not say reachable.
            reachable: std::sync::atomic::AtomicBool::new(
                read_reachable(datadir)
                    && (q21_core::settings::tor(datadir)
                        || q21_core::settings::reachable_in_clear(datadir)),
            ),
            // What governs THIS session: was listening requested at launch?
            // The wallet requests it when the setting was yes at startup; a
            // user can also request it by hand.
            reachable_session: listen_on.is_some(),
            router_status: Some(router_state.clone()),
            set_reachable: Some({
                let d = datadir.to_path_buf();
                std::sync::Arc::new(move |v: bool| write_reachable(&d, v))
            }),
            tor: Some(std::sync::Arc::new(q21_core::rpc::TorSetting {
                wanted: std::sync::atomic::AtomicBool::new(q21_core::settings::tor(datadir)),
                session: proxy,
                set: {
                    let d = datadir.to_path_buf();
                    std::sync::Arc::new(move |v: bool| q21_core::settings::set_tor(&d, v))
                },
                source: tor_source.clone(),
                progress: managed_tor.as_ref().map(|t| t.progress_handle()),
            })),
            #[cfg(feature = "mldsa")]
            channels: channel_manager,
            backup_checks: Default::default(),
            held: held_payments.clone(),
        };
        // From here on, every call is served by the node itself.
        let _ = rpc_ready.set(ctx);
    }
    // --- Held payments get their chance to leave (see `q21_core::held`):
    // once now, the wallet's own pending payments being back in the pool, so
    // that one found leaving after a crash is recognized before anything
    // else; then about every fifteen seconds, and at once when the tip moves.
    const HELD_TICK_EVERY: std::time::Duration = std::time::Duration::from_secs(15);
    const HELD_TICK_SOONEST: std::time::Duration = std::time::Duration::from_secs(1);
    if let Some(ctx) = rpc_ready.get() {
        ctx.held_tick();
    }
    let mut last_held_tick = std::time::Instant::now();
    let mut held_tip = node.with_chain(|c| c.tip_id());

    // --- A second launch of the wallet opens this page again (see
    // `start_reopen_watcher`). Only `wallet` starts the watcher: for any
    // other command this does nothing.
    if let Some(server) = &_server {
        if NODE_LAUNCH_TOKEN.get().is_some() {
            reopen_target(Some((server.clone(), "/wallet")));
        }
    }

    if !quiet {
        println!("  Ctrl-C to stop");
        println!();
    }

    let start = std::time::Instant::now();
    let mut last_report = std::time::Instant::now();
    let mut last_height = node.height();
    // The tip as last seen moving, for the stale tip check and the quiet
    // status line. See below.
    let mut tip_seen = (node.height(), std::time::Instant::now());
    let mut last_headers_probe = std::time::Instant::now();
    let mut last_quiet_report = std::time::Instant::now();
    // --- The sleep detector, on its own thread.
    //
    // It sleeps one second, looks at the wall clock, and starts again. If the
    // clock jumped by more than a minute between two wake-ups, the machine
    // slept — whatever the main loop did in the meantime. That is what
    // distinguishes a real sleep from a long loop iteration: building a
    // table, a batch of connections timing out, a block that is long to mine
    // no longer look like it. See the loop, below.
    // The longest gap seen since the loop last looked, in seconds: 0 when
    // the machine did not sleep.
    let sleep_detected = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    {
        let flag = sleep_detected.clone();
        std::thread::Builder::new()
            .name("sleep-watch".into())
            .spawn(move || {
                let mut previous = std::time::SystemTime::now();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    let now = std::time::SystemTime::now();
                    if let Ok(gap) = now.duration_since(previous) {
                        if gap >= std::time::Duration::from_secs(60) {
                            flag.fetch_max(gap.as_secs(), std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    previous = now;
                }
            })
            .map_err(|e| format!("sleep-watch thread: {e}"))?;
    }
    let mut last_tor_restart = std::time::Instant::now();
    // Restarts for a silent onion service since it last answered.
    let mut unreachable_restarts: u32 = 0;
    // --- Is this node's own onion service reachable? Called through Tor, as
    // a contact calling this wallet would, a few minutes after Tor starts,
    // then every twenty minutes. A Tor whose process kept running after the
    // computer slept, but whose service no longer answered, left the wallet
    // unreachable for hours: every contact's call failed without a word.
    // Twice unreachable in a row, and a Tor this node started is started
    // again (see the loop); a Tor of the system is only reported.
    //
    // The first check after Tor starts, or after the computer wakes, is
    // different (0.5.9): when it fails, a Tor this node started is started
    // again at once, instead of half an hour later. A Tor started with a
    // directory of the network more than a day old ran, connected out, and
    // still left its own service unpublished: the wallet could not be called
    // until the restart. Once per start or long sleep only, never in a loop: the
    // restart it asks for does not arm it again.
    let onion_unreachable = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let onion_check_soon = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(ONION_SOON_NONE));
    let onion_restart_now = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if node.onion_status().serving || managed_tor.as_ref().is_some_and(|t| t.serves_onion()) {
        let node = node.clone();
        let unreachable = onion_unreachable.clone();
        let soon = onion_check_soon.clone();
        let restart_now = onion_restart_now.clone();
        let can_restart = managed_tor.as_ref().is_some_and(|t| t.serves_onion());
        std::thread::Builder::new()
            .name("onion-check".into())
            .spawn(move || {
                let mut next = std::time::Instant::now() + ONION_CHECK_FIRST;
                let mut failures = 0u32;
                // The first failure since Tor started restarts it at once.
                let mut armed = can_restart;
                node.set_own_onion_check(q21_core::net::OnionCheck::Starting);
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    if q21_core::shutdown::requested() {
                        return;
                    }
                    let why = soon.swap(ONION_SOON_NONE, std::sync::atomic::Ordering::SeqCst);
                    if why != ONION_SOON_NONE {
                        next = std::time::Instant::now() + ONION_CHECK_FIRST;
                        failures = 0;
                        armed = can_restart && why == ONION_SOON_FRESH;
                        node.set_own_onion_check(q21_core::net::OnionCheck::Starting);
                    }
                    if std::time::Instant::now() < next {
                        continue;
                    }
                    match node.probe_own_onion() {
                        Some(Ok(())) => {
                            if failures >= 2 {
                                println!(
                                    "  Tor: this node is reachable again by its onion address"
                                );
                            }
                            failures = 0;
                            armed = false;
                            node.set_own_onion_check(q21_core::net::OnionCheck::Answers);
                            next = std::time::Instant::now() + ONION_CHECK_EVERY;
                        }
                        Some(Err(e)) if armed => {
                            // Still "starting" for the page: the restart is
                            // what usually makes the service answer.
                            armed = false;
                            println!(
                                "  Tor: this node's onion address does not answer yet ({e}): \
                                 Tor is started again to publish it"
                            );
                            restart_now.store(true, std::sync::atomic::Ordering::SeqCst);
                            next = std::time::Instant::now() + ONION_CHECK_RETRY;
                        }
                        Some(Err(e)) => {
                            failures += 1;
                            if failures == 2 {
                                println!(
                                    "  Tor: this node's onion address does not answer ({e}): \
                                     contacts cannot call this wallet"
                                );
                                unreachable.store(true, std::sync::atomic::Ordering::SeqCst);
                                node.set_own_onion_check(q21_core::net::OnionCheck::Silent);
                            }
                            // A second try soon, then the usual pace.
                            next = std::time::Instant::now()
                                + if failures == 1 {
                                    ONION_CHECK_RETRY
                                } else {
                                    ONION_CHECK_EVERY
                                };
                        }
                        // No proxy or no onion name yet: look again later.
                        None => next = std::time::Instant::now() + ONION_CHECK_RETRY,
                    }
                }
            })
            .map_err(|e| format!("onion-check thread: {e}"))?;
    }
    // One batch of Tor dials at a time, see `dial_missing`.
    let dialing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut last_search = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(60))
        .unwrap_or_else(std::time::Instant::now);
    // --- The snapshot is no longer written only at shutdown.
    //
    // It was only written after the loop, which assumes a clean shutdown. An
    // unplugging, a flat battery, a `kill -9`: none of these cases goes
    // through there. The node then restarted without a snapshot, and had to
    // rebuild its whole state from genesis — several minutes on an already
    // long chain, during which the user sees nothing.
    //
    // Five minutes is a compromise: rare enough for the cost to be invisible,
    // frequent enough for an outage never to cost more than five minutes of
    // replay. The snapshot is taken a little behind the tip, so writing often
    // does not erode the ability to reorg.
    const SNAPSHOT_PERIOD: std::time::Duration = std::time::Duration::from_secs(300);
    // Where the next check for holes in the block file starts: the whole
    // chain the first time, then only what is recent.
    let mut holes_checked_from: u64 = 1;
    let mut last_snapshot = std::time::Instant::now();
    // The pending transactions are offered again to the peers every ten
    // minutes: one announced once and missed by a peer was otherwise never
    // seen again by it. See `Node::announce_mempool`.
    let mut last_rebroadcast = std::time::Instant::now();
    // The height of the last snapshot written: an idle node has no reason to
    // rewrite a hundred identical megabytes every five minutes, and a
    // Raspberry Pi SD card has a limited number of writes.
    // Deduplication key: height AND tip. Deduplicating on height alone left,
    // after a reorg that replaces the block at that height, a snapshot on
    // disk that was now off the chain, never rewritten — rejected at the next
    // restart (full replay). By also comparing the tip, a reorg at equal
    // height does trigger a new write.
    let mut snapshot_key: Option<(u64, q21_core::hash::Hash256)> = None;
    // Height of the tip at the last pruning: we do not rewrite the file every
    // five minutes for a few blocks.
    let mut last_pruned_height: u64 = 0;
    if prune {
        let p = q21_core::pruning::DEFAULT_POLICY;
        println!(
            "  pruning enabled: the disk keeps only the last {} block bodies \
             (about {} days), the rest is summarized in the snapshot",
            p.kept_bodies,
            p.kept_bodies * q21_core::consensus::TARGET_BLOCK_SECS / 86_400
        );
    }

    // --- Mining waits for the node to be up to date.
    //
    // A node started with `--mine` used to mine at once, on whatever chain it
    // had: a fresh one, from genesis. On the 2026-10-11 load test, a test
    // node mined about 240 blocks of its own before it had heard of the real
    // chain; the network refused them, its peers' blocks then looked invalid
    // to it (28), and it banned honest peers 14 times before catching up. The
    // gate below lets it mine only once no peer announces a longer chain.
    //
    // Two limits keep the gate from becoming a way to stop a miner:
    // - a node with bootstrap addresses waits for its first peer, but not
    //   forever: alone after five minutes, it mines (somebody has to mine the
    //   first blocks of a network);
    // - a peer can announce any height at the handshake. If the height does
    //   not move for ten minutes while a peer claims more, the claim is not
    //   backed by blocks: mining resumes, and that claim is not heeded again.
    let mut mining_gate = MiningGate::new(!targets.is_empty(), std::time::Instant::now());
    // Attempts per mining round, adjusted to last about a second: see
    // `next_mining_round`.
    let mut mining_round: u64 = MINING_ROUND_MIN;
    // The templates, judged before they are mined, and why the last one was
    // refused as a whole, so the message is printed once.
    let mut templates = q21_core::template::Templates::default();
    let mut template_refused = None;
    // Whether the miner is currently waiting for the wall clock to catch up
    // with a chain premined into the future, so the message is printed once.
    let mut waiting_for_clock = false;
    let mut waiting_for_update = false;

    let mut recorded_tip = node.with_chain(|c| c.tip_id());
    // Recorded once, when the node becomes bound: see `finality_path`.
    let mut finality_recorded = node.with_chain(|c| c.finality_binds());
    let mut held_recorded = node.with_chain(|c| c.held_secs());
    // Back after a while away: written before the first new tip is, so that a
    // start within the hour does not take that one for a tip it held.
    if let Some(tip) = node.with_chain(|c| c.returned_to()) {
        write_finality_held(datadir, held_recorded, Some(tip));
    }
    loop {
        if duration > 0 && start.elapsed().as_secs() >= duration {
            break;
        }
        // The tip, recorded as soon as it moves: the one a restart keeps on a
        // tie of equal work, even after a power cut.
        let tip_now = node.with_chain(|c| c.tip_id());
        if tip_now != recorded_tip {
            write_active_tip(datadir, &tip_now);
            recorded_tip = tip_now;
        }
        // A new tip at most once a second: during a synchronization it moves
        // at every turn of this loop.
        let since_held_tick = last_held_tick.elapsed();
        if (tip_now != held_tip && since_held_tick >= HELD_TICK_SOONEST)
            || since_held_tick >= HELD_TICK_EVERY
        {
            held_tip = tip_now;
            last_held_tick = std::time::Instant::now();
            if let Some(ctx) = rpc_ready.get() {
                ctx.held_tick();
            }
        }
        // Tried again at every round until it reaches the disk: a node
        // bound must not start again as one catching up.
        if !finality_recorded && node.with_chain(|c| c.finality_binds()) {
            finality_recorded = write_finality(datadir, true);
        }
        // Until then, the seconds held, about once a minute: a node run in
        // short sessions binds all the same (campaign 10, `arch`).
        if !finality_recorded {
            let (held, back_with) = node.with_chain(|c| (c.held_secs(), c.returned_to()));
            if held / 60 != held_recorded / 60 && write_finality_held(datadir, held, back_with) {
                held_recorded = held;
            }
        }
        if last_snapshot.elapsed() >= SNAPSHOT_PERIOD {
            // Holes first: a body of the active chain that never reached the
            // disk (a write refused by the system, an antivirus holding the
            // file) is written again while it is still in memory. Left
            // alone, it cut the chain in two at the next restart. A pruned
            // node, an adopted or once-pruned folder (it has a header store)
            // lack old bodies by design: nothing to repair there.
            if !prune && !headers_path(datadir).exists() {
                repair_archive_holes(&node, archive.as_ref(), &mut holes_checked_from);
            }
            // Taken under the lock, written outside: see `write_taken_snapshot`.
            let taken = node.with_chain(|c| c.snapshot());
            if let Some(i) = taken {
                // The key is recorded — and pruning attempted — only after a
                // **successful** write. A failure leaves `snapshot_key` as it
                // is: we will try again in five minutes, and nothing is
                // removed from the block file on the strength of a snapshot
                // that is not on disk.
                if snapshot_key != Some((i.height, i.tip))
                    && write_taken_snapshot(datadir, &i).is_ok()
                {
                    snapshot_key = Some((i.height, i.tip));
                    complete_store_if_pruned(datadir, &node, i.height);
                    if prune {
                        prune_if_useful(
                            datadir,
                            network,
                            &node,
                            archive.as_ref(),
                            &mut last_pruned_height,
                        );
                    }
                }
            }
            last_snapshot = std::time::Instant::now();
        }
        if last_rebroadcast.elapsed() >= q21_core::net::MEMPOOL_REBROADCAST {
            last_rebroadcast = std::time::Instant::now();
            node.announce_mempool();
            node.ask_addresses();
            node.announce_reach(false);
        }
        // Ctrl-C: we leave the loop rather than being killed on the spot.
        // Everything this node must write — mempool, snapshot, address book,
        // wallet — comes after this loop, and was never reached.
        if q21_core::shutdown::requested() {
            if !quiet {
                println!();
            }
            println!("  Shutdown requested. Writing...");
            break;
        }

        // Maintaining outbound connections.
        //
        // The address book only yields addresses from distinct network groups,
        // and distinct from those already connected: that is what prevents an
        // adversary holding a single range from taking all the slots. See
        // `addr`.
        // --- Did the machine go to sleep?
        //
        // During a sleep, all TCP links are dead — the router has forgotten its
        // table, the peer on the other side has given up. Waiting for the
        // silence timeout would make someone who just reopened their laptop
        // lose two more minutes. We therefore cut everything right away, and
        // ask the bootstrap addresses again on the next iteration. Being wrong
        // only costs a reconnection.
        //
        // Sleep used to be inferred from the duration of one iteration of this
        // loop. Yet an iteration can last a long time without the machine
        // having slept: eight connections to addresses that do not accept the
        // SYN, at ten seconds each, made eighty seconds — and the node then
        // cut itself off from **all** its peers, honest ones included, at
        // every iteration. A peer that slipped such addresses into the address
        // book isolated the node in a loop. The detector now lives on its own
        // thread and only looks at the wall clock.
        //
        // Since 0.4.9 the links are not cut but checked: each peer is pinged,
        // and only the silent ones are dropped. A false alarm — a clock
        // stepped by the system, a process frozen without the machine having
        // slept — no longer costs the live links, Tor ones included. See
        // `Node::probe_all_peers`.
        let slept = sleep_detected.swap(0, std::sync::atomic::Ordering::SeqCst);
        if slept > 0 {
            let n = node.probe_all_peers();
            if n > 0 {
                println!("  clock jump (sleep?): checking {n} link(s)");
            }
            // After a long sleep, the Tor this node started is started
            // again: its directory of the network is stale, and a Tor left
            // as it was kept its onion service unreachable for hours after
            // a night of sleep, though its process ran on.
            if let Some(t) = managed_tor
                .as_ref()
                .filter(|_| slept >= TOR_RESTART_AFTER_SLEEP)
            {
                last_tor_restart = std::time::Instant::now();
                // Tor frees its SOCKS port first: until the new one is read,
                // nothing goes to the old port (red-team campaign 8).
                node.set_proxy(Some(TOR_GONE));
                match t.restart() {
                    Ok(a) => {
                        node.set_proxy(Some(a));
                        onion_check_soon
                            .store(ONION_SOON_FRESH, std::sync::atomic::Ordering::SeqCst);
                        println!(
                            "  the computer slept {} min: Tor started again, fresh",
                            slept / 60
                        );
                    }
                    Err(e) => eprintln!("  Tor could not be started again after the sleep: {e}"),
                }
            } else if managed_tor.as_ref().is_some_and(|t| t.serves_onion()) {
                // A shorter sleep: Tor runs on, and its service is checked
                // again soon — but a short gap does not allow a quick
                // restart: a pause of a minute (a loaded machine, a peer
                // keeping it busy) would otherwise restart Tor at will
                // (red-team campaign 8).
                onion_check_soon.store(ONION_SOON_AFTER_FIX, std::sync::atomic::Ordering::SeqCst);
            }
            last_search = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(60))
                .unwrap_or_else(std::time::Instant::now);
        }

        // The Tor this node started is gone: its SOCKS port is free, and
        // another program could take it and see every connection. Until
        // Tor runs again, the node's proxy is port 0, where no program can
        // listen: connections fail, never in the clear, never to a stranger
        // (red-team campaign 8).
        if let Some(t) = &managed_tor {
            if !t.is_running() && node.proxy() != Some(TOR_GONE) {
                node.set_proxy(Some(TOR_GONE));
            }
        }
        if last_search.elapsed().as_secs() >= 15 {
            last_search = std::time::Instant::now();

            // --- The Tor this node started, started again if it stopped
            // (killed by the system, an antivirus, a crash). Once a minute at
            // most: a Tor that cannot run must not be relaunched in a loop.
            // --- A Tor this node started whose onion service no longer
            // answers (see the onion check above), started again: at most
            // every half hour, so that a network that is down for good does
            // not make it start in a loop.
            if let Some(t) = managed_tor.as_ref().filter(|t| t.serves_onion()) {
                // A service that answered resets the spacing of restarts.
                if node.own_onion_check() == q21_core::net::OnionCheck::Answers {
                    unreachable_restarts = 0;
                }
                // Never while Tor is still connecting: restarting it then
                // only starts the wait over.
                let ready = t.progress() >= 100;
                // The first check after a start or a long sleep failed: once,
                // at once (see the onion check).
                if ready && onion_restart_now.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    last_tor_restart = std::time::Instant::now();
                    // Tor frees its SOCKS port first: until the new one is read,
                    // nothing goes to the old port (red-team campaign 8).
                    node.set_proxy(Some(TOR_GONE));
                    match t.restart() {
                        Ok(a) => {
                            node.set_proxy(Some(a));
                            onion_check_soon
                                .store(ONION_SOON_AFTER_FIX, std::sync::atomic::Ordering::SeqCst);
                            println!("  Tor: started again, its onion address is published anew");
                        }
                        Err(e) => eprintln!("  Tor could not be started again: {e}"),
                    }
                }
                // Half an hour, then twice as long after each restart that
                // did not help, up to four hours: a service kept silent from
                // outside does not make the wallet drop all its connections
                // every half hour (red-team campaign 8).
                let spacing = TOR_RESTART_UNREACHABLE_EVERY
                    .saturating_mul(1 << unreachable_restarts.min(3))
                    .min(TOR_RESTART_UNREACHABLE_MAX);
                if ready
                    && onion_unreachable.load(std::sync::atomic::Ordering::SeqCst)
                    && last_tor_restart.elapsed() >= spacing
                {
                    onion_unreachable.store(false, std::sync::atomic::Ordering::SeqCst);
                    unreachable_restarts = unreachable_restarts.saturating_add(1);
                    last_tor_restart = std::time::Instant::now();
                    // Tor frees its SOCKS port first: until the new one is read,
                    // nothing goes to the old port (red-team campaign 8).
                    node.set_proxy(Some(TOR_GONE));
                    match t.restart() {
                        Ok(a) => {
                            node.set_proxy(Some(a));
                            onion_check_soon
                                .store(ONION_SOON_AFTER_FIX, std::sync::atomic::Ordering::SeqCst);
                            println!("  Tor: started again so that this node can be called");
                        }
                        Err(e) => eprintln!("  Tor could not be started again: {e}"),
                    }
                }
            }
            if let Some(t) = &managed_tor {
                if !t.is_running() && last_tor_restart.elapsed().as_secs() >= 60 {
                    last_tor_restart = std::time::Instant::now();
                    let why = t.last_problem();
                    // Tor frees its SOCKS port first: until the new one is read,
                    // nothing goes to the old port (red-team campaign 8).
                    node.set_proxy(Some(TOR_GONE));
                    match t.restart() {
                        Ok(a) => {
                            node.set_proxy(Some(a));
                            onion_check_soon
                                .store(ONION_SOON_AFTER_FIX, std::sync::atomic::Ordering::SeqCst);
                            println!(
                                "  Tor had stopped{}; started again",
                                if why.is_empty() {
                                    String::new()
                                } else {
                                    format!(" ({why})")
                                }
                            );
                        }
                        Err(e) => eprintln!("  Tor stopped and could not be started again: {e}"),
                    }
                }
            }

            // --- First, free the slots held by dead peers.
            //
            // A TCP connection can outlive the machine on the other side: a
            // laptop whose lid is closed says nothing when it leaves. Without
            // this cleanup, the node believes it has a peer, therefore looks
            // for nobody, and stays stuck at the height it was at. It happened
            // on a real MacBook: height 442, nothing more while the other
            // machine kept mining.
            let cut = node.maintain_peers();
            if cut > 0 && !quiet {
                println!("  {cut} silent or withholding peer(s) disconnected");
            }

            let missing = target_peers.saturating_sub(node.peer_count_outbound());
            if missing > 0 {
                // Through Tor a connection takes up to a minute to
                // fail, and a dozen of them would hold this loop — mining,
                // the wallet, the status line — for minutes. They run on a
                // thread of their own, one batch at a time.
                if proxy.is_some() {
                    if !dialing.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        let node = node.clone();
                        let targets = targets.clone();
                        let busy = dialing.clone();
                        let spawned = std::thread::Builder::new()
                            .name("tor-dial".to_string())
                            .spawn(move || {
                                dial_missing(&node, &targets, network, proxy, target_peers, quiet);
                                busy.store(false, std::sync::atomic::Ordering::SeqCst);
                            });
                        if spawned.is_err() {
                            dialing.store(false, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                } else {
                    dial_missing(&node, &targets, network, proxy, target_peers, quiet);
                }
            }
        }

        let gate = mining_gate.check(
            node.peer_count() > 0,
            node.height(),
            node.max_announced_height(),
            std::time::Instant::now(),
        );
        if let Some(change) = gate.change {
            if mining.is_active() && !quiet {
                println!("  {change}");
            }
        }
        let too_old = mining.is_active() && waits_for_an_update(node.refused_chain().as_ref());
        if too_old != waiting_for_update {
            waiting_for_update = too_old;
            if !quiet {
                println!(
                    "  {}",
                    if too_old {
                        "mining paused: this program is too old to follow the network; what \
                         it would mine alone is lost. Update it"
                    } else {
                        "mining resumed"
                    }
                );
            }
        }
        let clock_too_far = mining.is_active()
            && gate.allowed
            && too_far_in_future(node.with_chain(|c| c.tip().time), unix_now());
        if clock_too_far {
            // The chain is premined into the future (the regtest fast-premine
            // case): any block this node mined now would carry a timestamp
            // more than MAX_FUTURE_TIME ahead of the wall clock, and every
            // peer would reject it as coming from the future. Wait for the
            // clock to catch up rather than burn work on blocks nobody accepts.
            if !waiting_for_clock {
                waiting_for_clock = true;
                if !quiet {
                    println!(
                        "  mining paused: the chain's time is over {} s ahead of this \
                         computer's clock; waiting rather than mining blocks that would be \
                         refused as from the future",
                        MAX_FUTURE_TIME
                    );
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        } else if mining.is_active() && gate.allowed && !too_old {
            if waiting_for_clock {
                waiting_for_clock = false;
                if !quiet {
                    println!("  mining resumed: the clock has caught up with the chain");
                }
            }
            // --- One address per block found, not per attempt.
            //
            // This line derived a new address **at every loop iteration**.
            // Measured on testnet: six seconds of mining had consumed 149
            // indices for 102 blocks. The wallet swelled for no reason, the
            // list of addresses became unreadable, and the address cache was
            // rewritten twenty times per second. On a one-time scheme —
            // Lamport, still accepted on regtest — it would have been worse
            // than waste.
            //
            // We therefore keep the payee as long as no block has come out.
            // One address per reward remains the right granularity: it avoids
            // publicly linking all of one's rewards together.
            //
            // The derivation stays outside the chain lock: holding two locks
            // at once is the shortest path to a deadlock.
            if mining_payee.is_none() {
                let mut w = wallet.lock().map_err(|_| "wallet locked")?;
                let a = w.new_address();
                mining_payee = Some((a.hash, a.scheme));
            }
            let (payee, scheme) = mining_payee.expect("derived just above");
            // The mempool transactions go into the block, in the topological
            // order imposed by the selection, and the template is judged as a
            // block before any power is spent on it: see `template`.
            //
            // The candidate is assembled under the lock; mining happens
            // outside. Mining under the lock froze the node for several
            // seconds per iteration — no block received, no peer served — and
            // building the table, at the epoch change, froze it for minutes.
            let (drawn, epoch, params, table_ready, threads) =
                node.with_chain_and_mempool(|c, m| {
                    let now = unix_now();
                    let t = now.max(c.tip().time + 1);
                    let drawn = templates.draw(c, m, payee, scheme, t, now);
                    let epoch = q21_core::memhard::epoch_of(c.height() + 1);
                    (
                        drawn,
                        epoch,
                        c.pow_params(),
                        c.table_if_ready(epoch),
                        c.mining_threads(),
                    )
                });
            if let Some((id, why)) = drawn.dropped.first() {
                eprintln!(
                    "warning: {} pending transaction(s) no block can carry left the pool \
                     before mining; the first, {id}: {why:?}",
                    drawn.dropped.len()
                );
            }
            if let Some(why) = &drawn.refused {
                if template_refused.as_ref() != Some(why) {
                    eprintln!(
                        "warning: the template of block {} would not connect ({why:?}); {}",
                        node.height() + 1,
                        if drawn.hopeless {
                            "nothing to mine for now"
                        } else {
                            "mining it without payments"
                        }
                    );
                }
            }
            template_refused = drawn.refused;
            let (mut candidate, hopeless) = (drawn.block, drawn.hopeless);
            let table = match table_ready {
                Some(t) => t,
                None => {
                    let mib = q21_core::memhard::table_size(params, epoch) as u64
                        * q21_core::consensus::POW_ELEMENT_SIZE as u64
                        / (1024 * 1024);
                    println!(
                        "  mining: building the table for epoch {epoch} ({}), \
                         the node stays in service meanwhile",
                        if mib == 0 {
                            "less than one MiB".to_string()
                        } else {
                            format!("{mib} MiB")
                        }
                    );
                    let t = std::sync::Arc::new(q21_core::memhard::PowTable::build(params, epoch));
                    node.with_chain(|c| c.adopt_table(t.clone()));
                    t
                }
            };
            if hopeless {
                std::thread::sleep(std::time::Duration::from_millis(200));
            } else {
                // The rate shown on screen is a measurement: `attempt` is the
                // index of the winner, so `attempt + 1` attempts took place.
                let round_started = std::time::Instant::now();
                let (block, attempts) = match q21_core::pow::mine_with_table_parallel(
                    &mut candidate.header,
                    &table,
                    mining_round,
                    threads,
                ) {
                    Ok(attempt) => (Some(candidate), attempt.saturating_add(1)),
                    Err(done) => (None, done),
                };
                mining_round = next_mining_round(mining_round, round_started.elapsed());
                mining.count_attempts(attempts);
                if let Some(b) = block {
                    // Same discipline as for a received block (`Node::integrer`):
                    // connection, journal write and mempool cleanup under ONE
                    // SINGLE holding of the lock. Previously, the connection took
                    // the lock, released it, then it was taken again for the
                    // mempool: a reorg pushed by a peer could slip in between and
                    // make the mempool be cleaned against a block that had become
                    // a side block. The network announcement stays outside the
                    // lock.
                    let outcome = node.with_chain_and_mempool(|c, m| {
                        match c.connect(&b, unix_now()) {
                            Ok(_) => {
                                // The write goes through the journal, as for any
                                // accepted block: a single path to the disk.
                                q21_core::chain::Journal::record(archive.as_ref(), &b);
                                m.on_own_block_connected(&b, &c.utxo, c.network, c.height());
                                Ok(())
                            }
                            Err(e) => {
                                // The block does not connect. Identify the
                                // transaction that made it invalid, if any, and
                                // drop it so the next template is clean, instead
                                // of silently discarding the block and retrying.
                                // When the error names no outpoint (a policy
                                // spend that is not yet ripe, a bad witness),
                                // replay the block's transactions one by one
                                // to single out the first invalid one.
                                let dropped = invalid_outpoint(&e)
                                    .and_then(|op| {
                                        b.transactions
                                            .iter()
                                            .skip(1)
                                            .find(|tx| tx.inputs.iter().any(|i| i.prev_out == op))
                                    })
                                    .map(|tx| tx.txid())
                                    .or_else(|| {
                                        q21_core::validate::first_invalid_transaction(
                                            &b,
                                            &c.utxo,
                                            c.network,
                                            b.header.height,
                                        )
                                        .map(|(i, _)| b.transactions[i].txid())
                                    })
                                    .filter(|id| m.remove(id).is_some());
                                Err((e, dropped))
                            }
                        }
                    });
                    match outcome {
                        Ok(()) => {
                            // What this block earns: the first output of the
                            // coinbase, which consensus requires to pay the
                            // miner — subsidy plus fees. It is the figure the
                            // mining screen shows next to each find.
                            let reward = b
                                .transactions
                                .first()
                                .and_then(|c| c.outputs.first())
                                .map(|o| o.value.units())
                                .unwrap_or(0);
                            mining.block_found(q21_core::mining::FoundBlock {
                                height: b.header.height,
                                block_id: b.header.block_id(),
                                reward,
                                timestamp: b.header.time,
                            });
                            // The reward is collected: the address has served,
                            // the next one will get another.
                            mining_payee = None;
                            // And the wallet is written right away: one block
                            // every two minutes, a sealing of a few tenths of a
                            // second. Without this, a hard shutdown moved
                            // `next_index` back on disk and the following
                            // rewards became invisible.
                            if !wallet_less {
                                if let Ok(w) = wallet.lock() {
                                    if let Err(e) = write_wallet(datadir, &w) {
                                        eprintln!(
                                            "warning: wallet not written after the block: {e}"
                                        );
                                    }
                                }
                            }
                            node.announce_block(&b);
                            // This block connected on the mining path, not
                            // through `integrate`: hand its transactions to the
                            // channel component so a channel funded or closing
                            // here advances.
                            node.note_local_block_for_channels(&b);
                            node.scan_connected_blocks_for_channels();
                        }
                        Err((e, dropped)) => {
                            if matches!(
                                e,
                                q21_core::validate::ValidationError::BadParent
                                    | q21_core::validate::ValidationError::BadHeight { .. }
                            ) {
                                // The tip moved while we were hashing: ordinary
                                // when two miners race, and the next round starts
                                // again from the new tip. Nothing to report, and
                                // the template is not set aside — it will differ.
                            } else {
                                // It had been judged right before the work:
                                // set aside, so that the identical one is not
                                // hashed again. See `Templates::set_aside`.
                                templates.set_aside(b.header.merkle_root, e.clone());
                                match dropped {
                                    Some(id) => eprintln!(
                                        "warning: the block this node mined at height {} did \
                                         not connect ({e:?}); dropped the offending \
                                         transaction {id} from the pool",
                                        b.header.height
                                    ),
                                    None => eprintln!(
                                        "warning: the block this node mined at height {} did \
                                         not connect ({e:?}); the template is set aside",
                                        b.header.height
                                    ),
                                }
                            }
                        }
                    }
                }
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        // --- Address discovery, retried as long as it makes sense.
        //
        // The load-time trigger only covers one case: the one where the chain
        // is already there. On a new machine, the order is reversed — you
        // restore, *then* you sync — and discovery would never take place.
        // The holder would see zero while their funds arrive before their
        // eyes.
        //
        // We therefore retry, but rarely: the height counter avoids deriving
        // two hundred ML-DSA keys again at every block received. The trigger
        // looks at what the wallet recognizes, not at `next_index`: see
        // `load_state_with` for the reason. As long as it sees none of its
        // funds on a chain that holds some, we search; as soon as it sees
        // them, we stop.
        //
        // The locks are taken in the RPC's order — wallet, then chain — never
        // the reverse: two opposite orders are a deadlock waiting to happen.
        if !wallet_less {
            let h = node.height();
            if h > last_discovery + 20 {
                last_discovery = h;
                let mut w = wallet.lock().map_err(|_| "wallet locked")?;
                // Wallet, then index, then chain: the order `listtransactions`
                // takes them in. `follow_index` takes index then chain.
                let history = index.as_ref().and_then(|i| i.lock().ok());
                let to_search = node.with_chain(|c| !c.utxo.is_empty() && !w.sees_funds(&c.utxo));
                if to_search {
                    // Discovery then one-time key scan, BEFORE the write: see
                    // `discover_in_loop`.
                    let found =
                        node.with_chain(|c| discover_in_loop(&mut w, c, history.as_deref()));
                    if found > 0 {
                        println!(
                            "  restore: {found} used address(es) found, {} address(es) derived again",
                            w.next_index()
                        );
                        let _ = write_wallet(datadir, &w);
                    }
                }
                drop(history);
                // Reservations left by a shutdown between reservation and
                // broadcast: once the delay has passed, the coin becomes free
                // again. A node that never restarts must do it here.
                let change = node.with_chain(|c| {
                    if w.reserved_indices().is_empty() {
                        return false;
                    }
                    let (confirmed, freed) = w.recheck_reservations(c.height(), |h| c.block_at(h));
                    if freed > 0 {
                        println!(
                            "  {freed} reservation(s) released: no signature in the \
                             chain after {} blocks, the coin is spendable again.",
                            Wallet::RESERVATION_TIMEOUT
                        );
                    }
                    confirmed + freed > 0
                });
                if change {
                    let _ = write_wallet(datadir, &w);
                }
            }
        }

        // --- The index follows the chain.
        //
        // It is not plugged into the node itself: an index is a convenience,
        // and the block acceptance path is the most sensitive thing in this
        // program. We observe it from the outside, at the pace of the loop,
        // without being able to break anything in consensus.
        if let Some(index) = &index {
            // A bounded share of each pass: a long catch-up spreads over
            // several passes, and the rest of the loop keeps its pace.
            follow_index(index, &node, std::time::Duration::from_millis(250));
        }

        // --- Addresses used beyond the recorded index, spent ones included.
        //
        // Once the index has followed the chain: a restore finds again the
        // addresses it emptied, which the UTXO set alone cannot show. At most
        // once a minute, and only when the chain has moved: each pass derives
        // two hundred keys, and a synchronization crosses thousands of blocks
        // a minute. The last pass after a synchronization still comes, at
        // most a minute later. Wallet, then index, then chain: the order of
        // `listtransactions`.
        if !wallet_less {
            if let Some(index) = &index {
                let h = node.height();
                if h != last_history_height
                    && last_history_catch_up.elapsed() >= std::time::Duration::from_secs(60)
                {
                    last_history_catch_up = std::time::Instant::now();
                    last_history_height = h;
                    let mut w = wallet.lock().map_err(|_| "wallet locked")?;
                    if let Ok(i) = index.lock() {
                        let before = w.next_index();
                        let found = node.with_chain(|c| catch_up_in_loop(&mut w, c, &i));
                        if found > 0 {
                            println!(
                                "  catch-up: {found} used address(es) found through the index, \
                                 {} address(es) recognized",
                                w.next_index().saturating_sub(before)
                            );
                            let _ = write_wallet(datadir, &w);
                        }
                    }
                }
            }
        }

        // --- A block waiting for a parent: its peer is asked for headers
        // again as soon as its last request may be renewed.
        node.ask_headers_where_parked();

        // --- A tip that no longer moves.
        //
        // Ten minutes is five blocks on average. The peers are asked for
        // what lies past our tip — at most once every ten minutes, a few
        // hundred bytes each — and a peer with nothing new says so. A network
        // where nobody mines costs that and nothing else: no connection is
        // cut for it.
        {
            let h = node.height();
            if h != tip_seen.0 {
                tip_seen = (h, std::time::Instant::now());
            } else if tip_seen.1.elapsed() >= STALE_TIP_AFTER
                && last_headers_probe.elapsed() >= STALE_TIP_AFTER
            {
                last_headers_probe = std::time::Instant::now();
                let asked = node.ask_headers_from_all();
                println!(
                    "  no new block for {} min: {asked} peer(s) asked for what follows {h}",
                    tip_seen.1.elapsed().as_secs() / 60
                );
            }
        }

        // --- A status line in the log, even in quiet mode.
        //
        // The wallet runs its node quietly, and its log said nothing between
        // two events: when a wallet stopped following the chain during the
        // endurance test, nothing showed when, nor with how many peers. One
        // line every five minutes says it.
        if quiet && last_quiet_report.elapsed() >= QUIET_STATUS_EVERY {
            last_quiet_report = std::time::Instant::now();
            let onion = node.onion_status();
            println!(
                "  [{} UTC] height {}  peers {} ({} out)  mempool {}  onion {} out, {} in  dropped sends {}",
                utc_clock(),
                node.height(),
                node.peer_count_established(),
                node.peer_count_outbound(),
                node.mempool_len(),
                onion.outbound,
                onion.inbound,
                node.stats.outbox_dropped.load(Ordering::Relaxed),
            );
        }

        if !quiet && last_report.elapsed().as_secs() >= 2 {
            let h = node.height();
            let s = &node.stats;
            // Behind Tor, what the onion services bring: names known,
            // connections to them, connections handed over by Tor.
            let onion = node.onion_status();
            let tor_part = if node.proxy().is_some() || onion.serving {
                format!(
                    "  onion {} known, {} out, {} in",
                    onion.known, onion.outbound, onion.inbound
                )
            } else {
                String::new()
            };
            println!(
                "height {h} (+{})  peers {} ({} groups, address book {})  mempool {}  \
                 blocks received {}  compacts {} of which {} without round trip  \
                 orphans {}  invalid {}{tor_part}",
                h.saturating_sub(last_height),
                node.peer_count(),
                node.peer_groups(),
                node.address_count(),
                node.mempool_len(),
                s.blocks_received.load(Ordering::Relaxed),
                s.compacts_received.load(Ordering::Relaxed),
                s.compacts_without_round_trip.load(Ordering::Relaxed),
                s.orphan_blocks.load(Ordering::Relaxed),
                s.invalid_blocks.load(Ordering::Relaxed),
            );
            last_height = h;
            last_report = std::time::Instant::now();
        }
    }

    // --- No send is left behind.
    //
    // The RPC serves until the process exits. A send answered "accepted"
    // after the pool below was written went into a pool that was about to
    // vanish: gone at the next start, though the wallet had said it was sent
    // (five such payments in the load test of 25 October 2026, all in the
    // half-second after `stop`). From here on every new send is refused, and
    // those in progress finish first — while the node still relays them.
    q21_core::shutdown::drain_sends();
    // A payment received a moment ago: what protects it leaves before the
    // links are cut.
    node.tell_seals_before_stop(std::time::Duration::from_secs(1));
    node.shutdown();
    // The Tor this node started goes with it.
    if let Some(t) = &managed_tor {
        t.stop();
    }
    // --- The mempool survives shutdown.
    //
    // A sent transaction waits there for a miner to take it. It was written
    // nowhere: stopping the software before it was mined erased it, without a
    // word. A first user lived through it — send, stop to start mining,
    // transaction gone.
    //
    // On a populated network, a peer would have relayed and kept it. It was
    // therefore the isolated node — that of a desktop wallet — that paid for
    // this defect.
    //
    // Written first: when a console window is closed, Windows grants a few
    // seconds only, and the pending transactions are what the user would
    // miss. The wallet itself is already written at every send.
    if let Ok(key) = q21_core::state::datadir_key(datadir) {
        let pending = node.with_mempool(|m| m.ordered_transactions());
        let store = q21_core::state::MempoolStore::new(mempool_path(datadir), key);
        if pending.is_empty() {
            // An empty mempool deletes the file: leaving it would bring back
            // to life, at the next start, transactions already confirmed.
            let _ = store.remove();
        } else if let Err(e) = store.save(&pending) {
            eprintln!("warning: mempool not written: {e}");
        } else {
            println!("  {} pending transaction(s) kept", pending.len());
        }
    }
    if !wallet_less {
        node.with_mempool(|m| m.write_all_local());
    }
    node.close_seals(std::time::Duration::from_secs(2));
    // The tip the pool above was saved against: kept at the next start.
    write_active_tip(datadir, &node.with_chain(|c| c.tip_id()));
    if !wallet_less {
        if let Ok(w) = wallet.lock() {
            let _ = write_wallet(datadir, &w);
            write_address_cache(datadir, &w, true);
        }
    }
    // The address book survives shutdown: without it, every restart would
    // start again from the bootstrap, which gives whoever controls that
    // bootstrap point a power they should not have.
    // The entries are written as they are: the failures and the date of the
    // last success are part of what this node has observed itself, and that
    // is precisely what makes it possible to tell a real peer from a merely
    // announced address. Rebuilding them from zero amounted to forgetting
    // everything.
    if let Err(e) = address_book.save_entries(&node.address_entries()) {
        eprintln!("warning: address book not written: {e}");
    }
    if let Err(e) = q21_core::addr::save_onion_entries(&onions_path(datadir), &node.onion_entries())
    {
        eprintln!("warning: onion addresses not written: {e}");
    }
    // The snapshot is written at shutdown, not at every block: it is a
    // startup saving, not data whose loss would cost anything.
    let taken = node.with_chain(|c| c.snapshot());
    if let Some(i) = taken {
        if write_taken_snapshot(datadir, &i).is_ok() {
            complete_store_if_pruned(datadir, &node, i.height);
        }
    }
    println!();
    println!("Stopped. Final height: {}", node.height());
    // On Windows, the console handler waits for this signal before letting
    // the system kill the process.
    q21_core::shutdown::shutdown_done();
    Ok(())
}

/// HTTP router of the node.
///
/// Only two paths: the explorer page and the API. Everything else returns
/// 404 — a small surface is a surface that can be reviewed.
/// What the RPC server of a node answers. `ctx` is `None` while the node
/// starts: the two pages are served as always, and every RPC call gets the
/// answer of `start` (see [`StartStatus`]).
fn serve(
    ctx: Option<&q21_core::rpc::RpcContext>,
    start: &StartStatus,
    req: q21_core::http::Request,
    public: bool,
) -> q21_core::http::Response {
    use q21_core::http::Response;
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            Response::html(q21_core::explorer::PAGE.to_string())
        }
        // --- The wallet has no business on a public explorer.
        //
        // Both pages talk to the same node, and a published node has no
        // wallet: the page could therefore move nothing. That is not a reason
        // to serve it.
        //
        // Our own penetration audit flagged it before going live: a visitor who
        // lands on `https://explorer.example.org/wallet` sees an authentic Q21
        // wallet interface, served by the project's official domain. That is
        // the exact setting of a phishing attack — except that here we are the
        // ones setting it up, and it gets people used to typing things into a
        // website. A surface that serves no purpose is removed.
        ("GET", "/wallet") | ("GET", "/wallet.html") if !public => {
            Response::html(q21_core::wallet_ui::PAGE.to_string())
        }
        // The client's address follows the request: in public mode, it is
        // what gives each client its own scan budget instead of a single one
        // for everybody. It is neither logged nor returned.
        ("POST", "/rpc") => match ctx {
            Some(ctx) => Response::json(ctx.handle_from(&req.body, req.client)),
            None => start.answer(&req.body),
        },
        ("GET", "/rpc") => Response::text(
            405,
            "The JSON-RPC API expects a POST request. Example:\n\n  \
             curl -s -X POST http://127.0.0.1:21080/rpc \\\n    \
             -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getinfo\"}'\n",
        ),
        _ => Response::not_found(),
    }
}

// ===========================================================================
// The desktop wallet
// ===========================================================================

/// Starts the wallet: a full node, a local page, and the browser.
///
/// # Why a full node, and not a light client
///
/// A light client asks a server what the chain contains. That is, it **trusts
/// someone** to know its own balance. Q21 moreover has no light client
/// protocol, and designing one would introduce a trust model that does not
/// exist today.
///
/// Here, the wallet **is** a node: it validates every block itself. What the
/// page displays, this machine has verified.
///
/// # The token, and why it travels in the fragment
///
/// The interface needs a token to talk to the RPC. Putting it in the query —
/// `?token=...` — would make it enter the browser history, the logs of any
/// proxy, and the `Referer` header of the first external resource loaded. A
/// secret that travels in an address is no longer a secret, and it is a flaw
/// that the phase 8b audit flagged and then closed.
///
/// The **fragment** — what follows the `#` — is never sent to the server. The
/// browser keeps it to itself. The page reads it, erases it at once from the
/// address bar, and then sends it as `Authorization`. It therefore leaves no
/// trace anywhere but in the tab's memory.
///
/// # What the fragment carries, and why it is no longer the token
///
/// The address is passed to the browser launcher as an **argument**, which
/// any account on the machine can read in `/proc/<pid>/cmdline` or with `ps`,
/// and which stays there as long as the browser lives. The fragment therefore
/// carries a **launch** token, short and single-use: the page exchanges it at
/// load time for the session token, which never leaves the process or the
/// tab. What lingers afterwards in `argv` no longer opens anything. On Linux,
/// the node moreover refuses connections from another account; elsewhere,
/// the launch token is the barrier, and the launcher says so.
fn cmd_wallet(datadir: &Path, args: &[String]) -> Result<(), String> {
    let mut port: u16 = 0;
    let mut no_browser = false;
    let mut index = true;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1]
                    .parse()
                    .map_err(|_| "unreadable port".to_string())?;
                i += 2;
            }
            "--no-browser" => {
                no_browser = true;
                i += 1;
            }
            "--no-index" => {
                index = false;
                i += 1;
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }

    println!("Q21 Wallet");
    println!();

    // A second launch opens the page again, from now on (setup included).
    start_reopen_watcher(datadir);

    // 1. A free port for the node, unless one is forced.
    //
    // It is drawn **before** setup: the setup page must know where to send
    // the browser when it is done, and it cannot ask a server that does not
    // exist yet.
    // Held from now on, until the node's server takes it: a port drawn and
    // let go could be taken by another account in between (red-team
    // campaign 8).
    let port = q21_core::http::reserve_loopback_port(port)
        .map_err(|e| format!("no port available: {e}"))?;

    // 2. The session token. Thirty-two bytes drawn from the system generator:
    //    it cannot be guessed, and it only serves for the duration of this
    //    run. The same one serves for setup and for the node — it is a
    //    session secret, not a per-server secret.
    let raw: [u8; 32] =
        q21_core::rng::bytes().map_err(|_| "system random generator unavailable".to_string())?;
    let token: String = raw.iter().map(|o| format!("{o:02x}")).collect();

    // 2a. The node's launch token: it is this one, and not the session
    //    token, that goes into the address opened by the browser — hence
    //    into the launcher's command line, readable by other accounts. The
    //    page exchanges it once for the session token; what lingers afterwards
    //    in `argv` no longer opens anything. See `http::serve_with_launch_token`.
    let node_launch_token = draw_launch_token()?;
    let _ = NODE_LAUNCH_TOKEN.set(node_launch_token.clone());

    // 3. Setup, if the wallet does not exist yet or if it is sealed and no
    //    passphrase was provided otherwise.
    //
    // This is what replaces the two terminal commands of before: `init` to
    // create, then the question "Wallet passphrase:" asked on a bare line.
    // Both are now done in screens.
    let passphrase_given = passphrase_from_env().is_some();
    let exists = wallet_path(datadir).exists();
    let sealed = exists
        && q21_core::kdf::is_sealed(&std::fs::read(wallet_path(datadir)).unwrap_or_default());
    let setup_needed = !exists || (sealed && !passphrase_given);

    if setup_needed {
        run_setup(
            datadir,
            &token,
            &node_launch_token,
            port,
            no_browser,
            exists && sealed,
        )?;
    }

    // 4. The wallet can now be read without asking anything: either setup
    //    just kept the passphrase, or it was already known, or the file is
    //    not sealed.
    read_wallet(datadir)?;

    let address = format!("127.0.0.1:{port}");
    let url = format!("http://{address}/wallet#{node_launch_token}");

    println!();

    // --- The address is always displayed.
    //
    // It used to be shown only when opening the browser was skipped. When
    // opening failed — a system without a default browser, a remote session,
    // a company policy — nothing remained on screen, and there was no way in.
    //
    // Showing it costs nothing: it is displayed on its owner's machine, in a
    // window they opened. What we refuse is for it to go elsewhere — into a
    // browser history, into the logs of a proxy. On its owner's own screen,
    // it is where it belongs.
    println!("  If the browser does not open, open this address:");
    println!();
    println!("      {url}");
    println!();
    // --- What follows the "#" is no longer the session token.
    //
    // It is a launch token: the page exchanges it once for the real one, and
    // it is destroyed. Saying so avoids people copying it believing they keep
    // a key, and explains the refusal when the link is opened a second time.
    println!("  This link works only once: the page it opens exchanges what");
    println!("  follows the \"#\" for the session token, after which it is worth");
    println!("  nothing. To open the wallet elsewhere, start the program again.");
    if !cfg!(target_os = "linux") {
        // On Linux, the kernel says which account holds each local connection
        // and the node refuses the others. Here, that information does not
        // exist: the single-use link is the barrier, and that must be known.
        println!();
        println!("  On this system, the node cannot know which account on the");
        println!("  machine connects to it: the single-use link is the only");
        println!("  barrier. Do not open this wallet on a computer where other");
        println!("  people have an account.");
    }
    println!();

    // The browser is already open if setup just did it: the setup page itself
    // sends the browser on to the wallet. Opening a second one would leave two
    // tabs, one of them dead.
    if !no_browser && !setup_needed {
        // The browser opens once the server is ready. We probe the port rather
        // than waiting a fixed duration: a fixed duration is always too short
        // on a loaded machine and too long elsewhere.
        let u = url.clone();
        // Up to ten minutes: on a small machine, the chain takes a while to
        // load before the server listens, and there may be no window in
        // which to say "open it by hand".
        std::thread::spawn(move || {
            for _ in 0..6000 {
                if q21_core::http::is_serving(port) {
                    if let Err(e) = open_browser(&u) {
                        tell_user(&format!(
                            "The browser could not be opened ({e}).\n\n\
                             Open this address in your browser:\n{u}"
                        ));
                    }
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            tell_user(&format!(
                "The wallet did not start listening in ten minutes. The details are in \
                 q21-data/wallet.log.\n\nIts address: {u}"
            ));
        });
    }
    println!("  The same node also serves the chain explorer, on the same");
    println!("  port: link at the bottom of the page, or http://{address}/");
    println!();
    // Started by the launcher without a window (`Q21 Wallet.exe`,
    // `Q21 Wallet.app`): there is no window to leave open or to close, and
    // these lines go to `q21-data/wallet.log`.
    let without_window = std::env::var_os("Q21_NO_WINDOW").is_some();
    if without_window {
        println!("  The wallet runs in the background, without a window. Launching it");
        println!("  again opens its page again.");
        println!();
        println!("  To stop it: the \"Close the wallet\" button, Info tab.");
        println!();
    } else {
        println!("  This window runs the wallet. Leave it open.");
        println!();
    }

    // --- How to stop.
    //
    // This paragraph used to say only one thing: "Ctrl-C to stop". That is
    // correct, and it was not enough. On Windows, a Ctrl-C received during a
    // `.bat` file makes the interpreter ask its own question — "Terminate
    // batch job (Y/N)?" — to which both answers close the window. The first
    // user read it as a failure, and stopped daring to stop their wallet.
    //
    // We therefore first give the way that asks no question: the button.
    // Without a window, the button is the only way, and was given above.
    if !without_window {
        println!("  To stop, either:");
        println!("    - the \"Close the wallet\" button, Info tab;");
        println!("    - close this window;");
        // The batch-file question exists only on Windows: elsewhere, mentioning
        // it made users look for a question that never comes.
        if cfg!(windows) {
            println!("    - Ctrl-C here. Windows then asks \"Terminate batch job");
            println!("      (Y/N)?\": answer Y. This is not an error,");
            println!("      everything is already saved when this question appears.");
        } else {
            println!("    - Ctrl-C here. Everything is saved before the program exits.");
        }
        println!();
    }

    // 5. The node, with the wallet methods and the token.
    let mut arguments = vec![
        "--rpc".to_string(),
        address,
        "--rpc-wallet".to_string(),
        "--rpc-token".to_string(),
        token,
        // No status report: in a wallet it drowns the only useful
        // information, the address to open.
        "--quiet".to_string(),
    ];
    // --- The wallet's defaults (0.5.9): Tor, and reachable through it.
    //
    // Two wallets left as installed could find each other in the directory
    // and never connect: a channel needs one of them to call the other, and
    // neither could be called. When the user never chose, the wallet now
    // turns Tor on if this computer has one, and makes itself reachable
    // through it — an onion service, which never reveals the internet
    // address. A choice already written, `no` included, is kept.
    // `settings.txt` is written before anything reads it below.
    // A Tor this wallet starts itself: bundled, or installed on the
    // computer. Not merely a port open on 9050 or 9150: any program of any
    // account could listen there, and would then see and answer every
    // connection of a wallet that never chose Tor (red-team campaign 8).
    let tor_available = q21_core::tor_process::find_bundled_next_to_program().is_some()
        || q21_core::tor_process::find_on_path().is_some();
    match q21_core::settings::wallet_defaults(datadir, tor_available) {
        Ok(w) if !w.is_empty() => println!(
            "  Settings: {} turned on (Network tab to change)",
            w.join(" and ")
        ),
        Ok(_) => {}
        Err(e) => eprintln!("  Settings could not be written: {e}"),
    }
    if !tor_available && !q21_core::settings::tor(datadir) {
        println!(
            "  Tor: none found on this computer; the wallet works without it, and \
             contacts cannot call it (Network tab)"
        );
    }
    // Layers 1 and 2: only when the user turned it on (Network tab, stored in
    // `settings.txt`), the wallet listens for incoming connections and asks
    // the router to open its port. In the clear, it is off by default: a
    // reachable wallet announces its owner's public address to the whole
    // network, see `q21_core::settings::reachable`. Nothing is added if the
    // user already set `--listen` by hand: their choice wins.
    // --- Tor (0.4.7), from the Network tab.
    //
    // Every outgoing connection goes through the local Tor. Reachable on
    // top of it means an onion service: the wallet then listens on the
    // machine itself only (127.0.0.1), where Tor hands it the incoming
    // connections, and never asks the router for anything. See TOR.md.
    let tor_on = q21_core::settings::tor(datadir);
    if tor_on && !rest.iter().any(|a| a == "--tor" || a == "--proxy") {
        arguments.push("--tor".to_string());
    }
    // An onion service set up by hand (`onion=….onion` in settings.txt),
    // announced only when Tor is on and the wallet is reachable.
    if let Some(onion) = q21_core::settings::onion(datadir) {
        if tor_on && read_reachable(datadir) && !rest.iter().any(|a| a == "--onion") {
            arguments.push("--onion".to_string());
            arguments.push(onion);
        }
    }
    // In the clear only for an explicit `reachable=yes`: the default the
    // wallet writes for itself is through Tor only (red-team campaign 8).
    let listen = if tor_on {
        read_reachable(datadir)
    } else {
        q21_core::settings::reachable_in_clear(datadir)
    };
    if listen && !rest.iter().any(|a| a == "--listen") {
        arguments.push("--listen".to_string());
        if tor_on {
            arguments.push("127.0.0.1".to_string());
            arguments.push("--listen-any-free".to_string());
        } else {
            arguments.push(String::new()); // default P2P port of the network
            arguments.push("--upnp".to_string());
        }
    }
    // The address index, on by default since 0.4.2. Without it, the explorer
    // opened from the wallet lost every transaction older than two thousand
    // blocks (under three days), never showed what an address had sent, and
    // the Activity tab reread five thousand blocks every ten seconds to show
    // a week. The index answers all three from a table, for a few megabytes.
    // A pruned node cannot keep one: `--prune` wins, and `--no-index` opts out.
    if wallet_wants_index(index, &rest) {
        arguments.push("--address-index".to_string());
    }
    arguments.extend(rest);
    cmd_node(datadir, &arguments)
}

/// Does the wallet start its node with the address index? Yes, unless the
/// user said `--no-index`, prunes, or already asked for it by hand.
fn wallet_wants_index(index: bool, rest: &[String]) -> bool {
    index
        && !rest
            .iter()
            .any(|a| a == "--prune" || a == "--address-index")
}

// ===========================================================================
// Setup, in screens
// ===========================================================================

/// Creates or opens the wallet from a page, then returns.
///
/// The server lives for the duration of the exchange and dies afterwards: the
/// node starts after it, on **its own port**. See the header of
/// `q21_core::setup` for what this choice costs and what it avoids.
///
/// The function blocks until the page says it is done. When it returns, the
/// wallet exists on disk and the passphrase is kept for the lifetime of the
/// process.
fn run_setup(
    datadir: &Path,
    token: &str,
    node_launch_token: &str,
    node_port: u16,
    no_browser: bool,
    sealed: bool,
) -> Result<(), String> {
    use q21_core::http::Response;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // The case where a chain exists without a wallet: it is the folder of a
    // wallet-less node (started with `node --network <name>` and no wallet).
    // Grafting a new wallet onto it would write a second genesis over the
    // first. We refuse, and say so.
    if !sealed && blocks_path(datadir).exists() && !wallet_path(datadir).exists() {
        return Err(format!(
            "the folder {} contains a chain but no wallet.\n\n  \
             It is the folder of a wallet-less node. Use another one:\n\n      \
             q21 --datadir <a-new-folder> wallet",
            datadir.display()
        ));
    }

    let finished = Arc::new(AtomicBool::new(false));
    let datadir = datadir.to_path_buf();
    let finished_h = finished.clone();

    // The desktop wallet's network is testnet. It is the only one that
    // exists, and offering a choice with a single answer is a way to cause
    // hesitation without offering anything. `regtest` remains available on the
    // command line, where those who need it go.
    let network = Network::Testnet;

    let node_launch_token_page = node_launch_token.to_string();
    let respond = move |req: q21_core::http::Request| -> Response {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/welcome") => Response::html(q21_core::setup::PAGE.to_string()),
            ("POST", "/setup") => {
                let r = handle_setup(
                    &datadir,
                    network,
                    node_port,
                    &node_launch_token_page,
                    &req.body,
                    &finished_h,
                );
                Response::json(r.encode())
            }
            _ => Response::not_found(),
        }
    };

    // The HTML shell is served without a token — otherwise the page could not
    // even load to ask for one. It carries no data: it is the same rule as for
    // the explorer, and the list stays named path by path.
    //
    // This server has its own launch token: it is the one that goes into the
    // address opened by the browser, and the page exchanges it once for the
    // session token. The node's token, the page will receive it through
    // `status`, once authenticated, to send the browser there at the end.
    let setup_launch_token = draw_launch_token()?;
    let server = q21_core::http::serve_with_launch_token(
        "127.0.0.1:0",
        token.to_string(),
        setup_launch_token.clone(),
        &["/welcome"],
        respond,
    )
    .map_err(|e| format!("the setup server did not start: {e:?}"))?;
    let url = format!(
        "http://127.0.0.1:{}/welcome#{setup_launch_token}",
        server.addr.port()
    );
    let server = std::sync::Arc::new(server);
    reopen_target(Some((server.clone(), "/welcome")));

    if sealed {
        println!("  This wallet is protected by a passphrase.");
    } else {
        println!("  No wallet here: we are going to create one.");
    }
    println!();
    println!("  If the browser does not open, open this address:");
    println!();
    println!("      {url}");
    println!();

    if !no_browser {
        if let Err(e) = open_browser(&url) {
            tell_user(&format!(
                "The browser could not be opened ({e}).\n\n\
                 Open this address in your browser:\n{url}"
            ));
        }
    }

    // We wait for the page to say it is done. Without a time limit: it is a
    // human copying a backup code onto paper, and imposing a stopwatch on them
    // would be exactly the wrong idea.
    while !finished.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
    // The setup page is done: a second launch now waits for the wallet's.
    reopen_target(None);

    // This server does not die right away: the page still queries it to know
    // when the node is listening — it cannot ask the node itself, which is on
    // another origin. A watcher therefore waits for the node to be up, leaves
    // the page time to notice, then closes the door. Leaving a second server
    // open for the whole lifetime of the program would be attack surface with
    // no use.
    std::thread::spawn(move || {
        for _ in 0..600 {
            if q21_core::http::is_serving(node_port) {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        server.shutdown();
    });
    Ok(())
}

/// The body of the four setup methods.
///
/// Always returns a JSON object. An error is an `error` field carrying a
/// sentence meant to be read by someone, not a code.
fn handle_setup(
    datadir: &Path,
    network: Network,
    node_port: u16,
    node_launch_token: &str,
    body: &str,
    finished: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> q21_core::json::Json {
    use q21_core::json::Json;

    let error = |m: &str| Json::obj().set("error", Json::str(m)).build();

    let request = match q21_core::json::parse(body) {
        Ok(j) => j,
        Err(_) => return error("unreadable request"),
    };
    let method = request.get("method").and_then(|j| j.as_str()).unwrap_or("");
    let params = request.get("params");
    let text = |key: &str| -> Option<String> {
        params
            .and_then(|p| p.get(key))
            .and_then(|j| j.as_str())
            .map(|s| s.to_string())
    };

    match method {
        "status" => {
            let raw = std::fs::read(wallet_path(datadir)).unwrap_or_default();
            let what = if raw.is_empty() {
                "absent"
            } else if q21_core::kdf::is_sealed(&raw) {
                "sealed"
            } else {
                "plaintext"
            };
            Json::obj()
                .set("wallet", Json::str(what))
                .set("network", Json::str(network_name(network)))
                .set("node_port", Json::u64(node_port as u64))
                // The node's launch token, to send the browser there at the
                // end. It is only returned here, to a page that has already
                // proven it holds the session token; it will be valid only
                // once.
                .set("node_launch_token", Json::str(node_launch_token))
                .build()
        }

        "create" => {
            if wallet_path(datadir).exists() {
                return error("a wallet already exists in this folder");
            }
            // A code was provided: it is a restore. The seed comes from the
            // sheet of paper, not from the generator.
            let seed = match text("code") {
                Some(code) if !code.trim().is_empty() => {
                    match Wallet::seed_from_backup(code.trim(), network) {
                        Ok(g) => Some(g),
                        Err(e) => return error(&backup_code_refusal(e, network)),
                    }
                }
                _ => None,
            };

            // The passphrase is established BEFORE any write: `write_wallet`
            // reads it to seal, and a wallet written in plaintext and then
            // encrypted would have left a plaintext trace on the disk.
            match text("passphrase") {
                Some(p) if !p.is_empty() => remember_passphrase(Some(p)),
                // Empty string: the "no protection" choice, made knowingly in
                // the page, behind a checkbox that explains it.
                Some(_) => remember_passphrase(None),
                None => return error("no passphrase sent"),
            }

            let scheme = if SchemeId::MlDsa87.is_available() {
                SchemeId::MlDsa87
            } else {
                SchemeId::LamportOts
            };
            if create_private_dir(datadir).is_err() {
                forget_passphrase();
                return error("the data folder could not be created");
            }
            match write_new_chain(datadir, network, scheme, seed) {
                Ok((w, address, _)) => Json::obj()
                    .set("code", Json::str(w.backup_code()))
                    .set("address", Json::str(address.to_string()))
                    .build(),
                Err(e) => {
                    forget_passphrase();
                    error(&e)
                }
            }
        }

        "open" => {
            let passphrase = match text("passphrase") {
                Some(p) => p,
                None => return error("no passphrase sent"),
            };
            remember_passphrase(Some(passphrase));
            match read_wallet(datadir) {
                Ok(mut w) => {
                    let address = w.request_address().to_string();
                    Json::obj().set("address", Json::str(address)).build()
                }
                Err(e) => {
                    // We go back to "nothing has been said", and not to "there
                    // is no passphrase": the latter would allow a plaintext
                    // write at the next save.
                    forget_passphrase();
                    // A refusal from the directory anchor — substituted file —
                    // is not a wrong passphrase: the page must say it as is,
                    // otherwise the user retypes their passphrase forever.
                    if e.starts_with("this directory") || e.starts_with("this wallet.dat") {
                        eprintln!("error: {e}");
                        error(&e)
                    } else {
                        error("Incorrect passphrase. Try again.")
                    }
                }
            }
        }

        // "I am done": the page has everything it needs, the node can start.
        // We do not cut this server for all that — the page still needs it to
        // know when to go and look elsewhere.
        "start" => {
            finished.store(true, std::sync::atomic::Ordering::Relaxed);
            Json::obj().set("ok", Json::Bool(true)).build()
        }

        // "Is the node listening?" The page cannot ask it itself: the node is
        // on another origin, and the browser refuses to read its answer. This
        // server, in the node's own process, can.
        "node" => {
            // Asked of this process, not of the port: whoever listens on
            // the port is not necessarily the node (red-team campaign 8).
            let ready = q21_core::http::is_serving(node_port);
            Json::obj().set("ready", Json::Bool(ready)).build()
        }

        _ => error("unknown method"),
    }
}

/// Opens an address in the system's default browser.
///
/// No library: three commands, one per system. That is exactly what the
/// libraries we could have imported do, and it avoids adding a dependency to
/// software that keeps private keys.
/// A Windows system program, by its full path.
///
/// Started by its bare name, `cmd` or `icacls` is looked for first in the
/// folder of `q21.exe` itself: an archive extracted into Downloads, beside a
/// `cmd.exe` dropped there earlier, would have run that file with the user's
/// rights at every launch (red-team campaign 6, O5).
#[allow(dead_code)]
fn windows_system32(program: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    root.join("System32").join(program)
}

fn open_browser(url: &str) -> std::io::Result<()> {
    use std::process::{Command, Stdio};
    let mut c = if cfg!(target_os = "macos") {
        let mut c = Command::new("/usr/bin/open");
        c.arg(url);
        c
    } else if cfg!(target_os = "windows") {
        // `start` is a built-in command of the interpreter, hence `cmd /C`.
        // The first empty argument is the window title: without it, `start`
        // takes the address for a title and opens nothing.
        let mut c = Command::new(windows_system32("cmd.exe"));
        c.args(["/C", "start", "", url]);
        c
    } else {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    let mut child = c.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    // Reaped, so that each page opened leaves no zombie process behind.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// The time of day in UTC, `HH:MM:SS`, for the log.
fn utc_clock() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        % 86_400;
    format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60)
}

/// How long the tip may stay put before the peers are asked for what
/// follows it. See the node's loop.
const STALE_TIP_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

/// How often a quiet node — the wallet's — writes a status line to its log.
/// The first check that this node's onion service answers, after Tor
/// starts: it needs a minute or two to publish it.
const ONION_CHECK_FIRST: std::time::Duration = std::time::Duration::from_secs(240);
/// The pace of the onion service checks.
const ONION_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(1200);
/// A second check, after a first that failed.
const ONION_CHECK_RETRY: std::time::Duration = std::time::Duration::from_secs(300);
/// A sleep after which the Tor this node started is started again, seconds.
const TOR_RESTART_AFTER_SLEEP: u64 = 20 * 60;
/// At most one restart of Tor for an onion service that does not answer.
const TOR_RESTART_UNREACHABLE_EVERY: std::time::Duration = std::time::Duration::from_secs(1800);
/// Where the node's connections go while the Tor it started is not running:
/// port 0, which no program can listen on.
const TOR_GONE: std::net::SocketAddr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::LOCALHOST,
    0,
));
/// The longest spacing of those restarts, once several did not help.
const TOR_RESTART_UNREACHABLE_MAX: std::time::Duration = std::time::Duration::from_secs(4 * 3600);
/// What the onion check is told, see `onion_check_soon`: nothing new.
const ONION_SOON_NONE: u8 = 0;
/// Tor was started again to repair its service: check soon, and do not ask
/// for another quick restart.
const ONION_SOON_AFTER_FIX: u8 = 1;
/// Tor started afresh, or the computer woke: check soon, and allow one quick
/// restart if the service is silent.
const ONION_SOON_FRESH: u8 = 2;

const QUIET_STATUS_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// Brings the address index to the chain's tip, a few blocks at a time.
///
/// Each step is decided under the chain's lock — the node's lock — which is
/// held only to copy a few blocks, and carried out after it is released: see
/// [`q21_core::index::Step`] for the defect this closes. The index's own lock
/// is released between steps too, so the explorer keeps answering.
///
/// Gives up after `budget` and returns `false` if the tip is not reached yet;
/// the next call resumes where this one stopped.
fn follow_index(
    index: &std::sync::Mutex<q21_core::index::Index>,
    node: &std::sync::Arc<q21_core::net::Node>,
    budget: std::time::Duration,
) -> bool {
    use q21_core::index::Step;
    use std::sync::atomic::{AtomicU64, Ordering};
    /// Blocks copied under the chain's lock per step.
    const BLOCKS_PER_STEP: usize = 16;
    /// The last height reported missing, so that it is said once.
    static MISSING: AtomicU64 = AtomicU64::new(u64::MAX);
    let start = std::time::Instant::now();
    loop {
        let Ok(mut i) = index.lock() else {
            return true;
        };
        let step = node.with_chain(|c| i.plan(c, BLOCKS_PER_STEP));
        match &step {
            Step::UpToDate => return true,
            Step::Missing(h) => {
                if MISSING.swap(*h, Ordering::Relaxed) != *h {
                    eprintln!("  address index: block {h} is not available here, index paused");
                }
                return true;
            }
            Step::Rewind { fork, .. } if *fork < i.height() => {
                eprintln!("  address index: reorg, back to block {fork}");
            }
            Step::Clear => {
                eprintln!("  address index: no common block within reach, rebuilding");
            }
            _ => {}
        }
        if let Err(e) = i.apply(step) {
            eprintln!("warning: {e}");
            return true;
        }
        drop(i);
        if start.elapsed() >= budget {
            return false;
        }
    }
}

/// Opens the chain explorer in the browser.
///
/// # Why a separate command
///
/// The explorer is already served by `q21 wallet`: same process, same port,
/// same token, at the root rather than on `/wallet`. Someone with an open
/// wallet has nothing more to start, and the directory lock would forbid a
/// second program on the same folder anyway.
///
/// This command serves the other case: viewing the chain **without** opening
/// a wallet. The methods that move funds are then not exposed at all — not
/// disabled by a setting, absent.
///
/// # The index is enabled by default, here only
///
/// An explorer without an address index only half answers: address search
/// stops after two thousand blocks and says so. The node keeps its default —
/// see `q21_core::index` for the reason.
fn cmd_explorer(datadir: &Path, args: &[String]) -> Result<(), String> {
    let mut port: u16 = 0;
    let mut no_browser = false;
    let mut index = true;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1]
                    .parse()
                    .map_err(|_| "unreadable port".to_string())?;
                i += 2;
            }
            "--no-browser" => {
                no_browser = true;
                i += 1;
            }
            "--no-index" => {
                index = false;
                i += 1;
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }

    println!("Q21 Explorer");
    println!();

    // The network is read from the wallet: it is the wallet that says which
    // chain this directory contains. An explorer does not need its content,
    // but it needs this answer — and the file is sealed as a single block.
    // Hence the passphrase, even here.
    if q21_core::kdf::is_sealed(&std::fs::read(wallet_path(datadir)).unwrap_or_default())
        && passphrase_from_env().is_none()
    {
        println!("  This folder contains a wallet protected by a passphrase.");
        println!("  The explorer does not touch it: it only needs to read from it");
        println!("  which network this is. Type the passphrase, then Enter.");
        println!();
    }
    read_wallet(datadir)?;

    // Held from now on, until the node's server takes it: a port drawn and
    // let go could be taken by another account in between (red-team
    // campaign 8).
    let port = q21_core::http::reserve_loopback_port(port)
        .map_err(|e| format!("no port available: {e}"))?;

    let raw: [u8; 32] =
        q21_core::rng::bytes().map_err(|_| "system random generator unavailable".to_string())?;
    let token: String = raw.iter().map(|o| format!("{o:02x}")).collect();
    // Same rule as for the wallet: the browser receives a single-use launch
    // token, never the session token.
    let launch_token = draw_launch_token()?;
    let _ = NODE_LAUNCH_TOKEN.set(launch_token.clone());
    let address = format!("127.0.0.1:{port}");
    let url = format!("http://{address}/#{launch_token}");

    println!();
    println!("  If the browser does not open, open this address:");
    println!();
    println!("      {url}");
    println!();
    println!("  This link works only once. No wallet method is");
    println!("  served by this process.");
    println!();

    if !no_browser {
        let u = url.clone();
        std::thread::spawn(move || {
            for _ in 0..200 {
                if q21_core::http::is_serving(port) {
                    if let Err(e) = open_browser(&u) {
                        eprintln!("  The browser could not be opened ({e}).");
                    }
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
    }
    println!("  This window runs the explorer. Leave it open.");
    println!("  Close it to stop.");
    println!();

    let mut arguments = vec![
        "--rpc".to_string(),
        address,
        "--rpc-token".to_string(),
        token,
    ];
    if index {
        arguments.push("--address-index".to_string());
    }
    arguments.push("--quiet".to_string());
    arguments.extend(rest);
    cmd_node(datadir, &arguments)
}

/// Fewest and most attempts in one mining round.
const MINING_ROUND_MIN: u64 = 4_096;
const MINING_ROUND_MAX: u64 = 2_000_000;

/// The size of the next mining round, so that a round lasts about a second.
///
/// A round was two million attempts whatever the machine: with the testnet
/// table, tens of seconds on a PC, minutes on an older laptop. The node's
/// loop does nothing else meanwhile — no shutdown seen, no peer maintenance,
/// no new transaction in the block being mined. Closing the console window
/// of a mining node on Windows, which grants a few seconds, therefore lost
/// the pending transactions: the loop saw the request too late (load test of
/// 11 October 2026). A new round costs a block template, a few milliseconds.
fn next_mining_round(tries: u64, took: std::time::Duration) -> u64 {
    let next = if took > std::time::Duration::from_millis(1500) {
        tries / 2
    } else if took < std::time::Duration::from_millis(500) {
        tries.saturating_mul(2)
    } else {
        tries
    };
    next.clamp(MINING_ROUND_MIN, MINING_ROUND_MAX)
}

/// Would a block mined on top of a tip timestamped `tip_time` be refused as
/// coming from the future, given the wall clock `now`?
///
/// The next block's timestamp is at least `tip_time + 1` (see
/// `Chain::assemble_candidate`), and consensus refuses a block whose time is
/// more than `MAX_FUTURE_TIME` ahead of the wall clock (`validate::check_block`).
/// When the chain is premined far ahead — the regtest fast-premine case — the
/// miner waits instead of hashing blocks the network would reject.
fn too_far_in_future(tip_time: u64, now: u64) -> bool {
    tip_time.saturating_add(1) > now.saturating_add(MAX_FUTURE_TIME)
}

/// The outpoint named by a block-validation error that singles out one input,
/// so the transaction that spends it can be dropped from the pool. Errors that
/// do not point at a specific input yield `None`.
fn invalid_outpoint(e: &q21_core::validate::ValidationError) -> Option<q21_core::tx::OutPoint> {
    use q21_core::validate::ValidationError as E;
    match e {
        E::MissingInput(op) | E::DoubleSpend(op) => Some(*op),
        _ => None,
    }
}

/// Does the miner wait because this program is too old to follow the network?
///
/// What it mined would be on a chain of its own, and past a day of it the node
/// could not even join the others again once updated. It waits only for a chain
/// that has more work than its own and still grows, shown by several peers it
/// called: whoever wants to hold a miner so has to out-mine it, six blocks
/// first and then on and on, and every honest block it gets meanwhile ends it.
fn waits_for_an_update(refused: Option<&q21_core::refused::RefusedChain>) -> bool {
    refused.is_some_and(|r| r.too_old && r.growing)
}

/// Decides whether a node may mine now. See the comment where it is created.
struct MiningGate {
    expects_peers: bool,
    started: std::time::Instant,
    ever_connected: bool,
    last_height: u64,
    last_progress: std::time::Instant,
    allowed: bool,
    /// The highest claim already found to bring no block: ignored from then
    /// on, so that it cannot pause the miner again after each block it finds.
    ignored_claim: u64,
}

/// The gate's answer, and the sentence to print when it changes.
struct GateAnswer {
    allowed: bool,
    change: Option<&'static str>,
}

/// Alone this long with bootstrap addresses, a node mines anyway.
const MINING_WAIT_FOR_PEER: std::time::Duration = std::time::Duration::from_secs(300);
/// A claimed longer chain that brings no block for this long is ignored.
const MINING_WAIT_FOR_PROGRESS: std::time::Duration = std::time::Duration::from_secs(600);

impl MiningGate {
    fn new(expects_peers: bool, now: std::time::Instant) -> MiningGate {
        MiningGate {
            expects_peers,
            started: now,
            ever_connected: false,
            last_height: 0,
            last_progress: now,
            allowed: true,
            ignored_claim: 0,
        }
    }

    fn check(
        &mut self,
        connected: bool,
        height: u64,
        announced: u64,
        now: std::time::Instant,
    ) -> GateAnswer {
        if connected {
            self.ever_connected = true;
        }
        if height != self.last_height {
            self.last_height = height;
            self.last_progress = now;
        }
        let waiting_first_peer = self.expects_peers
            && !self.ever_connected
            && now.duration_since(self.started) < MINING_WAIT_FOR_PEER;
        if announced > height && now.duration_since(self.last_progress) >= MINING_WAIT_FOR_PROGRESS
        {
            self.ignored_claim = self.ignored_claim.max(announced);
        }
        let behind = announced > height && announced > self.ignored_claim;
        let allowed = !waiting_first_peer && !behind;
        let change = match (self.allowed, allowed) {
            (true, false) if waiting_first_peer => {
                Some("mining paused: waiting for a first peer before mining")
            }
            (true, false) => Some("mining paused: catching up with the network first"),
            (false, true) => Some("mining resumed: the node is up to date"),
            _ => None,
        };
        self.allowed = allowed;
        GateAnswer { allowed, change }
    }
}

/// Writes again the bodies of the active chain that the block file lacks,
/// from memory, and says how many could not be.
///
/// The first call goes over the whole chain (a lookup in the in-memory index
/// per block, no disk read); the following ones over what came since, with a
/// margin for reorganizations.
fn repair_archive_holes(
    node: &q21_core::net::Node,
    archive: &q21_core::store::BlockArchive,
    from: &mut u64,
) {
    let (found, lost, top) = node.with_chain(|c| {
        let mut found = Vec::new();
        let mut lost = 0u64;
        for h in (*from).max(1)..=c.height() {
            if let Some(id) = c.active_at(h) {
                if !archive.contains(&id) {
                    match c.block_by_id(&id) {
                        Some(b) => found.push(b),
                        None => lost += 1,
                    }
                }
            }
        }
        (found, lost, c.height())
    });
    let mut written = 0usize;
    for b in &found {
        match archive.append(b) {
            Ok(()) => written += 1,
            Err(e) => eprintln!(
                "warning: block {} still not written to disk: {e}",
                b.header.block_id()
            ),
        }
    }
    if written > 0 {
        println!("  block file: {written} missing block(s) written again");
    }
    if lost > 0 {
        eprintln!(
            "warning: {lost} block(s) of the chain are missing from the block file and no \
             longer in memory. The node keeps running; at its next start it will take the \
             chain again from the network."
        );
    }
    *from = top.saturating_sub(q21_core::consensus::MAX_REORG_DEPTH);
}

/// `name.onion` or `name.onion:port`: reachable through Tor only.
fn is_onion_target(a: &str) -> bool {
    a.trim()
        .trim_end_matches(|c: char| c.is_ascii_digit() || c == ':')
        .to_ascii_lowercase()
        .ends_with(".onion")
}

/// Dials what the node lacks: the bootstrap addresses given, then (through
/// Tor) the onion services learned from peers, then the address book.
fn dial_missing(
    node: &q21_core::net::Node,
    targets: &[String],
    network: Network,
    proxy: Option<std::net::SocketAddr>,
    target_peers: usize,
    quiet: bool,
) {
    // --- Explicit bootstrap addresses first.
    //
    // They are not in the address book as long as no handshake
    // has succeeded — and it is precisely when nothing succeeds
    // that they are needed. What the user wrote on the command
    // line must be retried as long as peers are missing.
    if proxy.is_some() {
        // --- Through Tor, all at once.
        //
        // A connection through Tor can take a minute to fail. One after the
        // other, a bootstrap server that is down held up every onion service
        // behind it: with both entry points off, a node took minutes to reach
        // the hidden node it knew. The bootstrap addresses and the onion
        // services learned from peers are dialed together, each on its own
        // thread; the same node reached twice is recognized by its nonce
        // (see `q21_core::net`).
        let port = q21_core::bootstrap::default_port(network);
        let mut jobs: Vec<(
            String,
            q21_core::socks::Target,
            Option<q21_core::wire::OnionAddr>,
        )> = Vec::new();
        for a in targets {
            if let Ok(t) = q21_core::socks::Target::parse(a, port) {
                // Linked at that very address, or as an alias of a link at
                // another configured address, never through an alias a
                // hostile peer can wear (rounds 5 and 6).
                if !node.is_linked_to_entry(t.label()) {
                    jobs.push((a.clone(), t, None));
                }
            }
        }
        let missing = target_peers.saturating_sub(node.peer_count_outbound());
        for o in node.onions_to_try(missing) {
            let t = q21_core::socks::Target::Name(o.host(), o.port);
            if jobs.iter().any(|j| j.1 == t) {
                continue;
            }
            jobs.push((o.host(), t, Some(o)));
        }
        // --- Onion services first, Tor exits only as a last resort.
        //
        // A clear address dialed through Tor leaves by an exit relay, and the
        // exits are few: up to v0.4.8, every Tor wallet reached the entry
        // points both by their onion names and through exits, so that the
        // entry points saw dozens of wallets arrive from the same few exit
        // ranges, which their per-range quota is there to bound. The onion
        // name reaches the same machine, end to end inside Tor. The clear
        // addresses are now dialed only when fewer than two onion services
        // answered, so that a node never stays alone nor on a single path.
        let (onion_jobs, clear_jobs): (Vec<_>, Vec<_>) =
            jobs.into_iter().partition(|(label, t, onion)| {
                onion.is_some()
                    || is_onion_target(label)
                    || matches!(t, q21_core::socks::Target::Name(h, _) if h.ends_with(".onion"))
            });
        let dial = |jobs: &[(
            String,
            q21_core::socks::Target,
            Option<q21_core::wire::OnionAddr>,
        )]| {
            std::thread::scope(|scope| {
                for (label, t, onion) in jobs {
                    scope.spawn(move || {
                        let ok = node.connect_target(t).is_ok();
                        if let Some(o) = onion {
                            node.note_onion_result(o, ok);
                        }
                        if ok && !quiet {
                            println!("  connected to {label} through Tor");
                        }
                    });
                }
            });
        };
        dial(&onion_jobs);
        // And whenever no entry point is reached by any path: two onion
        // services answering first, hostile ones, kept a Tor wallet away
        // from every entry point while their onions were unreachable
        // (campaign 10, `compl`). An entry point the user named is always
        // reached somehow.
        let entry_reached = targets.iter().any(|a| {
            q21_core::socks::Target::parse(a, port)
                .is_ok_and(|t| node.is_linked_to_entry(t.label()))
        });
        if node.peer_count_outbound() < 2 || !entry_reached {
            dial(&clear_jobs);
        }
    } else {
        for a in targets {
            if is_onion_target(a) {
                continue;
            }
            if let Ok(addresses) = q21_core::bootstrap::resolve(a, network) {
                for sa in addresses {
                    if node.is_connected_to(sa) {
                        continue;
                    }
                    node.note_entry_point(sa);
                    if node.connect(sa).is_ok() {
                        if !quiet {
                            println!("  reconnecting to {a} ({sa})");
                        }
                        break;
                    }
                }
            }
        }
    }
    // --- Then the address book, for the remaining slots.
    let missing = target_peers.saturating_sub(node.peer_count_outbound());
    for a in node.addresses_to_try(missing) {
        let sa = std::net::SocketAddr::from((a.ip, a.port));
        // Proven once its handshake completes, not at the connection.
        if node.connect(sa).is_err() {
            node.note_connect_failure(a.ip, a.port);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MiningGate, MINING_WAIT_FOR_PEER, MINING_WAIT_FOR_PROGRESS};

    /// `--block-memory`: MiB from 16 to 4096, anything else refused; the
    /// default, without the option, is the library's bound.
    #[test]
    fn the_block_memory_option_is_bounded() {
        use super::parse_block_memory;
        assert_eq!(parse_block_memory("16"), Ok(16));
        assert_eq!(parse_block_memory("128"), Ok(128));
        assert_eq!(parse_block_memory("4096"), Ok(4096));
        for bad in ["0", "15", "4097", "-1", "", "64M", "1.5"] {
            let e = parse_block_memory(bad).expect_err(bad);
            assert!(e.contains("16 to 4096"), "{e}");
        }
        assert_eq!(q21_core::consensus::BODY_BUDGET_BYTES, 128 * 1024 * 1024);
    }

    /// A new directory records that it is catching up, and a restart keeps
    /// it so; a bound one stays bound. On testnet a chain below the last
    /// anchor never binds, whatever its record says: the record is checked
    /// through what the node writes and reads, and the binding at the anchor.
    #[test]
    fn the_finality_record_survives_a_restart() {
        use q21_core::address::Network;
        use q21_core::chain::{genesis_block, Chain};
        let d = std::env::temp_dir().join(format!("q21-finality-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let below = Chain::new(Network::Testnet, genesis_block(Network::Testnet));
        below.bind_finality();
        assert!(!below.finality_binds(), "below the last testnet anchor");
        let net = Network::Testnet;
        let fresh = Chain::new(net, genesis_block(net));
        super::apply_finality_record(&d, &fresh);
        assert!(!fresh.finality_binds(), "a new directory catches up first");
        let text = std::fs::read_to_string(super::finality_path(&d)).unwrap();
        assert_eq!(text.trim(), "catching-up");
        // Started again: still catching up.
        let again = Chain::new(net, genesis_block(net));
        super::apply_finality_record(&d, &again);
        assert!(!again.finality_binds());
        // The seconds held in earlier runs come back (campaign 10, `arch`).
        assert!(super::write_finality_held(&d, 2_400, None));
        let held = Chain::new(net, genesis_block(net));
        super::apply_finality_record(&d, &held);
        assert!(!held.finality_bound_on_record());
        assert!(held.held_secs() >= 2_400);
        // Back after a while away: the old tip and the seconds come back, and
        // the start keeps to that tip.
        let (tip, old) = (
            q21_core::hash::Hash256([7; 32]),
            q21_core::hash::Hash256([9; 32]),
        );
        super::write_active_tip(&d, &tip);
        let held = |net| super::read_last_tip(&d, net).unwrap().held;
        assert_eq!(held(net), None, "catching up: the most work");
        assert!(super::write_finality_held(&d, 120, Some(old)));
        let back = Chain::new(net, genesis_block(net));
        super::apply_finality_record(&d, &back);
        assert!(back.finality_bound_on_record() && back.held_secs() >= 120);
        assert_eq!(back.returned_to(), Some(old));
        assert_eq!(held(net), Some(old));
        assert_eq!(held(Network::Regtest), Some(tip), "always bound");
        // Unknown content: the safe side, bound — once past the last anchor.
        std::fs::write(super::finality_path(&d), b"?").unwrap();
        let odd = Chain::new(net, genesis_block(net));
        super::apply_finality_record(&d, &odd);
        assert!(odd.finality_bound_on_record());
        assert!(!odd.finality_binds(), "below the last anchor");
        // Once bound, bound at every start.
        assert!(super::write_finality(&d, true));
        assert_eq!(held(net), Some(tip));
        let later = Chain::new(net, genesis_block(net));
        super::apply_finality_record(&d, &later);
        assert!(later.finality_bound_on_record());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Campaign 10: a Windows data directory is restricted to its account
    /// only when it lies outside the user's profile.
    #[test]
    fn a_windows_data_directory_outside_the_profile_is_told_apart() {
        use super::outside_profile;
        let profile = r"C:\Users\Alice";
        assert!(!outside_profile(
            r"C:\Users\Alice\Documents\Q21NEW\v24\q21-data",
            profile
        ));
        assert!(!outside_profile(r"\\?\C:\Users\alice\q21-data", profile));
        assert!(!outside_profile(r"C:\Users\Alice", profile));
        assert!(outside_profile(r"C:\Q21\q21-data", profile));
        assert!(outside_profile(r"C:\Users\Alicia\q21-data", profile));
        assert!(outside_profile(r"E:\q21-data", profile));
    }

    /// The tip record goes through the synced atomic write: it reads back,
    /// a newer record replaces the older one, and no temporary file is left
    /// beside it.
    #[test]
    fn the_tip_record_is_replaced_whole() {
        let d = std::env::temp_dir().join(format!("q21-tip-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(super::read_active_tip(&d), None);
        let a = q21_core::hash::Hash256([7u8; 32]);
        let b = q21_core::hash::Hash256([9u8; 32]);
        super::write_active_tip(&d, &a);
        assert_eq!(super::read_active_tip(&d), Some(a));
        super::write_active_tip(&d, &b);
        assert_eq!(super::read_active_tip(&d), Some(b));
        let names: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec!["tip.dat".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A fresh node does not mine on its own chain while a peer announces a
    /// longer one: on 2026-10-11 a test node mined 240 blocks nobody wanted.
    #[test]
    fn a_node_behind_its_peers_does_not_mine() {
        let t0 = std::time::Instant::now();
        let mut g = MiningGate::new(true, t0);
        // No peer yet: wait for one.
        assert!(!g.check(false, 0, 0, t0).allowed);
        // A peer announces 2080 while we are at 715: still catching up.
        let t1 = t0 + std::time::Duration::from_secs(5);
        assert!(!g.check(true, 715, 2080, t1).allowed);
        // Caught up: mining starts.
        let t2 = t1 + std::time::Duration::from_secs(5);
        let a = g.check(true, 2080, 2080, t2);
        assert!(a.allowed);
        assert!(a.change.is_some(), "resuming is announced");
    }

    /// Alone for five minutes, a node mines: someone must mine the first
    /// blocks of a network.
    #[test]
    fn a_lone_node_mines_after_waiting() {
        let t0 = std::time::Instant::now();
        let mut g = MiningGate::new(true, t0);
        assert!(!g.check(false, 0, 0, t0).allowed);
        let later = t0 + MINING_WAIT_FOR_PEER + std::time::Duration::from_secs(1);
        assert!(g.check(false, 0, 0, later).allowed);
        // Without bootstrap addresses, it mines at once (a local test chain).
        assert!(MiningGate::new(false, t0).check(false, 0, 0, t0).allowed);
    }

    /// A mining round settles around a second, within its bounds.
    #[test]
    fn a_mining_round_lasts_about_a_second() {
        let ms = std::time::Duration::from_millis;
        assert_eq!(next_mining_round(2_000_000, ms(30_000)), 1_000_000);
        assert_eq!(next_mining_round(100_000, ms(100)), 200_000);
        assert_eq!(next_mining_round(100_000, ms(900)), 100_000);
        assert_eq!(
            next_mining_round(MINING_ROUND_MIN, ms(5_000)),
            MINING_ROUND_MIN
        );
        assert_eq!(next_mining_round(MINING_ROUND_MAX, ms(1)), MINING_ROUND_MAX);
    }

    /// The miner waits rather than mine a block the network would refuse as
    /// coming from the future: on a chain premined far ahead, the next block's
    /// timestamp is already beyond the wall clock plus the tolerance.
    #[test]
    fn a_chain_premined_into_the_future_pauses_the_miner() {
        use q21_core::consensus::MAX_FUTURE_TIME;
        let now = 1_000_000u64;
        // A tip at the wall clock: fine, mine.
        assert!(!super::too_far_in_future(now, now));
        // A tip right at the tolerance edge: the next block (tip + 1) is still
        // within the window.
        assert!(!super::too_far_in_future(now + MAX_FUTURE_TIME - 1, now));
        // A tip whose successor sits exactly one second past the window: wait.
        assert!(super::too_far_in_future(now + MAX_FUTURE_TIME, now));
        // A tip far in the future (fast premine): wait.
        assert!(super::too_far_in_future(now + 10 * MAX_FUTURE_TIME, now));
    }

    /// The miner of a program too old for the network waits, and only then: not
    /// for one peer, not for a chain that no longer grows, not without one.
    #[test]
    fn a_miner_left_behind_waits_for_an_update() {
        let chain = |too_old, growing| q21_core::refused::RefusedChain {
            first_height: 4,
            height: 11,
            sources: 2,
            reason: String::new(),
            too_old,
            growing,
        };
        assert!(waits_for_an_update(Some(&chain(true, true))));
        assert!(!waits_for_an_update(Some(&chain(false, true))));
        assert!(!waits_for_an_update(Some(&chain(true, false))));
        assert!(!waits_for_an_update(None));
    }

    /// A peer claiming a huge height cannot stop a miner for good: if the
    /// height does not move for ten minutes, the claim is ignored.
    #[test]
    fn a_false_height_claim_does_not_stop_mining_forever() {
        let t0 = std::time::Instant::now();
        let mut g = MiningGate::new(true, t0);
        g.check(true, 2200, 2200, t0);
        let t1 = t0 + std::time::Duration::from_secs(1);
        assert!(!g.check(true, 2200, 1_000_000, t1).allowed);
        let t2 = t1 + MINING_WAIT_FOR_PROGRESS + std::time::Duration::from_secs(1);
        assert!(g.check(true, 2200, 1_000_000, t2).allowed);
        // The block it then mines does not revive the same claim.
        let t3 = t2 + std::time::Duration::from_secs(1);
        assert!(g.check(true, 2201, 1_000_000, t3).allowed);
        // A higher claim pauses it again, for a while only.
        assert!(!g.check(true, 2201, 2_000_000, t3).allowed);
    }

    use super::*;
    use std::collections::HashMap;

    /// The tests that write or read a wallet file take turns, without a
    /// passphrase: the program remembers one wallet, its own (see
    /// `CACHE_WRITTEN` and `PASSPHRASE`), and two of them at once would each
    /// answer for the other.
    fn one_wallet_at_a_time() -> std::sync::MutexGuard<'static, ()> {
        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        remember_passphrase(None);
        turn
    }

    #[test]
    fn the_wallet_starts_its_node_with_the_index() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(wallet_wants_index(true, &v(&[])));
        assert!(!wallet_wants_index(false, &v(&[])), "--no-index");
        assert!(
            !wallet_wants_index(true, &v(&["--prune"])),
            "a pruned node cannot index"
        );
        assert!(
            !wallet_wants_index(true, &v(&["--address-index"])),
            "never twice"
        );
    }

    /// A binary without ML-DSA refuses to start where ML-DSA circulates.
    ///
    /// Before this guard, it started, held every block to be invalid, banned
    /// its peers and cut its archive on replay. Regtest remains tolerated,
    /// with a warning: that is where Lamport is tested.
    #[test]
    fn a_binary_without_ml_dsa_refuses_to_start_outside_regtest() {
        for network in [Network::Mainnet, Network::Testnet] {
            let refusal = scheme_guard_with(network, false).expect_err("must refuse");
            assert!(refusal.contains("cargo build --release"), "{refusal}");
            assert!(refusal.contains("--no-default-features"), "{refusal}");
        }
        let tolerated = scheme_guard_with(Network::Regtest, false).expect("regtest tolerated");
        assert!(tolerated.expect("with a warning").contains("Lamport"));
        for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            assert_eq!(scheme_guard_with(network, true), Ok(None));
        }
    }

    /// The guard really is on the path of every load: a mainnet folder is
    /// refused before any file is opened.
    #[test]
    fn the_guard_comes_before_any_file() {
        let s = include_str!("q21.rs");
        let guard = s
            .find("scheme_guard(network)?;")
            .expect("call to the guard");
        let opening = s
            .find("BlockArchive::open(blocks_path(datadir), network)")
            .expect("opening");
        assert!(
            guard < opening,
            "the guard must come before opening the archive"
        );
    }

    /// Campaign 14, T2-2: a wallet file that names a main network is refused
    /// before any block file is opened, like `--network mainnet`; an unknown
    /// network value is an error, not regtest under another prefix.
    #[test]
    fn a_wallet_file_marked_mainnet_or_unknown_is_refused() {
        let _alone = one_wallet_at_a_time();
        let d = std::env::temp_dir().join(format!(
            "q21_mainnet_closed_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&d);
        create_private_dir(&d).unwrap();
        let body = |net: &str| {
            format!(
                "seed={}\nnetwork={net}\nscheme=2\nserial=0\nnext_index=0\n",
                "11".repeat(32)
            )
        };
        std::fs::write(wallet_path(&d), body("mainnet")).unwrap();
        let err = load_state_with(&d, None)
            .err()
            .expect("mainnet must be refused");
        assert!(err.contains("mainnet does not exist"), "{err}");
        assert!(!blocks_path(&d).exists(), "refused before any block file");
        std::fs::write(wallet_path(&d), body("mainnet2")).unwrap();
        let err = read_wallet(&d)
            .err()
            .expect("an unknown network is refused");
        assert!(err.contains("unknown network"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The address book makes the round trip without losing anything.
    /// On mainnet, the seed never touches the disk in plaintext.
    ///
    /// September 2026 security campaign: a VM snapshot, a cloud backup or a
    /// resold disk would expose a seed written without a passphrase. The guard
    /// is at the single write point, so it covers init, restore and mining.
    /// Elsewhere (testnet, regtest), plaintext remains allowed, with a warning.
    #[test]
    fn a_mainnet_wallet_without_passphrase_is_refused() {
        use q21_core::wallet::Wallet;

        // No passphrase kept for this session.
        let _alone = one_wallet_at_a_time();

        let base = std::env::temp_dir().join(format!(
            "q21_test_mainnet_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        // Mainnet, without a passphrase: refused.
        let d_main = base.join("main");
        std::fs::create_dir_all(&d_main).unwrap();
        let w_main = Wallet::from_seed([0x5a; 32], Network::Mainnet);
        let refusal = write_wallet(&d_main, &w_main)
            .expect_err("a mainnet wallet without a passphrase must be refused");
        assert!(
            refusal.contains("mainnet wallet without a passphrase"),
            "unexpected message: {refusal}"
        );
        assert!(
            !wallet_path(&d_main).exists(),
            "no wallet file must have been written in plaintext"
        );

        // Testnet, without a passphrase: allowed (informed choice).
        let d_test = base.join("test");
        std::fs::create_dir_all(&d_test).unwrap();
        let w_test = Wallet::from_seed([0x5a; 32], Network::Testnet);
        write_wallet(&d_test, &w_test).expect("a test wallet without a passphrase remains allowed");
        assert!(wallet_path(&d_test).exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The address cache is written every so many new addresses, not at each
    /// payment, and whole when asked for. A start with one that lacks the
    /// last addresses gives the same wallet as one without any.
    #[test]
    fn the_address_cache_follows_from_afar_and_no_address_is_missed() {
        use q21_core::wallet::Wallet;

        assert!(!address_cache_due(255, 0) && address_cache_due(256, 0));
        assert!(!address_cache_due(43_000 + 2_686, 43_000));
        assert!(address_cache_due(43_000 + 2_687, 43_000));
        let _alone = one_wallet_at_a_time();
        let d = std::env::temp_dir().join(format!("q21_test_cache_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut w = Wallet::from_seed([0x5c; 32], Network::Regtest);
        let cache = addresses_path(&d);
        for _ in 0..5 {
            w.new_address();
        }
        write_wallet(&d, &w).unwrap();
        let before = std::fs::metadata(&cache).unwrap().len();
        w.new_address();
        write_wallet(&d, &w).unwrap();
        assert_eq!(
            std::fs::metadata(&cache).unwrap().len(),
            before,
            "written again at every address"
        );
        // Killed here: `wallet.dat` counts addresses the cache lacks.
        write_address_cache(&d, &w, true);
        let short = std::fs::read(&cache).unwrap();
        for _ in 0..7 {
            w.new_address();
        }
        write_wallet(&d, &w).unwrap();
        std::fs::write(&cache, &short).unwrap();
        let again = read_wallet(&d).unwrap();
        assert_eq!(again.next_index(), w.next_index());
        assert_eq!(again.known_hashes(), w.known_hashes());
        assert!(std::fs::metadata(&cache).unwrap().len() > short.len() as u64);
        // Gone, or not ours: derived whole.
        std::fs::write(&cache, b"nothing of ours").unwrap();
        assert_eq!(read_wallet(&d).unwrap().known_hashes(), w.known_hashes());
        std::fs::remove_file(&cache).unwrap();
        assert_eq!(read_wallet(&d).unwrap().known_hashes(), w.known_hashes());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A program built without private channels says so of their option,
    /// before it starts anything.
    #[test]
    #[cfg(not(feature = "mldsa"))]
    fn the_option_of_the_channels_is_refused_without_them() {
        let d = std::env::temp_dir().join(format!("q21_test_no_channels_{}", std::process::id()));
        let refused = cmd_node(&d, &["--accept-channels-from-anyone".to_string()]).unwrap_err();
        assert!(
            refused.contains("built without private channels"),
            "{refused}"
        );
        assert!(!d.exists());
    }

    /// The check of the backup code is remembered in the wallet file: it is
    /// still there at the next start, a file of before says that it is to be
    /// done, and so does another wallet put in the same folder. A wallet
    /// restored from its code counts as checked, a new one does not.
    #[test]
    fn a_checked_backup_stays_with_its_own_wallet() {
        use q21_core::wallet::Wallet;

        let _alone = one_wallet_at_a_time();
        let base = std::env::temp_dir().join(format!("q21_test_checked_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let d = base.join("one");
        std::fs::create_dir_all(&d).unwrap();
        let mut w = Wallet::from_seed([0x61; 32], Network::Regtest);
        write_wallet(&d, &w).unwrap();
        assert!(!read_wallet(&d).unwrap().backup_checked());
        w.set_backup_checked(true);
        write_wallet(&d, &w).unwrap();
        assert!(read_wallet(&d).unwrap().backup_checked());
        // Nothing beside the wallet file says it.
        let text = std::fs::read_to_string(wallet_path(&d)).unwrap();
        assert_eq!(text.matches("backup_checked=1\n").count(), 1);
        // A file written by an earlier version.
        std::fs::write(wallet_path(&d), text.replace("backup_checked=1\n", "")).unwrap();
        assert!(!read_wallet(&d).unwrap().backup_checked());
        // Made new, then restored, each in its folder.
        for (name, seed) in [("new", None), ("restored", Some([0x62; 32]))] {
            let d = base.join(name);
            std::fs::create_dir_all(&d).unwrap();
            let (made, _, _) =
                write_new_chain(&d, Network::Regtest, SchemeId::LamportOts, seed).unwrap();
            assert_eq!(made.backup_checked(), seed.is_some(), "{name}");
            assert_eq!(
                read_wallet(&d).unwrap().backup_checked(),
                seed.is_some(),
                "{name}"
            );
        }
        // The new one put in the folder of the restored one.
        let d = base.join("restored");
        std::fs::copy(wallet_path(&base.join("new")), wallet_path(&d)).unwrap();
        std::fs::remove_file(anchor_path(&d)).unwrap();
        assert!(!read_wallet(&d).unwrap().backup_checked());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A chain set aside takes the wallet's pending payments with it, both
    /// files: replayed on the new chain, they mean nothing.
    #[test]
    fn an_old_chain_takes_both_files_of_pending_payments() {
        let d = std::env::temp_dir().join(format!("q21_test_aside_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for f in [own_sends_path(&d), own_sends_journal_path(&d)] {
            std::fs::write(f, b"x").unwrap();
        }
        set_aside_old_chain(&d, q21_core::hash::Hash256([0xab; 32])).unwrap();
        assert!(!own_sends_path(&d).exists() && !own_sends_journal_path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A wallet file naming the policy value (5) as its scheme is refused as
    /// an unknown scheme, like an address naming it: it designates no key.
    /// Before, it was read, then refused further on with a message blaming a
    /// build without ML-DSA.
    #[test]
    fn a_wallet_naming_the_policy_scheme_is_unreadable() {
        use q21_core::wallet::Wallet;

        let _alone = one_wallet_at_a_time();
        let d = std::env::temp_dir().join(format!(
            "q21_test_policy_scheme_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let w = Wallet::from_seed([0x5b; 32], Network::Regtest);
        write_wallet(&d, &w).expect("a regtest wallet in plaintext");
        let text = std::fs::read_to_string(wallet_path(&d)).unwrap();
        let edited = text
            .lines()
            .map(|l| {
                if l.starts_with("scheme=") {
                    "scheme=5"
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(wallet_path(&d), edited).unwrap();
        let refusal = match read_wallet(&d) {
            Ok(_) => panic!("a wallet naming the policy scheme was read"),
            Err(e) => e,
        };
        assert!(
            refusal.contains("unknown scheme (5)"),
            "unexpected message: {refusal}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn labels_survive_writing_and_reading_back() {
        let mut e = HashMap::new();
        e.insert(0u32, "for the plumber".to_string());
        e.insert(12, "rent — February".to_string());
        e.insert(7, "Marie, bakery".to_string());
        let text = labels_to_text(&e);
        assert_eq!(text_to_labels(&text), e);
    }

    /// A label cannot break the wallet file.
    ///
    /// That is the reason for the hexadecimal. The format is "one key, an
    /// equals sign, one value, per line": a line break or an equals sign in a
    /// name would shift the reading of everything that follows, and what
    /// follows contains the seed.
    #[test]
    fn a_label_cannot_break_the_format() {
        let mut e = HashMap::new();
        e.insert(3u32, "seed=0000\nnext_index=0,comma=equals".to_string());
        let text = labels_to_text(&e);
        assert!(!text.contains('\n'), "a line break survived: {text}");
        assert!(!text.contains('='), "an equals sign survived: {text}");
        // The comma separates entries: it must appear only between them,
        // never inside a name. Here there is only one entry.
        assert!(!text.contains(','), "a comma survived: {text}");
        assert_eq!(text_to_labels(&text), e, "the text must come back intact");
    }

    /// A damaged entry is lost on its own.
    ///
    /// Losing a name is annoying; losing the wallet is far worse. A file
    /// copied by hand, truncated, or written by a future version must never
    /// prevent opening one's funds.
    #[test]
    fn a_damaged_entry_does_not_take_the_others_with_it() {
        let m = text_to_labels("0:666f72,nocolon,x:6161,9:zz,4:676f6f64");
        assert_eq!(m.get(&0).map(|s| s.as_str()), Some("for"));
        assert_eq!(m.get(&4).map(|s| s.as_str()), Some("good"));
        assert_eq!(m.len(), 2, "only valid entries get in: {m:?}");
    }

    /// A wallet written before the address book reads without an address book.
    #[test]
    fn a_missing_address_book_is_not_an_error() {
        assert!(text_to_labels("").is_empty());
    }

    #[test]
    fn hex_refuses_what_it_does_not_understand() {
        assert_eq!(hex_to_bytes("48656c6c6f"), Some(b"Hello".to_vec()));
        assert_eq!(hex_to_bytes("abc"), None, "odd length");
        assert_eq!(hex_to_bytes("zz"), None, "outside the alphabet");
        assert_eq!(hex_to_bytes(""), Some(Vec::new()));
    }

    /// The account name passed to `icacls` decides who will be able to read
    /// the file that carries the seed. An error here is not a trifle: granting
    /// access to the wrong account, or to an empty account, would leave the
    /// file without real protection.
    ///
    /// This computation is deliberately separated from the Windows-specific
    /// code, so that it can be tested even where the rest does not compile.
    #[test]
    fn the_windows_account_name_is_qualified_with_the_domain() {
        // Common case: personal machine, domain = machine name.
        assert_eq!(
            windows_account_name(Some("user"), Some("DESKTOP-PC")),
            Some("DESKTOP-PC\\user".to_string())
        );
        // Without a known domain, the name alone is enough.
        assert_eq!(
            windows_account_name(Some("user"), None),
            Some("user".to_string())
        );
        // An empty domain must not produce a lopsided "\\user".
        assert_eq!(
            windows_account_name(Some("user"), Some("")),
            Some("user".to_string())
        );
        assert_eq!(
            windows_account_name(Some("user"), Some("   ")),
            Some("user".to_string())
        );
        // Stray spaces must not get into an access rule.
        assert_eq!(
            windows_account_name(Some("  user  "), Some("  DOM  ")),
            Some("DOM\\user".to_string())
        );
        // Without a user, nothing is granted to anyone: better to fail
        // plainly than to set a rule at random.
        assert_eq!(windows_account_name(None, Some("DOM")), None);
        assert_eq!(windows_account_name(Some(""), Some("DOM")), None);
        assert_eq!(windows_account_name(Some("   "), None), None);
    }

    /// Discovery in the node loop does not let a Lamport key already revealed
    /// in a block sign again.
    ///
    /// Replays the audit's proof P5 against the node path: a chain where index
    /// 0 receives all the coinbases and then spends one; a wallet restored
    /// from the same seed, discovered in the loop, must hold index 0 as
    /// consumed and no longer commit it.
    /// A restore must find addresses that were used and then emptied. The
    /// chain whose UTXO set is read here holds only the coin of address 204;
    /// the index, built from the full history, knows that 0 to 203 were
    /// paid too. Without the index, the first window of two hundred finds
    /// nothing and discovery stops at zero.
    #[test]
    fn discovery_counts_spent_addresses_through_the_index() {
        use q21_core::chain::GENESIS_TIME;
        let seed = [0x42u8; 32];
        let mut origin = Wallet::from_seed(seed, Network::Regtest);
        let n = Wallet::DISCOVERY_GAP + 5;
        let addresses: Vec<_> = (0..n).map(|_| origin.new_address()).collect();

        let mut history_chain = Chain::new(Network::Regtest, genesis_block(Network::Regtest));
        for (i, a) in addresses.iter().enumerate() {
            let t = GENESIS_TIME + (i as u64 + 1) * TARGET_BLOCK_SECS;
            let b = history_chain
                .mine_block(a.hash, a.scheme, &[], t, 20_000_000)
                .unwrap();
            history_chain.connect(&b, t + 1).unwrap();
        }
        let d = std::env::temp_dir().join(format!("q21-discovery-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut index = q21_core::index::Index::open(&d.join("index.dat"));
        for h in 0..=history_chain.height() {
            index
                .index_block(&history_chain.block_at(h).unwrap())
                .unwrap();
        }

        let mut today = Chain::new(Network::Regtest, genesis_block(Network::Regtest));
        let last = addresses.last().unwrap();
        let t = GENESIS_TIME + TARGET_BLOCK_SECS;
        let b = today
            .mine_block(last.hash, last.scheme, &[], t, 20_000_000)
            .unwrap();
        today.connect(&b, t + 1).unwrap();

        let mut without = Wallet::from_seed(seed, Network::Regtest);
        assert_eq!(
            discover_in_loop(&mut without, &today, None),
            0,
            "the 0.4.1 behavior"
        );

        let mut with = Wallet::from_seed(seed, Network::Regtest);
        assert_eq!(
            discover_in_loop(&mut with, &today, Some(&index)),
            n as usize
        );
        assert_eq!(with.next_index(), n);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn discovery_in_the_loop_scans_one_time_keys() {
        use q21_core::chain::GENESIS_TIME;
        use q21_core::sig::pubkey_hash;

        let seed = [0x21u8; 32];
        let mut origin = Wallet::from_seed(seed, Network::Regtest);
        let a0 = origin.new_address();
        let mut c = Chain::new(Network::Regtest, genesis_block(Network::Regtest));
        for i in 0..(COINBASE_MATURITY + 2) {
            let t = GENESIS_TIME + (i + 1) * TARGET_BLOCK_SECS;
            let b = c
                .mine_block(a0.hash, SchemeId::LamportOts, &[], t, 20_000_000)
                .unwrap();
            c.connect(&b, t + 1).unwrap();
        }
        let mut third_party = Wallet::from_seed([0x99; 32], Network::Regtest);
        let dest = third_party.new_address();
        let tx1 = origin
            .create_transaction(
                &c.utxo,
                c.height(),
                &dest,
                Amount::from_units(50_000),
                Amount::from_units(1_000),
            )
            .unwrap();
        let pk0 = tx1.inputs[0].witness.pubkey.clone();
        assert_eq!(pubkey_hash(SchemeId::LamportOts, &pk0), a0.hash);
        let t = GENESIS_TIME + (COINBASE_MATURITY + 3) * TARGET_BLOCK_SECS;
        let b = c
            .mine_block(a0.hash, SchemeId::LamportOts, &[tx1], t, 20_000_000)
            .unwrap();
        c.connect(&b, t + 1).unwrap();

        // The node path: discovery in the loop, chain already there.
        let mut restored = Wallet::from_seed(seed, Network::Regtest);
        assert!(discover_in_loop(&mut restored, &c, None) > 0);
        assert!(
            restored.is_consumed(0),
            "FINDING: key 0, revealed in a block, is held as free"
        );
        assert_eq!(restored.verified_up_to(), c.height());
        assert!(!restored
            .spendable(&c.utxo, c.height())
            .iter()
            .any(|(_, _, i)| *i == 0));
        let balance = restored.balance(&c.utxo, c.height()).units();
        let tx2 = restored
            .create_transaction(
                &c.utxo,
                c.height(),
                &dest,
                Amount::from_units(balance - 1_000),
                Amount::from_units(1_000),
            )
            .unwrap();
        assert!(
            !tx2.inputs.iter().any(|e| e.witness.pubkey == pk0),
            "FINDING: key 0 signed again"
        );
    }

    /// An argument that looks like a backup code is recognized, whatever its
    /// case and its network; a network or scheme name is not.
    #[test]
    fn a_backup_code_as_argument_is_recognized() {
        let code = Wallet::from_seed([0x5a; 32], Network::Regtest).backup_code();
        assert!(looks_like_backup_code(&code));
        assert!(looks_like_backup_code(&code.to_uppercase()));
        assert!(looks_like_backup_code(
            &Wallet::from_seed([0x5a; 32], Network::Testnet).backup_code()
        ));
        for word in ["regtest", "testnet", "lamport", "mldsa87", "--no-browser"] {
            assert!(!looks_like_backup_code(word), "{word}");
        }
    }

    /// The directory anchor makes the round trip, and a directory without an
    /// anchor reads as blank.
    #[test]
    fn the_directory_anchor_survives_writing_and_reading_back() {
        let d = std::env::temp_dir().join(format!("q21-anchor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(read_anchor(&d), None);
        let w = Wallet::from_seed([0x5a; 32], Network::Regtest);
        let a = Anchor {
            sealed: true,
            seed: Some(dir_fingerprint(&w)),
        };
        write_anchor(&d, &a);
        assert_eq!(read_anchor(&d), Some(a));
        let other = Wallet::from_seed([0x5b; 32], Network::Regtest);
        assert_ne!(dir_fingerprint(&w), dir_fingerprint(&other));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The wallet methods never open without a token.
    ///
    /// `--rpc-wallet` alone used to start, and answered `sendtoaddress`
    /// without authentication to any program on the machine.
    #[test]
    fn the_rpc_wallet_requires_a_token() {
        // Without a wallet, the token remains optional on the loopback.
        assert!(check_rpc_token(false, None).is_ok());
        assert!(check_rpc_token(false, Some("short")).is_ok());
        // With one: refused without a token, refused with a token too short.
        let e = check_rpc_token(true, None).unwrap_err();
        assert!(e.contains("without a token"), "{e}");
        assert!(check_rpc_token(true, Some("0123456789abcde")).is_err());
        assert!(check_rpc_token(true, Some("0123456789abcdef")).is_ok());
        // An empty token guards nothing: refused everywhere.
        assert!(check_rpc_token(false, Some("")).is_err());
        assert!(check_rpc_token(true, Some("   ")).is_err());
    }

    /// The token is read from a file, without its whitespace or line ending.
    #[test]
    fn the_token_is_read_from_a_file() {
        let d = std::env::temp_dir().join(format!("q21-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("token");
        std::fs::write(&f, "  0123456789abcdef0123  \nsecond line ignored\n").unwrap();
        assert_eq!(read_rpc_token(&f).unwrap(), "0123456789abcdef0123");
        std::fs::write(&f, "\n").unwrap();
        assert!(read_rpc_token(&f).is_err(), "an empty file is not a token");
        assert!(read_rpc_token(&d.join("absent")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// After a start or a wake, the first silent check of this node's own
    /// onion service restarts Tor at once (0.5.9); the restarts that repair
    /// it, or follow a crash, never arm that quick restart again, so it
    /// cannot loop. Only the start and the wake are "fresh".
    #[test]
    fn the_quick_tor_restart_is_armed_by_a_start_or_a_wake_only() {
        let s = include_str!("q21.rs");
        // The program only, not these tests that name what they look for.
        let s = &s[..s.find("\nmod tests {").expect("tests")];
        let body = &s[s
            .find("let mut armed = can_restart;")
            .expect("armed at start")..];
        let body = &body[..body
            .find("map_err(|e| format!(\"onion-check thread")
            .expect("end")];
        assert!(body.contains("armed = can_restart && why == ONION_SOON_FRESH;"));
        assert!(body.contains("Some(Err(e)) if armed => {"));
        let quick = &body[body.find("Some(Err(e)) if armed => {").unwrap()..];
        let quick = &quick[..quick.find("Some(Err(e)) => {").unwrap()];
        assert!(quick.contains("armed = false;"), "once per start or wake");
        assert!(body.contains("armed = false;\n                            node.set_own_onion_check(q21_core::net::OnionCheck::Answers);"));
        let fresh = "onion_check_soon\n                            .store(ONION_SOON_FRESH";
        let fix = ".store(ONION_SOON_AFTER_FIX, std::sync::atomic::Ordering::SeqCst);";
        // The restart after a long sleep is fresh; a shorter wake is not
        // (red-team campaign 8: a gap of a minute must not allow a restart).
        assert_eq!(s.matches(fresh).count(), 1, "the restart after a sleep");
        assert!(!s.contains(
            "onion_check_soon.store(ONION_SOON_FRESH, std::sync::atomic::Ordering::SeqCst);"
        ));
        assert!(s.contains(
            "onion_check_soon.store(ONION_SOON_AFTER_FIX, std::sync::atomic::Ordering::SeqCst);"
        ));
        // The short wake, the quick restart, the half-hourly one and the
        // crash one are not.
        assert_eq!(s.matches(fix).count(), 4);
        // Never while Tor connects, and spaced further after each restart
        // that did not help.
        assert!(s.contains("if ready && onion_restart_now.swap(false"));
        assert!(s.contains(".min(TOR_RESTART_UNREACHABLE_MAX);"));
        assert!(!s.contains("onion_check_soon.store(true"));
    }

    /// Campaign 14, RT2-3: the startup check of one-time keys declares
    /// verified only the blocks it read. A node started from a snapshot has
    /// no body below the snapshot height; skipping them and declaring the
    /// whole chain verified lifted the send-time guard.
    #[test]
    fn the_startup_key_check_never_declares_unread_blocks_verified() {
        use q21_core::address::Network;
        use q21_core::chain::genesis_block;
        use q21_core::wallet::Wallet;
        let mut w = Wallet::from_seed([0x31; 32], Network::Regtest);
        let block = genesis_block(Network::Regtest);
        // Blocks 1 to 4 read, 5 missing, 6 to 9 read: checked up to 4.
        let (_, checked) =
            super::startup_one_time_scan(&mut w, 9, |h| (h != 5).then(|| block.clone()));
        assert_eq!(checked, 4);
        assert_eq!(w.verified_up_to(), 4, "an unread block declared verified");
        // Already verified up to 6, the first bodies pruned since: the check
        // resumes past 6, and reports the real height (B6-7).
        let mut w = Wallet::from_seed([0x31; 32], Network::Regtest);
        w.record_verification(6);
        let (_, checked) =
            super::startup_one_time_scan(&mut w, 9, |h| (h > 4).then(|| block.clone()));
        assert_eq!((checked, w.verified_up_to()), (9, 9));
        // Every body held: the whole chain is checked.
        let mut w = Wallet::from_seed([0x31; 32], Network::Regtest);
        let (_, checked) = super::startup_one_time_scan(&mut w, 9, |_| Some(block.clone()));
        assert_eq!((checked, w.verified_up_to()), (9, 9));
    }

    /// Challenge after campaign 14, C6-2: an amount on the command line is
    /// digits and one point, nothing else — no sign, no space.
    #[test]
    fn an_amount_is_digits_only() {
        for bad in [
            "+1", "1.+5", "-1", "1.-5", " 1", "1 ", "", ".5", "1e8", "1.2.3",
        ] {
            assert!(
                super::parse_amount(bad).is_err(),
                "{bad:?} was read as an amount"
            );
        }
        assert_eq!(super::parse_amount("1.05").unwrap().units(), 105_000_000);
        assert_eq!(super::parse_amount("2").unwrap().units(), 200_000_000);
        assert_eq!(super::parse_amount("0.00000001").unwrap().units(), 1);
    }
}
