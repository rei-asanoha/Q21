# Eighth Q21 campaign — eight passes, four ways of thinking (0.5.9)

*The 0.5.9 candidate, attacked in an internal review of eight passes, two for
each way of thinking: the architect's (invariants, trust boundaries, shared
resources), the innovator's (new paths through the features, the page, the
channels), the persevering one (every branch of the code read in full, every
restart and kill), and the technician's (the release, Tor, the servers, the
local machine). Every area was covered: the chain, payment channels, the
wallet and its page, the servers, and the communication between nodes. The
findings were kept on one board; each fix was then attacked again, by the
pass that had found the flaw and by one on another area, and a third round
checked the second's fixes on the release build. Rules: nothing that creates money, takes control
of anything, or slows the real network — every attack ran in a local lab.*

*As in the previous campaigns, a finding is CONFIRMED only when it was run
against the real code or the real binary; every confirmed attack in the node
became a test, checked to fail without its fix.*

---

## On one page

| # | Severity | Topic | Status |
|---|---|---|---|
| R1 | 🔴 CRITICAL | A release archive that two archive readers read differently passed `verify-release.sh` with an evil program inside | Fixed; three bypasses in round 2, all closed; held in round 3 |
| R2 | 🔴 HIGH | A hash file naming the program twice passed the release workflow and the verifier | Fixed, re-checked |
| C1 | 🔴 HIGH | A wallet restored from a backup could be led to close a channel with a revoked state | Fixed; residual below |
| W1 | 🔴 HIGH | Another account on the same computer could take the wallet page's port and get the wallet | Fixed, re-checked on both launch paths |
| T1 | 🔴 HIGH | Another program could take the bundled Tor's SOCKS port, at start, after Tor stopped, or while it restarted | Fixed, re-checked twice |
| N1 | 🔴 HIGH | A few address groups could hold every seat of an entry point | Fixed; a bypass in round 2, closed; residual below |
| N2 | 🔴 HIGH | One caller could fill an entry point's address book, then its onion book | Fixed; the onion book bypassed in round 3, fixed again; residual below |
| N3 | 🟠 MEDIUM/HIGH | After a deep reorganization, blocks of the new branch were missing from disk | Fixed; the first fix regressed, replaced |
| E1 | 🔴 HIGH | One HTTP/2 connection froze a public explorer behind the documented Caddy | Fixed in the guide; memory capped |
| D1 | 🟠 MEDIUM | 0.5.9's Tor-by-default could leak or be steered (six ways) | Fixed before release |
| T2 | 🟠 MEDIUM | The onion self-check could restart Tor in a loop | Fixed |
| W2 | 🟠 MEDIUM | "The words match" was not bound to the words shown | Fixed |
| C2 | 🟡 LOW-MEDIUM | A splice's coins stayed held after its channel ended | Fixed |
| W3 | 🟡 LOW | The call page painted one contact's status under another's panel | Fixed |
| P1 | 🟡 LOW | A spending policy was walked in full before the peer's budget was counted | Fixed |

**No money creation, no signature forgery, no remote crash, no chain split
was found.** The rules of the chain are unchanged since 0.5.6. Transactions,
signatures and the mempool were read in full and found sound; storage,
restarts and names too.

---

## R1, R2. The release

An archive can hold entries that GNU tar and libarchive (the `tar` of macOS
and Windows) read differently: a global header naming another file, a size
field with a space inside, a "folder" carrying data, a zip entry whose name
in the directory differs from the name in its own header. The verifier
checked what GNU tar and `unzip` saw; the user's computer extracted the
other reading — an evil program, past a valid signature and an independent
attestation. Separately, a hash file naming the program twice was accepted:
one line checked, the other compared by a rebuilder.

**Fix.** `tools/verify-release.sh` reads every tar header itself: a valid
checksum, canonical size fields, only files and folders (a folder has no
data, a name ending in a slash is a folder), printable names; its list must
equal `tar`'s. A zip must have each entry's own name equal to its directory
name, entries back to back, and `unzip` must exit without a warning. A hash
file naming a file twice is refused, in the workflow and in the verifier.
Re-checked with every variant built in both rounds, and with the real 0.5.8
archives, which pass.

## C1. A restored wallet and an older copy of its peer

A channel peer that kept an old copy of its own side could show it to a
wallet restored from a backup; the wallet saw "the peer is behind" and
closed by itself, with a state it had revoked, and lost the channel to the
penalty. **Fix.** A wallet never closes by itself on that claim: it warns,
and its holder closes from the page once they confirm the wallet was not
restored from a backup. **Residual:** a peer that answers exactly as the
restored copy expects, or says nothing, cannot be told apart by the copy
itself. WALLET.md now says it plainly: a copy of a data folder is never a
backup of a channel.

## W1, T1. The local computer

Between the moment the launcher chose the wallet page's port and the moment
the page served it, another account could listen there, and the browser
carried the launch token to it. The bundled Tor's SOCKS port had the same
gap, and again after Tor stopped. **Fix.** The page's port is held from its
choice until the page serves it, and the launcher checks that the wallet
itself answers. Tor picks its own SOCKS port and the node reads it from
Tor's log; when Tor stops, and before each restart of Tor, the node's
proxy becomes port 0, where nothing can listen, until the new port is read
(round 3: during a restart, up to a minute, the old port was still used). Checked with a fake Tor printing
misleading lines: only Tor's own first line is believed.

## N1, N2. Seats and addresses of an entry point

The round-1 fix of eviction was bypassed in round 2: occupants spread over
twelve address groups, one young seat each, redialed every minute.
**Fix.** Protection is shared out per address group; when every seat is
young, the most crowded group gives up one; a group whose callers hung up
twice within their first minute, in ten minutes, loses the newcomer's
first-minute grace. Only a caller's own hang-ups count, and its group
replacing its own seat under two minutes old: counting arrivals, as the
round-2 fix did, took the grace from an honest wallet the node had let go
twice (round 3), and an occupant that never hung up, its group arriving
again as each seat turned a minute, was never counted (round 3b). Tor
arrivals are not a group and keep it.
**Residual:** with every Tor seat held, about twenty address groups pacing
their hang-ups still keep clear newcomers out (sixty without the Tor seats).

The address book: a caller writes at most 128 new addresses per connection,
an address group 512 an hour, a peer we dialed one reply's worth; an
address already known, passed on again, counts for nothing (round 3: a
hidden node's own onion name, sent after addresses the node knew, was
refused). The onion book was bypassed in round 3: two address groups, or
one peer we dialed, still replaced every name. **Fix.** A name whose node
completed a handshake with us is never pushed out by a name nobody tried,
and is passed on first; three failed calls in a row and it is untried
again. When dialing, one place in four goes to an untried name, one source
after the other. The names of one source hold at most an eighth of the
book; a peer we dialed writes 64 names per request. Round 3b had found that
a mere SOCKS connection, which any listener gives, counted as an answer. **Residual:** an entry point that
never dials an onion proves none, and eight address groups can still
replace its untried names; every Tor caller shares one hourly budget; and a
node that goes through Tor only can still see most of its connections go to
one operator running many onion services, each a node that answers (the
final check): a defense of its own, such as connections kept to its entry
points, is for the next campaign.

## N3. Blocks of a deep reorganization

A block refused at first for its context, then made active by a heavier
branch, was never written to disk; a restart put the node back on the
abandoned chain. The first fix wrote every such block at once, and a
restart then adopted a branch the running node had refused. **Fix.** Every
block of the branch a reorganization connects is written, and only those.
Both scenarios run again on real nodes.

## E1. The public explorer behind Caddy

The 0.5.8 guide capped Caddy's connections to the node at 48: one HTTP/2
connection opening 48 requests and never reading held all of them.
Reproduced against Caddy 2.10.2. **Fix.** No cap; Caddy buffers each answer
(`response_buffers 4MB`) and drops one not delivered within 30 seconds; a
systemd drop-in caps Caddy's memory, so a flood of non-readers restarts
Caddy, not the server. **Residual:** that flood can still interrupt the
explorer for a few seconds at a time; the node is not touched.

## D1. Tor by default

Three ways round the new default were found before release: a wallet made
reachable by default became reachable **in the clear** once Tor was turned
off; any program listening on port 9050 counted as a Tor; a `settings.txt`
saved with a byte-order mark, or not in UTF-8, was read as empty and
rewritten. Round 3 found three more: one click on **reachable** under Tor
wrote `yes`, and Tor turned off then listened in the clear; with a `tor`
installed, a program of another account listening on 9150 was still used as
Tor; and the wallet, now listening by default, refused to start when its
port was taken on the computer. **Fix.** The default, and the switch turned
on under Tor, are `reachable=onion`: reachable through Tor only, never in
the clear. Only a Tor the wallet starts itself makes the default; on Linux,
a Tor port is trusted only from this account or a system one. A taken port
makes the wallet listen on another, behind Tor. A byte-order mark is read
through, and a file that cannot be read is never written. Checked end to
end with a stand-in Tor and every system call traced: nothing leaves the
computer except through Tor, before Tor is ready included.

## T2, W2, W3, C2, P1

The quick Tor restart is no longer armed by a short wake nor fired while Tor
is starting, and an unreachable onion is restarted at 30 minutes, then 1, 2
and 4 hours. "The words match" is taken only for the words, owner and
language shown; "they differ" is always taken. Choosing another panel stops
the call followed on screen. A splice is held and sent again after a restart
only while it can still confirm. A policy's preimages are no longer hashed
before the peer's budget is counted.

---

## Open

- **The Tor files inside an archive** are covered by the archive's
  signature, but the verifier does not compare them with the Tor Project's
  own release.
- **The node's RPC port** can be held by another account while the node is
  down; the monitor then reads that program's answers.
- **systemd hardening** of the service files can go further.
- **After the last issuing block**, an empty block has no valid coinbase:
  for the review of the chain's rules before mainnet, with A1 and A2 of the
  seventh campaign.
- **A program on the same computer** can connect to the port Tor forwards
  to and learn the wallet's onion address (TOR.md, section 6).
- **Tor restarts:** one answered check resets their spacing; a forward jump
  of the clock is taken for a sleep. A peer cannot drive either.
- **Blocks of a branch refused for its depth** are kept in memory only
  until the branch wins; evicted from memory first, the reorganization
  waits for a restart.
- **Low:** a fast sync accepts extra headers it does not check; compact
  blocks name transactions by txid; the address-index log is not synced to
  disk at each write (it repairs itself); a name tells where its owner can be
  reached (TOR.md, section 6).

## Sound

Transactions, signatures and the mempool (read in full, decoding fuzzed);
storage, restarts and names; peer address groups in IPv6; the forwarded
address; the release workflow's artifacts and its publication; the signature
check of the bundled Tor; the channel's backup question on the page; no
automatic broadcast of a commitment left in the channel code.
