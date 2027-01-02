# Opening and joining the Q21 testnet

Two sets of steps. The first is for whoever runs an entry point, the second
for whoever arrives.

---

# Part 1 — Joining the network

## 1 · Check the genesis, before anything else

```
q21 genesis testnet
```

```
  testnet
    identifier    e310676c854f693693008d7270b583092c065051f73dc33b245676d804d77227
    P2P port      21121
```

**This value comes from no server.** It is recomputed from the code, on your
machine. If yours differs from the published one, you are not on the same
chain — and no amount of syncing will change that.

It is the only act of trust in the whole process, and it asks you to believe
no one: it asks you to compare two numbers.

## 1a · On macOS: remove the quarantine, once

The released files are not notarized — that requires an identity verified by
Apple, and this project has chosen not to have one. macOS therefore
quarantines everything that comes from a browser, and offers to **move it to
the Trash**. This is not a malfunction, and refusing is the right reflex on
its part.

**If you want the wallet**, you have nothing to type: the `Q21 Wallet`
application removes the quarantine from the files of the archive itself before
starting — those files only, not the rest of the folder.
macOS will block the launcher once — "from an unidentified developer" — and
**System Settings → Privacy & Security → Open Anyway** settles the matter for
good. `JOIN.md` describes this step in detail.

**If you want a wallet-less node**, or just to check the genesis, there are two
things to know, in this order:

**`q21` is not double-clicked.** It is a command-line program. Double-clicking
it in the Finder is precisely what triggers that dialog.

**The quarantine is removed from the Terminal**, in one go, for the whole
folder:

```bash
cd <the unzipped folder>
xattr -dr com.apple.quarantine .
chmod +x q21
./q21 genesis testnet
```

To get the `cd` right: type `cd ` — with the space — then **drag the folder
from the Finder into the Terminal window**. The path writes itself. Press
Return.

> On macOS 15 (Sequoia), the long-standing "right-click → Open" workaround was
> removed. If you would still rather go through the interface: launch the
> program once, let it be refused, then go to **System Settings → Privacy &
> Security**, scroll all the way down, and click **Open Anyway**.

## 2 · A simple, wallet-less node

```
q21 --datadir q21-testnet node --network testnet --bootstrap <network host>
```

The folder can be empty: the node writes the genesis itself — it is
deterministic — then downloads and **validates** every block. Nothing is taken
on faith.

No passphrase is asked for, no key is kept, and no method capable of moving
funds is served.

## 3 · With a wallet

```
q21 --datadir q21-testnet init testnet
q21 --datadir q21-testnet wallet --bootstrap <network host>
```

The wallet opens in the browser and syncs with the network. Until the sync is
finished, a banner says so — a balance computed on an incomplete chain is a
wrong balance, and it is better to know it.

## 4 · Mining

Add `--mine`. On a network where others mine, the difficulty adjusts: it is no
longer one block per second as on a local machine, but one block every two
minutes for the whole network, shared among everyone who is searching.

## 5 · Without showing your address

Add `--tor`: every connection then goes through a Tor installed on the same
machine, and the nodes you talk to see a Tor relay instead of your IP
address. In the wallet, it is a switch in the Network tab. Installing Tor,
and running a node that others reach without knowing where it is: see
[TOR.md](TOR.md).

---

# Part 2 — Running an entry point

A public network needs at least one machine that is reachable at all times.
Without it, no one can get in.

## What it takes

A small rented server, five to ten euros a month. One core, one gigabyte of
memory and ten gigabytes of disk are enough for a testnet. A fixed IP address,
and preferably a **name** that points to it: a name can be repointed in a
minute, an address written into a binary can never be changed again.

> **Complete step-by-step guide, for anyone who has never administered a
> server: [SERVER.md](SERVER.md).** Creating the account, access key, SSH
> hardening, firewall, service, domain name — thirteen steps, with the details
> of what you should see each time.

## Installing

```bash
# on the server, as a regular user
sudo mv ~/q21 /opt/q21/q21
sudo chmod +x /opt/q21/q21
sudo -u q21 /opt/q21/q21 genesis testnet    # check the identifier
```

> ⚠️ **The released binary is compiled for x86_64.** An ARM machine —
> Hetzner's CAX line, the cheapest one — would refuse it with
> `cannot execute binary file`. Pick a CX or a CPX.

## The service that restarts on its own

An entry point that stops after a power outage is not an entry point. File
`/etc/systemd/system/q21.service`:

```ini
[Unit]
Description=Q21 bootstrap node (testnet)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=q21
WorkingDirectory=/opt/q21
ExecStart=/opt/q21/q21 --datadir /opt/q21/data \
          node --network testnet --listen 21121 --no-bootstrap
Restart=always
RestartSec=10
# The node only needs to write to its data directory.
ProtectSystem=strict
ReadWritePaths=/opt/q21/data
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true

# Ceilings: a node that runs away is restarted, the machine stays up.
# Testnet needs well under 1 GiB; see SERVER.md, "Memory and thread ceilings".
MemoryHigh=1536M
MemoryMax=2G
TasksMax=512
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now q21
journalctl -u q21 -f          # to watch what it does
```

`--no-bootstrap` because this node **is** the bootstrap: without it, two entry
points of the same network would spend their time calling each other.

## The firewall

One port open, and only one.

```bash
sudo ufw allow 21121/tcp      # P2P: must be reachable
sudo ufw enable
```

**The RPC port is not opened.** A bootstrap node has no reason to expose its
query interface, and the program in fact refuses to serve an RPC off the
loopback without a token:

```
error: refused: --rpc 0.0.0.0:21080 leaves the loopback and no token
                       is provided. Any machine that can reach you could query
                       this node.
```

To look at this node remotely, go through an SSH tunnel rather than opening a
port:

```bash
ssh -L 21080:127.0.0.1:21080 q21@your-server
```

## What this node does not do

- **It does not mine.** Without a wallet, the subsidy would go to a key that
  would die with the process; the program refuses `--mine`. An entry point and
  a miner are two roles, and keeping them apart prevents a failure of one from
  taking the other down with it.
- **It keeps no key.** There is nothing to steal on this machine.
- **It decides nothing.** It provides a first contact; what you believe comes
  from the proof of work and from the genesis you wrote yourself.

## A new node's first hour

A node refuses to switch to a chain that forks more than 720 blocks below
its tip — its rolling finality. A new node is not held to it yet: until its
tip has been recent for an hour, it follows the chain with the most work,
whatever the depth, so that a first peer handing it a chain of its own cannot
lock it there. Blocks forking that deep are then taken only from peers the
node dialed itself, a limited number from each.

Once that hour has passed, the node writes `bound` in `finality.dat`, in its
data directory, and stays bound from then on. Started again with a last block
more than a day old, it takes that hour once more (`returning` in the file):
it follows the network from as far as it can undo, 1,008 blocks, but a branch
that leaves below the last block it had must still be worth what its depth
asks, up to a quarter more than what it replaces, unless that block is below
the last anchor. A directory used by an earlier
version is bound at its first start if its chain is longer than 720 blocks.

Since 0.5.4, each release also carries **anchors**: a few blocks of the
real chain, by height and id, buried below the undo window
(`validate::ANCHORS_TESTNET`). At an anchored height a chain may carry only
the anchored block, and finality never binds a node whose tip is below the
last anchor. A first peer handing a new node a chain of its own can no
longer bind it there, however long it keeps it alone, and a branch forking
below an anchor can never pass it. `getinfo` → `block_time_rule` →
`last_anchor_height` gives the last one.

A node already past the last anchor and kept away from every honest peer for
its whole first hour may still end up bound to a branch forking above the
last anchor: its height and tip differ from the explorer's, and the logs show
blocks of the real chain refused as beyond finality. Stop the node, write
`catching-up` in place of `bound` in `finality.dat`, connect it to a peer you
trust (`--bootstrap`), and start it again.

## If the network splits for more than a day

Rolling finality trades a silent rewrite for a visible split: if the network
is cut in two for longer than 720 blocks (about a day) — a continent cut off,
every path between two groups of nodes down — each half keeps mining its own
chain, and once both are bound neither will ever adopt the other's. The code
cannot settle this: it does not know which half is "the" network. People do.

The rule, decided before it is ever needed (0.6.0):

1. **The half with less cumulative work follows the other.** Work, not the
   number of nodes, not who speaks first: it is the one measure every node
   computes itself and no one can forge. `getinfo` → `total_work` on a node of
   each half says which is which.
2. **On the half that follows**, every operator stops their node, writes
   `catching-up` in place of `bound` in `finality.dat` (as above), starts it
   again connected to a peer of the other half (`--bootstrap`), and lets it
   reorganize. Blocks mined on the losing half during the split are gone, and
   so are payments made only there: a payment that mattered is made again on
   the chain that remains.
3. **Nothing is done in the first day.** Below 720 blocks the chains still
   reconcile on their own; acting earlier only makes a split out of a hiccup.

The explorer and the entry points publish which half they are on, so a wallet
holder who sees a tip and a work total unlike the explorer's knows they are
on the other side, and what to do.

## The maturity of a block reward

A reward is spendable [`COINBASE_MATURITY_LONG`](src/consensus.rs) blocks
after the block that created it — 720, one day, the same depth beyond which
the chain is never rewritten — from testnet block 7,000 (0.6.0; 200 blocks
before it, and still 200 for a reward created below 7,000) and from the
first block of a main network. A reward is spendable only once the block
that created it can no longer be undone, so no one is ever paid with coins
the chain can still take back. It is a stricter rule, a soft fork: every
block a 0.6.0 node accepts, a 0.5.x node accepts too; only a miner that has
not upgraded may include a spend the new nodes refuse, so the miners upgrade
first.

## A block comes after its parent

From testnet block 5,950 (0.5.5; 0.5.4 had scheduled it at 7,600), a
block's timestamp must be strictly later than its parent's, on top of the
older rule: later than the median of the eleven blocks before it. The
median alone let a miner with a minority of the hashrate date its blocks
back, block after block, and slow the chain down:
measured on the difficulty rule itself (`tests/strict_block_time.rs`), a
tenth of the hashrate brought the average block from two minutes to three, a
third to more than eighteen. With the rule, the same miner leaves it within
about a tenth of two minutes.

It is a stricter rule: every block it accepts, an older node accepts too,
and an older node follows the chain it builds. Only a miner still on an
older release may produce a block the others refuse; mining nodes must run
0.5.5 before block 5,950. `getinfo` → `block_time_rule` says from which
height the rule holds and whether the next block is under it.

## A penalty that needs no signature

From testnet block 15,050; on regtest from its first block; closed on a main
network. **Every testnet node must run 0.6.11 before block 15,050.**
`getinfo` → `forfeit_rule` says from which height it holds, how many blocks
remain, whether the next one is under it, and how many of the peers connected
now do not know it. The log names them.

In a payment channel, a person who publishes a balance already given up can
lose what it left him: the other side takes it, with the secret received
when the balance was given up. That taking needs a signature, so the wallet
of the person cheated must be running within the delay. With this rule it
needs none ([`src/forfeit.rs`](src/forfeit.rs)). A condition may hold, as
one branch of its own, a `Forfeit`: whoever shows the 32 bytes whose SHA-256
it names may spend the output, in a transaction of exactly one input and one
output, which pays the key the condition names, the whole value but 20,000
units at most, or 0.01 % of an output above 2 Q21
([`FORFEIT_FEE_MOST`, `FORFEIT_FEE_PART`](src/consensus.rs): what it costs to
keep a penalty out of the blocks is there, and grows with the output). Its
version
is 1, the sequence of its input the largest, its lock time zero: nobody
signs them, so the rule fixes them. Anyone may publish it; nobody can point
it elsewhere.

Without a signature, anyone can also rewrite it: its fee, within that bound,
hence its id. Nothing is to be built on such a transaction before it is in a
block. The memory pools, which replace
no pending transaction by another, make one exception: a penalty gives way
to a penalty of the same output that pays at least 1,000 units more, or a
tenth of its fee more when that is more
([`forfeit_replace_step`](src/mempool.rs)), unless a pending transaction
already spends it. Twice between two blocks; after that, until the next one,
only to the penalty that pays the most there is, which always enters: each
one is announced to every peer. Otherwise the person who cheated could hold every pool
with a penalty at the lowest fee, and wait for his delay behind it.

It is a looser rule, a hard fork: a node of an earlier release stops at the
first block that **spends** an output under such a condition, by whichever
branch. An output shows only the hash of its condition, so nothing tells one
apart before; one made below the height cannot be spent until the height.
An earlier node takes such a spend for its sender's fault: it is told by its
protocol number, below 7, and is never offered one.

### Sealed channels

A payment channel opened between two nodes that both know how is **sealed**:
what an old balance leaves the person who publishes it stands behind that
branch, and is answered with a transaction that needs no signature. It pays
the channel key of the person cheated, and their wallet claims it from there,
as it does what any close leaves. That wallet makes the answer if it is
running; so does every node that holds the [seal](#seals-kept-by-every-node)
of the channel, whether it is or not. Nothing else changes for the two people.

A sealed channel opens from 150 blocks after the height of the rule: block
15,200 on testnet, the first block on regtest ([`src/seal.rs`](src/seal.rs)).
A node that knows how says so in its agent string from the first connection,
with the word `+seal1`: two wallets connected since before that block open a
sealed channel at it without connecting again. The side that opens chooses:
sealed when its own chain is there and the other shows the word, a channel as
before otherwise, byte for byte. The other side answers once its own chain is
there too: a few seconds later when it is a block behind. A channel keeps the
kind it was opened with, through every addition: one opened before is closed,
and another opened, to change it.

If a reorganization ever took such a channel back under block 15,050, an old
balance published there would wait for that block, on both sides: the person
who cheated cannot take it sooner either. The answer is made at that block.

The secrets of a side are one chain, each the hash of the next: the latest
says all those before it. The chain holds 262,144 of them, about as many
payments; at its end the channel takes no more payments, and still closes.

A channel worth more than 1,000 block rewards is opened as before. To be sure
to enter a block, a penalty may leave the miner up to one part in 10,000 of
what it takes back: 1,000 rewards keep that under a tenth of one reward, never
worth undoing a block for.

The message that opens a sealed channel is a new one, and so are the first
records of its journal. An older node never gets the message. A person who
goes back to an older version keeps the file untouched, sees in the log that
the channel is not loaded, and finds it again with the newer one; meanwhile
nobody watches that channel.

### Seals, kept by every node

In a sealed channel, the latest secret a side has given up is enough, for
anybody, to answer an old balance. A **seal** is that secret, told to the
network: 73 bytes, or 286 the first time, with the condition of the channel.
Every node from protocol 8 on keeps the seals of the channels it hears of,
checks them against its own chain, and passes them on.

**An old balance enters a block.** Every node that holds the seal of the
channel makes the penalty: it takes back what the old balance left the person
who published it, and pays the person cheated. That person may be off, or have
lost the computer: the coins wait on their channel key, which the backup code
gives back. All these nodes make the same transaction, to the byte, for its
fee is the most the rule allows: 0.0002 Q21, or one part in 10,000 above 2
Q21. It enters their pools even when those are full, goes to the peers, earlier
releases included, and is given again at each new block until no
reorganization can undo it ([`src/seals/tower.rs`](src/seals/tower.rs)). A
node that was off looks, when it starts, for the old balances of the last 2,736
blocks; one that has not those blocks, for what an old balance leaves among
the unspent outputs. It answers for the channels whose seal it had before:
nobody tells it, after, of a channel already spent.

**A wallet tells the seals of its channels.** Within a second of each payment,
to all its peers but one, drawn among those it has called. When that one says
the seal back, it has gone through the network; when it has not after three
seconds, it is told too. With two peers or fewer, all are told at once. At a
start, nothing is told for a minute, and only what the peers do not show to
have. When the wallet stops, what is not known to have gone through leaves
first ([`src/seals/own.rs`](src/seals/own.rs)).

**What everybody learns.** Until now nobody could tell that a channel was
used at all. A seal says that this channel, by its funding output, has just
made a payment, and its number is how many it has made since it was opened.
Not who paid, nor how much: both sides give up a state at each payment. The
peers of a wallet, which hear of it first, can guess that the channel is its
own.

**What it does not cover:**

- a wallet that dies in the second after a payment, before its seal has left;
- a wallet all of whose peers belong to the person who pays, or keep quiet, or
  run an earlier release;
- miners who leave the penalty out of every block for the whole delay;
- the first payment of a channel, if the block that closes it comes while that
  payment is being made: no node knows the channel yet;
- a chain that stands still, its last block older than a day, for a wallet that
  has called no peer, or stops in the ten minutes after it started;
- a reorganization of six blocks or more, if the person who opened the channel
  spends the coins of the opening elsewhere: see [WALLET.md](WALLET.md);
- a network, or a node, that carries more channels than it has room for, all
  worth more than this one;
- channels opened before block 15,200, which have no seal: their wallet must be
  running within the delay, as before.

What it takes: at most 200,000 channels, 80 MB of memory; `seals.log` in the
data folder, 50 MB at that size; and a quarter of one processor at the worst,
however many peers flood the node ([`src/seals.rs`](src/seals.rs)). A full
disk, a file that cannot be read, a crash in the middle of a write: the node
goes on, and what is missing comes again from its peers. A file that is not
one of seals is set aside as `seals.log.unread-1`.

A node passes on the latest state of a side once a minute, and no more to a
peer than that peer reads. When there is more to say than a link can carry,
the channels worth the most go first: filling the links with small ones holds
back nobody else.

A node that starts asks three of the peers it has called for all they have,
then again once a day. One that starts from a snapshot, or that is pruned,
does the same: all it needs is the set of unspent outputs. None of this waits
for a new block: when the miners rest, a node whose last block has stood for
ten minutes, and that has called a peer with no higher one, goes on.

A node of an earlier release is never sent a seal, and misses nothing else:
going back to one is safe, and it leaves the file where it is.

Who wants to look at it asks for `sealinfo`:

```
curl -s -H "Authorization: Bearer $(cat rpc.token)" \
  -d '{"jsonrpc":"2.0","id":1,"method":"sealinfo"}' http://127.0.0.1:21122/rpc
```

It answers how many channels are kept, the size of the file and when it was
last written, what waits, and what was heard, dropped, checked and passed on
since the start; `penalties` is how many old balances this node has answered
meanwhile. `channelinfo` says of one's own channel, under `seal`, the number of
the last seal, how many peers were told it, and `heard_back`: whether a peer
that was not told has said it. `with_called` is how many of the peers this node
has called hold it, and `protected` says that there are two or more: what the
wallet page shows as **Protected by the network**, when it is so for every open
channel. `closed_by_peer`, of a channel that is over, says that the other side
closed it alone at the last balance.

## A program too old for the network

A change that lets the chain hold something new leaves behind the programs
that do not have it: they refuse the first block that uses it, and every one
after it. A node says so from 0.6.13 on
([`src/refused.rs`](src/refused.rs)). Its page no longer says that it is up to
date; it says that it is too old to follow the network, and its miner waits,
since what it mined alone would be lost. Updated over the same folder, it joins
the others again by itself.

It does not take anyone's word for it. It follows the headers built on the block
it refused, each with its proof of work, and says it once that chain is ahead
of its own by the work of six blocks, shown by two peers at least that it chose
to call, of different addresses, which speak a later protocol. Liars without
the work get nothing. With it they get that sentence and a miner that waits
while their chain stays ahead: they have to out-mine everyone this node can
reach. `getinfo` → `refused_chain` says what is known: the first block refused
and why, how high the work is proven, how many peers show it.

A new proof of work, or a message it cannot read at all, is not seen this way;
nor is anything by a node that calls nobody.

## Blocks between two nodes

A new block travels as its header and a short identifier for each transaction;
the node that receives it takes the transactions from its own pool, asks for
those it lacks, and checks the whole against the header. From protocol 9 on
(0.6.14), two nodes that both speak it make these identifiers from the
transactions with their signatures, so that a payment held in another valid
form is asked for alone, and not the whole block. The message is the same, to
the byte. With a node of an earlier protocol, both sides use the identifiers
without signatures, as before: nothing else changes, and no node is turned
away ([`src/compact.rs`](src/compact.rs)).

## What a node says of what it sees

`getsyncstatus` says whether a node is up to date with its peers, and, from
0.6.14 on, two things more. Both are said and nothing is done of them: the node
follows the same rules whatever they say.

```
curl -s -H "Authorization: Bearer $(cat rpc.token)" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getsyncstatus"}' http://127.0.0.1:21122/rpc
```

- **`few_sources`**: for ten minutes, few others have confirmed what this node
  has. Among the peers it called, fewer than two are of different address
  groups, or none is an entry point or had answered it before this start. Those
  who call in do not count. A node at home behind one other is often in this
  case, and is right all the same.
- **`seconds_since_block`**: the age of the last block by this computer's
  clock. The page says it from an hour on.
- **`another_chain`**: a branch with more proven work than this node's chain
  exists, and was not followed because it would undo too many blocks for what
  it is worth. Its blocks are not all checked: it may be wrong. It may come
  from a part of the network that was cut off, or from a single miner a few
  blocks ahead. Wait before relying on a recent payment. It is no longer said
  once the branch is followed or behind again; and a restart may forget it
  until the next block of that branch. A branch that leaves below the finality is
  refused before its work is counted, and is not said here: compare the height
  and the work with the explorer's, as above.

`note` says the same in a sentence.

## The testnet entry points, today

```
bootstrap.q21.dev:21121
92.222.86.135:21121
bootstrap2.q21.dev:21121
15.235.197.229:21121
n2ju7wo2n3p6wm2cks6l7dri54chr2h2arxm7uuhvmtacr6a55mhwaid.onion:21121
lqqbezwgwbnfqwcjs4yk5apomly5d2jlgjcday4ucumvf74y4xxgohad.onion:21121
```

Two machines, on two continents (France and Singapore), with two different
names. Two names rather than two addresses behind one: from a name, a node
keeps the first address that answers and stops there, so two machines behind
one name would give each newcomer a single link. With two names, it links to
both, and losing one leaves it connected. The second entry point connects to
the first on its
own (`--connect`, see SERVER.md), so whichever one a newcomer reaches, they
see the same chain.

The last two lines are the same two machines as onion services: France,
then Singapore. A node through Tor reaches them without any exit relay, and
keeps reaching them if the addresses above are blocked or down. A node
without Tor skips them. Setting one up on an entry point takes two lines of
Tor configuration: see [TOR.md](TOR.md), section 4.

The name **and** the address are published side by side, on purpose. A domain
name may one day expire and be bought by someone else; an address stays
reachable as long as the machine that holds it exists. Publishing both gives a
choice to whoever joins, and the failure of one isolates no one from the
network — see below for why neither is compiled into the binary.

## Publishing the entry point

Once the node is running, announce its name. Those who join write it either on
the command line or in `bootstrap.txt` in their data directory — one per line;
empty lines and lines starting with `#` are ignored:

```
# the Q21 testnet bootstrap addresses
bootstrap.q21.dev:21121
92.222.86.135:21121
bootstrap2.q21.dev:21121
15.235.197.229:21121
```

A freshly downloaded wallet finds the network **without anyone typing
anything**: the released archive already carries this file, filled in and
commented, in two copies — `bootstrap.txt` flat next to the binary, and
`q21-data/bootstrap.txt`, which the user edits and which takes precedence. The
duplicate is deliberate: a subfolder can get lost during packaging depending
on the tool, a flat file cannot. Its source is `default-bootstrap.txt`, at the
root of the repository, and a test forbids writing into it an address that
this document does not publish — publish first, ship second.

**Even so, no entry point is compiled into the binary**, and
`builtin_bootstrap` in `src/bootstrap.rs` stays empty. That distinction is what
everything rests on: an address hard-coded into a program can only be changed
by redistributing the program, so only by whoever signs it; an address in a
text file belongs to whoever received it, from the second they have it. They
edit it, replace it, or empty the file. It is a first-start convenience, not a
dependency — and a protocol meant to outlive its author must not be born with
its author's address inside it.

The entry point is therefore supplied at run time, in two ways:

```
q21 node --bootstrap <host>               # once, on the command line
echo <host> >> <datadir>/bootstrap.txt    # permanently
```

A name rather than an IP address: an address is tied to a machine, and a
distributed binary does not update itself when it changes. A name can be
repointed in a minute, without redistributing anything. The name of the
network to join is announced with each release.

The listing rule does not change: **only what really answers is written
here**, checked from an outside machine, handshake included. Announcing a dead
name would be worse than nothing — every start would wait for an answer that
never comes. The mainnet, for its part, therefore still has no bootstrap
address, and a test guarantees it.

A single entry point remains a single point of failure: if it goes down, no
one can *get in* any more — those already in the network carry on, their
address book is enough for them. A second one, with another hosting provider,
is the first thing to add.

---

# What bootstrapping does not give as power

Whoever runs the entry points decides **whom you talk to first**, not what you
believe.

A peer, whoever it is, can only make you accept valid blocks, extending the
genesis you computed yourself, and carrying the proof of work. It can hide
things from you; it cannot invent them.

The defense against being isolated — the eclipse attack — is not trust in the
bootstrap. It is the address book: buckets per /16 network group, and a salt
specific to each node, so that an adversary holding a single address range
cannot occupy all your slots. See the `addr` module (`src/addr.rs`).

---

# What a laptop taught the protocol

The first test between two real machines — a Windows PC and a MacBook —
uncovered a defect that no loopback test could produce.

You close the laptop's lid, you open it again: **the chain stops moving.**
Height 442, for good, while the other machine mined up to 455.

A TCP connection can outlive the machine on the other end. A laptop that goes
to sleep says nothing as it leaves — neither `FIN` nor `RST` — and the socket
stays open on the side that remains. The node therefore believed it had a
peer, looked for no one, and waited forever for messages that would never
come.

Three measures, in this order:

| Silence | What happens |
|---|---|
| 45 s | A `Ping` is sent: "are you there?" |
| 100 s | With no frame received in the meantime, the slot is freed and the bootstrap addresses are retried |
| A loop iteration that lasts more than a minute | The machine was asleep: everything is disconnected right away, without waiting for the 100 s |

The third point makes waking up almost immediate. Measured: a node asleep for
75 seconds finds its peer again and catches up 59 blocks in less than twenty
seconds after waking up.

On a public network, the same defect was a path to an eclipse: opening
connections and then going silent was enough to occupy every slot of a node.

---

# What this testnet will be used to measure

It is not open for show. Three things cannot be measured anywhere else:

| Question | Why only a real network answers |
|---|---|
| Does the cost of saturating the mempool really bite? | Locally, no one tries |
| Does the difficulty adjust cleanly with several miners? | A single miner does not make much vary |
| What happens during a real reorg? | It takes two miners mining at the same time, far from each other |

And the most important point remains open: **the proof of work has received no
external cryptanalysis.** A public testnet is also an invitation to come and
break it.

**No Q21 on this network has the slightest value, nor ever will.** It is a
testnet: it can be reset at any time.
