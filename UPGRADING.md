# Updating your wallet

Five minutes. No commands.

---

## 1 · Pour the new content **into** the existing folder

> ### ⚠ Never delete the `Q21` folder itself
>
> It contains a **hidden** subfolder named `.git`. That `.git` **is** the
> repository: it is what knows the history and the link to GitHub. This
> archive does not contain one — on purpose, because a second `.git` would
> cause the "unrelated histories" error.
>
> Deleting the folder to put the archive's folder in its place therefore
> destroys the repository, and GitHub Desktop displays **"Can't find Q21"**.
>
> You **pour** the new content into it. You do not replace the container.

You downloaded `q21-repo.zip`. Unzip it: you get a `q21` folder.

1. In GitHub Desktop: **Repository** menu → **Show in Explorer**
   → File Explorer opens on your repository folder
2. Open the `q21` folder that came from the archive, in **another** window
3. Inside it: `Ctrl` + `A` (select all), then `Ctrl` + `C`
4. Go back to the repository window: `Ctrl` + `V`
5. Windows asks what to do → **Replace the files in the destination**

Go back to GitHub Desktop: it shows the modified files in the *Changes* tab.

> **If GitHub Desktop already displays "Can't find Q21"** — the folder has been
> deleted. Click **Clone Again**: GitHub Desktop downloads the repository again
> from your account, with its `.git`. Then pick up again at step 2 above.
>
> If a `Q21` folder still exists at that location without being a repository,
> rename it to `Q21-old` before clicking **Clone Again**, then delete it once
> the operation is finished.

---

## 2 · Push to GitHub

At the bottom left, in the **Summary** field, write:

```
Explorer: search, blocks, transactions, addresses
```

Click **Commit to main**, then **Push origin** at the top.

---

## 3 · Run the build again

On `github.com/rei-asanoha/Q21`:

**Actions** → **Release** (left column) → **Run workflow** ▾ → green **Run workflow** button

Ten to twenty minutes. That run checks the build; it is **not** what you
install: a build of the **Actions** tab is never signed. Install only from the
**signed release** of a version (the **Releases** page): download the archive,
`SHA256SUMS` and `SHA256SUMS.minisig`, and check the signature first — the
steps are in [SIGNING.md](SIGNING.md), section 4. A trusted comment that does
not say `Q21 v<version> <commit hash>`, that says `main`, or that names a
version older than the one you run, is a file you do not install.

---

# Upgrading from 0.6.13 to 0.6.14

0.6.14 changes no rule of the chain: a 0.6.13 node and a 0.6.14 node accept
the same blocks and relay the same transactions. The only deadline is still
the one of 0.6.11: **every node must run 0.6.11 or later from block 15,050
on**. Mining does not need to stop.

The rest of the testnet schedule is unchanged: payment channels open since
block 4,980, names since block 5,200, block timestamps strictly after their
parent's from block 5,950, and the one-day maturity from block 7,000. Sealed
channels open from block 15,200.

**This version is about holding on.** A computer that loses its power, runs
out of disk or makes a mistake, a neighbor that tells lies, a network that is
cut in two for a while: a node comes through each of them with less lost, and
says more plainly what it sees.

## What changes

| | 0.6.13 | 0.6.14 |
|---|---|---|
| The simple mode of the wallet | A person added there stayed in the list | A person with no channel left can be removed: **Remove**, or the bin on a phone, beside their name when you add somebody, then one question. Your Q21 and your history do not change |
| A transfer received | "Confirmed" from its first block | "Being confirmed: block 1 of 6" until six blocks hold it. If the network takes it back meanwhile, the wallet says so |
| The network, when it deserves care | "Connected", whatever happened | One quiet line: no block for more than an hour, part of the network on another chain, or few computers that confirm |
| The flags of the languages | Two letters on Windows | Drawn, the same on every system, in the wallet and the explorer |
| A power cut or a full disk while a block is written | The blocks written after it could have to be asked for again at each start | The file is cut at its last whole block, once, and the network gives the rest again. What was cut is copied to `blocks.dat.cut`, up to 64 MB and if there is room |
| The blocks this release knows by itself | One every thousand, up to 5,000 | One every thousand, up to 14,000: a new node cannot be kept on a false chain below it |
| A start | — | The node is on the chain it was on when it stopped, unless another one passes the rule of a running node |
| A wrong block | — | Judged once; what is built on it is not asked for |
| A block that arrives damaged | — | Asked for at once from another neighbor |
| Mining | — | Each block is checked before any power is spent on it. If a pending payment cannot be in it, it leaves the pool and the rest is mined |
| Old branches in the block file | Kept | Removed at a start, when no node could follow them any more and they weigh at least 256 MB and a tenth of the file |
| The signatures of channels and of the identity | — | Made with fresh randomness, like the wallet's; and every signature is verified before it leaves the program. A payment in a channel takes a few thousandths of a second more on a computer, longer on a small board |
| A part of the program that fails | The program stopped | A page that fails is given up alone. Anything else stops the program with one line that says to start it again; what is on disk is whole |
| `getsyncstatus` | — | `few_sources`: few others confirm what this node has. `another_chain`: part of the network follows another chain, so wait before relying on a recent payment. `seconds_since_block`: the age of the last block. See [NETWORK.md](NETWORK.md#what-a-node-says-of-what-it-sees) |
| Between nodes | Protocol 8 | Protocol 9: between two nodes of this version, a block is rebuilt from the payments each already has in more cases. Nothing changes with older nodes |
| A neighbor that did not answer about the seals | Not asked again while it stayed connected | Asked again, about a quarter of an hour later |

## Who should upgrade, and when

**Everybody, the servers first.** Nothing has to happen at the same time, and
nothing breaks meanwhile: nodes of both versions stay on one chain. The more
nodes run this version, the faster blocks travel between them.

If the program says that the computer miscalculates, believe it: a signature
came out wrong and was not sent. Look at the heat, the power supply and the
memory of that computer before you trust it with more.

## The data folder

Nothing is converted. The first start may take longer than usual if the block
file had been damaged by a power cut or a full disk: the node says how many
bytes it cut, and asks the network for the blocks that are missing. When it
removes old branches it writes the block file again beside the old one, and
needs as much free space as that file for the time it takes. Without it, the
node starts all the same and says how much to free.

`blocks.dat.cut`, if there is one, can be deleted once the node is up to date.

**A node that mined alone for more than a day**, then was off for more than a
day, comes back by itself to the chain of the network when it has no more than
about 800 blocks of its own. Between 800 and 1,008, 0.6.13 came back by itself
and this version may not, unless an anchor of the release stands above its last
block: write `catching-up` in place of what `finality.dat` holds, and start it
again, as in [NETWORK.md](NETWORK.md#a-new-nodes-first-hour). Beyond 1,008, as
before, take the chain again in a new folder.

Going back to 0.6.13 is safe: it reads the same folder, the same wallet and
the same channels. `finality.dat` may hold a word that 0.6.13 does not know:
it takes the careful side, and keeps to the chain it has.

**Never close a channel from an older copy of your data folder**: the network
takes back what it leaves you.

## The servers

Same steps as for 0.6.13. Nothing changes in the services, their ceilings or
Caddy. Check that the service starts the node again by itself after a failure
(`Restart=always`): a node that stops with the code 101 has said why in its
log, just above. The wallet without a window writes the same lines in
`q21-data/wallet.log`, and is opened again by hand.

---

# Upgrading from 0.6.12 to 0.6.13

0.6.13 changes no rule of the chain: a 0.6.12 node and a 0.6.13 node accept
the same blocks and relay the same transactions. The only deadline is still
the one of 0.6.11: **every node must run 0.6.11 or later before block
15,050**. Mining does not need to stop.

The rest of the testnet schedule is unchanged: payment channels open since
block 4,980, names since block 5,200, block timestamps strictly after their
parent's from block 5,950, and the one-day maturity from block 7,000. Sealed
channels open from block 15,200.

**From this version on, the whole network protects a sealed channel, not only
your wallet.** Each time a payment is made in one, your wallet tells the
computers it is connected to a secret that the other person has just given up.
If they ever put an old balance on the chain, every node that holds the secret
takes the money back for you, while your wallet is off, and even if you have
lost your computer: your backup code gives it back. What this does not cover
is listed in [NETWORK.md](NETWORK.md#seals-kept-by-every-node).

## What changes

| | 0.6.12 | 0.6.13 |
|---|---|---|
| An old balance put on the chain, in a sealed channel | Your wallet had to be running within the delay | Every node that holds the seal answers, and yours if it is running |
| The fee of that answer | About 0.0001 Q21, rising | At most 0.0002 Q21, or one part in 10,000 above 2 Q21 |
| The home screen of the wallet | — | **Protected by the network**, under the people of the instant payment, only while it is true. Where it is not, the line is missing and nothing else changes |
| A channel the other person closed while you were off | "The channel is closed" | Who closed it, and your share; the details from the History |
| A program too old for the network | The page said it was up to date | It says that it is too old and to update it, and its miner waits. `getinfo`: `refused_chain` |
| What others can see | A channel is opened, added to, closed | Also that it has just made a payment, and how many it has made. Not who paid, nor how much |
| Stopping the wallet | — | Up to one second more, just after a payment |
| Between nodes | Protocol 7 | Protocol 8, with the messages `seal`, `getseals` and `seals`. Older nodes are never sent one |
| The data folder | — | `seals.log`, 50 MB at the very most |
| `channelinfo`, `channellist` | — | `seal`: how far the last one went; `closed_by_peer` |
| `sealinfo` | — | What this node keeps, and `penalties`, the old balances it has answered |

## Who should upgrade, and when

**The servers first, the wallets after**: a wallet is protected by the nodes
of this version it is connected to, two at the least. Nothing has to happen at
the same time, and nothing breaks meanwhile.

## The data folder

Nothing is converted. Going back to 0.6.12 is as safe as staying on it:
`seals.log` stays where it is and is not read, your seals are told no more, and
your wallet must again be running within the delay of its channels.

**Never close a channel from an older copy of your data folder**: the network
takes back what it leaves you.

## The servers

Same steps as for 0.6.12. A server keeps the seals of others by itself: nothing
to set. Nothing changes in the services, their ceilings or Caddy.

---

# Upgrading from 0.6.11 to 0.6.12

0.6.12 changes no rule of the chain: a 0.6.11 node and a 0.6.12 node accept
the same blocks and relay the same transactions. The only deadline is the one
of 0.6.11: **every node must run 0.6.11 or later before block 15,050**.
Mining does not need to stop.

The rest of the testnet schedule is unchanged: payment channels open since
block 4,980, names since block 5,200, block timestamps strictly after their
parent's from block 5,950, and the one-day maturity from block 7,000.

It uses the rule that 0.6.11 scheduled. From **block 15,200** on the testnet,
a private channel opened between two wallets of 0.6.12 is a **sealed
channel**: if the other person puts an old balance on the chain, your wallet
answers with a transaction that needs no signature (NETWORK.md, "Sealed
channels"). It is the first step towards channels that anyone can protect
while their holder is away. That is not there yet: **your wallet must still
be running within the delay of the channel**, about two days on the testnet,
as before.

## What changes

| | 0.6.11 | 0.6.12 |
|---|---|---|
| A private channel opened from block 15,200 | As always | Sealed when both wallets run 0.6.12. As always with a wallet of an older version, and for a channel worth more than 1,000 block rewards |
| The private channels you already have | — | Unchanged, with the protection they have today. To get the new one, close the channel and open another |
| The link between two wallets | — | Nothing to do: wallets connected since before block 15,200 open a sealed channel at it. In the agent string, the word `+seal1` |
| `channellist`, `channelinfo` | — | `sealed`: the kind of each channel |
| `getinfo`, `channelasks` | — | From block 15,200 the closing reserve announced is that of a sealed channel, a little larger |
| The wallet page, **Receive** | "requested" and "mining" addresses | The addresses to give, and the automatic ones, each explained in plain words |

## Who should upgrade, and when

The people who use private channels, both sides of each. For everyone else
0.6.11 is enough. Nothing has to happen at the same time: until both wallets
run 0.6.12, they open channels as before.

## The data folder

Nothing is converted. A wallet that never opened a sealed channel goes back to
0.6.11 as it came.

**With a sealed channel open, do not go back.** An older version cannot read
that channel: it says "this channel is not loaded" in its log, leaves its file
as it is, and does not watch it. Nobody then answers an old balance put on the
chain. The channel is not lost: start 0.6.12 again on the same folder within
the delay, and it goes on. If the other person closes it meanwhile, your share
comes back to your wallet, in the older version too. Your other channels work
in both.

## The servers

Same steps as for 0.6.11. A server that holds no channel gains nothing from
0.6.12. Nothing changes in the services, their ceilings or Caddy.

---

# Upgrading from 0.6.10 to 0.6.11

0.6.11 schedules one new rule of the chain on the testnet. From **block
15,050**, an output can be spent in one more way: by showing a secret, without
any signature, to pay one person chosen in advance. It prepares private
channels that anyone can protect while their holder is away; nothing uses it
yet, and **private channels do not change** in this release.

It is a looser rule (a hard fork). **Every node must run 0.6.11 before block
15,050**: an older one stops following the chain at the first block that
spends an output under the new rule. Nothing else is asked of anyone, and
until that block a 0.6.10 node and a 0.6.11 node agree on everything.

The rest of the testnet schedule is unchanged: payment channels open since
block 4,980, names since block 5,200, block timestamps strictly after their
parent's from block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.10 | 0.6.11 |
|---|---|---|
| Spending an output of a condition (NETWORK.md, "A penalty that needs no signature") | By a signature, always | From block 15,050, also by a secret alone, if the condition says so: the whole output, less a bounded fee, goes to the one person it names |
| Protocol | 6 | 7: a spend under the new rule is offered to protocol 7 peers only. A 0.6.10 peer keeps its link and everything else |
| `getinfo` | — | `forfeit_rule`: the activation height, whether the next block is under the rule, how many blocks remain, and how many of the peers connected now do not know it |
| The log of a node | — | From the first start, one line names the connected peers that must still upgrade |
| The wallet page | — | Nothing changes |

## Who should upgrade, and when

**Everyone, before block 15,050**: wallets, miners, entry points, explorers.
Miners first: blocks mined by an older version after that height may undo, for
a while, the ones that use the rule.

A node left on 0.6.10 loses nothing, but it is told nothing either:

- it stops at the last block before the first one that uses the rule, and its
  wallet may go on saying "Up to date with the known peers";
- if it mines, it goes on alone, on blocks that nobody else has: what it earns
  there is lost, and a payment that only its own blocks confirm is not one;
- upgraded over the same folder, it joins the others again by itself, with its
  coins, its channels, and the payments it had sent, which wait for a block
  again. Not so if it mined more than 720 blocks alone, about a day of the
  whole network: then see NETWORK.md, "If the network splits for more than a
  day". `wallet.dat` and the `channels` folder are kept in every case.

## How to check a node

```bash
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getinfo","params":{}}' \
  http://127.0.0.1:21080/rpc | grep -o '"forfeit_rule":{[^}]*}'
```

A 0.6.11 node answers with `"activation_height":15050`; a 0.6.10 node prints
nothing.

## The data folder

Nothing changes in it: no conversion, and 0.6.10 opens it again as it was, as
long as block 15,050 is ahead.

## The servers

Same steps as for 0.6.10, before block 15,050. Nothing changes in the
services, their ceilings or Caddy.

---

# Upgrading from 0.6.9 to 0.6.10

0.6.10 changes no rule of the chain and no peer-to-peer or channel message: a
0.6.9 node and a 0.6.10 node accept the same blocks, relay the same
transactions and pay each other over the same channels. Mining does not need
to stop, and there is no deadline. It changes three things in the **wallet**:
who may open a private channel with you, the check of your backup code, and
its reminder.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.9 | 0.6.10 |
|---|---|---|
| For a wallet: someone opens a channel with you | Accepted by itself, from anyone | The first time, both of you compare the words, and the channel opens once **you** confirmed them too. Afterwards that person is known, and it opens by itself, as before. You can refuse |
| For a wallet: checking the backup code | Typed only | Typed or pasted, as you prefer. After pasting, the page reminds you that the computer may keep what you copy |
| For a wallet: the reminder of the backup code on the simple screen | Always there | Gone for good once the check was right. The check itself stays in **Info** |
| For a node with nobody in front of it that receives channels | — | `q21 node --accept-channels-from-anyone` keeps the former rule. Off by default; without it, such a node confirms the words over the RPC (`verifications`, `contactconfirm`) or opens nothing with people it does not know |
| For test scripts | — | `channelasks`: the openings waiting for the holder; `channelrefuse`: refuse one. `contactconfirm` takes the `id` of the opening that was read (`ask`), answers that one alone, and says what became of it |

## Who should upgrade, and when

Every wallet, when its holder wants. The channels you have are not touched,
and the people you share or shared one with stay known: they are not asked
for words again, unless they were punished for putting an old balance on the
chain. Someone still on 0.6.9 who opens a first channel with a
0.6.10 wallet reads that your wallet has not answered yet: confirm the words
on your side, and ask them to try again if the time ran out. A miner or an
entry point sees no difference. All versions since 0.6.0 work together.

The data directory needs no conversion, and 0.6.9 opens it again as it was:
only the note that the backup code was checked is lost, and the reminder comes
back once.

## The servers

Same steps as for 0.6.9. Nothing changes in the services, their ceilings or
Caddy.

---

# Upgrading from 0.6.8 to 0.6.9

0.6.9 changes no rule of the chain and no peer-to-peer or channel message: a
0.6.8 node and a 0.6.9 node accept the same blocks, relay the same
transactions and pay each other over the same channels. Mining does not need
to stop, there is no deadline, and a node that serves no wallet page has
nothing to do. It changes the **wallet page**: on the simple screen, paying a
person and sending over the chain are now two separate ways in.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.8 | 0.6.9 |
|---|---|---|
| For a wallet: Send | Choosing a person who can be paid instantly makes the payment instant by itself. Offline, or above what one channel holds, it goes the ordinary way | **Send** is for transfers over the chain alone: the address book, an address, a fee |
| For a wallet: paying a person | From **Send** | From their face in the **Instant payment** block, on a screen of their own. When the channel cannot carry the payment, the screen says why and offers to send over the chain: nothing switches by itself |
| For a wallet: money arriving | The figures change | One line under the bar, on every screen of the simple mode, until closed: an instant payment, a transfer arriving, then confirmed |
| For a wallet: a channel opening | The blocks are counted for the side that opens | Both sides see the same count, block by block. Someone offline no longer carries the lightning bolt |
| For a wallet: closing a channel | On the full screen | From the person's screen on the simple one as well (**Get my Q21 back**), when both wallets agree. The other side is told, and both follow the closing. Closing alone stays on the full screen |
| For a wallet: adding a person who is not found | Says so | Also proposes the close names of your contacts |
| For a wallet: the block **Instant payment** after a launch | Could take about a minute when the first reading came too early | Read again after a few seconds |

## Who should upgrade, and when

Every wallet, when its holder wants: the change is in the wallet page. The
person you pay instantly may still run 0.6.8. A miner or an entry point sees
no difference. All versions since 0.6.0 work together.

The data directory needs no conversion, and 0.6.8 opens it again as it was.

## The servers

Same steps as for 0.6.8. Nothing changes in the services, their ceilings or
Caddy.

---

# Upgrading from 0.6.7 to 0.6.8

0.6.8 changes no rule of the chain and no peer-to-peer or channel message: a
0.6.7 node and a 0.6.8 node accept the same blocks, relay the same
transactions and pay each other over the same channels. Mining does not need
to stop, and there is no deadline. It brings **instant payment** to the
simple screen of the wallet page: until now, the private channels were on the
full screen only.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.7 | 0.6.8 |
|---|---|---|
| For a wallet: Home | The balance, the mining button, the last movements | A block **Instant payment** as well: the people you share a private channel with, in color when they can be paid now, with the amount you can send. It opens unfolded at every launch |
| For a wallet: Send | Every payment of the simple screen goes on the chain | Choosing a person who can be paid instantly does so by itself: no fee, no speed to choose. Offline, or above what one channel holds, the page says so and the payment goes the ordinary way |
| For a wallet: adding a person | On the full screen | On the simple screen too, in three steps: who, the six words, the amount. A person paid three times in thirty days at the same address is suggested once |
| For a wallet: History and the last movements | The movements of the chain | The instant payments too, marked as such: they are taken from, or added to, the amount set aside in the channel |
| For a wallet: a lost answer | A channel payment asked again after a lost answer could be made twice | The page names the state of the channel it reviewed, and the node pays at that state or not at all |
| For test scripts | `channelpay` takes `channel_id` and `amount` | It also takes `expect_state`, a whole number, optional: the `state` of the channel as `channelinfo` or `channellist` gave it. If the channel has moved since, nothing is paid and the error starts with "the channel moved since this payment was prepared". Without it, nothing changes |
| For test scripts | `channelclose` with `force` refuses an opening that the other wallet never answered: the coins wait for its expiry, a day later | It gives that opening up at once and answers `status: "given_up"`: nothing of it had reached the chain, and its coins are free again. With `unfunded_only`, it does only that, and never closes a channel that is funded |

## Who should upgrade, and when

Every wallet, when its holder wants: the change is in the wallet page. The
person you pay instantly may still run 0.6.7. A miner or an entry point sees
no difference. All versions since 0.6.0 work together.

## The servers

Same steps as for 0.6.7. Nothing changes in the services, their ceilings or
Caddy.

---

# Upgrading from 0.6.6 to 0.6.7

0.6.7 changes no rule of the chain and no peer-to-peer or channel message: a
0.6.6 node and a 0.6.7 node accept the same blocks, relay the same
transactions and keep the same channels. Mining does not need to stop, and
there is no deadline. It brings two things to the wallet. When the network
is too full to take a payment at the fee the wallet pays on its own, the
wallet can now **keep the payment** and send it by itself as soon as a pool
lets it in, after an explicit yes from the holder; before, it only refused,
and the holder had to try again by hand, for hours. And the wallet page has
a new look, with a **simple screen** that opens first and a **full screen**
that keeps everything the page did.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.6 | 0.6.7 |
|---|---|---|
| For a wallet: a payment the network is too full to take | Refused before anything is signed: "the mempool is full: getting in now takes … Nothing was signed". The holder tries again by hand | The page offers to keep it: **Yes, I accept** or **No, I cancel**, with the recipient, the amount, a maximum fee (the automatic cap, which can be raised by hand) and a time limit of 24 hours. Nothing is signed, written or set aside before the yes; closing the dialog is no. After the yes, the payment waits, and the node sends it by itself once a pool lets it in at a fee within the maximum, then says "Your payment has left". It can be canceled until it leaves. At 24 hours, one that has not left is canceled with a message, never extended: nothing was sent or debited |
| For a wallet: the money of a kept payment | — | Its amount and its maximum fee are **set aside** until it leaves: the balance shows "including … waiting to leave", **Available** leaves them out, and no other spend of the wallet takes them: sends, names, channel opens and their funding, adding to a channel, gathering coins and accelerating a payment all leave them alone |
| For a wallet: when a kept payment leaves | — | Only while the node follows the network, after a peer has stayed connected for twelve minutes without a break (the time a full pool takes to reach a new node). It pays the fee of its speed, or, when the network asks more than the automatic cap, just above the lowest fee a full pool takes now, and never more than the maximum accepted; an older payment's money stays aside for it. Refused once, it waits a minute and a new block before trying again. A payment never leaves twice: the node signs it, writes it as leaving with that very transaction, and only then offers it; after a crash or a restart it looks for that same transaction and never builds another. Past its time limit, a payment found nowhere is expired, never offered again |
| For a wallet: the page | One screen of eight tabs | A **simple screen** opens at every launch: Home (the logo is the mining button, the balance, the last movements), Send (contacts in one click, three speeds, a check of the exact figures before sending), Receive (the address, its QR code drawn in the page, copy, share, new address) and History. **Full** gives back every tab of 0.6.6, in the new look. English, French and Japanese. The choice of screen is not remembered: the page still stores nothing but the session token. Activity shows local times, and the line of the next mining release is translated whole |
| For a wallet: the filters of the history | "Received", "Sent" and "Mining" read back over every block the wallet had mined: up to minutes on a long chain, while the page still showed the list before, as if the button did nothing | With the address index (the default), only the blocks shown are read, and each coin spent in its own block; the page clears the list at the click and says it is loading. The answers are the same |
| For test scripts: new methods | — | `holdpayment` (`address` and `units`, or `destinations`; `priority`; `preview: true` checks and answers `max_fee_suggested`, `total`, `deadline_hours` and the recipients as the node reads them, and writes nothing; else `max_fee`, at least 1,000 units, a `request_id` of 16 to 64 hexadecimal characters and `accept: true`: the same `request_id` answers the same payment and holds nothing more), `listheldpayments` (the payments waiting, leaving, sent, canceled or expired in the last 48 hours, what they set aside, and `store_problem` when a list could not be read), `cancelheldpayment` (`id`). `getbalance` adds `held`; its other fields are unchanged, and `spendable` still counts what is set aside. `sendtoaddress` and `sendmany` never hold anything: a program that calls them keeps the answers it had |

At most 20 payments wait or leave at once; finished ones stay listed for 48
hours, 100 at most.

## Who should upgrade, and when

Every wallet, when its holder wants: the change is in the wallet. A miner or
an entry point that holds no payment sees no difference. All versions since
0.6.0 work together.

## The servers

Same steps as for 0.6.6. Nothing changes in the services, their ceilings or
Caddy.

## The data folder

One file is new: `held-payments.dat`, the payments kept, sealed with the key
of the folder and rewritten whole at every change. It is as private as the
others (`0600`). Copy it with the others if you copy a folder by hand, node
stopped. A file that cannot be read is never written over: it is kept as
`held-payments.dat.unread-1` (up to eight), the node says so in its log, the
payments it held do not leave, and the page says "The list of payments kept
waiting could not be read: none of them will leave. Look at your history
before sending again" for seven days.

Going back to 0.6.6 is possible, but 0.6.6 does not know that file: it would
neither send the payments kept nor leave their money aside. **Before you go
back, let the list "Waiting to leave" empty itself**: wait until every
payment has left, or cancel those still waiting, then stop the wallet
cleanly. The other files have not changed.

---

# Upgrading from 0.6.5 to 0.6.6

0.6.6 changes no rule of the chain and no peer-to-peer or channel message: a
0.6.5 node and a 0.6.6 node accept the same blocks, relay the same
transactions and keep the same channels. Mining does not need to stop, and
there is no deadline. It answers what the 30-hour load test of 19–20
December 2026 showed about fees: with the pools full for a day, an ordinary
payment waited more than an hour and nothing could speed it up. Like
Bitcoin, a holder can now pay more to go first, and speed up a payment
already sent. Nothing is replaced: a payment, once sent, stays as it is, and
a double spend is still refused by every pool.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.5 | 0.6.6 |
|---|---|---|
| For a miner: the block template | Each transaction on its own rate: a child paying well for a cheap parent waited until the parent's own rate came up, which under congestion never happened | Each step takes the transaction whose package with its pending ancestors pays the best rate, and the whole package, parents first. The ancestor walk stops past 64 transactions (the wallet builds chains of 25 at most); a deeper one is taken on its own rate once its parents are in. A full pool of 64 MiB is ordered in under a tenth of a second |
| For a wallet: the automatic fee | What the next block asks, from the node's own pool, between 10 and 1,000 units per thousand weight units; a full pool could still refuse it, after it was signed | Never below the pool's **entry price**, the lowest rate it lets in now (10 while it has room; once full, 10 above the cheapest entries it would push out). If the entry price is above 1,000, the send is refused before anything is signed: "the mempool is full: getting in now takes … Nothing was signed" |
| For a wallet: choosing a speed | One rate, and a fee of at least 1,000 units | `priority` on `sendtoaddress`, `sendmany`, `preparesend` and `estimatefee`. `normal` (the default) pays what 0.6.5 paid, 1,000 units at least, never below the entry price. `fast` always pays more than `normal` for the same payment, at a rate above the best one waiting in the pool (a quarter above what the next block asks, at least 10 above the entry price), within 1,000 per thousand. `economy` pays the entry price, down to the relay floor of 10 per thousand: on a quiet network about 90 units for an ordinary payment instead of 1,000, and it may wait. An explicit `fee` still wins. The wallet page has a **Speed** choice under the fee |
| For a wallet: a payment already sent | Nothing to do but wait | `bumpfee {txid}` (the **Accelerate** button of a pending payment in Activity): a new transaction of the wallet to itself spends the payment's change, with confirmed coins of the wallet if needed (never another pending payment), and pays so that the payment and those of its pending ancestors a block would not take first reach the `fast` rate, or `priority`, or `fee_rate`; `preview` shows the extra fee and signs nothing, `max_fee` holds it. A payment accelerated once is accelerated again through its child. A `fee_rate` far below what a full pool asks to let the child in is refused, naming that price. It works when an output of the payment comes back to the wallet; otherwise "nothing to accelerate: … Ask the receiver to spend it, or wait" |
| For test scripts: replies | `sendtoaddress` and `sendmany`: `txid`, `fee` | Also `rate_per_kilo_weight` (the rate paid) and `priority` (`null` when the fee was given). `getmempool` adds `entry_fee_rate` (`null` when nothing can get in); `estimatefee` adds `entry_fee_rate`, `required_fee` (what getting in costs now), `priority`, `priorities` (`economy`, `normal`, `fast`, each with the fee a send then really pays and its rate, or `null` above 1,000) and `above_automatic_cap`; its `suggested_fee` never goes above the cap (the wallet page then leaves the fee empty and says what the network asks). `bumpfee` answers `parent` (the payment accelerated) and `requested`; a payment already in front of every other one answers "nothing to add". `sendtoaddress` and `sendmany` also answer `may_wait` (`true` when signed at the cap behind more than a block of dearer payments). An unknown `priority`, or a `preview` that is not `true` or `false` (on `consolidate`, `bumpfee`, `nameregister`, `identitysweep`), is refused with -32602 |
| For every node: after a deep reorganization | Neighbors of the node that reorganized onto a branch forking deep below the tip stopped short of the block that paid the depth surcharge, stayed on the old chain for one to two minutes and dropped the relayer as withholding | They follow at once: a block refused for the surcharge but kept is a parent like any other |
| For a wallet: many payments pending | Each send wrote every pending payment to the disk again: 34 MB and a fifth of a second with 4,500 pending, and as many copies in memory as calls at once | Each send writes its own payment, about 7 KB, still before it is answered: 40 sends a second instead of 5 with 4,500 pending, 0.2 MB a send in all, and no growth of the memory with the number of calls |
| For a wallet: many addresses | Each send wrote the whole address cache again, and the wallet file twice: 2.2 MB and 40 ms with 50,000 addresses | The cache is written once the wallet has grown by a sixteenth (256 addresses at least) and at a clean stop, the wallet file once, before signing: 0.3 MB and 13 ms. After a crash, the addresses the cache lacks are derived again from the seed at the next start: 2.5 s more at worst with 50,000 |
| For a wallet: closing a channel from the side that has nothing in it | `channelclose` answered "BadParameters" | It says that this share cannot pay the closing fee, and to let the other side close, or to close alone |
| For every node: after a burst of payments mined at once | Neighbors kept asking for the burst's announcements in order, sixteen a second, and a payment announced next reached them after up to five minutes | The transactions of the last blocks (up to 32,768) are remembered and their announcements skipped: the next payment is asked for at the next refill of the peer's budget, within a minute at worst |
| For every node: a restart on a damaged block file | The replay was cut at the damaged body but the headers above stayed known: the node asked for no body and said it was up to date, hundreds of blocks behind, until the next block | The headers above the cut are forgotten, and the bodies asked for again from the peers |

A node still on 0.6.5 relays a payment and its accelerating child like any
other two transactions; only a 0.6.6 miner puts them in a block together
ahead of what pays less than the two. The more miners upgrade, the better
acceleration works.

## Who should upgrade, and when

The miners first: their templates are what makes acceleration work. Then
every wallet. All versions since 0.6.0 work together.

## The servers

Same steps as for 0.6.5. Nothing changes in the services, their ceilings or
Caddy.

## The data folder

One file is new: `own-sends.log`, beside `own-sends.dat`. The wallet's own
payments accepted since the full list was written are appended to it; it is
folded into `own-sends.dat` when it grows past it, at each start and at a
clean stop, and then removed. It is as private as the others (`0600`). Copy
both or neither if you copy a folder by hand, node stopped. An accelerating
child is one of those payments, and put back after a restart. A file that
could not be read whole is never replaced: it is kept as
`own-sends.log.unread-1` (or `own-sends.dat.unread-1`, up to eight of each),
and the node says so when it does it.

Going back to 0.6.5 is possible, **after a clean stop only**: everything is
then in `own-sends.dat`, whose format has not changed. **Check that
`own-sends.log` is gone** before you start 0.6.5: it does not know that file,
and would forget the payments in it. If it is still there, after a crash, a
power cut or a list that could not be written, start 0.6.6 once more and stop
it cleanly.

---

# Upgrading from 0.6.4 to 0.6.5

0.6.5 changes no rule of the chain and no peer-to-peer or channel message: a
0.6.4 node and a 0.6.5 node accept the same blocks and keep the same
channels. Mining does not need to stop, and there is no deadline. It brings
what the 30-hour load test of 19–20 December 2026 found: full blocks and full
pools for a day ended in a partition of about two hours between the home
nodes and the entry points, with no invalid block and no coin lost.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.4 | 0.6.5 |
|---|---|---|
| Recent block bodies kept in memory | Up to 1 GiB per node: on both entry points the service went past `MemoryHigh=1536M` (`memory.events`: `high 531035` in France, `high 477803` in Singapore, `oom 0`, and 1.71 and 1.90 GB still in use at rest), and the kernel slowed it down at every allocation; on the PC two nodes died for want of memory | 128 MiB by default (68 full blocks); the block file keeps every block and an older one is read back from it. The new node option `--block-memory <MiB>` (16 to 4096) sets another bound; see SERVER.md, "Memory and thread ceilings" |
| A peer still sending a long message (a full block over a slow, shared or Tor link) | Counted silent 100 s after its last **whole** message, and dropped in the middle of the block | Silent only when no **byte** has come for 100 s; a message arriving for more than 100 s must keep 2 KiB a second, or the peer is let go without penalty; a node receiving a long message pings its sender again every 45 s, so that a 0.6.4 sender does not drop it |
| Pings, pongs and requests | Waited behind up to 4 MiB of relayed transactions | Go first, never in the middle of another message |
| The only peers of a poorly connected node, late with a block they are still delivering | Penalized, then dropped | Not penalized while they deliver; the block is still asked elsewhere |
| An entry point the node dialed | 30 s to answer the handshake | 90 s (inbound connections and addresses learned from peers keep 30 s) |
| An entry point that failed, refused, or dropped within two minutes | Dialed again at the next round, every 15 s, each call spending one of the household's six arrivals a minute there | Dialed again after 15 s, then 30, 60, 120 and at most 240 s, plus up to a quarter at random; at least 60–90 s after "too many connections from your network within the last minute" and 300–360 s after "too many nodes from your network are already connected"; a link that lasted two minutes resets the wait |
| A peer dropped for silence or misconduct | Only counted | Also written to the log with its address, direction, protocol, reason and numbers, for example `peer 203.0.113.7:21121 (outbound, protocol 6) disconnected: silent for 104 s (last frame 104 s ago, ping unanswered for 59 s, 3.9 MiB queued)`; at most ten such lines a minute for outbound peers and ten for inbound ones, the next one saying how many were not written. The summary line "N silent or withholding peer(s) disconnected" is unchanged |
| An error of the peer-to-peer listener | The node stopped accepting peers until it was restarted | It waits a tenth of a second and goes on |
| The RPC while a node starts | Refused every connection until the chain was checked again and the saved pool restored: four to six minutes with full blocks | Answers from the first second: every call gets HTTP 503, `Retry-After: 2` and the JSON-RPC error -32006 naming the phase (`opening the wallet`, `reading the block file`, `checking the last blocks`, `restoring pending transactions`) and how far it is; the wallet page shows it. The start itself takes as long as before |
| Restoring the saved pool at a start | Under one hold of the node's lock, seconds long | In slices of 32 transactions, the same pool in the same order |
| An RPC client turned away because 64 connections are open | Its 503 could be lost in a reset when it was still sending a large request, and it saw no answer at all | Reads its 503, with `Retry-After: 1` |
| An error of the RPC listener (no file descriptor left for a moment) | The node never listened again until it was restarted | The listener waits a tenth of a second and goes on |

For test scripts and monitoring: a 503 is an answer, "refused, ask again";
a 503 whose error code is -32006 means "starting". A script that waits for a
node with `getinfo` keeps waiting until it gets a `result`.

## Who should upgrade, and when

The entry points first: their memory is what slowed them down. Then the
PC and the Mac. All versions since 0.6.0 work together.

## The servers

Same steps as for 0.6.4 (the data folder, then `monitor.sh` from the
archive). Keep `MemoryHigh=1536M` and `MemoryMax=2G`; after a few hours of
load, `cat /sys/fs/cgroup/system.slice/q21.service/memory.events` should
show a `high` count that no longer grows. Do not raise `--block-memory`
without raising both ceilings by as much. Nothing changes in Caddy.

## The data folder

Nothing changes in its files: 0.6.4 and 0.6.5 read the same folder, both ways.

---

# Upgrading from 0.6.3 to 0.6.4

0.6.4 changes no rule of the chain and no channel message: a 0.6.3 node and a
0.6.4 node accept the same blocks and keep the same channels. Mining does not
need to stop, and there is no deadline. It brings the fixes of the fifteenth
red-team campaign.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.3 | 0.6.4 |
|---|---|---|
| A stranger that connects to a node that listens and announces a height far above it | Paused the node's mining and showed its wallet "catching up", for as long as it stayed connected | Counts above the node's own height only while it brings blocks that extend its chain; a peer the node called counts as before |
| A node at the tip of the chain that calls an address a peer handed it, where a listener announces a height far above it | Paused its mining and showed its wallet "catching up" after each handshake, the address called again as soon as the connection ended | No announced height counts while the node's tip is recent (dated within ten minutes of its clock): it is not catching up |
| A node under a file-size limit (`ulimit -f`, systemd's `LimitFSIZE=`) | Ended without a word at its first write past the limit | The write fails with a warning, as on a full disk, and the node stays up |
| A block mined by the node itself | Left in the pool a name registration it had made impossible, and the next block was refused after a whole block of work | The pool is checked again after it, as after a block received |
| A block file holding a body dated at the end of time | Stopped the node at startup on an overflow | Read back without stopping |
| A channel record cut short by a full disk | Its bytes stayed in the journal: after a restart the channel was not loaded, and a revoked state the peer broadcast went unpunished | Cut off again; the payment goes through once there is space |
| A stranger's channel opening naming another channel id than its keys give | Left a journal that never expired; with 32 of them, no opening was answered after a restart | Refused before anything is written; such a journal found at startup is set aside as `.jrnl.stray`, not loaded |
| `gettransaction` just after a reorganization | Could answer with another transaction, as confirmed, under the id asked for | Answers only the transaction asked for |
| A name owner announcing an IPv4 address that is not public (loopback, local network) | Kept, relayed, and dialed by the wallets that called it | Not kept, never dialed |
| An origin such as `http://127.0.0.1:80@evil.example` | Taken for the loopback | Refused |
| A wallet on Windows turned away by an entry point | Could miss the reason the entry point gave, cut off by the reset of the closing connection | The entry point reads what the caller still sends for up to three seconds before it closes: the reason is read |
| The release signing key | `14BECBD6BE302026` (`RWQmIDC…`) | `8C7BD5F9E965F12E`: the key in `q21-release.pub`, the README and JOIN.md. Check 0.6.4 and later with it, and the earlier releases with the old one (SIGNING.md, "Key history") |

## Who should upgrade, and when

Everyone, when convenient: the entry points first (they listen, so any
stranger could pause their mining), then the PC and the Mac. All versions
since 0.6.0 work together.

## The servers

Same steps as for 0.6.3 (the data folder, then `monitor.sh` from the
archive). 0.6.4 has no activation height. Nothing changes in Caddy.

## The data folder

Nothing changes in its files: 0.6.3 and 0.6.4 read the same folder, both ways.
A channel journal 0.6.4 sets aside (`.jrnl.stray`) is ignored by 0.6.3 too.

---

# Upgrading from 0.6.2 to 0.6.3

0.6.3 changes no rule of the chain and no channel message: a 0.6.2 node and a
0.6.3 node accept the same blocks and keep the same channels. Mining does not
need to stop, and there is no deadline. It brings what the one-hour load tests
on the real testnet found, and the hardening of the backup-code check.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.2 | 0.6.3 |
|---|---|---|
| Checking the backup code in the wallet page | A code with one wrong character was answered with its place and the expected character | The answer is only "your sheet is good" or "this code is not right"; the field is masked (its beginning and last four characters visible), typed only (no paste), and forgotten after use, on leaving, and after two minutes; five checks a minute at most |
| Restoring from a code with a mistake | The command line and the setup screen named the wrong character | They say only that the code is not right |
| `channelopen` with more than the wallet can fund, or out of a channel's bounds | Accepted, and left a channel "opening" for a day | Refused at once, with nothing recorded and nothing sent; each opening not yet funded keeps coins of its own |
| A burst of channel payments | A payment could stay in flight until one side restarted | Messages past a peer's budget wait instead of being dropped; a session silent while a channel waits is renegotiated, and the payment is sent again |
| A fifth node behind one home connection | Turned away by an entry point without a word | Told why (at most 4 per home connection), in its status, its log and `q21 diagnostic`, by entry points that run 0.6.3 |
| A negative or unreadable height or count in an RPC call | Read as absent (`getblock {"height":-1}` gave the tip) | Refused with the parameter error |
| Sending from a wallet with many coins | The wallet's coins were read up to six times per send, and the pending payments written to disk, while the node was locked: the explorer slowed down | The coins are read once, and the pending payments written right after the node is released, before the answer |

## Who should upgrade, and when

Everyone, when convenient: the servers first (entry points explain a refusal
only from 0.6.3 on), then the PC and the Mac. All versions since 0.6.0 work
together.

## The servers

Same steps as for 0.6.2 (the data folder, then `monitor.sh` from the
archive). 0.6.3 has no activation height. Nothing changes in Caddy.

## The data folder

Nothing changes in its files: 0.6.2 and 0.6.3 read the same folder, both ways.

---

# Upgrading from 0.6.1 to 0.6.2

0.6.2 changes no rule of the chain and nothing in a channel's messages: a 0.6.1
node and a 0.6.2 node accept the same blocks and open channels with each other.
Mining does not need to stop, and there is no deadline. It brings the fixes of
the fourteenth red-team campaign (RED-TEAM-2026-14.md), a mainnet-readiness
review: one critical and three high findings, all around restoring a wallet
that had payment channels, plus wallet wording and public-explorer costs.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.1 | 0.6.2 |
|---|---|---|
| A new channel after a wallet restored from its backup code | Reused, with a former peer, the revocation secrets of the old channel: that peer could take it all | Each channel draws its own random value, written in its journal before any signature leaves; a funding output that was already on the chain when the acceptor signed is refused |
| A wallet folder put back from an older copy | Still countersigned a close or an update the peer sent | Signs nothing the peer sends until both sides are back in step |
| A node still catching up with the chain | Could take a new channel | Answers no channel opening until it has caught up, and says so once |
| The restore | Printed the backup code back; the restored screen said "nothing is lost" | Does not print it; says that channels are not in the code, what to ask the other side, and that it needs nothing from you |
| The backup-code card, a verification the wallet did not start, the send recap, the close-alone dialog | — | Nobody but you ever needs the code; a verification started by a stranger is announced, and "The words match" needs a tick; the address in groups of eight, a recipient that is not a contact flagged; the close-alone dialog mentions a folder replaced by a copy |
| A wallet file naming the main network | Started it | Refused before anything is opened |
| A channel payment whose payer withholds a revocation | Could count in the balance as final while the payer could still take it back | Counted only once it cannot be taken back |
| A payment sent just before a crash | Forgotten until a peer offered it back: the coins looked free again | Written to disk as it is sent, and back in the wallet at the next start |
| The public explorer | A prefix search without an index read up to 2,001 blocks in one go; `getsupply` walked every output at each call; an unknown method was said back | Searches block by block within the public budget; `getsupply` once per block; nothing said back |

## Who should upgrade, and when

Everyone, when convenient: the servers first if you like, then the PC and the
Mac. All versions since 0.6.0 work together.

## The servers

Same steps as for 0.6.1 (the data folder, then `monitor.sh` from the archive),
without the height check: 0.6.2 has no activation height. Nothing changes in
Caddy.

## The data folder

A channel opened under 0.6.2 records its random value in a new form of the
opening record. 0.6.1 does not know that form: going back to 0.6.1 with the same
folder, such a channel is not loaded — its journal is left untouched, and comes
back when 0.6.2 is installed again. Channels opened before, and everything
else in the folder, are read by both.

---

# Upgrading from 0.6.0 to 0.6.1

0.6.1 changes no rule of the chain and nothing in a channel's messages or the
wallet file: a 0.6.0 node and a 0.6.1 node accept the same blocks and keep the
same channels. Mining does not need to stop, and there is no deadline. It
brings the wallet-page changes asked for during the 0.6.0 deployment and the
fixes of the thirteenth red-team campaign (RED-TEAM-2026-13.md): one serving
cost, one wallet figure, and wording.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, block timestamps strictly after their parent's from
block 5,950, and the one-day maturity from block 7,000.

## What changes

| | 0.6.0 | 0.6.1 |
|---|---|---|
| Closing a channel while the other side is offline | A "Close now" button that could only be refused, and an offer to close without the peer below it | Two choices side by side, each with its wait: wait for it to reconnect and close together (the share is back after one confirmation, about two minutes), or close alone now (the channel's safety delay, 1,440 blocks — about two days — on the test network) |
| A channel still closing while a new one is open with the same person | Out of sight: the contact's panel showed only the open channel | The panel of either one names the other with its state and a "Show" button; "All my channels" unfolds whenever a channel is not the one its contact's panel shows |
| A close alone waiting out its delay | A full "Closing in progress" panel under a warning heading | One quiet card that counts down: "Your share comes back in N blocks, about T. Nothing to do." with its progress bar; the same countdown on one line beside another channel with the same person |
| Serving a recent-tip compact block | The whole block was read and cloned before the compact-block cache was consulted, even when the cache served | The cache is consulted first: a hit never touches the whole block |
| The wallet's "maturing" figure | Counted a coinbase sitting on a one-time key that had already signed — a frozen coin that never matures | Leaves it out, as the spendable balance already did; the countdown on an immature reward no longer reads one block too few |
| Wording | Japanese called the backup code a "recovery phrase" in two places; French used the informal "you" in two closing dialogs | The Japanese term for "backup code" everywhere; the formal "you" everywhere in French |

## Who should upgrade, and when

Everyone, when convenient: the servers first if you like, then the PC and the
Mac. All versions since 0.6.0 work together.

## The servers

Same steps as for 0.6.0 (the data folder, then `monitor.sh` from the archive),
without the height check: 0.6.1 has no activation height. Nothing changes in
Caddy.

## The data folder

Nothing changes. Going back to 0.6.0 with the same folder is safe.

---

# Upgrading from 0.5.12 to 0.6.0

0.6.0 changes **one rule of the chain**: from testnet block **7,000**, a block
reward matures in 720 blocks (one day) instead of 200 (6 h 40) — the same
depth beyond which the chain is never rewritten, so no one is ever paid with
coins the chain can still take back. A reward created before block 7,000
keeps its 200 blocks. Nothing else changes for the chain, the channels or the
wallet file. Mining does not need to stop.

It is a stricter rule, a **soft fork**: every block a 0.6.0 node accepts, a
0.5.x node accepts too, and a 0.5.x node follows the chain the 0.6.0 nodes
build. The one thing that must not happen is a **miner** still on 0.5.x past
block 7,000 including a spend of a young reward: the 0.6.0 nodes refuse that
block, and the miner's work is lost. So the miners upgrade before block
7,000; everyone else when convenient. 0.6.0 also writes down the rule for a
network split longer than a day (NETWORK.md), and the explorer's text on
mining transactions says the new delay.

The testnet schedule: payment channels open since block 4,980, names since
block 5,200, block timestamps strictly after their parent's from block 5,950,
and the one-day maturity from block 7,000.

## What changes

| | 0.5.12 | 0.6.0 |
|---|---|---|
| A block reward created at or after testnet block 7,000 | Spendable after 200 blocks (6 h 40), while the chain could still rewrite its block for up to 720 | Spendable after 720 blocks (one day), once its block can no longer be undone |
| A reward created before block 7,000 | 200 blocks | 200 blocks, unchanged |
| `getinfo` | `coinbase_maturity` was the one constant | `coinbase_maturity` is the delay of a reward created at the next block; `coinbase_maturity_long` (720) and `coinbase_maturity_from` (the activation height, or null) say the rule |
| The explorer, a mining transaction | "the maturity delay of 200 blocks … a deeper reorganization can undo such a payment" | "one day (720 blocks) — the same depth beyond which this chain is never rewritten", and on the test network the note on rewards created before block 7,000 |
| A split of the network longer than a day | The trade-off was stated; what to do was not | NETWORK.md: the half with less cumulative work follows the other; nothing is done within the first day |

## Who should upgrade, and when

**Miners first, before block 7,000.** Everyone else when convenient: a 0.5.x
node keeps following the chain. If you run a server that mines (France,
Singapore, the Raspberry), it is a miner.

## The servers

Same checks as for 0.5.12 (the data folder, then `monitor.sh` from the
archive). Before restarting, read the current height — it must be well below
7,000, and the restart must be done before it:

```bash
sudo curl -s -X POST http://127.0.0.1:21080/rpc -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getinfo","params":{}}' | grep -oE '"height":[0-9]+'
```

Nothing changes in Caddy.

## The data folder

Nothing changes. Going back to 0.5.12 with the same folder is safe before
block 7,000; after it, a 0.5.12 miner may mine a block the network refuses.

---

# Upgrading from 0.5.11 to 0.5.12

0.5.12 changes no rule of block validity and nothing in a channel's
messages: a 0.5.11 node and a 0.5.12 node accept the same blocks and keep
the same channels. Mining does not need to stop. It brings the fixes of the
eleventh red-team campaign (RED-TEAM-2026-11.md): a serving amplifier that
could slow a node, look-alike names in the contact and send books, two weak
steps in the update guide, and a few smaller hardenings. If you never
installed 0.5.11, 0.5.12 contains it: follow this section, and the 0.5.11
section below for what else changed since 0.5.10.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, and block timestamps strictly after their parent's
from block 5,950.

## What changes

| | 0.5.11 | 0.5.12 |
|---|---|---|
| Serving a compact block (how a new tip travels) | Exempt from the node-wide serving budget, and rebuilt under the node's lock on every request, for any block id: a peer rotating old ids kept the node rebuilding, with no aggregate cap | Exempt only within six blocks of the tip; an older id is still served as a compact block but charged to the node-wide budget like any bulk read; recent builds are kept and reused |
| A contact or a send-book name made to look like another | Look-alike scripts (Cyrillic, Greek, fullwidth) were refused, but not the letter ligatures the name rule folds: "rnodern" could sit beside "modern", "vvallet" beside "wallet" | Refused, and warned about, by the same letter reads as the on-chain name rule (`rn`→`m`, `vv`→`w`, `cl`→`d`, `i`→`l`); digits are not folded, so numbered names still coexist |
| JOIN.md, confirming the signing key | Against `README.md` and `SIGNING.md`, which ship with the archive | Against the copy published away from GitHub: the one check a repository takeover cannot defeat |
| JOIN.md, the first-launch warnings | "Run anyway" / "Open Anyway" / `xattr` shown unconditionally | Only once the verification in step 2 has passed |
| `node.key` on first start | Written to a temporary file at the umask (0644), restricted after | Created already private (0600) |
| `monitor.sh` and a node that refuses to start | Restarted every cycle: a permanent loop on a foreign or hard-linked data folder | Stops after three failed starts and calls for a human, naming the likely cause (`Q21_FAIL_CAP`) |
| The archive after a reorganization undid a close | Forgot what the close paid us, kept whether an unlocked addition had happened | Forgets both; a reclassified close reads the addition from the new chain |
| The channel-open preview's second fee line | "At most, if a change too small to keep cannot be avoided" | "Most it could be, if a tiny leftover can't be returned" |

## Who should upgrade, and when

Everyone, when convenient; the entry points first, for the serving budget.
Nothing in a channel depends on both sides running 0.5.12.

## The servers

The same check as before 0.5.11, in case a backup or another account left
something in the data folder since. These two must print nothing (the second
says "No such file or directory" on a server without an onion service; that is
fine):

```bash
sudo find /opt/q21/data /opt/q21/data/channels -maxdepth 1 \( ! -user q21 ! -user root -o -type f -links +1 \) -print
```

```bash
sudo find /opt/q21/data/tor -maxdepth 4 \( ! -user q21 ! -user root -o -type f -links +1 \) -print
```

Then install `monitor.sh` again from the 0.5.12 archive, as in SERVER.md
("Getting notified without watching"): it is the copy that stops restarting
a node that will not start.

```bash
sudo install -o root -g root -m 0755 ~/server/monitor.sh /opt/q21/monitor.sh
```

Nothing changes in Caddy.

## The data folder

Nothing changes. Going back to 0.5.11 with the same folder is safe.

---

# Upgrading from 0.5.10 to 0.5.11

0.5.11 changes no rule of block validity and nothing in a channel's
messages: a 0.5.10 node and a 0.5.11 node accept the same blocks and keep
the same channels. Mining does not need to stop. It brings the fixes of the
tenth red-team campaign (RED-TEAM-2026-10.md), and the two points 0.5.10
left open: an addition to a channel undone by a deep reorganization (C1),
and a channel whose funding can never come back (C7).

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, and block timestamps strictly after their parent's
from block 5,950.

## What changes

| | 0.5.10 | 0.5.11 |
|---|---|---|
| A side branch made of blocks far easier than ours | Stored after its shape and its work only, on disk for good: a branch forking deep below the tip, its difficulty walked down, let a peer store four megabytes for a 2,500th of a block's work, as often as it liked | Refused without blame while it trails, when a block's work is under a sixteenth of the block its branch forks from; written to disk only within six blocks of the tip's work; bodies in memory under their own 64 MiB; a branch proven heavier is written as it comes again |
| A side body evicted from memory | Stayed known, never asked for again: the node waited for a restart to follow a heavier branch | Forgotten, asked for again |
| Rolling finality on a node run in short sessions | Bound only after one uninterrupted hour in one run: a wallet opened forty minutes a day never bound | The seconds held add up across runs (`finality.dat`: `catching-up <seconds>`) |
| Rolling finality on a node back after more than a day | Bound at once from its record, measured from the old tip it came back with: a first peer extending that tip could lock it out of the real chain for good | Holds a recent tip for an hour again in this run before binding; follows the most work meanwhile |
| A contact added by its name | Bound to whoever held the name at that moment, its name shown for good even after a reorganization gave it to someone else | Added once the name is six blocks deep (one on regtest); the name is shown only while it still belongs to the contact |
| An addition to a channel (a splice) | Locked at the funding depth, six blocks on testnet, where a reorganization costs no surcharge | Locked six blocks later, twelve on testnet (regtest: the funding depth); the old funding stays watched until the new one is buried past any reorganization, a revoked state on it punished; the adder holds its coins again and announces the addition again if a reorganization takes it away |
| An addition whose added coin was spent elsewhere | Waited for good, payments and closes refused | Said so after the funding depth; the page offers to close without the other side, which is safe then |
| A channel whose funding left the chain and a coin of which was spent elsewhere | Held for good, counted among the contact's channels | Given up once that spend is buried past any reorganization, on both sides; archived as "given up" |
| A restart after a reorganization | Scanned from the funding's height: a revoked state mined below it went unpunished | Scanned from the deepest reorganization below it |
| A share of a forced close too small for a claim the pools relay | Claimed again at every block, the channel closing for good | Left on chain as dust, the channel settled |
| Public explorer | Each input's coin read a whole block, under the node's lock, charged one call; a search by amount read two thousand blocks in one hold; a 32 MB answer cost a pause | Each block read once per answer, at most 32 MB and 400 blocks, charged by size, a whole block read too; what exceeds a client's bucket is owed, and a client that owes is tracked longest; searches read block by block; an answer past a megabyte needs one of two turns for those that read much, taken before the read that would carry it past, or it stops there; calls that read no block (`getinfo`, a header) never wait; the page says when a list is cut |
| `getbalance` | Coins already spent by a pending send of ours, and coins held for a channel, still counted | `spendable` is what a send can spend now (the change of our own pending sends included); `committed` gives what is set aside |
| `getmining` | Blocks that lost their race counted in the blocks found and the earnings | Left out; `blocks_lost_to_reorganizations` says how many |
| `preparesend` | A change below the dust floor shown as change | Counted in the fee, as the send pays it |
| `getemission.permille_of_cap` | A hundred times too high, saturated past a tenth of the supply | Thousandths of the cap |
| The data folder | Created readable by every account; one owned by another account used after a warning | Created 0700, tightened at every start with `wallet.dat`; one owned by another account (not root), or holding a file of another account or a file with a second name, is refused before anything is opened in it |
| Windows programs | Their static imports looked for in their own folder first | From `System32` only |
| `tools/monitor.sh` | Copied from the repository; no disk check | Travels in the Linux archives (`server/`), with the server guides, covered by the signature; warns when the data disk is nearly full |
| The wallet page's block pace | The mean of the last 30 blocks | The mean of the last 10 |
| `channelarchive` | "Came back" was the last balance before any fee, and an addition by the other side read as a payment | `put_in` (our opening and our additions) and `came_back` (what reached the wallet on chain, fees taken; null after a penalty, or for a channel closed before 0.5.11) |
| A cooperative close proposed by a side whose share, the 0.0002 fee paid, would be dust | Its whole share went to the fee | Refused when the other side can close it |
| A close without the other side | The page showed the closing transaction's fee only | Also the 0.0002 fee of bringing each share to its wallet |
| An opening or an addition | A change below the dust floor went silently to the fee (up to 0.00059999), with no `max_fee` | Another coin is taken when one can be; `max_fee` accepted, refused below `open_fee_at_most`, which the page passes |
| A channel closing, forcing, or in the middle of an addition, whose funding a reorganization took away and a coin of which was spent elsewhere | Held for good | Given up too, as an open one is (C7) |
| `nameregister` | `fee` was the registration's only | `fee` = `funding_fee` + `registration_fee` |
| `channelarchive` after a restart | An addition confirmed but not yet locked when the channel was closed alone was dropped | Kept: what the closing transaction spent says whether it happened |
| `getsupply.spendable` | Counted the genesis coin, which no key spends | Leaves it out; `genesis_unspendable` gives it |
| The explorer's search, `1.000,5` | 1.0005 | 1000.5; a badly grouped number (`1.5,000`, `12,34,5`) is no amount |
| A Tor wallet whose entry points' onions do not answer | Two onion services answering first kept it away from every entry point | An entry point is always reached, by its clear address if need be; once its onion answers, the onion link is kept and the clear one closed |
| What peers have a node read to serve them | Each peer's budget alone: 24 seats together, about 96 MB a second | A node-wide budget too, 128 MiB then 32 MiB a second, waited for before a request of whole blocks and never cutting one short; compact blocks, how new blocks travel, are not held by it |
| Windows | Libraries loaded by name were looked for in the program's folder first | In `System32` only |

## Who should upgrade, and when

Everyone, when convenient. The public explorer and the entry points first,
for the side branches and the explorer's reads; wallets with channels next.
A peer still on 0.5.10 locks an addition at the funding depth: the longer
lock protects a channel only once both sides run 0.5.11.

## The servers

Before restarting on 0.5.11, check that nothing in the data folder belongs
to another account, and no file with a second name (a hard link, as a
`cp -al` backup anywhere on the same disk leaves): 0.5.11 refuses to start on
such a folder, and the service would restart in a loop. These two must print
nothing:

```bash
sudo find /opt/q21/data /opt/q21/data/channels -maxdepth 1 \( ! -user q21 ! -user root -o -type f -links +1 \) -print
```

```bash
sudo find /opt/q21/data/tor -maxdepth 4 \( ! -user q21 ! -user root -o -type f -links +1 \) -print
```

The second one says "No such file or directory" on a server without an
onion service: that is fine.

Then, once the 0.5.11 archive is downloaded, verified and extracted as in
SERVER.md (step "Then, and only then"), install `monitor.sh` again, this
time from that archive, and give it the data folder (SERVER.md, "Getting
notified without watching"):

```bash
sudo install -o root -g root -m 0755 ~/server/monitor.sh /opt/q21/monitor.sh
```

```bash
printf '\nQ21_DATADIR=/opt/q21/data\nQ21_MIN_FREE_MB=2048\n' | sudo tee -a /etc/q21/monitor.env > /dev/null
```

Nothing changes in Caddy.

## The data folder

`finality.dat` may now read `catching-up <seconds>`: going back to 0.5.10
with the same folder binds rolling finality at once, the safe side. A
channel archived as given up reads as closed in an unknown way under
0.5.10. Nothing else changes.

---

# Upgrading from 0.5.9 to 0.5.10

0.5.10 changes no rule of the chain and nothing in a channel's protocol: a
0.5.9 node and a 0.5.10 node accept the same blocks and keep the same
channels. Mining does not need to stop. It brings the fixes of the ninth
red-team campaign (RED-TEAM-2026-9.md), and a closed channel no longer
counts toward the limit of eight per contact.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, and block timestamps strictly after their parent's
from block 5,950.

## What changes

| | 0.5.9 | 0.5.10 |
|---|---|---|
| A channel's journal after a power cut | Zeros left at its end made the channel neither loaded nor watched again (`ALERT … this channel is not loaded`) | Read as an unfinished last write: the channel loads and is watched |
| A closed channel | Counted toward the eight per contact until buried, about a day: "too many channels with this peer" | No longer counts once its close is confirmed; at most 32 closed channels per contact are watched at once, beyond which the page says to open a new one tomorrow |
| A channel's funding taken off the chain by a reorganization | The channel kept paying, backed by nothing | It pays, signs and closes nothing until its funding is buried again to the agreed depth; its funder holds the coins and announces the funding again; a payment sent meanwhile goes through then |
| Confirmations asked for at an opening | Any number up to 65,535 (three months) | At most the longest delay; a contact asking for more is refused |
| Public explorer | Six addresses asking for a large block in a loop made the node exceed its memory and be stopped; five addresses emptied the search budget; `getpeers` listed every seat without its address | At most four answers built at once, none larger than 4 MB; a large answer counts for its size; with an index, an unknown transaction or an identifier's beginning costs no search; the search net is twenty visitors' worth; `getpeers` gives counts only; a block off the main chain shows no confirmation |
| Onion names, inside the node | Filed under a 28-bit stand-in: a name alike in those bits, made in minutes, took an entry point's place | Filed under a 64-bit stand-in, each name a source of its own |
| A Tor of another account, on Linux | Taken for Tor if it listened on every address instead of 127.0.0.1, checked once at startup | Refused whatever address it listens on, IPv4 or IPv6, and checked at every connection: a port taken later sends nothing anywhere |
| `onions.dat` | Who wrote each name was lost at each restart: one source regained its eighth of the book | A fifth field keeps the source |
| An IPv4 address "proven" | By any TCP connection, and forgotten at each restart | By a completed Q21 handshake, and kept |
| A wallet page left open after the wallet stopped | Kept calling its port, whatever listened there next | Says "The wallet has stopped" and asks nothing more |
| The network's height | One peer announcing a trillion was believed | A height a peer does not back with headers within two minutes counts for ours |
| The "clock late" warning | Two connections calling in were enough | Only from peers this node dialed, once per address group |
| A fast-sync adoption | Wrote every header it was sent, past the tip too | Writes only the path to the tip |
| `tools/verify-release.sh` | — | Also checks the local sizes of a zip entry and refuses a name that is not printable ASCII |

## Who should upgrade, and when

Everyone, when convenient. Wallets with channels first, for the power cut
and the closed channels; the public explorer, for its memory. A server
updates from the signed release only (SERVER.md); the guides now check the
signed comment by script as well as by eye. Nothing changes in Caddy.

## The data folder

Unchanged, except `onions.dat`, which gains a fifth field: the source that
wrote each name. Going back to 0.5.9 with the same folder loses nothing:
0.5.9 reads the first four fields and ignores the fifth.

---

# Upgrading from 0.5.8 to 0.5.9

0.5.9 changes no rule of the chain and nothing in a channel's protocol: a
0.5.8 node and a 0.5.9 node accept the same blocks and keep the same
channels. Mining does not need to stop. It brings the wallet that can be
called without setting anything, and the fixes of the eighth red-team
campaign (RED-TEAM-2026-8.md).

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, and block timestamps strictly after their parent's
from block 5,950.

## What changes

| | 0.5.8 | 0.5.9 |
|---|---|---|
| Tor in the wallet | Off until switched on | On by itself when you never chose and the computer has a Tor the wallet can start (the one in the archive, or a `tor` program installed): the wallet becomes reachable **through Tor only**, and a contact who finds you in the directory can call you. A choice you made, "off" included, is kept. `q21 node` is unchanged (TOR.md) |
| A hidden node just started, or just awake | Waited for two failed checks before starting its Tor again | Starts it again at once, once, when its onion address does not answer yet; never while Tor is still starting; when the address keeps not answering, restarts spaced 30 minutes, then 1, 2 and 4 hours |
| Calling a contact | "Does not answer" after one try | Tries again for five minutes, with a countdown; the Network and Private channel pages say plainly whether you, and the contact, can be called |
| A channel peer claiming that your copy is older | A node with the latest state could be led to close by itself | It never closes by itself: it warns, and you close from the page once you confirm your wallet was not restored from a backup |
| Checking a contact's words aloud | "The words match" was taken whatever the words shown | Taken only for the words on screen; if they changed, read the new ones first |
| A splice after a restart | Its coins held, and it was sent again, even once it could no longer confirm | Only while it can still confirm |
| Entry points, peers | A few address groups could keep every seat | Protection shared out per address group; a crowded group gives up a seat first; a group that hangs up and calls again within the minute loses the newcomer's grace |
| Address book | Any caller could fill it | A caller writes at most 128 new addresses per connection, an address group 512 an hour; an onion address that answered is never pushed out, and one source holds at most an eighth of the onion book |
| Wallet page and explorer port | Another program could take the port between its choice and its use | Held from its choice until the page serves it; the launcher checks that the wallet itself answers |
| Bundled Tor | Its SOCKS port chosen by Q21, and kept when Tor stopped | Chosen by Tor itself and read from its log; when Tor stops or restarts, no connection goes anywhere until it runs again. On Linux, a Tor on 9050 or 9150 is used only when it runs under your account or the system's |
| After a reorganization | The blocks of the new branch could be missing from the index log | Every block of the new branch is written there |
| `tools/verify-release.sh` | Read archives as `tar` and `unzip` do | Also reads every archive header itself, and refuses an archive two readers would read differently, or a hash file naming a file twice |
| Public explorer behind Caddy | At most 48 connections to the node | No cap on connections; each answer buffered by Caddy (`response_buffers 4MB`), an answer not delivered in 30 seconds dropped, Caddy's memory capped |

## Who should upgrade, and when

Everyone, when convenient: wallets for Tor and calls, entry points first, for
the limits on peers and addresses. A server updates from the signed release
only (SERVER.md).

A public explorer behind Caddy also updates its Caddyfile
(PUBLIC-EXPLORER.md, step 4.2): **delete** the three lines `transport http {`,
`max_conns_per_host 48` and `}` that 0.5.8 added, add `response_buffers 4MB`
under `request_buffers 1MB`, change `write 60s` to `write 30s`, and add the
`memory.conf` file of step 4.1. Then check and apply it as in step 4.3.

## The data folder

Unchanged, except `settings.txt`: a wallet that never chose gets `tor=yes`
and `reachable=onion` there at its first start with a Tor, and **reachable**
turned on while Tor is on is written `onion` too. `onions.dat` gains a
fourth field, `1` for a name that answered. Going back to
0.5.8 with the same folder loses nothing: 0.5.8 keeps Tor on and reads
`reachable=onion` as not reachable.

---

# Upgrading from 0.5.6 to 0.5.8

0.5.7 was never published: 0.5.8 holds its changes and more. 0.5.8 changes
no rule of the chain and nothing in a channel's protocol: a 0.5.6 node and a
0.5.8 node accept the same blocks and keep the same channels. Mining does
not need to stop. It is a security release: the fixes of the sixth and
seventh red-team campaigns (RED-TEAM-2026-6.md, RED-TEAM-2026-7.md).

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, and block timestamps strictly after their parent's
from block 5,950.

## What changes

| | 0.5.6 | 0.5.8 |
|---|---|---|
| A channel peer's unproven claim that your copy is older | Froze the channel | Held two minutes; closing alone then asks whether this wallet was restored from a backup |
| A coin of another scheme paid to one of your key hashes | Counted in the balance, chosen for a send | Ignored: no key of the wallet can spend it. The explorer and the activity ignore it too |
| A wallet on another signature than the default | Could open channels whose closes it could not spend | Opens, accepts and adds to none; its older channels close alone, to the identity address |
| One-time keys after a backup | Could be derived again | Recognized in the chain and never used twice |
| My contacts | Look-alike names refused through a short table | Read through Unicode's data and the letters fonts draw alike; three accents kept, emoji kept whole |
| Public explorer | Batches of ten | Every call counted: 120 at once then 20 a second per visitor, 600 a second in all; an IPv6 visitor counted by its `/48`; the page waits and tries again when told to slow down |
| Release | One folder for all platforms | One folder per platform; a hash file names only its own platform's files |
| Calling a contact (Private channel → Connect) | "Calling this contact…" for ever when it did not answer; press again after a search | The page follows the call: connected, does not answer, or cannot be found, and calls by itself once the address is found |
| A hidden node after the computer slept | Its Tor could stay unreachable for hours | Its own onion address is checked every twenty minutes; Tor is started again after a sleep of twenty minutes or more, or when the address does not answer |
| Opening a channel | A sentence while the funding waited | The funding's confirmations shown block by block, one cell each, as a closing |
| Entry points, peers | The most recent connection evicted for a newcomer, whoever it was | A connection that never completed its handshake goes first, then the arrival's own address group; a newcomer is spared its first minute; Tor peers are never evicted for a connection in the clear; an address group arrives at most six times a minute; a frame budget per connection |
| Public explorer | 64 requests at once, from anyone | A visitor holds at most 8 requests waiting for their body, all visitors 21 |
| A channel peer claiming, without proof, that your copy is older | Could start its two minutes again and again | The two minutes run from its first claim; a close alone you confirm always goes through |

## Who should upgrade, and when

Everyone, when convenient: wallets for the fixes above, entry points and
public explorers first, for the limits on peers and requests. A server
updates from the signed release only (SERVER.md).

A public explorer behind Caddy also takes the two new lines of its Caddyfile
(`request_buffers 1MB` and `max_conns_per_host 48`, PUBLIC-EXPLORER.md), and
an entry point with an onion service the four Tor defense lines of TOR.md,
section 4.1.

## The data folder

Unchanged. Going back to 0.5.6 with the same folder loses nothing.

---

# Upgrading from 0.5.5 to 0.5.6

0.5.6 changes no rule of the chain and nothing in a channel: a 0.5.5 node
and a 0.5.6 node accept the same blocks and keep the same channels. Mining
does not need to stop. It is a release of the wallet page.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200, and block timestamps strictly after their parent's
from block 5,950.

## What changes

| | 0.5.5 | 0.5.6 |
|---|---|---|
| Addresses you send to | Typed or pasted each time | **My contacts**, on the Send page: an address kept under a name and a note, checked before it is kept (checksum and network), chosen in one click above the address field, named in the payment's recap. Sealed in the wallet file, like the channel contacts (WALLET.md, "My contacts") |
| Channel contacts card | "My contacts" | "My verified contacts", so the two books are not confused |
| The page's words | Protocol words on several pages | Plain words on every page but the balance: the Network page shows Tor first, the Mine page the time of the last block and the pace of the chain, a refused payment is explained before the node's own words |
| Channel table and archives | The amounts with the opener's close reserve | What can really be sent, as on the panel; the archives as the amount was typed |
| `getmining` | — | `tip_time`, and `mean_block_seconds` over the last 30 blocks (10 since 0.5.11) |
| `addressbooklist`, `addressbookadd`, `addressbookupdate`, `addressbookremove` | — | My contacts, over RPC (`name`, `address`, `note`) |

## Who should upgrade, and when

Wallets, when convenient. Entry points and explorers serve no wallet page to
anyone but their owner: their update is optional.

## The data folder

My contacts are written as one more line of `wallet.dat`. An older release
ignores that line, and drops it the next time it writes the wallet: go back
to 0.5.5 with that folder and My contacts are lost, nothing else.

---

# Upgrading from 0.5.4 to 0.5.5

0.5.5 brings the strict block time forward on the testnet: from **block
5,950** rather than 7,600, a block's timestamp must be strictly later than
its parent's. The miners stopped at block 5,814 so that every node could
take 0.5.5 first. A 0.5.4 node accepts every block a 0.5.5 node accepts and
keeps following the chain; a miner still on 0.5.4 between blocks 5,950 and
7,600 may produce blocks the others refuse. **Every node that mines must
run 0.5.5 before block 5,950**; run it everywhere, servers included.

It also lets either side of a payment channel add coins to it, and lets the
side holding the latest state prove that the other runs an older copy.

The rest of the testnet schedule is unchanged: payment channels open since
block 4,980, names since block 5,200.

## What changes

| | 0.5.4 | 0.5.5 |
|---|---|---|
| Block timestamps | Strictly after the parent's from block 7,600 | From block 5,950 |
| A channel's capacity | Fixed at the opening | **Add Q21**: either side adds coins to the same channel, through one transaction that spends the funding output and pays a larger one to the same two keys. Payments pause until it is buried to the funding depth, then resume (WALLET.md, "Adding Q21 to a channel") |
| An older copy of a channel | Recognized by the counters the peer reports, and refused for good on its word | The peer proves it, with our own revocation secret of the latest state the copy holds: then refused for good. A claim without proof holds the copy back only while the peer keeps making it |
| Sending from the side that opened a channel | The page showed its whole balance; sending all of it was refused (`BadBalances`) | It keeps the highest-tier fee of a close without the other side (0.00002538 Q21 on testnet), which comes back at a close agreed by both. The page adds it on top of the amount typed at the opening, so that this amount is what can be sent; `channelinfo` gives `sendable` and `close_reserve`, `getinfo` the reserve in `channel_terms` |
| User agent | `+chanv3` | `+chanv3+splice1`: splices and proofs go only to a peer that announces it |
| `channelsplice` | — | Adds coins of the wallet to an open channel (`channel_id`, `amount` in units). `channelinfo` shows a splice in progress, `channelhistory` the coins added |

## Who should upgrade, and when

Everyone, before block 5,950: entry points, explorers, servers, wallets.
Mining nodes first. The two sides of a channel both need 0.5.5 to add coins
to it; the wallet page offers it only then.

## How to check a node

```bash
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getinfo","params":{}}' \
  http://127.0.0.1:21080/rpc | grep -o '"block_time_rule":{[^}]*}'
```

A 0.5.5 node answers with `"activation_height":5950`; a 0.5.4 node with
7600.

## The data folder

Nothing changes in it until coins are added to a channel. A channel that took
an addition writes records a 0.5.4 node cannot read: once a channel has
taken one, do not go back to 0.5.4 with that data folder.

---

# Upgrading from 0.5.3 to 0.5.4

0.5.4 schedules one new rule of the chain on the testnet: from **block
7,600**, a block's timestamp must be strictly later than its parent's. It is
a stricter rule (a soft fork): an older node keeps following the chain, but
a miner still on an older release may produce blocks every 0.5.4 node
refuses. **Every node that mines must run 0.5.4 before block 7,600**; run it
everywhere, servers included.

The rest of the testnet schedule is unchanged: payment channels open since
block 4,980, names since block 5,200.

## What changes

| | 0.5.3 | 0.5.4 |
|---|---|---|
| Block timestamps | After the median of the eleven blocks before: a minority miner could date its blocks back and slow the chain (a third of the hashrate: more than eighteen minutes per block) | From block 7,600, also strictly after the parent's: the same miner keeps the chain within about a tenth of two minutes. The node's own blocks follow the rule even when its clock lags behind the tip |
| A new node | A peer alone with a new node for its first hour could bind it to a chain of its own | The release carries anchors, blocks of the real chain: no chain without them can pass their heights, and finality never binds below the last one |
| `getinfo` | — | `block_time_rule`: the activation height, whether the next block is under the rule, and the last anchored height |
| Peers | — | A block refused only by the new rule costs the peer that relayed it nothing: it may still run 0.5.3 |
| Private channel | The opening explained twice; an unreachable other side read "peer is not connected" next to a Pay button | Explained once; an unreachable other side is said plainly, with a **Connect again** button and no Pay button until it is back |

## Who should upgrade, and when

Everyone, before block 7,600: entry points, explorers, servers, wallets.
Mining nodes first. A node that never mines and stays on 0.5.3 keeps
following the chain, but should upgrade too.

## How to check a node

```bash
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getinfo","params":{}}' \
  http://127.0.0.1:21080/rpc | grep -o '"block_time_rule":{[^}]*}'
```

A 0.5.4 node answers with `"activation_height":7600`; a 0.5.3 node prints
nothing.

## The data folder

Nothing changes in it. Going back to 0.5.3 is possible before block 7,600;
after it, a 0.5.3 node that mines may build blocks the others refuse.

---

# Upgrading from 0.5.1 or 0.5.2 to 0.5.3

0.5.3 changes no rule of the chain and no message of the protocol: a 0.5.3
node agrees with 0.5.1 and 0.5.2 nodes on every block, and keeps its payment
channels with them. It reworks the wallet's channel tab and makes the funds in
a channel, and every fee, safer.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200.

## What changes

| | 0.5.2 | 0.5.3 |
|---|---|---|
| The channel tab | Called **Links**: contact cards, then forms and tables below | Called **Private channel**. Your names on top (up to three, an empty place offers to take one), the three steps, then your contacts on the left and, on the right, the channel with the one you choose: what you can send, what they can send you, what is in the channel, Pay, the payments made in it, Close |
| Archives | The links closed since the wallet was opened, gone at the next start | Every closed channel, kept for good: when it closed, with whom, what you put in, what you paid or received, what came back. Folded behind an arrow, sorted by month and year |
| A data folder restored from an older copy | A channel in it could broadcast a state it had already revoked, and lose the whole channel to the other side | The older copy is recognized when the two sides reconnect. It refuses to pay or to close, and says why; the other side, which holds the latest state, closes the channel once a second connection confirms it, and the restored side gets its latest balance back |
| Close without the other side | The lowest fee: in a busy network the close could wait for days, and it cannot be bumped | The highest fee tier, so that it gets through, shown in the confirmation before you decide |
| The other side's delay | An acceptor took any delay the funder proposed within the network's range | An acceptor takes no less than its own default: the delay is how long it may stay offline and still answer an old state |
| Fees | Estimated from the median of the waiting transactions, which a few large ones could inflate | Estimated from what the next block takes, and capped. Registering a name, gathering small coins and bringing back what sits on your identity address show their fee first; the fee you confirm is the most the node may take, change too small to keep included |
| The backup code | Shown as one long line; the check asked for the whole code | Shown in numbered groups of four; the check asks for three groups. **Info → Check my backup** says whether the code on your sheet restores this wallet, and where a single slip is |
| A wallet restored from its backup code alone | Funds a channel close paid to the channel's key stayed there | Claimed back to the balance automatically |
| A late clock | Blocks refused in silence | A banner says this computer's clock seems late, with the gap observed |

## Who should upgrade, and when

Anyone with a wallet, and both sides of a channel: the protection against an
older copy works best when both run 0.5.3. A node that only runs as a server
(entry point, explorer) gains little and can stay on 0.5.1 or 0.5.2.

## The data folder

0.5.3 writes a few small files beside each channel's journal in the
`channels` folder: the date and height it closed at, how it ended, its
payments, and the identity of the person it is with. They are only read for
the page; the channel's funds never depend on them. A channel accepted under
0.5.3 uses a key from a new range, so that a wallet restored from its backup
code finds it again. Going back to 0.5.2 is possible, but close the channels
opened toward you under 0.5.3 first.

---

# Upgrading from 0.5.1 to 0.5.2

0.5.2 changes the wallet page only: no rule of the chain, no message of the
protocol, nothing in the data folder. A 0.5.1 node and a 0.5.2 node agree on
every block and talk to each other as before.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200.

## What changes

| | 0.5.1 | 0.5.2 |
|---|---|---|
| The Channels tab | Called Channels; forms side by side, with the contacts as a table | Called **Links**, in three steps: find someone by their name, check together with words read aloud, pay. Each contact is a card with its one next step: connect, check with words, create a quick link, pay |
| Finding someone | A name typed in the "add a contact" form, without seeing first who it belongs to | A search box: the name is looked up on the chain first, then added in one click. Your own names are shown with a copy button, to give them to others |
| Closed links | Stayed in the list with the open ones | Move to a folded **Archives** section once their funds are back. A link whose penalty is not yet confirmed stays in the list until it is |
| Verification words | A second verification on the same connection showed nothing; the words were at the top of a page often scrolled away | Every verification shows, the second one too. The words sit in a panel that stays in view, on every tab; "Later" puts it aside without concluding anything |
| Activity: change | On a payment, the change coming back read as money received (`+ 9.62` after a name registration) | The change is grey, labelled "change back", under Received. Sent is what really left the wallet, fees included |
| Activity: reference | The hash broken over a dozen lines | Its beginning and end on one line; the whole hash in the tooltip and in the copy button |

## Who should upgrade, and when

Anyone who uses the wallet page, whenever convenient. A node that only runs
as a server (entry point, explorer) gains nothing and can stay on 0.5.1.

---

# Upgrading from 0.5.0 to 0.5.1

0.5.1 changes no rule of the chain and no message of the protocol: a 0.5.0
node and a 0.5.1 node agree on every block and talk to each other as before.
It hardens what a stranger could do to a node, how a new node finds the real
chain, and how a release reaches you.

The testnet schedule is unchanged: payment channels open since block 4,980,
names since block 5,200.

## What changes

| | 0.5.0 | 0.5.1 |
|---|---|---|
| Ping | Answered at once, always, even before the handshake, past the reply queue's cap: one connection sending pings and reading slowly took a node's memory from a few megabytes to gigabytes | Answered only after the handshake, eight at once then one per second, as an ordinary reply |
| Inbound slots | Full meant full: whoever held the 24 inbound slots kept them, and newcomers were refused | A full node lets its most recent inbound peer go to make room. The four peers that most recently brought a block or a transaction the node kept, and the eight connected longest, are never chosen. Connections through Tor, which all arrive from `127.0.0.1`, hold at most 12 of the 24 slots |
| A new node's first hour | Rolling finality (720 blocks) bound a node from its first block: a first peer handing it a cheap chain of its own could lock it there for good | A new node follows the chain with the most work until its tip has been recent for an hour; then finality binds it for good, recorded in `finality.dat`. While it catches up, a block forking that deep is taken only from a peer it dialed itself, a limited number from each. See NETWORK.md, "A new node's first hour" |
| Penalties | A block refused for the node's own state — its finality, its undo window, its clock, its pruned history — cost the sender half its score: honest peers were banned | Such refusals cost nothing |
| Serving blocks | Each request bounded, not their rate | Every peer has a budget across requests: 32 MiB at once, then 4 MiB per second. A request beyond it waits, it is not dropped |
| Public explorer | `getpeers` listed every peer's address | With `--rpc-public`, `getpeers` gives `null` for the address and the channel identities |
| Counters | — | `getinfo` → `network_stats` gives `inbound_evicted`, `getdata_throttled` and `deep_forks_ignored` |
| Releases | Signed by a key kept in GitHub | Signed offline; a release is created as a draft and made public only once `tools/verify-release.sh` has checked it: signature, every archive, the program inside each, every other file against the tagged commit, and the independent attestations required (`attestations/threshold`). You can run the same script at home. See SIGNING.md |
| Service files | No memory or task ceiling | The examples in SERVER.md, NETWORK.md and HARDENING.md set `MemoryHigh=1536M`, `MemoryMax=2G`, `TasksMax=512`, `LimitNOFILE=4096` |

## Who should upgrade, and when

Everyone, in any order: entry points and public explorers first, since they
are the ones strangers reach. Nothing breaks while some nodes still run
0.5.0.

## The data folder

0.5.1 writes one small file, `finality.dat`, with one word: `bound` or
`catching-up`. A data folder that already followed the chain — more than 720
blocks — is `bound` at the first start of 0.5.1, so an existing node keeps
its finality exactly as before. A new folder starts `catching-up` and becomes
`bound` after its first hour at a recent tip. Going back to 0.5.0 ignores the
file.

## For operators: the service file

On a server started by systemd, add the ceilings to the existing service
without editing it:

```bash
sudo mkdir -p /etc/systemd/system/q21.service.d
sudo tee /etc/systemd/system/q21.service.d/limits.conf > /dev/null <<'EOF'
[Service]
MemoryHigh=1536M
MemoryMax=2G
TasksMax=512
LimitNOFILE=4096
EOF
sudo systemctl daemon-reload
systemctl show q21 -p MemoryMax -p TasksMax
```

→ `MemoryMax=2147483648` and `TasksMax=512`. They apply at the next restart
of the service. See SERVER.md, "Memory and thread ceilings".

# Upgrading from 0.4.12 to 0.5.0

0.5.0 gives wallets names, a contact book and a way to know who is on the
other end of a channel. Names are a rule of the chain: on testnet they open
at **block 5,200**. Payment channels stay as they are, open since
block 4,980.

## What changes

| | 0.4.12 | 0.5.0 |
|---|---|---|
| Names | — | A wallet registers up to three names, 3 to 30 characters from `a`–`z`, `0`–`9` and `-`. Each costs 0.5 Q21, **destroyed**: the price sits in an output no key can ever spend, and no miner collects it. A name belongs for good to the identity key derived from the recovery phrase: restoring the phrase restores the name. It does not expire and cannot be transferred |
| Look-alikes | — | Refused by the chain, not by a warning: two names cannot share a skeleton, where hyphens are dropped, `0`, `1`, `2`, `4`, `5`, `6`, `8`, `9` and `i` read as `o`, `l`, `z`, `a`, `s`, `b`, `b`, `g` and `l`, and `rn`, `vv`, `cl` read as `m`, `w`, `d`. `de1bu` cannot stand next to `delbu` |
| Protocol | 5 | 6. Name transactions and reach announcements go to protocol 6 peers only. A 0.4.12 peer keeps its link and everything else until the first block that carries a name |
| Contacts | — | A local book in the wallet file, sealed with it: a name of your own for each person, pinned to the identity their channel session proves |
| Verification | — | Two people read four words aloud — six for a large amount or a stranger — from the BIP 39 lists (English, French or Japanese). The words match only if no one stands between the two wallets. Opening or paying a channel toward a peer that is not a verified contact asks for a tick first. Both ends need 0.5.0 |
| Reach | — | A wallet that owns a name signs where it can be reached — its onion service — and its peers relay it, so a contact is found by name. Each peer has its own budget, and an owner is relayed at most once per ten minutes |
| Channel close | "closing" for 721 blocks | "closed · funds returned" once the closing transaction is as deep as a funding (6 confirmations on testnet). The node keeps watching it to 721 blocks, out of sight |
| Identity address | — | Not an address to pay. What sits there by mistake is spent by the next registration first, or brought back to the balance from the Channels tab (`identitysweep`) |
| RPC | — | New: `namecheck`, `namelookup`, `nameregister`, `namelist`, `channelidentity`, `contactlist`, `contactadd`, `contactremove`, `contactconnect`, `contactverify`, `verifications`, `contactconfirm`, `identitysweep`. `getpeers` gives `channel_owner`; `channellist` gives `close_txid`, `close_height` and `funding_depth`; `getsupply` gives `burned_by_names`, `spendable` and `names`; `listtransactions` marks registrations with `"purpose": "name"` |

## Who must upgrade, and when

**Every testnet node, before block 5,200** — entry points, miners, wallets,
explorers. A 0.4.12 node and a 0.5.0 node agree on every block that carries
no name, below block 5,200 and above it. They part at the first block that
carries one: a 0.4.12 node cannot read a name output, refuses that block and
stops there. Its log names no culprit: it simply ends up with no peer, and
reports itself not synced. Nothing on disk is damaged: installed over the
same folder, 0.5.0 resumes from that height.

Miners first, then everyone else, and no name registered before every node
runs 0.5.0. Mainnet schedules no name.

## The wallet file

0.5.0 adds two lines to the wallet file: `contacts=` and `name_txs=`. A
0.4.12 wallet opened by 0.5.0 starts with an empty book. Going back to 0.4.12
keeps the keys, the addresses, the balance and the names, which live on the
chain; it drops both lines when it saves the file. Back on 0.5.0, the contact
book is then empty, and the history reads the earlier payments of a name's
price as payments to the identity address.

---

# Upgrading from 0.4.11 to 0.4.12

0.4.12 changes one thing: payment channels open on testnet at **block 4,980**
instead of block 16,000. Same protocol (5), same chain, same data directory,
same wallet file. `channelstatus` (or `getinfo`, under `policy_activation`)
gives the activation height and how many blocks remain.

## Who needs it

**Every testnet node, before the first channel opens** — entry points,
miners, wallets, explorers. A 0.4.11 node and a 0.4.12 node agree on every
block that carries no policy, below block 4,980 and above it. They part at
the first block that carries one, that is at the first channel funding: a
0.4.11 node still waits for block 16,000, refuses that block, and stops
there, as a 0.4.10 node would. Nothing on disk is damaged: installed over the
same folder, 0.4.12 resumes from that height.

Upgrade every node before block 4,980, and open no channel before every node
runs 0.4.12. Miners first: a block that carries a policy is only built by a
0.4.12 miner, and only 0.4.12 nodes build on it.

---

# Upgrading from 0.4.10 to 0.4.11

> 0.4.12 moved the testnet activation to block 4,980. Wherever this section
> says 16,000, read 4,980. A 0.4.10 node can go straight to 0.4.12.

`channelstatus` (or `getinfo`, under `policy_activation`) gives the
activation height and how many blocks remain.

0.4.11 brings payment channels to **testnet**. Four things come together:

- the pay-to-policy outputs channels are built from become valid on testnet
  at a height announced in advance, **block 16,000**: a
  **hard fork**, after which a 0.4.10 node no longer follows testnet;
- channel peers talk through an **encrypted, authenticated transport**
  (ML-KEM-1024 and ML-DSA-87), not in clear;
- the wallet gets a **Channels** tab;
- channels on testnet use **terms fit for a public network**: days, not
  minutes, to answer a cheat.

Same chain until block 16,000, same data directory, same wallet file.
Mainnet does not exist yet, and nothing in this release would open
policies or channels there. Regtest keeps the rule it had in 0.4.10, open
from its first block, and its short channel terms.

## What changes

| | 0.4.10 | 0.4.11 |
|---|---|---|
| A testnet block carrying a policy output, or spending one | Malformed: refused, and the peer that sent it cut | Below block 16,000, the same. From block 16,000 on, valid when its policies are satisfied |
| A testnet payment creating or spending a policy output | Malformed | Refused by the pool until the next block is 16,000; from then on, accepted like any other |
| Payment channels on testnet | None: no channel message sent or accepted | The channel manager runs on a node started with `--rpc-wallet` (the wallet included) from its start. `channellist` and `channelinfo` answer at once; `channelopen`, `channelpay` and `channelclose` refuse, saying how many blocks remain, until the tip reaches 16,000, so that every funding confirms at block 16,000 or later. No channel message, session handshake included, leaves before then |
| How channel peers talk | Frames in clear over the P2P link, the peer named by an id it declared itself | Every frame inside a session: each side proves its ML-DSA-87 node identity over a transcript holding both ends' fresh ML-KEM-1024 keys, then records are encrypted and authenticated, with forward secrecy and rekeying. A party relaying the connection can delay or drop frames, nothing else. `channelopen` names a peer by address or by the node id its session authenticated; `getpeers` shows each peer's `channel_session` |
| Versions announced | Protocol 4; channel capability `+chan` | Protocol 5, meaning "follows the activation", and channel capability `+chanv3`, channel protocol 3 (session frames). The capability is announced alone, with no id, and only once channels are open: on testnet from the activation height on. A 0.4.10 node keeps a 0.4.11 peer and the reverse. On testnet every protocol-5 link may carry channel frames once the tip reaches the activation height, the links opened before it included, which keep their connection: a node without channels ignores the frames, and the dialer stops asking it after a few. A 0.4.10 channel node (`+chan`) is not one: its frames are refused without blame |
| Channel terms | 12-block to-self delay, 2 confirmations, everywhere | Per network. Testnet: 1,440 blocks (about two days) proposed, 720 to 2,016 accepted from a peer, 6 confirmations before a channel opens. Regtest keeps 12 blocks (6 to 2,016 accepted) and 2 confirmations. `getinfo` reports them under `channel_terms` |
| The wallet | — | A Channels tab: until channels are active it says at which block, in how many blocks and about how long; then it lists channels with the balances in plain words, opens one with a connected peer that runs channels, pays, and closes, cooperatively or without the peer. Each step is confirmed with what moves, the fees and the delay of a forced close |
| A peer still on 0.4.10 | — | Is never offered a policy transaction, which it would read as malformed. From two days (1,440 blocks) before the activation, each such peer is named in the log once per connection, and counted in `getinfo` (`policy_activation.peers_predating_activation`); `getpeers` shows every peer's `protocol_version` and `follows_activation` |
| A policy transaction from a 0.4.11 peer that is a few blocks ahead | — | Refused without any penalty, and the link stays |
| Where the activation stands | — | `channelstatus`: `network`, `activation_height`, `tip`, `active`, `blocks_remaining`, `eta_seconds` |

## Who must upgrade, and when

**Every testnet node, before block 16,000** — entry points, miners, wallets,
explorers. At two-minute blocks, 16,000 is about two weeks after the release.
The order does not matter before the activation: until block 16,000 a 0.4.10
node and a 0.4.11 node agree on every block, relay each other's payments, and
stay connected.

Miners first among them: a block of 16,000 or above that carries a policy is
only built by a 0.4.11 miner, and only 0.4.11 nodes build on it.

## What happens to a node left on 0.4.10

Nothing, until the first block at or above 16,000 that carries a policy
output — in practice the first channel funding. Then:

1. It refuses that block as malformed and disconnects the peer that sent it;
   every upgraded peer sends it the same block, so it disconnects them all,
   one after the other. It stays at the height before that block, its peer
   count falls to zero, and its log shows nothing but reconnections. The
   pages and the wallet show a height that no longer moves.
2. If it mines, it mines on that old tip, a branch of its own. Its blocks
   are valid for upgraded nodes too, but stay on a side branch as long as the
   upgraded miners have more work. That is why miners upgrade first: should
   the miners left on 0.4.10 hold most of the work, their branch would win,
   and upgraded nodes would follow it, putting the policy transactions back
   in their pools until an upgraded miner confirms them again. Payments sent
   from a 0.4.10 wallet after the activation reach only the other 0.4.10
   nodes.
3. Nothing on disk is lost or damaged. Installed over the same folder, 0.4.11
   resumes from the height where 0.4.10 stopped and catches up within
   seconds to minutes; nothing is re-downloaded from the start and the
   wallet is untouched.

Upgrade before block 16,000 and none of this happens.

## Channels opened on regtest with 0.4.10

They spoke the clear protocol, which 0.4.11 no longer speaks: a 0.4.10 and
a 0.4.11 regtest node do not hold a channel together. Close such channels
cooperatively before upgrading either end.

---

# Upgrading from 0.4.9 to 0.4.10

0.4.10 is a drop-in replacement: same protocol (4), same chain, same data
directory, same wallet file. A 0.4.9 node and a 0.4.10 node talk to each
other, and nothing a 0.4.10 node accepts on testnet is refused by a 0.4.9
node, or the reverse: the blocks a 0.4.10 miner builds are accepted by 0.4.9.
It fixes five faults of the transaction pool, the miner and block relay that
were already present in 0.4.9, found under load with a full pool, crashes and
chain splits. It also carries payment channels, complete and tested but
**active on regtest only**.

## What changes

| | 0.4.9 | 0.4.10 |
|---|---|---|
| Payments of blocks abandoned in a reorganization, when the pool is full | Refused by the full pool: confirmed payments could disappear | Taken back even into a full pool, ahead of newcomers |
| A miner's coinbase when a block holds a payment and the payment that spends it | The fee of the second payment was left out: the miner lost it | Counted. The block is the same one 0.4.9 accepts |
| The miner's own block refused | Silently thrown away, and the same block built again, forever | Logged; the offending transaction is dropped from the pool; an identical template is not hashed again; the miner waits when the chain's clock runs ahead |
| A newcomer seated in a full pool | Could push out the very payments it builds on | Its ancestors are never pushed out to seat it |
| A transaction a full pool refused | Downloaded again from every peer at every block | Remembered across blocks |
| A peer slow to deliver a block body on a busy link | Banned: honest peers were cut and chain splits did not heal | Not banned; a block whose parent we lack makes us ask for the headers |
| A payment sent in the half-second after `stop` | Answered "accepted", then lost at restart: the pool had already been written | Refused with "the node is shutting down"; sends already under way finish and are saved first |
| The constant-time helpers under ML-DSA (`ctutils`) | 0.4.2, affected by RUSTSEC-2026-0385: some masks could compile to a branch on secret data | 0.4.5, the corrected release |
| A node paused and resumed (a debugger, a laptop lid, `SIGSTOP`) | Every link dropped on resume | Links kept |
| Payment channels | — | Complete channels on regtest: `channelopen`, `channelpay`, `channelclose`, `channellist`, `channelinfo`; payments in a few milliseconds; penalties for a revoked state; recovery after a crash, a lost link, a reorganization or a revoked state confirmed while the node was off. **On testnet and mainnet nothing changes**: no channel message is sent or accepted, and a policy output is treated exactly as 0.4.9 treats it |

## Who needs it

Everyone, the entry points first. The order does not matter for safety: a
0.4.9 node and a 0.4.10 node agree on every block. Turning channels on for
testnet is a separate, later decision: it changes the consensus rules, so it
needs every node on 0.4.10 or later first.

---

# Upgrading from 0.4.8 to 0.4.9

0.4.9 is a drop-in replacement: same protocol (4), same chain, same data
directory, same wallet file. A 0.4.8 node and a 0.4.9 node talk to each
other. It comes out of the two-hour endurance test of 18 October 2026: three
test wallets at three payments a second each, about 23,000 payments accepted.
Nothing was lost to the chain itself, but the entry points froze for minutes
at a time, the wallets showed "no response" all at once, and about 4 % of
the accepted payments never reached a block. A second round of local testing,
on 19 October, with ten nodes, congested-Tor wallets, payments to many
recipients at once, crashes and freezes, found two more faults, fixed here: a
node that fell behind only ever recovered the top of a peer's pool, and a
payment larger than what a wallet would be left with was wrongly told to wait
for a block.

## What changes

| | 0.4.8 | 0.4.9 |
|---|---|---|
| A peer that stops reading (a stalled Tor circuit, a laptop that slept) | Every broadcast wrote to each peer in turn and waited up to 30 seconds on that one; dropping it waited too, while holding the node's lock. A few such peers froze a node for minutes: no block relayed, no wallet answering | Each peer has its own send queue and writer: nobody waits for anybody. A peer that does not read is dropped by its own timeout; one that reads slowly is served at its pace, on Windows too, where a block sent in one piece used to be cut below 140 KB/s |
| A reorganization on a node with the address index (the entry points, every wallet) | The index erased itself and reindexed the whole chain while holding the node's lock: more than ten minutes frozen on the entry points | The index goes back to the fork only, a few blocks at a time, outside the node's lock |
| A full pool (64 MiB) | A payment paying one unit more pushed out another, and every payment built on it went too: about a thousand accepted payments vanished in the test | A newcomer must pay clearly more than what it pushes out. Payments nothing depends on go first; a chain goes out as a whole only when the newcomer pays clearly more than the chain does on average. The node's own wallet payments are never pushed out of its own pool, even through a reorganization. A newcomer that cannot get in is refused before its signature is checked |
| A payment that arrives before the one it builds on | Refused, and heard of again only at the next offer of a peer's pool: up to ten minutes | Waits for it, and goes in the moment it arrives |
| A payment a miner missed | Offered again after ten minutes | After two minutes, one block. A payment refused for a full pool is not downloaded again before the next block |
| A node behind by a full pool (a fresh wallet, a node back from a bad link) | The periodic offer re-sent only the top of the pool, which the node already held: it received about a hundred and forty transactions and then nothing, and a miner mined near-empty blocks while its peers held thousands | The offer covers the whole pool; a node catches up a backlog of two thousand transactions in about three minutes, and the miner's blocks stay full |
| A requested transaction larger than the per-peer budget (a consolidation of a hundred coins) | Dropped and re-requested at the next offer: it crossed the network one transaction per offer | Served whatever its size, since we asked for it; the budget still bounds what a peer pushes unasked |
| Paying more than what the wallet will be left with once its pending sends are mined | Told to "wait for a block", which changed nothing | Told there are not enough funds — and, when the funds are only scattered across many small coins, offered a button to gather them |
| A reorganization deeper than six blocks | The payments of the older abandoned blocks were not put back in the queue | Put back up to twelve blocks deep |
| A relay passing on many payments | Eight signature checks a second granted to each peer, and what it sent beyond counted as misconduct | Sixteen; a peer is only asked for what that allows, and what it was asked for is never misconduct |
| A tip that stops moving | Nothing done until the next block arrived | After ten minutes, the peers are asked what follows it |
| The machine "woke up from sleep" | Every link cut, onion ones included, even on a false alarm | Every peer is pinged; only those that do not answer within twenty seconds are dropped |
| A wallet through Tor | Reached the entry points both by onion and through Tor exits | Onion first; the exits only with fewer than two onion links |
| The wallet's log | Silent between two events | A status line every five minutes: height, peers, pool, Tor |
| The monitor (`tools/monitor.sh`) | Restarted a running node after one run without an answer | After three runs in a row: a busy node is not a dead node |
| Address and history lookups | Copied the whole mempool under the node's lock | Read it in place |
| The macOS launchers | Removed the quarantine from the whole folder, including any other download sitting next to it | Only from the files of the archive, by name |
| The console launchers | `Q21 Wallet - console.bat` and `Q21 Wallet - Terminal.command` next to the application | In the `Troubleshooting` folder, so that they are not opened instead of it |

## Who needs it

Everyone, the entry points first: they are the ones that froze. Then every
wallet.

On a server, replace the binary and restart the service, then copy the new
`tools/monitor.sh` over the old one. Its state file gains a companion,
`state.silent`, in the same directory: nothing to configure. The number of
silent runs before a restart is `Q21_SILENT_RUNS` (3 by default).

Unzipped over an older folder, the archive leaves the old console
launchers in place, next to the application: they still work. The new ones
are in `Troubleshooting`, and the old ones can be deleted.

---

# Upgrading from 0.4.7 to 0.4.8

0.4.8 is a drop-in replacement: same protocol (4), same chain, same data
directory, same wallet file. It comes out of the testnet load test of
15 October 2026 (0 payments lost out of 600 followed) and of the first Tor
test on a Raspberry Pi, on 17 October.

## What changes

| | 0.4.7 | 0.4.8 |
|---|---|---|
| Tor in the wallet | Tor Browser had to be installed, opened, and kept open | **Tor comes in the archive** (Windows, macOS, Linux x86_64). The switch in the Network tab is enough: the wallet starts Tor, shows its progress, starts it again if it stops, and stops it when it closes |
| A reachable wallet behind Tor | An onion service set up by hand in Tor's configuration | **A hidden node by itself**: the bundled Tor creates its onion address, the wallet announces it. The address is kept in `q21-data/tor/onion/` |
| Onion addresses learned from the network | Forgotten at every restart, and after five failed attempts | Written to `onions.dat`; forgotten only when one keeps failing **and** has not been seen for three days |
| The entry points | Reachable through Tor exit relays only | Also onion services, named in `bootstrap.txt`: a node through Tor still finds the network when their usual addresses are blocked or down |
| Several dials through Tor | One after the other: a server that was down held up the rest for a minute each | All at once |
| New addresses on the network | Learned only when connecting to a peer | Also asked again every ten minutes |
| A server named twice in `bootstrap.txt` (name and address), through Tor | Counted as two peers | Recognized as one |
| A body of the chain that never reached the disk | Cut the chain in two at the next restart; an old side branch could pass for the best chain, and the node fell back hundreds of blocks | Written again from memory every five minutes; at restart, a hole sends the node back to the genesis to resync, never onto an old branch |
| Paying when the large coins are all held by pending payments | A dozen confirmed crumbs: a transaction ten times heavier | One pending coin that covers the payment, when there is one |
| An onion address in `bootstrap.txt` without Tor | A line per address at every start | Skipped quietly, never handed to the system resolver |
| Opening the wallet (Windows, macOS) | `Q21 Wallet.bat` / `Q21 Wallet.command`: a PowerShell or Terminal window next to the browser | `Q21 Wallet.exe` / `Q21 Wallet.app`: **no window**, only the page. Launched again, the wallet opens its page again; an error at startup shows in a dialog box, and in `q21-data/wallet.log`. The scripts stay as `Q21 Wallet - console.bat` and `Q21 Wallet - Terminal.command` |

## Who needs it

Everyone. The wallets first, this time: they are the ones that gain Tor. The
entry points then, for the onion addresses and the fixes; on a server, the
onion service itself is two lines of Tor configuration (TOR.md, section 4).

Unzipped over an older folder, the archive leaves the old `Q21 Wallet.bat`
or `Q21 Wallet.command` in place: they still work, with their window. The
launcher without a window is `Q21 Wallet.exe` on Windows and `Q21 Wallet.app`
on macOS; the old files can be deleted.

A 0.4.7 node and a 0.4.8 node talk to each other: the protocol does not
change. Given the 0.4.8 `bootstrap.txt`, a 0.4.7 node on Tor uses its
`.onion` lines; one that is not on Tor skips them at startup, but its
maintenance loop asks the system resolver about them, which fails (an onion
name has no DNS record) and tells the resolver which names were asked. They
are public names; updating ends it.

---

# Upgrading from 0.4.5 to 0.4.7

0.4.7 is a drop-in replacement: same chain, same data directory, same wallet
file (still `Q21SEAL4`), so going back to 0.4.5 stays possible. It comes out
of a second load test of the testnet, on 14 October 2026: two wallets, about
6,400 payments, blocks full at 227 payments. Every payment was accepted, but
a part of those built on top of pending ones never reached a block. There is
no 0.4.6: the fix ships in 0.4.7, together with Tor.

## What changes

| | 0.4.5 | 0.4.7 |
|---|---|---|
| A block confirms a payment that others depend on | The node also dropped every pending payment built on it: accepted, never confirmed. In a replay of the test, 111 and 231 payments out of 1,080 were lost | They stay in the queue and go into the next blocks. Same replay: 0 lost |
| A block replaced by a longer chain (reorganization) | Its payments were forgotten | They go back into the queue (six blocks deep at most) |
| Which coins pay | The oldest first: a wallet with hundreds of small coins could not pay 50 Q21 ("insufficient funds") | The largest first. When even they need more coins than a transaction can carry (about 240), the message says so |
| Many small coins | Nothing to gather them | `consolidate` (RPC) gathers the smallest ones, 100 by default, into a single coin paid to yourself |
| Private addresses (`192.168.…`, `10.…`) heard from a peer | Kept and passed on to the whole testnet | Refused, and never passed on |
| Mining while reachable without Tor | Nothing said | A warning at startup and in the wallet: the blocks found first appear coming from this IP address |
| Tor | — | `--tor`, `--proxy`, `--onion`, and a switch in the Network tab. See [TOR.md](TOR.md) |
| Protocol | 3 | 4: one new message, `onionaddr`, sent only to peers of version 4 |

## Who needs it

Everyone, in this order:

1. the entry points (servers): they keep the pending payments that depend on
   a confirmed one, and pass on onion addresses;
2. the wallets. No backup is needed this time: the wallet file does not
   change. Copying `q21-data` aside before any update remains a good habit.

A 0.4.5 node and a 0.4.7 node talk to each other: a version 3 peer is never
sent the new message.

---

# Upgrading from 0.4.4 to 0.4.5

0.4.5 is a drop-in replacement for the node: same protocol (3), same chain,
same data directory. It comes out of a load test of the testnet on
11 October 2026: two wallets, about 1,800 payments in two hours, over the
France and Singapore entry points. No payment was lost, but the test showed
the weak points below.

## What changes

| | 0.4.4 | 0.4.5 |
|---|---|---|
| A node asked to mine before it has caught up | Mines a chain of its own from where it stands; every peer refuses its blocks | Waits for a first peer (five minutes at most) and for the height its peers announce; the console says `mining paused` and `mining resumed` |
| Monitoring while nobody mines | `monitor.sh` restarts a healthy node every hour | Peers connected and none knows a longer chain: the network is idle, the node is left running, the log says so about once an hour |
| Cost of a payment in the wallet | Two Argon2id derivations (the wallet is written twice): about 0.7 s on a PC, several seconds on a small board | One derivation per session, then a fresh nonce for each write: about 25 ms |
| Every confirmed coin already used by pending payments | Wait for the next block | The wallet spends the change of its own pending payments, up to a chain of 25 unconfirmed transactions |
| A pending payment that pays more than the one it depends on | Left out of the next block, which cost one block per link | Goes into the block right after its parent |
| Closing the Terminal window of a node (macOS, Linux) | The node is killed on the spot; pending transactions are lost | Clean shutdown: pending transactions are written to `mempool.dat`. A node started with `nohup` still ignores the window |
| Closing the PowerShell window of a node (Windows) | A mining node could take tens of seconds to notice, and Windows gives a few: the pending transactions were lost | A mining round lasts about a second, and the pending transactions are written first |
| A peer that connects after a payment was sent, or missed it | Never hears of it | Pending transactions are offered to each new peer, and to every peer every ten minutes |
| `sendtoaddress` and `sendmany` without a `fee` | 1,000 units whatever the size: a payment that needs 14 coins or more was refused | Computed on the real transaction at the rate of the pending ones, never below 1,000 units; the answer gives the `fee` paid |
| `sendmany` | Could take coins already used by a pending payment (refused as a double spend), and wrote the wallet under the node's lock | Same path as `sendtoaddress` |

## ⚠ Wallets: back up the data folder first

The first time 0.4.5 writes a wallet, it converts the file to a new sealed
format (`Q21SEAL4`), the one that makes a payment cheap. **0.4.4 and earlier
cannot open it.** Before installing 0.4.5, copy the `q21-data` folder aside,
for example as `q21-data-backup-0.4.4`.

Opened by 0.4.4, a converted wallet is refused with a message saying the
directory "was protected by a passphrase; this file is not". In this case the
message is wrong about the cause: **delete nothing**. Put back the copy you
made, or go on with 0.4.5. Your backup code restores the wallet with any
version.

## Who needs it

Everyone, in this order:

1. the entry points (servers), so that they offer pending transactions to
   the wallets that connect, and so that `monitor.sh` stops restarting them
   when the network is idle — copy the new `tools/monitor.sh` to
   `/opt/q21/monitor.sh`;
2. the wallets, after backing up `q21-data`.

A 0.4.4 node and a 0.4.5 node talk to each other: nothing in the protocol
changes.

---

# Upgrading from 0.4.3 to 0.4.4

0.4.4 is a drop-in replacement: same protocol (3), same chain, same data
directory. It changes only the wallet.

## What changes

| | 0.4.3 | 0.4.4 |
|---|---|---|
| Several payments before the next block | The second one was refused ("a transaction already pending spends the same funds"), even with many coins: one payment per block, about one every two minutes | Each payment takes coins that the pending ones do not spend: as many payments as the wallet has coins |
| Every coin already used by pending payments | "insufficient funds", for money the wallet does have | Says the coins are waiting for a block, and to send again after it |

## Who needs it

The wallets. A node without a wallet (a server, a node on a small board)
behaves exactly as with 0.4.3: updating it is optional.

---

# Upgrading from 0.4.2 to 0.4.3

0.4.3 is a drop-in replacement: same protocol (3), same chain, same data
directory. It comes out of an adversarial review of 0.4.2, which found no way
to break the chain, and closes the operational weak points it did find.

## What changes

| | 0.4.2 | 0.4.3 |
|---|---|---|
| Public explorer whose reverse proxy crashed | Nobody is told, the explorer stays down | `tools/monitor.sh` checks the page from outside (`Q21_PUBLIC_URL`), restarts the proxy and notifies |
| Caddy after a crash | Stays stopped | PUBLIC-EXPLORER.md makes it restart on its own (`Restart=on-failure`) and shows how to keep it up to date |
| Signing on a scheme the program cannot use | The node panics | The spend is refused, nothing is signed |
| Activity notes ("Full history…") | In English for every reader | Translated, and the note says whether the index was used |
| Monitoring of a node without a public explorer | Refused by the node (the RPC admitted only the node's own account), then restarted it every ten minutes | The administrator is admitted; `monitor.sh` never restarts a node that refuses it |
| Entry points shipped in `bootstrap.txt` | One machine (France) | Two machines, on two continents (France and Singapore) |

## Updating a server that publishes the explorer

The node and its service do not change: replace the program as for 0.4.2.

Then, once, make Caddy restart after a crash, and give the monitoring the
explorer's address. The steps are in PUBLIC-EXPLORER.md (section 4.1) and
SERVER.md ("Getting notified without watching"): a `restart.conf` file next
to Caddy's service, a `Q21_PUBLIC_URL=` line in `/etc/q21/monitor.env`, and
the new `monitor.sh` copied to `/opt/q21/monitor.sh`.

## Updating a wallet

Unpack the new archive over the old one, as for 0.4.2. It also replaces
`q21-data/bootstrap.txt` with the new list of entry points: if you had added
your own lines to that file, copy them aside before, and add them back after.

---

# Upgrading from 0.4.1 to 0.4.2

0.4.2 is a drop-in replacement: same protocol (3), same chain, same data
directory. It fixes the search of the explorer opened from the wallet, and the
Activity tab of a wallet that mines.

## What was wrong

| Symptom in 0.4.1 | Cause | 0.4.2 |
|---|---|---|
| Opened from the wallet, the explorer asks for an "access token" and every search stays on "Searching…" | The wallet's link handed the explorer a token it could not use | The explorer uses the wallet's session, which is served by the same node |
| A transaction older than about three days is "not found" | The wallet's node had no address index: 2,000 blocks at most | The wallet builds the index |
| An address page never shows what the address sent | Same cause | Same fix |
| An address copied by hand, `0,5`, `0.5 Q21` or `1 000,5` are refused | The search required the exact form the node prints | Spaces, line breaks, a decimal comma and the unit are accepted |
| An identifier copied from a list (`f470f6d8d1652b74…`) is refused | Lists show 16 characters | 8 characters or more are completed, if only one identifier matches |
| A payment just sent is not on the recipient's address page | The mempool was ignored | Pending movements are shown, marked "pending" |
| "Sent" shows nothing in the Activity of a wallet that mines | The page filtered the last 100 rows, all mining rewards | The node filters before the limit, over the whole history |
| Activity stops at the 100 most recent rows | No way to ask for more | **Show older movements**, a hundred at a time, up to 2,000 |
| A synchronization stalls on blocks that carry transactions: one block per connection, and the peer is penalized | A requested block arriving before its parent was dropped | It waits for its parent, then connects |
| A wallet restored from its backup code can miss addresses whose coins were all spent | Discovery only counted addresses still holding a coin | With the index, an address counts as used if it ever appeared in the chain |

## The address index, now built by the wallet

On the first start of 0.4.2, the wallet reads the whole chain once to build
the index. This takes a few seconds and writes an `index.dat` file in the data
folder. Then each new block updates it.

Nothing to do. To keep the old behavior, start the wallet with `--no-index`.
A wallet started with `--prune` never builds it.

## Restoring from the backup code

A wallet restored on a new machine finds its addresses again while the chain
arrives. Since 0.4.2 it also recognizes the addresses it emptied, through the
address index: the balance and the whole history come back, sends included.

## The Receive tab

The address to give is now shown at the top of the Receive tab, whole, with a
**Copy the address** button and a link to see it in the explorer. Every
address of the wallet stays valid: the new display changes no address.

## Updating a server

The public explorer already runs with `--address-index`: only the search
tolerance and the pending movements change there. The steps are the same as
for 0.4.1, below.

---

# Upgrading from 0.4.0 to 0.4.1

0.4.1 is a drop-in replacement: same protocol (3), same chain, same data
directory. A 0.4.0 node and a 0.4.1 node talk to each other, and nothing is
converted. Replace the program, restart, and read the four changes below.

## Your wallet is a client unless you say otherwise

Up to 0.4.0, a wallet was **reachable by default**: it listened for incoming
connections, asked your router to open a port, and announced your public IP
address to its peers, which passed it on to every node of the network. An
address once announced cannot be called back.

Since 0.4.1, a wallet is reachable **only** if `settings.txt` says
`reachable=yes`, which is what the Network tab writes when you turn the
setting on. Concretely:

| Before the update | After |
|---|---|
| you never touched the setting | **client** (it was reachable) |
| you turned it off (`reachable=no`) | client |
| you turned it on (`reachable=yes`) | reachable, as you chose |

If you want your wallet to stay reachable, turn the setting on again in the
Network tab and restart the wallet. The tab no longer shows your public
address: only whether your router opened the port.

## Servers: the monitoring now keeps its measurement

The monitoring unit published up to 0.4.0 let systemd delete its state file
after every run, so every run took its first measurement again and a stuck
node was never noticed. If you installed it, add one line to the unit:

```bash
sudo sed -i 's/^RuntimeDirectory=q21-monitor$/RuntimeDirectory=q21-monitor\nRuntimeDirectoryPreserve=yes/' /etc/systemd/system/q21-monitor.service
sudo systemctl daemon-reload && sudo systemctl start q21-monitor.service
sudo cat /run/q21-monitor/state
```

The last command prints the height and the time it was recorded. Ten minutes
later, the height must have grown. `tools/monitor.sh` itself did not change,
only its comments: an installed copy can stay.

## A 0.3.x bootstrap file next to the program is read again

The 0.4.0 migration renamed the bootstrap file of the data directory, not the
one that 0.3.x archives put **next to the program**. A server upgraded by
replacing its binary only, with that old file still beside it, started with no
address to contact. 0.4.1 reads it again when no `bootstrap.txt` stands next
to the program, and says so at startup:

```
  bootstrap: reading the 0.3.x file /opt/q21/amorces.txt. Rename it to bootstrap.txt next to the program.
```

Rename it, or replace it with the `bootstrap.txt` of the archive, which names
the current entry points.

## The release page lists only what you need

The archives, `SHA256SUMS` and `SHA256SUMS.minisig`. The separate `.sha256`
files are gone: their content is in `SHA256SUMS`, which is the signed one.

## Updating a server

The service and its options do not change. Download, check the signature as
in [SIGNING.md](SIGNING.md), then:

```bash
sudo systemctl stop q21
sudo install -o root -g root -m 0755 q21 /opt/q21/q21
sudo systemctl start q21
sudo /opt/q21/q21 version
```

---

# Upgrading from 0.3.x to 0.4.0

Version 0.4.0 moves the program to English: file names, options, commands
and messages. It also **restarts the public testnet from a new genesis
block**. Your seed, your passphrase, your backup code and your addresses do
not change; your testnet coins do not carry over, since they belong to the
old chain. Here is what happens, and the one thing you have to do by hand if
you run a node as a service.

## The testnet starts again

The genesis message changed in 0.4.0, so the testnet has a new genesis block:

```
testnet  e310676c854f693693008d7270b583092c065051f73dc33b245676d804d77227
```

`q21 genesis testnet` prints it. On first start, 0.4.0 finds the blocks of the
old chain in your data directory, puts them aside in `old-chain-<id>/` — nothing
is deleted — and starts the new chain at height 0. Your wallet is the same
wallet: the same seed, the same addresses, on a new chain. Testnet coins have
no value; mine again to get some.

## Your data directory is upgraded on first start

Close the 0.3.x program first. Then start 0.4.0 on the same data directory —
`q21-data` next to the program, or the folder you give with `--datadir`. The
folder keeps its name; only the files inside are renamed, once, before
anything else reads them:

| 0.3.x | 0.4.0 |
|---|---|
| `reglages.txt`, `joignable=oui` / `joignable=non` | `settings.txt`, `reachable=yes` / `reachable=no` |
| `wallet.ancre` | `wallet.anchor` |
| `amorces.txt` | `bootstrap.txt` |
| `entetes.dat` | `headers.dat` |
| `ancienne-chaine-<id>/` | `old-chain-<id>/` |
| `.verrou` | `.lock` |
| keys of `adoption.txt` | English keys |

`wallet.dat`, `blocks.dat`, `state.dat` and the other files keep their names.
Each action is printed at startup, for example:

```
  data directory upgraded: reglages.txt -> settings.txt (reachable=no)
  data directory upgraded: amorces.txt -> bootstrap.txt
```

If a 0.3.x program is still running on the same directory, 0.4.0 refuses to
start instead of renaming files under its feet:

```
error: an older q21 (0.3.x) is still running on <directory>. Close it, then start this version again.
```

If both `amorces.txt` and `bootstrap.txt` exist — a new archive unpacked over
the old folder — the addresses you had added yourself are appended to
`bootstrap.txt`, under a `# Carried over from amorces.txt` line.

## Your wallet file is converted the first time you open it

`wallet.dat` is sealed by your passphrase, so it cannot be converted before
you type it. The first time 0.4.0 opens your wallet, it rewrites it in the
0.4 format and says so:

```
  Wallet converted to the 0.4 file format.
```

| 0.3.x | 0.4.0 |
|---|---|
| sealed format `Q21SCEL2` | `Q21SEAL3` (same Argon2id protection) |
| keys `serie=`, `verifie_jusqu_a=`, `consommes=`, `reserves=`, `etiquettes=`, `demandees=` | `serial=`, `verified_up_to=`, `consumed=`, `reserved=`, `labels=`, `requested=` |
| seed fingerprint in `wallet.anchor` | recomputed under the new label |
| `addresses.dat` cache | re-authenticated under the new key |

Your seed, your addresses, your address book and the list of one-time keys
already used are carried over unchanged. **Do not go back to 0.3.x
afterwards**: it cannot read the converted file, and it could not join the
new testnet anyway.

## "Not reachable" stays not reachable

If you had told your wallet not to accept incoming connections (`joignable=non`
in `reglages.txt`), 0.4.0 keeps that choice: it becomes `reachable=no` in
`settings.txt`. Any old value other than `oui` becomes `no`, the more private
choice, and when both files exist, a `no` in either one wins. If the setting
cannot be written, the program stops rather than start with the default — which
would open your router port and publish your address.

## Update your systemd units

0.4.0 keeps no alias for the old names: an old option is now an error, and a service
started with one fails at every restart (`error: unknown option: --reseau`).
Edit `ExecStart=` in your units:

| 0.3.x | 0.4.0 |
|---|---|
| `--reseau` | `--network` |
| `--amorce` | `--bootstrap` |
| `--sans-amorces` | `--no-bootstrap` |
| `--elaguer` | `--prune` |
| `--index-adresses` | `--address-index` |
| `--ouvrir-box` | `--upnp` |
| `--silencieux` | `--quiet` |
| `--fils` | `--threads` |
| `--pairs` | `--peers` |
| `--rpc-token-fichier` | `--rpc-token-file` |
| `--phrase-fichier` | `--passphrase-file` |
| `--code-fichier` | `--backup-code-file` |

The commands follow suit: `genese` → `genesis`, `explorateur` → `explorer`,
`instantane` → `snapshot`, `revalider` → `revalidate`, `securite` →
`security`, and `portefeuille` is gone (use `wallet`). For example, the entry
point's line becomes:

```ini
ExecStart=/opt/q21/q21 --datadir /opt/q21/data node --network testnet --listen 21121 --no-bootstrap
```

Keep your existing `--datadir` and `ReadWritePaths=` as they are: the folder is
upgraded in place, it does not need to move. Then:

```bash
sudo systemctl daemon-reload && sudo systemctl restart q21
```

If you use the monitoring script, it is now `tools/monitor.sh` (formerly
`outils/surveiller.sh`); [SERVER.md](SERVER.md) gives the new unit files.

## 0.3.x and 0.4.0 nodes do not talk to each other

0.4.0 speaks protocol version 3. A 0.3.x node (protocol version 2) is
disconnected at the handshake, without penalty. Upgrade every node you run —
the entry point included — and tell the people who join through yours: a
0.3.x wallet will find no peers on a 0.4.0 network.

## Snapshots exported by 0.3.x must be exported again

The labels of the state commitment changed, so every state commitment
published by 0.3.x changes too. A snapshot exported by 0.3.x
(`instantane exporter` or `instantane exporter-amorce`) no longer loads in
0.4.0: export it again from a 0.4.0 node with `q21 snapshot export` or
`q21 snapshot export-sync`, and publish the new commitment. Your own
`state.dat` is carried over: it is relabeled after a full check, or rebuilt
from the blocks if it cannot be. A node that started from a 0.3.x snapshot
keeps its trusted commitment, and `q21 revalidate` still checks it.

---

# What changes for you

## The explorer: phase 3

A single search field, at the top of the page. Paste anything into it:

| What you paste | What you get |
|---|---|
| `276` | The block at that height |
| A 64-character identifier | The block, or the transaction |
| A `tq211q…` address | Its balance and all its movements |

Four pages linked to one another: from a block you click on a transaction,
from that transaction you click on an address, and the browser's "back" button
takes you back.

**You have nothing more to launch.** Your wallet already serves the explorer,
at the same place and on the same port: the link is at the bottom of the page.

And if you want to look at the chain *without* opening a wallet:

```
q21 explorer
```

No method capable of moving funds is served then — not disabled by a setting,
absent.

## Address search, and its honesty

Finding all the transactions of an address is expensive: nothing in a
blockchain links an address to its transactions. You have to go through all of
them.

`q21 explorer` therefore builds an **index** at startup, and the search is
then complete. Since 0.4.2 your wallet does too (see the 0.4.1 to 0.4.2
section); `--no-index` turns it off.

In both cases **the page always says which of the two paths was used**:

> **Bounded history.** Search went back to block 12400 of 14400. The balance
> shown stays exact: it comes from the set of unspent outputs, not from this
> list.

The balance itself depends on no index: it comes from the unspent outputs that
your node keeps up to date anyway. It is exact in every case.

## Two Q21 programs can no longer damage the same folder

This is the most important fix in this version, and it comes from a
reproduction: your wallet could become **impossible to open**.

The case is ordinary. The wallet is running in its window; you open a second
window and run `q21 mine` to confirm a transaction. Two programs then write the
same wallet file. They trip over each other, and at the next start you read
this:

```
error: this wallet carries serial number 6, whereas this
             directory has already seen a more recent one (7).
             This is the signature of a restore from an old backup.
```

An alarming message, an intact wallet: it is a **counter** that diverged, not
your funds. But you had no way of knowing that.

Now, the second program is politely refused:

```
error: another q21 is already using this data directory.

  Directory: q21-data

  Two programs that write the same wallet and the same block file
  damage both. Close the other window — the "Close the wallet"
  button on the Info tab, or the window's close button — then start
  this one again.
```

> **If you run into the serial-number message on your current installation**:
> delete the `wallet.seq` file in the `q21-data` folder. Your Q21 and your
> seed are intact. Checked: the wallet reopens with its whole balance.

## Your wallet file can no longer be cut in half

It used to be erased and then rewritten. An interruption between the two — a
dead battery, an abrupt shutdown — left an empty file, in other words a lost
seed. Now it is written next to the old one, then renamed in one go: either
the old version or the new one, never a mix.

## You no longer need Ctrl-C

In the wallet, **Info** tab, at the very bottom: a **"Close the wallet"**
button.

A first click asks for confirmation, a second one closes. The node writes its
pending transactions, its state and your wallet, then stops. The black window
closes on its own.

**Closing the black window** with its close button works too: it is
intercepted the same way.

## The "Terminate batch job (Y/N)?" message

This is what got you stuck, and **it was not a malfunction**.

This message does not come from Q21. It comes from Windows: when you press
`Ctrl` + `C` while a `.bat` file is running, the command interpreter asks
*its own* question before handing control back. No line of the file can
prevent it — it comes before the script has any say.

At that point, **everything is already saved**. The proof is just above it, on
the screen:

```
  Shutdown requested. Writing...
Stopped. Final height: ...
```

These two lines mean that Q21 intercepted your `Ctrl` + `C`, wrote what it had
to write, and stopped cleanly. The Windows question comes **after**.

**Answer `Y`.** You lose nothing.

And now you no longer have to: the button exists.

## The passphrase is asked for first

Before, the screen displayed the address, "leave this window open", then
suddenly a bare line:

```
Wallet passphrase:
```

With nothing to announce it, after telling you that everything was running.
That was the wrong order. Now the window says it right away:

```
Q21 Wallet

  This wallet is protected by a passphrase.
```

and the passphrase is typed into the page that the browser opens, before
anything else. The wallet's address is only displayed **after** — when the
wallet is really open. A wrong passphrase fails right away, on that page,
instead of opening the wallet on a page that would be of no use.

## The window says how to stop it

The three ways, written out in black and white at startup:

```
  To stop, either:
    - the "Close the wallet" button, Info tab;
    - close this window;
    - Ctrl-C here. Windows then asks "Terminate batch job
      (Y/N)?": answer Y. This is not an error,
      everything is already saved when this question appears.
```

---

# The command that will save you round trips

```
q21 wallet --mine
```

The wallet **and** mining at the same time. Your transactions confirm on their
own within a few seconds, without stopping anything.

If you go through the double-click file, mining is not enabled — that is on
purpose, it would keep your processor busy all the time.

---

# What is still imperfect

- No QR code for receiving addresses
- The history goes back 5,000 blocks, no further — the page says so when it
  stops there
- The files are still not code-signed: Windows and macOS will display their
  warning, and they are right to do so
