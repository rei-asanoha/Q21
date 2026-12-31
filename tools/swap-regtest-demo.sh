#!/usr/bin/env bash
# Atomic swap lab on a local regtest chain: two nodes, two wallets, two data
# folders, everything on 127.0.0.1 and nothing else (--no-bootstrap).
#
# Alice has coins; Bob has none. The script drives the swap methods over
# JSON-RPC and checks every answer:
#
#   1. happy path, Alice holds the secret: lock, import, claim with the
#      preimage, the claim seen by Alice;
#   2. happy path, Bob holds the secret: Alice locks under Bob's hash, Bob
#      claims, Alice reads the preimage from the claim;
#   3. refund: refused before the refund height, a claim with a secret Bob
#      made refused once the claim window has closed, the refund accepted
#      from the refund height;
#   4. a wrong preimage refused, nothing sent;
#   5. restarts in the middle: Bob's node killed after the import, Alice's
#      node killed right after the lock; both finish after a restart.
#
# Usage: tools/swap-regtest-demo.sh [work folder]   (Q21_BIN overrides the
# binary, default target/release/q21). The work folder must not exist; it
# keeps the nodes' logs and every answer, in demo.log.
#
# A disposable passphrase and RPC tokens are generated in the work folder,
# readable by this account only, and never printed. The backup codes `init`
# prints go to a private file, not to the screen.

set -euo pipefail

BIN=${Q21_BIN:-target/release/q21}
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
WORK=${1:-$(mktemp -d /tmp/q21-swap-demo.XXXXXX)}
if [ -e "$WORK" ] && [ -n "$(ls -A "$WORK" 2>/dev/null)" ]; then
    echo "the work folder $WORK is not empty" >&2
    exit 2
fi
umask 077
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
LOG=$WORK/demo.log
: >"$LOG"

BASE=$((29000 + RANDOM % 900))
P2P_A=$BASE
P2P_B=$((BASE + 1))
RPC_A=$((BASE + 10))
RPC_B=$((BASE + 11))
UNITS=1000000

PASSED=0
FAILED=0
PIDS=()

cleanup() {
    for p in "${PIDS[@]:-}"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT

say() { echo "$*" | tee -a "$LOG" >&2; }
pass() {
    PASSED=$((PASSED + 1))
    say "  [OK]   $*"
}
fail() {
    FAILED=$((FAILED + 1))
    say "  [FAIL] $*"
}

# --- Two wallets ------------------------------------------------------------

python3 -c "import secrets; print(secrets.token_hex(24))" >"$WORK/passphrase"
for who in alice bob; do
    python3 -c "import secrets; print(secrets.token_hex(24))" >"$WORK/$who.token"
    printf 'Authorization: Bearer %s\n' "$(cat "$WORK/$who.token")" >"$WORK/$who.header"
    "$BIN" --datadir "$WORK/$who" --passphrase-file "$WORK/passphrase" init regtest \
        >"$WORK/$who.init.private" 2>&1
done
say "== mining Alice's coins (offline, 230 blocks)"
"$BIN" --datadir "$WORK/alice" --passphrase-file "$WORK/passphrase" mine 230 >>"$LOG" 2>&1

start_node() {
    local who=$1 p2p=$2 rpc=$3
    shift 3
    "$BIN" --datadir "$WORK/$who" --passphrase-file "$WORK/passphrase" node \
        --listen "127.0.0.1:$p2p" --no-bootstrap --rpc "127.0.0.1:$rpc" --rpc-wallet \
        --rpc-token-file "$WORK/$who.token" --threads 1 "$@" \
        >>"$WORK/$who.node.log" 2>&1 &
    PIDS+=($!)
    eval "PID_$who=$!"
}

# rpc <who> <method> [params]: the whole JSON-RPC answer.
rpc() {
    local who=$1 method=$2 params=${3:-'{}'} port
    port=$RPC_A
    [ "$who" = bob ] && port=$RPC_B
    local body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$params}"
    local answer
    answer=$(curl -s --noproxy 127.0.0.1 --max-time 60 -H @"$WORK/$who.header" \
        -H 'Content-Type: application/json' --data "$body" "http://127.0.0.1:$port/rpc" || true)
    printf '%s %s %s\n  -> %s\n' "$who" "$method" "$params" "$answer" >>"$LOG"
    printf '%s' "$answer"
}

# ok <label> <who> <method> [params]: the result, or a failure.
ok() {
    local label=$1
    shift
    local a
    a=$(rpc "$@")
    if [ "$(jq -r 'has("result")' <<<"$a" 2>/dev/null)" = true ]; then
        pass "$label"
        jq -c .result <<<"$a"
    else
        fail "$label: $(jq -r '.error.message // .' <<<"$a" 2>/dev/null || echo "$a")"
        echo '{}'
    fi
}

# refused <label> <expected words> <who> <method> [params]
refused() {
    local label=$1 words=$2
    shift 2
    local a m
    a=$(rpc "$@")
    m=$(jq -r '.error.message // empty' <<<"$a" 2>/dev/null || true)
    if [ -n "$m" ] && [[ "$m" == *"$words"* ]]; then
        pass "$label (refused: $m)"
    else
        fail "$label: expected a refusal with \"$words\", got $a"
    fi
}

check() {
    local label=$1 got=$2 want=$3
    if [ "$got" = "$want" ]; then pass "$label ($got)"; else fail "$label: got '$got', want '$want'"; fi
}

height() { rpc "$1" getinfo | jq -r '.result.height // -1'; }

wait_ready() {
    local who=$1
    for _ in $(seq 1 300); do
        if [ "$(rpc "$who" getinfo | jq -r 'has("result")' 2>/dev/null)" = true ]; then
            return 0
        fi
        sleep 0.2
    done
    fail "$who's node never answered"
    return 1
}

# Both nodes at the same tip.
wait_sync() {
    for _ in $(seq 1 600); do
        local a b
        a=$(height alice)
        b=$(height bob)
        if [ "$a" -ge 0 ] && [ "$a" = "$b" ]; then
            return 0
        fi
        sleep 0.1
    done
    fail "the nodes did not reach the same tip"
}

# mine_to <height>: Alice mines until her tip reaches it (one or two blocks
# past it, at times: the switch is not instant), then both nodes sync.
mine_to() {
    local target=$1
    if [ "$(height alice)" -lt "$target" ]; then
        rpc alice setmining '{"active":true}' >/dev/null
        while [ "$(height alice)" -lt "$target" ]; do sleep 0.05; done
        rpc alice setmining '{"active":false}' >/dev/null
    fi
    wait_sync
}
mine_one() { mine_to $(($(height alice) + 1)); }

# wait_for <who> <txid>: the transaction reached that node's pool or chain.
wait_for() {
    local who=$1 txid=$2
    for _ in $(seq 1 300); do
        if rpc "$who" gettransaction "{\"txid\":\"$txid\"}" | jq -e 'has("result")' >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    fail "$txid never reached $who"
}

field() { jq -r "$2" <<<"$1"; }

start_node alice "$P2P_A" "$RPC_A"
start_node bob "$P2P_B" "$RPC_B" --connect "127.0.0.1:$P2P_A"
wait_ready alice
wait_ready bob
wait_sync
say "== nodes up on 127.0.0.1 (p2p $P2P_A, $P2P_B), tip $(height alice)"

# lock <bob prepare params> <extra swaplock params>: Bob prepares, Alice
# locks to his key, Bob imports once the lock reaches his node. Sets
# BOB_ID, ALICE_ID, LOCK (Alice's answer), PREP (Bob's).
lock() {
    local prep_params=$1 extra=$2 hash=""
    PREP=$(ok "Bob prepares a swap $prep_params" bob swapprepare "$prep_params")
    BOB_ID=$(field "$PREP" .id)
    if [ "$(field "$PREP" .holds_secret)" = true ]; then
        hash=",\"hash\":\"$(field "$PREP" .hash)\""
    fi
    local key
    key=$(field "$PREP" .claim_key)
    local preview
    preview=$(ok "Alice previews the lock" alice swaplock \
        "{\"claim_key\":\"$key\",\"units\":$UNITS$hash$extra,\"preview\":true}")
    local fee
    fee=$(field "$preview" .fee.units)
    LOCK=$(ok "Alice locks $UNITS units (fee $fee)" alice swaplock \
        "{\"claim_key\":\"$key\",\"units\":$UNITS$hash$extra,\"max_fee\":$fee}")
    ALICE_ID=$(field "$LOCK" .id)
    wait_for bob "$(field "$LOCK" .txid)"
    ok "Bob checks and imports the lock" bob swapimport \
        "{\"id\":\"$BOB_ID\",\"txid\":\"$(field "$LOCK" .txid)\",\"vout\":$(field "$LOCK" .vout),\"policy\":\"$(field "$LOCK" .policy)\",\"units\":$UNITS}" >/dev/null
}

st() { rpc "$1" swapstatus "{\"id\":\"$2\"}" | jq -c '.result // .error'; }

# --- 1. Happy path, Alice holds the secret ----------------------------------
say "== 1. Alice holds the secret: Bob claims with the preimage Alice revealed elsewhere"
lock '{}' ''
mine_one
check "Bob sees the lock confirmed" "$(field "$(st bob "$BOB_ID")" .state)" locked
SECRET=$(rpc alice swapstatus "{\"id\":\"$ALICE_ID\",\"reveal_secret\":true}" | jq -r .result.secret)
CLAIM=$(ok "Bob claims with the preimage" bob swapclaim "{\"id\":\"$BOB_ID\",\"preimage\":\"$SECRET\"}")
wait_for alice "$(field "$CLAIM" .txid)"
check "Alice sees the claim in her pool" "$(field "$(st alice "$ALICE_ID")" .state)" claim_pending
mine_one
S=$(st alice "$ALICE_ID")
check "Alice sees the lock claimed" "$(field "$S" .state)" claimed
check "the spend Alice sees is Bob's claim" "$(field "$S" .spend.txid)" "$(field "$CLAIM" .txid)"
check "Bob's claim confirmed" "$(field "$(st bob "$BOB_ID")" .state)" claimed
refused "a second claim" "already sent" bob swapclaim "{\"id\":\"$BOB_ID\"}"
refused "Alice's refund of a claimed lock" "claimed the lock" alice swaprefund "{\"id\":\"$ALICE_ID\"}"

# --- 2. Happy path, Bob holds the secret ------------------------------------
say "== 2. Bob holds the secret: Alice locks under his hash and reads the preimage from his claim"
lock '{"secret":true}' ''
mine_one
check "Alice knows no preimage yet" "$(field "$(st alice "$ALICE_ID")" .preimage)" null
CLAIM=$(ok "Bob claims with his own secret" bob swapclaim "{\"id\":\"$BOB_ID\"}")
wait_for alice "$(field "$CLAIM" .txid)"
BOB_SECRET=$(rpc bob swapstatus "{\"id\":\"$BOB_ID\",\"reveal_secret\":true}" | jq -r .result.secret)
check "Alice reads the preimage from the claim in her pool" "$(field "$(st alice "$ALICE_ID")" .preimage)" "$BOB_SECRET"
HASH=$(field "$PREP" .hash)
check "SHA-256 of the preimage is the swap's hash" \
    "$(python3 -c "import hashlib,sys; print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())" "$BOB_SECRET")" "$HASH"
mine_one
S=$(st alice "$ALICE_ID")
check "Alice sees the lock claimed" "$(field "$S" .state)" claimed
check "Alice still holds the preimage" "$(field "$S" .preimage)" "$BOB_SECRET"
say "  next for Alice: $(field "$S" .next)"

# --- 3. Refund, and a claim after the window ---------------------------------
say "== 3. Refund after the refund height; Bob's late claim refused"
lock '{"secret":true}' ',"timeout_blocks":30'
TIMEOUT=$(field "$LOCK" .timeout_height)
LAST=$(field "$LOCK" .last_claim_tip)
mine_one
refused "Alice's refund before the refund height" "the refund opens at block $TIMEOUT" alice swaprefund "{\"id\":\"$ALICE_ID\"}"
mine_to $((LAST + 1))
refused "Bob's claim once the window has closed" "claim window has closed" bob swapclaim "{\"id\":\"$BOB_ID\"}"
refused "Bob's claim with race, holding the secret" "claim window has closed" bob swapclaim "{\"id\":\"$BOB_ID\",\"race\":true}"
check "nothing revealed Bob's secret" "$(field "$(st alice "$ALICE_ID")" .preimage)" null
mine_to $((TIMEOUT - 1))
REFUND=$(ok "Alice refunds from the refund height" alice swaprefund "{\"id\":\"$ALICE_ID\"}")
mine_one
check "Alice's lock refunded" "$(field "$(st alice "$ALICE_ID")" .state)" refunded
check "Bob sees it refunded" "$(field "$(st bob "$BOB_ID")" .state)" refunded
check "the refund is Alice's" "$(field "$(st alice "$ALICE_ID")" .spend.txid)" "$(field "$REFUND" .txid)"

# --- 4. Wrong preimage -------------------------------------------------------
say "== 4. A wrong preimage is refused"
lock '{}' ''
mine_one
POOL_BEFORE=$(rpc bob getinfo | jq -r .result.mempool)
refused "a claim with a wrong preimage" "wrong preimage" bob swapclaim \
    "{\"id\":\"$BOB_ID\",\"preimage\":\"$(printf '00%.0s' $(seq 1 32))\"}"
check "nothing was sent" "$(rpc bob getinfo | jq -r .result.mempool)" "$POOL_BEFORE"
check "no claim recorded" "$(field "$(st bob "$BOB_ID")" .claim)" null
W4_ALICE=$ALICE_ID
W4_BOB=$BOB_ID

# --- 5. Restarts in the middle -----------------------------------------------
say "== 5. Restarts: Bob's node killed after the import, Alice's right after a lock"
kill -9 "$PID_bob" 2>/dev/null || true
wait "$PID_bob" 2>/dev/null || true
start_node bob "$P2P_B" "$RPC_B" --connect "127.0.0.1:$P2P_A"
wait_ready bob
wait_sync
check "Bob's swap survived the kill" "$(field "$(st bob "$W4_BOB")" .state)" locked
SECRET=$(rpc alice swapstatus "{\"id\":\"$W4_ALICE\",\"reveal_secret\":true}" | jq -r .result.secret)
CLAIM=$(ok "Bob claims after his restart" bob swapclaim "{\"id\":\"$W4_BOB\",\"preimage\":\"$SECRET\"}")
mine_one
check "claimed after the restart" "$(field "$(st alice "$W4_ALICE")" .state)" claimed

PREP=$(ok "Bob prepares a swap" bob swapprepare '{}')
BOB_ID=$(field "$PREP" .id)
LOCK=$(ok "Alice locks" alice swaplock "{\"claim_key\":\"$(field "$PREP" .claim_key)\",\"units\":$UNITS}")
ALICE_ID=$(field "$LOCK" .id)
kill -9 "$PID_alice" 2>/dev/null || true
wait "$PID_alice" 2>/dev/null || true
start_node alice "$P2P_A" "$RPC_A"
wait_ready alice
S=$(st alice "$ALICE_ID")
STATE=$(field "$S" .state)
if [ "$STATE" = lock_pending ] || [ "$STATE" = locked ]; then
    pass "Alice's lock survived the kill ($STATE, resent: $(field "$S" .resent))"
else
    fail "Alice's lock after the kill: $S"
fi
# Bob's node reconnects to Alice's on its own; the lock reaches it.
wait_for bob "$(field "$LOCK" .txid)"
ok "Bob imports the lock" bob swapimport \
    "{\"id\":\"$BOB_ID\",\"txid\":\"$(field "$LOCK" .txid)\",\"vout\":$(field "$LOCK" .vout),\"policy\":\"$(field "$LOCK" .policy)\"}" >/dev/null
mine_one
SECRET=$(rpc alice swapstatus "{\"id\":\"$ALICE_ID\",\"reveal_secret\":true}" | jq -r .result.secret)
ok "Bob claims" bob swapclaim "{\"id\":\"$BOB_ID\",\"preimage\":\"$SECRET\"}" >/dev/null
mine_one
check "claimed after Alice's restart" "$(field "$(st alice "$ALICE_ID")" .state)" claimed

BAL=$(rpc bob getbalance | jq -r '.result.spendable.units // .result.balance.units // empty')
say "== Bob's wallet after four claims: $(rpc bob getbalance | jq -c '.result' | head -c 300)"
LIST=$(rpc alice swapstatus '{}' | jq -r '[.result.swaps[].state] | join(",")')
say "== Alice's swaps: $LIST"
say "== $PASSED checks passed, $FAILED failed. Logs: $WORK"
[ "$FAILED" -eq 0 ]
