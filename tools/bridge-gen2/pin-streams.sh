#!/bin/bash
# LOCAL ONLY (a throwaway anvil, chain 31337; it refuses any other chain). Makes the four pins of
# contracts/poolv2/script/DeployBridgeGateGen2.s.sol, and checks them, by doing on a local chain what the deployment does on the real one:
#
#   1. builds contracts/poolv2 (the landing code deploys the compiled artifacts);
#   2. starts anvil (this script's own, killed at the end by its process id) with the EIP-7825 transaction gas cap in force (anvil's
#      own switch, or on an anvil without one a block gas limit of that size);
#   3. lands the batch guest's zk shrink stack under the POOL's own CREATE2 salt and fixture (script/BridgeGen2Land.sol: S0..S5, the
#      WHIR segments, and the batch guest's stream; S1..S5 and the segments are the pool's contracts);
#   4. publishes the batch of the two pinned smoke statements into the stream: the batch guest's real Ziren proof, one transaction a
#      line of test/fixtures/bridge-gen2/batch/calls, each sent with a gas limit of 16,777,216, and checks the stream has settled
#      sha256 of the batch id the contract's formula gives for the two smoke public values
#      (contracts/poolv2/smoke/bridge-<guest>.pv.hex) under the two guests' Ziren keys (guests.json), which is what
#      DeployBridgeGateGen2's `_checkStream` demands on the real chain;
#   5. prints the four constants (the stream's address and code hash, the two guests' Ziren keys) and, with --write, writes them into
#      DeployBridgeGateGen2.s.sol and rebuilds it. The landed contracts are in slow-mode/pins-bridge-batch-v1.json (names, addresses,
#      init and code hashes: anyone can recompute them).
#
#   tools/bridge-gen2/pin-streams.sh [--write]
#
# Run it only when the zk stack is final: the pins change with the vendored stages, the fixture, the generated stream and the compiler
# settings (any change to them is a different address). BridgeGen2RealGuests.t.sol's test_theShippedPinsAreWhatTheLandingGives
# recomputes the pins without a chain and fails when they are stale. Needs forge, anvil, cast and python3 (a PATH that has them).
# The sender is anvil's well-known account 0 (a public test key); never point this at a live chain.
set -euo pipefail
WRITE=0
[ "${1:-}" = "--write" ] && WRITE=1
[ $# -le 1 ] && { [ $# -eq 0 ] || [ "$1" = "--write" ]; } || { sed -n 2,24p "$0" >&2; exit 2; }
for t in forge anvil cast python3; do command -v "$t" >/dev/null || { echo "need $t on PATH" >&2; exit 1; }; done
P=$(cd "$(dirname "$0")/../../contracts/poolv2" && pwd)
cd "$P"
PORT=${PIN_STREAMS_PORT:-18545}
RPC=http://127.0.0.1:$PORT
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
W=$(mktemp -d)
ANVIL_PID=
cleanup() { [ -n "$ANVIL_PID" ] && kill "$ANVIL_PID" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT

echo "== 1. build" >&2
# `forge build` can exit non-zero from its lint step (taxis/vault/src/TaxisVault.sol, not part of this) after writing every artifact:
# what matters is that this build wrote the artifacts the landing deploys, so the two are removed before it runs
rm -rf out/ZkStatementStage.sol out/ZkShrinkStreamBatch.sol
forge build > "$W/build.log" 2>&1 || true
for a in ZkStatementStage ZkShrinkStreamBatch; do
  [ -f "out/$a.sol/$a.json" ] || { tail -n 20 "$W/build.log" >&2; echo "no artifact out/$a.sol/$a.json: this build did not write it" >&2; exit 1; }
done
grep -q "^Error: Compiler run failed" "$W/build.log" && { tail -n 30 "$W/build.log" >&2; echo "the compiler failed" >&2; exit 1; }

echo "== 2. anvil on $RPC" >&2
# the cap of a transaction (EIP-7825, 16,777,216 gas): anvil's own switch where this anvil has one, else a block of that size, which
# refuses a larger transaction just the same (Foundry 1.5.1's anvil has no such switch)
if anvil --help 2>&1 | grep -q -- '--enable-tx-gas-limit'; then CAP=(--enable-tx-gas-limit); else CAP=(--gas-limit 16777216); fi
anvil --port "$PORT" --hardfork prague "${CAP[@]}" --silent > "$W/anvil.log" 2>&1 &
ANVIL_PID=$!
for _ in $(seq 1 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
[ "$(cast chain-id --rpc-url "$RPC")" = 31337 ] || { echo "refused: the chain is not 31337" >&2; exit 1; }
[ "$(cast code 0x4e59b44847b379578588920cA78FbF26c0B4956C --rpc-url "$RPC")" != 0x ] || { echo "no CREATE2 factory on this anvil" >&2; exit 1; }

echo "== 3. land the batch guest's stack (the pool's salt and fixture)" >&2
rm -f slow-mode/pins-bridge-batch-v1.json
# the pool's own fixture and salt (DeployPoolV2.zkFixture / zkSalt = keccak256(abi.encode("Tacit/PoolV2/SlowMode", ZK_SALT_TAG))), read from
# its source: BridgeGen2RealGuests.t.sol's test_theShippedPinsAreWhatTheLandingGives takes them from the compiled DeployPoolV2 itself
FIX=$(sed -n 's/.*ZK_FIXTURE = "\(.*\)";/\1/p' script/DeployPoolV2.s.sol)
TAG=$(sed -n 's/.*ZK_SALT_TAG = "\(.*\)";/\1/p' script/DeployPoolV2.s.sol)
[ -f "$FIX/fixture.json" ] && [ -n "$TAG" ] || { echo "cannot read ZK_FIXTURE / ZK_SALT_TAG from script/DeployPoolV2.s.sol" >&2; exit 1; }
SALT=$(cast keccak "$(cast abi-encode "f(string,string)" "Tacit/PoolV2/SlowMode" "$TAG")")
echo "   fixture $FIX, salt $SALT" >&2
BRIDGE_GEN2_FIXTURE=$FIX BRIDGE_GEN2_SALT=$SALT \
  forge script script/BridgeGen2Land.sol:BridgeGen2Land --rpc-url "$RPC" --broadcast --private-key "$KEY" \
  --skip-simulation --gas-estimate-multiplier 105 --slow > "$W/land.log" 2>&1 || { tail -n 40 "$W/land.log" >&2; echo "the landing failed" >&2; exit 1; }
grep -E "^ +(BATCH_STREAM|RELAY_ZIREN|MINT_ZIREN)" "$W/land.log" >&2 || true

# the stream and its code hash, from what was landed (the chain's own answer, not the script's log)
STREAM=$(python3 -I -c "
import json, sys
d = json.load(open(sys.argv[1]))
e = [p for p in d['pins'] if p['name'] == 'ZkShrinkStreamBatch']
assert len(e) == 1, 'no stream in ' + sys.argv[1]
print(e[0]['address'])" slow-mode/pins-bridge-batch-v1.json)
[ "$(cast code "$STREAM" --rpc-url "$RPC")" != 0x ] || { echo "the stream has no code on the anvil" >&2; exit 1; }
STREAM_H=$(cast codehash "$STREAM" --rpc-url "$RPC")

# the two guests' Ziren keys (guests.json: the eight words of zkm_vk_digest, each big-endian, first word first) and the digest the
# stream must settle: sha256 of the batch id BridgeDualVerifier's formula gives for the two smoke statements, relay first
key_of() { python3 -I -c "
import json, sys
w = json.load(open('test/fixtures/bridge-gen2/guests.json'))[sys.argv[1]]['zkm_vk_digest']
assert len(w) == 8 and all(0 <= x < 2**32 for x in w)
print('0x' + ''.join('%08x' % x for x in w))" "$1"; }
pv_sha() { python3 -I -c "
import hashlib, sys
h = open(sys.argv[1]).read().strip()
print(hashlib.sha256(bytes.fromhex(h[2:] if h.startswith('0x') else h)).hexdigest())" "smoke/bridge-$1.pv.hex"; }
RELAY_K=$(key_of relay)
MINT_K=$(key_of mint)
[ "$RELAY_K" != "$MINT_K" ] || { echo "the two guests have one key" >&2; exit 1; }
RL=$(cast keccak "0x00${RELAY_K#0x}$(pv_sha relay)")
ML=$(cast keccak "0x00${MINT_K#0x}$(pv_sha mint)")
ID=$(cast keccak "0x02$(printf '%064x' 2)$(cast keccak "0x01${RL#0x}${ML#0x}" | sed 's/^0x//')")
SETTLED=0x$(python3 -I -c "import hashlib,sys; print(hashlib.sha256(bytes.fromhex(sys.argv[1][2:])).hexdigest())" "$ID")
echo "   batch id $ID, the stream must settle $SETTLED" >&2

echo "== 4. publish the batch of the two smoke statements" >&2
STEP_SIG=$(cast sig "step(uint256,bytes,bytes)")
# the calls are sent by JSON-RPC from python, not as `cast` arguments: one step's calldata is over 200 KB of hex, more than the operating
# system allows in one command-line argument
[ "$(cast call "$STREAM" "verified(bytes32)(bool)" "$SETTLED" --rpc-url "$RPC")" = false ] || { echo "the batch is settled before the run" >&2; exit 1; }
python3 -I - "$RPC" "$STREAM" "test/fixtures/bridge-gen2/batch/calls" "$STEP_SIG" "batch" <<'PY' >&2
import json, sys, time, urllib.request
rpc, stream, calls, sig, guest = sys.argv[1:]
FROM = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"  # anvil account 0, unlocked on the anvil


def call(method, params):
    req = urllib.request.Request(rpc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"Content-Type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=600))
    if "error" in r:
        raise SystemExit("%s: %s" % (method, r["error"]))
    return r["result"]


def word(n):
    return n.to_bytes(32, "big")


def pad(b):
    return b + b"\0" * (-len(b) % 32)


def step_data(k, state, chunk):  # abi.encodeCall(step, (k, state, chunk)); sig is the 4-byte selector
    head = word(k) + word(96) + word(96 + 32 + len(pad(state)))
    return bytes.fromhex(sig[2:]) + head + word(len(state)) + pad(state) + word(len(chunk)) + pad(chunk)


def decode_bytes(ret):  # abi.decode(ret, (bytes))
    b = bytes.fromhex(ret[2:])
    off = int.from_bytes(b[:32], "big")
    n = int.from_bytes(b[off:off + 32], "big")
    return b[off + 32:off + 32 + n]


def send(data, label):
    ret = call("eth_call", [{"from": FROM, "to": stream, "data": "0x" + data.hex()}, "latest"])
    h = call("eth_sendTransaction", [{"from": FROM, "to": stream, "gas": hex(16777216), "data": "0x" + data.hex()}])
    rc = None
    for _ in range(600):  # the anvil mines at once, but the receipt may come a moment after the hash
        rc = call("eth_getTransactionReceipt", [h])
        if rc is not None:
            break
        time.sleep(0.1)
    assert rc is not None, "%s: no receipt" % label
    assert int(rc["status"], 16) == 1, "%s failed" % label
    print("  %s %s: gasUsed %d" % (guest, label, int(rc["gasUsed"], 16)))
    return decode_bytes(ret)


ls = open(calls).read().splitlines()
state = send(bytes.fromhex(json.loads(ls[0])["data"][2:]), "begin")
for i, line in enumerate(ls[1:]):
    d = json.loads(line)
    assert d["step"] == i, "calls file out of order"
    state = send(step_data(i, state, bytes.fromhex(d["chunk"][2:])), "step %d" % i)
assert state == b"", "the last step returned a state"
PY
[ "$(cast call "$STREAM" "verified(bytes32)(bool)" "$SETTLED" --rpc-url "$RPC")" = true ] || { echo "the stream did not settle the batch of the two smoke statements" >&2; exit 1; }
echo "  settled $SETTLED" >&2
# a guest's statement on its own is not what the stream holds
for g in relay mint; do
  [ "$(cast call "$STREAM" "verified(bytes32)(bool)" "0x$(pv_sha $g)" --rpc-url "$RPC")" = false ] || { echo "the stream settled the $g statement itself" >&2; exit 1; }
done

echo "== 5. the four constants of script/DeployBridgeGateGen2.s.sol" >&2
STREAM_C=$(cast to-check-sum-address "$STREAM")
cat <<EOF
    address internal constant BATCH_STREAM_PIN = $STREAM_C;
    bytes32 internal constant BATCH_STREAM_CODEHASH_PIN = $STREAM_H;
    bytes32 internal constant RELAY_ZIREN_KEY_PIN = $RELAY_K;
    bytes32 internal constant MINT_ZIREN_KEY_PIN = $MINT_K;
EOF
if [ "$WRITE" = 1 ]; then
  python3 -I - script/DeployBridgeGateGen2.s.sol "$STREAM_C" "$STREAM_H" "$RELAY_K" "$MINT_K" <<'PY'
import re, sys
path, stream, stream_h, relay_k, mint_k = sys.argv[1:]
s = open(path).read()
for name, typ, val in (("BATCH_STREAM_PIN", "address", stream), ("BATCH_STREAM_CODEHASH_PIN", "bytes32", stream_h),
                       ("RELAY_ZIREN_KEY_PIN", "bytes32", relay_k), ("MINT_ZIREN_KEY_PIN", "bytes32", mint_k)):
    pat = re.compile(r"(%s internal constant %s = )[^;]*;" % (typ, name))
    assert len(pat.findall(s)) == 1, name
    s = pat.sub(lambda m: m.group(1) + val + ";", s)
open(path, "w").write(s)
PY
  echo "written into script/DeployBridgeGateGen2.s.sol; rebuilding" >&2
  forge build > "$W/build2.log" 2>&1 || true
  grep -q "^Error: Compiler run failed" "$W/build2.log" && { tail -n 30 "$W/build2.log" >&2; echo "the compiler failed after writing the pins" >&2; exit 1; }
  echo "done. Review: git diff script/DeployBridgeGateGen2.s.sol slow-mode/; then run the test suites (BridgeGen2RealGuests recomputes the pins)." >&2
else
  echo "(not written: run with --write to put them into script/DeployBridgeGateGen2.s.sol)" >&2
fi
