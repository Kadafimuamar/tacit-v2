#!/bin/bash
# Publishes a batch on the hash leg's stream: `begin`, then one `step` call per line of the calls file, one transaction each, with
# the repo's own publisher (contracts/poolv2/script/PublishStream.s.sol, unchanged). Anyone may send them: the stream gives the
# sender no right. The number of transactions is not assumed here: it is the calls file's line count, which must be the stream's
# own STEPS() plus one (ten with the stream as re-cut on 2026-12-27: begin and nine steps, one stage segment each; six with the
# packed stream before it). A re-cut changes nothing in this script: the cut is chosen in 30-ziren-batch.sh, from the stream's PLAN_HASH.
#
#   RPC_URL=<url> 50-publish.sh <work dir> <forge key options...>      e.g. --private-key 0x.. | --account <keystore name>
#
# STREAM names the stream (default: the batch stream DeployBridgeGateGen2 pins, read from slow-mode/pins-bridge-batch-v1.json).
# PUBLISH_FLAGS adds forge flags (--resume after a run that stopped part way).
# Needs forge and cast on PATH and a built contracts/poolv2 (`forge build`). Checks, and stops at the first that fails:
#   * the stream has code, and on chain id 1 its code hash is the pinned one;
#   * the batch is not settled yet (if it is, nothing is sent and the script ends well);
#   * PublishStream runs every call against the node first and refuses to send a proof the stream would not settle;
#   * the calls file holds begin and exactly the stream's STEPS() steps;
#   * after the transactions the stream holds verified[sha256(batch id)], every one of them succeeded, there are as many receipts
#     as lines in the calls file, and none used more than 16,777,216 gas.
# Writes <work dir>/batch/publish.log and publish.gas (gas used per transaction).
# PublishStream reads its calls file only from a folder foundry.toml lets scripts read, so the file is copied to
# contracts/poolv2/slow-mode/ for the run and removed after it.
. "$(dirname "$0")/lib.sh"
[ $# -ge 1 ] || { sed -n 2,15p "$0" >&2; exit 2; }
W=$1; shift
need forge cast
: "${RPC_URL:?set RPC_URL}"
B=$W/batch
[ -f "$B/ok" ] || die "no finished batch in $B (30-ziren-batch.sh)"
needfile "$B/stream/calls" "$B/batch.json" "$STREAM_PIN"
P=$REPO/contracts/poolv2
STREAM=${STREAM:-$(python3 -I -c "
import json, sys
e = [p for p in json.load(open(sys.argv[1]))['pins'] if p['name'] == 'ZkShrinkStreamBatch']
assert len(e) == 1
print(e[0]['address'])" "$STREAM_PIN")}
PIN_HASH=$(python3 -I -c "
import json, sys
print([p for p in json.load(open(sys.argv[1]))['pins'] if p['name'] == 'ZkShrinkStreamBatch'][0]['codeHash'])" "$STREAM_PIN")
DIGEST=$(jget "$B/batch.json" stream_digest)
CHAIN_ID=$(cast chain-id --rpc-url "$RPC_URL") || die "the node at RPC_URL does not answer"
[ "$(cast code "$STREAM" --rpc-url "$RPC_URL")" != 0x ] || die "no code at the stream $STREAM on chain $CHAIN_ID"
GOT_HASH=$(cast codehash "$STREAM" --rpc-url "$RPC_URL")
if [ "$CHAIN_ID" = 1 ] || [ -z "${STREAM_ANY_CODE:-}" ]; then
  [ "$GOT_HASH" = "$PIN_HASH" ] || die "the stream's code hash is $GOT_HASH, the pin is $PIN_HASH (set STREAM_ANY_CODE=1 off mainnet to publish to another stream)"
fi
if [ "$(cast call "$STREAM" 'verified(bytes32)(bool)' "$DIGEST" --rpc-url "$RPC_URL")" = true ]; then
  say "already settled, nothing sent: $DIGEST"; exit 0
fi
TXS=$(grep -c . "$B/stream/calls")
STEPS=$(cast call "$STREAM" 'STEPS()(uint256)' --rpc-url "$RPC_URL" | cut -d' ' -f1)
[ "$TXS" = "$((STEPS + 1))" ] || die "the calls file holds $TXS calls, the stream takes begin and $STEPS steps: the proof was cut for another plan"
TMP=slow-mode/.publish-$$-${DIGEST:2:16}.calls
cp "$B/stream/calls" "$P/$TMP"
trap 'rm -f "$P/$TMP"' EXIT
say "publishing the batch in $TXS transactions (stream $STREAM, chain $CHAIN_ID, digest $DIGEST)"
rc=0
# the flags PublishStream.s.sol documents: one transaction at a time, the node's estimate plus 5 % for each (forge's default of
# 130 % puts the largest step over 16,777,216), no questions to outside services about the addresses
( cd "$P" && STREAM=$STREAM CALLS=$TMP CHAIN_ID=$CHAIN_ID forge script script/PublishStream.s.sol --rpc-url "$RPC_URL" "$@" \
    --broadcast --offline --skip-simulation --gas-estimate-multiplier 105 --slow ${PUBLISH_FLAGS:-} ) > "$B/publish.log" 2>&1 || rc=$?
[ $rc = 0 ] || { tail -n 25 "$B/publish.log" >&2; die "PublishStream failed (see $B/publish.log; a run that stopped part way goes on with PUBLISH_FLAGS=--resume and the same command)"; }
[ "$(cast call "$STREAM" 'verified(bytes32)(bool)' "$DIGEST" --rpc-url "$RPC_URL")" = true ] || die "the $TXS calls ran but the stream does not hold $DIGEST"
python3 -I - "$P/broadcast/PublishStream.s.sol/$CHAIN_ID/run-latest.json" "$TXS" > "$B/publish.gas" <<'PY' || die "a publication transaction is missing, failed, or used more than 16,777,216 gas"
import json, sys
r = json.load(open(sys.argv[1]))["receipts"]
gas = [int(x["gasUsed"], 16) for x in r]
assert len(gas) == int(sys.argv[2]) and all(int(x["status"], 16) == 1 for x in r), r
assert max(gas) <= 16777216, gas
for k, x in enumerate(r):
    print("begin" if k == 0 else "step %d" % (k - 1), "gasUsed", gas[k], "block", int(x["blockNumber"], 16), "tx", x["transactionHash"], "from", x["from"])
print("total", sum(gas))
PY
cat "$B/publish.gas" >&2
say "settled: $DIGEST"
