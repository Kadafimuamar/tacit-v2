#!/usr/bin/env bash
# The local rehearsal: sends the regtest headers the relay lacks, up to <height>, in one `advanceTip`.
set -euo pipefail
. "$(dirname "$0")/env.sh"
to=${1:?the height to feed up to}
have=$(cast call --rpc-url "$ETH_RPC_URL" "$RELAY" "tipHeight()(uint256)" | awk '{print $1}')
[ "$to" -gt "$have" ] || { echo "relay at $have"; exit 0; }
headers=$(node "$OPSDIR/btc.mjs" headers $((have + 1)) "$to")
out=$(cast send --rpc-url "$ETH_RPC_URL" --private-key "$(cat "$KEY_FILE")" "$RELAY" "advanceTip(bytes)" "$headers" 2>&1) || { echo "$out" | tail -3; exit 1; }
echo "relay $((have + 1))..$to tx $(awk '/^transactionHash/{print $2}' <<<"$out") fedUntil $(cast call --rpc-url "$ETH_RPC_URL" "$RELAY" "fedUntil()(uint64)" | awk '{print $1}') quarantineEnd $(cast call --rpc-url "$ETH_RPC_URL" "$RELAY" "quarantineEnd()(uint64)" | awk '{print $1}')"
