#!/usr/bin/env bash
# The local rehearsal's clock: moves both chains on together, so the header relay stays fed.
#   tick.sh <n>
# One tick: 50 Ethereum blocks 12 seconds apart on the fork (`anvil_mine`), then one regtest block dated to the fork's
# time (`setmocktime` + `generatetoaddress`), then the header to the relay (`advanceTip`, sent by the feeder key).
# Prints one line a tick. Every tick is a move of time and of block numbers: the run's log lists them.
set -euo pipefail
. "$(dirname "$0")/env.sh"
n=${1:?how many ticks}
for _ in $(seq "$n"); do
  cast rpc --rpc-url "$ETH_RPC_URL" anvil_mine 0x32 0xc >/dev/null
  t=$(ethtime)
  bcli setmocktime "$t"
  bcli generatetoaddress 1 "$(cat "$RUN/btc.miner")" >/dev/null
  h=$(bcli getblockcount)
  if [ -n "${RELAY:-}" ]; then
    out=$(KEY_FILE=$RUN/keys/feeder.key "$LOCAL/feed-one.sh" "$h")
  else out="no relay yet"; fi
  echo "tick: ethereum block $(ethblock) time $(ethtime), bitcoin block $h time $t, $out"
done
