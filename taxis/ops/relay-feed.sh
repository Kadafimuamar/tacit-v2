#!/usr/bin/env bash
# Anyone: give the header relay the Bitcoin headers it lacks (`advanceTip`). A relay that gains no block for three hours
# starts a quarantine of 7,200 Ethereum blocks at its next tip change, and nothing issues until it ends: keep it fed.
#   relay-feed.sh [loop]
# Bitcoin is read through btc.mjs (BITCOIN_RPC or ESPLORA). BATCH is the most headers in one transaction (default 12),
# EVERY the seconds between looks with `loop` (default 60). Follows a reorg: sends from the highest block both hold.
. "$(dirname "$0")/lib.sh"
batch=${BATCH:-12}; every=${EVERY:-60}
look() {
  local have tip from to headers
  have=$(word "$RELAY" "tipHeight()(uint256)"); tip=$(node "$OPS/btc.mjs" tip)
  from=$(( have < tip ? have : tip ))
  while [ "$(word "$RELAY" "blockHeight(bytes32)(uint256)" "$(node "$OPS/btc.mjs" hash "$from")")" != "$from" ]; do
    from=$((from - 1)); [ $((have - from)) -le 200 ] || die "the relay and the Bitcoin source share no block in 200"
  done
  if [ "$tip" -le "$from" ]; then echo "$(date -u +%FT%TZ) relay $have, bitcoin $tip: nothing to send"; return 0; fi
  to=$(( from + batch < tip ? from + batch : tip ))
  headers=$(node "$OPS/btc.mjs" headers $((from + 1)) "$to")
  echo "$(date -u +%FT%TZ) headers $((from + 1))..$to: $(send "$RELAY" "advanceTip(bytes)" "$headers") (fed until $(word "$RELAY" "fedUntil()(uint64)"), quarantine end $(word "$RELAY" "quarantineEnd()(uint64)"))"
}
if [ "${1:-}" = loop ]; then while :; do look || true; sleep "$every"; done; else look; fi
