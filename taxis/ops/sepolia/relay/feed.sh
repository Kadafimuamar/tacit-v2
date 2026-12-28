#!/usr/bin/env bash
# Keeps a BitcoinHeaderRelay on an Ethereum test chain at signet's tip: sends the headers it lacks with `advanceTip`.
#   feed.sh <relay> <key file> [once]
# The key file holds the hex private key of an account with a little ETH for gas (never printed). Anyone may feed a relay.
# env: SEPOLIA_RPC (default https://ethereum-sepolia-rpc.publicnode.com), SIGNET_API (default https://mempool.space/signet/api),
#      BATCH (headers in one transaction, default 12), EVERY (seconds between looks, default 45)
# The relay counts as fed for 30 minutes more for each block its tip gains, up to 3 hours ahead: if nothing is sent for longer,
# its next tip change starts a quarantine of 7,200 Ethereum blocks (`fedUntil`, `quarantineEnd`). Each line of output is one look.
# A reorg of signet is followed: the headers are sent from the highest block the relay and the explorer both hold.
set -u
RPC=${SEPOLIA_RPC:-https://ethereum-sepolia-rpc.publicnode.com}
API=${SIGNET_API:-https://mempool.space/signet/api}
BATCH=${BATCH:-12}; EVERY=${EVERY:-45}
relay=${1:?the relay}; keyfile=${2:?the key file}; once=${3:-}
get() { curl -sS -f -m 20 -A curl "$API$1" 2>/dev/null; }
rev() { printf '%s' "$1" | fold -w2 | tac | tr -d '\n'; }
num() { cast call --rpc-url "$RPC" "$relay" "$@" 2>/dev/null | awk '{print $1}'; }
look() {
  local relayTip tip from hash known n hdr headers="" to out fed now
  relayTip=$(num "tipHeight()(uint256)"); tip=$(get /blocks/tip/height)
  [[ "$relayTip" =~ ^[0-9]+$ && "$tip" =~ ^[0-9]+$ ]] || { echo "$(date -u +%FT%TZ) could not read the relay or the explorer"; return 1; }
  from=$(( relayTip < tip ? relayTip : tip ))
  # the highest block both hold
  while :; do
    hash=$(get "/block-height/$from") || return 1
    known=$(num "blockHeight(bytes32)(uint256)" "0x$(rev "$hash")")
    [ "$known" = "$from" ] && break
    from=$((from - 1))
    [ $((relayTip - from)) -gt 200 ] && { echo "$(date -u +%FT%TZ) the relay and the explorer share no block in 200: stopping"; return 2; }
  done
  fed=$(num "fedUntil()(uint64)"); now=$(date -u +%s)
  if [ "$tip" -le "$from" ]; then
    echo "$(date -u +%FT%TZ) relay $relayTip signet $tip: nothing to send (fed for $(( (fed - now) / 60 )) min more)"; return 0
  fi
  to=$(( from + BATCH < tip ? from + BATCH : tip ))
  for ((n = from + 1; n <= to; n++)); do
    hash=$(get "/block-height/$n") || return 1
    hdr=$(get "/block/$hash/header") || return 1
    [[ "$hdr" =~ ^[0-9a-f]{160}$ ]] || { echo "$(date -u +%FT%TZ) bad header at $n"; return 1; }
    headers+=$hdr
  done
  out=$(cast send --rpc-url "$RPC" --private-key "$(cat "$keyfile")" "$relay" "advanceTip(bytes)" "0x$headers" 2>&1)
  if grep -q "^status *1" <<<"$out"; then
    echo "$(date -u +%FT%TZ) sent $((from + 1))..$to tx $(awk '/^transactionHash/{print $2}' <<<"$out") gas $(awk '/^gasUsed/{print $2}' <<<"$out") block $(awk '/^blockNumber/{print $2}' <<<"$out") (signet $tip, fed until $(num "fedUntil()(uint64)"), quarantine end $(num "quarantineEnd()(uint64)"))"
  else
    echo "$(date -u +%FT%TZ) advanceTip $((from + 1))..$to failed: $(tr '\n' ' ' <<<"$out" | cut -c1-300)"; return 1
  fi
}
while :; do
  look
  [ -n "$once" ] && exit 0
  sleep "$EVERY"
done
