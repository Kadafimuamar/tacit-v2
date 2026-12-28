#!/usr/bin/env bash
# Prints 0x and the raw 80-byte headers of signet heights <from>..<to>, oldest first, as one hex string.
#   fetch-headers.sh <from> <to>
# env: SIGNET_API (an Esplora API; default https://mempool.space/signet/api)
# Each header is fetched by its height's hash and must be 160 hex characters and name the header before it as its parent
# (bytes 4..35); whether the chain is signet's is the caller's to check against a second source.
set -euo pipefail
API=${SIGNET_API:-https://mempool.space/signet/api}
from=${1:?from}; to=${2:?to}
get() { # path: the body, retried
  local out
  for attempt in 1 2 3 4 5 6; do
    if out=$(curl -sS -f -m 20 -A curl "$API$1" 2>/dev/null) && [ -n "$out" ]; then printf '%s' "$out"; return 0; fi
    sleep $((attempt * 2))
  done
  echo "could not fetch $1" >&2; return 1
}
rev() { printf '%s' "$1" | fold -w2 | tac | tr -d '\n'; }
all=""; prev=""
for ((h = from; h <= to; h++)); do
  hash=$(get "/block-height/$h")
  hdr=$(get "/block/$hash/header")
  [[ "$hdr" =~ ^[0-9a-f]{160}$ ]] || { echo "bad header at $h" >&2; exit 1; }
  # the parent field is in internal byte order; the explorer's hash is reversed
  if [ -n "$prev" ] && [ "${hdr:8:64}" != "$(rev "$prev")" ]; then echo "the header at $h does not name the block at $((h - 1)) as its parent (a reorg while fetching?)" >&2; exit 1; fi
  all+=$hdr; prev=$hash
done
printf '0x%s\n' "$all"
