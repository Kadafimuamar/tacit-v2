#!/usr/bin/env bash
# Anyone: keep this epoch's randomness (`TaxisSeatDraw.keep`), from the block after the epoch's block 64 until the epoch ends.
#   keep.sh
# Reads that block's header from the node, checks that it hashes to the block's hash, and sends it. Needs `node`.
. "$(dirname "$0")/lib.sh"
e=$(word "$DRAW" "epoch()(uint256)"); span=$(word "$DRAW" "SPAN()(uint256)")
b=$((e * span + 64)); now=$(cast block-number --rpc-url "$ETH_RPC_URL")
rand=$(word "$DRAW" "randOf(uint256)(bytes32)" "$e")
[ "$rand" = 0x0000000000000000000000000000000000000000000000000000000000000000 ] || { echo "epoch $e: already kept ($rand)"; exit 0; }
[ "$now" -gt "$b" ] || die "epoch $e: too soon. The randomness is block $b's, kept from block $((b + 1)); the chain is at $now"
hash=$(cast block "$b" -f hash --rpc-url "$ETH_RPC_URL")
# the header as `cast` encodes it, or, when that does not hash to the block's hash (a cast older than the chain's newest
# fork leaves the newest fields out), as header.mjs encodes it from the node's JSON. Only a header that hashes to the
# block's hash is sent.
header=""
for h in $(cast block "$b" --raw --rpc-url "$ETH_RPC_URL" 2>/dev/null || true) $(node "$OPS/header.mjs" "$ETH_RPC_URL" "$b"); do
  if [ "$(cast keccak "$h")" = "$hash" ]; then header=$h; break; fi
done
[ -n "$header" ] || die "no encoding of block $b's header hashes to the block's hash $hash: this chain's header has a field neither cast nor header.mjs knows"
echo "epoch $e, block $b, hash $hash"
send "$DRAW" "keep(bytes)" "$header"
echo "kept $(word "$DRAW" "randOf(uint256)(bytes32)" "$e")"
