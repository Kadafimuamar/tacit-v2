#!/usr/bin/env bash
# The asker: reserve its listed lock for itself, naming the size its payment will be of (`TaxisSeatGate.reserve`).
#   reserve.sh <output key> <sats> [<reference: 0x + 64 hex>]
# <sats> is one of the gate's sizes. The word `largest` in its place sends the call without a size, which reserves the
# largest size (1 BTC as pinned): name the size unless that is meant. Pays `fee()` in the fee token (approved here, up
# to MAX_FEE wei if set, else the fee read now plus a tenth). Once, for good: a reservation is never changed.
. "$(dirname "$0")/lib.sh"
key=${1:?the output key of the lock}; sats=${2:?the size in satoshis, or the word largest}; ref=${3:-0x0000000000000000000000000000000000000000000000000000000000000000}
who=$(me); fee=$(word "$GATE" "fee()(uint256)"); max=${MAX_FEE:-}
[ -n "$max" ] || max=$(node -e 'console.log((BigInt(process.argv[1]) * 11n / 10n).toString())' "$fee")
echo "fee now $fee wei of $TOKEN, at most $max"
send "$TOKEN" "approve(address,uint256)" "$GATE" "$max"
if [ "$sats" = largest ]; then
  send "$GATE" "reserve(bytes32,address,bytes32,address,uint256)" "$key" "$who" "$ref" "$TOKEN" "$max"
else
  send "$GATE" "reserve(bytes32,address,bytes32,uint64,address,uint256)" "$key" "$who" "$ref" "$sats" "$TOKEN" "$max"
fi
call "$GATE" "reservationOf(bytes32)(address,uint64,bytes32)" "$key" | tr '\n' ' ' | awk '{print "reserved for " $1 ", " $2 " sats, reference " $NF}'
