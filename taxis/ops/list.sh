#!/usr/bin/env bash
# Anyone: list a lock whose every share and every vouch is in (`TaxisSeatGate.list`).
#   list.sh <seed>
# Adds up the shares' points as the chain holds them, makes the BIP-341 output key and sends it. Prints the key.
. "$(dirname "$0")/lib.sh"
seed=${1:?the seed of the lock}
n=$(word "$DRAW" "countOf(bytes32)(uint256)" "$seed")
[ "$(word "$DRAW" "complete(bytes32)(bool)" "$seed")" = true ] || die "$seed is not complete: a share or a vouch is missing (lock-state.sh)"
points=()
for ((i = 0; i < n; i++)); do
  s=$(call "$GATE" "shares(bytes32,uint256)(bytes32,uint8)" "$seed" "$i")
  x=$(sed -n 1p <<<"$s"); prefix=$(sed -n 2p <<<"$s" | awk '{print $1}')
  points+=("0$prefix${x#0x}")
done
key=$("$MAKER_TOOL" output-key "${points[@]}")
echo "output key $key"
send "$GATE" "list(bytes32,bytes32)" "$seed" "$key"
