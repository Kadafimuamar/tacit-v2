#!/usr/bin/env bash
# A maker fetches another maker's three files from the address its share named (the `Shared` event's uri).
#   checker-fetch.sh <seed> <slot> <dir>
# Reads the uri from the chain and downloads <uri>/share.lock, <uri>/checked.bin and <uri>/proof.bin with curl
# (it resumes a broken download). Checks nothing: checker-check.sh does.
. "$(dirname "$0")/lib.sh"
seed=${1:?the seed of the lock}; slot=${2:?the slot of the share}; dir=${3:?the directory to download to}
members "$seed"; maker=${MAKERS[$slot]:?no such slot}
topic=$(cast keccak "Shared(bytes32,address,bytes32,uint8,string)")
data=$(cast logs --rpc-url "$ETH_RPC_URL" --from-block "$DRAWN_AT" --address "$GATE" "$topic" "$seed" "$(cast abi-encode 'f(address)' "$maker")" | awk '/^ *data:/{print $2}' | tail -1)
[ -n "$data" ] || die "slot $slot's maker $maker has put no share in"
uri=$(cast abi-decode "f()(bytes32,uint8,string)" "$data" | sed -n 3p | sed 's/^"//; s/"$//')
echo "slot $slot maker $maker uri $uri"
mkdir -p "$dir"
for name in checked.bin proof.bin share.lock; do
  curl -sS -f -L -C - -A curl -o "$dir/$name" "${uri%/}/$name" || die "could not fetch ${uri%/}/$name"
done
ls -l "$dir"
