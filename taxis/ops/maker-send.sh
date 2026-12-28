#!/usr/bin/env bash
# A maker puts its checked share into the lock (`TaxisSeatGate.shareChecked`), within SHARE_BLOCKS of the draw.
#   maker-send.sh <seed> <out dir> <uri>
# <uri> is where the other makers and a later redeemer fetch share.lock, checked.bin and proof.bin: a base address
# under which those three names are found. Publish them there before sending; keep them there while the lock holds a coin.
# To hold your own share to the check the others will run before you send it: checker-check.sh <seed> <your slot> <out dir>.
. "$(dirname "$0")/lib.sh"
seed=${1:?the seed of the lock}; out=${2:?the directory with checked.bin and proof.bin}; uri=${3:?where the three files are published}
[ "$(wc -c <"$out/checked.bin")" = 1041 ] || die "checked.bin is not 1041 bytes"
[ ! -e "$out/job.bin" ] || die "job.bin is still there: make the proof first (maker-prove.sh deletes it)"
if [ -f "$out/seed.path" ]; then
  rseed=$(cat "$out/seed.path")
  [ ! -e "$rseed" ] || die "the seed file $rseed is still there: delete it and remove it from any backup before the share is sent (with share.lock it opens this share)"
fi
[ -f "$out/proof.bin" ] || die "$out/proof.bin is not there: maker-prove.sh writes it (a proof.json is another kind of proof: it does not hide the share's scalar, and no checker takes it)"
[ "$(wc -c <"$out/proof.bin")" = 512 ] || die "proof.bin is not 512 bytes"
checked=$(hexfile "$out/checked.bin"); proofHash=$(sha256sum "$out/proof.bin" | cut -c1-64)
send "$GATE" "shareChecked(bytes32,bytes,bytes32,string)" "$seed" "0x$checked" "0x$proofHash" "$uri"
members "$seed"; slot=$(slot_of "$(me)")
note=$(word "$DRAW" "noteOf(bytes32,uint256)(bytes32)" "$seed" "$slot")
[ "$note" = "$(cast keccak "0x$checked$proofHash")" ] || die "the note on chain is not this share's"
echo "slot $slot note $note"
