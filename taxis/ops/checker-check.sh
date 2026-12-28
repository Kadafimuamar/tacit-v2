#!/usr/bin/env bash
# A maker checks another maker's share before vouching for it (`TaxisSeatDraw.vouch`), within LIST_BLOCKS of the draw.
#   checker-check.sh <seed> <slot> <dir> [send]
# <dir> holds that maker's share.lock, checked.bin and proof.bin. One command does the whole check, `taxis check-share`,
# with every other value read from the chain here (the draw's CHECK_VKEY, the gate's header(seed), that slot's maker and
# commitment, the lock's beacon):
#   - the proof (512 bytes, Groth16 under the sealed key, no other kind) verifies for the draw's CHECK_VKEY and for
#     exactly the public values cut from checked.bin;
#   - the lock's statement, encoded here, gives the gate's own header word for word;
#   - the whole file passes `check_share` with those values, the lock's beacon and that maker's commitment.
# It prints the three arguments of `vouch` only when all of it passed, and the note among them is made of the bytes it
# checked. Then this script holds that note to the chain's and prints the vouch; with `send` as the last word it sends it.
# Machine and time at a lock's real size: see the README ("What a checker's machine needs").
# Run on your own share before you send it (the chain has no note yet): it prints the line and sends nothing.
# Keep the three files: a vouch says you do.
. "$(dirname "$0")/lib.sh"
seed=${1:?the seed of the lock}; slot=${2:?the slot of the share}; dir=${3:?the directory with the three files}; do_send=${4:-}
members "$seed"; [ -n "${MAKERS[$slot]:-}" ] || die "no such slot"
[ ! -e "$dir/proof.json" ] || echo "note: $dir/proof.json is another kind of proof and is not read; the proof is proof.bin" >&2
args=$(check_share "$seed" "$slot" "$dir") || die "FAIL: the share does not pass. Do not vouch"
mine=${args##* }
note=$(word "$DRAW" "noteOf(bytes32,uint256)(bytes32)" "$seed" "$slot")
if [ "$note" = 0x0000000000000000000000000000000000000000000000000000000000000000 ]; then
  echo "ok: the proof verifies and the file passes; its note is $mine. The chain holds no note for slot $slot yet: nothing to vouch for"
  exit 0
fi
[ "$mine" = "$note" ] || die "FAIL: these are not the files of the note on chain ($note): they give $mine. Do not vouch"
echo "ok: the proof verifies, the file passes, and they are the note's ($note)"
echo "vouch: cast send $DRAW 'vouch(bytes32,uint256,bytes32)' $args"
# shellcheck disable=SC2086
if [ "$do_send" = send ]; then send "$DRAW" "vouch(bytes32,uint256,bytes32)" $args; fi
