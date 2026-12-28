#!/usr/bin/env bash
# A maker drawn for a lock makes its share's file (hours and about 29 GiB at a lock's real size).
#   maker-make.sh <seed> <seed dir> <out dir>
# <seed dir> is where maker-arm.sh kept the seeds. Reads the lock's header, beacon and this maker's commitment from the
# chain, and writes share.lock, checked.bin and job.bin into <out dir> (`taxis-ops-maker make`). Sends nothing.
# The seed file is deleted once the share is made: with share.lock, the seed alone is enough to work out the share's
# scalar. Its path is kept in <out dir>/seed.path (a path, no secret) so that maker-send.sh can refuse while it exists.
# The statement: TAXIS_VK_BIN=<tools/bridge/ceremony/groth16_vk.bin>, or TAXIS_TOY=1 for a test gate with toy words.
. "$(dirname "$0")/lib.sh"
seed=${1:?the seed of the lock}; seeds=${2:?the directory that keeps the seeds}; out=${3:?the directory to write to}
members "$seed"; who=$(me); slot=$(slot_of "$who")
[ -n "$slot" ] || die "$who is not a maker of $seed"
[ "$STATE" = 1 ] || die "$seed is not a drawn lock (state $STATE)"
rseed="$seeds/${COMMITMENTS[$slot]#0x}.hex"
[ -f "$rseed" ] || die "no seed file for the commitment ${COMMITMENTS[$slot]} in $seeds"
header=$(call "$GATE" "header(bytes32)(bytes)" "$seed")
echo "slot $slot of ${#MAKERS[@]}, commitment ${COMMITMENTS[$slot]}"
# shellcheck disable=SC2046
"$MAKER_TOOL" make $(statement) --header "$header" --maker "${who#0x}" --rseed "$rseed" --beacon "${BEACON#0x}" --out "$out"
printf '%s\n' "$rseed" > "$out/seed.path"
[ ! -e "$rseed" ] || die "the seed file $rseed is still there: delete it now and remove it from any backup (with share.lock it opens this share)"
