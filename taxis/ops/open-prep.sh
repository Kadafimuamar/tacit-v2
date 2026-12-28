#!/usr/bin/env bash
# A redeemer: write the `.share` record `taxis open` reads beside one maker's file, from that maker's checked share.
#   open-prep.sh <seed> <slot> <checked.bin> <share.lock>
# Writes <share.lock>.share: the share's point, its proof of possession and the maker's account (three lines), only if
# the point is the one the gate holds for that slot. `taxis open --output-key <the gate's outputKeyOf(seed)>` then
# refuses any set of files whose shares do not add up to the lock's key.
. "$(dirname "$0")/lib.sh"
seed=${1:?the seed of the lock}; slot=${2:?the slot}; checked=${3:?the checked share (checked.bin)}; file=${4:?the share file}
members "$seed"
[ "$(wc -c <"$checked" | tr -d ' ')" = 1041 ] || die "$checked is not a checked share (1,041 bytes)"
hex=$(hexfile "$checked")
point=${hex:0:66}; sig=${hex:66:128}
on=$(call "$GATE" "shares(bytes32,uint256)(bytes32,uint8)" "$seed" "$slot")
x=$(sed -n 1p <<<"$on"); prefix=$(sed -n 2p <<<"$on" | awk '{print $1}')
[ "0x${point:2}" = "$x" ] && [ "$((16#${point:0:2}))" = "$prefix" ] || die "the point of $checked is not the share the gate holds for slot $slot"
maker=$(lower <<<"${MAKERS[$slot]#0x}")
printf '%s\n%s\n%s\n' "$point" "$sig" "$maker" > "$file.share"
echo "wrote $file.share (point 0x$point, maker 0x$maker)"
