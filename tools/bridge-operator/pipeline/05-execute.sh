#!/bin/bash
# Executor only, both zkVMs: runs one statement in the SP1 executor and in the Ziren executor (the pinned ELFs), checks that each
# commits exactly the step's pv.hex, and records cycles, wall time and peak memory. Nothing is proved. Use it before proving a
# step, and to measure what a step costs (a step the Ziren build cannot run, such as one over the guest's input region, stops here
# in seconds instead of inside a proof of hours).
#
#   05-execute.sh <step dir> <statement: step-NNNN | mint> <work dir>
#
# Needs SP1_HOST, ZIREN_BIN, ZIREN_ELF (lib.sh). EXEC_ONLY=sp1 or EXEC_ONLY=ziren runs one of the two.
# Writes <work dir>/statements/<statement>/exec/: sp1.txt, ziren.log, their .time and .stage files, and summary.txt:
#   sp1   cycles <n> wall_s <s> maxrss_kb <kB>
#   ziren cycles <n> wall_s <s> maxrss_kb <kB>
. "$(dirname "$0")/lib.sh"
[ $# -eq 3 ] || { sed -n 2,13p "$0" >&2; exit 2; }
statement "$1" "$2"; W=$3; NAME=$2
D=$W/statements/$NAME/exec; mkdir -p "$D"; cd "$D"
hexof "$PV" > pv.hex
: > summary.txt
field() { sed -n "s/.* $2 \([^ ]*\).*/\1/p" "$1"; }
if [ "${EXEC_ONLY:-sp1}" = sp1 ]; then
  : "${SP1_HOST:?set SP1_HOST}"
  ELF=$REPO/contracts/sp1/pool-s/elf/pool_s_$GUEST
  needfile "$SP1_PIN" "$ELF"
  ELF_SHA=$(jget "$SP1_PIN" "${GUEST}_elf_sha256")
  [ "$(sha "$ELF")" = "$ELF_SHA" ] || die "elf/pool_s_$GUEST is not the pinned ELF"
  say "$NAME: SP1 executor ($GUEST guest)"
  timed sp1-exec sp1.txt "$SP1_HOST" execute "$ELF" "$ELF_SHA" "$STREAM" --expect "$PV" || die "the SP1 executor refused $NAME (see $D/sp1.txt)"
  grep -q '^public values == --expect' sp1.txt || die "the SP1 guest committed other values than $PV"
  echo "sp1   cycles $(sed -n 's/^EXECUTE .* items, \([0-9]*\) cycles.*/\1/p' sp1.txt) wall_s $(field sp1.txt.stage wall_s) maxrss_kb $(field sp1.txt.stage maxrss_kb)" >> summary.txt
fi
if [ "${EXEC_ONLY:-ziren}" = ziren ]; then
  : "${ZIREN_BIN:?set ZIREN_BIN}" "${ZIREN_ELF:?set ZIREN_ELF}"
  needfile "$ZIREN_PIN" "$ZIREN_ELF/pool_s_${GUEST}_ziren"
  [ "$(sha "$ZIREN_ELF/pool_s_${GUEST}_ziren")" = "$(jget "$ZIREN_PIN" "$GUEST.elf_sha256")" ] || die "pool_s_${GUEST}_ziren is not the pinned ELF"
  say "$NAME: Ziren executor ($GUEST guest)"
  timed ziren-exec ziren.log env RUST_LOG=info RUST_MIN_STACK=67108864 "$ZIREN_BIN/exec_dump" "$ZIREN_ELF/pool_s_${GUEST}_ziren" "$STREAM" --expect pv.hex \
    || die "the Ziren executor refused $NAME (see $D/ziren.log)"
  grep -q '^EXEC_OK' ziren.log || die "no EXEC_OK in $D/ziren.log"
  [ "$(sed -n 's/^PV_HEX //p' ziren.log)" = "$(cat pv.hex)" ] || die "the Ziren guest committed other values than $PV"
  echo "ziren cycles $(sed -n 's/^EXEC_OK cycles=\([0-9]*\).*/\1/p' ziren.log) wall_s $(field ziren.log.stage wall_s) maxrss_kb $(field ziren.log.stage maxrss_kb)" >> summary.txt
fi
cat summary.txt
