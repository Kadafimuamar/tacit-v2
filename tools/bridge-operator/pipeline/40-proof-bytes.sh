#!/bin/bash
# `proofBytes` for each statement of a batch, exactly as BridgeDualVerifier reads it:
#   uint16 count || uint16 index || the siblings from the leaf up to the root, 32 bytes each || the 512-byte BLS proof
#
#   40-proof-bytes.sh <work dir> [<statement>...]      default: every statement of the batch
#
# Needs <work dir>/batch/batch.json (30-ziren-batch.sh) and each statement's sp1/proof.hex (10-sp1-leg.sh, its `ok`).
# Writes <work dir>/statements/<statement>/{publicValues.hex,proofBytes.hex}: the two arguments of BridgeGate.attestReflection
# (a relay step) or the first two of bridgeMint (the mint). Refuses a statement whose two legs were proved on different public values.
. "$(dirname "$0")/lib.sh"
[ $# -ge 1 ] || { sed -n 2,9p "$0" >&2; exit 2; }
W=$1; shift
needfile "$W/batch/batch.json" "$W/batch/order"
[ $# -gt 0 ] || mapfile -t names < "$W/batch/order"
[ $# -eq 0 ] || names=("$@")
for n in "${names[@]}"; do
  S=$W/statements/$n
  [ -f "$S/sp1/ok" ] || die "$n has no finished BLS proof ($S/sp1/ok): run 10-sp1-leg.sh first"
  needfile "$S/sp1/proof.hex" "$S/sp1/out/pv.hex" "$S/ziren/pv.hex"
  [ "$(hexof "$S/sp1/out/pv.hex")" = "$(hexof "$S/ziren/pv.hex")" ] || die "$n: the SP1 and the Ziren proof commit different public values"
  hexof "$S/sp1/out/pv.hex" > "$S/publicValues.hex"
  python3 -I "$PIPE/batch.py" proof "$W/batch/batch.json" "$n" "$S/publicValues.hex" "$S/sp1/proof.hex" "$S/proofBytes.hex" || die "$n: proofBytes not built"
done
