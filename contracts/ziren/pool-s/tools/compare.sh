#!/usr/bin/env bash
# Runs every stream in $1 (default ../streams) through BOTH builds: the Ziren guests (../host, hardened c7e7058 executor) and the
# frozen SP1 ELFs (../sp1-exec, sha256 checked against elf-vkey-pin.json). For an accepted witness each must commit exactly the
# public values the native guest logic computed (<name>.pv.hex); for a *-refused witness each must abort. Writes one log per
# run into $2 (default ./results) and a summary line per run.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
streams=$(realpath "${1:-$here/../streams}")
out=$(realpath -m "${2:-$PWD/results}")
mkdir -p "$out"
# ZIREN_HOST: the host to run (default this checkout's; point it at another build of pool-s-ziren-host to run other ELFs)
zh="${ZIREN_HOST:-$here/../host/target/release/pool-s-ziren-host}"
sx="$here/../sp1-exec/target/release/pool-s-sp1-exec"
pin="$here/../../../sp1/pool-s/elf-vkey-pin.json"
elf="$here/../../../sp1/pool-s/elf"
sha() { grep "\"$1_elf_sha256\"" "$pin" | cut -d'"' -f4; }
for w in relay-trivial relay-rich mint-trivial mint-rich relay-noop-refused mint-noop-refused; do
  g=${w%%-*}
  case $w in
    *refused) zx=(); sp=(--expect-refused) ;;
    *) zx=(--expect "$streams/$w.pv.hex"); sp=(--expect "$streams/$w.pv.hex") ;;
  esac
  RUST_LOG=info "$zh" "$g" "$streams/$w.stream" "${zx[@]}" --write-elf "$out/ziren-$g.elf" > "$out/ziren-$w.log" 2>&1; zs=$?
  "$sx" "$elf/pool_s_$g" "$(sha "$g")" "$streams/$w.stream" "${sp[@]}" > "$out/sp1-$w.log" 2>&1; ss=$?
  zc=$(grep -o '[0-9]* cycles' "$out/ziren-$w.log" | head -1); sc=$(grep -o '[0-9]* cycles' "$out/sp1-$w.log" | head -1)
  case $w in
    *refused) ok=$([ $zs -ne 0 ] && [ $ss -eq 0 ] && grep -q '^refused' "$out/sp1-$w.log" && echo BOTH-REFUSE || echo MISMATCH) ;;
    *) ok=$([ $zs -eq 0 ] && [ $ss -eq 0 ] && echo PV-IDENTICAL || echo MISMATCH) ;;
  esac
  echo "$w: $ok | ziren exit $zs ${zc:-no cycles} | sp1 exit $ss ${sc:-no cycles}" | tee -a "$out/summary.txt"
done
(cd "$out" && sha256sum ziren-relay.elf ziren-mint.elf | tee -a summary.txt)
