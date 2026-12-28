# Shared by the pipeline scripts (sourced, not run). No fixed paths: everything comes from the arguments and these variables.
#
#   REPO        the repo root (default: three folders above this file)
#   THREADS     RAYON_NUM_THREADS / GOMAXPROCS for the provers (default: the provers' own default, every core)
#               The Ziren prover also reads SHARD_BATCH_SIZE and RECORDS_AND_TRACES_CHANNEL_CAPACITY from the environment: they
#               set how many shards it holds at once, and with that its memory (README, "Ziren guest proofs side by side")
#   SP1_HOST    the built contracts/sp1/pool-s/bls-host binary (pool-s-bls-host), or pipeline/sp1-gpu-host's (pool-s-gpu-host):
#               the same arguments and files, the SP1 proof made on a GPU
#   SP1_EXPORT  the port's gnark export tool (crates/recursion/gnark-ffi/go/export, `go build -o export ./export`)
#   ZIREN_BIN   a folder holding exec_dump, prove_dump, zk_shrink, batch_stdin and vk_print (tools/bridge-gen2/build-prove.sh,
#               build-vkprint.sh, batch_stdin.rs), built from the pinned Ziren tree
#   ZIREN_ELF   a folder holding pool_s_relay_ziren, pool_s_mint_ziren and pool_s_batch_ziren
#   ZK_ORACLE   optional: the zk_oracle hook binary (the stages' reference verifier); run on the shrink proof when given
#
# A statement is named by its files in a step directory written by `bridge-operator`:
#   step-NNNN   step-NNNN.relay.stream + step-NNNN.pv.hex   (the relay guest)
#   mint        mint.stream + mint.pv.hex                   (the mint guest)
set -euo pipefail
PIPE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=${REPO:-$(cd "$PIPE/../../.." && pwd)}
SP1_PIN=$REPO/contracts/sp1/pool-s/elf-vkey-pin.json
ZIREN_PIN=$REPO/contracts/poolv2/test/fixtures/bridge-gen2/guests.json
SHAPE_PIN=$REPO/contracts/poolv2/test/fixtures/bridge-gen2/batch/shape.json
STREAM_PIN=$REPO/contracts/poolv2/slow-mode/pins-bridge-batch-v1.json
STREAM_SRC=$REPO/contracts/poolv2/vendor/bridge-gen2/ZkShrinkStreamBatch.sol
E2EZK=${E2EZK:-$REPO/tools/bridge-gen2/e2ezk}

die() { echo "pipeline: refused: $*" >&2; exit 1; }
say() { echo "== $*" >&2; }
need() { for t in "$@"; do command -v "$t" >/dev/null || die "need $t on PATH"; done; }
needfile() { for f in "$@"; do [ -f "$f" ] || die "no file $f"; done; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
jget() { python3 -I -c "import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2].split('.'): d=d[k]
print(d)" "$1" "$2"; }
# lowercase hex of a .pv.hex / .hex file, without 0x or white space
hexof() { tr -d ' \n\r' < "$1" | sed 's/^0x//' | tr A-F a-f; }

# statement <step dir> <name>: sets GUEST, STREAM, PV
statement() {
  local d=$1 n=$2
  case "$n" in
    step-[0-9][0-9][0-9][0-9]) GUEST=relay; STREAM=$d/$n.relay.stream; PV=$d/$n.pv.hex ;;
    mint) GUEST=mint; STREAM=$d/mint.stream; PV=$d/mint.pv.hex ;;
    *) die "a statement is step-NNNN or mint, not '$n'" ;;
  esac
  needfile "$STREAM" "$PV"
  # the manifest names the stream's sha256: a stream changed after the operator tool checked it is not proved
  if [ "$GUEST" = relay ] && [ -f "$d/manifest.json" ]; then
    local want
    want=$(python3 -I -c "import json,sys
m=json.load(open(sys.argv[1]))
print(next((s['stream_sha256'] for s in m['steps'] if s['stream']==sys.argv[2]), ''))" "$d/manifest.json" "$n.relay.stream")
    [ -z "$want" ] || [ "$want" = "$(sha "$STREAM")" ] || die "$STREAM is not the stream the manifest names (sha256 $(sha "$STREAM"), manifest $want)"
  fi
}

# timed <label> <log> <command...>: runs the command under /usr/bin/time -v; wall, CPU and peak memory go to <log>.time, one line to
# <log>.stage ("label wall_s user_s sys_s maxrss_kb exit")
timed() {
  local label=$1 log=$2; shift 2
  local rc=0
  /usr/bin/time -v -o "$log.time" "$@" > "$log" 2>&1 || rc=$?
  python3 -I - "$label" "$log.time" "$rc" > "$log.stage" <<'PY'
import re, sys
label, path, rc = sys.argv[1:]
t = open(path).read()
def f(p):
    m = re.search(p, t)
    return m.group(1) if m else "?"
w = f(r"Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): ([0-9:.]+)")
if w != "?":
    parts = [float(x) for x in w.split(":")]
    w = "%.1f" % sum(x * 60 ** i for i, x in enumerate(reversed(parts)))
print(label, "wall_s", w, "user_s", f(r"User time \(seconds\): ([0-9.]+)"), "sys_s", f(r"System time \(seconds\): ([0-9.]+)"),
      "maxrss_kb", f(r"Maximum resident set size \(kbytes\): ([0-9]+)"), "exit", rc)
PY
  cat "$log.stage" >&2
  return $rc
}

threads() { if [ -n "${THREADS:-}" ]; then export RAYON_NUM_THREADS=$THREADS GOMAXPROCS=$THREADS; fi; }
