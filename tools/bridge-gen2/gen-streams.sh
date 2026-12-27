#!/bin/bash
# The generated part of the second-generation hash leg, from the batch guest's real zk shrink proof: the stream's calls, the stream's
# Solidity source (its SHAPE_HASH binds the batch guest's S0), and test/fixtures/bridge-gen2/guests.json: the batch guest's entry and
# the relay and mint guests' (their Ziren program keys are what BridgeDualVerifier holds; they have no stream of their own). python3
# only; the proof's packets are cut by tools/bridge-gen2/e2ezk/zkstream.py with --one-segment-per-tx: every stage segment is a
# transaction of its own, the plan the pool's stream has too (tools/pool-v2/gen-pool-stream.sh).
#
#   gen-streams.sh <e2ezk dir> <work dir> <repo contracts/poolv2 dir>
#
# <work dir>/batch/ holds what the box produced for the batch of the two smoke statements (relay first, then mint): zk_shrink.bin (its
# zk/zk_shrink.bin), public_values.bin (the batch guest's committed bytes: the 32-byte batch id), guest-key.txt (vk_print's output),
# elf.sha256. <work dir>/relay/ and <work dir>/mint/ hold each guest's guest-key.txt, elf.sha256 and public_values.bin (the guest's
# committed bytes, i.e. the gate's public values for its smoke statement). The reference fixture is the pool's n = 2 fixture in the
# repo (the shrink verifier is one fixed program: only S0's digest is the guest's); <work dir>/ref/machine.json is its AIR export
# (final-pin-2026-12-22/zk-run/fx/machine.json), which zkstream.py reads for the stage shapes.
#
# The script refuses unless the batch id in <work dir>/batch/public_values.bin is the one BridgeDualVerifier's formula gives for the
# two guests' keys and committed bytes (keccak by `cast`, so cast must be on PATH).
set -euo pipefail
E=${1:?e2ezk dir}; W=${2:?work dir}; R=${3:?contracts/poolv2 dir}
[ $# -eq 3 ] || { echo "usage: gen-streams.sh <e2ezk dir> <work dir> <repo contracts/poolv2 dir>"; exit 2; }
command -v cast >/dev/null || { echo "need cast on PATH (keccak for the batch id)"; exit 1; }
# the reference fixture is the pool's (DeployPoolV2's ZK_FIXTURE), and the stream imports the vendored stages' base: both follow a re-pin of the pool
REF=$R/$(sed -n 's/.*ZK_FIXTURE = "\(.*\)";/\1/p' "$R/script/DeployPoolV2.s.sol")
[ -f "$REF/fixture.json" ] || { echo "no reference fixture at $REF (DeployPoolV2.s.sol ZK_FIXTURE)"; exit 1; }
VENDORS=("$R"/vendor/zk-stages-*)
[ ${#VENDORS[@]} -eq 1 ] && [ -f "${VENDORS[0]}/src/zk/ZkStreamBase.sol" ] || { echo "expected exactly one vendor/zk-stages-* folder with src/zk/ZkStreamBase.sol"; exit 1; }
VENDOR=$(basename "${VENDORS[0]}")
GAS=$E/9dad-gas.json
[ -f "$W/ref/machine.json" ] || { echo "need $W/ref/machine.json"; exit 1; }
for g in batch relay mint; do
  for f in guest-key.txt elf.sha256 public_values.bin; do [ -f "$W/$g/$f" ] || { echo "need $W/$g/$f"; exit 1; }; done
done
OUT=$R/test/fixtures/bridge-gen2
mkdir -p "$OUT" "$R/vendor/bridge-gen2"

# a guest's Ziren program key as the batch guest binds it: the eight words of hash_u32, each big-endian, first word first
key_of() { python3 -I -c "
import json, re, sys
w = json.loads(re.search(r'hash_u32 (\[.*?\])', open(sys.argv[1]).read()).group(1))
assert len(w) == 8 and all(0 <= x < 2**32 for x in w)
print(''.join('%08x' % x for x in w))" "$W/$1/guest-key.txt"; }
sha_of() { python3 -I -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$W/$1/public_values.bin"; }
RL=$(cast keccak "0x00$(key_of relay)$(sha_of relay)")
ML=$(cast keccak "0x00$(key_of mint)$(sha_of mint)")
ROOT=$(cast keccak "0x01${RL#0x}${ML#0x}")
ID=$(cast keccak "0x02$(printf '%064x' 2)${ROOT#0x}")
GOT=0x$(python3 -I -c "import sys; print(open(sys.argv[1],'rb').read().hex())" "$W/batch/public_values.bin")
[ "$GOT" = "$ID" ] || { echo "the batch guest committed $GOT; the two guests' keys and committed bytes give $ID"; exit 1; }
echo "batch id $ID (relay leaf $RL, mint leaf $ML)"

g=batch; Cap=Batch
mkdir -p "$W/$g/fx"
# the reference fixture with the batch guest's program digest (the one field of the six stages that is the guest's)
python3 -I - "$W/$g" "$REF" <<'PY'
import json, re, sys
w, ref = sys.argv[1:]
fx = json.load(open(f"{ref}/fixture.json"))
words = json.loads(re.search(r"hash_u32 (\[.*?\])", open(f"{w}/guest-key.txt").read()).group(1))
assert len(words) == 8
fx["zkm_vk_digest"] = words
json.dump(fx, open(f"{w}/fx/fixture.json", "w"), indent=1)
PY
cp "$W/ref/machine.json" "$W/$g/fx/machine.json"
# the proof must fit the shape the pool's stack is pinned to (else S1..S5 are not shared): zkstream.py exits non-zero if it does not
python3 -I -B "$E/zkstream.py" calls "$W/$g/zk_shrink.bin" "$GOT" "$W/$g/fx/stream" --gas "$GAS" --one-segment-per-tx --expect "$REF/stream/shape.json"
python3 -I -B "$E/zkstream.py" sol "$W/$g/fx/stream/shape.json" "$W/$g/fx" "$W/$g/fx/ZkShrinkStream.sol" --gas "$GAS" --one-segment-per-tx
python3 -I - "$W/$g/fx/ZkShrinkStream.sol" "$R/vendor/bridge-gen2/ZkShrinkStream$Cap.sol" "$Cap" "$VENDOR" <<'PY'
import sys
src, dst, cap, vendor = sys.argv[1:]
s = open(src).read()
a = 'import {IZkStage, ZkStreamBase} from "./ZkStreamBase.sol";'
b = "// GENERATED by contracts/starfish/e2e/zk/zkstream.py"
assert a in s and "contract ZkShrinkStream is" in s and s.count(b) == 1
s = s.replace(a, 'import {IZkStage, ZkStreamBase} from "../%s/src/zk/ZkStreamBase.sol";' % vendor)
s = s.replace("contract ZkShrinkStream is", f"contract ZkShrinkStream{cap} is")
s = s.replace(b, "// GENERATED (tools/bridge-gen2/gen-streams.sh: contract renamed, import path of the vendored base) by tools/bridge-gen2/e2ezk/zkstream.py")
open(dst, "w").write(s)
PY
mkdir -p "$OUT/$g"
cp "$W/$g/fx/stream/calls" "$W/$g/fx/stream/shape.json" "$OUT/$g/"
python3 -I - "$W" "$OUT" <<'PY'
import hashlib, json, re, sys
w, out = sys.argv[1:]
d = {}
for g in ("batch", "relay", "mint"):
    key = open(f"{w}/{g}/guest-key.txt").read()
    d[g] = {
        "program_key": re.search(r"bytes32 (0x[0-9a-f]{64})", key).group(1),
        "zkm_vk_digest": json.loads(re.search(r"hash_u32 (\[.*?\])", key).group(1)),
        "elf_sha256": open(f"{w}/{g}/elf.sha256").read().split()[0],
        "public_values_sha256": hashlib.sha256(open(f"{w}/{g}/public_values.bin", "rb").read()).hexdigest(),
    }
d["batch"]["statements"] = ["relay", "mint"]
json.dump(d, open(f"{out}/guests.json", "w"), indent=1)
print(json.dumps(d, indent=1))
PY
echo "done: source in $R/vendor/bridge-gen2, calls and guests.json in $OUT"
