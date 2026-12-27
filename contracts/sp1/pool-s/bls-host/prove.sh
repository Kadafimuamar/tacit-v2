#!/bin/bash
# Real BLS12-381-wrapped proofs of BridgeGate's relay and mint guests, on a proving box. Run from a copy of the repo at
# $W/tacit (W defaults to ~/bridge-real): everything it writes is under $W.
#
#   1. checks the committed ELFs (contracts/sp1/pool-s/elf) against elf-vkey-pin.json. They are the ELFs repro/sp1-guests.sh builds
#      byte for byte; this script does not rebuild them (a `cargo prove build` at another path gives other bytes and other keys:
#      the program key commits to the whole ELF image, header included);
#   2. clones our BLS12-381 port of SP1 (z0r0z/sp1, branch bls12-port, commit b3baaf10) and builds bls-host against it;
#   3. prints the program key the port derives for each committed ELF and requires it to equal elf-vkey-pin.json (= DeployBridgeGate's
#      RELAY_VKEY_PIN / MINT_VKEY_PIN);
#   4. executes, then proves (SP1_CIRCUIT_MODE=dev, the ceremony's files in ~/.sp1/circuits/<wrap vk prefix>-groth16-dev)
#      the relay and mint witnesses in smoke/, turns each gnark proof into the 512 bytes the verifier takes ($W/out/{relay,mint}.proof.hex)
#      and checks its five public inputs. tools/bridge/pin-smoke.py then writes them into contracts/poolv2/smoke and
#      DeployBridgeGate.s.sol (the public values must come out byte-identical to the ones already there when the guest's behaviour is
#      unchanged: execute --expect compares them with smoke/*-rich.pv.hex).
# The proof nonce stays 0 (no nonce patch): BridgeSP1Verifier.verifyProof fixes public input 4 at 0.
# Needs: cargo, Go on PATH (the port's go.mod asks for 1.26.x: GOTOOLCHAIN=auto), protoc and libclang (on Ubuntu:
# protobuf-compiler, libclang-dev), a C compiler, git, python3, /usr/bin/time, the ceremony's circuit
# files in ~/.sp1/circuits (SP1_CIRCUIT_MODE=dev), and about 100 GiB of RAM for the relay proof.
set -euo pipefail
W=${W:-$HOME/bridge-real}
R=$W/tacit
S=$R/contracts/sp1/pool-s
OUT=$W/out
mkdir -p "$OUT"
pin() { python3 -I -c "import json,sys; print(json.load(open('$S/elf-vkey-pin.json'))[sys.argv[1]])" "$1"; }
RELAY_SHA=$(pin relay_elf_sha256)
MINT_SHA=$(pin mint_elf_sha256)

for g in relay mint; do
  want=$(pin ${g}_elf_sha256); got=$(sha256sum "$S/elf/pool_s_$g" | cut -d' ' -f1)
  [ "$want" = "$got" ] || { echo "elf/pool_s_$g is not the pinned ELF ($got, pin $want)"; exit 1; }
done
sha256sum "$S"/elf/pool_s_* | tee "$OUT/elf-sha256.txt"

if [ ! -d "$W/sp1/.git" ]; then
  git clone --branch bls12-port https://github.com/z0r0z/sp1 "$W/sp1"
fi
(cd "$W/sp1" && git checkout -q b3baaf102f3b174283bac212f17bdfcae5251090 && git log -1 --format='port %H %s' && git status --short | head)

cd "$S/bls-host"
[ -f Cargo.lock ] || cp "$W/sp1/Cargo.lock" Cargo.lock
CARGO_TARGET_DIR=$W/target cargo build --release 2>&1 | tail -3
H=$W/target/release/pool-s-bls-host

echo "== program keys (port setup on the committed ELFs)"
for g in relay mint; do
  sha=$RELAY_SHA; [ $g = mint ] && sha=$MINT_SHA
  k=$($H vkey "$S/elf/pool_s_$g" "$sha" | tee "$OUT/$g-vkey.txt" | sed -n 's/^VKEY //p')
  [ "$k" = "$(pin ${g}_vkey)" ] || { echo "$g program key $k is not the pinned $(pin ${g}_vkey)"; exit 1; }
  echo "$g program key $k = the pin"
done

echo "== execute"
$H execute "$S/elf/pool_s_relay" "$RELAY_SHA" "$S/smoke/relay-rich.stream" --expect "$S/smoke/relay-rich.pv.hex" | tee "$OUT/relay-execute.txt"
$H execute "$S/elf/pool_s_mint" "$MINT_SHA" "$S/smoke/mint-rich.stream" --expect "$S/smoke/mint-rich.pv.hex" | tee "$OUT/mint-execute.txt"

[ "${PROVE:-1}" = 1 ] || exit 0
echo "== groth16 (BLS12-381 wrap, ceremony key)"
export SP1_CIRCUIT_MODE=dev
for g in relay mint; do
  sha=$RELAY_SHA; [ $g = mint ] && sha=$MINT_SHA
  /usr/bin/time -v $H groth16 "$S/elf/pool_s_$g" "$sha" "$S/smoke/$g-rich.stream" "$OUT/$g" --expect "$S/smoke/$g-rich.pv.hex" 2>&1 | tee "$OUT/$g-prove.log" | grep -v "^\s" | tail -20
done

echo "== proof bytes: gnark raw proof -> 512 bytes (EIP-2537 words), and the five public inputs"
VK=$R/tools/bridge/ceremony/groth16_vk.bin   # the sealed key (sha256 bee87987...d850); the prover reads the same file from ~/.sp1/circuits
for f in "$HOME"/.sp1/circuits/*-groth16-dev/groth16_vk.bin; do cmp "$VK" "$f"; done
(cd "$W/sp1/crates/recursion/gnark-ffi/go" && go build -o "$W/export" ./export)
for g in relay mint; do
  "$W/export" "$VK" "$OUT/$g/raw_proof.hex" > "$OUT/$g-export.txt"
  python3 -I "$S/bls-host/to_eip2537.py" "$OUT/$g-export.txt" > "$OUT/$g.proof.hex"
  python3 -I - "$OUT/$g/public_inputs.json" "$OUT/$g/pv.hex" "$S/smoke/$g-rich.pv.hex" "$(pin ${g}_vkey)" "$OUT/$g.proof.hex" <<'PY'
import hashlib, json, sys
VK_ROOT = 0x002F850EE998974D6CC00E50CD0814B098C05BFADE466D28573240D057F25352
pi_file, pv_file, expect_file, key, proof_file = sys.argv[1:6]
pv = bytes.fromhex(open(pv_file).read().strip())
assert pv == bytes.fromhex(open(expect_file).read().strip()), "public values differ from smoke/*-rich.pv.hex"
got = [int(x) for x in json.load(open(pi_file))["public_inputs"]]
want = [int(key, 16), int.from_bytes(hashlib.sha256(pv).digest(), "big") & ((1 << 253) - 1), 0, VK_ROOT, 0]
assert got == want, (got, want)
assert len(bytes.fromhex(open(proof_file).read().strip())) == 512
print("public inputs ok (program key, masked sha256 of the %d public value bytes, exit code 0, VK_ROOT, nonce 0); proof 512 bytes" % len(pv))
PY
done
echo "done: pin with  python3 tools/bridge/pin-smoke.py $OUT contracts/poolv2"
