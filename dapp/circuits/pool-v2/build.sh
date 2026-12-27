#!/usr/bin/env bash
# Compile pool v2's circuits over BLS12-381 Fr into build/ (git-ignored), and pin transact's constraint count and the
# SHA-256 of its R1CS and witness wasm to the files the sealed key was made from.
#   dapp/circuits/pool-v2/build.sh            # perm3, perm4 (vector tests) and transact
# Requires circom 2.2.3 and --O2: that pair gives the pinned files. --O1 and --O0 give another R1CS and are refused.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
CIRCOM="${CIRCOM:-circom}"
command -v "$CIRCOM" >/dev/null || CIRCOM="$HOME/.cargo/bin/circom"
# The sealed key's transact.r1cs (seal.json `circuit_sha256`) and transact.wasm: contracts/poolv2/test/fixtures/fast-real/README.md
R1CS_SHA256=f3f5863bc92d8e886725dab25a2c71f3c2b044828af4e37a92b85ad7d61244df
WASM_SHA256=8d473e20a0df75d4afc32db3a6ec0def283f11ab3d7aaeb98587bed38ed6c01e
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

compile() { # <source> <name>
  out=$(nice "$CIRCOM" "$1" --prime bls12381 --r1cs --wasm --sym --O2 -o build 2>&1) || { echo "$out"; exit 1; }
  nl=$(echo "$out" | grep "non-linear constraints" | awk '{print $NF}')
  lin=$(echo "$out" | grep "^linear constraints" | awk '{print $NF}')
  # circom's witness calculator is CommonJS; the package is "type": "module", so give tests a .cjs copy.
  cp "build/$2_js/witness_calculator.js" "build/$2_js/witness_calculator.cjs"
  echo "$2: $((nl + lin)) constraints ($nl non-linear, $lin linear)"
  eval "N_$2=$((nl + lin))"
}

compile test/perm3.circom perm3
compile test/perm4.circom perm4
[ "$N_perm3" = 240 ] || { echo "FAIL perm3: $N_perm3 != 240"; exit 1; }
[ "$N_perm4" = 264 ] || { echo "FAIL perm4: $N_perm4 != 264"; exit 1; }

if [ -f transact.circom ]; then
  compile transact.circom transact
  PIN=$(cat transact.constraints)
  [ "$N_transact" = "$PIN" ] || { echo "FAIL transact: $N_transact constraints, pinned $PIN (transact.constraints)"; exit 1; }
  GOT=$(sha build/transact.r1cs)
  [ "$GOT" = "$R1CS_SHA256" ] || { echo "FAIL transact: build/transact.r1cs sha256 $GOT, the sealed key's is $R1CS_SHA256 (needs circom 2.2.3 --O2; this is $("$CIRCOM" --version))"; exit 1; }
  GOT=$(sha build/transact_js/transact.wasm)
  [ "$GOT" = "$WASM_SHA256" ] || { echo "FAIL transact: build/transact_js/transact.wasm sha256 $GOT, the sealed key's is $WASM_SHA256 (needs circom 2.2.3 --O2; this is $("$CIRCOM" --version))"; exit 1; }
  echo "transact: the R1CS and the wasm are the sealed key's"
fi
