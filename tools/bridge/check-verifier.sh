#!/usr/bin/env bash
# Re-derives contracts/poolv2/src/BridgeSP1Verifier.sol from the sealed ceremony key, then compares the contract's runtime
# codehash with every place the repo pins it. Needs python3 and solc 0.8.39 (see tools/bridge/codehash.py for how it is found).
# Exit 0 only if every comparison holds.
set -euo pipefail
cd "$(dirname "$0")/../.."
C=tools/bridge/ceremony
SRC=contracts/poolv2/src/BridgeSP1Verifier.sol

echo "== ceremony inputs"
if command -v sha256sum >/dev/null; then (cd "$C" && sha256sum -c SHA256SUMS); else (cd "$C" && shasum -a 256 -c SHA256SUMS); fi

echo "== the contract against the key (byte for byte)"
python3 -I tools/bridge/verifier.py "$C/groth16_vk.bin" "$C/groth16_vk.bin.seal.json" "$C/verifier_vks.bin" --check "$SRC"

echo "== runtime codehash against the pins"
HASH=$(python3 -I tools/bridge/codehash.py "$SRC" BridgeSP1Verifier)
echo "computed $HASH"
fail=0
pin() { # file, extended regex that captures the 0x hash in group 1
  local got
  got=$(sed -nE "s/.*$2.*/\1/p" "$1" | head -1)
  if [ "$got" = "$HASH" ]; then echo "ok   $1"; else echo "FAIL $1: pinned '$got'"; fail=1; fi
}
pin contracts/poolv2/script/DeployPoolV2.s.sol 'SP1_VERIFIER_CODEHASH = (0x[0-9a-f]{64});'
pin contracts/poolv2/script/DeployBridgeGate.s.sol 'SP1_VERIFIER_CODEHASH_PIN = (0x[0-9a-f]{64});'
pin contracts/poolv2/test/BridgeGateRealProofs.t.sol 'keccak256\(address\(v\)\.code\), (0x[0-9a-f]{64})'
pin contracts/poolv2/test/BridgeSP1VerifierPin.t.sol 'PINNED_CODEHASH = (0x[0-9a-f]{64});'
[ "$fail" = 0 ] && echo "ALL OK" || { echo "MISMATCH"; exit 1; }
