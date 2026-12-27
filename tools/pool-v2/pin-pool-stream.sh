#!/bin/bash
# The pins that hold pool v2's slow-mode stream, read from a landing in forge's own EVM (no chain is needed):
#
#   ZK_STREAM and ZK_STREAM_CODEHASH in contracts/poolv2/script/DeployPoolV2.s.sol (SlowModePins): where the stream of
#     ZK_FIXTURE lands under the pinned salt and its code hash, as `DeployPoolV2.zkPins()` prints them (the two values
#     tools/pool-v2/code-pins.mjs writes too); test_theShippedZkPinIsTheVendoredStream holds them to the build;
#   contracts/poolv2/slow-mode/pins-dual-v1.json: every contract of DualModeRealTest's landing (name, address, init code hash,
#     code hash), written by that test with DUAL_MODE_WRITE_PINS.
#
#   tools/pool-v2/pin-pool-stream.sh [--write]
#
# Without --write it checks the pins against this build and exits 1 if one is stale. With --write it writes them and checks
# again. Run it after tools/pool-v2/gen-pool-stream.sh and after any change to the vendored stages, the fixture or the compiler
# settings: each of them moves the stream's code hash, and with it the addresses of what the tests land over the stream.
# Needs forge and python3 on PATH.
set -euo pipefail
WRITE=0
[ "${1:-}" = "--write" ] && WRITE=1
[ $# -le 1 ] && { [ $# -eq 0 ] || [ "$1" = "--write" ]; } || { sed -n 2,14p "$0" >&2; exit 2; }
for t in forge python3; do command -v "$t" >/dev/null || { echo "need $t on PATH" >&2; exit 1; }; done
P=$(cd "$(dirname "$0")/../../contracts/poolv2" && pwd)
cd "$P"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
PIN_TEST=test_theShippedZkPinIsTheVendoredStream
FILE_TEST=test_theShippedPinsAreThisLanding

build() {
  # `forge build` can exit non-zero from its lint step after writing every artifact (see tools/bridge-gen2/pin-streams.sh)
  forge build > "$W/build.log" 2>&1 || true
  if grep -q "^Error: Compiler run failed" "$W/build.log"; then tail -n 30 "$W/build.log" >&2; echo "the compiler failed" >&2; exit 1; fi
}
passes() { forge test --match-test "$1" -vv > "$W/$1.log" 2>&1 && grep -q "^\[PASS\] $1()" "$W/$1.log"; }

build
if passes $PIN_TEST; then
  echo "ZK_STREAM and ZK_STREAM_CODEHASH are this build's stream"
else
  # the landing itself, with no RPC from the environment: it checks no pin and sends nothing
  env -u ETH_RPC_URL -u FOUNDRY_ETH_RPC_URL forge script script/DeployPoolV2.s.sol --sig 'zkPins()' --offline > "$W/zkpins.log" 2>&1 \
    || { tail -n 30 "$W/zkpins.log" >&2; echo "DeployPoolV2.zkPins() failed" >&2; exit 1; }
  AT=$(grep -oE 'ZK_STREAM +0x[0-9a-fA-F]{40}\b' "$W/zkpins.log" | grep -oE '0x[0-9a-fA-F]{40}' | sort -u)
  GOT=$(grep -oE 'ZK_STREAM_CODEHASH +0x[0-9a-f]{64}\b' "$W/zkpins.log" | grep -oE '0x[0-9a-f]{64}' | sort -u)
  [ "$(echo "$AT" | grep -c .)" = 1 ] && [ "$(echo "$GOT" | grep -c .)" = 1 ] \
    || { tail -n 30 "$W/zkpins.log" >&2; echo "DeployPoolV2.zkPins() did not print one address and one code hash" >&2; exit 1; }
  [ "$WRITE" = 1 ] || { echo "the stream pins are stale: this build's stream is $AT with code hash $GOT (run with --write)" >&2; exit 1; }
  python3 -I - script/DeployPoolV2.s.sol "$AT" "$GOT" <<'PY'
import re, sys
path, at, got = sys.argv[1:]
s = open(path).read()
for name, pat, v in (("ZK_STREAM", r"(address internal constant ZK_STREAM = )0x[0-9a-fA-F]{40};", at),
                     ("ZK_STREAM_CODEHASH", r"(bytes32 internal constant ZK_STREAM_CODEHASH = )0x[0-9a-fA-F]{64};", got)):
    pat = re.compile(pat)
    assert len(pat.findall(s)) == 1, name
    s = pat.sub(lambda m: m.group(1) + v + ";", s)
open(path, "w").write(s)
PY
  echo "ZK_STREAM -> $AT"
  echo "ZK_STREAM_CODEHASH -> $GOT"
  build
  passes $PIN_TEST || { tail -n 30 "$W/$PIN_TEST.log" >&2; echo "$PIN_TEST still fails after writing the pin" >&2; exit 1; }
fi

if [ "$WRITE" = 1 ]; then
  # one test, so one landing writes the file
  DUAL_MODE_WRITE_PINS=slow-mode/pins-dual-v1.json forge test --match-contract DualModeRealTest --match-test $FILE_TEST > "$W/write.log" 2>&1 \
    || { tail -n 30 "$W/write.log" >&2; echo "writing slow-mode/pins-dual-v1.json failed" >&2; exit 1; }
fi
if passes $FILE_TEST; then
  echo "slow-mode/pins-dual-v1.json is this build's landing"
else
  tail -n 30 "$W/$FILE_TEST.log" >&2
  echo "slow-mode/pins-dual-v1.json is stale (run with --write)" >&2
  exit 1
fi
