#!/bin/bash
# Moves pool v2's vendored zk-stages verifier (slow mode's Ziren zk shrink stream and its stages) to another zk-stages commit
# and re-pins DeployPoolV2 to it. It moves the pool's stack only: see "Not moved" below for what else a new stage set moves.
#
#   tools/pool-v2/vendor-zk-stages.sh <zk-stages repo> <commit> <fixture dir>
#
#   <zk-stages repo>  a checkout of the zk-stages line (any worktree of it): the sources are read from <commit> with `git show`,
#                     never from its working tree, so local edits there do not leak in.
#   <commit>          the zk-stages commit to vendor.
#   <fixture dir>     the zk shrink fixture made by that commit's tools for the fri72 guest, holding fixture.json
#                     (e2e/zk/zkfixture.py), stream/shape.json and stream/calls (e2e/zk/zkstream.py: a real proof's calls, cut
#                     by any plan) and machine.json (zk_export_air: read for the stream's shape hash, not copied); batch.json
#                     (the proof's batch) is copied too when present. It lands as
#                     contracts/poolv2/ziren-fri72/ziren-proving-run/<its folder name>.
#
# What it does, in order:
#   1. writes contracts/poolv2/vendor/zk-stages-<commit9>/: every .sol under contracts/starfish/src/zk at <commit> (the set the
#      vendor holds today: the stream, the six stages, the four WHIR segments and their libraries), byte for byte, with its
#      SHA256SUMS; removes the old vendor folder. An edit made in this tree to a file of the old folder is not carried over:
#      compare the old folder with its commit before running this;
#   2. points foundry.toml's via-IR restriction, ZkStack.vendorTag, every test that names the folder (test/slow/ZkVendorBuild.sol,
#      test/slow/ZkStageHardening.t.sol) and the imports of the bridge's batch stream (vendor/bridge-gen2/*.sol) at the new folder;
#   3. copies the fixture in and sets DeployPoolV2's ZK_FIXTURE to it; then writes the pool's own stream over the commit's
#      ZkShrinkStream.sol (tools/pool-v2/gen-pool-stream.sh: the generator's output for the fixture's program with one stage
#      segment a transaction; the commit's file is generated for its own program and packs segments), cuts stream/calls to that
#      plan and writes the two SHA256SUMS again;
#   4. builds, lands the stack from the fixture in a test (CREATE2, salt "v1"), writes the stream's code hash into
#      DeployPoolV2's ZK_STREAM_CODEHASH, then runs the deploy-script tests and the slow-mode tests on the new fixture.
#      It does not write ZK_STREAM, the stream's address pin beside the code hash. A new stack lands at another address, so
#      the deploy-script tests of this step fail on that pin and the script stops there: run
#      tools/pool-v2/pin-pool-stream.sh --write (it writes both pins), then the two test commands at the end of this script.
# It commits nothing: review `git diff --stat`, then commit. A new stack changes the stream's code hash and so DualMode's and
# the pool's addresses; slow-mode batch proofs are bound to the DualMode address they were made for.
#
# Not moved (by hand, after this): DeployPoolV2's ZK_STREAM and slow-mode/pins-dual-v1.json
# (tools/pool-v2/pin-pool-stream.sh --write writes both); the bridge batch
# stream's SHAPE_HASH and PLAN_HASH (tools/bridge-gen2/gen-streams.sh), its fixtures under test/fixtures/bridge-gen2/,
# slow-mode/pins-bridge-batch-v1.json and the two batch stream pins in DeployBridgeGateGen2.s.sol
# (tools/bridge-gen2/pin-streams.sh); the copy of the commit's e2e/zk tools in tools/bridge-gen2/e2ezk, which the generators
# run; and the vendor tag, hashes and addresses quoted in AUDIT-SCOPE.md, notes/bridge-gen2.md and repro/REPRODUCE.md.
set -euo pipefail
[ $# -eq 3 ] || { sed -n 2,14p "$0" >&2; exit 2; }
REPO=$1; REV=$2; FIX=${3%/}
ROOT=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
P=$ROOT/contracts/poolv2
FULL=$(git -C "$REPO" rev-parse --verify "$REV^{commit}")
NEWT=zk-stages-${FULL:0:9}
OLDS=("$P"/vendor/zk-stages-*)
[ ${#OLDS[@]} -eq 1 ] && [ -d "${OLDS[0]}" ] || { echo "expected exactly one vendor/zk-stages-* folder" >&2; exit 1; }
OLDT=$(basename "${OLDS[0]}")
[ "$OLDT" != "$NEWT" ] || { echo "$NEWT is already the vendored set" >&2; exit 1; }
for f in fixture.json machine.json stream/shape.json stream/calls; do [ -f "$FIX/$f" ] || { echo "no $f in $FIX" >&2; exit 1; }; done

# 1. the sources, from the commit itself
N=$P/vendor/$NEWT
mkdir -p "$N"
git -C "$REPO" ls-tree -r --name-only "$FULL" -- contracts/starfish/src/zk | grep '\.sol$' | while read -r f; do
  rel=${f#contracts/starfish/}
  mkdir -p "$N/$(dirname "$rel")"
  git -C "$REPO" show "$FULL:$f" > "$N/$rel"
done
(cd "$N" && find src -name '*.sol' | LC_ALL=C sort | xargs shasum -a 256) > "$N/SHA256SUMS"
# every import must be relative (nothing of zk-stages outside src/zk is vendored)
if (cd "$N" && grep -rhoE 'import[^"]*"[^"]+"' src | sed -E 's/.*"([^"]+)"/\1/' | grep -vE '^\.\.?/'); then
  echo "the new set imports outside itself (above): vendor those files by hand" >&2; exit 1
fi
for want in ZkShrinkStream ZkStatementStage ZkGkrStage ZkZerocheckStage ZkReductionStage ZkJaggedEvalStage ZkWhirStage \
  whir/ZkWhirSeg0 whir/ZkWhirSeg1 whir/ZkWhirSeg2 whir/ZkWhirSeg3 lib/ZkAir; do
  [ -f "$N/src/zk/$want.sol" ] || { echo "the new set has no src/zk/$want.sol: ZkStack.sol needs updating by hand" >&2; exit 1; }
done
git -C "$ROOT" rm -r -q "contracts/poolv2/vendor/$OLDT"
rm -rf "${OLDS[0]}"

# 2. references to the folder
for f in foundry.toml script/ZkStack.sol $(cd "$P" && grep -rl "$OLDT" test vendor/bridge-gen2); do
  sed -i.bak "s|$OLDT|$NEWT|g" "$P/$f" && rm -f "$P/$f.bak"
done

# 3. the fixture
NAME=$(basename "$FIX")
DEST=$P/ziren-fri72/ziren-proving-run/$NAME
mkdir -p "$DEST/stream"
if [ "$(cd "$FIX" && pwd -P)" != "$(cd "$DEST" && pwd -P)" ]; then
  cp "$FIX/fixture.json" "$DEST/"; cp "$FIX/stream/shape.json" "$DEST/stream/"
  cp "$FIX/stream/calls" "$DEST/stream/"
  if [ -f "$FIX/batch.json" ]; then cp "$FIX/batch.json" "$DEST/"; fi
  (cd "$DEST" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs shasum -a 256) > "$DEST/SHA256SUMS"
fi
sed -i.bak -E "s|(string internal constant ZK_FIXTURE = \")[^\"]*(\";)|\1ziren-fri72/ziren-proving-run/$NAME\2|" "$P/script/DeployPoolV2.s.sol"
rm -f "$P/script/DeployPoolV2.s.sol.bak"
# the pool's own stream in place of the commit's, the calls cut to its plan, the two SHA256SUMS again
GW=$(mktemp -d)
trap 'rm -rf "$GW"' EXIT
cp "$FIX/machine.json" "$GW/"
"$ROOT/tools/pool-v2/gen-pool-stream.sh" "$ROOT/tools/bridge-gen2/e2ezk" "$GW" "$P"

# 4. build, read the landed stream's code hash, pin it (ZK_STREAM_CODEHASH only: ZK_STREAM is pin-pool-stream.sh's), test
cd "$P"
forge build
OUT=$(forge test --match-test test_theShippedZkPinIsTheVendoredStream -vv 2>&1 || true)
GOT=$(printf '%s\n' "$OUT" | grep -oE 'stream code hash = the pin: 0x[0-9a-f]{64}' | grep -oE '0x[0-9a-f]{64}' | head -1 || true)
if [ -n "$GOT" ]; then
  sed -i.bak -E "s|(bytes32 internal constant ZK_STREAM_CODEHASH = )0x[0-9a-fA-F]{64};|\1$GOT;|" script/DeployPoolV2.s.sol
  rm -f script/DeployPoolV2.s.sol.bak
  echo "ZK_STREAM_CODEHASH -> $GOT"
fi
forge test --match-path 'test/Deploy*'
SLOW_MODE_FIXTURE=ziren-fri72/ziren-proving-run/$NAME forge test --match-path 'test/slow/*'
echo "vendored $NEWT from $FULL with fixture $NAME. Review git diff, then commit."
