#!/usr/bin/env bash
# Prove real garnish v2 packets with REBUILT kernels and check the forge test accepts them.
#
#   repro/garnish-prove-check.sh KERNELS_DIR [WORK]
#     KERNELS_DIR: the out/ folder of repro/garnish-kernels.sh (mobile.wasm, serial.wasm, pow.wasm)
#     needs node 24 (npm), forge 1.5.1 with solc 0.8.39 reachable, and contracts/poolv2/lib (forge-std, solady): the two are
#     git submodules, `git submodule update --init contracts/poolv2/lib/forge-std contracts/poolv2/lib/solady`
#
# Copies garnish/ (with the rebuilt kernels in place of the committed ones) to WORK, proves the synthetic jobs 0..2
# (repro/garnish/jobs.json, sha256 b4760bbf...) with 4 threads (mobile.wasm) and with 1 (serial.wasm),
# then runs test/FastGarnish.t.sol in a copy of contracts/poolv2 whose fixtures are swapped for the new packets (fast-0.bin
# = the committed 512-byte BLS proof || the new job-0.bin). Packets are randomized, so they differ from the committed
# fixtures; the public words (job-i.pub) must not. The checkout itself is never written.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo="$here/.."
K=$(cd "$1" && pwd); W=${2:-/var/tmp/garnish-prove-check}
JOBS_SHA256=b4760bbf6a92d754f4b76d743d664d4a2f16d9afd8288dfebc3fbb93f85b761b
echo "$JOBS_SHA256  $here/garnish/jobs.json" | sha256sum -c --quiet
rm -rf "$W"; mkdir -p "$W/t/contracts" "$W/t/dapp/pool-v2"
cp -a "$repo/contracts/poolv2" "$W/t/contracts/"; rm -rf "$W/t/contracts/poolv2/out" "$W/t/contracts/poolv2/cache"
cp "$repo/dapp/pool-v2/poseidon2-bls-constants.js" "$W/t/dapp/pool-v2/"
# poolv2's foundry.toml maps taxis-vault/ and oz/ to ../../taxis/vault, which test/taxis-v2-run imports
mkdir -p "$W/t/taxis"; cp -a "$repo/taxis/vault" "$W/t/taxis/"
mkdir -p "$W/t/tests"; [ -d "$repo/tests/vectors" ] && cp -a "$repo/tests/vectors" "$W/t/tests/"
g="$W/t/contracts/poolv2/garnish"
cp "$K/mobile.wasm" "$K/serial.wasm" "$K/pow.wasm" "$g/"
cp "$here/garnish/package.json" "$here/garnish/package-lock.json" "$W/t/"
(cd "$W/t" && npm ci --ignore-scripts --no-audit --no-fund >/dev/null)
F="$W/t/contracts/poolv2/test/fixtures/garnish"; cp -a "$F" "$W/fixtures-committed"
for th in 4 1; do
  (cd "$g" && node tools/prove-node.mjs "$here/garnish/jobs.json" "$W/packets-t$th" $th 0:3 >"$W/packets-t$th.json")
  for j in 0 1 2; do cmp "$W/packets-t$th/job-$j.pub" "$W/fixtures-committed/job-$j.pub"; done
  cp "$W/packets-t$th"/job-*.bin "$F/"
  { head -c 512 "$W/fixtures-committed/fast-0.bin"; cat "$F/job-0.bin"; } >"$F/fast-0.bin"
  echo "== $th thread(s): packets"; (cd "$F" && sha256sum job-0.bin job-1.bin job-2.bin)
  (cd "$W/t/contracts/poolv2" && forge test --match-path test/FastGarnish.t.sol -vv) | grep -E "PASS|FAIL|exec gas|Suite result"
done
