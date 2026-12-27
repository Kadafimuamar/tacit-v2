#!/bin/bash
# Build this host against our BLS12-381 port of SP1 v6.2.4 (taxis/STATEMENT-v2.md) instead of crates.io's BN254 SP1:
#   ./use-bls-sp1.sh <checkout of the port, branch bls12-port>     (./use-bls-sp1.sh --off undoes it)
# Applies the nonce patch (see Cargo.toml) to the port's prover and writes `.cargo/config.toml` here with a
# [patch.crates-io] entry for every sp1-* / slop-* / p3-bls* crate of the port's workspace. Cargo reads that file from this
# directory, and a patch in config takes precedence over the manifest's, so Cargo.toml stays as committed. Cargo then
# records the port's crates in Cargo.lock as path packages; the script keeps the lockfile as it was in
# .cargo/Cargo.lock.before, and `--off` removes the config and puts that lockfile back. What fixes the vkey is the
# guest ELF and the port's commit, which the config file records. Proving then needs SP1_CIRCUIT_MODE=dev and the dev
# Groth16 key in
# ~/.sp1/circuits/<wrap vk prefix>-groth16-dev (the port's `build_groth16_bn254 --features native-gnark` makes one).
set -euo pipefail
cd "$(dirname "$0")"
if [ "${1:-}" = "--off" ]; then
  [ -f .cargo/Cargo.lock.before ] && mv .cargo/Cargo.lock.before Cargo.lock
  rm -f .cargo/config.toml; echo "crates.io SP1 again, the lockfile as it was before"; exit 0
fi
SP1=$(cd "$1" && pwd)
COMMIT=$(git -C "$SP1" rev-parse HEAD)
F=$SP1/crates/prover/src/worker/node/full/mod.rs
grep -q "inputs\[3\] and the nonce from inputs\[4\]" "$F" || patch -s -d "$SP1/crates/prover" -p1 < sp1-prover-nonce.patch
# the port's tree may differ from its commit only by the nonce patch
if git -C "$SP1" status --porcelain | grep -v -q -E '^ M crates/prover/src/worker/node/full/mod\.rs$'; then
  echo "the port's checkout has changes beyond the nonce patch: commit or drop them first" >&2; exit 1
fi
mkdir -p .cargo
[ -f .cargo/Cargo.lock.before ] || cp Cargo.lock .cargo/Cargo.lock.before
SP1="$SP1" COMMIT="$COMMIT" python3 - <<'PY'
import json, os, subprocess
sp1, commit = os.environ["SP1"], os.environ["COMMIT"]
d = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=sp1))
crates = sorted((p["name"], p["manifest_path"].rsplit("/", 1)[0]) for p in d["packages"] if p["name"].startswith(("sp1-", "slop-", "p3-bls")))
t = "# the BLS12-381 port of SP1 v6.2.4 (branch bls12-port) at %s, nonce patch applied: written by use-bls-sp1.sh\n" % commit
t += "[patch.crates-io]\n" + "".join('%s = { path = "%s" }\n' % c for c in crates)
open(".cargo/config.toml", "w").write(t)
print(len(crates), "crates patched to", sp1, "at", commit)
PY
