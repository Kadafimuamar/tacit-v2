#!/usr/bin/env bash
# Render the garnish v2 verifier program from verify.yul (garnish/render.py), check it against garnish/garnish.yul, compile it with
# the pinned solc-js 0.8.30 and check the runtime against contracts/poolv2/smoke/garnish.bin and the keccak pinned in garnish/pins.json, src/DualMode.sol
# (`GARNISH_RUNTIME`) and test/reference/Fast.sol (`RUNTIME`): 0xa51445daf63ded3eb032e45644c0256e875f32b0816fa19e9eadf5696677e685.
#
#   repro/garnish-runtime.sh [WORK]     needs node (18+, with npm) and python3; WORK default /var/tmp/garnish-runtime
#
# The compiler is the npm package solc@0.8.30, fetched from the registry and checked against its published sha512
# (the package carries soljson.js, the compiler itself; its sha256 is checked too). Its few JS wrapper dependencies are
# installed from repro/solc-0.8.30/package-lock.json (npm ci, sha512-checked; the package ships no lockfile of its own).
# The output does not depend on the build path.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pv="$here/../contracts/poolv2"
W=${1:-/var/tmp/garnish-runtime}
SOLC_URL=https://registry.npmjs.org/solc/-/solc-0.8.30.tgz
SOLC_SHA512=9Srk/gndtBmoUbg4CE6ypAzPQlElv8ntbnl6SigUBAzgXKn35v87sj04uZeoZWjtDkdzT0qKFcIo/wl63UMxdw==   # npm dist.integrity
SOLJSON_SHA256=3bb491a777f76dff9b2fe73ce29ca20e21a971b59a2f2cf8f73415424f00be06
RUNTIME_KECCAK=0xa51445daf63ded3eb032e45644c0256e875f32b0816fa19e9eadf5696677e685

mkdir -p "$W"; tgz="$W/solc-0.8.30.tgz"
[ -f "$tgz" ] || curl -sSfL -o "$tgz" "$SOLC_URL"
python3 -I -c 'import base64,hashlib,sys; d=base64.b64encode(hashlib.sha512(open(sys.argv[1],"rb").read()).digest()).decode(); sys.exit(d!=sys.argv[2])' "$tgz" "$SOLC_SHA512" \
  || { echo "solc tarball sha512 mismatch"; exit 1; }
rm -rf "$W/solc"; mkdir -p "$W/solc"; tar xzf "$tgz" -C "$W/solc"; s="$W/solc/package"
echo "$SOLJSON_SHA256  $s/soljson.js" | sha256sum -c --quiet
cp "$here/solc-0.8.30/package-lock.json" "$s/"
(cd "$s" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null)

python3 -I "$pv/garnish/render.py" "$s" "$W/out"
cmp "$W/out/compiled.yul" "$pv/garnish/garnish.yul" && echo "ok   rendered program == garnish/garnish.yul"
cmp "$W/out/runtime.bin" "$pv/smoke/garnish.bin" && echo "ok   runtime.bin == smoke/garnish.bin"
# keccak-256 with js-sha3, which solc-js itself depends on (installed above)
k=$(node -e 'const {keccak256}=require(process.argv[1]);console.log("0x"+keccak256(require("fs").readFileSync(process.argv[2])))' "$s/node_modules/js-sha3" "$W/out/runtime.bin")
pin=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["runtime_keccak"])' "$pv/garnish/pins.json")
for f in src/DualMode.sol test/reference/Fast.sol; do
  grep -q "$RUNTIME_KECCAK" "$pv/$f" || { echo "FAIL $f does not pin $RUNTIME_KECCAK"; exit 1; }
done
if [ "$k" = "$RUNTIME_KECCAK" ] && [ "$pin" = "$RUNTIME_KECCAK" ]; then echo "ok   runtime keccak $k (pins.json, DualMode.sol, Fast.sol)"; else echo "FAIL keccak $k, pins.json $pin, want $RUNTIME_KECCAK"; exit 1; fi
