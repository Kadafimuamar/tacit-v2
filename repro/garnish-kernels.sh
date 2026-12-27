#!/usr/bin/env bash
# Rebuild the garnish v2 WASM kernels (mobile.wasm, serial.wasm, pow.wasm) byte for byte and check them against
# contracts/poolv2/garnish/pins.json and the committed files.
#
#   sudo repro/garnish-kernels.sh [WORK]        (Linux x86_64, root: it uses chroot; WORK default /var/tmp/garnish-repro)
#
# Why a chroot: Zig 0.14.1 writes absolute paths into the kernels (the build directory, its own lib directory and its
# cache directory, in the debug sections), and its global cache can hand one build an object compiled from another
# directory. The pinned kernels were built at fixed paths on a build box, so the rebuild recreates exactly those paths
# inside an empty root that holds only the sha256-checked Zig tarball and the three sources:
#   Zig 0.14.1 (bundles clang 19.1.7 and lld) at /root/garnish/zig/zig-x86_64-linux-0.14.1
#   field.cpp + hash.zig in /root/garnish/work/v-q17-w28  -> mobile.wasm, serial.wasm
#   pow.zig              in /root/garnish/tools/grind     -> pow.wasm
#   an empty Zig cache at /root/.cache/zig, HOME=/root, no other environment.
# Nothing from the host goes into the root, so the host's paths, cache and tools cannot reach the output. The root has
# no /proc; /proc/self/exe is a symlink to zig (the only program run in it), which is how Zig finds its lib directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
g="$here/../contracts/poolv2/garnish"
W=${1:-/var/tmp/garnish-repro}
ZIG_URL=https://ziglang.org/download/0.14.1/zig-x86_64-linux-0.14.1.tar.xz
ZIG_SHA256=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c   # ziglang.org/download/index.json
[ "$(id -u)" = 0 ] || { echo "needs root (chroot)"; exit 2; }
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "needs Linux x86_64 (the pinned Zig build)"; exit 2; }

mkdir -p "$W"
tb="$W/zig-x86_64-linux-0.14.1.tar.xz"
[ -f "$tb" ] || curl -sSfL -o "$tb" "$ZIG_URL"
echo "$ZIG_SHA256  $tb" | sha256sum -c --quiet

R="$W/root"; rm -rf "$R"
Z=/root/garnish/zig/zig-x86_64-linux-0.14.1/zig
M=/root/garnish/work/v-q17-w28
P=/root/garnish/tools/grind
mkdir -p "$R/root/garnish/zig" "$R$M" "$R$P" "$R/root/.cache" "$R/tmp" "$R/dev" "$R/proc/self"
tar xJf "$tb" -C "$R/root/garnish/zig"
ln -s "$Z" "$R/proc/self/exe"
mknod -m 666 "$R/dev/null" c 1 3; mknod -m 666 "$R/dev/zero" c 1 5; mknod -m 444 "$R/dev/urandom" c 1 9
cp "$g/field.cpp" "$g/hash.zig" "$R$M/"; cp "$g/pow.zig" "$R$P/"
run() { python3 -I "$here/chroot-run.py" "$R" "$@"; }

# The same five commands as garnish/build.sh, at the pinned paths.
run $M $Z build-obj hash.zig -target wasm32-freestanding -mcpu=baseline+atomics+bulk_memory -O ReleaseFast
run $M $Z c++ -target wasm32-freestanding -matomics -mbulk-memory -nostdlib -fno-exceptions -fno-rtti -O3 -c field.cpp -o field.o
run $M $Z wasm-ld --no-entry --export-dynamic --import-memory --shared-memory --max-memory=268435456 --export=__stack_pointer -z stack-size=1048576 field.o hash.o -o mobile.wasm
run $M $Z wasm-ld --no-entry --export-dynamic --import-memory --max-memory=268435456 --export=__stack_pointer -z stack-size=1048576 field.o hash.o -o serial.wasm
run $P $Z build-exe pow.zig -target wasm32-freestanding -fno-entry -rdynamic -O ReleaseFast -femit-bin=pow.wasm

mkdir -p "$W/out"; cp "$R$M/mobile.wasm" "$R$M/serial.wasm" "$R$P/pow.wasm" "$W/out/"
python3 -I - "$g/pins.json" "$W/out" "$g" <<'EOF'
import hashlib, json, sys
pins, out, committed = json.load(open(sys.argv[1]))['sha256'], sys.argv[2], sys.argv[3]
bad = 0
for f, key in (('mobile.wasm', 'kernel_mobile'), ('serial.wasm', 'kernel_serial'), ('pow.wasm', 'pow')):
    h = hashlib.sha256(open(f'{out}/{f}', 'rb').read()).hexdigest()
    c = hashlib.sha256(open(f'{committed}/{f}', 'rb').read()).hexdigest()
    ok = h == pins[key] == c
    bad += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {f} {h}" + ('' if ok else f'  (pin {pins[key]}, committed {c})'))
sys.exit(1 if bad else 0)
EOF
echo "rebuilt kernels in $W/out"
