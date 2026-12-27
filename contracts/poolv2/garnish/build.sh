#!/bin/bash
# Rebuild the garnish v2 WASM kernels with Zig 0.14.1 into OUT (default: a fresh temp dir) and print their sha256 for
# comparison with pins.json: mobile.wasm (shared memory, workers), serial.wasm (one thread), pow.wasm (grind).
# Sources are copied and built under their own names, as the pinned files were (other Zig versions give other bytes).
# This build is NOT path-independent (Zig writes the build, lib and cache paths into the kernels): for the pinned bytes use
# ../../../repro/garnish-kernels.sh, which runs these same commands in a chroot at the pinned paths.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; z=${ZIG:-zig}; o=${1:-$(mktemp -d)}
mkdir -p "$o"; cp "$here/field.cpp" "$here/hash.zig" "$here/pow.zig" "$o/"; cd "$o"
"$z" build-obj hash.zig -target wasm32-freestanding -mcpu=baseline+atomics+bulk_memory -O ReleaseFast
"$z" c++ -target wasm32-freestanding -matomics -mbulk-memory -nostdlib -fno-exceptions -fno-rtti -O3 -c field.cpp -o field.o
"$z" wasm-ld --no-entry --export-dynamic --import-memory --shared-memory --max-memory=268435456 --export=__stack_pointer -z stack-size=1048576 field.o hash.o -o mobile.wasm
"$z" wasm-ld --no-entry --export-dynamic --import-memory --max-memory=268435456 --export=__stack_pointer -z stack-size=1048576 field.o hash.o -o serial.wasm
"$z" build-exe pow.zig -target wasm32-freestanding -fno-entry -rdynamic -O ReleaseFast -femit-bin=pow.wasm
sha256sum mobile.wasm serial.wasm pow.wasm
