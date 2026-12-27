#!/usr/bin/env bash
# Rebuild the slow-mode pool guest (the fri72 guest, contracts/poolv2/ziren-fri72/{guest,core}) for Ziren and
# print its sha256 and, with VKEY set, the key that binary derives for it. That is NOT the key slow mode's S0 stage pins as
# zkm_vk_digest when VKEY is repro/vkey: it sets the ELF up with zkm-sdk c7e7058, and the pinned key is the e4e7f03c
# runtime's (REPRODUCE.md section 5 has a printer for that one). For the pinned ELF repro/vkey prints 0x00383452...980e,
# the pin is 0x002d9103...75b3.
#
#   sudo repro/fri72-guest.sh [WORK]          Linux x86_64, root (chroot), network; WORK default /var/tmp/fri72-guest
#   env: VKEY   path to a key printer run as `VKEY <elf>` (its last line: `<path> <bytes32> <digest words>`), such as a built
#               repro/vkey binary (ziren-vkey); see the note above on which key that one prints
#        WANT_SHA256 / WANT_KEY  pins to check (exit 1 on a mismatch); WANT_KEY is compared with VKEY's output, so with
#               repro/vkey it cannot be the key of slow-mode/guest-pin.json
#        GENERATE=1  only when repro/fri72/Cargo.lock is missing: let cargo resolve one and copy it to WORK/Cargo.lock
#        USERLAND (a root whose /usr and /etc are copied into the build root, default /), JOBS (cargo -j, default 32)
#
# Method: a chroot holding a copy of USERLAND's /usr and /etc, the zkmup 20260917 toolchain
# (sha256-checked) at /root/.zkm-toolchain, an empty CARGO_HOME, the sources at /root/w3/fri72/{guest,core}, and the guest
# runtime, the production Ziren line z0r0z/Ziren e4e7f03c (= public 9dad0989 + patches/ziren-9dad0989-production-e4e7f03c.patch,
# tree hash checked), at /root/w3/ziren-e4e7f03c where guest/Cargo.toml names it (cargo hashes path packages' absolute
# paths into the ELF). The guest's two hash crates are patched to Ziren's precompiles, as the bridge guests' are
# (ziren-guests-e4e7f03c.sh): tiny-keccak = crates.io 2.0.2 (sha256-checked) + patches/tiny-keccak-2.0.2-ziren-keccak.patch
# (tree hash checked), staged at /root/w3/tiny-keccak, and sha2 = ziren-patches/RustCrypto-hashes at the commit guest/Cargo.toml
# names (cargo fetches it; the lock holds the commit). The lock is repro/fri72/Cargo.lock; the build is zkm-build c7e7058's
# cargo command, --locked.
# Unlike the other recipes this one takes no SRC/REV and checks no source tree hash: it copies guest/ and core/ from the
# checkout as they are on disk, so run it from a clean checkout of the commit to be checked.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo="$here/.."
W=${1:-/var/tmp/fri72-guest}; USERLAND=${USERLAND:-/}; JOBS=${JOBS:-32}
TC=rust-toolchain-x86-64-unknown-linux-gnu-20260917
TC_URL=https://github.com/ProjectZKM/toolchain/releases/download/20260917/$TC.tar.xz
TC_SHA256=9941591039104e314e7bba6485298dac626e69eabf6c371f2c61e81843cb122f
ZIREN_URL=https://github.com/z0r0z/Ziren; ZIREN_BASE=9dad0989406fb25943e8ffd2945a7abc8e5b321f
ZIREN_TREE=11eff2702df48833478a95344699159452c13bc2   # tree of e4e7f03c011e212d96bebd223108c6f61536949c
TK_URL=https://static.crates.io/crates/tiny-keccak/tiny-keccak-2.0.2.crate
TK_SHA256=2c9d3793400a45f954c52e73d068316d76b6f4e36977e3fcebb13a2721e80237; TK_TREE=d5a5b257e1dd5c658b3aa688ca4bc9f891d0dd90
[ "$(id -u)" = 0 ] || { echo "needs root (chroot)"; exit 2; }
LOCK="$here/fri72/Cargo.lock"; LOCKED=--locked
if [ ! -f "$LOCK" ]; then [ "${GENERATE:-}" = 1 ] || { echo "no $LOCK (GENERATE=1 to resolve one)"; exit 2; }; LOCKED=; fi

mkdir -p "$W/dl"; cd "$W"
[ -f "dl/$TC.tar.xz" ] || curl -sSfL -o "dl/$TC.tar.xz" "$TC_URL"
echo "$TC_SHA256  dl/$TC.tar.xz" | sha256sum -c --quiet
echo "ok   toolchain $TC_SHA256"
rm -rf src/ziren; mkdir -p src; git init -q src/ziren; git -C src/ziren fetch -q --depth 1 "$ZIREN_URL" "$ZIREN_BASE"
git -C src/ziren -c advice.detachedHead=false checkout -q FETCH_HEAD
git -C src/ziren -c user.name=repro -c user.email=repro@localhost am -q --committer-date-is-author-date "$here/patches/ziren-9dad0989-production-e4e7f03c.patch"
t=$(git -C src/ziren rev-parse HEAD^{tree}); [ "$t" = "$ZIREN_TREE" ] && echo "ok   ziren e4e7f03c tree $t" || { echo "FAIL ziren tree $t, want $ZIREN_TREE"; exit 1; }
# tiny-keccak 2.0.2 + the Ziren keccak route, made the way ziren-guests-e4e7f03c.sh makes it (same patch, same tree hash)
[ -f dl/tiny-keccak-2.0.2.crate ] || curl -sSfL -o dl/tiny-keccak-2.0.2.crate "$TK_URL"
echo "$TK_SHA256  dl/tiny-keccak-2.0.2.crate" | sha256sum -c --quiet
rm -rf src/tiny-keccak; mkdir -p src/tiny-keccak; tar xzf dl/tiny-keccak-2.0.2.crate -C src/tiny-keccak --strip-components 1
printf '{"v":1}' > src/tiny-keccak/.cargo-ok     # cargo writes this when it unpacks a crate; the patch's base commit has it
rm -f src/tiny-keccak/Cargo.lock                 # the crate ships one, the patch's base does not track it
git -C src/tiny-keccak init -q; git -C src/tiny-keccak add -A -f; git -C src/tiny-keccak -c user.name=repro -c user.email=repro@localhost commit -q -m base
git -C src/tiny-keccak -c user.name=repro -c user.email=repro@localhost am -q --committer-date-is-author-date "$here/patches/tiny-keccak-2.0.2-ziren-keccak.patch"
t=$(git -C src/tiny-keccak rev-parse HEAD^{tree}); [ "$t" = "$TK_TREE" ] && echo "ok   tiny-keccak 2.0.2 + Ziren keccak route, tree $t" || { echo "FAIL tiny-keccak tree $t, want $TK_TREE"; exit 1; }

R="$W/root"; rm -rf "$R"; mkdir -p "$R"
cp -a "$USERLAND/usr" "$R/usr"; cp -a "$USERLAND/etc" "$R/etc"
for l in bin lib lib32 lib64 libx32 sbin; do [ -e "$R/usr/$l" ] && ln -s "usr/$l" "$R/$l"; done
mkdir -p "$R/tmp" "$R/dev" "$R/proc/self" "$R/root/.cargo" "$R/root/.zkm-toolchain" "$R/root/w3/fri72"; chmod 1777 "$R/tmp"
mknod -m 666 "$R/dev/null" c 1 3; mknod -m 666 "$R/dev/zero" c 1 5; mknod -m 444 "$R/dev/urandom" c 1 9; mknod -m 444 "$R/dev/random" c 1 8
tar xJf "dl/$TC.tar.xz" -C "$R/root/.zkm-toolchain"
T=/root/.zkm-toolchain/$TC
ln -s "$T/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld" "$R/proc/self/exe"   # no /proc in the chroot: the rust-lld wrapper stops without /proc/self/exe
cp -a "$repo/contracts/poolv2/ziren-fri72/guest" "$repo/contracts/poolv2/ziren-fri72/core" "$R/root/w3/fri72/"
cp -a src/ziren "$R/root/w3/ziren-e4e7f03c"
cp -a src/tiny-keccak "$R/root/w3/tiny-keccak"
rm -rf "$R/root/w3/fri72/guest/target" "$R/root/w3/fri72/core/target"
[ -f "$LOCK" ] && cp "$LOCK" "$R/root/w3/fri72/guest/Cargo.lock"

FLAGS=$(printf -- '-C\x1ftarget-cpu=mips32r2\x1f-C\x1ftarget-feature=+crt-static\x1f-C\x1flink-arg=-nostdlib\x1f-C\x1flink-arg=-g\x1f-C\x1flink-arg=--entry=main')
G=/root/w3/fri72/guest
python3 -I "$here/chroot-run.py" "$R" "$G" PATH="$T/bin:/usr/bin" LD_LIBRARY_PATH="$T/lib" RUSTUP_TOOLCHAIN=zkm CARGO_HOME=/root/.cargo \
  CARGO_ENCODED_RUSTFLAGS="$FLAGS" CARGO_TARGET_DIR="$G/target/elf-compilation" \
  "$T/bin/cargo" build --release --target mipsel-zkm-zkvm-elf -Ztrim-paths $LOCKED -j "$JOBS"
mkdir -p "$W/out"; cp "$R$G/target/elf-compilation/mipsel-zkm-zkvm-elf/release/fri72-guest" "$W/out/"
[ -n "$LOCKED" ] || { cp "$R$G/Cargo.lock" "$W/Cargo.lock"; echo "resolved lock: $W/Cargo.lock"; }
h=$(sha256sum "$W/out/fri72-guest" | cut -d' ' -f1); echo "fri72-guest sha256 $h ($(wc -c <"$W/out/fri72-guest") bytes)"
bad=0
[ -z "${WANT_SHA256:-}" ] || { [ "$h" = "$WANT_SHA256" ] && echo "ok   sha256" || { echo "FAIL sha256, want $WANT_SHA256"; bad=1; }; }
if [ -n "${VKEY:-}" ]; then
  k=$("$VKEY" "$W/out/fri72-guest" 2>/dev/null | tail -1); echo "program key: ${k#* }"
  [ -z "${WANT_KEY:-}" ] || { case "$k" in *" $WANT_KEY "*) echo "ok   program key";; *) echo "FAIL program key, want $WANT_KEY"; bad=1;; esac; }
fi
exit $bad
