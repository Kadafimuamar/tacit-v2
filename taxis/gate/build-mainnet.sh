#!/bin/bash
# Rebuild the mainnet gate program and its SP1 program key from source and compare them with mainnet-pin.json:
#   ./build-mainnet.sh <checkout of the BLS12-381 port of SP1 v6.2.4 at the pinned commit>
#   ./build-mainnet.sh --write <port>     (fill program_tree, core_tree, elf_sha256 and vkey in mainnet-pin.json while they are null)
# Linux x86_64, as root (the ELF is built in a chroot), with network. Needs python3, git, curl, xz, a C compiler, cargo and Go
# (the host builds SP1's gnark library), and for the host also patch, make, perl, protoc and libclang (on Ubuntu: patch make
# protobuf-compiler libclang-dev). WORK is the ELF build's work directory (default /var/tmp/taxis-guests). Steps:
#   1. check-chain.py: the pinned genesis, fork schedule and anchor against the official config and two beacon nodes;
#   2. the ELF: repro/taxis-guests.sh builds program/ and core/ as committed at HEAD, --locked, in a build root that holds
#      only the toolchain it pins by sha256 and those sources at fixed paths; it holds the two trees and the ELF to the pins;
#   3. the vkey: the host built against the port at the pinned commit (host/use-bls-sp1.sh), `vkey --elf`.
# Exit 0 only when every step holds and the four values equal the pins (or, with --write, were null and are now written).
set -euo pipefail
cd "$(dirname "$0")"
GATE=$PWD
REPO=$(cd ../.. && pwd)
WRITE=0
if [ "${1:-}" = "--write" ]; then WRITE=1; shift; fi
PORT=$(cd "${1:?usage: ./build-mainnet.sh [--write] <port checkout>}" && pwd)
PIN=$GATE/mainnet-pin.json
WORK=${WORK:-/var/tmp/taxis-guests}
# by its full path, as the vkey step runs in host/
pin() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print("" if v is None else v)' "$PIN" "$1"; }
ELF=$(pin elf_name); FEATURES=$(pin features); COMMIT=$(pin bls_port_commit)
# a failed command substitution inside an argument list does not stop `set -e`: every pin is read once, here, and checked
[ -n "$ELF" ] && [ -n "$COMMIT" ] && [ "$FEATURES" = "--no-default-features --features mainnet" ] ||
  { echo "$PIN does not read as expected" >&2; exit 1; }
# step 2 builds what is committed: a change that is not would be left out of the ELF without a word
DIRTY=$(git -C "$REPO" status --porcelain -- taxis/gate/program taxis/gate/core)
[ -z "$DIRTY" ] || { echo "program/ or core/ has changes that are not committed, and the ELF is built from HEAD" >&2; exit 1; }
PROGRAM_TREE=$(git -C "$REPO" rev-parse HEAD:taxis/gate/program)
CORE_TREE=$(git -C "$REPO" rev-parse HEAD:taxis/gate/core)

echo "== 1. chain constants"
python3 -I check-chain.py

echo "== 2. the ELF (repro/taxis-guests.sh, in $WORK)"
ONLY=gate GATE_PIN=$PIN SRC=$REPO REV=HEAD "$REPO/repro/taxis-guests.sh" "$WORK"
ELF_SHA=$(sha256sum "$WORK/out/$ELF" | cut -c1-64)
echo "ELF sha256 $ELF_SHA"

echo "== 3. the vkey, with the port at $COMMIT"
[ "$(git -C "$PORT" rev-parse HEAD)" = "$COMMIT" ] || { echo "the port is not at the pinned commit" >&2; exit 1; }
trap 'host/use-bls-sp1.sh --off > /dev/null' EXIT
[ -d host/vendor/sp1-prover ] || host/vendor-sp1.sh
host/use-bls-sp1.sh "$PORT"
# shellcheck disable=SC2086
VKEY=$(cd host && cargo run -q --release $FEATURES -- vkey --elf "$WORK/out/$ELF" | sed -n 's/^VKEY //p')
echo "vkey $VKEY"
[ -n "$VKEY" ] || { echo "no vkey" >&2; exit 1; }

fail=0
for kv in "program_tree $PROGRAM_TREE" "core_tree $CORE_TREE" "elf_sha256 $ELF_SHA" "vkey $VKEY"; do
  k=${kv%% *}; v=${kv#* }; want=$(pin "$k")
  if [ -z "$want" ] && [ $WRITE = 1 ]; then
    python3 -I -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d[sys.argv[2]]=sys.argv[3]; open(p,"w").write(json.dumps(d, indent=2)+"\n")' "$PIN" "$k" "$v"
    echo "wrote $k"
  elif [ "$want" = "$v" ]; then echo "ok   $k matches the pin"
  else echo "FAIL $k: built $v, pinned ${want:-null}"; fail=1
  fi
done
exit $fail
