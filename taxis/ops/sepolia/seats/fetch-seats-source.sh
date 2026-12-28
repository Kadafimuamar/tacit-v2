#!/usr/bin/env bash
# Copies the live seats contract's source into ./live and ./src, from a checkout that has origin/main of the main repository:
#   fetch-seats-source.sh <path to that checkout> [<rev, default origin/main>]
# TacitSeatsV2.sol imports TacitBlocksV2.sol (for one interface), which imports TacitV2Hasher.sol and two files of solady.
# solady is taken from <checkout>/contracts/lib/solady as it is on disk (it is not in the tree): it does not enter the
# seats contract's code.
set -euo pipefail
repo=${1:?the checkout}; rev=${2:-origin/main}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/live/solady/src/utils" "$here/live/solady/src/tokens"
for f in TacitSeatsV2 TacitBlocksV2 TacitV2Hasher; do
  git -C "$repo" show "$rev:contracts/starfish/src/$f.sol" > "$here/src/$f.sol"
done
cp "$repo/contracts/lib/solady/src/utils/SafeTransferLib.sol" "$here/live/solady/src/utils/"
cp "$repo/contracts/lib/solady/src/tokens/ERC20.sol" "$here/live/solady/src/tokens/"
echo "seats source at $(git -C "$repo" rev-parse "$rev")"
( cd "$here/src" && sha256sum TacitSeatsV2.sol 2>/dev/null || shasum -a 256 TacitSeatsV2.sol )
