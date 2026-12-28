#!/usr/bin/env bash
# A maker proves its file's claim: the one kind of proof makers exchange, 512 bytes (SP1's Groth16 proof on BLS12-381
# under the ceremony's sealed key). Machine and time: see the README ("What a maker's machine needs").
#   maker-prove.sh <out dir> <taxis-filecheck ELF>
# Runs `taxis-filecheck-prove prove` on <out dir>/job.bin, writes <out dir>/proof.bin, checks that the program's key is
# the draw's CHECK_VKEY, then deletes job.bin (it holds the share's scalar and its seed). The prover's temporary files
# (the proofs underneath proof.bin do not hide the scalar) go to a private folder that is removed however the run
# ends: <out dir>/.prover-tmp, or PROVER_TMPDIR (a memory-backed disk is best). If the proof fails job.bin is KEPT for
# another try, since the seed file is gone: delete it yourself if you give up. Needs the ceremony's three circuit files
# (groth16_circuit.bin, groth16_pk.bin, groth16_vk.bin) in SP1_CIRCUIT_DIR, by default
# $HOME/.sp1/circuits/8023db1a697598a2-groth16-dev: with that folder missing the prover would build a key of its own,
# so this script stops first. Never give out any other file the prover writes: only proof.bin hides the share's scalar.
. "$(dirname "$0")/lib.sh"
out=${1:?the directory maker-make.sh wrote}; elf=${2:?the file-check program (ELF)}
circuits=${SP1_CIRCUIT_DIR:-$HOME/.sp1/circuits/8023db1a697598a2-groth16-dev}
for f in groth16_circuit.bin groth16_pk.bin groth16_vk.bin; do [ -f "$circuits/$f" ] || die "$circuits/$f is missing: put the ceremony's three circuit files there first"; done
cmp -s "$circuits/groth16_vk.bin" "${TAXIS_VK_BIN:?set TAXIS_VK_BIN to tools/bridge/ceremony/groth16_vk.bin}" || die "$circuits/groth16_vk.bin is not the sealed key ($TAXIS_VK_BIN)"
[ -f "$out/job.bin" ] || die "$out/job.bin is not there: maker-make.sh writes it"
want=$(word "$DRAW" "CHECK_VKEY()(bytes32)")
# 256 MiB of stack for every thread of the prover: with SP1's own 2 MiB a proof at a lock's real size dies with SIGSEGV
# and no message, at a minute that differs from run to run (README, "What a maker's machine needs"). It is address
# space, not memory. A larger value already set is kept.
[ "${RUST_MIN_STACK:-0}" -ge 268435456 ] 2>/dev/null || export RUST_MIN_STACK=268435456
tmp=${PROVER_TMPDIR:-$out/.prover-tmp}/job.$$
(umask 077; mkdir -p "$tmp")
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp"
SP1_CIRCUIT_MODE=dev "$PROVE_TOOL" prove "$elf" "$out/job.bin" "$out/proof.bin" | tee "$out/prove.out"
got=$(awk '/^VKEY/{print $2}' "$out/prove.out")
[ "$got" = "$want" ] || die "the proof is of a program whose key is $got; the draw pins $want. Do not send this share"
[ "$(wc -c <"$out/proof.bin")" = 512 ] || die "proof.bin is not 512 bytes. Do not send this share"
rm -f "$out/job.bin"
echo "proof $out/proof.bin 512 bytes sha256 $(sha256sum "$out/proof.bin" | cut -c1-64)"
