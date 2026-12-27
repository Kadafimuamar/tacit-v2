#!/bin/bash
# Sends one relay step to the gate: BridgeGate.attestReflection(publicValues, proofBytes). One call per step, in manifest order,
# after the step's batch is published (50-publish.sh).
#
#   RPC_URL=<url> GATE=<gate address> 60-attest.sh <work dir> <statement: step-NNNN> <cast key options...>
#
# Needs cast on PATH. Reads <work dir>/statements/<statement>/{publicValues.hex,proofBytes.hex} (40-proof-bytes.sh).
# Before it sends, it reads the gate and stops with the reason when the step cannot land:
#   * the public values were made for this gate on this chain (word 0 == CHAIN_BINDING);
#   * the hash leg has settled the step's batch at the step's place (the verifier's hashLegSettled);
#   * a call of attestReflection against the node does not revert (the gate's own checks: the digest chain, the log, the anchor
#     rules, both proof legs). A revert is printed with the gate's error name.
# The transaction is sent with a gas limit of 16,000,000 at most (under the 16,777,216 a transaction may use). After it, a step
# that ends on a block boundary must have moved knownReflectionDigest to its newDigest.
# Writes <work dir>/statements/<statement>/attest.json (the receipt) and attest.txt.
. "$(dirname "$0")/lib.sh"
[ $# -ge 2 ] || { sed -n 2,15p "$0" >&2; exit 2; }
W=$1; NAME=$2; shift 2
need cast
: "${RPC_URL:?set RPC_URL}" "${GATE:?set GATE}"
S=$W/statements/$NAME
needfile "$S/publicValues.hex" "$S/proofBytes.hex"
PV=0x$(hexof "$S/publicValues.hex"); PROOF=0x$(hexof "$S/proofBytes.hex")
[ ${#PV} = 706 ] || die "a relay step's public values are 352 bytes"
word() { echo "0x${PV:$((2 + 64 * $1)):64}"; }
c() { cast call "$GATE" "$@" --rpc-url "$RPC_URL"; }
[ "$(cast code "$GATE" --rpc-url "$RPC_URL")" != 0x ] || die "no code at the gate $GATE"
[ "$(c 'CHAIN_BINDING()(bytes32)')" = "$(word 0)" ] || die "the step was made for another gate or chain (CHAIN_BINDING $(c 'CHAIN_BINDING()(bytes32)'), the step's $(word 0))"
KNOWN=$(c 'knownReflectionDigest()(bytes32)')
if [ "$KNOWN" = "$(word 1)" ]; then say "$NAME starts from the gate's known digest $KNOWN"
else say "$NAME starts from $(word 1), not the gate's known digest $KNOWN: it lands only if a partial step recorded that digest"; fi
VERIFIER=$(c 'PROOF_VERIFIER()(address)'); VKEY=$(c 'RELAY_VKEY()(bytes32)')
BRANCH=${PROOF:0:$(( ${#PROOF} - 1024 ))}
[ "$(cast call "$VERIFIER" 'hashLegSettled(bytes32,bytes,bytes)(bool)' "$VKEY" "$PV" "$BRANCH" --rpc-url "$RPC_URL")" = true ] \
  || die "the hash leg has not settled this step's batch at its place: publish the batch first (50-publish.sh)"
errname() {
  for e in 'ChainMismatch()' 'StaleReflectionDigest()' 'StaleRelayProof()' 'ZeroRoot()' 'CrossOutCountMismatch()' 'UnanchoredReflection()' \
           'EmptyBatch()' 'HeightMismatch()' 'CutoffTooRecent()' 'Locked()' 'HashLegMissing(bytes32)' 'WrongProgram()' 'InvalidProof()'; do
    [ "$(cast sig "$e")" = "${1:0:10}" ] && { echo "$e"; return; }
  done
  echo "an error the gate does not name ($1)"
}
if ! out=$(cast call "$GATE" 'attestReflection(bytes,bytes)' "$PV" "$PROOF" --rpc-url "$RPC_URL" 2>&1); then
  data=$(echo "$out" | grep -o 'data: "0x[0-9a-f]*"' | head -1 | sed 's/data: "//; s/"//')
  die "the gate would refuse $NAME: $(errname "${data:-0x00000000}") [$(echo "$out" | tr '\n' ' ' | cut -c1-200)]"
fi
say "$NAME: the call passes against the node; sending"
cast send "$GATE" 'attestReflection(bytes,bytes)' "$PV" "$PROOF" --rpc-url "$RPC_URL" --gas-limit "${ATTEST_GAS_LIMIT:-16000000}" --json "$@" > "$S/attest.json" \
  || die "the transaction was not sent or failed (see $S/attest.json)"
python3 -I - "$S/attest.json" > "$S/attest.txt" <<'PY' || die "attestReflection reverted on chain (see the receipt)"
import json, sys
r = json.load(open(sys.argv[1]))
assert int(r["status"], 16) == 1, r
print("attestReflection gasUsed", int(r["gasUsed"], 16), "block", int(r["blockNumber"], 16), "tx", r["transactionHash"], "logs", len(r["logs"]))
PY
cat "$S/attest.txt" >&2
if [ "$(word 6)" != 0x0000000000000000000000000000000000000000000000000000000000000000 ]; then
  [ "$(c 'knownReflectionDigest()(bytes32)')" = "$(word 2)" ] || die "the transaction succeeded but knownReflectionDigest is not the step's newDigest"
  [ "$(c 'lastReflectionBlockHash()(bytes32)')" = "$(word 4)" ] || die "the transaction succeeded but lastReflectionBlockHash is not the step's tip"
  say "$NAME landed: the gate's digest is $(word 2), its last block $(word 4) (height $((16#${PV:$((2 + 64 * 5 + 48)):16})))"
else
  say "$NAME landed (a partial step: the gate recorded its digest to continue from, and nothing else)"
fi
