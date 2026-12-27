#!/bin/bash
# Sends one mint batch to the gate: BridgeGate.bridgeMint(publicValues, proofBytes, memos), after the batch that holds the mint
# statement is published (50-publish.sh).
#
#   RPC_URL=<url> GATE=<gate address> 70-mint.sh <work dir> <mint dir> <cast key options...>
#
# <mint dir> is the folder `bridge-operator mint` wrote (manifest.json with the memos, mint.pv.hex). Needs cast on PATH and
# <work dir>/statements/mint/{publicValues.hex,proofBytes.hex} (40-proof-bytes.sh). Run 08-precheck.sh on the mint dir BEFORE
# proving: it stops a batch the gate would refuse, or that does not fit one transaction, before a proof is spent on it.
#
# Before it sends:
#   * the proof in the work dir is for this mint dir's public values;
#   * the hash leg has settled the batch at the mint's place (the verifier's hashLegSettled);
#   * eth_call of the exact transaction, from the sender's address, at the pending block: first with the most gas a
#     transaction may use (a revert is the gate's answer: it is printed with its name and nothing is sent), then
#     eth_estimateGas, then again with the gas limit that will be sent.
# The gas limit is the node's estimate plus MINT_GAS_MARGIN_PCT (10) percent, never under the batch's budget and never over
# TX_GAS_CAP (16,777,216). The budget counts every mint that pays a fee in a token at MINT_GAS_TOKEN_FEE (1,060,000): the gate
# gives the token exactly FEE_GAS (500,000) to pay the recipient, needs FEE_FLOOR (520,000) gas left at that point or it
# reverts LowGas, and pays the sender instead when the token does not pay the recipient. So about 15 such mints fit one
# transaction; 08-precheck.sh refuses a larger batch. Mints with an ETH fee or none count MINT_GAS_PLAIN (545,000).
# After it: the receipt succeeded, one Minted event per mint, each burn marked minted; fees that went to the sender are listed.
# Writes <work dir>/statements/mint/{mint.calldata,mint-gas.json,mint.json,mint.txt}.
. "$(dirname "$0")/lib.sh"
[ $# -ge 2 ] || { sed -n 2,21p "$0" >&2; exit 2; }
W=$1; M=$2; shift 2
need cast python3
: "${RPC_URL:?set RPC_URL}" "${GATE:?set GATE}"
S=$W/statements/mint
needfile "$S/publicValues.hex" "$S/proofBytes.hex" "$M/manifest.json" "$M/mint.pv.hex"
[ "$(hexof "$S/publicValues.hex")" = "$(hexof "$M/mint.pv.hex")" ] || die "the proof in $S is not for the public values of $M"
PV=0x$(hexof "$S/publicValues.hex"); PROOF=0x$(hexof "$S/proofBytes.hex")
SENDER=$(cast wallet address "$@") || die "no sender address from the key options"
c() { cast call "$GATE" "$@" --rpc-url "$RPC_URL"; }
VERIFIER=$(c 'PROOF_VERIFIER()(address)'); VKEY=$(c 'MINT_VKEY()(bytes32)')
BRANCH=${PROOF:0:$(( ${#PROOF} - 1024 ))}
[ "$(cast call "$VERIFIER" 'hashLegSettled(bytes32,bytes,bytes)(bool)' "$VKEY" "$PV" "$BRANCH" --rpc-url "$RPC_URL")" = true ] \
  || die "the hash leg has not settled the mint's batch at its place: publish the batch first (50-publish.sh)"
LIMIT=$(python3 -I "$PIPE/gate.py" mint-sim "$M" "$S/proofBytes.hex" --rpc "$RPC_URL" --gate "$GATE" --e2ezk "$E2EZK" --from "$SENDER" \
  --data "$S/mint.calldata" --out "$S/mint-gas.json" | sed -n 's/^GAS_LIMIT //p')
[ -n "$LIMIT" ] || die "the mint was not sent"
# the memos as one argument (a Linux command line holds 131,072 bytes an argument: 56 full memos; gas allows about 30 mints)
MEMOS=$(python3 -I -c "import json,sys; print('[' + ','.join(m['memo'] if m['memo'].startswith('0x') else '0x' + m['memo'] for m in json.load(open(sys.argv[1]))['mints']) + ']')" "$M/manifest.json")
[ "$(cast calldata 'bridgeMint(bytes,bytes,bytes[])' "$PV" "$PROOF" "$MEMOS")" = "$(hexof "$S/mint.calldata" | sed 's/^/0x/')" ] \
  || die "cast builds other call data than the one that was simulated"
say "mint: the exact call passes at the pending block from $SENDER; sending with a gas limit of $LIMIT"
cast send "$GATE" 'bridgeMint(bytes,bytes,bytes[])' "$PV" "$PROOF" "$MEMOS" --rpc-url "$RPC_URL" --gas-limit "$LIMIT" --json "$@" > "$S/mint.json" \
  || die "the transaction was not sent or failed (see $S/mint.json)"
python3 -I "$PIPE/gate.py" mint-receipt "$M" "$S/mint.json" --rpc "$RPC_URL" --gate "$GATE" --e2ezk "$E2EZK" > "$S/mint.txt" || die "the mint did not land as sent (see $S/mint.json)"
cat "$S/mint.txt" >&2
