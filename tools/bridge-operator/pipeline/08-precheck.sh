#!/bin/bash
# Asks the gate about a statement BEFORE a proof is spent on it. Nothing is sent.
#
#   RPC_URL=<url> GATE=<gate address> [FROM=<the sender's address>] 08-precheck.sh <step dir> <statement: step-NNNN | mint>
#
#   step-NNNN  calls attestReflection on the node with the proof verifier's code replaced, in that eth_call only, by code that
#              accepts. The gate's own code then runs every check but the proof: the chain binding, the digest chain, the log
#              prefix and its cutoff, the anchor rules, the height. A step the gate would refuse whatever its proof stops here.
#   mint       <step dir> is the folder `bridge-operator mint` wrote. Repeats, from reads of the gate and the pool, every check
#              of bridgeMint that needs no proof (version, chain binding, both roots known, memo count and hashes, no burn
#              minted or named twice, units, listing, escrow, the pool's field and memo rules, the gate's balances), sizes the
#              batch against the gas one transaction may use, and with FROM runs the whole call the same way as for a step.
#
# What only the real proof shows: the verifier's own answer (the hash leg has settled the batch at the statement's place, the
# BLS proof is valid for the program key and these public values). 60-attest.sh and 70-mint.sh call the exact transaction
# with the real proof before they send it.
# The replaced-verifier call needs a node that takes state overrides in eth_call (geth, reth, erigon, nethermind, anvil do).
. "$(dirname "$0")/lib.sh"
[ $# -eq 2 ] || { sed -n 2,16p "$0" >&2; exit 2; }
D=$1; NAME=$2
: "${RPC_URL:?set RPC_URL}" "${GATE:?set GATE}"
statement "$D" "$NAME"
if [ "$GUEST" = relay ]; then
  python3 -I "$PIPE/gate.py" step-check "$PV" --rpc "$RPC_URL" --gate "$GATE" --e2ezk "$E2EZK" ${FROM:+--from "$FROM"}
else
  needfile "$D/manifest.json"
  python3 -I "$PIPE/gate.py" mint-check "$D" --rpc "$RPC_URL" --gate "$GATE" --e2ezk "$E2EZK" ${FROM:+--from "$FROM"}
fi
