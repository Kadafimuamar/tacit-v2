#!/usr/bin/env bash
# Anyone: show a lock's Bitcoin payment to the gate (`TaxisSeatGate.deposit`).
#   show.sh <output key> <txid>
# The payment's block needs CONFIRMATIONS blocks on it on the relay's chain, the last of them there for DELAY Ethereum
# blocks (`TooSoon` before). Builds the proof with btc.mjs (BITCOIN_RPC or ESPLORA) and sends it: the payment's block's
# header and the CONFIRMATIONS headers on top of it, however far the relay's tip has moved since. (A relay built before
# commit a70401404 has `FINALITY_WINDOW` and wants the headers to end near its tip: for one, they run up to its tip.)
# Prints the payment id, which `finalize.sh` takes.
. "$(dirname "$0")/lib.sh"
key=${1:?the output key of the lock}; txid=${2:?the txid of the payment}
tip=$(word "$RELAY" "tipHeight()(uint256)")
if call "$RELAY" "FINALITY_WINDOW()(uint256)" >/dev/null 2>&1; then to=$tip; else to="+$(word "$LOCKS" "CONFIRMATIONS()(uint256)")"; fi
p=$(node "$OPS/btc.mjs" proof "$txid" "$key" "$to")
get() { sed -n "s/^$1=//p" <<<"$p"; }
proof=$(cast abi-encode "f(bytes32[],bytes,bytes32[])" "$(get path)" "$(get coinbase)" "$(get coinbasePath)")
args=("$key" 0x "$(get headers)" "$(get height)" "$(get rawTx)" "$proof" "$(get index)" "$(get vout)")
sig="deposit(bytes32,bytes,bytes,uint256,bytes,bytes,uint256,uint256)"
echo "payment in block $(get height), place $(get index), output $(get vout), $(get sats) sats; relay tip $tip"
if ! id=$(call "$GATE" "$sig(bytes32)" "${args[@]}" 2>&1); then echo "$id" | tail -2 >&2; why "$id" >&2; exit 1; fi
send "$GATE" "$sig" "${args[@]}"
echo "payment id $id"
call "$GATE" "pendingOf(bytes32)(address,uint48,uint64,uint64,uint32,uint64,bytes32,bytes32,bytes32,bytes32)" "$id" | tr '\n' ' ' | awk -v w="$(word "$GATE" "MINT_WAIT()(uint256)")" '{print "shown for " $1 " at time " $2 ": finalize from time " $2 + w}'
