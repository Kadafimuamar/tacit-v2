#!/usr/bin/env bash
# The asker (or anyone paying for it): what the Bitcoin payment to a reserved lock must be.
#   pay-info.sh <output key> <hrp>
# <hrp> is the network's address prefix: bc (Bitcoin), tb (testnet, signet) or bcrt (regtest).
# Prints the lock's address, the exact amount and the OP_RETURN script, read from the chain: one output of exactly the
# reserved satoshis to the address, and in the same transaction one output of zero value with the script. Pay only
# once the reservation is in a finalized Ethereum block and names your account, size and reference.
. "$(dirname "$0")/lib.sh"
key=${1:?the output key of the lock}; hrp=${2:?bc, tb or bcrt}
r=$(call "$GATE" "reservationOf(bytes32)(address,uint64,bytes32)" "$key")
to=$(sed -n 1p <<<"$r"); sats=$(sed -n 2p <<<"$r" | awk '{print $1}'); ref=$(sed -n 3p <<<"$r")
[ "$to" != 0x0000000000000000000000000000000000000000 ] || die "the lock is not reserved"
seed=$(word "$GATE" "seedOf(bytes32)(bytes32)" "$key")
[ "$(word "$DRAW" "tainted(bytes32)(bool)" "$seed")" = false ] || die "the lock is tainted: do not pay it"
[ "$(word "$GATE" "nftOf(bytes32)(uint256)" "$key")" = 0 ] || die "the lock has issued already: a further payment issues nothing"
domain=$(word "$LOCKS" "mintDomain()(bytes16)")
zero=0x0000000000000000000000000000000000000000000000000000000000000000
if [ "$ref" = "$zero" ]; then script=$("$TAXIS_TOOL" pay-script --domain "${domain#0x}" "${to#0x}"); else script=$("$TAXIS_TOOL" pay-script --domain "${domain#0x}" "${to#0x}" "${ref#0x}"); fi
echo "reserved for $to, reference $ref"
echo "address $(node "$OPS/btc.mjs" address "$key" "$hrp")"
echo "sats $sats"
echo "opreturn $script"
