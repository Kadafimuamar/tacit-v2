#!/usr/bin/env bash
# The asker: pay a reserved lock from a Bitcoin Core wallet.
#   pay-bitcoind.sh <output key> <hrp> [<sats, to send another amount than the reserved one: a test only>]
# BITCOIN_CLI is the bitcoin-cli command with its options (default: bitcoin-cli). Builds one transaction with the lock's
# output first, the OP_RETURN second and the wallet's change last, signs and sends it. Prints the txid.
# Pay a lock once: to raise the fee, replace this transaction (spend the same coins), never send a second one.
# CHANGE_ADDRESS: where the change goes (needed for a wallet of one imported key, which has no addresses of its own to
# give out; default: a new address of the wallet). FEE_RATE: the fee in sat/vB (default: the wallet's own estimate,
# which a node that has just synced may not have).
. "$(dirname "$0")/lib.sh"
key=${1:?the output key of the lock}; hrp=${2:?bc, tb or bcrt}; other=${3:-}
cli=${BITCOIN_CLI:-bitcoin-cli}
info=$("$OPS/pay-info.sh" "$key" "$hrp")
addr=$(awk '/^address/{print $2}' <<<"$info"); sats=$(awk '/^sats/{print $2}' <<<"$info"); script=$(awk '/^opreturn/{print $2}' <<<"$info")
[ -z "$other" ] || { echo "sending $other sats where $sats are reserved: this payment issues nothing"; sats=$other; }
btc=$(printf '%d.%08d' $((sats / 100000000)) $((sats % 100000000)))
# the script is `6a`, one push byte, then the data: bitcoin-cli's "data" output writes the same two bytes itself
raw=$($cli createrawtransaction '[]' "[{\"$addr\":$btc},{\"data\":\"${script:4}\"}]")
opts="{\"changePosition\":2${CHANGE_ADDRESS:+,\"changeAddress\":\"$CHANGE_ADDRESS\"}${FEE_RATE:+,\"fee_rate\":$FEE_RATE}}"
funded=$($cli fundrawtransaction "$raw" "$opts" | sed -n 's/.*"hex": *"\([0-9a-f]*\)".*/\1/p')
signed=$($cli signrawtransactionwithwallet "$funded" | sed -n 's/.*"hex": *"\([0-9a-f]*\)".*/\1/p')
$cli decoderawtransaction "$signed" | grep -q "\"hex\": \"$script\"" || die "the transaction built does not carry the OP_RETURN script"
txid=$($cli sendrawtransaction "$signed")
echo "txid $txid ($sats sats to $addr)"
