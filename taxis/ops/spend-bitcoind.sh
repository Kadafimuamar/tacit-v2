#!/usr/bin/env bash
# A redeemer: spend an opened lock's coin from a Bitcoin Core wallet that holds the lock's key.
#   spend-bitcoind.sh <wallet name> <destination address> [<fee rate, sat/vB; default 2>]
# The wallet is one made from the key `taxis open` wrote (`sepolia/signet-wallet.sh` with KIND=tr does it on a test
# network; on Bitcoin, import the same `tr(<key>)` descriptor into a wallet of your own). Sends everything the wallet
# holds to the address in one transaction and prints its txid. BITCOIN_CLI is the bitcoin-cli command with its options.
set -euo pipefail
wallet=${1:?the wallet name}; to=${2:?the destination address}; rate=${3:-2}
cli=${BITCOIN_CLI:-bitcoin-cli}
echo "balance $($cli -rpcwallet="$wallet" getbalance) BTC"
out=$($cli -rpcwallet="$wallet" -named sendall recipients="[\"$to\"]" fee_rate="$rate")
txid=$(sed -n 's/.*"txid": *"\([0-9a-f]*\)".*/\1/p' <<<"$out")
[ -n "$txid" ] || { echo "$out" >&2; exit 1; }
echo "txid $txid"
