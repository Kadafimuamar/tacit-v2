# shellcheck shell=bash
# The local rehearsal's settings: sourced by the scripts of this folder. RUN is the folder that holds its state.
: "${RUN:?set RUN to the folder that holds the local run (chain data, keys, logs)}"
export ETH_RPC_URL=${ETH_RPC_URL:-http://127.0.0.1:18545}
BTC_PORT=${BTC_PORT:-28443}
[ -f "$RUN/btc.pw" ] && export BITCOIN_RPC="http://tx:$(cat "$RUN/btc.pw")@127.0.0.1:$BTC_PORT"
bcli() { bitcoin-cli -regtest -datadir="$RUN/btc" -rpcport="$BTC_PORT" -rpcuser=tx -rpcpassword="$(cat "$RUN/btc.pw")" "$@"; }
export BITCOIN_CLI="bitcoin-cli -regtest -datadir=$RUN/btc -rpcport=$BTC_PORT -rpcuser=tx -rpcpassword=$( [ -f "$RUN/btc.pw" ] && cat "$RUN/btc.pw" ) -rpcwallet=payer"
[ -f "$RUN/state.env" ] && . "$RUN/state.env"
export GATE RELAY
LOCAL=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OPSDIR=$(dirname "$LOCAL")
ethtime() { cast block latest -f timestamp --rpc-url "$ETH_RPC_URL"; }
ethblock() { cast block-number --rpc-url "$ETH_RPC_URL"; }
