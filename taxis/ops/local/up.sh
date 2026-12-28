#!/usr/bin/env bash
# The local rehearsal's chains and contracts. Needs: anvil running as a fork of Ethereum mainnet with chain id 31337
# at ETH_RPC_URL (anvil --fork-url <rpc> --chain-id 31337), bitcoind, bitcoin-cli, forge, cast and node on PATH, the
# repo's taxis/sol and contracts/poolv2 beside this folder, and the tools built (taxis-ops-maker).
#   RUN=<folder> up.sh
# What it does, in order (each line is in the log):
#   1. makes throwaway keys (deployer, feeder, makerHouse, makerHolder, asker, outsider) and gives each 10 ETH with
#      `anvil_setBalance` (a cheat on the fork: these accounts only);
#   2. starts bitcoind -regtest, mines 120 blocks dated ten minutes apart up to the fork's time;
#   3. deploys contracts/poolv2/src/BitcoinHeaderRelay.sol with regtest's proof-of-work limit and block 110 as its
#      checkpoint (taxis/ops/sepolia/relay/script/DeploySignetRelay.s.sol), and feeds it to 120;
#   4. deploys the seat gate with taxis/sol/script/DeployTaxisSeatGate.s.sol in its test-chain mode. Set there:
#      TAXIS_DEPLOYER, TAXIS_HEADER_RELAY, TAXIS_GENESIS (regtest's) and TAXIS_WORDS (WORDS, the nine header words:
#      `taxis-ops-maker words --toy` for toy files, or a real statement's). Every other value is the script's pin.
# Writes $RUN/state.env (RELAY, GATE and the accounts).
set -euo pipefail
: "${RUN:?}"; : "${WORDS:?the nine header words, comma separated}"
mkdir -p "$RUN/keys" "$RUN/btc" "$RUN/logs"; chmod 700 "$RUN/keys"
. "$(dirname "$0")/env.sh"
SOL=$(cd "$OPSDIR/../sol" && pwd)

echo "== 1. accounts"
: > "$RUN/state.env"
for name in deployer feeder makerHouse makerHolder asker outsider; do
  [ -f "$RUN/keys/$name.key" ] || { cast wallet new | awk '/Private key/{print $3}' > "$RUN/keys/$name.key"; chmod 600 "$RUN/keys/$name.key"; }
  a=$(cast wallet address --private-key "$(cat "$RUN/keys/$name.key")")
  cast rpc --rpc-url "$ETH_RPC_URL" anvil_setBalance "$a" 0x8ac7230489e80000 >/dev/null
  echo "$name=$a" | tee -a "$RUN/state.env"
done
. "$RUN/state.env"

echo "== 2. bitcoind -regtest"
if ! [ -f "$RUN/btc.pw" ]; then head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$RUN/btc.pw"; chmod 600 "$RUN/btc.pw"; fi
. "$(dirname "$0")/env.sh"
if ! bcli getblockcount >/dev/null 2>&1; then
  bitcoind -regtest -datadir="$RUN/btc" -daemon -txindex=1 -fallbackfee=0.0002 -listen=0 -rpcport="$BTC_PORT" -rpcuser=tx -rpcpassword="$(cat "$RUN/btc.pw")" >/dev/null
  for _ in $(seq 30); do bcli getblockcount >/dev/null 2>&1 && break; sleep 1; done
fi
bcli -named createwallet wallet_name=payer >/dev/null 2>&1 || bcli loadwallet payer >/dev/null 2>&1 || true
[ -f "$RUN/btc.miner" ] || bcli -rpcwallet=payer getnewaddress > "$RUN/btc.miner"
if [ "$(bcli getblockcount)" -lt 120 ]; then
  cast rpc --rpc-url "$ETH_RPC_URL" anvil_mine 0x1 0xc >/dev/null
  t=$(ethtime)
  for i in $(seq 120); do bcli setmocktime $((t - (120 - i) * 600)); bcli generatetoaddress 1 "$(cat "$RUN/btc.miner")" >/dev/null; done
  # the wallet passes over blocks dated before it was made: read them again, so the first coinbases can be spent
  bcli -rpcwallet=payer rescanblockchain 0 >/dev/null
fi
echo "regtest height $(bcli getblockcount), tip time $(bcli getblockheader "$(bcli getbestblockhash)" | sed -n 's/.*"time": \([0-9]*\).*/\1/p'), fork time $(ethtime), fork block $(ethblock)"
echo "regtest genesis $(bcli getblockhash 0)"

echo "== 3. header relay"
if [ -z "${RELAY:-}" ]; then
  ( cd "$OPSDIR/sepolia/relay"
    RELAY_DEPLOYER=$deployer RELAY_ANCHOR_HEIGHT=110 RELAY_MAX_TARGET=0x7fffff0000000000000000000000000000000000000000000000000000000000 \
    RELAY_EPOCH_HEADERS=$(node "$OPSDIR/btc.mjs" headers 0 110) \
    forge script script/DeploySignetRelay.s.sol:DeploySignetRelay --rpc-url "$ETH_RPC_URL" --broadcast --private-key "$(cat "$RUN/keys/deployer.key")" ) > "$RUN/logs/deploy-relay.log" 2>&1 || { tail -20 "$RUN/logs/deploy-relay.log"; exit 1; }
  RELAY=$(awk '/header relay/{print $NF}' "$RUN/logs/deploy-relay.log" | head -1)
  echo "RELAY=$RELAY" | tee -a "$RUN/state.env"
fi
KEY_FILE=$RUN/keys/feeder.key RELAY=$RELAY "$LOCAL/feed-one.sh" 120

echo "== 4. the seat gate"
( cd "$SOL"
  TAXIS_DEPLOYER=$deployer TAXIS_HEADER_RELAY=$RELAY TAXIS_GENESIS=0x$(bcli getblockhash 0) TAXIS_WORDS=$WORDS \
  forge script script/DeployTaxisSeatGate.s.sol:DeployTaxisSeatGate --rpc-url "$ETH_RPC_URL" --broadcast --private-key "$(cat "$RUN/keys/deployer.key")" ) > "$RUN/logs/deploy-gate.log" 2>&1 || { tail -30 "$RUN/logs/deploy-gate.log"; exit 1; }
grep -v '^$' "$RUN/logs/deploy-gate.log" | sed -n '/== Logs ==/,/^##/p' | head -80
