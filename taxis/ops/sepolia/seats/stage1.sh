#!/usr/bin/env bash
# The Ethereum side of the rehearsal's first stage: the test token, the seats contract (twice: once with mainnet's
# epoch length, once with the shortest the draw takes), gas for the accounts, the token for the holders and the asker,
# and one seat for each holder in each seats contract. Each step that lands is written to the state file and is skipped
# on a second run, so a run that stopped is started again with the same command.
#   stage1.sh <keys folder> <addresses file> [state file]
# The keys folder holds sepolia-deployer.key and sepolia-holder{1,2,3}.key (one hex key a file; never printed).
# The addresses file has lines "<name> <address>" for: sepolia-house, sepolia-house-maker, sepolia-holder{1,2,3},
# sepolia-maker{1,2,3}, sepolia-asker, sepolia-feeder.
# env: SEPOLIA_RPC (default https://ethereum-sepolia-rpc.publicnode.com)
#      GAS_EACH (ETH sent to each account, default 0.02), GAS_FEEDER (default 0.1)
# Run it from this folder, after ./fetch-seats-source.sh and `forge build`. It refuses chain id 1.
set -euo pipefail
RPC=${SEPOLIA_RPC:-https://ethereum-sepolia-rpc.publicnode.com}
keys=${1:?the keys folder}; addrs=${2:?the addresses file}; state=${3:-./stage1.state}
GAS_EACH=${GAS_EACH:-0.02}; GAS_FEEDER=${GAS_FEEDER:-0.1}
SEAT=1000000000000000000000        # 1,000 of the token a seat (mainnet's SEAT)
SUPPLY=1000000000000000000000000   # 1,000,000 of the test token, all to the deployer
ZERO=0x0000000000000000000000000000000000000000
export ETH_RPC_URL=$RPC
[ "$(cast chain-id)" != 1 ] || { echo "this is a rehearsal: not on mainnet" >&2; exit 1; }
touch "$state"
have() { grep -q "^$1=" "$state"; }
val() { sed -n "s/^$1=//p" "$state" | tail -1; }
put() { echo "$1=$2" >> "$state"; }
addr() { awk -v n="$1" '$1 == n {print $2}' "$addrs"; }
declare -A NONCE
nonce() { # the next nonce of a key name, counted here so a repeated send cannot land twice
  local who; who=$(cast wallet address --private-key "$(cat "$keys/$1.key")")
  [ -n "${NONCE[$1]:-}" ] || NONCE[$1]=$(cast nonce "$who")
  echo "${NONCE[$1]}"
}
send() { # step, key name, then what `cast send` takes: skipped if the step is in the state file
  local step=$1 who=$2; shift 2
  if have "$step"; then echo "$step: done ($(val "$step"))"; return 0; fi
  local n out try; n=$(nonce "$who")
  for try in 1 2 3 4; do
    if out=$(cast send --private-key "$(cat "$keys/$who.key")" --nonce "$n" "$@" 2>&1) && grep -q "^status *1" <<<"$out"; then
      put "$step" "$(awk '/^transactionHash/{print $2}' <<<"$out"),block=$(awk '/^blockNumber/{print $2}' <<<"$out"),gas=$(awk '/^gasUsed/{print $2}' <<<"$out")"
      NONCE[$who]=$((n + 1)); echo "$step: $(val "$step")"; return 0
    fi
    echo "$step: try $try failed: $(tr '\n' ' ' <<<"$out" | cut -c1-240)" >&2; sleep 6
  done
  return 1
}
create() { # step, contract, constructor arguments: deploys with the deployer's key
  local step=$1 what=$2; shift 2
  if have "$step"; then echo "$step: done ($(val "$step"))"; return 0; fi
  local n out; n=$(nonce sepolia-deployer)
  out=$(forge create "$what" --rpc-url "$RPC" --private-key "$(cat "$keys/sepolia-deployer.key")" --nonce "$n" --broadcast --constructor-args "$@" 2>&1) \
    || { echo "$step: $(tr '\n' ' ' <<<"$out" | cut -c1-400)" >&2; return 1; }
  local at tx; at=$(awk '/^Deployed to:/{print $3}' <<<"$out"); tx=$(awk '/^Transaction hash:/{print $3}' <<<"$out")
  [ -n "$at" ] && [ "$(cast code "$at")" != 0x ] || { echo "$step: no code landed: $(tr '\n' ' ' <<<"$out" | cut -c1-400)" >&2; return 1; }
  put "$step" "$at"; put "$step.tx" "$tx,block=$(cast receipt "$tx" blockNumber),gas=$(cast receipt "$tx" gasUsed)"
  NONCE[sepolia-deployer]=$((n + 1)); echo "$step: $at ($(val "$step.tx"))"
}

house=$(addr sepolia-house); [ -n "$house" ] || { echo "no sepolia-house in $addrs" >&2; exit 1; }
create token src/RehearsalTac.sol:RehearsalTac "$SUPPLY"
token=$(val token)
# constructor: the token, a seat's stake, blocks a slot, the house, the house's seats, the chain contract (none here)
create seats src/TacitSeatsV2.sol:TacitSeatsV2 "$token" "$SEAT" 50 "$house" 10 "$ZERO"       # mainnet's values: 800-block epochs
create seatsShort src/TacitSeatsV2.sol:TacitSeatsV2 "$token" "$SEAT" 17 "$house" 10 "$ZERO"  # 272-block epochs
seats=$(val seats); seatsShort=$(val seatsShort)

for who in sepolia-house sepolia-house-maker sepolia-holder1 sepolia-holder2 sepolia-holder3 sepolia-maker1 sepolia-maker2 sepolia-maker3 sepolia-asker; do
  send "gas.$who" sepolia-deployer --value "${GAS_EACH}ether" "$(addr "$who")"
done
send gas.sepolia-feeder sepolia-deployer --value "${GAS_FEEDER}ether" "$(addr sepolia-feeder)"

for h in sepolia-holder1 sepolia-holder2 sepolia-holder3; do
  send "token.$h" sepolia-deployer "$token" "transfer(address,uint256)" "$(addr "$h")" 3000000000000000000000
done
send token.sepolia-asker sepolia-deployer "$token" "transfer(address,uint256)" "$(addr sepolia-asker)" 5000000000000000000000

for h in sepolia-holder1 sepolia-holder2 sepolia-holder3; do
  send "approve.seats.$h" "$h" "$token" "approve(address,uint256)" "$seats" "$SEAT"
  send "join.seats.$h" "$h" "$seats" "join()"
  send "approve.seatsShort.$h" "$h" "$token" "approve(address,uint256)" "$seatsShort" "$SEAT"
  send "join.seatsShort.$h" "$h" "$seatsShort" "join()"
done

echo "--- read back at block $(cast block-number)"
for s in "$seats" "$seatsShort"; do
  span=$(( $(cast call "$s" "SLOT_BLOCKS()(uint256)" | awk '{print $1}') * 16 ))
  echo "seats $s: epoch $(cast call "$s" "epoch()(uint256)" | awk '{print $1}') of $span blocks, house $(cast call "$s" "house()(address)"), staked seats now $(cast call "$s" "seats()(uint256)" | awk '{print $1}'), next epoch's seats: $(for i in 0 1 2; do cast call "$s" "seatAt(uint256,bool)(address)" $i true 2>/dev/null || echo none; done | tr '\n' ' ')"
done
echo "state: $state"
