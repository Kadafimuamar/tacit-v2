#!/bin/bash
# LOCAL ONLY (chain 31337). Streams one zk shrink proof (a zkstream.py `calls` file: begin, then one line per step) into a
# deployed ZkShrinkStream, one transaction each, and prints each transaction's gas. This is the whole keeper job: anyone
# holding the calls file can run it; no step needs a key other than the sender's own gas money.
#   slow-mode/stream-local.sh <stream address> <calls file> [rpc, default http://127.0.0.1:8545]
# The sender key is anvil's well-known account 0 (public test key); never point this at a live chain.
set -euo pipefail
S=$1; CALLS=$2; RPC=${3:-http://127.0.0.1:8545}
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
[ "$(cast chain-id --rpc-url "$RPC")" = 31337 ] || { echo "refused: chain is not 31337" >&2; exit 1; }
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
python3 -I -c "
import json,sys
ls=open(sys.argv[1]).read().splitlines()
open(sys.argv[2]+'/begin.hex','w').write(json.loads(ls[0])['data'])
for i,l in enumerate(ls[1:]):
    d=json.loads(l); assert d['step']==i; open(sys.argv[2]+'/chunk%d.hex'%i,'w').write(d['chunk'])
print(len(ls)-1)
" "$CALLS" "$W" > "$W/n"
send() { # $1 calldata file, $2 label; prints the step's returned state (the next step's input)
  local data ret out
  data=$(cat "$1")
  ret=$(cast call "$S" "$data" --rpc-url "$RPC")
  out=$(cast send "$S" "$data" --rpc-url "$RPC" --private-key $KEY --gas-limit 16777216 --json)
  python3 -I -c "import json,sys;d=json.loads(sys.argv[1]);print(sys.argv[2]+':',d['transactionHash'],'gasUsed',int(d['gasUsed'],16),'status',int(d['status'],16))" "$out" "$2" >&2
  cast abi-decode "f()(bytes)" "$ret"
}
state=$(send "$W/begin.hex" begin)
for ((k = 0; k < $(cat "$W/n"); k++)); do
  cast calldata "step(uint256,bytes,bytes)" $k "$state" "$(cat "$W/chunk$k.hex")" > "$W/step$k.hex"
  state=$(send "$W/step$k.hex" "step $k")
done
[ "$state" = 0x ] && echo "stream done: verified[digest] set" >&2
