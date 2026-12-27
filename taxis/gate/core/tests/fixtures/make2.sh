#!/bin/bash
# Makes burn2.json: a real eth_getProof of `redeemKeyOf[seed]` (slot 7) from anvil, holding a KIND 2 hash redeem key
# `sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)`, with the block's state root. S and the key are made here in Python, from the
# layout in taxis/STATEMENT-v2.md, so that the Rust encoding in `burn_v2.rs` is checked against an independent one.
# `r` is sha256("tacit-taxis gate test redeemer v2 secret"), the same bytes the test derives.
set -euo pipefail
cd "$(dirname "$0")"
PORT=8548
RPC=http://127.0.0.1:$PORT
anvil --port $PORT --silent & A=$!
trap 'kill $A' EXIT
until cast chain-id --rpc-url $RPC >/dev/null 2>&1; do sleep 0.2; done
POOL=0x5991A2dF15A8F6A256D3Ec51E99254Cd3fb576A9
SEED=$(cast keccak "seed rust v2")
CHAIN=$(cast chain-id --rpc-url $RPC)
VERSION=1
HORIZON=1893456000   # 2030-01-01 00:00:00 UTC
KEY=$(python3 -I - "$CHAIN" "$POOL" "$SEED" "$VERSION" "$HORIZON" <<'PY'
import hashlib, struct, sys
chain, pool, seed, version, horizon = sys.argv[1:]
s = (b"tacit-taxis-statement-v2" + struct.pack("<I", 2) + struct.pack("<I", 70) + struct.pack("<Q", int(chain))
     + bytes.fromhex(pool[2:]) + bytes.fromhex(seed[2:]) + struct.pack("<H", int(version)) + struct.pack("<Q", int(horizon)))
assert len(s) == 24 + 8 + 70
r = hashlib.sha256(b"tacit-taxis gate test redeemer v2 secret").digest()
print("0x" + hashlib.sha256(b"tacit-taxis/redeem/v2" + s + r).hexdigest())
PY
)
SLOT=$(cast keccak $(cast abi-encode "f(bytes32,uint256)" $SEED 7))
cast rpc --rpc-url $RPC anvil_setCode $POOL 0x00 >/dev/null
cast rpc --rpc-url $RPC anvil_setStorageAt $POOL $SLOT $KEY >/dev/null
# another slot, so the storage trie has more than one leaf
cast rpc --rpc-url $RPC anvil_setStorageAt $POOL $(cast keccak other) $(cast to-uint256 1) >/dev/null
cast rpc --rpc-url $RPC evm_mine >/dev/null
ROOT=$(cast block latest --field stateRoot --rpc-url $RPC)
PROOF=$(cast proof $POOL $SLOT --rpc-url $RPC --block latest)
python3 -I - "$ROOT" "$CHAIN" "$POOL" "$SEED" "$VERSION" "$HORIZON" "$PROOF" > burn2.json <<'PY'
import json, sys
root, chain, pool, seed, version, horizon, proof = sys.argv[1:]
print(json.dumps({"stateRoot": root, "chainId": int(chain), "pool": pool, "seed": seed, "lockVersion": int(version),
                  "horizon": int(horizon), "proof": json.loads(proof)}, indent=1))
PY
echo "made burn2.json: root $ROOT slot $SLOT key $KEY"
