#!/bin/bash
# the proving key from the bucket (resumable), its sha256, the Groth16 proof of the lc-check ELF, its export for verify_groth16.py
set -u
exec >> /root/run.log 2>&1
log() { echo "== $(date -u +%T) $*"; }
echo "######## proof run"
export PATH=$PATH:/usr/local/go/bin:/root/.cargo/bin:/root/.sp1/bin GOTOOLCHAIN=auto
C=/root/.sp1/circuits/8023db1a697598a2-groth16-dev; G=/root/taxis-src/taxis/gate; F=$C/groth16_pk.bin.bucket
log the proving key from the bucket
for i in $(seq 1 30); do
  printf 'url = "%s"\n' "$PK_URL" | curl -s -C - -o $F --retry 3 -m 3000 -K - ; echo "curl rc=$? size $(stat -c %s $F 2>/dev/null)"
  [ "$(stat -c %s $F 2>/dev/null)" = 8781425781 ] && break; sleep 10
done
log sha256; [ "$(sha256sum $F | cut -c1-64)" = e1d73f59bfb73b37983f70e61993b5572ed6bc804a96588b0a48eb43269460e1 ] || { echo "DONE pk sha256 mismatch"; exit 1; }
mv $F $C/groth16_pk.bin; rm -f $C/groth16_pk.bin.part $C/groth16_pk.bin.part.done
python3 -I /root/kit/fetch_ceremony.py --check /root/kit/downloads.json | tail -6; [ ${PIPESTATUS[0]} = 0 ] || { echo "DONE check failed"; exit 1; }
H=$G/host/target/release/taxis-gate-host; R="--consensus-rpc https://ethereum-beacon-api.publicnode.com --execution-rpc https://ethereum-rpc.publicnode.com"
log groth16 proof of the lc-check ELF under the ceremony key
mkdir -p /root/proof && cd /root/proof && SP1_CIRCUIT_MODE=dev $H groth16 --elf $G/program/mainnet-elf/taxis-gate-mainnet-lc $R --other-groth16-key 2>&1 | grep -v "^\s*$" | tail -12
[ -f /root/proof/gate-groth16.proof.json ] || { echo "DONE no proof"; exit 1; }
log export
(cd /root/sp1-port/crates/recursion/gnark-ffi/go && go build -o /root/proof/export ./export) || { echo "DONE export build failed"; exit 1; }
cd /root/proof && python3 -I -c '
import json
g=json.load(open("gate-groth16.proof.json"))["proof"]["Groth16"]
json.dump({"public_inputs":g["public_inputs"]},open("public_inputs.json","w"),indent=1); open("raw.hex","w").write(g["raw_proof"])
print("public inputs", g["public_inputs"])' && ./export $C/groth16_vk.bin raw.hex > export-proof.txt && wc -l export-proof.txt
echo "DONE proof run ended"
