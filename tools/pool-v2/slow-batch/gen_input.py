#!/usr/bin/env python3
"""The guest's input for a batch of the first n real garnish spends, written without the Rust host.

  gen_input.py <fixtures dir> <n> <verifier 0x..> <pool 0x..> <out dir> [chain id, default 31337]

Writes, as the generator of repro/REPRODUCE.md section 5 does:
  batch.bin          the batch bytes, in the layout of ziren-fri72/core/src/codec.rs:
                     verifier(20) pool(20) chain id(8, BE) count(4, BE), then per spend: eight public words (256 bytes),
                     packet length (4, BE), the packet (job-i.bin)
  stdin.bin          bincode ZKMStdin with that one buffer: u64 1, u64 length, the bytes, u64 ptr 0, u64 0 proofs (LE)
  public_values.bin  the 32-byte id the guest must commit (idfor.py: DualMode.idFor with the v2 profile)
  id.hex, batch.json ({chainId, hardened72, pool, leaves}: the names the slow-mode tests read; `hardened72` is the
                     verifier's address, the DualMode the batch is for)
"""
import json, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idfor

d, n, verifier, pool, out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
chain = int(sys.argv[6]) if len(sys.argv) > 6 else 31337
v, p = int(verifier, 16), int(pool, 16)
b = bytearray()
b += v.to_bytes(20, "big") + p.to_bytes(20, "big") + chain.to_bytes(8, "big") + n.to_bytes(4, "big")
for i in range(n):
    words = bytes.fromhex(open(f"{d}/job-{i}.pub").read().strip())
    packet = open(f"{d}/job-{i}.bin", "rb").read()
    assert len(words) == 256
    b += words + len(packet).to_bytes(4, "big") + packet
leaves, root, pid, enc, ident = idfor.batch_id(d, n, verifier, pool, chain)
os.makedirs(out, exist_ok=True)
open(f"{out}/batch.bin", "wb").write(b)
open(f"{out}/stdin.bin", "wb").write(struct.pack("<QQ", 1, len(b)) + bytes(b) + struct.pack("<QQ", 0, 0))
open(f"{out}/public_values.bin", "wb").write(ident)
open(f"{out}/id.hex", "w").write("0x" + ident.hex() + "\n")
open(f"{out}/pv.hex", "w").write(ident.hex() + "\n")
open(f"{out}/batch.json", "w").write(json.dumps({"chainId": chain, "hardened72": f"0x{v:040x}", "pool": f"0x{p:040x}",
                                                 "leaves": ["0x" + l.hex() for l in leaves]}, separators=(",", ":")) + "\n")
print(f"n={n} batch {len(b)} bytes, root 0x{root.hex()}, id 0x{ident.hex()}")
