#!/usr/bin/env python3
"""Turns the gnark export of a BLS12-381 Groth16 proof (the port's `export vk.bin raw_proof.hex`: lines `a x y`,
`b x0 x1 y0 y1`, `c x y`, decimal) into the 512 proof bytes BridgeSP1Verifier takes: A (G1), B (G2), C (G1), each
coordinate a 64-byte big-endian word (EIP-2537 encoding: 16 zero bytes, then the 48-byte field element), G2 as x.c0 x.c1
y.c0 y.c1. The layout is the one the four Taxis mainnet proofs in BridgeSP1VerifierProofs.t.sol have.

usage: to_eip2537.py <export.txt>     (prints the 512 bytes as hex, no 0x)"""
import sys

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB

d = {}
for line in open(sys.argv[1]):
    t = line.split()
    if t and t[0] in ("a", "b", "c"):
        d[t[0]] = [int(x) for x in t[1:]]
assert len(d.get("a", [])) == 2 and len(d.get("b", [])) == 4 and len(d.get("c", [])) == 2, "export has no a, b, c lines"
words = d["a"] + d["b"] + d["c"]
assert all(0 <= w < P for w in words)
print("".join(w.to_bytes(64, "big").hex() for w in words))
