#!/usr/bin/env python3
"""Check a lock's Groth16 proof with Ethereum's BLS12-381 pairing precompile. No dependencies.

usage:  verify_groth16.py <export-proof.txt> <public_inputs.json> [rpc-url]

export-proof.txt is the "gnark BLS12-381 Groth16: decimal coordinates" file of a lock: the verifying key
(alpha, beta, gamma, delta, ic x 6) and the proof (a, b, c). public_inputs.json holds its five public inputs.
The script computes vk_x = ic0 + sum(input_i * ic_i) on G1, then asks the chain, with one eth_call to the
precompile at 0x0f (EIP-2537, live on mainnet), whether
    e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) = 1
which is the Groth16 check. The precompile also checks that every point is in its subgroup. The call changes
nothing on chain."""
import json, sys, urllib.request

P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
PRECOMPILE = "0x000000000000000000000000000000000000000f"   # BLS12_PAIRING_CHECK
RPC = "https://ethereum-rpc.publicnode.com"


def parse(path):
    d = {"ic": []}
    for line in open(path):
        t = line.split()
        if not t or t[0] == "#":
            continue
        v = [int(x) for x in t[1:]]
        if t[0] == "ic":
            d["ic"].append(v)
        else:
            d[t[0]] = v
    return d


def on_curve(pt):
    x, y = pt
    return (y * y - x * x * x - 4) % P == 0


def add(a, b):
    if a is None: return b
    if b is None: return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % P == 0: return None
        m = 3 * x1 * x1 * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    return (x3, (m * (x1 - x3) - y1) % P)


def mul(k, pt):
    out, add_ = None, pt
    while k:
        if k & 1: out = add(out, add_)
        add_ = add(add_, add_)
        k >>= 1
    return out


def g1(pt): return pt[0].to_bytes(64, "big") + pt[1].to_bytes(64, "big")
def g2(v):  return b"".join(c.to_bytes(64, "big") for c in v)   # x.c0 x.c1 y.c0 y.c1


def check(export_path, inputs_path, rpc=RPC):
    d = parse(export_path)
    ins = [int(x) for x in json.load(open(inputs_path))["public_inputs"]]
    assert len(d["ic"]) == len(ins) + 1, "ic and public inputs do not fit"
    for name in ("alpha", "a", "c"):
        assert on_curve(d[name]), name + " is not on the curve"
    for pt in d["ic"]:
        assert on_curve(pt), "an ic point is not on the curve"
    vk_x = (d["ic"][0][0], d["ic"][0][1])
    for k, pt in zip(ins, d["ic"][1:]):
        vk_x = add(vk_x, mul(k % R, (pt[0], pt[1])))
    neg_a = (d["a"][0], (-d["a"][1]) % P)
    data = (g1(neg_a) + g2(d["b"]) + g1(d["alpha"]) + g2(d["beta"]) +
            g1(vk_x) + g2(d["gamma"]) + g1(d["c"]) + g2(d["delta"]))
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_call",
                       "params": [{"to": PRECOMPILE, "data": "0x" + data.hex()}, "latest"]}).encode()
    req = urllib.request.Request(rpc, body, {"content-type": "application/json", "user-agent": "verify-groth16"})
    out = json.load(urllib.request.urlopen(req, timeout=60))
    if "error" in out:
        return None, out["error"]
    return int(out["result"], 16) == 1, out["result"]


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    ok, raw = check(sys.argv[1], sys.argv[2], *(sys.argv[3:4]))
    if ok is None:
        print("BAD  the node refused the call:", raw); sys.exit(2)
    print(("ok  " if ok else "BAD ") + "pairing check " + ("holds" if ok else "fails") + " (the precompile returned " + raw[-1] + ")")
    sys.exit(0 if ok else 1)
