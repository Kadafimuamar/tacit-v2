#!/usr/bin/env python3
"""The shrink machine's tables for the zerocheck stage (S2, `ZkZerocheckStage`), from the fork's own AIR export.

    zkair.py <machine.json> <out.json>

`machine.json` is `zk_export_air`'s output (e2e/zk/zk_export_air.rs, a Keccak-ring copy of the fork's zk_p2_export_air.rs): per chip
its widths, height, lookups and its constraints as an RPN DAG over main (ids 0..w), preprocessed (w..w+p) and public values
(w+p..w+p+248), constants (0x80000000 | c) and earlier ops (op 0 add, 1 sub, 2 mul), folded root by root as acc·alpha + root. The
exporter checks that DAG against the fork's `eval_constraints_shard_host` on the real opening and 13 other rows (10 of them
pseudo-random), so nothing here is hand-written: this only re-encodes it compactly for the chain.

Out (hex blobs a test or deploy script hands the stage's constructor):

  programs[c]  one chip's constraints:  u16 inputs (w + p + 248), u16 ops, u16 roots, u16 consts, consts u32 each,
               ops (u8 op, u16 a, u16 b) each, roots u16 each. An operand id below 0xF000 is a value slot, 0xF000 + k the k-th
               constant. Chips without constraints get an empty program.
  machine      the chip table and the lookups, in chip (name) order: u8 chips; per chip u16 main width, u16 prep width,
               u32 height, u32 key preprocessed height (0 if none), u8 lookups; per lookup u8 send, u16 kind (the fork's
               `LookupKind::argument_index`, `kind + (num_values << 8)` since 31387521), the multiplicity
               and u8 values then each value as an affine form: u32 constant, u8 terms, per term (u8 0 main | 1 prep, u16 index,
               u32 weight).

It also asserts what the stage relies on: only public values 240..247 (the root digest) are read, every constraint root is a
value, every lookup is constant on main in its multiplicity (`multiplicity_is_constant_on_main`), and each program fits a contract.
"""
import json, os, sys
from pathlib import Path

P = 0x7F000001
# the proof line: 9dad (the e4e7f03c production line), f1f2 (524385d3) or c7e7058; only the lookup kind check reads it
FORMAT = os.environ.get("ZK_FORMAT", "9dad")
CONST = 0xF000


def program(c):
    w, p = c["main_width"], c["prep_width"]
    n_in = w + p + 248
    ops, roots = c["air_ops"], c["air_roots"]
    if not roots:
        assert not ops
        return b"", []
    consts, cix = [], {}

    def operand(x):
        if x & 0x80000000:
            v = x & 0x7FFFFFFF
            assert v < P
            if v not in cix:
                cix[v] = len(consts); consts.append(v)
            return CONST + cix[v]
        assert x < n_in + len(ops) and x < CONST, f"operand {x}"
        if w + p <= x < w + p + 248:
            assert 240 <= x - w - p < 248, f"{c['name']} reads public value {x - w - p}"
        return x

    enc_ops = []
    for i, (op, a, b) in enumerate(ops):
        assert op in (0, 1, 2)
        a, b = operand(a), operand(b)
        # an operand is an input, a constant or an earlier op
        for x in (a, b):
            assert x >= CONST or x < n_in + i
        enc_ops.append(bytes([op]) + a.to_bytes(2, "big") + b.to_bytes(2, "big"))
    enc_roots = []
    for r in roots:
        r = operand(r)
        enc_roots.append(r.to_bytes(2, "big"))
    out = (n_in.to_bytes(2, "big") + len(ops).to_bytes(2, "big") + len(roots).to_bytes(2, "big") + len(consts).to_bytes(2, "big")
           + b"".join(v.to_bytes(4, "big") for v in consts) + b"".join(enc_ops) + b"".join(enc_roots))
    assert len(out) + 1 <= 24576, f"{c['name']}: program of {len(out)} bytes does not fit a contract"
    return out, consts


def affine(a):
    out = (a["constant"] % P).to_bytes(4, "big") + bytes([len(a["weights"])])
    for kind, idx, wt in a["weights"]:
        assert kind in (0, 1) and wt < P
        out += bytes([kind]) + idx.to_bytes(2, "big") + wt.to_bytes(4, "big")
    return out


def machine(m):
    prep_h = {n: h for n, _w, h, _s, _l in m["vk"]["prep"]}
    out = bytes([len(m["chips"])])
    for c in m["chips"]:
        out += c["main_width"].to_bytes(2, "big") + c["prep_width"].to_bytes(2, "big") + c["height"].to_bytes(4, "big")
        out += prep_h.get(c["name"], 0).to_bytes(4, "big") + bytes([len(c["lookups"])])
        for l in c["lookups"]:
            assert l["multiplicity_constant_on_main"]
            # zk_verifier.rs:82-84: a zk lookup's multiplicity has no main column
            assert all(k == 1 for k, _, _ in l["multiplicity"]["weights"])
            # lookup.rs `argument_index`: the kind's discriminant plus the value count shifted by 8 (fix 31387521); the
            # exporter writes it whole, so its high part must be this lookup's own value count
            # (the 524385d3 and c7e7058 lines wrote the discriminant alone: `ZK_FORMAT` f1f2 or c7e7058)
            k = l["kind"]
            hi = len(l["values"]) if FORMAT == "9dad" else 0
            assert k >> 8 == hi and (k & 0xFF) < 32 and k < 1 << 16, (c["name"], k, len(l["values"]))
            out += bytes([1 if l["send"] else 0]) + k.to_bytes(2, "big") + affine(l["multiplicity"]) + bytes([len(l["values"])])
            for v in l["values"]:
                out += affine(v)
    return out


def main():
    m = json.loads(Path(sys.argv[1]).read_text())
    assert not m["public_value_buses"]
    names = [c["name"] for c in m["chips"]]
    assert names == sorted(names, key=lambda s: s.encode()), "chips in name order"
    progs, info = [], []
    for c in m["chips"]:
        b, consts = program(c)
        progs.append("0x" + b.hex())
        info.append({"name": c["name"], "ops": len(c["air_ops"]), "roots": len(c["air_roots"]), "consts": len(consts),
                     "program_bytes": len(b)})
    # the Poseidon2 chip's constants are the fork's round constants and internal diagonal: every round constant appears
    rc = {v for row in m["poseidon_constants"] for v in row}
    p2 = next(c for c in m["chips"] if c["name"].startswith("Poseidon2"))
    p2c = {x & 0x7FFFFFFF for op in p2["air_ops"] for x in op[1:] if x & 0x80000000}
    # the internal rounds' rows carry one constant each (the rest are zero, which the AIR adds nowhere): every nonzero one is in
    assert rc - {0} <= p2c, "a Poseidon2 round constant of the fork is missing from the exported AIR"
    out = {"programs": progs, "machine": "0x" + machine(m).hex(), "chips": info,
           "poseidon_rc_in_air": len(rc & p2c), "poseidon_rc": len(rc)}
    Path(sys.argv[2]).write_text(json.dumps(out, indent=1))
    for i in info:
        print(i)
    print("machine bytes", len(machine(m)), "Poseidon2 round constants in the AIR:", len(rc & p2c), "of", len(rc))


if __name__ == "__main__":
    main()
