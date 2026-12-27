#!/usr/bin/env python3
"""Fixtures of a real c7e7058 zk shrink proof for the stage contracts' differential tests.

    zkfixture.py <zk_shrink.bin> <committed public values file> <machine.json> <tlog.json> <out.json>

Inputs, all produced from the fork: the proof (`zk_shrink` example), the committed bytes, the AIR/machine export (`zk_export_air`,
zk_export_air.rs) and the replayed native transcript (`zktlog.py` over `zk_oracle` with ZK_TLOG=1). The packet is the generator's
(`zkpacket.encode`), so the stage data here is exactly what the stream hands each stage.

Out, for S0 (`ZkStatementStage`): its constructor arguments (the key's root and pc_start from the proof's key, `num_pv_elts`, the chip
observations of zk_verifier.rs:122-131 built from the export's chips and heights in machine order), its segment data (the packet
bytes of `shard.public_values`, `public_values` and `main_commitment`), the digest, and the transcript the native verifier holds at
its `gkr` mark (what S0 must return, followed by the eight root-digest felts).
"""
import hashlib, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zkpacket, zkwire  # noqa: E402
from zktlog import T  # noqa: E402

P = 0x7F000001


def restore(mark):
    t = T()
    t.state, t.buf, t.left = bytes.fromhex(mark["digest"]), bytes.fromhex(mark["buffered"]), mark["words_left"]
    return t


def replay(t, events):
    for kind, arg in events:
        if kind == "O":
            t.absorb(bytes.fromhex(arg))
        else:
            assert t.word() == int(arg, 16)
    return t


def ef_int(c):
    """An extension element as the packed ZkField word (coefficient i at bits 32i)."""
    assert len(c) == 5 and all(0 <= x < P for x in c)
    return sum(int(x) << (32 * i) for i, x in enumerate(c))


def parse_claims(text):
    """The opening dump's shard claims: [{"value": [5], "weights": [[offset, [5]], ...]}, ...]."""
    return json.loads(text) if isinstance(text, str) else text


def felts_be(xs):
    return b"".join(int(x).to_bytes(4, "big") for x in xs)


def main():
    proof, committed, machine, tlog, out = (Path(a) for a in sys.argv[1:6])
    data = proof.read_bytes()
    packet, template, layout, units, spans = zkpacket.encode(data)
    secs, _ = zkpacket.sections(units, spans, len(data))
    sec = {s["name"]: s["packet"] for s in secs}
    d = zkwire.decode_all(data)[0]
    sec.update({b["name"]: b["packet"] for b in zkpacket.bundle_sections(data, d, units)})
    m = json.loads(machine.read_text())
    t = json.loads(tlog.read_text())
    marks = {x["name"]: x for x in t["marks"]}

    vk = d["vk"]
    assert len(vk["commit"]) == 1, "a zk shrink key has one root"
    # the S0 segment: three contiguous sections
    a = sec["shard.public_values"][0]
    z = sec["main_commitment"][1]
    assert sec["shard.public_values"][1] == sec["public_values"][0] and sec["public_values"][1] == sec["main_commitment"][0]
    s0_data = packet[a:z]
    # chip observations: count, then per chip (machine order) height, name length, name bytes
    obs = [len(m["chips"])]
    for c in m["chips"]:
        name = c["name"].encode()
        obs += [c["height"], len(name)] + list(name)
    digest = hashlib.sha256(committed.read_bytes()).digest()
    pv = d["public_values"]
    fx = {
        "vk_root": "0x" + vk["commit"][0],
        "pc_start": vk["pc_start"],
        "pv_first": m["num_pv_elts"],
        "num_pv": len(pv),
        "zkm_vk_digest": m["public_binding"]["application"],
        "vk_root8": m["public_binding"]["recursion_root"],
        "chip_obs": "0x" + felts_be(obs).hex(),
        "s0_data": "0x" + s0_data.hex(),
        "digest": "0x" + digest.hex(),
        "s0_out": "0x" + marks["gkr"]["saved"] + felts_be(pv[240:248]).hex() + felts_be(d["jagged"]["main_commitment"]).hex(),
        "marks": {k: "0x" + v["saved"] for k, v in marks.items()},
        "packet_keccak": "0x" + zkpacket.keccak(packet).hex(),
        **s1_fixture(packet, sec, m, t, marks, out.parent),
        **s5_fixture(packet, data, d, units, secs, out.parent),
        "sections": secs,
    }
    out.write_text(json.dumps(fx, indent=1))
    print("S0 data", len(s0_data), "bytes; chips", [c["name"] for c in m["chips"]])


def s1_fixture(packet, sec, m, t, marks, here):
    """S1 (`ZkGkrStage`): its data (circuit output, rounds, grinding witness: three packet ranges in order), the transcript the
    native verifier holds after its last GKR round's line challenge (the `gkr` stage's events up to its last squeezed word: only
    the chip-count and opening observations of T12-T13 follow, and S2 does those), and the native shard claims of the opening
    dump (`ZK_STAGES` opening_in.json, the claims the hiding WHIR batches), each as its value and its weights on base cells
    with offset % 5 == 0 (the l = 0 entries of ef_cell_weights; the others are the same weights times X^l)."""
    rs = [sec["logup_gkr.circuit_output"], sec["logup_gkr.round_proofs"], sec["logup_gkr.witness"]]
    assert rs[0][1] == rs[1][0]
    s1_data = b"".join(packet[a:z] for a, z in rs)
    ev = t["events"]["gkr"]
    last = max(i for i, e in enumerate(ev) if e[0] == "W")
    tail = ev[last + 1:]
    assert all(e[0] == "O" for e in tail)
    cut = replay(restore(marks["gkr"]), ev[:last + 1])
    nobs = sum(len(bytes.fromhex(e[1])) for e in tail) // 4
    chips = m["chips"]
    assert nobs == 1 + sum(2 + 5 * (c["main_width"] + c["prep_width"]) for c in chips), "T12-T13 observation count"
    op = json.loads((here / "stages" / "opening_in.json").read_text())
    claims = []
    for c in op["shard_claims"]:
        w0 = [[o, "0x%040x" % ef_int(w)] for o, w in c["weights"] if o % 5 == 0]
        claims.append({"value": "0x%040x" % ef_int(c["value"]), "offsets": [o for o, _ in w0], "w0": [w for _, w in w0],
                       "weights": len(c["weights"])})
    return {
        "i_vars": m["interaction_variables"], "max_log_rows": m["max_log_row_count"],
        "s1_data": "0x" + s1_data.hex(),
        "s1_transcript": "0x" + cut.saved(),
        "s1_tail_observations": nobs,
        "claims": claims,
        "layout_end": op["layout"].split("end: ")[1].rstrip(" }") if isinstance(op["layout"], str) else None,
        **s2_fixture(packet, sec, here),
    }


def s2_fixture(packet, sec, here):
    """S2 (`ZkZerocheckStage`): its data (the GKR openings, the zerocheck proof, the opened values) and its tables
    (zkair.py over the same machine export, s2-tables.json next to the fixture)."""
    # three packet ranges, in order (the GKR grinding witness, S1's, lies between the first two)
    rs = [sec["logup_gkr.evaluations"], sec["zerocheck"], sec["opened_values"]]
    assert rs[1][1] == rs[2][0]
    tables = json.loads((here / "s2-tables.json").read_text())
    return {"s2_data0": "0x" + b"".join(packet[a:z] for a, z in rs[:2]).hex(), "s2_data1": "0x" + packet[rs[2][0]:rs[2][1]].hex(),
            "s2_machine": tables["machine"],
            "s2_programs": tables["programs"],
            **s3_fixture(packet, sec, here)}


def s3_fixture(packet, sec, here):
    """S3 (`ZkReductionStage`) and S4 (`ZkJaggedEvalStage`): their data (S3: the reduction, y_per_chip and the commitment root,
    the preceding root and the two original commitments, three packet ranges; S4: the jagged-eval proof), the geometry
    (zkjagged.py, s3-tables.json next to the fixture) and the native values of the opening dump (`opening_in.json`: z_row;
    `reduction_out.json`: z_col, rho, z*, w(z*), final claim)."""
    rs = [sec["bundle.reduction"], [sec["bundle.y_per_chip"][0], sec["bundle.commit"][1]],
          [sec["bundle.preceding_commits"][0], sec["preprocessed_original_commitment"][1]]]
    assert sec["bundle.y_per_chip"][1] == sec["bundle.commit"][0]
    assert sec["bundle.preceding_commits"][1] == sec["main_original_commitment"][0]
    assert sec["main_original_commitment"][1] == sec["preprocessed_original_commitment"][0]
    g = json.loads((here / "s3-tables.json").read_text())
    op = json.loads((here / "stages" / "opening_in.json").read_text())
    ro = json.loads((here / "stages" / "reduction_out.json").read_text())
    h = lambda e: "0x%040x" % ef_int(e)
    return {
        "s3_data": "0x" + b"".join(packet[a:z] for a, z in rs).hex(),
        "s4_data": "0x" + packet[sec["bundle.jagged_eval"][0]:sec["bundle.jagged_eval"][1]].hex(),
        "s3_groups": g["groups"], "s3_pads": g["pads"], "s3_col_vars": g["col_vars"], "s3_log_dense": g["log_dense"],
        "s3_half": g["half"], "s3_prep_root": g["prep_root"], "s3_prep": g["prep"], "s3_main": g["main"], "s3_offsets": g["offsets"],
        "native_z_row": [h(e) for e in op["z_row"]],
        "native_z_col": [h(e) for e in ro["z_col"]], "native_rho_j": h(ro["rho"]), "native_z_star": [h(e) for e in ro["z_star"]],
        "native_w_at_z": h(ro["w_at_z"]), "native_final_claim": h(ro["final_claim"]),
    }


def s5_fixture(packet, data, d, units, secs, here):
    """S5 (`ZkWhirStage`): zkwhir.py's fixture, the segment data cut by the stream plan's ranges (zkstream.segments)."""
    import zkstream, zkwhir
    shape = {"sections": secs, "bundle": zkpacket.bundle_sections(data, d, units), "packet_bytes": len(packet)}
    segs = [rs for stage, _, rs in zkstream.segments(shape) if stage == "whir"]
    fx = zkwhir.s5_fixture(here, packet, segs)
    # the end of the OOD answers (bundle.whir.ood, the last OOD x 5 words are stage 3's) as a word offset in segment 0's data
    ood = next(b["packet"] for b in shape["bundle"] if b["name"] == "bundle.whir.ood")
    at = 0
    for a, z in segs[0]:
        if a <= ood[1] <= z:
            fx["s5_ood_at"] = (at + ood[1] - a) // 4
            break
        at += z - a
    return fx


if __name__ == "__main__":
    main()
