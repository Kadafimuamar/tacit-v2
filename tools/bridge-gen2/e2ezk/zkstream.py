#!/usr/bin/env python3
"""Streaming plan, Solidity entry and settlement calls for the zk shrink verifier.

The packet (`zkpacket.py`) is cut into stage *segments*: each is a list of packet byte ranges one verification stage consumes in one
go, in verification order. Segments are packed greedily into transactions (`begin`, then `step(k)`), each under the calldata cap and
under the gas cap by the stages' gas estimates (`--gas <json>`: {"<stage>/<segment>": gas}, stubs' defaults otherwise). With
`--one-segment-per-tx` nothing is packed: every segment is a transaction of its own, the plan with the most room under the gas cap
that the stages allow. A step's chunk is its segments' ranges concatenated; every packet byte lies in exactly one segment (checked
here), so the chunks together are a permutation of the packet fixed by the plan.

    zkstream.py plan  <shape.json> [--gas g.json]                  print the plan with bytes and estimates
    zkstream.py sol   <shape.json> <fixture dir> <out.sol> [stubs.sol tlog.json] [--gas g]   the generated entry [+ test stubs]
    zkstream.py calls <zk_shrink.bin> <committed 0x> <out_dir> [--expect pinned-shape.json]   packet.bin + leader calls
    zkstream.py check <zk_shrink.bin> <pinned shape.json> [--gas g]   does this proof fit the pinned shape (exit 1 if not)
    zkstream.py recut <calls> <shape.json> <out calls> [--gas g]      a calls file of any plan of this shape, cut to this plan

Every command takes `--one-segment-per-tx`; a stream's source and its calls must be made with the same choice (the plan hash differs).

SHAPE_HASH (checked by ZkStreamBase's constructor) = keccak(tag, plan hash, the six stages' `shape()`): the plan (every step's chunk
length, segments and field runs, so the packet layout and the section split) and the stages' parameters (stage_shapes, from the
fixture the stages are deployed with: key, chip table, geometry, WHIR schedule and PoW bits). It reads nothing of the proof file's
byte offsets: two proofs of one program differ in file length (a MessagePack minimal uint is 1 or 2 bytes, so the evaluation
proof's length prefix moves with the values) but must give the same packet layout. `check` compares a proof's packet shape (packet
length, layout, every section's packet range, the jagged bundle, the template with that length prefix zeroed) to a pinned one.
"""
import hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

CALLDATA_CAP = 131_072 - 256          # the leader's mempool margin (ziren-calls.py)
STATE_BOUND = 24_576                  # what the leader must allow a carried state (S2 hands on ~19 KB: GKR claims, openings)
GAS_CAP = 16_777_216
GAS_MARGIN = 1_000_000                # dispatch, record and calldata copies around the stages

# Stage slots, in verification order (the native stage hooks: prologue, gkr, zerocheck, opening + reduction, jagged_eval, whir).
# Each other agent's library implements IZkStage for its slot.
STAGES = ["prologue", "gkr", "zerocheck", "reduction", "jagged_eval", "whir"]

# Which proof sections each stage segment consumes. Which stage reads which bytes is the stages' call: move a name here and
# regenerate. Packet bytes between named sections (pow witnesses, the batch grinding witness) go to the owner of the section before.
OWNERS = [
    ("prologue", 0, ["shard.public_values", "public_values", "main_commitment"]),
    # S1 reads the rounds and the grinding witness (observed first, last in the file); the chip openings feed the leaf
    # reconstruction and the zerocheck, both in S2 (docs/zk-stages-spec.md)
    ("gkr", 0, ["logup_gkr.circuit_output", "logup_gkr.round_proofs", "logup_gkr.witness"]),
    ("zerocheck", 0, ["logup_gkr.evaluations", "zerocheck"]),
    ("zerocheck", 1, ["opened_values"]),
    ("reduction", 0, ["bundle.reduction", "bundle.y_per_chip", "bundle.commit", "bundle.preceding_commits",
                      "main_original_commitment", "preprocessed_original_commitment"]),
    ("jagged_eval", 0, ["bundle.jagged_eval"]),
    # S5 (ZkWhirStage): segment 0 the batch and stage 0, and it hands on what the later segments read out of order (the OOD
    # answers and round roots, the final sumcheck with the PoW witnesses after it); segments 1, 2 a middle stage each; 3 the final
    # stage, its openings and the final polynomial
    ("whir", 0, ["bundle.whir.sumcheck[0]", "bundle.whir.ood", "bundle.whir.commitments", "bundle.whir.queries[0]",
                 "bundle.whir.final_sumcheck", "bundle.batch_evaluations"]),
    ("whir", 1, ["bundle.whir.sumcheck[1]", "bundle.whir.queries[1]"]),
    ("whir", 2, ["bundle.whir.sumcheck[2]", "bundle.whir.queries[2]"]),
    ("whir", 3, ["bundle.whir.queries[3]", "bundle.whir.final_poly"]),
]


def segments(shape):
    """Stage segments in verification order: (stage, segment index, [packet ranges])."""
    sec = {s["name"]: s["packet"] for s in shape["sections"] + shape["bundle"]}
    total = shape["packet_bytes"]
    owner = {}
    for i, (_, _, names) in enumerate(OWNERS):
        for n in names:
            assert n in sec, f"no section {n}"
            if sec[n][1] > sec[n][0]:
                owner[tuple(sec[n])] = i
    # leaf sections only (evaluation_proof contains the bundle parts): nonempty, not containing another
    named = sorted(owner)
    ranges = [[] for _ in OWNERS]
    at, last = 0, None
    for a, z in named:
        assert a >= at, f"overlapping sections at {a}"
        if a > at:  # a gap: its owner is the section before
            assert last is not None, "packet starts with an unnamed gap"
            ranges[last].append([at, a])
        ranges[owner[(a, z)]].append([a, z]); last = owner[(a, z)]; at = z
    if at < total:
        ranges[last].append([at, total])
    segs = []
    for (stage, k, _), rs in zip(OWNERS, ranges):
        rs.sort()
        merged = []
        for a, z in rs:
            if merged and merged[-1][1] == a:
                merged[-1][1] = z
            else:
                merged.append([a, z])
        segs.append((stage, k, merged))
    cover = sorted(x for _, _, rs in segs for x in rs)
    at = 0
    for a, z in cover:
        assert a == at and z > a, f"plan gap or overlap at {at}: {a}"
        at = z
    assert at == total, f"plan stops at {at} of {total}"
    return segs


def default_gas(stage, seg, nbytes):
    # stub stages: a Keccak absorb of their data; real stages replace this through --gas
    return 30_000 + 12 * nbytes


def plan(shape, gas=None, one=False):
    """The transactions: segments packed greedily under the calldata and gas caps or, with `one`, a segment each."""
    gas = gas or {}
    steps, cur = [], None
    for stage, k, ranges in segments(shape):
        n = sum(z - a for a, z in ranges)
        # a stage's execution estimate plus its bytes' calldata gas (16 per byte, the nonzero worst case)
        g = gas.get(f"{stage}/{k}", default_gas(stage, k, n)) + 16 * n
        seg = {"stage": stage, "slot": STAGES.index(stage), "segment": k, "ranges": ranges, "bytes": n, "gas": g}
        overhead = 4 + 32 * 5 + STATE_BOUND
        if cur and (one or cur["bytes"] + n + overhead > CALLDATA_CAP or cur["gas"] + g + GAS_MARGIN > GAS_CAP):
            steps.append(cur); cur = None
        if cur is None:
            cur = {"segments": [], "bytes": 0, "gas": 0}
        if n + overhead > CALLDATA_CAP or g + GAS_MARGIN > GAS_CAP:
            raise SystemExit(f"segment {stage}/{k} alone exceeds a transaction ({n} B, {g} gas): split it in the stage")
        cur["segments"].append(seg); cur["bytes"] += n; cur["gas"] += g
    steps.append(cur)
    return steps


def field_runs(layout, shape_ranges):
    """(offset in chunk, count) runs of field units for a step's ranges; hashes are skipped (any 32 bytes is a hash)."""
    offs, p = [], 0
    for kind in layout:
        offs.append((p, kind)); p += 32 if kind == "h" else 4
    runs, base = [], 0
    for a, z in shape_ranges:
        for at, kind in offs:
            if a <= at < z and kind != "h":
                o = base + at - a
                if runs and runs[-1][0] + 4 * runs[-1][1] == o:
                    runs[-1][1] += 1
                else:
                    runs.append([o, 1])
        base += z - a
    return runs


def plan_words(shape, steps):
    """Per step k: (chunk bytes, segments bytes, field-run bytes), exactly ZkShrinkStream._plan(k)."""
    out = []
    for st in steps:
        segs, off, ranges = b"", 0, []
        for s in st["segments"]:
            segs += bytes([s["slot"], s["segment"]]) + off.to_bytes(4, "big") + s["bytes"].to_bytes(4, "big")
            off += s["bytes"]; ranges += s["ranges"]
        runs = b"".join(o.to_bytes(4, "big") + c.to_bytes(4, "big") for o, c in field_runs(shape["layout"], ranges))
        out.append((st["bytes"], segs, runs))
    return out


def _w(x):
    if isinstance(x, (bytes, bytearray)):
        assert len(x) <= 32
        return bytes(x) + bytes(32 - len(x)) if len(x) < 32 else bytes(x)
    return int(x).to_bytes(32, "big")


def _h(x):
    return bytes.fromhex(x.removeprefix("0x")) if isinstance(x, str) else x


def plan_hash(shape, steps):
    """ZkStreamBase.planHash: keccak(steps, then per k: chunk bytes, keccak(segments), keccak(field runs))."""
    from keccak import keccak256
    acc = _w(len(steps) - 1)
    for n, segs, runs in plan_words(shape, steps):
        acc += _w(n) + keccak256(segs) + keccak256(runs)
    return keccak256(acc)


def stage_shapes(fixture_dir):
    """Each stage's `shape()` from the deployment fixture, word for word as the constructors compute it (the tests deploy the
    stages from the same fields): S0 ZkStatementStage, S1 ZkGkrStage, S2 ZkZerocheckStage, S3 ZkReductionStage, S4
    ZkJaggedEvalStage, S5 ZkWhirStage over ZkWhirBase's Params."""
    from keccak import keccak256
    fx = json.loads((Path(fixture_dir) / "fixture.json").read_text())
    m = json.loads((Path(fixture_dir) / "machine.json").read_text())
    tag = lambda t: _w(t.encode())
    # beta_seed_dim = trailing_zeros(next_pow2(max arity)), arity = |values| + 1, default 1 (zk_verifier.rs:177-183)
    arity = max([len(l["values"]) + 1 for c in m["chips"] for l in c["lookups"]] or [1])
    bsd = (arity - 1).bit_length()
    I, L = fx["i_vars"], fx["max_log_rows"]
    gc = 20 * (1 + bsd + 2 + I + L) + sum(20 * (4 + (k + 1 if k <= I else k)) for k in range(I + L))  # ZkGkrStage.carryBytes
    s0 = keccak256(tag("zk-shape-s0") + _h(fx["vk_root"]) + _w(fx["pc_start"]) + _w(fx["pv_first"])
                   + b"".join(_w(x) for x in fx["zkm_vk_digest"]) + b"".join(_w(x) for x in fx["vk_root8"])
                   + keccak256(_h(fx["chip_obs"])))
    s1 = keccak256(tag("zk-shape-s1") + _w(I) + _w(L) + _w(bsd))
    progs = b"".join(keccak256(_h(p)) if _h(p) else bytes(32) for p in fx["s2_programs"])
    s2 = keccak256(tag("zk-shape-s2") + _w(I) + _w(L) + _w(bsd) + keccak256(_h(fx["s2_machine"])) + keccak256(progs))
    pk = lambda xs: keccak256(b"".join(_w(x) for x in xs))
    s3 = keccak256(tag("zk-shape-s3") + _w(L) + _w(gc) + _h(fx["s3_prep_root"]) + pk(fx["s3_prep"]) + pk(fx["s3_main"])
                   + _w(fx["s3_pads"][0]) + _w(fx["s3_pads"][1]) + _w(fx["s3_col_vars"]) + _w(fx["s3_log_dense"]))
    g = fx["s3_groups"]
    groups = _w(32) + _w(len(g)) + b"".join(_w(e[0]) + _w(e[1]) for e in g)  # abi.encode(uint256[2][])
    s4 = keccak256(tag("zk-shape-s4") + _w(L) + _w(gc) + keccak256(groups) + _w(fx["s3_col_vars"]) + _w(fx["s3_log_dense"]))
    w = fx["s5_params"]
    params = [L, gc, I, bsd, fx["s3_log_dense"], w["lsh"], _h(w["prep_root"]), w["prep_rows"], w["main_rows"],
              w["jagged_offset"], w["blind_offset"], w["start_rate"], *w["rates"], *w["queries"], w["final_queries"], w["ood"],
              *w["pows"]]
    seg = keccak256(tag("zk-shape-whir") + b"".join(_w(x) for x in params))
    s5 = keccak256(tag("zk-shape-s5") + seg)
    return [s0, s1, s2, s3, s4, s5], {"bsd": bsd, "gkr_carry": gc}


def shape_hash(shape, steps, fixture_dir):
    from keccak import keccak256
    shapes, _ = stage_shapes(fixture_dir)
    return keccak256(_w(b"ziren-zk-shrink-shape-v2") + plan_hash(shape, steps) + b"".join(shapes))


def solidity(shape, steps, sh, one=False):
    layout = shape["layout"]
    L = []
    w = L.append
    w("// SPDX-License-Identifier: MIT")
    w("// GENERATED by contracts/starfish/e2e/zk/zkstream.py from the shape of one program; do not edit.")
    w("pragma solidity 0.8.39;")
    w("")
    w('import {IZkStage, ZkStreamBase} from "./ZkStreamBase.sol";')
    w("")
    w(f"/// @notice The zk shrink entry for shape 0x{sh.hex()}: begin + {len(steps) - 1} steps over a {shape['packet_bytes']}-byte packet.")
    if one:
        w("///         One stage segment a transaction (zkstream.py --one-segment-per-tx).")
    w("///         SHAPE_HASH binds the plan below and the six stages' parameters; the constructor refuses stages that do not match.")
    w("contract ZkShrinkStream is ZkStreamBase {")
    w(f"    bytes32 public constant SHAPE_HASH = 0x{sh.hex()};")
    w(f"    bytes32 public constant PLAN_HASH = 0x{plan_hash(shape, steps).hex()};")
    w(f"    uint256 public constant STEPS = {len(steps) - 1};")
    w("")
    w("    constructor(IZkStage[6] memory stages) ZkStreamBase(stages) {}")
    w("")
    w("    function _shapeHash() internal pure override returns (bytes32) {")
    w("        return SHAPE_HASH;")
    w("    }")
    w("")
    w("    function _steps() internal pure override returns (uint256) {")
    w(f"        return {len(steps) - 1};")
    w("    }")
    w("")
    w("    function _plan(uint256 k) internal pure override returns (uint256 chunkBytes, bytes memory segs, bytes memory fieldRuns) {")
    for i, (n, segs, runs) in enumerate(plan_words(shape, steps)):
        w(f"        if (k == {i}) return ({n}, hex\"{segs.hex()}\", hex\"{runs.hex()}\");")
    w("        revert BadStep();")
    w("    }")
    w("}")
    return "\n".join(L) + "\n"


def ctx_of(mark):
    """A stub's ctx: the transcript at a native mark in `ZkTranscript.save` form (zktlog.py `saved`). Real stages add their own
    carried claims after it; a stub between two real stages would have to reproduce those too, so stubs only stand after the
    last real stage."""
    return bytes.fromhex(mark["saved"])


# The native mark each stage's ctx corresponds to at its end (zktlog.py marks). S1 ends before the mark it names: the chip-count and
# opening observations of T12-T13 run in S2 (docs/zk-stages-spec/gkr.md section 1).
END_MARK = {"prologue": "gkr", "gkr": "zerocheck", "zerocheck": "opening", "reduction": "jagged_eval", "jagged_eval": "whir",
            "whir": "end"}
REAL = ["prologue", "gkr", "zerocheck", "reduction", "jagged_eval", "whir"]  # stages with a real IZkStage; the others are stubs in the generated test config


def stub_config(steps, tlog):
    """Per slot: (expectIn hashes, out bytes) per segment for the stub stages, from the replayed native transcript (zktlog.py json).
    The first stub after the real stages accepts any ctx (it cannot know a real stage's carried claims); each later stub requires
    the previous stub's output; the final WHIR segment returns ACCEPT."""
    from keccak import keccak256
    marks = {m["name"]: m for m in json.loads(Path(tlog).read_text())["marks"]}
    nseg = {}
    for st in steps:
        for g in st["segments"]:
            nseg[g["stage"]] = max(nseg.get(g["stage"], 0), g["segment"] + 1)
    accept = keccak256(b"ziren-zk-shrink-accept-v1")
    cfg, prev = [], None
    for i, stage in enumerate(STAGES):
        n = nseg.get(stage, 0)
        if stage in REAL:
            cfg.append(None); prev = None
            continue
        exp = [b"\0" * 32] * n
        out = [b""] * n
        if n:
            exp[0] = keccak256(prev) if prev is not None else b"\0" * 32
            out[n - 1] = accept if i == len(STAGES) - 1 else ctx_of(marks[END_MARK[stage]])
            prev = out[n - 1]
        cfg.append((exp, out))
    return cfg


def stub_solidity(cfg):
    L = ["// SPDX-License-Identifier: MIT", "// GENERATED by contracts/starfish/e2e/zk/zkstream.py: stub stages replaying the native dumps.",
         "pragma solidity 0.8.39;", "", 'import {IZkStage} from "../src/zk/IZkStage.sol";',
         'import {ZkStubStage} from "../src/zk/ZkStubStage.sol";', "", "library ZkStubConfig {",
         "    /// @notice Fills the stub slots of `s` (the real stages' slots are the caller's).",
         "    function deploy(IZkStage[6] memory s) internal returns (IZkStage[6] memory) {"]
    for i, c in enumerate(cfg):
        if c is None:
            L.append(f"        // s[{i}] ({STAGES[i]}): a real stage, deployed by the test")
            continue
        exp, out = c
        L.append(f"        {{ bytes32[] memory e = new bytes32[]({len(exp)}); bytes[] memory o = new bytes[]({len(out)});")
        for j, (x, y) in enumerate(zip(exp, out)):
            if x != b"\0" * 32:
                L.append(f"          e[{j}] = 0x{x.hex()};")
            if y:
                L.append(f'          o[{j}] = hex"{y.hex()}";')
        L.append(f"          s[{i}] = new ZkStubStage(e, o); }} // {STAGES[i]}")
    L += ["        return s;", "    }", "}"]
    return "\n".join(L) + "\n"


def chunks(packet, steps):
    return [b"".join(packet[a:z] for s in st["segments"] for a, z in s["ranges"]) for st in steps]


def load(proof_path):
    import zkpacket
    data = Path(proof_path).read_bytes()
    packet, template, layout, units, spans = zkpacket.encode(data)
    assert zkpacket.rebuild(template, layout, packet, zkpacket.gaps_of(data, units)) == data
    return packet, shape_of(data, packet, template, layout, units, spans)


# What the contracts read (and the template up to the evaluation proof's length prefix); proof_bytes and the file ranges of the
# sections are the file's, not the shape's.
SHAPE_KEYS = ["packet_bytes", "layout", "template_hash"]


def packet_shape(shape):
    return {**{k: shape[k] for k in SHAPE_KEYS},
            "sections": [[s["name"], s["packet"]] for s in shape["sections"]],
            "bundle": [{k: v for k, v in s.items() if k != "file"} for s in shape["bundle"]]}


def check(shape, pinned):
    """The differences between a proof's packet shape and a pinned one (empty: the proof fits)."""
    a, b = packet_shape(shape), packet_shape(pinned)
    return [k for k in a if a[k] != b[k]]


def calls(proof_path, committed_hex, out_dir, gas=None, expect=None, one=False):
    packet, shape = load(proof_path)
    if expect is not None:
        bad = check(shape, expect)
        if bad:
            raise SystemExit(f"the proof does not fit the pinned shape: {bad}")
    steps = plan(shape, gas, one)
    committed = bytes.fromhex(committed_hex.removeprefix("0x"))
    digest = hashlib.sha256(committed).digest()
    from keccak import keccak256
    word = lambda n: n.to_bytes(32, "big")
    pad = lambda b: b + bytes((-len(b)) % 32)
    cs = chunks(packet, steps)
    begin = keccak256(b"begin(bytes,bytes32)")[:4] + word(64) + digest + word(len(cs[0])) + pad(cs[0])
    assert len(begin) <= CALLDATA_CAP
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    (out / "packet.bin").write_bytes(packet)
    (out / "shape.json").write_text(json.dumps(shape, indent=1))
    lines = [{"data": "0x" + begin.hex()}] + [{"step": k, "chunk": "0x" + c.hex()} for k, c in enumerate(cs[1:])]
    (out / "calls").write_text("".join(json.dumps(x) + "\n" for x in lines))
    return shape, steps


def packet_of_calls(calls_path, shape):
    """The head of the begin call (selector, offset, digest) and the packet a calls file of this shape holds, whatever plan cut it.
    No proof file is read: the file's grouping is found from its chunk lengths (every chunk is a run of whole segments, in order)."""
    word = lambda n: n.to_bytes(32, "big")
    pad = lambda b: b + bytes((-len(b)) % 32)
    lines = [json.loads(l) for l in Path(calls_path).read_text().splitlines() if l.strip()]
    begin = bytes.fromhex(lines[0]["data"].removeprefix("0x"))
    n0 = int.from_bytes(begin[68:100], "big")
    assert begin[4:36] == word(64) and begin[100:] == pad(begin[100:100 + n0]), "the first line is not a begin call"
    assert [l["step"] for l in lines[1:]] == list(range(len(lines) - 1)), "calls file out of order"
    old = [begin[100:100 + n0]] + [bytes.fromhex(l["chunk"].removeprefix("0x")) for l in lines[1:]]
    packet, c, at = bytearray(shape["packet_bytes"]), 0, 0
    for stage, k, ranges in segments(shape):
        n = sum(z - a for a, z in ranges)
        while n and c < len(old) and at == len(old[c]):
            c += 1; at = 0
        assert c < len(old) and at + n <= len(old[c]), f"the calls do not hold segment {stage}/{k} whole in one chunk"
        for a, z in ranges:
            packet[a:z] = old[c][at:at + z - a]; at += z - a
    assert c == len(old) - 1 and at == len(old[c]), "the calls hold bytes past the last segment"
    return begin[:68], bytes(packet)


def recut(calls_path, shape, out_path, gas=None, one=False):
    """A calls file of this shape, cut by any plan, written again by this plan: the same packet bytes regrouped."""
    word = lambda n: n.to_bytes(32, "big")
    pad = lambda b: b + bytes((-len(b)) % 32)
    head, packet = packet_of_calls(calls_path, shape)
    cs = chunks(packet, plan(shape, gas, one))
    out = [{"data": "0x" + (head + word(len(cs[0])) + pad(cs[0])).hex()}]
    out += [{"step": k, "chunk": "0x" + x.hex()} for k, x in enumerate(cs[1:])]
    Path(out_path).write_text("".join(json.dumps(x) + "\n" for x in out))
    return cs


def shape_of(data, packet, template, layout, units, spans):
    import zkpacket, zkwire
    from keccak import keccak256
    secs, _ = zkpacket.sections(units, spans, len(data))
    d = zkwire.decode_all(data)[0]
    lay = "".join({"bF": "b", "mF": "m", "mH": "h"}[k] for k in layout)
    return {"proof_bytes": len(data), "packet_bytes": len(packet), "layout": lay,
            "template_hash": "0x" + keccak256(zkpacket.normalized_template(data, template, units)).hex(),
            "sections": secs, "bundle": zkpacket.bundle_sections(data, d, units)}


def _gas_arg(argv):
    if "--gas" in argv:
        i = argv.index("--gas"); g = json.loads(Path(argv[i + 1]).read_text()); del argv[i:i + 2]; return g
    return None


def main():
    argv = sys.argv[1:]
    gas = _gas_arg(argv)
    one = "--one-segment-per-tx" in argv
    if one:
        argv.remove("--one-segment-per-tx")
    cmd = argv[0]
    expect = None
    if "--expect" in argv:
        i = argv.index("--expect"); expect = json.loads(Path(argv[i + 1]).read_text()); del argv[i:i + 2]
    if cmd == "calls":
        shape, steps = calls(argv[1], argv[2], argv[3], gas, expect, one)
        print(f"{len(steps)} transactions, chunk bytes {[s['bytes'] for s in steps]}, plan hash 0x{plan_hash(shape, steps).hex()}")
        return
    if cmd == "check":
        _, shape = load(argv[1])
        pinned = json.loads(Path(argv[2]).read_text())
        bad = check(shape, pinned)
        ph, pp = plan_hash(shape, plan(shape, gas, one)), plan_hash(pinned, plan(pinned, gas, one))
        print(f"proof bytes {shape['proof_bytes']} (pinned {pinned['proof_bytes']}), plan hash 0x{ph.hex()} (pinned 0x{pp.hex()})")
        if bad or ph != pp:
            print(f"DOES NOT FIT: {bad or ['plan']}")
            sys.exit(1)
        print("fits the pinned shape")
        return
    if cmd == "recut":
        cs = recut(argv[1], json.loads(Path(argv[2]).read_text()), argv[3], gas, one)
        print(f"{len(cs)} transactions, chunk bytes {[len(x) for x in cs]}")
        return
    shape = json.loads(Path(argv[1]).read_text())
    steps = plan(shape, gas, one)
    if cmd == "plan":
        for i, st in enumerate(steps):
            print(f"{'begin' if i == 0 else f'step {i - 1}'}: {st['bytes']} B, est {st['gas']} gas: "
                  + ", ".join(f"{s['stage']}/{s['segment']} {s['bytes']}" for s in st["segments"]))
    elif cmd == "sol":
        sh = shape_hash(shape, steps, argv[2])
        Path(argv[3]).write_text(solidity(shape, steps, sh, one))
        if len(argv) > 5:
            Path(argv[4]).write_text(stub_solidity(stub_config(steps, argv[5])))


if __name__ == "__main__":
    main()
