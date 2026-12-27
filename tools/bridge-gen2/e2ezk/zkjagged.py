#!/usr/bin/env python3
"""The opening's geometry for the S3 (`ZkReductionStage`) and S4 (`ZkJaggedEvalStage`) constructors, checked the way the c7e7058
native verifier checks it.

Every number of the jagged geometry (the bundle's `packing`, `commit.chip_dims`, `commit.area`, `commit.log_stacking_height`, the
shard's `chip_heights`, the key's `chip_information`) is *shape* (e2e/zk/zkpacket.py): fixed for one program, outside the packet,
baked into the verifier through SHAPE_HASH and the stage constructors. So the native checks that read only those numbers run
here, once, when the verifier is generated, and fail generation if the proof's shape is not one the native verifier accepts:

    C5  commit.chip_dims == [(1, log2(np2(max(area, 1))))]                         zk_verifier.rs:335-340
    C7  one preceding round (the key has preprocessed chips), two rounds, two pad lists   :369-376
    C8  main round == (BaseAir width, chip_heights[name]) per chip in machine order       :379-394, jagged_pcs.rs:1570-1602
    C9  preprocessed round == the key's (w, h) per chip; key names/widths == the machine's :396-411
    C10 the opened groups (prep round, its pads, main round, its pads) == the column groups :416-418
    C11 per round: padding_heights == round_padding_heights(total, committed_dense_len(total, 21), None, 21, 2^|z_row|)  :422-431
    C12 commit.area == main total + main pads                                               :432-434
    C14 column_counts / offsets / total_values are the canonical flattening                 jagged_zk.rs:354, jagged_pcs.rs:1607-1655
    C15 log_stacking_height == 21                                                            jagged_zk.rs:356-358
    C16 every group's row count <= 2^|z_row|                                                 :359-361
    C19 log_dense_size == log2(np2(total_values))                                            :393-395
    C20 log_dense_size <= ZK_MASK_MAX_VARS (32)                                              :396-398
    C22 rounds / eval_point lengths == log_dense_size; y_per_chip groups == chip_infos       jagged_sumcheck.rs:221-232
    C23 y group lengths == column counts; their sum == offsets.len() - 1                     :234-253
    C26 offsets: sentinel == total <= 2^D, each run == its group's row count                 :289-338
    C27 the jagged-eval proof has 2·half rounds of 3 coefficients and a 2·half point        jagged_eval_sumcheck.rs:824-848
    C31 |z*| == 21 + log2(np2(stripes))                                                      jagged_zk.rs:426-432

The packet-carried checks (C6, C13, C17, C18, C21, C24, C25, C28-C30) are the stages'.

    zkjagged.py <zk_shrink.bin> <machine.json> <out.json>
"""
import json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zkwire  # noqa: E402

LOG_STACK = 21  # DEFAULT_LOG_STACKING_HEIGHT (jagged_pcs.rs)
ZK_MASK_MAX_VARS = 32


def np2_log(n):
    """log2(next_power_of_two(n)) as Rust computes it (n = 0 -> 0, as next_power_of_two(0) = 1)."""
    return max(n - 1, 0).bit_length()


def committed_dense_len(t, h):  # jagged.rs:299-307
    if t == 0:
        return 0
    block = 1 << h
    blocks = max(-(-t // block), 1)
    if blocks > 4:
        blocks = -(-blocks // 8) * 8
    return blocks * block


def previous_bucket_blocks(b):  # jagged.rs:316-323
    if b in (0, 1):
        return 0
    if 2 <= b <= 4:
        return b - 1
    if b == 8:
        return 4
    return b - 8


def unpinned_pad_columns(t, h, cube):  # jagged.rs:337-342
    block = 1 << h
    blocks = committed_dense_len(t, h) // block
    step = blocks - previous_bucket_blocks(blocks)
    return max(-(-(step * block) // cube), 1)


def round_padding_heights(t, area, h, cube):  # jagged.rs:352-366, split_padding :155-165
    cols = unpinned_pad_columns(t, h, cube)
    pad = area - t
    if pad < 0 or cols == 0 or pad > cols * cube:
        return None
    base, rem = divmod(pad, cols)
    return [base + (1 if i < rem else 0) for i in range(cols)]


def geometry(d, m):
    B = d["bundle"]
    pk, com = B["packing"], B["commit"]
    j = d["jagged"]
    chips = m["chips"]
    L = m["max_log_row_count"]
    cube = 1 << L
    # C15 (and C3's height check)
    assert com["log_stacking_height"] == LOG_STACK, "C15"
    # C5
    assert com["chip_dims"] == [(1, np2_log(max(com["area"], 1)))], "C5"
    # C7: the key has preprocessed chips
    vk = d["vk"]["chip_information"]
    assert vk, "the zk shrink key has preprocessed chips"
    rounds, pads = pk["round_counts"], pk["padding_heights"]
    assert len(B["preceding_commits"]) == 1 and len(rounds) == 2 and len(pads) == 2, "C7"
    # C9: the key's preprocessed chips are the machine's, by name and width, in order (prep_chip_dims = machine chips with prep)
    prep_dims = [(c["name"], c["prep_width"]) for c in chips if c["prep_width"] > 0]
    assert [(n, wh[0]) for n, _, wh in vk] == prep_dims, "C9 names/widths"
    assert [(h, w) for (h, w) in rounds[0]] == [(wh[1], wh[0]) for _, _, wh in vk], "C9 geometry"
    # C8: the main round, machine order, chip_heights from the shard
    heights = dict(j["chip_heights"])
    assert [c["name"] for c in chips] == [n for n, _ in j["chip_heights"]], "machine order = chip_heights order"
    assert len(rounds[1]) == len(chips), "C8 chip count"
    for (h, w), c in zip(rounds[1], chips):
        assert w == c["main_width"] and (w == 0 or h == heights[c["name"]]), f"C8 {c['name']}"
    # zero-width chips are skipped by the native geometry; none here, and the stages assume none
    assert all(w > 0 for r in rounds for _, w in r), "a zero-width group"
    # C11, C12
    for r in range(2):
        total = sum(h * w for h, w in rounds[r])
        area = committed_dense_len(total, LOG_STACK)
        assert round_padding_heights(total, area, LOG_STACK, cube) == pads[r], f"C11 round {r}"
        if r == 1:
            assert com["area"] == total + sum(pads[r]), "C12"
    # C14: canonical flattening
    counts = [w for r in range(2) for w in [w for _, w in rounds[r]] + [1] * len(pads[r])]
    hts = [h for r in range(2) for h in [h for h, w in rounds[r] for _ in range(w)] + list(pads[r])]
    assert pk["column_counts"] == counts, "C14 column_counts"
    C = sum(counts)
    assert len(pk["offsets"]) - 1 == C, "C14 offsets length"
    acc = 0
    for k, h in enumerate(hts):
        assert pk["offsets"][k] == acc, f"C14 offset {k}"
        acc += h
    assert pk["offsets"][C] == acc and pk["total_values"] == acc, "C14 sentinel / total"
    # groups (build_jagged_verify_inputs, jagged_pcs.rs:1301-1350): (row_count, column_count), row count from the offsets
    groups, col = [], 0
    for w in counts:
        groups.append((pk["offsets"][col + 1] - pk["offsets"][col], w))
        col += w
    # C16, C26
    assert all(h <= cube for h, _ in groups), "C16"
    D = np2_log(pk["total_values"])
    # C19, C20
    assert pk["log_dense_size"] == D, "C19"
    assert D <= ZK_MASK_MAX_VARS, "C20"
    k = 0
    for h, w in groups:
        for _ in range(w):
            assert pk["offsets"][k + 1] - pk["offsets"][k] == h, "C26 run"
            k += 1
    assert pk["offsets"][C] == pk["total_values"] <= 1 << D, "C26 sentinel"
    # C22, C23 (lengths are shape)
    red = B["reduction"]
    assert len(red["rounds"]) == len(red["eval_point"]) == D, "C22"
    assert [len(y) for y in B["y_per_chip"]] == counts, "C23"
    # C10: opened groups = prep chips' prep widths, pads0 x 1, main chips' widths, pads1 x 1
    opened = [c["prep_width"] for c in chips if c["prep_width"] > 0] + [1] * len(pads[0]) + \
             [c["main_width"] for c in chips] + [1] * len(pads[1])
    assert opened == counts, "C10"
    # C27: half and the proof's lengths
    last = pk["offsets"][C]
    half = (0 if last <= 1 else np2_log(last - 1)) + 1
    je = B["jagged_eval"]
    assert len(je["polys"]) == len(je["point"]) == 2 * half and all(len(p) == 3 for p in je["polys"]), "C27"
    # C31: |z*| = 21 + log2(np2(stripes)); the reduction point is z*
    areas = [sum(h * w for h, w in rounds[0]) + sum(pads[0]), com["area"]]
    assert all(a > 0 and a % (1 << LOG_STACK) == 0 for a in areas), "W2"
    stripes = sum(a >> LOG_STACK for a in areas)
    assert D == LOG_STACK + np2_log(max(stripes, 1)), "C31"
    # every chip has a preprocessed trace (S3's opened-value order assumes it: prep groups in machine order)
    assert all(c["prep_width"] > 0 for c in chips), "a chip without a preprocessed trace"
    return {
        "groups": [[h, w] for h, w in groups],
        "pads": [len(pads[0]), len(pads[1])],
        "columns": C,
        "col_vars": np2_log(C),
        "log_dense": D,
        "half": half,
        "areas": areas,
        "stripes": stripes,
        "prep_root": "0x" + d["vk"]["commit"][0],
        "prep": [c["prep_width"] for c in chips],
        "main": [c["main_width"] for c in chips],
        "offsets": pk["offsets"],
    }


def main():
    proof, machine, out = (Path(a) for a in sys.argv[1:4])
    d = zkwire.decode_all(proof.read_bytes())[0]
    g = geometry(d, json.loads(machine.read_text()))
    out.write_text(json.dumps(g))
    print("columns", g["columns"], "col vars", g["col_vars"], "D", g["log_dense"], "half", g["half"], "pads", g["pads"],
          "areas", g["areas"])


if __name__ == "__main__":
    main()
