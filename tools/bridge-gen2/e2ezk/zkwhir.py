#!/usr/bin/env python3
"""A Python model of the c7e7058 hiding WHIR verifier (`verify_zk_whir_rounds`, crates/pcs/src/whir/zk.rs:1096-1505), run on the real
proof from the native transcript at the `whir` mark. It is the oracle S5 (`ZkWhirStage`) is built against:

  * `eager`: the native verifier line by line (the 16,544-entry `aux_real` materialized), which must accept the real proof and leave
    the transcript at the native `end` mark. It settles what the Rust leaves implicit: the order of `Mle::eval_at` on a 16-row leaf
    (the first challenge on bit 0), the DFT order (leaf idx holds the evaluation at w^idx, w = two_adic_generator(domain_log)), the
    Merkle leaf bytes and the folded leaf's coefficient order;
  * `lazy`: the same checks with `aux_real` never built: the final check reads only `folded_aux` of the last stage (4 entries), a
    fixed linear functional of every stage's additions, evaluated term by term (`lazy_aux`), which must equal the eager vector.

    zkwhir.py <fixture dir> [--format 9dad|f1f2|c7e7058]   (test/fixtures/zk/9dad: zk_shrink.bin, fixture.json, stages/*.json)

It also checks the closed forms the S5 segments evaluate (`closed_forms`, the identities (I1)-(I4) of docs/zk-stages-spec.md,
"Segment 1 gas") against the eager model. `ZK_FORMAT` sets the format for importers (zkfixture.py).
"""
import json, os, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zkwire  # noqa: E402
from keccak import keccak256  # noqa: E402
from zktlog import T  # noqa: E402

P = 0x7F000001
HALF = (P + 1) // 2
# TWO_ADIC_GENERATORS of KoalaBear (Plonky3 5ccd557 koala-bear/src/koala_bear.rs:73-77), canonical values; checked below to be
# successive square roots of one another and of order 2^k
TWO_ADIC = [0x1, 0x7f000000, 0x7e010002, 0x6832fe4a, 0x8dbd69c, 0xa28f031, 0x5c4a5b99, 0x29b75a80, 0x17668b8a, 0x27ad539b,
            0x334d48c7, 0x7744959c, 0x768fc6fa, 0x303964b2, 0x3e687d4d, 0x45a60e61, 0x6e2f4d7a, 0x163bd499, 0x6c4a8a45, 0x143ef899,
            0x514ddcad, 0x484ef19b, 0x205d63c3, 0x68e7dd49, 0x6ac49f88]
for k in range(1, 25):
    assert TWO_ADIC[k] * TWO_ADIC[k] % P == TWO_ADIC[k - 1] and pow(TWO_ADIC[k], 1 << (k - 1), P) == P - 1

# ------------------------------------------------------------------------------------------------ the extension field
Z = (0, 0, 0, 0, 0)
ONE = (1, 0, 0, 0, 0)


def ef(c):
    return tuple(int(x) % P for x in c)


def base(x):
    return (x % P, 0, 0, 0, 0)


def add(a, b):
    return tuple((x + y) % P for x, y in zip(a, b))


def sub(a, b):
    return tuple((x - y) % P for x, y in zip(a, b))


def neg(a):
    return tuple((-x) % P for x in a)


def mul(a, b):
    c = [0] * 9
    for i in range(5):
        if a[i]:
            for j in range(5):
                c[i + j] += a[i] * b[j]
    for k in range(8, 4, -1):  # X^5 = 1 - X^2
        v = c[k]
        c[k - 5] += v
        c[k - 3] -= v
    return tuple(x % P for x in c[:5])


def smul(a, s):
    return tuple(x * s % P for x in a)


def epow(a, e):
    r = ONE
    while e:
        if e & 1:
            r = mul(r, a)
        a = mul(a, a)
        e >>= 1
    return r


def inv(a):
    return epow(a, P ** 5 - 2)


def basis(u):
    return tuple(1 if i == u else 0 for i in range(5))


def packed(a):
    return sum(x << (32 * i) for i, x in enumerate(a))


# ------------------------------------------------------------------------------------------------ transcript
class Tr(T):
    def obs_f(self, x):
        self.absorb(int(x).to_bytes(4, "little"))

    def obs_ef(self, e):
        for x in e:
            self.obs_f(x)

    def obs_hash(self, h):
        self.absorb(h)

    def sample_f(self):
        while True:
            v = self.word() & 0x7FFFFFFF
            if v < P:
                return v

    def sample_ef(self):
        return tuple(self.sample_f() for _ in range(5))

    def bits(self, b):
        return self.word() & ((1 << b) - 1)

    def pow_ok(self, bits, w):  # check_witness_canonical
        if bits == 0:
            return w == 0
        self.obs_f(w)
        return self.bits(bits) == 0


def restore(saved_hex):
    b = bytes.fromhex(saved_hex.removeprefix("0x"))
    t = Tr()
    n, left = b[32], b[33]
    t.state, t.buf, t.left = b[:32], b[34:34 + n], left
    return t


# ------------------------------------------------------------------------------------------------ the schedule (zk_stages)
LSH = 21
EF_DIM = 5
ZK_MASK_COORDS = 2
INPUT_MASK_ROWS = ZK_MASK_COORDS * EF_DIM
ZK_MASK_CELLS = 1 << 14
# The proof format. "9dad" (the target: the production line, e4e7f03c = 9dad0989
# + #633 + the F1 test): the F1 pad row (an auxiliary block of a power-of-two size gets one more row), aux width
# ceil_log2(aux_len), the gamma* grind min(final_pow_bits, ZK_FINAL_MIX_POW_BITS). "f1f2" (524385d3, dropped): aux width
# ceil_log2(aux_len + 1), no pad row, the gamma* grind the last folding grind. "c7e7058" (dropped): aux width ceil_log2(aux_len),
# no pad row, no gamma* grind. The two dropped lines are kept as further real proofs for the closed forms. Set by `--format`.
FORMAT = os.environ.get("ZK_FORMAT", "9dad")
FORMATS = ("9dad", "f1f2", "c7e7058")
# e4e7f03c crates/pcs/src/whir/zk.rs:1607 `ZK_FINAL_MIX_POW_BITS`, the cap of `final_mix_pow_bits` (:1616-1618)
ZK_FINAL_MIX_POW_BITS = 14


def gamma_star_pow_bits(cfg):
    """The gamma* grind's bits. 9dad: `final_mix_pow_bits` = min(final_pow_bits, 14) (e4e7f03c whir/zk.rs:1616-1618, 14 at the
    shipped schedule). f1f2: `zk_gamma_star_pow_bits`, the last round's last folding grind (524385d3 whir/zk.rs:377-379)."""
    if FORMAT == "9dad":
        return min(cfg["final_pow_bits"], ZK_FINAL_MIX_POW_BITS)
    return cfg.get("zk_gamma_star_pow_bits", cfg["round_parameters"][-1]["pow_bits"][-1])


def has_gamma_star_pow():
    return FORMAT in ("9dad", "f1f2")


def ceil_log2(n):
    return max(n - 1, 0).bit_length()


def is_pow2(n):
    return n > 0 and n & (n - 1) == 0


def stages(cfg):
    rps = cfg["round_parameters"]
    n = len(rps)
    out, rem = [], LSH
    region = min(ZK_MASK_CELLS, 1 << (LSH - 1))
    for s in range(n):
        k = rps[s]["folding_factor"]
        width = 1 << k
        queries = rps[s]["num_queries"] if s + 1 < n else cfg["final_queries"]
        if not out:
            assert region % width == 0
            aux, carried, rate = INPUT_MASK_ROWS + region // width, 0, cfg["starting_log_inv_rate"]
        else:
            prev = out[-1]
            carried = prev["aux"] + prev["seeds"]
            pad = max(rps[s - 1]["ood_samples"], 1)
            aux, rate = ZK_MASK_COORDS + -(-(carried + pad) // width), rps[s - 1]["log_inv_rate"]
            # 9dad's F1 pad row (e4e7f03c whir/zk.rs:262-270): an auxiliary block of 2^v entries sums to one under eq, like the
            # main block, so one more row of uniform pad breaks the power of two
            if FORMAT == "9dad" and is_pow2(aux * width):
                aux += 1
        st = {"width": width, "seeds": queries + 1, "main": (1 << rem) // width, "aux": aux, "carried": carried,
              "domain_log": rem - k + rate, "queries": queries, "fold": k}
        st["aux_len"] = st["aux"] * width
        st["main_vars"] = (st["main"] * width).bit_length() - 1
        # ZkStage::aux_vars: f1f2 (524385d3 whir/zk.rs) one entry past the block, ceil_log2(aux_len + 1) (its stage 3: aux_len 64,
        # 7 variables); 9dad (e4e7f03c whir/zk.rs:187-189) and c7e7058 ceil_log2(aux_len), 9dad's pad row keeping aux_len off a power
        # of two
        st["aux_vars"] = ceil_log2(st["aux_len"] + 1) if FORMAT == "f1f2" else ceil_log2(st["aux_len"])
        st["carried_offset"] = ZK_MASK_COORDS * width
        assert st["seeds"] + st["main"] + st["aux"] <= 1 << st["domain_log"]
        out.append(st)
        rem -= k
    return out, region


def eq_lsb(pt):
    t = [ONE]
    for z in pt:
        h = len(t)
        t = t + [Z] * h
        for x in range(h):
            hi = mul(t[x], z)
            t[x + h] = hi
            t[x] = sub(t[x], hi)
    return t


def pow_lsb(pt):
    t = [ONE]
    for p in pt:
        t = t + [mul(v, p) for v in t]
    return t


def fold_low_bits(table, ch):
    t = list(table)
    for r in ch:
        h = len(t) // 2
        t = [add(t[2 * i], mul(r, sub(t[2 * i + 1], t[2 * i]))) for i in range(h)]
    return t


def horner(cs, x):
    acc = Z
    for c in reversed(cs):
        acc = add(mul(acc, x), c)
    return acc


def mask_weight(e, b):
    return ONE if e == 0 else base(bin(b).count("1"))


def add_mask_weights(aux, st, inp):
    w = st["width"]
    for e in range(ZK_MASK_COORDS):
        for b in range(w):
            mw = mask_weight(e, b)
            if inp:
                for u in range(EF_DIM):
                    i = (e * EF_DIM + u) * w + b
                    aux[i] = add(aux[i], mul(mw, basis(u)))
            else:
                aux[e * w + b] = add(aux[e * w + b], mw)


def row_fold(row, gamma):
    """Mle::from_row_major(16 x 1).eval_at(gamma), the first challenge on bit 0 (settled by the real proof)."""
    return fold_low_bits(row, gamma)[0]


# ------------------------------------------------------------------------------------------------ Merkle (MerkleTreeMmcs, arity 2, cap 0)
def leaf_hash(matrices):
    return keccak256(b"".join(int(x).to_bytes(4, "little") for m in matrices for x in m))


def merkle_ok(root, matrices, idx, path):
    h = leaf_hash(matrices)
    for sib in path:
        h = keccak256(h + sib) if idx & 1 == 0 else keccak256(sib + h)
        idx >>= 1
    return idx == 0 and h == root


# ------------------------------------------------------------------------------------------------ inputs
class Bad(Exception):
    pass


def load(fx_dir):
    fx_dir = Path(fx_dir)
    d = zkwire.decode_all((fx_dir / "zk_shrink.bin").read_bytes())[0]
    fx = json.loads((fx_dir / "fixture.json").read_text())
    m = json.loads((fx_dir / "machine.json").read_text())
    wi = json.loads((fx_dir / "stages" / "whir_in.json").read_text())
    op = json.loads((fx_dir / "stages" / "opening_in.json").read_text())
    claims = [{"value": ef(c["value"]), "weights": [(o, ef(w)) for o, w in c["weights"]]} for c in op["shard_claims"]]
    B = d["bundle"]
    commitments = [bytes.fromhex(d["vk"]["commit"][0]), B["commit"]["commitment"][0]]
    return {"d": d, "fx": fx, "cfg": m["whir_config"], "wi": wi, "claims": claims, "B": B, "commitments": commitments}


def jagged_claim(wi, point, eq_bp, total):
    """jagged_claim_weights (whir/zk.rs:699-706): rho_J·opening_weights(2, z*) at jagged_offset, -w·eq_bp[j]·X^l on blind j."""
    rho, w = ef(wi["rho"]), ef(wi["w_at_z"])
    ws = []
    k = 0
    for z in point:
        pw = ONE
        for _ in range(2):
            pw = mul(pw, z)
            wv = sub(pw, base(HALF))
            for u in range(EF_DIM):
                ws.append((wi["jagged_offset"] + k, mul(rho, mul(wv, basis(u)))))
                k += 1
    for j in range(total):
        for u in range(EF_DIM):
            ws.append((wi["blind_offset"] + j * EF_DIM + u, mul(neg(mul(w, eq_bp[j])), basis(u))))
    return ws


# ------------------------------------------------------------------------------------------------ the verifier
def verify(inp, lazy=False, trace=None):
    """Returns (transcript, record). Raises Bad on a failed check. `trace`: a dict collecting intermediate values."""
    fx, cfg, wi, B = inp["fx"], inp["cfg"], inp["wi"], inp["B"]
    W = B["whir"]
    t = restore(fx["marks"]["whir"])
    sts, region = stages(cfg)
    n = len(sts)
    point = [ef(z) for z in wi["z_star"]]
    sp, bp = point[:LSH], point[LSH:]
    covered = [a >> LSH for a in wi["areas"]]
    total = sum(covered)
    sent, masks = B["batch_evaluations"]
    sent, masks = [ef(v) for v in sent], [ef(v) for v in masks]
    assert len(sent) == total and len(masks) == n + 1
    rec = trace if trace is not None else {}
    for v in sent:
        t.obs_ef(v)
    eq_bp = eq_lsb(bp)
    jw = jagged_claim(wi, point, eq_bp, total)
    jv = sub(ef(wi["final_claim"]), mul(ef(wi["w_at_z"]), sum_ef(mul(e, v) for e, v in zip(eq_bp, sent))))
    if not t.pow_ok(cfg["batch_pow_bits"], B["batch_grinding_witness"]):
        raise Bad("batch pow")
    lam = t.sample_ef()
    if lam == Z:
        raise Bad("lambda zero")
    coeffs, pw = [], ONE
    for c in covered:
        row = []
        for _ in range(c):
            row.append(pw)
            pw = mul(pw, lam)
        coeffs.append(row)
    last = coeffs[-1][-1]
    mu = t.sample_ef()
    target = sum_ef(mul(g, v) for g, v in zip([g for r in coeffs for g in r], sent))
    all_claims = inp["claims"] + [{"value": jv, "weights": jw}]
    # the input aux block: blinds and every claim's weights (kept as a sparse list when lazy)
    cells_at = INPUT_MASK_ROWS * sts[0]["width"]
    inv_last = inv(last)
    adds0 = []  # (index, value) additions to aux_real at stage 0, before any eps
    j = 0
    for gs in coeffs:
        for g in gs:
            for u in range(EF_DIM):
                adds0.append((cells_at + wi["blind_offset"] + j * EF_DIM + u, mul(mul(g, inv_last), basis(u))))
            j += 1
    pmu = mu
    for c in all_claims:
        target = add(target, mul(mul(pmu, last), c["value"]))
        for o, w in c["weights"]:
            if o >= region:
                raise Bad("claim cell outside region")
            adds0.append((cells_at + o, mul(pmu, w)))
        pmu = mul(pmu, mu)
    rec["target0"] = target
    rec["mu"], rec["lambda"] = mu, lam
    if not lazy:
        aux = [Z] * sts[0]["aux_len"]
        for i, v in adds0:
            aux[i] = add(aux[i], v)
    constraints = [("L", sp, ONE, LSH)]
    all_fr, gamma, pow_flat, claim = [], [], 0, Z
    folded_aux = None
    stage_log = []  # per stage, for the lazy functional: eps, gamma, and the additions after the fold
    for s in range(n):
        st, rp = sts[s], cfg["round_parameters"][s]
        t.obs_ef(masks[s])
        eps = t.sample_ef()
        constraints = [(k, p, mul(c, eps), v) for k, p, c, v in constraints]
        if not lazy:
            aux = [mul(x, eps) for x in aux]
            add_mask_weights(aux, st, s == 0)
        claim = add(masks[s], mul(eps, target))
        msgs = W["final_sumcheck_polys"] if s + 1 == n else W["round_sumcheck_polys"][s]
        assert len(msgs) == rp["folding_factor"]
        gamma = []
        for var, poly in enumerate(msgs):
            c0, c1, c2 = (ef(x) for x in poly)
            if add(c0, add(add(c0, c1), c2)) != claim:
                raise Bad(f"sumcheck stage {s} var {var}")
            t.obs_ef(c0); t.obs_ef(c1); t.obs_ef(c2)
            if not t.pow_ok(rp["pow_bits"][var], W["folding_pow"][pow_flat]):
                raise Bad(f"pow stage {s} var {var}")
            pow_flat += 1
            r = t.sample_ef()
            claim = add(c0, add(mul(c1, r), mul(c2, mul(r, r))))
            all_fr.append(r)
            gamma.append(r)
        log = {"eps": eps, "gamma": gamma}
        stage_log.append(log)
        if not lazy:
            folded_aux = fold_low_bits(aux, gamma)
            rec[f"folded{s}"] = folded_aux
        if s + 1 == n:
            break
        nx = sts[s + 1]
        t.obs_hash(W["round_commitments"][s][0])
        ood = [ef(a) for a in W["round_ood_answers"][s]]
        assert len(ood) == rp["ood_samples"]
        pts = []
        for a in ood:
            pt = [t.sample_ef() for _ in range(nx["main_vars"])]
            pa = [t.sample_ef() for _ in range(nx["aux_vars"])]
            t.obs_ef(a)
            pts.append((pt, pa))
        if not t.pow_ok(rp["queries_pow_bits"], W["folding_pow"][pow_flat]):
            raise Bad(f"query pow stage {s}")
        pow_flat += 1
        dmask = (1 << st["domain_log"]) - 1
        idxs = [t.bits(st["domain_log"]) & dmask for _ in range(rp["num_queries"])]
        leaves = W["round_query_openings"][s]
        lpq = len(inp["commitments"]) if s == 0 else 1
        assert len(leaves) == len(idxs) * lpq
        gen = TWO_ADIC[st["domain_log"]]
        stir = []
        for qi, idx in enumerate(idxs):
            if s == 0:
                row = [Z] * st["width"]
                for ri in range(lpq):
                    lf = leaves[qi * lpq + ri]
                    if len(lf["rows"]) != covered[ri] or not merkle_ok(inp["commitments"][ri], lf["rows"], idx, lf["path"]):
                        raise Bad(f"input merkle q{qi} r{ri}")
                    for vals, g in zip(lf["rows"], coeffs[ri]):
                        assert len(vals) == st["width"]
                        row = [add(rv, smul(g, x)) for rv, x in zip(row, vals)]
            else:
                lf = leaves[qi]
                assert len(lf["rows"]) == 1 and len(lf["rows"][0]) == st["width"] * EF_DIM
                if not merkle_ok(W["round_commitments"][s - 1][0], lf["rows"], idx, lf["path"]):
                    raise Bad(f"folded merkle stage {s} q{qi}")
                v = lf["rows"][0]
                row = [ef(v[5 * b:5 * b + 5]) for b in range(st["width"])]
            stir.append((base(pow(gen, idx, P)), row_fold(row, gamma)))
        rho = t.sample_ef()
        target = claim
        co = nx["carried_offset"]
        c = rho
        oods, stirs = [], []
        for (pt, pa), a in zip(pts, ood):
            target = add(target, mul(c, a))
            constraints.append(("L", pt, c, nx["main_vars"]))
            oods.append((pa, c))
            c = mul(c, rho)
        for x, val in stir:
            target = add(target, mul(c, val))
            constraints.append(("M", [epow(x, 1 << i) for i in range(nx["main_vars"])], mul(c, epow(x, st["seeds"])),
                                nx["main_vars"]))
            stirs.append((x, c))
            c = mul(c, rho)
        log.update({"oods": oods, "stirs": stirs, "rho": rho})
        if not lazy:
            na = [Z] * nx["aux_len"]
            na[co:co + st["aux"]] = folded_aux
            for pa, cc in oods:
                e = eq_lsb(pa)
                for i in range(nx["aux_len"]):
                    na[i] = add(na[i], mul(cc, e[i]))
            for x, cc in stirs:
                add_powers(na, co, st["aux"], cc, x, st["seeds"] + st["main"])
                add_powers(na, co + st["aux"], nx["carried"] - st["aux"], cc, x, 0)
            rec[f"adds{s + 1}"] = [sub(v, folded_aux[i - co]) if co <= i < co + st["aux"] else v for i, v in enumerate(na)]
            aux = na
            rec[f"aux{s + 1}"] = na
        rec[f"target{s + 1}"] = target
        rec[f"save{s}"] = t.saved()
    lst = sts[n - 1]
    mu_star = masks[n]
    t.obs_ef(mu_star)
    # the gamma* grind, the last folding_pow entry: 9dad `final_mix_pow_bits` (e4e7f03c whir/zk.rs:1526-1536), f1f2 (524385d3
    # whir/zk.rs:1478-1487) the last round's last folding grind
    if has_gamma_star_pow():
        assert len(W["folding_pow"]) == pow_flat + 1, "folding_pow: one grind per folded variable, one per query round, gamma*"
        if not t.pow_ok(gamma_star_pow_bits(cfg), W["folding_pow"][pow_flat]):
            raise Bad("gamma* pow")
    else:
        assert len(W["folding_pow"]) == pow_flat, "c7e7058: one grind per folded variable, one per query round"
    gstar = t.sample_ef()
    D = [ef(x) for x in W["final_poly"]]
    for x in D:
        t.obs_ef(x)
    if not t.pow_ok(cfg["final_pow_bits"], W["final_pow"]):
        raise Bad("final pow")
    fl = W["round_query_openings"][n - 1]
    assert len(fl) == cfg["final_queries"]
    gen = TWO_ADIC[lst["domain_log"]]
    dmask = (1 << lst["domain_log"]) - 1
    for qi, lf in enumerate(fl):
        idx = t.bits(lst["domain_log"]) & dmask
        if len(lf["rows"]) != 2 or not merkle_ok(W["round_commitments"][n - 2][0], lf["rows"], idx, lf["path"]):
            raise Bad(f"final merkle q{qi}")
        v = lf["rows"][0]
        row = [ef(v[5 * b:5 * b + 5]) for b in range(lst["width"])]
        g = ef(lf["rows"][1])
        x = base(pow(gen, idx, P))
        if horner(D, x) != add(g, mul(gstar, row_fold(row, gamma))):
            raise Bad(f"terminal q{qi}")
    final_log = lst["main_vars"] - lst["fold"]
    mw = [Z] * (1 << final_log)
    for kind, p, coeff, vars_ in constraints:
        k = vars_ - final_log
        off = LSH - vars_
        fr = all_fr[off:off + k]
        if kind == "L":
            f = coeff
            for x, y in zip(p[:k], fr):
                f = mul(f, add(mul(x, y), mul(sub(ONE, x), sub(ONE, y))))
            tab = eq_lsb(p[k:])
        else:
            f = coeff
            for x, y in zip(p[:k], fr):
                f = mul(f, add(sub(ONE, y), mul(y, x)))
            tab = pow_lsb(p[k:])
        mw = [add(a, mul(f, b)) for a, b in zip(mw, tab)]
    main_part = sum_ef(mul(a, b) for a, b in zip(mw, D[lst["seeds"]:lst["seeds"] + lst["main"]]))
    if lazy:
        folded_aux = lazy_aux(sts, adds0, stage_log)
    rec["folded_aux"] = folded_aux
    aux_part = sum_ef(mul(a, b) for a, b in zip(folded_aux, D[lst["seeds"] + lst["main"]:]))
    rec["main_part"], rec["aux_part"], rec["final_claim"] = main_part, aux_part, claim
    rec["constraints"] = len(constraints)
    rec["log"], rec["sts"], rec["adds0"], rec["last"] = stage_log, sts, adds0, last
    if add(main_part, aux_part) != add(mu_star, mul(gstar, claim)):
        raise Bad("final weight")
    return t, rec


def sum_ef(it):
    s = Z
    for x in it:
        s = add(s, x)
    return s


def add_powers(a, at, n, c, x, start):
    p = mul(c, epow(x, start))
    for i in range(n):
        a[at + i] = add(a[at + i], p)
        p = mul(p, x)


# ------------------------------------------------------------------------------------------------ the lazy functional
def lazy_aux(sts, adds0, log):
    """folded_aux of the last stage without building aux_real. Every stage s maps its block A_s (length aux_len(s)) to
    A_{s+1}[co + i] += fold(eps_s·A_s + U_s)[i] (i < aux(s)), plus the OOD and stir additions, and the last fold is the result.
    By linearity the result is Σ over every addition (stage s, cell i, value v) of v·Π_{t >= s} eps_t-and-fold weights: a cell i of
    stage s lands on cell co + (i >> 4) of stage s+1 with the factor eps_s·eq_lsb(gamma_s)[i & 15], and so on to the end. So each
    addition costs one lookup of its path weight; this is what S5 evaluates."""
    n = len(sts)
    eqg = [eq_lsb(l["gamma"]) for l in log]

    def weight(s, i):
        """The factor a unit added to cell i of stage s's aux block (before its eps) carries into the last folded vector, and
        the index it lands on there."""
        f = ONE
        for u in range(s, n):
            f = mul(f, mul(log[u]["eps"], eqg[u][i & (sts[u]["width"] - 1)]))
            i >>= sts[u]["fold"]
            if u + 1 < n:
                i += sts[u + 1]["carried_offset"]
        return f, i

    def weight_post(s, i):
        """As `weight`, for a unit added to stage s's block after its eps (the mask weights U_s): no eps at stage s."""
        f, j = weight(s, i)
        return mul(f, inv(log[s]["eps"])), j

    out = [Z] * sts[n - 1]["aux"]
    for i, v in adds0:
        f, j = weight(0, i)
        out[j] = add(out[j], mul(f, v))
    for s in range(n):
        st = sts[s]
        w = st["width"]
        for e in range(ZK_MASK_COORDS):
            for b in range(w):
                mwv = mask_weight(e, b)
                for u in (range(EF_DIM) if s == 0 else [None]):
                    i = (e * EF_DIM + u) * w + b if s == 0 else e * w + b
                    val = mul(mwv, basis(u)) if s == 0 else mwv
                    f, j = weight_post(s, i)
                    out[j] = add(out[j], mul(f, val))
        if s + 1 < n:
            nx = sts[s + 1]
            co = nx["carried_offset"]
            for pa, cc in log[s]["oods"]:
                e = eq_lsb(pa)
                for i in range(nx["aux_len"]):
                    f, j = weight(s + 1, i)
                    out[j] = add(out[j], mul(f, mul(cc, e[i])))
            for x, cc in log[s]["stirs"]:
                pw = mul(cc, epow(x, st["seeds"] + st["main"]))
                for i in range(st["aux"]):
                    f, j = weight(s + 1, co + i)
                    out[j] = add(out[j], mul(f, pw))
                    pw = mul(pw, x)
                pw = cc
                for i in range(nx["carried"] - st["aux"]):
                    f, j = weight(s + 1, co + st["aux"] + i)
                    out[j] = add(out[j], mul(f, pw))
                    pw = mul(pw, x)
    return out


# ------------------------------------------------------------------------------------------------ the S5 closed forms
# What the S5 segments evaluate instead of the eager blocks (docs/zk-stages-spec.md, "Segment 1 gas: the identities"). Each is an
# exact identity over the extension field; `closed_forms` checks every one against the eager model on the real proof.
def eq_dot(g, p):
    """(I2) Σ_r eq_lsb(g)[r]·eq_lsb(p)[r] = Π_v (g_v·p_v + (1 - g_v)·(1 - p_v)), each factor as 1 - g_v - p_v + 2·g_v·p_v (the
    contracts' form; `closed_forms` checks it against the two-product form and the table sum)."""
    f = ONE
    for a, b in zip(g, p):
        assert add(mul(a, b), mul(sub(ONE, a), sub(ONE, b))) == add(sub(sub(ONE, a), b), mul(add(a, a), b))
        f = mul(f, add(sub(sub(ONE, a), b), mul(add(a, a), b)))
    return f


def pow_fold(g, x):
    """(I1) Σ_r eq_lsb(g)[r]·x^r = Π_v ((1 - g_v) + g_v·x^(2^v)), x in the base field."""
    f, xp = ONE, x[0]
    assert x[1:] == (0, 0, 0, 0)
    for a in g:
        f = mul(f, add(sub(ONE, a), smul(a, xp)))
        xp = xp * xp % P
    return f


def fold_adds(rec, s):
    """fold_{gamma_{s+1}} of stage s's OOD and stir additions to A_{s+1}, the vector the S5 segments add (times eps_{s+1}) to
    folded_{s+1}: entry i < aux(s+1).
      OOD (pa, c): A_{s+1}[16 i + r] += c·eq_lsb(pa)[16 i + r] = c·eq_lsb(pa[..4])[r]·eq_lsb(pa[4..])[i] (I3), so entry i gets
        c·eq_dot(gamma, pa[..4])·eq_lsb(pa[4..])[i] (I2);
      stir (x, c): cell z gets c·v(z), v(z) = x^(start1 + z - co) on [co, end1), x^(z - end1) on [end1, end2) (end1 = co + aux(s),
        end2 = end1 + seeds(s)); a block inside one run is c·x^(its first exponent)·pow_fold(gamma, x) (I1), a block across a run
        end is summed term by term."""
    log, sts = rec["log"], rec["sts"]
    st, nx = sts[s], sts[s + 1]
    w, co = nx["width"], nx["carried_offset"]
    g = log[s + 1]["gamma"]
    e = eq_lsb(g)
    k = nx["fold"]
    assert w == 1 << k and co % w == 0 and nx["carried"] - st["aux"] == st["seeds"]
    out = [Z] * nx["aux"]
    for pa, c in log[s]["oods"]:
        sc = mul(c, eq_dot(g, pa[:k]))
        hi = eq_lsb(pa[k:])
        for i in range(nx["aux"]):
            out[i] = add(out[i], mul(sc, hi[i]))
    start1, end1 = st["seeds"] + st["main"], co + st["aux"]
    end2 = end1 + st["seeds"]
    assert end2 <= nx["aux_len"]
    for x, c in log[s]["stirs"]:
        px = mul(c, pow_fold(g, x))
        for b in range(co // w, -(-end2 // w)):
            lo = w * b
            if lo + w <= end1:
                out[b] = add(out[b], smul(px, pow(x[0], start1 + lo - co, P)))
            elif lo >= end1 and lo + w <= end2:
                out[b] = add(out[b], smul(px, pow(x[0], lo - end1, P)))
            else:
                acc = Z
                for r in range(w):
                    z = lo + r
                    if z < end1:
                        acc = add(acc, smul(e[r], pow(x[0], start1 + z - co, P)))
                    elif z < end2:
                        acc = add(acc, smul(e[r], pow(x[0], z - end1, P)))
                out[b] = add(out[b], mul(c, acc))
    return out


def deferred_fold(rec, s):
    """folded_{s+1} the way S5 segment s + 1 builds it when segment s hands on folded_s only (no A_{s+1}): by linearity of the fold,
    fold(eps·(A'_{s+1} + adds_s) + U) = fold(eps·A'_{s+1} + U) + eps·fold(adds_s) (I4), A'_{s+1} = folded_s at co, zero elsewhere."""
    log, sts = rec["log"], rec["sts"]
    nx = sts[s + 1]
    eps, g = log[s + 1]["eps"], log[s + 1]["gamma"]
    a = [Z] * nx["aux_len"]
    co = nx["carried_offset"]
    a[co:co + sts[s]["aux"]] = rec[f"folded{s}"]
    a = [mul(v, eps) for v in a]
    add_mask_weights(a, nx, False)
    f = fold_low_bits(a, g)
    return [add(v, mul(eps, u)) for v, u in zip(f, fold_adds(rec, s))]


def closed_forms(rec):
    """Every S5 closed form against the eager model on this proof. Returns the number of checks."""
    log, sts = rec["log"], rec["sts"]
    n = len(sts)
    checks = 0
    for s in range(n - 1):
        g = log[s + 1]["gamma"]
        e = eq_lsb(g)
        for x, _ in log[s]["stirs"]:
            assert pow_fold(g, x) == sum_ef(smul(e[r], pow(x[0], r, P)) for r in range(len(e))), "(I1)"
            checks += 1
        for pa, _ in log[s]["oods"]:
            k = sts[s + 1]["fold"]
            lo, hi, full = eq_lsb(pa[:k]), eq_lsb(pa[k:]), eq_lsb(pa)
            assert eq_dot(g, pa[:k]) == sum_ef(mul(a, b) for a, b in zip(e, lo)), "(I2)"
            assert all(full[(i << k) + r] == mul(lo[r], hi[i]) for i in range(len(hi)) for r in range(len(lo))), "(I3)"
            checks += 2
            if len(pa) - k > k:
                # (I3) again on pa[4..] (the segments' `_addEq` splits any table past 4 variables when that is cheaper)
                h2, h3 = eq_lsb(pa[k:2 * k]), eq_lsb(pa[2 * k:])
                assert all(hi[(i << k) + r] == mul(h2[r], h3[i]) for i in range(len(h3)) for r in range(len(h2))), "(I3) on pa[4..]"
                checks += 1
        assert fold_adds(rec, s) == fold_low_bits(rec[f"adds{s + 1}"], g), f"fold_adds stage {s}"
        assert deferred_fold(rec, s) == rec[f"folded{s + 1}"], f"(I4) deferred fold stage {s + 1}"
        checks += 2
    return checks


def hx(e):
    return "0x%040x" % packed(e)


def s5_fixture(fx_dir, packet, segs):
    """S5 (`ZkWhirStage`): its constructor parameters (the schedule's inputs, from the machine export's whir_config, whir_in.json
    and the S3 tables), each segment's data (the stream plan's packet ranges, `segs`: [[a, z], ..] per segment) and the values
    the eager model holds after each segment (transcript, target, the next aux block)."""
    fx_dir = Path(fx_dir)
    inp = load(fx_dir)
    cfg, wi = inp["cfg"], inp["wi"]
    rps = cfg["round_parameters"]
    _, rec = verify(inp)
    tl = json.loads((fx_dir / "s3-tables.json").read_text())
    pows = {cfg["batch_pow_bits"]}, {b for rp in rps for b in rp["pow_bits"]} | set(cfg["starting_folding_pow_bits"]) | set(
        cfg["final_folding_pow_bits"]), {rp["queries_pow_bits"] for rp in rps[:-1]}, {cfg["final_pow_bits"]}
    assert all(len(x) == 1 for x in pows), "S5 takes one PoW size per kind"
    assert len({rp["ood_samples"] for rp in rps[:-1]}) == 1 and cfg["starting_ood_samples"] == 0
    assert len(rps) == 4 and all(rp["folding_factor"] == 4 for rp in rps)
    covered = [a >> LSH for a in wi["areas"]]
    sts, _ = stages(cfg)
    return {
        "s5_params": {
            "lsh": LSH, "prep_rows": covered[0], "main_rows": covered[1], "jagged_offset": wi["jagged_offset"],
            "blind_offset": wi["blind_offset"], "start_rate": cfg["starting_log_inv_rate"],
            "rates": [rp["log_inv_rate"] for rp in rps[:-1]], "queries": [rp["num_queries"] for rp in rps[:-1]],
            "final_queries": cfg["final_queries"], "ood": rps[0]["ood_samples"],
            "pows": [next(iter(x)) for x in pows] + [gamma_star_pow_bits(cfg) if has_gamma_star_pow() else 0],
            "prep_root": "0x" + inp["commitments"][0].hex(),
        },
        "s5_geo": [[st["domain_log"], st["queries"], st["seeds"], st["main"], st["aux"], st["carried"], st["main_vars"],
                    st["aux_vars"]] for st in sts],
        "s5_data": ["0x" + b"".join(packet[a:z] for a, z in rs).hex() for rs in segs],
        "s5_save": ["0x" + rec[f"save{s}"] for s in range(3)],
        "s5_target": [hx(rec[f"target{s + 1}"]) for s in range(3)],
        "s5_aux2": [hx(e) for e in rec["aux2"]], "s5_f1": [hx(e) for e in rec["folded1"]], "s5_aux3": [hx(e) for e in rec["aux3"]],
        "s5_folded_aux": [hx(e) for e in rec["folded_aux"]],
        "s5_main_part": hx(rec["main_part"]), "s5_aux_part": hx(rec["aux_part"]),
    }


def main():
    global FORMAT, stages, gamma_star_pow_bits
    args = sys.argv[1:]
    if "--format" in args:
        i = args.index("--format")
        FORMAT = args[i + 1]
        del args[i:i + 2]
    assert FORMAT in FORMATS
    inp = load(args[0])
    end = inp["fx"]["marks"]["end"].removeprefix("0x")
    t, rec = verify(inp)
    assert t.saved() == end, "eager: transcript != the native end mark"
    print(f"[{FORMAT}] eager: accepts; transcript = native end mark; constraints", rec["constraints"])
    t2, rec2 = verify(inp, lazy=True)
    assert t2.saved() == end and rec2["folded_aux"] == rec["folded_aux"]
    print("lazy: accepts; folded_aux = eager")
    print("S5 closed forms (I1)-(I4) = eager:", closed_forms(rec), "checks")
    if FORMAT == "9dad":
        sts, _ = stages(inp["cfg"])
        # e4e7f03c whir/zk.rs:2320 (the shipped schedule's test): no auxiliary block of a power-of-two size
        assert not any(is_pow2(st["aux_len"]) for st in sts)
        print("9dad geometry: aux", [st["aux"] for st in sts], "aux_len", [st["aux_len"] for st in sts], "aux_vars",
              [st["aux_vars"] for st in sts], "final_poly", sts[-1]["seeds"] + sts[-1]["main"] + sts[-1]["aux"])
        real_g = gamma_star_pow_bits
        gamma_star_pow_bits = lambda cfg: inp["cfg"]["final_pow_bits"]
        try:
            verify(inp)
            print("gamma* grind at final_pow_bits: accepted (the witness happens to clear it)")
        except Bad as e:
            print(f"gamma* grind at final_pow_bits ({inp['cfg']['final_pow_bits']}) instead of 14: refused ({e})")
        finally:
            gamma_star_pow_bits = real_g
    if FORMAT == "c7e7058":
        return
    # f1f2's format changes are load-bearing: c7e7058's stage-3 aux width (ceil_log2(aux_len), 6) and a proof without the gamma*
    # grind are both refused (9dad: the aux widths of both rules agree on its schedule, so only the grind is checked here)
    real = stages

    def old_width(cfg):
        sts, region = real(cfg)
        for st in sts:
            st["aux_vars"] = ceil_log2(st["aux_len"])
        return sts, region
    if FORMAT == "f1f2":
        stages = old_width
        try:
            t3, _ = verify(inp)
            assert t3.saved() != end, "the c7e7058 aux width reached the native end"
            print("c7e7058 aux width: transcript leaves the native one (refused)")
        except Bad as e:
            print(f"c7e7058 aux width: refused ({e})")
        finally:
            stages = real
    W = inp["B"]["whir"]
    for name, pows in [("dropped", W["folding_pow"][:-1]), ("bumped", W["folding_pow"][:-1] + [(W["folding_pow"][-1] + 1) % P])]:
        keep = W["folding_pow"]
        W["folding_pow"] = pows
        try:
            verify(inp)
            raise SystemExit(f"a {name} gamma* grind was accepted")
        except (Bad, AssertionError) as e:
            print(f"{name} gamma* grind: refused ({e})")
        finally:
            W["folding_pow"] = keep


if __name__ == "__main__":
    main()
