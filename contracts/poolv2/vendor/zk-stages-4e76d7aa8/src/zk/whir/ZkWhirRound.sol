// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkWhirBase} from "./ZkWhirBase.sol";
import {ZkField as K} from "../lib/ZkField.sol";
import {ZkTranscript as T} from "../lib/ZkTranscript.sol";
import {ZkMerkle} from "../lib/ZkMerkle.sol";
import {ZkWhirMath as M} from "../lib/ZkWhirMath.sol";

/// @title ZkWhirRound
/// @notice A middle WHIR stage s (1 <= s <= N - 2) of `verify_zk_whir_rounds` (whir/zk.rs:1096-1505; zkwhir.py `verify`, the stage
///         loop): observe mask s, eps_s, claim = mask_s + eps_s·target_s, the 4-round sumcheck with its PoWs, observe round root s,
///         the OOD samples of stage s + 1, the query PoW, the query indices, per query the folded leaf under round root s - 1 folded by
///         eq(gamma_s) (the stir value) and x = w^idx, rho_s, target_{s+1}. What a segment adds to the aux side is its own business
///         (`_aux`). `data`: the stage's sumcheck, then its openings (per query: 16 x 5 felts, path).
abstract contract ZkWhirRound is ZkWhirBase {
    constructor(Params memory p) ZkWhirBase(p) {}

    struct Rd {
        uint256 t;
        uint256 cm; // ctx offset of COMMON
        uint256 eps;
        uint256 claim;
        uint256[] gamma;
        uint256[] e; // eq(gamma)
        uint256[] pts; // OOD x (main point, aux point)
        uint256[] cs; // OOD then stir coefficients
        uint256[] xs;
        uint256 target; // target_{s+1}
    }

    function _roundBytes(uint256 s) internal view returns (uint256) {
        Geo memory g = geo(s);
        return 60 * FOLD + g.queries * (320 + 32 * g.domain);
    }

    function _round(uint256 s, uint256 t, uint256 cm, bytes calldata ctx, bytes calldata data) internal view returns (Rd memory r) {
        r.t = t;
        r.cm = cm;
        uint256 mask = _c(ctx, cm + _masksAt() + 20 * (s - 1));
        T.observeExt(t, mask);
        r.eps = T.sampleExt(t);
        uint256 target = _c(ctx, cm + _recAt(s - 1));
        r.claim = K.eadd(mask, K.emul(r.eps, target));
        r.gamma = new uint256[](FOLD);
        r.claim = _sumcheck(t, s, data, 0, r.claim, ctx, cm + RAW + 60 * FOLD + 20 * s, r.gamma);
        T.observeHash(t, _h(ctx, cm + _comAt() + 32 * s));
        Geo memory nx = geo(s + 1);
        uint256 per = nx.mainVars + nx.auxVars;
        r.pts = new uint256[](OOD * per);
        for (uint256 k; k < OOD; ++k) {
            for (uint256 i; i < per; ++i) {
                r.pts[k * per + i] = T.sampleExt(t);
            }
            T.observeExt(t, _c(ctx, cm + _oodAnsAt() + 20 * (OOD * (s - 1) + k)));
        }
        if (!T.checkWitnessCanonical(t, QUERY_POW, _f(ctx, cm + RAW + 60 * FOLD + 20 * s + 16))) revert Pow(5 * s + 4);
        Geo memory g = geo(s);
        r.e = _eq16(r.gamma);
        r.xs = new uint256[](g.queries);
        uint256[] memory vals = new uint256[](g.queries);
        bytes32 root = _h(ctx, cm + _comAt() + 32 * (s - 1));
        uint256 gen = _gen(g.domain);
        uint256 dmask = (1 << g.domain) - 1;
        uint256 perQ = 320 + 32 * g.domain;
        for (uint256 q; q < g.queries; ++q) {
            uint256 idx = T.sampleBits(t, g.domain) & dmask;
            uint256 at = 60 * FOLD + q * perQ;
            if (!ZkMerkle.verify(data, at, 80, at + 320, g.domain, idx, root)) revert Merkle(s, q);
            vals[q] = _foldLeaf(data, at, r.e);
            r.xs[q] = _bpow(gen, idx);
        }
        uint256 rho = T.sampleExt(t);
        uint256 c = rho;
        target = r.claim;
        r.cs = new uint256[](OOD + g.queries);
        for (uint256 k; k < OOD; ++k) {
            target = K.eadd(target, K.emul(c, _c(ctx, cm + _oodAnsAt() + 20 * (OOD * (s - 1) + k))));
            r.cs[k] = c;
            c = K.emul(c, rho);
        }
        for (uint256 q; q < g.queries; ++q) {
            target = K.eadd(target, K.emul(c, vals[q]));
            r.cs[OOD + q] = c;
            c = K.emul(c, rho);
        }
        r.target = target;
    }

    /// @dev Stage s's record (ZkWhirBase): target_{s+1}, eps_s, gamma_s, the OOD coefficients and points, the stirs.
    function _putRec(uint256 cur, uint256 s, Rd memory r) internal view returns (uint256) {
        cur = _put(cur, r.target);
        cur = _put(cur, r.eps);
        for (uint256 v; v < FOLD; ++v) {
            cur = _put(cur, r.gamma[v]);
        }
        Geo memory nx = geo(s + 1);
        uint256 per = nx.mainVars + nx.auxVars;
        for (uint256 k; k < OOD; ++k) {
            cur = _put(cur, r.cs[k]);
            for (uint256 i; i < per; ++i) {
                cur = _put(cur, r.pts[k * per + i]);
            }
        }
        for (uint256 q; q < r.xs.length; ++q) {
            cur = _put4(cur, r.xs[q]);
            cur = _put(cur, r.cs[OOD + q]);
        }
        return cur;
    }

    /// @dev The next stage's aux block gets the OOD and stir additions of stage s (whir/zk.rs; zkwhir.py after the queries):
    ///      cell i += c_k·eq(aux point_k, i) for every cell, cell CO + i += c_q·x_q^(seeds + main + i) for i < aux(s) and
    ///      cell CO + aux(s) + i += c_q·x_q^i for i < seeds(s).
    function _addStage(uint256[] memory a, uint256 s, Rd memory r) internal view {
        Geo memory g = geo(s);
        Geo memory nx = geo(s + 1);
        uint256 per = nx.mainVars + nx.auxVars;
        uint256 len = a.length;
        uint256[] memory pa = new uint256[](nx.auxVars);
        for (uint256 k; k < OOD; ++k) {
            for (uint256 i; i < nx.auxVars; ++i) {
                pa[i] = r.pts[k * per + nx.mainVars + i];
            }
            _addEq(a, len, pa, r.cs[k]);
        }
        for (uint256 q; q < r.xs.length; ++q) {
            uint256 x = r.xs[q];
            uint256 c = r.cs[OOD + q];
            M.axpyPow(a, CO, g.aux, c, _bpow(x, g.seeds + g.main), x);
            M.axpyPow(a, CO + g.aux, g.seeds, c, 1, x);
        }
    }

    /// @dev Σ_r eq(gamma)[r]·x^r = Π_v ((1 - gamma_v) + gamma_v·x^(2^v)) (I1; zkwhir.py `pow_fold`), x in the base field.
    function _powFold(uint256[] memory gamma, uint256 x) internal pure returns (uint256 f) {
        f = K.eadd(K.esub(1, gamma[0]), K.emulBase(gamma[0], x));
        for (uint256 v = 1; v < FOLD; ++v) {
            x = mulmod(x, x, P);
            f = K.emul(f, K.eadd(K.esub(1, gamma[v]), K.emulBase(gamma[v], x)));
        }
    }

    /// @dev fold_{gamma_{s+1}} of stage s's OOD and stir additions to A_{s+1} (zkwhir.py `fold_adds`), added to add[i], i < aux(s+1)
    ///      (before eps_{s+1}); stage s's record at ctx[rec:] (the `_putRec` layout), gamma = gamma_{s+1}, e = eq(gamma).
    ///        OOD (c, pa): entry i += c·eq_dot(gamma, pa[..4])·eq(pa[4..], i) (I2, I3), with eq_dot a product of
    ///          gamma_v·pa_v + (1 - gamma_v)(1 - pa_v) = 1 - gamma_v - pa_v + 2·gamma_v·pa_v;
    ///        stir (x, c): `_stirFold` over the runs [CO, CO + aux(s)) (powers from seeds(s) + main(s)) and [CO + aux(s),
    ///          CO + aux(s) + seeds(s)) (powers from 0).
    function _foldAdds(uint256[] memory add, bytes calldata ctx, uint256 rec, uint256 s, uint256[] memory gamma, uint256[] memory e)
        internal
        view
    {
        Geo memory g = geo(s);
        Geo memory nx = geo(s + 1);
        uint256 per = nx.mainVars + nx.auxVars;
        uint256 at = rec + 40 + 20 * FOLD;
        for (uint256 k; k < OOD; ++k) {
            _oodFold(add, ctx, at + 20 * k * (1 + per), nx, gamma);
        }
        uint256 qa = at + 20 * OOD * (1 + per);
        for (uint256 q; q < g.queries; ++q) {
            _stirFold(add, gamma, e, _c(ctx, qa + 24 * q + 4), _f(ctx, qa + 24 * q), g.aux, g.seeds + g.main, g.seeds);
        }
    }

    /// @dev One OOD sample (c, pt, pa) at ctx[o:] folded into add (I2, I3): entry i += c·eq_dot(gamma, pa[..4])·eq(pa[4..], i).
    function _oodFold(uint256[] memory add, bytes calldata ctx, uint256 o, Geo memory nx, uint256[] memory gamma) internal pure {
        uint256 pa = o + 20 * (1 + nx.mainVars);
        uint256 sc = _c(ctx, o);
        for (uint256 v; v < FOLD; ++v) {
            uint256 gv = gamma[v];
            uint256 pv = _c(ctx, pa + 20 * v);
            sc = K.emul(sc, K.eadd(K.esub(K.esub(1, gv), pv), K.emul(K.eadd(gv, gv), pv)));
        }
        uint256[] memory ph = new uint256[](nx.auxVars - FOLD);
        for (uint256 i; i < ph.length; ++i) {
            ph[i] = _c(ctx, pa + 20 * (FOLD + i));
        }
        _addEq(add, nx.aux, ph, sc);
    }

    /// @dev a[i] += c·eq(r, i) for i < n. Past FOLD variables, when cheaper, by (I3): eq(r, i) = eq(r[..4], i & 15)·eq(r[4..], i >> 4),
    ///      a table of 16 and one of c·eq(r[4..]) (ceil(n/16) entries), one product per entry; else the table c·eq(r) itself.
    function _addEq(uint256[] memory a, uint256 n, uint256[] memory r, uint256 c) internal pure {
        uint256 v = r.length;
        uint256 nh = (n + WIDTH - 1) / WIDTH;
        if (v <= FOLD || WIDTH + (1 << (v - FOLD)) + n >= 1 << v) {
            uint256[] memory t = M.eqTableFrom(r, n, c);
            for (uint256 i; i < n; ++i) {
                a[i] = K.eadd(a[i], t[i]);
            }
            return;
        }
        uint256[] memory pl = new uint256[](FOLD);
        uint256[] memory ph = new uint256[](v - FOLD);
        for (uint256 i; i < FOLD; ++i) {
            pl[i] = r[i];
        }
        for (uint256 i; i < v - FOLD; ++i) {
            ph[i] = r[FOLD + i];
        }
        uint256[] memory lo = M.eqTable(pl, WIDTH);
        uint256[] memory hi = M.eqTableFrom(ph, nh, c);
        for (uint256 i; i < n; ++i) {
            a[i] = K.eadd(a[i], K.emul(lo[i & (WIDTH - 1)], hi[i >> FOLD]));
        }
    }

    /// @dev One stir (x, c) of stage s folded into add (blocks of 16 cells of A_{s+1}): the runs v(z) = x^(start1 + z - CO) on
    ///      [CO, end1 = CO + len1) and x^(z - end1) on [end1, end2 = end1 + len2). A whole block of one run is c·x^(first)·P(x),
    ///      P(x) = `_powFold`; a block across a run end is summed term by term (`_mixed`).
    function _stirFold(
        uint256[] memory add,
        uint256[] memory gamma,
        uint256[] memory e,
        uint256 c,
        uint256 x,
        uint256 len1,
        uint256 start1,
        uint256 len2
    ) internal pure {
        uint256 cp = K.emul(c, _powFold(gamma, x));
        uint256 x16 = _bpow(x, WIDTH);
        uint256 end1 = CO + len1;
        uint256 end2 = end1 + len2;
        // the whole blocks of the first run (CO is a whole block), then the block across end1, the whole blocks of the second
        // run, and the block across end2
        uint256 n1 = len1 / WIDTH;
        uint256 blk = CO / WIDTH;
        M.axpyPow(add, blk, n1, cp, _bpow(x, start1), x16);
        blk += n1;
        if (WIDTH * blk < end1) {
            add[blk] = K.eadd(add[blk], K.emul(c, _mixed(e, x, WIDTH * blk, end1, start1, end2)));
            ++blk;
        }
        if (WIDTH * blk < end2) {
            uint256 n2 = (end2 - WIDTH * blk) / WIDTH;
            M.axpyPow(add, blk, n2, cp, _bpow(x, WIDTH * blk - end1), x16);
            blk += n2;
            if (WIDTH * blk < end2) {
                add[blk] = K.eadd(add[blk], K.emul(c, _mixed(e, x, WIDTH * blk, end1, start1, end2)));
            }
        }
    }

    /// @dev Σ_r e[r]·v(lo + r) for a block across the runs' boundary or the end: v(z) = x^(start1 + z - CO) on [CO, end1),
    ///      x^(z - end1) on [end1, end2), 0 past it (lo >= CO).
    function _mixed(uint256[] memory e, uint256 x, uint256 lo, uint256 end1, uint256 start1, uint256 end2)
        internal
        pure
        returns (uint256 acc)
    {
        uint256 p1 = lo < end1 ? _bpow(x, start1 + lo - CO) : 0;
        uint256 p2 = lo >= end1 ? _bpow(x, lo - end1) : 1;
        for (uint256 r; r < WIDTH; ++r) {
            uint256 z = lo + r;
            if (z < end1) {
                acc = K.eadd(acc, K.emulBase(e[r], p1));
                p1 = mulmod(p1, x, P);
            } else if (z < end2) {
                acc = K.eadd(acc, K.emulBase(e[r], p2));
                p2 = mulmod(p2, x, P);
            }
        }
    }

    /// @dev fold(eps·A + U, gamma) of a stage s >= 1 block: entry i = eps·Σ_r e[r]·A[16 i + r], plus the mask weights' folds on
    ///      entries 0 and 1.
    function _foldBlock(uint256[] memory a, uint256 eps, uint256[] memory e, uint256 n) internal pure returns (uint256[] memory f) {
        f = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            f[i] = K.emul(eps, M.dot(e, a, WIDTH * i, WIDTH));
        }
        (uint256 s0, uint256 s1) = _maskFold(e);
        f[0] = K.eadd(f[0], s0);
        f[1] = K.eadd(f[1], s1);
    }

    /// @dev eq_lsb(r), the first n entries.
    function _eqTable(uint256[] memory r, uint256 n) internal pure returns (uint256[] memory) {
        return M.eqTable(r, n);
    }
}
