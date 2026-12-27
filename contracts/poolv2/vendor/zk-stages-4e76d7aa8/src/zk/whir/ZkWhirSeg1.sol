// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkWhirRound} from "./ZkWhirRound.sol";
import {ZkField as K} from "../lib/ZkField.sol";
import {ZkTranscript as T} from "../lib/ZkTranscript.sol";
import {ZkGkrClaims as C} from "../lib/ZkGkrClaims.sol";
import {ZkWhirMath as M} from "../lib/ZkWhirMath.sol";

/// @title ZkWhirSeg1 (S5 segment 1)
/// @notice WHIR stage 1 (`ZkWhirRound`) and the aux side of stages 0 and 1: the stage-2 aux block A2, in full.
///
///         The native verifier keeps `aux_real`, the 16,544-entry aux block of stage 0 (the blinds and every claim's weights,
///         whir/zk.rs:1130-1170), scales it by eps_0, adds the input mask weights, folds it by gamma_0 into stage 1's block, and so
///         on. Everything here is linear, so stage 1's folded block (70 entries) is built from the additions directly:
///           folded_1[i] = eps_1·Σ_r eq(gamma_1)[r]·A1[16 i + r] + U_1's fold (i < 2), with A1[CO + j] = folded_0[j] and
///           folded_0[j] = eps_0·Σ_r eq(gamma_0)[r]·A0[16 j + r] + U_0's fold;
///         a weight w·X^l on A0 cell c (= 160 + claim cell) lands on folded_1[CO/16 + (c >> 8)] with the factor
///         eps_0·eps_1·eq(gamma_0)[c & 15]·eq(gamma_1)[(c >> 4) & 15] (CO = 32 is a whole block), so per weight one product with
///         Q[c & 255] = Σ_l X^l·F[(c + l) & 255], F[t] = eq(gamma_0)[t & 15]·eq(gamma_1)[t >> 4] (the part past 255 on the next
///         entry). The stage-0 OOD additions fold in closed form, eq(aux point, 16 i + r) = eq(pt[..4], r)·eq(pt[4..], i), and the
///         stage-0 stir additions (powers of x) fold block by block with Σ_r eq(gamma_1)[r]·x^r. Then A2 = folded_1 at CO plus
///         stage 1's own OOD and stir additions. The Python model checks the lazy and the eager forms agree (zkwhir.py `lazy_aux`).
///
///         The claims (ZkGkrClaims, S2's tail, S4's rho_J and w) and their order are those of `verify_zk_whir_rounds`: the 27 GKR
///         round claims, the two leaf links, the zerocheck claim (`skip_mask_claim_weights`, zk_mask.rs:392-418), then the jagged
///         claim (`jagged_claim_weights`, whir/zk.rs:699-706); claim c is scaled by mu^(c+1), the blinds by lambda^j / lambda^(rows-1).
///         `data`: stage 1's sumcheck and openings. `ctx` in: segment 0's output. Out: COMMON || R0 || R1 || A2.
contract ZkWhirSeg1 is ZkWhirRound {
    // the mask constants (SKIP_MASK_DEGREE .. GKR_MASK_DEGREE, ZC_OFFSET) are ZkWhirBase's

    error ClaimCell(uint256 o);

    constructor(Params memory p) ZkWhirRound(p) {
        Geo memory g0 = geo(0);
        Geo memory g1 = geo(1);
        // the closed forms below: A0 cells c >> 8 stay inside stage 1's block, the input masks fill one block, A1 is whole blocks
        require(CO % WIDTH == 0 && INPUT_MASK_ROWS <= WIDTH && g1.aux * WIDTH <= 1 << g1.auxVars);
        require(CO / WIDTH + (g0.aux * WIDTH + 255) / 256 <= g1.aux && g1.auxVars >= FOLD);
    }

    function dataBytes() external view returns (uint256) {
        return _roundBytes(1);
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data) external view returns (bytes memory next) {
        if (segment != 1) revert BadSegment();
        if (data.length != _roundBytes(1)) revert BadData();
        (uint256 t, uint256 used) = T.load(ctx);
        uint256 cm = used + _headBytes();
        if (ctx.length != cm + _commonBytes() + _recBytes(0)) revert BadCtx();
        Rd memory r = _round(1, t, cm, ctx, data);
        uint256[] memory f1 = _folded1(ctx, used, cm, r);
        bytes memory save = T.save(t);
        uint256 cur;
        (next, cur) = _alloc(save.length + _commonBytes() + _recBytes(0) + _recBytes(1) + 20 * f1.length);
        assembly ("memory-safe") {
            mcopy(cur, add(save, 32), mload(save))
        }
        cur += save.length;
        cur = _copy(cur, ctx, cm, _commonBytes() + _recBytes(0));
        cur = _putRec(cur, 1, r);
        for (uint256 i; i < f1.length; ++i) {
            cur = _put(cur, f1[i]);
        }
        _end(next, cur);
    }

    struct Acc {
        uint256[] q; // Q[t], t < 256
        uint256[] qh; // the part past 255, t >= 252
        uint256[] acc; // one claim's sums per 256-cell block
        uint256[] tot; // Σ over claims of mu^(c+1)·acc
        uint256 touched;
    }

    /// @dev Stage 1's folded aux block (aux(1) entries).
    function _folded1(bytes calldata ctx, uint256 hd, uint256 cm, Rd memory r) internal view returns (uint256[] memory f) {
        uint256 r0 = cm + _recAt(0);
        uint256 eps0 = _c(ctx, r0 + 20);
        uint256[] memory g0 = new uint256[](FOLD);
        for (uint256 v; v < FOLD; ++v) {
            g0[v] = _c(ctx, r0 + 40 + 20 * v);
        }
        uint256[] memory e0 = _eq16(g0);
        uint256[] memory e1 = r.e;
        Geo memory s1 = geo(1);
        f = new uint256[](s1.aux);
        // the claims and the blinds, then eps_0·eps_1
        {
            Acc memory a = _tables(e0, e1);
            uint256 blocks = (geo(0).aux * WIDTH + 255) / 256;
            a.acc = new uint256[](blocks + 1);
            a.tot = new uint256[](blocks + 1);
            _claims(a, ctx, hd, cm);
            uint256 ee = K.emul(eps0, r.eps);
            for (uint256 b; b < blocks + 1; ++b) {
                if (CO / WIDTH + b < f.length) f[CO / WIDTH + b] = K.emul(ee, a.tot[b]);
                else require(a.tot[b] == 0);
            }
        }
        // U_0: folded_0[5e + u] = S_e·X^u, on A1 cells CO + 5e + u
        {
            (uint256 s0, uint256 s1v) = _maskFold(e0);
            uint256 u0;
            uint256 xs0 = s0;
            uint256 xs1 = s1v;
            for (uint256 u; u < EF_DIM; ++u) {
                u0 = K.eadd(u0, K.emul(e1[u], xs0));
                u0 = K.eadd(u0, K.emul(e1[EF_DIM + u], xs1));
                xs0 = _xmul(xs0);
                xs1 = _xmul(xs1);
            }
            f[CO / WIDTH] = K.eadd(f[CO / WIDTH], K.emul(r.eps, u0));
        }
        // the stage-0 OOD and stir additions to A1, folded by gamma_1, times eps_1
        {
            uint256[] memory add = new uint256[](s1.aux);
            _foldAdds(add, ctx, r0, 0, r.gamma, e1);
            for (uint256 i; i < s1.aux; ++i) {
                f[i] = K.eadd(f[i], K.emul(r.eps, add[i]));
            }
        }
        // U_1
        (uint256 m0, uint256 m1) = _maskFold(e1);
        f[0] = K.eadd(f[0], m0);
        f[1] = K.eadd(f[1], m1);
    }

    /// @dev Q[t] = Σ_{l<5, t+l<256} X^l·F[t + l] and the part past 255, F[t] = e0[t & 15]·e1[t >> 4]: with
    ///      R0[r] = Σ_{l: r+l<16} X^l·e0[r + l] and R1[r] = Σ_{l: r+l>=16} X^l·e0[r + l - 16], Q[t] = e1[t >> 4]·R0[t & 15] +
    ///      e1[(t >> 4) + 1]·R1[t & 15] (the second term on the next block's entry for t >> 4 = 15).
    function _tables(uint256[] memory e0, uint256[] memory e1) internal pure returns (Acc memory a) {
        uint256[] memory r0 = new uint256[](WIDTH);
        uint256[] memory r1 = new uint256[](WIDTH);
        for (uint256 r; r < WIDTH; ++r) {
            uint256 lo;
            uint256 hi;
            for (uint256 l = EF_DIM; l != 0; --l) {
                uint256 idx = r + l - 1;
                lo = _xmul(lo);
                hi = _xmul(hi);
                if (idx < WIDTH) lo = K.eadd(lo, e0[idx]);
                else hi = K.eadd(hi, e0[idx - WIDTH]);
            }
            r0[r] = lo;
            r1[r] = hi;
        }
        a.q = new uint256[](256);
        a.qh = new uint256[](EF_DIM - 1);
        for (uint256 t; t < 256; ++t) {
            uint256 h = t >> 4;
            uint256 r = t & 15;
            uint256 v = K.emul(e1[h], r0[r]);
            if (r > WIDTH - EF_DIM) {
                uint256 nx = K.emul(e1[(h + 1) & 15], r1[r]);
                if (h + 1 < WIDTH) v = K.eadd(v, nx);
                else a.qh[t - (256 - (EF_DIM - 1))] = nx;
            }
            a.q[t] = v;
        }
    }

    /// @dev One weight w·X^l on claim cells o + l (l < 5).
    function _w(Acc memory a, uint256 o, uint256 w) internal view {
        if (o + EF_DIM > REGION) revert ClaimCell(o);
        uint256 c = INPUT_MASK_ROWS * WIDTH + o;
        uint256 b = c >> 8;
        uint256 t = c & 255;
        a.acc[b] = K.eadd(a.acc[b], K.emul(w, a.q[t]));
        a.touched |= 1 << b;
        if (t >= 256 - (EF_DIM - 1)) {
            a.acc[b + 1] = K.eadd(a.acc[b + 1], K.emul(w, a.qh[t - (256 - (EF_DIM - 1))]));
            a.touched |= 1 << (b + 1);
        }
    }

    function _flush(Acc memory a, uint256 scale) internal pure {
        uint256 m = a.touched;
        for (uint256 b; m != 0; ++b) {
            if (m & 1 == 1) {
                a.tot[b] = K.eadd(a.tot[b], K.emul(scale, a.acc[b]));
                a.acc[b] = 0;
            }
            m >>= 1;
        }
        a.touched = 0;
    }

    /// @dev Every claim's weights and the blinds, into a.tot (before eps_0·eps_1).
    function _claims(Acc memory a, bytes calldata ctx, uint256 hd, uint256 cm) internal view {
        uint256 lambda = _c(ctx, cm + _lmAt());
        uint256 mu = _c(ctx, cm + _lmAt() + 20);
        uint256 tail = hd + GKR_CARRY;
        uint256 zs = tail + 20 * (4 + L) + 20;
        uint256 rows = PREP_ROWS + MAIN_ROWS;
        // the blinds of the batch: lambda^j / lambda^(rows - 1) on blind cell j
        {
            uint256 last = K.epow(lambda, rows - 1);
            uint256 pw = K.einv(last);
            for (uint256 j; j < rows; ++j) {
                _w(a, BLIND_OFFSET + EF_DIM * j, pw);
                pw = K.emul(pw, lambda);
            }
            _flush(a, 1);
        }
        uint256 pmu = _gkrClaims(a, ctx, hd, mu);
        // the zerocheck claim: skip_mask_claim_weights(0, ZC_OFFSET, r0, z_hi, rho) with S2's rho, r0 = z[L-1], z_hi = z[..L-4]
        {
            uint256 r0 = _c(ctx, tail + 20 * (4 + L - 1));
            uint256 pw = 1;
            for (uint256 j = 1; j <= SKIP_MASK_DEGREE; ++j) {
                pw = K.emul(pw, r0);
                _w(a, EF_DIM * (j - 1), j % SKIP_SIZE == 0 ? K.esub(pw, 1) : pw);
            }
            _opening(a, ZC_OFFSET, ZEROCHECK_MASK_DEGREE, ctx, tail + 80, L - SKIP_BITS);
            _flush(a, K.emul(pmu, _c(ctx, tail + 40)));
            pmu = K.emul(pmu, mu);
        }
        // the jagged claim: rho_J·opening_weights(2, z*) at the jagged offset, -w·eq(z*[lsh..], j) on blind j
        {
            _opening(a, JAGGED_OFFSET, JAGGED_MASK_DEGREE, ctx, zs, D);
            _flush(a, K.emul(pmu, _c(ctx, zs - 20)));
            uint256 w = _c(ctx, zs + 20 * D);
            uint256[] memory bp = new uint256[](D - LSH);
            for (uint256 i; i < D - LSH; ++i) {
                bp[i] = _c(ctx, zs + 20 * (LSH + i));
            }
            uint256[] memory eqbp = _eqTable(bp, rows);
            for (uint256 j; j < rows; ++j) {
                _w(a, BLIND_OFFSET + EF_DIM * j, K.esub(0, K.emul(w, eqbp[j])));
            }
            _flush(a, pmu);
        }
    }

    /// @dev The 29 GKR claims (ZkGkrClaims): claim k's offset weights scaled by mu^(k+1), then for a round its Libra mask
    ///      (`_gkrMask`), walking the rounds with ZkGkrClaims.next. Returns mu^(R+3), the next claim's scale.
    function _gkrClaims(Acc memory a, bytes calldata ctx, uint256 hd, uint256 mu) internal view returns (uint256 pmu) {
        bytes memory carry = ctx[hd:hd + GKR_CARRY];
        C.Shape memory sh = C.Shape(GKR_I, L, GKR_BSD);
        uint256 r = GKR_I + L;
        C.Off memory out;
        pmu = mu;
        // (slot, cell) round k's, (ps, pc) round k - 1's
        (uint256 slot, uint256 cell) = C.round(sh, 0);
        uint256 ps;
        uint256 pc;
        for (uint256 k; k < r + 2; ++k) {
            C.offsetsInto(sh, carry, k, slot, ps, pc, out);
            for (uint256 i; i < out.n; ++i) {
                _w(a, out.o[i], out.w[i]);
            }
            _flush(a, pmu);
            if (k < r) {
                _gkrMask(a, sh, carry, k, slot, cell, pmu);
                (ps, pc) = (slot, cell);
                (slot, cell) = C.next(sh, k, slot, cell);
            }
            pmu = K.emul(pmu, mu);
        }
    }

    /// @dev GKR round k's Libra mask rho·(r'_i^j - 1/2) at cell sumcheck + DIM·(GKR_MASK_DEGREE·i + j - 1), scaled by
    ///      mu^(k+1)·rho (claim k's offset weights, ZkGkrClaims.offsetsInto, go first, scaled by mu^(k+1)).
    function _gkrMask(Acc memory a, C.Shape memory sh, bytes memory carry, uint256 k, uint256 slot, uint256 cell, uint256 pmu)
        internal
        view
    {
        uint256 m = C.vars(sh, k);
        uint256 st = EF_DIM * GKR_MASK_DEGREE;
        if (cell + st * m > REGION) revert ClaimCell(cell + st * (m - 1));
        uint256 base = INPUT_MASK_ROWS * WIDTH + cell;
        uint256 i;
        while (i < m) {
            uint256 c0 = base + st * i;
            uint256 b = c0 >> 8;
            if ((c0 + st - 1) >> 8 != b) {
                // a variable across a block end: weight by weight
                _maskVar(a, cell + st * i, GKR_MASK_DEGREE, C.at(carry, slot + 4 + i));
                ++i;
                continue;
            }
            // variables i..j-1 inside block b: one pass (ZkWhirMath.maskRun = their maskHorner sum)
            uint256 j = i + 1;
            while (j < m && (base + st * j + st - 1) >> 8 == b) {
                ++j;
            }
            a.acc[b] = K.eadd(a.acc[b], M.maskRun(a.q, c0 & 255, j - i, GKR_MASK_DEGREE, carry, slot + 4 + i));
            a.touched |= 1 << b;
            i = j;
        }
        _flush(a, K.emul(pmu, C.at(carry, slot + 1)));
    }

    /// @dev opening_weights(degree, point) at `offset` (zk_mask.rs:300-330), unscaled: point i, power j (1..degree) on cell
    ///      offset + DIM·(degree·i + j - 1), weight x_i^j - 1/2 (the native code skips zero weights; they add nothing here).
    function _opening(Acc memory a, uint256 offset, uint256 degree, bytes calldata ctx, uint256 at, uint256 n) internal view {
        for (uint256 i; i < n; ++i) {
            _maskVar(a, offset + EF_DIM * degree * i, degree, _c(ctx, at + 20 * i));
        }
    }

    /// @dev Weights x^j - 1/2 on cells cell0 + DIM·(j - 1), j = 1..degree. In one 256-cell block (no weight across its end) the
    ///      sum is Σ_j x^j·Q_j - 1/2·Σ_j Q_j, Horner in x; otherwise weight by weight.
    function _maskVar(Acc memory a, uint256 cell0, uint256 degree, uint256 x) internal view {
        uint256 c0 = INPUT_MASK_ROWS * WIDTH + cell0;
        uint256 last = c0 + EF_DIM * degree - 1;
        if (c0 >> 8 == last >> 8) {
            if (cell0 + EF_DIM * degree > REGION) revert ClaimCell(cell0);
            uint256 b = c0 >> 8;
            a.acc[b] = K.eadd(a.acc[b], M.maskHorner(a.q, c0 & 255, degree, x));
            a.touched |= 1 << b;
        } else {
            uint256 pw = 1;
            for (uint256 j = 1; j <= degree; ++j) {
                pw = K.emul(pw, x);
                _w(a, cell0 + EF_DIM * (j - 1), K.esub(pw, HALF));
            }
        }
    }
}
