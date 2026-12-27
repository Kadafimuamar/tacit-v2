// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkWhirBase} from "./ZkWhirBase.sol";
import {ZkField as K} from "../lib/ZkField.sol";
import {ZkTranscript as T} from "../lib/ZkTranscript.sol";
import {ZkSumcheck as S} from "../lib/ZkSumcheck.sol";
import {ZkJagged as J} from "../lib/ZkJagged.sol";
import {ZkGkrClaims as C} from "../lib/ZkGkrClaims.sol";
import {ZkMerkle} from "../lib/ZkMerkle.sol";

/// @title ZkWhirSeg0 (S5 segment 0)
/// @notice The batch and WHIR stage 0 of `verify_zk_whir_rounds` (crates/pcs/src/whir/zk.rs:1096-1505; Python e2e/zk/zkwhir.py
///         `verify`):
///         W1  observe the sent blind evaluations; the jagged claim's value final - w·Σ_j eq(z*[lsh..], j)·sent_j (whir/zk.rs:699-706);
///         W2  the batch PoW; lambda (!= 0), mu; the batched target Σ_j lambda^j·sent_j + Σ_c mu^(c+1)·lambda^(rows-1)·value_c over
///             the 30 shard claims (S1's carry, S2's tail) and the jagged claim;
///         W3  stage 0: observe mask 0, eps_0, claim = mask_0 + eps_0·target, the 4-round sumcheck with its PoWs (`_sumcheck`);
///         W4  observe the stage-0 root, the OOD samples (main point, aux point, observe the answer), the query PoW, the query
///             indices (domain bits each);
///         W5  per query: both input leaves open under [the key's preprocessed root, the main root] (`ZkMerkle`), the batched row
///             Σ_k lambda^k·row_k folded by eq(gamma_0) is the stir value, x = w^idx;
///         W6  rho_0; target_1 = claim + Σ rho^(k+1)·ood_k + Σ rho^(ood+1+q)·stir_q.
///         `data` (packet order): stage-0 sumcheck, the OOD answers of stages 0..2, the three round roots, the stage-0 openings
///         (per query: preprocessed rows, path, main rows, path), the final sumcheck, the PoW witnesses, the batch evaluations
///         (sent, masks), the batch PoW witness. `ctx` in: S4's output. Out: see ZkWhirBase.
contract ZkWhirSeg0 is ZkWhirBase {
    constructor(Params memory p) ZkWhirBase(p) {}

    struct Lay {
        uint256 sc;
        uint256 oodAns;
        uint256 com;
        uint256 q0;
        uint256 perQ;
        uint256 fs;
        uint256 pow;
        uint256 be;
        uint256 gw;
        uint256 total;
    }

    function _lay() internal view returns (Lay memory l) {
        Geo memory g = geo(0);
        l.sc = 0;
        l.oodAns = 60 * FOLD;
        l.com = l.oodAns + 20 * OOD * (N - 1);
        l.q0 = l.com + 32 * (N - 1);
        l.perQ = 64 * (PREP_ROWS + MAIN_ROWS) + 64 * g.domain;
        l.fs = l.q0 + g.queries * l.perQ;
        l.pow = l.fs + 60 * FOLD;
        l.be = l.pow + 4 * POW_WITNESSES;
        l.gw = l.be + 20 * (PREP_ROWS + MAIN_ROWS + N + 1);
        l.total = l.gw + 4;
    }

    function dataBytes() external view returns (uint256) {
        return _lay().total;
    }

    struct St {
        uint256 t;
        uint256 head; // ctx offset of HEAD
        uint256 lambda;
        uint256 mu;
        uint256 target;
        uint256 eps;
        uint256 claim;
        uint256[] gamma;
        uint256[] coef; // lambda^k, k < rows
        uint256 rho;
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data) external view returns (bytes memory next) {
        if (segment != 0) revert BadSegment();
        Lay memory l = _lay();
        if (data.length != l.total) revert BadData();
        St memory st;
        uint256 used;
        (st.t, used) = T.load(ctx);
        st.head = used + 32;
        if (ctx.length != st.head + _headBytes() + 20) revert BadCtx();
        _batch(st, ctx, data, l);
        // W3
        Geo memory g = geo(0);
        T.observeCalldata(st.t, data, l.be + 20 * (PREP_ROWS + MAIN_ROWS), 5);
        st.eps = T.sampleExt(st.t);
        st.claim = K.eadd(S.ef(data, l.be + 20 * (PREP_ROWS + MAIN_ROWS)), K.emul(st.eps, st.target));
        st.gamma = new uint256[](FOLD);
        st.claim = _sumcheck(st.t, 0, data, l.sc, st.claim, data, l.pow, st.gamma);
        // W4
        T.observeHash(st.t, _h(data, l.com));
        Geo memory nx = geo(1);
        uint256[] memory pts = new uint256[](OOD * (nx.mainVars + nx.auxVars));
        for (uint256 k; k < OOD; ++k) {
            for (uint256 i; i < nx.mainVars + nx.auxVars; ++i) {
                pts[k * (nx.mainVars + nx.auxVars) + i] = T.sampleExt(st.t);
            }
            T.observeCalldata(st.t, data, l.oodAns + 20 * k, 5);
        }
        if (!T.checkWitnessCanonical(st.t, QUERY_POW, _f(data, l.pow + 16))) revert Pow(4);
        uint256[] memory xs = new uint256[](g.queries);
        uint256[] memory vals = _queries(st, ctx, data, l, g, xs);
        // W6
        st.rho = T.sampleExt(st.t);
        uint256 c = st.rho;
        uint256 target = st.claim;
        uint256[] memory cs = new uint256[](OOD + g.queries);
        for (uint256 k; k < OOD; ++k) {
            target = K.eadd(target, K.emul(c, S.ef(data, l.oodAns + 20 * k)));
            cs[k] = c;
            c = K.emul(c, st.rho);
        }
        for (uint256 q; q < g.queries; ++q) {
            target = K.eadd(target, K.emul(c, vals[q]));
            cs[OOD + q] = c;
            c = K.emul(c, st.rho);
        }
        return _out(st, ctx, data, l, target, pts, cs, xs);
    }

    /// @dev W1, W2: the batch, lambda, mu and the batched target.
    function _batch(St memory st, bytes calldata ctx, bytes calldata data, Lay memory l) internal view {
        uint256 rows = PREP_ROWS + MAIN_ROWS;
        T.observeCalldata(st.t, data, l.be, 5 * rows);
        uint256 tail = st.head + GKR_CARRY;
        uint256 zs = tail + 20 * (4 + L) + 20;
        uint256 w = _c(ctx, zs + 20 * D);
        uint256 fin = _c(ctx, zs + 20 * D + 20);
        // eq(z*[lsh..], j) for the blind rows j < rows
        uint256[] memory bp = new uint256[](D - LSH);
        for (uint256 i; i < D - LSH; ++i) {
            bp[i] = _c(ctx, zs + 20 * (LSH + i));
        }
        uint256[] memory eqbp = J.eqTable(bp, rows);
        uint256 es;
        for (uint256 j; j < rows; ++j) {
            es = K.eadd(es, K.emul(eqbp[j], S.ef(data, l.be + 20 * j)));
        }
        uint256 jv = K.esub(fin, K.emul(w, es));
        if (!T.checkWitnessCanonical(st.t, BATCH_POW, _f(data, l.gw))) revert Pow(type(uint256).max);
        st.lambda = T.sampleExt(st.t);
        if (st.lambda == 0) revert LambdaZero();
        st.mu = T.sampleExt(st.t);
        st.coef = new uint256[](rows);
        uint256 pw = 1;
        uint256 target;
        for (uint256 j; j < rows; ++j) {
            st.coef[j] = pw;
            target = K.eadd(target, K.emul(pw, S.ef(data, l.be + 20 * j)));
            if (j + 1 < rows) pw = K.emul(pw, st.lambda);
        }
        // pw = lambda^(rows - 1), the native `last`
        bytes memory carry = ctx[st.head:st.head + GKR_CARRY];
        C.Shape memory sh = C.Shape(GKR_I, L, GKR_BSD);
        uint256 r = GKR_I + L;
        uint256 vsum;
        uint256 pmu = st.mu;
        for (uint256 k; k < r + 4; ++k) {
            uint256 v;
            if (k < r) {
                (uint256 slot,) = C.round(sh, k);
                v = C.at(carry, slot + 3);
            } else if (k < r + 2) {
                v = _c(ctx, tail + 20 * (k - r));
            } else if (k == r + 2) {
                v = _c(ctx, tail + 60);
            } else {
                v = jv;
            }
            vsum = K.eadd(vsum, K.emul(pmu, v));
            pmu = K.emul(pmu, st.mu);
        }
        st.target = K.eadd(target, K.emul(pw, vsum));
    }

    /// @dev W5: the query indices, both input openings per query, the stir values.
    function _queries(St memory st, bytes calldata ctx, bytes calldata data, Lay memory l, Geo memory g, uint256[] memory xs)
        internal
        view
        returns (uint256[] memory vals)
    {
        uint256 rows = PREP_ROWS + MAIN_ROWS;
        // G[k][b] = lambda^k·eq(gamma_0)[b]: the batched, folded row is Σ_k Σ_b G[k][b]·row_k[b]
        uint256[] memory e = _eq16(st.gamma);
        uint256[] memory gk = new uint256[](rows * WIDTH);
        for (uint256 k; k < rows; ++k) {
            for (uint256 b; b < WIDTH; ++b) {
                gk[k * WIDTH + b] = K.emul(st.coef[k], e[b]);
            }
        }
        bytes32 mainRoot = _h(ctx, st.head - 32);
        uint256 gen = _gen(g.domain);
        vals = new uint256[](g.queries);
        uint256 mask = (1 << g.domain) - 1;
        for (uint256 q; q < g.queries; ++q) {
            uint256 idx = T.sampleBits(st.t, g.domain) & mask;
            uint256 at = l.q0 + q * l.perQ;
            uint256 n0 = WIDTH * PREP_ROWS;
            uint256 n1 = WIDTH * MAIN_ROWS;
            uint256 at1 = at + 4 * n0 + 32 * g.domain;
            if (!ZkMerkle.verify(data, at, n0, at + 4 * n0, g.domain, idx, PREP_ROOT)) revert Merkle(0, q);
            if (!ZkMerkle.verify(data, at1, n1, at1 + 4 * n1, g.domain, idx, mainRoot)) revert Merkle(0, q);
            vals[q] = _rowDot(data, at, n0, at1, n1, gk);
            xs[q] = _bpow(gen, idx);
        }
    }

    /// @dev Σ_i gk[i]·u_i over the units u of the preprocessed rows then the main rows, in integers (each product below 2^62, at
    ///      most 64 x 16 of them) and reduced once per coefficient.
    function _rowDot(bytes calldata d, uint256 at0, uint256 n0, uint256 at1, uint256 n1, uint256[] memory gk)
        internal
        pure
        returns (uint256 r)
    {
        assembly ("memory-safe") {
            let a0 := 0
            let a1 := 0
            let a2 := 0
            let a3 := 0
            let a4 := 0
            let g := add(gk, 32)
            let src := add(d.offset, at0)
            let n := n0
            for { let part := 0 } lt(part, 2) { part := add(part, 1) } {
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let u := shr(224, calldataload(add(src, mul(4, i))))
                    let w := mload(g)
                    a0 := add(a0, mul(u, and(w, 0xffffffff)))
                    a1 := add(a1, mul(u, and(shr(32, w), 0xffffffff)))
                    a2 := add(a2, mul(u, and(shr(64, w), 0xffffffff)))
                    a3 := add(a3, mul(u, and(shr(96, w), 0xffffffff)))
                    a4 := add(a4, mul(u, shr(128, w)))
                    g := add(g, 32)
                }
                src := add(d.offset, at1)
                n := n1
            }
            let p := 0x7f000001
            r := or(or(mod(a0, p), shl(32, mod(a1, p))), or(or(shl(64, mod(a2, p)), shl(96, mod(a3, p))), shl(128, mod(a4, p))))
        }
    }

    function _out(
        St memory st,
        bytes calldata ctx,
        bytes calldata data,
        Lay memory l,
        uint256 target,
        uint256[] memory pts,
        uint256[] memory cs,
        uint256[] memory xs
    ) internal view returns (bytes memory out) {
        bytes memory save = T.save(st.t);
        uint256 cur;
        (out, cur) = _alloc(save.length + _headBytes() + _commonBytes() + _recBytes(0));
        assembly ("memory-safe") {
            mcopy(cur, add(save, 32), mload(save))
        }
        cur += save.length;
        // HEAD: GKR carry, S2 tail, rho_J, z*, w (S4's final claim is spent)
        cur = _copy(cur, ctx, st.head, _headBytes());
        // COMMON
        cur = _copy(cur, data, l.fs, RAW_BYTES);
        for (uint256 s = 1; s <= N; ++s) {
            cur = _put(cur, S.ef(data, l.be + 20 * (PREP_ROWS + MAIN_ROWS + s)));
        }
        cur = _copy(cur, data, l.com, 32 * (N - 1));
        for (uint256 k = OOD; k < OOD * (N - 1); ++k) {
            cur = _put(cur, S.ef(data, l.oodAns + 20 * k));
        }
        uint256 zs = st.head + GKR_CARRY + 20 * (4 + L) + 20;
        cur = _copy(cur, ctx, zs, 20 * LSH);
        cur = _put(cur, st.lambda);
        cur = _put(cur, st.mu);
        // R0
        cur = _put(cur, target);
        cur = _put(cur, st.eps);
        for (uint256 v; v < FOLD; ++v) {
            cur = _put(cur, st.gamma[v]);
        }
        Geo memory nx = geo(1);
        uint256 per = nx.mainVars + nx.auxVars;
        for (uint256 k; k < OOD; ++k) {
            cur = _put(cur, cs[k]);
            for (uint256 i; i < per; ++i) {
                cur = _put(cur, pts[k * per + i]);
            }
        }
        for (uint256 q; q < xs.length; ++q) {
            cur = _put4(cur, xs[q]);
            cur = _put(cur, cs[OOD + q]);
        }
        _end(out, cur);
    }
}
