// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkWhirRound} from "./ZkWhirRound.sol";
import {ZkCtx} from "../IZkStage.sol";
import {ZkField as K} from "../lib/ZkField.sol";
import {ZkTranscript as T} from "../lib/ZkTranscript.sol";
import {ZkSumcheck as S} from "../lib/ZkSumcheck.sol";
import {ZkPoly} from "../lib/ZkPoly.sol";
import {ZkMerkle} from "../lib/ZkMerkle.sol";

/// @title ZkWhirSeg3 (S5 segment 3)
/// @notice The final WHIR stage and the final weight (whir/zk.rs; zkwhir.py from `lst = sts[n - 1]`):
///         W7  observe mask 3, eps_3, claim = mask_3 + eps_3·target_3, the final 4-round sumcheck with its PoWs;
///         W8  observe mu* (mask 4), the gamma* grind (folding_pow[19], `final_mix_pow_bits` = min(final_pow_bits, 14), checked before gamma*
///             is drawn; e4e7f03c whir/zk.rs:1525-1534), sample gamma*, observe the final polynomial D, the final PoW;
///         W9  per final query (domain bits): the leaf (16 x 5 felts and g's 5) under round root 2, and D(x) == g + gamma*·fold(row)
///             with x = w^idx;
///         W10 the final weight (W19 of the spec): Σ over the 87 constraints of their weight on D's main part (a Lagrange
///             constraint eq(p, .), a monomial one Π (1 - r + r·x^(2^i)), each folded by the challenges it precedes and
///             evaluated on the last 5 variables), plus fold(eps_3·A3 + U_3, gamma_3)·D's aux part, == mu* + gamma*·claim.
///         Returns ZkCtx.ACCEPT. `data`: the final openings, then D. `ctx` in: segment 2's output.
contract ZkWhirSeg3 is ZkWhirRound {
    constructor(Params memory p) ZkWhirRound(p) {
        Geo memory g = geo(N - 1);
        require(g.main == 1 << (g.mainVars - FOLD));
    }

    function _perQ() internal view returns (uint256) {
        return 320 + 20 + 32 * geo(N - 1).domain;
    }

    function dataBytes() public view returns (uint256) {
        Geo memory g = geo(N - 1);
        return g.queries * _perQ() + 20 * (g.seeds + g.main + g.aux);
    }

    struct Fin {
        uint256 t;
        uint256 cm;
        uint256 claim;
        uint256 eps;
        uint256[] gamma;
        uint256[] e;
        uint256 gstar;
        uint256 dAt;
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data) external view returns (bytes memory) {
        if (segment != 3) revert BadSegment();
        if (data.length != dataBytes()) revert BadData();
        Fin memory z;
        (z.t, z.cm) = T.load(ctx);
        Geo memory g = geo(N - 1);
        uint256 a3At = z.cm + _recAt(N - 1);
        if (ctx.length != a3At + 20 * WIDTH * g.aux) revert BadCtx();
        // W7
        uint256 mask = _c(ctx, z.cm + _masksAt() + 20 * (N - 2));
        T.observeExt(z.t, mask);
        z.eps = T.sampleExt(z.t);
        z.claim = K.eadd(mask, K.emul(z.eps, _c(ctx, z.cm + _recAt(N - 2))));
        z.gamma = new uint256[](FOLD);
        z.claim = _sumcheck(z.t, N - 1, ctx, z.cm + RAW, z.claim, ctx, z.cm + RAW + 60 * FOLD + 20 * (N - 1), z.gamma);
        z.e = _eq16(z.gamma);
        // W8
        uint256 mustar = _c(ctx, z.cm + _masksAt() + 20 * (N - 1));
        T.observeExt(z.t, mustar);
        uint256 gsAt = z.cm + RAW + 60 * FOLD + 20 * (N - 1) + 4 * FOLD;
        if (!T.checkWitnessCanonical(z.t, GAMMA_STAR_POW, _f(ctx, gsAt))) revert Pow(5 * (N - 1) + FOLD);
        z.gstar = T.sampleExt(z.t);
        z.dAt = g.queries * _perQ();
        T.observeCalldata(z.t, data, z.dAt, 5 * (g.seeds + g.main + g.aux));
        if (!T.checkWitnessCanonical(z.t, FINAL_POW, _f(ctx, gsAt + 4))) revert Pow(5 * (N - 1) + FOLD + 1);
        // W9
        _terminal(z, ctx, data, g);
        // W10
        uint256 main = _mainPart(z, ctx, data, g);
        uint256[] memory a3 = new uint256[](WIDTH * g.aux);
        for (uint256 i; i < a3.length; ++i) {
            a3[i] = _c(ctx, a3At + 20 * i);
        }
        uint256[] memory fa = _foldBlock(a3, z.eps, z.e, g.aux);
        uint256 aux;
        for (uint256 j; j < g.aux; ++j) {
            aux = K.eadd(aux, K.emul(fa[j], S.ef(data, z.dAt + 20 * (g.seeds + g.main + j))));
        }
        if (K.eadd(main, aux) != K.eadd(mustar, K.emul(z.gstar, z.claim))) revert FinalWeight();
        return abi.encodePacked(ZkCtx.ACCEPT);
    }

    function _terminal(Fin memory z, bytes calldata ctx, bytes calldata data, Geo memory g) internal view {
        bytes32 root = _h(ctx, z.cm + _comAt() + 32 * (N - 2));
        uint256 gen = _gen(g.domain);
        uint256 dmask = (1 << g.domain) - 1;
        uint256 perQ = _perQ();
        uint256 nd = g.seeds + g.main + g.aux;
        for (uint256 q; q < g.queries; ++q) {
            uint256 idx = T.sampleBits(z.t, g.domain) & dmask;
            uint256 at = q * perQ;
            if (!ZkMerkle.verify(data, at, 85, at + 340, g.domain, idx, root)) revert Merkle(N - 1, q);
            uint256 x = _bpow(gen, idx);
            uint256 acc;
            for (uint256 i = nd; i != 0; --i) {
                acc = K.eadd(K.emulBase(acc, x), S.ef(data, z.dAt + 20 * (i - 1)));
            }
            if (acc != K.eadd(S.ef(data, at + 320), K.emul(z.gstar, _foldLeaf(data, at, z.e)))) revert Terminal(q);
        }
    }

    /// @dev Σ over the constraints of their weight on D's main part, the challenges r = gamma_0 || .. || gamma_3.
    function _mainPart(Fin memory z, bytes calldata ctx, bytes calldata data, Geo memory g) internal view returns (uint256 acc) {
        uint256 fl = g.mainVars - FOLD; // final_log
        uint256[] memory dm = new uint256[](g.main);
        for (uint256 i; i < g.main; ++i) {
            dm[i] = S.ef(data, z.dAt + 20 * (g.seeds + i));
        }
        uint256[] memory fr = new uint256[](FOLD * N);
        uint256[] memory eps = new uint256[](N);
        for (uint256 s; s + 1 < N; ++s) {
            uint256 at = z.cm + _recAt(s);
            eps[s] = _c(ctx, at + 20);
            for (uint256 v; v < FOLD; ++v) {
                fr[FOLD * s + v] = _c(ctx, at + 40 + 20 * v);
            }
        }
        eps[N - 1] = z.eps;
        for (uint256 v; v < FOLD; ++v) {
            fr[FOLD * (N - 1) + v] = z.gamma[v];
        }
        // the initial constraint eq(z*[..lsh], .), scaled by every eps
        {
            uint256 coef = 1;
            for (uint256 s; s < N; ++s) {
                coef = K.emul(coef, eps[s]);
            }
            uint256[] memory p = new uint256[](LSH);
            for (uint256 i; i < LSH; ++i) {
                p[i] = _c(ctx, z.cm + _spAt() + 20 * i);
            }
            acc = _lagrange(p, coef, fr, 0, LSH - fl, dm);
        }
        // the constraints of stage s (on stage s + 1), scaled by eps_t for t > s
        uint256 scale = z.eps;
        for (uint256 s = N - 1; s != 0; --s) {
            uint256 st = s - 1;
            acc = K.eadd(acc, _stageConstraints(st, scale, ctx, z.cm, fr, dm, fl));
            scale = K.emul(scale, eps[st]);
        }
    }

    function _stageConstraints(
        uint256 s,
        uint256 scale,
        bytes calldata ctx,
        uint256 cm,
        uint256[] memory fr,
        uint256[] memory dm,
        uint256 fl
    ) internal view returns (uint256 acc) {
        Geo memory g = geo(s);
        Geo memory nx = geo(s + 1);
        uint256 vars = nx.mainVars;
        uint256 k = vars - fl;
        uint256 off = LSH - vars;
        uint256 per = nx.mainVars + nx.auxVars;
        uint256 at = cm + _recAt(s) + 40 + 20 * FOLD;
        for (uint256 o; o < OOD; ++o) {
            uint256 rec = at + 20 * o * (1 + per);
            uint256[] memory p = new uint256[](vars);
            for (uint256 i; i < vars; ++i) {
                p[i] = _c(ctx, rec + 20 * (1 + i));
            }
            acc = K.eadd(acc, _lagrange(p, K.emul(scale, _c(ctx, rec)), fr, off, k, dm));
        }
        at += 20 * OOD * (1 + per);
        for (uint256 q; q < g.queries; ++q) {
            uint256 x = _f(ctx, at + 24 * q);
            uint256 c = K.emul(scale, K.emulBase(_c(ctx, at + 24 * q + 4), _bpow(x, g.seeds)));
            // Π_{i<k} (1 - r_i + r_i·x^(2^i)), then D's main part at y = x^(2^k)
            uint256 xi = x;
            for (uint256 i; i < k; ++i) {
                uint256 r = fr[off + i];
                c = K.emul(c, K.eadd(K.esub(1, r), K.emulBase(r, xi)));
                xi = mulmod(xi, xi, P);
            }
            uint256 h;
            for (uint256 j = dm.length; j != 0; --j) {
                h = K.eadd(K.emulBase(h, xi), dm[j - 1]);
            }
            acc = K.eadd(acc, K.emul(c, h));
        }
    }

    /// @dev coef·Π_{i<k} eq(p_i, r_{off+i}) · mle(D main, p[k..]).
    function _lagrange(uint256[] memory p, uint256 coef, uint256[] memory fr, uint256 off, uint256 k, uint256[] memory dm)
        internal
        pure
        returns (uint256)
    {
        for (uint256 i; i < k; ++i) {
            coef = K.emul(coef, _eq1(p[i], fr[off + i]));
        }
        uint256[] memory rest = new uint256[](p.length - k);
        for (uint256 i; i < rest.length; ++i) {
            rest[i] = p[k + i];
        }
        return K.emul(coef, ZkPoly.mle(dm, rest));
    }
}
