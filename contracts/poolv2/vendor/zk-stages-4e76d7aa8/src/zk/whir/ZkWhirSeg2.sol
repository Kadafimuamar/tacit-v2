// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkWhirRound} from "./ZkWhirRound.sol";
import {ZkTranscript as T} from "../lib/ZkTranscript.sol";
import {ZkField as K} from "../lib/ZkField.sol";
import {ZkWhirMath as M} from "../lib/ZkWhirMath.sol";

/// @title ZkWhirSeg2 (S5 segment 2)
/// @notice WHIR stage 2 (`ZkWhirRound`) and the aux side of stages 1 and 2. Segment 1 hands on folded_1 (stage 1's folded block,
///         aux(1) entries) and stage 1's record, not A2: by linearity of the fold (I4, zkwhir.py `deferred_fold`)
///           folded_2 = eps_2·(fold(A'_2) + fold(adds_1)) + U_2's fold, A'_2 = folded_1 at CO,
///         fold(adds_1) the stage-1 OOD and stir additions folded in closed form (`_foldAdds`). Then A3 = folded_2 at CO plus stage
///         2's own OOD and stir additions (`_addStage`). `data`: stage 2's sumcheck and openings. `ctx` in: segment 1's output
///         (COMMON || R0 || R1 || folded_1). Out: COMMON || R0 || R1 || R2 || A3.
contract ZkWhirSeg2 is ZkWhirRound {
    constructor(Params memory p) ZkWhirRound(p) {
        // A'_2 starts on a whole block, and the stage-1 runs end inside A2
        Geo memory g1 = geo(1);
        require(CO % WIDTH == 0 && CO + g1.aux + g1.seeds <= WIDTH * geo(2).aux && geo(2).auxVars >= FOLD);
    }

    function dataBytes() external view returns (uint256) {
        return _roundBytes(2);
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data) external view returns (bytes memory next) {
        if (segment != 2) revert BadSegment();
        if (data.length != _roundBytes(2)) revert BadData();
        (uint256 t, uint256 cm) = T.load(ctx);
        Geo memory g1 = geo(1);
        Geo memory g2 = geo(2);
        uint256 a2At = cm + _recAt(2);
        if (ctx.length != a2At + 20 * g1.aux) revert BadCtx();
        Rd memory r = _round(2, t, cm, ctx, data);
        uint256[] memory f1 = new uint256[](g1.aux);
        for (uint256 i; i < g1.aux; ++i) {
            f1[i] = _c(ctx, a2At + 20 * i);
        }
        uint256[] memory f2 = new uint256[](g2.aux);
        _foldAdds(f2, ctx, cm + _recAt(1), 1, r.gamma, r.e);
        // entry i = eps_2·(Σ_r e[r]·A'_2[16 i + r] + fold(adds_1)[i]); A'_2 is folded_1 on [CO, CO + aux(1)), CO a whole block
        for (uint256 i; i < g2.aux; ++i) {
            uint256 lo = WIDTH * i;
            uint256 v = f2[i];
            if (lo >= CO && lo < CO + g1.aux) {
                uint256 n = CO + g1.aux - lo;
                v = K.eadd(v, M.dot(r.e, f1, lo - CO, n < WIDTH ? n : WIDTH));
            }
            f2[i] = K.emul(r.eps, v);
        }
        {
            (uint256 m0, uint256 m1) = _maskFold(r.e);
            f2[0] = K.eadd(f2[0], m0);
            f2[1] = K.eadd(f2[1], m1);
        }
        uint256[] memory a3 = new uint256[](WIDTH * geo(3).aux);
        for (uint256 i; i < f2.length; ++i) {
            a3[CO + i] = f2[i];
        }
        _addStage(a3, 2, r);
        bytes memory save = T.save(t);
        uint256 cur;
        (next, cur) = _alloc(save.length + (a2At - cm) + _recBytes(2) + 20 * a3.length);
        assembly ("memory-safe") {
            mcopy(cur, add(save, 32), mload(save))
        }
        cur += save.length;
        cur = _copy(cur, ctx, cm, a2At - cm);
        cur = _putRec(cur, 2, r);
        for (uint256 i; i < a3.length; ++i) {
            cur = _put(cur, a3[i]);
        }
        _end(next, cur);
    }
}
