// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IZkStage} from "./IZkStage.sol";
import {ZkField as K} from "./lib/ZkField.sol";
import {ZkTranscript as T} from "./lib/ZkTranscript.sol";
import {ZkSumcheck as S} from "./lib/ZkSumcheck.sol";
import {ZkJagged as J} from "./lib/ZkJagged.sol";

/// @title ZkJaggedEvalStage (slot S4)
/// @notice `verify_jagged_evaluation_full` of the c7e7058 zk shrink verifier (crates/pcs/src/jagged_eval_sumcheck.rs:881-944):
///         T4 observe claimed_sum; T5 / C28 per round p(0) + p(1) == claim, observe the 3 coefficients, sample alpha,
///         claim = p(alpha), point[n-1-round] = alpha; C29 point_and_eval == (point, claim); C30 the closing identity
///         BP.eval(point[..half], point[half..]) · Σ_k eq(z_col, k)·eq(bits(offsets[k]), point[..half])·eq(bits(offsets[k+1]),
///         point[half..]) == claim, with BP = BranchingProgram::new(z_row, rev(z*)). Spec: docs/zk-stages-spec/opening.md 4.3, 4.4.
///
///         One difference from the native code, on purpose: the native reduction computes w(z*) = full_jagged_evaluation(offsets,
///         z_row, z_col, rev(z*)) directly (jagged_sumcheck.rs:340-346, a branching program per column, ~10^5 extension products,
///         out of reach in gas) and C27 then requires claimed_sum == w(z*). Here w(z*) is *defined* as the claimed sum, and the
///         sumcheck with its closing identity proves it: the sum the sumcheck runs over is exactly Σ_k eq(z_col, k)·
///         BP.eval_at_offsets(offsets[k], offsets[k+1]) = full_jagged_evaluation (the multilinear BP agrees with eval_at_offsets on
///         bits; jagged_branching_program.rs:379-397), and every round polynomial is quadratic, so a claimed sum other than w(z*)
///         passes with probability at most 2·n / |EF| (n = 2·half = 50 rounds, |EF| = p^5): about 2^-148. The accept sets of this
///         and the native verifier differ only there. The differential test checks claimed_sum == the native w(z*) on the real
///         proof.
///
///         `data`: the jagged-eval proof (2·half polynomials of 3 coefficients, claimed_sum, point (2·half), eval). The offsets are
///         shape: the constructor takes the column groups (row count, column count) of the packing (e2e/zk/zkjagged.py, which
///         checks them against the bundle's offsets, C14, C26) and the offsets are their prefix sums.
///
///         `ctx` in: S3's output. Out: the transcript, the main commitment root, the GKR carry and S2 tail as they came, rho_J,
///         z* (D), w(z*) and the reduction's final claim.
contract ZkJaggedEvalStage is IZkStage {
    uint256 public immutable L;
    uint256 public immutable GKR_CARRY;
    uint256 public immutable COLUMNS;
    uint256 public immutable COL_VARS;
    uint256 public immutable D;
    bytes32 internal immutable SHAPE;
    uint256 public immutable HALF_BITS;
    /// @dev every offset (at most the total) is below 2^OFFSET_BITS
    uint256 public immutable OFFSET_BITS;
    uint256[] internal groups; // row count << 32 | column count

    error BadSegment();
    error BadData();
    error Closing();

    constructor(uint256 maxLogRows, uint256 gkrCarry, uint256[2][] memory colGroups, uint256 colVars, uint256 logDense) {
        uint256 cols;
        uint256 total;
        SHAPE = keccak256(abi.encode(bytes32("zk-shape-s4"), maxLogRows, gkrCarry, keccak256(abi.encode(colGroups)), colVars, logDense));
        for (uint256 g; g < colGroups.length; ++g) {
            uint256 h = colGroups[g][0];
            uint256 w = colGroups[g][1];
            require(w != 0 && h < 1 << 32 && w < 1 << 32);
            groups.push((h << 32) | w);
            cols += w;
            total += h * w;
        }
        require(cols >= 1 && cols <= 1 << colVars && (colVars == 0 || cols > 1 << (colVars - 1)));
        // half = (last <= 1 ? 0 : log2(np2(last - 1))) + 1 (prefix_sum_bits, e4e7f03c jagged_eval_sumcheck.rs:858-863): log2(np2(m)) is
        // the bit length of m - 1, so the loop counts the bits of last - 2 (at last = 2^k + 1 that is k bits, one fewer than last - 1 has)
        uint256 hb = 1;
        if (total > 1) {
            uint256 x = total - 2;
            while (x != 0) {
                ++hb;
                x >>= 1;
            }
        }
        // every offset (at most the total) fits half bits, as bits_big_endian keeps only those
        require(total < 1 << hb && hb >= 5 && logDense <= 32);
        L = maxLogRows;
        GKR_CARRY = gkrCarry;
        COLUMNS = cols;
        COL_VARS = colVars;
        D = logDense;
        HALF_BITS = hb;
        uint256 ob;
        while (total >> ob != 0) {
            ++ob;
        }
        require(ob <= hb);
        OFFSET_BITS = ob;
    }

    function dataBytes(uint256) public view returns (uint256) {
        return 20 * (2 * HALF_BITS * 3 + 1 + 2 * HALF_BITS + 1);
    }

    /// @notice The packing's offsets (prefix sums of the column heights), for the generator's and the tests' comparison.
    function offsets() public view returns (uint256[] memory o) {
        o = new uint256[](COLUMNS + 1);
        uint256 k;
        uint256 acc;
        for (uint256 g; g < groups.length; ++g) {
            uint256 h = groups[g] >> 32;
            uint256 w = groups[g] & 0xffffffff;
            for (uint256 j; j < w; ++j) {
                o[k++] = acc;
                acc += h;
            }
        }
        o[k] = acc;
    }

    struct In {
        uint256 head; // bytes before z_col: transcript, root, GKR carry, S2 tail
        uint256[] zRow;
        uint256[] zCol;
        uint256[] zStar;
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data)
        external
        view
        returns (bytes memory next)
    {
        if (segment != 0) revert BadSegment();
        if (data.length != dataBytes(0)) revert BadData();
        (uint256 t, uint256 used) = T.load(ctx);
        In memory a;
        a.head = used + 32 + GKR_CARRY + 20 * (4 + L);
        if (ctx.length != a.head + 20 * (COL_VARS + 2 + D)) revert BadSegment();
        a.zRow = _efs(ctx, a.head - 20 * L, L);
        a.zCol = _efs(ctx, a.head, COL_VARS);
        a.zStar = _efs(ctx, a.head + 20 * (COL_VARS + 1), D);
        uint256 n = 2 * HALF_BITS;
        // T4, T5, C28, C29
        uint256 claimed = S.ef(data, 60 * n);
        T.observeExt(t, claimed);
        (uint256[] memory point, uint256 value,) = S.verify(t, data, 0, n, 2, claimed);
        // C30
        if (K.emul(_bp(a, point), _eqSum(a.zCol, point)) != value) revert Closing();
        bytes memory w = new bytes(20);
        assembly ("memory-safe") {
            mstore(add(w, 32), shl(96, claimed))
        }
        return bytes.concat(
            T.save(t),
            ctx[used:a.head],
            ctx[a.head + 20 * COL_VARS:a.head + 20 * (COL_VARS + 1 + D)],
            w,
            ctx[a.head + 20 * (COL_VARS + 1 + D):]
        );
    }

    function _bp(In memory a, uint256[] memory point) internal view returns (uint256) {
        uint256 h = HALF_BITS;
        uint256[] memory lo = new uint256[](h);
        uint256[] memory hi = new uint256[](h);
        for (uint256 i; i < h; ++i) {
            lo[i] = point[i];
            hi[i] = point[h + i];
        }
        uint256[] memory zIndex = new uint256[](D);
        for (uint256 i; i < D; ++i) {
            zIndex[i] = a.zStar[D - 1 - i];
        }
        return J.bpEval(a.zRow, zIndex, lo, hi);
    }

    /// @dev Σ_{k<C} eq(z_col, k) · Π_i e(bitBE_i(offsets[k]), point[i]) · Π_i e(bitBE_i(offsets[k+1]), point[half + i]).
    function _eqSum(uint256[] memory zCol, uint256[] memory point) internal view returns (uint256) {
        uint256 h = HALF_BITS;
        uint256[] memory lo = new uint256[](h);
        uint256[] memory hi = new uint256[](h);
        for (uint256 i; i < h; ++i) {
            lo[i] = point[i];
            hi[i] = point[h + i];
        }
        return J.offsetEqSum(zCol, lo, hi, OFFSET_BITS, groups);
    }

    function _efs(bytes calldata b, uint256 at, uint256 n) internal pure returns (uint256[] memory v) {
        v = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            uint256 e;
            assembly ("memory-safe") {
                e := shr(96, calldataload(add(b.offset, add(at, mul(20, i)))))
            }
            v[i] = e;
        }
    }

    /// @inheritdoc IZkStage
    function shape() external view returns (bytes32) {
        return SHAPE;
    }
}
