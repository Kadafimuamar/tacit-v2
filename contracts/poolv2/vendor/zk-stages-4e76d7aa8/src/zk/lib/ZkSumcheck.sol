// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkField as K} from "./ZkField.sol";
import {ZkTranscript as T} from "./ZkTranscript.sol";

/// @notice Packet reading and `verify_sumcheck_host` (crates/pcs/src/shard_level/verifier.rs:1849-1943) of the c7e7058 fork.
///
///         Packet encoding (e2e/zk/zkpacket.py): a field is 4 bytes big-endian canonical, an extension element its five
///         coefficients in basis order (20 bytes). A `PartialSumcheckProof` is, in file order (e2e/zk/zkwire.py `partial`):
///         `univariate_polys` (m polynomials of d + 1 coefficients, low degree first), `claimed_sum`, `point_and_eval.0` (m),
///         `point_and_eval.1`; the lengths are shape (fixed by the plan), so only the elements are in the packet.
///
///         The checks, in the native order: claimed_sum is the caller's expected value (each caller compares it with its own
///         claim before the call, e.g. row_gkr/zk.rs:719-721); p_0(0) + p_0(1) = claimed_sum (:1886-1892); observe p_0; for each
///         later p_i: sample a, p_{i-1}(a) = p_i(0) + p_i(1) (:1913-1919), observe p_i; sample the last a; the point equals the
///         challenges newest first (:1931-1935); the final value is p_{m-1}(a_last) (:1937-1941). The coefficient-count checks
///         (:1861-1911) are the shape's.
library ZkSumcheck {
    error SumcheckClaim();
    error SumcheckRound(uint256 i);
    error SumcheckPoint(uint256 i);
    error SumcheckEval();

    function ef(bytes calldata d, uint256 at) internal pure returns (uint256 e) {
        assembly ("memory-safe") {
            let p := add(d.offset, at)
            let w := calldataload(p)
            e := or(
                or(shr(224, w), shl(32, and(shr(192, w), 0xffffffff))),
                or(or(shl(64, and(shr(160, w), 0xffffffff)), shl(96, and(shr(128, w), 0xffffffff))), shl(128, and(shr(96, w), 0xffffffff)))
            )
        }
    }

    function f(bytes calldata d, uint256 at) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := shr(224, calldataload(add(d.offset, at)))
        }
    }

    /// @dev p(x) for the polynomial whose `n` coefficients start at `at`.
    function evalAt(bytes calldata d, uint256 at, uint256 n, uint256 x) internal pure returns (uint256 acc) {
        for (uint256 j = n; j != 0; --j) {
            acc = K.eadd(K.emul(acc, x), ef(d, at + 20 * (j - 1)));
        }
    }

    function sumZeroOne(bytes calldata d, uint256 at, uint256 n) internal pure returns (uint256 s) {
        s = ef(d, at);
        for (uint256 j; j < n; ++j) {
            s = K.eadd(s, ef(d, at + 20 * j));
        }
    }

    /// @notice Verify the sumcheck proof at `at` (m rounds, degree `deg`) against `claim`, observing into `t`.
    /// @return point the reduced point (newest challenge first, the native `point_and_eval.0`)
    /// @return value the final evaluation
    /// @return next the offset just past the proof
    function verify(uint256 t, bytes calldata d, uint256 at, uint256 m, uint256 deg, uint256 claim)
        internal
        pure
        returns (uint256[] memory point, uint256 value, uint256 next)
    {
        uint256 n = deg + 1;
        uint256 polys = at;
        uint256 claimed = ef(d, polys + 20 * n * m);
        if (claimed != claim) revert SumcheckClaim();
        if (sumZeroOne(d, polys, n) != claimed) revert SumcheckRound(0);
        _observe(t, d, polys, n);
        point = new uint256[](m);
        for (uint256 i = 1; i < m; ++i) {
            uint256 a = T.sampleExt(t);
            point[m - i] = a;
            uint256 prev = evalAt(d, polys + 20 * n * (i - 1), n, a);
            if (prev != sumZeroOne(d, polys + 20 * n * i, n)) revert SumcheckRound(i);
            _observe(t, d, polys + 20 * n * i, n);
        }
        uint256 last = T.sampleExt(t);
        point[0] = last;
        uint256 pa = polys + 20 * n * m + 20;
        for (uint256 i; i < m; ++i) {
            if (ef(d, pa + 20 * i) != point[i]) revert SumcheckPoint(i);
        }
        value = evalAt(d, polys + 20 * n * (m - 1), n, last);
        if (ef(d, pa + 20 * m) != value) revert SumcheckEval();
        next = pa + 20 * m + 20;
    }

    function _observe(uint256 t, bytes calldata d, uint256 at, uint256 n) private pure {
        T.observeCalldata(t, d, at, 5 * n);
    }
}
