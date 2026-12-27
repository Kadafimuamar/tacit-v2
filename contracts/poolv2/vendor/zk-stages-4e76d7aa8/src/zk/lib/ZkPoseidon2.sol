// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkPoseidon2Rc} from "./ZkPoseidon2Rc.sol";

/// @notice The KoalaBear width-16 Poseidon2 permutation of the c7e7058 fork (`zkm_primitives::poseidon2_init`,
///         crates/primitives/src/lib.rs:96-110): 8 full rounds (POSEIDON2_ROUNDS_F, lib.rs:22) and 30 partial rounds
///         (POSEIDON2_ROUNDS_P, lib.rs:33), constants RC_16_38_U32 (lib.rs:49-88: rows 0..4 initial full, rows 4..34 partial with
///         element 0, rows 34..38 terminal full), S-box x^3, Plonky3 5ccd557's layers:
///
///         * initial: the external linear layer, then each initial row: add constants, S-box every element, external layer
///           (poseidon2/src/external.rs:288-336);
///         * partial round: s0 += c, s0 = s0^3, then s_i = sum + V_i s_i with sum over the whole state (monty-31/src/poseidon2.rs:
///           76-85), V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/8, 1/2^24, -1/2^8, -1/8, -1/16, -1/2^24]
///           (koala-bear/src/poseidon2.rs:410-431);
///         * external layer (external.rs:113-153): M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] on each 4 chunk
///           (external.rs:54-74), then s_i += sum_j s_{4j + (i mod 4)}.
///
///         The constants live in the generated `ZkPoseidon2Rc` (e2e/zk/zkconsts.py from the fork's own table) and the
///         known-answer tests (`test/zk/ZkPoseidon2.t.sol`) compare against the fork's permutation and sponge.
///
///         The sponge is `PaddingFreeSponge<Perm, 16, 8, 8>` (kb31_poseidon2.rs:16, symmetric/src/sponge.rs:193-230): zero state,
///         each chunk of up to 8 inputs overwrites state[0..len] and permutes; an empty input permutes nothing; out = state[0..8].
library ZkPoseidon2 {
    uint256 internal constant P = 0x7f000001;

    /// @notice Permute `s` (16 canonical words) in place.
    function permute(uint256[16] memory s) internal pure {
        _permute(s, ZkPoseidon2Rc.ROUNDS_P);
    }

    /// @dev The permutation with `rp` partial rounds read from the table's partial rows, the terminal rows after them. Only
    ///      `ZkPoseidon2Rc.ROUNDS_P` is the fork's permutation; other counts exist for the tests that pin the round count.
    function _permute(uint256[16] memory s, uint256 rp) internal pure {
        bytes memory rc = ZkPoseidon2Rc.RC;
        uint256 half = ZkPoseidon2Rc.ROUNDS_F / 2;
        require(rc.length == 64 * (2 * half + ZkPoseidon2Rc.ROUNDS_P) && 2 * half + rp <= rc.length / 64);
        uint256[16] memory v = ZkPoseidon2Rc.diag();
        _external(s);
        for (uint256 r; r < half; ++r) {
            _full(s, rc, r);
        }
        for (uint256 r; r < rp; ++r) {
            _partial(s, rc, v, half + r);
        }
        for (uint256 r; r < half; ++r) {
            _full(s, rc, half + rp + r);
        }
    }

    function _full(uint256[16] memory s, bytes memory rc, uint256 row) private pure {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let c := add(add(rc, 32), mul(row, 64))
            for { let i := 0 } lt(i, 16) { i := add(i, 1) } {
                let at := add(s, mul(i, 32))
                let x := addmod(mload(at), shr(224, mload(add(c, mul(i, 4)))), p)
                mstore(at, mulmod(mulmod(x, x, p), x, p))
            }
        }
        _external(s);
    }

    function _partial(uint256[16] memory s, bytes memory rc, uint256[16] memory v, uint256 row) private pure {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let x := addmod(mload(s), shr(224, mload(add(add(rc, 32), mul(row, 64)))), p)
            mstore(s, mulmod(mulmod(x, x, p), x, p))
            let sum := 0
            for { let i := 0 } lt(i, 16) { i := add(i, 1) } { sum := add(sum, mload(add(s, mul(i, 32)))) }
            sum := mod(sum, p)
            for { let i := 0 } lt(i, 16) { i := add(i, 1) } {
                let at := add(s, mul(i, 32))
                mstore(at, addmod(sum, mulmod(mload(add(v, mul(i, 32))), mload(at), p), p))
            }
        }
    }

    function _external(uint256[16] memory s) private pure {
        assembly ("memory-safe") {
            let p := 0x7f000001
            for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                let b := add(s, mul(k, 128))
                let x0 := mload(b)
                let x1 := mload(add(b, 32))
                let x2 := mload(add(b, 64))
                let x3 := mload(add(b, 96))
                let t01 := add(x0, x1)
                let t23 := add(x2, x3)
                let t0123 := add(t01, t23)
                let t01123 := add(t0123, x1)
                let t01233 := add(t0123, x3)
                mstore(add(b, 96), mod(add(t01233, add(x0, x0)), p))
                mstore(add(b, 32), mod(add(t01123, add(x2, x2)), p))
                mstore(b, mod(add(t01123, t01), p))
                mstore(add(b, 64), mod(add(t01233, t23), p))
            }
            for { let i := 0 } lt(i, 4) { i := add(i, 1) } {
                let at := add(s, mul(i, 32))
                let sum := add(add(mload(at), mload(add(at, 128))), add(mload(add(at, 256)), mload(add(at, 384))))
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let a := add(at, mul(k, 128))
                    mstore(a, addmod(mload(a), sum, p))
                }
            }
        }
    }

    /// @notice `poseidon2_hash` (crates/primitives/src/lib.rs:114-116): the padding-free sponge, rate 8, 8 outputs.
    function hash(uint256[] memory input) internal pure returns (uint256[8] memory out) {
        uint256[16] memory s;
        uint256 n = input.length;
        for (uint256 at; at < n; at += 8) {
            uint256 m = n - at < 8 ? n - at : 8;
            for (uint256 i; i < m; ++i) {
                s[i] = input[at + i];
            }
            permute(s);
        }
        for (uint256 i; i < 8; ++i) {
            out[i] = s[i];
        }
    }
}
