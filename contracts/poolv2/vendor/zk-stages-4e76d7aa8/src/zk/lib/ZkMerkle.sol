// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice `MerkleTreeMmcs::verify_batch` of the c7e7058 compact Keccak suite (Plonky3 merkle-tree/src/mmcs/batch.rs:315-420,
///         crates/pcs/src/shrink/compact.rs:25-45): arity 2, cap height 0; a leaf is `keccak256` of the canonical values of every
///         matrix row at the index, four little-endian bytes each, in matrix order (`CanonicalHash`); a node is
///         keccak256(left || right), the current node on the left when the index bit is 0. Every leaf carries its full path.
library ZkMerkle {
    /// @notice True when the `n` field units at `at` (packet form: 4 bytes big-endian each) with the `depth` siblings at `path`
    ///         (32 raw bytes each) open index `idx` (< 2^depth) of the tree with root `root`.
    function verify(bytes calldata d, uint256 at, uint256 n, uint256 path, uint256 depth, uint256 idx, bytes32 root)
        internal
        pure
        returns (bool ok)
    {
        if (idx >> depth != 0) return false;
        assembly ("memory-safe") {
            let m := mload(0x40)
            let src := add(d.offset, at)
            // byte-swap every 4-byte unit into little-endian order
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let v := shr(224, calldataload(add(src, mul(4, i))))
                v := or(or(shl(24, and(v, 0xff)), shl(8, and(v, 0xff00))), or(shr(8, and(v, 0xff0000)), shr(24, v)))
                mstore(add(m, mul(4, i)), shl(224, v))
            }
            let h := keccak256(m, mul(4, n))
            let p := add(d.offset, path)
            for { let k := 0 } lt(k, depth) { k := add(k, 1) } {
                let sib := calldataload(add(p, mul(32, k)))
                switch and(shr(k, idx), 1)
                case 0 {
                    mstore(m, h)
                    mstore(add(m, 32), sib)
                }
                default {
                    mstore(m, sib)
                    mstore(add(m, 32), h)
                }
                h := keccak256(m, 64)
            }
            ok := eq(h, root)
        }
    }
}
