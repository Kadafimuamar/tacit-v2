// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// TEST ONLY: what a publisher of the bridge's hash leg computes off chain: the leaves of a batch, its id, the digest the batch
/// stream settles for it, and a statement's branch. The rules of `BridgeDualVerifier` and of the batch guest
/// (contracts/ziren/pool-s/batch), written a second time here so that the tests do not check the contract against itself.
library BridgeBatch {
    /// keccak256(0x00 || the guest's Ziren program key || sha256(publicValues))
    function leaf(bytes32 zirenKey, bytes memory publicValues) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), zirenKey, sha256(publicValues)));
    }

    function _up(bytes32[] memory level, uint256 w) private pure {
        for (uint256 i; i < w; i += 2) {
            level[i / 2] = keccak256(abi.encodePacked(bytes1(0x01), level[i], level[i + 1 < w ? i + 1 : i]));
        }
    }

    function _copy(bytes32[] memory leaves) private pure returns (bytes32[] memory level) {
        level = new bytes32[](leaves.length);
        for (uint256 i; i < leaves.length; ++i) {
            level[i] = leaves[i];
        }
    }

    function root(bytes32[] memory leaves) internal pure returns (bytes32) {
        bytes32[] memory level = _copy(leaves);
        for (uint256 w = leaves.length; w > 1; w = (w + 1) / 2) {
            _up(level, w);
        }
        return level[0];
    }

    /// keccak256(0x02 || uint256(count) || root): the 32 bytes the batch guest commits.
    function id(bytes32[] memory leaves) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x02), leaves.length, root(leaves)));
    }

    /// What the batch stream holds for a settled batch: the SHA-256 of the values the batch guest committed (its id).
    function settled(bytes32[] memory leaves) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(id(leaves)));
    }

    /// uint16 count || uint16 index || the siblings from the leaf up (an odd last node's sibling is the node itself).
    function branch(bytes32[] memory leaves, uint256 index) internal pure returns (bytes memory out) {
        out = abi.encodePacked(uint16(leaves.length), uint16(index));
        bytes32[] memory level = _copy(leaves);
        uint256 at = index;
        for (uint256 w = leaves.length; w > 1; w = (w + 1) / 2) {
            out = bytes.concat(out, level[(at ^ 1) < w ? (at ^ 1) : at]);
            _up(level, w);
            at >>= 1;
        }
    }

    function one(bytes32 a) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](1);
        l[0] = a;
    }

    function two(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](2);
        (l[0], l[1]) = (a, b);
    }

    /// A batch holding one statement only: the stream's digest for it, and its branch (count 1, index 0, no siblings).
    function settledAlone(bytes32 zirenKey, bytes memory publicValues) internal pure returns (bytes32) {
        return settled(one(leaf(zirenKey, publicValues)));
    }

    bytes4 internal constant ALONE = 0x00010000;
}
