// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";
import {IZirenProofVerifier, ZirenBlockVerifier} from "../../src/ZirenBlockVerifier.sol";

/// TEST REFERENCE, not deployed. The slow leg on its own: `publish` takes a batch on a stream's verdict and a spend is
/// a branch to a published batch, as in `DualMode.publish` and `DualMode._slow`, with no BLS proof after the branch.
/// Its profile word is the first program's (`Tacit/PoolV2/FRI72/v1`, the program that takes witnesses); `DualMode`'s is
/// `.../v2`, the program that checks garnish packets. So it takes no batch of the pinned proof
/// (`SlowModeRealTest.test_theReferenceOfTheFirstWordTakesNothingFromTheRealBatch`); the slow-mode tests that publish
/// into it use a stand-in stream or write the stream's verdict into storage.
///
/// A separate immutable pool verifier for a FRI72 guest.
/// Pin a reviewed program-specific streaming entry, including all dependencies.
/// No key or receipt supplied by a publisher can change that entry.
contract Hardened72 is IPoolV2Verifier {
    bytes32 public constant PROFILE = keccak256("Tacit/PoolV2/FRI72/v1");
    ZirenBlockVerifier public immutable verifier;
    mapping(bytes32 => bool) public accepted;

    event Published(bytes32 indexed id, address indexed pool, uint256 count);
    error WrongRuntime();
    error BadBatch();
    error AlreadyPublished();
    error Unverified();

    constructor(IZirenProofVerifier entry, bytes32 runtimeHash) {
        if (runtimeHash == bytes32(0) || address(entry).codehash != runtimeHash) revert WrongRuntime();
        verifier = new ZirenBlockVerifier(entry);
    }

    function idFor(address pool, uint256 count, bytes32 root) public view returns (bytes32) {
        return keccak256(abi.encode(PROFILE, block.chainid, address(this), pool, count, root));
    }

    function node(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }

    /// Permissionless after settlement. Original leaves remain in transaction calldata.
    function publish(address pool, bytes32[] calldata original, bytes calldata receipt) external {
        uint256 n = original.length;
        if (n == 0 || n > 256 || pool.code.length == 0) revert BadBatch();
        bytes32[] memory leaves = original;
        for (uint256 w = n; w > 1; w = (w + 1) / 2) {
            for (uint256 i; i < w; i += 2) {
                leaves[i / 2] = node(leaves[i], leaves[i + 1 < w ? i + 1 : i]);
            }
        }
        bytes32 id = idFor(pool, n, leaves[0]);
        if (accepted[id]) revert AlreadyPublished();
        if (address(verifier.SHRINK()).codehash != verifier.SHRINK_CODEHASH()) revert WrongRuntime();
        if (!verifier.verify(abi.encodePacked(id), receipt)) revert Unverified();
        accepted[id] = true;
        emit Published(id, pool, n);
    }

    /// Big-endian uint16 count || uint16 index || bottom-up bytes32 siblings.
    /// The calling pool enforces root membership, extHash and nullifier freshness.
    function verifyProof(bytes calldata proof, uint256[8] calldata pub) external view returns (bool) {
        if (proof.length < 4 || proof.length > 260) return false;
        uint256 n = uint16(bytes2(proof[:2]));
        uint256 i = uint16(bytes2(proof[2:4]));
        if (i >= n || n > 256) return false;
        bytes32 h = keccak256(abi.encodePacked(bytes1(0), pub));
        uint256 p = 4;
        for (uint256 w = n; w > 1; w = (w + 1) / 2) {
            if (p + 32 > proof.length) return false;
            bytes32 sibling = bytes32(proof[p:p + 32]);
            if ((i ^ 1) >= w && sibling != h) return false;
            h = i % 2 == 0 ? node(h, sibling) : node(sibling, h);
            i >>= 1;
            p += 32;
        }
        return p == proof.length && accepted[idFor(msg.sender, n, h)];
    }
}
