// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";

/// TEST REFERENCE, not deployed. The fast leg on its own, the same checks as `DualMode._fast`; kept so the tests can hold
/// DualMode's fast path to it and compare gas.
///
/// Garnish v2 (FRI32G23): the FRI proof of the same spend relation with 32 queries, 224-bit Keccak Merkle digests and a
/// 23-bit SHA-256 proof of work before the query seed (notes/garnish-v2-soundness.md; prover and verifier in garnish/).
contract Fast is IPoolV2Verifier {
    bytes32 public constant PROFILE = keccak256("Tacit/PoolV2/FRI32G23/v1");
    bytes32 public constant RUNTIME = 0xa51445daf63ded3eb032e45644c0256e875f32b0816fa19e9eadf5696677e685;
    /// 512-byte BLS proof + the largest packet the garnish accepts (123,964 bytes: no shared Merkle node below the top seven
    /// levels). A whole fast transact at this size stays under the 128 KiB txpool limit (`_underTxpool` in
    /// test/slow/DualModePool.t.sol).
    uint256 public constant MAX_PROOF = 124476;
    IPoolV2Verifier public immutable bls;
    address public immutable garnish;
    constructor(IPoolV2Verifier b, address g) {
        require(address(b).code.length != 0);
        require(g.codehash == RUNTIME);
        bls = b;
        garnish = g;
    }
    function verifyProof(bytes calldata proof, uint256[8] calldata pub) external view returns (bool) {
        if (proof.length <= 512 || proof.length > MAX_PROOF || !bls.verifyProof(proof[:512],pub)) return false;
        address target = garnish;
        bool valid;
        // Raw verifier input is exactly eight words followed by the garnish packet.
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, pub, 256)
            calldatacopy(add(ptr, 256), add(proof.offset, 512), sub(proof.length, 512))
            let ok := staticcall(gas(), target, ptr, sub(proof.length, 256), 0, 32)
            valid := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
        return valid;
    }
}
