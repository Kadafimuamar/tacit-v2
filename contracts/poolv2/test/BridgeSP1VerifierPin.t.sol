// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {BridgeSP1Verifier} from "../src/BridgeSP1Verifier.sol";

/// Pins the runtime code of the bridge's SP1 wrap verifier. The contract is generated from the sealed
/// tacit-bls-phase2-wrap key by tools/bridge/verifier.py; `tools/bridge/check-verifier.sh` re-derives it and checks this value.
/// Every constant of the key, the VK root and the public-input handling are in the code, so a change anywhere changes this hash.
contract BridgeSP1VerifierPinTest is Test {
    bytes32 constant PINNED_CODEHASH = 0xebc5e74e70c3afa8123e969f9cea23a86a32f53939bef2137366cba79b30f2df;

    function testRuntimeCodeIsPinned() public {
        BridgeSP1Verifier v = new BridgeSP1Verifier();
        assertEq(keccak256(address(v).code), PINNED_CODEHASH);
    }
}
