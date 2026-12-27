// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {TransactVerifier} from "../src/TransactVerifier.sol";

/// The verifier generated from the sealed phase-2 key, against a proof made with that key (smoke/transact-proof.json,
/// the same file the deploy script checks on chain).
contract TransactVerifierCeremonyTest is Test {
    TransactVerifier v = new TransactVerifier();
    bytes proof;
    uint256[8] pub;

    function setUp() public {
        string memory json = vm.readFile("./smoke/transact-proof.json");
        proof = vm.parseJsonBytes(json, ".proof");
        uint256[] memory p = vm.parseJsonUintArray(json, ".pub");
        for (uint256 i; i < 8; ++i) pub[i] = p[i];
    }

    function test_acceptsARealProof() public view {
        assertTrue(v.verifyProof(proof, pub));
    }

    function test_refusesEachPublicInputChanged() public {
        for (uint256 i; i < 8; ++i) {
            pub[i] ^= 1;
            assertFalse(v.verifyProof(proof, pub));
            pub[i] ^= 1;
        }
    }

    function test_refusesAnEmptyProof() public view {
        assertFalse(v.verifyProof(new bytes(512), pub));
    }
}
