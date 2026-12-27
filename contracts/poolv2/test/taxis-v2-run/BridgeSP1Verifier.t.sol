// SPDX-License-Identifier: MIT
pragma solidity ^0.8.29;
import {BridgeSP1Verifier} from "../../src/BridgeSP1Verifier.sol";
import {BridgeSP1VerifierToy} from "./src/BridgeSP1VerifierToy.sol";

interface Vm {
    function expectRevert() external;
}

// BridgeSP1VerifierToy is a from-scratch gnark keypair + a genuinely valid
// Groth16 proof over a tiny circuit with the real bridge statement's exact
// public-witness shape (program key, masked sha256 digest, exit code, VK
// root, nonce). It exists only to prove the extract-vk -> generate-solidity
// -> verify-onchain pipeline is sound end to end, using the exact tool
// (tools/bridge/verifier.py's generate()) and the exact gnark/gnark-crypto
// versions (pinned in ceremony-bls-phase2/go.mod) the real swap used.
//
// Real proofs: BridgeSP1VerifierProofs.t.sol runs the four Taxis mainnet proofs, made under the
// sealed ceremony key, through the same vk constants and pairing check.
contract BridgeSP1VerifierTest {
    Vm constant vm = Vm(address(uint160(uint(keccak256("hevm cheat code")))));

    BridgeSP1Verifier real;
    BridgeSP1VerifierToy toy;

    bytes32 constant PROG_KEY = bytes32(uint256(0x67932));
    bytes constant PV =
        hex"746163697420746f7920706970656c696e652073656c662d746573742c206e6f742061207265616c20535031207075626c69632d76616c75657320626c6f62";
    bytes constant PROOF =
        hex"000000000000000000000000000000000b0021dc18c8e1ce11b98819b9dc4f8507e79df006e0c7160513197530719baa4c4ff2f0c850662a2c316272f9d604d800000000000000000000000000000000136a4cb0e34efbe112586c7ed7180779f68926f9be57a9e732bd69a5f5c576f071e80cb412706815c895e0bb0c673491000000000000000000000000000000001121a3b9973511fbf93087903c843221f0e3e1b91815fdc87988b8e9cc3fe799023531abe181f12382fb0b032572ee8c00000000000000000000000000000000172d8fb2446a4b52c80e4c5989ff4d1d8eee56e397a296e053f102dca313cf0c80f46bb2c548dc8fc6857a43c3a8bbbf0000000000000000000000000000000015b0093adef9c0a32d7bb967156de3169c5d6cfd4522e0fd155499ae2494e28b5250d65c1073d3c8682773d1c12e2cc60000000000000000000000000000000014f6e92d397048d86773b1ea17720310668b4cc2211feca228eb5c8428375cf4f79998548f089dc95616759e671574aa00000000000000000000000000000000135d48143bc47322bb2694d8bca007ef343a180d1713ead06c0dbdb765cb421d0b47d8d9d4c29fd24fe886edf6c564ea00000000000000000000000000000000148d4c29163b6065596f7b2659ee5172984229c259e1679ba298dcfb840bdf86e0adbffde247d4af9349cc40c1a40722";

    function setUp() public {
        real = new BridgeSP1Verifier();
        toy = new BridgeSP1VerifierToy();
    }

    // Pipeline correctness: a genuinely valid proof, built end to end through
    // the real generator with a fresh toy key, is accepted by the contract
    // that same generator produced for that key.
    function testToyAcceptsItsOwnValidProof() public view {
        toy.verifyProof(PROG_KEY, PV, PROOF);
    }

    // Key separation: the real ceremony's verifier must reject a proof that
    // is only valid under a different (toy) key — proves the swap actually
    // changed the checked key material, not just the comment/label.
    function testRealRejectsToyProof() public {
        vm.expectRevert();
        real.verifyProof(PROG_KEY, PV, PROOF);
    }

    // Soundness sanity: corrupting one byte of an otherwise-valid proof must
    // be rejected, not silently accepted.
    function testToyRejectsCorruptedProof() public {
        bytes memory bad = PROOF;
        bad[100] = bytes1(uint8(bad[100]) ^ 0x01);
        vm.expectRevert();
        toy.verifyProof(PROG_KEY, PV, bad);
    }

    // Binding sanity: the proof is bound to publicValues via sha256 inside
    // verifyProof itself, so different publicValues must be rejected even
    // though the raw proof bytes are untouched.
    function testToyRejectsWrongPublicValues() public {
        bytes memory wrongPV = "different public values entirely";
        vm.expectRevert();
        toy.verifyProof(PROG_KEY, wrongPV, PROOF);
    }

    // Binding sanity: the program key is also part of the checked statement
    // (IC[1] term), so a different key with the same proof must be rejected.
    function testToyRejectsWrongProgramKey() public {
        vm.expectRevert();
        toy.verifyProof(bytes32(uint256(0xdead)), PV, PROOF);
    }
}
