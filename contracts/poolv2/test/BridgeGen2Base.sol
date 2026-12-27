// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {BridgeGate, IGateProofVerifier} from "../src/BridgeGate.sol";
import {BridgeSP1Verifier} from "../src/BridgeSP1Verifier.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {IGateAncestry} from "../src/GateInterfaces.sol";
import {DeployBridgeGate} from "../script/DeployBridgeGate.s.sol";
import {ChainRelay} from "./BridgeGateRealProofs.t.sol";

/// The gate side the second-generation tests share: the REAL BLS smoke proofs of the two frozen SP1 guests and the scenario they are
/// bound to (BridgeGateRealProofs.t.sol's: gate 0x5e..5e on chain 1, two cross-outs, two folded blocks, then both burns minted). A gate
/// is landed at GATE over a verifier of the test's choosing; the header relay is `ChainRelay`, the pool is the test's.
abstract contract BridgeGen2Base is Test {
    address constant GATE = 0x5e5E5e5e5E5e5E5E5e5E5E5e5e5E5E5E5e5E5E5e;
    bytes32 constant ANCHOR = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
    bytes32 constant B101 = 0xc7a937c3f62aecd621840edfa2860682445f9354814309bc9570419e2a581d00;
    bytes32 constant B102 = 0x406cde93c3c2070feec28a7bd578d914f4efaddaef63268ae407097b299a4a00;
    bytes32 constant ASSET = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 constant CLAIM_A = 0x7777777777777777777777777777777777777777777777777777777777777777;
    bytes32 constant DEST_A = 0xd5008356731bc672ea844e77af255abb9138fbf658ff1c2017a2b9412ada8e13;
    bytes32 constant CLAIM_B = 0x7878787878787878787878787878787878787878787878787878787878787878;
    bytes32 constant DEST_B = 0xd8c7607a3d5412215eb3733641b04ff81aa24817652532ce3ea36d020189803d;
    uint64 constant EARLIER = 1_699_996_400;

    DeployBridgeGate shipped;
    BridgeSP1Verifier bls;
    bytes32 relayKey;
    bytes32 mintKey;
    bytes rPv;
    bytes rProof;
    bytes mPv;
    bytes mProof;
    ChainRelay relay;

    /// Reads the pinned real smoke statements and proofs (skips the test while the script pins none) and makes the BLS verifier.
    function _loadSmoke() internal {
        shipped = new DeployBridgeGate();
        bls = new BridgeSP1Verifier();
        relayKey = shipped.relayVKeyPin();
        mintKey = shipped.mintVKeyPin();
        rPv = shipped.relaySmokePublicValues();
        rProof = shipped.relaySmokeProof();
        mPv = shipped.mintSmokePublicValues();
        mProof = shipped.mintSmokeProof();
        if (rPv.length == 0 || mPv.length == 0) vm.skip(true);
    }

    /// BridgeGateRealProofs.t.sol's `_gate`, with the verifier given and the gate address too (the proofs are bound to GATE).
    function _gateAt(address at, address pool, IGateProofVerifier verifier, bytes32 rk, bytes32 mk) internal returns (BridgeGate gate) {
        vm.chainId(1);
        vm.warp(1_700_100_000);
        (, bytes32 prior) = abi.decode(rPv, (bytes32, bytes32));
        if (address(relay) == address(0)) {
            relay = new ChainRelay(ANCHOR, 100);
            relay.push(B101);
            relay.push(B102);
            for (uint256 i; i < 12; ++i) {
                relay.push(keccak256(abi.encode(i)));
            }
        }
        IGateAncestry walker = new GateAncestry();
        deployCodeTo("BridgeGate.sol:BridgeGate", abi.encode(pool, verifier, rk, mk, relay, uint256(12), ANCHOR, prior, walker), at);
        gate = BridgeGate(payable(at));
        gate.noteAnchor();
        vm.roll(block.number + 100);
        gate.noteAnchor();
        // The gate's cross-out log as the relay proof took it in: two entries at EARLIER, hashed by the gate's own rule.
        bytes32 cb = gate.CHAIN_BINDING();
        bytes32 h1 = keccak256(abi.encodePacked(cb, bytes32(0), CLAIM_A, DEST_A, ASSET, uint64(1000), EARLIER));
        bytes32 h2 = keccak256(abi.encodePacked(cb, h1, CLAIM_B, DEST_B, ASSET, uint64(2000), EARLIER));
        vm.store(at, keccak256(abi.encode(uint256(1), uint256(0))), h1);
        vm.store(at, keccak256(abi.encode(uint256(2), uint256(0))), h2);
        vm.store(at, keccak256(abi.encode(uint256(0), uint256(1))), bytes32(uint256(EARLIER)));
        vm.store(at, keccak256(abi.encode(uint256(1), uint256(1))), bytes32(uint256(EARLIER)));
        vm.store(at, bytes32(uint256(2)), bytes32(uint256(2)));
    }

    function _gate(address pool, IGateProofVerifier verifier) internal returns (BridgeGate) {
        return _gateAt(GATE, pool, verifier, relayKey, mintKey);
    }

    function _memos() internal pure returns (bytes[] memory memos) {
        memos = new bytes[](2);
        memos[0] = new bytes(1152);
        memos[1] = new bytes(1152);
        for (uint256 i; i < 1152; ++i) {
            memos[0][i] = 0x5a;
            memos[1][i] = 0x5b;
        }
    }

    function _escrow(address at) internal {
        vm.store(at, keccak256(abi.encode(ASSET, uint256(3))), bytes32(uint256(3000)));
        vm.store(at, keccak256(abi.encode(ASSET, uint256(4))), bytes32(uint256(7)));
        vm.deal(at, 3000 * 1e10);
    }
}
