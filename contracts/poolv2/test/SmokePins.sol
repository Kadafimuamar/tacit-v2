// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {DeployBridgeGate} from "../script/DeployBridgeGate.s.sol";
import {SmokeSP1} from "./BridgeGateMocks.sol";

/// The gate script with smoke proofs of the test's choosing (the shipped script pins the real ones; the mock verifier here has its own).
abstract contract SmokePins is DeployBridgeGate {
    bytes public rPv = "relay smoke public values";
    bytes public rProof = "relay smoke proof bytes";
    bytes public mPv = "mint smoke public values";
    bytes public mProof = "mint smoke proof bytes";

    function setSmoke(bytes memory rpv, bytes memory rproof, bytes memory mpv, bytes memory mproof) external {
        rPv = rpv;
        rProof = rproof;
        mPv = mpv;
        mProof = mproof;
    }

    /// Teach `v` the current relay and mint smoke proofs under the given keys.
    function teach(SmokeSP1 v, bytes32 relayKey, bytes32 mintKey) external {
        v.allow(relayKey, rPv, rProof);
        v.allow(mintKey, mPv, mProof);
    }

    /// These tests drive the rest of the script over a mock relay; the relay check has its own tests (BitcoinHeaderRelay.t.sol).
    function _checkRelay(address) internal view virtual override {}

    function relaySmokePublicValues() public view override returns (bytes memory) {
        return rPv;
    }

    function relaySmokeProof() public view override returns (bytes memory) {
        return rProof;
    }

    function mintSmokePublicValues() public view override returns (bytes memory) {
        return mPv;
    }

    function mintSmokeProof() public view override returns (bytes memory) {
        return mProof;
    }
}
