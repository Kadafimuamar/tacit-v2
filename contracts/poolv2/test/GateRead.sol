// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vm} from "forge-std/Vm.sol";
import {BridgeGate} from "../src/BridgeGate.sol";

/// Reads the gate's state that has no getter (it is internal to keep the gate's code small) by storage slot, with the
/// same names, so a test says `gate.settledAnchor()`: `using GateRead for BridgeGate`. The slots are BridgeGate's
/// storage layout in declaration order.
/// The constants are repeated here as the values the behaviour tests are built around; a gate with other constants fails them.
library GateRead {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function _w(BridgeGate g, uint256 slot) private view returns (bytes32) {
        return vm.load(address(g), bytes32(slot));
    }

    function _m(BridgeGate g, bytes32 key, uint256 slot) private view returns (bytes32) {
        return vm.load(address(g), keccak256(abi.encode(key, slot)));
    }

    function crossOutTimeAt(BridgeGate g, uint256 i) internal view returns (uint64) {
        return uint64(uint256(_m(g, bytes32(i), 1)));
    }

    function knownBitcoinRoot(BridgeGate g, bytes32 root) internal view returns (bool) {
        return _m(g, root, 6) != 0;
    }

    function lastRelayHeight(BridgeGate g) internal view returns (uint64) {
        return uint64(uint256(_w(g, 9)));
    }

    function ancestry(BridgeGate g) internal view returns (bytes32, bytes32, bytes32, bytes32) {
        return (_w(g, 10), _w(g, 11), _w(g, 12), _w(g, 13));
    }

    function knownBurnRoot(BridgeGate g, bytes32 root) internal view returns (bool) {
        return _m(g, root, 14) != 0;
    }

    function settledAnchor(BridgeGate g) internal view returns (bytes32) {
        return _w(g, 16);
    }

    function pendingAnchor(BridgeGate g) internal view returns (bytes32) {
        return _w(g, 17);
    }

    function pendingSince(BridgeGate g) internal view returns (uint64) {
        return uint64(uint256(_w(g, 18)));
    }

    function lastAttestBlock(BridgeGate g) internal view returns (uint64) {
        return uint64(uint256(_w(g, 18)) >> 64);
    }

    // constants
    function ANCHOR_DWELL(BridgeGate) internal pure returns (uint256) {
        return 100;
    }

    function ANCHOR_MAX_AGE(BridgeGate) internal pure returns (uint256) {
        return 144;
    }

    function MAX_LANE_STALE(BridgeGate) internal pure returns (uint256) {
        return 14_400;
    }

    function REFLECTION_MAX_LAG(BridgeGate) internal pure returns (uint256) {
        return 2016;
    }
}
