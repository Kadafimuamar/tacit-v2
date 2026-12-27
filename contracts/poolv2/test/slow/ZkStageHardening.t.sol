// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ZkAir} from "../../vendor/zk-stages-4e76d7aa8/src/zk/lib/ZkAir.sol";

/// The zerocheck stage refuses a machine whose lookup forms hold values the runtime would read as something else: a send above 1, a
/// constant or weight at or above the field prime, a column kind above 1, a column outside its chip's width. A well-formed machine deploys.
contract ZkStageHardeningTest is Test {
    uint256 constant P = 0x7f000001;

    /// one chip (2 main columns, none preprocessed, 16 rows) with two lookups, the first with one term
    function machine(uint8 send, uint32 cst, uint8 kind, uint16 idx, uint32 wt) internal pure returns (bytes memory) {
        return abi.encodePacked(
            uint8(1), uint16(2), uint16(0), uint32(16), uint32(0), uint8(2),
            send, uint16(0), cst, uint8(1), kind, idx, wt, uint8(0),
            uint8(0), uint16(0), uint32(0), uint8(0), uint8(0)
        );
    }

    function stage(bytes memory m) internal returns (bool ok) {
        address machineAddr = ZkAir.deploy(m);
        bytes memory code = abi.encodePacked(
            vm.getCode("out/ZkZerocheckStage.sol/ZkZerocheckStage.json"), abi.encode(uint256(1), uint256(5), uint256(2), machineAddr, new address[](1))
        );
        address s;
        assembly ("memory-safe") { s := create(0, add(code, 32), mload(code)) }
        return s != address(0);
    }

    function test_aWellFormedMachineDeploys() public {
        assertTrue(stage(machine(0, 1, 0, 1, 1)));
        assertTrue(stage(machine(1, uint32(P - 1), 0, 0, uint32(P - 1))));
    }

    function test_aMachineWithAValueTheRuntimeWouldReadAsAnotherIsRefused() public {
        assertFalse(stage(machine(2, 1, 0, 0, 1)), "send above 1");
        assertFalse(stage(machine(0, uint32(P), 0, 0, 1)), "constant at the prime");
        assertFalse(stage(machine(0, 1, 0, 0, uint32(P))), "weight at the prime");
        assertFalse(stage(machine(0, 1, 2, 0, 1)), "kind above 1");
        assertFalse(stage(machine(0, 1, 0, 2, 1)), "main column past the chip's width");
        assertFalse(stage(machine(0, 1, 1, 0, 1)), "preprocessed column in a chip with none");
    }
}
