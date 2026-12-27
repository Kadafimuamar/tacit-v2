// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../src/BitcoinHeaderRelay.sol";
import {DeployHeaderRelay} from "../script/DeployHeaderRelay.s.sol";
import {RelayPinned} from "../script/RelayPinned.sol";

contract RelayPinnedTest is Test {
    DeployHeaderRelay script;

    function setUp() public {
        script = new DeployHeaderRelay();
    }

    function check(address r) external view {
        RelayPinned.check(r);
    }

    function _relay(uint256 height, uint256 work) internal returns (address) {
        bytes memory headers = vm.parseBytes(vm.readFile("./test/fixtures/relay-epoch-headers-981000.hex"));
        uint256 len = (height % 2016 + 1) * 80;
        assembly {
            mstore(headers, len)
        }
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory h, uint32[] memory t) =
            script.checkpointFrom(headers, height, work);
        return address(new BitcoinHeaderRelay(script.MAINNET_MAX_TARGET(), c, h, t));
    }

    /// the hash the scripts pin is this build's relay, and the pinned checkpoint is what the committed headers give
    function test_thePinnedRelayPasses() public {
        address r = _relay(RelayPinned.HEIGHT, RelayPinned.WORK);
        assertEq(r.codehash, RelayPinned.CODE_HASH);
        this.check(r);
    }

    function test_anotherCheckpointIsRefused() public {
        address r = _relay(RelayPinned.HEIGHT - 1, RelayPinned.WORK);
        vm.expectRevert(bytes("the header relay does not start from the pinned checkpoint"));
        this.check(r);
        r = _relay(RelayPinned.HEIGHT, RelayPinned.WORK + 1);
        vm.expectRevert(bytes("the header relay does not start from the pinned checkpoint"));
        this.check(r);
    }

    function test_otherCodeIsRefused() public {
        vm.expectRevert(bytes("the header relay's code is not the pinned relay's"));
        this.check(address(script));
    }
}
