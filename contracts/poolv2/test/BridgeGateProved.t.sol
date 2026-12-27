// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ListsEthPool} from "./GateTokens.sol";
import {BridgeGate, IGateProofVerifier, IGateRelay} from "../src/BridgeGate.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {IGateAncestry} from "../src/GateInterfaces.sol";
import {SmokeSP1} from "./BridgeGateMocks.sol";

contract OneBlockRelay is IGateRelay {
    mapping(bytes32 => bytes32) public blockParent;
    mapping(bytes32 => uint256) public blockHeight;
    bytes32 public tip;

    constructor(bytes32 anchor, uint256 height) {
        blockHeight[anchor] = height;
        tip = anchor;
    }

    function push(bytes32 h) external {
        blockParent[h] = tip;
        blockHeight[h] = blockHeight[tip] + 1;
        tip = h;
    }

    function canonicalSince(bytes32) external pure returns (uint256) {
        return 1;
    }

    function ancestorAt(bytes32 h, uint256 height) external view returns (bytes32) {
        uint256 cur = blockHeight[h];
        if (cur == 0 || height > cur) return bytes32(0);
        for (; cur > height; --cur) {
            h = blockParent[h];
        }
        return h;
    }
}

/// The public values of two proofs of the relay guest, produced and verified with SP1 6.2 (compressed proofs): one that
/// stopped inside block 101 and one that finished it. The SP1 verifier here accepts exactly those two statements under that
/// program key; the on-chain check of the proof bytes is not exercised (there is no BLS12-381 wrap verifier yet).
contract BridgeGateProvedTest is Test {
    bytes32 constant VKEY = 0x00ca293d2c07989029098f15a47728db6c7d659abed721bbfea8f52ab5f8c80f;
    bytes32 constant GENESIS = 0x3416e0006fc9d2bb197207d64bc9f0aacdd80d80253d28609ebfe6e2f2566c55;
    bytes32 constant TIP = 0x059ea11bb6e088e3c6df322fdc2e4522f3201e678492a757d7c0c95ce7533900;
    bytes32 constant ANCHOR = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
    address constant GATE = 0x5e5E5e5e5E5e5E5E5e5E5E5e5e5E5E5E5e5E5E5e;

    BridgeGate gate = BridgeGate(payable(GATE));
    bytes stopped;
    bytes finished;

    function setUp() public {
        vm.chainId(1);
        vm.warp(1_700_100_000);
        stopped = vm.parseBytes(vm.readFile("test/fixtures/proved-stopped-pv.hex"));
        finished = vm.parseBytes(vm.readFile("test/fixtures/proved-finished-pv.hex"));
        SmokeSP1 sp1 = new SmokeSP1();
        sp1.allow(VKEY, stopped, "");
        sp1.allow(VKEY, finished, "");
        OneBlockRelay relay = new OneBlockRelay(ANCHOR, 100);
        IGateAncestry walker = new GateAncestry();
        deployCodeTo(
            "BridgeGate.sol:BridgeGate",
            abi.encode(address(new ListsEthPool()), sp1, VKEY, keccak256("mint"), relay, uint256(12), ANCHOR, GENESIS, walker),
            GATE
        );
        relay.push(TIP);
        for (uint256 i; i < 12; ++i) {
            relay.push(keccak256(abi.encode(i)));
        }
        gate.noteAnchor();
        vm.roll(block.number + 100);
        gate.noteAnchor();
    }

    function test_theGateTakesAStoppedProofThenTheFinishingOne() public {
        gate.attestReflection(stopped, "");
        assertEq(gate.knownReflectionDigest(), GENESIS);
        assertEq(gate.lastReflectionBlockHash(), ANCHOR);
        gate.attestReflection(finished, "");
        assertEq(gate.lastReflectionBlockHash(), TIP);
        (, , bytes32 newDigest) = abi.decode(finished, (bytes32, bytes32, bytes32));
        assertEq(gate.knownReflectionDigest(), newDigest);
    }

    function test_theFinishingProofNeedsTheStoppedOneFirst() public {
        vm.expectRevert(BridgeGate.StaleReflectionDigest.selector);
        gate.attestReflection(finished, "");
    }

    function test_otherPublicValuesAreNotTheProvedStatement() public {
        bytes memory other = finished;
        other[200] ^= 0x01;
        vm.expectRevert("bad proof");
        gate.attestReflection(other, "");
    }
}
