// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Poseidon2Hasher} from "../../src/Poseidon2Hasher.sol";
import {Poseidon2H2, Poseidon2H3, Poseidon2Climb} from "../../src/Poseidon2Parts.sol";
import {HasherStack} from "../HasherStack.sol";
import {P2Vectors} from "./P2Vectors.sol";

/// Audit: the deployed hasher (the three parts behind Poseidon2Hasher) against vectors made by an independent Python
/// Poseidon2 that takes its round constants from the circuit's poseidon2_constants.circom (check_poseidon.py).
contract AuditHasherTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    Poseidon2Hasher h;

    function setUp() public {
        h = HasherStack.make();
    }

    function test_h2_matchesIndependentImplementation() public view {
        uint256[4][40] memory v = P2Vectors.h2v();
        for (uint256 i; i < v.length; ++i) {
            assertEq(h.h2(v[i][0], v[i][1], v[i][2]), v[i][3], "h2");
        }
    }

    function test_h3_matchesIndependentImplementation() public view {
        uint256[5][40] memory v = P2Vectors.h3v();
        for (uint256 i; i < v.length; ++i) {
            assertEq(h.h3(v[i][0], v[i][1], v[i][2], v[i][3]), v[i][4], "h3");
        }
    }

    function test_zeros_matchIndependentImplementation() public view {
        uint256[33] memory z = P2Vectors.zeros();
        for (uint256 i; i <= 32; ++i) assertEq(h.zero(i), z[i], "zero");
    }

    /// insertPair at 24 positions (the first, the last, alternating bit patterns, random): root and every path node.
    function test_insertPair_matchesIndependentImplementation() public view {
        for (uint256 i; i < P2Vectors.N_INS; ++i) {
            (uint256[4] memory head, uint256[31] memory frontier, uint256[31] memory nodes) = P2Vectors.ins(i);
            // entries the path does not read are not looked at: poison them, the answer must not change
            uint256[31] memory poisoned = frontier;
            for (uint256 l = 1; l < 32; ++l) {
                if ((head[2] >> l) & 1 == 0) poisoned[l - 1] = type(uint256).max;
            }
            (uint256 root, uint256[31] memory got) = h.insertPair(head[0], head[1], head[2], poisoned);
            assertEq(root, head[3], "root");
            for (uint256 l; l < 31; ++l) assertEq(got[l], nodes[l], "node");
        }
    }

    /// Every hashed input at or above R is refused, in each lane (x and x + R must never alias).
    function test_nonFieldInputsAreRefused() public {
        uint256[3] memory bad = [R, R + 1, type(uint256).max];
        for (uint256 i; i < 3; ++i) {
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.h2(bad[i], 1, 2);
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.h2(0, bad[i], 2);
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.h2(0, 1, bad[i]);
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.h3(bad[i], 1, 2, 3);
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.h3(0, bad[i], 2, 3);
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.h3(0, 1, bad[i], 3);
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.h3(0, 1, 2, bad[i]);
            uint256[31] memory f;
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.insertPair(bad[i], 1, 0, f);
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.insertPair(1, bad[i], 0, f);
            // a frontier entry the path reads (index 2 turns right at level 1)
            f[0] = bad[i];
            vm.expectRevert(Poseidon2Hasher.NotField.selector);
            h.insertPair(1, 2, 2, f);
        }
        uint256[31] memory g;
        vm.expectRevert(Poseidon2Hasher.BadIndex.selector);
        h.insertPair(1, 2, 1, g);
        vm.expectRevert(Poseidon2Hasher.BadIndex.selector);
        h.insertPair(1, 2, 1 << 32, g);
        vm.expectRevert(Poseidon2Hasher.BadIndex.selector);
        h.insertPair(1, 2, (1 << 32) + 2, g);
        h.insertPair(1, 2, (1 << 32) - 2, g); // the last pair is allowed
    }

    /// Fuzz: the climb equals the same chain built from h2 calls, for any pair, index and frontier.
    function testFuzz_insertPair_equalsH2Chain(uint256 left, uint256 right, uint32 rawIndex, uint256 seed) public view {
        left %= R;
        right %= R;
        uint256 index = uint256(rawIndex) & ~uint256(1);
        uint256[31] memory f;
        for (uint256 l; l < 31; ++l) f[l] = uint256(keccak256(abi.encode(seed, l))) % R;
        (uint256 root, uint256[31] memory nodes) = h.insertPair(left, right, index, f);
        uint256 cur = h.h2(0, left, right);
        for (uint256 l = 1; l < 32; ++l) {
            assertEq(nodes[l - 1], cur, "node");
            cur = (index >> l) & 1 == 1 ? h.h2(0, f[l - 1], cur) : h.h2(0, cur, h.zero(l));
        }
        assertEq(root, cur, "root");
    }
}
