// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {Test, console} from "forge-std/Test.sol";
import {DeployPoolV2} from "../script/DeployPoolV2.s.sol";
import {Fast} from "./reference/Fast.sol";
import {IPoolV2Verifier} from "../src/ShieldedPoolV2.sol";
import {BenchBLS} from "./BenchBLS.sol";

/// Garnish v2 (FRI32G23) on real packets: test/fixtures/garnish/job-{0,1,2} were proven by garnish/fri.mjs
/// (garnish/tools/prove-node.mjs) for the synthetic jobs 0..2 of repro/garnish/jobs.json; fast-0.bin is job 0's BenchBLS
/// proof (a benchmark key, not the ceremony key) followed by job-0.bin.
contract FastGarnishTest is Test {
    address g;

    function setUp() public {
        bytes memory init = new DeployPoolV2().garnishInit();
        address a;
        assembly { a := create(0, add(init, 32), mload(init)) }
        g = a;
    }

    function _accepts(bytes memory input) internal view returns (bool ok, uint256 used) {
        uint256 before = gasleft();
        bytes memory ret;
        (ok, ret) = g.staticcall(input);
        used = before - gasleft();
        ok = ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _input(uint256 job) internal view returns (bytes memory) {
        string memory base = string.concat("test/fixtures/garnish/job-", vm.toString(job));
        return bytes.concat(vm.parseBytes(string.concat("0x", vm.readFile(string.concat(base, ".pub")))),
            vm.readFileBinary(string.concat(base, ".bin")));
    }

    function test_runtimePinned() public {
        Fast fast = new Fast(IPoolV2Verifier(address(new BenchBLS())), g);
        assertEq(g.codehash, 0xa51445daf63ded3eb032e45644c0256e875f32b0816fa19e9eadf5696677e685);
        assertEq(g.codehash, fast.RUNTIME());
        assertEq(fast.MAX_PROOF(), 512 + 123964);
        assertEq(fast.PROFILE(), keccak256("Tacit/PoolV2/FRI32G23/v1"));
        assertLt(g.code.length, 11100);
    }

    /// The raw garnish: eight words || packet, as Fast's assembly passes it. Every real packet accepts; a flip anywhere
    /// is refused: in the packet body, its last byte, each of the eight public words, the grind nonce (word 83 of the
    /// input, whose words 0 to 7 are the public words), or a nonce at or above 2^64.
    function test_realPacketsAcceptFlipsRefused() public view {
        for (uint256 j; j < 3; j++) {
            bytes memory input = _input(j);
            (bool ok, uint256 used) = _accepts(input);
            assertTrue(ok, "real packet");
            console.log(string.concat("garnish v2 job ", vm.toString(j), ": exec gas ", vm.toString(used), ", packet ",
                vm.toString(input.length - 256), " B"));
            uint256 nonceLast = 83 * 32 + 31;
            uint256[5] memory at = [uint256(300), input.length - 1, 256 + 91 * 32 + 31, nonceLast, 83 * 32 + 20];
            for (uint256 k; k < at.length; k++) {
                input[at[k]] ^= 0x01;
                (ok,) = _accepts(input);
                assertFalse(ok, string.concat("flip ", vm.toString(k)));
                input[at[k]] ^= 0x01;
            }
            // every public word is bound: one bit of any of the eight, low byte and a middle byte
            for (uint256 w; w < 8; w++) {
                uint256[2] memory in_ = [w * 32 + 31, w * 32 + 13];
                for (uint256 k; k < 2; k++) {
                    input[in_[k]] ^= 0x01;
                    (ok,) = _accepts(input);
                    assertFalse(ok, string.concat("public word ", vm.toString(w)));
                    input[in_[k]] ^= 0x01;
                }
            }
            (ok,) = _accepts(input);
            assertTrue(ok, "restored");
            (ok,) = _accepts(bytes.concat(input, hex"00"));
            assertFalse(ok, "trailing byte");
        }
    }

    /// Fast (BLS leg + garnish v2) on job 0, its length cap, and gas for the whole fast verify.
    function test_fastWithBls() public {
        IPoolV2Verifier b = IPoolV2Verifier(address(new BenchBLS()));
        Fast fast = new Fast(b, g);
        uint256[8] memory pub = abi.decode(vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/garnish/job-0.pub"))), (uint256[8]));
        bytes memory proof = vm.readFileBinary("test/fixtures/garnish/fast-0.bin");
        assertLe(proof.length, fast.MAX_PROOF());
        uint256 before = gasleft();
        assertTrue(fast.verifyProof(proof, pub));
        console.log("Fast.verifyProof (BLS + garnish v2, job 0) gas:", before - gasleft());
        assertFalse(fast.verifyProof(bytes.concat(proof, hex"00"), pub));
        assertFalse(fast.verifyProof(new bytes(fast.MAX_PROOF() + 1), pub));
        proof[512] ^= 0x01;
        assertFalse(fast.verifyProof(proof, pub));
        proof[512] ^= 0x01;
        pub[7] ^= 1;
        assertFalse(fast.verifyProof(proof, pub));
        vm.expectRevert();
        new Fast(b, address(b));
    }
}
