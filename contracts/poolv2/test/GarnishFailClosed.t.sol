// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {DeployPoolV2} from "../script/DeployPoolV2.s.sol";
import {DualMode} from "../src/DualMode.sol";
import {IPoolV2Verifier} from "../src/ShieldedPoolV2.sol";
import {FakeStream} from "./slow/SlowModeFake.t.sol";
import {BenchBLS} from "./BenchBLS.sol";
import {Canary} from "./Canary.sol";

/// The garnish v2 program (smoke/garnish.bin) fails closed when a precompile it calls stops answering. It calls two: modexp
/// (address 5, reject code 3) and SHA-256 (address 2, reject code 4). A call to an address without code succeeds and returns
/// nothing, so a test of the call's success flag alone would go on and read, as the answer, what memory held before the call.
/// The program tests the returned size after every one of those calls: anything but 32 bytes is rejected with the call's code.
///
/// How a precompile that is gone is stood for. `vm.etch` refuses a precompile address (Foundry 1.5.1: "cannot use precompile
/// 0x…05 as an argument"), so the code there cannot be replaced by empty code. `vm.mockCall(address, any calldata, no return
/// data)` does to a call what an address without code does: the call succeeds, returns nothing and leaves the output area of
/// memory as it was (`_gone` checks exactly that before a test relies on it).
///
/// The inputs are real packets that the program accepts: test/fixtures/garnish/job-{0,1,2} (see FastGarnish.t.sol) and the
/// packet of the sealed-key fast spend test/fixtures/fast-real/t1.json (see FastRealKey.t.sol).
contract GarnishFailClosedTest is Test {
    address constant SHA256 = address(2);
    address constant MODEXP = address(5);
    uint256 constant PACKETS = 4;

    address garnish;
    IPoolV2Verifier bench;
    DualMode dual;

    function setUp() public {
        bytes memory init = new DeployPoolV2().garnishInit();
        address g;
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
        garnish = g;
        bench = IPoolV2Verifier(address(new BenchBLS()));
        FakeStream stream = new FakeStream(keccak256("fail closed"));
        dual = new DualMode(bench, garnish, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
    }

    /// The program's calldata for real packet `n`: the eight public words, then the packet.
    function _input(uint256 n) internal view returns (bytes memory) {
        if (n < 3) {
            string memory base = string.concat("test/fixtures/garnish/job-", vm.toString(n));
            return bytes.concat(
                vm.parseBytes(string.concat("0x", vm.readFile(string.concat(base, ".pub")))),
                vm.readFileBinary(string.concat(base, ".bin"))
            );
        }
        // the sealed-key fixture: its proof is the mode byte, the 512-byte BLS proof, then the packet
        string memory json = vm.readFile("test/fixtures/fast-real/t1.json");
        bytes memory proof = vm.parseJsonBytes(json, ".proof");
        bytes memory packet = new bytes(proof.length - 513);
        for (uint256 i; i < packet.length; ++i) packet[i] = proof[513 + i];
        return bytes.concat(abi.encodePacked(Canary.sealedPub()), packet);
    }

    /// The program's answer to `input`: `accepted` when it returns the word 1; else `code`, the one word it reverts with.
    function _ask(bytes memory input) internal view returns (bool accepted, uint256 code) {
        (bool ok, bytes memory ret) = garnish.staticcall(input);
        assertEq(ret.length, 32, "the program answers one word, returned or reverted");
        uint256 word = abi.decode(ret, (uint256));
        if (ok) assertEq(word, 1, "the program returns the word 1 or reverts");
        return (ok, ok ? 0 : word);
    }

    function _accepts(bytes memory input) internal view returns (bool accepted) {
        (accepted,) = _ask(input);
    }

    function _rejects(bytes memory input) internal view returns (uint256 code) {
        bool accepted;
        (accepted, code) = _ask(input);
        assertFalse(accepted, "accepted");
    }

    /// From here on a call to `precompile` succeeds and returns `size` bytes (0: what an address without code does).
    function _answers(address precompile, uint256 size) internal {
        bytes memory data = new bytes(size);
        for (uint256 i; i < size; ++i) data[i] = bytes1(uint8(i + 1));
        vm.mockCall(precompile, bytes(""), data);
        (bool ok, bytes memory ret) = precompile.staticcall(hex"00");
        assertTrue(ok, "the stand-in call succeeds");
        assertEq(ret.length, size, "the stand-in returns the size asked for");
    }

    /// From here on `precompile` answers as an address without code: the call succeeds, returns nothing, and the word of
    /// memory the caller named for the output keeps what it held.
    function _gone(address precompile) internal {
        _answers(precompile, 0);
        uint256 kept;
        bool ok;
        uint256 size;
        assembly {
            mstore(0, 0xdead)
            ok := staticcall(gas(), precompile, 0, 32, 0, 32)
            size := returndatasize()
            kept := mload(0)
        }
        assertTrue(ok && size == 0 && kept == 0xdead, "the stand-in is not a call to an address without code");
    }

    /// With both precompiles in place every real packet is accepted (the same check runs again after each stand-in is cleared).
    function test_theRealPacketsAreAccepted() public view {
        for (uint256 n; n < PACKETS; ++n) assertTrue(_accepts(_input(n)), "a real packet");
    }

    /// modexp gone: every real packet is rejected with code 3, at the first inverse the program takes.
    function test_modexpGone_rejects3() public {
        for (uint256 n; n < PACKETS; ++n) {
            bytes memory input = _input(n);
            assertTrue(_accepts(input), "accepted with the precompile in place");
            _gone(MODEXP);
            assertEq(_rejects(input), 3, "modexp returns nothing: reject 3");
            vm.clearMockedCalls();
            assertTrue(_accepts(input), "accepted again");
        }
    }

    /// SHA-256 gone: every real packet is rejected with code 4, at the first hash of the transcript.
    function test_sha256Gone_rejects4() public {
        for (uint256 n; n < PACKETS; ++n) {
            bytes memory input = _input(n);
            assertTrue(_accepts(input), "accepted with the precompile in place");
            _gone(SHA256);
            assertEq(_rejects(input), 4, "SHA-256 returns nothing: reject 4");
            vm.clearMockedCalls();
            assertTrue(_accepts(input), "accepted again");
        }
    }

    /// The test is on the size, 32 bytes exactly: a shorter or longer answer of either precompile is rejected too.
    function test_anAnswerOfAnotherSizeIsRejected() public {
        bytes memory input = _input(0);
        uint256[5] memory sizes = [uint256(1), 31, 33, 64, 4096];
        for (uint256 i; i < sizes.length; ++i) {
            _answers(MODEXP, sizes[i]);
            assertEq(_rejects(input), 3, "modexp, wrong size");
            vm.clearMockedCalls();
            _answers(SHA256, sizes[i]);
            assertEq(_rejects(input), 4, "SHA-256, wrong size");
            vm.clearMockedCalls();
        }
        assertTrue(_accepts(input), "accepted again");
    }

    /// A call that fails is rejected with the same codes (the test the program already made).
    function test_aFailingCallIsRejected() public {
        bytes memory input = _input(0);
        vm.mockCallRevert(MODEXP, bytes(""), bytes(""));
        assertEq(_rejects(input), 3, "modexp fails");
        vm.clearMockedCalls();
        vm.mockCallRevert(SHA256, bytes(""), bytes(""));
        assertEq(_rejects(input), 4, "SHA-256 fails");
        vm.clearMockedCalls();
        assertTrue(_accepts(input), "accepted again");
    }

    /// Through DualMode: a real fast proof (FastGarnish.t.sol's job 0: BenchBLS proof, then the packet) is taken, and refused
    /// while either precompile is gone. The BLS leg calls neither of the two and still accepts its part, so the refusal is
    /// the garnish's.
    function test_dualModeRefusesAFastProofWhileAPrecompileIsGone() public {
        uint256[8] memory pub = Canary.benchPub();
        bytes memory fast = vm.readFileBinary("test/fixtures/garnish/fast-0.bin");
        bytes memory proof = bytes.concat(hex"00", fast);
        bytes memory bls = Canary.benchProof();
        assertTrue(dual.verifyProof(proof, pub), "the real fast proof");
        address[2] memory precompiles = [MODEXP, SHA256];
        for (uint256 i; i < 2; ++i) {
            _gone(precompiles[i]);
            assertTrue(bench.verifyProof(bls, pub), "the BLS leg still accepts");
            assertFalse(dual.verifyProof(proof, pub), "refused while the precompile is gone");
            vm.clearMockedCalls();
            assertTrue(dual.verifyProof(proof, pub), "taken again");
        }
    }

    /// Reject code 1 (the packet does not end at the sibling cursor) is the same word as the success answer, and it is a
    /// revert: the program's call fails, and DualMode, which takes an answer only from a call that succeeded, refuses.
    function test_rejectCode1IsARevertAndDualModeRefusesIt() public view {
        bytes memory input = bytes.concat(_input(0), hex"00");
        (bool ok, bytes memory ret) = garnish.staticcall(input);
        assertFalse(ok, "one byte after the packet: the call reverts");
        assertEq(ret, abi.encode(uint256(1)), "with the word 1, the same word success returns");
        uint256[8] memory pub = Canary.benchPub();
        bytes memory fast = vm.readFileBinary("test/fixtures/garnish/fast-0.bin");
        assertTrue(dual.verifyProof(bytes.concat(hex"00", fast), pub), "the real fast proof");
        assertFalse(dual.verifyProof(bytes.concat(hex"00", fast, hex"00"), pub), "one byte more: refused");
    }
}
