// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {TransactVerifier} from "../../src/TransactVerifier.sol";

/// Audit: `TransactVerifier`'s own input checks (TransactVerifier.sol:30-40), by behaviour, on the repo's real proof
/// (test/fixtures/fast-real/t1.json: the ceremony's key, one real spend).
///
/// The repo holds these three checks only through the creation-code pin (test/FastRealKey.t.sol:109-115), which fails on any
/// change of the file. No test of the repo sends the verifier a public word at or above R, a proof of another length, or a
/// y coordinate at or above the field modulus.
contract AuditVerifierTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 constant Q_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 constant Q_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    TransactVerifier v;
    bytes bls; // A (128 bytes), B (256), C (128)
    uint256[8] pub;

    function setUp() public {
        string memory json = vm.readFile("test/fixtures/fast-real/t1.json");
        v = new TransactVerifier();
        bytes memory proof = vm.parseJsonBytes(json, ".proof"); // 0x00, then the 512 bytes, then the garnish packet
        assertEq(uint8(proof[0]), 0, "fast mode byte");
        bls = new bytes(512);
        for (uint256 i; i < 512; ++i) bls[i] = proof[i + 1];
        uint256[] memory a = vm.parseJsonUintArray(json, ".pub");
        assertEq(a.length, 8);
        for (uint256 i; i < 8; ++i) pub[i] = a[i];
    }

    /// The verifier's answer. A broken point makes a precompile fail, which burns the gas it was given: the call is bounded.
    function _says(bytes memory proof, uint256[8] memory words) internal view returns (bool) {
        (bool ok, bytes memory ret) = address(v).staticcall{gas: 4_000_000}(abi.encodeCall(v.verifyProof, (proof, words)));
        assertTrue(ok, "verifyProof reverted");
        assertEq(ret.length, 32);
        return abi.decode(ret, (bool));
    }

    function _word(bytes memory b, uint256 at) internal pure returns (uint256 w) {
        assembly {
            w := mload(add(add(b, 32), at))
        }
    }

    function _setWord(bytes memory b, uint256 at, uint256 w) internal pure {
        assembly {
            mstore(add(add(b, 32), at), w)
        }
    }

    function _copy(bytes memory b) internal pure returns (bytes memory c) {
        c = new bytes(b.length);
        for (uint256 i; i < b.length; ++i) c[i] = b[i];
    }

    function test_theRealProofVerifies() public view {
        assertTrue(_says(bls, pub));
    }

    /// The G1MSM precompile takes any 32-byte scalar, so without line 32 the word `w + R` would verify as `w`: a second
    /// encoding of every public input (root, asset, nullifiers, outputs, public amount, extHash).
    function test_aPublicWordPlusRIsRefused() public view {
        for (uint256 i; i < 8; ++i) {
            assertLt(pub[i], R);
            uint256[8] memory w = pub;
            w[i] = pub[i] + R; // below 2^256: both terms are below R
            assertFalse(_says(bls, w), "a word at or above R was taken");
            w[i] = R;
            assertFalse(_says(bls, w), "R itself was taken");
            w[i] = type(uint256).max;
            assertFalse(_says(bls, w), "2^256 - 1 was taken");
        }
    }

    /// Exactly 512 bytes: a proof with bytes after it (which the code below line 30 would never read) is refused, and so is a
    /// shorter one.
    function test_theProofIsExactly512Bytes() public view {
        bytes memory longer = new bytes(513);
        for (uint256 i; i < 512; ++i) longer[i] = bls[i];
        assertFalse(_says(longer, pub), "513 bytes");
        bytes memory shorter = new bytes(511);
        for (uint256 i; i < 511; ++i) shorter[i] = bls[i];
        assertFalse(_says(shorter, pub), "511 bytes");
        assertFalse(_says("", pub), "empty");
        bytes memory twice = new bytes(1024);
        for (uint256 i; i < 512; ++i) (twice[i], twice[512 + i]) = (bls[i], bls[i]);
        assertFalse(_says(twice, pub), "1024 bytes");
    }

    /// A's y at or above the field modulus is refused: y + Q (the same point, written another way), Q itself with x = 0
    /// (which the negation would turn into the encoding of infinity), and the point at infinity written (0, 0).
    function test_aNonCanonicalOrInfiniteAIsRefused() public view {
        uint256 yHi = _word(bls, 64);
        uint256 yLo = _word(bls, 96);
        assertTrue(yHi < Q_HI || (yHi == Q_HI && yLo < Q_LO), "the fixture's y is canonical");

        bytes memory p = _copy(bls);
        unchecked {
            uint256 lo = yLo + Q_LO;
            _setWord(p, 96, lo);
            _setWord(p, 64, yHi + Q_HI + (lo < yLo ? 1 : 0));
        }
        assertFalse(_says(p, pub), "y + Q");

        p = _copy(bls);
        _setWord(p, 0, 0);
        _setWord(p, 32, 0);
        _setWord(p, 64, Q_HI);
        _setWord(p, 96, Q_LO);
        assertFalse(_says(p, pub), "(0, Q)");

        p = _copy(bls);
        for (uint256 at; at < 128; at += 32) _setWord(p, at, 0);
        assertFalse(_says(p, pub), "(0, 0)");

        // the negated point (x, Q - y) is a well-formed point and not a proof
        p = _copy(bls);
        unchecked {
            _setWord(p, 96, Q_LO - yLo);
            _setWord(p, 64, Q_HI - yHi - (Q_LO < yLo ? 1 : 0));
        }
        assertFalse(_says(p, pub), "-A");
    }
}
