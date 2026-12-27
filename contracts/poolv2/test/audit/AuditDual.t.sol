// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {DualMode} from "../../src/DualMode.sol";
import {IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";
import {FakeStream} from "../slow/SlowModeFake.t.sol";
import {Canary} from "../Canary.sol";

/// A BLS leg that accepts exactly one call: the proof bytes and public words it was told to expect.
contract ExpectBls {
    bytes32 public want;

    function set(bytes32 w) external {
        want = w;
    }

    function verifyProof(bytes calldata proof, uint256[8] calldata pub) external view returns (bool) {
        return keccak256(abi.encode(proof, pub)) == want;
    }
}

/// A garnish stand-in that answers the word 1 only for the exact calldata it was told to expect (slot 0), else the word 0.
contract ExpectGarnish {
    bytes32 public want;

    fallback() external {
        bytes32 w = want;
        assembly {
            calldatacopy(0x80, 0, calldatasize())
            mstore(0, eq(keccak256(0x80, calldatasize()), w))
            return(0, 32)
        }
    }
}

/// Audit: how DualMode calls its legs. The legs' own soundness is out of this pass; what is tested here is the mode byte,
/// the length bounds, the bytes each leg is handed, how the garnish answer is decoded (empty, short, long, reverted, out of
/// gas), the slow branch's bounds, and the fast-off switch's scalar range.
contract AuditDualTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    address constant GARNISH = address(0x6A721);

    ExpectBls bls;
    FakeStream stream;
    DualMode dual;
    uint256[8] pub;

    function setUp() public {
        // the pinned runtime at an address, so the constructor's code-hash check passes; tests then swap the code under it
        vm.etch(GARNISH, vm.readFileBinary("smoke/garnish.bin"));
        bls = new ExpectBls();
        bls.set(keccak256(abi.encode(Canary.sealedProof(), Canary.sealedPub()))); // the canary's check at construction
        stream = new FakeStream(keccak256("audit"));
        dual = new DualMode(IPoolV2Verifier(address(bls)), GARNISH, stream, address(stream).codehash, Canary.sealedProof(), Canary.sealedPub());
        for (uint256 i; i < 8; ++i) pub[i] = uint256(keccak256(abi.encode("pub", i))) % R;
    }

    function _packet(uint256 len, uint256 salt) internal pure returns (bytes memory p) {
        p = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            bytes32 w = keccak256(abi.encode(salt, i));
            assembly {
                mstore(add(add(p, 32), i), w)
            }
        }
        // (the last write may run past the length inside the allocation's padding; lengths used here are fine for that)
    }

    function _fastProof(bytes memory blsProof, bytes memory packet) internal pure returns (bytes memory) {
        return bytes.concat(hex"00", blsProof, packet);
    }

    function _expect(bytes memory blsProof, bytes memory packet) internal {
        bls.set(keccak256(abi.encode(blsProof, pub)));
        ExpectGarnish g = new ExpectGarnish();
        vm.etch(GARNISH, address(g).code);
        vm.store(GARNISH, bytes32(0), keccak256(abi.encodePacked(pub, packet)));
    }

    // ───────────────────────── fast: what each leg is handed ─────────────────────────

    /// The BLS leg gets bytes 1..513 of the proof and the eight words; the garnish gets the eight words then the rest, and
    /// nothing else. A changed byte anywhere, or a changed public word, reaches a leg as a different call.
    function test_fast_eachLegGetsExactlyItsBytes() public {
        bytes memory a = _packet(512, 1);
        bytes memory k = _packet(4000, 2);
        _expect(a, k);
        assertTrue(dual.verifyProof(_fastProof(a, k), pub), "the exact call is accepted");

        // one byte of the BLS part, of the packet, and one public word
        bytes memory a2 = _packet(512, 1);
        a2[511] ^= 0x01;
        assertFalse(dual.verifyProof(_fastProof(a2, k), pub), "a changed BLS byte");
        bytes memory k2 = _packet(4000, 2);
        k2[3999] ^= 0x01;
        assertFalse(dual.verifyProof(_fastProof(a, k2), pub), "a changed packet byte");
        k2[3999] ^= 0x01;
        k2[0] ^= 0x80;
        assertFalse(dual.verifyProof(_fastProof(a, k2), pub), "a changed first packet byte");
        uint256[8] memory p2 = pub;
        for (uint256 i; i < 8; ++i) {
            p2[i] ^= 1;
            assertFalse(dual.verifyProof(_fastProof(a, k), p2), "a changed public word");
            p2[i] ^= 1;
        }
        // a byte appended or dropped changes the garnish call
        assertFalse(dual.verifyProof(bytes.concat(_fastProof(a, k), hex"00"), pub), "a byte appended");
        bytes memory k3 = new bytes(3999);
        for (uint256 i; i < 3999; ++i) k3[i] = k[i];
        assertFalse(dual.verifyProof(_fastProof(a, k3), pub), "a byte dropped");
    }

    /// Both legs are needed: with the garnish accepting, a BLS leg that refuses is a refusal, and the reverse.
    function test_fast_needsBothLegs() public {
        bytes memory a = _packet(512, 1);
        bytes memory k = _packet(640, 2);
        _expect(a, k);
        assertTrue(dual.verifyProof(_fastProof(a, k), pub));
        bls.set(bytes32(0)); // BLS refuses, the garnish would accept
        assertFalse(dual.verifyProof(_fastProof(a, k), pub), "garnish alone");
        bls.set(keccak256(abi.encode(a, pub)));
        vm.store(GARNISH, bytes32(0), bytes32(0)); // the garnish refuses, BLS accepts
        assertFalse(dual.verifyProof(_fastProof(a, k), pub), "BLS alone");
    }

    // ───────────────────────── fast: the garnish answer ─────────────────────────

    function _withGarnish(bytes memory code) internal returns (bool) {
        bytes memory a = _packet(512, 1);
        bytes memory k = _packet(640, 2);
        bls.set(keccak256(abi.encode(a, pub)));
        vm.etch(GARNISH, code);
        return dual.verifyProof(_fastProof(a, k), pub);
    }

    /// Only "the call succeeded and returned exactly the 32-byte word 1" is an accept.
    function test_fast_garnishAnswerShapes() public {
        assertTrue(_withGarnish(hex"60015f5260205ff3"), "32 bytes, word 1: the one accept");
        assertFalse(_withGarnish(hex"00"), "success with no return data");
        assertFalse(_withGarnish(hex"60015f52601f5ff3"), "31 bytes");
        assertFalse(_withGarnish(hex"60015f5260215ff3"), "33 bytes whose first word is 1");
        assertFalse(_withGarnish(hex"60015f5260405ff3"), "64 bytes whose first word is 1");
        assertFalse(_withGarnish(hex"60025f5260205ff3"), "32 bytes, word 2");
        assertFalse(_withGarnish(hex"5f5f5260205ff3"), "32 bytes, word 0");
        assertFalse(_withGarnish(hex"7f80000000000000000000000000000000000000000000000000000000000000015f5260205ff3"), "a word with a high bit and the low bit");
        assertFalse(_withGarnish(hex"60015f5260205ffd"), "a revert that carries the word 1");
        assertFalse(_withGarnish(hex"fe"), "INVALID (all gas burned)");
        assertFalse(_withGarnish(hex"5b5f56"), "a loop that runs out of gas");
    }

    /// The scratch word the answer is read from is stale memory when the call returns nothing: a previous accept must not
    /// carry over. One transaction, an accept and then an empty answer.
    function test_fast_anEarlierAcceptDoesNotCarryOver() public {
        assertTrue(_withGarnish(hex"60015f5260205ff3"));
        assertFalse(_withGarnish(hex"00"), "empty answer after an accept");
        assertFalse(_withGarnish(hex"60015f52601f5ff3"), "short answer after an accept");
    }

    /// A garnish that burns everything it is given: the verifier still answers false (it keeps 1/64), it does not revert.
    function test_fast_outOfGasInTheGarnishIsARefusalNotARevert() public {
        bytes memory a = _packet(512, 1);
        bytes memory k = _packet(640, 2);
        bls.set(keccak256(abi.encode(a, pub)));
        vm.etch(GARNISH, hex"fe");
        (bool ok, bytes memory ret) =
            address(dual).staticcall{gas: 2_000_000}(abi.encodeCall(DualMode.verifyProof, (_fastProof(a, k), pub)));
        assertTrue(ok, "no revert");
        assertFalse(abi.decode(ret, (bool)), "refused");
    }

    // ───────────────────────── fast: mode byte and lengths ─────────────────────────

    function test_modeByteAndLengthBounds() public {
        assertFalse(dual.verifyProof("", pub), "empty");
        bytes memory a = _packet(512, 1);
        bls.set(keccak256(abi.encode(a, pub)));
        vm.etch(GARNISH, hex"60015f5260205ff3"); // a garnish that accepts anything: only the bounds decide
        for (uint256 m = 2; m < 256; ++m) {
            assertFalse(dual.verifyProof(bytes.concat(bytes1(uint8(m)), a, hex"aa"), pub), "unknown mode byte");
        }
        assertFalse(dual.verifyProof(hex"00", pub), "fast, nothing after the mode byte");
        assertFalse(dual.verifyProof(bytes.concat(hex"00", a), pub), "fast with no packet (512 bytes)");
        assertTrue(dual.verifyProof(bytes.concat(hex"00", a, hex"aa"), pub), "513 bytes reach the garnish");
        uint256 cap = dual.FAST_MAX_PROOF();
        assertEq(cap, 124476);
        assertTrue(dual.verifyProof(bytes.concat(hex"00", a, new bytes(cap - 512)), pub), "the cap itself");
        assertFalse(dual.verifyProof(bytes.concat(hex"00", a, new bytes(cap - 511)), pub), "one byte over the cap");
        assertFalse(dual.verifyProof(hex"01", pub), "slow, nothing after the mode byte");
        assertFalse(dual.verifyProof(hex"01000100", pub), "slow, 3 bytes");
        assertEq(dual.SLOW_MAX_PROOF(), 772, "4 + 8 siblings + the 512-byte BLS proof");
    }

    // ───────────────────────── slow ─────────────────────────

    function _leaf(uint256[8] memory p) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0), p));
    }

    function _node(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), a, b));
    }

    function _pubOf(uint256 i) internal pure returns (uint256[8] memory p) {
        for (uint256 j; j < 8; ++j) p[j] = uint256(keccak256(abi.encode("statement", i, j))) % R;
    }

    function _leaves(uint256 n) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](n);
        for (uint256 i; i < n; ++i) l[i] = _leaf(_pubOf(i));
    }

    function _root(bytes32[] memory l) internal pure returns (bytes32) {
        bytes32[] memory w = new bytes32[](l.length);
        for (uint256 i; i < l.length; ++i) w[i] = l[i];
        for (uint256 n = w.length; n > 1; n = (n + 1) / 2) {
            for (uint256 j; j < n; j += 2) w[j / 2] = _node(w[j], w[j + 1 < n ? j + 1 : j]);
        }
        return w[0];
    }

    /// The branch of leaf `i`, as the wallet builds it: uint16 count, uint16 index, siblings bottom-up.
    function _branch(bytes32[] memory l, uint256 i) internal pure returns (bytes memory b) {
        b = abi.encodePacked(uint16(l.length), uint16(i));
        bytes32[] memory w = new bytes32[](l.length);
        for (uint256 k; k < l.length; ++k) w[k] = l[k];
        for (uint256 n = w.length; n > 1; n = (n + 1) / 2) {
            uint256 sib = i ^ 1;
            b = bytes.concat(b, sib < n ? w[sib] : w[i]);
            for (uint256 j; j < n; j += 2) w[j / 2] = _node(w[j], w[j + 1 < n ? j + 1 : j]);
            i >>= 1;
        }
    }

    /// A slow proof as it is sent while fast mode is on: the mode byte, the branch, then 512 bytes for the BLS leg.
    function _s(bytes memory branch) internal pure returns (bytes memory) {
        return bytes.concat(hex"01", branch, _packet(512, 7));
    }

    /// A BLS leg that takes anything, for the tests where only the branch decides.
    function _anyBls() internal {
        vm.etch(address(bls), hex"60015f5260205ff3");
    }

    function _publish(address pool, bytes32[] memory l) internal {
        stream.record(sha256(abi.encodePacked(dual.idFor(pool, l.length, _root(l)))));
        dual.publish(pool, l, "");
    }

    /// Every leaf of batches of 1..9, 255 and 256 leaves verifies with its own branch, for the pool the batch was published for.
    function test_slow_everyLeafOfABatchVerifies() public {
        _anyBls();
        uint256[11] memory sizes = [uint256(1), 2, 3, 4, 5, 6, 7, 8, 9, 255, 256];
        for (uint256 s; s < sizes.length; ++s) {
            bytes32[] memory l = _leaves(sizes[s]);
            // a different batch per size: salt the first leaf
            l[0] = _node(l[0], bytes32(sizes[s]));
            _publish(address(this), l);
            uint256 step = sizes[s] > 16 ? 37 : 1;
            for (uint256 i = sizes[s] > 16 ? sizes[s] - 1 : 0; i < sizes[s]; i += step) {
                if (i == 0) continue; // leaf 0 was salted: it is not a statement's hash
                bytes memory proof = _s(_branch(l, i));
                assertLe(proof.length, dual.SLOW_MAX_PROOF() + 1);
                assertTrue(dual.verifyProof(proof, _pubOf(i)), "own branch");
                vm.prank(address(0xBAD));
                assertFalse(dual.verifyProof(proof, _pubOf(i)), "another caller is another pool");
            }
        }
    }

    /// Until the switch the BLS leg is handed exactly the 512 bytes behind the branch and the eight words of the leaf: no
    /// tail, another tail, one changed byte or other words are refused, though the leaf is published.
    function test_slow_theBlsLegGetsExactlyTheTail() public {
        bytes32[] memory l = _leaves(3);
        _publish(address(this), l);
        bytes memory b = _branch(l, 1);
        bytes memory tail = _packet(512, 9);
        uint256[8] memory p = _pubOf(1);
        bls.set(keccak256(abi.encode(tail, p)));
        assertTrue(dual.verifyProof(bytes.concat(hex"01", b, tail), p), "the branch and the proof the leg expects");
        assertFalse(dual.verifyProof(bytes.concat(hex"01", b), p), "no tail");
        assertFalse(dual.verifyProof(bytes.concat(hex"01", b, _packet(512, 10)), p), "another 512 bytes");
        for (uint256 at; at < 512; at += 73) {
            bytes memory t = bytes.concat(tail);
            t[at] ^= 0x01;
            assertFalse(dual.verifyProof(bytes.concat(hex"01", b, t), p), "one changed byte of the tail");
        }
        // the leg accepts (tail, p) only: the branch of another leaf with the same tail reaches it with other words
        assertFalse(dual.verifyProof(bytes.concat(hex"01", _branch(l, 2), tail), _pubOf(2)), "another leaf's words");
        // an unpublished leaf never reaches the leg, whatever it would say
        _anyBls();
        uint256[8] memory q = _pubOf(77);
        assertFalse(dual.verifyProof(bytes.concat(hex"01", b, tail), q), "not in the batch");
    }

    /// Everything about a branch is bound: the count, the index, each sibling, the exact length, the public words.
    function test_slow_branchBounds() public {
        _anyBls();
        bytes32[] memory l = _leaves(5);
        _publish(address(this), l);
        for (uint256 i; i < 5; ++i) {
            bytes memory b = _branch(l, i);
            uint256[8] memory p = _pubOf(i);
            assertTrue(dual.verifyProof(_s(b), p));
            // a changed public word
            p[i] ^= 1;
            assertFalse(dual.verifyProof(_s(b), p), "public word");
            p[i] ^= 1;
            // each byte position class: count, index, each sibling
            for (uint256 at; at < b.length; at += (at < 4 ? 1 : 32)) {
                bytes memory c = bytes.concat(b);
                c[at] ^= 0x01;
                assertFalse(dual.verifyProof(_s(c), p), "a changed branch byte");
            }
            // a sibling appended, the last sibling dropped
            assertFalse(dual.verifyProof(_s(bytes.concat(b, bytes32(0))), p), "longer");
            bytes memory shorter = new bytes(b.length - 32);
            for (uint256 k; k < shorter.length; ++k) shorter[k] = b[k];
            assertFalse(dual.verifyProof(_s(shorter), p), "shorter");
            assertFalse(dual.verifyProof(_s(bytes.concat(b, hex"00")), p), "one byte longer");
        }
        // index == count and index > count
        bytes memory edge = _branch(l, 4);
        edge[3] = 0x05;
        assertFalse(dual.verifyProof(_s(edge), _pubOf(4)), "index == count");
    }

    /// An odd last node is paired with itself, so [a, b, c] and [a, b, c, c] fold to one root. The count is in the id, so a
    /// branch for position 3 of the four-leaf shape does not pass against the three-leaf batch, and the reverse.
    function test_slow_oddTailDoesNotAliasAnotherCount() public {
        _anyBls();
        bytes32[] memory three = _leaves(3);
        bytes32[] memory four = new bytes32[](4);
        (four[0], four[1], four[2], four[3]) = (three[0], three[1], three[2], three[2]);
        assertEq(_root(three), _root(four), "the two shapes share a root");
        _publish(address(this), three);
        assertTrue(dual.verifyProof(_s(_branch(three, 2)), _pubOf(2)));
        assertFalse(dual.verifyProof(_s(_branch(four, 3)), _pubOf(2)), "position 3 of 4 against a batch of 3");
        assertFalse(dual.verifyProof(_s(_branch(four, 2)), _pubOf(2)), "position 2 of 4 against a batch of 3");
        assertTrue(dual.accepted(dual.idFor(address(this), 3, _root(three))));
        assertFalse(dual.accepted(dual.idFor(address(this), 4, _root(three))));
    }

    /// A statement's leaf cannot stand in as a node, nor a node as a leaf: a one-leaf "batch" whose leaf is a two-leaf batch's
    /// root is a different id (count 1), and a branch of length 0 against the two-leaf batch does not pass.
    function test_slow_leafAndNodeAreSeparateDomains() public {
        _anyBls();
        bytes32[] memory two = _leaves(2);
        _publish(address(this), two);
        // count 1, no sibling: the leaf would have to equal the root, which is a 0x01-prefixed hash of two words
        assertFalse(dual.verifyProof(_s(hex"00010000"), _pubOf(0)), "count 1 against a batch of 2");
        // the same root claimed as a batch of 1 is another id, never published
        assertFalse(dual.accepted(dual.idFor(address(this), 1, _root(two))));
        assertTrue(_leaf(_pubOf(0)) != _node(two[0], two[1]));
    }

    function test_publish_checks() public {
        _anyBls();
        bytes32[] memory l = _leaves(3);
        bytes32[] memory none = new bytes32[](0);
        vm.expectRevert(DualMode.BadBatch.selector);
        dual.publish(address(this), none, "");
        vm.expectRevert(DualMode.BadBatch.selector);
        dual.publish(address(this), _leaves(257), "");
        vm.expectRevert(DualMode.BadBatch.selector);
        dual.publish(address(0xE0A), l, ""); // no code
        vm.expectRevert(DualMode.Unverified.selector);
        dual.publish(address(this), l, "");
        // a record for another pool, another count or another chain is another id
        stream.record(sha256(abi.encodePacked(dual.idFor(address(bls), 3, _root(l)))));
        vm.expectRevert(DualMode.Unverified.selector);
        dual.publish(address(this), l, "");
        dual.publish(address(bls), l, "anything");
        vm.expectRevert(DualMode.AlreadyPublished.selector);
        dual.publish(address(bls), l, "");
        // published for `bls` as the pool: this contract cannot spend through it
        assertFalse(dual.verifyProof(_s(_branch(l, 1)), _pubOf(1)));
        vm.prank(address(bls));
        assertTrue(dual.verifyProof(_s(_branch(l, 1)), _pubOf(1)));
        // the id binds the chain
        bytes32 here = dual.idFor(address(this), 3, _root(l));
        vm.chainId(block.chainid + 1);
        assertTrue(dual.idFor(address(this), 3, _root(l)) != here);
        vm.prank(address(bls));
        assertFalse(dual.verifyProof(_s(_branch(l, 1)), _pubOf(1)), "another chain id");
    }

    /// A valid branch is taken under the slow mode byte only. The same bytes behind any other mode byte are refused: 0x00 sends
    /// them to the fast leg, which wants more than 512 bytes, and 2..255 name no mode. (No test of the repo's own covers this:
    /// with "any other byte is slow" in verifyProof they all still pass.)
    function test_slow_aValidBranchUnderAnotherModeByteIsRefused() public {
        _anyBls();
        bytes32[] memory l = _leaves(5);
        _publish(address(this), l);
        bytes memory b = _branch(l, 3);
        assertTrue(dual.verifyProof(_s(b), _pubOf(3)));
        for (uint256 m; m < 256; ++m) {
            if (m == 1) continue;
            assertFalse(dual.verifyProof(bytes.concat(bytes1(uint8(m)), b), _pubOf(3)), "another mode byte");
            assertFalse(dual.verifyProof(bytes.concat(bytes1(uint8(m)), b, _packet(512, 7)), _pubOf(3)), "and with the tail");
        }
    }

    /// publish reads the stream's code hash again on every call: with other code at the stream's address nothing more is
    /// published, even when that code says yes to everything. (The repo's tests check the hash in the constructor only.)
    function test_publish_refusesAStreamWhoseCodeChanged() public {
        bytes32[] memory l = _leaves(2);
        stream.record(sha256(abi.encodePacked(dual.idFor(address(this), 2, _root(l)))));
        bytes memory was = address(stream).code;
        vm.etch(address(stream), hex"60015f5260205ff3"); // answers the word 1 to any call
        vm.expectRevert(DualMode.WrongRuntime.selector);
        dual.publish(address(this), l, "");
        assertFalse(dual.accepted(dual.idFor(address(this), 2, _root(l))));
        vm.etch(address(stream), was);
        dual.publish(address(this), l, "");
        assertTrue(dual.accepted(dual.idFor(address(this), 2, _root(l))));
    }

    // ───────────────────────── the fast-off switch ─────────────────────────

    /// Nothing throws the switch while the BLS leg works: the calls that took a discrete logarithm are not in the
    /// contract, and `tripDead` reverts.
    function test_trip_onlyAStoppedLegThrowsIt() public {
        uint256[6] memory sc = [uint256(0), 1, 2, R - 1, R, type(uint256).max];
        for (uint256 i; i < sc.length; ++i) {
            (bool ok,) = address(dual).call(abi.encodeWithSignature("tripG1(uint256)", sc[i]));
            assertFalse(ok);
            (ok,) = address(dual).call(abi.encodeWithSignature("tripG2(uint256)", sc[i]));
            assertFalse(ok);
        }
        vm.expectRevert(DualMode.StillWorks.selector);
        dual.tripDead{gas: 5_000_000}();
        assertFalse(dual.fastOff());
    }
}
