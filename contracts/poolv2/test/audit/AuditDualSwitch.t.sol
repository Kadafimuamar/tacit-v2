// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {DualMode} from "../../src/DualMode.sol";
import {IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";
import {FakeStream} from "../slow/SlowModeFake.t.sol";
import {BenchBLS} from "../BenchBLS.sol";
import {Canary} from "../Canary.sol";
import {TransactVerifier} from "../../src/TransactVerifier.sol";

/// Audit of the reworked DualMode (after the final cut): the switch that the BLS leg's failure throws (`tripDead`), and
/// which doors are open on each side of the switch. The garnish is the pinned runtime and the packet is a real one; the
/// BLS leg is the benchmark verifier until a test puts other code at its address.
contract AuditDualSwitchTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    address constant GARNISH = address(0x6A722);

    // legs put at the BLS verifier's address
    bytes constant LEG_FALSE = hex"5f5f5260205ff3"; // the word 0
    bytes constant LEG_TRUE = hex"60015f5260205ff3"; // the word 1
    bytes constant LEG_TWO = hex"60025f5260205ff3"; // the word 2
    bytes constant LEG_REVERT = hex"5f5ffd";
    bytes constant LEG_LONG = hex"60015f5260405ff3"; // 64 bytes whose first word is 1
    bytes constant LEG_REVERT_ONE = hex"60015f5260205ffd"; // a revert that carries the word 1

    IPoolV2Verifier bench;
    bytes benchCode;
    FakeStream stream;
    DualMode dual;

    bytes fast; // 512-byte BLS proof || garnish packet, for `pub`
    bytes blsProof;
    bytes packet;
    uint256[8] pub;
    bytes branch; // 0x01 || count 3 || index 1 || two siblings: the leaf of `pub` in a published batch

    function setUp() public {
        vm.etch(GARNISH, vm.readFileBinary("smoke/garnish.bin"));
        bench = IPoolV2Verifier(address(new BenchBLS()));
        benchCode = address(bench).code;
        stream = new FakeStream(keccak256("audit switch"));
        dual = new DualMode(bench, GARNISH, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());

        fast = vm.readFileBinary("test/fixtures/garnish/fast-0.bin");
        blsProof = _cut(fast, 0, 512);
        packet = _cut(fast, 512, fast.length - 512);
        pub = Canary.benchPub();

        // a batch of three for this contract as the pool, the spend at index 1
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = keccak256("another spend");
        leaves[1] = keccak256(abi.encodePacked(bytes1(0), pub));
        leaves[2] = keccak256("a third");
        bytes32 right = _node(leaves[2], leaves[2]);
        bytes32 root = _node(_node(leaves[0], leaves[1]), right);
        stream.record(sha256(abi.encodePacked(dual.idFor(address(this), 3, root))));
        dual.publish(address(this), leaves, "");
        branch = abi.encodePacked(hex"01", uint16(3), uint16(1), leaves[0], right);
    }

    function _node(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), a, b));
    }

    function _cut(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) out[i] = b[from + i];
    }

    /// Whether DualMode takes the proof, given a whole transaction's gas (16,777,216) and no more: a revert is a refusal.
    function _passes(bytes memory proof, uint256[8] memory p) internal view returns (bool ok) {
        try dual.verifyProof{gas: 16_777_216}(proof, p) returns (bool r) {
            ok = r;
        } catch {}
    }

    /// What `tripDead` does when sent exactly `gas_` in a fresh transaction (everything cold): 0 when it returns, else
    /// the selector it reverts with.
    function _tripDead(uint256 gas_) internal returns (bytes4 why) {
        vm.cool(address(dual));
        vm.cool(address(bench));
        try dual.tripDead{gas: gas_}() {}
        catch (bytes memory err) {
            why = err.length >= 4 ? bytes4(err) : bytes4(0xffffffff);
        }
    }

    /// A leg that answers 1 only if it holds more than `t` gas at its second instruction, that is, if it was handed
    /// at least `t + 6`: PUSH3 t, GAS, GT, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN.
    function _needs(uint24 t) internal pure returns (bytes memory) {
        return bytes.concat(hex"62", bytes3(t), hex"5a1160005260206000f3");
    }

    /// The least gas sent to `tripDead` for which it gets past the floor check (cold, as in a transaction of its own).
    function _leastPastTheFloor() internal returns (uint256 hi) {
        uint256 lo = 3_000_000;
        hi = 6_000_000;
        assertEq(_tripDead(lo), DualMode.LowGas.selector);
        assertTrue(_tripDead(hi) != DualMode.LowGas.selector);
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_tripDead(mid) == DualMode.LowGas.selector) lo = mid;
            else hi = mid;
        }
    }

    // ───────────────────────── tripDead: the gas floor ─────────────────────────

    /// A caller cannot make a working leg look dead by sending little gas, to the single unit of gas. The leg here answers
    /// 1 only when it is handed the whole 4,000,000: every amount of gas that gets past the floor check hands it exactly
    /// that, from the least such amount up; every amount under it stops at `LowGas` before the leg is asked.
    /// Each call is a transaction of its own (isolate), so the leg's account is cold when `tripDead` calls it, as on a
    /// chain: `vm.cool` cools an account's storage and leaves the account warm, and a warm leg hides 2,500 gas of the
    /// floor's need (a floor of 4,064,000 protects a warm leg and starves a cold one).
    /// forge-config: default.isolate = true
    function test_tripDead_everyCallPastTheFloorHandsTheLegItsWholeAllowance() public {
        vm.etch(address(bench), _needs(3_999_994)); // 1 only if handed at least 4,000,000
        uint256 least = _leastPastTheFloor();
        emit log_named_uint("least gas sent to tripDead that passes the floor, all cold", least);
        // the floor, the stored canary read cold (25 slots) and the call's small change
        assertGt(least, dual.CANARY_FLOOR() + 25 * 2_100);
        assertLt(least, dual.CANARY_FLOOR() + 25 * 2_100 + 10_000);

        for (uint256 g = least; g < least + 300; ++g) {
            assertEq(_tripDead(g), DualMode.StillWorks.selector, "past the floor the leg was handed less than its allowance");
        }
        for (uint256 g = least - 300; g < least; ++g) {
            assertEq(_tripDead(g), DualMode.LowGas.selector, "under the floor the leg must not be asked");
        }
        for (uint256 g = least; g < 16_777_216; g += 333_333) {
            assertEq(_tripDead(g), DualMode.StillWorks.selector, "more gas");
        }
        assertFalse(dual.fastOff(), "a working leg was starved into tripping");

        // warm, as when a contract calls tripDead after touching the same state: the floor passes sooner and holds too
        uint256 warm = least - 25 * 2_000 - 2_500;
        bytes4 why;
        try dual.tripDead{gas: warm}() {}
        catch (bytes memory err) {
            why = bytes4(err);
        }
        assertTrue(why == DualMode.StillWorks.selector || why == DualMode.LowGas.selector, "warm");
        assertFalse(dual.fastOff());
    }

    /// The allowance is exactly 4,000,000 and not what the caller sends: a leg that needs one unit more is dead for
    /// every caller, with the least gas that passes the floor and with a whole transaction's worth.
    function test_tripDead_aLegThatNeedsOneGasMoreThanTheAllowanceIsDead() public {
        vm.etch(address(bench), _needs(3_999_994));
        uint256 least = _leastPastTheFloor();
        vm.etch(address(bench), _needs(3_999_995)); // 1 only if handed at least 4,000,001
        uint256 snap = vm.snapshotState();
        assertEq(_tripDead(least), bytes4(0), "the least gas past the floor throws the switch");
        assertTrue(dual.fastOff());
        vm.revertToState(snap);
        assertEq(_tripDead(16_777_216), bytes4(0), "and so does a whole transaction's gas");
        assertTrue(dual.fastOff());
    }

    /// What counts as an answer in `tripDead` is stricter than in a spend: 64 bytes whose first word is 1 are an
    /// acceptance to `_fast` and `_slow` (Solidity decodes the first word) and "stopped" to `tripDead` (exactly 32
    /// bytes). No verifier of this suite answers so; with the pinned verifier the two never differ.
    function test_tripDead_anAnswerOfTheWrongSizeIsStoppedThoughASpendWouldTakeIt() public {
        vm.etch(address(bench), LEG_LONG);
        assertTrue(_passes(bytes.concat(hex"00", fast), pub), "a spend takes the long answer");
        assertEq(_tripDead(5_000_000), bytes4(0), "tripDead does not");
        assertTrue(dual.fastOff());
    }

    /// A revert is no answer, whatever it carries: a leg that reverts with the 32-byte word 1 is stopped to `tripDead`,
    /// and no DualMode can be built on it.
    function test_tripDead_aRevertThatCarriesTheWordOneIsNoAnswer() public {
        address leg = address(0xBAD1E6);
        vm.etch(leg, LEG_REVERT_ONE);
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(IPoolV2Verifier(leg), GARNISH, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());

        vm.etch(address(bench), LEG_REVERT_ONE);
        assertFalse(_passes(bytes.concat(hex"00", fast), pub), "no spend through a leg that reverts");
        assertEq(_tripDead(5_000_000), bytes4(0), "and the switch is thrown");
        assertTrue(dual.fastOff());
    }

    /// The canary is exactly 512 bytes, whatever the leg would take: with a leg that says yes to anything, 511 and 513
    /// bytes are refused and 512 are kept, byte for byte.
    function test_constructor_theCanaryIsExactly512Bytes() public {
        address leg = address(0x7E57E6);
        vm.etch(leg, LEG_TRUE);
        uint256[8] memory words = Canary.benchPub();
        bytes32 h = address(stream).codehash;
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(IPoolV2Verifier(leg), GARNISH, stream, h, new bytes(511), words);
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(IPoolV2Verifier(leg), GARNISH, stream, h, new bytes(513), words);
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(IPoolV2Verifier(leg), GARNISH, stream, h, "", words);
        DualMode d = new DualMode(IPoolV2Verifier(leg), GARNISH, stream, h, blsProof, words);
        (bytes memory kept, uint256[8] memory keptWords) = d.canary();
        assertEq(keccak256(kept), keccak256(blsProof));
        assertEq(keccak256(abi.encode(keptWords)), keccak256(abi.encode(words)));
    }

    /// Two checks of DualMode that the code behind them repeats (removing either changes no outcome):
    /// the pinned garnish runtime itself refuses the eight words with no packet behind them, and a slow proof can be no
    /// longer than `SLOW_MAX_PROOF` once the count (at most 256, so at most eight siblings) and the tail (0 or 512) are held.
    function test_theEmptyPacketAndTheLongestSlowProof() public {
        (bool ok, bytes memory r) = GARNISH.staticcall(abi.encodePacked(pub));
        assertFalse(ok && r.length == 32 && abi.decode(r, (uint256)) == 1, "the garnish takes the words alone");
        (ok, r) = GARNISH.staticcall(abi.encodePacked(pub, packet));
        assertTrue(ok && r.length == 32 && abi.decode(r, (uint256)) == 1, "the garnish refuses its own packet");
        assertEq(dual.SLOW_MAX_PROOF(), 4 + 8 * 32 + 512);

        // a batch of 256 for this contract: the longest branch there is, with its BLS proof, is exactly the cap
        bytes32[] memory leaves = new bytes32[](256);
        for (uint256 i; i < 256; ++i) leaves[i] = keccak256(abi.encode("filler", i));
        leaves[255] = keccak256(abi.encodePacked(bytes1(0), pub));
        bytes memory sibs;
        bytes32[] memory level = new bytes32[](256);
        for (uint256 i; i < 256; ++i) level[i] = leaves[i];
        uint256 pos = 255;
        for (uint256 w = 256; w > 1; w /= 2) {
            sibs = bytes.concat(sibs, level[pos ^ 1]);
            for (uint256 i; i < w; i += 2) level[i / 2] = _node(level[i], level[i + 1]);
            pos >>= 1;
        }
        stream.record(sha256(abi.encodePacked(dual.idFor(address(this), 256, level[0]))));
        dual.publish(address(this), leaves, "");
        bytes memory longest = bytes.concat(hex"01", bytes2(uint16(256)), bytes2(uint16(255)), sibs, blsProof);
        assertEq(longest.length, 1 + dual.SLOW_MAX_PROOF());
        assertTrue(_passes(longest, pub), "the longest slow proof");
        assertFalse(_passes(bytes.concat(longest, hex"00"), pub), "one byte more");
        assertFalse(_passes(hex"02", pub), "the alone tag and nothing, before the switch");
        vm.etch(address(bench), LEG_REVERT);
        assertEq(_tripDead(5_000_000), bytes4(0));
        assertFalse(_passes(hex"02", pub), "the alone tag and nothing, after the switch");
        assertFalse(_passes(bytes.concat(longest, hex"00"), pub), "one byte more, after the switch");
        assertTrue(_passes(longest, pub), "the longest slow proof, after the switch");
    }

    /// What building DualMode costs with the real checks in its constructor (both hash-to-curve targets, the canary's
    /// check by the BLS leg, the slow leg, 25 slots of canary): a small part of one transaction's 16,777,216.
    function test_constructor_gasIsFarUnderOneTransaction() public {
        uint256[8] memory words = Canary.benchPub();
        bytes32 h = address(stream).codehash;
        vm.cool(address(bench));
        vm.cool(GARNISH);
        vm.cool(address(stream));
        uint256 g = gasleft();
        DualMode d = new DualMode(bench, GARNISH, stream, h, blsProof, words);
        g -= gasleft();
        emit log_named_uint("gas to build DualMode (execution and code deposit, without the transaction's own cost)", g);
        emit log_named_uint("DualMode runtime bytes", address(d).code.length);
        assertLt(g, 6_000_000);
        assertLt(address(d).code.length, 24_576);
    }

    /// The deploy's canary (smoke/transact-proof.json, all eight words set) under the ceremony's verifier: the check costs
    /// less than a tenth of the 4,000,000 `tripDead` gives it, so only a fork that makes it more than ten times dearer
    /// lets anyone throw the switch. The recorded one-note spend (a zero word) is no dearer.
    function test_theCanaryCheckCostsUnderATenthOfItsAllowance() public {
        IPoolV2Verifier ceremony = IPoolV2Verifier(address(new TransactVerifier()));
        bytes memory data = abi.encodeCall(IPoolV2Verifier.verifyProof, (Canary.mainnetProof(), Canary.mainnetPub()));
        vm.cool(address(ceremony));
        uint256 g = gasleft();
        (bool ok, bytes memory r) = address(ceremony).staticcall(data);
        g -= gasleft();
        assertTrue(ok && r.length == 32 && abi.decode(r, (uint256)) == 1, "the ceremony's verifier refuses the deploy's canary");
        emit log_named_uint("gas of the canary's check, ceremony verifier, eight words set", g);
        assertLt(g * 10, dual.CANARY_GAS());

        data = abi.encodeCall(IPoolV2Verifier.verifyProof, (Canary.sealedProof(), Canary.sealedPub()));
        uint256 g1 = gasleft();
        (ok, r) = address(ceremony).staticcall(data);
        g1 -= gasleft();
        assertTrue(ok && r.length == 32 && abi.decode(r, (uint256)) == 1, "the recorded spend");
        emit log_named_uint("gas of a recorded one-note spend's check (one word zero)", g1);
        assertLe(g1, g + 2_600);
    }

    // ───────────────────────── which doors are open ─────────────────────────

    /// Before the switch nothing is a spend unless the BLS leg says so, whatever the garnish and the batch say. The
    /// packet is real and the leaf is published, so the garnish and the batch accept throughout; only the leg changes.
    function test_beforeTheSwitch_noDoorOpensWithoutTheBlsLeg() public {
        bytes memory f = bytes.concat(hex"00", fast);
        bytes memory s = bytes.concat(branch, blsProof);
        bytes memory a = bytes.concat(hex"02", packet);
        // the real leg: fast and slow are spends, the packet alone is not
        assertTrue(_passes(f, pub), "fast");
        assertTrue(_passes(s, pub), "slow with its BLS proof");
        assertFalse(_passes(a, pub), "the packet alone");
        assertFalse(_passes(branch, pub), "the branch alone");

        // the word 0, a revert, a word that is no bool, no code at all, and a check dearer than any transaction
        bytes[] memory legs = new bytes[](5);
        legs[0] = LEG_FALSE;
        legs[1] = LEG_REVERT;
        legs[2] = LEG_TWO;
        legs[3] = "";
        legs[4] = _needs(0xffffff);
        for (uint256 k; k < legs.length; ++k) {
            vm.etch(address(bench), legs[k]);
            assertFalse(_passes(f, pub), "fast without the leg");
            assertFalse(_passes(s, pub), "slow without the leg");
            assertFalse(_passes(branch, pub), "the branch alone");
            assertFalse(_passes(bytes.concat(branch, new bytes(512)), pub), "the branch and 512 zero bytes");
            assertFalse(_passes(a, pub), "the packet alone");
            assertFalse(_passes(bytes.concat(hex"02", fast), pub), "a fast proof under the alone tag");
            assertFalse(_passes(bytes.concat(hex"03", packet), pub), "another tag");
        }

        // a leg that says yes to anything of any length: the doors with no BLS proof in them stay shut all the same
        vm.etch(address(bench), LEG_TRUE);
        assertFalse(_passes(branch, pub), "the branch alone, though the leg would take nothing for a proof");
        assertFalse(_passes(bytes.concat(branch, new bytes(511)), pub), "a tail of 511 bytes");
        assertFalse(_passes(bytes.concat(branch, new bytes(513)), pub), "a tail of 513 bytes");
        assertFalse(_passes(a, pub), "the packet alone");
        assertFalse(_passes(hex"00", pub), "a fast tag and nothing");
        assertFalse(_passes(bytes.concat(hex"00", blsProof), pub), "a fast proof with no packet");
        assertTrue(_passes(bytes.concat(branch, new bytes(512)), pub), "a tail of 512 bytes is what the leg is asked about");
        assertFalse(dual.fastOff());
    }

    /// After the switch the BLS leg is never asked (it reverts here, and nothing reverts): the branch alone and the
    /// packet alone are spends, a fast proof is refused, and a leg that works again brings nothing back. A public word
    /// at or above the field modulus is no spend through the packet (the garnish refuses it).
    function test_afterTheSwitch_theBlsLegIsNotAsked() public {
        vm.etch(address(bench), LEG_REVERT);
        assertEq(_tripDead(5_000_000), bytes4(0));
        assertTrue(dual.fastOff());

        assertTrue(dual.verifyProof(branch, pub), "the branch alone");
        assertTrue(dual.verifyProof(bytes.concat(branch, blsProof), pub), "a slow spend sent before the switch");
        assertTrue(dual.verifyProof(bytes.concat(branch, new bytes(512)), pub), "512 bytes nobody reads");
        assertFalse(dual.verifyProof(bytes.concat(branch, new bytes(511)), pub), "511 bytes");
        assertFalse(dual.verifyProof(bytes.concat(branch, new bytes(513)), pub), "513 bytes");
        assertFalse(dual.verifyProof(bytes.concat(branch, new bytes(32)), pub), "one more sibling");
        assertTrue(dual.verifyProof(bytes.concat(hex"02", packet), pub), "the packet alone");
        assertFalse(dual.verifyProof(bytes.concat(hex"00", fast), pub), "fast is shut, and the leg is not asked");

        // other words: not that leaf, not that packet
        uint256[8] memory other = pub;
        other[7] ^= 1;
        assertFalse(dual.verifyProof(branch, other), "other words through the branch");
        assertFalse(dual.verifyProof(bytes.concat(hex"02", packet), other), "other words through the packet");
        // the same nullifier written above the modulus: the garnish refuses the word, and it is another leaf
        uint256[8] memory aliased = pub;
        aliased[2] += R;
        assertFalse(dual.verifyProof(bytes.concat(hex"02", packet), aliased), "nf0 + R through the packet");
        assertFalse(dual.verifyProof(branch, aliased), "nf0 + R through the branch");

        // the leg works again: fast stays shut, the switch stays thrown, and tripDead says so
        vm.etch(address(bench), benchCode);
        assertFalse(dual.verifyProof(bytes.concat(hex"00", fast), pub), "fast stays shut");
        assertEq(_tripDead(5_000_000), DualMode.StillWorks.selector);
        assertTrue(dual.fastOff());
        assertTrue(dual.verifyProof(bytes.concat(hex"02", packet), pub));
    }

    /// The real leg and the real canary: nobody throws the switch, with any gas, and each try costs the caller a revert.
    function test_tripDead_theRealLegKeepsItShut() public {
        uint256 least = _leastPastTheFloor();
        for (uint256 g = least; g < least + 40; ++g) {
            assertEq(_tripDead(g), DualMode.StillWorks.selector);
        }
        assertEq(_tripDead(16_777_216), DualMode.StillWorks.selector);
        assertFalse(dual.fastOff());
        assertTrue(_passes(bytes.concat(hex"00", fast), pub));
    }
}
