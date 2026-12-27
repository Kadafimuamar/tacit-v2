// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IGateProofVerifier} from "../../src/GateInterfaces.sol";
import {BridgeSP1Verifier} from "../../src/BridgeSP1Verifier.sol";
import {BridgeDualVerifier} from "../../src/BridgeDualVerifier.sol";
import {IZirenProofVerifier} from "../../src/ZirenBlockVerifier.sol";
import {DeployBridgeGate} from "../../script/DeployBridgeGate.s.sol";
import {RecStream} from "../BridgeDualVerifier.t.sol";
import {BridgeBatch} from "../BridgeBatch.sol";
import {Diver} from "./AuditDualDepth.t.sol";

/// What the two test contracts below share: the bridge's dual verifier over the real BLS12-381 verifier (the pinned
/// `BridgeSP1Verifier`) with the relay guest's pinned smoke statement as its canary, as `DeployBridgeGateGen2` builds
/// it. The batch stream is a stand-in (a recorded digest stands for a settled proof of the batch guest) and the two Ziren
/// program keys are any two different words. A statement is published here as a batch of one: its branch is the four
/// bytes `BridgeBatch.ALONE` (count 1, index 0, no siblings), and what the verifier is sent is that, then the BLS proof.
abstract contract BridgeSwitchBase is Test {
    bytes32 constant RELAY_Z = keccak256("the relay guest's Ziren program key");
    bytes32 constant MINT_Z = keccak256("the mint guest's Ziren program key");

    DeployBridgeGate shipped;
    BridgeSP1Verifier bls;
    bytes blsCode;
    RecStream stream;
    BridgeDualVerifier dual;
    bytes32 relayKey;
    bytes32 mintKey;
    bytes rPv;
    bytes rProof;
    bytes mPv;
    bytes mProof;

    function setUp() public virtual {
        shipped = new DeployBridgeGate();
        bls = new BridgeSP1Verifier();
        blsCode = address(bls).code;
        relayKey = shipped.relayVKeyPin();
        mintKey = shipped.mintVKeyPin();
        rPv = shipped.relaySmokePublicValues();
        rProof = shipped.relaySmokeProof();
        mPv = shipped.mintSmokePublicValues();
        mProof = shipped.mintSmokeProof();
        if (rPv.length == 0 || mPv.length == 0) vm.skip(true, "no smoke statements are pinned");
        stream = new RecStream(keccak256("batch guest"));
        dual = new BridgeDualVerifier(
            IGateProofVerifier(address(bls)),
            address(bls).codehash,
            relayKey,
            RELAY_Z,
            mintKey,
            MINT_Z,
            IZirenProofVerifier(address(stream)),
            address(stream).codehash,
            rPv,
            rProof
        );
    }

    /// Records the batch of one holding `pv` as a statement of the guest whose Ziren key is `zirenKey`.
    function _publishAlone(bytes32 zirenKey, bytes memory pv) internal {
        stream.record(BridgeBatch.settledAlone(zirenKey, pv));
    }

    /// What the verifier is sent for a statement published alone: its branch, then `tail` (the BLS proof, or nothing).
    function _alone(bytes memory tail) internal pure returns (bytes memory) {
        return bytes.concat(BridgeBatch.ALONE, tail);
    }

    function _canary() internal view returns (bytes memory) {
        return abi.encodeCall(IGateProofVerifier.verifyProof, (relayKey, rPv, rProof));
    }

    /// Whether the verifier takes the statement, given a whole transaction's gas and no more: a revert is a refusal.
    function _takes(bytes32 key, bytes memory pv, bytes memory proof) internal view returns (bool ok) {
        try dual.verifyProof{gas: 16_777_216}(key, pv, proof) {
            ok = true;
        } catch {}
    }
}

/// Audit of the bridge verifier's one switch (`blsOff`, set only by `tripDead`): the gas floor to the unit, the fixed
/// allowance, and what is accepted on each side of the switch.
contract AuditBridgeSwitchTest is BridgeSwitchBase {
    bytes constant LEG_REVERT = hex"5f5ffd";
    bytes constant LEG_STOP = hex"00"; // returns to anything: accepts every statement
    bytes constant LEG_RETURNS_DATA = hex"60015f5260205ff3"; // returns the word 1: the gate's call takes that as acceptance too
    bytes constant LEG_REVERT_ONE = hex"60015f5260205ffd"; // reverts with the word 1

    /// A leg that accepts (returns) only if it holds more than `t` gas at its second instruction, that is, if it was
    /// handed at least `t + 6`, and refuses (reverts) otherwise: PUSH3 t, GAS, GT, PUSH1 12, JUMPI, PUSH0, PUSH0, REVERT,
    /// JUMPDEST, STOP.
    function _needs(uint24 t) internal pure returns (bytes memory) {
        return bytes.concat(hex"62", bytes3(t), hex"5a11600c575f5ffd5b00");
    }

    /// What `tripDead` does when sent exactly `gas_`: 0 when it returns, else the selector it reverts with.
    function _tripDead(uint256 gas_) internal returns (bytes4 why) {
        vm.cool(address(dual));
        try dual.tripDead{gas: gas_}() {}
        catch (bytes memory err) {
            why = err.length >= 4 ? bytes4(err) : bytes4(0xffffffff);
        }
    }

    /// The least gas sent to `tripDead` for which it gets past the floor check.
    function _leastPastTheFloor() internal returns (uint256 hi) {
        uint256 lo = 3_000_000;
        hi = 6_000_000;
        assertEq(_tripDead(lo), BridgeDualVerifier.LowGas.selector);
        assertTrue(_tripDead(hi) != BridgeDualVerifier.LowGas.selector);
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_tripDead(mid) == BridgeDualVerifier.LowGas.selector) lo = mid;
            else hi = mid;
        }
    }

    /// A caller cannot make a working leg look dead by sending little gas, to the single unit of gas. The leg here
    /// accepts only when it is handed the whole 4,000,000: every amount of gas that gets past the floor check hands it
    /// exactly that; every amount under it stops at `LowGas` before the leg is asked.
    /// Each call is a transaction of its own (isolate), so the leg's account is cold when `tripDead` calls it, as on a
    /// chain: a warm leg hides 2,500 gas of what the floor has to cover.
    /// forge-config: default.isolate = true
    function test_tripDead_everyCallPastTheFloorHandsTheLegItsWholeAllowance() public {
        vm.etch(address(bls), _needs(3_999_994)); // accepts only if handed at least 4,000,000
        uint256 least = _leastPastTheFloor();
        emit log_named_uint("least gas sent to tripDead that passes the floor, all cold", least);
        // the floor, and the canary read cold from storage before it (one slot for its length, one a word)
        uint256 slots = 1 + (dual.canary().length + 31) / 32;
        emit log_named_uint("storage slots of the canary", slots);
        assertGt(least, dual.CANARY_FLOOR() + slots * 2_100);
        assertLt(least, dual.CANARY_FLOOR() + slots * 2_100 + 16_000);

        for (uint256 g = least; g < least + 300; ++g) {
            assertEq(_tripDead(g), BridgeDualVerifier.StillWorks.selector, "past the floor the leg was handed less than its allowance");
        }
        for (uint256 g = least - 300; g < least; ++g) {
            assertEq(_tripDead(g), BridgeDualVerifier.LowGas.selector, "under the floor the leg must not be asked");
        }
        for (uint256 g = least; g < 16_777_216; g += 333_333) {
            assertEq(_tripDead(g), BridgeDualVerifier.StillWorks.selector, "more gas");
        }
        assertFalse(dual.blsOff(), "a working leg was starved into tripping");
    }

    /// The allowance is exactly 4,000,000 and not what the caller sends: a leg that needs one unit more is stopped for
    /// every caller, with the least gas that passes the floor and with a whole transaction's worth.
    function test_tripDead_aLegThatNeedsOneGasMoreThanTheAllowanceIsStopped() public {
        vm.etch(address(bls), _needs(3_999_994));
        uint256 least = _leastPastTheFloor();
        vm.etch(address(bls), _needs(3_999_995)); // accepts only if handed at least 4,000,001
        uint256 snap = vm.snapshotState();
        assertEq(_tripDead(least), bytes4(0), "the least gas past the floor sets the switch");
        assertTrue(dual.blsOff());
        vm.revertToState(snap);
        assertEq(_tripDead(16_777_216), bytes4(0), "and so does a whole transaction's gas");
        assertTrue(dual.blsOff());
    }

    /// The real leg and the real canary: nobody sets the switch, with any gas, and the check costs under a tenth of what
    /// it is given.
    function test_tripDead_theRealLegKeepsTheSwitchOpen() public {
        bytes memory data = _canary();
        vm.cool(address(bls));
        uint256 g0 = gasleft();
        (bool ok,) = address(bls).staticcall(data);
        g0 -= gasleft();
        assertTrue(ok, "the pinned verifier refuses the pinned smoke statement");
        emit log_named_uint("gas of the canary's check, pinned verifier", g0);
        assertLt(g0 * 10, dual.CANARY_GAS());

        uint256 least = _leastPastTheFloor();
        for (uint256 g = least; g < least + 40; ++g) {
            assertEq(_tripDead(g), BridgeDualVerifier.StillWorks.selector);
        }
        assertEq(_tripDead(16_777_216), BridgeDualVerifier.StillWorks.selector);
        assertFalse(dual.blsOff());
    }

    /// The rule of `tripDead` is the rule of a statement: the leg accepts when its call returns, whatever it returns, and
    /// refuses when it reverts, whatever the revert carries. So no leg passes statements and reads as stopped, or the
    /// reverse.
    function test_theTripAndTheStatementAskTheLegTheSameWay() public {
        _publishAlone(RELAY_Z, rPv);
        vm.etch(address(bls), LEG_RETURNS_DATA);
        assertTrue(_takes(relayKey, rPv, _alone(rProof)), "a leg that returns a word accepts a statement");
        assertEq(_tripDead(5_000_000), BridgeDualVerifier.StillWorks.selector, "and is working to tripDead");
        vm.etch(address(bls), LEG_STOP);
        // a leg that returns to anything takes 512 bytes that are no proof. It is not asked about anything shorter: while the
        // leg is asked, the verifier itself wants exactly 512 bytes after the branch.
        assertTrue(_takes(relayKey, rPv, _alone(new bytes(512))));
        assertFalse(_takes(relayKey, rPv, _alone("")), "before the switch a branch with nothing after it is no proof, whatever the leg would say");
        assertEq(_tripDead(5_000_000), BridgeDualVerifier.StillWorks.selector);
        vm.etch(address(bls), LEG_REVERT_ONE);
        assertFalse(_takes(relayKey, rPv, _alone(rProof)), "a leg that reverts with a word refuses a statement");
        uint256 snap = vm.snapshotState();
        assertEq(_tripDead(5_000_000), bytes4(0), "and is stopped to tripDead");
        assertTrue(dual.blsOff());
        vm.revertToState(snap);
        vm.etch(address(bls), "");
        assertFalse(_takes(relayKey, rPv, _alone(rProof)), "no code: no statement");
        assertEq(_tripDead(5_000_000), bytes4(0), "no code: stopped");
        assertTrue(dual.blsOff());
    }

    /// Before the switch a statement needs both legs, whatever either says alone; after it the hash leg alone, and the
    /// BLS leg is not called (it reverts here and nothing reverts). The switch opens nothing the hash leg has not
    /// settled, and a leg that works again brings nothing back.
    function test_bothLegsBeforeTheSwitchTheHashLegAloneAfter() public {
        // a leg that accepts everything: the hash leg is still asked first, for the right guest
        vm.etch(address(bls), LEG_STOP);
        assertFalse(_takes(relayKey, rPv, _alone(rProof)), "nothing settled");
        _publishAlone(MINT_Z, rPv);
        assertFalse(_takes(relayKey, rPv, _alone(rProof)), "batched under the other guest's Ziren key");
        _publishAlone(RELAY_Z, rPv);
        assertTrue(_takes(relayKey, rPv, _alone(rProof)));
        assertFalse(_takes(relayKey, rPv, rProof), "the proof with no branch in front");
        // the real leg: the settled statement needs its own proof
        vm.etch(address(bls), blsCode);
        assertTrue(_takes(relayKey, rPv, _alone(rProof)));
        assertFalse(_takes(relayKey, rPv, _alone(mProof)), "another statement's proof");
        assertFalse(_takes(relayKey, rPv, _alone("")), "no proof");
        assertFalse(_takes(relayKey, rPv, ""), "no branch and no proof");
        assertFalse(_takes(relayKey, rPv, _alone(new bytes(512))), "512 zero bytes");
        assertFalse(dual.blsOff());

        vm.etch(address(bls), LEG_REVERT);
        assertFalse(_takes(relayKey, rPv, _alone(rProof)), "a stopped leg accepts nothing before the switch");
        assertFalse(_takes(relayKey, rPv, _alone("")), "and the branch alone is no proof before it");
        assertEq(_tripDead(5_000_000), bytes4(0));
        assertTrue(dual.blsOff());
        assertTrue(_takes(relayKey, rPv, _alone("")), "the hash leg alone");
        assertTrue(_takes(relayKey, rPv, _alone(rProof)), "a proof nobody reads");
        assertFalse(_takes(relayKey, rPv, ""), "the branch is still needed");
        assertFalse(_takes(relayKey, rPv, _alone(hex"00")), "after the branch: nothing, or 512 bytes");
        assertFalse(_takes(relayKey, rPv, _alone(new bytes(511))), "after the branch: nothing, or 512 bytes");
        assertFalse(_takes(relayKey, rPv, _alone(new bytes(513))), "after the branch: nothing, or 512 bytes");
        assertFalse(_takes(relayKey, mPv, _alone(mProof)), "not batched as the relay guest's");
        assertFalse(_takes(mintKey, mPv, _alone(mProof)), "the mint statement is in no batch");
        assertFalse(_takes(mintKey, mPv, _alone("")), "the mint statement is in no batch");
        assertFalse(_takes(bytes32(uint256(relayKey) ^ 1), rPv, _alone("")), "a key that is neither guest's");

        vm.etch(address(bls), blsCode);
        assertEq(_tripDead(5_000_000), BridgeDualVerifier.StillWorks.selector);
        assertTrue(dual.blsOff(), "the switch is one way");
        assertTrue(_takes(relayKey, rPv, _alone("")), "and the working leg is not asked again");
    }
}

/// The call-depth guard of the bridge verifier's `tripDead` at the EVM's real depth limit, with no mocked probe.
/// As test/audit/AuditDualDepth.t.sol: SKIPPED unless run with
///   forge test --gas-limit 9000000000000000000 --match-path test/audit/AuditBridgeSwitch.t.sol
contract AuditBridgeDepthTest is BridgeSwitchBase {
    Diver diver;

    function setUp() public override {
        super.setUp();
        diver = new Diver();
    }

    modifier deep() {
        if (gasleft() < 1e15) vm.skip(true, "needs --gas-limit 9000000000000000000 (the depth limit takes 4e13 gas)");
        _;
    }

    function _at(uint256 k, address target, bytes memory data) internal returns (bool ok, bytes memory ret) {
        bool went;
        (went, ok, ret) = diver.dive(k, target, data);
        assertTrue(went, "a dive was refused");
    }

    function _fitsAt(uint256 k, uint256 n) internal returns (bool) {
        (bool ok, bytes memory ret) = _at(k, address(dual), abi.encodeCall(BridgeDualVerifier.fits, (n)));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _tripAt(uint256 k) internal returns (bytes4 why) {
        (bool ok, bytes memory ret) = _at(k, address(dual), abi.encodeCall(BridgeDualVerifier.tripDead, ()));
        if (!ok) why = ret.length >= 4 ? bytes4(ret) : bytes4(0xffffffff);
    }

    /// The deepest dive from which a call into the verifier is still made: its frame is then the last the EVM allows.
    function _last() internal returns (uint256 lo) {
        uint256 hi = 1100;
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            (bool went, bool ok, bytes memory ret) = diver.dive(mid, address(dual), abi.encodeCall(BridgeDualVerifier.fits, (0)));
            if (went && ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1) lo = mid;
            else hi = mid;
        }
        (bool ok2, bytes memory left) = _at(lo, address(diver), abi.encodeCall(Diver.gasHere, ()));
        assertTrue(ok2 && abi.decode(left, (uint256)) > 1e9, "the dive stopped for gas, not for depth");
    }

    /// At the real limit the pinned verifier does refuse its own smoke statement (as the last frame it cannot call its
    /// precompiles), so `tripDead` must not judge it there, and it does not: `TooDeep` wherever the leg's call and the
    /// leg's precompile calls do not both fit, `StillWorks` from the first depth where they do.
    function test_tripDead_atTheRealDepthLimitAWorkingLegIsNotReadAsStopped() public deep {
        uint256 last = _last();
        emit log_named_uint("dives under the test after which the verifier's frame is the last the EVM allows", last);
        assertTrue(_fitsAt(last, 0));
        assertFalse(_fitsAt(last, 1), "a call fits under the last frame");
        assertTrue(_fitsAt(last - 1, 1));
        assertFalse(_fitsAt(last - 1, 2), "two calls fit where one does");
        assertTrue(_fitsAt(last - 2, 2));
        assertFalse(_fitsAt(last - 2, 3), "three calls fit where two do");

        (bool ok,) = _at(last - 1, address(bls), _canary());
        assertTrue(ok, "the verifier refuses the canary with room for its precompile calls");
        (ok,) = _at(last, address(bls), _canary());
        assertFalse(ok, "the verifier works as the last frame: then there is no hazard to guard");

        assertEq(_tripAt(last), BridgeDualVerifier.TooDeep.selector, "tripDead as the last frame");
        assertEq(_tripAt(last - 1), BridgeDualVerifier.TooDeep.selector, "tripDead with one call left under it");
        assertFalse(dual.blsOff(), "the switch was set from the depth limit while the verifier works");
        assertEq(_tripAt(last - 2), BridgeDualVerifier.StillWorks.selector, "tripDead with two calls left under it");
        assertEq(_tripAt(last - 3), BridgeDualVerifier.StillWorks.selector);
        assertEq(_tripAt(0), BridgeDualVerifier.StillWorks.selector);
        assertFalse(dual.blsOff());
    }

    /// The guard takes nothing from the switch: a leg that has really stopped is switched off from the deepest frame
    /// under which its calls would fit.
    function test_tripDead_aStoppedLegIsSwitchedOffFromTheDeepestFrameThatFits() public deep {
        uint256 last = _last();
        vm.etch(address(bls), hex"5f5ffd");
        assertEq(_tripAt(last), BridgeDualVerifier.TooDeep.selector);
        assertEq(_tripAt(last - 1), BridgeDualVerifier.TooDeep.selector);
        assertFalse(dual.blsOff());
        assertEq(_tripAt(last - 2), bytes4(0), "a stopped leg, two calls left under tripDead");
        assertTrue(dual.blsOff());
    }
}
