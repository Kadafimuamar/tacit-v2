// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vm} from "forge-std/Test.sol";
import {BridgeGate} from "../src/BridgeGate.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {BridgeGateTest} from "./BridgeGate.t.sol";
import {GateRead} from "./GateRead.sol";

/// The gate's cross-out log and what `attestReflection` requires of a batch's position in it.
contract BridgeGateLogTest is BridgeGateTest {
    using GateRead for BridgeGate;

    uint256 constant AGE = 15 minutes;

    function _record(uint256 nf, uint64 units) internal returns (bytes32 claimId) {
        vm.prank(alice);
        claimId = gate.crossOut(_tx(ETH, nf, units, DEST));
    }

    function _pv(uint64 count, uint64 cutoff) internal view returns (BridgeGate.ReflectionPV memory r) {
        r = _next(relay.at(33), 100, 0);
        r.crossOutCount = count;
        r.crossOutHash = gate.crossOutHashAt(count);
        r.crossOutCutoff = cutoff;
    }

    function _refused(BridgeGate.ReflectionPV memory r, bytes4 err) internal {
        vm.expectRevert(err);
        gate.attestReflection(abi.encode(r), "");
    }

    /// entries at t0, t0 + 1 hour, t0 + 2 hours; the clock ends at t0 + 3 hours
    function _three() internal returns (uint64 t0) {
        t0 = uint64(vm.getBlockTimestamp());
        _record(11, 1e7);
        vm.warp(t0 + 1 hours);
        _record(12, 1e7);
        vm.warp(t0 + 2 hours);
        _record(13, 1e7);
        vm.warp(t0 + 3 hours);
    }

    function test_theLogIsAChainOfTheEntries() public {
        uint64 t0 = _three();
        bytes32 h;
        for (uint256 i; i < 3; ++i) {
            bytes32 claimId = keccak256(abi.encodePacked(uint16(1), DEST, 11 + i, ethId));
            h = keccak256(abi.encodePacked(gate.CHAIN_BINDING(), h, claimId, DEST, ethId, uint64(1e7), uint64(t0 + i * 1 hours)));
            assertEq(gate.crossOutHashAt(i + 1), h);
            assertEq(gate.crossOutTimeAt(i), t0 + i * 1 hours);
        }
        assertEq(gate.crossOutHashAt(0), bytes32(0));
        assertEq(gate.crossOutHashAt(4), bytes32(0));
    }

    /// Three real cross-outs on a gate at the address the Rust test uses give the running hashes of the shared fixture.
    function test_theRunningHashMatchesTheSharedRustVector() public {
        address at = 0x5e5E5e5e5E5e5E5E5e5E5E5e5e5E5E5E5e5E5E5e;
        vm.chainId(1);
        deployCodeTo(
            "BridgeGate.sol:BridgeGate",
            abi.encode(pool, sp1, RELAY_KEY, MINT_KEY, relay, 12, relay.at(10), GENESIS_DIGEST, walker),
            at
        );
        gate = BridgeGate(payable(at));
        ethId = gate.bridgeIdFor(address(0));
        _settle(gate);
        _openLane(gate); // its first attestation, which takes in no cross-out: the log is still empty
        bytes memory want = vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/crossout-log.hex")));
        assertEq(want.length, 96);
        uint64[3] memory units = [uint64(1e8), 2e8, 7];
        uint256[3] memory times = [uint256(1_750_000_000), 1_750_000_000, 1_750_000_777];
        for (uint256 i; i < 3; ++i) {
            vm.warp(times[i]);
            _record(11 + i, units[i]);
            bytes32 w;
            assembly {
                w := mload(add(want, add(32, mul(i, 32))))
            }
            assertEq(gate.crossOutHashAt(i + 1), w);
        }
    }

    function test_thePublicValuesAreElevenWordsInTheGuestsOrder() public view {
        bytes memory raw = vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/relay-pv.hex")));
        assertEq(raw.length, 11 * 32);
        BridgeGate.ReflectionPV memory r = abi.decode(raw, (BridgeGate.ReflectionPV));
        assertEq(abi.encode(r), raw);
        bytes32 w8;
        bytes32 w9;
        bytes32 w10;
        assembly {
            w8 := mload(add(raw, 288))
            w9 := mload(add(raw, 320))
            w10 := mload(add(raw, 352))
        }
        assertEq(uint256(w8), r.crossOutCount);
        assertEq(w9, r.crossOutHash);
        assertEq(uint256(w10), r.crossOutCutoff);
    }

    function test_thePositionMustCarryTheGatesOwnHash() public {
        uint64 t0 = _three();
        BridgeGate.ReflectionPV memory r = _pv(2, t0 + 1 hours);
        r.crossOutHash = gate.crossOutHashAt(3);
        _refused(r, BridgeGate.CrossOutCountMismatch.selector);
        r.crossOutHash = keccak256("other");
        _refused(r, BridgeGate.CrossOutCountMismatch.selector);
        r.crossOutHash = gate.crossOutHashAt(2);
        gate.attestReflection(abi.encode(r), "");
        assertEq(gate.attestedCrossOutCount(), 2);
    }

    function test_thePositionCannotPassTheLog() public {
        _three();
        BridgeGate.ReflectionPV memory r = _pv(3, 0);
        r.crossOutCutoff = uint64(block.timestamp - AGE);
        r.crossOutCount = 4;
        r.crossOutHash = bytes32(0);
        _refused(r, BridgeGate.CrossOutCountMismatch.selector);
    }

    function test_everyEntryAsOldAsTheCutoffMustBeTakenIn() public {
        uint64 t0 = _three();
        _refused(_pv(0, t0), BridgeGate.CrossOutCountMismatch.selector);
        _refused(_pv(1, t0 + 1 hours), BridgeGate.CrossOutCountMismatch.selector);
        _refused(_pv(2, t0 + 2 hours), BridgeGate.CrossOutCountMismatch.selector);
        gate.attestReflection(abi.encode(_pv(2, t0 + 2 hours - 1)), "");
    }

    function test_moreThanTheCutoffNeedsMayBeTakenIn() public {
        uint64 t0 = _three();
        gate.attestReflection(abi.encode(_pv(3, t0 - 1)), "");
        assertEq(gate.attestedCrossOutCount(), 3);
    }

    function test_nothingNeedsTakingInBelowTheFirstEntry() public {
        uint64 t0 = _three();
        gate.attestReflection(abi.encode(_pv(0, t0 - 1)), "");
    }

    function test_entriesOfOneBlockAreTakenInTogetherOnceTheCutoffReachesThem() public {
        _record(11, 1e7);
        _record(12, 1e7);
        uint64 t = uint64(block.timestamp);
        skip(1 hours);
        _refused(_pv(1, t), BridgeGate.CrossOutCountMismatch.selector);
        gate.attestReflection(abi.encode(_pv(2, t)), "");
    }

    function test_theCutoffMustBeFifteenMinutesPast() public {
        uint64 t0 = _three();
        uint64 nowTs = uint64(block.timestamp);
        _refused(_pv(3, nowTs - uint64(AGE) + 1), BridgeGate.CutoffTooRecent.selector);
        _refused(_pv(3, nowTs + 2 hours), BridgeGate.CutoffTooRecent.selector);
        gate.attestReflection(abi.encode(_pv(3, nowTs - uint64(AGE))), "");
        assertGt(nowTs, t0);
    }

    function test_theNewestEntryTakenInMustBeFifteenMinutesOld() public {
        _record(11, 1e7);
        uint64 t = uint64(block.timestamp);
        vm.warp(t + AGE - 1);
        _refused(_pv(1, t - 1), BridgeGate.CutoffTooRecent.selector);
        vm.warp(t + AGE);
        gate.attestReflection(abi.encode(_pv(1, t - 1)), "");
    }

    /// A proof made while the log had n entries still lands after further cross-outs are recorded.
    function test_aProofInFlightSurvivesNewCrossOuts() public {
        uint64 t0 = _three();
        BridgeGate.ReflectionPV memory whole = _pv(3, t0 + 2 hours);
        for (uint256 i; i < 5; ++i) {
            skip(12);
            _record(20 + i, 1e6);
        }
        gate.attestReflection(abi.encode(whole), "");
        assertEq(gate.attestedCrossOutCount(), 3);
        assertEq(gate.crossOutCount(), 8);
    }

    function testFuzz_aPositionIsTakenIffItIsOldEnoughAndComplete(uint64 count, uint64 cutoff) public {
        uint64 t0 = _three();
        vm.warp(t0 + 2 hours + 10 minutes); // the third entry is ten minutes old
        count = uint64(bound(count, 0, 3));
        cutoff = uint64(bound(cutoff, t0 - 1 hours, t0 + 3 hours));
        uint256 covered;
        for (uint256 i; i < 3; ++i) if (t0 + i * 1 hours <= cutoff) ++covered;
        bool ok = count >= covered && cutoff + AGE <= block.timestamp && (count == 0 || t0 + (count - 1) * 1 hours + AGE <= block.timestamp);
        (bool landed,) = address(gate).call(abi.encodeCall(gate.attestReflection, (abi.encode(_pv(count, cutoff)), "")));
        assertEq(landed, ok);
    }

    // ───────── outage ─────────

    function test_monthsWithoutAProofThenOneReopensDeposits() public {
        uint64 t0 = _three();
        gate.attestReflection(abi.encode(_pv(3, t0 + 2 hours)), "");
        vm.warp(block.timestamp + 270 days);
        vm.roll(block.number + 1_950_000);
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 30, 1e7, DEST);
        vm.prank(alice);
        vm.expectRevert(BridgeGate.LaneStale.selector);
        gate.crossOut(t);

        relay.extend(1);
        _settle(gate);
        BridgeGate.ReflectionPV memory r = _reflection(
            gate.knownReflectionDigest(), gate.lastReflectionBlockHash(), relay.at(relay.length() - 1 - CONF), 101, 3
        );
        gate.attestReflection(abi.encode(r), "");
        vm.prank(alice);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), 4);
    }

    /// A backlog of entries made before the outage is taken in by ordinary batches, each up to its own cutoff.
    function test_aBacklogIsTakenInBatchByBatch() public {
        uint64 t0 = _three();
        vm.warp(t0 + 200 days);
        vm.roll(block.number + 1_400_000);
        gate.attestReflection(abi.encode(_pv(1, t0)), "");
        for (uint64 n = 2; n <= 3; ++n) {
            relay.extend(1);
            _settle(gate);
            BridgeGate.ReflectionPV memory r = _reflection(
                gate.knownReflectionDigest(), gate.lastReflectionBlockHash(), relay.at(relay.length() - 1 - CONF), 99 + n, n
            );
            gate.attestReflection(abi.encode(r), "");
            assertEq(gate.attestedCrossOutCount(), n);
        }
    }

    // ───────── escrow ─────────

    function testFuzz_escrowEqualsLoggedUnitsLessMintedUnits(uint64 a, uint64 b, uint64 out, uint64 fee) public {
        a = uint64(bound(a, 1, 2e8));
        b = uint64(bound(b, 1, 2e8));
        _record(11, a);
        _record(12, b);
        skip(AGE);
        _attest(2);
        uint256 total = uint256(a) + b;
        out = uint64(bound(out, 1, total));
        fee = uint64(bound(fee, 0, total - out));
        BridgeGate.Mint memory m = _mint(ethId, keccak256("b1"), out, fee, 7);
        m.feeTo = alice;
        gate.bridgeMint(_mintPV(_one(m)), "", _memos(1));
        uint256 left = total - out - fee;
        assertEq(gate.escrowUnits(ethId), left);
        assertEq(address(gate).balance, left * UNIT);
        bytes memory over = _mintPV(_one(_mint(ethId, keccak256("b2"), uint64(left + 1), 0, 8)));
        vm.expectRevert(BridgeGate.InsufficientEscrow.selector);
        gate.bridgeMint(over, "", _memos(1));
    }

    function test_crossOutGas() public {
        _record(11, 1e7);
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 12, 1e7, DEST);
        vm.cool(address(gate));
        vm.prank(alice);
        uint256 g = gasleft();
        gate.crossOut(t);
        emit log_named_uint("crossOut gas (second entry, gate cold, mock verifier)", g - gasleft());
    }
}
