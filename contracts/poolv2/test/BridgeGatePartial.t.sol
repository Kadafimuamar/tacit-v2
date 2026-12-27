// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vm} from "forge-std/Test.sol";
import {BridgeGate} from "../src/BridgeGate.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {BridgeGateTest} from "./BridgeGate.t.sol";
import {GateRead} from "./GateRead.sol";

/// Proofs that do not end on a block boundary: a proof that stopped inside a Bitcoin block, and a proof that only took in log
/// entries. Both arrive with a zero pool root. The lane they go on from is the one `setUp` opened: its last block is relay
/// block OPENED and its digest OPENED_DIGEST. (On a gate that has attested nothing they do not open the lane: BridgeGateLane.t.sol.)
contract BridgeGatePartialTest is BridgeGateTest {
    using GateRead for BridgeGate;

    bytes32 constant P1 = keccak256("partial-1");
    bytes32 constant P2 = keccak256("partial-2");
    bytes32 constant P3 = keccak256("partial-3");

    function _stopped(bytes32 prior, bytes32 next) internal view returns (BridgeGate.ReflectionPV memory r) {
        r = _reflection(prior, relay.at(OPENED), relay.at(OPENED + 1), 0, 0);
        r.newDigest = next;
        r.bitcoinPoolRoot = bytes32(0);
        r.bitcoinBurnRoot = bytes32(0);
    }

    function _logOnly(bytes32 prior, bytes32 next, uint64 count) internal view returns (BridgeGate.ReflectionPV memory r) {
        r.chainBinding = gate.CHAIN_BINDING();
        r.priorDigest = prior;
        r.newDigest = next;
        r.crossOutCount = count;
        r.crossOutHash = gate.crossOutHashAt(count);
    }

    function _send(BridgeGate.ReflectionPV memory r) internal {
        gate.attestReflection(abi.encode(r), "");
    }

    function _refused(BridgeGate.ReflectionPV memory r, bytes4 err) internal {
        vm.expectRevert(err);
        gate.attestReflection(abi.encode(r), "");
    }

    function _finish(bytes32 prior) internal {
        _send(_reflection(prior, relay.at(OPENED), relay.at(33), 100, 0));
    }

    function test_aProofThatStopsRecordsADigestAndNothingElse() public {
        vm.recordLogs();
        vm.record();
        _send(_stopped(OPENED_DIGEST, P1));
        (, bytes32[] memory writes) = vm.accesses(address(gate));
        assertEq(writes.length, 1);
        assertEq(vm.load(address(gate), writes[0]), OPENED_DIGEST);
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.knownReflectionDigest(), OPENED_DIGEST);
        assertEq(gate.lastReflectionBlockHash(), relay.at(OPENED));
        assertEq(gate.attestedCrossOutCount(), 0);
    }

    function test_noRootOfAProofThatStopsIsUsable() public {
        _out(ETH, 11, 1e8);
        BridgeGate.ReflectionPV memory r = _stopped(OPENED_DIGEST, P1);
        r.bitcoinBurnRoot = keccak256("burn-root");
        r.crossOutCount = 1;
        r.crossOutHash = gate.crossOutHashAt(1);
        r.crossOutCutoff = gate.crossOutTimeAt(0);
        _send(r);
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn"), 1e7, 0, 7)));
        vm.expectRevert(BridgeGate.UnknownBurnRoot.selector);
        gate.bridgeMint(pv, "", _memos(1));
        _attest(1);
        gate.bridgeMint(pv, "", _memos(1));
    }

    function test_aPoolRootBesideAZeroBurnRootIsRefused() public {
        BridgeGate.ReflectionPV memory r = _reflection(OPENED_DIGEST, relay.at(OPENED), relay.at(33), 100, 0);
        r.bitcoinBurnRoot = bytes32(0);
        _refused(r, BridgeGate.ZeroRoot.selector);
    }

    function test_aChainOfProofsThatStopThenOneThatFinishes() public {
        _send(_stopped(OPENED_DIGEST, P1));
        _send(_stopped(P1, P2));
        _send(_stopped(P2, P3));
        _finish(P3);
        assertEq(gate.lastReflectionBlockHash(), relay.at(33));
        assertTrue(gate.knownReflectionDigest() != OPENED_DIGEST);
    }

    function test_aDigestNobodyRecordedIsNotAStart() public {
        _refused(_stopped(P1, P2), BridgeGate.StaleReflectionDigest.selector);
        _refused(_reflection(P1, relay.at(OPENED), relay.at(33), 100, 0), BridgeGate.StaleReflectionDigest.selector);
    }

    function test_aZeroDigestIsNotRecorded() public {
        _refused(_stopped(OPENED_DIGEST, bytes32(0)), BridgeGate.StaleReflectionDigest.selector);
    }

    function test_anotherProversStopDoesNotTouchOneInProgress() public {
        _send(_stopped(OPENED_DIGEST, P1));
        _send(_stopped(OPENED_DIGEST, P2));
        _send(_stopped(P2, P3));
        _finish(P1);
    }

    function test_theKnownDigestStaysAStart() public {
        _send(_stopped(OPENED_DIGEST, P1));
        _send(_stopped(P1, P2));
        _finish(OPENED_DIGEST);
    }

    function test_digestsToContinueFromStopCountingWhenTheLaneMoves() public {
        _send(_stopped(OPENED_DIGEST, P1));
        _finish(OPENED_DIGEST);
        _refused(_stopped(P1, P2), BridgeGate.StaleReflectionDigest.selector);
        _refused(_reflection(P1, relay.at(33), relay.at(33), 100, 0), BridgeGate.StaleReflectionDigest.selector);
        bytes32 known = gate.knownReflectionDigest();
        _send(_stopped(known, P2));
    }

    function test_aProofThatStopsInsideABlockHoldsEveryEntryItsBlockCanAdmit() public {
        _out(ETH, 11, 1e8);
        BridgeGate.ReflectionPV memory r = _stopped(OPENED_DIGEST, P1);
        r.crossOutCutoff = gate.crossOutTimeAt(0);
        _refused(r, BridgeGate.CrossOutCountMismatch.selector);
        r.crossOutCount = 1;
        r.crossOutHash = gate.crossOutHashAt(1);
        _send(r);
    }

    function test_aProofThatStopsCarriesTheGatesOwnLogHash() public {
        _out(ETH, 11, 1e8);
        BridgeGate.ReflectionPV memory r = _stopped(OPENED_DIGEST, P1);
        r.crossOutCount = 1;
        r.crossOutHash = keccak256("other");
        r.crossOutCutoff = gate.crossOutTimeAt(0);
        _refused(r, BridgeGate.CrossOutCountMismatch.selector);
    }

    function test_aProofThatStopsKeepsTheCutoffRule() public {
        BridgeGate.ReflectionPV memory r = _stopped(OPENED_DIGEST, P1);
        r.crossOutCutoff = uint64(block.timestamp);
        _refused(r, BridgeGate.CutoffTooRecent.selector);
    }

    function test_aProofThatStopsIsForThisGate() public {
        BridgeGate.ReflectionPV memory r = _stopped(OPENED_DIGEST, P1);
        r.chainBinding = keccak256("elsewhere");
        _refused(r, BridgeGate.ChainMismatch.selector);
    }

    function test_logEntriesAreTakenInOverSeveralProofs() public {
        _out(ETH, 11, 1e7);
        _out(ETH, 12, 1e7);
        _out(ETH, 13, 1e7);
        _send(_logOnly(OPENED_DIGEST, P1, 1));
        _send(_logOnly(P1, P2, 3));
        assertEq(gate.attestedCrossOutCount(), 0);
        _send(_reflection(P2, relay.at(OPENED), relay.at(33), 100, 3));
        assertEq(gate.attestedCrossOutCount(), 3);
    }

    function test_logEntriesTakenInMustBeTheGatesOwn() public {
        _out(ETH, 11, 1e7);
        BridgeGate.ReflectionPV memory r = _logOnly(OPENED_DIGEST, P1, 1);
        r.crossOutHash = keccak256("other");
        _refused(r, BridgeGate.CrossOutCountMismatch.selector);
    }

    function test_aProofThatStopsDoesNotMoveTheLaneClock() public {
        vm.roll(block.number + 14_401);
        _send(_stopped(OPENED_DIGEST, P1));
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 11, 1e8, DEST);
        vm.prank(alice);
        vm.expectRevert(BridgeGate.LaneStale.selector);
        gate.crossOut(t);
    }

    function test_theFinishingProofIsAnchoredLikeAnyOther() public {
        _send(_stopped(OPENED_DIGEST, P1));
        BridgeGate.ReflectionPV memory r = _reflection(P1, relay.at(OPENED), relay.at(33), 100, 0);
        r.bitcoinTipHash = keccak256("a block that is no longer canonical");
        _refused(r, BridgeGate.UnanchoredReflection.selector);
        r = _reflection(P1, relay.at(OPENED + 1), relay.at(33), 100, 0); // does not start at the lane's last block
        _refused(r, BridgeGate.UnanchoredReflection.selector);
        // and the lane is free to finish from the known digest instead
        _finish(OPENED_DIGEST);
    }

    function test_aStopInABlockThatIsReorgedOutLeavesTheLaneFree() public {
        BridgeGate.ReflectionPV memory r = _stopped(OPENED_DIGEST, P1);
        r.bitcoinTipHash = keccak256("block 11, first version");
        _send(r);
        r = _stopped(OPENED_DIGEST, P2);
        _send(r);
        _finish(P2);
    }

    function test_gasOfAProofThatStops() public {
        BridgeGate.ReflectionPV memory r = _stopped(OPENED_DIGEST, P1);
        bytes memory pv = abi.encode(r);
        vm.cool(address(gate));
        uint256 before = gasleft();
        gate.attestReflection(pv, "");
        emit log_named_uint("attestReflection, stopped, mock verifier", before - gasleft());
    }
}
