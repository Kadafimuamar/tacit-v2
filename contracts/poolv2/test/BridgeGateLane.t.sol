// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {BridgeGate} from "../src/BridgeGate.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {BridgeGateTest} from "./BridgeGate.t.sol";
import {DeployBridgeGateTest} from "./DeployBridgeGate.t.sol";
import {GateRead} from "./GateRead.sol";
import {DeployBridgeGate} from "../script/DeployBridgeGate.s.sol";

/// When the gate takes a cross-out. A cross-out has no way back (escrow leaves only through a proved mint), so the gate takes one
/// only while its lane is open. The lane is closed until the first attestation that ends on a block boundary: an attestation
/// proof has then verified once on this very gate (a mint proof has not: the gate checks those against its other program key,
/// and nothing here waits for one). It closes again MAX_LANE_STALE blocks after the latest such attestation, and while
/// `laneOff` is set. In the gate that is one line: `laneOff || block.number > lastAttestBlock + MAX_LANE_STALE`, with
/// `lastAttestBlock` zero until that first attestation.
///
/// `setUp` (BridgeGateTest's) has opened `gate`. A test of a gate that has attested nothing makes its own with `_newGate()`.
contract BridgeGateLaneTest is BridgeGateTest {
    using GateRead for BridgeGate;

    bytes32 constant P1 = keccak256("partial-1");
    bytes32 constant P2 = keccak256("partial-2");
    bytes32 constant P3 = keccak256("partial-3");

    /// Orphans the block the gate last attested (relay block 33) by a heavier branch that forks 13 blocks below it
    /// (a reorg of the attested block, deeper than CONF = 6), and lets the new matured anchor settle.
    function _deepReorg() internal returns (bytes32 newHead) {
        newHead = relay.fork(relay.at(20), 40, 4242);
        relay.setTip(newHead);
        _settle(gate);
    }



    // ───────── helpers ─────────

    /// A cross-out the gate must refuse with `LaneStale`: nothing is recorded and the note is not spent.
    function _refusedOut(uint256 nf) internal {
        uint256 count = gate.crossOutCount();
        ShieldedPoolV2.Transaction memory t = _tx(ETH, nf, 1e8, DEST);
        vm.prank(alice);
        vm.expectRevert(BridgeGate.LaneStale.selector);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), count);
        assertFalse(pool.spent(nf));
    }

    function _send(BridgeGate.ReflectionPV memory r) internal {
        gate.attestReflection(abi.encode(r), "");
    }

    /// A proof that stopped inside the block after the lane's last one: it arrives with a zero pool root.
    function _stopped(bytes32 prior, bytes32 next) internal view returns (BridgeGate.ReflectionPV memory r) {
        r = _reflection(prior, gate.lastReflectionBlockHash(), relay.at(11), 0, 0);
        r.newDigest = next;
        r.bitcoinPoolRoot = bytes32(0);
        r.bitcoinBurnRoot = bytes32(0);
    }

    /// A proof that only took in log entries (here none: the log is empty), with no Bitcoin block in it.
    function _logOnly(bytes32 prior, bytes32 next) internal view returns (BridgeGate.ReflectionPV memory r) {
        r.chainBinding = gate.CHAIN_BINDING();
        r.priorDigest = prior;
        r.newDigest = next;
    }

    /// `laneOff`, read from its slot: the byte above `pendingSince` and `lastAttestBlock`.
    function _laneOff() internal view returns (bool) {
        return uint8(uint256(vm.load(address(gate), bytes32(uint256(18)))) >> 128) != 0;
    }

    // ───────── closed until the first attestation that ends on a block boundary ─────────

    /// A new gate takes no cross-out in the block it is deployed in, in the next one, at the block the lane used to stay open
    /// until (deployment + MAX_LANE_STALE), or after it.
    function test_aNewGateIsClosedFromTheBlockItIsDeployedIn() public {
        gate = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        uint256 deployed = block.number;
        assertEq(gate.lastAttestBlock(), 0);
        _refusedOut(11);
        vm.roll(deployed + 1);
        _refusedOut(11);
        vm.roll(deployed + gate.MAX_LANE_STALE());
        _refusedOut(11);
        vm.roll(deployed + gate.MAX_LANE_STALE() + 1);
        _refusedOut(11);
    }

    /// And at any later block, while nothing is attested: no time opens the lane.
    function testFuzz_aGateThatHasAttestedNothingTakesNoCrossOutAtAnyBlock(uint256 later) public {
        gate = _newGate();
        vm.roll(block.number + bound(later, 0, type(uint48).max));
        _refusedOut(11);
    }

    /// Calling `noteAnchor` does not open it either (it only clears or sets `laneOff`): the anchor of a new gate is settled by
    /// two such calls before its first attestation can land, and the lane is still closed after them.
    function test_settlingTheAnchorDoesNotOpenTheLane() public {
        gate = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        gate.noteAnchor();
        _refusedOut(11);
        vm.roll(block.number + gate.ANCHOR_DWELL());
        gate.noteAnchor();
        assertEq(gate.settledAnchor(), relay.at(33));
        assertFalse(_laneOff());
        _refusedOut(11);
    }

    /// The gate sets `lastAttestBlock` only for a proof that carries a pool root and passes every check after it. A proof that
    /// does not end on a block boundary (a zero pool root: it stopped inside a block, or it only took in log entries) returns
    /// before that line: it is accepted, it records its digest, and the lane stays closed.
    function test_aProofThatDoesNotEndOnABlockBoundaryDoesNotOpenTheLane() public {
        gate = _newGate();
        _send(_stopped(GENESIS_DIGEST, P1)); // stopped inside block 11
        assertEq(gate.lastAttestBlock(), 0);
        _refusedOut(11);
        _send(_logOnly(P1, P2)); // took in log entries only
        assertEq(gate.lastAttestBlock(), 0);
        _refusedOut(11);
        // a zero pool root beside a burn root and a tip that looks like a whole batch: still no block boundary
        BridgeGate.ReflectionPV memory r = _reflection(P2, relay.at(10), relay.at(33), 100, 0);
        r.newDigest = P3;
        r.bitcoinPoolRoot = bytes32(0);
        _send(r);
        assertEq(gate.lastAttestBlock(), 0);
        _refusedOut(11);
        assertEq(gate.knownReflectionDigest(), GENESIS_DIGEST);
        assertEq(gate.lastReflectionBlockHash(), relay.at(10));
    }

    /// A proof that ends on a block boundary and is refused leaves the lane closed, whichever check refuses it: the height and
    /// anchor checks come after the line that sets the clock, and their revert undoes it.
    function test_aRefusedAttestationDoesNotOpenTheLane() public {
        gate = _newGate();
        BridgeGate.ReflectionPV memory r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(OPENED), 100, 0);
        r.bitcoinHeight += 1;
        vm.expectRevert(BridgeGate.HeightMismatch.selector);
        gate.attestReflection(abi.encode(r), "");
        r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(36), 100, 0); // above the matured anchor
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");
        r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(5), 100, 0); // below the genesis anchor
        vm.expectRevert(BridgeGate.StaleRelayProof.selector);
        gate.attestReflection(abi.encode(r), "");
        r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(10), 100, 0); // folds no block
        vm.expectRevert(BridgeGate.EmptyBatch.selector);
        gate.attestReflection(abi.encode(r), "");
        r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(OPENED), 100, 0);
        r.bitcoinBurnRoot = bytes32(0);
        vm.expectRevert(BridgeGate.ZeroRoot.selector);
        gate.attestReflection(abi.encode(r), "");
        assertEq(gate.lastAttestBlock(), 0);
        _refusedOut(11);
    }

    /// The first attestation that ends on a block boundary opens the lane, in the block it lands in. It takes in no cross-out
    /// (the gate has recorded none), and the gate takes cross-outs from then on.
    function test_theFirstBlockBoundaryAttestationOpensTheLane() public {
        gate = _newGate();
        _refusedOut(11);
        BridgeGate.ReflectionPV memory r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(OPENED), 100, 0);
        assertEq(r.crossOutCount, 0);
        assertEq(r.crossOutHash, bytes32(0));
        _send(r);
        assertEq(gate.lastAttestBlock(), block.number);
        assertEq(gate.attestedCrossOutCount(), 0);
        _out(ETH, 11, 1e8);
        assertEq(gate.crossOutCount(), 1);
        _attest(1); // and the next batch takes that cross-out in
        assertEq(gate.attestedCrossOutCount(), 1);
    }

    /// The same when the first block is folded by several proofs: the stops open nothing, the proof that finishes the block does.
    function test_theProofThatFinishesTheFirstBlockOpensTheLane() public {
        gate = _newGate();
        _send(_stopped(GENESIS_DIGEST, P1));
        _send(_stopped(P1, P2));
        _refusedOut(11);
        _send(_reflection(P2, relay.at(10), relay.at(11), 100, 0));
        assertEq(gate.lastAttestBlock(), block.number);
        assertEq(gate.lastReflectionBlockHash(), relay.at(11));
        _out(ETH, 11, 1e8);
        assertEq(gate.crossOutCount(), 1);
    }

    // ───────── stale again after MAX_LANE_STALE, and reopened by an attestation ─────────

    /// The first attestation starts the clock: the lane takes cross-outs up to MAX_LANE_STALE blocks after it and none after
    /// that, and the next attestation (anyone's) reopens it.
    function test_theLaneClosesAgainAfterTheBoundAndAnAttestationReopensIt() public {
        uint256 opened = gate.lastAttestBlock(); // the first attestation, made in setUp
        assertEq(opened, block.number);
        vm.roll(opened + gate.MAX_LANE_STALE()); // the last block inside the bound
        _out(ETH, 11, 1e8);
        vm.roll(opened + gate.MAX_LANE_STALE() + 1);
        _refusedOut(12);
        _attestNext(1, keccak256("burn-root-2"));
        assertEq(gate.lastAttestBlock(), block.number);
        _out(ETH, 12, 1e8);
        assertEq(gate.crossOutCount(), 2);
    }

    /// A proof that does not end on a block boundary does not reopen a stale lane either.
    function test_aProofThatDoesNotEndOnABlockBoundaryDoesNotReopenAStaleLane() public {
        uint256 opened = gate.lastAttestBlock();
        vm.roll(opened + gate.MAX_LANE_STALE() + 1);
        _send(_logOnly(OPENED_DIGEST, P1));
        assertEq(gate.lastAttestBlock(), opened);
        _refusedOut(11);
    }

    // ───────── laneOff, as before ─────────

    /// The relay leaves the chain of the lane's last attested block: the gate still takes cross-outs until somebody calls
    /// `noteAnchor`, refuses them from then on although the clock has not run out, and takes them again once `noteAnchor` has
    /// seen the block back on the relay's chain.
    function test_laneOffClosesAnOpenLaneUntilNoteAnchorSeesTheBlockAgain() public {
        _out(ETH, 11, 1e8);
        bytes32 honest = relay.tip();
        relay.setTip(relay.fork(relay.at(5), 60, 7)); // a longer branch from below the lane's block
        assertEq(relay.canonicalSince(relay.at(OPENED)), 0);
        _out(ETH, 12, 1e8); // nobody has called noteAnchor yet
        gate.noteAnchor();
        assertTrue(_laneOff());
        _refusedOut(13);
        relay.setTip(honest); // the relay is back on the lane's chain
        _refusedOut(13); // still refused until the next noteAnchor
        gate.noteAnchor();
        assertFalse(_laneOff());
        _out(ETH, 13, 1e8);
        assertEq(gate.crossOutCount(), 3);
    }

    /// `laneOff` and the clock are two conditions and either one refuses. A gate that has attested nothing, with `laneOff` set and
    /// then cleared by `noteAnchor`, is still closed; and its first attestation clears a `laneOff` left set and opens the lane.
    function test_laneOffOnAGateThatHasAttestedNothing() public {
        gate = _newGate();
        bytes32 honest = relay.tip();
        relay.setTip(relay.fork(relay.at(5), 60, 7)); // the relay leaves the genesis anchor's chain
        gate.noteAnchor();
        assertTrue(_laneOff());
        _refusedOut(11);
        relay.setTip(honest);
        gate.noteAnchor();
        assertFalse(_laneOff());
        _refusedOut(11); // cleared, and still closed: nothing is attested

        relay.setTip(relay.fork(relay.at(5), 60, 8));
        gate.noteAnchor();
        relay.setTip(honest);
        assertTrue(_laneOff()); // left set: nobody has called noteAnchor since the relay came back
        _openLane(gate);
        assertFalse(_laneOff());
        assertEq(gate.lastAttestBlock(), block.number);
        _out(ETH, 11, 1e8);
    }

    // ───────── the exact bound ─────────

    /// The rule is one comparison against `lastAttestBlock + MAX_LANE_STALE`, and `lastAttestBlock` is zero until the first
    /// attestation. So a new gate is closed on every chain whose block number is past MAX_LANE_STALE (Ethereum's has been for
    /// years), and on a chain still inside its first MAX_LANE_STALE blocks (a local development chain that starts at block 0) it
    /// is not closed until block MAX_LANE_STALE + 1. This pins that bound: a harness on such a chain is not exercising the rule.
    function test_onAChainInsideItsFirstBlocksANewGateIsNotClosedYet() public {
        vm.roll(1);
        gate = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        assertEq(gate.lastAttestBlock(), 0);
        vm.roll(gate.MAX_LANE_STALE());
        _out(ETH, 11, 1e8); // taken with nothing attested: block 14,400 is not past zero plus the bound
        vm.roll(gate.MAX_LANE_STALE() + 1);
        _refusedOut(12);
    }
}

/// A gate with real pins is Ethereum mainnet's: the script refuses any other chain.
contract BridgeGateRealChainTest is DeployBridgeGateTest {
    function test_aRealGateOnANonMainnetChainIsRefused() public {
        address(script).call(abi.encodeWithSignature("denyAnyChain()")); // the harness asks for the script's own chain rule
        uint256[3] memory ids = [uint256(11155111), 8453, 10];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            vm.expectRevert();
            script.wiringFor(deployer, "v1");
        }
    }
}
