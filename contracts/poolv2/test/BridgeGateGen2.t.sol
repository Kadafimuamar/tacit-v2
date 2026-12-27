// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {BridgeGate, IGateProofVerifier} from "../src/BridgeGate.sol";
import {BridgeSP1Verifier} from "../src/BridgeSP1Verifier.sol";
import {BridgeDualVerifier} from "../src/BridgeDualVerifier.sol";
import {IZirenProofVerifier} from "../src/ZirenBlockVerifier.sol";
import {GateRead} from "./GateRead.sol";
import {BridgeGen2Base} from "./BridgeGen2Base.sol";
import {MintPool} from "./BridgeGateRealProofs.t.sol";
import {RecStream} from "./BridgeDualVerifier.t.sol";
import {BridgeBatch} from "./BridgeBatch.sol";

/// TEST ONLY: a hash-leg "entry" that, when asked to verify, calls `target` with `data` and says "settled" exactly when that call
/// succeeded. It is what a pinned entry with something to hide would try: change the gate's state in the middle of a verification.
contract Reenterer {
    address public target;
    bytes public data;

    function aim(address t, bytes calldata d) external {
        target = t;
        data = d;
    }

    function verify(bytes calldata, bytes32) external returns (bool ok) {
        (ok,) = target.call(data);
    }

    /// The same call, made outside any verification.
    function poke() external returns (bool ok) {
        (ok,) = target.call(data);
    }
}

/// A second-generation BridgeGate (the BridgeGate code behind a BridgeDualVerifier) driven by the existing REAL BLS smoke
/// proofs of the two frozen SP1 guests (the scenario of BridgeGateRealProofs.t.sol: gate 0x5e..5e on chain 1, two cross-outs, two
/// folded blocks, then both burns minted). WHAT IS REAL: BridgeGate, GateAncestry, the BLS verifier and its proofs, the leg contract,
/// the verifier under test and its batch rules. WHAT IS FAKED: the batch stream (RecStream: a recorded digest stands for a settled
/// Ziren proof of the batch guest), the two Ziren program keys (any two different words), the header relay (ChainRelay) and the pool
/// (MintPool). No Ziren proof of the batch guest or of either bridge guest is checked by any test in this file.
///
/// What the gate is sent as `proof` goes to the verifier as it is: the statement's branch in its batch, then the BLS proof.
contract BridgeGateGen2Test is BridgeGen2Base {
    using GateRead for BridgeGate;

    bytes32 constant RELAY_Z = keccak256("the relay guest's Ziren program key");
    bytes32 constant MINT_Z = keccak256("the mint guest's Ziren program key");

    RecStream stream;
    BridgeDualVerifier dual;
    /// the two smoke statements' branches in the batch `_publishBoth` records (relay first, mint second)
    bytes rBranch;
    bytes mBranch;

    function setUp() public {
        _loadSmoke();
        stream = new RecStream(keccak256("batch guest"));
        dual = _dualOver(IZirenProofVerifier(address(stream)));
        bytes32[] memory both = _both();
        rBranch = BridgeBatch.branch(both, 0);
        mBranch = BridgeBatch.branch(both, 1);
    }

    function _dualOver(IZirenProofVerifier entry) internal returns (BridgeDualVerifier) {
        return new BridgeDualVerifier(
            IGateProofVerifier(address(bls)), address(bls).codehash, relayKey, RELAY_Z, mintKey, MINT_Z, entry, address(entry).codehash, rPv, rProof
        );
    }

    /// The batch of the two smoke statements: the relay's leaf, then the mint's.
    function _both() internal view returns (bytes32[] memory) {
        return BridgeBatch.two(BridgeBatch.leaf(RELAY_Z, rPv), BridgeBatch.leaf(MINT_Z, mPv));
    }

    /// Records that batch as settled (a stand-in for the stream's transactions).
    function _publishBoth() internal {
        stream.record(BridgeBatch.settled(_both()));
    }

    /// A statement published alone: a batch of one, its branch the four bytes `BridgeBatch.ALONE`.
    function _publishAlone(bytes32 zirenKey, bytes memory pv) internal {
        stream.record(BridgeBatch.settledAlone(zirenKey, pv));
    }

    function _alone(bytes memory blsProof) internal pure returns (bytes memory) {
        return bytes.concat(BridgeBatch.ALONE, blsProof);
    }

    // ───────── both legs accept: relay, then mint, on the real smoke proofs ─────────

    function test_theGateTakesTheRelayProofThenTheMintProofWithBothLegs() public {
        MintPool pool = new MintPool();
        BridgeGate gate = _gate(address(pool), IGateProofVerifier(address(dual)));
        assertEq(address(gate.PROOF_VERIFIER()), address(dual));
        _publishBoth();
        BridgeGate.ReflectionPV memory r = abi.decode(rPv, (BridgeGate.ReflectionPV));

        (bytes memory rpv, bytes memory rproof, bytes memory mpv, bytes memory mproof) =
            (rPv, bytes.concat(rBranch, rProof), mPv, bytes.concat(mBranch, mProof));
        uint256 g = gasleft();
        gate.attestReflection(rpv, rproof);
        emit log_named_uint("attestReflection gas, second generation (real BLS proof, fake stream, batch of two)", g - gasleft());
        assertEq(gate.lastReflectionBlockHash(), B102);
        assertEq(gate.knownReflectionDigest(), r.newDigest);
        assertEq(gate.attestedCrossOutCount(), 2);

        _escrow(GATE);
        bytes[] memory memos = _memos();
        g = gasleft();
        gate.bridgeMint(mpv, mproof, memos);
        emit log_named_uint("bridgeMint gas, second generation (real BLS proof, fake stream, batch of two, two mints, mock pool)", g - gasleft());
        assertEq(pool.count(), 2);
        assertEq(pool.at(0).units, 900);
        assertEq(pool.at(1).units, 1950);
        assertEq(gate.escrowUnits(ASSET), 0, "both mints and their fees came out of escrow");
    }

    /// A BLS leg that has stopped working (here: its code replaced by code that reverts, as its precompiles gone would make it) leaves
    /// the gate refusing every statement, although the hash leg has settled them: escrow could never leave. Once anyone has called
    /// `tripDead` on the verifier, the same gate takes the relay statement and then the mint with no BLS proof at all (the branch and
    /// nothing after it), on the hash leg alone, and still refuses a statement the hash leg has not settled.
    function test_aStoppedBlsLegDoesNotFreezeTheGate() public {
        MintPool pool = new MintPool();
        BridgeGate gate = _gate(address(pool), IGateProofVerifier(address(dual)));
        _publishBoth();
        (bytes memory rpv, bytes memory rproof, bytes memory mpv) = (rPv, bytes.concat(rBranch, rProof), mPv);
        (bytes memory rbranch, bytes memory mbranch) = (rBranch, mBranch);
        vm.etch(address(bls), hex"5f5ffd");
        vm.expectRevert();
        gate.attestReflection(rpv, rproof);
        // and before the switch the branch alone is no proof
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rpv)));
        gate.attestReflection(rpv, rbranch);
        assertFalse(dual.blsOff());
        assertEq(gate.lastReflectionBlockHash(), ANCHOR);

        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.blsOff());
        gate.attestReflection(rpv, rbranch);
        assertEq(gate.lastReflectionBlockHash(), B102);
        assertEq(gate.attestedCrossOutCount(), 2);
        _escrow(GATE);
        gate.bridgeMint(mpv, mbranch, _memos());
        assertEq(pool.count(), 2);
        assertEq(gate.escrowUnits(ASSET), 0, "both mints and their fees came out of escrow");

        // what the hash leg has not settled is still refused: the switch dropped one leg, not both
        bytes memory other = bytes.concat(rpv, hex"00");
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(other)));
        dual.verifyProof(relayKey, other, rbranch);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(other)));
        gate.attestReflection(other, rbranch);
        // and a statement with no branch at all
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rpv)));
        dual.verifyProof(relayKey, rpv, "");
    }

    /// The first generation on the same proofs, for the note's gas comparison (the BLS verifier directly behind the gate).
    function test_firstGenerationGasForComparison() public {
        MintPool pool = new MintPool();
        BridgeGate gate = _gate(address(pool), IGateProofVerifier(address(bls)));
        (bytes memory rpv, bytes memory rproof, bytes memory mpv, bytes memory mproof) = (rPv, rProof, mPv, mProof);
        uint256 g = gasleft();
        gate.attestReflection(rpv, rproof);
        emit log_named_uint("attestReflection gas, first generation (real BLS proof)", g - gasleft());
        _escrow(GATE);
        bytes[] memory memos = _memos();
        g = gasleft();
        gate.bridgeMint(mpv, mproof, memos);
        emit log_named_uint("bridgeMint gas, first generation (real BLS proof, two mints, mock pool)", g - gasleft());
        assertEq(pool.count(), 2);
    }

    // ───────── hash leg missing ─────────

    function test_hashLegMissingRefusesAtTheGateAndALatePublicationCompletesIt() public {
        MintPool pool = new MintPool();
        BridgeGate gate = _gate(address(pool), IGateProofVerifier(address(dual)));
        // the BLS proofs are real and the gate is ready, but nobody has published: not alone, not in the batch of two, and the BLS
        // proof with no branch in front (what the first generation is sent) is no proof here
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, _alone(rProof));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, bytes.concat(rBranch, rProof));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, rProof);
        assertEq(gate.lastReflectionBlockHash(), ANCHOR, "a refused attempt moved nothing");
        // the relay statement published alone (a batch of one): the mint is still refused, and a mint before its reflection too
        _publishAlone(RELAY_Z, rPv);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        gate.bridgeMint(mPv, _alone(mProof), _memos());
        // published alone it is not at its place in the batch of two, which nobody published
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, bytes.concat(rBranch, rProof));
        // a failed attempt burned nothing: published late, the same call goes through
        gate.attestReflection(rPv, _alone(rProof));
        assertEq(gate.lastReflectionBlockHash(), B102);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        gate.bridgeMint(mPv, _alone(mProof), _memos());
        // the mint statement batched as the RELAY guest's is not the mint guest's statement
        _publishAlone(RELAY_Z, mPv);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        gate.bridgeMint(mPv, _alone(mProof), _memos());
        _publishAlone(MINT_Z, mPv);
        _escrow(GATE);
        gate.bridgeMint(mPv, _alone(mProof), _memos());
        assertEq(pool.count(), 2);
    }

    /// Ordering the gate owns, which the second leg does not touch: a mint whose burn root no attestation recorded is refused by the gate even
    /// though both legs accept it.
    function test_aMintBeforeItsReflectionIsStillTheGatesToRefuse() public {
        BridgeGate gate = _gate(address(new MintPool()), IGateProofVerifier(address(dual)));
        _publishBoth();
        vm.expectRevert(BridgeGate.UnknownBurnRoot.selector);
        gate.bridgeMint(mPv, bytes.concat(mBranch, mProof), new bytes[](2));
    }

    // ───────── BLS leg wrong ─────────

    function test_blsLegWrongRefusesAtTheGate() public {
        BridgeGate gate = _gate(address(new MintPool()), IGateProofVerifier(address(dual)));
        _publishBoth();
        bytes memory p = bytes.concat(rProof);
        p[100] ^= 0x01;
        vm.expectRevert();
        gate.attestReflection{gas: 5_000_000}(rPv, bytes.concat(rBranch, p));
        // the mint proof sent as the relay proof (the relay statement's branch in front), and the mint statement sent whole, its
        // branch and its proof, as a reflection: the batch holds it as the mint guest's, not the relay guest's
        vm.expectRevert(BridgeSP1Verifier.InvalidProof.selector);
        gate.attestReflection(rPv, bytes.concat(rBranch, mProof));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        gate.attestReflection(mPv, bytes.concat(mBranch, mProof));
        // the right BLS proof behind the other statement's branch
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, bytes.concat(mBranch, rProof));
        assertEq(gate.lastReflectionBlockHash(), ANCHOR);
    }

    // ───────── wrong guest key ─────────

    /// A gate whose program keys are not the verifier's: every statement is refused as the wrong program, hash leg published or not.
    function test_aGateWithOtherKeysThanTheVerifierIsRefused() public {
        BridgeGate gate = _gateAt(GATE, address(new MintPool()), IGateProofVerifier(address(dual)), bytes32(uint256(relayKey) ^ 1), mintKey);
        _publishBoth();
        vm.expectRevert(BridgeDualVerifier.WrongProgram.selector);
        gate.attestReflection(rPv, bytes.concat(rBranch, rProof));
    }

    // ───────── replay ─────────

    function test_aPublishedStatementReplaysNowhere() public {
        MintPool pool = new MintPool();
        BridgeGate gate = _gate(address(pool), IGateProofVerifier(address(dual)));
        _publishBoth();
        gate.attestReflection(rPv, bytes.concat(rBranch, rProof));
        // the publication stays true (a record, never consumed), and the gate's own digest chain refuses the second use
        assertTrue(dual.hashLegSettled(relayKey, rPv, rBranch));
        vm.expectRevert(BridgeGate.StaleReflectionDigest.selector);
        gate.attestReflection(rPv, bytes.concat(rBranch, rProof));
        _escrow(GATE);
        gate.bridgeMint(mPv, bytes.concat(mBranch, mProof), _memos());
        assertTrue(dual.hashLegSettled(mintKey, mPv, mBranch));
        _escrow(GATE); // enough escrow again: only the burn ids stand in the way
        vm.expectRevert(BridgeGate.AlreadyMinted.selector);
        gate.bridgeMint(mPv, bytes.concat(mBranch, mProof), _memos());
        // the same statements published a second time, each alone (another batch, another branch): the gate's guards are on the
        // statement, not on the batch it came in
        _publishAlone(RELAY_Z, rPv);
        _publishAlone(MINT_Z, mPv);
        vm.expectRevert(BridgeGate.StaleReflectionDigest.selector);
        gate.attestReflection(rPv, _alone(rProof));
        vm.expectRevert(BridgeGate.AlreadyMinted.selector);
        gate.bridgeMint(mPv, _alone(mProof), _memos());
        assertEq(pool.count(), 2, "the second submission minted nothing");
    }

    /// A published statement is bound to the gate it was proved for (the chain binding is in the public values): another gate over the
    /// same verifier accepts both legs and then refuses the statement as not its own.
    function test_aPublishedStatementIsGateSpecific() public {
        _publishBoth();
        address other = makeAddr("another gate");
        BridgeGate gate = _gateAt(other, address(new MintPool()), IGateProofVerifier(address(dual)), relayKey, mintKey);
        vm.expectRevert(BridgeGate.ChainMismatch.selector);
        gate.attestReflection(rPv, bytes.concat(rBranch, rProof));
        assertEq(gate.lastReflectionBlockHash(), ANCHOR);
    }

    // ───────── reentrancy ─────────

    /// A hash-leg entry that tries to change the gate's state in the middle of a verification cannot: the gate calls the verifier (a
    /// `view`) by STATICCALL, so every call beneath it is static. The same call made outside a verification succeeds (the control), so
    /// it is the static context that stops it. The entry is asked only for a proof that starts with a whole branch (here a batch of
    /// one), so the last step shows it was asked: aimed at a call that writes nothing, the same entry says "settled" and the same
    /// attestation goes through.
    function test_anEntryCannotChangeTheGateDuringAVerification() public {
        Reenterer entry = new Reenterer();
        BridgeDualVerifier d = _dualOver(IZirenProofVerifier(address(entry)));
        BridgeGate gate = _gate(address(new MintPool()), IGateProofVerifier(address(d)));
        entry.aim(address(gate), abi.encodeCall(BridgeGate.noteAnchor, ()));

        // control: with the relay's tip moved on, noteAnchor() is a state change (the pending anchor moves) and the entry can make it
        // when it is not inside a verification
        bytes32 before = gate.pendingAnchor();
        relay.push(keccak256("a new block"));
        assertTrue(entry.poke(), "outside a verification the entry's call succeeds");
        bytes32 moved = gate.pendingAnchor();
        assertTrue(moved != before, "and it changed the gate");

        // inside one it cannot: the attestation is refused, and nothing moved. (Time has passed since the control, so a noteAnchor()
        // does write: it settles the pending anchor and notes the new one; a call that wrote nothing would pass in a static frame.)
        relay.push(keccak256("another new block"));
        vm.roll(block.number + 100);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection{gas: 30_000_000}(rPv, _alone(rProof));
        assertEq(gate.pendingAnchor(), moved, "a verification changed the gate");
        assertEq(gate.lastReflectionBlockHash(), ANCHOR);

        // the entry was asked, inside the verification: with a call that only reads, it answers "settled" for the same proof
        entry.aim(address(gate), abi.encodeWithSelector(gate.knownReflectionDigest.selector));
        gate.attestReflection{gas: 30_000_000}(rPv, _alone(rProof));
        assertEq(gate.lastReflectionBlockHash(), B102, "the entry was not asked");
    }
}
