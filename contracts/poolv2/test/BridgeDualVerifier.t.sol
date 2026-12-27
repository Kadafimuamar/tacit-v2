// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IGateProofVerifier} from "../src/BridgeGate.sol";
import {BridgeSP1Verifier} from "../src/BridgeSP1Verifier.sol";
import {BridgeDualVerifier} from "../src/BridgeDualVerifier.sol";
import {ZirenBlockVerifier, IZirenProofVerifier} from "../src/ZirenBlockVerifier.sol";
import {DeployBridgeGate} from "../script/DeployBridgeGate.s.sol";
import {BridgeBatch} from "./BridgeBatch.sol";

/// TEST ONLY: the smallest stand-in for the zk-stages ZkShrinkStream as the bridge's hash leg sees it (the same shape as
/// SlowModeFake.t.sol's FakeStream). The real stream's only externally visible verdict is `verified[digest]`, set by the last
/// `step` of a begin + steps run; `verify(bytes, bytes32)` ignores its bytes and reads that mapping. `record` stands for a finished
/// run: NO proof is checked here. `PROGRAM` only makes two fakes differ in code, as streams bound to different Ziren programs differ.
contract RecStream is IZirenProofVerifier {
    bytes32 public immutable PROGRAM;
    mapping(bytes32 => bool) public verified;

    constructor(bytes32 program) {
        PROGRAM = program;
    }

    function record(bytes32 digest) external {
        verified[digest] = true;
    }

    function verify(bytes calldata, bytes32 digest) external view returns (bool) {
        return verified[digest];
    }
}

/// TEST ONLY: an "entry" with a DELEGATECALL in its live code, which `ZirenBlockVerifier` must refuse.
contract DelegatingEntry {
    function verify(bytes calldata, bytes32) external returns (bool) {
        (bool ok,) = address(this).delegatecall("");
        return ok;
    }
}

/// The second-generation verifier on its own: the real BLS12-381 verifier (BridgeSP1Verifier, the pinned code) and the real smoke
/// proofs of the two frozen SP1 guests, with a RecStream fake for the hash leg. WHAT IS REAL HERE: the BLS leg and its proofs, the
/// leg contract (`ZirenBlockVerifier`), the verifier under test and its batch rules. WHAT IS FAKED: the batch stream (a recorded
/// digest stands for a settled Ziren proof of the batch guest; nothing here proves anything about Ziren) and the two Ziren
/// program keys (any two different words). The real batch stream is exercised in test/slow/BridgeGen2RealGuests.t.sol.
contract BridgeDualVerifierTest is Test {
    bytes32 constant BLS_CODEHASH = 0xebc5e74e70c3afa8123e969f9cea23a86a32f53939bef2137366cba79b30f2df;
    bytes32 constant RELAY_Z = keccak256("the relay guest's Ziren program key");
    bytes32 constant MINT_Z = keccak256("the mint guest's Ziren program key");

    DeployBridgeGate shipped;
    BridgeSP1Verifier bls;
    RecStream stream;
    BridgeDualVerifier dual;
    bytes32 relayKey;
    bytes32 mintKey;
    bytes rPv;
    bytes rProof;
    bytes mPv;
    bytes mProof;
    /// the two smoke statements' branches in the batch `_publishBoth` records (relay first, mint second)
    bytes rBranch;
    bytes mBranch;

    function setUp() public {
        shipped = new DeployBridgeGate();
        bls = new BridgeSP1Verifier();
        relayKey = shipped.relayVKeyPin();
        mintKey = shipped.mintVKeyPin();
        rPv = shipped.relaySmokePublicValues();
        rProof = shipped.relaySmokeProof();
        mPv = shipped.mintSmokePublicValues();
        mProof = shipped.mintSmokeProof();
        // Skipped until DeployBridgeGate pins real smoke proofs (as BridgeGateRealProofs.t.sol does).
        if (rPv.length == 0 || mPv.length == 0) vm.skip(true);
        stream = new RecStream(keccak256("batch guest"));
        dual = _dual(relayKey, RELAY_Z, mintKey, MINT_Z, stream);
        bytes32[] memory both = _both();
        rBranch = BridgeBatch.branch(both, 0);
        mBranch = BridgeBatch.branch(both, 1);
    }

    function _dual(bytes32 rk, bytes32 rz, bytes32 mk, bytes32 mz, RecStream st) internal returns (BridgeDualVerifier) {
        return new BridgeDualVerifier(
            IGateProofVerifier(address(bls)), address(bls).codehash, rk, rz, mk, mz, IZirenProofVerifier(address(st)), address(st).codehash,
            rPv,
            rProof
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

    /// A statement published alone: a batch of one.
    function _publishAlone(bytes32 zirenKey, bytes memory pv) internal {
        stream.record(BridgeBatch.settledAlone(zirenKey, pv));
    }

    function _alone(bytes memory blsProof) internal pure returns (bytes memory) {
        return bytes.concat(BridgeBatch.ALONE, blsProof);
    }

    // ───────── the pins ─────────

    function test_theBlsVerifierIsThePinnedCode() public view {
        assertEq(address(bls).codehash, BLS_CODEHASH, "the pinned BLS verifier code");
        assertEq(shipped.sp1VerifierCodehashPin(), BLS_CODEHASH);
    }

    /// On chain id 1 the verifier itself holds the BLS leg to the ceremony verifier's code: a leg of other code that takes
    /// the canary (here one that returns to anything) is refused there, with its own code hash given, and taken elsewhere.
    function test_onMainnetTheBlsLegIsTheCeremonyVerifier() public {
        assertEq(dual.BLS_RUNTIME(), BLS_CODEHASH, "the constant is the deploy's pin");
        assertEq(dual.BLS_RUNTIME(), address(bls).codehash, "and this build's verifier");
        IZirenProofVerifier e = IZirenProofVerifier(address(stream));
        bytes32 eh = address(stream).codehash;
        address soft = makeAddr("a leg that returns to anything");
        vm.etch(soft, hex"00");
        bytes32 sh = soft.codehash;
        // elsewhere the deployer's own code hash is all that is asked
        new BridgeDualVerifier(IGateProofVerifier(soft), sh, relayKey, RELAY_Z, mintKey, MINT_Z, e, eh, rPv, rProof);
        vm.chainId(1);
        vm.expectRevert(BridgeDualVerifier.WrongCode.selector);
        new BridgeDualVerifier(IGateProofVerifier(soft), sh, relayKey, RELAY_Z, mintKey, MINT_Z, e, eh, rPv, rProof);
        // the ceremony verifier is taken there
        BridgeDualVerifier d =
            new BridgeDualVerifier(IGateProofVerifier(address(bls)), address(bls).codehash, relayKey, RELAY_Z, mintKey, MINT_Z, e, eh, rPv, rProof);
        assertEq(d.BLS_CODEHASH(), d.BLS_RUNTIME());
    }

    function test_constructorRecordsEverything() public view {
        assertEq(address(dual.BLS()), address(bls));
        assertEq(dual.BLS_CODEHASH(), BLS_CODEHASH);
        assertEq(dual.RELAY_VKEY(), relayKey);
        assertEq(dual.MINT_VKEY(), mintKey);
        assertEq(dual.RELAY_ZIREN_KEY(), RELAY_Z);
        assertEq(dual.MINT_ZIREN_KEY(), MINT_Z);
        assertEq(address(dual.HASH_LEG().SHRINK()), address(stream));
        assertEq(dual.HASH_LEG().SHRINK_CODEHASH(), address(stream).codehash);
    }

    function test_constructorRefusesABadConfig() public {
        IGateProofVerifier b = IGateProofVerifier(address(bls));
        IZirenProofVerifier e = IZirenProofVerifier(address(stream));
        bytes32 bh = address(bls).codehash;
        bytes32 eh = address(stream).codehash;
        // the two guests' SP1 keys must be nonzero and different
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, relayKey, MINT_Z, e, eh, rPv, rProof);
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bh, bytes32(0), RELAY_Z, mintKey, MINT_Z, e, eh, rPv, rProof);
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, bytes32(0), MINT_Z, e, eh, rPv, rProof);
        // and so must their Ziren keys: in one batch the key in the leaf is all that tells a relay statement from a mint
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, mintKey, RELAY_Z, e, eh, rPv, rProof);
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bh, relayKey, bytes32(0), mintKey, MINT_Z, e, eh, rPv, rProof);
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, mintKey, bytes32(0), e, eh, rPv, rProof);
        // a zero pin is no pin
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bytes32(0), relayKey, RELAY_Z, mintKey, MINT_Z, e, eh, rPv, rProof);
        vm.expectRevert(BridgeDualVerifier.BadConfig.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, mintKey, MINT_Z, e, bytes32(0), rPv, rProof);
    }

    function test_constructorRefusesCodeThatIsNotThePin() public {
        IGateProofVerifier b = IGateProofVerifier(address(bls));
        IZirenProofVerifier e = IZirenProofVerifier(address(stream));
        bytes32 bh = address(bls).codehash;
        bytes32 eh = address(stream).codehash;
        // a BLS verifier with other code (a stand-in that is not the pinned verifier), the right code hash given
        address notBls = address(new RecStream(0));
        vm.expectRevert(BridgeDualVerifier.WrongCode.selector);
        new BridgeDualVerifier(IGateProofVerifier(notBls), bh, relayKey, RELAY_Z, mintKey, MINT_Z, e, eh, rPv, rProof);
        // no code at the BLS address
        address nobody = makeAddr("nobody");
        vm.expectRevert(BridgeDualVerifier.WrongCode.selector);
        new BridgeDualVerifier(IGateProofVerifier(nobody), bh, relayKey, RELAY_Z, mintKey, MINT_Z, e, eh, rPv, rProof);
        // a stream whose code is not the pinned code
        vm.expectRevert(BridgeDualVerifier.WrongCode.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, mintKey, MINT_Z, e, keccak256("not the code"), rPv, rProof);
        // an entry with no code (an account, not a contract), its own empty-code hash given: the hash leg refuses the entry
        address eoa = makeAddr("eoa");
        vm.deal(eoa, 1 ether);
        vm.expectRevert(ZirenBlockVerifier.BadEntry.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, mintKey, MINT_Z, IZirenProofVerifier(eoa), eoa.codehash, rPv, rProof);
        // an entry that could delegate its work elsewhere (its code has a DELEGATECALL): the hash leg refuses it
        DelegatingEntry bad = new DelegatingEntry();
        vm.expectRevert(ZirenBlockVerifier.BadEntry.selector);
        new BridgeDualVerifier(b, bh, relayKey, RELAY_Z, mintKey, MINT_Z, IZirenProofVerifier(address(bad)), address(bad).codehash, rPv, rProof);
    }

    // ───────── both legs accept (real BLS proofs, fake stream) ─────────

    function test_bothLegsAccept() public {
        _publishBoth();
        bytes memory rp = bytes.concat(rBranch, rProof);
        bytes memory mp = bytes.concat(mBranch, mProof);
        uint256 g = gasleft();
        dual.verifyProof(relayKey, rPv, rp);
        emit log_named_uint("dual verifyProof gas, relay (both legs, batch of two)", g - gasleft());
        g = gasleft();
        dual.verifyProof(mintKey, mPv, mp);
        emit log_named_uint("dual verifyProof gas, mint (both legs, batch of two)", g - gasleft());
        // and the same through a STATICCALL, which is how the gate calls it
        (bool ok,) = address(dual).staticcall(abi.encodeCall(IGateProofVerifier.verifyProof, (relayKey, rPv, rp)));
        assertTrue(ok);
        (ok,) = address(dual).staticcall(abi.encodeCall(IGateProofVerifier.verifyProof, (mintKey, mPv, mp)));
        assertTrue(ok);
    }

    /// A statement published alone is a batch of one: its branch is the count and the index, four bytes, no siblings.
    function test_aBatchOfOne() public {
        _publishAlone(RELAY_Z, rPv);
        assertEq(BridgeBatch.branch(BridgeBatch.one(BridgeBatch.leaf(RELAY_Z, rPv)), 0), abi.encodePacked(BridgeBatch.ALONE));
        dual.verifyProof(relayKey, rPv, _alone(rProof));
        // the mint statement is in no batch yet
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        dual.verifyProof(mintKey, mPv, _alone(mProof));
        _publishAlone(MINT_Z, mPv);
        dual.verifyProof(mintKey, mPv, _alone(mProof));
    }

    /// What the contract computes is what the publisher computes: the leaf and the id, by the helper's own copy of the rules
    /// and by hand for one statement.
    function test_theLeafAndTheIdAreTheBatchGuests() public view {
        bytes32 leaf = keccak256(abi.encodePacked(bytes1(0x00), RELAY_Z, sha256(rPv)));
        assertEq(dual.leafOf(RELAY_Z, sha256(rPv)), leaf);
        assertEq(dual.batchId(1, leaf), keccak256(abi.encodePacked(bytes1(0x02), uint256(1), leaf)));
        bytes32[] memory both = _both();
        bytes32 root = keccak256(abi.encodePacked(bytes1(0x01), both[0], both[1]));
        assertEq(BridgeBatch.root(both), root);
        assertEq(dual.batchId(2, root), BridgeBatch.id(both));
        // the batch guest's own output for one statement, from a run of it (key, values hash and committed id as printed there)
        bytes32 k = 0x16c8818a5ce9b1021757763b0d296b013eefc136451adb0923b29b28549375b3;
        bytes32 v = 0xe60b979468771179d4ac5d895545a5b37c2e6732b7c9f18e58c44fdd65ba91f8;
        assertEq(dual.batchId(1, dual.leafOf(k, v)), 0xf6d1e4fb48451eb6f3d721deb9ba35f53dae3b7d03bd3dc275ddbcdaa3e274a0);
    }

    /// What each leg costs, for the note: one cold call per test (a test is one transaction, so the first call of each measures every
    /// address cold), the arguments copied to memory before the window opens. The BLS leg is the first generation's whole verifier.
    function test_gasBlsLegAlone() public {
        (bytes memory pv, bytes memory proof) = (rPv, rProof);
        uint256 g = gasleft();
        bls.verifyProof(relayKey, pv, proof);
        emit log_named_uint("BLS leg alone (BridgeSP1Verifier.verifyProof), relay, cold", g - gasleft());
    }

    function test_gasHashLegAlone() public {
        _publishBoth();
        (bytes memory pv, bytes memory branch) = (rPv, rBranch);
        uint256 g = gasleft();
        bool settled = dual.hashLegSettled(relayKey, pv, branch);
        emit log_named_uint("hash leg alone (hashLegSettled), relay, batch of two, cold", g - gasleft());
        assertTrue(settled);
    }

    function test_gasBothLegs() public {
        _publishBoth();
        (bytes memory pv, bytes memory proof) = (rPv, bytes.concat(rBranch, rProof));
        uint256 g = gasleft();
        dual.verifyProof(relayKey, pv, proof);
        emit log_named_uint("both legs (BridgeDualVerifier.verifyProof), relay, batch of two, cold", g - gasleft());
        (pv, proof) = (mPv, bytes.concat(mBranch, mProof));
        g = gasleft();
        dual.verifyProof(mintKey, pv, proof);
        emit log_named_uint("both legs (BridgeDualVerifier.verifyProof), mint, second call (BLS verifier and leg warm)", g - gasleft());
    }

    /// The same, for a statement in a full batch of 256 (eight siblings).
    function test_gasBothLegsInAFullBatch() public {
        bytes32[] memory leaves = _filled(256, 77);
        leaves[200] = BridgeBatch.leaf(RELAY_Z, rPv);
        stream.record(BridgeBatch.settled(leaves));
        bytes memory proof = bytes.concat(BridgeBatch.branch(leaves, 200), rProof);
        assertEq(proof.length, 4 + 8 * 32 + 512);
        bytes memory pv = rPv;
        uint256 g = gasleft();
        dual.verifyProof(relayKey, pv, proof);
        emit log_named_uint("both legs, relay, batch of 256, cold", g - gasleft());
    }

    function test_hashLegSettledReadsTheBatch() public {
        assertFalse(dual.hashLegSettled(relayKey, rPv, rBranch));
        assertFalse(dual.hashLegSettled(mintKey, mPv, mBranch));
        _publishBoth();
        assertTrue(dual.hashLegSettled(relayKey, rPv, rBranch));
        assertTrue(dual.hashLegSettled(mintKey, mPv, mBranch));
        assertFalse(dual.hashLegSettled(mintKey, rPv, rBranch), "the relay statement is not in the batch as the mint guest's");
        assertFalse(dual.hashLegSettled(relayKey, rPv, mBranch), "nor at the mint statement's place");
        assertFalse(dual.hashLegSettled(relayKey, rPv, bytes.concat(rBranch, hex"00")), "a branch with something after it is not a branch");
        assertFalse(dual.hashLegSettled(relayKey, rPv, ""));
        vm.expectRevert(BridgeDualVerifier.WrongProgram.selector);
        dual.hashLegSettled(bytes32(uint256(1)), rPv, rBranch);
    }

    // ───────── hash leg missing ─────────

    function test_hashLegMissingRevertsAndNothingElseIsTried() public {
        // the BLS leg would accept: the proofs are real
        bls.verifyProof(relayKey, rPv, rProof);
        bls.verifyProof(mintKey, mPv, mProof);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, rProof));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        dual.verifyProof(mintKey, mPv, bytes.concat(mBranch, mProof));
        // one statement published alone does not publish the other
        _publishAlone(RELAY_Z, rPv);
        dual.verifyProof(relayKey, rPv, _alone(rProof));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        dual.verifyProof(mintKey, mPv, _alone(mProof));
        // and a batch of one is not the batch of two: the same statement at its place in a batch nobody published
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, rProof));
    }

    function test_theHashLegIsCheckedBeforeTheBlsLeg() public {
        // an empty or garbage proof for an unpublished statement is refused by the cheap leg, not by 2537
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, "");
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, new bytes(512));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, _alone(new bytes(512)));
    }

    /// A leaf names the program that made the statement: the same public values batched under the OTHER guest's Ziren key, or
    /// under a key that is neither guest's, do not stand.
    function test_batchedUnderAnotherProgramsKeyIsMissing() public {
        _publishAlone(MINT_Z, rPv); // the relay statement, as if the MINT guest had committed it
        _publishAlone(RELAY_Z, mPv); // the mint statement, as if the RELAY guest had
        _publishAlone(keccak256("some other program"), rPv);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, _alone(rProof));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        dual.verifyProof(mintKey, mPv, _alone(mProof));
    }

    // ───────── the branch ─────────

    function _filled(uint256 n, uint256 salt) internal pure returns (bytes32[] memory leaves) {
        leaves = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            leaves[i] = keccak256(abi.encode("another statement", salt, i));
        }
    }

    /// The relay statement at every place of batches of every small size, and at the ends and the middle of the largest: accepted
    /// where it is, and nowhere else in the same batch.
    function test_everyPlaceOfEverySmallBatch() public {
        bytes32 leaf = BridgeBatch.leaf(RELAY_Z, rPv);
        for (uint256 n = 1; n <= 9; ++n) {
            for (uint256 at; at < n; ++at) {
                bytes32[] memory leaves = _filled(n, n * 16 + at);
                leaves[at] = leaf;
                stream.record(BridgeBatch.settled(leaves));
                bytes memory branch = BridgeBatch.branch(leaves, at);
                assertTrue(dual.hashLegSettled(relayKey, rPv, branch));
                for (uint256 other; other < n; ++other) {
                    if (other == at) continue;
                    assertFalse(dual.hashLegSettled(relayKey, rPv, BridgeBatch.branch(leaves, other)), "the statement is not at another place");
                }
            }
        }
        uint16[5] memory places = [uint16(0), 1, 128, 254, 255];
        for (uint256 i; i < places.length; ++i) {
            bytes32[] memory leaves = _filled(256, 1000 + i);
            leaves[places[i]] = leaf;
            stream.record(BridgeBatch.settled(leaves));
            dual.verifyProof(relayKey, rPv, bytes.concat(BridgeBatch.branch(leaves, places[i]), rProof));
        }
        // 255 leaves: the last node of the first level is paired with itself
        bytes32[] memory odd = _filled(255, 9);
        odd[254] = leaf;
        stream.record(BridgeBatch.settled(odd));
        dual.verifyProof(relayKey, rPv, bytes.concat(BridgeBatch.branch(odd, 254), rProof));
    }

    /// A branch that is not the published batch's: another count, an index past the count, a count of zero or above 256, a sibling
    /// changed, one sibling too few or too many (the extra one would be read as the start of the BLS proof), a branch cut short.
    function test_aBranchThatIsNotTheBatchsIsRefused() public {
        bytes32[] memory leaves = _filled(5, 3);
        leaves[4] = BridgeBatch.leaf(RELAY_Z, rPv); // the odd last node: its first sibling is itself
        stream.record(BridgeBatch.settled(leaves));
        bytes memory branch = BridgeBatch.branch(leaves, 4);
        assertEq(branch.length, 4 + 3 * 32);
        dual.verifyProof(relayKey, rPv, bytes.concat(branch, rProof)); // the control
        bytes32 missing = sha256(rPv);
        bytes memory b = bytes.concat(branch);
        b[1] = 0x06; // count 6
        _refused(b, missing);
        b = bytes.concat(branch);
        b[1] = 0x04; // count 4: index 4 is past it
        _refused(b, missing);
        b = bytes.concat(branch);
        b[1] = 0x00; // count 0
        _refused(b, missing);
        b = bytes.concat(branch);
        (b[0], b[1]) = (0x01, 0x01); // count 257
        _refused(b, missing);
        b = bytes.concat(branch);
        b[3] = 0x03; // the index of another leaf
        _refused(b, missing);
        b = bytes.concat(branch);
        b[4 + 31] ^= 0x01; // the odd node's own sibling changed: it must be the node itself
        _refused(b, missing);
        b = bytes.concat(branch);
        b[4 + 32 + 7] ^= 0x01; // a sibling higher up
        _refused(b, missing);
        _refused(bytes.concat(branch, bytes32(uint256(1))), missing); // one sibling too many: 544 bytes follow the branch
        bytes memory short = new bytes(branch.length - 32);
        for (uint256 i; i < short.length; ++i) {
            short[i] = branch[i];
        }
        _refused(short, missing); // one too few: the walk ends on another root
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, missing));
        dual.verifyProof(relayKey, rPv, hex"000500"); // not even a count and an index
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, missing));
        dual.verifyProof(relayKey, rPv, hex"00050004aabb"); // siblings cut short
    }

    function _refused(bytes memory branch, bytes32 missing) internal {
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, missing));
        dual.verifyProof(relayKey, rPv, bytes.concat(branch, rProof));
    }

    /// A node of a published batch is not a statement: nobody can pass an inner node (or the root) off as a leaf, because a leaf
    /// is hashed from the statement under its own tag. The published batch's root as a batch of one, and its count as one less.
    function test_aNodeIsNotALeaf() public {
        _publishBoth();
        bytes32[] memory both = _both();
        // if the root of the batch of two were the single leaf of a batch of one, its id would be this, which nobody published
        assertTrue(BridgeBatch.settled(BridgeBatch.one(BridgeBatch.root(both))) != BridgeBatch.settled(both));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, _alone(rProof));
    }

    // ───────── BLS leg wrong ─────────

    function test_blsLegWrongReverts() public {
        _publishBoth();
        // a flipped bit in A, B or C of the proof (the hash leg is untouched, so the BLS leg alone refuses)
        uint16[6] memory at = [uint16(16), 127, 128 + 16, 383, 384 + 16, 511];
        for (uint256 i; i < at.length; ++i) {
            bytes memory p = bytes.concat(rProof);
            p[at[i]] ^= 0x01;
            vm.expectRevert();
            dual.verifyProof{gas: 2_000_000}(relayKey, rPv, bytes.concat(rBranch, p));
            p = bytes.concat(mProof);
            p[at[i]] ^= 0x01;
            vm.expectRevert();
            dual.verifyProof{gas: 2_000_000}(mintKey, mPv, bytes.concat(mBranch, p));
        }
        // after the branch there are exactly 512 bytes while the BLS leg is asked: nothing, one more or one fewer is no proof
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, rBranch);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, rProof, hex"00"));
        bytes memory shorter = new bytes(511);
        for (uint256 i; i < 511; ++i) {
            shorter[i] = rProof[i];
        }
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, shorter));
        // the other guest's real proof for this statement
        vm.expectRevert(BridgeSP1Verifier.InvalidProof.selector);
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, mProof));
        vm.expectRevert(BridgeSP1Verifier.InvalidProof.selector);
        dual.verifyProof(mintKey, mPv, bytes.concat(mBranch, rProof));
    }

    /// An attacker who controls the hash leg (the stream says "settled" for anything) still has to beat the BLS leg: a statement that is
    /// not the one the real proof proves is refused by it, and the proof is refused under any key but its own.
    function test_aSettledHashLegDoesNotBypassTheBlsLeg() public {
        bytes memory forged = bytes.concat(rPv);
        forged[forged.length - 1] ^= 0x01;
        _publishAlone(RELAY_Z, forged);
        assertTrue(dual.hashLegSettled(relayKey, forged, abi.encodePacked(BridgeBatch.ALONE)));
        vm.expectRevert(BridgeSP1Verifier.InvalidProof.selector);
        dual.verifyProof(relayKey, forged, _alone(rProof));
        // the relay statement and its real proof, batched as the MINT guest's too, under the mint key: the BLS leg is keyed
        _publishAlone(MINT_Z, rPv);
        vm.expectRevert(BridgeSP1Verifier.InvalidProof.selector);
        dual.verifyProof(mintKey, rPv, _alone(rProof));
    }

    // ───────── wrong guest key ─────────

    function test_aWrongGuestKeyIsRefused() public {
        _publishBoth();
        vm.expectRevert(BridgeDualVerifier.WrongProgram.selector);
        dual.verifyProof(bytes32(uint256(relayKey) ^ 1), rPv, bytes.concat(rBranch, rProof));
        vm.expectRevert(BridgeDualVerifier.WrongProgram.selector);
        dual.verifyProof(bytes32(0), mPv, bytes.concat(mBranch, mProof));
        vm.expectRevert(BridgeDualVerifier.WrongProgram.selector);
        dual.verifyProof(bytes32(type(uint256).max), mPv, bytes.concat(mBranch, mProof));
        // the other guest's key with this guest's statement and proof: the batch holds it under the other Ziren key
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(mintKey, rPv, bytes.concat(rBranch, rProof));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        dual.verifyProof(relayKey, mPv, bytes.concat(mBranch, mProof));
    }

    // ───────── public values ─────────

    function test_aFlippedPublicValueByteIsRefused() public {
        _publishBoth();
        uint256[3] memory at = [uint256(0), rPv.length / 2, rPv.length - 1];
        for (uint256 i; i < 3; ++i) {
            bytes memory pv = bytes.concat(rPv);
            pv[at[i]] ^= 0x01;
            vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(pv)));
            dual.verifyProof(relayKey, pv, bytes.concat(rBranch, rProof));
        }
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(bytes.concat(rPv, hex"00"))));
        dual.verifyProof(relayKey, bytes.concat(rPv, hex"00"), bytes.concat(rBranch, rProof));
    }

    // ───────── fuzz ─────────

    /// Nothing is accepted that no batch holds, whatever the bytes (the BLS leg is not even asked).
    function testFuzz_neverAcceptsWhatNoBatchHolds(bytes calldata pv, bytes calldata proof, bool relay) public {
        _publishBoth();
        vm.assume(keccak256(pv) != keccak256(rPv) && keccak256(pv) != keccak256(mPv));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(pv)));
        dual.verifyProof(relay ? relayKey : mintKey, pv, proof);
    }

    /// Batched public values with a random 512-byte proof are never accepted (the BLS leg refuses).
    function testFuzz_batchedButUnprovenIsRefused(bytes calldata pv, bytes32 seed, bool relay) public {
        _publishAlone(relay ? RELAY_Z : MINT_Z, pv);
        bytes memory proof = new bytes(512);
        for (uint256 i; i < 16; ++i) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32; ++j) {
                proof[i * 32 + j] = w[j];
            }
        }
        vm.expectRevert();
        dual.verifyProof{gas: 2_000_000}(relay ? relayKey : mintKey, pv, _alone(proof));
    }

    /// A batch of any size, the statement at any place: accepted there with its branch, and with any other index of the same
    /// batch refused.
    function testFuzz_aStatementStandsOnlyAtItsPlace(uint256 n, uint256 at, uint256 other, uint256 salt) public {
        n = bound(n, 1, 256);
        at = bound(at, 0, n - 1);
        other = bound(other, 0, n - 1);
        bytes32[] memory leaves = _filled(n, salt);
        leaves[at] = BridgeBatch.leaf(MINT_Z, mPv);
        stream.record(BridgeBatch.settled(leaves));
        dual.verifyProof(mintKey, mPv, bytes.concat(BridgeBatch.branch(leaves, at), mProof));
        if (other != at) {
            vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
            dual.verifyProof(mintKey, mPv, bytes.concat(BridgeBatch.branch(leaves, other), mProof));
        }
    }

    // ───────── the switch: a BLS leg that has stopped working is no longer asked ─────────

    bytes constant REVERTS = hex"5f5ffd"; // PUSH0 PUSH0 REVERT
    bytes constant BURNS = hex"5b5f56"; // JUMPDEST PUSH0 JUMP: runs until the gas given is gone

    function _canary() internal view returns (bytes memory) {
        return abi.encodeCall(IGateProofVerifier.verifyProof, (relayKey, rPv, rProof));
    }

    function test_theCanaryIsKeptAndTheSwitchStartsOff() public view {
        assertFalse(dual.blsOff());
        assertEq(dual.canary(), _canary(), "the canary is the relay smoke statement, as the BLS leg is called with it");
        assertEq(dual.CANARY_GAS(), 4_000_000);
        assertEq(dual.CANARY_FLOOR(), 4_125_000);
    }

    function _with(bytes memory pv, bytes memory proof) internal returns (BridgeDualVerifier) {
        return new BridgeDualVerifier(
            IGateProofVerifier(address(bls)),
            address(bls).codehash,
            relayKey,
            RELAY_Z,
            mintKey,
            MINT_Z,
            IZirenProofVerifier(address(stream)),
            address(stream).codehash,
            pv,
            proof
        );
    }

    /// The canary is taken only if the BLS leg accepts it at construction: one byte of the proof or of the values changed, the mint
    /// guest's statement (the canary is checked under the relay key), or nothing at all, and the constructor refuses.
    function test_constructorRefusesACanaryTheBlsLegDoesNotTake() public {
        bytes memory badProof = bytes.concat(rProof);
        badProof[100] = bytes1(uint8(badProof[100]) ^ 1);
        vm.expectRevert(BridgeDualVerifier.BadCanary.selector);
        _with(rPv, badProof);
        bytes memory badPv = bytes.concat(rPv);
        badPv[0] = bytes1(uint8(badPv[0]) ^ 1);
        vm.expectRevert(BridgeDualVerifier.BadCanary.selector);
        _with(badPv, rProof);
        vm.expectRevert(BridgeDualVerifier.BadCanary.selector);
        _with(mPv, mProof);
        vm.expectRevert(BridgeDualVerifier.BadCanary.selector);
        _with("", "");
        _with(rPv, rProof); // the control
    }

    /// While the BLS leg works nobody can set the switch, with any gas: too little and the call reverts `LowGas` (or runs out), enough
    /// and it reverts `StillWorks`.
    function test_tripDead_whileTheLegWorks() public {
        vm.expectRevert(BridgeDualVerifier.StillWorks.selector);
        dual.tripDead{gas: 5_000_000}();
        vm.expectRevert(BridgeDualVerifier.LowGas.selector);
        dual.tripDead{gas: 4_000_000}();
        vm.expectRevert(BridgeDualVerifier.StillWorks.selector);
        dual.tripDead{gas: 16_777_216}();
        assertFalse(dual.blsOff());
    }

    function testFuzz_noAmountOfGasSetsTheSwitchOnAWorkingLeg(uint256 g) public {
        g = bound(g, 0, 16_777_216);
        try dual.tripDead{gas: g}() {
            revert("tripDead returned on a working leg");
        } catch {}
        assertFalse(dual.blsOff());
    }

    /// What the canary's check needs against what it is given, and the least gas a `tripDead` passes the floor with.
    function test_gasTripDead() public {
        bytes memory data = _canary();
        address leg = address(bls);
        uint256 g = gasleft();
        (bool ok,) = leg.staticcall(data);
        uint256 need = g - gasleft();
        assertTrue(ok);
        emit log_named_uint("the BLS leg on the canary, cold", need);
        emit log_named_uint("CANARY_GAS over that need, times ten", dual.CANARY_GAS() * 10 / need);
        assertGt(dual.CANARY_GAS(), 10 * need, "the canary is given more than ten times what it needs");
        uint256 lo = 4_000_000;
        uint256 hi = 4_400_000;
        while (hi - lo > 1_000) {
            uint256 mid = (lo + hi) / 2;
            try dual.tripDead{gas: mid}() {
                revert("tripped");
            } catch (bytes memory why) {
                if (bytes4(why) == BridgeDualVerifier.StillWorks.selector) hi = mid;
                else lo = mid;
            }
        }
        emit log_named_uint("least gas a tripDead passes the floor with (to 1,000)", hi);
    }

    /// A BLS leg that reverts on everything: before the switch nothing is accepted although the hash leg has settled the statement
    /// (the gate would be stuck); `tripDead` sets the switch; after it the settled statement is accepted on its branch alone, with
    /// nothing after it or with 512 bytes nobody reads, and what the hash leg has not settled, or another guest's key, still is not.
    function test_tripDead_aStoppedLegIsSwitchedOffAndTheHashLegDecidesAlone() public {
        _publishBoth();
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, rProof)); // the control: both legs
        vm.etch(address(bls), REVERTS);
        vm.expectRevert();
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, rProof));
        // before the switch a branch with nothing after it is not a proof
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, rBranch);
        vm.expectRevert(BridgeDualVerifier.LowGas.selector);
        dual.tripDead{gas: 4_000_000}();
        assertFalse(dual.blsOff());
        vm.expectEmit(true, false, false, true, address(dual));
        emit BridgeDualVerifier.BlsLegOff(address(this));
        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.blsOff());
        dual.verifyProof(relayKey, rPv, rBranch);
        dual.verifyProof(mintKey, mPv, mBranch);
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, rProof)); // a proof nobody reads is taken too
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, new bytes(512)));
        // any other tail is not
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, hex"00"));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, bytes.concat(rBranch, new bytes(511)));
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(relayKey, rPv, "");
        bytes memory other = bytes.concat(rPv, hex"01");
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(other)));
        dual.verifyProof(relayKey, other, rBranch);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        dual.verifyProof(mintKey, rPv, rBranch); // in the batch as the relay guest's statement only
        vm.expectRevert(BridgeDualVerifier.WrongProgram.selector);
        dual.verifyProof(bytes32(uint256(1)), rPv, rBranch);
        // once off it stays off: a further call changes nothing, and a leg that works again is not asked again
        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.blsOff());
    }

    /// Every kind of stopped leg sets the switch: one that reverts, one that uses all the gas it is given, and one with no code
    /// (a call to it returns having run nothing: that is not an acceptance).
    function test_tripDead_everyKindOfStoppedLeg() public {
        uint256 snap = vm.snapshotState();
        vm.etch(address(bls), REVERTS);
        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.blsOff(), "a leg that reverts");
        vm.revertToState(snap);
        vm.etch(address(bls), BURNS);
        uint256 g = gasleft();
        dual.tripDead{gas: 5_000_000}();
        emit log_named_uint("tripDead on a leg that burns its allowance", g - gasleft());
        assertTrue(dual.blsOff(), "a leg that runs out of the gas given");
        vm.revertToState(snap);
        vm.etch(address(bls), "");
        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.blsOff(), "a leg with no code");
        vm.revertToState(snap);
        // the control: the leg as it is
        vm.expectRevert(BridgeDualVerifier.StillWorks.selector);
        dual.tripDead{gas: 5_000_000}();
    }

    /// The real verifier with a precompile that no longer answers as it did sets the switch: the multi-scalar multiplication (0x0c)
    /// or the pairing (0x0f) reverting, answering nothing (as an address with no code would), or answering a zero word.
    function test_tripDead_theRealVerifierWithABrokenPrecompile() public {
        address[2] memory pre = [address(0x0c), address(0x0f)];
        for (uint256 i; i < 2; ++i) {
            for (uint256 kind; kind < 3; ++kind) {
                uint256 snap = vm.snapshotState();
                if (kind == 0) vm.mockCallRevert(pre[i], bytes(""), bytes(""));
                else if (kind == 1) vm.mockCall(pre[i], bytes(""), bytes(""));
                else vm.mockCall(pre[i], bytes(""), abi.encode(uint256(0)));
                dual.tripDead{gas: 5_000_000}();
                assertTrue(dual.blsOff(), "a broken precompile under the real verifier");
                vm.clearMockedCalls();
                vm.revertToState(snap);
                assertFalse(dual.blsOff());
            }
        }
        vm.expectRevert(BridgeDualVerifier.StillWorks.selector);
        dual.tripDead{gas: 5_000_000}();
    }

    /// `tripDead` first asks whether two further calls fit under it (`fits(1)`): if that call reverts, answers false or answers
    /// anything but one word, it reverts `TooDeep` and sets nothing, even on a stopped leg. (The real depth limit is exercised for
    /// the pool's `DualMode`, which has the same guard, in test/audit/AuditDualDepth.t.sol.)
    function test_tripDead_asksWhetherTheLegsCallsFit() public {
        vm.etch(address(bls), REVERTS);
        bytes memory ask = abi.encodeCall(BridgeDualVerifier.fits, (1));
        vm.mockCallRevert(address(dual), ask, bytes(""));
        vm.expectRevert(BridgeDualVerifier.TooDeep.selector);
        dual.tripDead{gas: 5_000_000}();
        vm.clearMockedCalls();
        vm.mockCall(address(dual), ask, abi.encode(false));
        vm.expectRevert(BridgeDualVerifier.TooDeep.selector);
        dual.tripDead{gas: 5_000_000}();
        vm.clearMockedCalls();
        vm.mockCall(address(dual), ask, abi.encode(true, true));
        vm.expectRevert(BridgeDualVerifier.TooDeep.selector);
        dual.tripDead{gas: 5_000_000}();
        vm.clearMockedCalls();
        assertFalse(dual.blsOff());
        assertTrue(dual.fits(0));
        assertTrue(dual.fits(3));
        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.blsOff());
    }

    /// Inside a static call nothing is set, whatever the leg does.
    function test_tripDead_insideAStaticCallSetsNothing() public {
        vm.etch(address(bls), REVERTS);
        (bool ok,) = address(dual).staticcall{gas: 5_000_000}(abi.encodeCall(BridgeDualVerifier.tripDead, ()));
        assertFalse(ok);
        assertFalse(dual.blsOff());
    }
}
