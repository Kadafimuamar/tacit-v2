// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {console} from "forge-std/Test.sol";
import {BridgeGate, IGateProofVerifier} from "../../src/BridgeGate.sol";
import {BridgeDualVerifier} from "../../src/BridgeDualVerifier.sol";
import {IZirenProofVerifier} from "../../src/ZirenBlockVerifier.sol";
import {ZkStack} from "../../script/ZkStack.sol";
import {MintPool} from "../BridgeGateRealProofs.t.sol";
import {BridgeGen2Land} from "../../script/BridgeGen2Land.sol";
import {PublishStream} from "../../script/PublishStream.s.sol";
import {DeployPoolV2} from "../../script/DeployPoolV2.s.sol";
import {DeployBridgeGateGen2} from "../../script/DeployBridgeGateGen2.s.sol";
import {BridgeGen2Streaming} from "./BridgeGen2Streaming.sol";
import {IZkStream} from "./SlowModeReal.t.sol";
import {BridgeBatch} from "../BridgeBatch.sol";

interface IStreamConsts {
    function SHAPE_HASH() external view returns (bytes32);
    function PLAN_HASH() external view returns (bytes32);
}

/// The bridge's REAL Ziren proof through the second generation. The batch guest (contracts/ziren/pool-s/batch) has a real zk shrink
/// proof of a batch of two: the relay guest's and the mint guest's real Ziren proofs of the two pinned smoke statements, in that order
/// (test/fixtures/bridge-gen2/batch; guests.json holds the three program keys). It is streamed into the batch guest's own stream (the
/// vendored zk-stages contracts: S0 holds the batch guest's digest, the generated stream carries its SHAPE_HASH), and a gate at
/// 0x5e..5e over a BridgeDualVerifier takes the REAL BLS proofs of the same two statements, each with its branch in the batch.
/// Everything on the verifier side is real here. What is never real: the header relay (`ChainRelay`) and the pool (`MintPool`) the
/// gate is wired to, and every witness is the synthetic smoke scenario, not Bitcoin data. While the fixtures are not in the checkout
/// (`guests.json` has no "batch" entry) every test is skipped.
/// Run it after a full build, or with `--match-path "test/slow/{BridgeGen2RealGuests.t,ZkVendorBuild,BridgeGen2Build}.sol"`: the stages
/// and the generated stream are deployed from artifacts (vm.getCode), which the two build-only files compile.
contract BridgeGen2RealGuestsTest is BridgeGen2Streaming {
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes constant FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    string constant DIR = "test/fixtures/bridge-gen2";
    string constant CALLS = "test/fixtures/bridge-gen2/batch/calls";
    bytes32 constant SALT = keccak256("BridgeGen2RealGuests");

    BridgeGen2Land h;
    string ref; // the shared stages' reference fixture: the pool's own (DeployPoolV2.zkFixture), so a re-pin of the pool moves it too
    string g; // guests.json
    ZkStack.Zk batchZ;
    bytes32 relayZiren; // the relay guest's Ziren program key, as the batch guest binds it into a leaf
    bytes32 mintZiren;
    bytes32[] leaves; // the batch that was proved: the relay smoke statement, then the mint smoke statement

    function setUp() public {
        _loadSmoke();
        string memory gf = string.concat(DIR, "/guests.json");
        if (!vm.exists(gf)) vm.skip(true); // no real proof is in this checkout
        g = vm.readFile(gf);
        if (!vm.keyExistsJson(g, ".batch")) vm.skip(true);
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_CODE);
        h = new BridgeGen2Land();
        ref = new DeployPoolV2().zkFixture();
        batchZ = h.landBatch(ref, SALT, g);
        relayZiren = h.zirenKey(g, ".relay");
        mintZiren = h.zirenKey(g, ".mint");
        leaves = BridgeBatch.two(BridgeBatch.leaf(relayZiren, rPv), BridgeBatch.leaf(mintZiren, mPv));
    }

    /// The POOL guest's `zkm_vk_digest`, read from the fixture its own stream was generated from.
    function _poolDigest() internal view returns (uint256[8] memory d) {
        uint256[] memory v = vm.parseJsonUintArray(vm.readFile(string.concat(ref, "/fixture.json")), ".zkm_vk_digest");
        require(v.length == 8, "pool zkm_vk_digest");
        for (uint256 i; i < 8; ++i) d[i] = v[i];
    }

    /// sha256 of what guest `key`'s real Ziren proof committed (guests.json's `public_values_sha256`, hex with no prefix).
    function _committed(string memory key) internal view returns (bytes32) {
        return vm.parseBytes32(string.concat("0x", vm.parseJsonString(g, string.concat(key, ".public_values_sha256"))));
    }

    function _dualOver(address entry) internal returns (BridgeDualVerifier) {
        return new BridgeDualVerifier(
            IGateProofVerifier(address(bls)),
            address(bls).codehash,
            relayKey,
            relayZiren,
            mintKey,
            mintZiren,
            IZirenProofVerifier(entry),
            entry.codehash,
            rPv,
            rProof
        );
    }

    /// A statement's place in the proved batch, then its BLS proof: what the gate is handed.
    function _with(uint256 place, bytes memory blsProof) internal view returns (bytes memory) {
        return bytes.concat(BridgeBatch.branch(leaves, place), blsProof);
    }

    // ───────── the fixtures are of the pinned statements ─────────

    /// The three files agree: the statements the two guests' Ziren proofs commit are the pinned smoke statements the BLS proofs are
    /// of, the three program keys differ, and what the batch guest committed is the id the CONTRACT's formula gives for those two
    /// statements under those two keys. A re-pin of one side without the other fails here.
    function test_theBatchThatWasProvedIsThePinnedSmokeStatementsUnderTheContractsFormula() public {
        assertEq(sha256(rPv), _committed(".relay"), "the relay guest's Ziren statement is not the pinned one");
        assertEq(sha256(mPv), _committed(".mint"), "the mint guest's Ziren statement is not the pinned one");
        assertTrue(relayZiren != mintZiren && relayZiren != h.zirenKey(g, ".batch") && mintZiren != h.zirenKey(g, ".batch"));
        BridgeDualVerifier dual = _dualOver(batchZ.stream);
        bytes32 id = dual.batchId(2, BridgeBatch.root(leaves));
        assertEq(id, BridgeBatch.id(leaves));
        assertEq(dual.leafOf(relayZiren, sha256(rPv)), leaves[0]);
        assertEq(dual.leafOf(mintZiren, sha256(mPv)), leaves[1]);
        assertEq(sha256(abi.encodePacked(id)), _committed(".batch"), "the batch guest committed another id");
        assertEq(BridgeBatch.settled(leaves), sha256(abi.encodePacked(id)));
    }

    // ───────── what is shared and what is the guest's ─────────

    /// The shrink verifier is one fixed program: the POOL's guest (landed here by the same harness, with the pool's own vendored stream)
    /// and the batch guest differ in S0's digest and in the generated stream, and in nothing else.
    function test_theBatchGuestSharesAllButS0AndTheStreamWithThePoolsGuest() public {
        ZkStack.Zk memory poolZ = h.landGuest(ref, SALT, _poolDigest(), "ZkShrinkStream.sol", "ZkShrinkStream");
        for (uint256 i = 1; i < 6; ++i) {
            assertEq(poolZ.stages[i], batchZ.stages[i], "S1..S5 are the pool's, at the same addresses");
        }
        for (uint256 i; i < 4; ++i) {
            assertEq(poolZ.segs[i], batchZ.segs[i], "the WHIR segments are the pool's");
        }
        assertTrue(poolZ.stages[0] != batchZ.stages[0], "S0 holds the guest's digest");
        assertTrue(poolZ.stream != batchZ.stream);
        assertTrue(poolZ.stream.codehash != batchZ.stream.codehash);
        assertTrue(IStreamConsts(poolZ.stream).SHAPE_HASH() != IStreamConsts(batchZ.stream).SHAPE_HASH(), "SHAPE_HASH binds S0's shape");
        assertEq(IStreamConsts(poolZ.stream).PLAN_HASH(), IStreamConsts(batchZ.stream).PLAN_HASH(), "the plan is the fixed shrink verifier's");
        assertEq(IZkStream(poolZ.stream).STEPS(), IZkStream(batchZ.stream).STEPS());
        console.log(string.concat("pool stream ", vm.toString(poolZ.stream), " codehash ", vm.toString(poolZ.stream.codehash)));
        console.log(string.concat("batch stream ", vm.toString(batchZ.stream), " codehash ", vm.toString(batchZ.stream.codehash)));
    }

    /// A stream is bound to its guest: the pool guest's real proof (the n = 2 proof, its own stream accepts it) is refused by the
    /// batch guest's stream, and the batch guest's real proof by the pool's stream. Nothing is recorded by the refused runs.
    function test_theBatchStreamRefusesThePoolsRealProofAndTheOtherWayRound() public {
        ZkStack.Zk memory poolZ = h.landGuest(ref, SALT, _poolDigest(), "ZkShrinkStream.sol", "ZkShrinkStream");
        (bool ok,) = _tryStreamAll(batchZ.stream, string.concat(ref, "/stream/calls"));
        assertFalse(ok, "the batch stream took the pool guest's proof");
        (ok,) = _tryStreamAll(poolZ.stream, CALLS);
        assertFalse(ok, "the pool's stream took the batch guest's proof");
        assertFalse(IZkStream(batchZ.stream).verified(BridgeBatch.settled(leaves)));
        assertFalse(IZkStream(poolZ.stream).verified(BridgeBatch.settled(leaves)));
    }

    // ───────── the real batch proof settles the batch, and only that ─────────

    function test_theRealBatchProofSettlesTheBatchAndOnlyThat() public {
        IZkStream bs = IZkStream(batchZ.stream);
        bytes32 settled = BridgeBatch.settled(leaves);
        assertFalse(bs.verified(settled));
        Sent memory a = _streamAll(batchZ.stream, CALLS);
        assertTrue(bs.verified(settled), "the real batch proof settled the batch of the two pinned smoke statements");
        // a guest's statement is not itself what is settled, nor is either statement alone, nor the two the other way round
        assertFalse(bs.verified(sha256(rPv)));
        assertFalse(bs.verified(sha256(mPv)));
        assertFalse(bs.verified(BridgeBatch.settledAlone(relayZiren, rPv)));
        assertFalse(bs.verified(BridgeBatch.settledAlone(mintZiren, mPv)));
        assertFalse(bs.verified(BridgeBatch.settled(BridgeBatch.two(leaves[1], leaves[0]))));
        assertLe(a.maxBilled, CAP); // Foundry's count, see BridgeGen2Streaming._send; a client's is geth-gas.py's or pin-streams.sh's
        console.log(string.concat("batch publication: txs ", vm.toString(a.txs), ", billed ", vm.toString(a.billed), ", calldata ", vm.toString(a.calldataBytes), " B, biggest tx ", vm.toString(a.maxBilled)));
    }

    /// The keeper's script (script/PublishStream.s.sol) reads the same calls file, names the digest the stream will settle, and
    /// its calls settle it; a stream of another shape, or with code missing, stops it before the first call.
    function test_thePublishScriptSettlesTheRealBatch() public {
        PublishStream p = new PublishStream();
        IZkStream bs = IZkStream(batchZ.stream);
        (bytes memory beginData, bytes[] memory chunks) = p.read(CALLS);
        bytes32 settled = BridgeBatch.settled(leaves);
        assertEq(p.digestOf(beginData), settled, "the digest the begin call names is the batch's");
        assertEq(chunks.length, bs.STEPS());
        vm.expectRevert(bytes("no code at STREAM"));
        p.publish(address(0xdead), beginData, chunks);
        bytes[] memory short = new bytes[](chunks.length - 1);
        vm.expectRevert(bytes("the stream takes another number of steps than the file holds"));
        p.publish(batchZ.stream, beginData, short);
        assertFalse(bs.verified(settled));
        p.publish(batchZ.stream, beginData, chunks);
        assertTrue(bs.verified(settled), "the script's calls settled the batch");
    }

    /// The real stream is accepted as the hash leg's entry (ZirenBlockVerifier's code scan), and the leg reads its verdict: nothing
    /// before the run; after it, each statement at its own place under its own guest's key, and nothing else.
    function test_theHashLegReadsTheRealStreamsVerdict() public {
        BridgeDualVerifier dual = _dualOver(batchZ.stream);
        assertEq(dual.HASH_LEG().SHRINK_CODEHASH(), batchZ.stream.codehash);
        assertEq(address(dual.HASH_LEG().SHRINK()), batchZ.stream);
        bytes memory r0 = BridgeBatch.branch(leaves, 0);
        bytes memory m1 = BridgeBatch.branch(leaves, 1);
        assertFalse(dual.hashLegSettled(relayKey, rPv, r0), "nothing before the stream");
        assertFalse(dual.hashLegSettled(mintKey, mPv, m1));
        _streamAll(batchZ.stream, CALLS);
        uint256 gas0 = gasleft();
        bool settled = dual.hashLegSettled(relayKey, rPv, r0);
        console.log("hash leg against the real stream (hashLegSettled, cold), gas:", gas0 - gasleft());
        assertTrue(settled, "the relay statement, first in the batch");
        assertTrue(dual.hashLegSettled(mintKey, mPv, m1), "the mint statement, second in the batch");
        // the place, the guest and the statement are all bound
        assertFalse(dual.hashLegSettled(relayKey, rPv, m1), "the relay statement at the mint's place");
        assertFalse(dual.hashLegSettled(mintKey, mPv, r0));
        assertFalse(dual.hashLegSettled(mintKey, rPv, r0), "the relay statement as if the mint guest had committed it");
        assertFalse(dual.hashLegSettled(relayKey, mPv, m1));
        bytes memory other = bytes.concat(rPv);
        other[0] ^= 0x01;
        assertFalse(dual.hashLegSettled(relayKey, other, r0), "another statement");
        assertFalse(dual.hashLegSettled(relayKey, rPv, abi.encodePacked(BridgeBatch.ALONE)), "the statement as a batch of one");
    }

    // ───────── through the gate ─────────

    /// EVERYTHING real on the verifier side: the stream carries the batch guest's real Ziren proof over the two guests' real Ziren
    /// proofs, and both BLS proofs are the real ones.
    function test_theGateTakesTheRealRelayThenTheRealMintWithBothLegsReal() public {
        BridgeDualVerifier dual = _dualOver(batchZ.stream);
        MintPool pool = new MintPool();
        BridgeGate gate = _gate(address(pool), IGateProofVerifier(address(dual)));
        BridgeGate.ReflectionPV memory r = abi.decode(rPv, (BridgeGate.ReflectionPV));
        bytes memory rproof = _with(0, rProof);
        bytes memory mproof = _with(1, mProof);

        // nothing published: the BLS proof is real and valid and the gate refuses on the hash leg
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, rproof);

        _streamAll(batchZ.stream, CALLS);
        // the BLS proof without its place in the batch is refused on the hash leg, published batch or not
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, rProof);

        bytes memory rpv = rPv;
        uint256 gas0 = gasleft();
        gate.attestReflection(rpv, rproof);
        console.log("attestReflection gas (real BLS + real Ziren batch stream):", gas0 - gasleft());
        assertEq(gate.lastReflectionBlockHash(), B102);
        assertEq(gate.knownReflectionDigest(), r.newDigest);

        _escrow(GATE);
        // the mint statement with the relay's place is refused on the hash leg, and a refusal moves nothing
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(mPv)));
        gate.bridgeMint(mPv, _with(0, mProof), _memos());
        assertEq(pool.count(), 0);

        bytes memory mpv = mPv;
        bytes[] memory memos = _memos();
        gas0 = gasleft();
        gate.bridgeMint(mpv, mproof, memos);
        console.log("bridgeMint gas (real BLS + real Ziren batch stream, two mints, mock pool):", gas0 - gasleft());
        assertEq(pool.count(), 2);
        assertEq(pool.at(0).units, 900);
        assertEq(pool.at(1).units, 1950);
        assertEq(gate.escrowUnits(ASSET), 0);

        // replay: the publication still stands and the gate's own guards stop a second use
        assertTrue(dual.hashLegSettled(relayKey, rPv, BridgeBatch.branch(leaves, 0)));
        vm.expectRevert(BridgeGate.StaleReflectionDigest.selector);
        gate.attestReflection(rPv, rproof);
        vm.expectRevert(BridgeGate.AlreadyMinted.selector);
        gate.bridgeMint(mPv, mproof, _memos());
    }

    /// A real Ziren proof does not stand in for the BLS leg: with the real hash leg settled, a wrong BLS proof still stops the gate.
    function test_aRealZirenProofDoesNotStandInForTheBlsLeg() public {
        BridgeDualVerifier dual = _dualOver(batchZ.stream);
        BridgeGate gate = _gate(address(new MintPool()), IGateProofVerifier(address(dual)));
        _streamAll(batchZ.stream, CALLS);
        bytes memory p = _with(0, rProof);
        p[p.length - 412] ^= 0x01; // a byte of the BLS proof (its last 512 bytes), not of the branch
        vm.expectRevert();
        gate.attestReflection{gas: 5_000_000}(rPv, p);
        assertEq(gate.lastReflectionBlockHash(), ANCHOR, "a refused attempt moved nothing");
    }

    /// The real BLS leg, once stopped for good, leaves the real hash leg standing alone: the statement with its branch and no BLS
    /// proof is taken, and without the published batch it is not.
    function test_withTheBlsLegOffTheRealHashLegStandsAlone() public {
        BridgeDualVerifier dual = _dualOver(batchZ.stream);
        BridgeGate gate = _gate(address(new MintPool()), IGateProofVerifier(address(dual)));
        vm.etch(address(bls), hex"5f5ffd");
        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.blsOff());
        bytes memory alone = BridgeBatch.branch(leaves, 0);
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        gate.attestReflection(rPv, alone);
        _streamAll(batchZ.stream, CALLS);
        gate.attestReflection(rPv, alone);
        assertEq(gate.lastReflectionBlockHash(), B102);
    }

    /// The four pins in the shipped deploy script are what the landing code makes under the pool's own salt and fixture (the
    /// landing tools/bridge-gen2/pin-streams.sh runs on a local anvil), recomputed here with no chain but this test's, and the two
    /// guests' keys are guests.json's. Skipped while the pins are unset (the deploy script refuses to run then).
    function test_theShippedPinsAreWhatTheLandingGives() public {
        DeployBridgeGateGen2 gen2 = new DeployBridgeGateGen2();
        if (gen2.batchStreamPin() == address(0)) vm.skip(true);
        DeployPoolV2 pool = new DeployPoolV2();
        BridgeGen2Land l = new BridgeGen2Land();
        ZkStack.Zk memory b = l.landBatch(pool.zkFixture(), pool.zkSalt(), g);
        assertEq(b.stream, gen2.batchStreamPin(), "batch stream address");
        assertEq(b.stream.codehash, gen2.batchStreamCodehashPin(), "batch stream code hash");
        assertEq(gen2.relayZirenKeyPin(), relayZiren, "the relay guest's Ziren key");
        assertEq(gen2.mintZirenKeyPin(), mintZiren, "the mint guest's Ziren key");
    }
}
