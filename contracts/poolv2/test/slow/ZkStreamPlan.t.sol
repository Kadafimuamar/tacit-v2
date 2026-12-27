// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, Vm, console} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ZkStack} from "../../script/ZkStack.sol";
import {BridgeGen2Land} from "../../script/BridgeGen2Land.sol";
import {DeployPoolV2} from "../../script/DeployPoolV2.s.sol";
import {PublishStream} from "../../script/PublishStream.s.sol";
import {IZkStream} from "./SlowModeReal.t.sol";

interface IPlanned {
    function PLAN_HASH() external view returns (bytes32);
    function planHash() external view returns (bytes32);
}

/// The transaction plan of the two generated streams, on their two real proofs: the pool's ZkShrinkStream with the pinned batch
/// proof (DeployPoolV2.zkFixture) and the bridge's ZkShrinkStreamBatch with the batch guest's proof (test/fixtures/bridge-gen2).
/// Both are landed here by script/BridgeGen2Land.sol's `landGuest` under one salt, so S1..S5 are one set of contracts.
///
/// The plan: every stage segment is a transaction of its own (zkstream.py --one-segment-per-tx), ten in all. The tests hold each
/// transaction to one stage call, to the planner's calldata and carried-state bounds and to the transaction gas cap, and show
/// what the stream refuses: a chunk of the other proof (in its own transaction, or at the next for the one segment that only
/// hands on a claim), a state or an index that is not the recorded one, a chunk of another length or with a field unit out of
/// range, and a constructor over stages of another shape.
/// Run it after a full build: the stages and streams are deployed from artifacts (vm.getCode).
contract ZkStreamPlanTest is Test {
    // ZkStreamBase's errors
    error BadStep();
    error BadChunk();
    error BadField();
    error BadState();
    error BadShape();

    uint256 constant CAP = 16_777_216;
    /// zkstream.py's CALLDATA_CAP and STATE_BOUND: what the planner allows a transaction's calldata and a carried state.
    uint256 constant CALLDATA_CAP = 131_072 - 256;
    uint256 constant STATE_BOUND = 24_576;
    uint256 constant P = 0x7f000001;
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes constant FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    string constant BATCH_CALLS = "test/fixtures/bridge-gen2/batch/calls";
    bytes32 constant SALT = keccak256("ZkStreamPlan");

    PublishStream reader;
    ZkStack.Zk batchZ;
    ZkStack.Zk poolZ;
    string poolCalls;

    struct Sum {
        uint256 txs;
        uint256 billed;
        uint256 largest;
        uint256 largestCalldata;
        uint256 largestState;
    }

    function setUp() public {
        string memory gf = "test/fixtures/bridge-gen2/guests.json";
        if (!vm.exists(gf)) vm.skip(true); // no real proof is in this checkout
        string memory g = vm.readFile(gf);
        if (!vm.keyExistsJson(g, ".batch")) vm.skip(true);
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_CODE);
        BridgeGen2Land h = new BridgeGen2Land();
        string memory ref = new DeployPoolV2().zkFixture();
        poolCalls = string.concat(ref, "/stream/calls");
        batchZ = h.landBatch(ref, SALT, g);
        uint256[] memory v = vm.parseJsonUintArray(vm.readFile(string.concat(ref, "/fixture.json")), ".zkm_vk_digest");
        require(v.length == 8, "pool zkm_vk_digest");
        uint256[8] memory d;
        for (uint256 i; i < 8; ++i) d[i] = v[i];
        poolZ = h.landGuest(ref, SALT, d, "ZkShrinkStream.sol", "ZkShrinkStream");
        reader = new PublishStream();
    }

    // ───────── helpers ─────────

    function _step(uint256 k, bytes memory state, bytes memory chunk) internal pure returns (bytes memory) {
        return abi.encodeCall(IZkStream.step, (k, state, chunk));
    }

    /// Transaction `i` of a run: begin for i = 0, else step i - 1 with the state the transaction before returned.
    function _txData(bytes memory beginData, bytes[] memory chunks, uint256 i, bytes memory state) internal pure returns (bytes memory) {
        return i == 0 ? beginData : _step(i - 1, state, chunks[i - 1]);
    }

    /// One transaction that must succeed: the state it returns.
    function _run(address stream, bytes memory data) internal returns (bytes memory next) {
        (bool ok, bytes memory out) = stream.call{gas: CAP}(data);
        if (!ok) {
            assembly {
                revert(add(out, 32), mload(out))
            }
        }
        next = abi.decode(out, (bytes));
    }

    /// One transaction that must fail with the stream's error `sel`.
    function _refused(address stream, bytes memory data, bytes4 sel, string memory what) internal {
        (bool ok, bytes memory out) = stream.call{gas: CAP}(data);
        assertFalse(ok, what);
        assertEq(bytes32(bytes4(out)), bytes32(sel), what);
    }

    /// One transaction that must fail, whatever a stage's reason.
    function _refusedByAStage(address stream, bytes memory data, string memory what) internal {
        (bool ok,) = stream.call{gas: CAP}(data);
        assertFalse(ok, what);
    }

    function _billed(bytes memory data, uint256 exec) internal pure returns (uint256) {
        uint256 zeros;
        for (uint256 i; i < data.length; i++) if (data[i] == 0) zeros++;
        uint256 standard = 21_000 + 4 * zeros + 16 * (data.length - zeros);
        uint256 floor = 21_000 + 10 * (zeros + 4 * (data.length - zeros));
        return standard + exec > floor ? standard + exec : floor;
    }

    function _copy(bytes memory b) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
    }

    /// The chunk of a begin call: `begin(bytes chunk, bytes32 digest)`.
    function _beginChunk(bytes memory beginData) internal pure returns (bytes memory chunk) {
        bytes memory args = new bytes(beginData.length - 4);
        for (uint256 i; i < args.length; i++) args[i] = beginData[i + 4];
        (chunk,) = abi.decode(args, (bytes, bytes32));
    }

    // ───────── the plan ─────────

    /// Runs transaction `data` and returns which stage segment the stream ran in it: the count of its calls to a stage, and the
    /// slot and segment of the last one.
    function _stageCallsOf(address stream, address[6] memory stages, bytes memory data)
        internal
        returns (bytes memory next, uint256 count, uint256 slot, uint256 seg)
    {
        vm.startStateDiffRecording();
        next = _run(stream, data);
        Vm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].accessor != stream || acc[i].kind != VmSafe.AccountAccessKind.StaticCall) continue;
            for (uint256 s; s < 6; ++s) {
                if (acc[i].account != stages[s]) continue;
                bytes memory cd = acc[i].data; // run(bytes32 digest, uint256 segment, bytes ctx, bytes data)
                uint256 w;
                assembly ("memory-safe") {
                    w := mload(add(cd, 68))
                }
                (count, slot, seg) = (count + 1, s, w);
            }
        }
    }

    function _oneSegmentATransaction(ZkStack.Zk memory z, string memory file) internal {
        (bytes memory beginData, bytes[] memory chunks) = reader.read(file);
        assertEq(chunks.length, IZkStream(z.stream).STEPS(), "the calls file holds the stream's steps");
        // S0 prologue, S1 gkr, S2 zerocheck in two segments, S3 reduction, S4 jagged_eval, S5 whir in four
        uint8[10] memory slots = [0, 1, 2, 2, 3, 4, 5, 5, 5, 5];
        uint8[10] memory segs = [0, 0, 0, 1, 0, 0, 0, 1, 2, 3];
        assertEq(chunks.length + 1, slots.length, "one transaction a stage segment");
        bytes memory state;
        for (uint256 i; i <= chunks.length; ++i) {
            (bytes memory next, uint256 count, uint256 slot, uint256 seg) =
                _stageCallsOf(z.stream, z.stages, _txData(beginData, chunks, i, state));
            assertEq(count, 1, "a transaction runs exactly one stage segment");
            assertEq(slot, slots[i], "the stage of this transaction");
            assertEq(seg, segs[i], "the segment of this transaction");
            state = next;
        }
        assertTrue(IZkStream(z.stream).verified(reader.digestOf(beginData)));
    }

    /// Each of the ten transactions runs one stage segment, in verification order, for both streams; the two streams have one
    /// plan, and the plan each holds is the one its PLAN_HASH names.
    function test_everyStageSegmentIsATransactionOfItsOwn() public {
        assertEq(IPlanned(poolZ.stream).planHash(), IPlanned(poolZ.stream).PLAN_HASH());
        assertEq(IPlanned(batchZ.stream).planHash(), IPlanned(batchZ.stream).PLAN_HASH());
        assertEq(IPlanned(poolZ.stream).PLAN_HASH(), IPlanned(batchZ.stream).PLAN_HASH(), "one plan for both streams");
        _oneSegmentATransaction(poolZ, poolCalls);
        _oneSegmentATransaction(batchZ, BATCH_CALLS);
    }

    // ───────── both real proofs settle, inside the bounds ─────────

    /// One transaction of a run, held to the bounds: `state` is the carried state inside `data` (empty for begin).
    function _bounded(address stream, bytes memory data, bytes memory state, string memory label, Sum memory t)
        internal
        returns (bytes memory next)
    {
        assertLe(state.length, STATE_BOUND, "a carried state over the planner's bound");
        assertLe(data.length, CALLDATA_CAP, "a transaction's calldata over the planner's bound");
        if (state.length > t.largestState) t.largestState = state.length;
        if (data.length > t.largestCalldata) t.largestCalldata = data.length;
        uint256 g = gasleft();
        next = _run(stream, data);
        uint256 billed = _billed(data, g - gasleft());
        // Foundry's count of a transaction is above a client's (BridgeGen2Streaming._send); a client's is pin-streams.sh's
        assertLe(billed, CAP, "over the transaction gas cap by Foundry's count");
        console.log(
            string.concat(
                label, ": calldata ", vm.toString(data.length), " B, carried state ", vm.toString(state.length), " B, billed ",
                vm.toString(billed)
            )
        );
        t.txs++;
        t.billed += billed;
        if (billed > t.largest) t.largest = billed;
    }

    function _settles(address stream, string memory file, string memory name) internal returns (Sum memory t) {
        (bytes memory beginData, bytes[] memory chunks) = reader.read(file);
        bytes32 digest = reader.digestOf(beginData);
        assertFalse(IZkStream(stream).verified(digest));
        bytes memory state;
        for (uint256 i; i <= chunks.length; ++i) {
            string memory label = string.concat(name, " tx ", vm.toString(i));
            state = _bounded(stream, _txData(beginData, chunks, i, state), state, label, t);
        }
        assertEq(state.length, 0, "the last transaction returns no state");
        assertTrue(IZkStream(stream).verified(digest), "the real proof settled");
        console.log(
            string.concat(
                name, ": ", vm.toString(t.txs), " transactions, billed ", vm.toString(t.billed), ", largest ", vm.toString(t.largest),
                ", largest calldata ", vm.toString(t.largestCalldata), " B, largest carried state ", vm.toString(t.largestState), " B"
            )
        );
    }

    /// The pool's real proof and the bridge's real proof each settle in their own stream, every transaction within the planner's
    /// calldata bound (131,072 - 256 bytes) and carried-state bound (24,576 bytes) and under the transaction gas cap.
    function test_bothRealProofsSettleWithEveryTransactionInsideTheBounds() public {
        Sum memory p = _settles(poolZ.stream, poolCalls, "pool");
        Sum memory b = _settles(batchZ.stream, BATCH_CALLS, "batch");
        assertEq(p.txs, b.txs);
    }

    // ───────── what the stream refuses ─────────

    /// Every way on from `state` at step `k` with either proof's chunks stops before the last step ends. Returns how many
    /// transactions the longest of them was taken for (0: both chunks are refused at step `k`).
    function _dies(address stream, uint256 k, bytes memory state, bytes[] memory a, bytes[] memory b) internal returns (uint256) {
        uint256 x = _diesWith(stream, k, state, a[k], a, b);
        uint256 y = _diesWith(stream, k, state, b[k], a, b);
        return x > y ? x : y;
    }

    function _diesWith(address stream, uint256 k, bytes memory state, bytes memory chunk, bytes[] memory a, bytes[] memory b)
        internal
        returns (uint256)
    {
        (bool ok, bytes memory out) = stream.call{gas: CAP}(_step(k, state, chunk));
        if (!ok) return 0;
        assertLt(k + 1, a.length, "a run mixed of two proofs reached its end");
        return 1 + _dies(stream, k + 1, abi.decode(out, (bytes)), a, b);
    }

    /// `stream`'s honest run of `own`, with the other proof's bytes (`foreign`) tried first at every transaction: its begin call as
    /// it is, its begin chunk under this run's digest, and at every step its chunk with this run's honest state. Returns a bit
    /// per step whose stage took the other proof's chunk; the run such a chunk starts must be refused at the next transaction,
    /// whichever proof's chunk it goes on with.
    function _refusesTheOtherProof(address stream, string memory own, string memory foreign) internal returns (uint256 taken) {
        (bytes memory beginData, bytes[] memory chunks) = reader.read(own);
        (bytes memory fBegin, bytes[] memory fChunks) = reader.read(foreign);
        assertEq(chunks.length, fChunks.length);
        bytes32 digest = reader.digestOf(beginData);
        _refusedByAStage(stream, fBegin, "the other proof's begin call");
        _refusedByAStage(stream, abi.encodeCall(IZkStream.begin, (_beginChunk(fBegin), digest)), "the other proof's begin chunk");
        bytes memory state = _run(stream, beginData);
        for (uint256 k; k < chunks.length; ++k) {
            assertEq(fChunks[k].length, chunks[k].length, "the two proofs have one packet layout");
            (bool ok, bytes memory out) = stream.call{gas: CAP}(_step(k, state, fChunks[k]));
            if (ok) {
                assertLt(k + 1, chunks.length, "the other proof's last chunk was taken");
                taken |= 1 << k;
                assertEq(_dies(stream, k + 1, abi.decode(out, (bytes)), chunks, fChunks), 0, "the run a taken chunk starts goes on");
            }
            state = _run(stream, _step(k, state, chunks[k]));
        }
        assertTrue(IZkStream(stream).verified(digest), "the honest run settled after every attempt");
        assertFalse(IZkStream(stream).verified(reader.digestOf(fBegin)), "the other proof's digest is not settled");
    }

    /// A chunk of the other stream's proof, in both directions: refused in its own transaction everywhere but at step 2, whose
    /// stage segment (zerocheck/1, the opened values) checks them only for the fixed heights and zero sums and hands on a claim;
    /// the run those bytes start is refused at the next transaction, with either proof's chunk. Nothing but the honest run
    /// settles, and each attempt leaves the honest run where it was.
    function test_aChunkOfTheOtherProofNeverSettles() public {
        assertEq(_refusesTheOtherProof(batchZ.stream, BATCH_CALLS, poolCalls), 1 << 2, "the batch stream");
        assertEq(_refusesTheOtherProof(poolZ.stream, poolCalls, BATCH_CALLS), 1 << 2, "the pool's stream");
    }

    /// Everything wrong that can be sent at step `k` while the honest state is `state` (the state before it was `prev`).
    function _wrongAtStep(address stream, bytes[] memory chunks, uint256 k, bytes memory state, bytes memory prev) internal {
        uint256 n = chunks.length;
        // a state that is not the recorded one
        bytes memory bad = _copy(state);
        bad[bad.length - 1] ^= 0x01;
        _refused(stream, _step(k, bad, chunks[k]), BadState.selector, "a changed state");
        bad = _copy(state);
        bad[0] ^= 0x01;
        _refused(stream, _step(k, bad, chunks[k]), BadState.selector, "a changed digest");
        if (k > 0) _refused(stream, _step(k, prev, chunks[k]), BadState.selector, "the state of the step before");
        // an index that is not the state's
        if (k + 1 < n) _refused(stream, _step(k + 1, state, chunks[k + 1]), BadState.selector, "a step skipped");
        if (k > 0) _refused(stream, _step(k - 1, state, chunks[k - 1]), BadState.selector, "the step before, with a later state");
        _refused(stream, _step(n, state, chunks[k]), BadStep.selector, "an index past the last step");
        _refused(stream, _step(k, new bytes(31), chunks[k]), BadStep.selector, "a state shorter than a digest");
        // a chunk that is not this step's
        bytes memory short = new bytes(chunks[k].length - 1);
        for (uint256 i; i < short.length; i++) short[i] = chunks[k][i];
        _refused(stream, _step(k, state, short), BadChunk.selector, "a chunk one byte short");
        uint256 other = k + 1 < n ? k + 1 : k - 1;
        assertTrue(chunks[other].length != chunks[k].length);
        _refused(stream, _step(k, state, chunks[other]), BadChunk.selector, "another step's chunk");
        // a field unit at the prime (every chunk of this plan starts with a field unit)
        bad = _copy(chunks[k]);
        (bad[0], bad[1], bad[2], bad[3]) = (bytes1(uint8(P >> 24)), bytes1(uint8(P >> 16)), bytes1(uint8(P >> 8)), bytes1(uint8(P)));
        _refused(stream, _step(k, state, bad), BadField.selector, "a field unit at the prime");
    }

    /// A wrong state, a wrong index or a wrong chunk is refused at every step with the stream's own error, and the honest run
    /// still settles. A recorded state stays usable: a step sent again returns the same next state.
    function test_aWrongStateIndexOrChunkIsRefusedAtEveryStep() public {
        address stream = batchZ.stream;
        (bytes memory beginData, bytes[] memory chunks) = reader.read(BATCH_CALLS);
        bytes memory short = _beginChunk(beginData);
        assembly ("memory-safe") {
            mstore(short, sub(mload(short), 1))
        }
        _refused(stream, abi.encodeCall(IZkStream.begin, (short, reader.digestOf(beginData))), BadChunk.selector, "a begin chunk one byte short");
        uint256 n = chunks.length;
        // states[k] is what step k takes: states[0] is begin's answer, states[n] the last step's (empty)
        bytes[] memory states = new bytes[](n + 1);
        states[0] = _run(stream, beginData);
        for (uint256 k; k < n; ++k) {
            _wrongAtStep(stream, chunks, k, states[k], k == 0 ? bytes("") : states[k - 1]);
            states[k + 1] = _run(stream, _step(k, states[k], chunks[k]));
        }
        assertEq(states[n].length, 0);
        assertTrue(IZkStream(stream).verified(reader.digestOf(beginData)), "the honest run settled after every refusal");
        // records are set once and never cleared: every transaction sent again gives the state it gave
        assertEq(keccak256(_run(stream, beginData)), keccak256(states[0]), "begin again");
        for (uint256 k; k < n; ++k) {
            assertEq(keccak256(_run(stream, _step(k, states[k], chunks[k]))), keccak256(states[k + 1]), "a step again");
        }
    }

    // ───────── the constructor ─────────

    function _create(bytes memory code, address[6] memory stages) internal returns (address a, bytes memory why) {
        bytes memory init = bytes.concat(code, abi.encode(stages));
        assembly ("memory-safe") {
            a := create(0, add(init, 32), mload(init))
            if iszero(a) {
                why := mload(0x40)
                mstore(why, returndatasize())
                returndatacopy(add(why, 32), 0, returndatasize())
                mstore(0x40, add(add(why, 32), and(add(returndatasize(), 31), not(31))))
            }
        }
    }

    function _doesNotDeploy(bytes memory code, address[6] memory stages, string memory what) internal {
        (address a, bytes memory why) = _create(code, stages);
        assertEq(a, address(0), what);
        assertEq(bytes4(why), BadShape.selector, what);
    }

    /// A stream is built only over the stages its SHAPE_HASH names: the other guest's S0, two stages in each other's slot, or a
    /// stage in another stage's place stops the constructor with BadShape. Over its own stages each stream's code deploys, with
    /// the code hash of the landed one.
    function test_aStreamOverStagesOfAnotherShapeDoesNotDeploy() public {
        bytes memory batchCode = vm.getCode("out/ZkShrinkStreamBatch.sol/ZkShrinkStreamBatch.json");
        bytes memory poolCode = vm.getCode("out/ZkShrinkStream.sol/ZkShrinkStream.json");
        assertTrue(poolZ.stages[0] != batchZ.stages[0], "S0 is the guest's");
        _doesNotDeploy(batchCode, poolZ.stages, "the batch stream over the pool guest's S0");
        _doesNotDeploy(poolCode, batchZ.stages, "the pool's stream over the batch guest's S0");
        address[6] memory s = batchZ.stages;
        (s[3], s[4]) = (s[4], s[3]);
        _doesNotDeploy(batchCode, s, "S3 and S4 in each other's slot");
        s = batchZ.stages;
        s[5] = batchZ.segs[0];
        _doesNotDeploy(batchCode, s, "a WHIR segment in the router's place");
        s = batchZ.stages;
        s[1] = s[2];
        _doesNotDeploy(batchCode, s, "S2 in S1's place");
        (address b,) = _create(batchCode, batchZ.stages);
        assertEq(b.codehash, batchZ.stream.codehash, "the batch stream over its own stages");
        (address p,) = _create(poolCode, poolZ.stages);
        assertEq(p.codehash, poolZ.stream.codehash, "the pool's stream over its own stages");
    }
}
