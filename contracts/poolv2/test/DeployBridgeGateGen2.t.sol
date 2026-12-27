// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {BridgeGate, IGateProofVerifier} from "../src/BridgeGate.sol";
import {BridgeSP1Verifier} from "../src/BridgeSP1Verifier.sol";
import {BridgeDualVerifier} from "../src/BridgeDualVerifier.sol";
import {DeployBridgeGate} from "../script/DeployBridgeGate.s.sol";
import {DeployBridgeGateGen2} from "../script/DeployBridgeGateGen2.s.sol";
import {IZirenProofVerifier} from "../src/ZirenBlockVerifier.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {ChainRelay, ListsEth, ShippedPinsOnMainnet} from "./BridgeGateRealProofs.t.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier} from "./PoolV2Mocks.sol";
import {RecStream} from "./BridgeDualVerifier.t.sol";
import {BridgeBatch} from "./BridgeBatch.sol";

/// The first generation's script on mainnet's shipped pins (real BLS verifier, the two real smoke proofs), with the deployer fixed.
contract Gen1Oracle is ShippedPinsOnMainnet {
    constructor(address v, address p, address r, bytes32 a) ShippedPinsOnMainnet(v, p, r, a) {}
}

/// The second-generation script with this test's pins and landing: the batch stream is a `RecStream` fake, the two Ziren keys are
/// the test's, the deployer is fixed, and a landing runs the init code AT the predicted address (as StdCheats.deployCodeTo does)
/// instead of through CreateX, so the immutables, the chain binding and the constructor's storage are the ones a CreateX landing
/// would give. CreateX's own mechanics are not exercised here.
contract Gen2Harness is DeployBridgeGateGen2 {
    DeployBridgeGate public oracle;
    address public who;
    address public streamAt;
    bytes32 public streamHash;
    bytes32 public relayZ;
    bytes32 public mintZ;

    function setup(DeployBridgeGate o, address deployer, address stream, bytes32 rz, bytes32 mz) external {
        oracle = o;
        who = deployer;
        streamAt = stream;
        streamHash = stream.codehash;
        relayZ = rz;
        mintZ = mz;
    }

    function setStreamPins(address stream, bytes32 codehash) external {
        streamAt = stream;
        streamHash = codehash;
    }

    function setZirenKeyPins(bytes32 rz, bytes32 mz) external {
        relayZ = rz;
        mintZ = mz;
    }

    function gen1() public view override returns (DeployBridgeGate) {
        return oracle;
    }

    function deployerAndTag() public view override returns (address, string memory) {
        return (who, "v1");
    }

    function batchStreamPin() public view override returns (address) {
        return streamAt;
    }

    function batchStreamCodehashPin() public view override returns (bytes32) {
        return streamHash;
    }

    function relayZirenKeyPin() public view override returns (bytes32) {
        return relayZ;
    }

    function mintZirenKeyPin() public view override returns (bytes32) {
        return mintZ;
    }

    function _land(bytes32, bytes memory init, address predicted) internal override {
        vm.etch(predicted, init);
        (bool ok, bytes memory runtime) = predicted.call("");
        require(ok && runtime.length != 0, "the test landing failed");
        vm.etch(predicted, runtime);
    }

    // the script's internals the tests drive on their own
    function smokeVerifier(address verifier, Wiring2 memory w) external view {
        _smokeVerifier(verifier, w);
    }

    function checkVerifierWiring(address verifier, Wiring2 memory w) external view {
        _checkVerifierWiring(verifier, w);
    }
}

/// The second-generation deploy script's wiring, refusals, landing and rerun, over the real BLS verifier and the real smoke proofs and
/// a fake batch stream (RecStream: a recorded digest stands for a settled Ziren proof of the batch guest) with two made-up Ziren
/// keys. The smoke batch the stream holds is computed by `BridgeBatch`, the test's own copy of the batch rules, not by the script.
contract DeployBridgeGateGen2Test is Test {
    address constant CREATEX = 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;
    bytes32 constant ANCHOR = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
    bytes32 constant RELAY_Z = keccak256("the relay guest's Ziren program key");
    bytes32 constant MINT_Z = keccak256("the mint guest's Ziren program key");
    bytes32 constant BATCH_GUEST = keccak256("batch guest");
    string constant NOT_SETTLED =
        "the batch stream has not settled the smoke batch (stream the batch guest's Ziren proof of the two pinned statements first)";

    Gen2Harness script;
    DeployBridgeGate shipped;
    BridgeSP1Verifier bls;
    RecStream stream;
    ChainRelay relay;
    address pool;
    address deployer = makeAddr("deployer");
    bytes rPv;
    bytes mPv;
    /// the two smoke statements' branches in the smoke batch (relay first, mint second)
    bytes rBranch;
    bytes mBranch;

    function setUp() public {
        shipped = new DeployBridgeGate();
        rPv = shipped.relaySmokePublicValues();
        mPv = shipped.mintSmokePublicValues();
        if (rPv.length == 0 || mPv.length == 0) vm.skip(true);
        vm.chainId(1);
        vm.etch(CREATEX, hex"00"); // the script only requires that CreateX has code; the landing is the harness's
        bls = new BridgeSP1Verifier();
        relay = new ChainRelay(ANCHOR, 100);
        for (uint256 i; i < 30; ++i) {
            relay.push(keccak256(abi.encode("block", i)));
        }
        stream = new RecStream(BATCH_GUEST);
        bytes32[] memory both = _both();
        stream.record(BridgeBatch.settled(both));
        rBranch = BridgeBatch.branch(both, 0);
        mBranch = BridgeBatch.branch(both, 1);
        // a gate that is not on mocks is wired only to this build's pool: one that lists ETH
        ShieldedPoolV2.AssetConfig[] memory a = new ShieldedPoolV2.AssetConfig[](1);
        a[0] = ShieldedPoolV2.AssetConfig(0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34, address(0), 1e10);
        pool = address(new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), a));
        script = new Gen2Harness();
        script.setup(new Gen1Oracle(address(bls), pool, address(relay), ANCHOR), deployer, address(stream), RELAY_Z, MINT_Z);
    }

    /// The smoke batch as its publisher computes it: the relay smoke statement's leaf, then the mint's.
    function _both() internal view returns (bytes32[] memory) {
        return BridgeBatch.two(BridgeBatch.leaf(RELAY_Z, rPv), BridgeBatch.leaf(MINT_Z, mPv));
    }

    /// A stream of the pinned code (the same code hash as `stream`) that has settled nothing.
    function _freshStream() internal returns (RecStream fresh) {
        fresh = new RecStream(BATCH_GUEST);
        assertEq(address(fresh).codehash, address(stream).codehash, "the same code as the pinned stream");
    }

    // ───────── the full path ─────────

    function test_runLandsTheVerifierThenTheGateAndChecksBoth() public {
        (address gate, address verifier, DeployBridgeGateGen2.Wiring2 memory w) = script.run();
        assertEq(gate, script.predictGate(deployer, "v1"));
        assertEq(verifier, script.predictVerifier(deployer, "v1"));
        assertEq(w.verifier, verifier);
        assertEq(w.batchStream, address(stream));
        assertEq(w.batchStreamCodehash, address(stream).codehash);
        assertEq(w.relayZirenKey, RELAY_Z);
        assertEq(w.mintZirenKey, MINT_Z);
        BridgeGate g = BridgeGate(payable(gate));
        BridgeDualVerifier d = BridgeDualVerifier(verifier);
        assertEq(address(g.PROOF_VERIFIER()), verifier, "the gate's verifier is the dual verifier");
        assertEq(address(d.BLS()), address(bls));
        assertEq(d.RELAY_VKEY(), g.RELAY_VKEY());
        assertEq(d.MINT_VKEY(), g.MINT_VKEY());
        assertEq(d.RELAY_ZIREN_KEY(), RELAY_Z);
        assertEq(d.MINT_ZIREN_KEY(), MINT_Z);
        assertEq(address(d.HASH_LEG().SHRINK()), address(stream));
        assertEq(d.HASH_LEG().SHRINK_CODEHASH(), address(stream).codehash);
        assertEq(g.CHAIN_BINDING(), keccak256(abi.encodePacked(uint256(1), gate)));
        assertEq(g.lastReflectionBlockHash(), ANCHOR);
        assertTrue(gate != script.oracle().predictGate(deployer, "v1"), "not generation 1's gate address");
        // and the landed verifier really accepts the pinned real statements through both legs, each at its place in the smoke batch
        d.verifyProof(g.RELAY_VKEY(), rPv, bytes.concat(rBranch, shipped.relaySmokeProof()));
        d.verifyProof(g.MINT_VKEY(), mPv, bytes.concat(mBranch, shipped.mintSmokeProof()));
        // a BLS proof with no branch in front is no proof to this verifier
        (bytes32 rk, bytes memory bare) = (g.RELAY_VKEY(), shipped.relaySmokeProof());
        vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(rPv)));
        d.verifyProof(rk, rPv, bare);
    }

    /// The smoke batch the script asks the stream for is the one a publisher makes: its leaves, its id, the digest the stream
    /// holds for it and the two branches, by the script's helpers and by the test's own copy of the batch rules (`BridgeBatch`).
    function test_theScriptsSmokeBatchIsThePublishers() public view {
        bytes32[] memory both = _both();
        (bytes32 r, bytes32 m) = script.smokeLeaves(RELAY_Z, MINT_Z, rPv, mPv);
        assertEq(r, both[0], "the relay statement's leaf");
        assertEq(m, both[1], "the mint statement's leaf");
        assertEq(script.smokeBatchId(r, m), BridgeBatch.id(both), "the id of the batch of two");
        assertEq(sha256(abi.encodePacked(script.smokeBatchId(r, m))), BridgeBatch.settled(both), "what the stream holds for it");
        assertEq(script.smokeBranch(0, m), rBranch, "the relay statement's branch");
        assertEq(script.smokeBranch(1, r), mBranch, "the mint statement's branch");
        assertEq(rBranch.length, 4 + 32);
        assertTrue(script.smokeBatchId(r, m) != script.smokeBatchId(m, r), "the order of the two is part of the id");
    }

    /// A rerun finds what landed and holds it to the same checks, and lands nothing twice.
    function test_aRerunFindsWhatLandedAndChecksIt() public {
        (address gate, address verifier,) = script.run();
        bytes32 gh = gate.codehash;
        bytes32 vh = verifier.codehash;
        (address gate2, address verifier2,) = script.run();
        assertEq(gate2, gate);
        assertEq(verifier2, verifier);
        assertEq(gate.codehash, gh);
        assertEq(verifier.codehash, vh);
    }

    // ───────── pins ─────────

    function test_theShippedScriptRefusesWhileTheStreamIsUnpinned() public {
        UnpinnedGen2 s = new UnpinnedGen2();
        s.setup(script.oracle(), deployer);
        vm.expectRevert(bytes("no value is pinned in this script yet for the batch stream"));
        s.wiringFor(deployer, "v1");
    }

    /// Each of the four pins refuses on its own while it is zero, the other three set: the stream, its code hash, and (below) each
    /// guest's Ziren key.
    function test_aStreamPinOfZeroIsRefused() public {
        script.setStreamPins(address(0), address(stream).codehash);
        vm.expectRevert(bytes("no value is pinned in this script yet for the batch stream"));
        script.run();
        script.setStreamPins(address(stream), bytes32(0));
        vm.expectRevert(bytes("no value is pinned in this script yet for the batch stream's code hash"));
        script.run();
        script.setStreamPins(address(stream), address(stream).codehash); // the control
        script.run();
    }

    function test_aZirenKeyPinOfZeroIsRefused() public {
        script.setZirenKeyPins(bytes32(0), MINT_Z);
        vm.expectRevert(bytes("no value is pinned in this script yet for the relay guest's Ziren key"));
        script.run();
        script.setZirenKeyPins(RELAY_Z, bytes32(0));
        vm.expectRevert(bytes("no value is pinned in this script yet for the mint guest's Ziren key"));
        script.run();
        script.setZirenKeyPins(bytes32(0), bytes32(0));
        vm.expectRevert(bytes("no value is pinned in this script yet for the relay guest's Ziren key"));
        script.run();
        // a stream that has settled the smoke batch under a zero key changes nothing: the pin is refused before the stream is asked
        stream.record(BridgeBatch.settled(BridgeBatch.two(BridgeBatch.leaf(bytes32(0), rPv), BridgeBatch.leaf(MINT_Z, mPv))));
        script.setZirenKeyPins(bytes32(0), MINT_Z);
        vm.expectRevert(bytes("no value is pinned in this script yet for the relay guest's Ziren key"));
        script.run();
        script.setZirenKeyPins(RELAY_Z, MINT_Z); // the control
        script.run();
    }

    /// The shipped script's four pins (the batch stream, its code hash, the two guests' Ziren keys) are all unset (the script then
    /// refuses to run) or all set, the two keys different.
    function test_theShippedPinsAreAllSetOrAllUnset() public {
        DeployBridgeGateGen2 s = new DeployBridgeGateGen2();
        bool set = s.batchStreamPin() != address(0);
        assertEq(s.batchStreamCodehashPin() != bytes32(0), set, "code hash pin set like the address");
        assertEq(s.relayZirenKeyPin() != bytes32(0), set, "relay Ziren key pin set like the stream's");
        assertEq(s.mintZirenKeyPin() != bytes32(0), set, "mint Ziren key pin set like the stream's");
        if (set) assertTrue(s.relayZirenKeyPin() != s.mintZirenKeyPin(), "two guests, two Ziren keys");
    }

    function test_aStreamWithOtherCodeThanThePinIsRefused() public {
        script.setStreamPins(address(stream), keccak256("not the code"));
        vm.expectRevert(bytes("the batch stream's code is not the pinned code"));
        script.run();
        // a stream of other code that has settled the smoke batch, under the pinned stream's code hash
        RecStream other = new RecStream(keccak256("another program"));
        other.record(BridgeBatch.settled(_both()));
        script.setStreamPins(address(other), address(stream).codehash);
        vm.expectRevert(bytes("the batch stream's code is not the pinned code"));
        script.run();
    }

    function test_aStreamWithNoCodeIsRefused() public {
        script.setStreamPins(makeAddr("no stream"), keccak256("x"));
        vm.expectRevert(bytes("the batch stream has no code on this chain"));
        script.run();
    }

    /// One batch holds both guests' statements, and the Ziren key in a leaf is all that tells a relay statement from a mint: one key
    /// pinned for both guests is refused, whatever the stream has settled.
    function test_oneZirenKeyForBothGuestsIsRefused() public {
        // the stream has even settled the "smoke batch" such a pair of pins would ask for
        stream.record(BridgeBatch.settled(BridgeBatch.two(BridgeBatch.leaf(RELAY_Z, rPv), BridgeBatch.leaf(RELAY_Z, mPv))));
        stream.record(BridgeBatch.settled(BridgeBatch.two(BridgeBatch.leaf(MINT_Z, rPv), BridgeBatch.leaf(MINT_Z, mPv))));
        script.setZirenKeyPins(RELAY_Z, RELAY_Z);
        vm.expectRevert(bytes("the relay and mint guests' Ziren keys must differ"));
        script.run();
        script.setZirenKeyPins(MINT_Z, MINT_Z);
        vm.expectRevert(bytes("the relay and mint guests' Ziren keys must differ"));
        script.run();
    }

    // ───────── the hash leg must have run ─────────

    function test_aStreamThatHasNotSettledTheSmokeBatchIsRefused() public {
        RecStream fresh = _freshStream(); // the right code, nothing settled
        script.setStreamPins(address(fresh), address(fresh).codehash);
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
        fresh.record(BridgeBatch.settled(_both())); // the control: the same stream once the smoke batch is settled
        script.run();
    }

    /// The stream must hold the smoke BATCH: the batch of two, the relay statement first. Each statement settled alone (two batches
    /// of one), the statements' own SHA-256 (what a stream of the relay or mint guest itself would hold), the two in the other
    /// order, or the two with a third statement after them, are other ids and do not pass.
    function test_theSmokeStatementsSettledAloneAreNotTheSmokeBatch() public {
        RecStream s = _freshStream();
        script.setStreamPins(address(s), address(s).codehash);
        bytes32 r = BridgeBatch.leaf(RELAY_Z, rPv);
        bytes32 m = BridgeBatch.leaf(MINT_Z, mPv);
        s.record(BridgeBatch.settledAlone(RELAY_Z, rPv));
        s.record(BridgeBatch.settledAlone(MINT_Z, mPv));
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
        s.record(sha256(rPv));
        s.record(sha256(mPv));
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
        s.record(BridgeBatch.settled(BridgeBatch.two(m, r)));
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
        bytes32[] memory three = new bytes32[](3);
        (three[0], three[1], three[2]) = (r, m, keccak256("a third statement"));
        s.record(BridgeBatch.settled(three));
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
        // the batch's id and its root, recorded as they are (the stream holds the SHA-256 of the id)
        s.record(BridgeBatch.id(BridgeBatch.two(r, m)));
        s.record(BridgeBatch.root(BridgeBatch.two(r, m)));
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
        s.record(BridgeBatch.settled(BridgeBatch.two(r, m))); // the control
        script.run();
    }

    /// A statement batched under the OTHER guest's Ziren key is not this guest's statement: a stream that has settled the two smoke
    /// statements with the keys swapped, or the relay statement in both places, has not settled the smoke batch; and neither has the
    /// right stream when the two pinned keys are swapped.
    function test_theOtherGuestsStatementDoesNotPassForThisOne() public {
        RecStream wrong = _freshStream();
        // each statement as if the other guest had committed it
        wrong.record(BridgeBatch.settled(BridgeBatch.two(BridgeBatch.leaf(MINT_Z, rPv), BridgeBatch.leaf(RELAY_Z, mPv))));
        // the relay statement in the mint statement's place, under the mint guest's key
        wrong.record(BridgeBatch.settled(BridgeBatch.two(BridgeBatch.leaf(RELAY_Z, rPv), BridgeBatch.leaf(MINT_Z, rPv))));
        script.setStreamPins(address(wrong), address(wrong).codehash);
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
        // the right stream, the two pinned keys swapped
        script.setStreamPins(address(stream), address(stream).codehash);
        script.setZirenKeyPins(MINT_Z, RELAY_Z);
        vm.expectRevert(bytes(NOT_SETTLED));
        script.run();
    }

    // ───────── first-generation refusals still hold ─────────

    /// The first generation's wiring checks run first and are not weakened: a pinned "BLS verifier" that is not one is refused by them.
    function test_aWrongBlsVerifierIsRefusedByTheFirstGenerationChecks() public {
        Gen2Harness s = new Gen2Harness();
        s.setup(new Gen1Oracle(address(stream), pool, address(relay), ANCHOR), deployer, address(stream), RELAY_Z, MINT_Z);
        vm.expectRevert(bytes("the SP1 verifier refused the pinned relay smoke proof"));
        s.run();
    }

    /// A pinned smoke statement that the real BLS proof does not prove is refused by the same first-generation check.
    function test_aStatementTheBlsProofDoesNotProveIsRefusedByTheFirstGenerationChecks() public {
        PinnedOtherSmoke o = new PinnedOtherSmoke(address(bls), pool, address(relay), ANCHOR);
        // the stream has settled the smoke batch of the changed statement too, so the hash leg is not what refuses
        RecStream st = _freshStream();
        st.record(BridgeBatch.settled(BridgeBatch.two(BridgeBatch.leaf(RELAY_Z, o.relaySmokePublicValues()), BridgeBatch.leaf(MINT_Z, mPv))));
        st.record(BridgeBatch.settled(_both()));
        Gen2Harness s = new Gen2Harness();
        s.setup(o, deployer, address(st), RELAY_Z, MINT_Z);
        vm.expectRevert(bytes("the SP1 verifier refused the pinned relay smoke proof"));
        s.run();
    }

    function test_mockModeIsRefused() public {
        MockFlagOracle o = new MockFlagOracle(pool);
        Gen2Harness s = new Gen2Harness();
        s.setup(o, deployer, address(stream), RELAY_Z, MINT_Z);
        vm.chainId(31337); // a test chain: generation 1 would take GATE_MOCKS here
        vm.expectRevert(bytes("a second-generation gate has no mock mode"));
        s.wiringFor(deployer, "v1");
    }

    // ───────── what landed is held to this build ─────────

    function test_aVerifierAtTheAddressWithOtherCodeIsRefused() public {
        address verifier = script.predictVerifier(deployer, "v1");
        vm.etch(verifier, hex"6001600055"); // some other code at the address a wallet would use
        vm.expectRevert(bytes("verifier code is not this build's BridgeDualVerifier"));
        script.run();
    }

    /// This build's verifier landed at the right address over another BLS verifier (same code, other instance), with the SP1 keys
    /// swapped, or over another stream (the same code, another instance, the smoke batch settled in it too): each is a verifier the
    /// gate must not be built on, and the wiring check names which.
    function test_aVerifierWiredOtherwiseThanAskedIsRefused() public {
        address at = script.predictVerifier(deployer, "v1");
        bytes32 rk = shipped.relayVKeyPin();
        bytes32 mk = shipped.mintVKeyPin();
        address s = address(stream);
        BridgeSP1Verifier bls2 = new BridgeSP1Verifier();
        assertEq(address(bls2).codehash, address(bls).codehash, "same code, another instance");

        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls2), rk, RELAY_Z, mk, MINT_Z, s), at);
        vm.expectRevert(bytes("verifier BLS"));
        script.run();

        vm.etch(at, hex"");
        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls), mk, RELAY_Z, rk, MINT_Z, s), at);
        vm.expectRevert(bytes("verifier RELAY_VKEY"));
        script.run();

        vm.etch(at, hex"");
        RecStream twin = _freshStream();
        twin.record(BridgeBatch.settled(_both()));
        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls), rk, RELAY_Z, mk, MINT_Z, address(twin)), at); // another stream
        vm.expectRevert(bytes("the hash leg's stream"));
        script.run();

        vm.etch(at, hex"");
        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls), rk, RELAY_Z, mk, MINT_Z, s), at); // the one asked for
        script.run();
    }

    /// This build's verifier landed at the right address with other Ziren keys than the pinned ones: the two swapped, or either one
    /// another program's. A leaf names its statement's program by that key, so such a verifier takes other statements than the gate's
    /// guests': the wiring check names the key.
    function test_aVerifierWithOtherZirenKeysThanAskedIsRefused() public {
        address at = script.predictVerifier(deployer, "v1");
        bytes32 rk = shipped.relayVKeyPin();
        bytes32 mk = shipped.mintVKeyPin();
        address s = address(stream);
        bytes32 otherZ = keccak256("another program's Ziren key");

        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls), rk, MINT_Z, mk, RELAY_Z, s), at); // the two swapped
        vm.expectRevert(bytes("verifier RELAY_ZIREN_KEY"));
        script.run();

        vm.etch(at, hex"");
        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls), rk, otherZ, mk, MINT_Z, s), at);
        vm.expectRevert(bytes("verifier RELAY_ZIREN_KEY"));
        script.run();

        vm.etch(at, hex"");
        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls), rk, RELAY_Z, mk, otherZ, s), at);
        vm.expectRevert(bytes("verifier MINT_ZIREN_KEY"));
        script.run();

        vm.etch(at, hex"");
        deployCodeTo("BridgeDualVerifier.sol:BridgeDualVerifier", _args(address(bls), rk, RELAY_Z, mk, MINT_Z, s), at); // the ones asked for
        script.run();
    }

    /// The canary is a statement under the key given as the relay's: the relay smoke statement, or the mint's where the keys are swapped
    /// (a verifier with the keys swapped could not be made with the relay's: its BLS leg would not take it).
    function _args(address blsAt, bytes32 rk, bytes32 rz, bytes32 mk, bytes32 mz, address s) internal view returns (bytes memory) {
        bool swapped = rk != shipped.relayVKeyPin();
        return abi.encode(
            IGateProofVerifier(blsAt),
            blsAt.codehash,
            rk,
            rz,
            mk,
            mz,
            IZirenProofVerifier(s),
            s.codehash,
            swapped ? shipped.mintSmokePublicValues() : shipped.relaySmokePublicValues(),
            swapped ? shipped.mintSmokeProof() : shipped.relaySmokeProof()
        );
    }

    /// The addresses the script predicts are the ones CreateX gives on mainnet: fixed for the deployer 0x1111..1111 and tag "v1".
    function test_thePredictedAddressesAreTheGoldenOnes() public {
        address d = address(0x1111111111111111111111111111111111111111);
        Gen1Oracle g1 = Gen1Oracle(address(script.oracle()));
        assertEq(script.predictVerifier(d, "v1"), vm.parseAddress("0x70dba92856135891b088565aa90d419d9f6276df"), "verifier");
        assertEq(script.predictGate(d, "v1"), vm.parseAddress("0x5697bd151836c8ac18259336c723ad95bb890394"), "gate");
        assertEq(g1.predictAncestry(d, "v1"), vm.parseAddress("0x3cba9273e78c958397de99140fc1ad489a153f46"), "ancestry");
    }

    /// A gate already at the predicted address, wired like the first generation's (over the BLS verifier alone), is refused: it is not
    /// the second-generation gate, and nothing about it is "already landed".
    function test_aGateAtTheAddressOverTheFirstGenerationVerifierIsRefused() public {
        address gate = script.predictGate(deployer, "v1");
        Gen1Oracle g1 = Gen1Oracle(address(script.oracle()));
        vm.etch(g1.predictAncestry(deployer, "v1"), address(new GateAncestry()).code);
        deployCodeTo(
            "BridgeGate.sol:BridgeGate",
            abi.encode(
                pool,
                IGateProofVerifier(address(bls)),
                shipped.relayVKeyPin(),
                shipped.mintVKeyPin(),
                address(relay),
                uint256(24),
                ANCHOR,
                g1.envWord("GATE_GENESIS_DIGEST", bytes32(0)),
                g1.predictAncestry(deployer, "v1")
            ),
            gate
        );
        vm.expectRevert(bytes("gate PROOF_VERIFIER is not the second-generation verifier"));
        script.run();
    }

    /// The same gate wired to a pool other than the one asked for is refused on the pool, before anything else about it is believed.
    function test_aGateOverAnotherPoolIsRefused() public {
        address gate = script.predictGate(deployer, "v1");
        Gen1Oracle g1 = Gen1Oracle(address(script.oracle()));
        address verifier = script.predictVerifier(deployer, "v1");
        deployCodeTo(
            "BridgeDualVerifier.sol:BridgeDualVerifier",
            _args(address(bls), shipped.relayVKeyPin(), RELAY_Z, shipped.mintVKeyPin(), MINT_Z, address(stream)),
            verifier
        );
        vm.etch(g1.predictAncestry(deployer, "v1"), address(new GateAncestry()).code);
        deployCodeTo(
            "BridgeGate.sol:BridgeGate",
            abi.encode(
                address(new ListsEth()),
                IGateProofVerifier(verifier),
                shipped.relayVKeyPin(),
                shipped.mintVKeyPin(),
                address(relay),
                uint256(24),
                ANCHOR,
                g1.envWord("GATE_GENESIS_DIGEST", bytes32(0)),
                g1.predictAncestry(deployer, "v1")
            ),
            gate
        );
        vm.expectRevert(bytes("gate POOL"));
        script.run();
    }

    // ───────── the smoke on the verifier ─────────

    function test_theSmokeRunsBothLegsOnBothRealStatements() public {
        script.run(); // passes: the smoke is part of run
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        script.smokeVerifier(script.predictVerifier(deployer, "v1"), w);
    }

    /// On chain id 1 the verifier takes no BLS leg but the ceremony's (`BLS_RUNTIME`), so one over a stand-in leg is made
    /// on a test chain id and handed to the script's smoke back on chain id 1.
    function _verifierWith(address blsAt, bytes32 rz, bytes32 mz, address s) internal returns (address v) {
        bool standIn = blsAt.codehash != address(bls).codehash;
        if (standIn) vm.chainId(31337);
        v = address(
            new BridgeDualVerifier(
                IGateProofVerifier(blsAt),
                blsAt.codehash,
                shipped.relayVKeyPin(),
                rz,
                shipped.mintVKeyPin(),
                mz,
                IZirenProofVerifier(s),
                s.codehash,
                shipped.relaySmokePublicValues(),
                shipped.relaySmokeProof()
            )
        );
        if (standIn) vm.chainId(1);
    }

    /// The script's own smoke (the dual verifier, on the landed code) catches each way a verifier can be wrong that the first
    /// generation's check of the BLS verifier alone cannot see. Each is driven with a stand-in that is wrong in exactly that way.
    function test_theSmokeRefusesAHashLegThatHasNotSettledTheStatement() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        RecStream fresh = _freshStream();
        address v = _verifierWith(address(bls), RELAY_Z, MINT_Z, address(fresh));
        vm.expectRevert(bytes("the hash leg has not settled the smoke batch at the relay statement's place"));
        script.smokeVerifier(v, w);
        // each statement settled alone is not the statement at its place in the smoke batch
        fresh.record(BridgeBatch.settledAlone(RELAY_Z, rPv));
        fresh.record(BridgeBatch.settledAlone(MINT_Z, mPv));
        vm.expectRevert(bytes("the hash leg has not settled the smoke batch at the relay statement's place"));
        script.smokeVerifier(v, w);
        fresh.record(BridgeBatch.settled(_both())); // the control
        script.smokeVerifier(v, w);
    }

    /// A verifier made with another Ziren key than the pinned one for either guest does not find that guest's smoke statement at its
    /// place: the leaf it hashes is under its own key. (`run` refuses such a verifier at the wiring check first; this is the smoke
    /// alone, on a verifier handed to it.)
    function test_theSmokeRefusesAVerifierWithAnotherZirenKey() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        bytes32 otherZ = keccak256("another program's Ziren key");
        address v = _verifierWith(address(bls), otherZ, MINT_Z, address(stream));
        vm.expectRevert(bytes("the hash leg has not settled the smoke batch at the relay statement's place"));
        script.smokeVerifier(v, w);
        // the relay guest's key right, the mint guest's another: the relay statement passes whole and the mint's place is named
        v = _verifierWith(address(bls), RELAY_Z, otherZ, address(stream));
        vm.expectRevert(bytes("the hash leg has not settled the smoke batch at the mint statement's place"));
        script.smokeVerifier(v, w);
        v = _verifierWith(address(bls), MINT_Z, RELAY_Z, address(stream)); // the two swapped
        vm.expectRevert(bytes("the hash leg has not settled the smoke batch at the relay statement's place"));
        script.smokeVerifier(v, w);
    }

    function test_theSmokeRefusesABlsLegThatRefusesThePinnedProof() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        // a BLS leg that refuses everything cannot even be made into a verifier: it does not take the canary
        address refuses = address(new StandInBls(0, false));
        (bytes32 rk, bytes32 mk) = (shipped.relayVKeyPin(), shipped.mintVKeyPin());
        (bytes memory pv, bytes memory proof) = (shipped.relaySmokePublicValues(), shipped.relaySmokeProof());
        (IZirenProofVerifier e, bytes32 eh) = (IZirenProofVerifier(address(stream)), address(stream).codehash);
        // on chain id 1 it is refused for its code before the canary is tried
        vm.expectRevert(BridgeDualVerifier.WrongCode.selector);
        new BridgeDualVerifier(IGateProofVerifier(refuses), refuses.codehash, rk, RELAY_Z, mk, MINT_Z, e, eh, pv, proof);
        vm.chainId(31337);
        vm.expectRevert(BridgeDualVerifier.BadCanary.selector);
        new BridgeDualVerifier(IGateProofVerifier(refuses), refuses.codehash, rk, RELAY_Z, mk, MINT_Z, e, eh, pv, proof);
        vm.chainId(1);
        // one that takes the relay proof and nothing else passes the relay smoke and is named at the mint's
        address v = _verifierWith(address(new StandInBls(keccak256(shipped.relaySmokeProof()), false)), RELAY_Z, MINT_Z, address(stream));
        vm.expectRevert(bytes("the verifier refused the pinned mint smoke proof (both legs)"));
        script.smokeVerifier(v, w);
    }

    function test_theSmokeRefusesABlsLegThatAcceptsATamperedProof() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        address v = _verifierWith(address(new StandInBls(0, true)), RELAY_Z, MINT_Z, address(stream));
        vm.expectRevert(bytes("the verifier accepted a tampered relay proof"));
        script.smokeVerifier(v, w);
    }

    function test_theSmokeRefusesAHashLegThatSettlesTamperedPublicValues() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        address v = _verifierWith(address(bls), RELAY_Z, MINT_Z, address(new SettlesEverything()));
        vm.expectRevert(bytes("the hash leg settled tampered relay public values"));
        script.smokeVerifier(v, w);
    }

    /// A verifier whose stream has also settled a batch holding the RELAY statement under the MINT guest's Ziren key (at the relay
    /// statement's place, beside the mint statement) and whose BLS leg takes the right proof under any key would pass a statement
    /// under the other guest's key: the smoke names it. (The BLS stand-in takes exactly the pinned relay proof, nothing else.)
    function test_theSmokeRefusesAStatementUnderTheOtherGuestsKey() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        RecStream wrong = _freshStream();
        wrong.record(BridgeBatch.settled(_both()));
        wrong.record(BridgeBatch.settled(BridgeBatch.two(BridgeBatch.leaf(MINT_Z, rPv), BridgeBatch.leaf(MINT_Z, mPv))));
        address v = _verifierWith(address(new StandInBls(keccak256(shipped.relaySmokeProof()), false)), RELAY_Z, MINT_Z, address(wrong));
        vm.expectRevert(bytes("the verifier accepted the relay statement under the other guest's key"));
        script.smokeVerifier(v, w);
        // the control: the same stand-in leg over the stream that holds the smoke batch only is named for what it is, a leg that
        // refuses the mint proof, so the refusal above is the other key's statement and not the leg
        v = _verifierWith(address(new StandInBls(keccak256(shipped.relaySmokeProof()), false)), RELAY_Z, MINT_Z, address(stream));
        vm.expectRevert(bytes("the verifier refused the pinned mint smoke proof (both legs)"));
        script.smokeVerifier(v, w);
    }

    // ───────── the hash leg alone ─────────

    string constant HASH_LEG_DID_NOT_REFUSE = " (its BLS proof is valid: the hash leg did not refuse)";

    /// The real statement behind its real, valid BLS proof, at a branch no published batch holds: only the hash leg can refuse
    /// it. A verifier whose stream HAS settled such a batch accepts it there, and the smoke names the statement: the relay
    /// statement beside a leaf one bit off the mint's, and the mint statement beside a leaf one bit off the relay's. (No real
    /// stream can hold either: no statement hashes to such a leaf.)
    function test_theSmokeRefusesAHashLegThatTakesABatchNobodyPublished() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        bytes32 r = BridgeBatch.leaf(RELAY_Z, rPv);
        bytes32 m = BridgeBatch.leaf(MINT_Z, mPv);
        bytes32 bit = bytes32(uint256(1));

        RecStream s1 = _freshStream();
        s1.record(BridgeBatch.settled(_both()));
        s1.record(BridgeBatch.settled(BridgeBatch.two(r, m ^ bit)));
        address v = _verifierWith(address(bls), RELAY_Z, MINT_Z, address(s1));
        vm.expectRevert(bytes(string.concat("the verifier accepted the relay statement in a batch nobody published", HASH_LEG_DID_NOT_REFUSE)));
        script.smokeVerifier(v, w);

        RecStream s2 = _freshStream();
        s2.record(BridgeBatch.settled(_both()));
        s2.record(BridgeBatch.settled(BridgeBatch.two(r ^ bit, m)));
        v = _verifierWith(address(bls), RELAY_Z, MINT_Z, address(s2));
        vm.expectRevert(bytes(string.concat("the verifier accepted the mint statement in a batch nobody published", HASH_LEG_DID_NOT_REFUSE)));
        script.smokeVerifier(v, w);

        // the control: the same real verifier over a stream that holds the smoke batch and no other passes the whole smoke, so
        // each refusal above is the extra batch
        RecStream s3 = _freshStream();
        s3.record(BridgeBatch.settled(_both()));
        script.smokeVerifier(_verifierWith(address(bls), RELAY_Z, MINT_Z, address(s3)), w);
        // and a TRUE batch beside it does not stop the smoke: the two statements in the other order is a batch anyone who
        // holds the two proofs may publish, so the deploy must not depend on its absence
        s3.record(BridgeBatch.settled(BridgeBatch.two(m, r)));
        s3.record(BridgeBatch.settledAlone(RELAY_Z, rPv));
        s3.record(BridgeBatch.settledAlone(MINT_Z, mPv));
        script.smokeVerifier(_verifierWith(address(bls), RELAY_Z, MINT_Z, address(s3)), w);
    }

    /// The refusal must be the hash leg's own: HashLegMissing naming the statement's SHA-256. A verifier that takes the two smoke
    /// statements at their places and refuses the unpublished branch with any other reason, or with HashLegMissing naming another
    /// statement, does not pass (the smoke could not tell which leg refused).
    function test_theSmokeRequiresTheHashLegsOwnRefusal() public {
        DeployBridgeGateGen2.Wiring2 memory w = script.wiringFor(deployer, "v1");
        (bytes32 rk, bytes32 mk) = (shipped.relayVKeyPin(), shipped.mintVKeyPin());
        (bytes memory rProof, bytes memory mProof) = (shipped.relaySmokeProof(), shipped.mintSmokeProof());
        for (uint256 i; i < 2; ++i) {
            RefusesOtherwise v = new RefusesOtherwise(rk, mk, i == 1);
            v.take(rk, rPv, rBranch, rProof);
            v.take(mk, mPv, mBranch, mProof);
            vm.expectRevert(bytes("the verifier did not refuse the relay statement in a batch nobody published by the hash leg (HashLegMissing)"));
            script.smokeVerifier(address(v), w);
        }
    }

    /// What the smoke asks of the real verifier, asked here directly: the relay and mint statements with their valid BLS proofs
    /// at a flipped sibling and at the other index are refused with HashLegMissing(sha256(public values)), and nothing else.
    function test_theRealVerifierRefusesAnUnpublishedBranchByTheHashLegAlone() public {
        (, address verifier,) = script.run();
        BridgeDualVerifier d = BridgeDualVerifier(verifier);
        (bytes32 rk, bytes32 mk) = (shipped.relayVKeyPin(), shipped.mintVKeyPin());
        (bytes memory rProof, bytes memory mProof) = (shipped.relaySmokeProof(), shipped.mintSmokeProof());
        for (uint256 i; i < 4; ++i) {
            bool relaySide = i < 2;
            bytes memory branch = bytes.concat(relaySide ? rBranch : mBranch);
            if (i % 2 == 0) branch[branch.length - 1] ^= 0x01; // one bit of the sibling
            else branch[3] ^= 0x01; // the index
            bytes memory pv = relaySide ? rPv : mPv;
            assertFalse(d.hashLegSettled(relaySide ? rk : mk, pv, branch));
            bytes memory proof = bytes.concat(branch, relaySide ? rProof : mProof);
            vm.expectRevert(abi.encodeWithSelector(BridgeDualVerifier.HashLegMissing.selector, sha256(pv)));
            d.verifyProof(relaySide ? rk : mk, pv, proof);
        }
    }

    // ───────── the first generation's mainnet refusal ─────────

    /// The first generation's script refuses to `run` on Ethereum mainnet, and the second generation is not held by that: on
    /// chain id 1 the script this one reads its wiring through cannot land a gate, and this one's own `run` lands both contracts.
    function test_theFirstGenerationsMainnetRefusalDoesNotHoldTheSecond() public {
        bytes memory never =
            bytes("the first-generation gate (BLS leg alone) is never deployed on Ethereum mainnet: run script/DeployBridgeGateGen2.s.sol");
        assertEq(block.chainid, 1);
        DeployBridgeGate g1 = script.oracle();
        assertFalse(g1.gen1MayLandHere());
        vm.expectRevert(never);
        g1.run();
        vm.expectRevert(never);
        shipped.run();
        // the shipped second-generation script reads the shipped first-generation one, which refuses the same way
        DeployBridgeGate inner = new DeployBridgeGateGen2().gen1();
        vm.expectRevert(never);
        inner.run();

        (address gate, address verifier,) = script.run();
        assertTrue(gate.code.length != 0 && verifier.code.length != 0, "the second generation landed on chain id 1");
        assertEq(address(BridgeGate(payable(gate)).PROOF_VERIFIER()), verifier);
        assertEq(BridgeGate(payable(gate)).REFLECTION_CONFIRMATIONS(), 24, "mainnet's fixed count");
    }
}

/// TEST ONLY: a "verifier" that takes exactly the statements taught to it with `take`, each at its place, and refuses everything
/// else in its own words (or, `NAMES_ANOTHER`, with HashLegMissing naming another statement): never the refusal the real hash
/// leg gives.
contract RefusesOtherwise {
    bytes32 public immutable RELAY_VKEY;
    bytes32 public immutable MINT_VKEY;
    bool public immutable NAMES_ANOTHER;
    mapping(bytes32 => bool) internal placed;
    mapping(bytes32 => bool) internal taken;

    constructor(bytes32 rk, bytes32 mk, bool namesAnother) {
        RELAY_VKEY = rk;
        MINT_VKEY = mk;
        NAMES_ANOTHER = namesAnother;
    }

    function take(bytes32 vkey, bytes calldata pv, bytes calldata branch, bytes calldata blsProof) external {
        placed[keccak256(abi.encode(vkey, pv, branch))] = true;
        taken[keccak256(abi.encode(vkey, pv, bytes.concat(branch, blsProof)))] = true;
    }

    function hashLegSettled(bytes32 vkey, bytes calldata pv, bytes calldata branch) external view returns (bool) {
        return placed[keccak256(abi.encode(vkey, pv, branch))];
    }

    function verifyProof(bytes32 vkey, bytes calldata pv, bytes calldata proof) external view {
        if (taken[keccak256(abi.encode(vkey, pv, proof))]) return;
        if (NAMES_ANOTHER) revert BridgeDualVerifier.HashLegMissing(bytes32(0));
        revert("refused, and not by the hash leg");
    }
}

/// Generation 1's script on a test chain with its mock flag on (what a Sepolia run takes the first generation to a mock gate with).
contract MockFlagOracle is DeployBridgeGate {
    address internal immutable poolAt;

    constructor(address p) {
        poolAt = p;
    }

    function envAddr(string memory name, address dflt) public view override returns (address) {
        return keccak256(bytes(name)) == keccak256("GATE_POOL") ? poolAt : dflt;
    }

    function envNum(string memory, uint256 dflt) public pure override returns (uint256) {
        return dflt;
    }

    function envFlag(string memory name, bool dflt) public pure override returns (bool) {
        return keccak256(bytes(name)) == keccak256("GATE_MOCKS") ? true : dflt;
    }
}

/// The shipped pins with the relay statement's first byte changed, so the real BLS proof does not prove it.
contract PinnedOtherSmoke is ShippedPinsOnMainnet {
    constructor(address v, address p, address r, bytes32 a) ShippedPinsOnMainnet(v, p, r, a) {}

    function relaySmokePublicValues() public view override returns (bytes memory pv) {
        pv = super.relaySmokePublicValues();
        pv[0] ^= 0x01;
    }
}

/// The shipped script with its four pins forced to zero (as they are shipped before the batch stream is landed), with generation 1's
/// script and the deployer replaced.
contract UnpinnedGen2 is DeployBridgeGateGen2 {
    DeployBridgeGate public oracle;
    address public who;

    function batchStreamPin() public view override returns (address) {
        return address(0);
    }

    function batchStreamCodehashPin() public view override returns (bytes32) {
        return bytes32(0);
    }

    function relayZirenKeyPin() public view override returns (bytes32) {
        return bytes32(0);
    }

    function mintZirenKeyPin() public view override returns (bytes32) {
        return bytes32(0);
    }

    function setup(DeployBridgeGate o, address deployer) external {
        oracle = o;
        who = deployer;
    }

    function gen1() public view override returns (DeployBridgeGate) {
        return oracle;
    }

    function deployerAndTag() public view override returns (address, string memory) {
        return (who, "v1");
    }
}

/// TEST ONLY: a BLS verifier stand-in. `only` != 0: accepts exactly the proof whose keccak is `only` (any statement, any key);
/// `only` == 0: accepts everything when `all`, refuses everything otherwise.
contract StandInBls is IGateProofVerifier {
    bytes32 public immutable ONLY;
    bool public immutable ALL;

    constructor(bytes32 only, bool all) {
        ONLY = only;
        ALL = all;
    }

    function verifyProof(bytes32, bytes calldata, bytes calldata proof) external view {
        if (ONLY != 0) {
            require(keccak256(proof) == ONLY, "stand-in: not the proof it takes");
            return;
        }
        require(ALL, "stand-in: refuses");
    }
}

/// TEST ONLY: a batch stream that has "settled" every batch, and so every statement at every place.
contract SettlesEverything is IZirenProofVerifier {
    function verify(bytes calldata, bytes32) external pure returns (bool) {
        return true;
    }
}
