// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ListsEthPool} from "./GateTokens.sol";
import {BridgeGate, IGateProofVerifier} from "../src/BridgeGate.sol";
import {IGateRelay, IGateAncestry} from "../src/GateInterfaces.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {HasherStack} from "./HasherStack.sol";
import {MockToken, FlagVerifier} from "./PoolV2Mocks.sol";
import {SmokeSP1, MockGateRelay} from "./BridgeGateMocks.sol";
import {SmokePins} from "./SmokePins.sol";
import {DeployBridgeGate} from "../script/DeployBridgeGate.s.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../src/BitcoinHeaderRelay.sol";
import {DeployPoolV2} from "../script/DeployPoolV2.s.sol";
import {DeployHeaderRelay} from "../script/DeployHeaderRelay.s.sol";
import {BridgeSP1Verifier} from "../src/BridgeSP1Verifier.sol";

/// A verifier that refuses an empty proof, as a real one does, and reports an owner (as the Succinct gateway does).
/// The shipped script, its deployer and tag given instead of read from the environment.
contract ShippedGateFor is DeployBridgeGate {
    address internal immutable who;

    constructor(address d) {
        who = d;
    }

    function deployerAndTag() public view override returns (address, string memory) {
        return (who, "v1");
    }
}

contract OwnedVerifier {
    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure {
        revert("bad proof");
    }

    function owner() external pure returns (address) {
        return address(0x0123);
    }
}

/// The script with pins of the test's choosing.
contract PinnedGate is SmokePins {
    address public sp;
    bytes32 public rk;
    bytes32 public mk;

    function setPins(address s, bytes32 r, bytes32 m) external {
        sp = s;
        rk = r;
        mk = m;
    }

    /// The variables the script would read from the environment, held here instead (the process environment is shared across parallel tests).
    mapping(bytes32 => bytes32) internal vars;

    function put(string memory name, bytes32 v) external {
        vars[keccak256(bytes(name))] = v;
    }

    function envAddr(string memory name, address dflt) public view override returns (address) {
        bytes32 v = vars[keccak256(bytes(name))];
        return v == 0 ? dflt : address(uint160(uint256(v)));
    }

    function envWord(string memory name, bytes32 dflt) public view override returns (bytes32) {
        bytes32 v = vars[keccak256(bytes(name))];
        return v == 0 ? dflt : v;
    }

    function envNum(string memory name, uint256 dflt) public view override returns (uint256) {
        bytes32 v = vars[keccak256(bytes(name))];
        if (v == bytes32(type(uint256).max)) return 0; // an explicit "0"
        return v == 0 ? dflt : uint256(v);
    }

    function envFlag(string memory name, bool dflt) public view override returns (bool) {
        bytes32 v = vars[keccak256(bytes(name))];
        return v == 0 ? dflt : v == bytes32(uint256(1));
    }

    /// The suite drives the real path on anvil and Sepolia, so the harness reads every chain unless a test asks for the script's own rule.
    bool public strictChain;

    function denyAnyChain() external {
        strictChain = true;
    }

    function realGateChainIsReadable() public view override returns (bool) {
        return !strictChain || block.chainid == 1;
    }

    function sp1VerifierPin() public view override returns (address) {
        return sp;
    }

    function sp1VerifierCodehashPin() public view override returns (bytes32) {
        return sp.codehash;
    }

    function relayVKeyPin() public view override returns (bytes32) {
        return rk;
    }

    /// The addresses and starting point a live chain takes, held here so a test can stand in its own.
    address public livePool;
    address public liveRelay;
    address public liveVerifier;
    address public liveHasher;
    RelayPin internal livePin;

    function setLive(address p, address r, address v, address h, RelayPin calldata pin) external {
        livePool = p;
        liveRelay = r;
        liveVerifier = v;
        liveHasher = h;
        livePin = pin;
    }

    function poolPin(address, string memory) public view override returns (address) {
        return livePool;
    }

    function relayAddressPin(address, string memory) public view override returns (address) {
        return liveRelay;
    }

    function poolVerifierPin() public view override returns (address) {
        return liveVerifier;
    }

    function poolHasherPin() public view override returns (address) {
        return liveHasher;
    }

    function relayPin() public view override returns (RelayPin memory) {
        return livePin;
    }

    /// The run over a mock relay skips the start check, as it skips `_checkRelay`; a test of the check asks for it.
    bool public strictStart;

    function setStrictStart(bool on) external {
        strictStart = on;
    }

    function _checkRelayStart(address relay_) internal view virtual override {
        if (strictStart) super._checkRelayStart(relay_);
    }

    function checkRelayStart(address relay_) external view {
        super._checkRelayStart(relay_);
    }

    /// The first half of the start check alone: the relay was constructed from the pinned checkpoint.
    function checkCheckpoint(address relay_) external view {
        _checkCheckpoint(relay_);
    }

    function mintVKeyPin() public view override returns (bytes32) {
        return mk;
    }
}

/// The harness with the retarget half of the start check alone (the mock relay has no checkpoint to compare): the tip and the
/// anchor against the first retarget above the pinned checkpoint's height, read as the shipped script reads them.
contract RetargetOnly is PinnedGate {
    function _checkRelayStart(address relay_) internal view override {
        checkPastFirstRetarget(IGateRelay(relay_), relayPin().height, envWord("GATE_GENESIS_ANCHOR", bytes32(0)));
    }
}

/// The gate deploy script's refusals and wiring. Landing through CreateX is in BridgeGateFork.t.sol (it needs CreateX on chain).
/// A verifier that accepts only the triples registered with `allow` and, handed anything else, spends all the gas it is given and
/// reverts with no data (what a verifier that is too costly for a negative check's gas looks like): a deploy script must not read that
/// as a refusal.
contract GasBurningSP1 is IGateProofVerifier {
    mapping(bytes32 => bool) public allowed;

    function allow(bytes32 key, bytes calldata pv, bytes calldata proof) external {
        allowed[keccak256(abi.encode(key, pv, proof))] = true;
    }

    function verifyProof(bytes32 key, bytes calldata pv, bytes calldata proof) external view override {
        if (allowed[keccak256(abi.encode(key, pv, proof))]) return;
        while (true) {}
    }
}

contract DeployBridgeGateTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant UNIT = 1e10;

    PinnedGate script;
    ShieldedPoolV2 pool;
    SmokeSP1 sp1;
    MockGateRelay relay;
    address deployer = makeAddr("deployer");

    function setUp() public {
        script = new PinnedGate();
        ShieldedPoolV2.AssetConfig[] memory a = new ShieldedPoolV2.AssetConfig[](1);
        a[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), a);
        sp1 = new SmokeSP1(); // refuses everything but the pinned smoke proofs, as a real verifier does
        relay = new MockGateRelay(50);
        vm.chainId(31337);
        vm.warp(1_606_824_023 + 1000 days);
        _env(address(pool), false, address(0), bytes32(0), bytes32(0), address(relay), relay.at(0), keccak256("digest"), 6);
        script.setPins(address(sp1), keccak256("relay-vkey"), keccak256("mint-vkey"));
        script.teach(sp1, keccak256("relay-vkey"), keccak256("mint-vkey"));
    }

    /// A variable that is set and does not parse stops the run: it is not read as "not set".
    function test_aMistypedVariableStopsTheRun() public {
        DeployBridgeGate s = new DeployBridgeGate();
        assertEq(s.envNum("DEPLOY_BRIDGE_GATE_TEST_UNSET", 7), 7);
        vm.setEnv("DEPLOY_BRIDGE_GATE_TEST_NUM", "12x");
        vm.expectRevert();
        s.envNum("DEPLOY_BRIDGE_GATE_TEST_NUM", 7);
        vm.setEnv("DEPLOY_BRIDGE_GATE_TEST_ADDR", "0x12345");
        vm.expectRevert();
        s.envAddr("DEPLOY_BRIDGE_GATE_TEST_ADDR", address(1));
        vm.setEnv("DEPLOY_BRIDGE_GATE_TEST_WORD", "0x12");
        vm.expectRevert();
        s.envWord("DEPLOY_BRIDGE_GATE_TEST_WORD", bytes32(uint256(1)));
        vm.setEnv("DEPLOY_BRIDGE_GATE_TEST_FLAG", "ture");
        vm.expectRevert();
        s.envFlag("DEPLOY_BRIDGE_GATE_TEST_FLAG", true);
        vm.setEnv("DEPLOY_BRIDGE_GATE_TEST_NUM", "12");
        assertEq(s.envNum("DEPLOY_BRIDGE_GATE_TEST_NUM", 7), 12);
    }

    /// Every variable the script reads, set in one place; zero stands for "not said".
    function _env(
        address poolAddr,
        bool mocks,
        address saidSp1,
        bytes32 saidRelayKey,
        bytes32 saidMintKey,
        address headerRelay,
        bytes32 anchor,
        bytes32 digest,
        uint256 confirmations
    ) internal {
        script.put("GATE_POOL", bytes32(uint256(uint160(poolAddr))));
        script.put("GATE_MOCKS", mocks ? bytes32(uint256(1)) : bytes32(0));
        script.put("GATE_SP1_VERIFIER", bytes32(uint256(uint160(saidSp1))));
        script.put("GATE_RELAY_VKEY", saidRelayKey);
        script.put("GATE_MINT_VKEY", saidMintKey);
        script.put("GATE_HEADER_RELAY", bytes32(uint256(uint160(headerRelay))));
        script.put("GATE_GENESIS_ANCHOR", anchor);
        // keccak256("digest") stands for "the genesis digest at this anchor's height", which the script requires
        if (digest == keccak256("digest") && headerRelay.code.length != 0) {
            digest = script.genesisDigestAt(MockGateRelay(headerRelay).blockHeight(anchor));
        }
        script.put("GATE_GENESIS_DIGEST", digest);
        script.put("GATE_CONFIRMATIONS", bytes32(confirmations));
    }

    function test_wiringFollowsThePinsAndTheEnv() public view {
        DeployBridgeGate.Wiring memory w = script.wiringFor(deployer, "v1");
        assertEq(w.pool, address(pool));
        assertEq(w.sp1Verifier, address(sp1));
        assertEq(w.relayVKey, keccak256("relay-vkey"));
        assertEq(w.mintVKey, keccak256("mint-vkey"));
        assertEq(w.headerRelay, address(relay));
        assertEq(w.anchor, relay.at(0));
        assertEq(w.digest, script.genesisDigestAt(relay.BASE()));
        assertEq(w.confirmations, 6);
        assertFalse(w.mocks);
    }

    /// The pool defaults to the one the pool suite lands for the same deployer and tag.
    function test_thePoolDefaultsToTheSuitesPrediction() public {
        address predicted = script.predictPool(deployer, "v1");
        vm.etch(predicted, address(pool).code);
        // an etched copy has no storage, so ETH is not listed there: the script must refuse it as "not a pool v2"
        script.put("GATE_POOL", bytes32(0)); // not said: the default is the suite's prediction
        vm.expectRevert(bytes("the pool does not list ETH: not a pool v2"));
        script.wiringFor(deployer, "v1");
    }

    function test_refusesAPoolThatIsNotThere() public {
        _env(address(0xdead), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 6);
        vm.expectRevert(bytes("the pool is not on this chain (deploy pool v2 first, or set GATE_POOL)"));
        script.wiringFor(deployer, "v1");
    }

    // ───────────── a live chain takes only the suite's own pool and relay, and a relay that starts from the pinned checkpoint ─────────────

    uint256 constant MAINNET_LIMIT = 0x00000000ffff0000000000000000000000000000000000000000000000000000;

    function _liveEnv() internal {
        vm.chainId(1);
        script.put("GATE_CONFIRMATIONS", bytes32(uint256(24)));
        _liveInstances();
    }

    /// The pool and relay the live checks take, the test's own.
    function _liveInstances() internal {
        script.setLive(address(pool), address(relay), address(pool.verifier()), address(pool.hasher()), _pinOf(_realRelay()));
    }

    /// A real relay over a made-up checkpoint, and the pin that describes it.
    function _realRelay() internal returns (BitcoinHeaderRelay) {
        bytes32[] memory h = new bytes32[](10);
        uint32[] memory t = new uint32[](10);
        for (uint256 i; i < 10; ++i) {
            h[i] = keccak256(abi.encode("ancestor", i));
            t[i] = uint32(1_700_000_000 - 600 * (i + 1));
        }
        return new BitcoinHeaderRelay(
            MAINNET_LIMIT,
            BitcoinHeaderRelayBase.Checkpoint(
                201_600, MAINNET_LIMIT, 1_699_000_000, keccak256("checkpoint"), 201_700, 12345, 1_700_000_000
            ),
            h,
            t
        );
    }

    function _pinOf(BitcoinHeaderRelay r) internal view returns (DeployBridgeGate.RelayPin memory p) {
        p.hash = r.anchorTip();
        p.height = r.blockHeight(p.hash);
        p.timestamp = r.blockTimestamp(p.hash);
        p.work = r.blockWork(p.hash);
        p.target = r.blockTarget(p.hash);
        p.epoch = r.genesisEpoch();
        p.epochStartTimestamp = r.epochStartTs(p.hash);
        bytes32[10] memory hs;
        uint32[10] memory ts;
        bytes32 at = p.hash;
        for (uint256 i; i < 10; ++i) {
            at = r.blockParent(at);
            hs[i] = at;
            ts[i] = r.blockTimestamp(at);
        }
        p.ancestors = keccak256(abi.encodePacked(hs, ts));
    }

    function test_liveRefusesAPoolThatIsNotTheSuites() public {
        _liveEnv();
        script.setLive(address(0x1234), address(relay), address(pool.verifier()), address(pool.hasher()), _pinOf(_realRelay()));
        vm.expectRevert(bytes("GATE_POOL is not the suite's pool (a live chain takes no other)"));
        script.wiringFor(deployer, "v1");
    }

    function test_liveRefusesAPoolWithAnotherVerifierOrHasher() public {
        _liveEnv();
        script.setLive(address(pool), address(relay), address(0xbeef), address(pool.hasher()), _pinOf(_realRelay()));
        vm.expectRevert(bytes("the pool's verifier or hasher is not the suite's"));
        script.wiringFor(deployer, "v1");
        script.setLive(address(pool), address(relay), address(pool.verifier()), address(0xbeef), _pinOf(_realRelay()));
        vm.expectRevert(bytes("the pool's verifier or hasher is not the suite's"));
        script.wiringFor(deployer, "v1");
    }

    function test_liveRefusesAnotherRelay() public {
        _liveEnv();
        script.setLive(address(pool), address(0x5678), address(pool.verifier()), address(pool.hasher()), _pinOf(_realRelay()));
        vm.expectRevert(bytes("GATE_HEADER_RELAY is not the suite's relay (a live chain takes no other)"));
        script.wiringFor(deployer, "v1");
    }

    function test_liveRefusesWhileTheRelayStartIsNotPinned() public {
        _liveEnv();
        DeployBridgeGate.RelayPin memory none;
        script.setLive(address(pool), address(relay), address(pool.verifier()), address(pool.hasher()), none);
        script.setStrictStart(true);
        vm.expectRevert(bytes("no value is pinned in this script yet for the header relay's checkpoint (relayPin)"));
        script.wiringFor(deployer, "v1");
    }

    function test_theRelayStartMustBeThePinnedOne() public {
        BitcoinHeaderRelay r = _realRelay();
        DeployBridgeGate.RelayPin memory p = _pinOf(r);
        script.setLive(address(pool), address(r), address(pool.verifier()), address(pool.hasher()), p);
        script.checkCheckpoint(address(r)); // the relay it was read from passes

        string memory off = "the header relay does not start from the pinned checkpoint";
        DeployBridgeGate.RelayPin memory q;
        for (uint256 i; i < 7; ++i) {
            q = _pinOf(r); // a fresh copy: memory structs alias on assignment
            if (i == 0) q.hash = keccak256("other");
            if (i == 1) q.height += 1;
            if (i == 2) q.work += 1;
            if (i == 3) q.target -= 1;
            if (i == 4) q.epoch += 1;
            if (i == 5) q.epochStartTimestamp += 1;
            if (i == 6) q.timestamp += 1; // the checkpoint block's own time
            script.setLive(address(pool), address(r), address(pool.verifier()), address(pool.hasher()), q);
            vm.expectRevert(bytes(off));
            script.checkCheckpoint(address(r));
        }
        q = _pinOf(r);
        q.ancestors = keccak256("other");
        script.setLive(address(pool), address(r), address(pool.verifier()), address(pool.hasher()), q);
        vm.expectRevert(bytes("the header relay's ancestors are not the pinned ones"));
        script.checkCheckpoint(address(r));
    }

    /// The shipped pin is the checkpoint DeployHeaderRelay builds from the epoch's real headers: a relay made from them passes the
    /// shipped script's start check as it is, and the headers end at the pinned block.
    function test_theShippedRelayPinIsTheRealCheckpoint() public {
        bytes memory headers = vm.parseBytes(vm.readFile("test/fixtures/relay-epoch-headers-981000.hex"));
        assertEq(headers.length, 1225 * 80);
        DeployBridgeGate shipped = new DeployBridgeGate();
        DeployBridgeGate.RelayPin memory p = shipped.relayPin();
        assertEq(p.height, 981_000);
        DeployHeaderRelay maker = new DeployHeaderRelay();
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times) =
            maker.checkpointFrom(headers, p.height, p.work);
        assertEq(c.hash, p.hash);
        assertEq(c.target, p.target);
        assertEq(c.epochStart / 2016, p.epoch);
        assertEq(c.epochStartTimestamp, p.epochStartTimestamp);
        assertEq(c.timestamp, p.timestamp); // the checkpoint block's own time, from the epoch's real headers
        BitcoinHeaderRelay r = new BitcoinHeaderRelay(maker.MAINNET_MAX_TARGET(), c, hashes, times);
        PinnedGate g = new PinnedGate();
        g.setLive(address(0), address(0), address(0), address(0), p);
        g.checkCheckpoint(address(r));
        // a relay still at its checkpoint has not shown the checkpoint right: the whole start check refuses it
        vm.expectRevert(bytes(NOT_PAST_RETARGET));
        g.checkRelayStart(address(r));
    }

    // ───────── the relay and the anchor are past the first retarget above the checkpoint ─────────

    string constant NOT_PAST_RETARGET =
        "the header relay has not passed the first difficulty retarget above its checkpoint: feed it past that block first";
    string constant ANCHOR_BELOW_RETARGET =
        "GATE_GENESIS_ANCHOR is below the first difficulty retarget above the header relay's checkpoint";

    /// The first retarget above a checkpoint is the first block of the next 2016-block epoch: 981,792 for the pinned 981,000.
    function test_theFirstRetargetAboveTheShippedCheckpointIs981792() public {
        DeployBridgeGate shipped = new DeployBridgeGate();
        assertEq(shipped.firstRetargetAbove(shipped.relayPin().height), 981_792);
        assertEq(shipped.firstRetargetAbove(981_791), 981_792);
        assertEq(shipped.firstRetargetAbove(981_792), 983_808); // a checkpoint ON a boundary waits for the next one
        assertEq(shipped.firstRetargetAbove(0), 2016);
        assertEq(shipped.firstRetargetAbove(2015), 2016);
    }

    /// The relay's tip and the anchor are each held to the boundary on their own. The mock relay's blocks are at heights
    /// 800,000 + i; a checkpoint at 800,010 has its first retarget at 800,352 (block 352 of the mock chain).
    function test_theRelayAndTheAnchorMustBePastTheFirstRetarget() public {
        uint256 checkpoint = relay.BASE() + 10;
        uint256 boundary = script.firstRetargetAbove(checkpoint);
        assertEq(boundary, 800_352);

        MockGateRelay short_ = new MockGateRelay(352); // its tip is block 351, one below the boundary
        assertEq(short_.blockHeight(short_.tip()), boundary - 1);
        bytes32 tip = short_.at(351);
        vm.expectRevert(bytes(NOT_PAST_RETARGET));
        script.checkPastFirstRetarget(IGateRelay(address(short_)), checkpoint, tip);

        MockGateRelay at_ = new MockGateRelay(353); // its tip is the boundary block itself
        assertEq(at_.blockHeight(at_.tip()), boundary);
        (bytes32 first, bytes32 below, bytes32 onBoundary) = (at_.at(0), at_.at(351), at_.at(352));
        script.checkPastFirstRetarget(IGateRelay(address(at_)), checkpoint, onBoundary);
        // the tip is past it and the anchor is one block below it, or far below, or not said, or a block the relay never saw
        vm.expectRevert(bytes(ANCHOR_BELOW_RETARGET));
        script.checkPastFirstRetarget(IGateRelay(address(at_)), checkpoint, below);
        vm.expectRevert(bytes(ANCHOR_BELOW_RETARGET));
        script.checkPastFirstRetarget(IGateRelay(address(at_)), checkpoint, first);
        vm.expectRevert(bytes(ANCHOR_BELOW_RETARGET));
        script.checkPastFirstRetarget(IGateRelay(address(at_)), checkpoint, bytes32(0));
        vm.expectRevert(bytes(ANCHOR_BELOW_RETARGET));
        script.checkPastFirstRetarget(IGateRelay(address(at_)), checkpoint, keccak256("not a block"));

        MockGateRelay long_ = new MockGateRelay(400);
        script.checkPastFirstRetarget(IGateRelay(address(long_)), checkpoint, long_.at(352));
        script.checkPastFirstRetarget(IGateRelay(address(long_)), checkpoint, long_.at(375));
    }

    /// The same through the wiring of a live chain, where the script reads the checkpoint's height from its pin and the anchor
    /// from GATE_GENESIS_ANCHOR: a real relay still at its checkpoint is refused whatever the anchor.
    function test_liveRefusesARelayThatHasNotPassedItsFirstRetarget() public {
        _liveEnv();
        BitcoinHeaderRelay r = _realRelay();
        script.setLive(address(pool), address(r), address(pool.verifier()), address(pool.hasher()), _pinOf(r));
        script.put("GATE_HEADER_RELAY", bytes32(uint256(uint160(address(r)))));
        script.put("GATE_GENESIS_ANCHOR", r.anchorTip());
        script.setStrictStart(true);
        vm.expectRevert(bytes(NOT_PAST_RETARGET));
        script.wiringFor(deployer, "v1");
        // a rerun over a landed gate is held to it too
        vm.expectRevert(bytes(NOT_PAST_RETARGET));
        script.wiringFor(deployer, "v1", true);
    }

    /// Through the wiring again, the tip past the boundary: the anchor the environment names is what is held to it. (The
    /// checkpoint half of the start check has its own tests; here the script's relay is the mock chain and the pinned
    /// checkpoint's height is one of its blocks.)
    function test_liveRefusesAnAnchorBelowTheFirstRetarget() public {
        vm.chainId(1);
        MockGateRelay long_ = new MockGateRelay(400);
        RetargetOnly s = new RetargetOnly();
        s.setPins(address(sp1), keccak256("relay-vkey"), keccak256("mint-vkey"));
        s.teach(sp1, keccak256("relay-vkey"), keccak256("mint-vkey"));
        DeployBridgeGate.RelayPin memory p;
        p.height = long_.BASE() + 10; // first retarget above: block 352 of the mock chain
        s.setLive(address(pool), address(long_), address(pool.verifier()), address(pool.hasher()), p);
        s.put("GATE_POOL", bytes32(uint256(uint160(address(pool)))));
        s.put("GATE_HEADER_RELAY", bytes32(uint256(uint160(address(long_)))));
        s.put("GATE_GENESIS_DIGEST", s.genesisDigestAt(long_.BASE() + 351));
        s.put("GATE_GENESIS_ANCHOR", long_.at(351));
        vm.expectRevert(bytes(ANCHOR_BELOW_RETARGET));
        s.wiringFor(deployer, "v1");
        // the boundary block itself, buried by the 24 confirmations (the tip is block 399), is taken
        s.put("GATE_GENESIS_DIGEST", s.genesisDigestAt(long_.BASE() + 352));
        s.put("GATE_GENESIS_ANCHOR", long_.at(352));
        DeployBridgeGate.Wiring memory w = s.wiringFor(deployer, "v1");
        assertEq(w.anchor, long_.at(352));
        assertEq(w.confirmations, 24);
        // a test chain is not held to it: the same script takes the low anchor there
        vm.chainId(11155111);
        s.put("GATE_GENESIS_DIGEST", s.genesisDigestAt(long_.BASE() + 351));
        s.put("GATE_GENESIS_ANCHOR", long_.at(351));
        assertEq(s.wiringFor(deployer, "v1").anchor, long_.at(351));
    }

    /// Bitcoin's real chain: the relay DeployHeaderRelay builds from the pinned checkpoint (block 981,000), fed the real
    /// mainnet headers 981,001..981,811, passes the shipped script's whole start check with the retarget block 981,792 as the
    /// anchor, and block 981,791 (the last of the checkpoint's epoch) is refused as the anchor. Before the retarget block is
    /// fed, the same relay is refused.
    function test_theRealRelayPassesTheStartCheckOnceFedPastItsFirstRetarget() public {
        bytes memory all = vm.parseBytes(vm.readFile("test/fixtures/relay-headers-981001-981811.hex"));
        assertEq(all.length, 811 * 80);
        vm.warp(1798358366 + 600); // after block 981,811 was mined
        DeployBridgeGate shipped = new DeployBridgeGate();
        DeployBridgeGate.RelayPin memory p = shipped.relayPin();
        DeployHeaderRelay maker = new DeployHeaderRelay();
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times) =
            maker.checkpointFrom(vm.parseBytes(vm.readFile("test/fixtures/relay-epoch-headers-981000.hex")), p.height, p.work);
        BitcoinHeaderRelay r = new BitcoinHeaderRelay(maker.MAINNET_MAX_TARGET(), c, hashes, times);
        PinnedGate g = new PinnedGate();
        g.setLive(address(0), address(0), address(0), address(0), p);

        // through block 981,791: every header of the checkpoint's own epoch
        _feed(r, all, 0, 791);
        assertEq(r.tipHeight(), 981_791);
        bytes32 last = r.tip();
        g.put("GATE_GENESIS_ANCHOR", last);
        vm.expectRevert(bytes(NOT_PAST_RETARGET));
        g.checkRelayStart(address(r));

        // the retarget block and the nineteen above it
        _feed(r, all, 791, 811);
        assertEq(r.tipHeight(), 981_811);
        bytes32 retarget = r.ancestorAt(r.tip(), 981_792);
        assertEq(r.blockParent(retarget), last);
        vm.expectRevert(bytes(ANCHOR_BELOW_RETARGET));
        g.checkRelayStart(address(r)); // the anchor is still block 981,791
        g.put("GATE_GENESIS_ANCHOR", retarget);
        g.checkRelayStart(address(r));
        g.put("GATE_GENESIS_ANCHOR", r.tip());
        g.checkRelayStart(address(r));
    }

    /// Headers `from` (inclusive) to `to` (exclusive) of `all`, counted from the first, fed 144 a call.
    function _feed(BitcoinHeaderRelay r, bytes memory all, uint256 from, uint256 to) internal {
        for (uint256 i = from; i < to; i += 144) {
            uint256 n = to - i < 144 ? to - i : 144;
            bytes memory run = new bytes(n * 80);
            for (uint256 k; k < n * 80; ++k) {
                run[k] = all[i * 80 + k];
            }
            r.advanceTip(run);
        }
    }

    // ───────── mainnet takes the second generation only, the tag v1 and 24 confirmations ─────────

    string constant NEVER_GEN1 =
        "the first-generation gate (BLS leg alone) is never deployed on Ethereum mainnet: run script/DeployBridgeGateGen2.s.sol";

    /// The first-generation gate never lands on Ethereum mainnet: `run` refuses before it reads a variable, with every pin and
    /// variable a mainnet run would be given, and in mock mode too. No variable lifts it.
    function test_theFirstGenerationNeverLandsOnMainnet() public {
        DeployBridgeGate shipped = new ShippedGateFor(deployer);
        assertTrue(shipped.gen1MayLandHere(), "a test chain");
        vm.chainId(1);
        assertFalse(shipped.gen1MayLandHere());
        vm.expectRevert(bytes(NEVER_GEN1));
        shipped.run();
        DeployBridgeGate asShipped = new DeployBridgeGate(); // the script as an operator runs it, its variables the process's
        vm.expectRevert(bytes(NEVER_GEN1));
        asShipped.run();

        _liveEnv();
        script.wiringFor(deployer, "v1"); // the wiring itself is whole: generation 2 reads it
        vm.expectRevert(bytes(NEVER_GEN1));
        script.run();
        script.put("GATE_MOCKS", bytes32(uint256(1)));
        vm.expectRevert(bytes(NEVER_GEN1));
        script.run();
    }

    /// Off mainnet the same `run` goes on: on a test chain and on any other chain it gets as far as asking for CreateX.
    function test_theFirstGenerationStillRunsOffMainnet() public {
        DeployBridgeGate shipped = new ShippedGateFor(deployer);
        uint256[5] memory chains = [uint256(31337), 11155111, 17000, 560048, 10];
        for (uint256 i; i < chains.length; ++i) {
            vm.chainId(chains[i]);
            assertTrue(shipped.gen1MayLandHere());
            vm.expectRevert(bytes("CreateX not on this chain"));
            shipped.run();
        }
    }

    /// The salt tag is the pool suite's: on mainnet "v1" and no other (the variable may only repeat it); a test chain takes any.
    function test_mainnetTakesOnlyTheTagV1() public {
        DeployBridgeGate shipped = new DeployBridgeGate();
        assertEq(shipped.tagOf("v1", 1), "v1");
        assertEq(shipped.tagOf("v2", 31337), "v2");
        assertEq(shipped.tagOf("anything", 11155111), "anything");
        string memory only = "on mainnet POOL_V2_SALT_TAG must be unset or v1 (another tag is another set of addresses)";
        vm.expectRevert(bytes(only));
        shipped.tagOf("v2", 1);
        vm.expectRevert(bytes(only));
        shipped.tagOf("", 1);
        vm.expectRevert(bytes(only));
        shipped.tagOf("V1", 1);
    }

    /// A test chain still takes a pool and relay of the test's choosing.
    function test_aTestChainTakesOtherInstances() public view {
        script.wiringFor(deployer, "v1");
    }

    /// Until the SP1 verifier and both program keys are pinned in the script, a gate that is not on mocks cannot be deployed.
    function test_refusesWhileAPinIsZero() public {
        script.setPins(address(0), keccak256("relay-vkey"), keccak256("mint-vkey"));
        vm.expectRevert(bytes("no value is pinned in this script yet for GATE_SP1_VERIFIER"));
        script.wiringFor(deployer, "v1");

        script.setPins(address(sp1), bytes32(0), keccak256("mint-vkey"));
        vm.expectRevert(bytes("no value is pinned in this script yet for GATE_RELAY_VKEY"));
        script.wiringFor(deployer, "v1");

        script.setPins(address(sp1), keccak256("relay-vkey"), bytes32(0));
        vm.expectRevert(bytes("no value is pinned in this script yet for GATE_MINT_VKEY"));
        script.wiringFor(deployer, "v1");
    }

    /// A gate that is not on mocks is wired only to this build's pool.
    function test_refusesAPoolOfOtherCode() public {
    _env(address(new ListsEthPool()), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 6);
    vm.expectRevert(bytes("the pool is not this build's ShieldedPoolV2"));
    script.wiringFor(deployer, "v1");
    }

    /// The env can repeat a pin and nothing else.
    function test_anEnvValueMayOnlyRepeatThePin() public {
        _env(address(pool), false, address(sp1), keccak256("relay-vkey"), keccak256("mint-vkey"), address(relay), relay.at(0), keccak256("digest"), 6);
        script.wiringFor(deployer, "v1"); // repeating all three is fine

        _env(address(pool), false, address(0xbeef), 0, 0, address(relay), relay.at(0), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_SP1_VERIFIER is not the pin in the script"));
        script.wiringFor(deployer, "v1");

        _env(address(pool), false, address(0), keccak256("other"), 0, address(relay), relay.at(0), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_RELAY_VKEY is not the pin in the script"));
        script.wiringFor(deployer, "v1");

        _env(address(pool), false, address(0), 0, keccak256("other"), address(relay), relay.at(0), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_MINT_VKEY is not the pin in the script"));
        script.wiringFor(deployer, "v1");
    }

    /// Mocks accept every proof: only the listed test chains may take them.
    function test_mocksAreForTestChainsOnly() public {
        _env(address(pool), true, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 6);
        DeployBridgeGate.Wiring memory w = script.wiringFor(deployer, "v1");
        assertTrue(w.mocks);

        uint256[4] memory real = [uint256(1), 10, 8453, 42161];
        for (uint256 i; i < real.length; ++i) {
            vm.chainId(real[i]);
            vm.expectRevert(bytes("GATE_MOCKS is for test chains only (it accepts every proof)"));
            script.wiringFor(deployer, "v1");
        }
    }

    function test_theAnchorMustBeABlockTheRelayKnows() public {
        _env(address(pool), false, address(0), 0, 0, address(relay), keccak256("not a block"), keccak256("digest"), 6);
        vm.expectRevert(bytes("the header relay does not know GATE_GENESIS_ANCHOR"));
        script.wiringFor(deployer, "v1");

        _env(address(pool), false, address(0), 0, 0, address(relay), bytes32(0), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR and GATE_GENESIS_DIGEST must be set"));
        script.wiringFor(deployer, "v1");

        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), bytes32(0), 6);
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR and GATE_GENESIS_DIGEST must be set"));
        script.wiringFor(deployer, "v1");
    }

    /// The pinned verifier must have code on the chain: a pin for another chain's address is refused.
    function test_theSp1VerifierMustHaveCode() public {
        script.setPins(address(0xbeef), keccak256("relay-vkey"), keccak256("mint-vkey"));
        vm.expectRevert(bytes("the pinned SP1 verifier has no code on this chain"));
        script.wiringFor(deployer, "v1");
    }

    function test_theRelayMustBeOnChainAndConfirmationsInRange() public {
        _env(address(pool), false, address(0), 0, 0, address(0xdead), relay.at(0), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_HEADER_RELAY has no code"));
        script.wiringFor(deployer, "v1");

        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), type(uint256).max);
        vm.expectRevert(bytes("GATE_CONFIRMATIONS must be 1..144"));
        script.wiringFor(deployer, "v1");

        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 145);
        vm.expectRevert(bytes("GATE_CONFIRMATIONS must be 1..144"));
        script.wiringFor(deployer, "v1");

        MockGateRelay big = new MockGateRelay(200); // 144 confirmations need a relay at least that long
        _env(address(pool), false, address(0), 0, 0, address(big), big.at(0), keccak256("digest"), 144);
        script.wiringFor(deployer, "v1");
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 144);
        vm.expectRevert(bytes("the header relay is shorter than GATE_CONFIRMATIONS"));
        script.wiringFor(deployer, "v1");
    }

    function test_theGenesisDigestMatchesTheRustTool() public view {
        assertEq(script.genesisDigestAt(880000), bytes32(hex"55278806a72822c52f848087379fd0289c884416c0fe7939fab256f362806acc"));
        assertEq(script.genesisDigestAt(0), bytes32(hex"26b868992915e39333cedff30634e6f48fa14f3cce807b7c0e158fd871d9a2e7"));
    }

    function test_aDigestForAnotherHeightOrNoneIsRefused() public {
        // the digest at the anchor's height is taken (the setUp's); one for the next block's height, or an arbitrary word, is not
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), script.genesisDigestAt(relay.BASE() + 1), 6);
        vm.expectRevert(bytes("GATE_GENESIS_DIGEST is not the genesis digest at the height of GATE_GENESIS_ANCHOR"));
        script.wiringFor(deployer, "v1");
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), bytes32(uint256(7)), 6);
        vm.expectRevert(bytes("GATE_GENESIS_DIGEST is not the genesis digest at the height of GATE_GENESIS_ANCHOR"));
        script.wiringFor(deployer, "v1");
    }

    // ───────── the anchor is canonical and matured ─────────

    /// A relay stores the height of a side-branch block as it does a canonical one, so "the relay knows it" is not "it is canonical".
    function test_theAnchorMustBeOnTheCanonicalChain() public {
        bytes32 side = relay.fork(relay.at(20), 3, 1); // a stored side branch; its blocks have heights
        assertTrue(relay.blockHeight(side) != 0);
        _env(address(pool), false, address(0), 0, 0, address(relay), side, keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR is not on the relay's canonical chain"));
        script.wiringFor(deployer, "v1");
        // a block at the height of a canonical one, one step off it
        bytes32 sibling = relay.fork(relay.at(29), 1, 2);
        _env(address(pool), false, address(0), 0, 0, address(relay), sibling, keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR is not on the relay's canonical chain"));
        script.wiringFor(deployer, "v1");
        // the canonical block at that height is taken
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(30), keccak256("digest"), 6);
        script.wiringFor(deployer, "v1");
    }

    function test_theAnchorMustBeBuriedByTheConfirmations() public {
        // 50 blocks, 6 confirmations: the matured anchor is block 43
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(43), keccak256("digest"), 6);
        script.wiringFor(deployer, "v1");
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(44), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR is not buried by GATE_CONFIRMATIONS on the relay's canonical chain"));
        script.wiringFor(deployer, "v1");
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(49), keccak256("digest"), 6); // the tip itself
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR is not buried by GATE_CONFIRMATIONS on the relay's canonical chain"));
        script.wiringFor(deployer, "v1");
    }

    function test_theAnchorMustBeWithinTheLagTheGateWalks() public {
        MockGateRelay long_ = new MockGateRelay(2100);
        // matured = 2093; block 77 is 2016 below it, block 76 is 2017
        _env(address(pool), false, address(0), 0, 0, address(long_), long_.at(77), keccak256("digest"), 6);
        script.wiringFor(deployer, "v1");
        _env(address(pool), false, address(0), 0, 0, address(long_), long_.at(76), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR is more than 2016 blocks below the matured anchor"));
        script.wiringFor(deployer, "v1");
    }

    /// A rerun over a landed gate does not hold the genesis anchor to the relay (it ages there: two weeks after the deploy it
    /// is over 2016 blocks below the matured anchor); the landed gate is judged by its code and immutables.
    function test_aLandedGateIsNotHeldToItsAgedAnchor() public {
        MockGateRelay long_ = new MockGateRelay(2100);
        _env(address(pool), false, address(0), 0, 0, address(long_), long_.at(76), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_GENESIS_ANCHOR is more than 2016 blocks below the matured anchor"));
        script.wiringFor(deployer, "v1", false);
        script.wiringFor(deployer, "v1", true);
        vm.etch(script.predictGate(deployer, "v1"), hex"00");
        script.wiringFor(deployer, "v1");
    }

    // ───────── confirmations floor on a live chain ─────────

    /// A live chain that is not mainnet keeps the floor of 12 and the default of 24; a test chain takes any count, 6 by default.
    function test_aLiveChainHasAConfirmationsFloorAndADefault() public {
        vm.chainId(10);
        _liveInstances();
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 6);
        vm.expectRevert(bytes("GATE_CONFIRMATIONS is below the floor for a live chain (12)"));
        script.wiringFor(deployer, "v1");
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 11);
        vm.expectRevert(bytes("GATE_CONFIRMATIONS is below the floor for a live chain (12)"));
        script.wiringFor(deployer, "v1");
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 12);
        assertEq(script.wiringFor(deployer, "v1").confirmations, 12);
        // none said: 24 on a live chain, 6 on a test chain
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 0);
        assertEq(script.wiringFor(deployer, "v1").confirmations, 24);
        vm.chainId(11155111);
        assertEq(script.wiringFor(deployer, "v1").confirmations, 6);
        // a test chain takes any value
        _env(address(pool), false, address(0), 0, 0, address(relay), relay.at(0), keccak256("digest"), 1);
        assertEq(script.wiringFor(deployer, "v1").confirmations, 1);
    }

    /// On Ethereum mainnet the count is the constant 24 (it becomes an immutable of the gate): GATE_CONFIRMATIONS may be left
    /// out or repeat it, and any other count is refused, the floor's own 12 and the range's 144 included.
    function test_mainnetFixesTheConfirmationsAt24() public {
        _liveEnv(); // chain id 1, the variable says 24
        assertEq(script.wiringFor(deployer, "v1").confirmations, 24);
        script.put("GATE_CONFIRMATIONS", bytes32(0)); // not said
        assertEq(script.wiringFor(deployer, "v1").confirmations, 24);
        uint256[5] memory others = [uint256(12), 23, 25, 48, 144];
        for (uint256 i; i < others.length; ++i) {
            script.put("GATE_CONFIRMATIONS", bytes32(others[i]));
            vm.expectRevert(bytes("on mainnet GATE_CONFIRMATIONS must be unset or 24 (the count is fixed in this script)"));
            script.wiringFor(deployer, "v1");
        }
        // below the floor the floor's own message comes first, and the count is refused either way
        script.put("GATE_CONFIRMATIONS", bytes32(uint256(6)));
        vm.expectRevert(bytes("GATE_CONFIRMATIONS is below the floor for a live chain (12)"));
        script.wiringFor(deployer, "v1");
        // the same counts pass on a live chain that is not mainnet
        vm.chainId(10);
        script.put("GATE_CONFIRMATIONS", bytes32(uint256(12)));
        assertEq(script.wiringFor(deployer, "v1").confirmations, 12);
    }

    // ───────── the SP1 verifier is a verifier, and not an owned one ─────────

    function test_aVerifierThatAcceptsAnEmptyProofIsRefused() public {
        sp1.setAcceptAll(true); // the mock accepts every proof
        vm.expectRevert(bytes("the SP1 verifier accepted an empty proof"));
        script.wiringFor(deployer, "v1");
    }

    // ───────── a real proof per key: pinned, accepted, and refused once tampered ─────────

    function test_aZeroSmokePinRefuses() public {
        bytes memory e = "";
        bytes memory x = "x";
        script.setSmoke(e, x, x, x);
        vm.expectRevert(bytes("no value is pinned in this script yet for the relay smoke proof"));
        script.wiringFor(deployer, "v1");
        script.setSmoke(x, e, x, x);
        vm.expectRevert(bytes("no value is pinned in this script yet for the relay smoke proof"));
        script.wiringFor(deployer, "v1");
        script.setSmoke(x, x, e, x);
        vm.expectRevert(bytes("no value is pinned in this script yet for the mint smoke proof"));
        script.wiringFor(deployer, "v1");
        script.setSmoke(x, x, x, e);
        vm.expectRevert(bytes("no value is pinned in this script yet for the mint smoke proof"));
        script.wiringFor(deployer, "v1");
    }

    /// The shipped SP1 pin is the pool suite's own "sp1-verifier" (DeployPoolV2 lands it), held to BridgeSP1Verifier's code.
    function test_theShippedSp1PinIsThePoolSuitesVerifier() public {
        DeployBridgeGate shipped = new DeployBridgeGate();
        DeployPoolV2 suite = new DeployPoolV2();
        bytes32 code = keccak256(type(BridgeSP1Verifier).runtimeCode);
        assertEq(shipped.sp1VerifierCodehashPin(), code, "gate pin = this build's BridgeSP1Verifier");
        assertEq(suite.sp1VerifierCodehash(), code, "suite pin = this build's BridgeSP1Verifier");
        assertEq(new ShippedGateFor(deployer).sp1VerifierPin(), suite.plan(deployer, "v1").sp1Verifier, "gate pin = the suite's address");
    }

    /// The shipped script pins the two real smoke proofs (BridgeGateRealProofs.t.sol runs them against the real verifier):
    /// the relay's and the mint's public values, and a 512-byte proof for each.
    function test_theShippedScriptPinsTheRealSmokeProofs() public {
        DeployBridgeGate shipped = new DeployBridgeGate();
        assertEq(shipped.relaySmokePublicValues().length, 352);
        assertEq(shipped.relaySmokeProof().length, 512);
        assertEq(shipped.mintSmokePublicValues().length, 672);
        assertEq(shipped.mintSmokeProof().length, 512);
    }

    function test_aVerifierThatRefusesTheRelaySmokeProofIsRefused() public {
        SmokeSP1 other = new SmokeSP1(); // knows no proof
        script.setPins(address(other), keccak256("relay-vkey"), keccak256("mint-vkey"));
        vm.expectRevert(bytes("the SP1 verifier refused the pinned relay smoke proof"));
        script.wiringFor(deployer, "v1");
    }

    function test_aVerifierThatRefusesTheMintSmokeProofIsRefused() public {
        SmokeSP1 other = new SmokeSP1();
        other.allow(keccak256("relay-vkey"), script.rPv(), script.rProof());
        script.setPins(address(other), keccak256("relay-vkey"), keccak256("mint-vkey"));
        vm.expectRevert(bytes("the SP1 verifier refused the pinned mint smoke proof"));
        script.wiringFor(deployer, "v1");
    }

    /// A proof pinned for the relay key does not stand in for the mint key.
    function test_theSmokeProofIsHeldToItsOwnKey() public {
        SmokeSP1 other = new SmokeSP1();
        other.allow(keccak256("relay-vkey"), script.rPv(), script.rProof());
        other.allow(keccak256("relay-vkey"), script.mPv(), script.mProof()); // the mint proof under the wrong key
        script.setPins(address(other), keccak256("relay-vkey"), keccak256("mint-vkey"));
        vm.expectRevert(bytes("the SP1 verifier refused the pinned mint smoke proof"));
        script.wiringFor(deployer, "v1");
    }

    /// Running out of the negative checks' gas is not a refusal: a verifier that burns it on a tampered proof is refused.
    function test_aVerifierThatRunsOutOfGasOnATamperedProofIsRefused() public {
        GasBurningSP1 burn = new GasBurningSP1();
        burn.allow(keccak256("relay-vkey"), script.rPv(), script.rProof());
        burn.allow(keccak256("mint-vkey"), script.mPv(), script.mProof());
        script.setPins(address(burn), keccak256("relay-vkey"), keccak256("mint-vkey"));
        vm.expectRevert(bytes("the SP1 verifier did not refuse a tampered proof with a reason: it ran out of gas or reverted bare"));
        script.wiringFor(deployer, "v1");
    }

    /// A matured anchor is a block the relay accepted, at or above its checkpoint: the parent links below the checkpoint have no height
    /// and no date, so a walk that ends on one is refused (the gate would otherwise settle on a block of height 0).
    function test_aMaturedAnchorBelowTheCheckpointIsRefused() public {
        BitcoinHeaderRelay r = _realRelay();
        GateAncestry a = new GateAncestry();
        assertEq(a.maturedAnchor(IGateRelay(address(r)), 0), r.anchorTip()); // the checkpoint itself
        vm.expectRevert(GateAncestry.UnanchoredReflection.selector);
        a.maturedAnchor(IGateRelay(address(r)), 1); // its parent: stored, but below the checkpoint
    }

    function test_aVerifierThatIgnoresTheProofBytesIsRefused() public {
        sp1.setIgnoreProof(true);
        vm.expectRevert(bytes("the SP1 verifier accepted a tampered relay proof"));
        script.wiringFor(deployer, "v1");
    }

    function test_aVerifierThatIgnoresThePublicValuesIsRefused() public {
        sp1.setIgnorePv(true);
        vm.expectRevert(bytes("the SP1 verifier accepted tampered relay public values"));
        script.wiringFor(deployer, "v1");
    }

    /// The mint key is tampered too: a verifier that is strict for the relay proof only is caught on the mint one.
    function test_theMintProofIsTamperedToo() public {
        SmokeSP1 other = new SmokeSP1();
        other.allow(keccak256("relay-vkey"), script.rPv(), script.rProof());
        other.allow(keccak256("mint-vkey"), script.mPv(), script.mProof());
        script.setPins(address(other), keccak256("relay-vkey"), keccak256("mint-vkey"));
        script.wiringFor(deployer, "v1"); // strict for both: passes
        other.setIgnoreProof(true);
        other.setIgnoreKey(keccak256("mint-vkey"));
        vm.expectRevert(bytes("the SP1 verifier accepted a tampered mint proof"));
        script.wiringFor(deployer, "v1");
        other.setIgnoreProof(false);
        other.setIgnorePv(true);
        vm.expectRevert(bytes("the SP1 verifier accepted tampered mint public values"));
        script.wiringFor(deployer, "v1");
    }

    function test_anOwnedVerifierGatewayIsRefused() public {
        OwnedVerifier gw = new OwnedVerifier();
        script.setPins(address(gw), keccak256("relay-vkey"), keccak256("mint-vkey"));
        vm.expectRevert(bytes("the SP1 verifier has an owner: pin a concrete, immutable verifier, not a gateway"));
        script.wiringFor(deployer, "v1");
    }

    function test_anUpgradeableProxyVerifierIsRefused() public {
        vm.store(address(sp1), 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, bytes32(uint256(uint160(address(0xabc)))));
        vm.expectRevert(bytes("the SP1 verifier is an upgradeable proxy"));
        script.wiringFor(deployer, "v1");
    }

    /// The gate's salt sits in the pool suite's namespace and is permissioned to the deployer (bytes 0..19) with the cross-chain flag off (byte 20).
    function test_theSaltIsPermissionedToTheDeployer() public {
        bytes32 s = script.saltOf(deployer, "v1", "bridge-gate");
        assertEq(address(bytes20(s)), deployer);
        assertEq(uint8(s[20]), 0);
        assertTrue(s != script.saltOf(deployer, "v1", "pool"));
        assertTrue(s != script.saltOf(deployer, "v2", "bridge-gate"));
        assertTrue(s != script.saltOf(makeAddr("other"), "v1", "bridge-gate"));
    }
}
