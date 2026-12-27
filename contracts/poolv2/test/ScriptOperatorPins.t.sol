// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ZkStack} from "../script/ZkStack.sol";
import {DeployPoolV2, SlowModePins} from "../script/DeployPoolV2.s.sol";
import {DeployBridgeGateGen2, BridgeGen2Pins} from "../script/DeployBridgeGateGen2.s.sol";
import {BridgeGen2Land} from "../script/BridgeGen2Land.sol";
import {PublishStream, IPublishedStream} from "../script/PublishStream.s.sol";
import {AttachTxbtc} from "../script/AttachTxbtc.s.sol";
import {DeployTaxisAdapter} from "../script/DeployTaxisAdapter.s.sol";
import {DeployHeaderRelay} from "../script/DeployHeaderRelay.s.sol";
import {RelayPinned} from "../script/RelayPinned.sol";
import {BitcoinHeaderRelayBase} from "../src/BitcoinHeaderRelay.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {ITaxisPool} from "../src/TaxisAdapter.sol";

/// TEST ONLY: a "stream" of no steps that counts the calls it is sent and keeps the selector of the last one.
contract OneCallStream {
    uint256 public calls;
    bytes4 public last;

    function STEPS() external pure returns (uint256) {
        return 0;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        calls++;
        last = bytes4(data);
        return abi.encode(bytes("state"));
    }
}

/// The operator scripts' own refusals: what the batch stack lands under (BridgeGen2Land), what a calls file may carry and where
/// it may go (PublishStream), which pool and relay a txBTC class is attached over (AttachTxbtc), the retired generation-zero
/// script (DeployTaxisAdapter), and the relay script's tag and headers file (DeployHeaderRelay). None of these tests reads a
/// process variable: the environment is shared by every test that runs beside them.
contract ScriptOperatorPinsTest is Test {
    string constant ONLY_V1 = "on mainnet POOL_V2_SALT_TAG must be unset or v1 (another tag is another set of addresses)";

    // ───────── the pin libraries ─────────

    /// The constants the other scripts read from the two libraries are the ones DeployPoolV2 and DeployBridgeGateGen2 answer
    /// with: one copy of each pin.
    function test_thePinLibrariesAreWhatTheDeployScriptsAnswer() public {
        DeployPoolV2 pool = new DeployPoolV2();
        assertEq(pool.zkFixture(), SlowModePins.ZK_FIXTURE);
        assertEq(pool.zkSalt(), SlowModePins.salt());
        assertEq(pool.zkStreamCodehash(), SlowModePins.ZK_STREAM_CODEHASH);
        assertEq(SlowModePins.salt(), keccak256(abi.encode("Tacit/PoolV2/SlowMode", "v1")));
        DeployBridgeGateGen2 gen2 = new DeployBridgeGateGen2();
        assertEq(gen2.batchStreamPin(), BridgeGen2Pins.BATCH_STREAM_PIN);
        assertEq(gen2.batchStreamCodehashPin(), BridgeGen2Pins.BATCH_STREAM_CODEHASH_PIN);
        assertEq(gen2.relayZirenKeyPin(), BridgeGen2Pins.RELAY_ZIREN_KEY_PIN);
        assertEq(gen2.mintZirenKeyPin(), BridgeGen2Pins.MINT_ZIREN_KEY_PIN);
        assertTrue(SlowModePins.ZK_STREAM_CODEHASH != BridgeGen2Pins.BATCH_STREAM_CODEHASH_PIN, "two streams, two codes");
    }

    // ───────── BridgeGen2Land: the pool's own salt and fixture ─────────

    /// The batch stack lands under the pool's zk salt and fixture and no other: the two variables may be left out or repeat
    /// them, and another fixture or salt is refused (it would be another stream, at another address).
    function test_theBatchStackTakesThePoolsSaltAndFixtureOnly() public {
        BridgeGen2Land land = new BridgeGen2Land();
        DeployPoolV2 pool = new DeployPoolV2();
        (string memory ref, bytes32 s) = land.poolsFixtureAndSalt(false, "", false, bytes32(0));
        assertEq(ref, pool.zkFixture());
        assertEq(s, pool.zkSalt());
        (ref, s) = land.poolsFixtureAndSalt(true, pool.zkFixture(), true, pool.zkSalt());
        assertEq(ref, pool.zkFixture());
        assertEq(s, pool.zkSalt());

        string memory fixture = pool.zkFixture();
        bytes32 salt = pool.zkSalt();
        vm.expectRevert(bytes("BRIDGE_GEN2_FIXTURE may only repeat the pool's fixture (DeployPoolV2 zkFixture): leave it out"));
        land.poolsFixtureAndSalt(true, "ziren-fri72/ziren-proving-run/packets-n2", false, bytes32(0));
        vm.expectRevert(bytes("BRIDGE_GEN2_FIXTURE may only repeat the pool's fixture (DeployPoolV2 zkFixture): leave it out"));
        land.poolsFixtureAndSalt(true, "", true, salt); // set and empty is not "left out"
        vm.expectRevert(bytes("BRIDGE_GEN2_SALT may only repeat the pool's zk salt (DeployPoolV2 zkSalt): leave it out"));
        land.poolsFixtureAndSalt(true, fixture, true, keccak256("another salt"));
        vm.expectRevert(bytes("BRIDGE_GEN2_SALT may only repeat the pool's zk salt (DeployPoolV2 zkSalt): leave it out"));
        land.poolsFixtureAndSalt(false, "", true, bytes32(0));
    }

    /// What a landing is held to on mainnet, the parts that need no landing: a stream anywhere but the pinned address, and
    /// code at the pinned address that is not the pinned code. (The landing itself against the pins is in
    /// ScriptLandedStreamPinsTest below.)
    function test_aLandingOffThePinsIsRefused() public {
        BridgeGen2Land land = new BridgeGen2Land();
        (bytes32 rk, bytes32 mk) = (BridgeGen2Pins.RELAY_ZIREN_KEY_PIN, BridgeGen2Pins.MINT_ZIREN_KEY_PIN);
        vm.expectRevert(bytes("the batch stream did not land at the pinned address (BATCH_STREAM_PIN)"));
        land.heldToGen2Pins(address(0xdead), rk, mk);
        vm.expectRevert(bytes("the landed batch stream's code is not the pinned code (BATCH_STREAM_CODEHASH_PIN)"));
        land.heldToGen2Pins(BridgeGen2Pins.BATCH_STREAM_PIN, rk, mk); // nothing there
        vm.etch(BridgeGen2Pins.BATCH_STREAM_PIN, hex"6001600055");
        vm.expectRevert(bytes("the landed batch stream's code is not the pinned code (BATCH_STREAM_CODEHASH_PIN)"));
        land.heldToGen2Pins(BridgeGen2Pins.BATCH_STREAM_PIN, rk, mk);
    }

    // ───────── PublishStream: one selector, and on mainnet the suite's streams ─────────

    string constant NOT_BEGIN = "the calls file's call data is not a begin(bytes,bytes32) call";

    /// The one selector a calls file may carry is the stream's `begin(bytes,bytes32)`: by its signature, by the interface, and
    /// in the committed calls file of the bridge's smoke batch.
    function test_theBeginSelectorIsTheStreams() public {
        PublishStream p = new PublishStream();
        assertEq(p.BEGIN(), bytes4(0x855c6b8a));
        assertEq(p.BEGIN(), bytes4(keccak256("begin(bytes,bytes32)")));
        assertEq(p.BEGIN(), IPublishedStream.begin.selector);
        string memory calls = "test/fixtures/bridge-gen2/batch/calls";
        if (!vm.exists(calls)) return; // the real proof is not in this checkout
        (bytes memory beginData, bytes[] memory chunks) = p.read(calls);
        assertEq(bytes4(beginData), p.BEGIN(), "the committed calls file opens with begin");
        assertGt(chunks.length, 0);
        p.digestOf(beginData);
    }

    /// Call data with any other selector is not sent: `digestOf` and `publish` both refuse it, and the target gets no call.
    function test_aCallsFileWithAnotherCallIsNotSent() public {
        PublishStream p = new PublishStream();
        OneCallStream s = new OneCallStream();
        bytes[] memory none = new bytes[](0);
        bytes32 digest = keccak256("a digest");
        bytes memory begin = abi.encodeWithSelector(p.BEGIN(), bytes("chunk"), digest);
        assertEq(p.digestOf(begin), digest);
        p.publish(address(s), begin, none);
        assertEq(s.calls(), 1);
        assertEq(s.last(), bytes4(0x855c6b8a));

        // the same arguments under other selectors: a token transfer, the stream's own step, and no selector at all
        bytes memory transfer = abi.encodeWithSignature("transfer(address,uint256)", address(this), uint256(1), bytes32(0));
        bytes memory step = abi.encodeWithSelector(IPublishedStream.step.selector, uint256(0), bytes("state"), bytes("chunk"));
        bytes memory bare = abi.encode(bytes32(0), bytes32(0), digest);
        bytes[3] memory others = [transfer, step, bare];
        for (uint256 i; i < others.length; ++i) {
            vm.expectRevert(bytes(NOT_BEGIN));
            p.digestOf(others[i]);
            vm.expectRevert(bytes(NOT_BEGIN));
            p.publish(address(s), others[i], none);
        }
        assertEq(s.calls(), 1, "nothing but the begin call reached the target");
        vm.expectRevert(bytes("not a begin call"));
        p.digestOf(hex"855c6b8a");
        // a target with no code is named first, as before
        vm.expectRevert(bytes("no code at STREAM"));
        p.publish(address(0xdead), transfer, none);
    }

    /// On Ethereum mainnet a stream is one of the suite's two by its code hash; code of any other hash, and no code, are not.
    /// Other chains take every address (a test publishes to a stream of its own).
    function test_mainnetPublishesToNoOtherCode() public {
        PublishStream p = new PublishStream();
        OneCallStream s = new OneCallStream();
        assertTrue(p.isSuiteStream(address(s), 31337));
        assertTrue(p.isSuiteStream(address(s), 11155111));
        assertTrue(p.isSuiteStream(address(0xdead), 10));
        assertFalse(p.isSuiteStream(address(s), 1));
        assertFalse(p.isSuiteStream(address(0xdead), 1));
        assertFalse(p.isSuiteStream(address(p), 1));
        // the pinned ADDRESS with other code is not the stream either: the address and the code hash are both held
        vm.etch(BridgeGen2Pins.BATCH_STREAM_PIN, address(s).code);
        assertFalse(p.isSuiteStream(BridgeGen2Pins.BATCH_STREAM_PIN, 1));
        vm.etch(SlowModePins.ZK_STREAM, address(s).code);
        assertFalse(p.isSuiteStream(SlowModePins.ZK_STREAM, 1));
    }

    // ───────── AttachTxbtc: the suite's own pool and relay ─────────

    /// Off a test chain the pool is the one DeployPoolV2 lands for the deployer and the tag: another address, the same
    /// deployer's pool under another tag, and another deployer's pool are refused. A test chain takes any pool.
    function test_attachTakesOnlyTheSuitesPoolOnALiveChain() public {
        AttachTxbtc a = new AttachTxbtc();
        DeployPoolV2 suite = new DeployPoolV2();
        address d = makeAddr("deployer");
        address suitePool = suite.predict(d, suite.saltOf(d, "v1", "pool"));
        address otherTag = suite.predict(d, suite.saltOf(d, "v2", "pool"));
        address other = makeAddr("another deployer");
        address othersPool = suite.predict(other, suite.saltOf(other, "v1", "pool"));
        assertTrue(suitePool != otherTag && suitePool != othersPool);
        bytes memory notSuites = bytes("POOL_V2 is not the suite's pool (a live chain takes no other)");

        uint256[2] memory live = [uint256(1), 10];
        for (uint256 i; i < live.length; ++i) {
            vm.chainId(live[i]);
            a.requireSuitePool(suite, suitePool, d, "v1");
            vm.expectRevert(notSuites);
            a.requireSuitePool(suite, address(0xbeef), d, "v1");
            vm.expectRevert(notSuites);
            a.requireSuitePool(suite, otherTag, d, "v1");
            vm.expectRevert(notSuites);
            a.requireSuitePool(suite, othersPool, d, "v1");
            vm.expectRevert(notSuites);
            a.requireSuitePool(suite, suitePool, other, "v1");
        }
        vm.chainId(31337);
        a.requireSuitePool(suite, address(0xbeef), d, "v1");
        vm.chainId(11155111);
        a.requireSuitePool(suite, othersPool, d, "v1");
    }

    /// The relay a live chain's gate is held to is the suite's, at the address DeployHeaderRelay lands for the deployer and
    /// the tag: HEADER_RELAY may be left out or repeat it.
    function test_attachTakesOnlyTheSuitesRelay() public {
        AttachTxbtc a = new AttachTxbtc();
        DeployPoolV2 suite = new DeployPoolV2();
        address d = makeAddr("deployer");
        address relay = new DeployHeaderRelay().predictRelay(d, "v1");
        assertEq(a.suiteRelay(suite, d, "v1", address(0)), relay, "the relay script's own prediction");
        assertEq(a.suiteRelay(suite, d, "v1", relay), relay);
        vm.expectRevert(bytes("HEADER_RELAY is not the suite's relay (a live chain takes no other)"));
        a.suiteRelay(suite, d, "v1", address(0xbeef));
        assertTrue(a.suiteRelay(suite, d, "v2", address(0)) != relay);
    }

    // ───────── DeployTaxisAdapter: retired ─────────

    /// The generation-zero adapter script lands nothing off a test chain: `attach` (which `run` calls) refuses before it
    /// reads the pool; on a test chain it goes on to its first check.
    function test_theRetiredAdapterScriptRefusesEveryLiveChain() public {
        DeployTaxisAdapter s = new DeployTaxisAdapter();
        ShieldedPoolV2 pool = ShieldedPoolV2(payable(address(0x1234)));
        ITaxisPool taxis = ITaxisPool(address(0x5678));
        uint256[4] memory live = [uint256(1), 10, 8453, 42161];
        for (uint256 i; i < live.length; ++i) {
            vm.chainId(live[i]);
            assertFalse(s.isTestChain(live[i]));
            vm.expectRevert(bytes("DeployTaxisAdapter is retired (txBTC generation zero): test chains only"));
            s.attach(pool, taxis);
        }
        uint256[4] memory tests = [uint256(31337), 11155111, 17000, 560048];
        for (uint256 i; i < tests.length; ++i) {
            vm.chainId(tests[i]);
            assertTrue(s.isTestChain(tests[i]));
            vm.expectRevert(bytes("POOL_V2 has no code"));
            s.attach(pool, taxis);
        }
    }

    // ───────── the salt tag, in each script that reads it ─────────

    /// POOL_V2_SALT_TAG moves every CREATE3 address of the suite, so on mainnet it is "v1" in the three scripts that read it
    /// (the pool's, the relay's and the gate's; AttachTxbtc reads the pool script's).
    function test_mainnetTakesOnlyTheTagV1InEveryScript() public {
        DeployHeaderRelay relay = new DeployHeaderRelay();
        DeployPoolV2 pool = new DeployPoolV2();
        assertEq(relay.tagOf("v1", 1), "v1");
        assertEq(pool.tagOf("v1", 1), "v1");
        assertEq(relay.tagOf("seat-test", 31337), "seat-test");
        assertEq(pool.tagOf("seat-test", 17000), "seat-test");
        vm.expectRevert(bytes(ONLY_V1));
        relay.tagOf("v2", 1);
        vm.expectRevert(bytes(ONLY_V1));
        relay.tagOf("", 1);
        vm.expectRevert(bytes(ONLY_V1));
        pool.tagOf("v2", 1);
        // the tag is in the address: another tag is another relay
        address d = makeAddr("deployer");
        assertTrue(relay.predictRelay(d, "v1") != relay.predictRelay(d, "v2"));
    }

    // ───────── DeployHeaderRelay: the checkpoint's headers from a file ─────────

    /// The committed headers of the pinned checkpoint's epoch, read as RELAY_EPOCH_HEADERS_FILE reads them, build the pinned
    /// checkpoint (the text is 196,002 bytes: more than Linux takes in one variable).
    function test_theHeadersFileBuildsThePinnedCheckpoint() public {
        DeployHeaderRelay relay = new DeployHeaderRelay();
        string memory file = "test/fixtures/relay-epoch-headers-981000.hex";
        assertGt(bytes(vm.readFile(file)).length, 131_072, "over one variable's size on Linux");
        bytes memory headers = relay.headersIn(file);
        assertEq(headers.length, 1225 * 80);
        (BitcoinHeaderRelayBase.Checkpoint memory c,,) = relay.checkpointFrom(headers, RelayPinned.HEIGHT, RelayPinned.WORK);
        assertEq(c.hash, RelayPinned.HASH);
        assertEq(c.height, RelayPinned.HEIGHT);
        assertEq(c.target, RelayPinned.TARGET);
        assertEq(uint256(c.timestamp), RelayPinned.TIMESTAMP);
        assertEq(uint256(c.epochStartTimestamp), RelayPinned.EPOCH_START_TIMESTAMP);
    }
}

/// TEST ONLY: lands the pool's own zk shrink stack as DeployPoolV2 does (ZkStack._landZk under the pool's fixture and salt).
contract LandsPoolStream is ZkStack {
    function land() external returns (address) {
        return _landZk(SlowModePins.ZK_FIXTURE, SlowModePins.salt()).stream;
    }
}

/// The two streams as the scripts land them, against the pins the operator scripts hold a mainnet run to. Both stacks are
/// landed here through the CREATE2 factory under the pool's own salt, from the artifacts (vm.getCode: a full build must have
/// run), so this is slow. Skipped while the bridge's real proof fixtures are not in the checkout.
contract ScriptLandedStreamPinsTest is Test {
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes constant FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    BridgeGen2Land land;
    address poolStream;
    address batchStream;
    address batchS0;
    bytes32 relayKey;
    bytes32 mintKey;

    function setUp() public {
        string memory gf = "test/fixtures/bridge-gen2/guests.json";
        if (!vm.exists(gf)) vm.skip(true);
        string memory g = vm.readFile(gf);
        if (!vm.keyExistsJson(g, ".batch")) vm.skip(true);
        if (BridgeGen2Pins.BATCH_STREAM_PIN == address(0)) vm.skip(true);
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_CODE);
        poolStream = new LandsPoolStream().land();
        land = new BridgeGen2Land();
        (string memory ref, bytes32 s) = land.poolsFixtureAndSalt(false, "", false, bytes32(0));
        ZkStack.Zk memory b = land.landBatch(ref, s, g);
        batchStream = b.stream;
        batchS0 = b.stages[0];
        relayKey = land.zirenKey(g, ".relay");
        mintKey = land.zirenKey(g, ".mint");
    }

    /// What BridgeGen2Land lands under the pool's salt and fixture is what DeployBridgeGateGen2 pins, so its mainnet run goes
    /// through; and each thing that is not the pinned one is named.
    function test_theLandingIsHeldToTheGateScriptsPins() public {
        vm.chainId(1);
        land.heldToGen2Pins(batchStream, relayKey, mintKey);

        vm.expectRevert(bytes("the batch stream did not land at the pinned address (BATCH_STREAM_PIN)"));
        land.heldToGen2Pins(poolStream, relayKey, mintKey); // a real stream of the suite, and not the batch guest's
        vm.expectRevert(bytes("guests.json's relay key is not the pinned one (RELAY_ZIREN_KEY_PIN)"));
        land.heldToGen2Pins(batchStream, mintKey, mintKey);
        vm.expectRevert(bytes("guests.json's relay key is not the pinned one (RELAY_ZIREN_KEY_PIN)"));
        land.heldToGen2Pins(batchStream, bytes32(uint256(relayKey) ^ 1), mintKey);
        vm.expectRevert(bytes("guests.json's mint key is not the pinned one (MINT_ZIREN_KEY_PIN)"));
        land.heldToGen2Pins(batchStream, relayKey, relayKey);
        vm.expectRevert(bytes("guests.json's mint key is not the pinned one (MINT_ZIREN_KEY_PIN)"));
        land.heldToGen2Pins(batchStream, relayKey, bytes32(uint256(mintKey) ^ 1));
        // the pinned address holding other code (the pool stream's, a real stream) is not the pinned stream
        vm.etch(batchStream, poolStream.code);
        vm.expectRevert(bytes("the landed batch stream's code is not the pinned code (BATCH_STREAM_CODEHASH_PIN)"));
        land.heldToGen2Pins(batchStream, relayKey, mintKey);
    }

    /// PublishStream on mainnet takes the two streams the suite lands, by their code, and nothing else of the same stacks: a
    /// stage has code and is not a stream.
    function test_mainnetPublishesToTheSuitesTwoStreams() public {
        PublishStream p = new PublishStream();
        assertEq(poolStream.codehash, SlowModePins.ZK_STREAM_CODEHASH, "the pool's stream is the pinned code");
        assertEq(batchStream.codehash, BridgeGen2Pins.BATCH_STREAM_CODEHASH_PIN, "the batch stream is the pinned code");
        assertTrue(p.isSuiteStream(poolStream, 1));
        assertTrue(p.isSuiteStream(batchStream, 1));
        assertTrue(batchS0.code.length != 0);
        assertFalse(p.isSuiteStream(batchS0, 1));
        assertFalse(p.isSuiteStream(FACTORY, 1));
        // each stream's code at another address is another creation, and each at the other's address is not that stream
        assertEq(poolStream, SlowModePins.ZK_STREAM, "the pool's stream lands at the pinned address");
        assertEq(batchStream, BridgeGen2Pins.BATCH_STREAM_PIN, "the batch stream lands at the pinned address");
        address twin = makeAddr("the pool stream's code elsewhere");
        vm.etch(twin, poolStream.code);
        assertEq(twin.codehash, SlowModePins.ZK_STREAM_CODEHASH);
        assertFalse(p.isSuiteStream(twin, 1));
        vm.etch(twin, batchStream.code);
        assertFalse(p.isSuiteStream(twin, 1));
        bytes memory poolCode = poolStream.code;
        vm.etch(poolStream, batchStream.code);
        vm.etch(batchStream, poolCode);
        assertFalse(p.isSuiteStream(poolStream, 1));
        assertFalse(p.isSuiteStream(batchStream, 1));
    }
}
