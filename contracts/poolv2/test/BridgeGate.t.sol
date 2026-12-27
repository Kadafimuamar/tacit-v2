// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, Vm} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {HasherStack} from "./HasherStack.sol";
import {BridgeGate, IGateProofVerifier, IGateRelay} from "../src/BridgeGate.sol";
import {FlagVerifier, MockToken} from "./PoolV2Mocks.sol";
import {MockSP1, MockGateRelay} from "./BridgeGateMocks.sol";
import {GateRead} from "./GateRead.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {IGateAncestry} from "../src/GateInterfaces.sol";
import {ERC20} from "solady/tokens/ERC20.sol";

/// A token that charges 1% on every transfer once `fee` is switched on (a listed token can start doing this later).
contract SwitchableFeeToken is ERC20 {
    bool public fee;

    function name() public pure override returns (string memory) {
        return "Sw";
    }

    function symbol() public pure override returns (string memory) {
        return "SW";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setFee(bool f) external {
        fee = f;
    }

    function _afterTokenTransfer(address from, address to, uint256 amount) internal override {
        if (fee && from != address(0) && to != address(0) && amount >= 100) _burn(to, amount / 100);
    }
}

/// A token whose approve refuses to move from one non-zero allowance to another (as USDT does).
contract StrictApproveToken is MockToken {
    function approve(address spender, uint256 amount) public override returns (bool) {
        require(amount == 0 || allowance(msg.sender, spender) == 0, "approve from non-zero");
        return super.approve(spender, amount);
    }
}

/// A verifier that, when asked to verify, calls back into the gate (it is called as a view, so the call back is a static
/// one) and, if that call fails, fails with the same data: the test reads what the gate said to the re-entry.
contract ReentrantSP1 is IGateProofVerifier {
    address public target;
    bytes public data;

    function arm(address t, bytes calldata d) external {
        (target, data) = (t, d);
    }

    function verifyProof(bytes32, bytes calldata, bytes calldata) external view override {
        if (target == address(0)) return;
        (bool ok, bytes memory ret) = target.staticcall(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

contract BridgeGateTest is Test {
    using GateRead for BridgeGate;

    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant TXBTC = 5;
    uint256 constant UNIT = 1e10;
    uint256 constant CONF = 6;
    bytes32 constant RELAY_KEY = keccak256("relay-vkey");
    bytes32 constant MINT_KEY = keccak256("mint-vkey");
    bytes32 constant GENESIS_DIGEST = keccak256("genesis");
    /// Where the lane stands when a test begins: `setUp` has made the gate's first attestation (`_openLane`), from the genesis
    /// anchor (relay block 10) to relay block OPENED, and it left this digest.
    uint256 constant OPENED = 12;
    bytes32 constant OPENED_DIGEST = keccak256("lane opened");
    bytes32 constant DEST = keccak256("bitcoin-note-leaf");
    bytes32 constant EMPTY_MEMO_HASH = keccak256("");

    Poseidon2Hasher hasher;
    FlagVerifier verifier;
    ShieldedPoolV2 pool;
    MockToken token;
    MockSP1 sp1;
    MockGateRelay relay;
    BridgeGate gate;
    IGateAncestry walker;
    address alice = makeAddr("alice");
    address relayer = makeAddr("relayer");
    bytes32 ethId;
    bytes32 tokId;

    function setUp() public {
        vm.warp(1_750_000_000);
        // An Ethereum block number. The gate's lane clock starts at zero, so a new gate is closed on any chain past its first
        // MAX_LANE_STALE blocks; at a test chain's block 1 it would not be.
        vm.roll(24_000_000);
        hasher = HasherStack.make();
        verifier = new FlagVerifier();
        token = new MockToken();
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(TXBTC, address(token), UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), cfg);
        sp1 = new MockSP1();
        walker = new GateAncestry();
        relay = new MockGateRelay(40);
        // genesis anchor = block 10; the matured anchor is tip - CONF = block 33
        gate = _newGate(); // the matured anchor (block 33) has stood on the relay for the dwell
        ethId = gate.bridgeIdFor(address(0));
        tokId = gate.bridgeIdFor(address(token));
        _openLane(gate); // the first attestation: the gate takes cross-outs from here
        vm.deal(alice, 100 ether);
        token.mint(alice, 1000 ether);
        vm.startPrank(alice);
        pool.shield{value: 5 ether}(ETH, 5e8, 42, "");
        token.approve(address(pool), type(uint256).max);
        pool.shield(TXBTC, 5e8, 43, "");
        vm.stopPrank();
    }

    // ───────── helpers ─────────

    /// Notes the relay's matured anchor, lets the dwell pass, and notes again: the anchor is then the settled one.
    function _settle(BridgeGate g) internal {
        g.noteAnchor();
        vm.roll(block.number + g.ANCHOR_DWELL());
        g.noteAnchor();
    }

    /// A new gate over the test's pool and relay as a deployment leaves it: the genesis anchor is relay block 10, the matured
    /// anchor (block 33) is settled, and nothing is attested, so its lane is closed.
    function _newGate() internal returns (BridgeGate g) {
        g = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        _settle(g);
    }

    /// The first attestation of a gate over `relay` whose genesis anchor is block 10 and whose anchor is settled: a batch of
    /// the two blocks after the genesis anchor. It takes in no cross-out, as on the real gate (none is taken before it). The
    /// lane is open from here. Its roots are its own, so "pool-root" and "burn-root" are known only once a test attests them.
    function _openLane(BridgeGate g) internal {
        BridgeGate.ReflectionPV memory r;
        r.chainBinding = g.CHAIN_BINDING();
        r.priorDigest = GENESIS_DIGEST;
        r.newDigest = OPENED_DIGEST;
        r.bitcoinPrevHash = relay.at(10);
        r.bitcoinTipHash = relay.at(OPENED);
        r.bitcoinHeight = uint64(relay.blockHeight(relay.at(OPENED)));
        r.bitcoinPoolRoot = keccak256("pool-root of the first attestation");
        r.bitcoinBurnRoot = keccak256("burn-root of the first attestation");
        g.attestReflection(abi.encode(r), "");
    }

    function _tx(uint256 asset, uint256 nf, uint64 units, bytes32 dest)
        internal
        view
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = pool.root();
        t.asset = asset;
        t.nf = [nf, uint256(0)];
        t.recipient = address(gate);
        t.caller = address(gate);
        t.exit = units;
        t.exitData = abi.encode(dest);
    }

    function _out(uint256 asset, uint256 nf, uint64 units) internal returns (bytes32 claimId) {
        vm.prank(alice);
        claimId = gate.crossOut(_tx(asset, nf, units, DEST));
        skip(15 minutes); // old enough for an attestation to take it in
    }

    function _reflection(bytes32 prior, bytes32 prev, bytes32 tip, uint64 height, uint64 count)
        internal
        view
        returns (BridgeGate.ReflectionPV memory r)
    {
        r.chainBinding = gate.CHAIN_BINDING();
        r.priorDigest = prior;
        r.newDigest = keccak256(abi.encode("digest", height));
        r.bitcoinPrevHash = prev;
        r.bitcoinTipHash = tip;
        r.bitcoinHeight = uint64(relay.blockHeight(tip)); // the guest commits the tip's real height
        r.bitcoinPoolRoot = keccak256("pool-root");
        r.bitcoinBurnRoot = keccak256("burn-root");
        r.crossOutCount = count;
        r.crossOutHash = gate.crossOutHashAt(count);
        // a cutoff that covers exactly the prefix
        r.crossOutCutoff = count == 0 ? 0 : gate.crossOutTimeAt(count - 1);
    }

    /// The batch that follows the lane as it stands: from the gate's own digest and last attested block to `tip`.
    function _next(bytes32 tip, uint64 height, uint64 count) internal view returns (BridgeGate.ReflectionPV memory) {
        return _reflection(gate.knownReflectionDigest(), gate.lastReflectionBlockHash(), tip, height, count);
    }

    /// Attests the batch that follows the lane up to the matured anchor (block 33), with the first `count` cross-outs.
    function _attest(uint64 count) internal {
        gate.attestReflection(abi.encode(_next(relay.at(33), 100, count)), "");
    }

    function _mint(bytes32 bridgeId, bytes32 burnId, uint64 unitsOut, uint64 fee, uint256 inner)
        internal
        view
        returns (BridgeGate.Mint memory m)
    {
        m = BridgeGate.Mint(bridgeId, burnId, unitsOut, fee, inner, EMPTY_MEMO_HASH, address(0));
    }

    /// A mint whose burn committed to a specific memo.
    function _mintWithMemo(bytes32 bridgeId, bytes32 burnId, uint64 unitsOut, uint64 fee, uint256 inner, bytes memory memo)
        internal
        pure
        returns (BridgeGate.Mint memory m)
    {
        m = BridgeGate.Mint(bridgeId, burnId, unitsOut, fee, inner, keccak256(memo), address(0));
    }

    function _mintPV(BridgeGate.Mint[] memory ms) internal view returns (bytes memory) {
        return abi.encode(
            BridgeGate.MintPV(1, gate.CHAIN_BINDING(), keccak256("burn-root"), keccak256("pool-root"), ms)
        );
    }

    function _one(BridgeGate.Mint memory m) internal pure returns (BridgeGate.Mint[] memory ms) {
        ms = new BridgeGate.Mint[](1);
        ms[0] = m;
    }

    function _memos(uint256 n) internal pure returns (bytes[] memory b) {
        b = new bytes[](n);
    }

    // ───────── listing ─────────

    function test_listScopedId() public view {
        assertEq(
            ethId, sha256(abi.encodePacked("tacit-evm-token-v2", uint64(block.chainid), address(gate), address(0)))
        );
        assertEq(tokId, gate.bridgeIdFor(address(token)));
        assertTrue(ethId != tokId);
    }

    /// Nothing is listed at the gate: a new gate has recorded no asset, and an asset's first cross-out records its id, once.
    function test_theFirstCrossOutOfAnAssetRecordsItsIdOnce() public {
        assertEq(gate.poolAssetOf(ethId), 0);
        assertEq(gate.poolAssetOf(tokId), 0);
        vm.expectEmit(address(gate));
        emit BridgeGate.Listed(ethId, address(0), ETH);
        _out(ETH, 11, 1e8);
        assertEq(gate.poolAssetOf(ethId), ETH);
        assertEq(gate.poolAssetOf(tokId), 0); // each asset on its own
        // a second cross-out of the asset records nothing again
        vm.recordLogs();
        _out(ETH, 12, 1e8);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != BridgeGate.Listed.selector);
        }
        assertEq(gate.poolAssetOf(ethId), ETH);
        vm.expectEmit(address(gate));
        emit BridgeGate.Listed(tokId, address(token), TXBTC);
        _out(TXBTC, 13, 1e8);
        assertEq(gate.poolAssetOf(tokId), TXBTC);
        assertEq(gate.poolAssetOf(ethId), ETH);
    }

    /// The gate is not tied to ETH: on a pool that does not list ETH it is built all the same and takes the pool's assets.
    function test_aGateOfAPoolWithoutEthTakesThatPoolsAssets() public {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(TXBTC, address(token), UNIT);
        ShieldedPoolV2 p2 = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), cfg);
        BridgeGate g = new BridgeGate(p2, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        _settle(g);
        _openLane(g); // its first attestation: no gate takes a cross-out before it
        token.mint(alice, 10 ether);
        vm.startPrank(alice);
        token.approve(address(p2), type(uint256).max);
        p2.shield(TXBTC, 2e8, 96, "");
        vm.stopPrank();
        ShieldedPoolV2.Transaction memory t;
        t.root = p2.root();
        t.asset = TXBTC;
        t.nf = [uint256(51), uint256(0)];
        t.recipient = address(g);
        t.caller = address(g);
        t.exit = 1e8;
        t.exitData = abi.encode(DEST);
        g.crossOut(t);
        assertEq(g.escrowUnits(g.bridgeIdFor(address(token))), 1e8);
        assertEq(g.poolAssetOf(g.bridgeIdFor(address(token))), TXBTC);
        // ETH is no asset of that pool: the pool refuses it
        t.asset = ETH;
        t.nf = [uint256(52), uint256(0)];
        vm.expectRevert(ShieldedPoolV2.UnknownAsset.selector);
        g.crossOut(t);
    }

    /// A token the pool lists after the gate was built crosses out with no step at the gate, into escrow of its own.
    function test_aTokenThePoolListsLaterCrossesWithNoListingStep() public {
        MockToken t3 = new MockToken();
        ShieldedPoolV2.Transaction memory t = _tx(uint256(keccak256("not a pool asset")) % pool.R(), 40, 1, DEST);
        vm.expectRevert(ShieldedPoolV2.UnknownAsset.selector); // not on the pool: the pool's own refusal
        gate.crossOut(t);
        vm.prank(makeAddr("anyone"));
        uint256 asset = pool.register(address(t3));
        t3.mint(alice, 10 ether);
        vm.startPrank(alice);
        t3.approve(address(pool), type(uint256).max);
        pool.shield(asset, 3e8, 98, "");
        vm.stopPrank();
        bytes32 id = gate.bridgeIdFor(address(t3));
        vm.expectEmit(address(gate));
        emit BridgeGate.Listed(id, address(t3), asset);
        gate.crossOut(_tx(asset, 41, 2e8, DEST));
        assertEq(gate.poolAssetOf(id), asset);
        assertEq(gate.escrowUnits(id), 2e8);
        assertEq(gate.escrowUnits(ethId), 0);
        assertEq(gate.escrowUnits(tokId), 0);
        assertEq(t3.balanceOf(address(gate)), 2 ether);
        // and it mints back from that escrow
        skip(15 minutes);
        _attest(1);
        gate.bridgeMint(_mintPV(_one(_mint(id, keccak256("burn-t3"), 1e8, 0, 774))), "", _memos(1));
        assertEq(gate.escrowUnits(id), 1e8);
    }

    /// A cross-out that fails records nothing: the asset's id is recorded only by a cross-out that went through.
    function test_aFailedFirstCrossOutRecordsNothing() public {
        verifier.set(false);
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 11, 1e8, DEST);
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        gate.crossOut(t);
        assertEq(gate.poolAssetOf(ethId), 0);
        // so a mint that names the id is refused: nothing of that asset was ever crossed out
        verifier.set(true);
        _out(TXBTC, 12, 1e8);
        _attest(1);
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn-none"), 1, 0, 775)));
        vm.expectRevert(BridgeGate.NotListed.selector);
        gate.bridgeMint(pv, "", _memos(1));
    }

    /// Every pool asset has its own escrow and nothing more: a token that starts to misbehave fails its own mints, and
    /// the mints of every other asset go on, each from its own escrow.
    function test_aTokenThatBreaksFailsOnlyItsOwnMints() public {
        SwitchableFeeToken sw = new SwitchableFeeToken();
        uint256 asset = pool.register(address(sw));
        bytes32 swId = gate.bridgeIdFor(address(sw));
        sw.mint(alice, 10 ether);
        vm.startPrank(alice);
        sw.approve(address(pool), type(uint256).max);
        pool.shield(asset, 2e8, 97, "");
        vm.stopPrank();
        _out(ETH, 11, 1e8);
        _out(asset, 42, 2e8);
        _attest(2);
        sw.setFee(true); // from here the token delivers less than it is asked to
        // its own mint fails, alone or in a batch with another asset's
        bytes memory pv = _mintPV(_one(_mint(swId, keccak256("burn-sw"), 1e8, 0, 771)));
        vm.expectRevert(ShieldedPoolV2.ShortArrival.selector);
        gate.bridgeMint(pv, "", _memos(1));
        BridgeGate.Mint[] memory both = new BridgeGate.Mint[](2);
        both[0] = _mint(ethId, keccak256("burn-eth"), 1e8, 0, 772);
        both[1] = _mint(swId, keccak256("burn-sw"), 1e8, 0, 771);
        pv = _mintPV(both);
        vm.expectRevert(ShieldedPoolV2.ShortArrival.selector);
        gate.bridgeMint(pv, "", _memos(2));
        // and it cannot be paid out of ETH's escrow: a mint of its id for more than was crossed out for it is refused
        pv = _mintPV(_one(_mint(swId, keccak256("burn-sw-2"), 2e8 + 1, 0, 773)));
        vm.expectRevert(BridgeGate.InsufficientEscrow.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // ETH's mint, proved on its own, goes through: nothing of the failed calls stayed
        assertEq(gate.escrowUnits(ethId), 1e8);
        assertEq(gate.escrowUnits(swId), 2e8);
        assertFalse(gate.minted(keccak256("burn-eth")));
        gate.bridgeMint(_mintPV(_one(_mint(ethId, keccak256("burn-eth"), 1e8, 0, 772))), "", _memos(1));
        assertEq(gate.escrowUnits(ethId), 0);
        assertEq(gate.escrowUnits(swId), 2e8);
        assertTrue(gate.minted(keccak256("burn-eth")));
        assertFalse(gate.minted(keccak256("burn-sw")));
    }

    function test_idsDifferPerGate() public {
        BridgeGate other =
            new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        assertTrue(other.bridgeIdFor(address(0)) != gate.bridgeIdFor(address(0)));
    }

    // ───────── crossOut ─────────

    function test_crossOutEth() public {
        bytes32 claimId = _out(ETH, 11, 1e8);
        assertEq(claimId, keccak256(abi.encodePacked(uint16(1), DEST, uint256(11), ethId)));
        assertEq(address(gate).balance, 1 ether);
        assertEq(gate.escrowUnits(ethId), 1e8);
        assertEq(pool.held(ETH), 4e8);
        uint64 at = uint64(block.timestamp - 15 minutes);
        assertEq(
            gate.crossOutHashAt(1), keccak256(abi.encodePacked(gate.CHAIN_BINDING(), bytes32(0), claimId, DEST, ethId, uint64(1e8), at))
        );
        assertEq(gate.crossOutTimeAt(0), at);
        assertEq(gate.crossOutCount(), 1);
    }

    function test_crossOutToken() public {
        bytes32 claimId = _out(TXBTC, 12, 2e8);
        assertEq(token.balanceOf(address(gate)), 2 ether);
        assertEq(gate.escrowUnits(tokId), 2e8);
        assertEq(
            gate.crossOutHashAt(1),
            keccak256(
                abi.encodePacked(gate.CHAIN_BINDING(), bytes32(0), claimId, DEST, tokId, uint64(2e8), uint64(block.timestamp - 15 minutes))
            )
        );
    }

    function test_crossOutEmitsEvent() public {
        bytes32 claimId = keccak256(abi.encodePacked(uint16(1), DEST, uint256(11), ethId));
        vm.expectEmit(address(gate));
        emit BridgeGate.CrossOutRecorded(claimId, DEST, ethId, 1e8);
        _out(ETH, 11, 1e8);
    }

    function test_crossOutRefusals() public {
        ShieldedPoolV2.Transaction memory t;

        t = _tx(ETH, 11, 1e8, DEST);
        t.recipient = alice;
        vm.expectRevert(BridgeGate.NotForThisGate.selector);
        gate.crossOut(t);
        t = _tx(ETH, 11, 1e8, DEST);
        t.caller = address(0);
        vm.expectRevert(BridgeGate.NotForThisGate.selector);
        gate.crossOut(t);
        t = _tx(ETH, 11, 0, DEST);
        vm.expectRevert(BridgeGate.ZeroUnits.selector);
        gate.crossOut(t);
        t = _tx(ETH, 11, 1e8, DEST);
        t.exitData = bytes.concat(t.exitData, hex"00");
        vm.expectRevert(BridgeGate.BadDestination.selector);
        gate.crossOut(t);
        t = _tx(ETH, 11, 1e8, bytes32(0));
        vm.expectRevert(BridgeGate.BadDestination.selector);
        gate.crossOut(t);
    }

    /// The gate has no cap: cross-outs add to the escrow without a limit, each asset on its own, and a mint takes from it.
    function test_crossOutHasNoCap() public {
        _out(ETH, 11, 2e8);
        _out(ETH, 12, 1e8);
        _out(ETH, 13, 1);
        assertEq(gate.escrowUnits(ethId), 3e8 + 1);
        _out(TXBTC, 14, 1e8);
        _out(TXBTC, 15, 1);
        assertEq(gate.escrowUnits(tokId), 1e8 + 1);
        _attest(1);
        gate.bridgeMint(_mintPV(_one(_mint(ethId, keccak256("burn-nocap"), 1e8, 0, 790))), "", _memos(1));
        assertEq(gate.escrowUnits(ethId), 2e8 + 1);
    }

    function test_crossOutOfAnAssetThePoolDoesNotListReverts() public {
        ShieldedPoolV2.Transaction memory t = _tx(0, 11, 1, DEST); // asset 0 is never a pool asset
        vm.expectRevert(ShieldedPoolV2.UnknownAsset.selector);
        gate.crossOut(t);
        t = _tx(ETH + 1, 11, 1, DEST);
        vm.expectRevert(ShieldedPoolV2.UnknownAsset.selector);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), 0);
    }

    function test_crossOutReplayAndBadProofRevert() public {
        _out(ETH, 11, 1e8);
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 11, 1e8, DEST);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        gate.crossOut(t);
        verifier.set(false);
        t = _tx(ETH, 13, 1e8, DEST);
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        gate.crossOut(t);
    }

    function test_destinationIsBoundByTheProofNotTheSubmitter() public {
        // exitData is hashed into the pool's extHash, so a submitter who changes the destination changes the hash the
        // proof covered; with the real verifier that proof would fail. Here we check the gate reads the destination
        // ONLY from exitData (there is no separate argument to swap).
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 11, 1e8, DEST);
        bytes32 expect = keccak256(abi.encodePacked(uint16(1), DEST, uint256(11), ethId));
        assertEq(gate.crossOut(t), expect);
    }

    function test_storageLayoutIsPinned() public {
        uint64 at = uint64(block.timestamp);
        _out(ETH, 11, 1e8);
        // slots 0..2: crossOutHashAt, crossOutTimeAt, crossOutCount
        assertEq(vm.load(address(gate), keccak256(abi.encode(uint256(1), uint256(0)))), gate.crossOutHashAt(1));
        assertEq(uint256(vm.load(address(gate), keccak256(abi.encode(uint256(0), uint256(1))))), at);
        assertEq(uint256(vm.load(address(gate), bytes32(uint256(2)))), 1);
    }

    function test_crossOutRefusesATokenThatBecameLossy() public {
        SwitchableFeeToken sw = new SwitchableFeeToken();
        uint256 asset = pool.register(address(sw));
        sw.mint(alice, 10 ether);
        vm.startPrank(alice);
        sw.approve(address(pool), type(uint256).max);
        pool.shield(asset, 1e8, 99, ""); // fee off: arrives whole
        vm.stopPrank();
        sw.setFee(true);
        ShieldedPoolV2.Transaction memory t = _tx(asset, 31, 1e8, DEST);
        vm.expectRevert(BridgeGate.ShortArrival.selector);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), 0);
        assertFalse(pool.spent(31)); // the revert rolled the pool spend back: the note is not lost
    }

    /// A plain pool spend that names the gate as recipient (or as relayer) must not be able to push ETH here: the gate
    /// has no way to return it. Only the exit `crossOut` itself asked for is accepted.
    function test_ethFromAPlainPoolSpendIsRefusedNotStranded() public {
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 31, 1e8, DEST);
        t.caller = address(0); // anyone may submit it: not a `crossOut`
        uint256 held = pool.held(ETH);
        vm.prank(alice);
        vm.expectRevert();
        pool.transact(t);
        assertEq(address(gate).balance, 0);
        assertEq(pool.held(ETH), held);
        // the same with the gate as the relayer taking the fee
        t = _tx(ETH, 32, 0, DEST);
        t.exit = 0;
        t.recipient = alice;
        t.caller = address(0);
        t.fee = 1e8;
        t.relayer = address(gate);
        vm.prank(alice);
        vm.expectRevert();
        pool.transact(t);
        assertEq(address(gate).balance, 0);
        // and the flag is closed again after a real cross-out
        _out(ETH, 33, 1e8);
        assertEq(address(gate).balance, 1 ether);
        vm.deal(address(pool), 1);
        vm.prank(address(pool));
        (bool ok,) = address(gate).call{value: 1}("");
        assertFalse(ok, "the pool may not push ETH outside a cross-out");
    }

    function test_onlyThePoolMaySendEth() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(gate).call{value: 1}("");
        assertFalse(ok);
    }

    // ───────── attestReflection ─────────

    function test_attest() public {
        _attest(0);
        assertEq(gate.lastReflectionBlockHash(), relay.at(33));
        assertEq(gate.lastRelayHeight(), relay.blockHeight(relay.at(33)));
        assertTrue(gate.knownBitcoinRoot(keccak256("pool-root")));
        assertTrue(gate.knownBurnRoot(keccak256("burn-root")));
        assertEq(gate.knownReflectionDigest(), keccak256(abi.encode("digest", uint64(100))));
    }

    /// The next batch: Bitcoin has found a block since, which has stood the dwell, and the batch ends on it.
    function _attestNext(uint64 count, bytes32 burnRoot) internal {
        relay.extend(1);
        _settle(gate);
        BridgeGate.ReflectionPV memory r = _reflection(
            gate.knownReflectionDigest(), gate.lastReflectionBlockHash(), relay.at(relay.length() - 1 - CONF), 101, count
        );
        r.bitcoinBurnRoot = burnRoot;
        gate.attestReflection(abi.encode(r), "");
    }

    /// A proof covers the cross-outs of an already-finalized Ethereum slot; later ones must not void it.
    function test_attestAcceptsAPrefixOfTheCrossOutLog() public {
        _out(ETH, 11, 1e8);
        _out(ETH, 12, 1e8);
        assertEq(gate.crossOutCount(), 2);
        _attest(1); // the proof folded one; a second landed after its slot
        assertEq(gate.attestedCrossOutCount(), 1);
        _out(ETH, 13, 1e8); // another lands while the next proof is made
        _attestNext(2, keccak256("burn-root-2"));
        assertEq(gate.attestedCrossOutCount(), 2);
        assertEq(gate.crossOutCount(), 3);
    }

    function test_attestRefusesACountBelowTheLastAttested() public {
        _out(ETH, 11, 1e8);
        _out(ETH, 12, 1e8);
        _attest(2);
        relay.extend(1);
        _settle(gate);
        BridgeGate.ReflectionPV memory r = _reflection(
            gate.knownReflectionDigest(), gate.lastReflectionBlockHash(), relay.at(relay.length() - 1 - CONF), 101, 1
        );
        vm.expectRevert(BridgeGate.CrossOutCountMismatch.selector);
        gate.attestReflection(abi.encode(r), "");
    }

    /// A mint proved against an earlier burn root stays valid after a later attestation records a new one.
    function test_mintAgainstAnEarlierBurnRoot() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        BridgeGate.Mint memory m = _mint(ethId, keccak256("burn-early"), 1e7, 0, 784);
        bytes memory early = _mintPV(_one(m)); // proved against "burn-root"
        _attestNext(1, keccak256("burn-root-2"));
        assertTrue(gate.knownBurnRoot(keccak256("burn-root-2")));
        assertTrue(gate.knownBurnRoot(keccak256("burn-root")));
        gate.bridgeMint(early, "", _memos(1));
        assertTrue(gate.minted(keccak256("burn-early")));
        vm.expectRevert(BridgeGate.AlreadyMinted.selector);
        gate.bridgeMint(early, "", _memos(1));
    }

    function test_attestAcceptsAnAncestorOfTheMaturedAnchor() public {
        BridgeGate.ReflectionPV memory r = _next(relay.at(20), 100, 0);
        gate.attestReflection(abi.encode(r), "");
        assertEq(gate.lastReflectionBlockHash(), relay.at(20));
    }

    function test_attestRefusals() public {
        BridgeGate.ReflectionPV memory r;
        bytes32 known = gate.knownReflectionDigest();
        bytes32 last = gate.lastReflectionBlockHash();

        r = _next(relay.at(33), 100, 0);
        r.chainBinding = bytes32(uint256(1));
        vm.expectRevert(BridgeGate.ChainMismatch.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _reflection(bytes32(uint256(7)), last, relay.at(33), 100, 0);
        vm.expectRevert(BridgeGate.StaleReflectionDigest.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _reflection(GENESIS_DIGEST, last, relay.at(33), 100, 0); // the genesis digest: the first attestation moved the lane on
        vm.expectRevert(BridgeGate.StaleReflectionDigest.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _reflection(known, relay.at(11), relay.at(33), 100, 0); // prev is not the last tip
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _next(relay.at(36), 100, 0); // above the matured anchor (not buried)
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _next(keccak256("orphan"), 100, 0); // not on the canonical chain
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _next(relay.at(33), 100, 1); // more cross-outs than the gate has recorded
        vm.expectRevert(BridgeGate.CrossOutCountMismatch.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _next(relay.at(33), 100, 0);
        r.bitcoinBurnRoot = 0;
        vm.expectRevert(BridgeGate.ZeroRoot.selector);
        gate.attestReflection(abi.encode(r), "");

        r = _next(relay.at(33), 100, 0);
        sp1.setRefuse(true);
        vm.expectRevert("bad proof");
        gate.attestReflection(abi.encode(r), "");
    }

    function test_attestCannotRollBackHeightOrReplay() public {
        BridgeGate.ReflectionPV memory batch = _next(relay.at(33), 100, 0);
        gate.attestReflection(abi.encode(batch), "");
        BridgeGate.ReflectionPV memory r = _reflection(
            gate.knownReflectionDigest(), relay.at(33), relay.at(30), 99, 0
        ); // ends on a block below the last attested one
        vm.expectRevert(BridgeGate.StaleRelayProof.selector);
        gate.attestReflection(abi.encode(r), "");
        // the same batch again: its prior digest is no longer current
        vm.expectRevert(BridgeGate.StaleReflectionDigest.selector);
        gate.attestReflection(abi.encode(batch), "");
    }

    // ───────── the batch's own claims are held to the relay ─────────

    /// The lane starts at its genesis anchor's height: a first batch that ends below it is stale (it used to pass, the
    /// height guard starting at 0).
    function test_aFirstBatchCannotEndBelowTheGenesisAnchor() public {
        gate = _newGate(); // a gate that has attested nothing
        assertEq(gate.lastRelayHeight(), relay.blockHeight(relay.at(10)));
        BridgeGate.ReflectionPV memory r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(5), 100, 0);
        vm.expectRevert(BridgeGate.StaleRelayProof.selector);
        gate.attestReflection(abi.encode(r), "");
    }

    /// A real batch folds at least one header, so it ends on a block other than the one it started from: the first batch of
    /// a gate, and any later one.
    function test_aBatchMustEndOnAnotherBlock() public {
        BridgeGate.ReflectionPV memory r = _next(gate.lastReflectionBlockHash(), 100, 0);
        vm.expectRevert(BridgeGate.EmptyBatch.selector);
        gate.attestReflection(abi.encode(r), "");
        gate = _newGate(); // a gate that has attested nothing
        r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(10), 100, 0);
        vm.expectRevert(BridgeGate.EmptyBatch.selector);
        gate.attestReflection(abi.encode(r), "");
    }

    /// The height a batch commits is the height the relay holds for its tip, so the monotonic height guard cannot be
    /// satisfied with a number the relay does not agree with.
    function test_aBatchMustCommitTheRelaysHeightOfItsTip() public {
        BridgeGate.ReflectionPV memory r = _next(relay.at(33), 100, 0);
        r.bitcoinHeight += 1;
        vm.expectRevert(BridgeGate.HeightMismatch.selector);
        gate.attestReflection(abi.encode(r), "");
        r.bitcoinHeight -= 2;
        vm.expectRevert(BridgeGate.HeightMismatch.selector);
        gate.attestReflection(abi.encode(r), "");
        r.bitcoinHeight += 1;
        gate.attestReflection(abi.encode(r), "");
    }

    // ───────── re-entry ─────────

    function _reentrantGate() internal returns (BridgeGate g, ReentrantSP1 rsp1) {
        rsp1 = new ReentrantSP1();
        g = new BridgeGate(pool, rsp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        _settle(g);
    }

    function _pvFor(BridgeGate g) internal view returns (bytes memory) {
        BridgeGate.ReflectionPV memory r = _reflection(GENESIS_DIGEST, relay.at(10), relay.at(33), 100, 0);
        r.chainBinding = g.CHAIN_BINDING();
        return abi.encode(r);
    }

    /// While `attestReflection` is verifying a proof the gate takes no other call into the lane (as every other entry point that
    /// calls out). The ancestry walk only reads the relay and writes its own cursor, so it needs no lock of its own.
    function test_attestTakesTheLockAgainstAReentrantVerifier() public {
        (BridgeGate g, ReentrantSP1 rsp1) = _reentrantGate();
        bytes memory pv = _pvFor(g);
        rsp1.arm(address(g), abi.encodeWithSelector(g.attestReflection.selector, pv, bytes("")));
        vm.expectRevert(BridgeGate.Locked.selector);
        g.attestReflection(pv, "");
    }

    /// The same from inside `bridgeMint`'s verifier: no attestation can slip in mid-mint.
    function test_noAttestationCanEnterWhileAMintIsVerified() public {
        (BridgeGate g, ReentrantSP1 rsp1) = _reentrantGate();
        bytes memory pv = _pvFor(g);
        g.attestReflection(pv, "");
        rsp1.arm(address(g), abi.encodeWithSelector(g.attestReflection.selector, pv, bytes("")));
        BridgeGate.MintPV memory mp =
            BridgeGate.MintPV(1, g.CHAIN_BINDING(), keccak256("burn-root"), keccak256("pool-root"), new BridgeGate.Mint[](0));
        vm.expectRevert(BridgeGate.Locked.selector);
        g.bridgeMint(abi.encode(mp), "", _memos(0));
    }

    // ───────── mint ordering and approvals ─────────

    /// `Minted` is logged before the fee is paid out (the payment is an external call).
    function test_mintedIsLoggedBeforeTheFeeIsPaid() public {
        _out(TXBTC, 12, 3e8);
        _attest(1);
        address paid = makeAddr("fee recipient");
        BridgeGate.Mint memory m = _mint(tokId, keccak256("burn-order"), 1e8, 5e6, 801);
        m.feeTo = paid;
        vm.recordLogs();
        gate.bridgeMint(_mintPV(_one(m)), "", _memos(1));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 minted = type(uint256).max;
        uint256 paidAt = type(uint256).max;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(gate) && logs[i].topics[0] == BridgeGate.Minted.selector) minted = i;
            if (
                logs[i].emitter == address(token) && logs[i].topics[0] == keccak256("Transfer(address,address,uint256)")
                    && logs[i].topics[2] == bytes32(uint256(uint160(paid)))
            ) paidAt = i;
        }
        assertTrue(minted != type(uint256).max && paidAt != type(uint256).max);
        assertLt(minted, paidAt, "the event comes before the payment");
    }

    /// A token that refuses to approve from one non-zero allowance to another (USDT-style) must not freeze the mint
    /// when some allowance is left from before.
    function test_mintToleratesATokenThatNeedsAZeroAllowanceFirst() public {
        StrictApproveToken strict = new StrictApproveToken();
        uint256 asset = pool.register(address(strict));
        bytes32 bid = gate.bridgeIdFor(address(strict));
        strict.mint(alice, 10 ether);
        vm.startPrank(alice);
        strict.approve(address(pool), type(uint256).max);
        pool.shield(asset, 5e8, 44, "");
        vm.stopPrank();
        vm.prank(alice);
        gate.crossOut(_tx(asset, 21, 3e8, DEST));
        skip(15 minutes);
        _attest(1);
        vm.prank(address(gate));
        strict.approve(address(pool), 7); // an allowance left over from an earlier flow
        gate.bridgeMint(_mintPV(_one(_mint(bid, keccak256("burn-strict"), 1e8, 0, 802))), "", _memos(1));
        assertTrue(gate.minted(keccak256("burn-strict")));
        assertEq(strict.allowance(address(gate), address(pool)), 0);
    }

    /// The gate is created in one transaction on a chain that prices code by the byte (Sepolia today: about 1,549 gas per byte,
    /// 16,777,216 gas per transaction, so about 10,700 bytes at most). Growth past it would stop a deploy there.
    function test_theGateFitsOneRepricedTransaction() public view {
        assertLt(address(gate).code.length, 10_700);
        assertLt(address(walker).code.length, 10_700);
    }

    function test_theGateNeedsItsAncestrySibling() public {
        bytes32 anchor = relay.at(10);
        vm.expectRevert(BridgeGate.ZeroAddress.selector);
        new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, anchor, GENESIS_DIGEST, IGateAncestry(address(0)));
        assertEq(address(gate.ANCESTRY()), address(walker));
    }

    // ───────── lagging-lane recovery (ported from v1's advanceAncestry) ─────────

    /// A gate whose lane (last reflected block 100) is far behind a 5000-block relay: matured anchor = block 4993.
    function _laggingGate() internal returns (BridgeGate g, MockGateRelay r) {
        r = new MockGateRelay(5000);
        g = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, r, CONF, r.at(100), GENESIS_DIGEST, walker);
        _settle(g);
    }

    function _attestOn(BridgeGate g, MockGateRelay r, bytes32 prior, uint256 prevIdx, uint256 tipIdx, uint64 height)
        internal
        returns (bytes32 newDigest)
    {
        BridgeGate.ReflectionPV memory p = BridgeGate.ReflectionPV(
            g.CHAIN_BINDING(),
            prior,
            keccak256(abi.encode("digest", height)),
            r.at(prevIdx),
            r.at(tipIdx),
            uint64(r.blockHeight(r.at(tipIdx))),
            keccak256("pool-root"),
            keccak256("burn-root"),
            0, bytes32(0), 0);
        g.attestReflection(abi.encode(p), "");
        newDigest = p.newDigest;
    }

    function test_aLaggingLaneCannotAttestWithoutRecovery() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        // block 2116 is the deepest tip a batch from block 100 can reach; with no checkpoint it is not within lag of the matured anchor
        BridgeGate.ReflectionPV memory p = BridgeGate.ReflectionPV(
            g.CHAIN_BINDING(), GENESIS_DIGEST, keccak256("d"), r.at(100), r.at(2116), 1, keccak256("pool-root"), keccak256("burn-root"), 0, bytes32(0), 0);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.attestReflection(abi.encode(p), "");
    }

    function test_recoveryWalksToACheckpointAndTheLaneCatchesUp() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        // first call: 2016 steps from the matured anchor (4993) toward block 2116 -> only a cursor at 2977
        g.advanceReflectionAncestry(2016);
        (bytes32 cp, , bytes32 cur, bytes32 curAnchor) = g.ancestry();
        assertEq(cp, bytes32(0));
        assertEq(cur, r.at(2977));
        assertEq(curAnchor, r.at(4993));
        // second call: arrives at 2116 and promotes it to the checkpoint
        g.advanceReflectionAncestry(2016);
        bytes32 anchor;
        (cp, anchor, cur, curAnchor) = g.ancestry();
        assertEq(cp, r.at(2116));
        assertEq(anchor, r.at(4993));
        assertEq(cur, bytes32(0));
        assertEq(curAnchor, bytes32(0));

        // a batch from block 100 to the checkpoint now anchors; a tip above it (even canonical) does not
        BridgeGate.ReflectionPV memory bad = BridgeGate.ReflectionPV(
            g.CHAIN_BINDING(), GENESIS_DIGEST, keccak256("x"), r.at(100), r.at(2117), 1, keccak256("pool-root"), keccak256("burn-root"), 0, bytes32(0), 0);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.attestReflection(abi.encode(bad), "");
        bytes32 d1 = _attestOn(g, r, GENESIS_DIGEST, 100, 2116, 1);
        assertEq(g.lastReflectionBlockHash(), r.at(2116));

        // still 2877 behind the matured anchor: recover again (target = 2116 + 2016 = 4132)
        g.advanceReflectionAncestry(2016);
        (cp,,,) = g.ancestry();
        assertEq(cp, r.at(4132));
        bytes32 d2 = _attestOn(g, r, d1, 2116, 4132, 2);

        // now 861 behind: the ordinary matured-anchor path works again
        _attestOn(g, r, d2, 4132, 4993, 3);
        assertEq(g.lastReflectionBlockHash(), r.at(4993));
    }

    function test_recoveryProgressCannotBeSwappedForAWorseCheckpoint() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        g.advanceReflectionAncestry(2016);
        g.advanceReflectionAncestry(2016);
        (bytes32 cp,,,) = g.ancestry();
        assertEq(cp, r.at(2116));
        // calling again (anyone, any time) recomputes the same fixed target from chain state: the checkpoint does not move
        vm.prank(makeAddr("anyone"));
        g.advanceReflectionAncestry(2016);
        g.advanceReflectionAncestry(2016);
        (cp,,,) = g.ancestry();
        assertEq(cp, r.at(2116));
    }

    function test_checkpointRefusesAnOrphanAndAnythingBeyondIt() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        g.advanceReflectionAncestry(2016);
        g.advanceReflectionAncestry(2016);
        BridgeGate.ReflectionPV memory p = BridgeGate.ReflectionPV(
            g.CHAIN_BINDING(), GENESIS_DIGEST, keccak256("o"), r.at(100), keccak256("orphan"), 1, keccak256("pool-root"), keccak256("burn-root"), 0, bytes32(0), 0);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.attestReflection(abi.encode(p), "");
        // a tip above the checkpoint that is also more than REFLECTION_MAX_LAG below the matured anchor is reachable by neither rule
        p.bitcoinTipHash = r.at(2500);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.attestReflection(abi.encode(p), "");
    }

    function test_checkpointRefusesAForkBlockAtTheRightHeight() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        g.advanceReflectionAncestry(2016);
        g.advanceReflectionAncestry(2016);
        // a block the relay knows at the height of block 2000 but which is not on the canonical chain below the checkpoint
        bytes32 fork = r.fork(r.at(1999), 1, 1);
        assertEq(r.blockHeight(fork), r.blockHeight(r.at(2000)));
        BridgeGate.ReflectionPV memory p = BridgeGate.ReflectionPV(
            g.CHAIN_BINDING(), GENESIS_DIGEST, keccak256("f"), r.at(100), fork, 1, keccak256("pool-root"), keccak256("burn-root"), 0, bytes32(0), 0);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.attestReflection(abi.encode(p), "");
        // the canonical block at the same height is accepted
        p.bitcoinTipHash = r.at(2000);
        p.bitcoinHeight = uint64(r.blockHeight(r.at(2000)));
        g.attestReflection(abi.encode(p), "");
    }

    function test_aReorgOfTheCheckpointAnchorInvalidatesTheCheckpoint() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        g.advanceReflectionAncestry(2016);
        g.advanceReflectionAncestry(2016);
        (bytes32 cp, bytes32 anchor,,) = g.ancestry();
        assertEq(cp, r.at(2116));
        assertEq(anchor, r.at(4993));
        // the relay reorgs from block 4900: the old matured anchor (4993) is no longer canonical
        r.setTip(r.fork(r.at(4900), 100, 2));
        BridgeGate.ReflectionPV memory p = BridgeGate.ReflectionPV(
            g.CHAIN_BINDING(), GENESIS_DIGEST, keccak256("r"), r.at(100), r.at(2116), 1, keccak256("pool-root"), keccak256("burn-root"), 0, bytes32(0), 0);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.attestReflection(abi.encode(p), "");
        // the settled anchor went with the reorg: a walk refuses until the new matured anchor has stood its dwell
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.advanceReflectionAncestry(2016);
        _settle(g);
        // the new settled anchor is on the new chain, so the old checkpoint (below the fork point, still canonical) is not usable: it
        // was reached from an anchor that is no longer the settled anchor or an ancestor of it
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        g.attestReflection(abi.encode(p), "");
        // a fresh walk from the new settled anchor restores a usable checkpoint
        g.advanceReflectionAncestry(2016);
        g.advanceReflectionAncestry(2016);
        (cp, anchor,,) = g.ancestry();
        assertEq(cp, r.at(2116));
        assertTrue(anchor != r.at(4993));
        p.bitcoinHeight = uint64(r.blockHeight(r.at(2116)));
        g.attestReflection(abi.encode(p), "");
    }

    function test_aReorgDuringTheWalkRestartsIt() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        g.advanceReflectionAncestry(2016);
        (, , bytes32 cur, bytes32 curAnchor) = g.ancestry();
        assertEq(cur, r.at(2977));
        assertEq(curAnchor, r.at(4993));
        r.setTip(r.fork(r.at(4900), 100, 3));
        _settle(g);
        g.advanceReflectionAncestry(2016); // the cursor's anchor is gone: restart from the new matured anchor, no checkpoint yet
        (bytes32 cp,, bytes32 cur2, bytes32 curAnchor2) = g.ancestry();
        assertEq(cp, bytes32(0), "a walk anchored to an orphaned block must not promote a checkpoint");
        assertTrue(curAnchor2 != r.at(4993));
        assertEq(r.blockHeight(cur2), r.blockHeight(r.at(2978)));
    }

    function test_constructorRefusesAnAnchorTheRelayDoesNotKnow() public {
        MockGateRelay r = new MockGateRelay(5000);
        vm.expectRevert(BridgeGate.BadConfig.selector);
        new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, r, CONF, keccak256("not on the relay"), GENESIS_DIGEST, walker);
    }

    function test_constructorRefusesAddressesWithoutCode() public {
        bytes32 anchor = relay.at(10);
        address none = address(0xdead);
        vm.expectRevert(BridgeGate.BadConfig.selector);
        new BridgeGate(ShieldedPoolV2(payable(none)), sp1, RELAY_KEY, MINT_KEY, relay, CONF, anchor, GENESIS_DIGEST, walker);
        vm.expectRevert(BridgeGate.BadConfig.selector);
        new BridgeGate(pool, IGateProofVerifier(none), RELAY_KEY, MINT_KEY, relay, CONF, anchor, GENESIS_DIGEST, walker);
        vm.expectRevert(BridgeGate.BadConfig.selector);
        new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, IGateRelay(none), CONF, anchor, GENESIS_DIGEST, walker);
        vm.expectRevert(BridgeGate.BadConfig.selector);
        new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, anchor, GENESIS_DIGEST, IGateAncestry(none));
    }

    function test_mainnetNeedsTwelveConfirmations() public {
        bytes32 anchor = relay.at(10);
        vm.chainId(1);
        vm.expectRevert(BridgeGate.BadConfig.selector);
        new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, 11, anchor, GENESIS_DIGEST, walker);
        BridgeGate g = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, 12, anchor, GENESIS_DIGEST, walker);
        assertEq(g.REFLECTION_CONFIRMATIONS(), 12);
        // the floor is mainnet's only
        vm.chainId(31337);
        g = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, 1, anchor, GENESIS_DIGEST, walker);
        assertEq(g.REFLECTION_CONFIRMATIONS(), 1);
    }

    // ───────── dwell: a fork the relay adopted a moment ago is never attestable ─────────

    /// The relay is stale, an attacker extends its tip with a private fork the relay accepts (a few blocks, so the fork's first
    /// block is the matured anchor), and attests to it in the same transaction. Without the dwell that pins the gate's cursor
    /// to a block the honest chain then orphans, and no canonical batch can ever follow.
    function test_aForkTheRelayJustAdoptedCannotBeAttestedAtOnce() public {
        bytes32 forkHead = relay.fork(relay.at(39), 7, 9);
        relay.setTip(forkHead); // the relay's matured anchor is now the fork's first block
        bytes32 forkAnchor = relay.parentOf(relay.parentOf(relay.parentOf(relay.parentOf(relay.parentOf(relay.parentOf(forkHead))))));
        assertEq(relay.heightOf(forkAnchor), relay.BASE() + 40);

        BridgeGate.ReflectionPV memory r = _next(forkAnchor, 100, 0);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");
        gate.noteAnchor(); // noting it in the same transaction as the attest changes nothing: the dwell has not passed
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");
        assertEq(gate.lastReflectionBlockHash(), relay.at(OPENED));
    }

    /// The honest chain overtakes the fork inside the dwell: the fork never settles and the lane continues on the honest chain.
    function test_aForkTheHonestChainOvertakesNeverSettles() public {
        bytes32 forkHead = relay.fork(relay.at(39), 7, 9);
        relay.setTip(forkHead);
        gate.noteAnchor();
        bytes32 forkAnchor = gate.pendingAnchor();
        assertTrue(forkAnchor != relay.at(33));

        bytes32 honestHead = relay.fork(relay.at(39), 12, 77); // heavier: the relay follows it
        relay.setTip(honestHead);
        vm.roll(block.number + gate.ANCHOR_DWELL());
        gate.noteAnchor(); // the pending fork block is no longer canonical: dropped, not settled
        assertEq(gate.settledAnchor(), relay.at(33));
        assertTrue(gate.pendingAnchor() != forkAnchor);

        BridgeGate.ReflectionPV memory r = _next(forkAnchor, 100, 0);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");
        r = _next(relay.at(33), 100, 0); // the honest chain's ancestor still lands
        gate.attestReflection(abi.encode(r), "");
        assertEq(gate.lastReflectionBlockHash(), relay.at(33));
    }

    /// A fork that is still the relay's canonical chain after the whole dwell is accepted: only the relay's fork choice decides.
    function test_aBlockThatStaysCanonicalForTheDwellSettles() public {
        bytes32 forkHead = relay.fork(relay.at(39), 7, 9);
        relay.setTip(forkHead);
        gate.noteAnchor();
        bytes32 anchor = gate.pendingAnchor();
        vm.roll(block.number + gate.ANCHOR_DWELL() - 1);
        gate.noteAnchor();
        assertEq(gate.settledAnchor(), relay.at(33), "one block short of the dwell: not settled yet");
        vm.roll(block.number + 1);
        gate.noteAnchor();
        assertEq(gate.settledAnchor(), anchor);
        BridgeGate.ReflectionPV memory r = _next(anchor, 100, 0);
        gate.attestReflection(abi.encode(r), "");
        assertEq(gate.lastReflectionBlockHash(), anchor);
    }

    /// Nobody can keep a pending anchor from ageing by noting again as the relay advances.
    function test_theDwellClockCannotBeRestarted() public {
        relay.setTip(relay.fork(relay.at(39), 1, 5)); // the honest chain grows one block: the matured anchor is block 34
        gate.noteAnchor();
        bytes32 pending = gate.pendingAnchor();
        uint64 since = gate.pendingSince();
        assertEq(pending, relay.at(34));
        vm.roll(block.number + 10);
        relay.setTip(relay.fork(relay.tip(), 1, 6)); // and another: the matured anchor is block 35
        gate.noteAnchor();
        assertEq(gate.pendingAnchor(), pending, "a later note does not replace a pending anchor that is still canonical");
        assertEq(gate.pendingSince(), since);
        vm.roll(since + gate.ANCHOR_DWELL());
        gate.noteAnchor();
        assertEq(gate.settledAnchor(), pending);
        assertEq(gate.pendingAnchor(), relay.at(35));
    }

    /// A settled anchor the relay later orphans, or one that trails the matured anchor by more than a day, attests nothing.
    function test_aSettledAnchorMustStayCanonicalAndRecent() public {
        BridgeGate.ReflectionPV memory r = _next(relay.at(33), 100, 0);
        // reorg from block 30: the settled anchor (33) is no longer canonical
        bytes32 head = relay.fork(relay.at(30), 20, 4);
        relay.setTip(head);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");
        // the honest chain wins back; then it runs a day and a half ahead with nobody noting
        relay.setTip(relay.fork(relay.at(39), 200, 8));
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(abi.encode(r), "");
        _settle(gate); // renewed by a note pair
        r = _next(relay.at(33), 100, 0);
        gate.attestReflection(abi.encode(r), "");
    }

    /// An attestation notes the matured anchor itself, so a relayer that attests regularly keeps the clock running.
    function test_anAttestationNotesTheMaturedAnchor() public {
        relay.setTip(relay.fork(relay.at(39), 3, 5));
        assertEq(gate.pendingAnchor(), relay.at(33));
        _attest(0); // lands against the settled block 33; the relay's matured anchor is now block 36
        assertEq(gate.pendingAnchor(), relay.at(36));
    }

    // ───────── bounded ancestry steps and worst-case gas ─────────

    function test_ancestryStepsCanBeBoundedAndStillArrive() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        vm.expectRevert(BridgeGate.ZeroSteps.selector);
        g.advanceReflectionAncestry(0);
        // 500 parents a call from block 4993 toward 2116: 2877 to go
        g.advanceReflectionAncestry(500);
        (, , bytes32 cur, bytes32 curAnchor) = g.ancestry();
        assertEq(cur, r.at(4493));
        assertEq(curAnchor, r.at(4993));
        for (uint256 i; i < 5; ++i) {
            g.advanceReflectionAncestry(500);
        }
        (bytes32 cp, bytes32 anchor,,) = g.ancestry();
        assertEq(cp, r.at(2116), "the same checkpoint a full walk reaches");
        assertEq(anchor, r.at(4993));
        // a bound above the maximum is the maximum
        (BridgeGate g2, MockGateRelay r2) = _laggingGate();
        g2.advanceReflectionAncestry(type(uint256).max);
        (,, cur,) = g2.ancestry();
        assertEq(cur, r2.at(2977));
    }

    /// Worst cases the contract can be made to walk, measured (logged) against the 16,777,216 per-transaction cap.
    function test_worstCaseWalksFitFarInsideThePerTransactionGasCap() public {
        (BridgeGate g, MockGateRelay r) = _laggingGate();
        uint256 g0 = gasleft();
        g.advanceReflectionAncestry(2016); // 144 + 2016 parents
        uint256 firstWalk = g0 - gasleft();
        g0 = gasleft();
        g.advanceReflectionAncestry(2016); // arrives and sets the checkpoint
        uint256 secondWalk = g0 - gasleft();
        // the deepest tip the checkpoint path can be made to check: 144 + 2016 parents to find it
        BridgeGate.ReflectionPV memory p = BridgeGate.ReflectionPV(
            g.CHAIN_BINDING(), GENESIS_DIGEST, keccak256("w"), r.at(100), r.at(101), uint64(r.blockHeight(r.at(101))), keccak256("pool-root"), keccak256("burn-root"), 0, bytes32(0), 0);
        g0 = gasleft();
        g.attestReflection(abi.encode(p), "");
        uint256 attest = g0 - gasleft();
        emit log_named_uint("gas, advanceReflectionAncestry first walk (2016 steps)", firstWalk);
        emit log_named_uint("gas, advanceReflectionAncestry arrival", secondWalk);
        emit log_named_uint("gas, attestReflection, deepest checkpoint tip", attest);
        assertLt(firstWalk, 12_000_000);
        assertLt(secondWalk, 12_000_000);
        assertLt(attest, 12_000_000);
    }

    // ───────── bridgeMint ─────────

    function test_roundTripEth() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        uint64 before = uint64(pool.nextIndex());
        uint256 heldBefore = pool.held(ETH);
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn-1"), 6e7, 1e6, 777)));
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(1));
        assertEq(gate.escrowUnits(ethId), 1e8 - 6e7 - 1e6);
        assertEq(pool.held(ETH), heldBefore + 6e7);
        assertEq(pool.nextIndex(), before + 2); // a shield inserts a leaf and an empty sibling
        assertEq(relayer.balance, 1e6 * UNIT);
        assertEq(address(gate).balance, (1e8 - 6e7 - 1e6) * UNIT + 0);
        assertTrue(gate.minted(keccak256("burn-1")));
    }

    /// A burn recorded by a burn-only batch, long after the last Ethereum-bearing one, pays out of escrow like any other.
    /// A burn attested after a very long stretch without proofs mints like any other.
    function test_roundTripEthAfterALongOutage() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        vm.warp(block.timestamp + 400 days);
        vm.roll(block.number + 2_900_000);
        relay.extend(1);
        _settle(gate);
        BridgeGate.ReflectionPV memory r = _reflection(
            gate.knownReflectionDigest(), gate.lastReflectionBlockHash(), relay.at(relay.length() - 1 - CONF), 101, 1
        );
        r.bitcoinBurnRoot = keccak256("late-burn-root");
        gate.attestReflection(abi.encode(r), "");

        bytes memory pv = abi.encode(
            BridgeGate.MintPV(
                1, gate.CHAIN_BINDING(), keccak256("late-burn-root"), keccak256("pool-root"), _one(_mint(ethId, keccak256("late"), 6e7, 0, 777))
            )
        );
        uint256 heldBefore = pool.held(ETH);
        gate.bridgeMint(pv, "", _memos(1));
        assertEq(pool.held(ETH), heldBefore + 6e7);
        assertEq(gate.escrowUnits(ethId), 4e7);
    }

    function test_bridgeMintRefusesMalformedPublicValues() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn-short"), 6e7, 1e6, 777)));
        // too short to hold the offset word and the five head words
        vm.expectRevert(BridgeGate.BadPublicValues.selector);
        gate.bridgeMint("", "", _memos(1));
        vm.expectRevert(BridgeGate.BadPublicValues.selector);
        gate.bridgeMint(_cut(pv, 191), "", _memos(1));
        // the body's offset points past the head words
        bytes memory bad = _cut(pv, pv.length);
        _setWord(bad, 0, pv.length - 159);
        vm.expectRevert(BridgeGate.BadPublicValues.selector);
        gate.bridgeMint(bad, "", _memos(1));
        // the array's offset points outside
        bad = _cut(pv, pv.length);
        _setWord(bad, 32 + 128, pv.length);
        vm.expectRevert(BridgeGate.BadPublicValues.selector);
        gate.bridgeMint(bad, "", _memos(1));
        // the array claims more elements than the bytes hold
        bad = _cut(pv, pv.length);
        _setWord(bad, 32 + 160, 2);
        vm.expectRevert(BridgeGate.BadPublicValues.selector);
        gate.bridgeMint(bad, "", _memos(2));
        bad = _cut(pv, pv.length);
        _setWord(bad, 32 + 160, type(uint256).max);
        vm.expectRevert(BridgeGate.BadPublicValues.selector);
        gate.bridgeMint(bad, "", _memos(1));
        // the last byte cut off: the element no longer fits
        vm.expectRevert(BridgeGate.BadPublicValues.selector);
        gate.bridgeMint(_cut(pv, pv.length - 1), "", _memos(1));
        // the well-formed encoding still mints
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(1));
        assertTrue(gate.minted(keccak256("burn-short")));
    }

    function _cut(bytes memory b, uint256 len) internal pure returns (bytes memory c) {
        c = new bytes(len);
        for (uint256 i; i < len; ++i) {
            c[i] = b[i];
        }
    }

    function _setWord(bytes memory b, uint256 at, uint256 v) internal pure {
        assembly {
            mstore(add(add(b, 32), at), v)
        }
    }

    function test_roundTripToken() public {
        _out(TXBTC, 12, 2e8);
        _attest(1);
        bytes memory pv = _mintPV(_one(_mint(tokId, keccak256("burn-2"), 2e8, 0, 778)));
        gate.bridgeMint(pv, "", _memos(1));
        assertEq(gate.escrowUnits(tokId), 0);
        assertEq(token.balanceOf(address(gate)), 0);
        assertEq(pool.held(TXBTC), 5e8); // the exit left the pool and the mint put it back
        assertEq(token.allowance(address(gate), address(pool)), 0);
    }

    function test_mintCannotExceedEscrow() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn-3"), 1e8, 1, 779))); // 1e8 + fee 1 > 1e8
        vm.expectRevert(BridgeGate.InsufficientEscrow.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // a different asset, never crossed out: nothing of it is in escrow and the gate has no asset for the id
        pv = _mintPV(_one(_mint(tokId, keccak256("burn-4"), 1, 0, 779)));
        vm.expectRevert(BridgeGate.NotListed.selector);
        gate.bridgeMint(pv, "", _memos(1));
    }

    function test_oneMintPerBurn() public {
        _out(ETH, 11, 2e8);
        _attest(1);
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn-5"), 1e8, 0, 780)));
        gate.bridgeMint(pv, "", _memos(1));
        vm.expectRevert(BridgeGate.AlreadyMinted.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // the same burn twice in one batch
        BridgeGate.Mint[] memory ms = new BridgeGate.Mint[](2);
        ms[0] = _mint(ethId, keccak256("burn-6"), 1e7, 0, 781);
        ms[1] = _mint(ethId, keccak256("burn-6"), 1e7, 0, 782);
        bytes memory pv2 = _mintPV(ms);
        vm.expectRevert(BridgeGate.AlreadyMinted.selector);
        gate.bridgeMint(pv2, "", _memos(2));
    }

    function test_mintRefusals() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        BridgeGate.Mint memory m = _mint(ethId, keccak256("burn-7"), 1e7, 0, 783);
        bytes memory good = _mintPV(_one(m));

        // wrong chain binding
        bytes memory pv = abi.encode(
            BridgeGate.MintPV(1, bytes32(uint256(1)), keccak256("burn-root"), keccak256("pool-root"), _one(m))
        );
        vm.expectRevert(BridgeGate.ChainMismatch.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // a burn root no attestation recorded
        pv = abi.encode(BridgeGate.MintPV(1, gate.CHAIN_BINDING(), keccak256("old"), keccak256("pool-root"), _one(m)));
        vm.expectRevert(BridgeGate.UnknownBurnRoot.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // pool root never attested
        pv = abi.encode(
            BridgeGate.MintPV(1, gate.CHAIN_BINDING(), keccak256("burn-root"), keccak256("other"), _one(m))
        );
        vm.expectRevert(BridgeGate.UnknownPoolRoot.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // wrong version
        pv = abi.encode(
            BridgeGate.MintPV(2, gate.CHAIN_BINDING(), keccak256("burn-root"), keccak256("pool-root"), _one(m))
        );
        vm.expectRevert(BridgeGate.BadVersion.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // memo count must match
        vm.expectRevert(BridgeGate.MemoCountMismatch.selector);
        gate.bridgeMint(good, "", _memos(0));
        // zero units / unlisted asset
        pv = _mintPV(_one(_mint(ethId, keccak256("burn-8"), 0, 0, 784)));
        vm.expectRevert(BridgeGate.ZeroUnits.selector);
        gate.bridgeMint(pv, "", _memos(1));
        pv = _mintPV(_one(_mint(keccak256("nope"), keccak256("burn-9"), 1, 0, 785)));
        vm.expectRevert(BridgeGate.NotListed.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // an inner that is not a field element is refused by the pool
        pv = _mintPV(_one(_mint(ethId, keccak256("burn-10"), 1e7, 0, pool.R())));
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        gate.bridgeMint(pv, "", _memos(1));
        // bad proof
        sp1.setRefuse(true);
        vm.expectRevert("bad proof");
        gate.bridgeMint(good, "", _memos(1));
        sp1.setRefuse(false);
        gate.bridgeMint(good, "", _memos(1)); // and the untouched proof still works
    }

    // ───────── memo binding ─────────

    function _memo(uint8 fill) internal pure returns (bytes memory m) {
        m = new bytes(1152);
        for (uint256 i; i < 1152; ++i) {
            m[i] = bytes1(fill);
        }
    }

    function _oneMemo(bytes memory memo) internal pure returns (bytes[] memory b) {
        b = new bytes[](1);
        b[0] = memo;
    }

    /// The memo the burn committed is the only one the gate hands to the pool: it reaches the pool event untouched.
    function test_mintPassesTheCommittedMemoToThePool() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        bytes memory memo = _memo(0x5a);
        bytes memory pv = _mintPV(_one(_mintWithMemo(ethId, keccak256("burn-m1"), 1e7, 0, 790, memo)));
        vm.recordLogs();
        gate.bridgeMint(pv, "", _oneMemo(memo));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(pool) && logs[i].topics[0] == ShieldedPoolV2.Shielded.selector) {
                (,,,, bytes memory got) = abi.decode(logs[i].data, (uint256, uint256, uint64, uint256, bytes));
                assertEq(keccak256(got), keccak256(memo));
                seen = true;
            }
        }
        assertTrue(seen);
    }

    /// A submitter who copies the proof but drops the memo (to save calldata, or to snipe the fee) is refused, and so is one who swaps it.
    function test_mintRefusesAStrippedOrSwappedMemo() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        bytes memory memo = _memo(0x5a);
        bytes memory pv = _mintPV(_one(_mintWithMemo(ethId, keccak256("burn-m2"), 1e7, 1e6, 791, memo)));
        vm.prank(relayer);
        vm.expectRevert(BridgeGate.MemoHashMismatch.selector);
        gate.bridgeMint(pv, "", _memos(1)); // stripped to empty
        vm.prank(relayer);
        vm.expectRevert(BridgeGate.MemoHashMismatch.selector);
        gate.bridgeMint(pv, "", _oneMemo(_memo(0x5b))); // a different memo of the right length
        assertFalse(gate.minted(keccak256("burn-m2")));
        assertEq(relayer.balance, 0);
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _oneMemo(memo)); // the committed memo still lands
        assertTrue(gate.minted(keccak256("burn-m2")));
    }

    /// A burn that committed an empty memo cannot have one attached either.
    function test_mintRefusesAMemoThatWasNotCommitted() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn-m3"), 1e7, 0, 792)));
        vm.expectRevert(BridgeGate.MemoHashMismatch.selector);
        gate.bridgeMint(pv, "", _oneMemo(_memo(0x01)));
        gate.bridgeMint(pv, "", _memos(1));
    }

    // ───────── a dead lane takes no new deposits ─────────

    /// The lane attested once and then stopped (a fork the reflection guest cannot read): after MAX_LANE_STALE blocks `crossOut` refuses new
    /// value, the burns already attested still mint, and one fresh attestation (anyone's) reopens deposits.
    function test_crossOutRefusesWhenTheLaneHasStoppedAttesting() public {
        _out(ETH, 11, 2e8);
        _attest(1);
        uint256 last = gate.lastAttestBlock();
        assertEq(last, block.number);
        vm.roll(last + gate.MAX_LANE_STALE()); // the last block still inside the bound
        _out(ETH, 12, 1e8);

        vm.roll(last + gate.MAX_LANE_STALE() + 1);
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 13, 1e8, DEST);
        vm.prank(alice);
        vm.expectRevert(BridgeGate.LaneStale.selector);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), 2);
        assertFalse(pool.spent(13));

        // an attestation the lane made before it died still mints
        bytes memory pv = _mintPV(_one(_mint(ethId, keccak256("burn-late"), 1e7, 0, 799)));
        gate.bridgeMint(pv, "", _memos(1));
        assertTrue(gate.minted(keccak256("burn-late")));

        // anyone can revive it with a proof: deposits reopen
        _attestNext(2, keccak256("burn-root-3"));
        vm.prank(alice);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), 3);
    }

    /// The lane is closed until the first attestation that ends on a block boundary: a new gate takes no cross-out, in the block
    /// it is deployed in or in any later one (a lane whose first proof never comes must not take value it can never reflect), and
    /// its first attestation opens it. More of the rule (proofs that do not end on a block boundary, `laneOff`): BridgeGateLane.t.sol.
    function test_aNewGateTakesNoCrossOutUntilItsFirstAttestation() public {
        gate = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        assertEq(gate.lastAttestBlock(), 0);
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 11, 1e8, DEST);
        vm.prank(alice);
        vm.expectRevert(BridgeGate.LaneStale.selector); // in the block of its deployment
        gate.crossOut(t);
        _settle(gate); // the dwell: 100 blocks later
        vm.prank(alice);
        vm.expectRevert(BridgeGate.LaneStale.selector);
        gate.crossOut(t);
        vm.roll(block.number + gate.MAX_LANE_STALE() + 1); // and however long nobody attests
        vm.prank(alice);
        vm.expectRevert(BridgeGate.LaneStale.selector);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), 0);
        assertFalse(pool.spent(11));

        _openLane(gate); // the first attestation: it takes in no cross-out
        assertEq(gate.lastAttestBlock(), block.number);
        assertEq(gate.attestedCrossOutCount(), 0);
        vm.prank(alice);
        gate.crossOut(t);
        assertEq(gate.crossOutCount(), 1);
    }

    // ───────── fee recipient binding ─────────

    function _mintFeeTo(bytes32 burnId, uint64 fee, address feeTo) internal view returns (BridgeGate.Mint memory m) {
        m = _mint(ethId, burnId, 1e7, fee, 795);
        m.feeTo = feeTo;
    }

    /// A searcher who copies a mint proof (and its memo) out of the mempool and lands it first is not paid: the fee goes to the
    /// recipient the burner committed.
    function test_aCopiedMintProofPaysTheCommittedFeeRecipientNotTheCopier() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        address paid = makeAddr("committed fee recipient");
        address copier = makeAddr("mempool copier");
        bytes memory pv = _mintPV(_one(_mintFeeTo(keccak256("burn-f1"), 1e6, paid)));
        vm.prank(copier);
        gate.bridgeMint(pv, "", _memos(1));
        assertEq(paid.balance, 1e6 * UNIT);
        assertEq(copier.balance, 0);
        assertTrue(gate.minted(keccak256("burn-f1")));
    }

    /// The fee recipient is fixed by the burn, so one that refuses ETH must not be able to block the mint.
    function test_aFeeRecipientThatRefusesEthCannotBlockTheMint() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        address refusing = address(new RefusesEth());
        bytes memory pv = _mintPV(_one(_mintFeeTo(keccak256("burn-refuse"), 1e6, refusing)));
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(1));
        assertTrue(gate.minted(keccak256("burn-refuse")));
        assertEq(refusing.balance, 1e6 * UNIT);
    }

    /// A token that refuses the committed fee recipient (a blocklist, say) cannot block the mint either: the fee goes to the submitter.
    function test_aFeeRecipientThatATokenRefusesCannotBlockTheMint() public {
        _out(TXBTC, 12, 3e8);
        _attest(1);
        address blocked = makeAddr("blocked fee recipient");
        vm.mockCallRevert(
            address(token), abi.encodeWithSignature("transfer(address,uint256)", blocked, 5e6 * UNIT), "blocked"
        );
        BridgeGate.Mint memory m = _mint(tokId, keccak256("burn-f5"), 1e8, 5e6, 798);
        m.feeTo = blocked;
        bytes memory pv = _mintPV(_one(m)); // built before the prank: a call in the argument list would consume it
        vm.expectEmit(true, true, true, true, address(gate));
        emit BridgeGate.FeeRedirected(keccak256("burn-f5"), blocked, relayer, address(token), 5e6 * UNIT);
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(1));
        assertTrue(gate.minted(keccak256("burn-f5")));
        assertEq(token.balanceOf(blocked), 0);
        assertEq(token.balanceOf(relayer), 5e6 * UNIT);
    }

    /// A token that answers `false` instead of reverting refuses the fee recipient just the same.
    function test_aTokenThatReturnsFalseRedirectsTheFeeToo() public {
        _out(TXBTC, 12, 3e8);
        _attest(1);
        address blocked = makeAddr("blocked by false");
        vm.mockCall(address(token), abi.encodeWithSignature("transfer(address,uint256)", blocked, 5e6 * UNIT), abi.encode(false));
        BridgeGate.Mint memory m = _mint(tokId, keccak256("burn-f7"), 1e8, 5e6, 800);
        m.feeTo = blocked;
        bytes memory pv = _mintPV(_one(m));
        vm.expectEmit(true, true, true, true, address(gate));
        emit BridgeGate.FeeRedirected(keccak256("burn-f7"), blocked, relayer, address(token), 5e6 * UNIT);
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(1));
        assertEq(token.balanceOf(blocked), 0);
        assertEq(token.balanceOf(relayer), 5e6 * UNIT);
    }

    /// A fee a token pays to its committed recipient is not a redirect: the event is for the refused case alone.
    function test_aFeeThatIsPaidEmitsNoFeeRedirected() public {
        _out(TXBTC, 12, 3e8);
        _attest(1);
        address payee = makeAddr("fee recipient");
        BridgeGate.Mint memory m = _mint(tokId, keccak256("burn-f6"), 1e8, 5e6, 799);
        m.feeTo = payee;
        bytes memory pv = _mintPV(_one(m));
        vm.recordLogs();
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(1));
        assertEq(token.balanceOf(payee), 5e6 * UNIT);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != BridgeGate.FeeRedirected.selector, "FeeRedirected on a paid fee");
        }
    }

    /// A burner who committed no fee recipient (zero) leaves it to the submitter, as before.
    function test_aZeroFeeRecipientPaysTheSubmitter() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        bytes memory pv = _mintPV(_one(_mintFeeTo(keccak256("burn-f2"), 1e6, address(0))));
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(1));
        assertEq(relayer.balance, 1e6 * UNIT);
    }

    /// The same holds for tokens, and a mint with no fee pays no one.
    function test_theFeeRecipientIsPaidInTokensToo() public {
        _out(TXBTC, 12, 3e8);
        _attest(1);
        address paid = makeAddr("token fee recipient");
        BridgeGate.Mint memory m = _mint(tokId, keccak256("burn-f3"), 1e8, 5e6, 796);
        m.feeTo = paid;
        vm.prank(relayer);
        gate.bridgeMint(_mintPV(_one(m)), "", _memos(1));
        assertEq(token.balanceOf(paid), 5e6 * UNIT);
        assertEq(token.balanceOf(relayer), 0);
        BridgeGate.Mint memory nofee = _mint(tokId, keccak256("burn-f4"), 1e8, 0, 797);
        nofee.feeTo = paid;
        gate.bridgeMint(_mintPV(_one(nofee)), "", _memos(1));
        assertEq(token.balanceOf(paid), 5e6 * UNIT, "no fee, nothing paid");
    }

    /// The real guest's mint public values (round trip): the memo hash it committed is the keccak of the pool-length memo the Rust test
    /// burned with (1152 bytes of 0x5a, not any other), and the fee recipient is the one it committed. The mint program takes the memo's
    /// bytes, refuses a length that is neither zero nor the pool's, and hashes them itself.
    function _memoBurned() internal pure returns (bytes memory memo) {
        memo = new bytes(1152);
        for (uint256 i; i < 1152; ++i) {
            memo[i] = 0x5a;
        }
    }

    function test_theGuestsMintWithItsOwnMemoAndFeeRecipient() public {
        BridgeGate.MintPV memory m = abi.decode(
            vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/mint-pv-roundtrip.hex"))), (BridgeGate.MintPV)
        );
        assertEq(keccak256(_memoBurned()), m.mints[0].memoHash);
        assertTrue(keccak256(new bytes(1152)) != m.mints[0].memoHash);
        assertEq(m.mints[0].feeTo, address(0xfefeFEFeFEFEFEFEFeFefefefefeFEfEfefefEfe));
    }

    function test_failedMintLeavesNoTrace() public {
        _out(ETH, 11, 1e8);
        _attest(1);
        bytes32 burn = keccak256("burn-11");
        bytes memory pv = _mintPV(_one(_mint(ethId, burn, 1e7, 0, pool.R())));
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        gate.bridgeMint(pv, "", _memos(1));
        assertFalse(gate.minted(burn)); // the revert undid the one-mint mark
        assertEq(gate.escrowUnits(ethId), 1e8);
    }

    function test_escrowSolvencyAcrossManyOperations() public {
        _out(ETH, 11, 3e8);
        _out(ETH, 12, 1e8);
        _attest(2);
        BridgeGate.Mint[] memory ms = new BridgeGate.Mint[](2);
        ms[0] = _mint(ethId, keccak256("a"), 1e8, 5e5, 801);
        ms[1] = _mint(ethId, keccak256("b"), 2e8, 0, 802);
        bytes memory pv = _mintPV(ms);
        vm.prank(relayer);
        gate.bridgeMint(pv, "", _memos(2));
        // value held = escrow units * unit (ETH): the gate can always cover what remains
        assertEq(address(gate).balance, gate.escrowUnits(ethId) * UNIT);
        assertEq(gate.escrowUnits(ethId), 4e8 - 3e8 - 5e5);
    }

    /// The Rust mint guest commits these exact bytes (generated by `cxfer-core`'s `the_public_values_encoding_is_the_solidity_abi_layout`
    /// into test/fixtures/mint-pv.hex, never hand-copied). The gate must decode them to the same values.
    function test_mintPublicValuesFromTheGuestEncoderDecode() public view {
        bytes memory raw = vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/mint-pv.hex")));
        BridgeGate.MintPV memory p = abi.decode(raw, (BridgeGate.MintPV));
        assertEq(p.version, 1);
        assertEq(p.chainBinding, bytes32(hex"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assertEq(p.bitcoinBurnRoot, bytes32(hex"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        assertEq(p.bitcoinPoolRoot, bytes32(hex"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"));
        assertEq(p.mints.length, 2);
        assertEq(p.mints[0].bridgeId, bytes32(hex"0101010101010101010101010101010101010101010101010101010101010101"));
        assertEq(p.mints[0].burnId, bytes32(hex"0202020202020202020202020202020202020202020202020202020202020202"));
        assertEq(p.mints[0].unitsOut, 900);
        assertEq(p.mints[0].fee, 100);
        assertEq(p.mints[0].inner, uint256(0x0303030303030303030303030303030303030303030303030303030303030303));
        assertEq(p.mints[1].unitsOut, 7);
        assertEq(p.mints[1].fee, 0);
        assertEq(p.mints[1].inner, uint256(0x0606060606060606060606060606060606060606060606060606060606060606));
        assertEq(p.mints[0].memoHash, bytes32(hex"0707070707070707070707070707070707070707070707070707070707070707"));
        assertEq(p.mints[1].memoHash, keccak256(""), "an empty memo hashes to keccak256 of nothing");
        assertEq(p.mints[0].feeTo, address(0x0909090909090909090909090909090909090909));
        assertEq(p.mints[1].feeTo, address(0), "no fee recipient committed: the submitter is paid");
        // and re-encoding is byte-identical (no trailing or padded-differently words)
        assertEq(abi.encode(p), raw);
    }

    /// Guest outputs from the Rust round trip (cross-out mint -> burn -> mint proof), generated by
    /// `cxfer-core`'s `the_whole_round_trip_...` test into test/fixtures/{relay-pv,mint-pv-roundtrip}.hex, never hand-copied.
    /// The gate's structs must decode both, the chain binding must be the gate's own formula, and the mint proof's roots must
    /// be exactly the roots the relay proof committed (the two checks `bridgeMint` makes on-chain against attested state).
    function test_roundTripPublicValuesFromTheRustGuestsDecodeAndAgree() public view {
        BridgeGate.ReflectionPV memory r = abi.decode(
            vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/relay-pv.hex"))), (BridgeGate.ReflectionPV)
        );
        bytes memory rawMint = vm.parseBytes(string.concat("0x", vm.readFile("test/fixtures/mint-pv-roundtrip.hex")));
        BridgeGate.MintPV memory m = abi.decode(rawMint, (BridgeGate.MintPV));

        bytes32 binding = keccak256(abi.encodePacked(uint256(1), address(0x5e5E5e5e5E5e5E5E5e5E5E5e5e5E5E5E5e5E5E5e)));
        assertEq(r.chainBinding, binding, "ReflectionPV.chainBinding is keccak(chainid, gate)");
        assertEq(m.chainBinding, binding, "MintPV.chainBinding is the same deployment");
        assertEq(r.bitcoinHeight, 102);
        assertEq(r.crossOutCount, 1, "the guest took in one cross-out");
        assertTrue(r.crossOutHash != bytes32(0));
        assertEq(r.crossOutCutoff, 1_700_000_000, "the median time past of the round trip's blocks");
        assertTrue(r.priorDigest != r.newDigest && r.newDigest != bytes32(0));
        assertTrue(r.bitcoinPrevHash != bytes32(0) && r.bitcoinTipHash != bytes32(0));

        assertEq(m.version, 1);
        assertEq(m.bitcoinPoolRoot, r.bitcoinPoolRoot, "the mint proves against the pool root the relay committed");
        assertEq(m.bitcoinBurnRoot, r.bitcoinBurnRoot, "and the burn root the relay committed");
        assertEq(m.mints.length, 1);
        assertEq(m.mints[0].bridgeId, bytes32(hex"1111111111111111111111111111111111111111111111111111111111111111"));
        assertEq(m.mints[0].unitsOut, 900);
        assertEq(m.mints[0].fee, 100, "value 1000 minus the 900 the burner pinned");
        assertEq(m.mints[0].inner, uint256(0x2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a));
        assertEq(
            m.mints[0].memoHash,
            keccak256(_memoBurned()),
            "the round trip burned with the pool-length memo of 0x5a"
        );
        assertEq(m.mints[0].feeTo, address(0xfefeFEFeFEFEFEFEFeFefefefefeFEfEfefefEfe));
        assertEq(abi.encode(m), rawMint, "re-encoding is byte-identical");
    }
}

contract RefusesEth {
    receive() external payable {
        revert("no");
    }
}
