// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {BridgeGate} from "../src/BridgeGate.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {IGateAncestry} from "../src/GateInterfaces.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier} from "./PoolV2Mocks.sol";
import {MockSP1, MockGateRelay} from "./BridgeGateMocks.sol";
import {GateRead} from "./GateRead.sol";

/// Caps finding F7 against the final cut (b309c20e9): one attestation on a Bitcoin branch that later loses stops the
/// lane for good, and the gate goes on taking cross-outs into it.
///
/// This file is compiled twice. As `LaneFreezeCut.t.sol` it imports the sources as cut and `PATCHED` is false. The
/// copy `LaneFreezePatched.t.sol` (made from this file by `scripts/make-patched.sh`) imports the sources with the one
/// added line in `BridgeGate.crossOut` and `PATCHED` is true.
///
/// Real code: `BridgeGate`, `GateAncestry`, `ShieldedPoolV2` and its hasher. Stood in for, with the repository's own
/// test doubles: the gate's proof verifier (`MockSP1`), the header relay (`MockGateRelay`: a chain a test can fork) and
/// the pool's verifier (`FlagVerifier`, for the users' honest spends).
contract LaneFreezeLatchTest is Test {
    using GateRead for BridgeGate;

    bool constant PATCHED = true;
    /// True in `LaneFreezeLatch.t.sol` only: the build where `noteAnchor` records whether the lane's block is on the
    /// relay's chain and `crossOut` reads the record. It refuses only once somebody has called `noteAnchor`.
    bool constant LATCHED = true;

    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34; // as DeployPoolV2
    uint256 constant ETH_UNIT = 1e10;
    uint256 constant CONF = 24;
    bytes32 constant RELAY_KEY = keccak256("relay-vkey");
    bytes32 constant MINT_KEY = keccak256("mint-vkey");
    bytes32 constant GENESIS_DIGEST = keccak256("genesis");
    bytes32 constant DEST = keccak256("bitcoin-note-leaf");
    bytes32 constant POOL_ROOT = keccak256("pool-root");
    bytes32 constant BURN_ROOT = keccak256("burn-root");
    /// Where the lane stands when a test begins: `setUp` has made the gate's first attestation, from the genesis anchor
    /// (block 10) to block OPENED, and it left digest D0. The gate takes no cross-out before that attestation.
    uint256 constant OPENED = 12;
    bytes32 constant D0 = keccak256("digest 0");
    bytes32 constant D1 = keccak256("digest 1");
    bytes32 constant D2 = keccak256("digest 2");

    ShieldedPoolV2 pool;
    MockSP1 sp1;
    MockGateRelay relay;
    IGateAncestry walker;
    BridgeGate gate;
    bytes32 ethId;
    address alice = makeAddr("alice");
    uint256 nextNf = 1000;

    function setUp() public {
        vm.warp(1_790_000_000);
        vm.roll(1_000_000);
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), ETH_UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg);
        sp1 = new MockSP1();
        walker = new GateAncestry();
        relay = new MockGateRelay(60); // Bitcoin blocks 0..59; with 24 confirmations the matured anchor is block 35
        gate = new BridgeGate(pool, sp1, RELAY_KEY, MINT_KEY, relay, CONF, relay.at(10), GENESIS_DIGEST, walker);
        _settle();
        // the first attestation, with no cross-out in it: the lane is open from here
        gate.attestReflection(_reflection(GENESIS_DIGEST, D0, relay.at(10), relay.at(OPENED)), "");
        assertEq(gate.lastAttestBlock(), vm.getBlockNumber());
        ethId = gate.bridgeIdFor(address(0));
        vm.deal(alice, 5000 ether);
        vm.prank(alice);
        pool.shield{value: 5000 ether}(ETH, 5000e8, 42, "");
    }

    // ───────── helpers ─────────

    function _settle() internal {
        gate.noteAnchor();
        vm.roll(vm.getBlockNumber() + 100);
        gate.noteAnchor();
    }

    function _spend(uint64 units) internal returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = ETH;
        t.nf = [nextNf++, uint256(0)];
        t.recipient = address(gate);
        t.caller = address(gate);
        t.exit = units;
        t.exitData = abi.encode(DEST);
    }

    function _crossOut(uint64 units) internal {
        ShieldedPoolV2.Transaction memory t = _spend(units);
        vm.prank(alice);
        gate.crossOut(t);
    }

    function _refused(uint64 units, bytes4 why) internal {
        ShieldedPoolV2.Transaction memory t = _spend(units);
        vm.prank(alice);
        vm.expectRevert(why);
        gate.crossOut(t);
    }

    function _reflection(bytes32 prior, bytes32 next, bytes32 prev, bytes32 tip) internal view returns (bytes memory) {
        BridgeGate.ReflectionPV memory r;
        r.chainBinding = gate.CHAIN_BINDING();
        r.priorDigest = prior;
        r.newDigest = next;
        r.bitcoinPrevHash = prev;
        r.bitcoinTipHash = tip;
        r.bitcoinHeight = uint64(relay.blockHeight(tip));
        r.bitcoinPoolRoot = POOL_ROOT;
        r.bitcoinBurnRoot = BURN_ROOT;
        uint64 n = gate.crossOutCount();
        r.crossOutCount = n;
        r.crossOutHash = gate.crossOutHashAt(n);
        r.crossOutCutoff = n == 0 ? 0 : gate.crossOutTimeAt(n - 1);
        return abi.encode(r);
    }

    /// The relay follows a branch of 30 blocks on real block 40 until the gate has attested on it, then Bitcoin's own
    /// chain (120 blocks) takes the relay back. Returns the branch block the lane's cursor is left on.
    function _attestOnALosingBranch() internal returns (bytes32 forkAnchor) {
        bytes32 head = relay.fork(relay.at(40), 30, 1);
        relay.setTip(head);
        forkAnchor = head; // the branch's matured anchor: its tip walked back 24 blocks
        for (uint256 i; i < CONF; ++i) {
            forkAnchor = relay.blockParent(forkAnchor);
        }
        _settle(); // the dwell: 100 Ethereum blocks with the branch on the relay
        gate.attestReflection(_reflection(D0, D1, relay.at(OPENED), forkAnchor), "");
        assertEq(gate.lastReflectionBlockHash(), forkAnchor, "the lane's cursor is a block of the branch");

        relay.extend(60); // Bitcoin's chain, heavier, reaches the relay
        assertEq(relay.canonicalSince(forkAnchor), 0, "the branch is off the relay's chain");
        _settle();
    }

    // ───────── the finding, at the final cut ─────────

    /// As cut: after the lane is dead the gate goes on taking cross-outs, with no cap, until two days have passed.
    /// With the added line: it takes none from the moment the relay has left the branch.
    function test_F7_crossOutsIntoALaneThatCanNeverMint() public {
        _crossOut(30e8); // users' ETH in escrow: 30 ETH
        skip(15 minutes);
        bytes32 forkAnchor = _attestOnALosingBranch();

        // the lane is dead: a batch over Bitcoin's own blocks does not start at the cursor ...
        bytes memory honest = _reflection(D1, D2, relay.at(OPENED), relay.at(95));
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(honest, "");
        // ... and one that goes on from the cursor along the branch does not end on the relay's chain
        bytes32 next = relay.fork(forkAnchor, 1, 1);
        bytes memory onBranch = _reflection(D1, D2, forkAnchor, next);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(onBranch, "");

        if (PATCHED) {
            _refused(1, BridgeGate.LaneStale.selector);
            _refused(4000e8, BridgeGate.LaneStale.selector);
            assertEq(gate.escrowUnits(ethId), 30e8, "nothing more went into the dead lane");
            assertEq(address(gate).balance, 30 ether);
        } else {
            _crossOut(25e8);
            _crossOut(4000e8); // no cap: whatever users send
            assertEq(gate.escrowUnits(ethId), 4055e8, "4,055 ETH in a lane that will never mint");
            assertEq(address(gate).balance, 4055 ether);
            // only the two-day clock stops it
            vm.roll(vm.getBlockNumber() + 14_401);
            _refused(1, BridgeGate.LaneStale.selector);
        }
    }

    // ───────── what the added line must not break ─────────

    /// A lane after its first attestation, and after an ordinary one, takes cross-outs.
    function test_aLiveLaneTakesCrossOuts() public {
        _crossOut(10e8);
        skip(15 minutes);
        gate.attestReflection(_reflection(D0, D1, relay.at(OPENED), relay.at(35)), "");
        assertEq(gate.lastReflectionBlockHash(), relay.at(35));
        _crossOut(10e8);
        assertEq(gate.escrowUnits(ethId), 20e8);
    }

    /// The relay leaves the chain of the lane's cursor for a while and comes back to it (a branch that forked below
    /// the cursor, then Bitcoin's chain again). As cut the gate takes cross-outs throughout. With the added line it
    /// refuses them while the cursor is off the relay's chain and takes them again afterwards: nothing latches.
    function test_theRelayLeavesTheCursorsChainAndReturns() public {
        skip(15 minutes);
        gate.attestReflection(_reflection(D0, D1, relay.at(OPENED), relay.at(35)), "");
        bytes32 head = relay.fork(relay.at(30), 40, 7); // forks below the cursor (block 35), longer than the chain
        relay.setTip(head);
        assertEq(relay.canonicalSince(relay.at(35)), 0);
        if (LATCHED) {
            _crossOut(1e8); // nobody has called noteAnchor yet: still taken
            gate.noteAnchor();
        }
        if (PATCHED) _refused(5e8, BridgeGate.LaneStale.selector);
        else _crossOut(5e8);

        relay.extend(30); // Bitcoin's chain again: 90 blocks
        assertGt(relay.canonicalSince(relay.at(35)), 0);
        if (LATCHED) {
            _refused(5e8, BridgeGate.LaneStale.selector); // still refused until the next noteAnchor
            gate.noteAnchor();
        }
        _crossOut(5e8);
        assertEq(gate.escrowUnits(ethId), LATCHED ? 6e8 : PATCHED ? 5e8 : 10e8);
    }

    /// The latched build only: a record left set is cleared by the attestation that moves the lane on, with no call of
    /// `noteAnchor` in between. (The lane's block is block 12, where its first attestation ended; the settled anchor is
    /// block 35. The lane is open when the test begins, so each refusal here is the record's.)
    function test_latched_anAttestationClearsTheRecord() public {
        if (!LATCHED) return;
        bytes32 head = relay.fork(relay.at(5), 80, 7); // forks below the lane's block, longer than the chain
        relay.setTip(head);
        assertEq(relay.canonicalSince(relay.at(OPENED)), 0);
        gate.noteAnchor();
        _refused(5e8, BridgeGate.LaneStale.selector);

        relay.extend(40); // Bitcoin's chain again: 100 blocks
        assertGt(relay.canonicalSince(relay.at(OPENED)), 0);
        _refused(5e8, BridgeGate.LaneStale.selector); // nobody has called noteAnchor since
        vm.roll(vm.getBlockNumber() + 100);
        skip(15 minutes);
        gate.attestReflection(_reflection(D0, D1, relay.at(OPENED), relay.at(35)), "");
        assertEq(gate.lastReflectionBlockHash(), relay.at(35));
        _crossOut(5e8);
        assertEq(gate.escrowUnits(ethId), 5e8);
    }

    /// The size the added line costs. The gate's one-transaction deployment test in the repository allows 10,700 bytes.
    function test_runtimeSize() public {
        uint256 size = address(gate).code.length;
        emit log_named_uint(PATCHED ? "BridgeGate runtime, with the added line" : "BridgeGate runtime, as cut", size);
        assertLe(size, 10_700);
        if (!PATCHED) assertEq(size, 10_490, "this build is not the repository's build of the gate");
    }
}
