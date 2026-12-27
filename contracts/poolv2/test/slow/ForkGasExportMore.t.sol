// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {BridgeGate} from "../../src/BridgeGate.sol";
import {GateAncestry} from "../../src/GateAncestry.sol";
import {ShieldBoxes} from "../../src/ShieldBox.sol";
import {SwapEscrow} from "../../src/SwapEscrow.sol";
import {HasherStack} from "../HasherStack.sol";
import {FlagVerifier, MockToken} from "../PoolV2Mocks.sol";
import {MockSP1, MockGateRelay} from "../BridgeGateMocks.sol";
import {GateRead} from "../GateRead.sol";

/// EXPORT for an independent EVM client, not a check (ForkGasExport.t.sol's pattern): the gate's cross-out, the shield boxes and
/// the swap escrow, each over what its own unit test builds (BridgeGate.t.sol, ShieldBox.t.sol, SwapEscrow.t.sol). With
/// FORK_GAS_EXPORT=<name> in the environment the three tests write, for `tools/fork-gas/fork-gas.py`:
///     slow-mode/<name>-gateout-...   BridgeGate.crossOut
///     slow-mode/<name>-box-...       ShieldBoxes.complete and refund
///     slow-mode/<name>-escrow-...    SwapEscrow.lock, claim and refund
/// one dumped state and one transaction for each call, sent by SENDER (anvil's first account). Without the variable they are skipped.
///     FORK_GAS_EXPORT=fg forge test --match-path test/slow/ForkGasExportMore.t.sol -vv
///
/// WHAT IS REAL: BridgeGate, GateAncestry, ShieldedPoolV2 and its hasher, ShieldBoxes and its boxes, SwapEscrow's code.
/// WHAT IS A STAND-IN: the pool's verifier is `FlagVerifier`, which accepts anything, so the spend inside `crossOut` and inside
/// `lock` carries NO proof and pays for none (a real spend adds its proof's calldata and the verifier's work: see the pool's own
/// `fast` scenario); the gate's proof verifier and header relay are the unit test's mocks; the token is a plain ERC-20.
/// Everything is made inside the test's own call, not in `setUp`: `vm.dumpState` writes the accounts and storage slots the running
/// test call has read or written, so what a `setUp` made would not all be in the dump.
abstract contract ForkGasStep is Test {
    /// anvil's first account: the runner signs with its well-known key
    address constant SENDER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;

    string base;

    function _part(string memory part) internal {
        base = string.concat("slow-mode/", vm.envOr("FORK_GAS_EXPORT", string("")), "-", part);
        vm.deal(SENDER, 1000 ether);
    }

    /// Dumps the state under the scenario's own name, writes the call and sends it here from SENDER for good.
    function _step(string memory name, address to, bytes memory data, string memory note) internal returns (bytes memory ret) {
        vm.dumpState(string.concat(base, "-state-", name, ".json"));
        string memory o = string.concat("run-", name);
        vm.serializeString(o, "name", name);
        vm.serializeString(o, "state", name);
        vm.serializeString(o, "prior", "");
        vm.serializeString(o, "chainId", vm.toString(block.chainid));
        vm.serializeString(o, "number", vm.toString(vm.getBlockNumber()));
        vm.serializeString(o, "timestamp", vm.toString(vm.getBlockTimestamp()));
        vm.serializeAddress(o, "to", to);
        vm.serializeBool(o, "create", false);
        vm.serializeString(o, "value", "0");
        vm.serializeBytes(o, "data", data);
        vm.serializeAddress(o, "flagAt", address(0));
        vm.serializeString(o, "flagSlot", "0");
        vm.serializeAddress(o, "watch", address(0));
        vm.serializeString(o, "kind", "call");
        vm.serializeString(o, "expect", "ok");
        vm.writeFile(string.concat(base, "-tx-", name, ".json"), vm.serializeString(o, "note", note));
        vm.prank(SENDER);
        bool ok;
        (ok, ret) = to.call(data);
        assertTrue(ok, string.concat(name, ": the call failed here"));
    }

    /// the same call measured and then undone
    function _probe(string memory name, address to, bytes memory data, string memory note) internal {
        uint256 snap = vm.snapshotState();
        _step(name, to, data, note);
        vm.revertToState(snap);
    }
}

contract ForkGasExportMoreTest is ForkGasStep {
    using GateRead for BridgeGate;

    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant TXBTC = 5;
    uint256 constant UNIT = 1e10;

    ShieldedPoolV2 pool;
    MockToken token;
    address alice = makeAddr("alice");

    function _on() internal {
        if (bytes(vm.envOr("FORK_GAS_EXPORT", string(""))).length == 0) vm.skip(true);
    }

    /// The pool the three unit tests build: ETH and one ERC-20, over the verifier that accepts anything.
    function _pool() internal {
        token = new MockToken();
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(TXBTC, address(token), UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg);
        vm.deal(alice, 100 ether);
    }

    function _memo(bytes1 b) internal pure returns (bytes memory m) {
        m = new bytes(1152);
        m[5] = b;
    }

    // ───────────────────────── BridgeGate.crossOut ─────────────────────────

    BridgeGate gate;

    function _out(uint256 asset, uint256 nf, bytes32 dest) internal view returns (bytes memory) {
        ShieldedPoolV2.Transaction memory t;
        t.root = pool.root();
        t.asset = asset;
        t.nf = [nf, uint256(0)];
        t.recipient = address(gate);
        t.caller = address(gate);
        t.exit = 1e8;
        t.exitData = abi.encode(dest);
        return abi.encodeCall(BridgeGate.crossOut, (t));
    }

    /// `crossOut` four times: each asset's first (it records the asset under its bridge id) and one after it. The gate is
    /// BridgeGateTest's: the lane counts as open because the test chain's block number is below MAX_LANE_STALE.
    function test_exportGateOut() public {
        _on();
        _part("gateout");
        _pool();
        MockGateRelay relay = new MockGateRelay(40);
        gate = new BridgeGate(pool, new MockSP1(), keccak256("relay-vkey"), keccak256("mint-vkey"), relay, 6, relay.at(10), keccak256("genesis"), new GateAncestry());
        gate.noteAnchor();
        vm.roll(block.number + gate.ANCHOR_DWELL());
        gate.noteAnchor();
        token.mint(alice, 1000 ether);
        vm.startPrank(alice);
        pool.shield{value: 5 ether}(ETH, 5e8, 42, "");
        token.approve(address(pool), type(uint256).max);
        pool.shield(TXBTC, 5e8, 43, "");
        vm.stopPrank();
        string memory standIn = " (STAND-IN pool verifier: no spend proof in the calldata, none checked)";
        _step("crossout-eth-first", address(gate), _out(ETH, 11, keccak256("leaf 1")), string.concat("BridgeGate.crossOut of 1 ETH, the gate's first cross-out and the asset's first", standIn));
        _step("crossout-eth", address(gate), _out(ETH, 12, keccak256("leaf 2")), string.concat("BridgeGate.crossOut of 1 ETH, the asset's second", standIn));
        _step("crossout-token-first", address(gate), _out(TXBTC, 13, keccak256("leaf 3")), string.concat("BridgeGate.crossOut of an ERC-20 asset, the asset's first", standIn));
        _step("crossout-token", address(gate), _out(TXBTC, 14, keccak256("leaf 4")), string.concat("BridgeGate.crossOut of an ERC-20 asset, the asset's second", standIn));
        assertEq(gate.crossOutCount(), 4, "four cross-outs recorded");
    }

    // ───────────────────────── ShieldBoxes ─────────────────────────

    /// A box completed for the first time (the box is deployed), completed again, a token box, and a refund.
    function test_exportBox() public {
        _on();
        _part("box");
        _pool();
        ShieldBoxes boxes = new ShieldBoxes(pool);
        bytes memory memo = _memo(0x55);
        ShieldBoxes.Intent memory i = ShieldBoxes.Intent(ETH, 0xabc, keccak256(memo), alice, uint64(block.timestamp + 1 days), 0.001 ether);
        address box = boxes.boxOf(i);
        vm.deal(box, 1.234567890123456789 ether); // paid before it exists
        _step("complete-eth-first", address(boxes), abi.encodeCall(ShieldBoxes.complete, (i, memo)), "ShieldBoxes.complete: an ETH box completed for the first time (the box is deployed), a tip to the sender, memo of 1,152 bytes, the pool's first note");
        vm.deal(box, box.balance + 0.5 ether);
        _step("complete-eth", address(boxes), abi.encodeCall(ShieldBoxes.complete, (i, memo)), "ShieldBoxes.complete: the same ETH box, paid again and completed again");
        ShieldBoxes.Intent memory k = ShieldBoxes.Intent(TXBTC, 0xabc, keccak256(memo), alice, uint64(block.timestamp + 1 days), 100 * UNIT);
        token.mint(boxes.boxOf(k), 50_000 * UNIT + 7);
        _step("complete-token-first", address(boxes), abi.encodeCall(ShieldBoxes.complete, (k, memo)), "ShieldBoxes.complete: an ERC-20 box completed for the first time (the box is deployed), a tip to the sender");
        ShieldBoxes.Intent memory r = ShieldBoxes.Intent(ETH, 0xdef, keccak256(memo), SENDER, uint64(block.timestamp + 1 days), 0);
        vm.deal(boxes.boxOf(r), 1 ether);
        _step("refund-eth-first", address(boxes), abi.encodeCall(ShieldBoxes.refund, (r, address(0))), "ShieldBoxes.refund: an ETH box that was never completed, refunded by its refund address (the box is deployed)");
        assertEq(pool.nextIndex(), 6, "three notes shielded");
    }

    // ───────────────────────── SwapEscrow ─────────────────────────

    uint256 constant SECRET = 0x5ec7e7a5ec7e7a5ec7e7a5ec7e7a5ec7e7a5ec7e7a5ec7e7a5ec7e7a5ec7e7;

    /// One lock, its claim (measured and undone), and its refund after the deadline.
    function test_exportEscrow() public {
        _on();
        _part("escrow");
        _pool();
        SwapEscrow escrow = new SwapEscrow(pool);
        vm.prank(alice);
        pool.shield{value: 2 ether}(ETH, 2e8, 42, "");
        bytes memory memo = _memo(0xc1);
        SwapEscrow.Terms memory s;
        s.asset = ETH;
        s.units = 1e8;
        VmSafe.Wallet memory w = vm.createWallet(SECRET);
        s.adaptorX = w.publicKeyX;
        s.adaptorOdd = uint8(w.publicKeyY & 1);
        s.deadline = uint64(block.timestamp + 1 hours);
        s.claimInner = 101;
        s.claimMemoHash = keccak256(memo);
        s.claimFallback = makeAddr("bob");
        s.refundInner = 102;
        s.refundMemoHash = keccak256("");
        s.refundFallback = alice;
        ShieldedPoolV2.Transaction memory t;
        t.root = pool.root();
        t.asset = ETH;
        t.nf = [uint256(11), uint256(0)];
        t.recipient = address(escrow);
        t.caller = address(escrow);
        t.exit = 1e8;
        t.exitData = abi.encode(uint8(4), s);
        _step("lock", address(escrow), abi.encodeCall(SwapEscrow.lock, (t)), "SwapEscrow.lock of 1 ETH (STAND-IN pool verifier: no spend proof in the calldata, none checked)");
        _probe("claim", address(escrow), abi.encodeCall(SwapEscrow.claim, (11, s, SECRET, memo)), "SwapEscrow.claim with the secret: the claim side's note shielded, memo of 1,152 bytes");
        vm.warp(s.deadline + 1);
        _step("refund", address(escrow), abi.encodeCall(SwapEscrow.refund, (11, s, "")), "SwapEscrow.refund after the deadline: the refund side's note shielded, no memo");
        assertEq(uint8(escrow.stateOf(escrow.lockIdOf(11, s))), uint8(SwapEscrow.State.Done), "the lock is settled");
    }
}
