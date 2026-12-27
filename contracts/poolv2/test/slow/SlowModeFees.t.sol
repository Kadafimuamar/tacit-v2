// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, console} from "forge-std/Test.sol";
import {Hardened72} from "../reference/Hardened72.sol";
import {ShieldedPoolV2, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {FakeStream} from "./SlowModeFake.t.sol";

/// Who pays the slow-mode streamer: each spend's own `fee`, paid to the `relayer` its extHash binds, at `transact`.
/// The batch's statements are built here from the pool's own extHashOf (the fake stream stands in for the guest, which
/// would also check the spend relation); everything after publish is the real ShieldedPoolV2 and Hardened72 code.
contract SlowModeFeesTest is Test {
    uint256 constant UNIT = 1e10;
    uint256 constant ASSET = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    address constant PAYEE = 0x5656565656565656565656565656565656565656;
    address constant BATCHER = 0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB;
    address constant SOMEONE = 0x000000000000000000000000000000000000c0DE;
    address constant SUBMITTER = 0x000000000000000000000000000000000000D00d;
    /// The pinned stream's whole run (begin and every step), billed gas as `DualModeRealTest._send` counts it (intrinsic and
    /// EIP-7623 floor included; its test logs "whole stream, billed gas").
    uint256 constant STREAM_GAS = 68_089_423;

    FakeStream stream;
    Hardened72 h72;
    ShieldedPoolV2 pool;
    uint256 nextNf = 1;

    function setUp() public {
        stream = new FakeStream(keccak256("program A"));
        h72 = new Hardened72(stream, address(stream).codehash);
        address a = deployCode("Poseidon2Parts.sol:Poseidon2H2");
        address b = deployCode("Poseidon2Parts.sol:Poseidon2H3");
        address c = deployCode("Poseidon2Parts.sol:Poseidon2Climb");
        IPoolV2Hasher hasher = IPoolV2Hasher(deployCode("Poseidon2Hasher.sol:Poseidon2Hasher", abi.encode(a, b, c)));
        ShieldedPoolV2.AssetConfig[] memory assets = new ShieldedPoolV2.AssetConfig[](1);
        assets[0] = ShieldedPoolV2.AssetConfig(ASSET, address(0), UNIT);
        pool = ShieldedPoolV2(deployCode("ShieldedPoolV2.sol:ShieldedPoolV2", abi.encode(h72, hasher, assets)));
        vm.deal(address(this), 10_000 ether);
        for (uint256 i; i < 4; i++) pool.shield{value: 1_000_000 * UNIT}(ASSET, 1_000_000, i + 1, "");
    }

    // ---- helpers -----------------------------------------------------------------------------------------------------

    function spend(uint64 exit, uint64 fee, address relayer, address caller)
        internal
        returns (ShieldedPoolV2.Transaction memory t, bytes32 leaf)
    {
        t.root = pool.root();
        t.asset = ASSET;
        t.nf = [nextNf++, 0];
        t.recipient = PAYEE;
        t.exit = exit;
        t.fee = fee;
        t.relayer = relayer;
        t.caller = caller;
        uint256[8] memory pub =
            [t.root, ASSET, t.nf[0], 0, 0, 0, uint256(exit) + fee, pool.extHashOf(t)];
        leaf = keccak256(abi.encodePacked(bytes1(0), pub));
    }

    function fold(bytes32[] memory a) internal pure returns (bytes32) {
        bytes32[] memory w = new bytes32[](a.length);
        for (uint256 i; i < a.length; i++) w[i] = a[i];
        for (uint256 n = w.length; n > 1; n = (n + 1) / 2) {
            for (uint256 j; j < n; j += 2) w[j / 2] = keccak256(abi.encodePacked(hex"01", w[j], w[j + 1 < n ? j + 1 : j]));
        }
        return w[0];
    }

    function path(bytes32[] memory orig, uint256 index) internal pure returns (bytes memory branch) {
        bytes32[] memory a = new bytes32[](orig.length);
        for (uint256 i; i < a.length; i++) a[i] = orig[i];
        uint256 n = a.length;
        branch = abi.encodePacked(uint16(n), uint16(index));
        while (n > 1) {
            uint256 sibling = index ^ 1;
            branch = bytes.concat(branch, a[sibling < n ? sibling : index]);
            for (uint256 j; j < n; j += 2) a[j / 2] = keccak256(abi.encodePacked(hex"01", a[j], a[j + 1 < n ? j + 1 : j]));
            index /= 2;
            n = (n + 1) / 2;
        }
    }

    /// The batcher's job, minus proving: stand in for the finished stream run, then publish (by `by`).
    function settle(bytes32[] memory leaves, address by) internal returns (uint256 gasUsed) {
        stream.record(sha256(abi.encodePacked(h72.idFor(address(pool), leaves.length, fold(leaves)))));
        vm.prank(by);
        uint256 g = gasleft();
        h72.publish(address(pool), leaves, "");
        gasUsed = g - gasleft();
    }

    function batch(uint256 n, uint64 fee) internal returns (ShieldedPoolV2.Transaction[] memory ts, bytes32[] memory leaves) {
        ts = new ShieldedPoolV2.Transaction[](n);
        leaves = new bytes32[](n);
        for (uint256 i; i < n; i++) (ts[i], leaves[i]) = spend(100, fee, BATCHER, address(0));
    }

    // ---- the relayer is paid, whoever publishes or submits -----------------------------------------------------------

    function test_batcherPaidInFullWhenSomeoneElsePublishesAndSubmits() public {
        (ShieldedPoolV2.Transaction[] memory ts, bytes32[] memory leaves) = batch(3, 7);
        settle(leaves, SOMEONE); // a stranger front-runs publish: it only records the batch
        assertEq(BATCHER.balance, 0, "publish pays nothing");
        for (uint256 i; i < 3; i++) {
            ts[i].proof = path(leaves, i);
            vm.prank(SUBMITTER); // and a stranger submits every spend
            pool.transact(ts[i]);
        }
        assertEq(BATCHER.balance, 3 * 7 * UNIT, "every fee reaches the bound relayer");
        assertEq(PAYEE.balance, 3 * 100 * UNIT);
        assertEq(SOMEONE.balance + SUBMITTER.balance, 0);
    }

    function test_relayerCannotBeRedirected() public {
        (ShieldedPoolV2.Transaction[] memory ts, bytes32[] memory leaves) = batch(2, 7);
        settle(leaves, SOMEONE);
        ShieldedPoolV2.Transaction memory t = ts[0];
        t.proof = path(leaves, 0);
        t.relayer = SUBMITTER; // the extHash, so the leaf, no longer matches
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(t);
        t.relayer = BATCHER;
        t.fee = 8;
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(t);
        t.fee = 7;
        pool.transact(t);
        assertEq(BATCHER.balance, 7 * UNIT);
    }

    function test_mixedBatchSettles() public {
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](4);
        bytes32[] memory leaves = new bytes32[](4);
        (ts[0], leaves[0]) = spend(100, 0, address(0), address(0)); // no fee, no relayer
        (ts[1], leaves[1]) = spend(100, 0, BATCHER, address(0)); // no fee, relayer named
        (ts[2], leaves[2]) = spend(100, 5, BATCHER, address(0));
        (ts[3], leaves[3]) = spend(0, 9, BATCHER, address(0)); // a pure fee spend, no exit
        settle(leaves, SOMEONE);
        for (uint256 i; i < 4; i++) {
            ts[i].proof = path(leaves, i);
            pool.transact(ts[i]);
        }
        assertEq(BATCHER.balance, 14 * UNIT);
        assertEq(PAYEE.balance, 300 * UNIT);
    }

    /// fee != 0 with relayer 0 (or the pool, or the token) is refused by transact (DeadEnd), whatever the verifier: such a
    /// spend in a published batch can never settle. The batcher must refuse it when building the batch.
    function test_feeWithZeroRelayerNeverSettles() public {
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](2);
        bytes32[] memory leaves = new bytes32[](2);
        (ts[0], leaves[0]) = spend(100, 5, address(0), address(0));
        (ts[1], leaves[1]) = spend(100, 5, BATCHER, address(0));
        settle(leaves, SOMEONE);
        ts[0].proof = path(leaves, 0);
        vm.expectRevert(ShieldedPoolV2.DeadEnd.selector);
        pool.transact(ts[0]);
        ts[1].proof = path(leaves, 1);
        pool.transact(ts[1]); // the rest of the batch is unaffected
        assertEq(BATCHER.balance, 5 * UNIT);
    }

    /// A spend that names its own caller can be submitted only by that caller: the batcher, having streamed and
    /// published, cannot collect its fee if the user withholds. Batchers take only caller 0 or caller = themselves.
    function test_userCallerCanWithholdTheFee() public {
        address user = address(0xA11CE);
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](2);
        bytes32[] memory leaves = new bytes32[](2);
        (ts[0], leaves[0]) = spend(100, 5, BATCHER, user);
        (ts[1], leaves[1]) = spend(100, 5, BATCHER, BATCHER);
        settle(leaves, BATCHER);
        ts[0].proof = path(leaves, 0);
        vm.prank(BATCHER);
        vm.expectRevert(ShieldedPoolV2.NotCaller.selector);
        pool.transact(ts[0]);
        ts[1].proof = path(leaves, 1);
        vm.prank(SUBMITTER);
        vm.expectRevert(ShieldedPoolV2.NotCaller.selector);
        pool.transact(ts[1]);
        vm.prank(BATCHER);
        pool.transact(ts[1]);
        assertEq(BATCHER.balance, 5 * UNIT);
    }

    // ---- break-even ------------------------------------------------------------------------------------------------

    /// The batcher's on-chain cost per batch: the stream (`STREAM_GAS`), publish (measured here, + 21,000 + calldata), and,
    /// if it submits the spends itself, each transact (measured here, + 21,000 + calldata). Break-even fee per spend =
    /// cost * gas price / n. Proving (off chain, GPU) is not in it. The stream's gas is set by the proof's shape, assumed
    /// the same for every n (measured only on the pinned n = 3 proof).
    function test_breakEvenTable() public {
        uint256[6] memory sizes = [uint256(1), 4, 16, 32, 64, 256];
        uint256[4] memory prices = [uint256(5e8), 1e9, 2e9, 10e9];
        console.log("n | publish tx gas | transact tx gas (each) | batch gas | break-even fee/spend in wei at 0.5, 1, 2, 10 gwei (pool unit = 1e10 wei)");
        for (uint256 k; k < sizes.length; k++) {
            uint256 n = sizes[k];
            (ShieldedPoolV2.Transaction[] memory ts, bytes32[] memory leaves) = batch(n, 1);
            uint256 pub = settle(leaves, BATCHER) + 21_000 + 16 * (4 + 32 * 5 + 32 * n);
            ts[0].proof = path(leaves, 0);
            uint256 g = gasleft();
            vm.prank(BATCHER);
            pool.transact(ts[0]);
            // a spend's calldata is ~ 14 words + the branch; count it all as non-zero bytes (upper bound)
            uint256 tx1 = g - gasleft() + 21_000 + 16 * (4 + 32 * 20 + ts[0].proof.length);
            uint256 total = STREAM_GAS + pub + n * tx1;
            string memory row = string.concat(vm.toString(n), " | ", vm.toString(pub), " | ", vm.toString(tx1), " | ", vm.toString(total), " |");
            for (uint256 p; p < prices.length; p++) {
                row = string.concat(row, " ", vm.toString(total * prices[p] / n));
            }
            console.log(row);
        }
    }
}
