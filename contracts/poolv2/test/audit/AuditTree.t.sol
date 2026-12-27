// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, Vm} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Hasher, IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../../src/Poseidon2Hasher.sol";
import {HasherStack} from "../HasherStack.sol";
import {FlagVerifier} from "../PoolV2Mocks.sol";

/// Audit: the pool's tree (shield, shieldMany, transact, payMany; `_insert` and `_carry`) against a reference that shares
/// no code with it: a leaf-by-leaf incremental tree (one `filled` node per level, the classic deposit-contract shape), built
/// on h2 alone. h2 itself is checked against an independent Python Poseidon2 in AuditHasher.t.sol.
contract AuditTreeTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant SLOT_HELD = 3;
    uint256 constant SLOT_NEXT = 7;
    uint256 constant SLOT_FRONTIER = 8;
    bytes32 constant SHIELDED = keccak256("Shielded(uint256,address,uint256,uint256,uint64,uint256,bytes)");
    bytes32 constant TRANSACTED = keccak256("Transacted(uint256,uint256,uint256,uint256,uint256,uint256,bytes,bytes)");

    ShieldedPoolV2 pool;
    Poseidon2Hasher h;
    bytes memo;

    // the reference tree
    uint256[33] z;
    uint256[32] refFilled;
    uint256 refNext;
    uint256 refRoot;

    uint256 nfCounter;
    uint256[] published; // every root the reference says a call published
    uint256[] skipped; // the roots in the middle of a batch: they must never be known

    function setUp() public {
        h = HasherStack.make();
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), 1e10);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(h)), cfg);
        memo = new bytes(1152);
        for (uint256 i; i <= 32; ++i) z[i] = h.zero(i);
        refRoot = z[32];
        published.push(refRoot);
        vm.deal(address(this), 1e30);
        assertEq(pool.root(), refRoot, "empty root");
    }

    // ───────────────────────── the reference ─────────────────────────

    function _refLeaf(uint256 leaf) internal {
        uint256 idx = refNext;
        uint256 cur = leaf;
        for (uint256 l; l < 32; ++l) {
            if ((idx >> l) & 1 == 0) {
                refFilled[l] = cur;
                cur = h.h2(0, cur, z[l]);
            } else {
                cur = h.h2(0, refFilled[l], cur);
            }
        }
        refRoot = cur;
        refNext = idx + 1;
    }

    function _refPair(uint256 left, uint256 right, bool publish) internal {
        _refLeaf(left);
        _refLeaf(right);
        if (publish) published.push(refRoot);
        else skipped.push(refRoot);
    }

    /// Puts the pool and the reference at pair position `n` of a tree whose earlier left subtrees have arbitrary roots.
    /// Frontier slots the position does not read are filled with other values: nothing may read them before writing them.
    function _seed(uint256 n, uint256 salt) internal {
        require(n & 1 == 0 && n < 2 ** 32, "seed");
        vm.store(address(pool), bytes32(SLOT_NEXT), bytes32(n));
        refNext = n;
        for (uint256 l = 1; l < 32; ++l) {
            uint256 v = uint256(keccak256(abi.encode("left", salt, l))) % R;
            if ((n >> l) & 1 == 1) {
                refFilled[l] = v;
                vm.store(address(pool), bytes32(SLOT_FRONTIER + l), bytes32(v));
            } else {
                refFilled[l] = uint256(keccak256(abi.encode("ref-unread", salt, l))) % R;
                vm.store(address(pool), bytes32(SLOT_FRONTIER + l), bytes32(uint256(keccak256(abi.encode("pool-unread", salt, l))) % R));
            }
        }
    }

    // ───────────────────────── the pool's four entries ─────────────────────────

    function _t(uint256 out0, uint256 out1, uint64 exit) internal returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = ETH;
        t.nf = [++nfCounter, uint256(0)];
        t.out = [out0, out1];
        if (out0 != 0) t.memo0 = memo;
        if (out1 != 0) t.memo1 = memo;
        if (exit != 0) {
            t.recipient = address(0xBEEF);
            t.exit = exit;
        }
    }

    function _outs(uint256 rnd) internal pure returns (uint256 a, uint256 b) {
        a = 1 + uint256(keccak256(abi.encode(rnd, "a"))) % (R - 1);
        b = 1 + uint256(keccak256(abi.encode(rnd, "b"))) % (R - 1);
        uint256 shape = (rnd >> 40) % 3;
        if (shape == 1) b = 0;
        if (shape == 2) a = 0;
    }

    function _shield(uint256 rnd) internal {
        uint64 units = uint64(1 + ((rnd >> 16) % 1000));
        uint256 inner = uint256(keccak256(abi.encode(rnd, "inner"))) % R;
        uint256 at = refNext;
        uint256 got = pool.shield{value: uint256(units) * 1e10}(ETH, units, inner, (rnd >> 48) & 1 == 0 ? memo : bytes(""));
        assertEq(got, at, "shield index");
        _refPair(h.h3(3, ETH, units, inner), 0, true);
    }

    function _shieldMany(uint256 rnd, uint256 n) internal {
        uint64[] memory units = new uint64[](n);
        uint256[] memory inners = new uint256[](n);
        bytes[] memory memos = new bytes[](n);
        uint256 total;
        for (uint256 i; i < n; ++i) {
            units[i] = uint64(1 + (uint256(keccak256(abi.encode(rnd, i, "u"))) % 1000));
            inners[i] = uint256(keccak256(abi.encode(rnd, i, "i"))) % R;
            memos[i] = memo;
            total += units[i];
        }
        vm.recordLogs();
        pool.shieldMany{value: total * 1e10}(ETH, units, inners, memos);
        _checkShieldedLogs(refNext, units, inners);
        for (uint256 i; i < n; ++i) _refPair(h.h3(3, ETH, units[i], inners[i]), 0, i + 1 == n);
    }

    function _checkShieldedLogs(uint256 at, uint64[] memory units, uint256[] memory inners) internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != SHIELDED) continue;
            (uint256 leaf, uint256 index, uint64 u, uint256 inner,) = abi.decode(logs[i].data, (uint256, uint256, uint64, uint256, bytes));
            assertEq(index, at + 2 * seen, "event index");
            assertEq(leaf, h.h3(3, ETH, units[seen], inners[seen]), "event leaf");
            assertEq(u, units[seen], "event units");
            assertEq(inner, inners[seen], "event inner");
            ++seen;
        }
        assertEq(seen, units.length, "one event per deposit");
    }

    function _transact(uint256 rnd) internal {
        (uint256 a, uint256 b) = _outs(rnd);
        pool.transact(_t(a, b, 0));
        _refPair(a, b, true);
    }

    function _exitOnly() internal {
        if (pool.held(ETH) == 0) return;
        uint256 rootBefore = pool.root();
        uint256 nextBefore = pool.nextIndex();
        pool.transact(_t(0, 0, 1));
        assertEq(pool.root(), rootBefore, "an exit with no output moves no root");
        assertEq(pool.nextIndex(), nextBefore, "an exit with no output takes no pair");
    }

    function _payMany(uint256 rnd, uint256 n) internal {
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](n);
        for (uint256 i; i < n; ++i) {
            (uint256 a, uint256 b) = _outs(uint256(keccak256(abi.encode(rnd, i))));
            ts[i] = _t(a, b, 0);
        }
        vm.recordLogs();
        pool.payMany(ts);
        _checkTransactedLogs(refNext, ts);
        for (uint256 i; i < n; ++i) _refPair(ts[i].out[0], ts[i].out[1], i + 1 == n);
    }

    function _checkTransactedLogs(uint256 at, ShieldedPoolV2.Transaction[] memory ts) internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != TRANSACTED) continue;
            (,, uint256 o0, uint256 o1, uint256 index,,) =
                abi.decode(logs[i].data, (uint256, uint256, uint256, uint256, uint256, bytes, bytes));
            assertEq(index, at + 2 * seen, "event index");
            assertEq(o0, ts[seen].out[0], "event out0");
            assertEq(o1, ts[seen].out[1], "event out1");
            ++seen;
        }
        assertEq(seen, ts.length, "one event per payment");
    }

    function _step(uint256 rnd) internal {
        uint256 op = rnd % 5;
        uint256 n = 1 + ((rnd >> 8) % 8);
        if (op == 0) _shield(rnd);
        else if (op == 1) _shieldMany(rnd, n);
        else if (op == 2) _transact(rnd);
        else if (op == 3) _exitOnly();
        else _payMany(rnd, n);
        _same();
    }

    function _same() internal view {
        assertEq(pool.root(), refRoot, "root");
        assertEq(pool.nextIndex(), refNext, "nextIndex");
        assertTrue(pool.knownRoot(refRoot), "the newest root is known");
    }

    function _rootsHistory() internal view {
        for (uint256 i; i < published.length; ++i) assertTrue(pool.knownRoot(published[i]), "a published root stays known");
        for (uint256 i; i < skipped.length; ++i) assertFalse(pool.knownRoot(skipped[i]), "a root inside a batch is never known");
    }

    // ───────────────────────── tests ─────────────────────────

    /// The reference against a full recompute of a small tree (so the reference itself is not taken on trust).
    function test_referenceMatchesAFullRecompute() public {
        uint256[] memory leaves = new uint256[](32);
        for (uint256 i; i < 22; ++i) {
            leaves[i] = uint256(keccak256(abi.encode("leaf", i))) % R;
            _refLeaf(leaves[i]);
        }
        uint256 width = 32;
        for (uint256 l; l < 5; ++l) {
            width /= 2;
            for (uint256 i; i < width; ++i) leaves[i] = h.h2(0, leaves[2 * i], leaves[2 * i + 1]);
        }
        uint256 top = leaves[0];
        for (uint256 l = 5; l < 32; ++l) top = h.h2(0, top, z[l]);
        // 22 leaves: the 11th pair is half way, the reference's root must already be the tree's
        assertEq(refRoot, top, "reference root");
    }

    /// forge-config: default.fuzz.runs = 24
    function testFuzz_mixedEntries_matchTheReference_fromAnEmptyPool(uint256 seed) public {
        for (uint256 i; i < 12; ++i) _step(uint256(keccak256(abi.encode(seed, i))));
        _rootsHistory();
    }

    /// forge-config: default.fuzz.runs = 24
    function testFuzz_mixedEntries_matchTheReference_atHighIndexes(uint256 seed, uint32 start) public {
        uint256 n = uint256(start) & ~uint256(1);
        if (n > 2 ** 32 - 512) n = 2 ** 32 - 512;
        _seed(n, seed);
        for (uint256 i; i < 10; ++i) _step(uint256(keccak256(abi.encode(seed, i))));
        _rootsHistory();
    }

    /// A batch that crosses every power-of-two boundary 2^k (k = 2..31), where the frontier hands over a whole level.
    function test_batchesAcrossEveryPowerOfTwo() public {
        for (uint256 k = 2; k < 32; ++k) {
            _seed((1 << k) - 4, k);
            _shieldMany(k, 4); // pairs at 2^k - 4, 2^k - 2, 2^k, 2^k + 2
            _same();
            _payMany(k + 100, 3);
            _same();
            _shield(k + 200);
            _same();
            _transact(k + 300);
            _same();
        }
        _rootsHistory();
    }

    /// The last eight pairs of the tree in one batch, then the full tree: no entry inserts, an exit with no output still works.
    function test_fullTree() public {
        _seed(2 ** 32 - 16, 7);
        _shieldMany(11, 8);
        _same();
        assertEq(pool.nextIndex(), 2 ** 32, "full");

        vm.expectRevert(ShieldedPoolV2.TreeFull.selector);
        pool.shield{value: 1e10}(ETH, 1, 5, memo);

        uint64[] memory units = new uint64[](1);
        uint256[] memory inners = new uint256[](1);
        bytes[] memory memos = new bytes[](1);
        units[0] = 1;
        inners[0] = 5;
        memos[0] = memo;
        vm.expectRevert(ShieldedPoolV2.TreeFull.selector);
        pool.shieldMany{value: 1e10}(ETH, units, inners, memos);

        ShieldedPoolV2.Transaction memory t = _t(5, 6, 0);
        vm.expectRevert(ShieldedPoolV2.TreeFull.selector);
        pool.transact(t);

        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](1);
        ts[0] = t;
        vm.expectRevert(ShieldedPoolV2.TreeFull.selector);
        pool.payMany(ts);

        // value is not locked by a full tree: a spend with no output pays out, and the nullifier of the refused spend is free
        assertFalse(pool.spent(t.nf[0]), "a refused spend marks nothing");
        uint256 before = address(0xBEEF).balance;
        _exitOnly();
        assertEq(address(0xBEEF).balance - before, 1e10, "paid");
        _same();
        _rootsHistory();
    }

    /// The tree's last pair cannot be carried (a batch item that is not the last): the whole batch is refused, nothing moves.
    function test_lastPairTakesOnlyAPublishingInsert() public {
        _seed(2 ** 32 - 2, 9);
        uint64[] memory units = new uint64[](2);
        uint256[] memory inners = new uint256[](2);
        bytes[] memory memos = new bytes[](2);
        units[0] = units[1] = 1;
        inners[0] = 5;
        inners[1] = 6;
        memos[0] = memos[1] = memo;
        vm.expectRevert(ShieldedPoolV2.TreeFull.selector);
        pool.shieldMany{value: 2e10}(ETH, units, inners, memos);

        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](2);
        ts[0] = _t(5, 6, 0);
        ts[1] = _t(7, 8, 0);
        vm.expectRevert(ShieldedPoolV2.TreeFull.selector);
        pool.payMany(ts);
        assertFalse(pool.spent(ts[0].nf[0]), "the refused batch spent nothing");
        assertEq(pool.nextIndex(), 2 ** 32 - 2, "nothing moved");

        // two pairs left: a batch of two fits exactly (one carried at 2^32 - 4, one inserted at 2^32 - 2)
        _seed(2 ** 32 - 4, 10);
        _payMany(77, 2);
        _same();
        assertEq(pool.nextIndex(), 2 ** 32, "full");
        _rootsHistory();
    }

    /// A leaf of 0 on either side, and a pair equal to an earlier one: the tree takes them, the root still matches.
    function test_zeroAndRepeatedLeaves() public {
        pool.transact(_t(0, 9, 0));
        _refPair(0, 9, true);
        _same();
        pool.transact(_t(9, 0, 0));
        _refPair(9, 0, true);
        _same();
        pool.transact(_t(9, 0, 0)); // the same output leaf twice: two leaves, one nullifier each side decides which is spendable
        _refPair(9, 0, true);
        _same();
        _rootsHistory();
    }
}
