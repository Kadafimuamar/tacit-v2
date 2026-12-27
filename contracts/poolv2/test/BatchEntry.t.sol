// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, Vm} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {Poseidon2H2, Poseidon2H3, Poseidon2Climb} from "../src/Poseidon2Parts.sol";
import {SwapShieldRouter} from "../src/SwapShieldRouter.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier, MockToken, MockVenue} from "./PoolV2Mocks.sol";
import {TransactVerifierDEV} from "./TransactVerifierDEV.sol"; // for deployCodeTo: forge only links what a test imports

/// Tries to re-enter the pool, through each of its state-changing entry points, from inside a call the pool makes to one of
/// its two immutable dependencies, and reverts, naming the entry, unless that entry answers with its `Locked()` error.
/// The pool reaches the verifier and the hasher with STATICCALL (their interface functions are `view`), so the nested calls
/// run in a static context: an entry that was not locked fails there with no revert data at all (its first write is
/// refused), a locked one fails first, with `Locked()`. `mode` says which of the dependency's functions probes (0 = none).
abstract contract ReentryProbe {
    ShieldedPoolV2 public pool;
    uint8 public mode;

    error NotLocked(bytes4 entry, bool ok, bytes ret);

    function arm(ShieldedPoolV2 pool_, uint8 mode_) external {
        pool = pool_;
        mode = mode_;
    }

    function _probe() internal {
        ShieldedPoolV2.Transaction memory t;
        bytes[5] memory calls = [
            abi.encodeCall(ShieldedPoolV2.shield, (1, 1, 1, bytes(""))),
            abi.encodeCall(ShieldedPoolV2.shieldMany, (1, new uint64[](0), new uint256[](0), new bytes[](0))),
            abi.encodeCall(ShieldedPoolV2.payMany, (new ShieldedPoolV2.Transaction[](0))),
            abi.encodeCall(ShieldedPoolV2.transact, (t)),
            abi.encodeCall(ShieldedPoolV2.register, (address(1)))
        ];
        for (uint256 i; i < calls.length; ++i) {
            // the cap is for the control case: an entry that is not locked fails here by halting, which spends what it is given
            (bool ok, bytes memory ret) = address(pool).call{gas: 300_000}(calls[i]);
            if (ok || keccak256(ret) != keccak256(abi.encodeWithSelector(ShieldedPoolV2.Locked.selector))) {
                revert NotLocked(bytes4(calls[i]), ok, ret);
            }
        }
    }
}

/// A verifier that says yes, and probes (mode 1) on every call.
contract ProbeVerifier is ReentryProbe {
    function verifyProof(bytes calldata, uint256[8] calldata) external returns (bool) {
        if (mode == 1) _probe();
        return true;
    }
}

/// The real hasher behind a forwarder that probes: mode 1 on every `h3`, mode 2 on `insertPair`, mode 3 on every `h2`.
contract ProbeHasher is ReentryProbe {
    IPoolV2Hasher public immutable real;

    constructor(IPoolV2Hasher real_) {
        real = real_;
    }

    function h2(uint256 tag, uint256 a, uint256 b) external returns (uint256) {
        if (mode == 3) _probe();
        return real.h2(tag, a, b);
    }

    function h3(uint256 tag, uint256 a, uint256 b, uint256 c) external returns (uint256) {
        if (mode == 1) _probe();
        return real.h3(tag, a, b, c);
    }

    function insertPair(uint256 left, uint256 right, uint256 index, uint256[31] calldata frontier)
        external
        returns (uint256 root, uint256[31] memory nodes)
    {
        if (mode == 2) _probe();
        return real.insertPair(left, right, index, frontier);
    }
}

/// The pool's two batch entry points, `payMany` and `shieldMany`, and their helpers `_carry` and `_oneDeposit`, against the same
/// operations made one at a time with `transact` and `shield`.
///
/// What a batch is meant to be: the result of the single operations, with the one difference that only the call's last root is
/// published (the roots in between never exist, so `knownRoot` does not have them). Everything below that follows from it:
///   - the final root, `nextIndex`, `held`, the nullifiers and every event (the same leaves at the same pair indexes) equal the
///     one-by-one run, and so does every `_frontier` slot, which is what the next insert reads;
///   - the final root equals a recompute of the tree from its leaves that never looks at a pool's storage (`_oracle`);
///   - the checks of the single operations hold in the batch, and a refused batch changes nothing;
///   - a batch needs one more free pair than its carried items use: the last item is always the one that publishes (`_insert`),
///     so a carried item may not sit on the tree's last pair (`_carry` refuses index >= 2^32 - 2, `_insert` index >= 2^32 - 1);
///   - both are `locked`, and make no call out of the pool but the static ones to the immutable hasher and verifier.
///
/// The verifier is `FlagVerifier` (it answers what it is told; these are the pool's own checks, not the circuit's). The one
/// real-proof run is `BatchEntryRealProofTest`, at the end of this file. Starting states: (a) real shields, (b) the pool
/// jumped to a high `nextIndex` with `vm.store`: slot 7 (`nextIndex`) and the frontier slots 9 to 39, filled either with the
/// roots of empty subtrees (the state after that many pairs of empty leaves, which every real `_carry` and `_insert` accepts) or
/// with arbitrary field elements (a state no sequence of calls reaches; the one-by-one run and the batch must agree there too).
contract BatchEntryTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34; // v1's tETH id
    uint256 constant TOK = 5;
    uint256 constant UNIT = 1e10;
    uint256 constant MEMO = 1152;
    uint256 constant TAG_LEAF = 3;
    uint256 constant LAST = 2 ** 32 - 2; // the last pair of the tree: leaf positions 2^32 - 2 and 2^32 - 1
    uint256 constant FULL = 2 ** 32; // nextIndex of a full tree
    // ShieldedPoolV2's storage (`forge inspect ShieldedPoolV2 storageLayout`; test_storageSlotsAreWhereTheseTestsAssumeThem checks it)
    uint256 constant SLOT_HELD = 3; // mapping(uint256 => uint256)
    uint256 constant SLOT_ROOT = 6;
    uint256 constant SLOT_NEXT = 7;
    uint256 constant SLOT_FRONTIER = 8; // _frontier[l] is at SLOT_FRONTIER + l, l = 0..31 (0 is never used)

    Poseidon2Hasher hasher;
    FlagVerifier verifier;
    MockToken token;

    struct Dep {
        uint64[] units;
        uint256[] inners;
        bytes[] memos;
    }

    struct Pair {
        ShieldedPoolV2 batch; // gets the batch call
        ShieldedPoolV2 seq; // gets the same operations one by one
    }

    /// What `_oracle` needs to know of a pool's start: the leaves put in from position 0, or, for a pool that jumped to leaf
    /// position n0, the roots f[l] of the full left blocks that stand in for everything before it.
    struct Tree {
        uint256 n0;
        uint256[32] f;
        uint256[] pos;
        uint256[] val;
    }

    struct Run {
        Pair p;
        Tree tr;
        string ctx;
        uint256 start;
        uint256 before; // the root before the call
        uint256[] interim; // the one-by-one pool's root after each operation
        Vm.Log[] lb; // logs of the batch call
        Vm.Log[] ls; // logs of the one-by-one operations
    }

    function setUp() public {
        hasher = HasherStack.make();
        verifier = new FlagVerifier();
        token = new MockToken();
        vm.deal(address(this), 1e33);
    }

    // ───────────────────────────── building blocks ─────────────────────────────

    function _cfg() internal view returns (ShieldedPoolV2.AssetConfig[] memory cfg) {
        cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(TOK, address(token), UNIT);
    }

    function _newPool() internal returns (ShieldedPoolV2) {
        return new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), _cfg());
    }

    function _pair() internal returns (Pair memory p) {
        p.batch = _newPool();
        p.seq = _newPool();
    }

    function _memo(uint8 tag) internal pure returns (bytes memory m) {
        m = new bytes(MEMO);
        m[0] = bytes1(tag);
        m[MEMO - 1] = bytes1(tag);
    }

    /// a field element other than 0
    function _nz(uint256 s, uint256 k) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(s, k))) % (R - 1) + 1;
    }

    /// n ETH deposits: units 1..1000, inners in the field, each memo MEMO_BYTES long and told apart by its first byte
    function _dep(uint256 n, uint256 seed) internal pure returns (Dep memory d) {
        d.units = new uint64[](n);
        d.inners = new uint256[](n);
        d.memos = new bytes[](n);
        for (uint256 i; i < n; ++i) {
            d.units[i] = uint64(1 + uint256(keccak256(abi.encode(seed, i, "u"))) % 1000);
            d.inners[i] = uint256(keccak256(abi.encode(seed, i, "i"))) % R;
            d.memos[i] = _memo(uint8(i + 1));
        }
    }

    function _total(Dep memory d) internal pure returns (uint256 t) {
        for (uint256 i; i < d.units.length; ++i) t += d.units[i];
    }

    function _u64(uint64[] memory a, uint256 n) internal pure returns (uint64[] memory b) {
        b = new uint64[](n);
        for (uint256 i; i < n; ++i) b[i] = i < a.length ? a[i] : 1;
    }

    function _u256(uint256[] memory a, uint256 n) internal pure returns (uint256[] memory b) {
        b = new uint256[](n);
        for (uint256 i; i < n; ++i) b[i] = i < a.length ? a[i] : 1;
    }

    function _bytesN(bytes[] memory a, uint256 n) internal pure returns (bytes[] memory b) {
        b = new bytes[](n);
        for (uint256 i; i < n; ++i) b[i] = i < a.length ? a[i] : _memo(0xEE);
    }

    /// The deposits one at a time; returns the root after each.
    function _seq(ShieldedPoolV2 p, Dep memory d) internal returns (uint256[] memory rootsAfter) {
        rootsAfter = new uint256[](d.units.length);
        for (uint256 i; i < d.units.length; ++i) {
            p.shield{value: uint256(d.units[i]) * UNIT}(ETH, d.units[i], d.inners[i], d.memos[i]);
            rootsAfter[i] = p.root();
        }
    }

    function _payTx(uint256 root_, uint256 nf0, uint256 nf1, uint256 out0, uint256 out1)
        internal
        pure
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = root_;
        t.asset = ETH;
        t.nf = [nf0, nf1];
        t.out = [out0, out1];
        if (out0 != 0) t.memo0 = _memo(uint8(nf0));
        if (out1 != 0) t.memo1 = _memo(uint8(nf0) ^ 0xff);
    }

    /// n pure payments against `root_`, of four shapes in turn: two outputs and two inputs; one output (first) and one input;
    /// one output (second) and one input; two outputs and two inputs
    function _payBatch(uint256 root_, uint256 n, uint256 seed) internal pure returns (ShieldedPoolV2.Transaction[] memory ts) {
        ts = new ShieldedPoolV2.Transaction[](n);
        for (uint256 i; i < n; ++i) {
            uint256 s = uint256(keccak256(abi.encode(seed, i)));
            uint256 shape = i % 4;
            uint256 out0 = shape == 2 ? 0 : _nz(s, 1);
            uint256 out1 = shape == 1 ? 0 : _nz(s, 2);
            uint256 nf1 = (shape == 0 || shape == 3) ? _nz(s, 4) : 0;
            ts[i] = _payTx(root_, _nz(s, 3), nf1, out0, out1);
        }
    }

    // ───────────────────────────── starting states ─────────────────────────────

    /// Two pools with `pairs` identical real shields each (one unit each).
    function _realPair(uint256 pairs) internal returns (Pair memory p, Tree memory tr) {
        p = _pair();
        tr.pos = new uint256[](pairs);
        tr.val = new uint256[](pairs);
        for (uint256 k; k < pairs; ++k) {
            uint256 inner = uint256(keccak256(abi.encode("prefill", k))) % R;
            p.batch.shield{value: UNIT}(ETH, 1, inner, "");
            p.seq.shield{value: UNIT}(ETH, 1, inner, "");
            tr.pos[k] = 2 * k;
            tr.val[k] = hasher.h3(TAG_LEAF, ETH, 1, inner);
        }
    }

    /// The roots of empty subtrees: with these, a pool at nextIndex n0 is in the state that n0 / 2 inserts of empty leaves leave.
    function _emptyBlocks() internal view returns (uint256[32] memory f) {
        for (uint256 l = 1; l < 32; ++l) f[l] = hasher.zero(l);
    }

    function _randomBlocks(uint256 seed) internal pure returns (uint256[32] memory f) {
        for (uint256 l = 1; l < 32; ++l) f[l] = uint256(keccak256(abi.encode(seed, l))) % R;
    }

    function _jump(ShieldedPoolV2 p, uint256 n0, uint256[32] memory f) internal {
        vm.store(address(p), bytes32(SLOT_NEXT), bytes32(n0));
        for (uint256 l = 1; l < 32; ++l) vm.store(address(p), bytes32(SLOT_FRONTIER + l), bytes32(f[l]));
    }

    /// Two pools that each hold 100 units (a real shield, so exits can be paid) and then jump to nextIndex n0 over the blocks f.
    function _jumpedPair(uint256 n0, uint256[32] memory f) internal returns (Pair memory p, Tree memory tr) {
        p = _pair();
        p.batch.shield{value: 100 * UNIT}(ETH, 100, 77, "");
        p.seq.shield{value: 100 * UNIT}(ETH, 100, 77, "");
        _jump(p.batch, n0, f);
        _jump(p.seq, n0, f);
        tr.n0 = n0;
        tr.f = f;
        tr.pos = new uint256[](0);
        tr.val = new uint256[](0);
    }

    // ───────────────────────────── the oracle ─────────────────────────────

    /// The root of the tree whose leaves are all empty except val[k] at leaf position pos[k] (strictly increasing), when what
    /// lies before leaf position n0 (even) is given by blocks: for every level l in 1..31 where bit l of n0 is set, the level-l
    /// node numbered (n0 >> l) - 1 has the value f[l]. n0 = 0 and no blocks: the tree of the leaves alone. It hashes the leaves
    /// up from scratch with the hasher's h2 and zero and reads no pool's storage (test_treeMatchesAFullRecompute does the same
    /// for the pool's own inserts).
    function _oracle(uint256 n0, uint256[32] memory f, uint256[] memory pos, uint256[] memory val)
        internal
        view
        returns (uint256)
    {
        uint256 cnt;
        uint256[] memory idx = new uint256[](pos.length);
        uint256[] memory nv = new uint256[](pos.length);
        for (uint256 k; k < pos.length; ++k) {
            if (val[k] == 0) continue; // an empty leaf is a leaf that is not there
            idx[cnt] = pos[k];
            nv[cnt] = val[k];
            ++cnt;
        }
        assembly ("memory-safe") {
            mstore(idx, cnt)
            mstore(nv, cnt)
        }
        for (uint256 l; l < 32; ++l) {
            if (l >= 1 && (n0 >> l) & 1 == 1) (idx, nv) = _prepend(idx, nv, (n0 >> l) - 1, f[l]);
            (idx, nv) = _up(idx, nv, l);
        }
        return idx.length == 0 ? hasher.zero(32) : nv[0];
    }

    function _prepend(uint256[] memory idx, uint256[] memory nv, uint256 i0, uint256 v)
        internal
        pure
        returns (uint256[] memory a, uint256[] memory b)
    {
        a = new uint256[](idx.length + 1);
        b = new uint256[](idx.length + 1);
        a[0] = i0;
        b[0] = v;
        for (uint256 k; k < idx.length; ++k) {
            a[k + 1] = idx[k];
            b[k + 1] = nv[k];
        }
    }

    /// One level up: nodes (idx, nv) at level l become their parents; a missing sibling is the empty subtree of that level.
    function _up(uint256[] memory idx, uint256[] memory nv, uint256 l)
        internal
        view
        returns (uint256[] memory a, uint256[] memory b)
    {
        uint256 cnt = idx.length;
        a = new uint256[](cnt);
        b = new uint256[](cnt);
        uint256 m;
        uint256 k;
        uint256 z = hasher.zero(l);
        while (k < cnt) {
            uint256 i0 = idx[k];
            uint256 left;
            uint256 right;
            if (i0 & 1 == 0) {
                left = nv[k];
                if (k + 1 < cnt && idx[k + 1] == i0 + 1) {
                    right = nv[k + 1];
                    k += 2;
                } else {
                    right = z;
                    k += 1;
                }
            } else {
                left = z;
                right = nv[k];
                k += 1;
            }
            a[m] = i0 >> 1;
            b[m] = hasher.h2(0, left, right);
            ++m;
        }
        assembly ("memory-safe") {
            mstore(a, m)
            mstore(b, m)
        }
    }

    function _oracleAfter(Tree memory tr, uint256[] memory npos, uint256[] memory nval) internal view returns (uint256) {
        uint256 a = tr.pos.length;
        uint256 b = npos.length;
        uint256[] memory pos = new uint256[](a + b);
        uint256[] memory val = new uint256[](a + b);
        for (uint256 i; i < a; ++i) {
            pos[i] = tr.pos[i];
            val[i] = tr.val[i];
        }
        for (uint256 j; j < b; ++j) {
            pos[a + j] = npos[j];
            val[a + j] = nval[j];
        }
        return _oracle(tr.n0, tr.f, pos, val);
    }

    function _shieldLeaves(Dep memory d, uint256 start) internal view returns (uint256[] memory pos, uint256[] memory val) {
        pos = new uint256[](d.units.length);
        val = new uint256[](d.units.length);
        for (uint256 i; i < pos.length; ++i) {
            pos[i] = start + 2 * i;
            val[i] = hasher.h3(TAG_LEAF, ETH, d.units[i], d.inners[i]);
        }
    }

    function _payLeaves(ShieldedPoolV2.Transaction[] memory ts, uint256 start)
        internal
        pure
        returns (uint256[] memory pos, uint256[] memory val)
    {
        pos = new uint256[](2 * ts.length);
        val = new uint256[](2 * ts.length);
        uint256 m;
        for (uint256 i; i < ts.length; ++i) {
            for (uint256 j; j < 2; ++j) {
                if (ts[i].out[j] == 0) continue;
                pos[m] = start + 2 * i + j;
                val[m] = ts[i].out[j];
                ++m;
            }
        }
        assembly ("memory-safe") {
            mstore(pos, m)
            mstore(val, m)
        }
    }

    // ───────────────────────────── comparisons ─────────────────────────────

    /// Root, nextIndex, held, balance and every frontier slot of the two pools are equal.
    function _sameState(ShieldedPoolV2 a, ShieldedPoolV2 b, string memory ctx) internal view {
        assertEq(a.root(), b.root(), string.concat(ctx, ": root"));
        assertEq(a.nextIndex(), b.nextIndex(), string.concat(ctx, ": nextIndex"));
        assertEq(a.held(ETH), b.held(ETH), string.concat(ctx, ": held(ETH)"));
        assertEq(a.held(TOK), b.held(TOK), string.concat(ctx, ": held(TOK)"));
        assertEq(address(a).balance, address(b).balance, string.concat(ctx, ": balance"));
        assertTrue(a.knownRoot(a.root()) && b.knownRoot(b.root()), string.concat(ctx, ": the root is known"));
        for (uint256 l; l < 32; ++l) {
            assertEq(
                vm.load(address(a), bytes32(SLOT_FRONTIER + l)),
                vm.load(address(b), bytes32(SLOT_FRONTIER + l)),
                string.concat(ctx, ": _frontier[", vm.toString(l), "]")
            );
        }
    }

    function _stateHash(ShieldedPoolV2 p) internal view returns (bytes32 h) {
        h = keccak256(abi.encode(p.root(), p.nextIndex(), p.held(ETH), p.held(TOK), address(p).balance));
        for (uint256 l; l < 32; ++l) h = keccak256(abi.encode(h, vm.load(address(p), bytes32(SLOT_FRONTIER + l))));
    }

    function _sameLogs(Run memory r) internal pure {
        assertEq(r.lb.length, r.ls.length, string.concat(r.ctx, ": number of logs"));
        for (uint256 i; i < r.lb.length; ++i) {
            Vm.Log memory a = r.lb[i];
            Vm.Log memory b = r.ls[i];
            assertEq(a.emitter, address(r.p.batch), string.concat(r.ctx, ": emitter, batch"));
            assertEq(b.emitter, address(r.p.seq), string.concat(r.ctx, ": emitter, one by one"));
            assertEq(a.topics.length, b.topics.length, string.concat(r.ctx, ": number of topics"));
            for (uint256 j; j < a.topics.length; ++j) {
                assertEq(a.topics[j], b.topics[j], string.concat(r.ctx, ": topic ", vm.toString(j), " of log ", vm.toString(i)));
            }
            assertEq(a.data, b.data, string.concat(r.ctx, ": data of log ", vm.toString(i)));
        }
    }

    /// The batch published its last root only: the root before stays known, the one-by-one pool knows every root it went
    /// through, the batch only the last.
    function _knownRoots(Run memory r) internal view {
        uint256 n = r.interim.length;
        assertTrue(r.p.batch.knownRoot(r.before), string.concat(r.ctx, ": the root before the call stays known"));
        assertTrue(r.p.seq.knownRoot(r.before), string.concat(r.ctx, ": the root before the call stays known (one by one)"));
        assertEq(r.p.batch.root(), r.interim[n - 1], string.concat(r.ctx, ": the batch's root is the last one-by-one root"));
        for (uint256 i; i + 1 < n; ++i) {
            assertTrue(r.p.seq.knownRoot(r.interim[i]), string.concat(r.ctx, ": one by one, root ", vm.toString(i), " is known"));
            assertFalse(r.p.batch.knownRoot(r.interim[i]), string.concat(r.ctx, ": a batch publishes no root in between ", vm.toString(i)));
        }
    }

    /// what does not depend on what the batch was
    function _checkRun(Run memory r, uint256 count) internal view {
        _sameLogs(r);
        _sameState(r.p.batch, r.p.seq, r.ctx);
        assertEq(r.p.batch.nextIndex(), r.start + 2 * count, string.concat(r.ctx, ": nextIndex moved two per item"));
        _knownRoots(r);
    }

    function _checkShieldedLogs(Run memory r, Dep memory d) internal view {
        assertEq(r.lb.length, d.units.length, string.concat(r.ctx, ": one Shielded per deposit, nothing else"));
        for (uint256 i; i < r.lb.length; ++i) {
            Vm.Log memory l = r.lb[i];
            assertEq(l.topics.length, 3, string.concat(r.ctx, ": Shielded topics"));
            assertEq(l.topics[0], ShieldedPoolV2.Shielded.selector, string.concat(r.ctx, ": event"));
            assertEq(l.topics[1], bytes32(ETH), string.concat(r.ctx, ": asset"));
            assertEq(l.topics[2], bytes32(uint256(uint160(address(this)))), string.concat(r.ctx, ": from"));
            // the carried items report the index of their pair, like a one-by-one shield does
            assertEq(
                l.data,
                abi.encode(hasher.h3(TAG_LEAF, ETH, d.units[i], d.inners[i]), r.start + 2 * i, d.units[i], d.inners[i], d.memos[i]),
                string.concat(r.ctx, ": Shielded ", vm.toString(i), " is (leaf, pair index, units, inner, memo)")
            );
        }
    }

    function _checkTransactedLogs(Run memory r, ShieldedPoolV2.Transaction[] memory ts) internal pure {
        assertEq(r.lb.length, ts.length, string.concat(r.ctx, ": one Transacted per transaction, nothing else"));
        for (uint256 i; i < r.lb.length; ++i) {
            Vm.Log memory l = r.lb[i];
            ShieldedPoolV2.Transaction memory t = ts[i];
            assertEq(l.topics.length, 2, string.concat(r.ctx, ": Transacted topics"));
            assertEq(l.topics[0], ShieldedPoolV2.Transacted.selector, string.concat(r.ctx, ": event"));
            assertEq(l.topics[1], bytes32(t.asset), string.concat(r.ctx, ": asset"));
            assertEq(
                l.data,
                abi.encode(t.nf[0], t.nf[1], t.out[0], t.out[1], r.start + 2 * i, t.memo0, t.memo1),
                string.concat(r.ctx, ": Transacted ", vm.toString(i), " is (nf0, nf1, out0, out1, pair index, memos)")
            );
        }
    }

    // ───────────────────────────── one differential run ─────────────────────────────

    /// `d` through shieldMany on p.batch, and one deposit at a time through shield on p.seq; everything compared.
    function _shieldRun(Pair memory p, Tree memory tr, Dep memory d, string memory ctx) internal returns (Run memory r) {
        r.p = p;
        r.tr = tr;
        r.ctx = ctx;
        r.start = p.batch.nextIndex();
        assertEq(p.seq.nextIndex(), r.start, string.concat(ctx, ": the pools start at the same place"));
        r.before = p.batch.root();
        vm.recordLogs();
        p.batch.shieldMany{value: _total(d) * UNIT}(ETH, d.units, d.inners, d.memos);
        r.lb = vm.getRecordedLogs();
        vm.recordLogs();
        r.interim = _seq(p.seq, d);
        r.ls = vm.getRecordedLogs();
        _checkRun(r, d.units.length);
        _checkShieldedLogs(r, d);
        (uint256[] memory pos, uint256[] memory val) = _shieldLeaves(d, r.start);
        assertEq(p.batch.root(), _oracleAfter(tr, pos, val), string.concat(ctx, ": the root is a recompute of the leaves"));
    }

    /// `ts` through payMany on p.batch, and one transaction at a time through transact on p.seq.
    function _payRun(Pair memory p, Tree memory tr, ShieldedPoolV2.Transaction[] memory ts, string memory ctx)
        internal
        returns (Run memory r)
    {
        r.p = p;
        r.tr = tr;
        r.ctx = ctx;
        r.start = p.batch.nextIndex();
        assertEq(p.seq.nextIndex(), r.start, string.concat(ctx, ": the pools start at the same place"));
        r.before = p.batch.root();
        vm.recordLogs();
        p.batch.payMany(ts);
        r.lb = vm.getRecordedLogs();
        r.interim = new uint256[](ts.length);
        vm.recordLogs();
        for (uint256 i; i < ts.length; ++i) {
            p.seq.transact(ts[i]);
            r.interim[i] = p.seq.root();
        }
        r.ls = vm.getRecordedLogs();
        _checkRun(r, ts.length);
        _checkTransactedLogs(r, ts);
        for (uint256 i; i < ts.length; ++i) {
            for (uint256 j; j < 2; ++j) {
                uint256 nf = ts[i].nf[j];
                if (nf == 0) continue;
                assertTrue(p.batch.spent(nf), string.concat(ctx, ": the batch spent every nullifier"));
                assertTrue(p.seq.spent(nf), string.concat(ctx, ": one by one spent every nullifier"));
            }
        }
        (uint256[] memory pos, uint256[] memory val) = _payLeaves(ts, r.start);
        assertEq(p.batch.root(), _oracleAfter(tr, pos, val), string.concat(ctx, ": the root is a recompute of the leaves"));
    }

    /// Both pools, now in the same state, take a further shield, a spend with two outputs against their new root, and a spend
    /// with an exit: roots, frontiers, held and payouts stay equal. (The root the spends name is the batch's last: a batch
    /// leaves the tree in a state every later call can build on.)
    function _followUp(Pair memory p, uint256 tag, string memory ctx) internal {
        uint256 inner = uint256(keccak256(abi.encode("follow", tag))) % R;
        p.batch.shield{value: 3 * UNIT}(ETH, 3, inner, "");
        p.seq.shield{value: 3 * UNIT}(ETH, 3, inner, "");
        _sameState(p.batch, p.seq, string.concat(ctx, ", then a shield"));

        ShieldedPoolV2.Transaction memory t = _payTx(p.batch.root(), _nz(tag, 11), _nz(tag, 12), _nz(tag, 13), _nz(tag, 14));
        p.batch.transact(t);
        p.seq.transact(t);
        _sameState(p.batch, p.seq, string.concat(ctx, ", then a spend of the new root"));

        ShieldedPoolV2.Transaction memory e = _payTx(p.batch.root(), _nz(tag, 15), 0, _nz(tag, 16), 0);
        e.exit = 2;
        e.recipient = address(uint160(0xBEEF000 + tag));
        p.batch.transact(e);
        e.recipient = address(uint160(0xBEEF100 + tag));
        p.seq.transact(e);
        _sameState(p.batch, p.seq, string.concat(ctx, ", then a spend with an exit"));
        assertEq(address(uint160(0xBEEF000 + tag)).balance, 2 * UNIT, string.concat(ctx, ": the batch pool paid the exit"));
        assertEq(address(uint160(0xBEEF100 + tag)).balance, 2 * UNIT, string.concat(ctx, ": the one-by-one pool paid the exit"));
    }

    // ───────────────────────────── the storage these tests write ─────────────────────────────

    function test_storageSlotsAreWhereTheseTestsAssumeThem() public {
        ShieldedPoolV2 p = _newPool();
        p.shield{value: 7 * UNIT}(ETH, 7, 5, "");
        assertEq(uint256(vm.load(address(p), bytes32(SLOT_ROOT))), p.root(), "root");
        assertEq(uint256(vm.load(address(p), bytes32(SLOT_NEXT))), 2, "nextIndex");
        assertEq(uint256(vm.load(address(p), keccak256(abi.encode(ETH, SLOT_HELD)))), 7, "held[ETH]");
        // the first pair is a left child at level 1, so its node waits in _frontier[1]; _frontier[0] is never used
        assertEq(uint256(vm.load(address(p), bytes32(SLOT_FRONTIER))), 0, "_frontier[0]");
        assertEq(
            uint256(vm.load(address(p), bytes32(SLOT_FRONTIER + 1))), hasher.h2(0, hasher.h3(TAG_LEAF, ETH, 7, 5), 0), "_frontier[1]"
        );
        // jumping writes what the pool then reads: nextIndex 2^31 has bit 31 set, so the next insert reads _frontier[31]
        uint256[32] memory f = _randomBlocks(1);
        _jump(p, 2 ** 31, f);
        assertEq(p.nextIndex(), 2 ** 31, "jumped");
        (Pair memory q, Tree memory tr) = _jumpedPair(2 ** 31, f);
        uint256 leaf = hasher.h3(TAG_LEAF, ETH, 1, 9);
        q.batch.shield{value: UNIT}(ETH, 1, 9, "");
        uint256[] memory pos = new uint256[](1);
        uint256[] memory val = new uint256[](1);
        pos[0] = 2 ** 31;
        val[0] = leaf;
        assertEq(q.batch.root(), _oracleAfter(tr, pos, val), "an insert at 2^31 reads the block in _frontier[31]");
    }

    // ───────────────────────────── shieldMany = shield, one by one ─────────────────────────────

    /// n = 1 to 8 deposits into an empty pool.
    function test_shieldMany_equalsOneByOne_fromAnEmptyPool() public {
        for (uint256 n = 1; n <= 8; ++n) {
            string memory ctx = string.concat("empty pool, n=", vm.toString(n));
            (Pair memory p, Tree memory tr) = _realPair(0);
            Run memory r = _shieldRun(p, tr, _dep(n, n), ctx);
            _followUp(r.p, n, ctx);
        }
    }

    /// The same after the pool has 1, 2, 3, ... 17 real shields in it (nextIndex 2, 4, 6, ... 34: powers of two and the values
    /// just under and over them), for every n: subtrees of every size are completed inside the batch, by its carried items or
    /// by its last.
    function test_shieldMany_equalsOneByOne_afterRealShields() public {
        vm.pauseGasMetering(); // 88 runs of two pools each: about as much gas as the block limit gives a test
        uint256[11] memory ps = [uint256(1), 2, 3, 4, 5, 7, 8, 9, 15, 16, 17];
        uint256 runs;
        for (uint256 a; a < ps.length; ++a) {
            (Pair memory p, Tree memory tr) = _realPair(ps[a]);
            uint256 snap = vm.snapshotState();
            for (uint256 n = 1; n <= 8; ++n) {
                string memory ctx = string.concat(vm.toString(ps[a]), " shields, then n=", vm.toString(n));
                Run memory r = _shieldRun(p, tr, _dep(n, 100 * ps[a] + n), ctx);
                _followUp(r.p, n, ctx);
                vm.revertToState(snap);
                snap = vm.snapshotState();
                ++runs;
            }
        }
        assertEq(runs, 88, "every start and size ran");
    }

    function _highShieldRuns(uint256 kFrom, uint256 kTo, bool randomBlocks) internal returns (uint256 runs) {
        vm.pauseGasMetering(); // a few hundred pool runs, each with its own hashes: the point is the result, not the gas
        uint256[6] memory ns = [uint256(1), 2, 3, 4, 5, 8];
        string memory kind = randomBlocks ? string("random blocks") : string("empty blocks");
        for (uint256 k = kFrom; k <= kTo; ++k) {
            for (uint256 w; w < 2; ++w) {
                // 2^k - 2: every low bit set, so the first carried item climbs k - 1 levels; then 2^k: none
                uint256 n0 = 2 ** k - 2 + 2 * w;
                (Pair memory p, Tree memory tr) = _jumpedPair(n0, randomBlocks ? _randomBlocks(k * 2 + w) : _emptyBlocks());
                uint256 snap = vm.snapshotState();
                for (uint256 a; a < ns.length; ++a) {
                    string memory ctx = string.concat(kind, ", nextIndex ", vm.toString(n0), ", n=", vm.toString(ns[a]));
                    Run memory r = _shieldRun(p, tr, _dep(ns[a], n0 + ns[a]), ctx);
                    _followUp(r.p, ns[a], ctx);
                    vm.revertToState(snap);
                    snap = vm.snapshotState();
                    ++runs;
                }
            }
        }
    }

    /// At nextIndex 2^k - 2 and 2^k, k = 2 .. 31, over the roots of empty subtrees (the state after that many empty pairs).
    function test_shieldMany_equalsOneByOne_atHighIndexes_overEmptySubtrees_low() public {
        assertEq(_highShieldRuns(2, 11, false), 10 * 2 * 6, "every k, both starts and all six sizes ran");
    }

    function test_shieldMany_equalsOneByOne_atHighIndexes_overEmptySubtrees_high() public {
        assertEq(_highShieldRuns(12, 31, false), 20 * 2 * 6, "every k, both starts and all six sizes ran");
    }

    /// And over arbitrary field elements in the frontier (a state no calls reach: only the equality is asked of it).
    function test_shieldMany_equalsOneByOne_atHighIndexes_overArbitraryBlocks_low() public {
        assertEq(_highShieldRuns(2, 11, true), 10 * 2 * 6, "every k, both starts and all six sizes ran");
    }

    function test_shieldMany_equalsOneByOne_atHighIndexes_overArbitraryBlocks_high() public {
        assertEq(_highShieldRuns(12, 31, true), 20 * 2 * 6, "every k, both starts and all six sizes ran");
    }

    /// units up to 2^64 - 1 each: the sum of eight is above 2^64, and `held` and the value check take it whole.
    function test_shieldMany_unitsAddUpPastUint64() public {
        (Pair memory p, Tree memory tr) = _realPair(0);
        Dep memory d = _dep(8, 77);
        for (uint256 i; i < 8; ++i) d.units[i] = type(uint64).max - uint64(i);
        Run memory r = _shieldRun(p, tr, d, "units near 2^64");
        assertEq(p.batch.held(ETH), _total(d));
        assertGt(_total(d), type(uint64).max);
        assertEq(address(p.batch).balance, _total(d) * UNIT);
        _followUp(r.p, 1, "units near 2^64");
        // and the extreme inners: 0 and R - 1 are field elements
        Dep memory e = _dep(2, 78);
        e.inners[0] = 0;
        e.inners[1] = R - 1;
        (Pair memory q, Tree memory tq) = _realPair(0);
        _shieldRun(q, tq, e, "inner 0 and R - 1");
    }

    /// What batching is for: eight deposits cost much less in one call than one by one (logged, and only "less" is asserted).
    function test_shieldMany_gasIsBelowOneByOne() public {
        Pair memory p = _pair();
        Dep memory d = _dep(8, 5);
        uint256 g = gasleft();
        p.batch.shieldMany{value: _total(d) * UNIT}(ETH, d.units, d.inners, d.memos);
        uint256 batchGas = g - gasleft();
        g = gasleft();
        _seq(p.seq, d);
        uint256 seqGas = g - gasleft();
        emit log_named_uint("shieldMany, 8 deposits: gas", batchGas);
        emit log_named_uint("shield x 8, one by one: gas", seqGas);
        assertLt(batchGas, seqGas);
    }

    // ───────────────────────────── shieldMany refuses ─────────────────────────────

    struct BadShield {
        string name;
        uint256 asset;
        Dep d;
        uint256 value;
        bytes4 err; // 0: a bare require (empty revert data)
    }

    function _bs(string memory name, uint256 asset, Dep memory d, uint256 value, bytes4 err)
        internal
        pure
        returns (BadShield memory)
    {
        return BadShield(name, asset, d, value, err);
    }

    function _badShields() internal pure returns (BadShield[] memory bad) {
        bad = new BadShield[](64);
        uint256 k;
        Dep memory d;

        // how many
        d = _dep(0, 1);
        bad[k++] = _bs("no deposits", ETH, d, 0, 0);
        d = _dep(9, 2);
        bad[k++] = _bs("nine deposits", ETH, d, _total(d) * UNIT, 0);
        d = _dep(12, 3);
        bad[k++] = _bs("twelve deposits", ETH, d, _total(d) * UNIT, 0);

        // lengths that do not match
        d = _dep(3, 4);
        d.units = _u64(d.units, 2);
        bad[k++] = _bs("units shorter than inners and memos", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 5);
        d.units = _u64(d.units, 4);
        bad[k++] = _bs("units longer than inners and memos", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 6);
        d.inners = _u256(d.inners, 2);
        bad[k++] = _bs("inners shorter", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 7);
        d.inners = _u256(d.inners, 4);
        bad[k++] = _bs("inners longer", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 8);
        d.memos = _bytesN(d.memos, 2);
        bad[k++] = _bs("memos shorter", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 9);
        d.memos = _bytesN(d.memos, 4);
        bad[k++] = _bs("memos longer", ETH, d, _total(d) * UNIT, 0);
        d = _dep(1, 10);
        d.inners = _u256(d.inners, 0);
        d.memos = _bytesN(d.memos, 0);
        bad[k++] = _bs("one unit, no inner, no memo", ETH, d, _total(d) * UNIT, 0);

        // the asset
        d = _dep(3, 11);
        bad[k++] = _bs("a listed token, not the native asset", TOK, d, _total(d) * UNIT, 0);
        d = _dep(3, 12);
        bad[k++] = _bs("a listed token, no value", TOK, d, 0, 0);
        d = _dep(3, 13);
        bad[k++] = _bs("an asset the pool does not list", 12345, d, _total(d) * UNIT, ShieldedPoolV2.UnknownAsset.selector);

        // the value, to the wei and to the unit
        d = _dep(3, 14);
        bad[k++] = _bs("one wei short", ETH, d, _total(d) * UNIT - 1, 0);
        d = _dep(3, 15);
        bad[k++] = _bs("one wei over", ETH, d, _total(d) * UNIT + 1, 0);
        d = _dep(3, 16);
        bad[k++] = _bs("one unit short", ETH, d, (_total(d) - 1) * UNIT, 0);
        d = _dep(3, 17);
        bad[k++] = _bs("one unit over", ETH, d, (_total(d) + 1) * UNIT, 0);
        d = _dep(3, 18);
        bad[k++] = _bs("no value", ETH, d, 0, 0);
        d = _dep(3, 19);
        bad[k++] = _bs("twice the value", ETH, d, 2 * _total(d) * UNIT, 0);
        d = _dep(1, 20);
        bad[k++] = _bs("one item, one wei short", ETH, d, _total(d) * UNIT - 1, 0);
        d = _dep(8, 21);
        bad[k++] = _bs("eight items, one wei over", ETH, d, _total(d) * UNIT + 1, 0);

        // a memo that is not MEMO_BYTES long (shield takes an empty one; a batch does not), in each position
        d = _dep(3, 22);
        d.memos[0] = "";
        bad[k++] = _bs("empty memo, first", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 23);
        d.memos[1] = "";
        bad[k++] = _bs("empty memo, middle", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 24);
        d.memos[2] = "";
        bad[k++] = _bs("empty memo, last", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 25);
        d.memos[0] = new bytes(MEMO - 1);
        bad[k++] = _bs("memo one byte short, first", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 26);
        d.memos[2] = new bytes(MEMO + 1);
        bad[k++] = _bs("memo one byte over, last", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 27);
        d.memos[1] = new bytes(2 * MEMO);
        bad[k++] = _bs("memo twice as long, middle", ETH, d, _total(d) * UNIT, 0);
        d = _dep(1, 28);
        d.memos[0] = new bytes(1);
        bad[k++] = _bs("one item, one-byte memo", ETH, d, _total(d) * UNIT, 0);

        // zero units, in each position
        d = _dep(3, 29);
        d.units[0] = 0;
        bad[k++] = _bs("zero units, first", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 30);
        d.units[1] = 0;
        bad[k++] = _bs("zero units, middle", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 31);
        d.units[2] = 0;
        bad[k++] = _bs("zero units, last", ETH, d, _total(d) * UNIT, 0);
        d = _dep(1, 32);
        d.units[0] = 0;
        bad[k++] = _bs("one item, zero units", ETH, d, 0, 0);

        // an inner that is not a field element, in each position
        d = _dep(3, 33);
        d.inners[0] = R;
        bad[k++] = _bs("inner = R, first", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 34);
        d.inners[1] = R + 1;
        bad[k++] = _bs("inner = R + 1, middle", ETH, d, _total(d) * UNIT, 0);
        d = _dep(3, 35);
        d.inners[2] = type(uint256).max;
        bad[k++] = _bs("inner = 2^256 - 1, last", ETH, d, _total(d) * UNIT, 0);
        d = _dep(1, 36);
        d.inners[0] = R;
        bad[k++] = _bs("one item, inner = R", ETH, d, _total(d) * UNIT, 0);

        assembly ("memory-safe") {
            mstore(bad, k)
        }
    }

    /// Every refusal leaves the pool, and the caller's ETH, as they were.
    function test_shieldMany_refusals() public {
        ShieldedPoolV2 p = _newPool();
        for (uint256 i; i < 3; ++i) p.shield{value: UNIT}(ETH, 1, 100 + i, ""); // a pool with some history
        BadShield[] memory bad = _badShields();
        assertGt(bad.length, 30);
        for (uint256 c; c < bad.length; ++c) {
            BadShield memory b = bad[c];
            bytes32 h0 = _stateHash(p);
            uint256 bal = address(this).balance;
            (bool ok, bytes memory ret) =
                address(p).call{value: b.value}(abi.encodeCall(ShieldedPoolV2.shieldMany, (b.asset, b.d.units, b.d.inners, b.d.memos)));
            assertFalse(ok, string.concat(b.name, ": must revert"));
            assertEq(ret, b.err == 0 ? bytes("") : abi.encodePacked(b.err), string.concat(b.name, ": revert data"));
            assertEq(_stateHash(p), h0, string.concat(b.name, ": the pool is as it was"));
            assertEq(address(this).balance, bal, string.concat(b.name, ": the ETH came back"));
        }
        // every fault undone, the same call goes through (3 shields and 3 deposits: nextIndex 12)
        Dep memory good = _dep(3, 99);
        p.shieldMany{value: _total(good) * UNIT}(ETH, good.units, good.inners, good.memos);
        assertEq(p.nextIndex(), 12);
    }

    /// The edges that are allowed: eight deposits, one wei above the smallest unit, an inner of R - 1, MEMO_BYTES exactly.
    function test_shieldMany_edgesThatAreAllowed() public {
        ShieldedPoolV2 p = _newPool();
        Dep memory d = _dep(8, 3);
        d.units[7] = 1;
        d.inners[7] = R - 1;
        p.shieldMany{value: _total(d) * UNIT}(ETH, d.units, d.inners, d.memos);
        assertEq(p.nextIndex(), 16);
        Dep memory one = _dep(1, 4);
        one.units[0] = 1;
        p.shieldMany{value: UNIT}(ETH, one.units, one.inners, one.memos);
        assertEq(p.nextIndex(), 18);
    }

    /// shieldMany is `payable` for the native asset only, and the token of another asset is never pulled by it.
    function test_shieldMany_doesNotTouchTokens() public {
        ShieldedPoolV2 p = _newPool();
        token.mint(address(this), 1000 * UNIT);
        token.approve(address(p), type(uint256).max);
        Dep memory d = _dep(2, 3);
        (bool ok,) = address(p).call(abi.encodeCall(ShieldedPoolV2.shieldMany, (TOK, d.units, d.inners, d.memos)));
        assertFalse(ok);
        assertEq(token.balanceOf(address(this)), 1000 * UNIT);
        assertEq(token.balanceOf(address(p)), 0);
    }

    // ───────────────────────────── payMany = transact, one by one ─────────────────────────────

    /// n = 1 to 8 pure payments of the four shapes, after 0, 1, 3 and 7 real shields.
    function test_payMany_equalsOneByOne() public {
        vm.pauseGasMetering();
        uint256[4] memory ps = [uint256(0), 1, 3, 7];
        uint256 runs;
        for (uint256 a; a < ps.length; ++a) {
            (Pair memory p, Tree memory tr) = _realPair(ps[a]);
            uint256 snap = vm.snapshotState();
            for (uint256 n = 1; n <= 8; ++n) {
                string memory ctx = string.concat(vm.toString(ps[a]), " shields, then ", vm.toString(n), " payments");
                // the payments name the root the pools have before the call: every payment of a batch needs a root known before it
                Run memory r = _payRun(p, tr, _payBatch(p.batch.root(), n, 10 * ps[a] + n), ctx);
                _followUp(r.p, n, ctx);
                vm.revertToState(snap);
                snap = vm.snapshotState();
                ++runs;
            }
        }
        assertEq(runs, 32, "every start and size ran");
    }

    function _highPayRuns(uint256 kFrom, uint256 kTo, bool randomBlocks) internal returns (uint256 runs) {
        vm.pauseGasMetering();
        string memory kind = randomBlocks ? string("random blocks") : string("empty blocks");
        for (uint256 k = kFrom; k <= kTo; ++k) {
            for (uint256 w; w < 2; ++w) {
                uint256 n0 = 2 ** k - 2 + 2 * w;
                (Pair memory p, Tree memory tr) = _jumpedPair(n0, randomBlocks ? _randomBlocks(k * 2 + w + 1000) : _emptyBlocks());
                runs += _payRunsAt(p, tr, n0, kind);
            }
        }
    }

    function _payRunsAt(Pair memory p, Tree memory tr, uint256 n0, string memory kind) internal returns (uint256 runs) {
        uint256[6] memory ns = [uint256(1), 2, 3, 4, 5, 8];
        uint256 snap = vm.snapshotState();
        for (uint256 a; a < ns.length; ++a) {
            string memory ctx = string.concat(kind, ", nextIndex ", vm.toString(n0), ", ", vm.toString(ns[a]), " payments");
            ShieldedPoolV2.Transaction[] memory ts = _payBatch(p.batch.root(), ns[a], n0 + ns[a]);
            Run memory r = _payRun(p, tr, ts, ctx);
            _followUp(r.p, ns[a], ctx);
            vm.revertToState(snap);
            snap = vm.snapshotState();
            ++runs;
        }
    }

    function test_payMany_equalsOneByOne_atHighIndexes_overEmptySubtrees() public {
        assertEq(_highPayRuns(2, 31, false), 30 * 2 * 6, "every k, both starts and all six sizes ran");
    }

    function test_payMany_equalsOneByOne_atHighIndexes_overArbitraryBlocks() public {
        assertEq(_highPayRuns(2, 31, true), 30 * 2 * 6, "every k, both starts and all six sizes ran");
    }

    /// A batch may mix assets: nothing ties its items to one.
    function test_payMany_mixedAssets() public {
        (Pair memory p, Tree memory tr) = _realPair(2);
        ShieldedPoolV2.Transaction[] memory ts = _payBatch(p.batch.root(), 4, 3);
        ts[1].asset = TOK;
        ts[3].asset = TOK;
        Run memory r = _payRun(p, tr, ts, "ETH, TOK, ETH, TOK");
        assertEq(r.interim.length, 4);
        _followUp(r.p, 1, "mixed assets");
    }

    /// The caller named by a payment is checked like transact does: a batch run by that caller goes through.
    function test_payMany_aNamedCallerMayRunItsBatch() public {
        (Pair memory p, Tree memory tr) = _realPair(1);
        ShieldedPoolV2.Transaction[] memory ts = _payBatch(p.batch.root(), 3, 8);
        ts[0].caller = address(this);
        ts[2].caller = address(this);
        _payRun(p, tr, ts, "named caller");
    }

    /// The root a batch's own earlier payments produce does not exist while the batch runs: a payment cannot spend an output of
    /// the same call. (One by one it can: that root is published by the first call.)
    function test_payMany_cannotSpendItsOwnOutputs() public {
        (Pair memory p,) = _realPair(2);
        ShieldedPoolV2.Transaction memory a = _payTx(p.batch.root(), _nz(1, 1), 0, _nz(1, 2), 0);
        p.seq.transact(a);
        uint256 afterA = p.seq.root();
        assertTrue(p.seq.knownRoot(afterA));
        assertFalse(p.batch.knownRoot(afterA));
        ShieldedPoolV2.Transaction memory b = _payTx(afterA, _nz(2, 1), 0, _nz(2, 2), 0);
        // one by one it goes through
        p.seq.transact(b);

        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](2);
        ts[0] = a;
        ts[1] = b;
        bytes32 h0 = _stateHash(p.batch);
        vm.expectRevert(ShieldedPoolV2.UnknownRoot.selector);
        p.batch.payMany(ts);
        assertEq(_stateHash(p.batch), h0);
        assertFalse(p.batch.spent(a.nf[0]));
    }

    // ───────────────────────────── payMany refuses ─────────────────────────────

    struct BadPay {
        string name;
        ShieldedPoolV2.Transaction[] ts;
        uint256 value;
        bytes4 err; // 0: a bare require (empty revert data)
    }

    function _bp(string memory name, ShieldedPoolV2.Transaction[] memory ts, uint256 value, bytes4 err)
        internal
        pure
        returns (BadPay memory)
    {
        return BadPay(name, ts, value, err);
    }

    /// three payments: [0] two inputs, two outputs; [1] one input, first output; [2] one input, second output
    function _three(uint256 root_, uint256 seed) internal pure returns (ShieldedPoolV2.Transaction[] memory) {
        return _payBatch(root_, 3, seed);
    }

    function _badPays(uint256 root_) internal pure returns (BadPay[] memory bad) {
        bad = new BadPay[](64);
        uint256 k;
        ShieldedPoolV2.Transaction[] memory ts;

        // how many
        bad[k++] = _bp("no payments", _payBatch(root_, 0, 1), 0, 0);
        bad[k++] = _bp("nine payments", _payBatch(root_, 9, 2), 0, 0);
        bad[k++] = _bp("twenty payments", _payBatch(root_, 20, 3), 0, 0);

        // not payable
        bad[k++] = _bp("one wei sent along", _three(root_, 4), 1, 0);

        // a payment that is not pure
        ts = _three(root_, 5);
        ts[0].exit = 1;
        ts[0].recipient = address(0xBEEF01);
        bad[k++] = _bp("an exit in the first", ts, 0, 0);
        ts = _three(root_, 6);
        ts[1].exit = 1;
        ts[1].recipient = address(0xBEEF01);
        bad[k++] = _bp("an exit in the middle", ts, 0, 0);
        ts = _three(root_, 7);
        ts[2].exit = 1;
        ts[2].recipient = address(0xBEEF01);
        bad[k++] = _bp("an exit in the last", ts, 0, 0);
        ts = _three(root_, 8);
        ts[1].exit = type(uint64).max;
        ts[1].recipient = address(0xBEEF01);
        bad[k++] = _bp("the largest exit", ts, 0, 0);
        ts = _three(root_, 9);
        ts[0].fee = 1;
        ts[0].relayer = address(0xBEEF02);
        bad[k++] = _bp("a fee in the first", ts, 0, 0);
        ts = _three(root_, 10);
        ts[2].fee = 1;
        ts[2].relayer = address(0xBEEF02);
        bad[k++] = _bp("a fee in the last", ts, 0, 0);
        ts = _three(root_, 11);
        ts[1].exit = 1;
        bad[k++] = _bp("an exit with no recipient: refused as an exit, before anything else", ts, 0, 0);

        // a payment with no output
        ts = _three(root_, 12);
        ts[0].out = [uint256(0), uint256(0)];
        ts[0].memo0 = "";
        ts[0].memo1 = "";
        bad[k++] = _bp("no output, first", ts, 0, 0);
        ts = _three(root_, 13);
        ts[1].out = [uint256(0), uint256(0)];
        ts[1].memo0 = "";
        bad[k++] = _bp("no output, middle", ts, 0, 0);
        ts = _three(root_, 14);
        ts[2].out = [uint256(0), uint256(0)];
        ts[2].memo1 = "";
        bad[k++] = _bp("no output, last", ts, 0, 0);
        ts = _payBatch(root_, 1, 15);
        ts[0].out = [uint256(0), uint256(0)];
        ts[0].memo0 = "";
        ts[0].memo1 = "";
        bad[k++] = _bp("one payment, no output", ts, 0, 0);

        // nullifiers
        ts = _three(root_, 16);
        ts[1].nf[0] = ts[0].nf[0];
        bad[k++] = _bp("first input of the second = first input of the first", ts, 0, ShieldedPoolV2.Spent.selector);
        ts = _three(root_, 17);
        ts[2].nf[0] = ts[0].nf[1];
        bad[k++] = _bp("first input of the third = second input of the first", ts, 0, ShieldedPoolV2.Spent.selector);
        ts = _three(root_, 18);
        ts[1].nf[1] = ts[0].nf[0];
        bad[k++] = _bp("second input of the second = first input of the first", ts, 0, ShieldedPoolV2.Spent.selector);
        ts = _three(root_, 19);
        ts[2].nf[1] = ts[0].nf[1];
        bad[k++] = _bp("second input of the third = second input of the first", ts, 0, ShieldedPoolV2.Spent.selector);
        ts = _three(root_, 20);
        ts[1] = ts[0];
        bad[k++] = _bp("the same payment twice", ts, 0, ShieldedPoolV2.Spent.selector);
        ts = _three(root_, 21);
        ts[2].nf[0] = ts[1].nf[0];
        bad[k++] = _bp("first input of the third = first input of the second", ts, 0, ShieldedPoolV2.Spent.selector);
        ts = _three(root_, 22);
        ts[1].nf[1] = ts[1].nf[0];
        bad[k++] = _bp("one payment names its input twice", ts, 0, ShieldedPoolV2.DuplicateNullifier.selector);
        ts = _three(root_, 23);
        ts[0].nf[0] = 0;
        bad[k++] = _bp("no first input", ts, 0, ShieldedPoolV2.NoInput.selector);
        ts = _three(root_, 24);
        ts[2].nf[0] = R;
        bad[k++] = _bp("a first input that is not a field element", ts, 0, ShieldedPoolV2.NotField.selector);
        ts = _three(root_, 25);
        ts[0].nf[1] = R;
        bad[k++] = _bp("a second input that is not a field element", ts, 0, ShieldedPoolV2.NotField.selector);
        ts = _three(root_, 26);
        ts[1].out[0] = R;
        bad[k++] = _bp("an output that is not a field element", ts, 0, ShieldedPoolV2.NotField.selector);

        // roots, assets, callers, memos
        ts = _three(root_, 27);
        ts[0].root = 12345;
        bad[k++] = _bp("unknown root, first", ts, 0, ShieldedPoolV2.UnknownRoot.selector);
        ts = _three(root_, 28);
        ts[2].root = 12345;
        bad[k++] = _bp("unknown root, last", ts, 0, ShieldedPoolV2.UnknownRoot.selector);
        ts = _three(root_, 29);
        ts[1].asset = 99;
        bad[k++] = _bp("an asset the pool does not list", ts, 0, ShieldedPoolV2.UnknownAsset.selector);
        ts = _three(root_, 30);
        ts[2].caller = address(0xCA11);
        bad[k++] = _bp("a caller that is not the sender", ts, 0, ShieldedPoolV2.NotCaller.selector);
        ts = _three(root_, 31);
        ts[0].memo0 = new bytes(MEMO - 1);
        bad[k++] = _bp("a memo one byte short", ts, 0, ShieldedPoolV2.BadMemo.selector);
        ts = _three(root_, 32);
        ts[1].memo1 = new bytes(MEMO); // payment [1] has no second output
        bad[k++] = _bp("a memo for an empty output", ts, 0, ShieldedPoolV2.BadMemo.selector);
        ts = _three(root_, 33);
        ts[2].memo0 = new bytes(MEMO); // payment [2] has no first output
        bad[k++] = _bp("a memo for the other empty output", ts, 0, ShieldedPoolV2.BadMemo.selector);
        ts = _three(root_, 34);
        ts[0].memo1 = "";
        bad[k++] = _bp("no memo for an output", ts, 0, ShieldedPoolV2.BadMemo.selector);

        assembly ("memory-safe") {
            mstore(bad, k)
        }
    }

    function test_payMany_refusals() public {
        ShieldedPoolV2 p = _newPool();
        for (uint256 i; i < 3; ++i) p.shield{value: UNIT}(ETH, 1, 100 + i, ""); // a pool with some history
        BadPay[] memory bad = _badPays(p.root());
        assertGt(bad.length, 30);
        for (uint256 c; c < bad.length; ++c) {
            BadPay memory b = bad[c];
            bytes32 h0 = _stateHash(p);
            uint256 bal = address(this).balance;
            (bool ok, bytes memory ret) = address(p).call{value: b.value}(abi.encodeCall(ShieldedPoolV2.payMany, (b.ts)));
            assertFalse(ok, string.concat(b.name, ": must revert"));
            assertEq(ret, b.err == 0 ? bytes("") : abi.encodePacked(b.err), string.concat(b.name, ": revert data"));
            assertEq(_stateHash(p), h0, string.concat(b.name, ": the pool is as it was"));
            assertEq(address(this).balance, bal, string.concat(b.name, ": the ETH came back"));
            // nothing the batch did before its fault stays: no nullifier of any payment is spent
            for (uint256 i; i < b.ts.length; ++i) {
                assertFalse(p.spent(b.ts[i].nf[0]), string.concat(b.name, ": a first input was spent"));
                assertFalse(p.spent(b.ts[i].nf[1]), string.concat(b.name, ": a second input was spent"));
            }
        }
        // eight payments go through, and with every fault undone so do three
        p.payMany(_payBatch(p.root(), 8, 77));
        assertEq(p.nextIndex(), 6 + 16);
        p.payMany(_three(p.root(), 78));
        assertEq(p.nextIndex(), 6 + 16 + 6);
    }

    /// A proof the verifier refuses, anywhere in the batch, refuses the batch: nothing of the payments before it stays.
    function test_payMany_anInvalidProofRefusesTheBatch() public {
        (Pair memory p,) = _realPair(2);
        ShieldedPoolV2.Transaction[] memory ts = _payBatch(p.batch.root(), 3, 41);
        bytes32 h0 = _stateHash(p.batch);
        verifier.set(false);
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        p.batch.payMany(ts);
        verifier.set(true);
        assertEq(_stateHash(p.batch), h0);
        assertFalse(p.batch.spent(ts[0].nf[0]));
        p.batch.payMany(ts); // the same batch, a verifier that agrees
        assertTrue(p.batch.spent(ts[0].nf[0]));
    }

    // ───────────────────────────── the end of the tree ─────────────────────────────

    function _expectRefused(ShieldedPoolV2 p, bytes memory callData, uint256 value, bytes4 err, string memory what) internal {
        bytes32 h0 = _stateHash(p);
        (bool ok, bytes memory ret) = address(p).call{value: value}(callData);
        assertFalse(ok, string.concat(what, ": must revert"));
        assertEq(ret, abi.encodePacked(err), string.concat(what, ": revert data"));
        assertEq(_stateHash(p), h0, string.concat(what, ": the pool is as it was"));
    }

    /// shield: the last pair is the pair at 2^32 - 2, and it can be used; nothing after it.
    function test_treeFull_shield() public {
        (Pair memory p, Tree memory tr) = _jumpedPair(LAST - 2, _emptyBlocks());
        assertEq(p.batch.shield{value: UNIT}(ETH, 1, 5, ""), LAST - 2);
        assertEq(p.batch.shield{value: UNIT}(ETH, 1, 6, ""), LAST);
        assertEq(p.batch.nextIndex(), FULL);
        uint256[] memory pos = new uint256[](2);
        uint256[] memory val = new uint256[](2);
        pos[0] = LAST - 2;
        val[0] = hasher.h3(TAG_LEAF, ETH, 1, 5);
        pos[1] = LAST;
        val[1] = hasher.h3(TAG_LEAF, ETH, 1, 6);
        assertEq(p.batch.root(), _oracleAfter(tr, pos, val), "the root of a tree with its last pair in use");
        _expectRefused(
            p.batch, abi.encodeCall(ShieldedPoolV2.shield, (ETH, 1, 7, bytes(""))), UNIT, ShieldedPoolV2.TreeFull.selector, "shield into a full tree"
        );
    }

    /// shieldMany with n items needs n free pairs, the last of them free for the publishing insert: it works from
    /// 2^32 - 2n, and from one pair later it is refused whole (the last carried item would sit on the last pair).
    function test_treeFull_shieldMany() public {
        for (uint256 n = 1; n <= 8; ++n) {
            string memory ctx = string.concat("shieldMany, n=", vm.toString(n));
            // the last item lands exactly on the last pair
            (Pair memory p, Tree memory tr) = _jumpedPair(LAST - 2 * (n - 1), _emptyBlocks());
            _shieldRun(p, tr, _dep(n, 50 + n), ctx);
            assertEq(p.batch.nextIndex(), FULL, string.concat(ctx, ": the tree is full"));
            // one pair later: the call has no room for its publishing item
            (Pair memory q,) = _jumpedPair(LAST - 2 * (n - 1) + 2, _emptyBlocks());
            Dep memory d = _dep(n, 60 + n);
            _expectRefused(
                q.batch,
                abi.encodeCall(ShieldedPoolV2.shieldMany, (ETH, d.units, d.inners, d.memos)),
                _total(d) * UNIT,
                ShieldedPoolV2.TreeFull.selector,
                string.concat(ctx, " one pair too late")
            );
        }
    }

    /// payMany: the same room is needed.
    function test_treeFull_payMany() public {
        for (uint256 n = 1; n <= 8; ++n) {
            string memory ctx = string.concat("payMany, n=", vm.toString(n));
            (Pair memory p, Tree memory tr) = _jumpedPair(LAST - 2 * (n - 1), _emptyBlocks());
            _payRun(p, tr, _payBatch(p.batch.root(), n, 70 + n), ctx);
            assertEq(p.batch.nextIndex(), FULL, string.concat(ctx, ": the tree is full"));
            (Pair memory q,) = _jumpedPair(LAST - 2 * (n - 1) + 2, _emptyBlocks());
            _expectRefused(
                q.batch,
                abi.encodeCall(ShieldedPoolV2.payMany, (_payBatch(q.batch.root(), n, 80 + n))),
                0,
                ShieldedPoolV2.TreeFull.selector,
                string.concat(ctx, " one pair too late")
            );
        }
    }

    /// In a full tree nothing can be put in, by any entry point; a spend that makes no output still goes through, so every note
    /// can still be exited.
    function test_treeFull_exitsStillWork() public {
        (Pair memory p,) = _jumpedPair(FULL, _emptyBlocks());
        Dep memory d = _dep(1, 1);
        _expectRefused(p.batch, abi.encodeCall(ShieldedPoolV2.shield, (ETH, 1, 5, bytes(""))), UNIT, ShieldedPoolV2.TreeFull.selector, "shield");
        _expectRefused(
            p.batch,
            abi.encodeCall(ShieldedPoolV2.shieldMany, (ETH, d.units, d.inners, d.memos)),
            _total(d) * UNIT,
            ShieldedPoolV2.TreeFull.selector,
            "shieldMany"
        );
        _expectRefused(
            p.batch,
            abi.encodeCall(ShieldedPoolV2.payMany, (_payBatch(p.batch.root(), 1, 1))),
            0,
            ShieldedPoolV2.TreeFull.selector,
            "payMany"
        );
        ShieldedPoolV2.Transaction memory withOutput = _payTx(p.batch.root(), _nz(9, 1), 0, _nz(9, 2), 0);
        _expectRefused(p.batch, abi.encodeCall(ShieldedPoolV2.transact, (withOutput)), 0, ShieldedPoolV2.TreeFull.selector, "transact with an output");

        ShieldedPoolV2.Transaction memory exitOnly = _payTx(p.batch.root(), _nz(9, 3), 0, 0, 0);
        exitOnly.exit = 5;
        exitOnly.recipient = address(0xBEEF51);
        p.batch.transact(exitOnly);
        assertEq(address(0xBEEF51).balance, 5 * UNIT);
        assertEq(p.batch.held(ETH), 95);
    }

    // ───────────────────────────── locked, and the callback surface ─────────────────────────────

    /// The pool's hasher is a forwarder that, during shieldMany, tries every state-changing entry point of the pool. mode 1
    /// probes on each of the 3 h3 calls, mode 2 on the single insertPair of the final insert.
    function test_shieldMany_isLocked() public {
        for (uint8 m = 1; m <= 2; ++m) {
            ProbeHasher ph = new ProbeHasher(IPoolV2Hasher(address(hasher)));
            ShieldedPoolV2 p = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(ph)), _cfg());
            ph.arm(p, m);
            uint64 k = m == 1 ? 3 : 1; // how many times the pool calls the probe
            // the probe really did reach the pool, once per entry per probing call (shield and transact are not the call under test)
            vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.transact.selector), k);
            vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.register.selector), k);
            vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.payMany.selector), k);
            vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.shieldMany.selector), k + 1); // and the call itself
            Dep memory d = _dep(3, 7);
            p.shieldMany{value: _total(d) * UNIT}(ETH, d.units, d.inners, d.memos);
            assertEq(p.nextIndex(), 6);
            // and the lock is released afterwards (the probe is off: it would count a call of its own)
            ph.arm(p, 0);
            p.shield{value: UNIT}(ETH, 1, 1, "");
            assertEq(p.nextIndex(), 8);
        }
    }

    /// The pool's verifier probes on each of the payments' proofs.
    function test_payMany_isLocked() public {
        ProbeVerifier pv = new ProbeVerifier();
        ShieldedPoolV2 p = new ShieldedPoolV2(IPoolV2Verifier(address(pv)), IPoolV2Hasher(address(hasher)), _cfg());
        pv.arm(p, 1);
        vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.transact.selector), 3);
        vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.register.selector), 3);
        vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.shieldMany.selector), 3);
        vm.expectCall(address(p), abi.encodeWithSelector(ShieldedPoolV2.payMany.selector), 3 + 1); // and the call itself
        ShieldedPoolV2.Transaction[] memory ts = _payBatch(p.root(), 3, 5);
        p.payMany(ts);
        assertEq(p.nextIndex(), 6);
        assertTrue(p.spent(ts[0].nf[0]));
        p.shield{value: UNIT}(ETH, 1, 1, ""); // released
    }

    /// The same probe, outside any call of the pool, tells the unlocked pool apart: its first write is refused in the static
    /// context and there is no revert data, where inside the batches the answer was `Locked()`. (So the two tests above are
    /// not vacuous, and `transact` is the same: the verifier is called during it too.)
    function test_theProbeTellsAnUnlockedPoolFromALockedOne() public {
        ProbeVerifier pv = new ProbeVerifier();
        ShieldedPoolV2 p = new ShieldedPoolV2(IPoolV2Verifier(address(pv)), IPoolV2Hasher(address(hasher)), _cfg());
        pv.arm(p, 1);
        uint256[8] memory pub;
        (bool ok, bytes memory ret) = address(pv).staticcall(abi.encodeCall(ProbeVerifier.verifyProof, (bytes(""), pub)));
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(ReentryProbe.NotLocked.selector, ShieldedPoolV2.shield.selector, false, bytes("")));

        // and during a plain transact it says Locked() for all five, like in the batches
        ShieldedPoolV2.Transaction memory t = _payTx(p.root(), _nz(1, 1), 0, _nz(1, 2), 0);
        p.transact(t);
        assertTrue(p.spent(t.nf[0]));
    }

    /// Everything a batch calls out to is a STATICCALL to the hasher or, for payMany, the verifier; there is no CALL, no value,
    /// no DELEGATECALL, no CREATE. A spend with an exit, as the control, does pay out with a CALL that carries value.
    function test_batchesCallOutOnlyThroughStaticCalls() public {
        ShieldedPoolV2 p = _newPool();
        p.shield{value: 10 * UNIT}(ETH, 10, 3, "");

        Dep memory d = _dep(3, 5);
        vm.startStateDiffRecording();
        p.shieldMany{value: _total(d) * UNIT}(ETH, d.units, d.inners, d.memos);
        VmSafe.AccountAccess[] memory a1 = vm.stopAndReturnStateDiff();
        _onlyStaticCallsOut(a1, address(p), "shieldMany", false);

        ShieldedPoolV2.Transaction[] memory ts = _payBatch(p.root(), 3, 5);
        vm.startStateDiffRecording();
        p.payMany(ts);
        VmSafe.AccountAccess[] memory a2 = vm.stopAndReturnStateDiff();
        _onlyStaticCallsOut(a2, address(p), "payMany", true);

        ShieldedPoolV2.Transaction memory t = _payTx(p.root(), _nz(5, 1), 0, _nz(5, 2), 0);
        t.exit = 1;
        t.recipient = address(0xBEEF71);
        vm.startStateDiffRecording();
        p.transact(t);
        VmSafe.AccountAccess[] memory a3 = vm.stopAndReturnStateDiff();
        bool paid;
        for (uint256 i; i < a3.length; ++i) {
            if (a3[i].accessor == address(p) && a3[i].kind == VmSafe.AccountAccessKind.Call && a3[i].account == address(0xBEEF71)) {
                assertEq(a3[i].value, UNIT, "the control payout carries the value");
                paid = true;
            }
        }
        assertTrue(paid, "control: a spend with an exit calls out with value");
    }

    function _onlyStaticCallsOut(VmSafe.AccountAccess[] memory acc, address pool, string memory what, bool verifierToo) internal {
        uint256 toHasher;
        uint256 toVerifier;
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].accessor != pool) continue;
            VmSafe.AccountAccessKind kind = acc[i].kind;
            assertTrue(
                kind != VmSafe.AccountAccessKind.Call && kind != VmSafe.AccountAccessKind.DelegateCall && kind != VmSafe.AccountAccessKind.CallCode
                    && kind != VmSafe.AccountAccessKind.Create && kind != VmSafe.AccountAccessKind.SelfDestruct,
                string.concat(what, ": no CALL, DELEGATECALL, CALLCODE, CREATE or SELFDESTRUCT out of the pool")
            );
            if (kind == VmSafe.AccountAccessKind.StaticCall) {
                assertEq(acc[i].value, 0, string.concat(what, ": no value"));
                if (acc[i].account == address(hasher)) ++toHasher;
                else if (acc[i].account == address(verifier)) ++toVerifier;
                else fail(string.concat(what, ": a static call to something that is neither hasher nor verifier"));
            }
        }
        assertGt(toHasher, 0, string.concat(what, ": it calls the hasher"));
        if (verifierToo) assertEq(toVerifier, 3, string.concat(what, ": it calls the verifier once per payment"));
        else assertEq(toVerifier, 0, string.concat(what, ": it never calls the verifier"));
    }
}

/// payMany with a real proof (the DEV key for transact.circom and the scenario of tools/pool-v2/make-transact-fixture.mjs, as in
/// ShieldedPoolV2Test): the scenario's last transaction, T4, is a pure payment (no exit, no fee, one output), so `payMany([T4])`
/// must give exactly the root the fixture says. One payment is all the fixture has that a batch accepts; batches of several
/// are tested above with the stub verifier.
contract BatchEntryRealProofTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant TXBTC = 5;
    uint256 constant UNIT = 1e10;

    string json;
    ShieldedPoolV2 pool;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        json = vm.readFile("test/fixtures/transact.json");
        assertEq(block.chainid, vm.parseJsonUint(json, ".chainId"));
        deployCodeTo(
            "src/Poseidon2Hasher.sol:Poseidon2Hasher",
            abi.encode(new Poseidon2H2(), new Poseidon2H3(), new Poseidon2Climb()),
            _addr("hasher")
        );
        deployCodeTo("test/TransactVerifierDEV.sol:TransactVerifierDEV", _addr("verifier"));
        deployCodeTo("test/PoolV2Mocks.sol:MockToken", _addr("txbtc"));
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(TXBTC, _addr("txbtc"), UNIT);
        deployCodeTo(
            "src/ShieldedPoolV2.sol:ShieldedPoolV2",
            abi.encode(IPoolV2Verifier(_addr("verifier")), IPoolV2Hasher(_addr("hasher")), cfg),
            _addr("pool")
        );
        pool = ShieldedPoolV2(_addr("pool"));
        vm.deal(alice, 10 ether);
        vm.deal(bob, 10 ether);
        MockToken(_addr("txbtc")).mint(alice, 1e8 * UNIT);
        vm.prank(alice);
        MockToken(_addr("txbtc")).approve(address(pool), type(uint256).max);
        assertEq(pool.root(), vm.parseJsonUint(json, ".emptyRoot"));
    }

    function _addr(string memory k) internal view returns (address) {
        return vm.parseJsonAddress(json, string.concat(".addresses.", k));
    }

    function _s(uint256 i, string memory k) internal pure returns (string memory) {
        return string.concat(".steps[", vm.toString(i), "].", k);
    }

    function _tx(uint256 i) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.proof = vm.parseJsonBytes(json, _s(i, "tx.proof"));
        t.root = vm.parseJsonUint(json, _s(i, "tx.root"));
        t.asset = vm.parseJsonUint(json, _s(i, "tx.asset"));
        uint256[] memory nf = vm.parseJsonUintArray(json, _s(i, "tx.nf"));
        uint256[] memory out = vm.parseJsonUintArray(json, _s(i, "tx.out"));
        t.nf = [nf[0], nf[1]];
        t.out = [out[0], out[1]];
        t.recipient = vm.parseJsonAddress(json, _s(i, "tx.recipient"));
        t.exit = uint64(vm.parseJsonUint(json, _s(i, "tx.exit")));
        t.relayer = vm.parseJsonAddress(json, _s(i, "tx.relayer"));
        t.fee = uint64(vm.parseJsonUint(json, _s(i, "tx.fee")));
        t.caller = vm.parseJsonAddress(json, _s(i, "tx.caller"));
        t.memo0 = vm.parseJsonBytes(json, _s(i, "tx.memo0"));
        t.memo1 = vm.parseJsonBytes(json, _s(i, "tx.memo1"));
        t.exitData = vm.parseJsonBytes(json, _s(i, "tx.exitData"));
    }

    /// S1-S3 (three shields), T1 and T3 by transact, T2 through the router: the pool the scenario has before T4.
    function _untilT4() internal {
        for (uint256 i; i < 3; ++i) {
            address who = keccak256(bytes(vm.parseJsonString(json, _s(i, "who")))) == keccak256("alice") ? alice : bob;
            uint256 asset = vm.parseJsonUint(json, _s(i, "asset"));
            uint64 units = uint64(vm.parseJsonUint(json, _s(i, "units")));
            uint256 inner = vm.parseJsonUint(json, _s(i, "inner"));
            vm.prank(who);
            if (asset == ETH) pool.shield{value: uint256(units) * UNIT}(asset, units, inner, "");
            else pool.shield(asset, units, inner, "");
        }
        pool.transact(_tx(3));
        deployCodeTo("src/SwapShieldRouter.sol:SwapShieldRouter", abi.encode(pool), _addr("router"));
        deployCodeTo("test/PoolV2Mocks.sol:MockVenue", abi.encode(_addr("txbtc")), _addr("venue"));
        MockVenue(payable(_addr("venue"))).setRate(vm.parseJsonUint(json, ".rate"));
        SwapShieldRouter(payable(_addr("router"))).run(_tx(4));
        pool.transact(_tx(5));
    }

    function test_payMany_oneRealProof() public {
        _untilT4();
        ShieldedPoolV2.Transaction memory t4 = _tx(6);
        assertEq(t4.exit, 0);
        assertEq(t4.fee, 0);
        assertTrue(t4.out[0] != 0);
        uint256 heldBefore = pool.held(ETH);

        // T1 pays out: a batch refuses it, with the real proof in it
        ShieldedPoolV2.Transaction[] memory withExit = new ShieldedPoolV2.Transaction[](1);
        withExit[0] = _tx(3);
        vm.expectRevert(bytes(""));
        pool.payMany(withExit);

        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](1);
        ts[0] = t4;
        vm.prank(bob);
        pool.payMany(ts);
        assertEq(pool.root(), vm.parseJsonUint(json, _s(6, "rootAfter")), "payMany([T4]) gives the fixture's root");
        assertTrue(pool.knownRoot(pool.root()));
        assertTrue(pool.spent(t4.nf[0]) && pool.spent(t4.nf[1]));
        assertEq(pool.held(ETH), heldBefore);

        // the same proof again: refused, the nullifiers are spent
        vm.prank(bob);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.payMany(ts);
    }
}
