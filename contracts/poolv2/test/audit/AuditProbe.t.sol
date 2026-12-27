// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Hasher, IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../../src/Poseidon2Hasher.sol";
import {HasherStack} from "../HasherStack.sol";
import {FlagVerifier} from "../PoolV2Mocks.sol";

/// A hasher that is not pool v2's, but agrees with itself: `insertPair` climbs with this contract's own `h2`, and `h3` is the
/// real one. `mode` picks what `h2` does: 0 the real answer, 1 the two inputs swapped, 2 the real answer plus one whenever the
/// two inputs differ, 3 the real answer plus one always, 4 the real answer plus one on the one pair (z31, z31), the two empty
/// halves of the tree, and nowhere else.
contract OtherTreeHasher is IPoolV2Hasher {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    Poseidon2Hasher public immutable real;
    uint256 public immutable mode;

    constructor(Poseidon2Hasher real_, uint256 mode_) {
        real = real_;
        mode = mode_;
    }

    function h2(uint256 tag, uint256 a, uint256 b) public view returns (uint256) {
        if (mode == 1) return real.h2(tag, b, a);
        if (mode == 2 && a != b) return addmod(real.h2(tag, a, b), 1, R);
        if (mode == 3) return addmod(real.h2(tag, a, b), 1, R);
        if (mode == 4 && a == b && a == real.zero(31)) return addmod(real.h2(tag, a, b), 1, R);
        return real.h2(tag, a, b);
    }

    function h3(uint256 tag, uint256 a, uint256 b, uint256 c) external view returns (uint256) {
        return real.h3(tag, a, b, c);
    }

    /// The pair at `index` (even) and its path to the root: left siblings from `frontier`, empty subtrees on the right.
    function insertPair(uint256 left, uint256 right, uint256 index, uint256[31] calldata frontier)
        external
        view
        returns (uint256 root, uint256[31] memory nodes)
    {
        uint256 n = h2(0, left, right);
        nodes[0] = n;
        uint256 i = index >> 1;
        for (uint256 l = 1; l < 32; ++l) {
            n = i & 1 == 1 ? h2(0, frontier[l - 1], n) : h2(0, n, real.zero(l));
            if (l < 31) nodes[l] = n;
            i >>= 1;
        }
        root = n;
    }
}

/// Audit: what the pool constructor's hasher probe pins (ShieldedPoolV2.sol:187 and `_probeHasher`).
/// At the audited commit 7c08dcbbd `h2` was held to a known answer on ONE input only, two equal empty halves (187), and
/// everywhere else the probe compared the hasher with itself: a hasher whose `h2` was wrong on every pair of unequal inputs
/// built a pool (finding I-14 of the pool micro-audit). Since `8ae72fac1` the probe also holds the root of its one insertion to
/// a constant, and these tests hold that fix: the constant is recomputed off chain by `poc/scripts/check_probe_root.py`.
contract AuditProbeTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    Poseidon2Hasher h;
    IPoolV2Verifier v;

    function setUp() public {
        h = HasherStack.make();
        v = IPoolV2Verifier(address(new FlagVerifier()));
        vm.deal(address(this), 1 ether);
    }

    function _cfg() internal pure returns (ShieldedPoolV2.AssetConfig[] memory cfg) {
        cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), 1e10);
    }

    function _build(uint256 mode) internal returns (ShieldedPoolV2) {
        return new ShieldedPoolV2(v, IPoolV2Hasher(address(new OtherTreeHasher(h, mode))), _cfg());
    }

    /// The stand-in itself is sound: with the real `h2` it builds a pool whose tree is the real one.
    function test_theStandInWithTheRealH2BuildsTheRealTree() public {
        ShieldedPoolV2 real = new ShieldedPoolV2(v, IPoolV2Hasher(address(h)), _cfg());
        ShieldedPoolV2 same = _build(0);
        for (uint256 k = 1; k <= 3; ++k) {
            real.shield{value: 5e10}(ETH, 5, k, "");
            same.shield{value: 5e10}(ETH, 5, k, "");
            assertEq(same.root(), real.root(), "same tree");
        }
    }

    /// A hasher whose `h2` is wrong on every pair of unequal inputs, and whose `insertPair` agrees with it, is refused: swapped
    /// inputs (mode 1) and plus-one (mode 2). Each agrees with itself on the probe's whole path and gives the real empty root,
    /// so only the fixed root of the probe's insertion tells it from pool v2's Poseidon2.
    function test_constructorRefusesAnH2WrongOnUnequalPairs() public {
        uint256[31] memory frontier;
        frontier[0] = 3;
        (uint256 realRoot,) = h.insertPair(1, 2, 2, frontier);
        assertEq(realRoot, 0x1bb4ebeeebbb681b81ce555365b0a69772ef1400c6bf6bebc5631f135fbcb76c, "the root the pool pins");
        assertEq(h.h2(0, 1, 2), 0x70a58720d46a84d195bc875de66ed3ddef47522a7e806ec7a98c0d656517ce74, "its first node");
        for (uint256 mode = 1; mode <= 2; ++mode) {
            OtherTreeHasher other = new OtherTreeHasher(h, mode);
            assertEq(other.h2(0, h.zero(31), h.zero(31)), h.zero(32), "the empty root is the real one");
            (uint256 got, uint256[31] memory nodes) = other.insertPair(1, 2, 2, frontier);
            uint256 n = other.h2(0, 1, 2);
            assertEq(nodes[0], n);
            n = other.h2(0, 3, n);
            for (uint256 l = 2; l < 32; ++l) {
                assertEq(nodes[l - 1], n);
                n = other.h2(0, n, h.zero(l));
            }
            assertEq(got, n, "it agrees with itself on the whole path");
            assertTrue(got != realRoot, "and its root is not pool v2's");
            vm.expectRevert(ShieldedPoolV2.BadConfig.selector);
            new ShieldedPoolV2(v, IPoolV2Hasher(address(other)), _cfg());
        }
    }

    /// What line 187 refuses: an `h2` that is wrong on the two empty halves. Mode 4 is wrong there and nowhere else, so the
    /// probe's insertion and its fixed root pass it and line 187 alone refuses it; mode 3 is wrong everywhere. No test of the
    /// repo builds a hasher that is wrong on that one pair only.
    function test_probe_refusesAnH2WrongOnTheEmptyHalves() public {
        uint256[31] memory frontier;
        frontier[0] = 3;
        OtherTreeHasher only = new OtherTreeHasher(h, 4);
        (uint256 got,) = only.insertPair(1, 2, 2, frontier);
        (uint256 realRoot,) = h.insertPair(1, 2, 2, frontier);
        assertEq(got, realRoot, "mode 4 passes the probe's insertion");
        vm.expectRevert(ShieldedPoolV2.BadConfig.selector);
        new ShieldedPoolV2(v, IPoolV2Hasher(address(only)), _cfg());
        OtherTreeHasher wrong = new OtherTreeHasher(h, 3);
        vm.expectRevert(ShieldedPoolV2.BadConfig.selector);
        new ShieldedPoolV2(v, IPoolV2Hasher(address(wrong)), _cfg());
    }

    /// The constructor's unit bound (`a.unit >= 2 ** 64`, line 193). `_list` stores the unit in 64 bits, so without the bound a
    /// unit of 2^64 would be stored as 0 (an asset that reads as not listed) and 2^64 + u as u. The repo's constructor test
    /// tries unit 0 only.
    function test_constructorRefusesAUnitThatDoesNotFit64Bits() public {
        ShieldedPoolV2.AssetConfig[] memory cfg = _cfg();
        cfg[0].unit = 2 ** 64;
        vm.expectRevert(ShieldedPoolV2.BadConfig.selector);
        new ShieldedPoolV2(v, IPoolV2Hasher(address(h)), cfg);
        cfg[0].unit = 2 ** 64 + 1e10;
        vm.expectRevert(ShieldedPoolV2.BadConfig.selector);
        new ShieldedPoolV2(v, IPoolV2Hasher(address(h)), cfg);
        cfg[0].unit = 2 ** 64 - 1;
        ShieldedPoolV2 p = new ShieldedPoolV2(v, IPoolV2Hasher(address(h)), cfg);
        assertEq(p.unitOf(ETH), 2 ** 64 - 1);
    }
}
