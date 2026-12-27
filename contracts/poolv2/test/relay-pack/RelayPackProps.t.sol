// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, Vm, console2} from "forge-std/Test.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../../src/BitcoinHeaderRelay.sol";
import {UnpackedRelay, UnpackedRelayBase} from "./RelayUnpacked.sol";
import {IRelay, IWindows, Bytes80, PackedX, UnpackedX, PackedUnminedX} from "./RelayPackLib.sol";
import {DeployHeaderRelay} from "../../script/DeployHeaderRelay.s.sol";
import {RelayPinned} from "../../script/RelayPinned.sol";

/// What the packed block record rests on.
///
/// 1. A target is stored as its nBits and decoded on read. That is the stored target exactly when the target is the decoding of
///    its own nBits. Shown here for every way a target reaches storage: the checkpoint's (the constructor refuses any other),
///    a retarget's result, and an inherited one (the parent's, so one of the first two).
/// 2. Work has 128 bits and a height 32, checked: at the limits the relay refuses with `RecordOverflow` and stores nothing. This
///    is the one place the packed relay answers differently from the relay before the change, which had 256 bits for both.
/// 3. A new header takes three new storage slots, where it took seven.
contract RelayPackPropsTest is Test {
    uint32 constant TS0 = 1_790_000_000;
    uint256 constant E = 2016 * 400;
    uint256 constant MAINNET_LIMIT = uint256(0xffff) << 208;
    uint256 constant WIDE_LIMIT = uint256(0x7fffff) << 232;
    uint256 constant EASY = uint256(0x7fffff) << 232;
    bytes32 constant ANCHOR = keccak256("anchor");

    PackedX mainnet; // limit 0x1d00ffff
    PackedX wide; // limit 0x207fffff, the widest the decode allows
    PackedX all; // limit 2^256 - 1: nothing is refused for being above the limit

    function setUp() public {
        vm.warp(uint256(TS0) + 600);
        vm.roll(24_000_000);
        mainnet = _packed(MAINNET_LIMIT, MAINNET_LIMIT, E + 20, 1000);
        wide = _packed(WIDE_LIMIT, WIDE_LIMIT, E + 20, 1000);
        all = _packed(type(uint256).max, WIDE_LIMIT, E + 20, 1000);
    }

    function _window() internal pure returns (bytes32[] memory h, uint32[] memory t) {
        h = new bytes32[](10);
        t = new uint32[](10);
        for (uint256 i; i < 10; ++i) {
            h[i] = keccak256(abi.encode("ancestor", i));
            t[i] = uint32(TS0 - 600 * (i + 1));
        }
    }

    function _packed(uint256 limit, uint256 target, uint256 height, uint256 work) internal returns (PackedX) {
        (bytes32[] memory h, uint32[] memory t) = _window();
        return new PackedX(limit, BitcoinHeaderRelayBase.Checkpoint(height - height % 2016, target, TS0 - 5000, ANCHOR, height, work, TS0), h, t);
    }

    function _unpacked(uint256 limit, uint256 target, uint256 height, uint256 work) internal returns (UnpackedX) {
        (bytes32[] memory h, uint32[] memory t) = _window();
        return new UnpackedX(limit, UnpackedRelayBase.Checkpoint(height - height % 2016, target, TS0 - 5000, ANCHOR, height, work, TS0), h, t);
    }

    function _relay(uint256 k) internal view returns (PackedX) {
        return k % 3 == 0 ? mainnet : k % 3 == 1 ? wide : all;
    }

    // ───────────── 1. the stored nBits give the target back ─────────────

    /// For any number: if the relay's decode accepts its encoding, the decoded target encodes to the same nBits again and
    /// `_targetOf` of those nBits is that target. So `_bitsToTarget(_targetToCompact(x))`, which is how the constructor tests
    /// a checkpoint target and how a retarget ends, only ever yields targets that survive being stored as nBits.
    function testFuzz_aDecodedEncodingSurvivesStorage(uint256 x, uint256 shift, uint256 k) public view {
        x >>= shift % 256;
        PackedX r = _relay(k);
        uint32 bits = r.x_targetToCompact(x);
        try r.x_bitsToTarget(bits) returns (uint256 target) {
            assertEq(r.x_targetToCompact(target), bits, "the decoded target encodes to other nBits");
            assertEq(r.x_targetOf(bits), target, "the stored nBits do not give the target back");
            assertLe(target, x, "the encoding only drops low bits");
        } catch {}
    }

    /// The same from the other side: for any nBits the decode accepts, the target's own encoding gives the target back.
    /// (The nBits themselves need not: 0x04000100 and 0x03010000 are one target, and only the second is ever stored.)
    function testFuzz_anyAcceptedNBits(uint32 bits, uint256 k) public view {
        PackedX r = _relay(k);
        try r.x_bitsToTarget(bits) returns (uint256 target) {
            uint32 canon = r.x_targetToCompact(target);
            assertEq(r.x_targetOf(canon), target, "the stored nBits do not give the target back");
            assertEq(r.x_bitsToTarget(canon), target);
            if (canon == bits) assertEq(r.x_targetOf(bits), target);
        } catch {}
    }

    /// Every exponent with the mantissas at each edge: the sign bit, the carry into the next byte, one byte, two, three.
    function test_everyExponentAtTheMantissaEdges() public view {
        uint24[16] memory m = [uint24(0), 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0x12345, 0x7fffff, 0x800000, 0x800001, 0xff0000, 0xffffff];
        uint256 accepted;
        for (uint256 k; k < 3; ++k) {
            PackedX r = _relay(k);
            for (uint32 exp; exp < 256; ++exp) {
                for (uint256 i; i < m.length; ++i) {
                    uint32 bits = (exp << 24) | m[i];
                    try r.x_bitsToTarget(bits) returns (uint256 target) {
                        uint32 canon = r.x_targetToCompact(target);
                        assertEq(r.x_targetOf(canon), target);
                        assertEq(r.x_bitsToTarget(canon), target);
                        ++accepted;
                    } catch {}
                }
            }
        }
        assertGt(accepted, 500);
        // a block that is not stored has nBits 0, and its target reads 0
        assertEq(mainnet.x_targetOf(0), 0);
        assertEq(mainnet.blockTarget(keccak256("nowhere")), 0);
        assertEq(mainnet.blockTarget(keccak256(abi.encode("ancestor", uint256(0)))), 0, "a checkpoint ancestor has no target");
    }

    /// A retarget's result, from any stored target and any pair of timestamps, survives being stored as nBits.
    function testFuzz_aRetargetResultSurvivesStorage(uint256 x, uint256 shift, uint32 firstTs, uint32 lastTs, uint256 k) public view {
        PackedX r = _relay(k);
        x >>= shift % 256;
        uint256 old;
        try r.x_bitsToTarget(r.x_targetToCompact(x)) returns (uint256 t) {
            old = t;
        } catch {
            return;
        }
        if (k % 2 == 0) lastTs = uint32(bound(lastTs, firstTs, uint256(firstTs) + 70 days > type(uint32).max ? type(uint32).max : uint256(firstTs) + 70 days));
        try r.x_retarget(old, firstTs, lastTs) returns (uint256 next) {
            uint32 bits = r.x_targetToCompact(next);
            assertEq(r.x_targetOf(bits), next, "a retarget result does not survive storage");
            assertEq(r.x_bitsToTarget(bits), next);
            assertLe(next, r.MAX_TARGET());
        } catch {}
    }

    /// The constructor refuses a checkpoint target that is not the decoding of its own nBits, and stores one that is.
    function testFuzz_theCheckpointTargetMustSurviveStorage(uint256 x, uint256 shift) public {
        x = bound(x >> (shift % 256), 1, WIDE_LIMIT);
        uint256 canonical;
        try wide.x_bitsToTarget(wide.x_targetToCompact(x)) returns (uint256 t) {
            canonical = t;
        } catch {}
        (bytes32[] memory h, uint32[] memory t_) = _window();
        BitcoinHeaderRelayBase.Checkpoint memory c = BitcoinHeaderRelayBase.Checkpoint(E, x, TS0 - 5000, ANCHOR, E + 20, 1000, TS0);
        if (canonical != x) {
            vm.expectRevert(BitcoinHeaderRelayBase.InvalidTarget.selector);
            new PackedX(WIDE_LIMIT, c, h, t_);
            c.target = canonical;
        }
        if (canonical == 0) return;
        PackedX r = new PackedX(WIDE_LIMIT, c, h, t_);
        assertEq(r.blockTarget(ANCHOR), canonical, "the checkpoint's target as stored");
    }

    function test_aCheckpointTargetThatDoesNotSurviveIsRefused() public {
        (bytes32[] memory h, uint32[] memory t) = _window();
        uint256[4] memory bad = [
            (uint256(0x021709) << 160) + 1, // a low bit the nBits cannot carry
            uint256(0x80ffff) << 184, // the sign carry drops the low byte
            uint256(0x1234567) << 100,
            MAINNET_LIMIT - 1
        ];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(BitcoinHeaderRelayBase.InvalidTarget.selector);
            new PackedX(MAINNET_LIMIT, BitcoinHeaderRelayBase.Checkpoint(E, bad[i], TS0 - 5000, ANCHOR, E + 20, 1000, TS0), h, t);
        }
    }

    // ───────────── 2. the limits of a record ─────────────

    function _mine(bytes32 parent, uint32 ts) internal pure returns (bytes memory h, bytes32 hash) {
        for (uint32 nonce;; ++nonce) {
            h = abi.encodePacked(Bytes80.le(0x20000000), parent, bytes32("m"), Bytes80.le(ts), Bytes80.le(0x207fffff), Bytes80.le(nonce));
            hash = Bytes80.hash(h);
            if (Bytes80.asNumber(hash) <= EASY) return (h, hash);
        }
    }

    /// Work: a checkpoint may carry up to 2^128 - 1, a block is stored while the sum stays there, and the header that would
    /// pass it is refused whole. The relay before the change took all three.
    function test_workStopsAt128Bits() public {
        uint256 top = type(uint128).max;
        (bytes memory h1, bytes32 hh1) = _mine(ANCHOR, TS0 + 1);
        (bytes memory h2, bytes32 hh2) = _mine(hh1, TS0 + 2);

        // a block at 0x207fffff adds 2: from 2^128 - 3 one fits, the next does not
        PackedX r = _packed(WIDE_LIMIT, WIDE_LIMIT, E + 20, top - 2);
        r.advanceTip(h1);
        assertEq(r.tipWork(), top);
        assertEq(r.blockWork(hh1), top);
        vm.expectRevert(BitcoinHeaderRelayBase.RecordOverflow.selector);
        r.advanceTip(h2);
        assertEq(r.tip(), hh1);
        assertEq(r.blockHeight(hh2), 0, "nothing of the refused header is stored");
        assertEq(r.blockParent(hh2), bytes32(0));
        assertEq(r.blockTimestamp(hh2), 0);
        // a batch that passes the limit at its second header stores neither
        r = _packed(WIDE_LIMIT, WIDE_LIMIT, E + 20, top - 2);
        vm.expectRevert(BitcoinHeaderRelayBase.RecordOverflow.selector);
        r.advanceTip(bytes.concat(h1, h2));
        assertEq(r.tip(), ANCHOR);
        assertEq(r.blockHeight(hh1), 0);

        // the checkpoint itself
        r = _packed(WIDE_LIMIT, WIDE_LIMIT, E + 20, top);
        assertEq(r.blockWork(ANCHOR), top);
        (bytes32[] memory h, uint32[] memory t) = _window();
        vm.expectRevert(BitcoinHeaderRelayBase.RecordOverflow.selector);
        new PackedX(WIDE_LIMIT, BitcoinHeaderRelayBase.Checkpoint(E, WIDE_LIMIT, TS0 - 5000, ANCHOR, E + 20, top + 1, TS0), h, t);

        // the relay before the change: the same inputs go through, with work above 128 bits
        UnpackedX u = _unpacked(WIDE_LIMIT, WIDE_LIMIT, E + 20, top - 2);
        u.advanceTip(bytes.concat(h1, h2));
        assertEq(u.tipWork(), top + 2);
        u = _unpacked(WIDE_LIMIT, WIDE_LIMIT, E + 20, top + 1);
        assertEq(u.blockWork(ANCHOR), top + 1);
    }

    /// Height: the same at 2^32 - 1.
    function test_heightStopsAt32Bits() public {
        uint256 top = type(uint32).max; // 255 blocks into the epoch that starts at 2016 * 2,130,440
        (bytes memory h1, bytes32 hh1) = _mine(ANCHOR, TS0 + 1);
        (bytes memory h2, bytes32 hh2) = _mine(hh1, TS0 + 2);

        PackedX r = _packed(WIDE_LIMIT, WIDE_LIMIT, top - 1, 1000);
        r.advanceTip(h1);
        assertEq(r.tipHeight(), top);
        assertEq(r.blockHeight(hh1), top);
        assertEq(r.ancestorAt(hh1, top - 1), ANCHOR);
        assertEq(r.canonicalSince(hh1), block.number);
        vm.expectRevert(BitcoinHeaderRelayBase.RecordOverflow.selector);
        r.advanceTip(h2);
        assertEq(r.tip(), hh1);
        assertEq(r.blockHeight(hh2), 0);

        r = _packed(WIDE_LIMIT, WIDE_LIMIT, top, 1000);
        assertEq(r.blockHeight(ANCHOR), top);
        (bytes32[] memory h, uint32[] memory t) = _window();
        vm.expectRevert(BitcoinHeaderRelayBase.RecordOverflow.selector);
        new PackedX(WIDE_LIMIT, BitcoinHeaderRelayBase.Checkpoint(top + 1 - 256, WIDE_LIMIT, TS0 - 5000, ANCHOR, top + 1, 1000, TS0), h, t);

        UnpackedX u = _unpacked(WIDE_LIMIT, WIDE_LIMIT, top - 1, 1000);
        u.advanceTip(bytes.concat(h1, h2));
        assertEq(u.tipHeight(), top + 1);
        u = _unpacked(WIDE_LIMIT, WIDE_LIMIT, top + 1, 1000);
        assertEq(u.blockHeight(ANCHOR), top + 1);
    }

    /// How far Bitcoin is from the work limit, from the pinned checkpoint: its chain work at block 981,000 and the work of one
    /// block at that block's target.
    function test_howFarBitcoinIsFromTheWorkLimit() public view {
        uint256 chain = RelayPinned.WORK;
        uint256 perBlock = mainnet.x_work(RelayPinned.TARGET);
        uint256 blocks = (uint256(type(uint128).max) - chain) / perBlock;
        console2.log("chain work at block 981,000", chain);
        console2.log("work of one block at that target", perBlock);
        console2.log("blocks at that difficulty until 2^128", blocks);
        console2.log("years of such blocks at ten minutes each", blocks / (6 * 24 * 365));
        console2.log("years if every block were 1,000,000 times harder", blocks / 1_000_000 / (6 * 24 * 365));
        assertLt(chain, uint256(1) << 97);
        assertGt(chain, uint256(1) << 96);
        assertLt(perBlock, uint256(1) << 79);
        assertGt(blocks, uint256(1) << 49, "more than 2^49 blocks away");
        assertGt(blocks / 1_000_000 / (6 * 24 * 365), 10_000, "ten thousand years even a million times harder");
        // heights: 2^32 blocks at ten minutes
        assertGt((uint256(1) << 32) / (6 * 24 * 365), 81_000);
    }

    // ───────────── 3. slots ─────────────

    /// What one call wrote: slots that were zero before it and are not after, distinct slots written, and storage writes.
    struct Wrote {
        uint256 created;
        uint256 slots;
        uint256 sstores;
    }

    function _wrote(address relay, bytes memory batch) internal returns (Wrote memory w) {
        vm.startStateDiffRecording();
        IRelay(relay).advanceTip(batch);
        Vm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        bytes32[] memory slots = new bytes32[](4096);
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].account != relay) continue;
            for (uint256 j; j < acc[i].storageAccesses.length; ++j) {
                Vm.StorageAccess memory s = acc[i].storageAccesses[j];
                if (!s.isWrite) continue;
                ++w.sstores;
                bool seen;
                for (uint256 k; k < w.slots; ++k) {
                    if (slots[k] == s.slot) seen = true;
                }
                if (seen) continue;
                slots[w.slots++] = s.slot;
                // the first write to a slot in the call: its previous value is the value before the call
                if (s.previousValue == bytes32(0) && vm.load(relay, s.slot) != bytes32(0)) ++w.created;
            }
        }
    }

    /// The storage one more header costs, measured as the difference between a batch of 6 and a batch of 1 on the tip.
    function test_aHeaderTakesThreeNewSlots() public {
        bytes memory six;
        bytes32 p = ANCHOR;
        for (uint256 i; i < 6; ++i) {
            (bytes memory h, bytes32 hh) = _mine(p, TS0 + 1 + uint32(i));
            six = bytes.concat(six, h);
            p = hh;
        }
        bytes memory one = Bytes80.slice(six, 0, 1);

        Wrote memory p1 = _wrote(address(_packed(WIDE_LIMIT, WIDE_LIMIT, E + 20, 1000)), one);
        Wrote memory p6 = _wrote(address(_packed(WIDE_LIMIT, WIDE_LIMIT, E + 20, 1000)), six);
        console2.log("packed: new slots a header", (p6.created - p1.created) / 5, "slots written a header", (p6.slots - p1.slots) / 5);
        console2.log("packed: storage writes a header", (p6.sstores - p1.sstores) / 5);
        assertEq(p6.created - p1.created, 5 * 3, "three new slots a header");
        assertEq(p6.slots - p1.slots, 5 * 3, "and no other slot written");

        Wrote memory u1 = _wrote(address(_unpacked(WIDE_LIMIT, WIDE_LIMIT, E + 20, 1000)), one);
        Wrote memory u6 = _wrote(address(_unpacked(WIDE_LIMIT, WIDE_LIMIT, E + 20, 1000)), six);
        console2.log("before: new slots a header", (u6.created - u1.created) / 5, "slots written a header", (u6.slots - u1.slots) / 5);
        console2.log("before: storage writes a header", (u6.sstores - u1.sstores) / 5);
        assertEq(u6.created - u1.created, 5 * 7, "seven before");
        // what a call writes besides its headers is the same: the tip, its height and work, the tip-change record, the fed time
        assertEq(p1.created - 3, u1.created - 7);
        assertEq(p1.slots - 3, u1.slots - 7);
    }
}

/// Gas of `advanceTip` on the real chain, the relay before the change against the packed one: both as deployed, at the pinned
/// checkpoint, the same real headers from 981,001. A figure is one transaction: the call against cold storage plus the
/// intrinsic cost of its calldata, under today's rules.
contract RelayPackGasTest is Test {
    using Bytes80 for bytes;

    uint256 constant TX_GAS_CAP = 16_777_216;
    bytes headers;
    bytes args;
    uint256 tNow;

    function setUp() public {
        DeployHeaderRelay script = new DeployHeaderRelay();
        bytes memory epoch = vm.parseBytes(vm.readFile("./test/fixtures/relay-epoch-headers-981000.hex"));
        headers = vm.parseBytes(vm.readFile("./test/fixtures/relay-headers-981001-981811.hex"));
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory h, uint32[] memory t) = script.checkpointFrom(epoch, 981_000, RelayPinned.WORK);
        args = abi.encode(script.MAINNET_MAX_TARGET(), c, h, t);
        tNow = uint256(headers.at(headers.length / 80 - 1).le32(68)) + 600;
    }

    function _new(bool packed) internal returns (address at) {
        bytes memory init = bytes.concat(packed ? type(BitcoinHeaderRelay).creationCode : type(UnpackedRelay).creationCode, args);
        assembly ("memory-safe") {
            at := create(0, add(init, 32), mload(init))
        }
        require(at != address(0));
    }

    /// One transaction of `count` headers starting at header `from`, on a relay that already holds the ones before.
    function _gas(bool packed, uint256 from, uint256 count) internal returns (uint256 g) {
        vm.warp(tNow);
        vm.roll(24_000_000);
        address r = _new(packed);
        bytes memory all = headers;
        if (from != 0) IRelay(r).advanceTip(all.slice(0, from));
        bytes memory data = all.slice(from, count);
        uint256 intrinsic = Bytes80.intrinsic(abi.encodeCall(IRelay.advanceTip, (data)));
        vm.roll(block.number + 1);
        vm.cool(r);
        g = gasleft();
        IRelay(r).advanceTip(data);
        g = g - gasleft();
        g += intrinsic;
    }

    function _most(bool packed) internal returns (uint256 lo) {
        lo = 60;
        uint256 hi = 200;
        while (lo + 1 < hi) {
            uint256 mid = (lo + hi) / 2;
            if (_gas(packed, 0, mid) <= TX_GAS_CAP) lo = mid;
            else hi = mid;
        }
    }

    function test_gasTable() public {
        uint8[6] memory sizes = [1, 12, 20, 40, 80, 144];
        uint256[6] memory before;
        uint256[6] memory packed;
        console2.log("headers in the transaction | gas before | gas packed | a header before | a header packed");
        for (uint256 i; i < sizes.length; ++i) {
            before[i] = _gas(false, 0, sizes[i]);
            packed[i] = _gas(true, 0, sizes[i]);
            console2.log(
                string.concat(
                    vm.toString(sizes[i]), " | ", vm.toString(before[i]), " | ", vm.toString(packed[i]), " | ",
                    vm.toString(before[i] / sizes[i]), " | ", vm.toString(packed[i] / sizes[i])
                )
            );
            assertLt(packed[i], before[i]);
        }
        console2.log("each further header (from 40 to 80): before", (before[4] - before[3]) / 40, "packed", (packed[4] - packed[3]) / 40);
    }

    /// A lone header on a relay that is already following the chain: the steady state, one block a transaction.
    function test_gasOfOneHeaderOnAFollowingRelay() public {
        uint256 a1 = _gas(false, 300, 1);
        uint256 b1 = _gas(true, 300, 1);
        console2.log("one header on a relay 300 blocks in: before", a1, "packed", b1);
        console2.log("a day of 144 blocks, one a transaction: before", 144 * a1, "packed", 144 * b1);
        assertLt(b1, a1);
    }

    /// The block that retargets (981,792 is header 791), alone.
    function test_gasOfTheRetargetBlock() public {
        uint256 a = _gas(false, 791, 1);
        uint256 b = _gas(true, 791, 1);
        console2.log("the retarget block alone: before", a, "packed", b);
        assertLt(b, a);
    }

    function test_mostHeadersUnderTheCapBefore() public {
        console2.log("most headers in one transaction under 16,777,216 gas, before", _most(false));
    }

    function test_mostHeadersUnderTheCapPacked() public {
        console2.log("most headers in one transaction under 16,777,216 gas, packed", _most(true));
    }
}
