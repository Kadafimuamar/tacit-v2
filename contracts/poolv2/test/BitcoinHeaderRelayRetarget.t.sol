// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../src/BitcoinHeaderRelay.sol";

/// `BitcoinHeaderRelayBase` with the nBits decode, the nBits encode and the retarget reachable, and the proof-of-work hash
/// comparison switched off so a test can submit headers it did not mine.
contract RetargetRelay is BitcoinHeaderRelayBase {
    constructor(uint256 maxTarget_, Checkpoint memory c, bytes32[] memory h, uint32[] memory t)
        BitcoinHeaderRelayBase(maxTarget_, c, h, t)
    {}

    function bitsToTarget(uint32 bits) external view returns (uint256) {
        return _bitsToTarget(bits);
    }

    function targetToCompact(uint256 target) external pure returns (uint32) {
        return _targetToCompact(target);
    }

    function retargetTarget(uint256 oldTarget, uint256 firstTs, uint256 lastTs) external view returns (uint256) {
        return _retargetTarget(oldTarget, firstTs, lastTs);
    }

    function _verifyPow(bytes32, uint256) internal view override {}
}

/// The relay's compact-target arithmetic against Bitcoin Core. Each expected value in the rows below is Core's result for the
/// same input: `arith_uint256::SetCompact` and `GetCompact` (src/arith_uint256.cpp), `CalculateNextWorkRequired` and the target
/// checks of `CheckProofOfWork` (src/pow.cpp), with the cases of src/test/pow_tests.cpp and src/test/arith_uint256_tests.cpp.
/// `test/runs/relay_retarget_vectors.py` recomputes every row and the real mainnet headers from Core's rules without reading
/// the relay; run `python3 -I test/runs/relay_retarget_vectors.py` after changing a row.
contract BitcoinHeaderRelayRetargetTest is Test {
    /// The largest target the nBits 0x1d00ffff holds, the limit of a relay deployed for mainnet.
    uint256 constant MAINNET_LIMIT = 0x00000000FFFF0000000000000000000000000000000000000000000000000000;
    /// The limit with nBits 0x207fffff, the widest a relay accepts.
    uint256 constant WIDE_LIMIT = uint256(0x7fffff) << 232;
    uint256 constant TIMESPAN = 14 days;

    uint256 constant EPOCH_START = 2016 * 400;
    uint256 constant H0 = EPOCH_START + 10;
    uint32 constant TS0 = 1_790_000_000;
    bytes32 constant ANCHOR = keccak256("anchor");

    RetargetRelay mainnetRelay;
    RetargetRelay wideRelay;

    function setUp() public {
        vm.warp(TS0 + 20_000_000);
        mainnetRelay = _deploy(MAINNET_LIMIT, uint256(0xffff) << 208);
        wideRelay = _deploy(WIDE_LIMIT, WIDE_LIMIT);
    }

    function _deploy(uint256 limit, uint256 target) internal returns (RetargetRelay) {
        bytes32[] memory h = new bytes32[](10);
        uint32[] memory t = new uint32[](10);
        for (uint256 i; i < 10; ++i) {
            h[i] = keccak256(abi.encode("ancestor", i));
            t[i] = uint32(TS0 - 600 * (i + 1));
        }
        return new RetargetRelay(limit, BitcoinHeaderRelayBase.Checkpoint(EPOCH_START, target, TS0, ANCHOR, H0, 1000, TS0), h, t);
    }

    function _relayFor(uint256 limit) internal view returns (RetargetRelay) {
        return limit == MAINNET_LIMIT ? mainnetRelay : wideRelay;
    }

    // ──────────────────── row helpers ────────────────────

    /// An epoch whose last nBits are `oldBits` (target `oldTarget`) and whose first and last blocks have times `firstTs` and
    /// `lastTs` retargets to `newBits` (target `newTarget`).
    function _retarget(uint32 oldBits, uint256 oldTarget, uint256 firstTs, uint256 lastTs, uint32 newBits, uint256 newTarget) internal view {
        assertEq(mainnetRelay.bitsToTarget(oldBits), oldTarget, "old nBits decode");
        uint256 got = mainnetRelay.retargetTarget(oldTarget, firstTs, lastTs);
        assertEq(got, newTarget, "retargeted target");
        assertEq(mainnetRelay.targetToCompact(got), newBits, "retargeted nBits");
    }

    function _encode(uint256 target, uint32 bits) internal view {
        assertEq(mainnetRelay.targetToCompact(target), bits, "GetCompact");
    }

    function _decode(uint256 limit, uint32 bits, uint256 target) internal view {
        assertEq(_relayFor(limit).bitsToTarget(bits), target, "SetCompact");
    }

    function _refuse(uint256 limit, uint32 bits, bytes4 err) internal {
        RetargetRelay r = _relayFor(limit);
        vm.expectRevert(err);
        r.bitsToTarget(bits);
    }

    /// `aliasBits` and `canonicalBits` name one target; the relay encodes it as `canonicalBits`, so a header on a chain at that
    /// target is stored with `canonicalBits` and refused with `aliasBits`.
    function _alias(uint32 aliasBits, uint32 canonicalBits, uint256 target, bool workFits) internal {
        assertEq(wideRelay.bitsToTarget(aliasBits), target, "the alias decodes to the target");
        assertEq(wideRelay.bitsToTarget(canonicalBits), target, "the canonical nBits decode to the target");
        assertEq(wideRelay.targetToCompact(target), canonicalBits, "the relay encodes the target as the canonical nBits");
        RetargetRelay chain = _deploy(WIDE_LIMIT, target);
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidPoW.selector);
        chain.advanceTip(_header(ANCHOR, aliasBits));
        if (!workFits) vm.expectRevert(BitcoinHeaderRelayBase.RecordOverflow.selector);
        chain.advanceTip(_header(ANCHOR, canonicalBits));
        assertEq(chain.tipHeight(), workFits ? H0 + 1 : H0, "the canonical nBits are stored when their work fits a record");
    }

    function _le32(uint32 v) internal pure returns (bytes4) {
        return bytes4(uint32((v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24)));
    }

    function _header(bytes32 prev, uint32 bits) internal pure returns (bytes memory) {
        return abi.encodePacked(_le32(2), prev, keccak256("merkle"), _le32(TS0 + 600), _le32(bits), _le32(0));
    }

    // ──────────────────── retarget ────────────────────

    /// The four CalculateNextWorkRequired cases of Core's pow_tests.cpp on mainnet.
    function test_coreRetargetCases() public view {
        _retarget(0x1d00ffff, uint256(0xffff00) << 200, 1_261_130_161, 1_262_152_739, 0x1d00d86a, uint256(0xd86a00) << 200); // pow_tests get_next_work
        _retarget(0x1d00ffff, uint256(0xffff00) << 200, 1_231_006_505, 1_233_061_996, 0x1d00ffff, uint256(0xffff00) << 200); // pow_tests get_next_work_pow_limit
        _retarget(0x1c05a3f4, uint256(0x5a3f4) << 200, 1_279_008_237, 1_279_297_671, 0x1c0168fd, uint256(0x168fd) << 200); // pow_tests get_next_work_lower_limit_actual
        _retarget(0x1c387f6f, uint256(0x387f6f) << 200, 1_263_163_443, 1_269_211_443, 0x1d00e1fd, uint256(0xe1fd00) << 200); // pow_tests get_next_work_upper_limit_actual
    }

    /// The edges of the timespan clamp, the zero and negative spans, and a result that needs the sign-bit shift.
    function test_retargetTimespanLimits() public view {
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_301_209_600, 0x1b0404cb, uint256(0x404cb) << 192); // a timespan of exactly TARGET_TIMESPAN keeps the target
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_300_302_399, 0x1b010132, uint256(0x10132) << 192); // one second under the lower limit is raised to it
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_300_302_400, 0x1b010132, uint256(0x10132) << 192); // exactly the lower limit
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_300_302_401, 0x1b010132, uint256(0x10132) << 192); // one second over the lower limit
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_304_838_399, 0x1b10132b, uint256(0x10132b) << 192); // one second under the upper limit
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_304_838_400, 0x1b10132c, uint256(0x10132c) << 192); // exactly the upper limit
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_304_838_401, 0x1b10132c, uint256(0x10132c) << 192); // one second over the upper limit is cut to it
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_005_000, 1_300_000_000, 0x1b010132, uint256(0x10132) << 192); // a last block earlier than the first is a timespan of a quarter
        _retarget(0x1b0404cb, uint256(0x404cb) << 192, 1_300_000_000, 1_300_000_000, 0x1b010132, uint256(0x10132) << 192); // a timespan of zero is raised to a quarter
        _retarget(0x1c70ffff, uint256(0x70ffff) << 200, 1_300_000_000, 1_301_371_465, 0x1d00801f, uint256(0x801f00) << 200); // a result whose top mantissa bit is set is shifted right a byte
    }

    // ──────────────────── compact encode and decode ────────────────────

    /// The GetCompact cases of Core's arith_uint256_tests.cpp.
    function test_encodeMatchesCore() public view {
        _encode(0, 0x00000000);
        _encode(0x12, 0x01120000);
        _encode(0x80, 0x02008000);
        _encode(0x1234, 0x02123400);
        _encode(0x123456, 0x03123456);
        _encode(uint256(0x123456) << 8, 0x04123456);
        _encode(uint256(0x923400) << 8, 0x05009234);
        _encode(uint256(0x123456) << 232, 0x20123456);
    }

    /// Targets Core's SetCompact reads and CheckProofOfWork accepts under the same limit.
    function test_decodeMatchesCore() public view {
        _decode(MAINNET_LIMIT, 0x1d00ffff, uint256(0xffff00) << 200);
        _decode(MAINNET_LIMIT, 0x1c05a3f4, uint256(0x5a3f4) << 200);
        _decode(MAINNET_LIMIT, 0x1c0168fd, uint256(0x168fd) << 200);
        _decode(MAINNET_LIMIT, 0x1b0404cb, uint256(0x404cb) << 192);
        _decode(MAINNET_LIMIT, 0x17020f79, uint256(0x20f79) << 160);
        _decode(MAINNET_LIMIT, 0x1702068f, uint256(0x2068f) << 160);
        _decode(MAINNET_LIMIT, 0x01123456, 0x12);
        _decode(MAINNET_LIMIT, 0x03123456, 0x123456);
        _decode(MAINNET_LIMIT, 0x04123456, uint256(0x123456) << 8);
        _decode(MAINNET_LIMIT, 0x05009234, uint256(0x923400) << 8);
        _decode(WIDE_LIMIT, 0x207fffff, uint256(0x7fffff) << 232);
        _decode(WIDE_LIMIT, 0x20123456, uint256(0x123456) << 232);
        _decode(WIDE_LIMIT, 0x1f00ffff, uint256(0xffff00) << 216);
        _decode(WIDE_LIMIT, 0x1d00ffff, uint256(0xffff00) << 200);
    }

    /// nBits Core refuses (a negative or zero target, or one above the limit), and the exponents above 32 the relay refuses
    /// as `InvalidPoW`.
    function test_decodeRefusals() public {
        _refuse(MAINNET_LIMIT, 0x01fedcba, BitcoinHeaderRelayBase.InvalidTarget.selector); // sign bit set
        _refuse(MAINNET_LIMIT, 0x04923456, BitcoinHeaderRelayBase.InvalidTarget.selector); // sign bit set
        _refuse(MAINNET_LIMIT, 0x1d80ffff, BitcoinHeaderRelayBase.InvalidTarget.selector); // sign bit set
        _refuse(MAINNET_LIMIT, 0x00923456, BitcoinHeaderRelayBase.InvalidTarget.selector); // sign bit set
        _refuse(MAINNET_LIMIT, 0x00000000, BitcoinHeaderRelayBase.InvalidTarget.selector); // zero mantissa
        _refuse(MAINNET_LIMIT, 0x1d000000, BitcoinHeaderRelayBase.InvalidTarget.selector); // zero mantissa
        _refuse(MAINNET_LIMIT, 0x00123456, BitcoinHeaderRelayBase.InvalidTarget.selector); // an exponent of 0 shifts the mantissa out
        _refuse(MAINNET_LIMIT, 0x01003456, BitcoinHeaderRelayBase.InvalidTarget.selector); // an exponent of 1 shifts the mantissa out
        _refuse(MAINNET_LIMIT, 0x02000056, BitcoinHeaderRelayBase.InvalidTarget.selector); // an exponent of 2 shifts the mantissa out
        _refuse(MAINNET_LIMIT, 0x03000000, BitcoinHeaderRelayBase.InvalidTarget.selector); // zero mantissa
        _refuse(MAINNET_LIMIT, 0x1d010000, BitcoinHeaderRelayBase.InvalidTarget.selector); // one above the limit
        _refuse(MAINNET_LIMIT, 0x1e00ffff, BitcoinHeaderRelayBase.InvalidTarget.selector); // above the limit
        _refuse(MAINNET_LIMIT, 0x2100ffff, BitcoinHeaderRelayBase.InvalidPoW.selector); // an exponent of 33
        _refuse(MAINNET_LIMIT, 0xff123456, BitcoinHeaderRelayBase.InvalidPoW.selector); // an exponent of 255
        _refuse(MAINNET_LIMIT, 0x21000001, BitcoinHeaderRelayBase.InvalidPoW.selector); // an exponent of 33
        _refuse(WIDE_LIMIT, 0x20800001, BitcoinHeaderRelayBase.InvalidTarget.selector); // sign bit set
        _refuse(WIDE_LIMIT, 0x2100ffff, BitcoinHeaderRelayBase.InvalidPoW.selector); // an exponent of 33
        _refuse(WIDE_LIMIT, 0x21000000, BitcoinHeaderRelayBase.InvalidTarget.selector); // zero mantissa
    }

    /// Different nBits for one target: only the encoding the relay itself produces is a valid header.
    function test_aliasNBitsAreRefused() public {
        _alias(0x1e0000ff, 0x1d00ff00, uint256(0xff0000) << 200, true);
        // one block at a target of 0x10000 carries about 2^240 work, more than a block record holds (2^128): the alias is
        // refused as an alias all the same, and the canonical header for its work
        _alias(0x04000100, 0x03010000, 0x10000, false);
        _alias(0x20000001, 0x1e010000, uint256(0x10000) << 216, true);
        _alias(0x1f000001, 0x1d010000, uint256(0x10000) << 208, true);
    }

    /// Encoding cuts a target to the precision of nBits, and encoding that cut target again changes nothing.
    function testFuzz_encodeDecodeRoundTrip(uint256 x) public view {
        x = bound(x, 1, WIDE_LIMIT);
        uint32 b = wideRelay.targetToCompact(x);
        uint256 t = wideRelay.bitsToTarget(b);
        assertLe(t, x, "the decoded target is not above the target");
        assertEq(wideRelay.targetToCompact(t), b, "the cut target encodes to the same nBits");
    }

    // ──────────────────── real mainnet epoch 471 to 472 ────────────────────

    // Heights 951548 to 951555 of Bitcoin mainnet: the last four blocks of epoch 471 (nBits 0x17020f79) and the first four of
    // epoch 472 (nBits 0x1702068f). The retarget is at height 951552, from the epoch's first block (height 949536, time
    // REAL_EPOCH_START_TIME) and its last (height 951551, time REAL_EPOCH_END_TIME).
    uint256 constant OLD_TARGET = uint256(0x20f79) << 160;
    uint256 constant NEW_TARGET = uint256(0x2068f) << 160;
    uint256 constant REAL_EPOCH_START_TIME = 1_778_860_884;
    uint256 constant REAL_EPOCH_END_TIME = 1_780_050_044;
    bytes32 constant REAL_ANCHOR = 0x4db1673e13cbfceadf0e779c8836a0b6ca2a1c5ee0e600000000000000000000;
    uint256 constant REAL_CHECKPOINT_TIME = 1_780_047_761;
    uint256 constant REAL_NOW = 1_780_051_296;

    function _realHeaders() internal pure returns (bytes[8] memory out) {
        out[0] = hex"00403b224db1673e13cbfceadf0e779c8836a0b6ca2a1c5ee0e6000000000000000000006d02ba1190a57e3ac7550b53266b32ad53917b8339168ab16497c388e2989be2e961196a790f02173b04fafa";
        out[1] = hex"00e00020443827f43d0cb8db69ded9b5df758d128a8e1f908b1401000000000000000000cf67b5629994bc3bff35b2231de572ba1345c845dbecc3440a9603be354e25508f62196a790f0217c8f008de";
        out[2] = hex"0020cf2cc087b7a6c63b4efe3704246570571f1602ec6a54f4df010000000000000000006ca5a966665036584d71601f49779195dc0e0d39f8e6f80fd51dad19cc507f8ade66196a790f021791ae1370";
        out[3] = hex"0060012023af18bbc7d27a88edd1608079125d238ff939a98aef01000000000000000000327873f5c6eb22fc90fa130ff01dee2314b9df925ae3e78c6c754fc176a6165d7c68196a790f021798d22209";
        out[4] = hex"046021200d794080a57a498c0d80e681de3e443488359077dd9501000000000000000000d52087be6c9a811306bd2da144e60e868ec93fb7803748fa7f62a701458987989a6a196a8f0602176f9614b2";
        out[5] = hex"00a0032064bb14bdb8129ee34bb19f6086828c14862f92f172b401000000000000000000b25feda6b4d2a9548cd74778943ee735f2fa84cecbb2f38eebe5ff6ac26ba887f66a196a8f060217cc679697";
        out[6] = hex"00000920b4255a86dff807d13901e9d70bf0136683fc7e3b92b70100000000000000000030b723af5ab379ca6c5f3a19181e5c3203e87c3c94dd8bbb1c2ebffa11158988336d196a8f060217729ca88a";
        out[7] = hex"00e05d2408e06f8bac0bcd5639824d01fc0959e951ee77e3c7e20100000000000000000024e78d80f297b199de35a0603c4ecb6d1454254fc97aadd26070f408b12df61f606d196a8f06021717be074d";
    }

    function _concat(bytes[8] memory hs, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        for (uint256 i = from; i < to; ++i) {
            out = bytes.concat(out, hs[i]);
        }
    }

    function _dsha(bytes memory h) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(h)));
    }

    function _time(bytes memory h) internal pure returns (uint256) {
        return uint256(uint8(h[68])) | uint256(uint8(h[69])) << 8 | uint256(uint8(h[70])) << 16 | uint256(uint8(h[71])) << 24;
    }

    function _setBits(bytes memory h, uint32 bits) internal pure {
        for (uint256 i; i < 4; ++i) {
            h[72 + i] = bytes1(uint8(bits >> (8 * i)));
        }
    }

    /// A relay at the block before the first real header, with the epoch start time given.
    function _realRelay(uint256 epochStartTime) internal returns (BitcoinHeaderRelay) {
        bytes32[] memory h = new bytes32[](10);
        uint32[] memory t = new uint32[](10);
        for (uint256 i; i < 10; ++i) {
            h[i] = keccak256(abi.encode("ancestor", i));
            t[i] = uint32(REAL_CHECKPOINT_TIME - 600 * (i + 1));
        }
        return new BitcoinHeaderRelay(
            MAINNET_LIMIT,
            BitcoinHeaderRelayBase.Checkpoint(949_536, OLD_TARGET, epochStartTime, REAL_ANCHOR, 951_547, 1, uint32(REAL_CHECKPOINT_TIME)),
            h,
            t
        );
    }

    /// The relay stores the real blocks across the boundary with the target the network computed.
    function test_realBoundaryTakesTheNetworksRetarget() public {
        BitcoinHeaderRelay r = _realRelay(REAL_EPOCH_START_TIME);
        bytes[8] memory hs = _realHeaders();
        vm.warp(REAL_NOW);
        r.advanceTip(_concat(hs, 0, 8));
        assertEq(r.tipHeight(), 951_555);
        assertEq(_time(hs[3]), REAL_EPOCH_END_TIME, "the last block of epoch 471");
        assertEq(r.blockTarget(_dsha(hs[3])), OLD_TARGET, "height 951551 is at the old target");
        assertEq(r.blockTarget(_dsha(hs[4])), NEW_TARGET, "height 951552 is at the retargeted value");
        assertEq(r.blockTarget(_dsha(hs[7])), NEW_TARGET, "height 951555 keeps it");
        assertEq(r.epochStartTs(_dsha(hs[3])), REAL_EPOCH_START_TIME, "epoch 471 starts at its first block");
        assertEq(r.epochStartTs(_dsha(hs[4])), _time(hs[4]), "epoch 472 starts at its first block");
        assertEq(r.epochStartTs(_dsha(hs[7])), _time(hs[4]), "and its blocks inherit that time");
    }

    /// The first block of the new epoch with the old nBits is refused.
    function test_realBoundaryRefusesTheOldNBits() public {
        BitcoinHeaderRelay r = _realRelay(REAL_EPOCH_START_TIME);
        bytes[8] memory hs = _realHeaders();
        vm.warp(REAL_NOW);
        r.advanceTip(_concat(hs, 0, 4));
        assertEq(r.tipHeight(), 951_551);
        _setBits(hs[4], 0x17020f79);
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidPoW.selector);
        r.advanceTip(hs[4]);
    }

    /// The retarget reads the epoch's start time: with another one the same real header carries the wrong nBits.
    function test_realBoundaryReadsTheEpochStartTime() public {
        BitcoinHeaderRelay r = _realRelay(REAL_EPOCH_START_TIME - 7 days);
        bytes[8] memory hs = _realHeaders();
        vm.warp(REAL_NOW);
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidPoW.selector);
        r.advanceTip(_concat(hs, 0, 8));
    }
}
