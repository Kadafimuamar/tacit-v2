// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, console2} from "forge-std/Test.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../src/BitcoinHeaderRelay.sol";
import {DeployHeaderRelay} from "../script/DeployHeaderRelay.s.sol";
import {RelayPinned} from "../script/RelayPinned.sol";

/// The header relay's pinned mainnet checkpoint (`RelayPinned`: Bitcoin block 981,000, in epoch 486) against the real chain
/// above it. The relay cannot check the checkpoint's height or the time its epoch started: the first place either one shows
/// is the first retarget above the checkpoint, block 981,792, where the relay computes the new target from the pinned epoch
/// start and the height it counted. A pin that is wrong in either makes the relay refuse that block and, with it, the honest
/// chain for good.
///
/// `test/fixtures/relay-headers-981001-981811.hex` holds the real mainnet headers 981,001..981,811: 0x, then 811 headers of
/// 80 bytes, oldest first, which is the argument of `advanceTip`. They were rebuilt on 2026-12-27 from the block fields
/// blockstream.info serves (`/api/blocks/<height>`), each header held to the block id the source gave; mempool.space
/// (`/api/v1/blocks/<height>`) gave the same headers byte for byte, block 981,000 included, and a third explorer the same
/// hash for 981,000, 981,792 and 981,811. The file was written by the `headers` command of `tools/bridge-operator`, which
/// checks that the headers link and that each meets the proof of work of its own nBits.
contract ScriptRelayRealRetargetTest is Test {
    string constant CHECKPOINT_HEADERS = "./test/fixtures/relay-epoch-headers-981000.hex";
    string constant HEADERS = "./test/fixtures/relay-headers-981001-981811.hex";
    uint256 constant FIRST = 981_001;
    uint256 constant LAST = 981_811;
    /// The first block of epoch 487: the first retarget above the checkpoint.
    uint256 constant RETARGET = 981_792;
    /// Blocks 981,792 and 981,811, hashes in internal byte order as the relay holds them. Explorers print them reversed:
    /// 00000000000000000001ccca3c473aaeff098227ccc95e14941237cd37284894 and
    /// 00000000000000000001b7ecc0e56c55ace898fa8a1239e51430d401dee4ca06.
    bytes32 constant RETARGET_HASH = 0x94482837cd371294145ec9cc278209ffae3a473ccacc01000000000000000000;
    bytes32 constant LAST_HASH = 0x06cae4de01d43014e539128afa98e8ac556ce5c0ecb701000000000000000000;
    uint256 constant RETARGET_TIMESTAMP = 1798348127;
    uint256 constant LAST_TIMESTAMP = 1798358366;
    /// The target of nBits 0x170238da, which block 981,792 carries (the checkpoint's epoch ran at 0x17021709).
    uint256 constant NEW_TARGET = 0x0238da << 160;
    /// EIP-7825: the most gas one transaction may use.
    uint256 constant TX_GAS_CAP = 16_777_216;
    /// Headers a call in these tests: a run that fits one transaction under that cap (`test_gasOfAdvanceTipOnTheRealChain`).
    uint256 constant PER_CALL = 80;

    DeployHeaderRelay script;

    function setUp() public {
        script = new DeployHeaderRelay();
        // the relay is deployed and fed after the last of these blocks was mined
        vm.warp(LAST_TIMESTAMP + 600);
    }

    function _headers() internal view returns (bytes memory all) {
        all = vm.parseBytes(vm.readFile(HEADERS));
        require(all.length == (LAST - FIRST + 1) * 80, "the fixture holds headers 981,001..981,811");
    }

    /// The checkpoint as DeployHeaderRelay builds it: from the committed headers of epoch 486 up to block 981,000.
    function _checkpoint()
        internal
        view
        returns (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times)
    {
        return script.checkpointFrom(vm.parseBytes(vm.readFile(CHECKPOINT_HEADERS)), RelayPinned.HEIGHT, RelayPinned.WORK);
    }

    /// The relay as DeployHeaderRelay lands it: the script's checkpoint in the script's init code, held to the mainnet pin
    /// (code hash, checkpoint and the ten blocks below it).
    function _pinnedRelay() internal returns (BitcoinHeaderRelay r) {
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times) = _checkpoint();
        bytes memory init = script.initCode(c, hashes, times);
        assembly ("memory-safe") {
            r := create(0, add(init, 0x20), mload(init))
        }
        assertTrue(address(r) != address(0), "the relay deploys");
        RelayPinned.check(address(r));
        assertEq(r.tipHeight(), RelayPinned.HEIGHT);
    }

    /// The fixture's headers of heights `from`..`to` as one `advanceTip` argument.
    function _run(bytes memory all, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        uint256 len = (to - from + 1) * 80;
        uint256 at = (from - FIRST) * 80;
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(all, 0x20), at), len)
        }
    }

    /// Feeds heights `from`..`to`, `per` headers a call.
    function _feed(BitcoinHeaderRelay r, bytes memory all, uint256 from, uint256 to, uint256 per) internal {
        for (uint256 h = from; h <= to; h += per) {
            r.advanceTip(_run(all, h, h + per - 1 > to ? to : h + per - 1));
        }
    }

    /// The work of one block at `target`, as Bitcoin counts it.
    function _work(uint256 target) internal pure returns (uint256) {
        return (~target / (target + 1)) + 1;
    }

    /// The relay built from the pinned checkpoint takes every real header from 981,001 to 981,811, the retarget at 981,792
    /// included, and ends with block 981,811 as its tip.
    function test_thePinnedRelayTakesTheRealChainThroughItsFirstRetarget() public {
        bytes memory all = _headers();
        BitcoinHeaderRelay r = _pinnedRelay();
        _feed(r, all, FIRST, LAST, PER_CALL);

        assertEq(r.tipHeight(), LAST);
        assertEq(r.tip(), LAST_HASH);
        assertEq(r.blockHeight(LAST_HASH), LAST);
        assertEq(uint256(r.blockTimestamp(LAST_HASH)), LAST_TIMESTAMP);
        assertEq(r.ancestorAt(LAST_HASH, RelayPinned.HEIGHT), RelayPinned.HASH);
        assertEq(r.ancestorAt(LAST_HASH, RETARGET), RETARGET_HASH);
        assertGt(r.canonicalSince(LAST_HASH), 0);

        // below the retarget every block keeps the checkpoint's target and epoch start
        bytes32 before = r.blockParent(RETARGET_HASH);
        assertEq(r.blockHeight(before), RETARGET - 1);
        assertEq(r.blockTarget(before), RelayPinned.TARGET);
        assertEq(uint256(r.epochStartTs(before)), RelayPinned.EPOCH_START_TIMESTAMP);
        // block 981,792 opens epoch 487 at the target its own nBits carries, and its time starts that epoch
        assertEq(r.blockHeight(RETARGET_HASH), RETARGET);
        assertEq(r.blockTarget(RETARGET_HASH), NEW_TARGET);
        assertTrue(NEW_TARGET != RelayPinned.TARGET);
        assertEq(uint256(r.blockTimestamp(RETARGET_HASH)), RETARGET_TIMESTAMP);
        assertEq(uint256(r.epochStartTs(RETARGET_HASH)), RETARGET_TIMESTAMP);
        assertEq(r.blockTarget(LAST_HASH), NEW_TARGET);
        assertEq(uint256(r.epochStartTs(LAST_HASH)), RETARGET_TIMESTAMP);
        // Bitcoin's rule, computed here: the old target times the epoch's real time (block 979,776 to block 981,791) over
        // two weeks, cut to the three bytes nBits holds
        uint256 scaled = RelayPinned.TARGET * (uint256(r.blockTimestamp(before)) - RelayPinned.EPOCH_START_TIMESTAMP) / 14 days;
        assertEq(scaled >> 160 << 160, NEW_TARGET);
        // the tip's work: the checkpoint's, 791 blocks at the old target and 20 at the new one
        assertEq(
            r.tipWork(),
            RelayPinned.WORK + (RETARGET - FIRST) * _work(RelayPinned.TARGET) + (LAST - RETARGET + 1) * _work(NEW_TARGET)
        );
    }

    /// One `advanceTip` with the relay's account and storage cold, as a transaction of its own finds them. Logs and returns
    /// the gas of the call as this test sees it (the call and its calldata copy included) plus the intrinsic gas a
    /// transaction with this calldata pays (21,000, and 4 a zero byte or 16 a non-zero byte).
    function _measured(BitcoinHeaderRelay r, bytes memory run, string memory what) internal returns (uint256 total) {
        bytes memory data = abi.encodeCall(r.advanceTip, (run));
        uint256 intrinsic = 21_000;
        for (uint256 i; i < data.length; ++i) {
            intrinsic += data[i] == 0 ? 4 : 16;
        }
        vm.cool(address(r));
        uint256 g = gasleft();
        r.advanceTip(run);
        uint256 used = g - gasleft();
        total = used + intrinsic;
        emit log_named_uint(string.concat(what, ": gas of the call"), used);
        emit log_named_uint(string.concat(what, ": with the transaction's intrinsic gas"), total);
    }

    /// The gas of `advanceTip` on the real headers: 1, 12, 80 and 144 headers a call above the checkpoint, and 12 headers
    /// across the retarget. A header costs about 110,000 gas here (three new storage slots), so 80 headers fit one transaction
    /// under the 16,777,216 gas cap, and so does a day of blocks (144), under the gas rules this suite runs on (Prague).
    /// A block is shown with the same seven headers however far the tip has moved on: here the first block above the
    /// checkpoint, 804 blocks below the tip, and a run across the retarget. The cost does not grow with the distance.
    function test_aBlockIsShownHoweverFarBelowTheTip() public {
        bytes memory all = _headers();
        BitcoinHeaderRelay r = _pinnedRelay();
        _feed(r, all, FIRST, LAST, PER_CALL);

        bytes memory deep = _run(all, FIRST, FIRST + 6);
        uint256 g = gasleft();
        bytes32 root = r.verifyBlock(deep, FIRST, 6);
        uint256 deepGas = g - gasleft();
        assertEq(root, _rootOf(deep), "the merkle root of block 981,001");

        bytes memory near = _run(all, LAST - 6, LAST);
        g = gasleft();
        root = r.verifyBlock(near, LAST - 6, 6);
        uint256 nearGas = g - gasleft();
        assertEq(root, _rootOf(near), "the merkle root of block 981,805");
        console2.log("verifyBlock, seven headers: 804 below the tip", deepGas, "at the tip", nearGas);
        // the jump pointers reach any height in a number of steps that grows with the logarithm of the distance
        assertLt(deepGas, nearGas + 150_000);

        bytes memory across = _run(all, RETARGET - 3, RETARGET + 3);
        assertEq(r.verifyBlock(across, RETARGET - 3, 6), _rootOf(across), "a run across the retarget");

        // under a height that is not its own, a run does not anchor
        vm.expectRevert(BitcoinHeaderRelayBase.ChainNotAnchored.selector);
        r.verifyBlock(deep, FIRST + 1, 6);
        vm.expectRevert(BitcoinHeaderRelayBase.ChainNotAnchored.selector);
        r.verifyBlock(deep, FIRST - 1, 6);
        // and a run that asks for more confirmations than it holds is refused before that
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidChainLength.selector);
        r.verifyBlock(deep, FIRST, 7);
    }

    /// The merkle root field (bytes 36..67) of the first header of a run.
    function _rootOf(bytes memory run) internal pure returns (bytes32 root) {
        assembly ("memory-safe") {
            root := mload(add(add(run, 0x20), 36))
        }
    }

    function test_gasOfAdvanceTipOnTheRealChain() public {
        bytes memory all = _headers();
        BitcoinHeaderRelay r = _pinnedRelay();
        uint256 one = _measured(r, _run(all, FIRST, FIRST), "1 header (981,001)");
        uint256 twelve = _measured(r, _run(all, FIRST + 1, FIRST + 12), "12 headers (981,002..981,013)");
        uint256 eighty = _measured(r, _run(all, FIRST + 13, FIRST + 92), "80 headers (981,014..981,093)");
        uint256 day = _measured(r, _run(all, FIRST + 93, FIRST + 236), "144 headers (981,094..981,237)");
        _feed(r, all, FIRST + 237, RETARGET - 7, PER_CALL);
        uint256 across = _measured(r, _run(all, RETARGET - 6, RETARGET + 5), "12 headers across the retarget (981,786..981,797)");
        _feed(r, all, RETARGET + 6, LAST, PER_CALL);

        assertEq(r.tipHeight(), LAST);
        assertEq(r.tip(), LAST_HASH);
        assertLt(eighty, TX_GAS_CAP, "80 headers fit one transaction");
        assertLt(day, TX_GAS_CAP, "144 headers fit one transaction");
        // a longer run costs less a header, and crossing the retarget costs about what any 12 headers do
        assertLt(twelve, 12 * one);
        assertLt(eighty, 80 * one);
        assertLt(across, twelve + twelve / 10);
    }

    /// A pin whose epoch start time is one minute off takes every real header below the retarget and refuses block 981,792:
    /// its nBits is not the one such a relay computes.
    function test_aWrongEpochStartIsFoundOutAtTheRetarget() public {
        bytes memory all = _headers();
        bytes memory retarget = _run(all, RETARGET, RETARGET);
        for (uint256 i; i < 2; ++i) {
            (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times) = _checkpoint();
            c.epochStartTimestamp = i == 0 ? c.epochStartTimestamp - 60 : c.epochStartTimestamp + 60;
            BitcoinHeaderRelay r = new BitcoinHeaderRelay(script.MAINNET_MAX_TARGET(), c, hashes, times);
            _feed(r, all, FIRST, RETARGET - 1, PER_CALL);
            assertEq(r.tipHeight(), RETARGET - 1);
            vm.expectRevert(BitcoinHeaderRelayBase.InvalidPoW.selector);
            r.advanceTip(retarget);
            assertEq(r.tipHeight(), RETARGET - 1);
        }
    }

    /// A pin that names the right block at a height one too high expects the retarget one block early and refuses the real
    /// block 981,791; one too low expects it one block late and refuses the real block 981,792.
    function test_aWrongHeightIsFoundOutAtTheRetarget() public {
        bytes memory all = _headers();
        for (uint256 i; i < 2; ++i) {
            // the real block this relay numbers 981,792, or the real 981,792 that it numbers 981,791
            uint256 refused = i == 0 ? RETARGET - 1 : RETARGET;
            bytes memory next = _run(all, refused, refused);
            (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times) = _checkpoint();
            c.height = i == 0 ? c.height + 1 : c.height - 1;
            BitcoinHeaderRelay r = new BitcoinHeaderRelay(script.MAINNET_MAX_TARGET(), c, hashes, times);
            _feed(r, all, FIRST, refused - 1, PER_CALL);
            assertEq(r.tipHeight(), i == 0 ? refused : refused - 2);
            vm.expectRevert(BitcoinHeaderRelayBase.InvalidPoW.selector);
            r.advanceTip(next);
        }
    }
}
