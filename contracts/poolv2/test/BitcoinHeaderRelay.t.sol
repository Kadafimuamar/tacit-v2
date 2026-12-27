// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, console2} from "forge-std/Test.sol";
import {ListsEthPool} from "./GateTokens.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../src/BitcoinHeaderRelay.sol";
import {BridgeGate, IGateProofVerifier} from "../src/BridgeGate.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {IGateRelay, IGateAncestry} from "../src/GateInterfaces.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {DeployHeaderRelay} from "../script/DeployHeaderRelay.s.sol";
import {DeployBridgeGate} from "../script/DeployBridgeGate.s.sol";
import {MockSP1, MockGateRelay} from "./BridgeGateMocks.sol";

/// The relay with only the proof-of-work hash comparison switched off, so tests can make headers.
contract UnminedRelay is BitcoinHeaderRelayBase {
    constructor(Checkpoint memory c, bytes32[] memory h, uint32[] memory t)
        BitcoinHeaderRelayBase(uint256(0x7fffff) << 232, c, h, t)
    {}

    function _verifyPow(bytes32, uint256) internal view override {}
}

abstract contract RelayBuilder is Test {
    UnminedRelay relay;
    uint256 constant EPOCH_START = 2016 * 400;
    uint256 constant H0 = EPOCH_START + 10;
    uint32 constant TS0 = 1_790_000_000;
    bytes32 constant ANCHOR = keccak256("anchor");
    uint256 constant TARGET = uint256(0x7fffff) << 232;

    /// How a header built here is timed. Unset, by its height alone, ten minutes a block from the checkpoint's time:
    /// `_deployRelay` puts the chain's clock months past that, so such headers are old ones. Set, from the chain's
    /// clock, as a relay fed from live Bitcoin sees them: the last header of a batch at `block.timestamp`, the ones
    /// under it ten minutes apart, and none at or below its parent's time.
    bool liveTimes;

    function _window(uint256 n) internal pure returns (bytes32[] memory h, uint32[] memory t) {
        h = new bytes32[](n);
        t = new uint32[](n);
        for (uint256 i; i < n; ++i) {
            h[i] = keccak256(abi.encode("ancestor", i));
            t[i] = uint32(TS0 - 600 * (i + 1));
        }
    }

    function _deployRelay() internal {
        vm.warp(TS0 + 20_000_000);
        (bytes32[] memory h, uint32[] memory t) = _window(10);
        relay = new UnminedRelay(BitcoinHeaderRelayBase.Checkpoint(EPOCH_START + 0, TARGET, TS0, ANCHOR, H0, 1000, TS0), h, t);
    }

    function _le32(uint32 v) internal pure returns (bytes4) {
        return bytes4(uint32((v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24)));
    }

    /// `n` headers on top of `parent`, not yet submitted.
    function _headers(bytes32 parent, bytes32 salt, uint256 n) internal view returns (bytes memory out, bytes32[] memory hashes) {
        hashes = new bytes32[](n);
        out = new bytes(n * 80);
        uint256 height = relay.blockHeight(parent);
        uint32 last = relay.blockTimestamp(parent);
        bytes32 prev = parent;
        for (uint256 i; i < n; ++i) {
            bytes memory h = abi.encodePacked(
                _le32(2),
                prev,
                keccak256(abi.encode(salt, i)),
                _le32(last = _time(height + i + 1, n - 1 - i, last)),
                _le32(0x207fffff),
                _le32(0)
            );
            prev = sha256(abi.encodePacked(sha256(h)));
            hashes[i] = prev;
            assembly ("memory-safe") {
                mcopy(add(add(out, 32), mul(i, 80)), add(h, 32), 80)
            }
        }
    }

    /// The time of the header at `height` that has `above` more headers of its batch on top and a parent timed `last`.
    function _time(uint256 height, uint256 above, uint32 last) internal view returns (uint32) {
        if (!liveTimes) return uint32(TS0 + 600 * (height - H0));
        uint256 back = 600 * above;
        return block.timestamp > uint256(last) + back ? uint32(block.timestamp - back) : last + 1;
    }

    function _extend(bytes32 parent, bytes32 salt, uint256 n) internal returns (bytes32[] memory hashes) {
        bytes memory out;
        (out, hashes) = _headers(parent, salt, n);
        relay.advanceTip(out);
    }
}

contract BitcoinHeaderRelayTest is RelayBuilder {
    bytes32[] known;
    mapping(bytes32 => uint256) model; // the definition, computed the slow way

    function setUp() public {
        vm.roll(1000);
        _deployRelay();
        known.push(ANCHOR);
        model[ANCHOR] = 1000;
    }

    /// Recomputes `model` from the definition: walk the whole canonical chain; a block that was canonical keeps its number.
    function _syncModel() internal {
        uint256 n = known.length;
        bool[] memory on = new bool[](n);
        bytes32 walk = relay.tip();
        while (true) {
            for (uint256 i; i < n; ++i) {
                if (known[i] == walk) {
                    on[i] = true;
                    break;
                }
            }
            if (walk == ANCHOR) break;
            walk = relay.blockParent(walk);
        }
        for (uint256 i; i < n; ++i) {
            bytes32 h = known[i];
            if (!on[i]) model[h] = 0;
            else if (model[h] == 0) model[h] = block.number;
        }
    }

    function _step(bytes32 parent, bytes32 salt, uint256 n) internal returns (bytes32[] memory hs) {
        hs = _extend(parent, salt, n);
        for (uint256 i; i < n; ++i) {
            known.push(hs[i]);
        }
        _syncModel();
    }

    function _assertModel() internal view {
        for (uint256 i; i < known.length; ++i) {
            assertEq(relay.canonicalSince(known[i]), model[known[i]]);
        }
    }

    function test_theMedianTimePastWindowMustBeComplete() public {
        BitcoinHeaderRelayBase.Checkpoint memory c =
            BitcoinHeaderRelayBase.Checkpoint(EPOCH_START, TARGET, TS0, ANCHOR, H0, 1000, TS0);
        for (uint256 n; n <= 12; ++n) {
            (bytes32[] memory h, uint32[] memory t) = _window(n);
            if (n != 10) vm.expectRevert(BitcoinHeaderRelayBase.InvalidChainLength.selector);
            new UnminedRelay(c, h, t);
        }
        (bytes32[] memory hs,) = _window(10);
        (, uint32[] memory short_) = _window(9);
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidChainLength.selector);
        new UnminedRelay(c, hs, short_);
    }

    function test_aCheckpointThatStartsItsEpochMustCarryItsOwnTimeAsTheEpochStart() public {
        (bytes32[] memory h, uint32[] memory t) = _window(10);
        BitcoinHeaderRelayBase.Checkpoint memory c =
            BitcoinHeaderRelayBase.Checkpoint(EPOCH_START, TARGET, TS0 - 1, ANCHOR, EPOCH_START, 1000, TS0);
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidTimestamp.selector);
        new UnminedRelay(c, h, t);
        c.epochStartTimestamp = TS0;
        new UnminedRelay(c, h, t);
    }

    function test_checkpointIsCanonicalFromDeployment() public view {
        assertEq(relay.canonicalSince(ANCHOR), 1000);
        assertEq(relay.canonicalSince(keccak256("unknown")), 0);
        assertEq(relay.canonicalSince(bytes32(0)), 0);
    }

    function test_extensionDatesOnlyTheNewBlocks() public {
        bytes32[] memory a = _step(ANCHOR, "a", 5);
        vm.roll(1010);
        bytes32[] memory b = _step(a[4], "a2", 3);
        assertEq(relay.canonicalSince(ANCHOR), 1000);
        assertEq(relay.canonicalSince(a[4]), 1000);
        assertEq(relay.canonicalSince(b[0]), 1010);
        assertEq(relay.canonicalSince(b[2]), 1010);
    }

    function test_storedSideBranchIsNotCanonical() public {
        _step(ANCHOR, "a", 6);
        bytes32[] memory s = _step(ANCHOR, "s", 6); // equal work: the first stays
        for (uint256 i; i < 6; ++i) {
            assertEq(relay.canonicalSince(s[i]), 0);
        }
    }

    function test_reorgKeepsTheCommonPrefixAndDatesTheRest() public {
        bytes32[] memory a = _step(ANCHOR, "a", 20);
        vm.roll(1050);
        bytes32[] memory b = _step(a[9], "b", 11);
        assertEq(relay.canonicalSince(a[9]), 1000);
        assertEq(relay.canonicalSince(a[10]), 0);
        assertEq(relay.canonicalSince(b[0]), 1050);
        _assertModel();
    }

    function test_leavingAndReturningReportsTheReturn() public {
        bytes32[] memory a = _step(ANCHOR, "a", 10);
        vm.roll(1001);
        _step(ANCHOR, "b", 11);
        assertEq(relay.canonicalSince(a[0]), 0);
        vm.roll(1100);
        _step(a[9], "a2", 2);
        assertEq(relay.canonicalSince(a[0]), 1100);
        assertEq(relay.canonicalSince(a[9]), 1100);
        assertEq(relay.canonicalSince(ANCHOR), 1000);
        _assertModel();
    }

    function test_leavingAndReturningInsideOneEthereumBlockReportsThatBlock() public {
        bytes32[] memory a = _step(ANCHOR, "a", 10);
        vm.roll(1100);
        _step(ANCHOR, "b", 11);
        _step(a[9], "a2", 2);
        assertEq(relay.canonicalSince(a[0]), 1100);
        _assertModel();
    }

    function test_aBranchStoredInPartsAndAdoptedByItsLastHeader() public {
        bytes32[] memory a = _step(ANCHOR, "a", 30);
        vm.roll(1001);
        bytes32[] memory b = _step(a[4], "b", 25); // stored, equal work, not adopted
        assertEq(relay.tip(), a[29]);
        vm.roll(1002);
        _step(b[24], "b2", 1);
        assertEq(relay.canonicalSince(a[4]), 1000);
        assertEq(relay.canonicalSince(b[0]), 1002);
        assertEq(relay.canonicalSince(b[24]), 1002);
        _assertModel();
    }

    function test_resubmittingKnownHeadersChangesNothing() public {
        bytes32[] memory a = _step(ANCHOR, "a", 12);
        vm.roll(1200);
        bytes32[] memory again = _extend(ANCHOR, "a", 12);
        assertEq(again[11], a[11]);
        assertEq(relay.canonicalSince(a[0]), 1000);
        assertEq(relay.canonicalSince(a[11]), 1000);
    }

    function test_shallowReorgLeavesBuriedBlocksUntouched() public {
        bytes32[] memory a = _step(ANCHOR, "a", 40);
        for (uint256 k = 1; k < 6; ++k) {
            vm.roll(1000 + k * 7);
            bytes32 t = relay.tip();
            _step(relay.blockParent(relay.blockParent(t)), bytes32(k), 3);
            assertEq(relay.canonicalSince(a[15]), 1000);
        }
        _assertModel();
    }

    /// Random extensions and reorgs, at random depths and Ethereum blocks, compared after every step with the definition.
    function testFuzz_matchesTheDefinition(uint256 seed) public {
        for (uint256 k; k < 28; ++k) {
            seed = uint256(keccak256(abi.encode(seed, k)));
            if (seed & 3 != 0) vm.roll(block.number + 1 + (seed >> 8) % 120);
            uint256 mode = (seed >> 16) % 4;
            bytes32 parent = mode == 0 ? relay.tip() : known[(seed >> 32) % known.length];
            uint256 n = 1 + (seed >> 96) % 6;
            if (mode >= 2) {
                uint256 need = relay.tipHeight() - relay.blockHeight(parent) + (mode == 2 ? 1 : 0);
                if (need != 0) n = need;
            }
            if (n > 70) n = 70;
            _step(parent, bytes32(seed), n);
            _assertModel();
        }
    }

    /// `ancestorAt` against the definition, the parent links taken one at a time: every height under the tip of a long
    /// chain, under the tip of a branch that forks off it, and under a block just above the checkpoint.
    function test_ancestorAtMatchesTheParentLinks() public {
        bytes32[] memory a = _extend(ANCHOR, "a", 300);
        bytes32[] memory f = _extend(a[136], "f", 90);
        assertEq(relay.tip(), a[299]);
        _checkAncestors(a[299]);
        _checkAncestors(f[89]);
        _checkAncestors(a[0]);
        assertEq(relay.ancestorAt(f[89], H0 + 137), a[136], "the fork point");
        assertEq(relay.ancestorAt(f[89], H0 + 138), f[0]);
        assertEq(relay.ancestorAt(a[299], H0 + 138), a[137]);
    }

    function _checkAncestors(bytes32 from) internal view {
        bytes32 walk = from;
        for (uint256 at = relay.blockHeight(from); at >= H0; --at) {
            assertEq(relay.ancestorAt(from, at), walk);
            walk = relay.blockParent(walk);
        }
    }

    function test_ancestorAtIsZeroOutsideTheChainTheRelayHolds() public {
        bytes32[] memory a = _extend(ANCHOR, "a", 40);
        assertEq(relay.ancestorAt(a[39], H0 + 40), a[39], "a block is its own ancestor at its height");
        assertEq(relay.ancestorAt(a[39], H0 + 41), bytes32(0), "above the block");
        assertEq(relay.ancestorAt(a[39], H0), ANCHOR, "down to the checkpoint");
        assertEq(relay.ancestorAt(a[39], H0 - 1), bytes32(0), "below the checkpoint");
        assertEq(relay.ancestorAt(a[39], 0), bytes32(0));
        assertEq(relay.ancestorAt(ANCHOR, H0), ANCHOR);
        assertEq(relay.ancestorAt(ANCHOR, H0 - 1), bytes32(0));
        assertEq(relay.ancestorAt(keccak256("unknown"), H0), bytes32(0), "a block the relay does not hold");
        assertEq(relay.ancestorAt(bytes32(0), 0), bytes32(0));
        // the checkpoint's stored ancestors have a parent link and a time, no height
        assertEq(relay.ancestorAt(keccak256(abi.encode("ancestor", uint256(0))), H0 - 1), bytes32(0));
    }

    function test_noPrivilegedSurface() public {
        (bool a,) = address(relay).call(abi.encodeWithSignature("DEPLOYER()"));
        (bool b,) = address(relay).call(abi.encodeWithSignature("owner()"));
        assertFalse(a || b);
    }
}

/// Gas against cold state on a long chain.
contract BitcoinHeaderRelayGasTest is RelayBuilder {

    function setUp() public {
        vm.roll(1000);
        _deployRelay();
    }

    function _long(bytes32 salt, uint256 n) internal returns (bytes32 head) {
        head = ANCHOR;
        uint256 done;
        while (done < n) {
            uint256 m = n - done > 200 ? 200 : n - done;
            vm.roll(block.number + 1);
            bytes32[] memory hs = _extend(head, keccak256(abi.encode(salt, done)), m);
            head = hs[m - 1];
            done += m;
        }
    }

    /// An epoch is 2016 blocks and the test chain has a fixed difficulty, so the depth stays inside one epoch.
    function test_aDeepReorgFlipsInOneSmallTransaction() public {
        uint256 depth = 1960;
        bytes32 headA = _long("a", depth);
        bytes32 headB = _long("b", depth); // stored in full, not adopted
        assertEq(relay.tip(), headA);
        (bytes memory last,) = _headers(headB, "flip", 1);
        vm.roll(block.number + 1);
        vm.cool(address(relay));
        uint256 g = gasleft();
        relay.advanceTip(last);
        uint256 flip = g - gasleft();
        console2.log("1960-deep reorg, last header:", flip);
        assertLt(flip, 1_500_000);
        assertEq(relay.canonicalSince(headA), 0);
        assertEq(relay.canonicalSince(headB), block.number);

        bytes32 deep = relay.tip();
        for (uint256 i; i < 1700; ++i) {
            deep = relay.blockParent(deep);
        }
        vm.cool(address(relay));
        g = gasleft();
        uint256 since = relay.canonicalSince(deep);
        uint256 q = g - gasleft();
        console2.log("canonicalSince, 1700 below the tip:", q);
        assertEq(since, block.number);
        assertLt(q, 600_000);

        bytes32 shallow = relay.tip();
        for (uint256 i; i < 24; ++i) {
            shallow = relay.blockParent(shallow);
        }
        vm.cool(address(relay));
        g = gasleft();
        relay.canonicalSince(shallow);
        console2.log("canonicalSince, 24 below the tip:", g - gasleft());

        (bytes memory one,) = _headers(relay.tip(), "next", 1);
        vm.cool(address(relay));
        g = gasleft();
        relay.advanceTip(one);
        console2.log("advanceTip, one header on the tip:", g - gasleft());

        (bytes memory many,) = _headers(relay.tip(), "many", 20);
        vm.cool(address(relay));
        g = gasleft();
        relay.advanceTip(many);
        console2.log("advanceTip, 20 headers on the tip:", g - gasleft());
    }

    /// The tip-change history at its longest for this chain: one record per block, then a lookup at the bottom.
    function test_lookupWithOneRecordPerBlock() public {
        bytes32 head = ANCHOR;
        bytes32 first;
        for (uint256 i; i < 1500; ++i) {
            vm.roll(2000 + i);
            bytes32[] memory hs = _extend(head, "one", 1);
            head = hs[0];
            if (i == 0) first = head;
        }
        vm.cool(address(relay));
        uint256 g = gasleft();
        uint256 since = relay.canonicalSince(first);
        uint256 q = g - gasleft();
        console2.log("canonicalSince, 1500 records, oldest block:", q);
        assertEq(since, 2000);
        assertLt(q, 600_000);
        // a reorg down to the first block supersedes all of them at once
        bytes32 b = first;
        uint256 done;
        vm.roll(9000);
        bytes memory out;
        bytes32[] memory bs;
        while (done < 1499) {
            uint256 m = 1499 - done > 250 ? 250 : 1499 - done;
            bs = _extend(b, keccak256(abi.encode("two", done)), m);
            b = bs[m - 1];
            done += m;
        }
        (out,) = _headers(b, "two-last", 1);
        vm.cool(address(relay));
        g = gasleft();
        relay.advanceTip(out);
        console2.log("reorg superseding 1499 records:", g - gasleft());
        assertEq(relay.canonicalSince(first), 2000);
        assertEq(relay.canonicalSince(head), 0);
        assertEq(relay.canonicalSince(b), 9000);
    }
}

/// BridgeGate over the real relay logic: the anchor waiting period counts only uninterrupted time on the canonical chain.
contract BridgeGateOverHeaderRelayTest is RelayBuilder {
    BridgeGate gate;
    bytes32[] mainChain;
    bytes32[] side;

    function setUp() public {
        vm.roll(1000);
        vm.warp(1_750_000_000);
        _deployRelay();
        gate = new BridgeGate(
            ShieldedPoolV2(payable(address(new ListsEthPool()))),
            IGateProofVerifier(address(new MockSP1())),
            bytes32(uint256(1)),
            bytes32(uint256(2)),
            IGateRelay(address(relay)),
            24,
            ANCHOR,
            bytes32(uint256(3)),
            IGateAncestry(address(new GateAncestry()))
        );
    }

    function _grow(bytes32[] storage chain, bytes32 salt, uint256 upto) internal {
        bytes32[] memory hs = _extend(chain.length == 0 ? ANCHOR : chain[chain.length - 1], keccak256(abi.encode(salt, chain.length)), upto - chain.length);
        for (uint256 i; i < hs.length; ++i) {
            chain.push(hs[i]);
        }
    }

    function _pv(bytes32 tip_) internal view returns (bytes memory) {
        return abi.encode(
            BridgeGate.ReflectionPV(
                gate.CHAIN_BINDING(),
                gate.knownReflectionDigest(),
                keccak256(abi.encode(tip_)),
                gate.lastReflectionBlockHash(),
                tip_,
                uint64(relay.blockHeight(tip_)),
                bytes32(uint256(0xAA)),
                bytes32(uint256(0xBB)),
                0,
                bytes32(0),
                0
            )
        );
    }

    function _refused(bytes32 tip_) internal {
        bytes memory pv = _pv(tip_);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.attestReflection(pv, "");
    }

    function _lands(bytes32 tip_) internal {
        gate.attestReflection(_pv(tip_), "");
        assertEq(gate.lastReflectionBlockHash(), tip_);
    }

    function test_aBlockCanonicalForTheWholeDwellIsAttestable() public {
        _grow(mainChain, "m", 41);
        gate.noteAnchor();
        vm.roll(1099);
        gate.noteAnchor();
        _refused(mainChain[16]);
        vm.roll(1100);
        gate.noteAnchor();
        _lands(mainChain[16]);
    }

    function test_tipExtensionsDuringTheDwellDoNotRestartIt() public {
        _grow(mainChain, "m", 41);
        gate.noteAnchor();
        for (uint256 k = 1; k < 10; ++k) {
            vm.roll(1000 + 10 * k);
            _grow(mainChain, "m", 41 + k);
        }
        vm.roll(1100);
        gate.noteAnchor();
        _lands(mainChain[16]);
    }

    /// The dwell is counted on the block that gives the anchor its last confirmation. A reorg that replaces that block
    /// starts the dwell again, though the anchor itself never left the canonical chain.
    function test_aReorgOfThePendingAnchorsConfirmationsRestartsItsDwell() public {
        _grow(mainChain, "m", 41);
        gate.noteAnchor();
        bytes32 p = mainChain[16];
        vm.roll(1050);
        bytes32[] memory top = _extend(mainChain[30], "other-top", 12);
        assertEq(relay.tip(), top[11]);
        assertEq(relay.canonicalSince(p), 1000, "the anchor keeps its date");
        assertEq(relay.canonicalSince(top[9]), 1050, "its 24th confirmation is a new block");
        vm.roll(1100);
        gate.noteAnchor();
        _refused(p);
        // the note at 1100 began a fresh dwell, on the block that is matured now
        vm.roll(1199);
        gate.noteAnchor();
        _refused(p);
        vm.roll(1200);
        gate.noteAnchor();
        _lands(p);
    }

    /// A reorg above the anchor's last confirmation changes nothing about it.
    function test_aReorgAboveThePendingAnchorsConfirmationsDoesNotRestartIt() public {
        _grow(mainChain, "m", 45);
        gate.noteAnchor();
        bytes32 p = mainChain[20];
        vm.roll(1050);
        // 45 blocks: the anchor is block 21 and block 45 confirms it. Blocks 46 and up are replaced.
        _grow(mainChain, "m", 47);
        _extend(mainChain[44], "other-top", 4);
        vm.roll(1100);
        gate.noteAnchor();
        _lands(p);
    }

    /// A block that was the tip when the relay went unfed keeps its date, and the 24 blocks then added on top of it are
    /// dated to the end of the quarantine they start. The block cannot settle on them before that end.
    function test_anAnchorConfirmedOnlyByQuarantinedBlocksWaitsOutTheQuarantine() public {
        _grow(mainChain, "m", 41);
        bytes32 x = mainChain[40];
        vm.warp(block.timestamp + 10 hours);
        vm.roll(1010);
        _grow(mainChain, "m", 65);
        uint256 end = relay.quarantineEnd();
        assertEq(end, 1010 + relay.QUARANTINE_BLOCKS());
        assertEq(relay.canonicalSince(x), 1000, "the block under them keeps its date");
        assertEq(relay.canonicalSince(mainChain[64]), end);
        gate.noteAnchor();
        vm.roll(1110);
        gate.noteAnchor();
        _refused(x);
        // a dwell begun before the quarantine's end does not count
        vm.roll(end - 1);
        gate.noteAnchor();
        vm.roll(end + 99);
        gate.noteAnchor();
        _refused(x);
        // one begun at or after it does
        vm.roll(end + 199);
        gate.noteAnchor();
        _lands(x);
    }

    function test_aBranchThatLeftAndReturnedWithinTheDwellWaitsAgain() public {
        _grow(side, "s", 41);
        gate.noteAnchor();
        bytes32 p = side[16];
        vm.roll(1001);
        _grow(mainChain, "m", 45);
        assertEq(relay.tip(), mainChain[44]);
        vm.roll(1100);
        _grow(side, "s", 46);
        assertEq(relay.tip(), side[45]);
        gate.noteAnchor();
        _refused(p);
        // only a full uninterrupted period from the return counts
        vm.roll(1199);
        gate.noteAnchor();
        _refused(p);
    }

    function test_aBranchThatStaysOffTheCanonicalChainIsRefused() public {
        _grow(side, "s", 41);
        gate.noteAnchor();
        vm.roll(1001);
        _grow(mainChain, "m", 45);
        vm.roll(1100);
        gate.noteAnchor();
        _refused(side[16]);
    }

    function test_departureAndReturnInTheBlockBeforeSettlementWaitsAgain() public {
        _grow(side, "s", 41);
        gate.noteAnchor();
        vm.roll(1099);
        _grow(mainChain, "m", 45);
        vm.roll(1100);
        _grow(side, "s", 46);
        gate.noteAnchor();
        _refused(side[16]);
    }

    function test_noKeeperCallIsNeededForTheWaitToRestart() public {
        _grow(side, "s", 41);
        gate.noteAnchor();
        // every intervening move is a plain advanceTip; the gate hears nothing
        vm.roll(1020);
        _grow(mainChain, "m", 45);
        vm.roll(1040);
        _grow(side, "s", 48);
        vm.roll(1060);
        _grow(mainChain, "m", 52);
        vm.roll(1300);
        _grow(side, "s", 56);
        gate.noteAnchor();
        _refused(side[16]);
    }

    function test_aSettledAnchorThatLeftAndReturnedIsNotUsableAtOnce() public {
        _grow(side, "s", 41);
        gate.noteAnchor();
        vm.roll(1100);
        gate.noteAnchor(); // settled
        vm.roll(1101);
        _grow(mainChain, "m", 45);
        _refused(side[16]);
        vm.roll(1500);
        _grow(side, "s", 46);
        _refused(side[16]);
        vm.roll(1599);
        _refused(side[16]);
        vm.roll(1600);
        _lands(side[16]); // continuously canonical for the full period again
    }

    function test_recoveryWalkAlsoNeedsASettledAnchorThatHasStood() public {
        _grow(side, "s", 41);
        gate.noteAnchor();
        vm.roll(1100);
        gate.noteAnchor();
        vm.roll(1101);
        _grow(mainChain, "m", 45);
        vm.roll(1500);
        _grow(side, "s", 46);
        vm.expectRevert(BridgeGate.UnanchoredReflection.selector);
        gate.advanceReflectionAncestry(10);
    }

    function test_laneKeepsAttestingAfterTheMainChainReturns() public {
        _grow(side, "s", 41);
        gate.noteAnchor();
        vm.roll(1001);
        _grow(mainChain, "m", 45);
        vm.roll(1100);
        _grow(side, "s", 46);
        gate.noteAnchor();
        _refused(side[16]);
        _grow(mainChain, "m", 120);
        gate.noteAnchor();
        vm.roll(1300);
        gate.noteAnchor();
        _lands(mainChain[95]);
        assertEq(relay.canonicalSince(gate.lastReflectionBlockHash()), 1100);
    }

    /// Settles whatever is matured, if it can be: note, wait out the dwell, note again.
    function _trySettle() internal {
        gate.noteAnchor();
        vm.roll(block.number + 101);
        gate.noteAnchor();
        vm.roll(block.number + 101);
    }

    /// A lane with one attested batch and a relay that was fed up to now.
    function _attestedLane() internal {
        _grow(mainChain, "m", 41);
        gate.noteAnchor();
        vm.roll(1100);
        gate.noteAnchor();
        _lands(mainChain[16]);
        vm.roll(1300);
    }

    function test_blocksTakenInAfterAnUnfedSpellWaitOutTheQuarantine() public {
        _attestedLane();
        vm.warp(block.timestamp + 10 hours);
        _grow(mainChain, "m", 100);
        uint256 end = block.number + relay.QUARANTINE_BLOCKS();
        assertEq(relay.quarantineEnd(), end);
        assertEq(relay.canonicalSince(mainChain[75]), end);
        _trySettle();
        _refused(mainChain[75]);
        vm.roll(end - 1);
        _trySettle();
        vm.roll(end);
        gate.noteAnchor();
        vm.roll(end + 99);
        gate.noteAnchor();
        _refused(mainChain[75]);
        _trySettle();
        _lands(mainChain[75]);
    }

    function test_blocksAddedDuringAQuarantineShareItsEnd() public {
        _attestedLane();
        liveTimes = true;
        vm.warp(block.timestamp + 10 hours);
        _grow(mainChain, "m", 66);
        uint256 end = relay.quarantineEnd();
        vm.roll(block.number + 500);
        vm.warp(block.timestamp + 100 minutes);
        _grow(mainChain, "m", 76);
        assertEq(relay.quarantineEnd(), end);
        assertEq(relay.canonicalSince(mainChain[75]), end);
        for (uint256 t_; relay.quarantineEnd() == end && block.number < end; ++t_) {
            vm.roll(block.number + 600);
            vm.warp(block.timestamp + 2 hours);
            _grow(mainChain, "m", mainChain.length + 12);
        }
        vm.roll(end + 5);
        _grow(mainChain, "m", mainChain.length + 1);
        assertEq(relay.canonicalSince(mainChain[mainChain.length - 1]), end + 5);
    }

    function test_theLaneFollowsTheHeavierChainThatArrivesDuringAQuarantine() public {
        _attestedLane();
        vm.warp(block.timestamp + 10 hours);
        bytes32[] memory first = _extend(mainChain[40], "first", 25);
        _trySettle();
        _refused(first[0]);
        bytes32[] memory heavier = _extend(mainChain[40], "heavier", 70);
        assertEq(relay.tip(), heavier[69]);
        vm.roll(relay.quarantineEnd());
        _trySettle();
        _refused(first[0]);
        _lands(heavier[45]);
    }

    function test_aRelayFedAtBitcoinsPaceIsNeverQuarantined() public {
        liveTimes = true;
        for (uint256 i = 1; i <= 120; ++i) {
            vm.roll(1000 + 100 * i);
            vm.warp(block.timestamp + 20 minutes);
            _grow(mainChain, "m", i);
            assertEq(relay.canonicalSince(mainChain[i - 1]), block.number);
        }
        assertEq(relay.quarantineEnd(), 0);
    }

    function test_aRecoveryIsNotQuarantinedAgainByAnOrdinaryBitcoinGap() public {
        _attestedLane();
        liveTimes = true;
        vm.warp(block.timestamp + 10 hours);
        _grow(mainChain, "m", 42);
        uint256 end = relay.quarantineEnd();
        assertEq(end, block.number + relay.QUARANTINE_BLOCKS());
        // the next block comes after a gap longer than the credit of one block but shorter than a fresh recovery's buffer
        vm.roll(block.number + 100);
        vm.warp(block.timestamp + 2 hours);
        _grow(mainChain, "m", 43);
        assertEq(relay.quarantineEnd(), end, "the quarantine is not started again");
    }

    function test_aFeederThatBatchesEveryFewHoursIsNotQuarantined() public {
        liveTimes = true;
        for (uint256 i = 1; i <= 20; ++i) {
            vm.roll(1000 + 750 * i);
            vm.warp(block.timestamp + 150 minutes);
            _grow(mainChain, "m", 15 * i);
        }
        assertEq(relay.quarantineEnd(), 0);
    }

    function test_theFedTimeIsCappedAndRunsOut() public {
        liveTimes = true;
        _grow(mainChain, "m", 500);
        assertEq(relay.fedUntil(), block.timestamp + relay.MAX_CREDIT());
        vm.warp(block.timestamp + 3 hours);
        _grow(mainChain, "m", 501);
        assertEq(relay.quarantineEnd(), 0);
        vm.warp(relay.fedUntil() + 1);
        _grow(mainChain, "m", 502);
        assertEq(relay.quarantineEnd(), block.number + relay.QUARANTINE_BLOCKS());
    }

    function test_oneBlockEveryTwoHoursDoesNotKeepTheRelayFed() public {
        uint256 i;
        while (relay.quarantineEnd() == 0 && i < 25) {
            vm.warp(block.timestamp + 2 hours);
            _grow(mainChain, "m", ++i);
        }
        assertLt(i, 6);
    }

    /// Fed time is earned by a tip near the present only. The headers here are timed by height, months behind the clock.
    function test_headersFarBehindTheClockEarnNoFedTime() public {
        uint256 fed = relay.fedUntil();
        uint256 i;
        while (block.timestamp + 30 minutes <= fed) {
            vm.roll(block.number + 150);
            vm.warp(block.timestamp + 30 minutes);
            _grow(mainChain, "m", ++i);
            assertEq(relay.fedUntil(), fed, "an old header adds no fed time");
        }
        assertEq(i, 6);
        assertEq(relay.quarantineEnd(), 0);
        vm.roll(block.number + 150);
        vm.warp(block.timestamp + 30 minutes);
        _grow(mainChain, "m", ++i);
        assertEq(relay.quarantineEnd(), block.number + relay.QUARANTINE_BLOCKS());
    }

    /// One header's own time does not make a tip fresh: the median of the last 11 does.
    function test_freshnessIsReadFromTheMedianTimePast() public {
        liveTimes = true;
        uint256 fed = relay.fedUntil();
        vm.warp(block.timestamp + 1 hours);
        // five live headers on a checkpoint months old: the median of the last 11 is still the checkpoint's time
        _grow(mainChain, "m", 5);
        assertEq(relay.blockTimestamp(mainChain[4]), block.timestamp);
        assertEq(relay.fedUntil(), fed);
        // the sixth makes the median a live header's time
        _grow(mainChain, "m", 6);
        assertEq(relay.fedUntil(), fed + relay.BLOCK_CREDIT());
    }

    /// One real, old header every 30 minutes does not let a running quarantine end on schedule with the relay a day
    /// behind: the relay is quarantined again each time its fed time runs out, and a competing branch that arrives when
    /// the first quarantine's term has passed is dated to the end of the one then running.
    function test_aDripOfOldHeadersKeepsAQuarantineRunning() public {
        vm.warp(block.timestamp + 10 hours);
        _grow(mainChain, "m", 1);
        uint256 end = relay.quarantineEnd();
        assertEq(end, block.number + relay.QUARANTINE_BLOCKS());
        for (uint256 i = 2; i <= 49; ++i) {
            vm.roll(block.number + 150);
            vm.warp(block.timestamp + 30 minutes);
            _grow(mainChain, "m", i);
        }
        assertEq(block.number, end, "the first quarantine's term has passed");
        uint256 running = relay.quarantineEnd();
        assertGe(running, block.number + relay.QUARANTINE_BLOCKS() - 1050, "and one begun in the last three and a half hours runs");
        bytes32[] memory other = _extend(mainChain[40], "other", 12);
        assertEq(relay.tip(), other[11]);
        assertEq(relay.quarantineEnd(), running);
        assertEq(relay.canonicalSince(other[11]), running);
    }

    function test_aSideBranchSubmissionChangesNothingAboutFeeding() public {
        _grow(mainChain, "m", 30);
        uint256 fed = relay.fedUntil();
        vm.warp(block.timestamp + 10 hours);
        _extend(mainChain[10], "short", 5);
        assertEq(relay.fedUntil(), fed);
        assertEq(relay.quarantineEnd(), 0);
    }

    function test_monthsUnfedThenTheLaneRecovers() public {
        _attestedLane();
        vm.roll(900_000);
        vm.warp(block.timestamp + 120 days);
        for (uint256 n = 241; n <= 1041; n += 200) {
            _grow(mainChain, "m", n);
        }
        uint256 end = relay.quarantineEnd();
        assertEq(end, 900_000 + relay.QUARANTINE_BLOCKS());
        vm.roll(end);
        vm.warp(block.timestamp + 2 hours);
        _grow(mainChain, "m", 1053);
        _trySettle();
        _lands(mainChain[1053 - 25]);
    }

    function test_aDeepReorgDoesNotHaltTheLane() public {
        _grow(mainChain, "m", 400);
        gate.noteAnchor();
        vm.roll(1200);
        _grow(side, "s", 420); // replaces every block above the checkpoint
        gate.noteAnchor();
        vm.roll(1299);
        gate.noteAnchor();
        _refused(side[395]);
        vm.roll(1300);
        gate.noteAnchor();
        _lands(side[395]);
    }

    /// However the two branches alternate before a quiet period, one quiet period is enough to attest again.
    function testFuzz_oneQuietPeriodIsEnough(uint256 seed) public {
        _grow(mainChain, "m", 41);
        _grow(side, "s", 41);
        for (uint256 k; k < 6; ++k) {
            seed = uint256(keccak256(abi.encode(seed, k)));
            vm.roll(block.number + 1 + seed % 90);
            if (seed & 0x100 != 0) _grow(mainChain, "m", _max(side.length, mainChain.length) + 1);
            else _grow(side, "s", _max(side.length, mainChain.length) + 1);
            if (seed & 0x200 != 0) gate.noteAnchor();
        }
        gate.noteAnchor();
        vm.roll(block.number + 100);
        gate.noteAnchor();
        vm.roll(block.number + 100);
        gate.noteAnchor();
        bytes32 matured = relay.tip();
        for (uint256 i; i < 24; ++i) {
            matured = relay.blockParent(matured);
        }
        _lands(matured);
    }

    function _max(uint256 x, uint256 y) internal pure returns (uint256) {
        return x > y ? x : y;
    }
}

contract RelayCheckingScript is DeployBridgeGate {
    function checkRelay(address r) external view {
        _checkRelay(r);
    }
}

/// The production relay (proof of work enforced) seeded by the deploy script from real mainnet headers.
contract DeployHeaderRelayTest is Test {
    DeployHeaderRelay script;
    bytes epochHeaders;
    bytes nextHeaders;
    uint256 constant HEIGHT = 876_980;
    uint256 constant WORK = 1 << 96;

    function setUp() public {
        script = new DeployHeaderRelay();
        string memory path = "./test/fixtures/header-relay-mainnet.txt";
        epochHeaders = vm.parseBytes(string.concat("0x", vm.readLine(path)));
        nextHeaders = vm.parseBytes(string.concat("0x", vm.readLine(path)));
        vm.closeFile(path);
        vm.warp(1_760_000_000);
        vm.roll(5000);
    }

    /// The relay's address for one deployer and tag, computed apart from this script from CreateX's CREATE3 rules.
    function test_theRelayAddressIsPinned() public view {
    assertEq(script.predictRelay(0x1111111111111111111111111111111111111111, "v1"), 0x11174c53E491Bc8F32Ff0515271d47Fe8c2eA690);
    }

    /// DeployBridgeGate's default header relay is the address this script lands it at.
    function test_theGateScriptPredictsTheSameRelay() public {
    DeployBridgeGate gate = new DeployBridgeGate();
    address[3] memory ds = [address(0x1111111111111111111111111111111111111111), makeAddr("deployer"), address(this)];
    string[2] memory tags = ["v1", "alpha"];
    for (uint256 i; i < 3; ++i) {
    for (uint256 j; j < 2; ++j) {
    assertEq(script.predictRelay(ds[i], tags[j]), gate.predict(ds[i], gate.saltOf(ds[i], tags[j], "header-relay")));
    }
    }
    }

    function _deploy() internal returns (BitcoinHeaderRelay r) {
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory h, uint32[] memory t) =
            script.checkpointFrom(epochHeaders, HEIGHT, WORK);
        bytes memory init = script.initCode(c, h, t);
        address at;
        assembly ("memory-safe") {
            at := create(0, add(init, 32), mload(init))
        }
        assertTrue(at != address(0));
        script.check(at, c, h, t, true);
        r = BitcoinHeaderRelay(at);
    }

    function test_seedsFromMainnetHeadersAndFollowsThem() public {
        BitcoinHeaderRelay r = _deploy();
        bytes32 anchor = r.anchorTip();
        assertEq(r.canonicalSince(anchor), 5000);
        vm.roll(5007);
        r.advanceTip(nextHeaders);
        assertEq(r.tipHeight(), HEIGHT + 20);
        assertEq(r.canonicalSince(anchor), 5000);
        assertEq(r.canonicalSince(r.tip()), 5007);
    }

    function test_aHeaderWithoutItsProofOfWorkIsRefused() public {
        BitcoinHeaderRelay r = _deploy();
        nextHeaders[76] = bytes1(uint8(nextHeaders[76]) ^ 1); // the first header's nonce
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidPoW.selector);
        r.advanceTip(nextHeaders);
    }

    function _slice(uint256 from, uint256 to) internal view returns (bytes memory out) {
        out = new bytes((to - from) * 80);
        for (uint256 k; k < out.length; ++k) {
            out[k] = epochHeaders[from * 80 + k];
        }
    }

    function test_theCheckpointTakesItsValuesFromTheRightHeaders() public view {
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory h, uint32[] memory t) =
            script.checkpointFrom(epochHeaders, HEIGHT, WORK);
        assertEq(c.epochStart, 876_960);
        bytes memory first = _slice(0, 1);
        assertEq(c.epochStartTimestamp, uint8(first[68]) | uint256(uint8(first[69])) << 8 | uint256(uint8(first[70])) << 16 | uint256(uint8(first[71])) << 24);
        assertEq(c.hash, sha256(abi.encodePacked(sha256(_slice(20, 21)))));
        for (uint256 i; i < 10; ++i) {
            bytes memory hd = _slice(19 - i, 20 - i);
            assertEq(h[i], sha256(abi.encodePacked(sha256(hd))));
            assertEq(t[i], uint8(hd[68]) | uint32(uint8(hd[69])) << 8 | uint32(uint8(hd[70])) << 16 | uint32(uint8(hd[71])) << 24);
        }
    }

    function test_checkpointHeadersMustLink() public {
        bytes memory swapped = bytes.concat(epochHeaders);
        for (uint256 i; i < 80; ++i) {
            (swapped[5 * 80 + i], swapped[6 * 80 + i]) = (epochHeaders[6 * 80 + i], epochHeaders[5 * 80 + i]);
        }
        vm.expectRevert(bytes("the checkpoint headers do not link"));
        script.checkpointFrom(swapped, HEIGHT, WORK);
    }

    function test_checkpointHeadersMustReachTheEpochsFirstBlock() public {
        bytes memory reason = bytes("RELAY_EPOCH_HEADERS must run from the epoch's first block to RELAY_ANCHOR_HEIGHT");
        bytes memory short_ = _slice(1, 21);
        vm.expectRevert(reason);
        script.checkpointFrom(short_, HEIGHT, WORK);
        bytes memory other = bytes.concat(_slice(7, 8), _slice(10, 21));
        vm.expectRevert(reason);
        script.checkpointFrom(other, HEIGHT, WORK);
        bytes memory unlinked = bytes.concat(_slice(7, 8), _slice(1, 21));
        vm.expectRevert(bytes("the checkpoint headers do not link"));
        script.checkpointFrom(unlinked, HEIGHT, WORK);
    }

    function test_checkpointHeadersMustCarryTheirWork() public {
        epochHeaders[76] = bytes1(uint8(epochHeaders[76]) ^ 1);
        vm.expectRevert(bytes("a header does not meet its own proof of work"));
        script.checkpointFrom(epochHeaders, HEIGHT, WORK);
    }

    function test_checkpointHeightMustLeaveRoomInItsEpoch() public {
        vm.expectRevert(bytes("RELAY_ANCHOR_HEIGHT must be 10..2014 blocks into its epoch"));
        script.checkpointFrom(epochHeaders, 876_965, WORK);
        vm.expectRevert(bytes("RELAY_ANCHOR_HEIGHT must be 10..2014 blocks into its epoch"));
        script.checkpointFrom(epochHeaders, 876_960 + 2015, WORK);
    }

    function test_theGateScriptTakesOnlyThisRelay() public {
        RelayCheckingScript g = new RelayCheckingScript();
        g.checkRelay(address(_deploy()));
        address mock = address(new MockGateRelay(10));
        vm.expectRevert(bytes("the header relay is not this build's BitcoinHeaderRelay"));
        g.checkRelay(mock);
    }
}
