// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, Vm} from "forge-std/Test.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../../src/BitcoinHeaderRelay.sol";
import {UnpackedRelay, UnpackedRelayBase} from "./RelayUnpacked.sol";

/// Every external function of the relay.
interface IRelay {
    function EPOCH_LENGTH() external view returns (uint256);
    function TARGET_TIMESPAN() external view returns (uint256);
    function MAX_TARGET() external view returns (uint256);
    function BLOCK_CREDIT() external view returns (uint256);
    function MAX_CREDIT() external view returns (uint256);
    function FRESH_WINDOW() external view returns (uint256);
    function QUARANTINE_BLOCKS() external view returns (uint256);
    function genesisEpoch() external view returns (uint256);
    function epochStartTs(bytes32) external view returns (uint32);
    function tip() external view returns (bytes32);
    function tipHeight() external view returns (uint256);
    function tipWork() external view returns (uint256);
    function blockParent(bytes32) external view returns (bytes32);
    function blockWork(bytes32) external view returns (uint256);
    function blockHeight(bytes32) external view returns (uint256);
    function blockTimestamp(bytes32) external view returns (uint32);
    function blockTarget(bytes32) external view returns (uint256);
    function anchorTip() external view returns (bytes32);
    function blockJump(bytes32) external view returns (bytes32);
    function fedUntil() external view returns (uint64);
    function quarantineEnd() external view returns (uint64);
    function advanceTip(bytes calldata headers) external;
    function canonicalSince(bytes32) external view returns (uint256);
    function ancestorAt(bytes32, uint256) external view returns (bytes32);
    function verifyBlock(bytes calldata headers, uint256 blockHeight_, uint256 confirmations) external view returns (bytes32);
}

/// Read-only windows onto a relay's internals, the same on every harness below.
interface IWindows {
    function x_tipChangeCount() external view returns (uint256);
    function x_tipChange(uint256 i) external view returns (uint128, uint128);
    function x_mtp(bytes32 h) external view returns (uint32);
    function x_bitsToTarget(uint32 bits) external view returns (uint256);
    function x_targetToCompact(uint256 target) external pure returns (uint32);
    function x_retarget(uint256 oldTarget, uint256 firstTs, uint256 lastTs) external view returns (uint256);
    function x_work(uint256 target) external pure returns (uint256);
}

/// The packed relay as deployed (nothing overridden), with the windows.
contract PackedX is BitcoinHeaderRelay {
    constructor(uint256 m, Checkpoint memory c, bytes32[] memory h, uint32[] memory t) BitcoinHeaderRelay(m, c, h, t) {}

    function x_tipChangeCount() external view returns (uint256) {
        return tipChangeCount;
    }

    function x_tipChange(uint256 i) external view returns (uint128, uint128) {
        return (tipChanges[i].forkHeight, tipChanges[i].ethBlock);
    }

    function x_mtp(bytes32 h) external view returns (uint32) {
        return _medianTimePast(h);
    }

    function x_bitsToTarget(uint32 bits) external view returns (uint256) {
        return _bitsToTarget(bits);
    }

    function x_targetToCompact(uint256 target) external pure returns (uint32) {
        return _targetToCompact(target);
    }

    function x_retarget(uint256 oldTarget, uint256 firstTs, uint256 lastTs) external view returns (uint256) {
        return _retargetTarget(oldTarget, firstTs, lastTs);
    }

    function x_work(uint256 target) external pure returns (uint256) {
        return _workFromTarget(target);
    }

    function x_targetOf(uint32 bits) external pure returns (uint256) {
        return _targetOf(bits);
    }
}

/// The relay before the change as deployed (nothing overridden), with the windows.
contract UnpackedX is UnpackedRelay {
    constructor(uint256 m, Checkpoint memory c, bytes32[] memory h, uint32[] memory t) UnpackedRelay(m, c, h, t) {}

    function x_tipChangeCount() external view returns (uint256) {
        return tipChangeCount;
    }

    function x_tipChange(uint256 i) external view returns (uint128, uint128) {
        return (tipChanges[i].forkHeight, tipChanges[i].ethBlock);
    }

    function x_mtp(bytes32 h) external view returns (uint32) {
        return _medianTimePast(h);
    }

    function x_bitsToTarget(uint32 bits) external view returns (uint256) {
        return _bitsToTarget(bits);
    }

    function x_targetToCompact(uint256 target) external pure returns (uint32) {
        return _targetToCompact(target);
    }

    function x_retarget(uint256 oldTarget, uint256 firstTs, uint256 lastTs) external view returns (uint256) {
        return _retargetTarget(oldTarget, firstTs, lastTs);
    }

    function x_work(uint256 target) external pure returns (uint256) {
        return _workFromTarget(target);
    }
}

/// The packed relay with only the proof-of-work hash comparison switched off, so a test can make headers at any target.
contract PackedUnminedX is BitcoinHeaderRelayBase {
    constructor(uint256 m, Checkpoint memory c, bytes32[] memory h, uint32[] memory t) BitcoinHeaderRelayBase(m, c, h, t) {}

    function _verifyPow(bytes32, uint256) internal view override {}

    function x_tipChangeCount() external view returns (uint256) {
        return tipChangeCount;
    }

    function x_tipChange(uint256 i) external view returns (uint128, uint128) {
        return (tipChanges[i].forkHeight, tipChanges[i].ethBlock);
    }

    function x_mtp(bytes32 h) external view returns (uint32) {
        return _medianTimePast(h);
    }

    function x_bitsToTarget(uint32 bits) external view returns (uint256) {
        return _bitsToTarget(bits);
    }

    function x_targetToCompact(uint256 target) external pure returns (uint32) {
        return _targetToCompact(target);
    }

    function x_retarget(uint256 oldTarget, uint256 firstTs, uint256 lastTs) external view returns (uint256) {
        return _retargetTarget(oldTarget, firstTs, lastTs);
    }

    function x_work(uint256 target) external pure returns (uint256) {
        return _workFromTarget(target);
    }

    function x_targetOf(uint32 bits) external pure returns (uint256) {
        return _targetOf(bits);
    }
}

/// The relay before the change with only the proof-of-work hash comparison switched off.
contract UnpackedUnminedX is UnpackedRelayBase {
    constructor(uint256 m, Checkpoint memory c, bytes32[] memory h, uint32[] memory t) UnpackedRelayBase(m, c, h, t) {}

    function _verifyPow(bytes32, uint256) internal view override {}

    function x_tipChangeCount() external view returns (uint256) {
        return tipChangeCount;
    }

    function x_tipChange(uint256 i) external view returns (uint128, uint128) {
        return (tipChanges[i].forkHeight, tipChanges[i].ethBlock);
    }

    function x_mtp(bytes32 h) external view returns (uint32) {
        return _medianTimePast(h);
    }

    function x_bitsToTarget(uint32 bits) external view returns (uint256) {
        return _bitsToTarget(bits);
    }

    function x_targetToCompact(uint256 target) external pure returns (uint32) {
        return _targetToCompact(target);
    }

    function x_retarget(uint256 oldTarget, uint256 firstTs, uint256 lastTs) external view returns (uint256) {
        return _retargetTarget(oldTarget, firstTs, lastTs);
    }

    function x_work(uint256 target) external pure returns (uint256) {
        return _workFromTarget(target);
    }
}

/// Two relays built from the same arguments, `o` from the source before the change and `n` from the packed source, and the
/// means to drive both with one input and hold them to the same answer: the same success or the same revert bytes, the same
/// events, and after it the same bytes from every view.
abstract contract Pair is Test {
    address internal o;
    address internal n;
    /// whether `o` and `n` carry the windows (`IWindows`)
    bool internal windows;
    uint256 internal cpH;
    uint256 internal tipH;

    uint256 internal nViews; // view calls answered alike
    uint256 internal nSends; // state-changing calls answered alike
    uint256 internal nEvents; // events emitted alike

    function _create(bytes memory init) internal returns (address at, bytes memory err) {
        assembly ("memory-safe") {
            at := create(0, add(init, 32), mload(init))
            if iszero(at) {
                err := mload(0x40)
                mstore(err, returndatasize())
                returndatacopy(add(err, 32), 0, returndatasize())
                mstore(0x40, add(add(err, 32), and(add(returndatasize(), 31), not(31))))
            }
        }
    }

    /// Deploys both with `args`; true if both constructors accepted. Both must accept or both refuse with the same bytes.
    function _deploy(bytes memory oldCode, bytes memory newCode, bytes memory args) internal returns (bool) {
        vm.recordLogs();
        (address a, bytes memory ea) = _create(bytes.concat(oldCode, args));
        Vm.Log[] memory la = vm.getRecordedLogs();
        (address b, bytes memory eb) = _create(bytes.concat(newCode, args));
        Vm.Log[] memory lb = vm.getRecordedLogs();
        assertEq(a != address(0), b != address(0), "constructor: one accepted, the other refused");
        assertEq(ea, eb, "constructor: errors differ");
        _sameLogs(la, lb);
        (o, n) = (a, b);
        ++nSends;
        return a != address(0);
    }

    function _sameLogs(Vm.Log[] memory a, Vm.Log[] memory b) internal {
        assertEq(a.length, b.length, "number of events");
        for (uint256 i; i < a.length; ++i) {
            assertEq(abi.encode(a[i].topics), abi.encode(b[i].topics), "event topics");
            assertEq(a[i].data, b[i].data, "event data");
        }
        nEvents += a.length;
    }

    function _send(bytes memory data) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = o.call(data);
        Vm.Log[] memory lo = vm.getRecordedLogs();
        (bool ok2, bytes memory ret2) = n.call(data);
        Vm.Log[] memory ln = vm.getRecordedLogs();
        assertEq(ok, ok2, "one relay accepted the call, the other refused it");
        assertEq(ret, ret2, "return or revert bytes differ");
        _sameLogs(lo, ln);
        ++nSends;
    }

    function _v(bytes memory data) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = o.staticcall(data);
        (bool ok2, bytes memory ret2) = n.staticcall(data);
        if (ok != ok2 || keccak256(ret) != keccak256(ret2)) {
            emit log_named_bytes("view call", data);
            emit log_named_bytes("unpacked answered", ret);
            emit log_named_bytes("packed answered", ret2);
            assertEq(ok, ok2, "a view succeeded on one relay and reverted on the other");
            assertEq(ret, ret2, "a view answered differently");
        }
        ++nViews;
    }

    function _sel(bytes memory ret) internal pure returns (bytes4 s) {
        if (ret.length >= 4) {
            assembly ("memory-safe") {
                s := mload(add(ret, 32))
            }
        }
    }

    /// The constants and the immutable.
    function _constants() internal {
        _v(abi.encodeCall(IRelay.EPOCH_LENGTH, ()));
        _v(abi.encodeCall(IRelay.TARGET_TIMESPAN, ()));
        _v(abi.encodeCall(IRelay.MAX_TARGET, ()));
        _v(abi.encodeCall(IRelay.BLOCK_CREDIT, ()));
        _v(abi.encodeCall(IRelay.MAX_CREDIT, ()));
        _v(abi.encodeCall(IRelay.FRESH_WINDOW, ()));
        _v(abi.encodeCall(IRelay.QUARANTINE_BLOCKS, ()));
        // a selector neither has, and a plain transfer
        _v(abi.encodeWithSignature("blockRecord(bytes32)", bytes32(0)));
        _v(abi.encodeWithSignature("owner()"));
        _v("");
    }

    /// Everything the relay holds that is not per block. With the windows, the tip-change records too: all of them when
    /// `allRecords`, else the first, the newest and a few between.
    function _globals(bool allRecords, uint256 r) internal {
        _v(abi.encodeCall(IRelay.tip, ()));
        (, bytes memory th) = _v(abi.encodeCall(IRelay.tipHeight, ()));
        tipH = abi.decode(th, (uint256));
        _v(abi.encodeCall(IRelay.tipWork, ()));
        _v(abi.encodeCall(IRelay.anchorTip, ()));
        _v(abi.encodeCall(IRelay.genesisEpoch, ()));
        _v(abi.encodeCall(IRelay.fedUntil, ()));
        _v(abi.encodeCall(IRelay.quarantineEnd, ()));
        if (!windows) return;
        (, bytes memory c) = _v(abi.encodeCall(IWindows.x_tipChangeCount, ()));
        uint256 cnt = abi.decode(c, (uint256));
        if (allRecords || cnt <= 12) {
            // two past the count as well: a dead record is storage like any other
            for (uint256 i; i < cnt + 2; ++i) {
                _v(abi.encodeCall(IWindows.x_tipChange, (i)));
            }
        } else {
            _v(abi.encodeCall(IWindows.x_tipChange, (0)));
            for (uint256 i = cnt - 4; i < cnt + 2; ++i) {
                _v(abi.encodeCall(IWindows.x_tipChange, (i)));
            }
            for (uint256 i; i < 4; ++i) {
                _v(abi.encodeCall(IWindows.x_tipChange, (uint256(keccak256(abi.encode(r, i))) % cnt)));
            }
        }
    }

    /// Every per-block view for `h`: the seven getters, `canonicalSince`, the median time past, and `ancestorAt` at its own
    /// height, around it, at and below the checkpoint, at the tip's height and at a height picked by `r`.
    function _hash(bytes32 h, uint256 r) internal {
        _v(abi.encodeCall(IRelay.blockParent, (h)));
        _v(abi.encodeCall(IRelay.blockJump, (h)));
        _v(abi.encodeCall(IRelay.blockWork, (h)));
        (, bytes memory hb) = _v(abi.encodeCall(IRelay.blockHeight, (h)));
        _v(abi.encodeCall(IRelay.blockTimestamp, (h)));
        _v(abi.encodeCall(IRelay.blockTarget, (h)));
        _v(abi.encodeCall(IRelay.epochStartTs, (h)));
        _v(abi.encodeCall(IRelay.canonicalSince, (h)));
        if (windows) _v(abi.encodeCall(IWindows.x_mtp, (h)));
        uint256 hh = abi.decode(hb, (uint256));
        _v(abi.encodeCall(IRelay.ancestorAt, (h, hh)));
        _v(abi.encodeCall(IRelay.ancestorAt, (h, hh + 1)));
        if (hh != 0) _v(abi.encodeCall(IRelay.ancestorAt, (h, hh - 1)));
        _v(abi.encodeCall(IRelay.ancestorAt, (h, cpH)));
        _v(abi.encodeCall(IRelay.ancestorAt, (h, cpH - 1)));
        _v(abi.encodeCall(IRelay.ancestorAt, (h, tipH)));
        _v(abi.encodeCall(IRelay.ancestorAt, (h, 0)));
        _v(abi.encodeCall(IRelay.ancestorAt, (h, cpH - 1 + r % (tipH + 3 - cpH))));
    }
}

library Bytes80 {
    function le(uint32 v) internal pure returns (bytes4) {
        return bytes4(uint32((v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24)));
    }

    function at(bytes memory all, uint256 i) internal pure returns (bytes memory h) {
        h = new bytes(80);
        assembly ("memory-safe") {
            mcopy(add(h, 32), add(add(all, 32), mul(i, 80)), 80)
        }
    }

    function slice(bytes memory all, uint256 from, uint256 count) internal pure returns (bytes memory out) {
        out = new bytes(count * 80);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(all, 32), mul(from, 80)), mul(count, 80))
        }
    }

    function hash(bytes memory h) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(h)));
    }

    /// the hash as the number Bitcoin compares with the target
    function asNumber(bytes32 h) internal pure returns (uint256 r) {
        for (uint256 k; k < 32; ++k) {
            r |= uint256(uint8(h[k])) << (8 * k);
        }
    }

    function le32(bytes memory h, uint256 off) internal pure returns (uint32) {
        return uint32(uint8(h[off])) | uint32(uint8(h[off + 1])) << 8 | uint32(uint8(h[off + 2])) << 16 | uint32(uint8(h[off + 3])) << 24;
    }

    /// what one call costs as a transaction on top of its execution: the base, and the calldata by EIP-2028
    function intrinsic(bytes memory data) internal pure returns (uint256 g) {
        g = 21000;
        for (uint256 i; i < data.length; ++i) {
            g += data[i] == 0 ? 4 : 16;
        }
    }
}
