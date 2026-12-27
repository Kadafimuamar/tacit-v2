// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {BitcoinLightRelay} from "./BitcoinLightRelay.sol";

/// Bounded regtest SPV. All hashes use raw Bitcoin byte order.
/// No caller-provided flag, output digest, txid or Merkle root is authoritative.
contract BitcoinFacts {
    BitcoinLightRelay public immutable relay;
    uint public constant AFTER = 5;
    uint public constant WAIT = 3; // local Ethereum blocks after attaining depth
    mapping(bytes32 => uint) public noted;
    error BadEvidence();
    constructor(BitcoinLightRelay r) {
        require(r.initialized() && r.historySeeded());
        relay = r;
    }
    function hh(bytes memory x) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(x)));
    }
    function note(bytes calldata headers, uint height) external {
        relay.verifyBlock(headers, height, AFTER);
        bytes32 anchor = hh(headers[400:480]);
        if (noted[anchor] == 0) noted[anchor] = block.number;
    }
    function check(
        bytes calldata hs,
        uint height
    ) private view returns (bytes32) {
        bytes32 root = relay.verifyBlock(hs, height, AFTER);
        uint observedAt = noted[hh(hs[400:480])];
        if (observedAt == 0 || block.number < observedAt + WAIT)
            revert BadEvidence();
        return root;
    }
    function le(
        bytes calldata x,
        uint p,
        uint n
    ) private pure returns (uint v) {
        for (uint i; i < n; i++) v |= uint(uint8(x[p + i])) << (8 * i);
    }
    function compact(
        bytes calldata x,
        uint p
    ) private pure returns (uint n, uint next) {
        n = uint8(x[p]);
        if (n < 253) return (n, p + 1);
        if (n != 253) revert BadEvidence();
        n = le(x, p + 1, 2);
        if (n < 253) revert BadEvidence();
        next = p + 3;
    }
    // No marker/flag or witness in stripped Bitcoin serialization.
    // Returns whether any input spends prev:0, and the first output offset.
    function parse(
        bytes calldata x,
        bytes32 prev
    ) private pure returns (bool spends, uint start, uint outputs) {
        if (x.length == 64) revert BadEvidence();
        (uint count, uint p) = compact(x, 4);
        if (count == 0) revert BadEvidence();
        for (uint i; i < count; i++) {
            if (bytes32(x[p:p + 32]) == prev && bytes4(x[p + 32:p + 36]) == 0)
                spends = true;
            (uint size, uint q) = compact(x, p + 36);
            p = q + size + 4;
        }
        (outputs, p) = compact(x, p);
        start = p;
        if (outputs == 0) revert BadEvidence();
        for (uint i; i < outputs; i++) {
            (uint size, uint q) = compact(x, p + 8);
            p = q + size;
        }
        if (p + 4 != x.length) revert BadEvidence();
    }
    function rootOf(bytes32[] memory ids) private pure returns (bytes32) {
        uint n = ids.length;
        if (n == 0) revert BadEvidence();
        while (n > 1) {
            for (uint i; i < n; i += 2) {
                bytes32 a = ids[i];
                bytes32 b = i + 1 < n ? ids[i + 1] : a;
                if (i + 1 < n && a == b) revert BadEvidence();
                ids[i / 2] = hh(abi.encodePacked(a, b));
            }
            n = (n + 1) / 2;
        }
        return ids[0];
    }
    struct Deposit {
        bytes headers;
        uint height;
        bytes[][] stripped;
        uint position;
    }
    function admit(
        Deposit calldata d,
        bytes32 output,
        bytes32 tag
    ) external view returns (bytes32 id, bytes32 anchor) {
        check(d.headers, d.height);
        uint n = d.stripped.length;
        if (
            n > 24 ||
            d.headers.length != 80 * n ||
            d.height + n != relay.tipHeight() + 1 ||
            d.position == 0
        ) revert BadEvidence();
        anchor = hh(d.headers[:80]);
        bytes calldata funding = d.stripped[0][d.position];
        id = hh(funding);
        (, uint o, uint count) = parse(funding, id);
        // vout 0 P2TR, vout 1 OP_RETURN PUSH32 reservation, optional change
        if (
            count < 2 ||
            count > 3 ||
            le(funding, o, 8) != 10000000 ||
            bytes3(funding[o + 8:o + 11]) != hex"225120" ||
            bytes32(funding[o + 11:o + 43]) != output ||
            le(funding, o + 43, 8) != 0 ||
            bytes3(funding[o + 51:o + 54]) != hex"226a20" ||
            bytes32(funding[o + 54:o + 86]) != tag
        ) revert BadEvidence();
        for (uint i; i < n; i++) {
            bytes[] calldata txs = d.stripped[i];
            bytes32[] memory ids = new bytes32[](txs.length);
            for (uint j; j < txs.length; j++) {
                (bool spent, , ) = parse(txs[j], id);
                if (spent) revert BadEvidence();
                ids[j] = hh(txs[j]);
            }
            if (rootOf(ids) != bytes32(d.headers[80 * i + 36:80 * i + 68]))
                revert BadEvidence();
        }
    }
    struct Spend {
        bytes headers;
        uint height;
        bytes raw;
        bytes32[] siblings;
        uint position;
    }
    function settle(
        Spend calldata s,
        bytes32 prev,
        bytes32 funded
    ) external view returns (bytes32 id, bytes32 anchor) {
        bytes32 root = check(s.headers, s.height);
        anchor = hh(s.headers[:80]);
        uint h = relay.blockHeight(funded);
        if (h == 0 || h >= s.height || s.height - h > 2016)
            revert BadEvidence();
        bytes32 cursor = anchor;
        for (uint i = s.height; i > h; i--) cursor = relay.blockParent(cursor);
        if (cursor != funded) revert BadEvidence();
        (bool spends, , ) = parse(s.raw, prev);
        uint idx = s.position;
        if (!spends || idx == 0 || s.siblings.length > 32) revert BadEvidence();
        id = hh(s.raw);
        bytes32 t = id;
        for (uint j; j < s.siblings.length; j++) {
            bytes32 sibling = s.siblings[j];
            if (t == sibling && idx % 2 == 1) revert BadEvidence();
            t = idx % 2 == 1
                ? hh(abi.encodePacked(sibling, t))
                : hh(abi.encodePacked(t, sibling));
            idx >>= 1;
        }
        if (idx != 0 || t != root) revert BadEvidence();
    }
    function approved(
        bytes32 prev,
        bytes32 key
    ) external pure returns (bytes32) {
        return
            hh(
                abi.encodePacked(
                    hex"0200000001",
                    prev,
                    hex"0000000000fdffffff015021980000000000225120",
                    key,
                    hex"00000000"
                )
            );
    }
}
