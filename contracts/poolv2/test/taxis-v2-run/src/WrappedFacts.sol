// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {BitcoinLightRelay} from "./BitcoinLightRelay.sol";

// Bounded regtest SPV. The guest proves transaction membership and spends.
// No caller-provided flag, output digest, txid or Merkle root is authoritative.
import {BridgeSP1VerifierDEV} from "./BridgeSP1VerifierDEV.sol";

contract WrappedFacts {
    BridgeSP1VerifierDEV public immutable verifier;
    bytes32 public immutable programKey;
    BitcoinLightRelay public immutable relay;
    uint256 public constant AFTER = 5;
    uint256 public constant WAIT = 3; // local Ethereum blocks after attaining depth
    mapping(bytes32 => uint256) public noted;
    error BadEvidence();

    constructor(BitcoinLightRelay r, bytes32 key) {
        if (key == 0) revert BadEvidence();
        verifier = new BridgeSP1VerifierDEV();
        programKey = key;
        require(r.initialized() && r.historySeeded());
        relay = r;
    }

    function hh(bytes memory x) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(x)));
    }

    function note(bytes calldata headers, uint256 height) external {
        relay.verifyBlock(headers, height, AFTER);
        bytes32 anchor = hh(headers[400:480]);
        if (noted[anchor] == 0) noted[anchor] = block.number;
    }

    function check(bytes calldata hs, uint256 height) private view returns (bytes32) {
        bytes32 root = relay.verifyBlock(hs, height, AFTER);
        uint256 observedAt = noted[hh(hs[400:480])];
        if (observedAt == 0 || block.number < observedAt + WAIT) {
            revert BadEvidence();
        }
        return root;
    }

    function le(bytes calldata x, uint256 p, uint256 n) private pure returns (uint256 v) {
        for (uint256 i; i < n; i++) {
            v |= uint256(uint8(x[p + i])) << (8 * i);
        }
    }

    function compact(bytes calldata x, uint256 p) private pure returns (uint256 n, uint256 next) {
        n = uint8(x[p]);
        if (n < 253) return (n, p + 1);
        if (n != 253) revert BadEvidence();
        n = le(x, p + 1, 2);
        if (n < 253) revert BadEvidence();
        next = p + 3;
    }

    // No marker/flag or witness in stripped Bitcoin serialization.
    // Returns whether any input spends prev:0, and the first output offset.
    function parse(bytes calldata x, bytes32 prev) private pure returns (bool spends, uint256 start, uint256 outputs) {
        if (x.length == 64) revert BadEvidence();
        (uint256 count, uint256 p) = compact(x, 4);
        if (count == 0) revert BadEvidence();
        for (uint256 i; i < count; i++) {
            if (bytes32(x[p:p + 32]) == prev && bytes4(x[p + 32:p + 36]) == 0) {
                spends = true;
            }
            (uint256 size, uint256 q) = compact(x, p + 36);
            p = q + size + 4;
        }
        (outputs, p) = compact(x, p);
        start = p;
        if (outputs == 0) revert BadEvidence();
        for (uint256 i; i < outputs; i++) {
            (uint256 size, uint256 q) = compact(x, p + 8);
            p = q + size;
        }
        if (p + 4 != x.length) revert BadEvidence();
    }

    struct Evidence {
        bytes headers;
        uint256 height;
        bytes raw;
        bytes proof;
    }

    function journal(uint8 mode, bytes32 prev, bytes32 id, bytes calldata headers) public pure returns (bytes memory) {
        if (mode > 1 || headers.length < 480 || headers.length > 1920 || headers.length % 80 != 0) {
            revert BadEvidence();
        }
        return abi.encodePacked("PXF1", mode, prev, id, sha256(headers));
    }

    function admit(Evidence calldata d, bytes32 output, bytes32 tag)
        external
        view
        returns (bytes32 id, bytes32 anchor)
    {
        check(d.headers, d.height);
        if (d.height + d.headers.length / 80 != relay.tipHeight() + 1) revert BadEvidence();
        anchor = hh(d.headers[:80]);
        bytes calldata funding = d.raw;
        id = hh(funding);
        (, uint256 o, uint256 count) = parse(funding, id);
        // vout 0 P2TR, vout 1 OP_RETURN PUSH32 reservation, optional change
        if (
            count < 2 || count > 3 || le(funding, o, 8) != 10000000 || bytes3(funding[o + 8:o + 11]) != hex"225120"
                || bytes32(funding[o + 11:o + 43]) != output || le(funding, o + 43, 8) != 0
                || bytes3(funding[o + 51:o + 54]) != hex"226a20" || bytes32(funding[o + 54:o + 86]) != tag
        ) revert BadEvidence();
        verifier.verifyProof(programKey, journal(0, id, id, d.headers), d.proof);
    }

    function settle(Evidence calldata s, bytes32 prev, bytes32 funded)
        external
        view
        returns (bytes32 id, bytes32 anchor)
    {
        check(s.headers, s.height);
        anchor = hh(s.headers[:80]);
        uint256 h = relay.blockHeight(funded);
        if (h == 0 || h >= s.height || s.height - h > 2016) {
            revert BadEvidence();
        }
        bytes32 cursor = anchor;
        for (uint256 i = s.height; i > h; i--) {
            cursor = relay.blockParent(cursor);
        }
        if (cursor != funded) revert BadEvidence();
        id = hh(s.raw);
        verifier.verifyProof(programKey, journal(1, prev, id, s.headers), s.proof);
    }

    function approved(bytes32 prev, bytes32 key) external pure returns (bytes32) {
        return hh(
            abi.encodePacked(hex"0200000001", prev, hex"0000000000fdffffff015021980000000000225120", key, hex"00000000")
        );
    }
}
