// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {IGateRelay} from "../src/GateInterfaces.sol";

/// One straight chain whose dates a test sets block by block. A date of zero is "no date": the real relay gives one to
/// every block on its tip's chain, so only a stand-in can show `stood` a canonical block without one.
contract DatedRelay is IGateRelay {
    uint256 public constant BASE = 800_000;
    bytes32[] public chain;
    mapping(bytes32 => uint256) public heightOf;
    mapping(bytes32 => uint256) public sinceOf;

    constructor(uint256 n) {
        for (uint256 i; i < n; ++i) {
            bytes32 h = keccak256(abi.encode("btc", i));
            heightOf[h] = BASE + i;
            sinceOf[h] = 1;
            chain.push(h);
        }
    }

    function at(uint256 i) external view returns (bytes32) {
        return chain[i];
    }

    function setSince(bytes32 h, uint256 ethBlock) external {
        sinceOf[h] = ethBlock;
    }

    function canonicalSince(bytes32 h) external view override returns (uint256) {
        return sinceOf[h];
    }

    function tip() external view override returns (bytes32) {
        return chain[chain.length - 1];
    }

    function blockParent(bytes32 h) external view override returns (bytes32) {
        uint256 height = heightOf[h];
        return height <= BASE ? bytes32(0) : chain[height - BASE - 1];
    }

    function blockHeight(bytes32 h) external view override returns (uint256) {
        return heightOf[h];
    }

    function ancestorAt(bytes32 h, uint256 height) external view override returns (bytes32) {
        uint256 cur = heightOf[h];
        if (cur == 0 || height > cur || height < BASE) return bytes32(0);
        return chain[height - BASE];
    }
}

/// `GateAncestry.stood` against a relay whose dates the test controls.
contract GateAncestryTest is Test {
    uint256 constant N = 400;
    uint256 constant CONFIRMATIONS = 144;
    GateAncestry a;
    DatedRelay r;
    bytes32 matured;
    bytes32 anchor;
    bytes32 confirming;

    function setUp() public {
        a = new GateAncestry();
        r = new DatedRelay(N);
        matured = r.at(N - 1 - CONFIRMATIONS); // the tip walked back 144 parents
        anchor = r.at(N - 1 - CONFIRMATIONS - 10);
        confirming = r.at(N - 1 - 10); // as far above the anchor as the tip is above the matured anchor
    }

    function _stood(uint256 notAfter) internal view returns (bool) {
        return a.stood(IGateRelay(address(r)), anchor, matured, 144, notAfter);
    }

    /// The date read is the confirming block's: on or before `notAfter` the anchor stood, after it the anchor did not.
    function test_stoodReadsTheDateOfTheBlockThatConfirmsTheAnchor() public {
        assertTrue(_stood(900));
        r.setSince(confirming, 900);
        assertTrue(_stood(900));
        r.setSince(confirming, 901);
        assertFalse(_stood(900));
        // the anchor's own date is not what is read
        r.setSince(confirming, 900);
        r.setSince(anchor, 5000);
        assertTrue(_stood(900));
    }

    /// A relay that holds no date for the confirming block has not shown the anchor buried: zero is not "since the
    /// beginning", so the anchor has not stood, whatever `notAfter` is.
    function test_stoodIsFalseWhenTheConfirmingBlockHasNoDate() public {
        r.setSince(confirming, 0);
        assertFalse(_stood(900));
        assertFalse(_stood(type(uint256).max));
    }
}
