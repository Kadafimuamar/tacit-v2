// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {DualMode} from "../../src/DualMode.sol";
import {IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";
import {TransactVerifier} from "../../src/TransactVerifier.sol";
import {FakeStream} from "../slow/SlowModeFake.t.sol";
import {Canary} from "../Canary.sol";

/// Calls itself `k` more times and then `target`: `target` runs `k + 1` calls under whoever called `dive`. `went` is
/// false when one of the dives itself was refused (the depth limit, or gas), whatever `target` would have done.
contract Diver {
    function dive(uint256 k, address target, bytes calldata data) external returns (bool went, bool ok, bytes memory ret) {
        if (k == 0) {
            (ok, ret) = target.call(data);
            return (true, ok, ret);
        }
        (bool s, bytes memory out) = address(this).call(abi.encodeCall(this.dive, (k - 1, target, data)));
        if (!s) return (false, false, "");
        return abi.decode(out, (bool, bool, bytes));
    }

    function gasHere() external view returns (uint256) {
        return gasleft();
    }
}

/// Audit of `tripDead`'s call-depth guard at the EVM's real depth limit, with no mocked probe: the ceremony's verifier,
/// the deploy's canary, and a caller that stands as deep as the EVM lets it.
///
/// A call forwards 63/64 of the gas, so standing a thousand calls deep with the 4,125,000 `tripDead` wants takes about
/// 4 x 10^13 gas: forge's default budget (2^30) does not reach it, and a test here is SKIPPED unless it is run with
///   forge test --gas-limit 9000000000000000000 --match-path test/audit/AuditDualDepth.t.sol
contract AuditDualDepthTest is Test {
    address constant GARNISH = address(0x6A722);
    bytes4 constant NONE = bytes4(0);

    Diver diver;
    IPoolV2Verifier ceremony;
    DualMode dual;
    bytes canaryCall;

    function setUp() public {
        vm.etch(GARNISH, vm.readFileBinary("smoke/garnish.bin"));
        ceremony = IPoolV2Verifier(address(new TransactVerifier()));
        FakeStream stream = new FakeStream(keccak256("audit depth"));
        dual = new DualMode(ceremony, GARNISH, stream, address(stream).codehash, Canary.mainnetProof(), Canary.mainnetPub());
        diver = new Diver();
        canaryCall = abi.encodeCall(IPoolV2Verifier.verifyProof, (Canary.mainnetProof(), Canary.mainnetPub()));
    }

    /// Skips the test unless it was given the gas to stand at the depth limit.
    modifier deep() {
        if (gasleft() < 1e15) vm.skip(true, "needs --gas-limit 9000000000000000000 (the depth limit takes 4e13 gas)");
        _;
    }

    /// A call to `target` made `k` dives under this test.
    function _at(uint256 k, address target, bytes memory data) internal returns (bool ok, bytes memory ret) {
        bool went;
        (went, ok, ret) = diver.dive(k, target, data);
        assertTrue(went, "a dive was refused");
    }

    function _one(bool ok, bytes memory ret) internal pure returns (bool) {
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _fitsAt(uint256 k, uint256 n) internal returns (bool) {
        (bool ok, bytes memory ret) = _at(k, address(dual), abi.encodeCall(DualMode.fits, (n)));
        return _one(ok, ret);
    }

    /// What `tripDead` does `k` dives down: 0 when it returns, else the selector it reverts with.
    function _tripAt(uint256 k) internal returns (bytes4 why) {
        (bool ok, bytes memory ret) = _at(k, address(dual), abi.encodeCall(DualMode.tripDead, ()));
        if (!ok) why = ret.length >= 4 ? bytes4(ret) : bytes4(0xffffffff);
    }

    /// The deepest dive from which a call into DualMode is still made: DualMode's frame is then the last one the EVM
    /// allows. The refusal one dive deeper is the depth limit and not gas (there are over 10^9 gas down there).
    function _last() internal returns (uint256 lo) {
        uint256 hi = 1100;
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            (bool went, bool ok, bytes memory ret) = diver.dive(mid, address(dual), abi.encodeCall(DualMode.fits, (0)));
            if (went && _one(ok, ret)) lo = mid;
            else hi = mid;
        }
        (bool ok2, bytes memory left) = _at(lo, address(diver), abi.encodeCall(Diver.gasHere, ()));
        assertTrue(ok2 && abi.decode(left, (uint256)) > 1e9, "the dive stopped for gas, not for depth");
    }

    /// At the real limit a working verifier does read as stopped: as the last frame it cannot call its precompiles. So
    /// `tripDead` must not run the canary there, and it does not: wherever the leg's call and the leg's precompile calls
    /// do not both fit it reverts `TooDeep`; from the first depth where they fit it runs the canary and finds the leg
    /// working. Nobody throws the switch by standing deep, with any amount of gas.
    function test_tripDead_atTheRealDepthLimitAWorkingLegIsNotReadAsStopped() public deep {
        uint256 last = _last();
        emit log_named_uint("dives under the test after which DualMode's frame is the last the EVM allows", last);

        // `fits` says what is true: under the last frame nothing fits, one frame up one call, two frames up two
        assertTrue(_fitsAt(last, 0));
        assertFalse(_fitsAt(last, 1), "a call fits under the last frame");
        assertTrue(_fitsAt(last - 1, 1));
        assertFalse(_fitsAt(last - 1, 2), "two calls fit where one does");
        assertTrue(_fitsAt(last - 2, 2));
        assertFalse(_fitsAt(last - 2, 3), "three calls fit where two do");

        // the hazard: the same verifier and the same proof, accepted with one call left under it and not with none
        (bool ok, bytes memory ret) = _at(last - 1, address(ceremony), canaryCall);
        assertTrue(_one(ok, ret), "the verifier refuses the canary with room for its precompile calls");
        (ok, ret) = _at(last, address(ceremony), canaryCall);
        assertFalse(_one(ok, ret), "the verifier works as the last frame: then there is no hazard to guard");

        // tripDead: too deep for the leg's two calls, it reverts and throws nothing; otherwise the leg works
        assertEq(_tripAt(last), DualMode.TooDeep.selector, "tripDead as the last frame");
        assertEq(_tripAt(last - 1), DualMode.TooDeep.selector, "tripDead with one call left under it");
        assertFalse(dual.fastOff(), "the switch was thrown from the depth limit while the verifier works");
        assertEq(_tripAt(last - 2), DualMode.StillWorks.selector, "tripDead with two calls left under it");
        assertEq(_tripAt(last - 3), DualMode.StillWorks.selector);
        assertEq(_tripAt(0), DualMode.StillWorks.selector);
        assertFalse(dual.fastOff());
    }

    /// The guard takes nothing from the switch: a verifier that has really stopped is tripped from any depth where its
    /// calls would fit, down to the deepest such frame, and the guard still refuses to judge it from deeper.
    function test_tripDead_aStoppedLegIsTrippedFromTheDeepestFrameThatFits() public deep {
        uint256 last = _last();
        vm.etch(address(ceremony), hex"5f5ffd");
        assertEq(_tripAt(last), DualMode.TooDeep.selector);
        assertEq(_tripAt(last - 1), DualMode.TooDeep.selector);
        assertFalse(dual.fastOff());
        assertEq(_tripAt(last - 2), NONE, "a stopped leg, two calls left under tripDead");
        assertTrue(dual.fastOff());
    }
}
