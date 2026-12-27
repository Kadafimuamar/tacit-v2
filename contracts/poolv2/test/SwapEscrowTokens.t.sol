// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {SwapEscrow} from "../src/SwapEscrow.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier, MockToken} from "./PoolV2Mocks.sol";

/// A token that behaves normally until `set` gives it one of the behaviors below.
contract OddToken {
    enum Mode {
        Plain,
        Reverts,
        Reenters,
        LiesAboutBalances,
        Fee,
        BlocksAddress,
        BurnsGas,
        LargeReturn,
        LargeRevert
    }

    mapping(address => uint256) internal bal;
    Mode public mode;
    address public blocked;
    address public target;
    bytes[] internal calls;
    uint256 public reentered;
    uint256 public reentryRefused;
    mapping(address => uint256) internal claimed;

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function set(Mode m) external {
        mode = m;
    }

    function blockAddress(address a) external {
        blocked = a;
    }

    function setReentry(address t, bytes[] calldata c) external {
        target = t;
        delete calls;
        for (uint256 i; i < c.length; ++i) {
            calls.push(c[i]);
        }
    }

    function mint(address to, uint256 a) external {
        bal[to] += a;
    }

    /// A rebase: `a`'s balance becomes `v`.
    function rebase(address a, uint256 v) external {
        bal[a] = v;
    }

    function realBalance(address a) external view returns (uint256) {
        return bal[a];
    }

    function balanceOf(address a) external view returns (uint256) {
        _misbehave();
        return mode == Mode.LiesAboutBalances ? claimed[a] : bal[a];
    }

    function approve(address, uint256) external returns (bool) {
        _act();
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        _act();
        _move(msg.sender, to, a);
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        _act();
        _move(f, to, a);
        return true;
    }

    function _move(address f, address to, uint256 a) internal {
        if (mode == Mode.LiesAboutBalances) {
            claimed[to] += a; // reports the arrival and moves nothing
            return;
        }
        require(f != blocked && to != blocked, "blocked");
        bal[f] -= a;
        bal[to] += mode == Mode.Fee ? a - a / 100 : a;
    }

    function _act() internal {
        _misbehave();
        if (mode == Mode.Reenters) {
            for (uint256 i; i < calls.length; ++i) {
                (bool ok, bytes memory ret) = target.call(calls[i]);
                if (ok) ++reentered;
                else if (bytes4(ret) == SwapEscrow.Busy.selector) ++reentryRefused;
            }
        }
    }

    function _misbehave() internal view {
        Mode m = mode;
        if (m == Mode.Reverts) revert("no");
        if (m == Mode.BurnsGas) {
            while (true) {}
        }
        if (m == Mode.LargeReturn) {
            assembly {
                mstore(0, 1)
                return(0, 400000)
            }
        }
        if (m == Mode.LargeRevert) {
            assembly {
                revert(0, 400000)
            }
        }
    }
}

/// SwapEscrow takes any listed token. These hold that a token's behavior reaches only the locks in that token: an ETH lock
/// and a lock in another token, opened before and after, keep their funds and can still be claimed, refunded and withdrawn.
contract SwapEscrowTokensTest is Test {
    uint256 constant ETH = 1;
    uint256 constant UNIT = 1e10;
    uint256 constant SECRET = 0x5ec7e7;
    uint64 constant UNITS = 1e8;

    ShieldedPoolV2 pool;
    SwapEscrow escrow;
    MockToken good;
    OddToken odd;
    uint256 goodId;
    uint256 oddId;
    uint256 nf = 100;
    address claimer = makeAddr("claimer");
    address refunder = makeAddr("refunder");

    struct L {
        uint256 nf;
        SwapEscrow.Terms s;
    }

    L ethClaim;
    L ethRefund;
    L goodClaim;
    L goodRefund;
    L oddLock;

    function setUp() public {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg);
        escrow = new SwapEscrow(pool);
        good = new MockToken();
        goodId = pool.register(address(good));
        odd = new OddToken();
        oddId = pool.register(address(odd));

        vm.deal(address(this), 100 ether);
        pool.shield{value: 20 ether}(ETH, 20e8, 42, "");
        good.mint(address(this), 20e18);
        good.approve(address(pool), 20e18);
        pool.shield(goodId, 20e8, 43, ""); // 18 decimals: unit 1e10
        odd.mint(address(this), 20e8);
        pool.shield(oddId, 20e8, 44, ""); // 8 decimals: unit 1

        ethClaim = _lock(ETH);
        ethRefund = _lock(ETH);
        goodClaim = _lock(goodId);
        goodRefund = _lock(goodId);
        oddLock = _lock(oddId);
    }

    function _terms(uint256 asset) internal returns (SwapEscrow.Terms memory s) {
        s.asset = asset;
        s.units = UNITS;
        VmSafe.Wallet memory w = vm.createWallet(SECRET);
        s.adaptorX = w.publicKeyX;
        s.adaptorOdd = uint8(w.publicKeyY & 1);
        s.deadline = uint64(block.timestamp + 1 hours);
        s.claimInner = 101;
        s.claimMemoHash = keccak256("");
        s.claimFallback = claimer;
        s.refundInner = 102;
        s.refundMemoHash = keccak256("");
        s.refundFallback = refunder;
    }

    function _tx(uint256 n, SwapEscrow.Terms memory s) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = s.asset;
        t.nf = [n, uint256(0)];
        t.recipient = address(escrow);
        t.caller = address(escrow);
        t.exit = s.units;
        t.exitData = abi.encode(uint8(4), s);
    }

    function _lock(uint256 asset) internal returns (L memory l) {
        l.nf = nf++;
        l.s = _terms(asset);
        escrow.lock(_tx(l.nf, l.s));
    }

    function _state(L memory l) internal view returns (SwapEscrow.State) {
        return escrow.stateOf(escrow.lockIdOf(l.nf, l.s));
    }

    /// Every path of the other locks, and new locks in ETH and in the other token.
    function _othersWork() internal {
        assertEq(uint8(_state(ethClaim)), uint8(SwapEscrow.State.Locked));
        assertEq(uint8(_state(goodClaim)), uint8(SwapEscrow.State.Locked));
        assertGe(address(escrow).balance, 2 ether);
        assertEq(good.balanceOf(address(escrow)), 2e18);

        escrow.claim(ethClaim.nf, ethClaim.s, SECRET, "");
        assertEq(uint8(_state(ethClaim)), uint8(SwapEscrow.State.Done));
        escrow.claim(goodClaim.nf, goodClaim.s, SECRET, hex"01"); // owed, to take the withdraw path
        vm.prank(claimer);
        escrow.withdraw(goodClaim.nf, goodClaim.s);
        assertEq(good.balanceOf(claimer), 1e18);

        L memory newEth = _lock(ETH);
        L memory newGood = _lock(goodId);
        vm.warp(block.timestamp + 2 hours);
        escrow.refund(ethRefund.nf, ethRefund.s, hex"01");
        uint256 before = refunder.balance;
        vm.prank(refunder);
        escrow.withdraw(ethRefund.nf, ethRefund.s);
        assertEq(refunder.balance - before, 1 ether);
        escrow.refund(goodRefund.nf, goodRefund.s, hex"01");
        escrow.settle(goodRefund.nf, goodRefund.s, "");
        assertEq(uint8(_state(goodRefund)), uint8(SwapEscrow.State.Done));
        escrow.refund(newEth.nf, newEth.s, "");
        escrow.refund(newGood.nf, newGood.s, "");
        assertEq(uint8(_state(newEth)), uint8(SwapEscrow.State.Done));
        assertEq(uint8(_state(newGood)), uint8(SwapEscrow.State.Done));
        assertEq(address(escrow).balance, 0);
        assertEq(good.balanceOf(address(escrow)), 0);
        assertEq(good.allowance(address(escrow), address(pool)), 0);
    }

    /// A valid claim of the lock in the odd token completes as a call, within an ordinary gas limit, and is left owed.
    function _oddClaimIsLeftOwed() internal {
        escrow.claim{gas: 8_000_000}(oddLock.nf, oddLock.s, SECRET, "");
        assertEq(uint8(_state(oddLock)), uint8(SwapEscrow.State.ClaimOwed));
    }

    function test_plain() public {
        escrow.claim(oddLock.nf, oddLock.s, SECRET, "");
        assertEq(uint8(_state(oddLock)), uint8(SwapEscrow.State.Done));
        _othersWork();
    }

    function test_revertingToken() public {
        odd.set(OddToken.Mode.Reverts);
        _oddClaimIsLeftOwed();
        vm.prank(claimer);
        vm.expectRevert();
        escrow.withdraw(oddLock.nf, oddLock.s);
        assertEq(uint8(_state(oddLock)), uint8(SwapEscrow.State.ClaimOwed));
        _othersWork();
    }

    function test_reentrantToken() public {
        bytes[] memory c = new bytes[](6);
        c[0] = abi.encodeCall(SwapEscrow.claim, (ethClaim.nf, ethClaim.s, SECRET, ""));
        c[1] = abi.encodeCall(SwapEscrow.claimHash, (ethClaim.nf, ethClaim.s, bytes32(0), ""));
        c[2] = abi.encodeCall(SwapEscrow.refund, (goodRefund.nf, goodRefund.s, ""));
        c[3] = abi.encodeCall(SwapEscrow.settle, (goodRefund.nf, goodRefund.s, ""));
        c[4] = abi.encodeCall(SwapEscrow.withdraw, (goodClaim.nf, goodClaim.s));
        c[5] = abi.encodeCall(SwapEscrow.lock, (_tx(999, _terms(ETH))));
        odd.setReentry(address(escrow), c);
        odd.set(OddToken.Mode.Reenters);
        escrow.claim(oddLock.nf, oddLock.s, SECRET, hex"01");
        vm.prank(claimer);
        escrow.withdraw(oddLock.nf, oddLock.s); // the token's transfer tries every entry point
        assertEq(odd.reentered(), 0);
        assertEq(odd.reentryRefused(), 6);
        odd.set(OddToken.Mode.Plain);
        _othersWork();
    }

    function test_reentrantTokenCannotCallShieldFor() public {
        bytes[] memory c = new bytes[](1);
        c[0] = abi.encodeCall(SwapEscrow.shieldFor, (goodClaim.s, 5, ""));
        odd.setReentry(address(escrow), c);
        odd.set(OddToken.Mode.Reenters);
        escrow.claim(oddLock.nf, oddLock.s, SECRET, hex"01");
        vm.prank(claimer);
        escrow.withdraw(oddLock.nf, oddLock.s);
        assertEq(odd.reentered(), 0);
        odd.set(OddToken.Mode.Plain);
        _othersWork();
    }

    function test_tokenThatLiesAboutBalances() public {
        odd.set(OddToken.Mode.LiesAboutBalances);
        uint256 held = odd.realBalance(address(escrow));
        L memory unbacked = _lock(oddId); // recorded on the token's word, in that token only
        assertEq(odd.realBalance(address(escrow)), held);
        escrow.claim(unbacked.nf, unbacked.s, SECRET, hex"01");
        vm.prank(claimer);
        escrow.withdraw(unbacked.nf, unbacked.s);
        assertEq(claimer.balance, 0);
        assertEq(good.balanceOf(claimer), 0);
        _othersWork();
    }

    function test_feeOnTransferToken() public {
        odd.set(OddToken.Mode.Fee);
        SwapEscrow.Terms memory s = _terms(oddId);
        ShieldedPoolV2.Transaction memory t = _tx(500, s);
        vm.expectRevert(SwapEscrow.ShortArrival.selector);
        escrow.lock(t);
        assertFalse(pool.spent(500));
        _oddClaimIsLeftOwed(); // the pool refuses a short shield
        _othersWork();
    }

    function test_tokenThatRebasesDown() public {
        L memory second = _lock(oddId);
        odd.rebase(address(escrow), UNITS); // half of what the two locks in it need
        escrow.claim(oddLock.nf, oddLock.s, SECRET, hex"01");
        vm.prank(claimer);
        escrow.withdraw(oddLock.nf, oddLock.s);
        escrow.claim(second.nf, second.s, SECRET, hex"01");
        vm.prank(claimer);
        vm.expectRevert(); // the shortfall stays within this token
        escrow.withdraw(second.nf, second.s);
        _othersWork();
    }

    function test_tokenThatRebasesUp() public {
        odd.rebase(address(escrow), 50e8);
        escrow.claim(oddLock.nf, oddLock.s, SECRET, hex"01");
        vm.prank(claimer);
        escrow.withdraw(oddLock.nf, oddLock.s);
        assertEq(odd.realBalance(claimer), UNITS);
        _othersWork();
    }

    function test_tokenThatBlocksTheEscrow() public {
        odd.blockAddress(address(escrow));
        _oddClaimIsLeftOwed();
        vm.prank(claimer);
        vm.expectRevert();
        escrow.withdraw(oddLock.nf, oddLock.s);
        _othersWork();
    }

    function test_tokenThatBlocksThePool() public {
        odd.blockAddress(address(pool));
        _oddClaimIsLeftOwed();
        vm.prank(claimer);
        escrow.withdraw(oddLock.nf, oddLock.s);
        assertEq(odd.realBalance(claimer), UNITS);
        _othersWork();
    }

    function test_tokenThatBurnsGas() public {
        odd.set(OddToken.Mode.BurnsGas);
        _oddClaimIsLeftOwed();
        vm.prank(claimer);
        (bool ok,) = address(escrow).call{gas: 2_000_000}(abi.encodeCall(SwapEscrow.withdraw, (oddLock.nf, oddLock.s)));
        assertFalse(ok);
        assertEq(uint8(_state(oddLock)), uint8(SwapEscrow.State.ClaimOwed));
        _othersWork();
    }

    function test_tokenWithLargeReturnData() public {
        odd.set(OddToken.Mode.LargeReturn);
        escrow.claim{gas: 8_000_000}(oddLock.nf, oddLock.s, SECRET, "");
        assertTrue(_state(oddLock) != SwapEscrow.State.Locked);
        _othersWork();
    }

    function test_tokenWithLargeRevertData() public {
        odd.set(OddToken.Mode.LargeRevert);
        _oddClaimIsLeftOwed();
        _othersWork();
    }

    function test_refundOfALockInARevertingTokenIsLeftOwed() public {
        odd.set(OddToken.Mode.Reverts);
        vm.warp(oddLock.s.deadline + 1);
        escrow.refund{gas: 8_000_000}(oddLock.nf, oddLock.s, "");
        assertEq(uint8(_state(oddLock)), uint8(SwapEscrow.State.RefundOwed));
    }

    /// However many locks exist in an odd token, the cost of another user's claim does not depend on them.
    function test_locksInOneTokenDoNotChangeWhatAnotherLockCosts() public {
        uint256 snap = vm.snapshotState();
        uint256 g = gasleft();
        escrow.claim(ethClaim.nf, ethClaim.s, SECRET, hex"01");
        uint256 alone = g - gasleft();
        vm.revertToState(snap);
        for (uint256 i; i < 12; ++i) {
            _lock(oddId == 0 ? ETH : oddId);
            if (i == 0) {
                odd.mint(address(this), 20e8);
                pool.shield(oddId, 20e8, 45, "");
            }
        }
        g = gasleft();
        escrow.claim(ethClaim.nf, ethClaim.s, SECRET, hex"01");
        assertApproxEqAbs(g - gasleft(), alone, 15_000);
    }
}
