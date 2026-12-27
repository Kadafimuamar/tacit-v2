// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {HasherStack} from "./HasherStack.sol";
import {TaxisAdapter, ITaxisPool} from "../src/TaxisAdapter.sol";
import {FlagVerifier, MockToken, MockTaxisPool, MockTaxisToken, MockTaxisLocks} from "./PoolV2Mocks.sol";

/// The shape of the booking TaxisPool that is live on Sepolia: the views the adapter's constructor reads, and no `paymentOf`.
contract BookingTaxisPool {
    uint256 public constant UNIT_SCALE = 1e10;
    address public immutable token;
    uint64 public immutable size;

    constructor(address token_, uint64 size_) {
        token = token_;
        size = size_;
    }
}

/// TaxisAdapter against a TaxisPool stand-in (the pay-first deposit / redeem rules, no Bitcoin: `MockTaxisPool`) and
/// the pool with a stub verifier. A payment names the adapter and the hash of an intent in its OP_RETURN; the stand-in
/// takes the account and reference from `rawTx` as TaxisPool reads them from the transaction.
contract TaxisAdapterTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34; // v1's tETH id (deployments/1.json tethBitcoinId)
    uint256 constant TXBTC = 5;
    uint256 constant UNIT = 1e10;
    uint64 constant SIZE = 10_000;
    uint256 constant AMOUNT = uint256(SIZE) * UNIT;
    uint256 constant INNER = 0x1234;

    Poseidon2Hasher hasher;
    FlagVerifier verifier;
    MockTaxisPool taxis;
    MockTaxisToken txbtc;
    MockTaxisLocks locks;
    ShieldedPoolV2 pool;
    TaxisAdapter adapter;
    address alice = makeAddr("alice");
    address keeper = makeAddr("keeper");
    address relayer = makeAddr("relayer");
    bytes32 constant K1 = keccak256("lock 1");
    bytes32 constant K2 = keccak256("lock 2");
    bytes32 constant K3 = keccak256("lock 3");
    bytes32 constant K4 = keccak256("lock 4");
    bytes32 constant REDEEM_KEY = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;

    function _cfg(address token) internal pure returns (ShieldedPoolV2.AssetConfig[] memory cfg) {
        cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(TXBTC, token, UNIT);
    }

    function setUp() public {
        hasher = HasherStack.make();
        verifier = new FlagVerifier();
        taxis = new MockTaxisPool(SIZE);
        txbtc = taxis.token();
        locks = taxis.locks();
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), _cfg(address(txbtc)));
        adapter = new TaxisAdapter(pool, ITaxisPool(address(taxis)), TXBTC);
        taxis.list(K1);
        taxis.list(K2);
        taxis.list(K3);
        taxis.list(K4);
    }

    function _memo(uint8 fill) internal pure returns (bytes memory m) {
        m = new bytes(1152);
        m[0] = bytes1(fill);
    }

    /// the reference alice's payment carries for her intent (INNER, memo `fill`, refund alice)
    function _ref(uint8 fill) internal view returns (bytes32) {
        return adapter.intentRef(INNER, _memo(fill), alice);
    }

    /// the `rawTx` of a payment: the account and reference it names, and a salt that makes it its own payment
    function _raw(address to, bytes32 ref, uint256 salt) internal pure returns (bytes memory) {
        return abi.encode(to, ref, salt);
    }

    function _depositCall(bytes32 k, uint256 sats, address to, bytes32 ref, uint256 salt) internal pure returns (bytes memory) {
        return abi.encodeCall(
            MockTaxisPool.deposit, (k, "", "", sats, _raw(to, ref, salt), bytes(""), 0, 0)
        );
    }

    /// a payment of `sats` to `k` naming the adapter and alice's intent with memo `fill`
    function _alicePays(bytes32 k, uint256 sats, uint8 fill, uint256 salt) internal view returns (bytes memory) {
        return _depositCall(k, sats, address(adapter), _ref(fill), salt);
    }

    function _id(bytes memory raw) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256(raw), uint256(0)));
    }

    function _idOf(address to, bytes32 ref, uint256 salt) internal pure returns (bytes32) {
        return _id(_raw(to, ref, salt));
    }

    /// shows alice's payment through the adapter, then settles it (which has it minted)
    function _payAndSettle(bytes32 k, uint256 salt) internal returns (bytes32 id) {
        vm.startPrank(keeper);
        id = adapter.show(_alicePays(k, SIZE, 1, salt));
        adapter.settle(id, INNER, alice, _memo(1));
        vm.stopPrank();
        assertEq(id, _idOf(address(adapter), _ref(1), salt));
    }

    /// shows and mints alice's payment straight at TaxisPool: the adapter is only the account it mints to
    function _payDirect(bytes32 k, uint256 sats, uint8 fill, uint256 salt) internal returns (bytes32 id) {
        id = _idOf(address(adapter), _ref(fill), salt);
        vm.startPrank(keeper);
        bytes32 got = taxis.deposit(k, "", "", sats, _raw(address(adapter), _ref(fill), salt), bytes(""), 0, 0);
        taxis.finalize(got);
        vm.stopPrank();
        assertEq(got, id);
    }

    function _redeemTx(bytes32 k, uint256 nf, uint64 fee) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = TXBTC;
        t.nf = [nf, uint256(0)];
        t.recipient = address(adapter);
        t.caller = address(adapter);
        t.exit = SIZE;
        t.relayer = fee == 0 ? address(0) : relayer;
        t.fee = fee;
        t.exitData = abi.encode(uint8(2), k, REDEEM_KEY);
    }

    // ─────────── constructor and the interface it was written against ───────────

    function test_constructorChecksTokenAndUnit() public {
        // a pool whose txBTC is another token
        MockToken other = new MockToken();
        ShieldedPoolV2 p2 =
            new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), _cfg(address(other)));
        vm.expectRevert(TaxisAdapter.BadConfig.selector);
        new TaxisAdapter(p2, ITaxisPool(address(taxis)), TXBTC);
        // the right token under another unit
        ShieldedPoolV2.AssetConfig[] memory c = _cfg(address(txbtc));
        c[1].unit = 1e8;
        ShieldedPoolV2 p3 = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), c);
        vm.expectRevert(TaxisAdapter.BadConfig.selector);
        new TaxisAdapter(p3, ITaxisPool(address(taxis)), TXBTC);
        // ETH is not TaxisPool's token
        vm.expectRevert(TaxisAdapter.BadConfig.selector);
        new TaxisAdapter(pool, ITaxisPool(address(taxis)), ETH);
        vm.expectRevert(ShieldedPoolV2.UnknownAsset.selector);
        new TaxisAdapter(pool, ITaxisPool(address(taxis)), 7);
        // a booking TaxisPool (it has no payment records) is refused
        BookingTaxisPool old = new BookingTaxisPool(address(txbtc), SIZE);
        vm.expectRevert(TaxisAdapter.BadConfig.selector);
        new TaxisAdapter(pool, ITaxisPool(address(old)), TXBTC);

        assertEq(adapter.size(), SIZE);
        assertEq(adapter.amount(), AMOUNT);
        assertEq(adapter.token(), address(txbtc));
    }

    /// The selectors of the real pay-first TaxisPool (taxis/sol/src/TaxisPool.sol), written out: the adapter's
    /// interface and the stand-in must not drift from them.
    function test_theInterfaceIsTheRealPoolsSelectors() public pure {
        assertEq(ITaxisPool.deposit.selector, bytes4(keccak256("deposit(bytes32,bytes,bytes,uint256,bytes,bytes,uint256,uint256)")));
        assertEq(ITaxisPool.paymentOf.selector, bytes4(0xf25a0a89), "paymentOf(bytes32)");
        assertEq(ITaxisPool.redeem.selector, bytes4(0xb31597ad), "redeem(bytes32,bytes32)");
        assertEq(ITaxisPool.finalize.selector, bytes4(keccak256("finalize(bytes32)")));
        assertEq(ITaxisPool.pendingOf.selector, bytes4(keccak256("pendingOf(bytes32)")));
        assertEq(ITaxisPool.mintedOn.selector, bytes4(keccak256("mintedOn(bytes32)")));
        assertEq(ITaxisPool.size.selector, bytes4(0x949d225d), "size()");
        assertEq(ITaxisPool.UNIT_SCALE.selector, bytes4(0xb158e39a), "UNIT_SCALE()");
        assertEq(ITaxisPool.token.selector, bytes4(0xfc0c546a), "token()");
        assertEq(MockTaxisPool.deposit.selector, ITaxisPool.deposit.selector);
    }

    /// Holds the signature above to the source of the pay-first TaxisPool wherever that source is in the tree.
    function test_theDepositSignatureIsTheOneInTaxisPoolsSource() public {
        string memory src = vm.readFile("../../taxis/sol/src/TaxisPool.sol");
        if (!vm.contains(src, "pendingOf")) {
            vm.skip(true); // this checkout has an earlier TaxisPool
            return;
        }
        assertTrue(
            vm.contains(
                src,
                string.concat(
                    "function deposit(\n        bytes32 outputKey,\n        bytes calldata newHeaders,\n        bytes calldata headers,\n",
                    "        uint256 height,\n        bytes calldata rawTx,\n        bytes calldata proof,\n        uint256 index,\n",
                    "        uint256 vout\n    ) external onKnownFork returns (bytes32 paymentId)"
                )
            )
        );
    }

    // ─────────── the reference ───────────

    function test_theReferenceIsTheHashOfTheIntent() public view {
        bytes memory memo = _memo(9);
        assertEq(adapter.intentRef(INNER, memo, alice), keccak256(abi.encode(INNER, keccak256(memo), alice)));
        // every part of the intent is in it
        assertTrue(adapter.intentRef(INNER, memo, alice) != adapter.intentRef(INNER + 1, memo, alice));
        assertTrue(adapter.intentRef(INNER, memo, alice) != adapter.intentRef(INNER, _memo(8), alice));
        assertTrue(adapter.intentRef(INNER, memo, alice) != adapter.intentRef(INNER, memo, keeper));
        assertTrue(adapter.intentRef(INNER, "", alice) != adapter.intentRef(INNER, memo, alice));
    }

    // ─────────── deposit and settle ───────────

    function test_showMintsNothingAndSettleMintsAndShields() public {
        bytes32 id = _idOf(address(adapter), _ref(1), 1);
        vm.prank(keeper);
        assertEq(adapter.show(_alicePays(K1, SIZE, 1, 1)), id);
        assertEq(txbtc.totalSupply(), 0);
        assertFalse(adapter.done(id));
        vm.expectEmit(address(adapter));
        emit TaxisAdapter.Settled(id, 0);
        vm.prank(keeper);
        adapter.settle(id, INNER, alice, _memo(1));
        assertTrue(adapter.done(id));
        assertEq(pool.held(TXBTC), SIZE);
        assertEq(txbtc.balanceOf(address(pool)), AMOUNT);
        assertEq(txbtc.balanceOf(address(adapter)), 0);
        assertEq(txbtc.allowance(address(adapter), address(pool)), 0);
        assertEq(pool.nextIndex(), 2);
        // the leaf is the intent's note
        assertEq(pool.root(), _rootOfOne(hasher.h3(3, TXBTC, SIZE, INNER)));
    }

    function test_aPaymentOfAnotherSizeIsRefused() public {
        bytes memory big = _alicePays(K1, SIZE + 2_500, 1, 1);
        bytes memory small = _alicePays(K1, SIZE - 1, 1, 1);
        vm.expectRevert(bytes("WrongAmount"));
        adapter.show(big);
        vm.expectRevert(bytes("WrongAmount"));
        adapter.show(small);
        assertEq(txbtc.totalSupply(), 0);
        _payAndSettle(K1, 1);
        assertEq(pool.held(TXBTC), SIZE);
    }

    function test_aRefusedShieldLeavesThePaymentForTheRefundAddress() public {
        // inner is not a field element: the pool refuses the note, and the mint the settle asked for is undone with it
        bytes32 ref = adapter.intentRef(R, _memo(1), alice);
        bytes32 id = adapter.show(_depositCall(K1, SIZE, address(adapter), ref, 1));
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        adapter.settle(id, R, alice, _memo(1));
        assertFalse(adapter.done(id));
        assertEq(txbtc.totalSupply(), 0);
        // minted by anyone, it waits here; the shield still fails
        taxis.finalize(id);
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        adapter.settle(id, R, alice, _memo(1));
        assertEq(txbtc.balanceOf(address(adapter)), AMOUNT);
        assertEq(txbtc.allowance(address(adapter), address(pool)), 0);
        vm.prank(alice);
        adapter.withdraw(id, R, keccak256(_memo(1)), alice);
        assertEq(txbtc.balanceOf(alice), AMOUNT);
    }

    function test_withdrawHasAShownPaymentMintedFirst() public {
        bytes32 id = adapter.show(_alicePays(K1, SIZE, 1, 1));
        assertEq(txbtc.totalSupply(), 0);
        vm.prank(alice);
        adapter.withdraw(id, INNER, keccak256(_memo(1)), alice);
        assertEq(txbtc.balanceOf(alice), AMOUNT);
        assertTrue(adapter.done(id));
    }

    function test_aPaymentThatExpiresAndIsShownAgainSettlesWithTheSameIntent() public {
        bytes memory call_ = _alicePays(K1, SIZE, 1, 1);
        bytes32 id = adapter.show(call_);
        taxis.expire(id);
        vm.expectRevert(bytes("NotPending"));
        adapter.settle(id, INNER, alice, _memo(1));
        assertFalse(adapter.done(id));
        assertEq(adapter.show(call_), id);
        adapter.settle(id, INNER, alice, _memo(1));
        assertTrue(adapter.done(id));
        assertEq(pool.held(TXBTC), SIZE);
    }

    function test_showRefusesAPaymentThatNamesSomeoneElse() public {
        bytes memory call_ = _depositCall(K1, SIZE, alice, _ref(1), 1);
        vm.expectRevert(TaxisAdapter.NotForThisAdapter.selector);
        adapter.show(call_);
        assertEq(taxis.pendingOn(K1), 0);
        // it is still there to be shown directly
        taxis.finalize(taxis.deposit(K1, "", "", SIZE, _raw(alice, _ref(1), 1), bytes(""), 0, 0));
        assertEq(txbtc.balanceOf(alice), AMOUNT);
        assertEq(txbtc.balanceOf(address(adapter)), 0);
    }

    function test_settleRefusesAnIntentThePaymentDoesNotName() public {
        bytes32 id = adapter.show(_alicePays(K1, SIZE, 1, 1));
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER + 1, alice, _memo(1)); // another note
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER, keeper, _memo(1)); // another refund address
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER, alice, _memo(2)); // another memo
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER, alice, ""); // no memo
        assertEq(txbtc.totalSupply(), 0, "a refused settle leaves nothing minted");
        adapter.settle(id, INNER, alice, _memo(1));
    }

    function test_depositSentStraightToTaxisThenSettle() public {
        bytes32 id = _payDirect(K1, SIZE, 1, 1);
        assertEq(txbtc.balanceOf(address(adapter)), AMOUNT);
        vm.prank(keeper);
        vm.expectEmit(address(adapter));
        emit TaxisAdapter.Settled(id, 0);
        adapter.settle(id, INNER, alice, _memo(1));
        assertTrue(adapter.done(id));
        assertEq(pool.held(TXBTC), SIZE);
        assertEq(txbtc.balanceOf(address(adapter)), 0);
        assertEq(pool.root(), _rootOfOne(hasher.h3(3, TXBTC, SIZE, INNER)));
    }

    function test_aPaymentSettlesOnlyWithItsOwnIntent() public {
        bytes32 id = _payDirect(K1, SIZE, 1, 1);
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER, alice, _memo(2)); // a wrong memo stays pending
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER + 1, alice, _memo(1)); // another note
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER, keeper, _memo(1)); // another refund address
        assertEq(txbtc.balanceOf(address(adapter)), AMOUNT);
        adapter.settle(id, INNER, alice, _memo(1));
        assertEq(pool.held(TXBTC), SIZE);
    }

    function test_aPaymentSettlesOnce() public {
        bytes32 id = _payDirect(K1, SIZE, 1, 1);
        adapter.settle(id, INNER, alice, _memo(1));
        vm.expectRevert(TaxisAdapter.Done.selector);
        adapter.settle(id, INNER, alice, _memo(1));
        // and not after a deposit either
        bytes32 id2 = _payAndSettle(K2, 2);
        vm.expectRevert(TaxisAdapter.Done.selector);
        adapter.settle(id2, INNER, alice, _memo(1));
        assertEq(pool.held(TXBTC), 2 * SIZE);
    }

    function test_aPaymentNamingSomeoneElseOrNobodyIsNotSettled() public {
        taxis.finalize(taxis.deposit(K1, "", "", SIZE, _raw(alice, _ref(1), 1), bytes(""), 0, 0));
        bytes32 hers = _idOf(alice, _ref(1), 1);
        vm.expectRevert(TaxisAdapter.NotForThisAdapter.selector);
        adapter.settle(hers, INNER, alice, _memo(1));
        vm.expectRevert(bytes("NotPending"));
        adapter.settle(keccak256("no such payment"), INNER, alice, _memo(1));
        vm.prank(alice);
        vm.expectRevert(TaxisAdapter.NotForThisAdapter.selector);
        adapter.withdraw(hers, INNER, keccak256(_memo(1)), alice);
    }

    function test_paymentsToTwoLocksSettleIndependently() public {
        bytes32 a = _payDirect(K1, SIZE, 1, 1);
        bytes32 b = _payDirect(K2, SIZE, 1, 2);
        assertTrue(a != b);
        assertEq(txbtc.balanceOf(address(adapter)), 2 * AMOUNT);
        adapter.settle(b, INNER, alice, _memo(1));
        assertEq(pool.held(TXBTC), SIZE);
        assertFalse(adapter.done(a));
        adapter.settle(a, INNER, alice, _memo(1));
        assertEq(pool.held(TXBTC), 2 * SIZE);
        assertEq(txbtc.balanceOf(address(adapter)), 0);
    }

    function test_twoPaymentsToOneLockEachSettle() public {
        bytes32 a = _payAndSettle(K1, 1);
        bytes32 b = _payAndSettle(K1, 2);
        assertTrue(a != b);
        assertEq(taxis.mintedOn(K1), 2 * AMOUNT);
        assertEq(pool.held(TXBTC), 2 * SIZE);
    }

    function test_showRefusalsBubble() public {
        bytes memory small = _alicePays(K1, SIZE - 1, 1, 1);
        vm.expectRevert(bytes("WrongAmount"));
        adapter.show(small);

        vm.expectRevert(TaxisAdapter.BadCall.selector);
        adapter.show(abi.encodeCall(MockTaxisPool.redeem, (K1, REDEEM_KEY)));
        vm.expectRevert(TaxisAdapter.BadCall.selector);
        adapter.show(hex"00");
        vm.expectRevert(TaxisAdapter.BadCall.selector);
        adapter.show(abi.encodeCall(MockTaxisPool.finalize, (K1)));
        bytes memory unlisted = _alicePays(keccak256("unlisted"), SIZE, 1, 1);
        vm.expectRevert(bytes("NotListed"));
        adapter.show(unlisted);

        bytes memory once = _alicePays(K1, SIZE, 1, 1);
        adapter.show(once);
        vm.expectRevert(bytes("AlreadyShown")); // the same payment cannot be shown twice
        adapter.show(once);
    }

    function test_withdrawGuards() public {
        bytes32 id = _payDirect(K1, SIZE, 1, 1);
        bytes32 memoHash = keccak256(_memo(1));
        vm.prank(keeper);
        vm.expectRevert(TaxisAdapter.NotRefund.selector);
        adapter.withdraw(id, INNER, memoHash, alice);
        vm.prank(alice);
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.withdraw(id, INNER + 1, memoHash, alice);
        vm.prank(alice);
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.withdraw(id, INNER, keccak256(_memo(2)), alice);
        // a refund address that is not the intent's: the hash differs
        vm.prank(keeper);
        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.withdraw(id, INNER, memoHash, keeper);

        vm.expectEmit(address(adapter));
        emit TaxisAdapter.Withdrawn(id, alice);
        vm.prank(alice);
        adapter.withdraw(id, INNER, memoHash, alice);
        assertEq(txbtc.balanceOf(alice), AMOUNT);
        assertEq(txbtc.balanceOf(address(adapter)), 0);

        vm.expectRevert(TaxisAdapter.Done.selector);
        adapter.settle(id, INNER, alice, _memo(1));
        vm.prank(alice);
        vm.expectRevert(TaxisAdapter.Done.selector);
        adapter.withdraw(id, INNER, memoHash, alice);

        // and a settled one cannot be withdrawn
        bytes32 id2 = _payAndSettle(K2, 2);
        vm.prank(alice);
        vm.expectRevert(TaxisAdapter.Done.selector);
        adapter.withdraw(id2, INNER, memoHash, alice);
    }

    // ─────────── redeem ───────────

    function test_redeemSpendsANoteAndBurnsIt() public {
        _payAndSettle(K1, 1);
        _payAndSettle(K2, 2);
        uint256 supply = txbtc.totalSupply();
        ShieldedPoolV2.Transaction memory t = _redeemTx(K1, 77, 500);

        vm.expectEmit(address(adapter));
        emit TaxisAdapter.Redeemed(K1, REDEEM_KEY, 77);
        vm.prank(keeper);
        adapter.redeem(t);

        (address holder,,,, bytes32 key) = locks.locks(K1);
        assertEq(key, REDEEM_KEY);
        assertEq(holder, address(0));
        assertEq(txbtc.totalSupply(), supply - AMOUNT);
        assertEq(txbtc.balanceOf(address(adapter)), 0);
        assertEq(txbtc.balanceOf(relayer), 500 * UNIT);
        assertEq(pool.held(TXBTC), 2 * SIZE - SIZE - 500);
        assertTrue(pool.spent(77));

        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        adapter.redeem(t);
    }

    function test_redeemLeavesPendingTokensAlone() public {
        _payAndSettle(K1, 1);
        _payAndSettle(K2, 2);
        // a payment shown straight at TaxisPool: pending here
        bytes32 id = _payDirect(K3, SIZE, 1, 3);
        assertEq(txbtc.balanceOf(address(adapter)), AMOUNT);

        // the redeem burns only what the pool paid
        adapter.redeem(_redeemTx(K1, 77, 0));
        assertEq(txbtc.balanceOf(address(adapter)), AMOUNT);
        assertEq(pool.held(TXBTC), SIZE);

        // the pending one settles
        adapter.settle(id, INNER, alice, _memo(1));
        assertEq(txbtc.balanceOf(address(adapter)), 0);
        assertEq(pool.held(TXBTC), 2 * SIZE);
    }

    /// The exit is held to `mintedOn` before the spend, and the burn to the exit after it: a TaxisPool that burned more
    /// than it says the lock minted would not reach txBTC held here for other payments.
    function test_aBurnOfMoreThanTheExitIsRefused() public {
        _payAndSettle(K1, 1);
        _payAndSettle(K2, 2);
        _payDirect(K3, SIZE, 1, 3);
        taxis.setExtraBurn(AMOUNT);
        ShieldedPoolV2.Transaction memory t = _redeemTx(K1, 77, 0);
        vm.expectRevert(TaxisAdapter.WrongBurn.selector);
        adapter.redeem(t);
        assertFalse(pool.spent(77));
        assertEq(txbtc.balanceOf(address(adapter)), AMOUNT, "the unsettled payment's txBTC is untouched");
    }

    /// A lock that took several payments is redeemed by one exit of all it minted, and by no other exit.
    function test_aLockWithSeveralPaymentsRedeemsForAllItMinted() public {
        _payAndSettle(K1, 1);
        _payAndSettle(K1, 2);
        _payAndSettle(K1, 3);
        _payAndSettle(K2, 4);
        _payDirect(K3, SIZE, 1, 5); // unsettled, here
        assertEq(taxis.mintedOn(K1), 3 * AMOUNT);
        uint256 supply = txbtc.totalSupply();

        ShieldedPoolV2.Transaction memory t = _redeemTx(K1, 77, 0);
        vm.expectRevert(TaxisAdapter.WrongExit.selector); // one size: less than the lock minted
        adapter.redeem(t);
        t.exit = 2 * SIZE;
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);
        t.exit = 4 * SIZE;
        vm.expectRevert(TaxisAdapter.WrongExit.selector); // more than the lock minted
        adapter.redeem(t);
        t.exit = 0;
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);
        assertFalse(pool.spent(77));

        t.exit = 3 * SIZE;
        adapter.redeem(t);
        assertTrue(pool.spent(77));
        assertEq(txbtc.totalSupply(), supply - 3 * AMOUNT);
        assertEq(txbtc.balanceOf(address(adapter)), AMOUNT, "only the unsettled payment's txBTC is left here");
        assertEq(pool.held(TXBTC), SIZE);
    }

    function test_anExitAboveWhatTheLockMintedIsRefused() public {
        _payAndSettle(K1, 1);
        _payAndSettle(K2, 2);
        ShieldedPoolV2.Transaction memory t = _redeemTx(K1, 77, 0);
        t.exit = 2 * SIZE;
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);
        assertFalse(pool.spent(77));
    }

    function test_aLockWithAShownPaymentWaitsForIt() public {
        _payAndSettle(K1, 1);
        bytes32 id = adapter.show(_alicePays(K1, SIZE, 1, 2));
        ShieldedPoolV2.Transaction memory t = _redeemTx(K1, 77, 0);
        vm.expectRevert(bytes("Unsettled"));
        adapter.redeem(t);
        assertFalse(pool.spent(77));
        taxis.expire(id);
        adapter.redeem(t);
        assertTrue(pool.spent(77));
    }

    /// A lock nobody paid cannot be redeemed, whatever the adapter holds.
    function test_aLockNobodyPaidCannotBeRedeemed() public {
        _payAndSettle(K1, 1);
        _payDirect(K3, SIZE, 1, 3);
        ShieldedPoolV2.Transaction memory t = _redeemTx(K4, 77, 0);
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);
        assertFalse(pool.spent(77));
    }

    function test_redeemRefusals() public {
        _payAndSettle(K1, 1);
        _payAndSettle(K2, 2);
        ShieldedPoolV2.Transaction memory t;

        t = _redeemTx(K1, 77, 0);
        t.recipient = alice;
        vm.expectRevert(TaxisAdapter.NotForThisAdapter.selector);
        adapter.redeem(t);
        t = _redeemTx(K1, 77, 0);
        t.caller = address(0);
        vm.expectRevert(TaxisAdapter.NotForThisAdapter.selector);
        adapter.redeem(t);
        t = _redeemTx(K1, 77, 0);
        t.asset = ETH;
        vm.expectRevert(TaxisAdapter.WrongAsset.selector);
        adapter.redeem(t);
        t = _redeemTx(K1, 77, 0);
        t.exit = SIZE + 1;
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);
        t = _redeemTx(K1, 77, 0);
        t.exitData = abi.encode(uint8(1), K1, REDEEM_KEY);
        vm.expectRevert(TaxisAdapter.BadKind.selector);
        adapter.redeem(t);
        t = _redeemTx(K1, 77, 0);
        t.exitData = bytes.concat(t.exitData, hex"00");
        vm.expectRevert(TaxisAdapter.BadKind.selector);
        adapter.redeem(t);

        // only the adapter may submit a transaction that names it as caller
        t = _redeemTx(K1, 77, 0);
        vm.expectRevert(ShieldedPoolV2.NotCaller.selector);
        pool.transact(t);

        // a lock TaxisPool never listed has minted nothing
        t = _redeemTx(keccak256("unlisted"), 77, 0);
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);
        assertFalse(pool.spent(77));
        // a redeem key of zero: TaxisLocks refuses
        t = _redeemTx(K1, 77, 0);
        t.exitData = abi.encode(uint8(2), K1, bytes32(0));
        vm.expectRevert(bytes("Zero"));
        adapter.redeem(t);
        assertFalse(pool.spent(77));
        // a lock already redeemed
        adapter.redeem(_redeemTx(K1, 78, 0));
        t = _redeemTx(K1, 79, 0);
        vm.expectRevert();
        adapter.redeem(t);
        assertFalse(pool.spent(79));
    }

    function test_gas() public {
        uint256 g = gasleft();
        bytes32 first = _payAndSettle(K2, 1); // the first insert, out of the way
        assertTrue(adapter.done(first));
        bytes32 id = _payDirect(K1, SIZE, 1, 2);
        bytes memory memo = _memo(1);
        vm.prank(keeper);
        g = gasleft();
        adapter.settle(id, INNER, alice, memo);
        emit log_named_uint("settle (approve + shield txBTC + intent)", g - gasleft());
    }

    // ─────────── helpers ───────────

    /// The root of a tree holding (leaf, 0) at index 0.
    function _rootOfOne(uint256 leaf) internal view returns (uint256 node) {
        node = hasher.h2(0, leaf, 0);
        uint256 z = hasher.h2(0, 0, 0);
        for (uint256 l = 1; l < 32; ++l) {
            node = hasher.h2(0, node, z);
            z = hasher.h2(0, z, z);
        }
    }
}
