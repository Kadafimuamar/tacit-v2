// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {SwapEscrow} from "../../src/SwapEscrow.sol";
import {SwapShieldRouter} from "../../src/SwapShieldRouter.sol";
import {ShieldBoxes} from "../../src/ShieldBox.sol";
import {TaxisV2Adapter, ITaxisVaultV2} from "../../src/TaxisV2Adapter.sol";
import {HasherStack} from "../HasherStack.sol";
import {MockToken, MockVenue, FlagVerifier} from "../PoolV2Mocks.sol";
import {TaxisGate} from "taxis-vault/TaxisGate.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {IERC1155} from "oz/token/ERC1155/IERC1155.sol";
import {IERC20} from "oz/token/ERC20/IERC20.sol";

/// A completer that hands the ETH tip it is paid straight to whoever paid it (the box) ... or, here, to the factory.
contract TipForwarder {
    address payable immutable to;

    constructor(address payable to_) {
        to = to_;
    }

    function complete(ShieldBoxes boxes, ShieldBoxes.Intent calldata i, bytes calldata memo) external {
        boxes.complete(i, memo);
    }

    receive() external payable {
        (bool ok,) = to.call{value: msg.value}("");
        require(ok, "the factory refused the tip");
    }
}

/// A completer whose tip payout tries to complete the same box again, and records why it could not.
contract ReentersComplete {
    ShieldBoxes immutable boxes;
    ShieldBoxes.Intent intent;
    bytes public lastError;

    constructor(ShieldBoxes b) {
        boxes = b;
    }

    function run(ShieldBoxes.Intent calldata i) external {
        intent = i;
        boxes.complete(i, "");
    }

    receive() external payable {
        ShieldBoxes.Intent memory i = intent;
        try boxes.complete(i, "") {}
        catch (bytes memory e) {
            lastError = e;
        }
    }
}

/// AUDIT (pool-micro-audit): the periphery, one contract at a time. The verifier says yes to anything (FlagVerifier): what is
/// tested is what each periphery contract and the pool do with a spend, not the proof.
contract AuditPeripheryTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant UNIT = 1e10;
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    ShieldedPoolV2 pool;
    MockToken token;
    uint256 tokenAsset;
    SwapEscrow escrow;
    SwapShieldRouter router;
    ShieldBoxes boxes;
    uint256 nonce;
    address claimer = address(0xC1A1);
    address locker = address(0x10C4);

    function setUp() public {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg);
        token = new MockToken();
        tokenAsset = pool.register(address(token));
        escrow = new SwapEscrow(pool);
        router = new SwapShieldRouter(pool);
        boxes = new ShieldBoxes(pool);
        // the pool holds 1,000,000 units of each asset
        vm.deal(address(this), 1_000_000 * UNIT + 10 ether);
        pool.shield{value: 1_000_000 * UNIT}(ETH, 1_000_000, 1, "");
        token.mint(address(this), 1_000_000 * UNIT);
        token.approve(address(pool), type(uint256).max);
        pool.shield(tokenAsset, 1_000_000, 1, "");
    }

    function _fresh() internal returns (uint256) {
        return uint256(keccak256(abi.encode("audit periphery", ++nonce))) % (pool.R() - 1) + 1;
    }

    /// A spend of `units` of `asset` with no outputs, paid to `to`.
    function _exit(uint256 asset, uint64 units, address to, address caller, bytes memory exitData)
        internal
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = pool.root();
        t.asset = asset;
        t.nf = [_fresh(), uint256(0)];
        t.recipient = to;
        t.exit = units;
        t.caller = caller;
        t.exitData = exitData;
    }

    // ─────────────────────────── a spend that names a periphery contract, sent around it ───────────────────────────

    /// INFO. The pool pays whoever a proof names. A spend that names a periphery contract as recipient but leaves `caller` 0
    /// can be sent to the pool by anyone, without the periphery contract's own entry. In a token the payout lands and nothing
    /// in the contract can ever move it. In ETH each contract refuses the payment, so the spend reverts and the note is kept.
    function test_info_aTokenPaidToAPeripheryContractAroundItsEntryIsStranded() public {
        address[3] memory to = [address(escrow), address(router), address(boxes)];
        for (uint256 k; k < 3; ++k) {
            ShieldedPoolV2.Transaction memory t = _exit(tokenAsset, 7, to[k], address(0), "");
            vm.prank(address(0xBEEF)); // anyone
            pool.transact(t);
            assertEq(token.balanceOf(to[k]), 7 * UNIT, "the payout landed");
            assertTrue(pool.spent(t.nf[0]), "and the note is spent");
        }
        // ETH: refused by each, the note stays
        for (uint256 k; k < 3; ++k) {
            ShieldedPoolV2.Transaction memory t = _exit(ETH, 7, to[k], address(0), "");
            vm.expectRevert();
            pool.transact(t);
            assertFalse(pool.spent(t.nf[0]));
            assertEq(to[k].balance, 0);
        }
    }

    // ─────────────────────────── SwapEscrow ───────────────────────────

    function _terms(uint256 asset, uint64 units) internal view returns (SwapEscrow.Terms memory s) {
        s.asset = asset;
        s.units = units;
        s.hashlock = sha256(abi.encodePacked(bytes32("preimage")));
        s.deadline = uint64(block.timestamp + 1 days);
        s.claimInner = 11;
        s.claimMemoHash = keccak256("");
        s.claimFallback = claimer;
        s.refundInner = 12;
        s.refundMemoHash = keccak256("");
        s.refundFallback = locker;
    }

    function _lock(SwapEscrow.Terms memory s) internal returns (uint256 nf0) {
        ShieldedPoolV2.Transaction memory t =
            _exit(s.asset, s.units, address(escrow), address(escrow), abi.encode(uint8(4), s));
        nf0 = t.nf[0];
        escrow.lock(t);
    }

    /// Each lock pays its own amount once, to one side, whatever else the escrow holds: a balance stranded in it (the case
    /// above) is neither needed nor touched by a lock, a failed shield, a withdrawal or a settlement.
    function test_escrow_eachLockPaysItsOwnAmountOnce_withAStrandedBalancePresent() public {
        vm.prank(address(0xBEEF));
        pool.transact(_exit(tokenAsset, 7, address(escrow), address(0), "")); // 7 units stranded
        SwapEscrow.Terms memory a = _terms(tokenAsset, 100);
        SwapEscrow.Terms memory b = _terms(tokenAsset, 40);
        uint256 nfA = _lock(a);
        uint256 nfB = _lock(b);
        assertEq(token.balanceOf(address(escrow)), 147 * UNIT);

        // A: claimed with a memo that is not the terms' memo: the secret is out, the funds are owed to the claim side
        escrow.claimHash(nfA, a, bytes32("preimage"), hex"01");
        assertEq(uint8(escrow.stateOf(escrow.lockIdOf(nfA, a))), uint8(SwapEscrow.State.ClaimOwed));
        assertEq(token.balanceOf(address(escrow)), 147 * UNIT, "nothing moved");
        // nobody but the claim side's fallback takes them, and it takes exactly A's amount
        vm.prank(locker);
        vm.expectRevert(SwapEscrow.NotFallback.selector);
        escrow.withdraw(nfA, a);
        vm.prank(claimer);
        escrow.withdraw(nfA, a);
        assertEq(token.balanceOf(claimer), 100 * UNIT);
        // once: no second withdrawal, settlement, claim or refund of A
        vm.prank(claimer);
        vm.expectRevert(SwapEscrow.NotOwed.selector);
        escrow.withdraw(nfA, a);
        vm.expectRevert(SwapEscrow.NotOwed.selector);
        escrow.settle(nfA, a, "");
        vm.expectRevert(SwapEscrow.NotLocked.selector);
        escrow.claimHash(nfA, a, bytes32("preimage"), "");
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(SwapEscrow.NotLocked.selector);
        escrow.refund(nfA, a, "");

        // B: refunded after the deadline into the refund side's note, by anyone
        uint256 held = pool.held(tokenAsset);
        vm.prank(address(0xBEEF));
        escrow.refund(nfB, b, "");
        assertEq(pool.held(tokenAsset), held + 40, "B went back into the pool");
        vm.expectRevert(SwapEscrow.NotOwed.selector);
        escrow.settle(nfB, b, "");
        vm.prank(locker);
        vm.expectRevert(SwapEscrow.NotOwed.selector);
        escrow.withdraw(nfB, b);

        assertEq(token.balanceOf(address(escrow)), 7 * UNIT, "what is left is the stranded balance, to the base unit");
        assertEq(token.allowance(address(escrow), address(pool)), 0, "no approval left behind");
    }

    /// The adaptor check at its edge: T = -G is opened by t = N - 1 (the one case where the check's hash word is 0), and by
    /// nothing else: not by t = 1 (G: the same x, the other parity), and T = G is not opened by N - 1.
    function test_escrow_adaptorEdge_minusG() public {
        assertEq(vm.addr(N - 1), 0x80C0dbf239224071c59dD8970ab9d542E3414aB2, "NEG_G_ADDR is the address of (N - 1) * G");
        SwapEscrow.Terms memory s = _terms(ETH, 10);
        s.hashlock = bytes32(0);
        s.adaptorX = GX;
        s.adaptorOdd = 1; // -G: y = p - Gy, odd (Gy is even)
        uint256 nf0 = _lock(s);
        vm.expectRevert(SwapEscrow.WrongSecret.selector);
        escrow.claim(nf0, s, 1, "");
        vm.expectRevert(SwapEscrow.WrongSecret.selector);
        escrow.claim(nf0, s, N - 2, "");
        vm.expectRevert(SwapEscrow.WrongSecret.selector);
        escrow.claim(nf0, s, N, "");
        vm.expectRevert(SwapEscrow.WrongSecret.selector);
        escrow.claim(nf0, s, 0, "");
        uint256 held = pool.held(ETH);
        escrow.claim(nf0, s, N - 1, "");
        assertEq(uint8(escrow.stateOf(escrow.lockIdOf(nf0, s))), uint8(SwapEscrow.State.Done));
        assertEq(pool.held(ETH), held + 10);

        // T = G (even y) is opened by 1 and not by N - 1
        s.adaptorOdd = 0;
        nf0 = _lock(s);
        vm.expectRevert(SwapEscrow.WrongSecret.selector);
        escrow.claim(nf0, s, N - 1, "");
        escrow.claim(nf0, s, 1, "");
        assertEq(uint8(escrow.stateOf(escrow.lockIdOf(nf0, s))), uint8(SwapEscrow.State.Done));
        assertEq(address(escrow).balance, 0);
    }

    /// `settle` pays only a lock that is owed, and only with the owed side's memo. The repo's suites assert neither: with
    /// the NotOwed check or the memo check of `settle` removed, all of them still pass (section 5). Without NotOwed, `settle`
    /// would pay the refund side of any terms at all out of the other locks' funds, which the second call below tries.
    function test_escrow_settleTakesOnlyTheOwedSideAndItsMemo() public {
        bytes memory memo = new bytes(1152);
        memo[0] = 0x01;
        SwapEscrow.Terms memory a = _terms(tokenAsset, 100);
        a.claimMemoHash = keccak256(memo);
        uint256 nf = _lock(a);
        // locked, not owed
        vm.expectRevert(SwapEscrow.NotOwed.selector);
        escrow.settle(nf, a, memo);
        // terms that were never locked, while the escrow holds a's funds: nothing to settle
        SwapEscrow.Terms memory ghost = _terms(tokenAsset, 100);
        ghost.refundInner = 99;
        vm.expectRevert(SwapEscrow.NotOwed.selector);
        escrow.settle(nf, ghost, "");
        assertEq(token.balanceOf(address(escrow)), 100 * UNIT);

        // claimed with a memo that is not the claim side's: the funds are owed to it
        escrow.claimHash(nf, a, bytes32("preimage"), "");
        assertEq(uint8(escrow.stateOf(escrow.lockIdOf(nf, a))), uint8(SwapEscrow.State.ClaimOwed));
        // settled only with the claim side's memo
        vm.expectRevert(SwapEscrow.BadMemo.selector);
        escrow.settle(nf, a, new bytes(1152));
        vm.expectRevert(SwapEscrow.BadMemo.selector);
        escrow.settle(nf, a, "");
        uint256 held = pool.held(tokenAsset);
        escrow.settle(nf, a, memo);
        assertEq(pool.held(tokenAsset), held + 100);
        assertEq(token.balanceOf(address(escrow)), 0);
        // and once
        vm.expectRevert(SwapEscrow.NotOwed.selector);
        escrow.settle(nf, a, memo);
    }

    // ─────────────────────────── SwapShieldRouter ───────────────────────────

    /// A run leaves the router's balances of its two assets as they were, to the base unit, when the router already holds
    /// both (forced ETH, a token sent by mistake): none of it is swapped, shielded or paid as dust.
    function test_swap_aRunTouchesNothingTheRouterAlreadyHolds() public {
        MockVenue venue = new MockVenue(token);
        venue.setRate(3e18 + 1234500000); // token base units per 1e18 wei: leaves 12345 base units below one unit
        vm.deal(address(router), 5 ether); // forced in
        token.mint(address(router), 9 * UNIT + 77);
        address relayer = address(0xFEE);

        SwapShieldRouter.Swap memory s = SwapShieldRouter.Swap({
            venue: address(venue),
            venueCall: abi.encodeCall(MockVenue.ethForToken, ()),
            assetOut: tokenAsset,
            minOut: 1,
            deadline: block.timestamp,
            innerOut: 21,
            memoOut: ""
        });
        ShieldedPoolV2.Transaction memory t =
            _exit(ETH, 1000, address(router), address(router), abi.encode(uint8(1), s));
        t.relayer = relayer; // no fee: only the dust payee
        uint256 heldOut = pool.held(tokenAsset);
        (, uint64 unitsOut) = router.run(t);

        uint256 got = 1000 * UNIT * (3e18 + 1234500000) / 1e18;
        assertEq(got % UNIT, 12345, "the venue's output is not whole units");
        assertEq(unitsOut, got / UNIT);
        assertEq(pool.held(tokenAsset), heldOut + got / UNIT, "the output note is the venue's output in whole units");
        assertEq(token.balanceOf(relayer), got % UNIT, "the remainder below one unit went to the relayer");
        assertEq(address(router).balance, 5 ether, "ETH as it was");
        assertEq(token.balanceOf(address(router)), 9 * UNIT + 77, "token as it was");
        assertEq(token.allowance(address(router), address(pool)), 0, "no approval left behind");
    }

    function _swapTo(address venue, uint256 assetOut) internal view returns (SwapShieldRouter.Swap memory) {
        return SwapShieldRouter.Swap({
            venue: venue,
            venueCall: abi.encodeCall(MockVenue.ethForToken, ()),
            assetOut: assetOut,
            minOut: 1,
            deadline: block.timestamp,
            innerOut: 21,
            memoOut: ""
        });
    }

    /// Refusals of the router that no test of the repo's own exercises (each of its suites still passes with the check
    /// removed, section 5): ETH outside a run, a spend without the router as caller, another kind, the input's own asset as
    /// output, the pool as venue, a venue without code.
    function test_swap_refusalsTheRepoSuitesDoNotExercise() public {
        MockVenue venue = new MockVenue(token);
        venue.setRate(3e18);
        (bool ok,) = address(router).call{value: 1}("");
        assertFalse(ok, "ETH outside a run");

        ShieldedPoolV2.Transaction memory t =
            _exit(ETH, 1000, address(router), address(0), abi.encode(uint8(1), _swapTo(address(venue), tokenAsset)));
        vm.expectRevert(SwapShieldRouter.NotForThisRouter.selector);
        router.run(t);

        t = _exit(ETH, 1000, address(router), address(router), abi.encode(uint8(2), _swapTo(address(venue), tokenAsset)));
        vm.expectRevert(SwapShieldRouter.BadKind.selector);
        router.run(t);

        t = _exit(ETH, 1000, address(router), address(router), abi.encode(uint8(1), _swapTo(address(venue), ETH)));
        vm.expectRevert(SwapShieldRouter.SameAsset.selector);
        router.run(t);

        t = _exit(ETH, 1000, address(router), address(router), abi.encode(uint8(1), _swapTo(address(pool), tokenAsset)));
        vm.expectRevert(SwapShieldRouter.BadVenue.selector);
        router.run(t);

        t = _exit(ETH, 1000, address(router), address(router), abi.encode(uint8(1), _swapTo(address(0xD00D), tokenAsset)));
        vm.expectRevert(SwapShieldRouter.BadVenue.selector);
        router.run(t);
        assertFalse(pool.spent(t.nf[0]));
    }

    /// A note holds at most 2^64 - 1 units. A swap whose output is one unit more is refused whole; at the bound it goes
    /// through. No test of the repo's own covers the bound (section 5): without it the router would shield the low 64 bits of
    /// the count and keep the rest of the output, with an approval to the pool left over.
    function test_swap_anOutputOfMoreThanANoteHoldsIsRefused() public {
        MockVenue venue = new MockVenue(token);
        uint256 most = uint256(type(uint64).max) * UNIT; // base units of the largest note
        // 1000 units of ETH are 1e13 wei; the venue pays value * rate / 1e18
        venue.setRate((most + UNIT) * 1e5);
        ShieldedPoolV2.Transaction memory t =
            _exit(ETH, 1000, address(router), address(router), abi.encode(uint8(1), _swapTo(address(venue), tokenAsset)));
        vm.expectRevert(SwapShieldRouter.BelowMinOut.selector);
        router.run(t);
        assertFalse(pool.spent(t.nf[0]));

        venue.setRate(most * 1e5);
        uint256 held = pool.held(tokenAsset);
        t = _exit(ETH, 1000, address(router), address(router), abi.encode(uint8(1), _swapTo(address(venue), tokenAsset)));
        (, uint64 unitsOut) = router.run(t);
        assertEq(unitsOut, type(uint64).max);
        assertEq(pool.held(tokenAsset), held + type(uint64).max);
        assertEq(token.balanceOf(address(router)), 0);
        assertEq(token.allowance(address(router), address(pool)), 0);
    }

    // ─────────────────────────── ShieldBoxes ───────────────────────────

    /// INFO. The factory takes ETH from anyone while a completion runs (it must: the box pays it). A completer's code runs in
    /// that window (the tip is force-sent with 100,000 gas), and what it sends the factory then is counted nowhere and stays.
    function test_info_boxes_ethSentToTheFactoryDuringACompletionStays() public {
        ShieldBoxes.Intent memory i = ShieldBoxes.Intent({
            asset: ETH,
            inner: 31,
            memoHash: keccak256(""),
            refund: locker,
            deadline: uint64(block.timestamp + 1 days),
            tip: 1 ether
        });
        address box = boxes.boxOf(i);
        vm.deal(box, 1 ether);
        TipForwarder completer = new TipForwarder(payable(address(boxes)));
        uint256 held = pool.held(ETH);
        completer.complete(boxes, i, "");
        // a tenth is the tip, the rest is shielded; the tip went back to the factory and sits there
        assertEq(pool.held(ETH), held + 0.9 ether / UNIT);
        assertEq(address(boxes).balance, 0.1 ether, "the tip, stranded in the factory");
        assertEq(box.balance, 0);
        // outside a completion the factory refuses ETH, and nothing moves what it holds
        (bool ok,) = address(boxes).call{value: 1}("");
        assertFalse(ok);
        vm.warp(block.timestamp + 2 days);
        boxes.refund(i, address(0));
        assertEq(address(boxes).balance, 0.1 ether);
    }

    /// A completer cannot complete again from inside its tip payout: `complete` is refused while one runs. The repo's two
    /// re-entry tests both go back in through `refund`; with the Busy check of `complete` removed they still pass (section 5).
    function test_boxes_completeCannotBeReenteredFromTheTip() public {
        ShieldBoxes.Intent memory i = ShieldBoxes.Intent({
            asset: ETH,
            inner: 32,
            memoHash: keccak256(""),
            refund: locker,
            deadline: uint64(block.timestamp + 1 days),
            tip: 1 ether
        });
        vm.deal(boxes.boxOf(i), 1 ether);
        ReentersComplete k = new ReentersComplete(boxes);
        uint256 held = pool.held(ETH);
        k.run(i);
        assertEq(k.lastError(), abi.encodeWithSelector(ShieldBoxes.Busy.selector), "refused, not served");
        assertEq(pool.held(ETH), held + 0.9 ether / UNIT);
        assertEq(address(k).balance, 0.1 ether);
    }
}

/// A TaxisGate with a test-only mint route (as test/TaxisV2Adapter.t.sol has): the adapter's work starts once a lock exists.
contract AuditGate is TaxisGate {
    constructor(bytes32 genesis) TaxisGate(genesis) {}

    function testIssue(address to, TaxisLock.Record calldata r) external returns (uint256) {
        return lock.issue(to, r);
    }
}

/// AUDIT (pool-micro-audit): TaxisV2Adapter over the real lock, vault and class token (taxis/vault/src).
contract AuditAdapterTest is Test {
    uint256 constant CLASS_ID = 1;
    uint256 constant ASSET = 5;
    uint64 constant SATS = 10_000_000;

    AuditGate gate;
    TaxisLock lock;
    TaxisVault vault;
    ShieldedPoolV2 pool;
    TaxisV2Adapter adapter;
    address token;
    address alice = makeAddr("alice");
    address carol = makeAddr("carol");
    uint256 bootId; // the class's first lock: in the vault, SATS satoshis

    function _record(bytes32 seed, uint64 sats) internal pure returns (TaxisLock.Record memory) {
        return TaxisLock.Record({
            txid: seed,
            vout: 0,
            sats: sats,
            matureAt: 0,
            seed: seed,
            outputKey: keccak256(abi.encode("ok", seed)),
            commitment: keccak256(abi.encode("c", seed)),
            classId: CLASS_ID
        });
    }

    function setUp() public {
        gate = new AuditGate(bytes32(uint256(0xbeef)));
        lock = gate.lock();
        vault = gate.vault();
        // the class's first lock, put in the vault and wrapped: this makes the class token
        address boot = makeAddr("bootstrap");
        bootId = gate.testIssue(boot, _record(keccak256("bootstrap"), SATS));
        vm.startPrank(boot);
        lock.approve(address(vault), bootId);
        vault.deposit(bootId);
        token = vault.wrapper(CLASS_ID);
        IERC1155(address(vault)).safeTransferFrom(boot, token, CLASS_ID, SATS, "");
        vm.stopPrank();
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ASSET, token, 1);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg);
        adapter = new TaxisV2Adapter(pool, ITaxisVaultV2(address(vault)), ASSET);
        // the pool holds the class's tokens
        vm.startPrank(boot);
        IERC20(token).approve(address(adapter), SATS);
        adapter.shieldIn(SATS, 0x1234, "");
        vm.stopPrank();
        // for the gas reading: a holder with the class token and an approval, made here so that the measured call starts cold
        uint256 forGas = gate.testIssue(carol, _record(keccak256("carol"), SATS));
        vm.startPrank(carol);
        lock.approve(address(vault), forGas);
        vault.deposit(forGas);
        IERC1155(address(vault)).safeTransferFrom(carol, token, CLASS_ID, SATS, "");
        IERC20(token).approve(address(adapter), SATS);
        vm.stopPrank();
    }

    /// What `shieldIn` costs with a full memo of non-zero bytes, on a tree that holds one pair (the scope file gives 593,365
    /// for one with no memo; a deep tree adds what section 6 of the report gives for `shield`). SHIELD_GAS, the least gas the
    /// call takes, is above it.
    function test_gas_adapterShieldIn() public {
        bytes memory memo = new bytes(1152);
        for (uint256 i; i < 1152; ++i) memo[i] = 0xff;
        bytes memory data = abi.encodeCall(TaxisV2Adapter.shieldIn, (SATS, 0x4321, memo));
        vm.prank(carol);
        (bool ok,) = address(adapter).call(data);
        Vm.Gas memory g = vm.lastCallGas();
        assertTrue(ok, "shieldIn");
        uint256 zeros;
        for (uint256 i; i < data.length; ++i) {
            if (data[i] == 0) ++zeros;
        }
        uint256 tokens = zeros + 4 * (data.length - zeros);
        uint256 standard = 21000 + 4 * tokens + g.gasTotalUsed;
        uint256 floor = 21000 + 10 * tokens;
        emit log_named_uint("TaxisV2Adapter.shieldIn: execution gas (frame)", g.gasTotalUsed);
        emit log_named_uint("  charged (EIP-7623)", standard > floor ? standard : floor);
        assertLt(g.gasTotalUsed, 800_000, "under SHIELD_GAS");
        assertEq(pool.held(ASSET), 2 * uint256(SATS));
    }

    /// What can reach the adapter from outside a redeem, and what happens to it.
    /// - Vault units: refused (the receipt hook takes them only from the class token, which sends them only in the adapter's
    ///   own unwrap). So the adapter never holds units a later redeem could spend in place of the exit.
    /// - A lock by safeTransferFrom: refused (the hook takes one only from the vault).
    /// - INFO. A lock by a plain transferFrom: it lands (no hook runs) and is stuck for good. The adapter is its owner, so
    ///   only the adapter could redeem it or put it in the vault, and its one path to the gate needs the lock to be in the
    ///   vault. The sender's loss alone: no redeem can name it.
    function test_info_whatReachesTheAdapterFromOutside() public {
        uint256 nft = gate.testIssue(alice, _record(keccak256("a lock"), SATS));
        uint256 other = gate.testIssue(alice, _record(keccak256("another"), SATS));
        vm.startPrank(alice);
        lock.approve(address(vault), other);
        vault.deposit(other); // alice holds SATS units
        vm.expectRevert(TaxisV2Adapter.BadReceipt.selector);
        IERC1155(address(vault)).safeTransferFrom(alice, address(adapter), CLASS_ID, SATS, "");
        vm.expectRevert(TaxisV2Adapter.NotForThisAdapter.selector);
        lock.safeTransferFrom(alice, address(adapter), nft);
        lock.transferFrom(alice, address(adapter), nft);
        vm.stopPrank();
        assertEq(lock.ownerOf(nft), address(adapter));

        // a redeem that names it: not escrowed, so it stops before anything is spent
        ShieldedPoolV2.Transaction memory t;
        t.root = pool.root();
        t.asset = ASSET;
        t.nf = [uint256(77), uint256(0)];
        t.recipient = address(adapter);
        t.caller = address(adapter);
        t.exit = SATS;
        t.exitData = abi.encode(nft, bytes32(uint256(1)), type(uint64).max, bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.NotEscrowed.selector);
        adapter.redeemToBitcoin(t);
        assertFalse(pool.spent(77));
        // nobody else can put it in the vault or redeem it: the adapter owns it
        vm.prank(alice);
        vm.expectRevert(TaxisVault.Ineligible.selector);
        vault.deposit(nft);
        vm.prank(alice);
        vm.expectRevert(TaxisGate.NotOwner.selector);
        gate.redeem(nft, bytes32(uint256(1)), type(uint64).max, bytes32(0), bytes32(0));
        assertEq(lock.ownerOf(nft), address(adapter), "stuck");
    }

    /// INFO. A redeem names one lock. Whoever holds that lock's worth of the class's vault units may take any lock out of the
    /// vault (the vault says so), the named one included, and can do it first: the redeem then stops at NotEscrowed with
    /// nothing spent, and its sender has paid for a revert. The holder can keep the lock (and redeem it at the gate) or put it
    /// back, two epochs later, which also voids an owner signature made for the redeem on a kind 1 gate. The spender signs
    /// again for another lock of the same satoshis, if the vault holds one.
    function test_info_aNamedLockCanBeTakenOutOfTheVaultFirst() public {
        // alice holds one lock's worth of units: she put a lock of her own in the vault
        uint256 hers = gate.testIssue(alice, _record(keccak256("alice's"), SATS));
        vm.startPrank(alice);
        lock.approve(address(vault), hers);
        vault.deposit(hers);
        vm.stopPrank();

        // a spender's redeem names the class's first lock
        ShieldedPoolV2.Transaction memory t;
        t.root = pool.root();
        t.asset = ASSET;
        t.nf = [uint256(79), uint256(0)];
        t.recipient = address(adapter);
        t.caller = address(adapter);
        t.exit = SATS;
        t.exitData = abi.encode(bootId, bytes32(uint256(1)), type(uint64).max, bytes32(0), bytes32(0));

        // alice takes that lock out first, with her units
        uint64 epoch = lock.epoch(bootId);
        vm.prank(alice);
        vault.withdraw(bootId);
        assertEq(lock.ownerOf(bootId), alice);
        vm.expectRevert(TaxisV2Adapter.NotEscrowed.selector);
        adapter.redeemToBitcoin(t);
        assertFalse(pool.spent(79), "nothing spent");
        assertEq(pool.held(ASSET), SATS);

        // and puts it back: escrowed again, two epochs later
        vm.startPrank(alice);
        lock.approve(address(vault), bootId);
        vault.deposit(bootId);
        vm.stopPrank();
        assertTrue(vault.escrowed(bootId));
        assertEq(lock.epoch(bootId), epoch + 2);
    }

    /// A redeem must name the adapter as the spend's caller, and the adapter's asset. With either check removed the repo's
    /// adapter suites still pass (section 5); the first is what keeps a wallet from making a redeem that anyone could send to
    /// the pool directly, which would leave the class tokens in the adapter (see the stranded-payout test above).
    function test_adapter_redeemNeedsItsCallerAndItsAsset() public {
        ShieldedPoolV2.Transaction memory t;
        t.root = pool.root();
        t.asset = ASSET;
        t.nf = [uint256(80), uint256(0)];
        t.recipient = address(adapter);
        t.exit = SATS;
        t.exitData = abi.encode(bootId, bytes32(uint256(1)), type(uint64).max, bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.NotForThisAdapter.selector);
        adapter.redeemToBitcoin(t);
        t.caller = address(adapter);
        t.asset = ASSET + 1;
        vm.expectRevert(TaxisV2Adapter.WrongAsset.selector);
        adapter.redeemToBitcoin(t);
        assertFalse(pool.spent(80));
    }

    /// The exit pays for exactly the lock withdrawn: with the adapter holding class tokens of its own (sent by mistake), a
    /// redeem neither needs nor burns them, and a redeem whose exit is not the lock's satoshis stops before the spend.
    function test_adapter_redeemBurnsExactlyTheExit() public {
        uint256 nft = gate.testIssue(alice, _record(keccak256("a lock"), SATS / 2));
        vm.startPrank(alice);
        lock.approve(address(vault), nft);
        vault.deposit(nft);
        IERC1155(address(vault)).safeTransferFrom(alice, token, CLASS_ID, SATS / 2, "");
        IERC20(token).transfer(address(adapter), 1234); // stray tokens in the adapter
        vm.stopPrank();

        ShieldedPoolV2.Transaction memory t;
        t.root = pool.root();
        t.asset = ASSET;
        t.nf = [uint256(78), uint256(0)];
        t.recipient = address(adapter);
        t.caller = address(adapter);
        t.exit = SATS / 2 - 1;
        // a base TaxisGate is kind 1: K, expiry and a BIP-340 signature. The exit is checked before any of it is read.
        t.exitData = abi.encode(nft, bytes32(uint256(1)), type(uint64).max, bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.WrongExit.selector);
        adapter.redeemToBitcoin(t);
        t.exit = SATS / 2;
        // with the right exit the spend runs, the lock comes out of the vault, and the gate refuses the (absent) signature:
        // everything reverts together, the note is unspent, the lock is back in the vault, the stray tokens untouched
        vm.expectRevert();
        adapter.redeemToBitcoin(t);
        assertFalse(pool.spent(78));
        assertTrue(vault.escrowed(nft));
        assertEq(IERC20(token).balanceOf(address(adapter)), 1234);
        assertEq(pool.held(ASSET), SATS);
    }
}

/// AUDIT (pool-micro-audit): a batch and the items in it.
contract AuditBatchTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;

    ShieldedPoolV2 pool;

    function setUp() public {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), 1e10);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg);
    }

    function _pay(uint256 i, address caller) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = ETH;
        t.nf = [uint256(keccak256(abi.encode("nf", i))) % (pool.R() - 1) + 1, uint256(0)];
        t.out = [uint256(keccak256(abi.encode("out", i))) % (pool.R() - 1) + 1, uint256(0)];
        t.memo0 = new bytes(1152);
        t.caller = caller;
    }

    /// INFO (the code says so at payMany): an item whose caller is 0 is a transaction anyone may send on its own. Sent ahead
    /// of the batch it spends its nullifier, and the whole batch reverts `Spent`: the batch's sender pays for a revert, the
    /// other items are not spent. With the sender named as caller in every item nobody else can send one.
    function test_info_anItemWithoutACallerCanBeSentAhead_whichRevertsTheBatch() public {
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](3);
        for (uint256 i; i < 3; ++i) ts[i] = _pay(i, address(0));
        vm.prank(address(0xBAD));
        pool.transact(ts[1]);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.payMany(ts);
        assertFalse(pool.spent(ts[0].nf[0]));
        assertFalse(pool.spent(ts[2].nf[0]));

        for (uint256 i; i < 3; ++i) ts[i] = _pay(10 + i, address(this));
        vm.prank(address(0xBAD));
        vm.expectRevert(ShieldedPoolV2.NotCaller.selector);
        pool.transact(ts[1]);
        pool.payMany(ts);
        assertTrue(pool.spent(ts[0].nf[0]) && pool.spent(ts[1].nf[0]) && pool.spent(ts[2].nf[0]));
    }
}
