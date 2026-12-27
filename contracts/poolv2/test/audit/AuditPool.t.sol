// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Hasher, IPoolV2Verifier} from "../../src/ShieldedPoolV2.sol";
import {BalanceReadFailed} from "../../src/TokenBalance.sol";
import {HasherStack} from "../HasherStack.sol";
import {FlagVerifier, MockToken} from "../PoolV2Mocks.sol";

/// Accepts exactly one (proof, public words) pair: the one the test computed on its own.
contract ExpectVerifier {
    bytes32 public want;

    function set(bytes32 w) external {
        want = w;
    }

    function verifyProof(bytes calldata proof, uint256[8] calldata pub) external view returns (bool) {
        return keccak256(abi.encode(proof, pub)) == want;
    }
}

/// A token with a settable `decimals()` answer (raw bytes, so short and long answers can be made) and plain balances.
contract ShapeToken {
    bytes public answer;
    bool public failDecimals;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function setAnswer(bytes calldata a) external {
        answer = a;
    }

    function setFail(bool f) external {
        failDecimals = f;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    fallback() external {
        // decimals() = 0x313ce567
        require(msg.sig == 0x313ce567 && !failDecimals, "no");
        bytes memory a = answer;
        assembly {
            return(add(a, 32), mload(a))
        }
    }
}

/// A listed token that lies: its balance of the pool is whatever makes a shield look paid, and it calls back into the pool
/// from every transfer. It can ruin its own asset; the tests check it can do nothing to another.
contract LiarToken {
    ShieldedPoolV2 public pool;
    uint256 public fake;
    bytes public lastReentry;
    uint256 public reentries;
    address public pushEthTo;

    function decimals() external pure returns (uint8) {
        return 18;
    }

    function setPool(ShieldedPoolV2 p) external {
        pool = p;
    }

    function setPush(address to) external {
        pushEthTo = to;
    }

    function balanceOf(address) external view returns (uint256) {
        return fake;
    }

    function transferFrom(address, address, uint256 amount) external returns (bool) {
        fake += amount; // nothing moves; the pool's balance just reads higher
        _reenter();
        return true;
    }

    function transfer(address, uint256) external returns (bool) {
        _reenter();
        if (pushEthTo != address(0)) {
            (bool ok,) = pushEthTo.call{value: 1}("");
            ok;
        }
        return true;
    }

    function _reenter() internal {
        ShieldedPoolV2.Transaction memory t;
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](1);
        uint64[] memory u = new uint64[](1);
        uint256[] memory i = new uint256[](1);
        bytes[] memory m = new bytes[](1);
        bytes[5] memory calls = [
            abi.encodeCall(ShieldedPoolV2.shield, (1, 1, 1, "")),
            abi.encodeCall(ShieldedPoolV2.shieldMany, (1, u, i, m)),
            abi.encodeCall(ShieldedPoolV2.transact, (t)),
            abi.encodeCall(ShieldedPoolV2.payMany, (ts)),
            abi.encodeCall(ShieldedPoolV2.register, (address(this)))
        ];
        for (uint256 k; k < 5; ++k) {
            (bool ok, bytes memory ret) = address(pool).call(calls[k]);
            require(!ok && bytes4(ret) == ShieldedPoolV2.Locked.selector, "an entry was open during a callback");
            ++reentries;
        }
    }

    receive() external payable {}
}

/// An ETH recipient that tries every entry during its payout and records what the pool shows at that moment.
contract Prober {
    ShieldedPoolV2 public pool;
    uint256 public asset;
    uint256 public seenHeld;
    uint256 public seenBalance;
    uint256 public seenRoot;
    bool public seenSpent;
    uint256 public nf;
    uint256 public tried;

    constructor(ShieldedPoolV2 p, uint256 a) {
        pool = p;
        asset = a;
    }

    function watch(uint256 n) external {
        nf = n;
    }

    receive() external payable {
        seenHeld = pool.held(asset);
        seenBalance = address(pool).balance;
        seenRoot = pool.root();
        seenSpent = pool.spent(nf);
        ShieldedPoolV2.Transaction memory t;
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](1);
        uint64[] memory u = new uint64[](1);
        uint256[] memory i = new uint256[](1);
        bytes[] memory m = new bytes[](1);
        bytes[5] memory calls = [
            abi.encodeCall(ShieldedPoolV2.shield, (asset, 1, 1, "")),
            abi.encodeCall(ShieldedPoolV2.shieldMany, (asset, u, i, m)),
            abi.encodeCall(ShieldedPoolV2.transact, (t)),
            abi.encodeCall(ShieldedPoolV2.payMany, (ts)),
            abi.encodeCall(ShieldedPoolV2.register, (address(this)))
        ];
        for (uint256 k; k < 5; ++k) {
            (bool ok, bytes memory ret) = address(pool).call(calls[k]);
            require(!ok && bytes4(ret) == ShieldedPoolV2.Locked.selector, "an entry was open during a payout");
            ++tried;
        }
    }
}

/// A recipient that takes ETH until it is armed, then refuses (what a relayer simulated is not what lands).
contract TwoFaced {
    bool public armed;

    function arm() external {
        armed = true;
    }

    receive() external payable {
        require(!armed, "armed");
    }
}

contract ForceSend {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

/// Audit: the pool's own guards, with a verifier that answers what it is told. Proofs are not in question here; what is
/// tested is what the pool hands the verifier, what it refuses before and after it, and what a hostile listed token or
/// recipient can reach.
contract AuditPoolTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant UNIT = 1e10;
    uint256 constant SLOT_HELD = 3;

    ShieldedPoolV2 pool;
    FlagVerifier flag;
    MockToken txbtc;
    bytes memo;

    function setUp() public {
        flag = new FlagVerifier();
        txbtc = new MockToken();
        pool = _newPool(address(flag));
        memo = new bytes(1152);
        vm.deal(address(this), 1e30);
    }

    function _newPool(address verifier) internal returns (ShieldedPoolV2) {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(5, address(txbtc), 1);
        return new ShieldedPoolV2(IPoolV2Verifier(verifier), IPoolV2Hasher(address(HasherStack.make())), cfg);
    }

    function _tx(uint256 nf) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = ETH;
        t.nf = [nf, uint256(0)];
    }

    // ───────────────────────── what the verifier is handed ─────────────────────────

    /// The eight words the pool hands the verifier are [root, asset, nf0, nf1, out0, out1, exit + fee, extHash], with exit + fee
    /// not truncated at its largest (2^65 - 2) and extHash the documented keccak, recomputed here field by field.
    function test_theEightPublicWordsAreWhatTheTransactionNames() public {
        ExpectVerifier ev = new ExpectVerifier();
        ShieldedPoolV2 p = _newPool(address(ev));
        // the pool holds enough for the largest public amount
        vm.store(address(p), keccak256(abi.encode(ETH, SLOT_HELD)), bytes32(uint256(2 ** 65)));
        vm.deal(address(p), uint256(2 ** 65) * UNIT);

        ShieldedPoolV2.Transaction memory t;
        t.proof = hex"00c0ffee";
        t.root = p.root();
        t.asset = ETH;
        t.nf = [uint256(R - 1), uint256(7)];
        t.out = [uint256(R - 2), uint256(9)];
        t.recipient = address(0xA11CE);
        t.exit = type(uint64).max;
        t.relayer = address(0xB0B);
        t.fee = type(uint64).max;
        t.caller = address(this);
        t.memo0 = memo;
        t.memo1 = bytes.concat(memo);
        t.memo1[5] = 0x77;
        t.exitData = hex"010203";

        uint256 ext = uint256(
            keccak256(
                abi.encode(
                    block.chainid, address(p), t.asset, t.recipient, t.exit, t.relayer, t.fee, t.caller,
                    keccak256(t.memo0), keccak256(t.memo1), keccak256(t.exitData)
                )
            )
        ) % R;
        assertEq(p.extHashOf(t), ext, "extHashOf");
        uint256[8] memory pub = [t.root, t.asset, t.nf[0], t.nf[1], t.out[0], t.out[1], uint256(2 ** 65 - 2), ext];

        // any other statement is refused by this verifier: first show that a wrong expectation fails
        ev.set(keccak256(abi.encode(t.proof, pub)) ^ bytes32(uint256(1)));
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        p.transact(t);
        ev.set(keccak256(abi.encode(t.proof, pub)));
        p.transact(t);
        assertEq(address(0xA11CE).balance, uint256(type(uint64).max) * UNIT, "exit paid in full");
        assertEq(address(0xB0B).balance, uint256(type(uint64).max) * UNIT, "fee paid in full");
        assertEq(p.held(ETH), 2, "held went down by exit + fee");
    }

    /// Each field outside the eight words moves extHash: chain, pool, recipient, exit, relayer, fee, caller, both memos, exitData.
    function test_extHashMovesWithEveryBoundField() public {
        ShieldedPoolV2.Transaction memory t = _tx(1);
        t.out = [uint256(5), uint256(6)];
        t.memo0 = memo;
        t.memo1 = memo;
        t.recipient = address(0x1);
        t.relayer = address(0x2);
        t.exit = 3;
        t.fee = 4;
        uint256 base = pool.extHashOf(t);

        // (a memory struct assignment aliases, so every field is put back by value)
        ShieldedPoolV2.Transaction memory u = t;
        u.recipient = address(0x3);
        assertTrue(pool.extHashOf(u) != base, "recipient");
        u.recipient = address(0x1);
        assertEq(pool.extHashOf(u), base);
        u.relayer = address(0x3);
        assertTrue(pool.extHashOf(u) != base, "relayer");
        u.relayer = address(0x2);
        assertEq(pool.extHashOf(u), base);
        u.exit = 4;
        u.fee = 3; // the same sum: the split is bound, not only the total
        assertTrue(pool.extHashOf(u) != base, "exit and fee swapped");
        u.exit = 3;
        u.fee = 4;
        assertEq(pool.extHashOf(u), base);
        // recipient and relayer swapped: each has its own slot
        u.recipient = address(0x2);
        u.relayer = address(0x1);
        assertTrue(pool.extHashOf(u) != base, "recipient and relayer swapped");
        u.recipient = address(0x1);
        u.relayer = address(0x2);
        u.caller = address(0x9);
        assertTrue(pool.extHashOf(u) != base, "caller");
        u.caller = address(0);
        assertEq(pool.extHashOf(u), base);
        u.asset = 5;
        assertTrue(pool.extHashOf(u) != base, "asset");
        u.asset = ETH;
        assertEq(pool.extHashOf(u), base);
        u.exitData = hex"00";
        assertTrue(pool.extHashOf(u) != base, "exitData");
        u.exitData = "";
        assertEq(pool.extHashOf(u), base);
        bytes memory m2 = bytes.concat(memo);
        m2[1151] = 0x01;
        u.memo0 = m2;
        assertTrue(pool.extHashOf(u) != base, "memo0");
        uint256 withMemo0 = pool.extHashOf(u);
        u.memo0 = memo;
        u.memo1 = m2;
        assertTrue(pool.extHashOf(u) != base, "memo1");
        assertTrue(pool.extHashOf(u) != withMemo0, "memo0 and memo1 are separate fields");
        u.memo1 = memo;
        assertEq(pool.extHashOf(u), base, "back to the start");
        // root, nullifiers, outputs and the proof are public words of their own, not part of extHash
        u.root = 123;
        u.nf = [uint256(5), uint256(6)];
        u.proof = hex"01";
        assertEq(pool.extHashOf(u), base, "root, nullifiers and proof are not in extHash");
        vm.chainId(block.chainid + 1);
        assertTrue(pool.extHashOf(u) != base, "chain");
        // another pool
        vm.chainId(block.chainid - 1);
        ShieldedPoolV2 other = _newPool(address(flag));
        assertTrue(other.extHashOf(u) != base, "pool address");
    }

    // ───────────────────────── aliasing ─────────────────────────

    /// A word at or above R is refused before it is used: x + R can never stand for x.
    function test_wordsAtOrAboveRAreRefused() public {
        pool.shield{value: 10 * UNIT}(ETH, 10, 1, "");
        ShieldedPoolV2.Transaction memory t = _tx(11);
        pool.transact(t); // 11 is spent
        // 11 + R is not "11 again" and not "a fresh nullifier": it is refused as a word
        t = _tx(11 + R);
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        pool.transact(t);
        t = _tx(12);
        t.nf[1] = 11 + R;
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        pool.transact(t);
        t = _tx(12);
        t.out[0] = R;
        t.memo0 = memo;
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        pool.transact(t);
        t = _tx(12);
        t.out[1] = type(uint256).max;
        t.memo1 = memo;
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        pool.transact(t);
        // the root and the asset are looked up, so their aliases are simply unknown
        t = _tx(12);
        t.root += R;
        vm.expectRevert(ShieldedPoolV2.UnknownRoot.selector);
        pool.transact(t);
        t = _tx(12);
        t.asset = 5 + R;
        vm.expectRevert(ShieldedPoolV2.UnknownAsset.selector);
        pool.transact(t);
        vm.expectRevert(ShieldedPoolV2.UnknownAsset.selector);
        pool.shield{value: UNIT}(ETH + R, 1, 1, "");
        vm.expectRevert(ShieldedPoolV2.NotField.selector);
        pool.shield{value: UNIT}(ETH, 1, R, "");
        assertFalse(pool.spent(12), "nothing was spent by a refused call");
    }

    // ───────────────────────── nullifiers ─────────────────────────

    function test_oneNullifierOnce_inATransactionAndAcrossABatch() public {
        ShieldedPoolV2.Transaction memory t = _tx(21);
        t.nf[1] = 21;
        vm.expectRevert(ShieldedPoolV2.DuplicateNullifier.selector);
        pool.transact(t);
        t = _tx(0);
        t.nf[1] = 21;
        vm.expectRevert(ShieldedPoolV2.NoInput.selector);
        pool.transact(t);

        // a batch whose second item reuses the first item's nullifier, in either slot
        for (uint256 slot; slot < 2; ++slot) {
            ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](2);
            ts[0] = _tx(30);
            ts[0].out[0] = 1;
            ts[0].memo0 = memo;
            ts[1] = _tx(31);
            ts[1].nf[slot] = 30;
            if (slot == 0) ts[1].nf[1] = 31;
            ts[1].out[0] = 2;
            ts[1].memo0 = memo;
            vm.expectRevert(ShieldedPoolV2.Spent.selector);
            pool.payMany(ts);
        }
        assertFalse(pool.spent(30), "the refused batch spent nothing");
        assertEq(pool.nextIndex(), 0, "and inserted nothing");

        // the note spent on its own, then inside a batch
        ShieldedPoolV2.Transaction[] memory one = new ShieldedPoolV2.Transaction[](1);
        one[0] = _tx(30);
        one[0].out[0] = 1;
        one[0].memo0 = memo;
        pool.payMany(one);
        one[0].root = pool.root();
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.payMany(one);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(one[0]);
    }

    // ───────────────────────── the registry ─────────────────────────

    function _shape(bytes memory answer) internal returns (ShapeToken s) {
        s = new ShapeToken();
        s.setAnswer(answer);
        s.mint(address(this), 1);
    }

    function test_register_edges() public {
        // 27 decimals is the largest: unit 10^19 < 2^64; 28 would be 10^20 >= 2^64
        ShapeToken s27 = _shape(abi.encode(uint256(27)));
        uint256 id27 = pool.register(address(s27));
        assertEq(pool.unitOf(id27), 1e19);
        assertLt(pool.unitOf(id27), 2 ** 64);
        address t28 = address(_shape(abi.encode(uint256(28))));
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(t28);
        address tMax = address(_shape(abi.encode(type(uint256).max)));
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(tMax);
        // 8 decimals and below: unit 1
        assertEq(pool.unitOf(pool.register(address(_shape(abi.encode(uint256(8)))))), 1);
        assertEq(pool.unitOf(pool.register(address(_shape(abi.encode(uint256(9)))))), 10);
        assertEq(pool.unitOf(pool.register(address(_shape(abi.encode(uint256(1)))))), 1);
        // a short answer is refused; a long one is read by its first word
        address tShort = address(_shape(hex"12"));
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(tShort);
        address t31 = address(_shape(new bytes(31)));
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(t31);
        assertEq(pool.unitOf(pool.register(address(_shape(abi.encode(uint256(18), uint256(999)))))), 1e10);
        // zero decimals with a supply lists with unit 1; without a supply it is refused
        assertEq(pool.unitOf(pool.register(address(_shape(abi.encode(uint256(0)))))), 1);
        ShapeToken noSupply = new ShapeToken();
        noSupply.setAnswer(abi.encode(uint256(0)));
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(address(noSupply));
        // a reverting decimals()
        ShapeToken bad = _shape(abi.encode(uint256(18)));
        bad.setFail(true);
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(address(bad));
        // what is not a token: an account without code, the pool, its hasher, its verifier, address(0)
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(address(0xE0A));
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(address(pool));
        address h = address(pool.hasher());
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(h);
        address v = address(pool.verifier());
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(v);
        vm.expectRevert(ShieldedPoolV2.BadToken.selector);
        pool.register(address(0));
        // the token listed at construction cannot be listed again under a derived id
        vm.expectRevert(ShieldedPoolV2.AlreadyListed.selector);
        pool.register(address(txbtc));
        vm.expectRevert(ShieldedPoolV2.AlreadyListed.selector);
        pool.register(address(s27));
        // the id is the documented hash, below R, and is none of the fixed ids
        uint256 want = uint256(sha256(abi.encodePacked("tacit-evm-token-v1", uint64(block.chainid), address(s27)))) % R;
        assertEq(id27, want);
        assertTrue(id27 != 5 && id27 != ETH && id27 != 0);
    }

    /// The unit is read once. A token whose decimals() changes afterwards (an upgrade, a re-delegated account) keeps the unit
    /// it was listed with: amounts stay units * unit, nothing in the pool is rescaled.
    function test_register_unitIsFixedAtListing() public {
        ShapeToken s = _shape(abi.encode(uint256(18)));
        uint256 id = pool.register(address(s));
        s.setAnswer(abi.encode(uint256(6)));
        assertEq(pool.unitOf(id), 1e10);
        s.mint(address(this), 5e10);
        pool.shield(id, 5, 1, "");
        assertEq(s.balanceOf(address(pool)), 5e10);
        ShieldedPoolV2.Transaction memory t = _tx(41);
        t.asset = id;
        t.recipient = address(0xCAFE);
        t.exit = 5;
        pool.transact(t);
        assertEq(s.balanceOf(address(0xCAFE)), 5e10);
    }

    /// A listed token whose code is gone (made and destroyed in one transaction, or a re-delegated account): its asset stays
    /// listed, a shield of it reverts (the balance cannot be read), and nothing is counted.
    function test_register_tokenWhoseCodeIsGone() public {
        ShapeToken s = _shape(abi.encode(uint256(18)));
        uint256 id = pool.register(address(s));
        vm.etch(address(s), "");
        vm.expectRevert(BalanceReadFailed.selector);
        pool.shield(id, 1, 1, "");
        assertEq(pool.held(id), 0);
        // an exit of that asset cannot move anything either (there is nothing held; with FlagVerifier the last line is `held`)
        ShieldedPoolV2.Transaction memory t = _tx(42);
        t.asset = id;
        t.recipient = address(0xCAFE);
        t.exit = 1;
        vm.expectRevert(); // arithmetic underflow of held
        pool.transact(t);
    }

    // ───────────────────────── a hostile listed token ─────────────────────────

    /// A token that lies about balances and calls back from every transfer: it mints itself notes for nothing, and with a
    /// verifier that would accept anything it still cannot take a wei of ETH or a unit of txBTC: its exits pay in itself.
    function test_hostileTokenIsConfinedToItsOwnAsset() public {
        LiarToken liar = new LiarToken();
        liar.setPool(pool);
        uint256 id = pool.register(address(liar));
        pool.shield{value: 100 * UNIT}(ETH, 100, 1, "");
        txbtc.mint(address(this), 50);
        txbtc.approve(address(pool), 50);
        pool.shield(5, 50, 1, "");

        pool.shield(id, type(uint64).max, 1, ""); // "paid" with a lie
        assertEq(pool.held(id), type(uint64).max);
        assertEq(liar.reentries(), 5, "all five entries were tried from transferFrom and were locked");

        ShieldedPoolV2.Transaction memory t = _tx(51);
        t.asset = id;
        t.recipient = address(0xCAFE);
        t.exit = type(uint64).max;
        t.relayer = address(0xB0B);
        pool.transact(t);
        assertEq(liar.reentries(), 10, "and from transfer");
        assertEq(address(pool).balance, 100 * UNIT, "ETH untouched");
        assertEq(pool.held(ETH), 100);
        assertEq(txbtc.balanceOf(address(pool)), 50, "txBTC untouched");
        assertEq(pool.held(5), 50);
        assertEq(address(0xCAFE).balance, 0);
        // the lie cannot be spent as another asset: held is per asset, and an exit of ETH above what ETH holds underflows
        t = _tx(52);
        t.recipient = address(0xCAFE);
        t.exit = 101;
        vm.expectRevert();
        pool.transact(t);
    }

    // ───────────────────────── reentrancy and what a payout can see ─────────────────────────

    /// During the exit payout every entry is locked, and what the pool shows is already final for this spend: the nullifier
    /// spent, the root moved, `held` reduced; its ETH balance is never below held * unit (the fee is still to be paid).
    function test_duringAPayoutEveryEntryIsLockedAndStateIsFinal() public {
        pool.shield{value: 100 * UNIT}(ETH, 100, 1, "");
        Prober prober = new Prober(pool, ETH);
        prober.watch(61);
        ShieldedPoolV2.Transaction memory t = _tx(61);
        t.recipient = address(prober);
        t.exit = 30;
        t.relayer = address(0xB0B);
        t.fee = 5;
        t.out[0] = 77;
        t.memo0 = memo;
        uint256 rootBefore = pool.root();
        pool.transact(t);
        assertEq(prober.tried(), 5);
        assertEq(prober.seenHeld(), 65, "held already reduced by exit + fee");
        assertTrue(prober.seenSpent(), "nullifier already spent");
        assertTrue(prober.seenRoot() != rootBefore && prober.seenRoot() == pool.root(), "root already final");
        assertEq(prober.seenBalance(), 70 * UNIT, "balance mid-payout: exit gone, fee not yet");
        assertGe(prober.seenBalance(), prober.seenHeld() * UNIT, "never below what held accounts for");
        assertEq(address(pool).balance, pool.held(ETH) * UNIT, "equal again at the end");
    }

    /// ETH pushed into the pool from outside (selfdestruct) changes no accounting: `held` is untouched and never reads the balance.
    function test_forcedEtherChangesNoAccounting() public {
        pool.shield{value: 10 * UNIT}(ETH, 10, 1, "");
        new ForceSend{value: 3 ether}(payable(address(pool)));
        assertEq(address(pool).balance, 10 * UNIT + 3 ether);
        assertEq(pool.held(ETH), 10);
        // the surplus is not withdrawable through the pool's own arithmetic: an exit above held fails
        ShieldedPoolV2.Transaction memory t = _tx(71);
        t.recipient = address(0xCAFE);
        t.exit = 11;
        vm.expectRevert();
        pool.transact(t);
        t.exit = 10;
        pool.transact(t);
        assertEq(address(pool).balance, 3 ether, "the forced ether stays for good");
    }

    // ───────────────────────── relayer griefing (INFO) ─────────────────────────

    /// The recipient is paid before the relayer, with all the gas, and a failed payout reverts the spend. A recipient
    /// contract can therefore take a relayed exit in simulation and refuse it on chain: the relayer pays for a revert and the
    /// note is still unspent. Nothing is lost by the pool or the note's owner.
    function test_info_recipientCanFailARelayedExitAfterSimulation() public {
        pool.shield{value: 100 * UNIT}(ETH, 100, 1, "");
        TwoFaced r = new TwoFaced();
        ShieldedPoolV2.Transaction memory t = _tx(81);
        t.recipient = address(r);
        t.exit = 90;
        t.relayer = address(0xB0B);
        t.fee = 10;
        uint256 snap = vm.snapshotState();
        pool.transact(t); // the relayer's simulation: fine
        assertEq(address(0xB0B).balance, 10 * UNIT);
        vm.revertToState(snap);
        r.arm(); // lands before the relayer's transaction
        vm.expectRevert();
        pool.transact(t);
        assertFalse(pool.spent(81), "the note is not spent");
        assertEq(address(0xB0B).balance, 0, "the relayer got nothing for its gas");
    }
}
