// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {V2DepositRouter, ITacitBlocksV2} from "../../src/V2DepositRouter.sol";
import {TaxisV2Adapter, ITaxisVaultV2, ITaxisLockV2} from "../../src/TaxisV2Adapter.sol";
import {HasherStack} from "../HasherStack.sol";
import {FlagVerifier, MockToken} from "../PoolV2Mocks.sol";
import {TaxisGate} from "taxis-vault/TaxisGate.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {IERC1155} from "oz/token/ERC1155/IERC1155.sol";
import {IERC20} from "oz/token/ERC20/IERC20.sol";

// Audit: the four checks of `V2DepositRouter` and `TaxisV2Adapter` that only a misbehaving contract behind them can reach, and
// that no test of the repo reached (pool micro-audit, I-12): the router's `Busy` and `InputLeft`, the adapter's `Busy` and
// `WrongBurn`. Each stand-in below is honest until it is told otherwise, so every test also shows the same call going through.

/// Stands in for TacitBlocksV2: ETH is asset 1, `token3` is asset 3. It can leave `keep` base units of a deposit with its
/// caller (ETH: sent back; a token: not pulled), and it can make one call back into its caller before it takes the deposit.
contract HostileV2 is ITacitBlocksV2 {
    uint256 public constant UNIT = 1e10;
    address public immutable token3;
    uint256 public keep;
    bytes public again;

    constructor(address token3_) {
        token3 = token3_;
    }

    function setKeep(uint256 k) external {
        keep = k;
    }

    function arm(bytes calldata data) external {
        again = data;
    }

    function tokenOf(bytes32 asset) external view returns (address) {
        return asset == bytes32(uint256(3)) ? token3 : address(0);
    }

    function deposit(bytes32 asset, uint256, uint256 amount, bytes32, address) external payable {
        if (again.length != 0) {
            bytes memory data = again;
            delete again;
            (bool ok, bytes memory ret) = msg.sender.call(data);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        if (asset == bytes32(uint256(1))) {
            if (keep != 0) {
                (bool sent,) = msg.sender.call{value: keep}("");
                require(sent, "send back");
            }
        } else {
            IERC20(token3).transferFrom(msg.sender, address(this), amount * UNIT - keep);
        }
    }
}

/// A kind 2 gate with the redeem `TaxisWeGate` has (the same checks, then consume and record the key), a test-only mint
/// route, and two ways to misbehave: one call back into its caller before the redeem, and a gift of the class token to its
/// caller after it.
contract HostileGate is TaxisGate {
    uint32 public constant KIND = 2;
    bytes public again;
    address public giftToken;
    uint256 public gift;

    constructor(bytes32 genesis) TaxisGate(genesis) {}

    function testIssue(address to, TaxisLock.Record calldata r) external returns (uint256) {
        return lock.issue(to, r);
    }

    function arm(bytes calldata data) external {
        again = data;
    }

    function setGift(address token, uint256 amount) external {
        giftToken = token;
        gift = amount;
    }

    function redeemCommit(uint256 id, uint64 expiry, bytes32 key) external {
        if (again.length != 0) {
            bytes memory data = again;
            delete again;
            (bool ok, bytes memory ret) = msg.sender.call(data);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        address owner = lock.ownerOf(id);
        if (owner != msg.sender || owner == address(vault)) revert NotOwner();
        TaxisLock.Record memory r = lock.record(id);
        if (block.timestamp < r.matureAt || block.timestamp > expiry || key == 0 || redeemKeyOf[r.seed] != 0) {
            revert InvalidOpening();
        }
        lock.consume(id);
        redeemKeyOf[r.seed] = key;
        if (gift != 0) IERC20(giftToken).transfer(msg.sender, gift);
    }
}

/// A class token whose `unwrap` burns `extra` more than it is asked to.
contract OverBurnToken is ERC20 {
    uint256 public constant classId = 1;
    uint256 public extra;

    function name() public pure override returns (string memory) {
        return "Over-burning class token";
    }

    function symbol() public pure override returns (string memory) {
        return "OVER";
    }

    function decimals() public pure override returns (uint8) {
        return 8;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setExtra(uint256 e) external {
        extra = e;
    }

    function unwrap(uint256 amount) external {
        _burn(msg.sender, amount + extra);
    }
}

/// Vault, lock and kind 2 gate in one, for `OverBurnToken`: every id is an escrowed lock of `sats`, of class 1, and a redeem
/// records the key.
contract OneLockTaxis {
    address public immutable token;
    uint64 public immutable sats;
    mapping(bytes32 => bytes32) public redeemKeyOf;

    constructor(address token_, uint64 sats_) {
        token = token_;
        sats = sats_;
    }

    function lock() external view returns (address) {
        return address(this);
    }

    function gate() external view returns (address) {
        return address(this);
    }

    function KIND() external pure returns (uint32) {
        return 2;
    }

    function wrapper(uint256 classId) external view returns (address) {
        return classId == 1 ? token : address(0);
    }

    function escrowed(uint256) external pure returns (bool) {
        return true;
    }

    function withdraw(uint256) external {}

    function record(uint256 id) external view returns (ITaxisLockV2.Record memory r) {
        r.sats = sats;
        r.seed = bytes32(id);
        r.classId = 1;
    }

    function redeemCommit(uint256 id, uint64, bytes32 key) external {
        redeemKeyOf[bytes32(id)] = key;
    }
}

/// `V2DepositRouter.run` against a V2 that misbehaves: `InputLeft` (line 131) and `Busy` (line 106).
contract AuditHostileRouterTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant UNIT = 1e10;
    bytes32 constant V2_ETH = bytes32(uint256(1));
    bytes32 constant V2_DAI = bytes32(uint256(3));
    bytes32 constant BODY = bytes32(uint256(0x1234567));

    FlagVerifier verifier;
    ShieldedPoolV2 pool;
    MockToken dai;
    uint256 daiId;
    HostileV2 v2;
    V2DepositRouter router;
    address alice = makeAddr("alice");
    address refund = makeAddr("refund");

    function setUp() public {
        verifier = new FlagVerifier();
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(HasherStack.make())), cfg);
        dai = new MockToken();
        daiId = pool.register(address(dai));
        v2 = new HostileV2(address(dai));
        router = new V2DepositRouter(pool, ITacitBlocksV2(address(v2)));
        vm.deal(alice, 10 ether);
        dai.mint(alice, 1e8 * UNIT);
        vm.startPrank(alice);
        pool.shield{value: 2 ether}(ETH, 2e8, 42, "");
        dai.approve(address(pool), type(uint256).max);
        pool.shield(daiId, 1e8, 44, "");
        vm.stopPrank();
    }

    function _tx(uint256 asset, bytes32 v2Asset, uint256 nf, uint64 amount)
        internal
        view
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = pool.root();
        t.asset = asset;
        t.nf = [nf, uint256(0)];
        t.recipient = address(router);
        t.caller = address(router);
        t.exit = amount;
        t.exitData = abi.encode(uint8(3), v2Asset, uint256(amount), uint256(amount), BODY, refund);
    }

    /// A V2 that takes less than the deposit leaves input in the router, which has no way to move it: the run reverts
    /// `InputLeft` and no note is spent. In ETH (one wei sent back) and in a token (one base unit not pulled).
    function test_v2_aDepositThatLeavesInputInTheRouterRevertsTheRun() public {
        ShieldedPoolV2.Transaction memory e = _tx(ETH, V2_ETH, 11, 0.5e8);
        ShieldedPoolV2.Transaction memory d = _tx(daiId, V2_DAI, 12, 1000);
        v2.setKeep(1);
        vm.expectRevert(V2DepositRouter.InputLeft.selector);
        router.run(e);
        vm.expectRevert(V2DepositRouter.InputLeft.selector);
        router.run(d);
        assertFalse(pool.spent(11));
        assertFalse(pool.spent(12));
        assertEq(pool.held(ETH), 2e8);
        assertEq(pool.held(daiId), 1e8);
        assertEq(address(router).balance, 0);
        assertEq(dai.balanceOf(address(router)), 0);

        // the same two runs against a V2 that takes the whole deposit
        v2.setKeep(0);
        router.run(e);
        router.run(d);
        assertTrue(pool.spent(11) && pool.spent(12));
        assertEq(address(v2).balance, 0.5 ether);
        assertEq(dai.balanceOf(address(v2)), 1000 * UNIT);
        assertEq(address(router).balance, 0);
        assertEq(dai.balanceOf(address(router)), 0);
        assertEq(dai.allowance(address(router), address(v2)), 0);
    }

    /// A V2 that calls `run` again from inside its `deposit` is refused there (`Busy`), and the refusal reverts the outer run:
    /// neither note is spent.
    function test_v2_aRunCannotBeEnteredFromTheDeposit() public {
        ShieldedPoolV2.Transaction memory first = _tx(ETH, V2_ETH, 11, 0.5e8);
        ShieldedPoolV2.Transaction memory second = _tx(ETH, V2_ETH, 12, 0.25e8);
        v2.arm(abi.encodeCall(V2DepositRouter.run, (second)));
        vm.expectRevert(V2DepositRouter.Busy.selector);
        router.run(first);
        assertFalse(pool.spent(11));
        assertFalse(pool.spent(12));
        assertEq(pool.held(ETH), 2e8);
        assertEq(address(v2).balance, 0);

        // one after the other, both go through (the failed run rolled the stand-in's armed call back with it: disarm it)
        v2.arm("");
        router.run(first);
        router.run(second);
        assertTrue(pool.spent(11) && pool.spent(12));
        assertEq(address(v2).balance, 0.75 ether);
        assertEq(address(router).balance, 0);
    }
}

/// `TaxisV2Adapter.redeemToBitcoin` against a gate, and a token, that misbehave: `Busy` (line 224 at the audited commit, the
/// `oneAtATime` lock) and `WrongBurn` (line 249).
contract AuditHostileAdapterTest is Test {
    uint256 constant CLASS_ID = 1;
    uint256 constant ASSET = 7;
    uint64 constant SATS = 10_000_000;
    uint64 constant EXPIRY = type(uint64).max;
    bytes32 constant KEY = 0x00000000000000000000000000000000000000000000000000000000000000c7;

    FlagVerifier verifier;
    address alice = makeAddr("alice");

    HostileGate gate;
    TaxisLock lock;
    TaxisVault vault;
    address token;
    ShieldedPoolV2 pool;
    TaxisV2Adapter adapter;

    function setUp() public {
        verifier = new FlagVerifier();
        gate = new HostileGate(bytes32(uint256(0xbeef)));
        lock = gate.lock();
        vault = gate.vault();
        // the class token exists once a lock of the class is deposited: a throwaway one
        _fundAndWrap(makeAddr("bootstrap"), keccak256("bootstrap"), 1);
        token = vault.wrapper(CLASS_ID);
        pool = _pool(token);
        adapter = new TaxisV2Adapter(pool, ITaxisVaultV2(address(vault)), ASSET);
        assertTrue(adapter.commits());
    }

    function _pool(address t) internal returns (ShieldedPoolV2) {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ASSET, t, 1);
        return new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(HasherStack.make())), cfg);
    }

    /// issues a lock to `to`, deposits it and wraps its units into the class token
    function _fundAndWrap(address to, bytes32 seed, uint64 sats) internal returns (uint256 id) {
        id = gate.testIssue(
            to,
            TaxisLock.Record({
                txid: seed,
                vout: 0,
                sats: sats,
                matureAt: 0,
                seed: seed,
                outputKey: keccak256(abi.encode("ok", seed)),
                commitment: keccak256(abi.encode("c", seed)),
                classId: CLASS_ID
            })
        );
        vm.prank(to);
        lock.approve(address(vault), id);
        vm.prank(to);
        vault.deposit(id);
        address tok = vault.wrapper(CLASS_ID);
        vm.prank(to);
        IERC1155(address(vault)).safeTransferFrom(to, tok, CLASS_ID, sats, "");
    }

    function _shield(uint64 sats, uint256 inner) internal {
        vm.prank(alice);
        IERC20(token).approve(address(adapter), sats);
        vm.prank(alice);
        adapter.shieldIn(sats, inner, "");
    }

    function _exit(ShieldedPoolV2 p, TaxisV2Adapter a, uint256 nf, uint256 id)
        internal
        view
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = p.root();
        t.asset = ASSET;
        t.nf = [nf, uint256(0)];
        t.recipient = address(a);
        t.caller = address(a);
        t.exit = SATS;
        t.exitData = abi.encode(id, KEY, EXPIRY, bytes32(0), bytes32(0));
    }

    /// A gate that calls `redeemToBitcoin` again from inside its redeem is refused there (`Busy`), and the refusal reverts
    /// the outer redeem: neither note is spent and both locks stay in the vault.
    function test_adapter_aRedeemCannotBeEnteredFromTheGate() public {
        uint256 id1 = _fundAndWrap(alice, keccak256("first"), SATS);
        uint256 id2 = _fundAndWrap(alice, keccak256("second"), SATS);
        _shield(SATS, 0x1234);
        _shield(SATS, 0x1235);
        ShieldedPoolV2.Transaction memory first = _exit(pool, adapter, 1, id1);
        ShieldedPoolV2.Transaction memory second = _exit(pool, adapter, 2, id2);
        gate.arm(abi.encodeCall(TaxisV2Adapter.redeemToBitcoin, (second)));
        vm.expectRevert(TaxisV2Adapter.Busy.selector);
        adapter.redeemToBitcoin(first);
        assertFalse(pool.spent(1));
        assertFalse(pool.spent(2));
        assertEq(pool.held(ASSET), 2 * uint256(SATS));
        assertTrue(vault.escrowed(id1) && vault.escrowed(id2));

        // one after the other, both go through
        gate.arm("");
        adapter.redeemToBitcoin(first);
        adapter.redeemToBitcoin(second);
        assertTrue(pool.spent(1) && pool.spent(2));
        assertEq(gate.redeemKeyOf(keccak256("first")), KEY);
        assertEq(gate.redeemKeyOf(keccak256("second")), KEY);
        assertEq(IERC20(token).balanceOf(address(adapter)), 0);
    }

    /// The adapter's balance of the class token must be, after the gate's call, what it was before the spend. Here the gate
    /// sends it one unit during the redeem: the redeem reverts `WrongBurn` and nothing is spent.
    function test_adapter_aBalanceChangedDuringTheGateCallRevertsTheRedeem() public {
        uint256 id = _fundAndWrap(alice, keccak256("gift"), SATS + 1);
        // SATS + 1 wrapped: one unit goes to the gate, the lock redeemed below is another one of SATS
        vm.prank(alice);
        IERC20(token).transfer(address(gate), 1);
        id = _fundAndWrap(alice, keccak256("lock"), SATS);
        _shield(SATS, 0x1234);
        ShieldedPoolV2.Transaction memory t = _exit(pool, adapter, 1, id);
        gate.setGift(token, 1);
        vm.expectRevert(TaxisV2Adapter.WrongBurn.selector);
        adapter.redeemToBitcoin(t);
        assertFalse(pool.spent(1));
        assertEq(pool.held(ASSET), SATS);
        assertTrue(vault.escrowed(id));
        assertEq(gate.redeemKeyOf(keccak256("lock")), bytes32(0));

        gate.setGift(token, 0);
        adapter.redeemToBitcoin(t);
        assertTrue(pool.spent(1));
        assertEq(gate.redeemKeyOf(keccak256("lock")), KEY);
    }

    /// The case the check is written for: a path that destroys more of the class token than the exit paid. The adapter holds
    /// five units that reached it from outside (nothing moves them: pool micro-audit, I-2); a token whose `unwrap` burns one
    /// unit too many would take it from those. The redeem reverts `WrongBurn`, the note is not spent, the five units are intact.
    function test_adapter_anUnwrapThatBurnsMoreRevertsTheRedeem() public {
        OverBurnToken over = new OverBurnToken();
        OneLockTaxis taxis = new OneLockTaxis(address(over), SATS);
        ShieldedPoolV2 p = _pool(address(over));
        TaxisV2Adapter a = new TaxisV2Adapter(p, ITaxisVaultV2(address(taxis)), ASSET);
        over.mint(address(a), 5);
        over.mint(alice, SATS);
        vm.startPrank(alice);
        over.approve(address(a), SATS);
        a.shieldIn(SATS, 0x1234, "");
        vm.stopPrank();
        ShieldedPoolV2.Transaction memory t = _exit(p, a, 1, 77);

        over.setExtra(1);
        vm.expectRevert(TaxisV2Adapter.WrongBurn.selector);
        a.redeemToBitcoin(t);
        assertFalse(p.spent(1));
        assertEq(p.held(ASSET), SATS);
        assertEq(over.balanceOf(address(a)), 5);
        assertEq(taxis.redeemKeyOf(bytes32(uint256(77))), bytes32(0));

        over.setExtra(0);
        a.redeemToBitcoin(t);
        assertTrue(p.spent(1));
        assertEq(over.balanceOf(address(a)), 5, "what the adapter held before is untouched");
        assertEq(taxis.redeemKeyOf(bytes32(uint256(77))), KEY);
    }
}
