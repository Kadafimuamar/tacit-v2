// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {SwapShieldRouter, SwapExecutor} from "../src/SwapShieldRouter.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier, MockToken} from "./PoolV2Mocks.sol";

interface ITokenLike {
    function balanceOf(address) external view returns (uint256);
    function allowance(address, address) external view returns (uint256);
}

/// USDT's approve rule and ABI: no return values, and an allowance can only be changed to or from zero.
contract UsdtLike {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function decimals() external pure returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function approve(address s, uint256 a) external {
        require(a == 0 || allowance[msg.sender][s] == 0, "usdt approve");
        allowance[msg.sender][s] = a;
    }

    function transfer(address to, uint256 a) external {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
    }

    function transferFrom(address f, address to, uint256 a) external {
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
    }
}

/// An input token that delivers one unit of another asset to the router when it is paid out, so that a run whose venue
/// call is not a swap still satisfies the output check. Lets a test choose any venue call for a run.
contract CompanionToken {
    mapping(address => uint256) public balanceOf;
    address router;
    MockToken out;

    function set(address r, MockToken o) external {
        router = r;
        out = o;
    }

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    /// The approval itself uses up the approver's balance, so the input counts as spent whatever the venue call does.
    function approve(address, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        if (to == router) out.mint(router, 1e10);
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        balanceOf[f] -= a;
        balanceOf[to] += a;
        return true;
    }
}

/// A venue call target that takes the offered input without being asked anything else.
contract Taker {
    function take(address token, uint256 amount) external {
        UsdtLike(token).transferFrom(msg.sender, address(this), amount);
    }
}

/// An exact-in venue with the delivery variants a run must support; after delivering it calls `hook`.
contract Venue {
    address public token;
    address public hook;
    address public lastCaller;

    constructor(address t, address h) {
        token = t;
        hook = h;
    }

    receive() external payable {}

    function swap(uint256 amountOut) external payable {
        lastCaller = msg.sender;
        UsdtLike(token).transfer(msg.sender, amountOut);
        if (hook != address(0)) Spender(hook).poke(msg.sender);
    }

    function swapTo(address to, uint256 amountOut) external payable {
        lastCaller = msg.sender;
        UsdtLike(token).transfer(to, amountOut);
    }

    function sell(address tokenIn, uint256 amountIn, uint256 ethOut) external {
        lastCaller = msg.sender;
        UsdtLike(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        payable(msg.sender).transfer(ethOut); // the 2300-gas stipend
    }

    function reenter(SwapShieldRouter r, ShieldedPoolV2.Transaction calldata t) external payable {
        r.run(t);
    }
}

/// Uses whatever allowance `from` has given it on `t`, up to `amount`.
contract Spender {
    UsdtLike t;
    uint256 amount;

    constructor(UsdtLike t_, uint256 amount_) {
        t = t_;
        amount = amount_;
    }

    function poke(address from) external {
        if (t.allowance(from, address(this)) >= amount) t.transferFrom(from, address(this), amount);
    }
}

abstract contract Base is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    ShieldedPoolV2 pool;
    SwapShieldRouter router;
    uint256 nonce = 1000;
    address other = address(0x07);
    address user = address(0xA11CE);

    function _deploy() internal {
        ShieldedPoolV2.AssetConfig[] memory a = new ShieldedPoolV2.AssetConfig[](1);
        a[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), 1e10);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), a);
        router = new SwapShieldRouter(pool);
    }

    function _tx(uint256 asset, uint64 exit, SwapShieldRouter.Swap memory s)
        internal
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = pool.root();
        t.asset = asset;
        t.nf[0] = nonce++;
        t.recipient = address(router);
        t.caller = address(router);
        t.exit = exit;
        t.exitData = abi.encode(uint8(1), s);
    }

    /// A run by someone else whose venue call is `data` on `target`.
    function _runVenueCall(address target, bytes memory data) internal {
        MockToken x = new MockToken();
        uint256 xId = pool.register(address(x));
        CompanionToken c = new CompanionToken();
        uint256 cId = pool.register(address(c));
        c.mint(other, 1);
        vm.prank(other);
        pool.shield(cId, 1, 7, "");
        c.set(address(router), x);
        router.run(_tx(cId, 1, SwapShieldRouter.Swap(target, data, xId, 0, type(uint256).max, 9, "")));
    }

    function _id(address token) internal returns (uint256 id) {
        id = pool.assetOfToken(token);
        if (id == 0) id = pool.register(token);
    }

    function _ethTo(address token, address venue, bytes memory call_, uint256 minOut) internal returns (uint64 units) {
        uint256 id = _id(token);
        vm.deal(user, 1 ether);
        vm.prank(user);
        pool.shield{value: 1 ether}(ETH, 1e8, 11, "");
        (, units) = router.run(_tx(ETH, 1e8, SwapShieldRouter.Swap(venue, call_, id, minOut, type(uint256).max, 13, "")));
    }
}

/// Every run's venue call is made from an address of its own: what one venue call does there has no effect on the
/// router or on any other run.
contract SwapShieldRouterExecutorTest is Base {
    UsdtLike usdt;
    Venue v;

    function setUp() public {
        _deploy();
        usdt = new UsdtLike();
        v = new Venue(address(usdt), address(0));
        usdt.mint(address(v), 100_000e6);
    }

    function _out(uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(Venue.swap, (amount));
    }

    function test_outputIsShieldedFromAVenueThatPaysItsCaller() public {
        assertEq(_ethTo(address(usdt), address(v), _out(3000e6), 2900e6), 3000e6);
        assertEq(usdt.balanceOf(address(pool)), 3000e6);
        assertEq(usdt.balanceOf(address(router)), 0);
        assertEq(usdt.balanceOf(v.lastCaller()), 0);
        assertEq(v.lastCaller().balance, 0);
    }

    function test_outputIsShieldedFromAVenueThatPaysTheRouter() public {
        bytes memory c = abi.encodeCall(Venue.swapTo, (address(router), 3000e6));
        assertEq(_ethTo(address(usdt), address(v), c, 2900e6), 3000e6);
    }

    function test_theVenuesCallerIsNeitherTheRouterNorReused() public {
        _ethTo(address(usdt), address(v), _out(3000e6), 2900e6);
        address first = v.lastCaller();
        _ethTo(address(usdt), address(v), _out(3000e6), 2900e6);
        address second = v.lastCaller();
        assertTrue(first != address(router) && second != address(router));
        assertTrue(first != router.executorCode() && second != router.executorCode());
        assertTrue(first != second);
    }

    function test_executorAnswersOnlyToItsRouter() public {
        _ethTo(address(usdt), address(v), _out(3000e6), 2900e6);
        SwapExecutor used = SwapExecutor(payable(v.lastCaller()));
        assertEq(used.router(), address(router));
        vm.expectRevert(SwapExecutor.NotRouter.selector);
        used.swap(address(usdt), "", address(0), 0, address(usdt));
        SwapExecutor code = SwapExecutor(payable(router.executorCode()));
        vm.expectRevert(SwapExecutor.NotRouter.selector);
        code.swap(address(usdt), "", address(0), 0, address(usdt));
    }

    function test_outputApprovalIsUnaffectedByAnEarlierVenueCall() public {
        _runVenueCall(address(usdt), abi.encodeCall(UsdtLike.approve, (address(pool), 1)));
        assertEq(usdt.allowance(address(router), address(pool)), 0);
        assertEq(_ethTo(address(usdt), address(v), _out(3000e6), 2900e6), 3000e6);
    }

    function test_inputApprovalIsUnaffectedByAnEarlierVenueCall() public {
        Taker taker = new Taker();
        _runVenueCall(address(usdt), abi.encodeCall(UsdtLike.approve, (address(taker), 1)));
        assertEq(usdt.allowance(address(router), address(taker)), 0);

        uint256 id = _id(address(usdt));
        MockToken out = new MockToken();
        uint256 outId = _id(address(out));
        usdt.mint(user, 500e6);
        vm.startPrank(user);
        usdt.approve(address(pool), 500e6);
        pool.shield(id, 500e6, 3, "");
        vm.stopPrank();
        PayingTaker p = new PayingTaker(out, address(router));
        router.run(
            _tx(id, 500e6, SwapShieldRouter.Swap(
                address(p), abi.encodeCall(PayingTaker.take, (address(usdt), 500e6)), outId, 1e10, type(uint256).max, 5, ""
            ))
        );
        assertEq(usdt.balanceOf(address(p)), 500e6);
    }

    function test_routerGrantsNoAllowanceThroughAVenueCall() public {
        Spender s = new Spender(usdt, 100e6);
        _runVenueCall(address(usdt), abi.encodeCall(UsdtLike.approve, (address(s), type(uint256).max)));
        assertEq(usdt.allowance(address(router), address(s)), 0);
        Venue hooked = new Venue(address(usdt), address(s));
        usdt.mint(address(hooked), 3000e6);
        assertEq(_ethTo(address(usdt), address(hooked), _out(3000e6), 2900e6), 3000e6);
        assertEq(usdt.balanceOf(address(s)), 0);
    }

    function test_venueMayPayEthWithTheStipend() public {
        uint256 id = _id(address(usdt));
        usdt.mint(user, 500e6);
        vm.startPrank(user);
        usdt.approve(address(pool), 500e6);
        pool.shield(id, 500e6, 3, "");
        vm.stopPrank();
        vm.deal(address(v), 2 ether);
        (, uint64 units) = router.run(
            _tx(id, 500e6, SwapShieldRouter.Swap(
                address(v), abi.encodeCall(Venue.sell, (address(usdt), 500e6, 1 ether)), ETH, 1 ether, type(uint256).max, 5, ""
            ))
        );
        assertEq(units, 1e8);
        assertEq(address(router).balance, 0);
    }

    function test_partialSpendOfATokenInputIsRefused() public {
        uint256 id = _id(address(usdt));
        usdt.mint(user, 500e6);
        vm.startPrank(user);
        usdt.approve(address(pool), 500e6);
        pool.shield(id, 500e6, 3, "");
        vm.stopPrank();
        vm.deal(address(v), 2 ether);
        ShieldedPoolV2.Transaction memory t = _tx(id, 500e6, SwapShieldRouter.Swap(
            address(v), abi.encodeCall(Venue.sell, (address(usdt), 499e6, 1 ether)), ETH, 1, type(uint256).max, 5, ""
        ));
        vm.expectRevert(SwapExecutor.InputLeft.selector);
        router.run(t);
        assertFalse(pool.spent(t.nf[0]));
    }

    function test_balancesAlreadyAtTheNextExecutorsAddressDoNotStopARun() public {
        // the router's nonce is 2 after its constructor made the executor code, so this is the first run's proxy
        address next = vm.computeCreateAddress(address(router), vm.getNonce(address(router)));
        vm.deal(next, 1);
        usdt.mint(next, 1);
        assertEq(_ethTo(address(usdt), address(v), _out(3000e6), 2900e6), 3000e6 + 1);
        assertEq(v.lastCaller(), next);
    }

    function test_venueCallCannotReenterRun() public {
        uint256 id = _id(address(usdt));
        SwapShieldRouter.Swap memory inner = SwapShieldRouter.Swap(address(v), _out(1), id, 0, type(uint256).max, 1, "");
        ShieldedPoolV2.Transaction memory nested = _tx(ETH, 1, inner);
        bytes memory c = abi.encodeCall(Venue.reenter, (router, nested));
        vm.deal(user, 1 ether);
        vm.prank(user);
        pool.shield{value: 1 ether}(ETH, 1e8, 11, "");
        ShieldedPoolV2.Transaction memory t = _tx(ETH, 1e8, SwapShieldRouter.Swap(address(v), c, id, 0, type(uint256).max, 13, ""));
        vm.expectRevert(
            abi.encodeWithSelector(SwapExecutor.VenueFailed.selector, abi.encodeWithSelector(SwapShieldRouter.Busy.selector))
        );
        router.run(t);
    }
}

contract PayingTaker {
    MockToken out;
    address to;

    constructor(MockToken out_, address to_) {
        out = out_;
        to = to_;
    }

    function take(address token, uint256 amount) external {
        UsdtLike(token).transferFrom(msg.sender, address(this), amount);
        out.mint(to, 1e18);
    }
}

interface IUniV2 {
    function swapExactETHForTokens(uint256, address[] calldata, address, uint256) external payable returns (uint256[] memory);
    function swapExactTokensForETH(uint256, uint256, address[] calldata, address, uint256) external returns (uint256[] memory);
}

interface IUniV3Router02 {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    function exactInputSingle(ExactInputSingleParams calldata) external payable returns (uint256);
}

/// The same against mainnet USDT and Uniswap on a read-only fork. Skipped without MAINNET_RPC_URL:
///   MAINNET_RPC_URL=https://ethereum-rpc.publicnode.com forge test --match-contract SwapShieldRouterUsdtFork -vv
contract SwapShieldRouterUsdtForkTest is Base {
    address constant USDT = 0xdAC17F958D2ee523a2206206994597C13D831ec7;
    address constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;
    address constant V2 = 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D;
    address constant V3 = 0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45;

    function setUp() public {
        string memory rpc = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc);
        _deploy();
    }

    function _v2Buy() internal view returns (bytes memory) {
        address[] memory path = new address[](2);
        (path[0], path[1]) = (WETH, USDT);
        return abi.encodeCall(IUniV2.swapExactETHForTokens, (1, path, address(router), block.timestamp));
    }

    function test_usdtOutputThroughUniswapV2() public {
        uint64 units = _ethTo(USDT, V2, _v2Buy(), 1e6);
        assertGt(units, 0);
        assertEq(ITokenLike(USDT).balanceOf(address(pool)), units);
        assertEq(ITokenLike(USDT).balanceOf(address(router)), 0);
    }

    function test_usdtOutputThroughUniswapV3PayingItsCaller() public {
        bytes memory c = abi.encodeCall(
            IUniV3Router02.exactInputSingle,
            (IUniV3Router02.ExactInputSingleParams(WETH, USDT, 500, address(1), 1 ether, 1, 0))
        );
        uint64 units = _ethTo(USDT, V3, c, 1e6);
        assertGt(units, 0);
        assertEq(ITokenLike(USDT).balanceOf(address(pool)), units);
    }

    function test_usdtOutputAfterAVenueCallThatApproves() public {
        _runVenueCall(USDT, abi.encodeWithSignature("approve(address,uint256)", address(pool), 1));
        assertEq(ITokenLike(USDT).allowance(address(router), address(pool)), 0);
        assertGt(_ethTo(USDT, V2, _v2Buy(), 1e6), 0);
    }

    function test_usdtInputAfterAVenueCallThatApproves() public {
        _runVenueCall(USDT, abi.encodeWithSignature("approve(address,uint256)", V2, 1));
        assertEq(ITokenLike(USDT).allowance(address(router), V2), 0);
        uint64 units = _ethTo(USDT, V2, _v2Buy(), 1e6);
        uint256 id = pool.assetOfToken(USDT);
        address[] memory path = new address[](2);
        (path[0], path[1]) = (USDT, WETH);
        bytes memory c = abi.encodeCall(IUniV2.swapExactTokensForETH, (units, 1, path, address(router), block.timestamp));
        (, uint64 ethUnits) = router.run(_tx(id, units, SwapShieldRouter.Swap(V2, c, ETH, 1e10, type(uint256).max, 5, "")));
        assertGt(ethUnits, 0);
        assertEq(ITokenLike(USDT).balanceOf(address(router)), 0);
    }
}
