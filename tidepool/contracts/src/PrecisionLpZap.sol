// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {FixedPointMathLib} from "solady/utils/FixedPointMathLib.sol";
import {CoarseToken} from "./CoarseToken.sol";
import {IBlocksChain, ISignatureTransfer, IERC2612Permit, LpZap} from "./LpZap.sol";

/// @notice The parts of a PrecisionPool (a concentrated constant-product pool over a fixed price band, its LP shares an ERC-20)
///         the zap calls.
interface IPrecisionPool {
    function token0() external view returns (address);
    function token1() external view returns (address);
    function factory() external view returns (address);
    function hook() external view returns (address);
    function creatorFeeBps() external view returns (uint256);
    function fee() external view returns (uint256);
    function sqrtPLow() external view returns (uint256);
    function sqrtPHigh() external view returns (uint256);
    function reserve0() external view returns (uint128);
    function reserve1() external view returns (uint128);
    function totalSupply() external view returns (uint256);
    function swapExactIn(address tokenIn, uint256 amountIn, uint256 minOut, address to) external payable returns (uint256 amountOut);
    function addLiquidityExact(uint256 sqrtPriceInit, uint256 amount0, uint256 amount1, uint256 minLP, address to)
        external
        payable
        returns (uint256 lp, uint256 used0, uint256 used1);
    function removeLiquidity(uint256 lp, uint256 min0, uint256 min1, address to) external returns (uint256 amount0, uint256 amount1);
    function quoteExactIn(address sender, address tokenIn, uint256 amountIn) external view returns (uint256 amountOut, bool fits);
}

/// @title PrecisionLpZap
/// @notice Deposits into and pays out of a chain's asset (TacitBlocksV2 or TidePool) whose token is a PrecisionPool's LP share, or a
///         CoarseToken over it, from and to either side of the pool, in one transaction. The pool pairs native ETH (token0) with
///         one ERC-20 (`TOKEN`). The pooled unit is the LP share, so what a holder earns in the chain is the pool's swap fees, which
///         stay in its reserves, plus the chain's own share-pool yield.
///
///         In: as LpZap. The zap takes ETH (`zapInEth`) or `TOKEN` (`zapInToken` by allowance, `zapInTokenPermit2` by a Permit2
///         signature), swaps the part of it that leaves the two sides in the pool's real-reserve ratio, adds liquidity, wraps exactly
///         the LP the deposit costs and deposits it. LP above that, and whatever the pool hands back of either side, go to the
///         deposit's refund address. If the liquidity added is below what the deposit costs, the whole call reverts: that is the
///         slippage bound.
///
///         Out: `zapOut` takes the caller's asset tokens, unwraps them to LP, and pays `to` the LP, or ETH, or `TOKEN` (burning the LP
///         and swapping the one side into the other), at least `minOut` or it reverts. Its signature is LpZap's, so LpExitBoxes runs
///         on this zap unchanged (`MULT` is 1: any whole number of the asset's tokens unwraps).
///
///         Only an unhooked pool with no creator share is taken, so every quote here is exact: the swap prices on the pool's own
///         `quoteExactIn` or its formula, with no surcharge that could change between a quote and the call. A swap the pool's band
///         refuses (one that would carry the price out of it) reverts the call; a holder can always take the LP itself. The zap
///         holds nothing between calls and allows the chain, the wrapper and the pool exactly what each takes. No owner and no admin
///         function, and no oracle: every amount comes from the pool's own state in the same transaction.
contract PrecisionLpZap {
    using SafeTransferLib for address;

    struct Deposit {
        bytes32 asset;
        uint256 shares;
        uint256 amount;
        bytes32 body;
        address refund;
    }

    uint256 internal constant WAD = 1e18;
    uint256 internal constant FEE_DENOM = 1_000_000;

    IBlocksChain public immutable CHAIN;
    bytes32 public immutable ASSET;
    /// @notice The pool, and its LP token (the same address).
    address public immutable POOL;
    /// @notice The asset's token on the chain: a CoarseToken over the pool's LP, or the LP itself (`DIV` 1).
    address public immutable WRAPPER;
    ISignatureTransfer public immutable PERMIT2;
    /// @notice The pool's ERC-20 side (token1); token0 is native ETH.
    address public immutable TOKEN;
    /// @notice The chain's value unit in base units, the LP base units one unit of the asset's token is, and the LP base units one
    ///         value unit is.
    uint256 public immutable UNIT;
    uint256 public immutable DIV;
    uint256 public immutable LP_PER_UNIT;
    /// @notice The whole multiple of the asset's token a payout unwraps in, for LpExitBoxes: 1, as any amount unwraps.
    uint256 public constant MULT = 1;

    uint256 internal immutable FEE;
    uint256 internal immutable SQRT_LOW;
    uint256 internal immutable SQRT_HIGH;

    bool private transient locked;

    error BadTarget();
    error BadAsset(bytes32 asset);
    error BadRefund();
    error BadRecipient();
    error Reentered();
    error TooBig();
    error ShortLp(uint256 got, uint256 needed);
    error BelowMin(uint256 got, uint256 min);
    error NotPool();
    error ShortArrival();
    error SwapRefused();

    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    /// @param chain The chain deposits go to.
    /// @param asset The chain's asset whose token is `pool`'s LP or a CoarseToken over it.
    /// @param pool A PrecisionPool pairing native ETH with one ERC-20, made by `factory`, with no hook and no creator share.
    /// @param factory The PrecisionPool factory the pool must come from: a pool's address is not a trust anchor, its factory is.
    /// @param permit2 Permit2's address.
    constructor(IBlocksChain chain, bytes32 asset, address pool, address factory, address permit2) {
        if (address(chain).code.length == 0 || pool.code.length == 0 || factory.code.length == 0 || permit2.code.length == 0) {
            revert BadTarget();
        }
        IPrecisionPool p = IPrecisionPool(pool);
        if (p.factory() != factory || p.token0() != address(0) || p.hook() != address(0) || p.creatorFeeBps() != 0) revert BadTarget();
        address wrapper = chain.tokenOf(asset);
        if (wrapper == address(0) || wrapper.code.length == 0) revert BadTarget();
        uint256 div = 1;
        if (wrapper != pool) {
            try CoarseToken(wrapper).BASE() returns (address base) {
                if (base != pool) revert BadTarget();
            } catch {
                revert BadTarget();
            }
            div = CoarseToken(wrapper).DIV();
            if (div == 0) revert BadTarget();
        }
        uint256 unit = chain.UNIT();
        CHAIN = chain;
        ASSET = asset;
        POOL = pool;
        WRAPPER = wrapper;
        PERMIT2 = ISignatureTransfer(permit2);
        TOKEN = p.token1();
        UNIT = unit;
        DIV = div;
        LP_PER_UNIT = unit * div;
        FEE = p.fee();
        SQRT_LOW = p.sqrtPLow();
        SQRT_HIGH = p.sqrtPHigh();
    }

    /// @notice Only the pool sends ETH here: a refund of an add, a swap's output, or a removal.
    receive() external payable {
        if (msg.sender != POOL) revert NotPool();
    }

    // ─────────────────────────── in ───────────────────────────

    /// @notice Deposits `d` from ETH: all of msg.value is turned into LP, exactly what `d` costs is deposited, and the rest goes to
    ///         `d.refund` (LP, and whatever the pool hands back).
    function zapInEth(Deposit calldata d) external payable nonReentrant {
        _check(d);
        _deposit(d, _addFrom(true, msg.value));
    }

    /// @notice Deposits `d` from `amountIn` of TOKEN, taken from the caller (its allowance here must cover it).
    function zapInToken(Deposit calldata d, uint256 amountIn) external nonReentrant {
        _check(d);
        uint256 before = SafeTransferLib.balanceOf(TOKEN, address(this));
        TOKEN.safeTransferFrom(msg.sender, address(this), amountIn);
        uint256 got = SafeTransferLib.balanceOf(TOKEN, address(this)) - before;
        if (got != amountIn) revert ShortArrival();
        _deposit(d, _addFrom(false, got));
    }

    /// @notice Deposits `d` from `amountIn` of TOKEN, taken from the caller by a Permit2 `PermitTransferFrom` the caller signed with
    ///         this zap as spender: only the holder can spend it, once, on its own deposit.
    function zapInTokenPermit2(Deposit calldata d, uint256 amountIn, uint256 nonce, uint256 deadline, bytes calldata signature)
        external
        nonReentrant
    {
        _check(d);
        uint256 before = SafeTransferLib.balanceOf(TOKEN, address(this));
        PERMIT2.permitTransferFrom(
            ISignatureTransfer.PermitTransferFrom(ISignatureTransfer.TokenPermissions(TOKEN, amountIn), nonce, deadline),
            ISignatureTransfer.SignatureTransferDetails(address(this), amountIn),
            msg.sender,
            signature
        );
        uint256 got = SafeTransferLib.balanceOf(TOKEN, address(this)) - before;
        if (got != amountIn) revert ShortArrival();
        _deposit(d, _addFrom(false, got));
    }

    /// @notice The pool's LP token (the pool itself), by the name the boxes contract reads from either kind of zap.
    function LP() external view returns (address) {
        return POOL;
    }

    /// @notice Turns msg.value of ETH and `tokenIn` of TOKEN (taken from the caller) into as much of the pool's LP as they make, at
    ///         least `minLp` or it reverts, and pays `to` the LP and what is left over of either side: the pool's own proportional add takes the in-ratio part and
    ///         hands back the rest, which then goes in one sided as `zapInEth` and `zapInToken` add it, unless it is too small to make
    ///         any LP. Either amount may be zero. Returns the LP paid. It makes no deposit: a deposit box completes its deposit from the
    ///         LP itself.
    function mintLp(uint256 tokenIn, address to, uint256 minLp) external payable nonReentrant returns (uint256 lp) {
        if (_deadEnd(to)) revert BadRecipient();
        uint256 e = msg.value;
        uint256 t;
        if (tokenIn != 0) {
            uint256 before = SafeTransferLib.balanceOf(TOKEN, address(this));
            TOKEN.safeTransferFrom(msg.sender, address(this), tokenIn);
            t = SafeTransferLib.balanceOf(TOKEN, address(this)) - before;
            if (t != tokenIn) revert ShortArrival();
        }
        if (e != 0 && t != 0) {
            (uint256 l,,) = _proportional(e, t, IPrecisionPool(POOL).reserve0(), IPrecisionPool(POOL).reserve1(), IPrecisionPool(POOL).totalSupply());
            if (l != 0) {
                TOKEN.safeApprove(POOL, t);
                (uint256 minted, uint256 used0, uint256 used1) = IPrecisionPool(POOL).addLiquidityExact{value: e}(0, e, t, 0, address(this));
                if (_allowance(TOKEN, POOL) != 0) TOKEN.safeApprove(POOL, 0);
                lp = minted;
                e -= used0;
                t -= used1;
            }
        }
        if (e != 0 && _singleNow(true, e) != 0) {
            lp += _addFrom(true, e);
        }
        if (t != 0 && _singleNow(false, t) != 0) {
            lp += _addFrom(false, t);
        }
        if (lp < minLp) revert ShortLp(lp, minLp);
        // the zap holds nothing between calls: what it holds now is this call's LP and leftovers (the pool hands an add's unused
        // part back here)
        if (lp != 0) POOL.safeTransfer(to, lp);
        uint256 tok = SafeTransferLib.balanceOf(TOKEN, address(this));
        if (tok != 0) TOKEN.safeTransfer(to, tok);
        if (address(this).balance != 0) to.forceSafeTransferETH(address(this).balance);
    }

    /// @notice The LP `mintLp` makes of `ethIn` wei and `tokenIn` of TOKEN at the pool's state now.
    function quoteMint(uint256 ethIn, uint256 tokenIn) external view returns (uint256 lp) {
        IPrecisionPool p = IPrecisionPool(POOL);
        uint256 r0 = p.reserve0();
        uint256 r1 = p.reserve1();
        uint256 supply = p.totalSupply();
        uint256 e = ethIn;
        uint256 t = tokenIn;
        if (e != 0 && t != 0) {
            (uint256 l, uint256 used0, uint256 used1) = _proportional(e, t, r0, r1, supply);
            if (l != 0) (lp, r0, r1, supply, e, t) = (l, r0 + used0, r1 + used1, supply + l, e - used0, t - used1);
        }
        uint256 l2;
        if (e != 0) {
            (l2, r0, r1, supply) = _singleAt(true, e, r0, r1, supply);
            lp += l2;
        }
        if (t != 0) {
            (l2,,,) = _singleAt(false, t, r0, r1, supply);
            lp += l2;
        }
    }

    /// @dev The pool's proportional add (`_proportional`), returning a zero mint where the pool would refuse one: the LP an add of
    ///      `in0` ETH and `in1` TOKEN mints at reserves `r0`/`r1` and supply `supply`, and what it uses of each.
    function _proportional(uint256 in0, uint256 in1, uint256 r0, uint256 r1, uint256 supply)
        internal
        pure
        returns (uint256 lp, uint256 used0, uint256 used1)
    {
        uint256 a = r0 == 0 ? type(uint256).max : FixedPointMathLib.fullMulDiv(in0, supply, r0);
        uint256 b = r1 == 0 ? type(uint256).max : FixedPointMathLib.fullMulDiv(in1, supply, r1);
        lp = a < b ? a : b;
        if (lp == type(uint256).max) return (0, 0, 0);
        if (lp == 0) return (0, 0, 0);
        used0 = r0 == 0 ? 0 : FixedPointMathLib.fullMulDivUp(lp, r0, supply);
        used1 = r1 == 0 ? 0 : FixedPointMathLib.fullMulDivUp(lp, r1, supply);
    }

    function _singleNow(bool eth, uint256 x) internal view returns (uint256 lp) {
        IPrecisionPool p = IPrecisionPool(POOL);
        (lp,,,) = _singleAt(eth, x, p.reserve0(), p.reserve1(), p.totalSupply());
    }

    /// @dev A one-sided add of `x` (ETH if `eth`) at reserves `r0`/`r1` and supply `supply`, as `_addFrom` makes it: the swap by the
    ///      pool's transition, then its proportional add. Returns the LP and the state it leaves; a zero mint where the pool would
    ///      refuse the swap or the add.
    function _singleAt(bool eth, uint256 x, uint256 r0, uint256 r1, uint256 supply)
        internal
        view
        returns (uint256 lp, uint256, uint256, uint256)
    {
        uint256 a0 = r0 + supply * WAD / SQRT_HIGH;
        uint256 a1 = r1 + supply * SQRT_LOW / WAD;
        (uint256 rIn, uint256 rOut, uint256 aIn, uint256 aOut) = eth ? (r0, r1, a0, a1) : (r1, r0, a1, a0);
        uint256 s = _swapAmount(x, rIn, rOut, aIn, aOut);
        uint256 out;
        if (s != 0) {
            bool fits;
            (out, fits) = _transition(eth, s, rOut, aIn, aOut);
            if (!fits) return (0, r0, r1, supply);
        }
        (rIn, rOut) = (rIn + s, rOut - out);
        (uint256 l, uint256 usedIn, uint256 usedOut) = eth ? _proportional(x - s, out, rIn, rOut, supply) : _proportional(out, x - s, rOut, rIn, supply);
        if (!eth) (usedIn, usedOut) = (usedOut, usedIn);
        if (l == 0) return (0, r0, r1, supply);
        (rIn, rOut) = (rIn + usedIn, rOut + usedOut);
        return eth ? (l, rIn, rOut, supply + l) : (l, rOut, rIn, supply + l);
    }

    function _check(Deposit calldata d) internal view {
        if (d.asset != ASSET) revert BadAsset(d.asset);
        if (_deadEnd(d.refund)) revert BadRefund();
    }

    /// @dev Where a payout would be lost: nowhere, this zap, the pool (a donation to its LPs), TOKEN and the wrapper (neither can pass
    ///      anything on).
    function _deadEnd(address to) internal view returns (bool) {
        return to == address(0) || to == address(this) || to == POOL || to == TOKEN || to == WRAPPER;
    }

    /// @dev Takes `lp` held here, wraps what `d` costs, and makes the deposit; the rest of `lp`, and whatever ETH and TOKEN the pool
    ///      handed back, go to the refund address.
    function _deposit(Deposit calldata d, uint256 lp) internal {
        uint256 lpNeeded = d.amount * LP_PER_UNIT;
        if (lp < lpNeeded) revert ShortLp(lp, lpNeeded);
        uint256 w = d.amount * UNIT;
        if (WRAPPER != POOL) {
            POOL.safeApprove(WRAPPER, lpNeeded);
            CoarseToken(WRAPPER).wrap(lpNeeded, address(this));
        }
        WRAPPER.safeApprove(address(CHAIN), w);
        CHAIN.deposit(d.asset, d.shares, d.amount, d.body, d.refund);
        if (WRAPPER != POOL && _allowance(POOL, WRAPPER) != 0) POOL.safeApprove(WRAPPER, 0);
        if (_allowance(WRAPPER, address(CHAIN)) != 0) WRAPPER.safeApprove(address(CHAIN), 0);
        if (lp > lpNeeded) POOL.safeTransfer(d.refund, lp - lpNeeded);
        uint256 tok = SafeTransferLib.balanceOf(TOKEN, address(this));
        if (tok != 0) TOKEN.safeTransfer(d.refund, tok);
        if (address(this).balance != 0) d.refund.forceSafeTransferETH(address(this).balance);
    }

    /// @dev Adds `amountIn` (ETH if `eth`, else TOKEN, held here) to the pool as liquidity, one sided: the part that leaves the rest
    ///      and its swap proceeds in the pool's real-reserve ratio is swapped, the two sides go in, and the LP minted here is
    ///      returned. What the add does not use comes back here and goes on to the deposit's refund address.
    function _addFrom(bool eth, uint256 amountIn) internal returns (uint256 lp) {
        (uint256 rIn, uint256 rOut, uint256 aIn, uint256 aOut) = _sides(eth, 0, 0, 0);
        uint256 s = _swapAmount(amountIn, rIn, rOut, aIn, aOut);
        uint256 out;
        if (s != 0) out = _swap(eth, s);
        uint256 rest = amountIn - s;
        (uint256 e, uint256 t) = eth ? (rest, out) : (out, rest);
        if (t != 0) TOKEN.safeApprove(POOL, t);
        (lp,,) = IPrecisionPool(POOL).addLiquidityExact{value: e}(0, e, t, 0, address(this));
        if (t != 0 && _allowance(TOKEN, POOL) != 0) TOKEN.safeApprove(POOL, 0);
    }

    /// @dev The pool's two sides from the input's point of view, after `lpOut` of its LP is burned for `out0` ETH and `out1` TOKEN
    ///      (zero for its state now): the real reserves, and the reserves its curve prices on (real plus the virtual part, which
    ///      follows the LP supply).
    function _sides(bool eth, uint256 lpOut, uint256 out0, uint256 out1)
        internal
        view
        returns (uint256 rIn, uint256 rOut, uint256 aIn, uint256 aOut)
    {
        IPrecisionPool p = IPrecisionPool(POOL);
        uint256 supply = p.totalSupply() - lpOut;
        uint256 r0 = uint256(p.reserve0()) - out0;
        uint256 r1 = uint256(p.reserve1()) - out1;
        uint256 a0 = r0 + supply * WAD / SQRT_HIGH;
        uint256 a1 = r1 + supply * SQRT_LOW / WAD;
        (rIn, rOut, aIn, aOut) = eth ? (r0, r1, a0, a1) : (r1, r0, a1, a0);
    }

    /// @dev How much of `a` to swap so that what is left and what it buys go into the pool in its real-reserve ratio after the swap.
    ///      The curve prices on the augmented reserves (out = g s A_out / (A_in + g s), g the share the fee leaves) while an add takes
    ///      the real ones (R_in + s : R_out - out), so: g s^2 + (A_in - g a + g A_out (R_in + a) / R_out) s - a A_in = 0, solved in
    ///      pips. What rounding leaves over is handed back by the add.
    function _swapAmount(uint256 a, uint256 rIn, uint256 rOut, uint256 aIn, uint256 aOut) internal view returns (uint256) {
        if (a == 0) return 0;
        if (rOut == 0) return 0; // the pool holds none of the other side: an add takes this side alone
        if (a >= 1 << 100 || aIn >= 1 << 100 || aOut >= 1 << 100) revert TooBig();
        uint256 g = FEE_DENOM - FEE;
        uint256 m = FixedPointMathLib.fullMulDiv(aOut, rIn + a, rOut); // >= rIn + a > a, as aOut >= rOut
        uint256 b = FEE_DENOM * aIn + g * (m - a);
        if (b >= 1 << 127) revert TooBig();
        uint256 root = FixedPointMathLib.sqrt(b * b + 4 * g * FEE_DENOM * a * aIn);
        uint256 s = (root - b) / (2 * g);
        return s < a ? s : a;
    }

    /// @dev Swaps `amountIn` of one side held here (ETH if `eth`) for the other, paid here; returns what arrived. A swap the pool
    ///      cannot fill (no output, or out of its band) reverts in the pool.
    function _swap(bool eth, uint256 amountIn) internal returns (uint256 out) {
        if (eth) {
            uint256 before = SafeTransferLib.balanceOf(TOKEN, address(this));
            IPrecisionPool(POOL).swapExactIn{value: amountIn}(address(0), amountIn, 0, address(this));
            out = SafeTransferLib.balanceOf(TOKEN, address(this)) - before;
        } else {
            uint256 before = address(this).balance;
            TOKEN.safeApprove(POOL, amountIn);
            IPrecisionPool(POOL).swapExactIn(TOKEN, amountIn, 0, address(this));
            if (_allowance(TOKEN, POOL) != 0) TOKEN.safeApprove(POOL, 0);
            out = address(this).balance - before;
        }
    }

    // ─────────────────────────── out ───────────────────────────

    /// @notice Takes `amount` of the caller's asset tokens, unwraps them, and pays `to` the LP, or ETH or TOKEN for it, at least
    ///         `minOut` (LP base units, wei or TOKEN base units by `kind`). Returns what was paid.
    function zapOut(uint256 amount, LpZap.Out kind, address to, uint256 minOut) public nonReentrant returns (uint256 out) {
        if (_deadEnd(to)) revert BadRecipient();
        WRAPPER.safeTransferFrom(msg.sender, address(this), amount);
        uint256 lp = WRAPPER == POOL ? amount : CoarseToken(WRAPPER).unwrap(amount, address(this));
        out = _payOut(lp, kind, to);
        if (out < minOut) revert BelowMin(out, minOut);
    }

    /// @notice `zapOut` with an EIP-2612 permit of exactly `amount` to this zap; one that fails (already used) is passed over and the
    ///         allowance is checked by the pull.
    function zapOutWithPermit(uint256 amount, LpZap.Out kind, address to, uint256 minOut, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
        returns (uint256)
    {
        try IERC2612Permit(WRAPPER).permit(msg.sender, address(this), amount, deadline, v, r, s) {} catch {}
        return zapOut(amount, kind, to, minOut);
    }

    function _payOut(uint256 lp, LpZap.Out kind, address to) internal returns (uint256 out) {
        if (kind == LpZap.Out.LP) {
            POOL.safeTransfer(to, lp);
            return lp;
        }
        uint256 ethBefore = address(this).balance;
        uint256 tokBefore = SafeTransferLib.balanceOf(TOKEN, address(this));
        IPrecisionPool(POOL).removeLiquidity(lp, 0, 0, address(this));
        uint256 e = address(this).balance - ethBefore;
        uint256 t = SafeTransferLib.balanceOf(TOKEN, address(this)) - tokBefore;
        if (kind == LpZap.Out.ETH) {
            if (t != 0) e += _swap(false, t);
            to.forceSafeTransferETH(e);
            return e;
        }
        if (e != 0) t += _swap(true, e);
        TOKEN.safeTransfer(to, t);
        return t;
    }

    function _allowance(address token, address spender) internal view returns (uint256 a) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("allowance(address,address)", address(this), spender));
        if (ok && ret.length >= 32) a = abi.decode(ret, (uint256));
    }

    // ─────────────────────────── quotes ───────────────────────────

    /// @notice The LP a zap in of `amountIn` (ETH if `eth`, else TOKEN) mints at the pool's state now: the swap at the pool's own
    ///         quote, then the pool's proportional add on the reserves it leaves. Exact on an unhooked pool with no creator share.
    function quoteIn(bool eth, uint256 amountIn) external view returns (uint256 lp) {
        (uint256 rIn, uint256 rOut, uint256 aIn, uint256 aOut) = _sides(eth, 0, 0, 0);
        uint256 s = _swapAmount(amountIn, rIn, rOut, aIn, aOut);
        uint256 out;
        if (s != 0) {
            bool fits;
            (out, fits) = IPrecisionPool(POOL).quoteExactIn(address(this), eth ? address(0) : TOKEN, s);
            if (!fits) return 0;
        }
        uint256 supply = IPrecisionPool(POOL).totalSupply();
        // the swap keeps its whole input in the reserves (no hook, no creator share) and pays `out` from the other side
        uint256 lpIn = rIn + s == 0 ? type(uint256).max : FixedPointMathLib.fullMulDiv(amountIn - s, supply, rIn + s);
        uint256 lpOut = rOut - out == 0 ? type(uint256).max : FixedPointMathLib.fullMulDiv(out, supply, rOut - out);
        lp = lpIn < lpOut ? lpIn : lpOut;
    }

    /// @notice What `zapOut` of `amount` of the asset's tokens pays now, by `kind`: the pro-rata removal, then the swap of one side
    ///         into the other on the pool left after it, by the pool's own transition. Zero when that swap would not fill.
    function quoteOut(uint256 amount, LpZap.Out kind) external view returns (uint256) {
        uint256 lp = amount * DIV;
        if (kind == LpZap.Out.LP) return lp;
        IPrecisionPool p = IPrecisionPool(POOL);
        uint256 supply = p.totalSupply();
        uint256 e = FixedPointMathLib.fullMulDiv(lp, p.reserve0(), supply);
        uint256 t = FixedPointMathLib.fullMulDiv(lp, p.reserve1(), supply);
        bool eth = kind == LpZap.Out.TOKEN; // the side swapped is ETH when paying TOKEN
        uint256 amountIn = eth ? e : t;
        uint256 got;
        if (amountIn != 0) {
            (, uint256 rOut, uint256 aIn, uint256 aOut) = _sides(eth, lp, e, t);
            bool fits;
            (got, fits) = _transition(eth, amountIn, rOut, aIn, aOut);
            if (!fits) return 0;
        }
        return (eth ? t : e) + got;
    }

    /// @dev The pool's swap transition with no hook and no creator share (`_transitionAt`): the fee is what is left over from the
    ///      input rounded down, the output is priced on the rest against the augmented reserves, and the band must hold the price
    ///      after it, the whole input kept.
    function _transition(bool eth, uint256 amountIn, uint256 rOut, uint256 aIn, uint256 aOut)
        internal
        view
        returns (uint256 out, bool fits)
    {
        uint256 priced = FixedPointMathLib.fullMulDiv(amountIn, FEE_DENOM - FEE, FEE_DENOM);
        if (priced == 0) return (0, false);
        out = FixedPointMathLib.fullMulDiv(priced, aOut, aIn + priced);
        if (out == 0 || out > rOut) return (0, false);
        (uint256 x, uint256 y) = eth ? (aIn + amountIn, aOut - out) : (aOut - out, aIn + amountIn);
        uint256 ratio = FixedPointMathLib.fullMulDiv(y, WAD * WAD, x);
        uint256 hiExclusive = SQRT_HIGH + 1;
        fits = ratio >= SQRT_LOW * SQRT_LOW && ratio < hiExclusive * hiExclusive;
    }
}
