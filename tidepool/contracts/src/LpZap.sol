// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {FixedPointMathLib} from "solady/utils/FixedPointMathLib.sol";
import {ScaledToken} from "./ScaledToken.sol";

/// @notice What the zaps call on a chain: TacitBlocksV2's deposit and withdraw surface, which TidePool shares.
interface IBlocksChain {
    function UNIT() external view returns (uint256);
    function tokenOf(bytes32 asset) external view returns (address);
    function deposit(bytes32 asset, uint256 shareCount, uint256 amount, bytes32 body, address refund) external;
    function withdraw(bytes32 asset, address to) external;
}

/// @notice The parts of a Uniswap V2 pair the zap calls (the pair is also its own liquidity token).
interface IV2Pair {
    function token0() external view returns (address);
    function token1() external view returns (address);
    function totalSupply() external view returns (uint256);
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
    function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata data) external;
    function mint(address to) external returns (uint256 liquidity);
    function sync() external;
    function burn(address to) external returns (uint256 amount0, uint256 amount1);
    function factory() external view returns (address);
    function kLast() external view returns (uint256);
}

interface IV2Factory {
    function feeTo() external view returns (address);
}

interface IWeth9 {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
}

/// @notice Permit2's signature transfers: a one-time signed pull, for tokens with no permit of their own (SPX has none).
interface ISignatureTransfer {
    struct TokenPermissions {
        address token;
        uint256 amount;
    }

    struct PermitTransferFrom {
        TokenPermissions permitted;
        uint256 nonce;
        uint256 deadline;
    }

    struct SignatureTransferDetails {
        address to;
        uint256 requestedAmount;
    }

    function permitTransferFrom(
        PermitTransferFrom calldata permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes calldata signature
    ) external;
}

/// @notice EIP-2612's permit, which ScaledToken has, and a V2 pair's LP token too (same arguments).
interface IERC2612Permit {
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external;
}

/// @title LpZap
/// @notice Deposits into and pays out of a chain's asset (TacitBlocksV2 or TidePool) whose token is a Uniswap V2 pair's
///         liquidity token, or a ScaledToken over it, from and to either side of the pair, in one transaction. The pooled unit is the pair's LP share, so what a holder
///         earns in the chain is the pair's swap fees (in the share's price) plus the chain's own share-pool yield, and the holder's
///         principal is private once a block takes the deposit in.
///
///         In: the wallet prepares the deposit as for any asset (`deposit(asset, shares, amount, body, refund)`'s arguments; the body
///         names the spend that takes it in, so `amount` is fixed beforehand). The zap takes ETH (`zapInEth`) or the pair's other
///         token (`zapInToken` by allowance, or `zapInTokenPermit2` by a Permit2 signature, which needs no approval of this zap:
///         only Permit2's, which many holders have given already), swaps the part of it that leaves the two sides in the pair's ratio, adds liquidity,
///         wraps exactly the LP the deposit costs (when the asset's token is a ScaledToken; the LP itself goes in otherwise) and
///         deposits it. LP above that goes to the deposit's refund address as the pair's
///         own LP token. If the liquidity added is below what the deposit costs, the whole call reverts: that is the slippage bound, so
///         a price pushed against the caller before the call costs it nothing but the gas.
///
///         Every bound is the caller's: a deposit's amount (`zapIn*`), `minLp` (`mintLp`) and `minOut` (`zapOut`). Whatever a price
///         pushed against the call before it lands can take is at most the room between the market and that bound, so a wallet sets
///         it tight and sends a large call by a private route.
///
///         Out: `zapOut` takes the caller's asset tokens (what `withdraw` paid it, or `reclaim` gave back), unwraps them to LP, and
///         pays `to` the LP itself, or ETH, or the pair's other token (burning the LP and swapping the one side into the other), at
///         least `minOut` or it reverts. The payout is to any address, so a holder may exit to a fresh one.
///
///         The zap takes tokens only from its caller, holds nothing between calls and allows the chain and the wrapper exactly what
///         each takes. No owner and no admin function. It does not read an oracle: every amount it uses comes from the pair's own
///         reserves in the same transaction. A token that taxes or fees its transfers makes the amounts it measures come out short
///         and the call revert on its bound; the pair's other token is checked, not assumed, to be plain.
contract LpZap {
    using SafeTransferLib for address;

    /// @notice A deposit as the wallet prepares it, as in TacitV2Zap: `amount` in the chain's value units.
    struct Deposit {
        bytes32 asset;
        uint256 shares;
        uint256 amount;
        bytes32 body;
        address refund;
    }

    enum Out {
        LP,
        ETH,
        TOKEN
    }

    /// @notice The chain deposits go to.
    IBlocksChain public immutable CHAIN;
    /// @notice The chain's asset whose token is the scaled LP share.
    bytes32 public immutable ASSET;
    /// @notice The V2 pair, and its liquidity token (the same address).
    address public immutable PAIR;
    /// @notice The asset's token on the chain: a ScaledToken over the pair, or the pair itself (`MULT` 1).
    address public immutable WRAPPER;
    address public immutable WETH;
    /// @notice Permit2, for signature transfers of the pair's other token.
    ISignatureTransfer public immutable PERMIT2;
    /// @notice The pair's side that is not WETH.
    address public immutable TOKEN;
    bool internal immutable WETH_IS_0;
    /// @notice The chain's value unit in base units, the wrapper's scale, and the LP base units one value unit is.
    uint256 public immutable UNIT;
    uint256 public immutable MULT;
    uint256 public immutable LP_PER_UNIT;

    bool private transient locked;

    error BadTarget();
    error BadAsset(bytes32 asset);
    error BadRefund();
    error BadRecipient();
    error Reentered();
    error TooBig();
    error ShortLp(uint256 got, uint256 needed);
    error BelowMin(uint256 got, uint256 min);
    error NotWeth();
    error ShortArrival();

    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    /// @param chain The chain deposits go to.
    /// @param asset The chain's asset whose token is `pair` or a ScaledToken over it.
    /// @param pair A Uniswap V2 pair with `weth` on one side.
    /// @param permit2 Permit2's address (the same on every chain).
    constructor(IBlocksChain chain, bytes32 asset, address pair, address weth, address permit2) {
        if (address(chain).code.length == 0 || pair.code.length == 0 || weth.code.length == 0 || permit2.code.length == 0) {
            revert BadTarget();
        }
        address t0 = IV2Pair(pair).token0();
        address t1 = IV2Pair(pair).token1();
        if (t0 != weth && t1 != weth) revert BadTarget();
        address wrapper = chain.tokenOf(asset);
        if (wrapper == address(0) || wrapper.code.length == 0) revert BadTarget();
        // the asset's token must be this very pair, or a ScaledToken over it: one that has no `BASE` or names another pair is refused
        uint256 mult = 1;
        if (wrapper != pair) {
            try ScaledToken(wrapper).BASE() returns (address base) {
                if (base != pair) revert BadTarget();
            } catch {
                revert BadTarget();
            }
            mult = ScaledToken(wrapper).MULT();
        }
        uint256 unit = chain.UNIT();
        if (mult == 0) revert BadTarget();
        if (unit % mult != 0) revert BadTarget();
        CHAIN = chain;
        ASSET = asset;
        PAIR = pair;
        WRAPPER = wrapper;
        WETH = weth;
        PERMIT2 = ISignatureTransfer(permit2);
        WETH_IS_0 = t0 == weth;
        TOKEN = t0 == weth ? t1 : t0;
        UNIT = unit;
        MULT = mult;
        LP_PER_UNIT = unit / mult;
    }

    /// @notice Only WETH sends ETH here, when `zapOut` unwraps it.
    receive() external payable {
        if (msg.sender != WETH) revert NotWeth();
    }

    // ─────────────────────────── in ───────────────────────────

    /// @notice Deposits `d` from ETH: all of msg.value is turned into LP, exactly what `d` costs is deposited, and the rest goes to
    ///         `d.refund` as LP.
    function zapInEth(Deposit calldata d) external payable nonReentrant {
        _check(d);
        IWeth9(WETH).deposit{value: msg.value}();
        _deposit(d, _addFrom(WETH, msg.value));
    }

    /// @notice Deposits `d` from `amountIn` of the pair's other token, taken from the caller (its allowance here must cover it): the
    ///         amount that arrives is what is used.
    function zapInToken(Deposit calldata d, uint256 amountIn) external nonReentrant {
        _check(d);
        uint256 before = SafeTransferLib.balanceOf(TOKEN, address(this));
        TOKEN.safeTransferFrom(msg.sender, address(this), amountIn);
        uint256 got = SafeTransferLib.balanceOf(TOKEN, address(this)) - before;
        if (got == 0) revert ShortArrival();
        _deposit(d, _addFrom(TOKEN, got));
    }

    /// @notice Deposits `d` from `amountIn` of the pair's other token, taken from the caller by a Permit2 `PermitTransferFrom` the
    ///         caller signed with this zap as spender. Permit2 binds the signature to its submitter's spender (this zap) and the owner is
    ///         the caller, so only the holder can spend it, once, on its own deposit.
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
        if (got == 0) revert ShortArrival();
        _deposit(d, _addFrom(TOKEN, got));
    }

    /// @notice The pair's LP token (the pair itself), by the name the boxes contract reads from either kind of zap.
    function LP() external view returns (address) {
        return PAIR;
    }

    /// @notice Turns msg.value of ETH and `tokenIn` of the pair's other token (taken from the caller) into as much of the pair's LP
    ///         as they make, at least `minLp` or it reverts, and pays `to` the LP and what is left over of either side (dust: the
    ///         in-ratio part goes in as it is, the rest one sided as `zapInEth` and `zapInToken` add it, and a rest too small to make
    ///         any LP comes back). Either amount may be zero. Returns the LP paid. It makes no deposit: a deposit box completes its
    ///         deposit from the LP itself.
    function mintLp(uint256 tokenIn, address to, uint256 minLp) external payable nonReentrant returns (uint256 lp) {
        _recipient(to);
        uint256 w = msg.value;
        if (w != 0) IWeth9(WETH).deposit{value: w}();
        uint256 t;
        if (tokenIn != 0) {
            uint256 before = SafeTransferLib.balanceOf(TOKEN, address(this));
            TOKEN.safeTransferFrom(msg.sender, address(this), tokenIn);
            t = SafeTransferLib.balanceOf(TOKEN, address(this)) - before;
            if (t == 0) revert ShortArrival();
        }
        // the in-ratio part, at the reserves now
        if (w != 0 && t != 0) {
            (uint256 rW, uint256 rT) = _reservesOf(WETH);
            (uint256 wUse, uint256 tUse) = t * rW > w * rT ? (w, w * rT / rW) : (t * rW / rT, t);
            uint256 ts = _supplyNow();
            uint256 a = wUse * ts / rW;
            uint256 b = tUse * ts / rT;
            if ((a < b ? a : b) != 0) {
                WETH.safeTransfer(PAIR, wUse);
                TOKEN.safeTransfer(PAIR, tUse);
                lp = IV2Pair(PAIR).mint(address(this));
                w -= wUse;
                t -= tUse;
            }
        }
        // the rest one sided, when it makes any LP at all
        if (w != 0 && _quoteSingle(WETH, w) != 0) {
            lp += _addFrom(WETH, w);
            w = 0;
        }
        if (t != 0 && _quoteSingle(TOKEN, t) != 0) {
            lp += _addFrom(TOKEN, t);
            t = 0;
        }
        if (lp < minLp) revert ShortLp(lp, minLp);
        if (lp != 0) PAIR.safeTransfer(to, lp);
        if (w != 0) {
            IWeth9(WETH).withdraw(w);
            to.forceSafeTransferETH(w);
        }
        if (t != 0) TOKEN.safeTransfer(to, t);
    }

    function _check(Deposit calldata d) internal view {
        if (d.asset != ASSET) revert BadAsset(d.asset);
        if (_deadEnd(d.refund)) revert BadRefund();
    }

    function _recipient(address to) internal view {
        if (_deadEnd(to)) revert BadRecipient();
    }

    /// @dev Where a payout would be lost: nowhere, this zap, the pair (a donation to its LPs), WETH (whose fallback would credit this
    ///      zap), the pair's other token and the wrapper (neither can pass anything on).
    function _deadEnd(address to) internal view returns (bool) {
        return to == address(0) || to == address(this) || to == PAIR || to == WETH || to == TOKEN || to == WRAPPER;
    }

    /// @dev Takes `lp` held here, wraps what `d` costs (if the asset's token is a ScaledToken), and makes the deposit; the rest of
    ///      `lp` goes to the refund address.
    function _deposit(Deposit calldata d, uint256 lp) internal {
        uint256 lpNeeded = d.amount * LP_PER_UNIT;
        if (lp < lpNeeded) revert ShortLp(lp, lpNeeded);
        if (WRAPPER != PAIR) {
            SafeTransferLib.safeApprove(PAIR, WRAPPER, lpNeeded);
            ScaledToken(WRAPPER).wrap(lpNeeded, address(this));
        }
        uint256 w = d.amount * UNIT;
        SafeTransferLib.safeApprove(WRAPPER, address(CHAIN), w);
        CHAIN.deposit(d.asset, d.shares, d.amount, d.body, d.refund);
        // a token that leaves an allowance standing after its pull is cleared, so nothing is left allowed
        if (WRAPPER != PAIR && _allowance(PAIR, WRAPPER) != 0) SafeTransferLib.safeApprove(PAIR, WRAPPER, 0);
        if (_allowance(WRAPPER, address(CHAIN)) != 0) SafeTransferLib.safeApprove(WRAPPER, address(CHAIN), 0);
        if (lp > lpNeeded) PAIR.safeTransfer(d.refund, lp - lpNeeded);
    }

    /// @dev Adds `amountIn` of `tokenIn` (WETH or TOKEN, held here) to the pair as liquidity, one sided: the part that leaves the rest
    ///      and its swap proceeds in the pair's ratio is swapped, the two sides go in, and the LP minted to this contract is returned.
    function _addFrom(address tokenIn, uint256 amountIn) internal returns (uint256 lp) {
        // the pair's reserves first made its balances, so a donation sent to it ahead of the call goes to its LPs and cannot tilt the
        // swap: the split is computed on the reserves and `_swap` measures what arrives against them
        IV2Pair(PAIR).sync();
        (uint256 rIn,) = _reservesOf(tokenIn);
        uint256 s = _swapAmount(rIn, amountIn);
        (address tokenOut, uint256 out) = _swap(tokenIn, s);
        uint256 rest = amountIn - s;
        if (rest != 0) tokenIn.safeTransfer(PAIR, rest);
        if (out != 0) tokenOut.safeTransfer(PAIR, out);
        lp = IV2Pair(PAIR).mint(address(this));
    }

    /// @dev The amount of `amountIn` to swap so that what is left and what it buys go into the pair in its new ratio (Uniswap V2's
    ///      0.3% fee): (sqrt(r (3988000 a + 3988009 r)) - 1997 r) / 1994.
    function _swapAmount(uint256 rIn, uint256 amountIn) internal pure returns (uint256) {
        if (rIn >= 1 << 112 || amountIn >= 1 << 112) revert TooBig();
        return (FixedPointMathLib.sqrt(rIn * (amountIn * 3_988_000 + rIn * 3_988_009)) - rIn * 1997) / 1994;
    }

    // ─────────────────────────── out ───────────────────────────

    /// @notice Takes `amount` of the caller's asset tokens (scaled LP, a whole multiple of the scale, or the LP itself), unwraps them,
    ///         and pays `to` the LP, or ETH or the pair's other token for it, at least `minOut` (LP base units, wei or token base units
    ///         by `kind`). Returns what was paid.
    function zapOut(uint256 amount, Out kind, address to, uint256 minOut) public nonReentrant returns (uint256 out) {
        _recipient(to);
        WRAPPER.safeTransferFrom(msg.sender, address(this), amount);
        uint256 lp = WRAPPER == PAIR ? amount : ScaledToken(WRAPPER).unwrap(amount, address(this));
        out = _payOut(lp, kind, to);
        if (out < minOut) revert BelowMin(out, minOut);
    }

    /// @notice `zapOut` with an EIP-2612 permit of exactly `amount` to this zap; one that fails (already used) is passed over and the
    ///         allowance is checked by the pull.
    function zapOutWithPermit(uint256 amount, Out kind, address to, uint256 minOut, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
        returns (uint256)
    {
        try IERC2612Permit(WRAPPER).permit(msg.sender, address(this), amount, deadline, v, r, s) {} catch {}
        return zapOut(amount, kind, to, minOut);
    }

    function _payOut(uint256 lp, Out kind, address to) internal returns (uint256 out) {
        if (kind == Out.LP) {
            PAIR.safeTransfer(to, lp);
            return lp;
        }
        uint256 wethBefore = SafeTransferLib.balanceOf(WETH, address(this));
        uint256 tokBefore = SafeTransferLib.balanceOf(TOKEN, address(this));
        PAIR.safeTransfer(PAIR, lp);
        IV2Pair(PAIR).burn(address(this));
        uint256 weth = SafeTransferLib.balanceOf(WETH, address(this)) - wethBefore;
        uint256 tok = SafeTransferLib.balanceOf(TOKEN, address(this)) - tokBefore;
        if (kind == Out.ETH) {
            if (tok != 0) {
                (, uint256 got) = _swap(TOKEN, tok);
                weth += got;
            }
            IWeth9(WETH).withdraw(weth);
            to.forceSafeTransferETH(weth);
            return weth;
        }
        if (weth != 0) {
            uint256 tokMid = SafeTransferLib.balanceOf(TOKEN, address(this));
            _swap(WETH, weth);
            tok += SafeTransferLib.balanceOf(TOKEN, address(this)) - tokMid;
        }
        if (tok != 0) TOKEN.safeTransfer(to, tok);
        return tok;
    }

    // ─────────────────────────── the pair ───────────────────────────

    function _reservesOf(address tokenIn) internal view returns (uint256 rIn, uint256 rOut) {
        (uint112 r0, uint112 r1,) = IV2Pair(PAIR).getReserves();
        bool in0 = tokenIn == WETH ? WETH_IS_0 : !WETH_IS_0;
        (rIn, rOut) = in0 ? (r0, r1) : (r1, r0);
    }

    /// @dev Swaps `amountIn` of `tokenIn` held here for the pair's other side, paid to this contract; returns that token and what
    ///      arrived (measured, so a token that takes a cut shows it). The pair is given what arrived on its side, not what was sent.
    function _swap(address tokenIn, uint256 amountIn) internal returns (address tokenOut, uint256 out) {
        tokenOut = tokenIn == WETH ? TOKEN : WETH;
        if (amountIn == 0) return (tokenOut, 0);
        (uint256 rIn, uint256 rOut) = _reservesOf(tokenIn);
        tokenIn.safeTransfer(PAIR, amountIn);
        uint256 eff = SafeTransferLib.balanceOf(tokenIn, PAIR) - rIn;
        uint256 want = eff * 997 * rOut / (rIn * 1000 + eff * 997);
        uint256 before = SafeTransferLib.balanceOf(tokenOut, address(this));
        bool in0 = tokenIn == WETH ? WETH_IS_0 : !WETH_IS_0;
        IV2Pair(PAIR).swap(in0 ? 0 : want, in0 ? want : 0, address(this), "");
        out = SafeTransferLib.balanceOf(tokenOut, address(this)) - before;
    }

    function _allowance(address token, address spender) internal view returns (uint256 a) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("allowance(address,address)", address(this), spender));
        if (ok && ret.length >= 32) a = abi.decode(ret, (uint256));
    }

    // ─────────────────────────── quotes ───────────────────────────

    /// @dev The pair's LP supply as its next mint or burn sees it: the supply plus the protocol-fee share the pair mints to the
    ///      factory's `feeTo` first (V2's `_mintFee`), so a quote counts it as the call will.
    function _supplyNow() internal view returns (uint256 ts) {
        ts = IV2Pair(PAIR).totalSupply();
        if (IV2Factory(IV2Pair(PAIR).factory()).feeTo() == address(0)) return ts;
        uint256 kLast = IV2Pair(PAIR).kLast();
        if (kLast == 0) return ts;
        (uint112 r0, uint112 r1,) = IV2Pair(PAIR).getReserves();
        uint256 rootK = FixedPointMathLib.sqrt(uint256(r0) * r1);
        uint256 rootKLast = FixedPointMathLib.sqrt(kLast);
        if (rootK > rootKLast) ts += ts * (rootK - rootKLast) / (rootK * 5 + rootKLast);
    }

    /// @notice The LP a zap in of `amountIn` of `tokenIn` (WETH for ETH, or TOKEN) mints at the pair's reserves now, counting the
    ///         pair's protocol-fee mint. It is exact while the pair holds nothing above its reserves; the call syncs the pair first, so a
    ///         balance sent to it ahead of the call moves the reserves the call prices on (and goes to the pair's LPs), which the
    ///         deposit's bound meets as any price move. A wallet picks the deposit's amount at or below it.
    function quoteIn(address tokenIn, uint256 amountIn) external view returns (uint256 lp) {
        return _quoteSingle(tokenIn, amountIn);
    }

    function _quoteSingle(address tokenIn, uint256 amountIn) internal view returns (uint256 lp) {
        (uint256 rIn, uint256 rOut) = _reservesOf(tokenIn);
        (lp,,) = _single(rIn, rOut, _supplyNow(), amountIn);
    }

    /// @dev A one-sided add of `x` at reserves `rIn`/`rOut` and LP supply `ts`: the LP it mints, and the reserves it leaves (the swap
    ///      moves its input in and its output out, and the add sends the rest and that output back in: the in-side gains all of `x`).
    function _single(uint256 rIn, uint256 rOut, uint256 ts, uint256 x) internal pure returns (uint256 lp, uint256 rIn2, uint256 rOut2) {
        if (x == 0) return (0, rIn, rOut);
        uint256 s = _swapAmount(rIn, x);
        uint256 out = s * 997 * rOut / (rIn * 1000 + s * 997);
        uint256 a = (x - s) * ts / (rIn + s);
        uint256 b = out * ts / (rOut - out);
        lp = a < b ? a : b;
        (rIn2, rOut2) = (rIn + x, rOut);
    }

    /// @notice The LP `mintLp` makes of `ethIn` wei and `tokenIn` of the pair's other token at the pair's reserves now, counting the
    ///         pair's protocol-fee mint (only the first mint of the call pays it).
    function quoteMint(uint256 ethIn, uint256 tokenIn) external view returns (uint256 lp) {
        (uint256 rW, uint256 rT) = _reservesOf(WETH);
        uint256 ts = _supplyNow();
        uint256 w = ethIn;
        uint256 t = tokenIn;
        if (w != 0 && t != 0) {
            (uint256 wUse, uint256 tUse) = t * rW > w * rT ? (w, w * rT / rW) : (t * rW / rT, t);
            uint256 a = wUse * ts / rW;
            uint256 b = tUse * ts / rT;
            uint256 l = a < b ? a : b;
            if (l != 0) {
                lp = l;
                ts += l;
                rW += wUse;
                rT += tUse;
                w -= wUse;
                t -= tUse;
            }
        }
        // the rest one sided, WETH first as `mintLp` adds it
        uint256 l2;
        uint256 rW2;
        uint256 rT2;
        (l2, rW2, rT2) = _single(rW, rT, ts, w);
        if (l2 != 0) (lp, ts, rW, rT) = (lp + l2, ts + l2, rW2, rT2);
        (l2,,) = _single(rT, rW, ts, t);
        lp += l2;
    }

    /// @notice What `zapOut` of `amount` scaled LP pays now, by `kind`, at the pair's reserves now.
    function quoteOut(uint256 amount, Out kind) external view returns (uint256) {
        uint256 lp = amount / MULT;
        if (kind == Out.LP) return lp;
        (uint112 r0, uint112 r1,) = IV2Pair(PAIR).getReserves();
        uint256 ts = _supplyNow();
        (uint256 rW, uint256 rT) = WETH_IS_0 ? (uint256(r0), uint256(r1)) : (uint256(r1), uint256(r0));
        uint256 w = lp * rW / ts;
        uint256 t = lp * rT / ts;
        rW -= w;
        rT -= t;
        if (kind == Out.ETH) return w + (t * 997 * rW / (rT * 1000 + t * 997));
        return t + (w * 997 * rT / (rW * 1000 + w * 997));
    }
}
