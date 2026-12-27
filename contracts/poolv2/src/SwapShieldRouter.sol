// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {LibClone} from "solady/utils/LibClone.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ShieldedPoolV2} from "./ShieldedPoolV2.sol";
import {tokenBalance} from "./TokenBalance.sol";

/// @title SwapExecutor
/// @notice Makes the venue call of one SwapShieldRouter run. Each run uses its own minimal proxy of this code, created
///         in that run and never called again, so the address a venue call runs as has no allowances, approvals or other
///         state from any earlier run, and whatever a venue call leaves behind applies to no later one.
contract SwapExecutor {
    using SafeTransferLib for address;

    /// The SwapShieldRouter that deployed this implementation (the same for every proxy of it): the only caller of
    /// `swap`.
    address public immutable router = msg.sender;

    /// `swap` called by an address other than the router.
    error NotRouter();
    error VenueFailed(bytes reason); // the venue call reverted; `reason` is its return data
    error InputLeft(); // the balance of `tokenIn` is not what it was before, less `amountIn`

    /// A venue may pay ETH to its caller, also with Solidity's 2300-gas stipend.
    receive() external payable {}

    /// Calls `venue` with `venueCall`, offering exactly `amountIn` of `tokenIn` (ETH as the call's value; a token the
    /// router has already transferred here, which this contract approves to the venue for exactly `amountIn`),
    /// requires all of it to be spent, and sends the whole balance it then has of `tokenOut` to the router. Balances
    /// this address had before the run are not counted as input left over.
    function swap(address venue, bytes calldata venueCall, address tokenIn, uint256 amountIn, address tokenOut)
        external
        payable
    {
        if (msg.sender != router) revert NotRouter();
        uint256 before = _balance(tokenIn);
        if (tokenIn != address(0)) tokenIn.safeApproveWithRetry(venue, amountIn);
        (bool ok, bytes memory ret) = venue.call{value: msg.value}(venueCall);
        if (!ok) revert VenueFailed(ret);
        if (_balance(tokenIn) != before - amountIn) revert InputLeft();
        uint256 out = _balance(tokenOut);
        if (out == 0) return;
        if (tokenOut == address(0)) msg.sender.safeTransferETH(out);
        else tokenOut.safeTransfer(msg.sender, out);
    }

    /// This contract's balance of `token` (address(0) = ETH).
    function _balance(address token) internal view returns (uint256) {
        return token == address(0) ? address(this).balance : tokenBalance(token, address(this));
    }
}

/// @title SwapShieldRouter
/// @notice Periphery for ShieldedPoolV2 (no owner; a run ends with the router's balances of its two assets as they were, and ETH or any other token a venue or a donor sends it stays in it: nothing sweeps it): spends a note, swaps
///         the exit on a public venue and shields the output, all in one transaction. Every bound is in exitData, which
///         the proof binds through extHash, so the submitter cannot change any of them:
///
///           exitData = abi.encode(uint8(SWAP_SHIELD), Swap(venue, venueCall, assetOut, minOut, deadline, innerOut, memoOut))
///
///         The transaction must name this router as both recipient and caller (only it may submit, so nobody can
///         pay the router without running it). Steps: transact pays exit to the router; the router hands it to a new
///         SwapExecutor proxy, which calls venue with venueCall (ETH as value, a token by an exact approval) and returns
///         the output. The venue's msg.sender is that proxy; a venue call may pay its caller or name the router as the
///         recipient. The router never calls the venue itself: its own calls go to the pool, the two assets' tokens,
///         the executor and the dust payee. All of the input must be spent and at least minOut (base units of
///         assetOut) must come back; the router shields the output, rounded down to whole units, to innerOut; the
///         remainder below one unit goes to the relayer (or the submitter). ETH is force-sent, so the payee cannot
///         refuse it and its code runs with at most 100,000 gas.
///         Any failure (a full note tree, say) reverts the whole transaction, so no note is spent.
///         The swap is public: a sandwich can push it down to minOut, no further.
contract SwapShieldRouter {
    using SafeTransferLib for address;

    /// The kind of a router transaction: the first word of the pool transaction's exitData.
    uint8 public constant SWAP_SHIELD = 1;

    struct Swap {
        address venue; // called with `venueCall`: has code, and is neither the pool nor either asset's token
        bytes venueCall;
        uint256 assetOut; // the pool's asset id of the output; not the input's
        uint256 minOut; // base units of assetOut, before rounding to whole units
        uint256 deadline; // unix seconds, inclusive
        uint256 innerOut; // the inner of the output note (below the pool's R)
        bytes memoOut; // empty or the pool's MEMO_BYTES
    }

    /// The pool whose notes are spent and made.
    ShieldedPoolV2 public immutable pool;
    /// The code each run's executor is a minimal proxy of.
    address public immutable executorCode;
    // Set while `run` is under way; `receive` accepts ETH only then.
    bool transient _running;

    /// `amountIn` is the base units of the input spent, `amountOut` the base units of the output shielded (whole
    /// units), `index` the output note's leaf index.
    event Swapped(uint256 indexed assetIn, uint256 indexed assetOut, uint256 amountIn, uint256 amountOut, uint256 index);

    error Busy(); // `run` is already running
    error NotForThisRouter(); // the transaction's recipient or caller is not this router
    error BadKind(); // the exitData's kind is not SWAP_SHIELD
    error Expired(); // past the swap's deadline
    error SameAsset(); // assetOut is the input's asset
    error BadVenue(); // the venue is the pool, has no code, or is the token of either asset
    /// The transaction's exit is zero.
    error ZeroExit();
    error VenueFailed(bytes reason); // raised by SwapExecutor and passed up; declared here so this ABI decodes it
    error InputLeft(); // some of the input was not spent (raised by this contract and by SwapExecutor)
    error BelowMinOut(); // less than minOut came back, or it is under one unit or over 2^64 - 1 units of assetOut
    error NotRunning(); // ETH sent here outside `run`

    /// Deploys the SwapExecutor implementation that every run's proxy copies; `pool_` is the pool.
    constructor(ShieldedPoolV2 pool_) {
        pool = pool_;
        executorCode = address(new SwapExecutor());
    }

    /// Accepts ETH only while `run` is under way, from anyone: in a run it comes from the pool (the exit) or from the
    /// executor or a venue (the output).
    receive() external payable {
        if (!_running) revert NotRunning();
    }

    /// @notice Submits the pool transaction `t` (recipient and caller this router, exitData = abi.encode(SWAP_SHIELD,
    ///         Swap)), swaps its exit on the Swap's venue through a new executor, and shields the output; returns the
    ///         output note's leaf index and units. Anyone may call it; any failed check or call reverts everything.
    function run(ShieldedPoolV2.Transaction calldata t) external returns (uint256 index, uint64 unitsOut) {
        if (_running) revert Busy();
        _running = true;
        if (t.recipient != address(this) || t.caller != address(this)) revert NotForThisRouter();
        (uint8 kind, Swap memory s) = abi.decode(t.exitData, (uint8, Swap));
        if (kind != SWAP_SHIELD) revert BadKind();
        if (block.timestamp > s.deadline) revert Expired();
        if (s.assetOut == t.asset) revert SameAsset();
        if (t.exit == 0) revert ZeroExit();
        address tokenOut = pool.tokenOf(s.assetOut);
        // Only this run's two tokens are excluded. Listing is open, so the list says nothing about a venue.
        if (s.venue == address(pool) || s.venue.code.length == 0 || s.venue == tokenOut || s.venue == pool.tokenOf(t.asset)) revert BadVenue();
        uint256 outBefore = _balance(tokenOut);
        uint256 amountIn = _exitAndSwap(t, s, tokenOut);

        uint256 got = _balance(tokenOut) - outBefore;
        if (got < s.minOut) revert BelowMinOut();
        uint256 amountOut;
        (index, unitsOut, amountOut) = _shield(s, tokenOut, got);
        if (got != amountOut) _payDust(tokenOut, t.relayer != address(0) ? t.relayer : msg.sender, got - amountOut);
        emit Swapped(t.asset, s.assetOut, amountIn, amountOut, index);
        _running = false;
    }

    /// Spends the note (the pool pays the exit here), then swaps all of it on the venue; the router's balance of the
    /// input token must be what it was before.
    function _exitAndSwap(ShieldedPoolV2.Transaction calldata t, Swap memory s, address tokenOut) internal returns (uint256 amountIn) {
        address tokenIn = pool.tokenOf(t.asset);
        uint256 inBefore = _balance(tokenIn);
        pool.transact(t);
        amountIn = uint256(t.exit) * pool.unitOf(t.asset);
        _swap(s, tokenIn, amountIn, tokenOut);
        if (_balance(tokenIn) != inBefore) revert InputLeft();
    }

    /// Pays the remainder below one unit of the output.
    function _payDust(address token, address to, uint256 amount) internal {
        // ETH is force-sent, so a relayer or submitter whose code refuses ETH cannot make the whole transaction revert.
        if (token == address(0)) to.forceSafeTransferETH(amount);
        else token.safeTransfer(to, amount);
    }

    /// Creates this run's executor, gives it the input (ETH as value, a token by transfer) and has it call the venue.
    function _swap(Swap memory s, address tokenIn, uint256 amountIn, address tokenOut) internal {
        SwapExecutor executor = SwapExecutor(payable(LibClone.clone(executorCode)));
        uint256 value;
        if (tokenIn == address(0)) value = amountIn;
        else tokenIn.safeTransfer(address(executor), amountIn);
        executor.swap{value: value}(s.venue, s.venueCall, tokenIn, amountIn, tokenOut);
    }

    /// Shields `got` rounded down to whole units of assetOut; returns the leaf index, the units and their amount.
    /// Reverts BelowMinOut if that is no unit, or more than 2^64 - 1 units.
    function _shield(Swap memory s, address tokenOut, uint256 got)
        internal
        returns (uint256 index, uint64 unitsOut, uint256 amountOut)
    {
        uint256 unitOut = pool.unitOf(s.assetOut);
        uint256 units = got / unitOut;
        if (units == 0 || units > type(uint64).max) revert BelowMinOut();
        unitsOut = uint64(units);
        amountOut = units * unitOut;
        if (tokenOut == address(0)) {
            index = pool.shield{value: amountOut}(s.assetOut, unitsOut, s.innerOut, s.memoOut);
        } else {
            tokenOut.safeApproveWithRetry(address(pool), amountOut);
            index = pool.shield(s.assetOut, unitsOut, s.innerOut, s.memoOut);
        }
    }

    /// This contract's balance of `token` (address(0) = ETH).
    function _balance(address token) internal view returns (uint256) {
        return token == address(0) ? address(this).balance : tokenBalance(token, address(this));
    }
}
