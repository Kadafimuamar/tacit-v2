// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

interface IZapToken {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}

interface IZapGate {
    function reserve(bytes32 outputKey, address to, bytes32 ref, uint64 sats, address payIn, uint256 maxFee) external;
}

interface IZapDraw {
    function ask(address asker) external returns (uint256 e, uint256 index);
}

/// @title TaxisReserveZap
/// @notice ETH in, the fee token bought through one router, and a lock asked for or reserved for the caller, in one
/// transaction. Every call acts for its own caller and nobody else: `ask` asks for a lock for `msg.sender`, and
/// `reserve` reserves for `msg.sender`, which is why a seat gate may name this contract as the one other account that
/// reserves a lock besides the account the lock was asked for (`TaxisSeatGate.ZAP`). A call leaves nothing behind:
/// whatever fee token and ETH this contract holds at the end goes to the caller. There is no owner and nothing to set.
///
/// `router` is fixed at construction and must have code. `route` is the caller's own call to it, sent with the call's
/// ETH: it must leave the fee token here. This contract holds nothing between calls, so a route can take nothing but
/// what its own caller sent. One call runs at a time: the router, the fee token and the account refunded are all
/// called while a call is running, and none of them gets back into `ask` or `reserve` before it ends (`Busy`).
contract TaxisReserveZap {
    address public immutable router;

    bool transient _busy;

    error NoRouter();
    error RouteFailed();
    error TokenFailed();
    error RefundFailed();
    error Busy(); // a call of this contract is already running

    /// Blocks reentry into `ask` and `reserve`.
    modifier oneAtATime() {
        if (_busy) revert Busy();
        _busy = true;
        _;
        _busy = false;
    }

    constructor(address router_) {
        if (router_.code.length == 0) revert NoRouter();
        router = router_;
    }

    /// Buys `payIn` with the ETH sent, then asks `draw` for a lock for the caller, which leaves `deposit` there. The
    /// rest of what was bought, and any ETH the route gave back, goes to the caller.
    function ask(address draw, address payIn, uint256 deposit, bytes calldata route) external payable oneAtATime {
        _buy(route);
        IZapToken t = IZapToken(payIn);
        if (!t.approve(draw, deposit)) revert TokenFailed();
        IZapDraw(draw).ask(msg.sender);
        if (!t.approve(draw, 0)) revert TokenFailed();
        _sweep(t);
    }

    /// Buys `payIn` with the ETH sent, then reserves the lock `outputKey` at `gate` for the caller, for a payment of
    /// `sats` and with the caller's reference `ref`, at a fee of at most `maxFee`. The rest of what was bought, and
    /// any ETH the route gave back, goes to the caller.
    function reserve(
        address gate,
        bytes32 outputKey,
        bytes32 ref,
        uint64 sats,
        address payIn,
        uint256 maxFee,
        bytes calldata route
    ) external payable oneAtATime {
        _buy(route);
        IZapToken t = IZapToken(payIn);
        if (!t.approve(gate, maxFee)) revert TokenFailed();
        IZapGate(gate).reserve(outputKey, msg.sender, ref, sats, payIn, maxFee);
        if (!t.approve(gate, 0)) revert TokenFailed();
        _sweep(t);
    }

    function _buy(bytes calldata route) private {
        (bool ok,) = router.call{value: msg.value}(route);
        if (!ok) revert RouteFailed();
    }

    /// everything held, to the caller
    function _sweep(IZapToken t) private {
        uint256 left = t.balanceOf(address(this));
        if (left != 0 && !t.transfer(msg.sender, left)) revert RefundFailed();
        uint256 eth = address(this).balance;
        if (eth != 0) {
            (bool ok,) = msg.sender.call{value: eth}("");
            if (!ok) revert RefundFailed();
        }
    }

    receive() external payable {}
}
