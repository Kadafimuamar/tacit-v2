// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {LpZap, IBlocksChain} from "./LpZap.sol";

/// @notice An exit box's code: it holds what the chain credited to its address until the boxes contract that created it releases it.
///         Payments may arrive before it exists (the chain pays the counterfactual address) or after.
contract LpExitBox {
    address internal immutable BOXES;

    constructor() {
        BOXES = msg.sender;
    }

    /// @notice Sends `amount` of `token` to `to`; only the boxes contract that created this box may call it.
    function release(address token, address to, uint256 amount) external {
        require(msg.sender == BOXES);
        SafeTransferLib.safeTransfer(token, to, amount);
    }
}

/// @title LpExitBoxes
/// @notice One-step exits from a chain's asset whose token is a V2 pair's LP or a ScaledToken over it (see LpZap): the payout is
///         fixed when the spend is made, and anyone can finish it once a block has landed.
///
///         A spend's exit is credited to an address (`owed`), and anyone may send a credit on (`withdraw`), so an exit to a box
///         address needs one transaction after the block lands: `settle`. The wallet picks the terms (`Terms`: what to be paid in, to
///         whom, the least, a deadline, and a fresh salt), takes the box's address from `boxOf(terms)` and names it as the spend's
///         exit address. The terms are the address: anything else a caller passes names another box, so no one can change where the
///         payout goes or in what, and the recipient is paid by the zap, never by the box or the caller.
///
///         `settle` creates the box if it is not there yet, collects the chain's credit into it, and has `LpZap.zapOut` pay the
///         recipient: LP, ETH or the pair's other token, at least `minOut`. A price that has moved past `minOut` fails the call and
///         strands nothing (the credit stays in the box); once `deadline` has passed anyone may settle it as the pair's LP itself,
///         with no minimum, so a payout the market never meets is still the recipient's, as LP. Whoever sends the call is paid the
///         terms' `tip` in the scaled token, out of the exit, so a recipient with no ETH (a fresh address) need not send it: the tip is
///         fixed in the terms like everything else.
///
///         A payout in ETH or the token swaps at the pair's price as the call lands, so whoever sends it chooses when, and could
///         send it inside trades of its own: what that can take is the room between the market and `minOut`. So before the deadline such
///         a payout is sent only by the terms' `settler` (a relay that sends by a private route) or the recipient, and with no settler
///         named only the recipient may; an LP payout swaps nothing, and anyone may settle it. After
///         the deadline anyone may, and the payout is LP, which no trade can move; a credit that does not cover the tip is then paid
///         whole with no tip, and `sweep` sends anything else the box holds to the recipient.
///
///         Holds nothing between calls, takes tokens only from boxes it created, and has no owner and no admin function.
contract LpExitBoxes {
    /// @notice What an exit pays and to whom: fixed by the box's address.
    struct Terms {
        LpZap.Out kind;
        address recipient;
        uint256 minOut; // in the kind's base units (LP, wei, or the token's), at least this before `deadline`
        uint64 deadline; // unix seconds; from the next second on, a settle pays LP with no minimum
        bytes32 salt; // fresh for each exit, so two exits are two boxes and each has its own minimum
        uint256 tip; // scaled units paid to whoever sends `settle` (rounded down to whole units of the scale), out of the exit
        address settler; // zero: anyone may settle; else before `deadline` only it or the recipient may
    }

    /// @notice The hash of the code every box is created with, which its CREATE2 address depends on (`boxOf`).
    bytes32 public constant BOX_CODE_HASH = keccak256(type(LpExitBox).creationCode);

    IBlocksChain public immutable CHAIN;
    LpZap public immutable ZAP;
    bytes32 public immutable ASSET;
    address public immutable WRAPPER;
    address internal immutable PAIR;
    address internal immutable WETH;
    address internal immutable TOKEN;
    uint256 public immutable MULT;

    bool private transient locked;

    event Settled(
        address indexed box, address indexed recipient, LpZap.Out kind, uint256 scaled, uint256 paid, address tipTo, uint256 tip, bool fellBackToLp
    );

    error BadTarget();
    error BadRecipient();
    error Nothing();
    error Reentered();
    error NotSettler();
    error TooSoon();

    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    /// @param zap The LpZap of the chain's LP asset; the chain, asset, wrapper and scale are read from it.
    constructor(LpZap zap) {
        if (address(zap).code.length == 0) revert BadTarget();
        ZAP = zap;
        CHAIN = zap.CHAIN();
        ASSET = zap.ASSET();
        WRAPPER = zap.WRAPPER();
        // an LpZap has a PAIR and a WETH; a PrecisionLpZap (the same exit surface) has a POOL and native ETH, so what it lacks reads as zero
        address pair = _read(address(zap), bytes4(keccak256("PAIR()")));
        PAIR = pair != address(0) ? pair : _read(address(zap), bytes4(keccak256("POOL()")));
        WETH = _read(address(zap), bytes4(keccak256("WETH()")));
        TOKEN = _read(address(zap), bytes4(keccak256("TOKEN()")));
        MULT = zap.MULT();
    }

    function _read(address zap, bytes4 sel) private view returns (address a) {
        (bool ok, bytes memory r) = zap.staticcall(abi.encodeWithSelector(sel));
        if (ok && r.length == 32) a = abi.decode(r, (address));
    }

    /// @notice The box for `t`: its address, whether or not it exists yet. A wallet names it as its spend's exit address.
    function boxOf(Terms calldata t) public view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), keccak256(abi.encode(t)), BOX_CODE_HASH)))));
    }

    /// @notice Pays out the exit credited to `t`'s box: collects it from the chain, unwraps it and pays `t.recipient` in `t.kind`
    ///         (or in LP after `t.deadline`). Anyone may call it. Reverts when nothing whole is there yet, or when the payout is
    ///         below `t.minOut` before the deadline; the credit stays where it is in either case.
    function settle(Terms calldata t) external nonReentrant returns (uint256 paid) {
        if (_deadEnd(t.recipient)) revert BadRecipient();
        bool late = block.timestamp > t.deadline;
        if (!late) {
            // a payout that swaps (ETH or the token) is sent only by the named settler or the recipient: no one else may choose the moment
            // and send it inside trades of their own. With no settler named, only the recipient may; an LP payout swaps nothing, so it is open
            if (t.settler != address(0)) {
                if (msg.sender != t.settler && msg.sender != t.recipient) revert NotSettler();
            } else if (t.kind != LpZap.Out.LP && msg.sender != t.recipient) {
                revert NotSettler();
            }
        }
        address box = _box(t);
        CHAIN.withdraw(ASSET, box);
        uint256 bal = SafeTransferLib.balanceOf(WRAPPER, box);
        // a stray transfer of a fraction of a scaled unit cannot be unwrapped: only whole multiples go, the rest stays in the box
        uint256 scaled = bal - (bal % MULT);
        if (scaled == 0) revert Nothing();
        uint256 tip = t.tip - (t.tip % MULT);
        if (tip >= scaled) {
            // the tip would take all of it: before the deadline wait for more; after it the recipient is paid all, with no tip
            if (!late) revert Nothing();
            tip = 0;
        }
        LpExitBox(box).release(WRAPPER, address(this), scaled);
        if (tip != 0) SafeTransferLib.safeTransfer(WRAPPER, msg.sender, tip);
        uint256 rest = scaled - tip;
        SafeTransferLib.safeApprove(WRAPPER, address(ZAP), rest);
        paid = ZAP.zapOut(rest, late ? LpZap.Out.LP : t.kind, t.recipient, late ? 0 : t.minOut);
        emit Settled(box, t.recipient, t.kind, rest, paid, msg.sender, tip, late && t.kind != LpZap.Out.LP);
    }

    /// @notice After the deadline, sends the box's whole balance of `token` to the recipient: anything a settle does not pay out
    ///         (another token sent to the box, a fraction of a scaled unit). Anyone may call it.
    function sweep(Terms calldata t, address token) external nonReentrant returns (uint256 amount) {
        if (block.timestamp <= t.deadline) revert TooSoon();
        if (_deadEnd(t.recipient)) revert BadRecipient();
        address box = _box(t);
        amount = SafeTransferLib.balanceOf(token, box);
        if (amount == 0) revert Nothing();
        LpExitBox(box).release(token, t.recipient, amount);
    }

    /// @dev A recipient no payout can reach or that would trap it: the zero address, this contract, the zap, the pair, WETH, the pair's other
    ///      token and the wrapper (the zap refuses the same ones, so `settle` could never pay them and `sweep` would send them the box's tokens).
    function _deadEnd(address to) internal view returns (bool) {
        return to == address(0) || to == address(this) || to == address(ZAP) || to == PAIR || to == WETH || to == TOKEN || to == WRAPPER;
    }

    function _box(Terms calldata t) internal returns (address box) {
        box = boxOf(t);
        if (box.code.length == 0) new LpExitBox{salt: keccak256(abi.encode(t))}();
    }
}
