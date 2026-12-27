// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ERC20} from "solady/tokens/ERC20.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";

/// @title ScaledToken
/// @notice A plain ERC-20 that is `BASE` held one for one at a fixed scale: `wrap(n)` takes n base units and mints n * MULT, and
///         `unwrap(m)` burns m (a whole multiple of MULT) and pays m / MULT base units. It exists so TacitBlocksV2, whose value unit
///         is a fixed 1e10 base units for every asset, can hold a token whose own unit is too coarse or too fine for the block
///         program's per-asset fee and rate constants: scaling by 10^k moves the chain's unit to 1e10 / MULT of `BASE`, and nothing
///         in the block program, the verifiers or the chain has to change.
///
///         It is what TacitBlocksV2 asks of a token: transfers are exact, no rebasing, no fee, no pause or blocklist, no upgrade, no
///         owner and no admin function. Supply is always `held * MULT`: a base token sent here by a plain transfer is not minted
///         against and cannot be taken back (`wrap` is the only way in), so a donation helps no one. A base token that does not
///         arrive in full (fees on transfer) is refused.
contract ScaledToken is ERC20 {
    using SafeTransferLib for address;

    /// @notice The token held one for one.
    address public immutable BASE;
    /// @notice Scaled units per base unit: 10^EXTRA.
    uint256 public immutable MULT;
    uint8 internal immutable DECIMALS;

    string internal _name;
    string internal _symbol;

    error BadBase();
    error BadScale();
    error ZeroAmount();
    error NotWhole();
    error ShortArrival();
    error BadRecipient();

    /// @param base_ The token to hold.
    /// @param extra The power of ten to scale by (1 to 30); decimals are the base's plus this, at most 255.
    constructor(string memory name_, string memory symbol_, address base_, uint8 extra) {
        if (base_.code.length == 0) revert BadBase();
        if (extra == 0 || extra > 30) revert BadScale();
        (bool ok, bytes memory ret) = base_.staticcall(abi.encodeWithSignature("decimals()"));
        if (!ok || ret.length < 32) revert BadBase();
        uint256 d = abi.decode(ret, (uint256));
        if (d + extra > 255) revert BadScale();
        BASE = base_;
        MULT = 10 ** uint256(extra);
        DECIMALS = uint8(d + extra);
        _name = name_;
        _symbol = symbol_;
    }

    function name() public view override returns (string memory) {
        return _name;
    }

    function symbol() public view override returns (string memory) {
        return _symbol;
    }

    function decimals() public view override returns (uint8) {
        return DECIMALS;
    }

    /// @dev No standing Permit2 allowance: this token is plain, and a holder approves what it means to.
    function _givePermit2InfiniteAllowance() internal pure override returns (bool) {
        return false;
    }

    /// @notice Takes `baseAmount` of BASE from the caller (it must all arrive) and mints `baseAmount * MULT` to `to`.
    function wrap(uint256 baseAmount, address to) external returns (uint256 minted) {
        if (baseAmount == 0) revert ZeroAmount();
        if (to == address(0) || to == address(this)) revert BadRecipient();
        uint256 before = SafeTransferLib.balanceOf(BASE, address(this));
        BASE.safeTransferFrom(msg.sender, address(this), baseAmount);
        if (SafeTransferLib.balanceOf(BASE, address(this)) - before != baseAmount) revert ShortArrival();
        minted = baseAmount * MULT;
        _mint(to, minted);
    }

    /// @notice Burns `amount` of the caller's tokens (a whole multiple of MULT) and pays `amount / MULT` BASE to `to`.
    function unwrap(uint256 amount, address to) external returns (uint256 baseAmount) {
        if (amount == 0) revert ZeroAmount();
        // BASE paid to this contract would back no token for good, and to address zero is lost
        if (to == address(0) || to == address(this)) revert BadRecipient();
        if (amount % MULT != 0) revert NotWhole();
        _burn(msg.sender, amount);
        baseAmount = amount / MULT;
        BASE.safeTransfer(to, baseAmount);
    }
}
