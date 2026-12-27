// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ERC20} from "solady/tokens/ERC20.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";

/// @title CoarseToken
/// @notice A plain ERC-20 that is `BASE` held at a fixed coarser scale: `wrap(n)` takes n base units (a whole multiple of DIV) and
///         mints n / DIV, and `unwrap(m)` burns m and pays m * DIV base units. ScaledToken's mirror image: where ScaledToken makes a
///         token's unit finer, this makes it coarser, so a chain whose value unit is a fixed 1e10 base units for every asset
///         (TacitBlocksV2, TidePool) can hold a token whose own unit is too fine for its slot's fee and rate constants. Scaling by
///         10^-k moves the chain's unit to 1e10 * DIV of `BASE`, and nothing in the block program, the verifiers or the chain has to
///         change.
///
///         It is what those chains ask of a token: transfers are exact, no rebasing, no fee, no pause or blocklist, no upgrade, no
///         owner and no admin function. Supply is always `held / DIV`: a base token sent here by a plain transfer is not minted
///         against and cannot be taken back (`wrap` is the only way in), so a donation helps no one. A base token that does not
///         arrive in full (fees on transfer) is refused.
///
///         A base token whose every holder gives Permit2 a standing allowance (Solady's default, which Precision LP keeps) gives it
///         this contract's balance too. That reaches nothing: Permit2 moves a holder's tokens only on the holder's own signature, which
///         for a contract is an EIP-1271 `isValidSignature` this contract does not have, or on an allowance the holder set in Permit2
///         itself, which this contract never calls.
contract CoarseToken is ERC20 {
    using SafeTransferLib for address;

    /// @notice The token held.
    address public immutable BASE;
    /// @notice Base units per unit of this token: 10^COARSER.
    uint256 public immutable DIV;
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
    /// @param coarser The power of ten to coarsen by (1 to 18, and at most the base's decimals): decimals are the base's less this.
    constructor(string memory name_, string memory symbol_, address base_, uint8 coarser) {
        if (base_.code.length == 0) revert BadBase();
        if (coarser == 0 || coarser > 18) revert BadScale();
        (bool ok, bytes memory ret) = base_.staticcall(abi.encodeWithSignature("decimals()"));
        if (!ok || ret.length < 32) revert BadBase();
        uint256 d = abi.decode(ret, (uint256));
        if (d > 255 || d < coarser) revert BadScale();
        BASE = base_;
        DIV = 10 ** uint256(coarser);
        DECIMALS = uint8(d - coarser);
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

    /// @notice Takes `baseAmount` of BASE from the caller (a whole multiple of DIV; it must all arrive) and mints `baseAmount / DIV`
    ///         to `to`.
    function wrap(uint256 baseAmount, address to) external returns (uint256 minted) {
        if (baseAmount == 0) revert ZeroAmount();
        if (to == address(0) || to == address(this)) revert BadRecipient();
        if (baseAmount % DIV != 0) revert NotWhole();
        uint256 before = SafeTransferLib.balanceOf(BASE, address(this));
        BASE.safeTransferFrom(msg.sender, address(this), baseAmount);
        if (SafeTransferLib.balanceOf(BASE, address(this)) - before != baseAmount) revert ShortArrival();
        minted = baseAmount / DIV;
        _mint(to, minted);
    }

    /// @notice Burns `amount` of the caller's tokens and pays `amount * DIV` BASE to `to`.
    function unwrap(uint256 amount, address to) external returns (uint256 baseAmount) {
        if (amount == 0) revert ZeroAmount();
        // BASE paid to this contract would back no token for good, and to address zero is lost
        if (to == address(0) || to == address(this)) revert BadRecipient();
        _burn(msg.sender, amount);
        baseAmount = amount * DIV;
        BASE.safeTransfer(to, baseAmount);
    }
}
