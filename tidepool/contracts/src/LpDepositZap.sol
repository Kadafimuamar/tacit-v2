// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {IBlocksChain, ISignatureTransfer, IERC2612Permit} from "./LpZap.sol";

/// @title LpDepositZap
/// @notice Deposits liquidity-provider tokens the holder already has into a TidePool asset, in one transaction. The asset's token is that LP token itself, or a ScaledToken or CoarseToken over it (the
///         chain counts value in units of 1e10 base units, and the wrapper moves an LP's own base unit to the unit the slot's fee
///         settings fit); the zap wraps for the holder and hands the wrapper's token to the chain, so the holder never touches it.
///
///         There is no swap, no liquidity added and no price in this contract, so no slippage and nothing to sandwich: a deposit
///         of `amount` units costs exactly `amount * LP_PER_UNIT` of the LP token, and that is all the zap ever takes. The wallet
///         prepares the deposit as for any asset (`deposit(asset, shares, amount, body, refund)`'s arguments; the body names the
///         spend that takes it in, so `amount` is fixed beforehand) and rounds the holder's LP down to whole units: what is below
///         one unit stays with the holder. As in `LpZap`, what a deposit pays above its shares' cost goes back to `refund` when a
///         block takes it in, as the asset's token.
///
///         Three ways to pay, all for the caller's own LP: `depositLp` (the zap's allowance), `depositLpPermit` (the LP token's own
///         EIP-2612 permit, which a V2 pair has; a permit that was already used or front-run only costs the allowance being
///         there) and `depositLpPermit2` (a Permit2 signature, for a token that gives Permit2 its allowance already). A signature
///         names this zap as the spender and the caller as the owner, and the pull takes from the caller only: a stranger who
///         sends the permit first only sets the allowance the holder's own call then uses, and Permit2 accepts nothing but the
///         holder's own call. The signature fixes the token, the amount and the spender, not the deposit's body or refund: those
///         are the holder's own call's. Sign it for exactly the cost (`amount * LP_PER_UNIT`); any other value is not taken, and
///         without an allowance the call reverts with the signature's nonce unspent.
///
///         The zap takes tokens only from its caller, keeps nothing of a holder's between calls (what is sent to it by mistake stays
///         there: it has no rescue) and allows the wrapper and the chain exactly what each takes, clearing it after. No owner and
///         no admin function. A token that taxes its transfers makes the amount that arrives short of the deposit's cost and the
///         call revert, and a wrapper that does not mint exactly what the chain then pulls reverts the call too (`BadWrap`).
contract LpDepositZap {
    using SafeTransferLib for address;

    /// @notice A deposit as the wallet prepares it, as in `LpZap`: `amount` in the chain's value units.
    struct Deposit {
        bytes32 asset;
        uint256 shares;
        uint256 amount;
        bytes32 body;
        address refund;
    }

    /// @notice The chain deposits go to.
    IBlocksChain public immutable CHAIN;
    /// @notice The chain's asset this zap deposits.
    bytes32 public immutable ASSET;
    /// @notice The asset's token on the chain: the LP token itself, or a wrapper over it.
    address public immutable WRAPPER;
    /// @notice The LP token the holder pays with (`WRAPPER` itself when the chain's asset is the LP token).
    address public immutable LP;
    /// @notice Permit2, for signature transfers of the LP token.
    ISignatureTransfer public immutable PERMIT2;
    /// @notice The chain's value unit in base units of the asset's token, and the LP base units one value unit costs.
    uint256 public immutable UNIT;
    uint256 public immutable LP_PER_UNIT;
    /// @dev The LP pair's two tokens (zero when the LP token is not a pair): a refund paid to either is lost.
    address private immutable PAIR_TOKEN0;
    address private immutable PAIR_TOKEN1;

    bool private transient locked;

    error BadTarget();
    error BadAsset(bytes32 asset);
    error BadRefund();
    error BadAmount();
    error Reentered();
    error ShortArrival();
    error BadWrap();

    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    /// @param chain The chain deposits go to.
    /// @param asset The chain's asset: its token is the LP token, or a ScaledToken / CoarseToken over it.
    /// @param permit2 Permit2's address (the same on every chain).
    constructor(IBlocksChain chain, bytes32 asset, address permit2) {
        if (address(chain).code.length == 0 || permit2.code.length == 0) revert BadTarget();
        address wrapper = chain.tokenOf(asset);
        if (wrapper == address(0) || wrapper.code.length == 0 || wrapper == address(chain)) revert BadTarget();
        uint256 unit = chain.UNIT();
        address lp = wrapper;
        uint256 perUnit = unit;
        // a wrapper names its base and exactly one of its scale: `MULT` (ScaledToken: the wrapper's unit is finer than the base's) or
        // `DIV` (CoarseToken: coarser); a token with neither is the LP itself. One that answers with half of that, a base with no code,
        // or a base that is the wrapper itself or the chain, is refused.
        (bool hasBase, uint256 base) = _word(wrapper, "BASE()");
        if (hasBase) {
            if (base >> 160 != 0 || base == 0 || address(uint160(base)).code.length == 0) revert BadTarget();
            if (address(uint160(base)) == wrapper || address(uint160(base)) == address(chain)) revert BadTarget();
            lp = address(uint160(base));
            (bool hasMult, uint256 mult) = _word(wrapper, "MULT()");
            (bool hasDiv, uint256 div) = _word(wrapper, "DIV()");
            if (hasMult == hasDiv) revert BadTarget();
            if (hasMult) {
                if (mult == 0 || unit % mult != 0) revert BadTarget();
                perUnit = unit / mult;
            } else {
                if (div == 0) revert BadTarget();
                perUnit = unit * div;
            }
        }
        if (perUnit == 0) revert BadTarget();
        (bool has0, uint256 t0) = _word(lp, "token0()");
        (bool has1, uint256 t1) = _word(lp, "token1()");
        PAIR_TOKEN0 = has0 && t0 >> 160 == 0 ? address(uint160(t0)) : address(0);
        PAIR_TOKEN1 = has1 && t1 >> 160 == 0 ? address(uint160(t1)) : address(0);
        CHAIN = chain;
        ASSET = asset;
        WRAPPER = wrapper;
        LP = lp;
        PERMIT2 = ISignatureTransfer(permit2);
        UNIT = unit;
        LP_PER_UNIT = perUnit;
    }

    /// @notice Deposits `d`, paying `d.amount * LP_PER_UNIT` of the LP token from the caller (its allowance here must cover it).
    function depositLp(Deposit calldata d) external nonReentrant {
        _check(d);
        uint256 need = d.amount * LP_PER_UNIT;
        _take(need);
        _deposit(d, need);
    }

    /// @notice As `depositLp`, with the LP token's own permit for the caller's signature first. A permit that fails (already used, or
    ///         front-run by someone who sent the same signature) does not stop the call: the allowance it would give is checked by
    ///         the pull.
    function depositLpPermit(Deposit calldata d, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external nonReentrant {
        _check(d);
        uint256 need = d.amount * LP_PER_UNIT;
        try IERC2612Permit(LP).permit(msg.sender, address(this), need, deadline, v, r, s) {} catch {}
        _take(need);
        _deposit(d, need);
    }

    /// @notice As `depositLp`, taking the LP from the caller by a Permit2 `PermitTransferFrom` it signed with this zap as spender, for
    ///         exactly what the deposit costs.
    function depositLpPermit2(Deposit calldata d, uint256 nonce, uint256 deadline, bytes calldata signature) external nonReentrant {
        _check(d);
        uint256 need = d.amount * LP_PER_UNIT;
        uint256 before = SafeTransferLib.balanceOf(LP, address(this));
        PERMIT2.permitTransferFrom(
            ISignatureTransfer.PermitTransferFrom(ISignatureTransfer.TokenPermissions(LP, need), nonce, deadline),
            ISignatureTransfer.SignatureTransferDetails(address(this), need),
            msg.sender,
            signature
        );
        if (SafeTransferLib.balanceOf(LP, address(this)) - before != need) revert ShortArrival();
        _deposit(d, need);
    }

    function _check(Deposit calldata d) internal view {
        if (d.asset != ASSET) revert BadAsset(d.asset);
        if (d.amount == 0) revert BadAmount();
        if (_deadEnd(d.refund)) revert BadRefund();
    }

    /// @dev Where a refund would be lost: nowhere, this zap, the chain, Permit2, the LP token, the wrapper and the pair's two tokens
    ///      (WETH among them for the V2 pairs): none can pass a token on. The refund is the holder's own argument and these are the
    ///      addresses the zap can know are dead ends; any other contract that cannot pass a token on is the holder's to avoid.
    function _deadEnd(address to) internal view returns (bool) {
        return to == address(0) || to == address(this) || to == address(CHAIN) || to == address(PERMIT2) || to == LP || to == WRAPPER
            || to == PAIR_TOKEN0 || to == PAIR_TOKEN1;
    }

    /// @dev Pulls `need` of the LP token from the caller; all of it must arrive.
    function _take(uint256 need) internal {
        uint256 before = SafeTransferLib.balanceOf(LP, address(this));
        LP.safeTransferFrom(msg.sender, address(this), need);
        if (SafeTransferLib.balanceOf(LP, address(this)) - before != need) revert ShortArrival();
    }

    /// @dev Wraps the `need` held here (when the asset's token is a wrapper) and makes the deposit, then leaves nothing allowed.
    function _deposit(Deposit calldata d, uint256 need) internal {
        if (WRAPPER != LP) {
            SafeTransferLib.safeApprove(LP, WRAPPER, need);
            // what the chain pulls next is `amount * UNIT`: a wrapper that mints any other amount is not the one the constructor read
            if (IWrapper(WRAPPER).wrap(need, address(this)) != d.amount * UNIT) revert BadWrap();
        }
        SafeTransferLib.safeApprove(WRAPPER, address(CHAIN), d.amount * UNIT);
        CHAIN.deposit(d.asset, d.shares, d.amount, d.body, d.refund);
        // a token that leaves an allowance standing after its pull is cleared, so nothing is left allowed
        if (WRAPPER != LP && _allowance(LP, WRAPPER) != 0) SafeTransferLib.safeApprove(LP, WRAPPER, 0);
        if (_allowance(WRAPPER, address(CHAIN)) != 0) SafeTransferLib.safeApprove(WRAPPER, address(CHAIN), 0);
    }

    function _allowance(address token, address spender) internal view returns (uint256 a) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("allowance(address,address)", address(this), spender));
        if (ok && ret.length >= 32) a = abi.decode(ret, (uint256));
    }

    /// @dev A one-word answer to `sig` (a no-argument view), if the contract gives one.
    function _word(address target, string memory sig) private view returns (bool ok, uint256 word) {
        (bool success, bytes memory ret) = target.staticcall(abi.encodeWithSignature(sig));
        if (success && ret.length == 32) return (true, abi.decode(ret, (uint256)));
    }
}

/// @notice The wrappers' wrap (ScaledToken and CoarseToken have the same one): takes `baseAmount` of the base from the caller.
interface IWrapper {
    function wrap(uint256 baseAmount, address to) external returns (uint256 minted);
}
