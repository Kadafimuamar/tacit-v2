// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {TacitV2Box} from "./TacitV2Boxes.sol";
import {IBlocksChain} from "./LpZap.sol";

/// @notice What the boxes contract asks of an asset's zap (LpZap for a Uniswap V2 pair, PrecisionLpZap for a Precision pool).
interface IBoxZap {
    function CHAIN() external view returns (IBlocksChain);
    function ASSET() external view returns (bytes32);
    function WRAPPER() external view returns (address);
    function LP() external view returns (address);
    function TOKEN() external view returns (address);
    function UNIT() external view returns (uint256);
    function LP_PER_UNIT() external view returns (uint256);
    function PERMIT2() external view returns (address);
    function mintLp(uint256 tokenIn, address to, uint256 minLp) external payable returns (uint256 lp);
}

/// @notice The WETH a V2 pair's zap wraps ETH with (a Precision pool's zap has none: its pool takes ETH itself).
interface IWethZap {
    function WETH() external view returns (address);
}

/// @notice A wrapper over an LP token (ScaledToken, CoarseToken): both take and pay their base the same way.
interface IWrapper {
    function wrap(uint256 baseAmount, address to) external returns (uint256 minted);
}

/// @title TideBoxes
/// @notice Deposit boxes for a TidePool chain, whose assets are LP shares: an address per asset and owner that anything can pay with
///         a plain transfer, of anything that makes the asset. For an LP asset that is ETH and the pool's other token (SPX, TAC), the
///         pool's own LP, or the asset's token itself, in any mix: a V1 DeFi pool payout of private SPX and of tETH, both to the same
///         box, a withdrawal from a farm or an LP position, an exchange withdrawal. The owner's one signature then completes the box
///         into the chain as a deposit, sent by the account it names to be tipped (a relay, paid by the tip, or the owner's own
///         account, tipped nothing): the box's own asset tokens and LP go in first, then the zap turns its ETH and token into LP, and only what the deposit and the tip take leaves the box. What is
///         left over stays in the box, never paid to an address that would show whose it is, for a later completion or a reclaim.
///         An asset with no zap (BOLD) is a plain token box.
///
///         It is TacitV2Boxes in every way a wallet sees: the same box code and salt (`boxOf`, at addresses of its own, CREATE2 from
///         this contract), the same two EIP-712 messages (`Complete`, `Reclaim`) under the same domain name and version, separated
///         from it by the chain id and this contract's address in the domain, and the same `complete` and `reclaim` calls and events.
///         A wallet that completes beta boxes completes these by naming this contract. `tip` is in base units of the asset's token,
///         as there. One rule is stricter: a completion is sent only by its `tipTo` (never zero), so nobody but the account the owner
///         named can take a signed completion and send it inside trades of its own around the zap's mint. What a price pushed
///         against the mint can take is bounded by the deposit the owner signed: the mint must make at least the LP the deposit
///         and tip take, so the room is what the box holds above them, which a wallet keeps small.
///
///         Each signature names the time it is good until and is taken once, names the box's `epoch` (how many completions and
///         reclaims the box has made, so whatever leaves a box ends every signature given for it before), and one deposit completes
///         from an owner's box once, as in TacitV2Boxes. A rate that moved strands nothing: the owner signs a new completion or a
///         reclaim of any token the box holds. No owner and no admin function; the zaps are fixed at deployment.
contract TideBoxes is EIP712 {
    using SafeTransferLib for address;

    bytes32 public constant COMPLETE_TYPEHASH = keccak256(
        "Complete(bytes32 asset,uint256 shares,uint256 amount,bytes32 body,address refund,uint256 tip,address tipTo,uint64 validUntil,uint256 epoch)"
    );
    /// @notice The margin over what a deposit needs that a completion turns into LP, in basis points. It is NOT a sandwich bound: the slice is quoted
    ///         at the price as it stands, so a pushed price widens it, and what a sandwich can take is bounded by the box's value above the signed
    ///         deposit (a wallet signs close to the box's quote, so that room is small).
    uint256 public constant FILL_MARGIN_BPS = 50;
    /// @notice A completion's `validUntil` carries two numbers, both signed: the time it is good until (the low 40 bits) and, for an
    ///         LP asset, the price mark the owner saw (the high 24 bits: a 16-bit mantissa, then an 8-bit shift). The completion
    ///         goes through only while `priceMark` is within MARK_BAND_BPS of it.
    uint256 public constant MARK_BAND_BPS = 50;
    uint256 internal constant MARK_PROBE = 0.001 ether;
    bytes32 public constant RECLAIM_TYPEHASH = keccak256("Reclaim(bytes32 asset,address token,address to,uint64 validUntil,uint256 epoch)");
    /// @notice The hash of the code every box is created with (TacitV2Box's, as TacitV2Boxes): its CREATE2 address depends on it.
    bytes32 public constant BOX_CODE_HASH = keccak256(type(TacitV2Box).creationCode);
    uint256 internal constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    IBlocksChain public immutable CHAIN;
    uint256 internal immutable UNIT;

    /// @notice The zap of each LP asset (none for a plain token asset), fixed at deployment.
    mapping(bytes32 asset => IBoxZap) public zapOf;
    /// @notice Where nothing paid could be passed on: this contract, the chain, its four tokens, each zap and each LP token.
    mapping(address => bool) public deadEnd;
    /// @notice The signatures taken, by owner and digest: each is taken once. It also marks the deposits completed, by owner and
    ///         `depositId`: each is completed once.
    mapping(address owner => mapping(bytes32 digest => bool)) public used;
    /// @notice How many completions and reclaims the box of `asset` owned by `owner` has made. Every message the owner signs names it.
    mapping(address owner => mapping(bytes32 asset => uint256)) public epoch;

    bool private transient locked;
    /// @dev The one sender `receive` takes ETH from now: a box releasing it here, or a zap paying back what it did not use.
    address private transient payer;

    event BoxCompleted(address indexed box, bytes32 indexed digest, address tipTo, uint256 tip);
    event BoxReclaimed(address indexed box, bytes32 indexed digest, address indexed token, address to, uint256 amount);
    event Revoked(address indexed owner, bytes32 indexed digest);

    error BadTarget();
    error NoOwner();
    error Expired();
    error Used();
    error BadSignature();
    error WrongSigner();
    error DeadEnd();
    error NotPayer();
    error Reentered();
    error ShortLp(uint256 got, uint256 needed);
    error Empty();
    error NotSender();
    error PriceMoved(uint256 current, uint256 signed);

    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    /// @param chain The TidePool chain every completion deposits into.
    /// @param zaps One zap per LP asset of the chain, each made for it.
    constructor(IBlocksChain chain, IBoxZap[] memory zaps) {
        if (address(chain).code.length == 0) revert BadTarget();
        CHAIN = chain;
        UNIT = chain.UNIT();
        deadEnd[address(this)] = true;
        deadEnd[address(chain)] = true;
        for (uint256 a = 1; a <= 4; ++a) {
            address t = chain.tokenOf(bytes32(a));
            if (t == address(0) || t.code.length == 0) revert BadTarget(); // every asset an ERC-20: a box holds tokens, not ETH, of it
            deadEnd[t] = true;
        }
        for (uint256 i; i < zaps.length; ++i) {
            IBoxZap z = zaps[i];
            bytes32 asset = z.ASSET();
            if (address(z.CHAIN()) != address(chain) || z.WRAPPER() != chain.tokenOf(asset) || z.UNIT() != UNIT) revert BadTarget();
            if (address(zapOf[asset]) != address(0)) revert BadTarget();
            zapOf[asset] = z;
            deadEnd[address(z)] = true;
            deadEnd[z.LP()] = true;
            deadEnd[z.TOKEN()] = true;
            deadEnd[z.PERMIT2()] = true;
            try IWethZap(address(z)).WETH() returns (address weth) {
                deadEnd[weth] = true;
            } catch {}
        }
    }

    receive() external payable {
        if (msg.sender != payer) revert NotPayer();
    }

    function boxOf(bytes32 asset, address owner) external view returns (address) {
        if (owner == address(0)) revert NoOwner();
        return _boxAt(_salt(asset, owner));
    }

    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparator();
    }

    function completeDigest(
        address owner,
        bytes32 asset,
        uint256 shares,
        uint256 amount,
        bytes32 body,
        address refund,
        uint256 tip,
        address tipTo,
        uint64 validUntil
    ) public view returns (bytes32) {
        return _hashTypedData(
            keccak256(abi.encode(COMPLETE_TYPEHASH, asset, shares, amount, body, refund, tip, tipTo, validUntil, epoch[owner][asset]))
        );
    }

    function reclaimDigest(address owner, bytes32 asset, address token, address to, uint64 validUntil) public view returns (bytes32) {
        return _hashTypedData(keccak256(abi.encode(RECLAIM_TYPEHASH, asset, token, to, validUntil, epoch[owner][asset])));
    }

    /// @notice The key in `used` of a deposit of `asset` for the spend `body` names, which a completion marks for its owner (as
    ///         TacitV2Boxes, under its own tag): every signature for that spend shares it, whatever refund, amount, tip or time it names.
    function depositId(bytes32 asset, bytes32 body) public pure returns (bytes32) {
        return keccak256(abi.encode("TacitV2Boxes.deposit", asset, body));
    }

    /// @notice Sent by `tipTo`, with the owner's signature of the completion: makes the deposit `deposit(asset, shares, amount,
    ///         body, refund)` from the box of `asset` owned by `owner`, and pays `tip` base units of the asset's token to `tipTo`. For an LP asset the box's asset tokens go first, then its LP, then the LP its ETH and token make, only if
    ///         needed; everything not taken goes back into the box. Reverts unless that covers the deposit and the tip and the chain
    ///         takes the deposit. `refund` gets the deposit back if no block takes it in: the box itself is a good one.
    function complete(
        bytes32 asset,
        address owner,
        uint256 shares,
        uint256 amount,
        bytes32 body,
        address refund,
        uint256 tip,
        address tipTo,
        uint64 validUntil,
        bytes calldata signature
    ) external nonReentrant {
        // only the account the owner named sends it: no one else can carry a signed completion, nor wrap it in trades of its own
        if (msg.sender != tipTo || tipTo == address(0)) revert NotSender();
        if (refund == address(0) || deadEnd[refund] || deadEnd[tipTo]) revert DeadEnd();
        bytes32 digest = completeDigest(owner, asset, shares, amount, body, refund, tip, tipTo, validUntil);
        if (block.timestamp > uint40(validUntil)) revert Expired();
        _checkMark(asset, validUntil >> 40);
        _take(owner, digest, validUntil, signature);
        ++epoch[owner][asset];
        _takeDeposit(owner, depositId(asset, body));
        bytes32 salt = _salt(asset, owner);
        address box = _boxAt(salt);
        _create(salt, box);
        address token = CHAIN.tokenOf(asset);
        uint256 need = amount * UNIT + tip;
        IBoxZap z = zapOf[asset];
        if (address(z) == address(0)) TacitV2Box(payable(box)).release(token, address(this), need);
        else _fill(z, box, token, need);
        token.safeApprove(address(CHAIN), amount * UNIT);
        CHAIN.deposit(asset, shares, amount, body, refund);
        if (_allowance(token, address(CHAIN)) != 0) token.safeApprove(address(CHAIN), 0);
        if (tip != 0) token.safeTransfer(tipTo, tip);
        if (address(z) != address(0)) _sweep(z, box, token);
        emit BoxCompleted(box, digest, tipTo, tip);
    }

    /// @notice The LP the asset's zap quotes now for a small fixed amount of ETH: what a completion's price mark is taken from.
    ///         Zero for an asset with no zap.
    function priceMark(bytes32 asset) public view returns (uint256) {
        IBoxZap z = zapOf[asset];
        return address(z) == address(0) ? 0 : _quote(z, true, MARK_PROBE);
    }

    function _checkMark(bytes32 asset, uint256 mark) internal view {
        if (address(zapOf[asset]) == address(0)) return;
        uint256 signed = (mark >> 8) << (mark & 0xff);
        uint256 current = priceMark(asset);
        uint256 gap = current > signed ? current - signed : signed - current;
        if (signed == 0 || gap > signed * MARK_BAND_BPS / 10_000) revert PriceMoved(current, signed);
    }

    /// @notice Anyone may send it, with the owner's signature of the reclaim: the whole balance of `token` (zero: ETH) of the box of
    ///         `asset` owned by `owner` goes to `to`. Works for any token and at any time. Reverts when there is nothing of `token`
    ///         to send, which takes no signature.
    function reclaim(bytes32 asset, address owner, address token, address to, uint64 validUntil, bytes calldata signature)
        external
        nonReentrant
    {
        if (to == address(0) || deadEnd[to]) revert DeadEnd();
        bytes32 digest = reclaimDigest(owner, asset, token, to, validUntil);
        _take(owner, digest, validUntil, signature);
        ++epoch[owner][asset];
        bytes32 salt = _salt(asset, owner);
        address box = _boxAt(salt);
        _create(salt, box);
        uint256 amount = token == address(0) ? box.balance : SafeTransferLib.balanceOf(token, box);
        if (amount == 0) revert Empty();
        TacitV2Box(payable(box)).release(token, to, amount);
        emit BoxReclaimed(box, digest, token, to, amount);
    }

    /// @notice The caller, a box's owner, withdraws a signature it gave: the message `digest` (`completeDigest`, `reclaimDigest`)
    ///         is marked taken, so no one can send it. A signature not yet sent is otherwise good until its `validUntil`.
    function revoke(bytes32 digest) external {
        used[msg.sender][digest] = true;
        emit Revoked(msg.sender, digest);
    }

    /// @dev Brings `need` base units of the asset's token `wrapper` here from what `box` holds: its asset tokens, then its LP, then
    ///      the LP its ETH and the pool's other token make, each only as far as the deposit needs it.
    function _fill(IBoxZap z, address box, address wrapper, uint256 need) internal {
        uint256 have = SafeTransferLib.balanceOf(wrapper, box);
        if (have >= need) {
            TacitV2Box(payable(box)).release(wrapper, address(this), need);
            return;
        }
        if (have != 0) TacitV2Box(payable(box)).release(wrapper, address(this), have);
        address lpToken = z.LP();
        // the LP that the rest of the deposit takes, rounded up (a ScaledToken mints whole multiples of its scale)
        uint256 lpNeed = _ceilDiv((need - have) * z.LP_PER_UNIT(), UNIT);
        uint256 lp;
        if (lpToken != wrapper) {
            lp = SafeTransferLib.balanceOf(lpToken, box);
            if (lp > lpNeed) lp = lpNeed;
            if (lp != 0) TacitV2Box(payable(box)).release(lpToken, address(this), lp);
        }
        if (lp < lpNeed) lp += _mintFromBox(z, box, lpNeed - lp);
        if (lp < lpNeed) revert ShortLp(lp, lpNeed);
        if (lpToken != wrapper) {
            lpToken.safeApprove(wrapper, lpNeed);
            IWrapper(wrapper).wrap(lpNeed, address(this));
            if (_allowance(lpToken, wrapper) != 0) lpToken.safeApprove(wrapper, 0);
        }
    }

    /// @dev How much of the box's ETH and pool token to turn into LP: the slice that makes `rem` LP plus FILL_MARGIN_BPS, never the whole
    ///      box. What a sandwich can take is a share of what the zap trades, so the rest stays in the box, the owner's to reclaim. If that
    ///      slice falls short, `mintLp` reverts on a short mint (its `minLp` is `rem`), so the whole completion reverts and the box is untouched; the second
    ///      mint below is kept as written for that reason but is not reached.
    function _mintFromBox(IBoxZap z, address box, uint256 rem) internal returns (uint256 got) {
        address other = z.TOKEN();
        uint256 e = box.balance;
        uint256 t = SafeTransferLib.balanceOf(other, box);
        if (e == 0 && t == 0) return 0;
        uint256 qe = e == 0 ? 0 : _quote(z, true, e);
        uint256 qt = t == 0 ? 0 : _quote(z, false, t);
        uint256 target = rem + rem * FILL_MARGIN_BPS / 10_000 + 1;
        if (qe + qt > target) {
            e = e * target / (qe + qt);
            t = t * target / (qe + qt);
        }
        got = _mintWith(z, box, e, t, rem);
        if (got < rem) {
            uint256 e2 = box.balance;
            uint256 t2 = SafeTransferLib.balanceOf(other, box);
            if (e2 != 0 || t2 != 0) got += _mintWith(z, box, e2, t2, rem - got);
        }
    }

    function _mintWith(IBoxZap z, address box, uint256 e, uint256 t, uint256 minLp) internal returns (uint256 lp) {
        address other = z.TOKEN();
        if (e == 0 && t == 0) return 0;
        if (e != 0) {
            payer = box;
            TacitV2Box(payable(box)).release(address(0), address(this), e);
        }
        if (t != 0) {
            TacitV2Box(payable(box)).release(other, address(this), t);
            other.safeApprove(address(z), t);
        }
        payer = address(z);
        lp = z.mintLp{value: e}(t, address(this), minLp);
        payer = address(0);
        if (t != 0 && _allowance(other, address(z)) != 0) other.safeApprove(address(z), 0);
    }

    /// @dev The LP the zap would mint for `amount` of ETH (`eth`) or of the pool's token: a V2 zap quotes by token (`quoteIn(address,uint256)`,
    ///      WETH for ETH), the Precision zap by a flag (`quoteIn(bool,uint256)`).
    function _quote(IBoxZap z, bool eth, uint256 amount) internal view returns (uint256 q) {
        address in_ = eth ? _weth(z) : z.TOKEN();
        if (in_ != address(0) || !eth) {
            (bool ok, bytes memory r) = address(z).staticcall(abi.encodeWithSignature("quoteIn(address,uint256)", in_, amount));
            if (ok && r.length >= 32) return abi.decode(r, (uint256));
        }
        (bool ok2, bytes memory r2) = address(z).staticcall(abi.encodeWithSignature("quoteIn(bool,uint256)", eth, amount));
        if (!ok2 || r2.length < 32) revert BadTarget();
        return abi.decode(r2, (uint256));
    }

    function _weth(IBoxZap z) internal view returns (address w) {
        try IWethZap(address(z)).WETH() returns (address x) {
            w = x;
        } catch {}
    }

    /// @dev Puts back into `box` everything a completion brought here and did not use: the boxes contract holds nothing between calls.
    function _sweep(IBoxZap z, address box, address wrapper) internal {
        address lpToken = z.LP();
        address other = z.TOKEN();
        uint256 b = SafeTransferLib.balanceOf(wrapper, address(this));
        if (b != 0) wrapper.safeTransfer(box, b);
        if (lpToken != wrapper) {
            b = SafeTransferLib.balanceOf(lpToken, address(this));
            if (b != 0) lpToken.safeTransfer(box, b);
        }
        b = SafeTransferLib.balanceOf(other, address(this));
        if (b != 0) other.safeTransfer(box, b);
        if (address(this).balance != 0) box.forceSafeTransferETH(address(this).balance);
    }

    function _take(address owner, bytes32 digest, uint64 validUntil, bytes calldata signature) internal {
        if (block.timestamp > validUntil) revert Expired();
        if (used[owner][digest]) revert Used();
        if (signature.length != 65) revert BadSignature();
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (uint256(s) > HALF_N || (v != 27 && v != 28)) revert BadSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0) || signer != owner) revert WrongSigner();
        used[owner][digest] = true;
    }

    /// @dev Marks the deposit `id` completed from `owner`'s box, which it may be once.
    function _takeDeposit(address owner, bytes32 id) internal {
        if (used[owner][id]) revert Used();
        used[owner][id] = true;
    }

    function _allowance(address token, address spender) internal view returns (uint256 a) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("allowance(address,address)", address(this), spender));
        if (ok && ret.length >= 32) a = abi.decode(ret, (uint256));
    }

    function _ceilDiv(uint256 a, uint256 b) internal pure returns (uint256) {
        return a == 0 ? 0 : (a - 1) / b + 1;
    }

    function _salt(bytes32 asset, address owner) internal pure returns (bytes32) {
        return keccak256(abi.encode(asset, owner));
    }

    function _boxAt(bytes32 salt) internal view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, BOX_CODE_HASH)))));
    }

    function _create(bytes32 salt, address box) internal {
        if (box.code.length == 0) new TacitV2Box{salt: salt}();
    }

    /// @dev The domain TacitV2Boxes signs under, so a wallet's box code signs for either; the chain id and this contract's address
    ///      in the domain keep a signature for one from being taken by the other.
    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "TacitV2Boxes";
        version = "1";
    }
}
