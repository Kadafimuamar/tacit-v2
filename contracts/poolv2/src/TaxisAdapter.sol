// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ShieldedPoolV2} from "./ShieldedPoolV2.sol";
import {tokenBalance} from "./TokenBalance.sol";

/// What the adapter calls of a TaxisPool (taxis/sol/src/TaxisPool.sol): a lock is reserved for an account and a
/// reference, paid once, shown, and minted in a second step.
interface ITaxisPool {
    function UNIT_SCALE() external view returns (uint256);
    function size() external view returns (uint64);
    function token() external view returns (address);
    /// a payment that was shown and has neither minted nor expired (all zero otherwise); `since` is the relay's
    /// canonicalSince of the payment's block when it was shown
    function pendingOf(bytes32 paymentId)
        external
        view
        returns (
            address to,
            uint48 shownAt,
            uint64 height,
            uint64 since,
            bytes32 outputKey,
            bytes32 blockHash,
            bytes32 ref
        );
    /// what a payment minted: the account, its satoshis and its 32-byte reference; all zero until it has minted
    function paymentOf(bytes32 paymentId) external view returns (address to, uint64 sats, bytes32 ref);
    /// the token units minted on a lock, all of which its redeem burns
    function mintedOn(bytes32 outputKey) external view returns (uint256);
    /// shows a payment to a lock and records it as pending; mints nothing; returns the payment's id
    function deposit(
        bytes32 outputKey,
        bytes calldata newHeaders,
        bytes calldata headers,
        uint256 height,
        bytes calldata rawTx,
        bytes calldata proof,
        uint256 index,
        uint256 vout
    ) external returns (bytes32 paymentId);
    /// mints a pending payment to the account it names, once TaxisPool's wait and depth are met; anyone may call it
    function finalize(bytes32 paymentId) external;
    function redeem(bytes32 outputKey, bytes32 redeemKey) external;
}

/// @title TaxisAdapter
/// @notice txBTC in and out of ShieldedPoolV2 without a public balance in between. No owner, no booking: TaxisPool's
///         pay-first flow is in taxis/DESIGN-open-listing.md, section 6.
///
///         In, in four steps.
///         1. Reserve. At TaxisPool, reserve a listed lock for THIS adapter as the account and
///            `intentRef(inner, memo, refund)` as the 32-byte reference: the hash of the note the txBTC is to
///            become (`inner`), the memo it carries and the address that may take the txBTC back.
///         2. Pay. Only once the reservation is final: exactly `size` satoshis to the lock, with one OP_RETURN naming the
///            same account and reference.
///         3. Show. Anyone shows the payment to TaxisPool, directly or through `show`. This mints nothing and needs none
///            of the intent. The payment's id is TaxisPool's: of the Bitcoin txid and output.
///         4. Settle. Once TaxisPool's wait and depth are met, anyone may have it minted (`TaxisPool.finalize`), and
///            whoever knows the intent that hashes to the reference shields exactly `sats` into a note
///            h3(LEAF; asset, sats, inner) with `settle`, which finalizes first if nobody has. The reference is a hash,
///            so nobody can settle a payment with another note, another memo or another refund address, and a payment is
///            settled or withdrawn once. While a shield fails, the payment stays unsettled until a later `settle`, or
///            `withdraw` (the refund address takes the txBTC publicly).
///
///         A shown payment whose Bitcoin block leaves the relay's chain before it has minted cannot mint from that
///         showing. Anyone takes it off its lock (`TaxisPool.expire`) and, once the same transaction is in a block again,
///         shows it again. It has the same id and the same reference, so the same intent settles or withdraws it; the
///         adapter keeps nothing about a payment before it is settled or withdrawn. A payment that is never shown again
///         (its lock minted from another payment first) mints nothing, to the adapter or the refund
///         address.
///
///         Out: `redeem` submits a pool transaction whose proof names this adapter as recipient and caller, the txBTC
///         asset, exit = the lockful the lock minted (`mintedOn`) and
///         exitData = abi.encode(TAXIS_REDEEM, outputKey, redeemKey). The pool pays the exit here and the adapter burns it
///         at once in TaxisPool.redeem, which records redeemKey on that lock. The exit must equal `mintedOn`, and the
///         adapter's balance afterwards must be what it was before the spend: otherwise the whole transaction reverts, the
///         note stays unspent and txBTC held for other payments is never burned. A lock that has not minted, or was
///         redeemed before, cannot be redeemed.
///
///         Rules for depositors:
///         - Do not pay before `TaxisPool.reservationOf(outputKey)` is this adapter and your reference in a finalized block.
///           A reservation can be front-run; a payment to a lock reserved for anyone else can be lost.
///         - The reservation and the payment must name THIS adapter and `intentRef(...)`. A payment whose reference matches
///           no intent that anyone knows leaves its txBTC here for good (as does txBTC sent here any other way).
///         - Use a fresh `inner` per lock. Only the payer knows the intent (inner, memo, refund) until `settle` or
///           `withdraw` is sent, and both need it: keep it. Whoever sends `settle`, the note is the payer's.
///         - One payment of exactly `size` satoshis per lock. A lock mints once; further coins sent to it are not minted.
///
///         Apart from txBTC that nobody can claim (a payment whose reference matches no known intent, txBTC sent here
///         any other way), the adapter holds txBTC only for payments that have minted and are not yet settled or
///         withdrawn.
contract TaxisAdapter {
    using SafeTransferLib for address;

    /// The kind of a redeem: the first word of the pool transaction's exitData.
    uint8 public constant TAXIS_REDEEM = 2;
    // The pool's MEMO_BYTES, checked against the pool in the constructor.
    uint256 internal constant MEMO_BYTES = 1152;
    /// The pool whose notes are shielded and spent.
    ShieldedPoolV2 public immutable pool;
    /// The TaxisPool that mints txBTC for payments to its locks and burns it on redeem.
    ITaxisPool public immutable taxis;
    /// TaxisPool's token (txBTC).
    address public immutable token;
    /// The pool's asset id of txBTC.
    uint256 public immutable asset;
    /// sats per lock = note units per lock (the pool's txBTC unit is TaxisPool's UNIT_SCALE)
    uint64 public immutable size;
    /// token base units per lock: size * UNIT_SCALE
    uint256 public immutable amount;
    // TaxisPool's UNIT_SCALE: token base units per satoshi (and per pool unit).
    uint256 internal immutable scale;

    /// payments shielded or withdrawn
    mapping(bytes32 paymentId => bool) public done;

    bool transient _busy;

    /// A payment was shielded: `index` is the leaf index of its note.
    event Settled(bytes32 indexed paymentId, uint256 index);
    /// A payment was taken publicly by its refund address.
    event Withdrawn(bytes32 indexed paymentId, address indexed refund);
    /// A lock was redeemed with the spend whose first nullifier is `nf0`.
    event Redeemed(bytes32 indexed outputKey, bytes32 redeemKey, uint256 nf0);

    error BadConfig(); // see the constructor
    error Busy(); // a call of this contract is already running
    error Done(); // the payment was settled or withdrawn already
    error NotRefund(); // `withdraw` by an address other than the intent's refund address
    error NotForThisAdapter(); // the payment or transaction names another account
    error BadIntent(); // the intent does not hash to the reference the payment carries
    error WrongAsset(); // the transaction's asset is not txBTC
    error WrongExit(); // the exit is zero, not a multiple of `size`, or not what the lock minted
    error BadKind(); // the exitData is not 96 bytes, or its kind is not TAXIS_REDEEM
    error ShortArrival(); // the pool did not pay exactly the exit's base units
    error WrongBurn(); // the burn at TaxisPool was not exactly the exit
    error BadCall(); // `show`: not a call of TaxisPool.deposit, or its answer is not a payment id

    /// Blocks reentry into any call of this contract.
    modifier oneAtATime() {
        if (_busy) revert Busy();
        _busy = true;
        _;
        _busy = false;
    }

    /// `asset_` is the pool's txBTC asset: it must be listed (else the pool's UnknownAsset), with TaxisPool's token as
    /// its token and TaxisPool's UNIT_SCALE as its unit. Reverts BadConfig if those differ, if the token or TaxisPool's
    /// size is zero, if the pool's MEMO_BYTES is not 1152, or if TaxisPool does not answer both `paymentOf` and
    /// `pendingOf` (a pool without both records of a payment would not work with this adapter).
    constructor(ShieldedPoolV2 pool_, ITaxisPool taxis_, uint256 asset_) {
        address t = taxis_.token();
        uint64 s = taxis_.size();
        uint256 scale_ = taxis_.UNIT_SCALE();
        // reverts UnknownAsset if the pool has no such asset
        if (
            t == address(0) || pool_.tokenOf(asset_) != t || pool_.unitOf(asset_) != scale_ || s == 0
                || pool_.MEMO_BYTES() != MEMO_BYTES
        ) {
            revert BadConfig();
        }
        // the TaxisPool this is written for keeps both records of a payment, shown and minted: an adapter over a
        // contract that lacks either would not work
        try taxis_.paymentOf(bytes32(0)) returns (address, uint64, bytes32) {}
        catch {
            revert BadConfig();
        }
        try taxis_.pendingOf(bytes32(0)) returns (address, uint48, uint64, uint64, bytes32, bytes32, bytes32) {}
        catch {
            revert BadConfig();
        }
        pool = pool_;
        taxis = taxis_;
        token = t;
        asset = asset_;
        size = s;
        scale = scale_;
        amount = uint256(s) * scale_;
    }

    // ─────────────────────────── in ───────────────────────────

    /// @notice The 32-byte reference a payment carries for this intent: `keccak256(abi.encode(inner, keccak256(memo), refund))`.
    ///         `memo` is empty or the pool's MEMO_BYTES. Put it in the payment's OP_RETURN with this adapter as the account.
    function intentRef(uint256 inner, bytes calldata memo, address refund) public pure returns (bytes32) {
        return keccak256(abi.encode(inner, keccak256(memo), refund));
    }

    /// @notice Shows a payment that names this adapter to TaxisPool (`depositCall` is the complete calldata of
    ///         TaxisPool.deposit, selector and arguments, as for a direct call; only that function can be called) and
    ///         returns its id. Nothing mints and no part of the intent is needed; showing at TaxisPool directly is the same.
    ///         Reverts if TaxisPool does, or if the payment names another account.
    function show(bytes calldata depositCall) external oneAtATime returns (bytes32 paymentId) {
        paymentId = _show(depositCall);
        (address account,,,,,,) = taxis.pendingOf(paymentId);
        if (account != address(this)) revert NotForThisAdapter();
    }

    /// TaxisPool.deposit with the caller's calldata; its refusals bubble. Returns the payment's id.
    function _show(bytes calldata depositCall) internal returns (bytes32) {
        if (depositCall.length < 36 || bytes4(depositCall[:4]) != ITaxisPool.deposit.selector) revert BadCall();
        (bool ok, bytes memory ret) = address(taxis).call(depositCall);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
        if (ret.length != 32) revert BadCall();
        return abi.decode(ret, (bytes32));
    }

    /// @notice Shields a payment's txBTC into the note of its intent, having TaxisPool mint it first if nobody has yet.
    ///         Anyone who knows the intent may call it. Reverts while TaxisPool will not mint the payment (its wait, its
    ///         depth, its daily cap, an interrupted block) or while the shield fails (a refused memo or note).
    function settle(bytes32 paymentId, uint256 inner, address refund, bytes calldata memo)
        external
        oneAtATime
        returns (uint256 leafIndex)
    {
        uint64 sats = _claim(paymentId, intentRef(inner, memo, refund));
        token.safeApproveWithRetry(address(pool), uint256(sats) * scale);
        leafIndex = pool.shield(asset, sats, inner, memo);
        emit Settled(paymentId, leafIndex);
    }

    /// @notice The refund address takes an unsettled payment's txBTC as a public balance instead of a note (minting it
    ///         first if nobody has yet). The intent is given by the hash of its memo, not the memo.
    function withdraw(bytes32 paymentId, uint256 inner, bytes32 memoHash, address refund) external oneAtATime {
        if (msg.sender != refund) revert NotRefund();
        uint64 sats = _claim(paymentId, keccak256(abi.encode(inner, memoHash, refund)));
        token.safeTransfer(refund, uint256(sats) * scale);
        emit Withdrawn(paymentId, refund);
    }

    /// The payment has minted (now, if it had not), names this adapter, carries exactly this reference, and was not
    /// settled or withdrawn: marks it done and returns its satoshis. A revert anywhere after undoes the mint with it.
    function _claim(bytes32 paymentId, bytes32 ref) internal returns (uint64 sats) {
        address to;
        bytes32 named;
        (to, sats, named) = taxis.paymentOf(paymentId);
        if (to == address(0)) {
            taxis.finalize(paymentId);
            (to, sats, named) = taxis.paymentOf(paymentId);
        }
        if (to != address(this)) revert NotForThisAdapter();
        if (named != ref) revert BadIntent();
        if (done[paymentId]) revert Done();
        done[paymentId] = true;
    }

    // ─────────────────────────── out ───────────────────────────

    /// @notice Spends a note for the txBTC a lock minted and burns it in TaxisPool.redeem(outputKey, redeemKey).
    ///         The relayer's fee, if any, is paid by the pool in txBTC and is not part of the exit. Reverts, with the spend,
    ///         unless the exit is exactly what the lock minted and TaxisPool lets the lock be redeemed now.
    function redeem(ShieldedPoolV2.Transaction calldata t) external oneAtATime {
        if (t.recipient != address(this) || t.caller != address(this)) revert NotForThisAdapter();
        if (t.asset != asset) revert WrongAsset();
        if (t.exit == 0 || t.exit % size != 0) revert WrongExit();
        if (t.exitData.length != 96) revert BadKind(); // 3 words: the kind, the outputKey and the redeemKey
        (uint8 kind, bytes32 outputKey, bytes32 redeemKey) = abi.decode(t.exitData, (uint8, bytes32, bytes32));
        if (kind != TAXIS_REDEEM) revert BadKind();
        if (taxis.mintedOn(outputKey) != uint256(t.exit) * scale) revert WrongExit();

        uint256 before = tokenBalance(token, address(this));
        pool.transact(t);
        if (tokenBalance(token, address(this)) - before != uint256(t.exit) * scale) revert ShortArrival();
        // burns what the lock minted from this adapter; reverts (and with it the spend) if the lock
        // was never paid or was redeemed before
        taxis.redeem(outputKey, redeemKey);
        // the burn is exactly the exit: txBTC held for other payments is not part of it, and none of the exit stays
        if (tokenBalance(token, address(this)) != before) revert WrongBurn();
        emit Redeemed(outputKey, redeemKey, t.nf[0]);
    }
}
