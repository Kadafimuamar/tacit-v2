// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ShieldedPoolV2} from "./ShieldedPoolV2.sol";
import {tokenBalance} from "./TokenBalance.sol";

/// @title SwapEscrow
/// @notice Periphery for ShieldedPoolV2: the Ethereum leg of an ETH or ERC-20 <-> sats swap, locked to an adaptor point
///         T = t·G (secp256k1), as in the adaptor swaps of dapp/adaptor-swap.js and dapp/adaptor-btc-lock.js, or, per
///         swap, to a SHA-256 hash lock H = sha256(p) for a 32-byte preimage p (the classic hash-locked swap). Exactly
///         one of the two is set. The hash lock depends on no elliptic curve on this side (so it does not rest on
///         ecrecover), but the same H is visible on both chains, which links the two legs; an adaptor swap does not
///         leak that. The wallet picks per swap.
///
///         Lock: a pool transaction names this escrow as recipient and caller and carries
///           exitData = abi.encode(uint8(ESCROW_LOCK), Terms)
///         with Terms.asset/units equal to the transaction's asset and exit. The pool pays the exit here; the lock's id is
///         keccak256(abi.encode(nf0, terms)) (a nullifier is never spent twice, so ids never repeat). Only the id's state
///         is stored; claim, claimHash, refund, settle and withdraw take the terms again (the escrow's Locked event and
///         the pool's Exited event carry them).
///
///         Claim (anyone, up to and including `deadline`): reveal t with t·G = T (`claim`), or p with sha256(p) = H
///         (`claimHash`). The escrow emits it, which is what opens the Bitcoin leg (the key d_claimer + t of
///         adaptor-btc-lock.js, or the hash-lock script's preimage branch), and shields the funds to claimInner.
///         Refund (anyone, after `deadline`, if never claimed): shields the funds to refundInner.
///         Both pay only the destinations the terms bind. A caller who gets in first with the same secret cannot
///         redirect the funds, but can leave them owed (below) by passing another memo or too little gas.
///
///         A valid claim never reverts after it checks its secret (short of running out of gas): once t is public, a
///         reverted claim would let the locker take both legs. So a shield that fails (a wrong memo, too little gas)
///         leaves the funds owed to that side: `settle` (anyone) shields them later, or that side's fallback address
///         takes them with `withdraw`.
///
///         Gas: because a failed shield is caught, `claim`, `claimHash` and `refund` succeed at gas limits too low for
///         the shield, and `eth_estimateGas` can return such a limit. Wallets and relayers set the gas limit explicitly
///         (1,500,000 for ETH; more for a token with costly transfers) and, on `Owed`, call `settle`.
///
///         An adaptor lock names T by its full point: the x coordinate (256 bits) and the parity of y. A claim proves
///         t·G = T exactly (see `_isTG`), not only that t·G has the same 160-bit address as T, so the secret that opens
///         this leg is the one secret that opens the Bitcoin leg locked to the same T; an address alone would let two
///         different secrets open this leg.
///
///         Protocol (the escrow cannot check it), in either order; the leg locked first always has the longer timelock.
///         BTC -> ETH: the party who knows t locks the Bitcoin leg first; the other side checks it and then locks this leg
///         with a `deadline` well before that timelock ends, so that after a claim there is time to spend the Bitcoin
///         output. Never reveal t after `deadline`.
///         ETH -> BTC: the party who knows t locks this leg first, with the longer `deadline`; the other side locks the
///         Bitcoin leg with a refund mined well before it, so that a Bitcoin claim, which publishes t, leaves time to claim
///         here. The wallet's inequalities for both orders: dapp/pool-v2/exits.js.
///         Each side checks the terms that pay it (inner, memo hash and fallback address) before it commits the other
///         leg: the escrow does not, and a memo hash that no memo of length 0 or MEMO_BYTES matches leaves that side's
///         funds to its fallback address alone.
///
///         No owner, no admin and no token list: a lock may be in ETH or in any asset the pool lists. Locks are independent
///         of each other. A lock's id commits to its asset and amount, and every balance read, approval and transfer made
///         for it is of that asset's token alone, so what one token does (revert, lie, charge a fee, rebase, block an
///         address, burn gas) reaches only the locks in that token. A token whose issuer can block or pause transfers, or
///         that is written to refuse them, can leave its own locks owed with `withdraw` failing too: a counterparty decides
///         for themselves which token they accept a lock in, before they commit the other leg.
contract SwapEscrow {
    using SafeTransferLib for address;

    /// The kind of an escrow lock: the first word of the pool transaction's exitData.
    uint8 public constant ESCROW_LOCK = 4;
    // The order of the secp256k1 group.
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    // The pool's MEMO_BYTES, checked against the pool in the constructor.
    uint256 internal constant MEMO_BYTES = 1152;

    struct Terms {
        uint256 asset; // the pool's asset id of the locked funds (ETH is listed under v1's tETH id)
        uint64 units; // units of `asset` the lock holds: the transaction's exit
        uint256 adaptorX; // x coordinate of T = t·G (0 < x < N); zero for a hash lock
        uint8 adaptorOdd; // 1 if the y coordinate of T is odd, else 0 (always 0 for a hash lock)
        bytes32 hashlock; // sha256 of the 32-byte preimage; zero for an adaptor lock. Exactly one of adaptor, hashlock is set
        uint64 deadline; // unix seconds: claim up to it, refund after it
        uint256 claimInner; // the inner of the note the claim side's funds are shielded to (below the pool's R)
        bytes32 claimMemoHash; // keccak256 of the claim note's memo (of empty bytes for none)
        address claimFallback; // nonzero; takes the funds publicly (`withdraw`) if the claim note cannot be made
        uint256 refundInner; // the same for the refund side
        bytes32 refundMemoHash;
        address refundFallback; // nonzero
    }

    /// A lock moves only forward: None, Locked, then ClaimOwed or RefundOwed, then Done (a claim or refund whose shield
    /// works ends in Done within the same call).
    enum State {
        None,
        Locked,
        ClaimOwed, // claimed, not yet shielded
        RefundOwed, // refunded, not yet shielded
        Done
    }

    /// The pool the locked funds come from and are shielded back into.
    ShieldedPoolV2 public immutable pool;
    /// The state of a lock id; None for an id that was never locked.
    mapping(bytes32 lockId => State) public stateOf;

    bool transient _busy;

    /// `nf0` is the first nullifier of the pool transaction that made the lock; with `terms` it gives `lockId`.
    event Locked(bytes32 indexed lockId, uint256 nf0, Terms terms);
    /// The adaptor secret `t` of a claim.
    event Claimed(bytes32 indexed lockId, uint256 t);
    /// The preimage of a hash-lock claim.
    event ClaimedHash(bytes32 indexed lockId, bytes32 preimage);
    /// The lock, unclaimed at its deadline, was refunded.
    event Refunded(bytes32 indexed lockId);
    /// The claim side (`claim` true) or the refund side was paid: a note at leaf `index` of the pool's tree.
    event Paid(bytes32 indexed lockId, bool claim, uint256 index);
    /// The shield did not happen: the funds are owed to the claim side (`claim` true) or the refund side.
    event Owed(bytes32 indexed lockId, bool claim);
    /// The owed side's fallback address took the funds publicly.
    event Withdrawn(bytes32 indexed lockId, address to);

    error BadConfig(); // the pool's MEMO_BYTES is not 1152
    error Busy(); // a call of this contract is already running, or the pool sent ETH outside one
    error OnlyPool(); // ETH sent here by anyone but the pool
    error NotForThisEscrow(); // `lock`: recipient or caller is not this contract; `shieldFor`: the caller is not
    error BadKind(); // the exitData is not 416 bytes, or its kind is not ESCROW_LOCK
    /// `lock`: the terms are not consistent (see `lock`).
    error BadTerms();
    error ShortArrival(); // `lock`: the amount that arrived is not units * unit
    /// A claim or refund of a lock that is not open.
    error NotLocked();
    error TooLate(); // a claim after the deadline
    error TooSoon(); // a refund at or before the deadline
    /// A claim whose secret does not open the lock.
    error WrongSecret();
    error WrongLockType(); // a claim of the other kind than the lock
    /// `settle` or `withdraw` of a lock with no funds owed.
    error NotOwed();
    error BadMemo(); // keccak256(memo) is not the side's memo hash
    error NotFallback(); // `withdraw` by an address other than the owed side's fallback
    /// Blocks reentry into any call of this contract; `receive` accepts the pool's payout only while it is set.
    modifier oneAtATime() {
        if (_busy) revert Busy();
        _busy = true;
        _;
        _busy = false;
    }

    /// `pool_` must have the MEMO_BYTES this contract assumes.
    constructor(ShieldedPoolV2 pool_) {
        if (pool_.MEMO_BYTES() != MEMO_BYTES) revert BadConfig();
        pool = pool_;
    }

    /// Accepts ETH only from the pool and only while a call of this contract is running: the pool pays the escrow
    /// during `lock`.
    receive() external payable {
        if (msg.sender != address(pool)) revert OnlyPool();
        if (!_busy) revert Busy();
    }

    /// The id of a lock: keccak256(abi.encode(nf0, terms)), `nf0` being the first nullifier of the pool transaction
    /// that made it.
    function lockIdOf(uint256 nf0, Terms calldata terms) public pure returns (bytes32) {
        return keccak256(abi.encode(nf0, terms));
    }

    /// @notice Spends a note into a new lock; returns its id. The pool transaction `t` must name this contract as
    ///         recipient and caller (NotForThisEscrow) and carry exitData = abi.encode(ESCROW_LOCK, Terms) (BadKind),
    ///         whose terms are consistent (BadTerms): units equal to the exit and not zero, exactly one of an adaptor
    ///         point (x below N, on the curve) and a hash lock, a deadline in the future, fallbacks that are not zero, this contract or the pool, inners
    ///         below the pool's R. Reverts ShortArrival unless exactly units * unit arrives.
    function lock(ShieldedPoolV2.Transaction calldata t) external oneAtATime returns (bytes32 lockId) {
        if (t.recipient != address(this) || t.caller != address(this)) revert NotForThisEscrow();
        if (t.exitData.length != 416) revert BadKind(); // 13 words: the kind and the 12 fields of Terms
        (uint8 kind, Terms memory terms) = abi.decode(t.exitData, (uint8, Terms));
        if (kind != ESCROW_LOCK) revert BadKind();
        if (
            terms.asset != t.asset || terms.units != t.exit || terms.units == 0
                || (terms.adaptorX == 0) == (terms.hashlock == bytes32(0)) || terms.deadline <= block.timestamp || terms.claimFallback == address(0)
                || terms.refundFallback == address(0) || terms.claimInner >= pool.R() || terms.refundInner >= pool.R()
        ) revert BadTerms();
        // A fallback is paid when its side cannot be shielded; this contract and the pool cannot take it back out.
        if (
            terms.claimFallback == address(this) || terms.claimFallback == address(pool)
                || terms.refundFallback == address(this) || terms.refundFallback == address(pool)
        ) revert BadTerms();
        if (terms.adaptorX == 0) {
            if (terms.adaptorOdd != 0) revert BadTerms();
        } else if (terms.adaptorX >= N || terms.adaptorOdd > 1 || !_isPoint(terms.adaptorX, terms.adaptorOdd)) {
            revert BadTerms(); // a point that is not on the curve could never be claimed
        }

        address token = pool.tokenOf(t.asset);
        uint256 amount = uint256(t.exit) * pool.unitOf(t.asset);
        uint256 before = _balance(token);
        pool.transact(t);
        if (_balance(token) - before != amount) revert ShortArrival();

        lockId = keccak256(abi.encode(t.nf[0], terms));
        stateOf[lockId] = State.Locked;
        emit Locked(lockId, t.nf[0], terms);
    }

    /// @notice Reveals t (t·G = T) and pays the claim side. Reverts NotLocked if the lock is not open, TooLate if it is
    ///         past the deadline, WrongLockType for a hash lock, WrongSecret if t is wrong. After that only a gas limit
    ///         too low for what follows the shield can revert it: if `memo` does not hash to claimMemoHash, or the pool
    ///         refuses the shield, the funds are left owed to the claim side.
    function claim(uint256 nf0, Terms calldata terms, uint256 t, bytes calldata memo) external oneAtATime {
        bytes32 lockId = lockIdOf(nf0, terms);
        if (stateOf[lockId] != State.Locked) revert NotLocked();
        if (block.timestamp > terms.deadline) revert TooLate();
        if (terms.adaptorX == 0) revert WrongLockType();
        if (t == 0 || t >= N || !_isTG(terms.adaptorX, terms.adaptorOdd, t)) revert WrongSecret();
        stateOf[lockId] = State.ClaimOwed;
        emit Claimed(lockId, t);
        _tryPay(lockId, terms, true, memo);
    }

    /// @notice The hash-lock claim: reveals p with sha256(p) = H and pays the claim side. Same rules as `claim`, with
    ///         WrongLockType for an adaptor lock.
    function claimHash(uint256 nf0, Terms calldata terms, bytes32 preimage, bytes calldata memo) external oneAtATime {
        bytes32 lockId = lockIdOf(nf0, terms);
        if (stateOf[lockId] != State.Locked) revert NotLocked();
        if (block.timestamp > terms.deadline) revert TooLate();
        if (terms.hashlock == bytes32(0)) revert WrongLockType();
        if (sha256(abi.encodePacked(preimage)) != terms.hashlock) revert WrongSecret();
        stateOf[lockId] = State.ClaimOwed;
        emit ClaimedHash(lockId, preimage);
        _tryPay(lockId, terms, true, memo);
    }

    /// @notice After the deadline, an unclaimed lock pays the refund side. Reverts NotLocked if the lock is not open,
    ///         TooSoon at or before the deadline; like a claim, it leaves the funds owed if the shield fails.
    function refund(uint256 nf0, Terms calldata terms, bytes calldata memo) external oneAtATime {
        bytes32 lockId = lockIdOf(nf0, terms);
        if (stateOf[lockId] != State.Locked) revert NotLocked();
        if (block.timestamp <= terms.deadline) revert TooSoon();
        stateOf[lockId] = State.RefundOwed;
        emit Refunded(lockId);
        _tryPay(lockId, terms, false, memo);
    }

    /// @notice Shields funds still owed to a side (anyone); reverts NotOwed if none are, BadMemo if `memo` does not
    ///         hash to that side's memo hash, and for as long as the shield itself fails.
    function settle(uint256 nf0, Terms calldata terms, bytes calldata memo) external oneAtATime returns (uint256 index) {
        bytes32 lockId = lockIdOf(nf0, terms);
        State s = stateOf[lockId];
        if (s != State.ClaimOwed && s != State.RefundOwed) revert NotOwed();
        bool isClaim = s == State.ClaimOwed;
        if (keccak256(memo) != (isClaim ? terms.claimMemoHash : terms.refundMemoHash)) revert BadMemo();
        stateOf[lockId] = State.Done;
        index = _shield(terms, isClaim ? terms.claimInner : terms.refundInner, memo);
        emit Paid(lockId, isClaim, index);
    }

    /// @notice The owed side's fallback address takes the funds as a public balance instead of a note; only that
    ///         address may call it (NotFallback). ETH is force-sent: the fallback cannot refuse it, and its code runs
    ///         with at most 100,000 gas.
    function withdraw(uint256 nf0, Terms calldata terms) external oneAtATime {
        bytes32 lockId = lockIdOf(nf0, terms);
        State s = stateOf[lockId];
        if (s != State.ClaimOwed && s != State.RefundOwed) revert NotOwed();
        address to = s == State.ClaimOwed ? terms.claimFallback : terms.refundFallback;
        if (msg.sender != to) revert NotFallback();
        stateOf[lockId] = State.Done;
        address token = pool.tokenOf(terms.asset);
        uint256 amount = uint256(terms.units) * pool.unitOf(terms.asset);
        if (token == address(0)) to.forceSafeTransferETH(amount);
        else token.safeTransfer(to, amount);
        emit Withdrawn(lockId, to);
    }

    // ─────────────────────────── internals ───────────────────────────

    /// Shields to the side's note if `memo` hashes to the side's memo hash (and is empty or MEMO_BYTES long) and the
    /// pool takes it; otherwise leaves the funds owed (`Owed`).
    function _tryPay(bytes32 lockId, Terms calldata terms, bool isClaim, bytes calldata memo) internal {
        bytes32 memoHash = isClaim ? terms.claimMemoHash : terms.refundMemoHash;
        uint256 inner = isClaim ? terms.claimInner : terms.refundInner;
        if (keccak256(memo) == memoHash && (memo.length == 0 || memo.length == MEMO_BYTES)) {
            try this.shieldFor(terms, inner, memo) returns (uint256 index) {
                stateOf[lockId] = State.Done;
                emit Paid(lockId, isClaim, index);
                return;
            } catch {}
        }
        emit Owed(lockId, isClaim);
    }

    /// Only for `_tryPay`: the shield runs as an external call to this contract, so that a failure in it (the approval
    /// included) reverts as one call and `_tryPay` can catch it.
    function shieldFor(Terms calldata terms, uint256 inner, bytes calldata memo) external returns (uint256) {
        if (msg.sender != address(this)) revert NotForThisEscrow();
        return _shield(terms, inner, memo);
    }

    /// Shields the lock's units to `inner` with `memo`: ETH as the call's value, a token through an approval of exactly
    /// the amount.
    function _shield(Terms calldata terms, uint256 inner, bytes calldata memo) internal returns (uint256 index) {
        address token = pool.tokenOf(terms.asset);
        uint256 amount = uint256(terms.units) * pool.unitOf(terms.asset);
        if (token == address(0)) {
            index = pool.shield{value: amount}(terms.asset, terms.units, inner, memo);
        } else {
            token.safeApproveWithRetry(address(pool), amount);
            index = pool.shield(terms.asset, terms.units, inner, memo);
        }
    }

    /// This contract's balance of `token` (address(0) = ETH).
    function _balance(address token) internal view returns (uint256) {
        return token == address(0) ? address(this).balance : tokenBalance(token, address(this));
    }

    // ecrecover(h, v, r, s) returns the address of r⁻¹(s·R − h·G), R being the curve point with x = r and y parity
    // v − 27. With r = s = x this is R − (h/x)·G: the address of R itself for h = 0 (R is on the curve), and, for
    // h = x·(t + 1), the address of R − (t + 1)·G, which is −G exactly when R = t·G. The comparison is with one fixed
    // address, that of −G, so for R ≠ t·G it can match only if a different point has the same 160-bit address as −G.
    // A bad point makes ecrecover return address(0), which is not the address of −G, so the check then refuses.
    address internal constant NEG_G_ADDR = 0x80C0dbf239224071c59dD8970ab9d542E3414aB2; // address of (Gx, −Gy)

    /// Whether x (below N), with the y parity `odd`, is the x coordinate of a point of the curve.
    function _isPoint(uint256 x, uint256 odd) internal pure returns (bool) {
        return ecrecover(bytes32(0), uint8(27 + odd), bytes32(x), bytes32(x)) != address(0);
    }

    /// Whether the point (x, parity `odd`) is t·G, for 0 < t < N.
    function _isTG(uint256 x, uint256 odd, uint256 t) internal pure returns (bool) {
        bytes32 h = bytes32(mulmod(x, t + 1, N));
        return ecrecover(h, uint8(27 + odd), bytes32(x), bytes32(x)) == NEG_G_ADDR;
    }
}
