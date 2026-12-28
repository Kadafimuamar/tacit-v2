// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ShieldedPoolV2} from "./ShieldedPoolV2.sol";
import {tokenBalance} from "./TokenBalance.sol";

/// What the adapter calls of the Taxis V2 NFT/vault/token/gate stack (taxis/vault/src: TaxisLock.sol, TaxisVault.sol,
/// TaxisToken.sol, TaxisGate.sol).
interface ITaxisLockV2 {
    struct Record {
        bytes32 txid;
        uint32 vout;
        uint64 sats;
        uint64 matureAt;
        bytes32 seed;
        bytes32 outputKey;
        bytes32 commitment;
        uint256 classId;
    }
    function gate() external view returns (address);
    function record(uint256 id) external view returns (Record memory);
}

interface ITaxisVaultV2 {
    function lock() external view returns (address);
    function wrapper(uint256 classId) external view returns (address);
    function escrowed(uint256 nft) external view returns (bool);
    function withdraw(uint256 nft) external;
}

interface ITaxisTokenV2 {
    function classId() external view returns (uint256);
    function unwrap(uint256 amount) external;
}

interface ITaxisGateV2 {
    function redeem(uint256 id, bytes32 K, uint64 expiry, bytes32 rx, bytes32 s) external;
    function redeemKeyOf(bytes32 seed) external view returns (bytes32);
}

/// What a gate that names its kind adds (`TaxisWeGate`): kind 1 redeems with `redeem` (a BIP-340 key and signature),
/// kind 2 with `redeemCommit` (a hash key, no signature). A gate that has no `KIND()` is kind 1's.
interface ITaxisGateKind {
    function KIND() external view returns (uint32);
    function redeemCommit(uint256 id, uint64 expiry, bytes32 key) external;
}

/// @title TaxisV2Adapter
/// @notice txBTC in and out of ShieldedPoolV2 for the NFT/vault/token Taxis V2 asset model (taxis/vault/src). One
///         adapter instance serves exactly one class: the vault's wrapper token for that class is this adapter's
///         `asset` in ShieldedPoolV2.
///
///         This adapter leaves the
///         getting of a class wrapper token into a wallet (a lock's NFT deposited into `TaxisVault`, the resulting
///         ERC-1155 units wrapped into the class's `TaxisToken`) to that public path, none of it privacy-sensitive,
///         and does only the moving of the token privately. By the time this adapter is involved the class token is a
///         plain ERC-20 that the pool lists: no payment-intent matching, no Bitcoin proof and no committee logic
///         belong here.
///
///         In: `shieldIn` pulls `sats` of the class token from the caller and shields it into a note
///         h3(LEAF; asset, sats, inner) in one transaction. Ordinary ERC-20 approve-then-call; nothing adapter-specific
///         about holding the token beforehand, and a failed shield reverts the call and leaves the token in the
///         caller's wallet (the adapter keeps no pending state).
///
///         Out: `redeemToBitcoin` spends a note whose proof names this adapter as recipient and caller, exit = exactly
///         one escrowed lock's sats, and exitData = abi.encode(nftId, K, expiry, rx, s): the specific vault-escrowed
///         `TaxisLock` NFT to reclaim and a BIP340 proof that the exiting party holds the private key for the Bitcoin
///         payout key `K`. In one transaction: take the exit token from the pool, unwrap it back into vault units,
///         withdraw the named NFT from the vault, then burn that NFT in `TaxisGate.redeem(nftId, K, expiry, rx, s)`,
///         which records `K` as the lock's redeem key; whatever releases the sats to `K`'s holder acts outside this
///         contract. The proof binds exitData, so no relayer can swap the lock or the key; the exit must equal the
///         named lock's sats, so the units unwrapped pay for exactly the NFT withdrawn.
///
///         A gate of kind 2 (`TaxisWeGate`: a lock with a version and a horizon, and a hash for a key) has no signature
///         to give: its redeem is `redeemCommit(nftId, expiry, K)`, which takes any nonzero `K`, so a `K` that is no
///         hash of a secret the exiting party holds leaves that lock unopenable and the wallet is what checks it. The
///         adapter finds which it is once, at deploy, from the gate's `KIND()`; the exit data keeps the same five
///         fields, and `rx` and `s` are not read.
contract TaxisV2Adapter {
    using SafeTransferLib for address;

    // The pool's MEMO_BYTES, checked against the pool in the constructor.
    uint256 internal constant MEMO_BYTES = 1152;
    // The least gas `shieldIn` may be called with; under it the call reverts with LowGas before it moves anything. It is a
    // floor, not the call's whole cost. Measured on go-ethereum, a call with no memo uses about 0.6M gas under Osaka's gas
    // rules, below the floor, and about 1.04M where new storage costs what EIP-8037 sets (the Amsterdam fork), above it.
    // There a call can pass the floor and still run out of gas: it then reverts whole, with nothing moved.
    uint256 internal constant SHIELD_GAS = 800_000;

    /// The pool whose notes are made and spent.
    ShieldedPoolV2 public immutable pool;
    /// The TaxisVault that escrows the locks' NFTs and wraps their units.
    ITaxisVaultV2 public immutable vault;
    /// The TaxisLock NFT contract (the vault's `lock()`).
    ITaxisLockV2 public immutable lock;
    /// The gate that redeems the locks' NFTs (the lock's `gate()`).
    ITaxisGateV2 public immutable gate;
    /// whether the gate's redeem is kind 2's `redeemCommit` (it says so with `KIND() == 2`) and not `redeem`
    bool public immutable commits;
    /// The class's wrapper token: the pool's token for `asset`, and the vault's wrapper for `classId`.
    address public immutable token;
    /// The class this adapter serves.
    uint256 public immutable classId;
    /// The pool's asset id of the wrapper token.
    uint256 public immutable asset;
    /// Token base units per satoshi: the pool's `unitOf` for this asset, which the constructor requires to be 1. A
    /// constant, so no value of this contract is one that only its creation transaction shows.
    uint256 internal constant SCALE = 1;

    bool transient _busy;

    /// `from` shielded `sats` of the class token into a note at leaf `leafIndex`.
    event ShieldedIn(address indexed from, uint64 sats, uint256 leafIndex);
    /// The lock `nftId` was burned at the gate with `payoutKey` recorded as its redeem key, by the spend whose first
    /// nullifier is `nf0`.
    event RedeemedToBitcoin(uint256 indexed nftId, bytes32 payoutKey, uint256 nf0);

    error BadConfig(); // see the constructor
    error ZeroAmount(); // `shieldIn` of zero sats
    error Busy(); // a call of this contract is already running
    error NotForThisAdapter(); // recipient or caller is not this contract, or an NFT receipt is not the vault's transfer
    error WrongAsset(); // the transaction's asset is not this adapter's
    error WrongClass(); // the NFT is of another class
    error WrongExit(); // the exit is not the NFT's sats
    error ShortArrival(); // the pool did not pay exactly the exit's base units
    error WrongBurn(); // the adapter's token balance after the redeem is not what it was before the spend
    error NotEscrowed(); // the NFT is not escrowed in the vault
    error NotRedeemed(); // after the gate's call, the lock's redeem key is not the one named
    error LowGas(); // `shieldIn` started with less than SHIELD_GAS
    error BadReceipt(); // an ERC-1155 receipt that is not this class's units from its token, or any batch

    /// Blocks reentry into any call of this contract.
    modifier oneAtATime() {
        if (_busy) revert Busy();
        _busy = true;
        _;
        _busy = false;
    }

    /// `asset_` is the pool's asset of a class wrapper token that `vault_` made (the pool's UnknownAsset if it lists
    /// no such asset). Reverts BadConfig unless the asset has a token and a unit, the pool's MEMO_BYTES is 1152, the
    /// token's `classId()` is nonzero and is a class for which `vault_.wrapper` is that token, the vault's lock and
    /// that lock's gate have code, and the gate's `KIND()`, if it has one, is 1 or 2. The unit must be 1: with another
    /// one `redeemToBitcoin` would always revert (the unwrap burns fewer token units than the exit paid).
    constructor(ShieldedPoolV2 pool_, ITaxisVaultV2 vault_, uint256 asset_) {
        address t = pool_.tokenOf(asset_);
        if (t == address(0) || pool_.unitOf(asset_) != SCALE || pool_.MEMO_BYTES() != MEMO_BYTES) revert BadConfig();
        uint256 classId_ = ITaxisTokenV2(t).classId();
        // The token must be the vault's own wrapper for the class it reports: a token that merely claims some
        // classId() but is not the vault's registered clone for it fails this round trip.
        if (classId_ == 0 || vault_.wrapper(classId_) != t) revert BadConfig();
        address lock_ = vault_.lock();
        if (lock_.code.length == 0) revert BadConfig();
        address gate_ = ITaxisLockV2(lock_).gate();
        if (gate_.code.length == 0) revert BadConfig();
        // a gate that names its kind says which redeem it has; one that does not is kind 1's, and a kind this adapter
        // does not know is no gate it can redeem through
        bool commits_;
        try ITaxisGateKind(gate_).KIND() returns (uint32 kind) {
            if (kind == 2) commits_ = true;
            else if (kind != 1) revert BadConfig();
        } catch {}
        pool = pool_;
        vault = vault_;
        lock = ITaxisLockV2(lock_);
        gate = ITaxisGateV2(gate_);
        commits = commits_;
        token = t;
        classId = classId_;
        asset = asset_;
    }

    // ─────────────────────────── in ───────────────────────────

    /// @notice Pulls `sats` of this class's wrapper token from the caller (who must have approved this contract) and
    ///         shields it into a note for `inner` with `memo` in one transaction; returns the note's leaf index.
    ///         Reverts ZeroAmount for zero sats and LowGas if it is started with less than SHIELD_GAS, which is a floor
    ///         and not the call's whole cost (see SHIELD_GAS): a call that passes it and runs out of gas reverts whole.
    ///         A caller sets its gas limit from an estimate of the whole call with a margin (a quarter on top), never
    ///         from SHIELD_GAS.
    function shieldIn(uint64 sats, uint256 inner, bytes calldata memo)
        external
        oneAtATime
        returns (uint256 leafIndex)
    {
        if (sats == 0) revert ZeroAmount();
        if (gasleft() < SHIELD_GAS) revert LowGas();
        uint256 amount = uint256(sats) * SCALE;
        token.safeTransferFrom(msg.sender, address(this), amount);
        token.safeApprove(address(pool), amount);
        leafIndex = pool.shield(asset, sats, inner, memo);
        emit ShieldedIn(msg.sender, sats, leafIndex);
    }

    // ─────────────────────────── out ───────────────────────────

    /// @notice Spends a note for exactly one escrowed lock's worth of the class token and turns it
    ///         back into a burned `TaxisLock` NFT with `K` recorded as its redeem key.
    ///         `t.exitData` is `abi.encode(nftId, K, expiry, rx, s)` (`rx` and `s` are read by a kind 1 gate only).
    ///         Reverts, with the spend, if the NFT is of another class (WrongClass) or not escrowed in the vault
    ///         (NotEscrowed), if the exit is not its sats (WrongExit), if the vault, the token or the gate refuses
    ///         (a bad signature, a past `expiry`, a zero `K`), or if the gate's call returns without the lock's redeem
    ///         key being `K` (NotRedeemed).
    ///         For a kind 2 gate `K` is `sha256("tacit-taxis/redeem/v2" ‖ gateValues(seed) ‖ r)` for a secret `r` the
    ///         exiting party keeps (`TaxisWeGate.redeemCommit`). Neither this adapter nor the gate can check that: a `K`
    ///         made any other way (the secret itself, a public key) leaves the lock's bitcoin unopenable, for good.
    /// @dev A kind 1 gate only (a kind 2 gate takes `K` with no signature, `redeemCommit`). `rx, s` must sign
    ///      `TaxisGate.ownerMessage(nftId, K, expiry)` as it reads when `gate.redeem` runs inside
    ///      this call, not as it reads beforehand: `ownerOf` and `epoch` are still the vault's when a caller would
    ///      normally inspect them, but `vault.withdraw` (before the `gate.redeem` call below) transfers the NFT from
    ///      the vault to this adapter first, which adds one to `epoch` and makes this adapter the owner. The signature
    ///      is therefore for owner = this adapter and epoch = `lock.epoch(nftId)` as read before submitting, plus one.
    ///      A holder of the class's units can `vault.withdraw` and `vault.deposit` the same NFT before this call lands (the
    ///      epoch moves by two), so the signature no longer matches and the call reverts with nothing spent; the cost to
    ///      that holder is gas only. A wallet that may pick among equal-sats locks should not fix one, and signs again.
    function redeemToBitcoin(ShieldedPoolV2.Transaction calldata t) external oneAtATime {
        if (t.recipient != address(this) || t.caller != address(this)) revert NotForThisAdapter();
        if (t.asset != asset) revert WrongAsset();
        (uint256 nftId, bytes32 K, uint64 expiry, bytes32 rx, bytes32 s) =
            abi.decode(t.exitData, (uint256, bytes32, uint64, bytes32, bytes32));
        ITaxisLockV2.Record memory r = lock.record(nftId);
        if (r.classId != classId) revert WrongClass();
        if (t.exit != r.sats) revert WrongExit();
        if (!vault.escrowed(nftId)) revert NotEscrowed();

        uint256 amount = uint256(r.sats) * SCALE;
        uint256 before = tokenBalance(token, address(this));
        pool.transact(t);
        if (tokenBalance(token, address(this)) - before != amount) revert ShortArrival();

        ITaxisTokenV2(token).unwrap(r.sats);
        vault.withdraw(nftId);
        // Reverts (and with it the whole spend) unless this adapter now owns the NFT, i.e.
        // unwrap+withdraw actually handed back exactly the lock named in exitData.
        if (commits) ITaxisGateKind(address(gate)).redeemCommit(nftId, expiry, K);
        else gate.redeem(nftId, K, expiry, rx, s);
        // The lock itself must now be redeemed for `K`: the adapter does not take the gate's word that its call did
        // it. This is the slot the gate program reads, so the units destroyed above are the ones this lock pays out.
        if (gate.redeemKeyOf(r.seed) != K) revert NotRedeemed();

        // The balance must be what it was before the spend: a vault or gate path that moved more of this token than the
        // exit paid reverts the transaction instead of burning tokens held for other notes.
        if (tokenBalance(token, address(this)) != before) revert WrongBurn();
        emit RedeemedToBitcoin(nftId, K, t.nf[0]);
    }

    /// Receives the `TaxisLock` NFT `vault.withdraw` sends back via `safeTransferFrom`: only a transfer the vault makes
    /// of its own NFT. Any other NFT sent here is refused, since the adapter has no way to send one on.
    function onERC721Received(address operator, address from, uint256, bytes calldata) external view returns (bytes4) {
    if (msg.sender != address(lock) || operator != address(vault) || from != address(vault)) revert NotForThisAdapter();
        return this.onERC721Received.selector;
    }

    /// Receives the class's vault units `TaxisToken.unwrap` sends back via `safeTransferFrom` (unwrap is called on the
    /// class token, which transfers its own units, and the vault calls back into this check): only units of the class
    /// that the class token sends. Any other units are refused, since the adapter has no way to send them on.
    function onERC1155Received(address, address from, uint256 id, uint256, bytes calldata) external view returns (bytes4) {
    if (msg.sender != address(vault) || id != classId || from != token) revert BadReceipt();
        return this.onERC1155Received.selector;
    }

    /// Batch receipts are refused.
    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        revert BadReceipt();
    }
}
