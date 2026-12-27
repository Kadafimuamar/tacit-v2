// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {TaxisLock} from "./TaxisLock.sol";
import {TaxisVault} from "./TaxisVault.sol";
import {BIP340} from "./BIP340.sol";

/// Base of the gates that issue Taxis lock receipts. Its constructor creates the receipt
/// contract (`TaxisLock`) and the vault (`TaxisVault`); a derived gate issues receipts through
/// `lock.issue`, and this base redeems them: the owner burns a receipt and records the key its
/// Bitcoin lock is opened for in `redeemKeyOf`. That mapping sits at storage slot 7, after the
/// seven reserved slots, because the gate program reads it there. The base has no owner, setter,
/// upgrade path or mint function.
contract TaxisGate {
    // Keeps `redeemKeyOf` at slot 7.
    uint256[7] private reservedSlots;
    /// The key a lock is opened for, by seed: a BIP-340 x-only key recorded by `redeem`, or the
    /// 32-byte hash a derived gate's own redeem records. Zero until the lock's receipt is burned;
    /// written once, since a seed has one receipt.
    mapping(bytes32 => bytes32) public redeemKeyOf;
    /// The receipt contract this gate created: one ERC-721 token per Bitcoin outpoint.
    TaxisLock public immutable lock;
    /// The vault this gate created, which escrows receipts for ERC-1155 units and ERC-20 wrappers.
    TaxisVault public immutable vault;
    /// The constructor was given a zero genesis hash.
    error NoGenesis();
    /// The caller does not own the receipt (a receipt in escrow is owned by the vault).
    error NotOwner();
    /// A redeem check failed: the receipt is not yet mature, `expiry` has passed, the key is zero
    /// or already recorded for the seed, or the signature is not valid.
    error InvalidOpening();
    /// A receipt was burned and its key recorded. `epoch` is the receipt's epoch when the
    /// signature was made, before the burn.
    event Released(
        bytes32 indexed seed,
        uint256 indexed tokenId,
        address indexed holder,
        bytes32 payoutKey,
        uint64 epoch
    );
    /// `genesis`, which must not be zero, is the genesis hash of the Bitcoin network the receipts
    /// are for: it is the receipt contract's `network`, part of every receipt id and class id.
    /// Creates the receipt contract and the vault and binds the vault to the receipt contract.
    constructor(bytes32 genesis) {
        if (genesis == 0) revert NoGenesis();
        lock = new TaxisLock(genesis);
        vault = new TaxisVault(lock);
        lock.bindVault(address(vault));
    }
    /// Whether the lock of `seed` is known to be unsafe to pool: the vault refuses its receipt, which its owner can
    /// still redeem. The base knows of none.
    function taintedSeed(bytes32) public view virtual returns (bool) {
        return false;
    }

    /// The contract that draws the pictures of this gate's receipts and units (`TaxisArt`), which `TaxisLock.tokenURI`
    /// and `TaxisVault.uri` ask for; zero for none, and those views then return an empty string. A derived gate names
    /// its own. Only those two views read it.
    function art() public view virtual returns (address) {
        return address(0);
    }
    /// The class id of the receipts issued under `profile`, which is also their ERC-1155 token id
    /// in the vault: a hash of the tag `Taxis/NFT/class/v1`, the chain id, this gate's address, the
    /// receipt contract's network and `profile`. `profile` is hashed, not interpreted: a derived
    /// gate commits in it to every rule its receipts are issued and redeemed under, so gates with
    /// different rules never share a class.
    function classOf(bytes32 profile) public view returns (uint256) {
        return
            uint256(
                keccak256(
                    abi.encode(
                        "Taxis/NFT/class/v1",
                        block.chainid,
                        address(this),
                        lock.network(),
                        profile
                    )
                )
            );
    }
    /// `n` as eight bytes, least significant byte first.
    function le64(uint64 n) private pure returns (bytes8 v) {
        for (uint64 i = 0; i < 8; i++)
            v |= bytes8(uint64(uint8(n >> (8 * i))) << (8 * (7 - i)));
    }
    /// The digest that the payout key `K` signs (BIP-340) to redeem receipt `id` before `expiry`:
    /// the sha256 of these fields, each after its length as four little-endian bytes: the tag
    /// `Taxis/NFT/owner/v1` (18 bytes), the receipt's class id and seed (32 each), its current
    /// owner (20), `K` (32), its epoch and `expiry` (8 each, little-endian). The class id binds
    /// the chain, this gate and the network, and the owner and the epoch bind the current holder,
    /// so a signature is void on another gate or chain and after the receipt changes hands.
    /// Reverts for a receipt that does not exist.
    function ownerMessage(
        uint256 id,
        bytes32 K,
        uint64 expiry
    ) public view returns (bytes32) {
        TaxisLock.Record memory r = lock.record(id);
        return
            sha256(
                abi.encodePacked(
                    hex"12000000",
                    "Taxis/NFT/owner/v1",
                    hex"20000000",
                    r.classId,
                    hex"20000000",
                    r.seed,
                    hex"14000000",
                    lock.ownerOf(id),
                    hex"20000000",
                    K,
                    hex"08000000",
                    le64(lock.epoch(id)),
                    hex"08000000",
                    le64(expiry)
                )
            );
    }
    /// Redeems receipt `id`: burns it and records `K` as the key its lock is opened for
    /// (`redeemKeyOf`, once per seed). Only the receipt's owner may call. Reverts `InvalidOpening`
    /// unless the receipt is mature, `expiry` has not passed, `K` is not zero, no key is recorded
    /// for the seed, and (`rx`, `s`) is a BIP-340 signature by `K` over `ownerMessage(id, K,
    /// expiry)`: that proves the caller holds `K`'s secret, so a mistyped key reverts.
    function redeem(
        uint256 id,
        bytes32 K,
        uint64 expiry,
        bytes32 rx,
        bytes32 s
    ) external {
        address owner = lock.ownerOf(id);
        if (owner != msg.sender || owner == address(vault)) revert NotOwner();
        TaxisLock.Record memory r = lock.record(id);
        if (
            block.timestamp < r.matureAt ||
            block.timestamp > expiry ||
            K == 0 ||
            redeemKeyOf[r.seed] != 0 ||
            !BIP340.verify(
                K,
                abi.encodePacked(ownerMessage(id, K, expiry)),
                rx,
                s
            )
        ) revert InvalidOpening();
        uint64 epoch = lock.epoch(id);
        _onBurn(id, owner, K);
        lock.consume(id);
        redeemKeyOf[r.seed] = K;
        emit Released(r.seed, id, owner, K, epoch);
    }
    /// Hook for derived gates: `redeem` calls it after its checks and before it burns the
    /// receipt. The base does nothing.
    function _onBurn(uint256, address, bytes32) internal virtual {}
}
