// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {ERC721} from "oz/token/ERC721/ERC721.sol";

/// what the receipt's picture is read from: the gate names the art contract, which draws it
interface ITaxisArtOf {
    function art() external view returns (address);
}

// what the art contract gives for a receipt: its metadata and picture
interface ITaxisLockArt {
    function lockURI(bytes32 txid, uint32 vout, uint64 sats, uint256 classId) external view returns (string memory);
}

/// The receipts of Taxis locks: one ERC-721 token per Bitcoin outpoint, issued and burned only
/// by the gate that deployed this contract. A receipt's record stays after it is burned, so an
/// outpoint or a seed is never issued twice.
contract TaxisLock is ERC721 {
    struct Record {
        bytes32 txid; // raw hash bytes, not explorer display order
        uint32 vout;
        uint64 sats; // the coin the lock holds; one unit of the class token per satoshi
        uint64 matureAt; // unix time from which the receipt may be redeemed or escrowed
        bytes32 seed; // the gate's name for the lock; one receipt per seed
        bytes32 outputKey; // the lock's 32-byte Bitcoin output key or program
        bytes32 commitment; // chosen by the gate (`TaxisWeGate`: the lock's ciphertext id)
        uint256 classId; // the receipt's class, from `TaxisGate.classOf`
    }
    /// The gate that deployed this contract: the only caller of `bindVault`, `issue` and `consume`.
    address public immutable gate;
    /// The vault, bound once by the gate; zero before that.
    address public vault;
    /// The genesis hash of the Bitcoin network of the outpoints: part of every receipt id.
    bytes32 public immutable network;
    mapping(uint256 => Record) private records;
    /// Whether a seed has been issued; never cleared.
    mapping(bytes32 => bool) public usedSeed;
    /// How often a receipt changed owner: the mint, each transfer and the burn each add one.
    /// `TaxisGate.ownerMessage` holds it, so a signature made for one holder is void once the
    /// receipt moves.
    mapping(uint256 => uint64) public epoch;
    /// The caller is not the gate, or `bindVault` was refused.
    error GateOnly();
    /// `issue` refused the record or the recipient.
    error InvalidLock();
    /// A transfer to this contract or the gate, or to the vault by anyone but the vault (see
    /// `_update`).
    error EscrowOnly();
    /// A receipt was issued.
    event Registered(
        uint256 indexed id,
        bytes32 indexed seed,
        uint256 indexed classId,
        uint64 sats
    );

    /// The deploying gate becomes `gate`; `genesis` becomes `network`.
    constructor(bytes32 genesis) ERC721("Taxis Bitcoin Lock", "txLOCK") {
        network = genesis;
        gate = msg.sender;
    }
    /// Binds the vault, once, by the gate. Reverts `GateOnly` for any other caller, if a vault is
    /// already bound or if `v` is not a contract.
    function bindVault(address v) external {
        if (msg.sender != gate || vault != address(0) || v.code.length == 0)
            revert GateOnly();
        vault = v;
    }
    /// The receipt id of an outpoint: keccak256 of `network`, `txid` and `vout`.
    function idOf(bytes32 txid, uint32 vout) public view returns (uint256) {
        return uint256(keccak256(abi.encode(network, txid, vout)));
    }
    /// The record of receipt `id`, all zero for an id never issued. It stays after the burn.
    function record(uint256 id) external view returns (Record memory) {
        return records[id];
    }
    /// Gate only. Stores `r` under the id of its outpoint and mints the receipt to `to` with
    /// `_safeMint`, so a contract recipient runs `onERC721Received`. Reverts `InvalidLock` if
    /// `sats` is zero or above 2_100_000_000_000_000 (21 million bitcoin), if `seed`, `outputKey`,
    /// `commitment` or `classId` is zero, if the seed or the outpoint was issued before, if `to` is
    /// this contract or the gate, or if no vault is bound. `to` may not be the vault: `_update`
    /// refuses it.
    function issue(
        address to,
        Record calldata r
    ) external returns (uint256 id) {
        if (msg.sender != gate) revert GateOnly();
        id = idOf(r.txid, r.vout);
        if (
            r.sats == 0 ||
            r.sats > 2_100_000_000_000_000 ||
            r.seed == 0 ||
            r.outputKey == 0 ||
            r.commitment == 0 ||
            r.classId == 0 ||
            usedSeed[r.seed] ||
            records[id].sats != 0 ||
            to == address(this) ||
            to == gate ||
            vault == address(0)
        ) revert InvalidLock();
        records[id] = r;
        usedSeed[r.seed] = true;
        emit Registered(id, r.seed, r.classId, r.sats);
        _safeMint(to, id);
    }
    /// The receipt's metadata and picture, drawn on chain by the gate's art contract (`TaxisGate.art`): an empty
    /// string if the gate names none. Reverts for a receipt that does not exist (never issued, or redeemed).
    function tokenURI(uint256 id) public view override returns (string memory) {
        _requireOwned(id);
        address a = ITaxisArtOf(gate).art();
        if (a == address(0)) return "";
        Record storage r = records[id];
        return ITaxisLockArt(a).lockURI(r.txid, r.vout, r.sats, r.classId);
    }
    /// Gate only. Burns receipt `id`; its record stays.
    function consume(uint256 id) external {
        if (msg.sender != gate) revert GateOnly();
        _burn(id);
    }
    /// Every change of owner (mint, transfer, burn) adds one to `epoch`. This contract and the
    /// gate cannot send a receipt on, so neither may receive one. The vault may receive one only
    /// through a transfer it makes itself (`deposit`), since a receipt that arrived any other way
    /// would sit in escrow with no units minted for it. Any other such transfer reverts
    /// `EscrowOnly`.
    function _update(
        address to,
        uint256 id,
        address auth
    ) internal override returns (address) {
        if (
            to != address(0) &&
            (to == address(this) ||
                to == gate ||
                (to == vault && msg.sender != vault))
        ) revert EscrowOnly();
        ++epoch[id];
        return super._update(to, id, auth);
    }
}
