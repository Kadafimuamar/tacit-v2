// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {ERC1155} from "oz/token/ERC1155/ERC1155.sol";
import {ERC1155Supply} from "oz/token/ERC1155/extensions/ERC1155Supply.sol";
import {ReentrancyGuard} from "oz/utils/ReentrancyGuard.sol";
import {Clones} from "oz/proxy/Clones.sol";
import {TaxisLock} from "./TaxisLock.sol";
import {TaxisToken} from "./TaxisToken.sol";

/// what the units' picture is read from: the gate names the art contract, which draws it
interface ITaxisVaultArtOf {
    function art() external view returns (address);
}

// what the art contract gives for a class: its metadata and picture
interface ITaxisClassArt {
    function classURI(uint256 classId, uint256 lockedSats) external view returns (string memory);
}

// what the vault asks the gate before it takes a receipt: whether the receipt's lock is tainted
interface ITaxisVaultTaintOf {
    function taintedSeed(bytes32 seed) external view returns (bool);
}

/// Escrow of Taxis lock receipts as ERC-1155 units. `deposit` takes a receipt and mints its
/// satoshis as units of its class; `withdraw` burns the same number of units and returns a
/// receipt. The units of a class are interchangeable: a holder of enough units may withdraw any
/// escrowed receipt of the class, not only the one that was deposited. Each class has an ERC-20
/// wrapper (`TaxisToken`), cloned at the class's first deposit.
contract TaxisVault is ERC1155Supply, ReentrancyGuard {
    /// The receipt contract whose receipts this vault escrows.
    TaxisLock public immutable lock;
    /// The `TaxisToken` implementation that every wrapper clones.
    address public immutable implementation;
    /// The ERC-20 wrapper of a class, zero before the class's first deposit.
    mapping(uint256 => address) public wrapper;
    /// Whether the vault holds a receipt.
    mapping(uint256 => bool) public escrowed;
    /// The satoshis of the escrowed receipts of a class; equal to the supply of its units.
    mapping(uint256 => uint256) public lockedSats;
    /// The receipt or class is not eligible: see `createWrapper`, `deposit` and `withdraw`.
    error Ineligible();
    /// A class's wrapper was cloned.
    event WrappedClass(uint256 indexed id, address indexed token);
    /// Receipt `nft` of class `id` was escrowed by `owner`, who received `sats` units.
    event Deposited(
        uint256 indexed nft,
        uint256 indexed id,
        address indexed owner,
        uint64 sats
    );
    /// Receipt `nft` of class `id` was returned to `owner`, who burned `sats` units.
    event Withdrawn(
        uint256 indexed nft,
        uint256 indexed id,
        address indexed owner,
        uint64 sats
    );
    /// `nft` is the receipt contract. Deploys the wrapper implementation.
    constructor(TaxisLock nft) ERC1155("") {
        lock = nft;
        implementation = address(new TaxisToken());
    }
    /// The metadata and picture of class `id`'s units, drawn on chain by the art contract the receipt contract's gate
    /// names (`TaxisGate.art`): an empty string if it names none.
    function uri(uint256 id) public view override returns (string memory) {
        address a = ITaxisVaultArtOf(lock.gate()).art();
        if (a == address(0)) return "";
        return ITaxisClassArt(a).classURI(id, lockedSats[id]);
    }
    /// The ERC-20 wrapper of class `id`, cloned at a deterministic address (create2 of the
    /// implementation, salted with the id) on the first call. Reverts `Ineligible` for a zero id
    /// and for a class with no escrowed satoshis. Anyone may call.
    function createWrapper(uint256 id) public returns (address token) {
        if (id == 0 || lockedSats[id] == 0) revert Ineligible();
        token = wrapper[id];
        if (token != address(0)) return token;
        token = Clones.cloneDeterministic(implementation, bytes32(id));
        TaxisToken(token).initialize(id);
        wrapper[id] = token;
        emit WrappedClass(id, token);
    }
    /// Escrows receipt `nft` and mints its satoshis as units of its class to the caller. The
    /// caller must own the receipt, it must be mature and not already escrowed (else
    /// `Ineligible`), the gate must not hold its lock to be tainted (`TaxisGate.taintedSeed`: a lock tainted after it
    /// is escrowed stays), and the caller must have approved this vault to take it.
    function deposit(uint256 nft) external nonReentrant {
        TaxisLock.Record memory r = lock.record(nft);
        if (
            escrowed[nft] ||
            lock.ownerOf(nft) != msg.sender ||
            block.timestamp < r.matureAt ||
            ITaxisVaultTaintOf(lock.gate()).taintedSeed(r.seed)
        ) revert Ineligible();
        // The vault pulls the receipt with `transferFrom`, with no receiver callback: the lock
        // accepts a transfer to this address only when the vault makes it.
        lock.transferFrom(msg.sender, address(this), nft);
        escrowed[nft] = true;
        lockedSats[r.classId] += r.sats;
        // The wrapper is created before the class's first unit exists, so units sent to its
        // address reach a contract that wraps them, never an empty address.
        createWrapper(r.classId);
        emit Deposited(nft, r.classId, msg.sender, r.sats);
        _mint(msg.sender, r.classId, r.sats, "");
    }
    /// Returns escrowed receipt `nft` to the caller and burns the receipt's satoshis in units of
    /// its class from the caller (reverting if the caller holds fewer). Reverts `Ineligible`
    /// if the receipt is not escrowed. Any holder of the units may take any escrowed receipt of
    /// the class. Units are claims on the pooled set of receipts, not on one receipt: a holder
    /// picks which one to take, so receipts nobody checked tend to be the ones left behind.
    function withdraw(uint256 nft) external nonReentrant {
        if (!escrowed[nft]) revert Ineligible();
        TaxisLock.Record memory r = lock.record(nft);
        _burn(msg.sender, r.classId, r.sats);
        delete escrowed[nft];
        lockedSats[r.classId] -= r.sats;
        emit Withdrawn(nft, r.classId, msg.sender, r.sats);
        // The receipt goes last: a contract recipient runs code when it takes it, with this
        // vault's state already settled.
        lock.safeTransferFrom(address(this), msg.sender, nft);
    }
}
