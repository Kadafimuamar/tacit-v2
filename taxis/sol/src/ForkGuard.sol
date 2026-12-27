// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title ForkGuard
/// @notice Tells whether Ethereum is, in the current epoch, on a fork whose consensus the redemption program reads: Fulu or
/// Gloas. Anyone proves `state.fork.current_version` against a beacon block root from EIP-4788; the proven slot must be
/// before the current slot and in the current epoch, so a pass lasts until the end of that epoch and never carries across
/// a fork activation. The guard applies on Ethereum mainnet (chain id 1) only. There is no admin and nothing to set.
///
/// The two forks merkleize `BeaconState` differently (Gloas makes it a progressive container), so each has its own path:
///   Fulu  state.fork.current_version at generalized index 269, `slot` is the leaf beside `fork`
///   Gloas state.fork.current_version at generalized index 169, `slot` is paired with `genesis_validators_root`
/// Below the block header's `state_root` (index 11) these give 2829 with 11 siblings and 1449 with 10.
///
/// Each fork is accepted only in its own epochs: Fulu for a proven slot before `_gloasEpoch()`, Gloas from it. The epoch
/// is fixed here, in generation zero only (the seat gate reads no fork on chain, and the gate program,
/// `taxis/gate/program/src/shared.rs`, pins no Gloas epoch on mainnet: it learns it from the chain). If Gloas moved, this
/// guard would close at the epoch fixed here instead of passing on Fulu. And it would stay closed: a Gloas proof is taken only of a state whose own fork record says Gloas came after Fulu at that
/// epoch (`fork.previous_version` and `fork.epoch`, which the proof carries beside `current_version`), so a Gloas that
/// began at another epoch does not open the guard again. A later fork closes it for
/// good: its version is neither of the two.
///
/// State lives at a hashed slot, so inheriting this moves no storage of the inheriting contract.
abstract contract ForkGuard {
    /// the EIP-4788 contract: it holds the beacon block root that each execution block's timestamp names
    address private constant BEACON_ROOTS = 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02;
    /// where the latest proven slot is stored
    bytes32 private constant SLOT_AT = keccak256("taxis.fork-guard.checked-slot");

    /// a proof was recorded: the slot of the proven state and the fork version it carried
    event ForkChecked(uint256 indexed slot, bytes4 version);

    error ForkUnavailable();
    error BadForkProof();

    /// Reverts `ForkUnavailable` on a chain where the guard applies, unless a proof of the current epoch is recorded.
    modifier onKnownFork() {
        if (_guarded() && !forkReady()) revert ForkUnavailable();
        _;
    }

    /// `_guarded`, `_genesisTime`, `_genesisValidatorsRoot`, `_versions`, `_gloasEpoch` and `_minSlot` hold Ethereum
    /// mainnet's constants, and the guard applies there. They are `virtual` so that a test can run the guard against another
    /// chain's constants; `TaxisPool` overrides none of them.
    function _guarded() internal view virtual returns (bool) {
        return block.chainid == 1;
    }

    /// the beacon chain's genesis time, in seconds
    function _genesisTime() internal view virtual returns (uint256) {
        return 1606824023;
    }

    function _genesisValidatorsRoot() internal view virtual returns (bytes32) {
        return 0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95;
    }

    /// the `current_version` of Fulu and of Gloas
    function _versions() internal view virtual returns (bytes4 fulu, bytes4 gloas) {
        return (0x06000000, 0x07000000);
    }

    /// Gloas's first epoch on mainnet as scheduled (`eth-clients/mainnet` config.yaml, from its commit 3a84741ff9)
    function _gloasEpoch() internal view virtual returns (uint256) {
        return 505600;
    }

    function _minSlot() internal view virtual returns (uint256) {
        return 411392 * 32; // Fulu's first slot
    }

    /// the slot of the latest proven state; zero before any proof
    function checkedForkSlot() public view returns (uint256 s) {
        bytes32 at_ = SLOT_AT;
        assembly ("memory-safe") {
            s := sload(at_)
        }
    }

    /// whether `slot` is at or after Fulu's first slot, before the current slot and in the current epoch (12 seconds a
    /// slot, 32 slots an epoch)
    function _recent(uint256 slot) private view returns (bool) {
        uint256 g = _genesisTime();
        if (slot < _minSlot() || block.timestamp < g) return false;
        uint256 nowSlot = (block.timestamp - g) / 12;
        return slot < nowSlot && slot / 32 == nowSlot / 32;
    }

    /// an SSZ uint64 as a 32-byte chunk: little-endian, zero padded
    function _chunk(uint256 v) private pure returns (bytes32 c) {
        for (uint256 i; i < 8; ++i) {
            c |= bytes32(bytes1(uint8(v >> (8 * i)))) >> (8 * i);
        }
    }

    /// whether the latest proven slot is in the current epoch and before the current slot
    function forkReady() public view returns (bool) {
        return _recent(checkedForkSlot());
    }

    /// Records that the beacon state at `slot` had `fork.current_version` Fulu or Gloas, proved against the EIP-4788 root
    /// at `timestamp`. Anyone may send it. The slot must be in the current epoch and before the current slot, before the
    /// slot of `timestamp`, and not below the slot already recorded. A Fulu proof must be of a slot before `_gloasEpoch()`,
    /// a Gloas proof of one from it, in a state whose fork record says Gloas began at that epoch, after Fulu. Emits
    /// `ForkChecked`.
    /// @param timestamp of the execution block whose EIP-4788 entry is the proven block's root
    /// @param slot of the proven block's state
    /// @param siblings bottom-up, from `current_version` to the block root: 11 for Fulu, 10 for Gloas
    function checkFork(uint256 timestamp, uint64 slot, bytes32[] calldata siblings) external {
        uint256 g = _genesisTime();
        // `timestamp` is the time of a slot that has begun
        if (timestamp > block.timestamp || timestamp < g || (timestamp - g) % 12 != 0) revert BadForkProof();
        if (!_recent(slot) || slot >= (timestamp - g) / 12 || slot < checkedForkSlot()) revert BadForkProof();

        bytes32 chunk = _chunk(slot);
        (bytes4 fulu, bytes4 gloas) = _versions();
        bytes4 version;
        uint256 index;
        bool gloasEpoch = slot / 32 >= _gloasEpoch();
        if (siblings.length == 11) {
            if (gloasEpoch || siblings[2] != chunk) revert BadForkProof();
            (version, index) = (fulu, 2829);
        } else if (siblings.length == 10) {
            if (!gloasEpoch || siblings[3] != sha256(abi.encodePacked(_genesisValidatorsRoot(), chunk))) {
                revert BadForkProof();
            }
            // the state's own fork record: `previous_version` is the leaf beside `current_version`, and `epoch` with an
            // empty leaf is the pair above them. Gloas came after Fulu, at the pinned epoch, or the proof is refused
            if (siblings[0] != bytes32(fulu) || siblings[1] != sha256(abi.encodePacked(_chunk(_gloasEpoch()), bytes32(0)))) {
                revert BadForkProof();
            }
            (version, index) = (gloas, 1449);
        } else {
            revert BadForkProof();
        }

        (bool ok, bytes memory result) = BEACON_ROOTS.staticcall(abi.encode(timestamp));
        if (!ok || result.length != 32 || bytes32(result) == 0) revert BadForkProof();
        bytes32 node = bytes32(version);
        for (uint256 i; i < siblings.length; ++i) {
            node = index & 1 == 1
                ? sha256(abi.encodePacked(siblings[i], node))
                : sha256(abi.encodePacked(node, siblings[i]));
            index >>= 1;
        }
        if (node != bytes32(result)) revert BadForkProof();

        bytes32 at_ = SLOT_AT;
        uint256 s = slot;
        assembly ("memory-safe") {
            sstore(at_, s)
        }
        emit ForkChecked(slot, version);
    }
}
