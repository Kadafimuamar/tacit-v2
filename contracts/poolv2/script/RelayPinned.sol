// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

interface IPinnedRelay {
    function anchorTip() external view returns (bytes32);
    function blockHeight(bytes32) external view returns (uint256);
    function blockTimestamp(bytes32) external view returns (uint32);
    function blockWork(bytes32) external view returns (uint256);
    function blockTarget(bytes32) external view returns (uint256);
    function blockParent(bytes32) external view returns (bytes32);
    function genesisEpoch() external view returns (uint256);
    function epochStartTs(bytes32) external view returns (uint32);
}

/// The mainnet header relay every deploy script accepts off a test chain: one copy of its code hash and checkpoint, read by
/// the pool, bridge and txBTC scripts. The txBTC project builds with other compiler settings, so it compares the hash here
/// and not a build of its own.
library RelayPinned {
    /// keccak256 of the runtime code of this suite's `BitcoinHeaderRelay` built with mainnet's proof-of-work limit (its one
    /// immutable), so it fixes the limit too. A test holds it to the build.
    bytes32 internal constant CODE_HASH = 0xa2d138b4cee013af2a5e2964e63b3200d268b3550662c150a87f0c5b3c4d8558;
    /// Bitcoin mainnet block 981,000 (hash in internal byte order) and the ten blocks below it
    bytes32 internal constant HASH = 0x103d74bc93be3cf346adb6646f4af63d3fb9cd0366da00000000000000000000;
    uint256 internal constant HEIGHT = 981_000;
    uint256 internal constant TIMESTAMP = 1797816049;
    uint256 internal constant WORK = 109641621312908234248343716092;
    uint256 internal constant TARGET = 0x217090000000000000000000000000000000000000000;
    uint256 internal constant EPOCH = 486;
    uint256 internal constant EPOCH_START_TIMESTAMP = 1797059800;
    bytes32 internal constant ANCESTORS = 0xef2db1b40721f152d0e5e6309e267255642a1c8cfd9e2644da9458afe3950510;

    /// Reverts unless `relay` runs the pinned code and was constructed from the pinned checkpoint.
    function check(address relay) internal view {
        require(relay.codehash == CODE_HASH, "the header relay's code is not the pinned relay's");
        IPinnedRelay r = IPinnedRelay(relay);
        require(
            r.anchorTip() == HASH && r.blockHeight(HASH) == HEIGHT && r.blockTimestamp(HASH) == TIMESTAMP
                && r.blockWork(HASH) == WORK && r.blockTarget(HASH) == TARGET && r.genesisEpoch() == EPOCH
                && r.epochStartTs(HASH) == EPOCH_START_TIMESTAMP,
            "the header relay does not start from the pinned checkpoint"
        );
        bytes32[10] memory hashes;
        uint32[10] memory times;
        bytes32 at = HASH;
        for (uint256 i; i < 10; ++i) {
            at = r.blockParent(at);
            hashes[i] = at;
            times[i] = r.blockTimestamp(at);
        }
        require(keccak256(abi.encodePacked(hashes, times)) == ANCESTORS, "the header relay's ancestors are not the pinned ones");
    }
}
