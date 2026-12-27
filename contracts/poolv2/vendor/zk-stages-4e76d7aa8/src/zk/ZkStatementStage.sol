// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IZkStage} from "./IZkStage.sol";
import {ZkTranscript} from "./lib/ZkTranscript.sol";
import {ZkPoseidon2} from "./lib/ZkPoseidon2.sol";

/// @title ZkStatementStage (slot S0)
/// @notice The statement and the transcript prologue of the c7e7058 zk shrink verifier (docs/zk-stages-spec.md, section S0):
///
///         1. the public values are exactly the statement for `digest` (crates/prover/src/shrink/zk.rs:158-193, 223-228): slots
///            0..32 the 32 digest bytes, `zkm_vk_digest` and `vk_root` the pinned program key digest and recursion key root,
///            is_complete = contains_execution_shard = 1, exit code 0, the root digest Poseidon2(zkm_vk_digest || digest bytes ||
///            exit code || vk_root) (crates/prover/src/utils.rs:60-76) and zero everywhere else. The root-digest check of
///            zk.rs:257-261 is the same equation, so it holds with it;
///         2. the transcript prologue: `vk.observe_into` (crates/pcs/src/machine.rs:1872, 490-494: the key's one Merkle root, its
///            pc_start, a zero), the first `PV_FIRST` public values (machine.rs:1902-1904), then in `verify_shard_zk`
///            (crates/pcs/src/shard_level/zk_verifier.rs:116-131) every public value, the main commitment, the chip count and for
///            each chip its height, its name length and its name bytes.
///
///         The key's identity (zk.rs:219-222) is not checked here: the key is part of the proof's shape, which the generated
///         stream's SHAPE_HASH pins, and the constants this stage holds are read from that same key by the generator.
///         Chip heights and names are shape too; `chipObs` is their observation sequence, generated likewise.
///
///         The proof carries the public values twice, the machine-level `ShardProof.public_values` and the shard-level
///         `JaggedShardProof.public_values`; the native verifier requires them equal (crates/pcs/src/verifier.rs:73-79), so both
///         must be the statement here.
///
///         `data` (one segment, contiguous in the packet): the machine-level public values (NUM_PV fields), the shard-level public
///         values (NUM_PV fields), the main commitment (8 fields), 4 bytes each big-endian.
///         Out: the transcript (`ZkTranscript.save`), the eight root-digest felts (4 bytes each), which the zerocheck's
///         PublicValues chip reads, and the eight main-commitment felts (4 bytes each), which the opening compares.
contract ZkStatementStage is IZkStage {
    uint256 internal constant P = 0x7f000001;
    uint256 public constant NUM_PV = 248;

    bytes32 public immutable VK_ROOT_HASH;
    uint256 public immutable PC_START;
    uint256 public immutable PV_FIRST;
    bytes32 internal immutable zkmVkA;
    bytes32 internal immutable zkmVkB;
    bytes32 internal immutable vkRootA;
    bytes32 internal immutable vkRootB;
    bytes internal chipObs;
    bytes32 internal immutable SHAPE;

    error BadSegment();
    error BadData();
    error NotStatement(uint256 slot);

    /// @param vkCommitRoot the zk shrink key's single Merkle root (its `commit`)
    /// @param pcStart the key's pc_start (canonical)
    /// @param pvFirst `num_pv_elts()` of the shrink machine: how many public values machine.rs:1904 observes first
    /// @param zkmVkDigest the application key's `hash_koalabear()`
    /// @param vkRoot the prover's `recursion_vk_root`
    /// @param chipObs_ the chip observations of zk_verifier.rs:122-131 as 4-byte big-endian felts
    constructor(
        bytes32 vkCommitRoot,
        uint256 pcStart,
        uint256 pvFirst,
        uint256[8] memory zkmVkDigest,
        uint256[8] memory vkRoot,
        bytes memory chipObs_
    ) {
        require(pcStart < P && pvFirst <= NUM_PV && chipObs_.length % 4 == 0);
        VK_ROOT_HASH = vkCommitRoot;
        PC_START = pcStart;
        PV_FIRST = pvFirst;
        zkmVkA = _pack4(zkmVkDigest, 0);
        zkmVkB = _pack4(zkmVkDigest, 4);
        vkRootA = _pack4(vkRoot, 0);
        vkRootB = _pack4(vkRoot, 4);
        for (uint256 i; i < chipObs_.length; i += 4) {
            require(uint32(bytes4(_slice4(chipObs_, i))) < P);
        }
        chipObs = chipObs_;
        SHAPE = keccak256(abi.encode(bytes32("zk-shape-s0"), vkCommitRoot, pcStart, pvFirst, zkmVkDigest, vkRoot, keccak256(chipObs_)));
    }

    function _slice4(bytes memory b, uint256 i) private pure returns (bytes4 r) {
        assembly ("memory-safe") {
            r := mload(add(add(b, 32), i))
        }
    }

    function _pack4(uint256[8] memory v, uint256 at) private pure returns (bytes32 r) {
        for (uint256 i; i < 4; ++i) {
            require(v[at + i] < P);
            r |= bytes32(v[at + i] << (64 * (3 - i)));
        }
    }

    function _unpack(bytes32 a, bytes32 b) private pure returns (uint256[8] memory v) {
        for (uint256 i; i < 4; ++i) {
            v[i] = uint256(a >> (64 * (3 - i))) & 0xffffffffffffffff;
            v[4 + i] = uint256(b >> (64 * (3 - i))) & 0xffffffffffffffff;
        }
    }

    function zkmVkDigest() public view returns (uint256[8] memory) {
        return _unpack(zkmVkA, zkmVkB);
    }

    function vkRoot() public view returns (uint256[8] memory) {
        return _unpack(vkRootA, vkRootB);
    }

    /// @notice The statement vector for `digest` (zk.rs:169-193).
    function statement(bytes32 digest) public view returns (uint256[NUM_PV] memory pv) {
        uint256[8] memory zv = zkmVkDigest();
        uint256[8] memory vr = vkRoot();
        uint256[] memory h = new uint256[](49);
        for (uint256 i; i < 32; ++i) {
            pv[i] = uint8(digest[i]);
            h[8 + i] = pv[i];
        }
        for (uint256 i; i < 8; ++i) {
            pv[190 + i] = zv[i];
            pv[198 + i] = vr[i];
            h[i] = zv[i];
            h[41 + i] = vr[i];
        }
        // h[40] = exit code = 0
        pv[237] = 1; // is_complete
        pv[238] = 1; // contains_execution_shard
        uint256[8] memory d = ZkPoseidon2.hash(h);
        for (uint256 i; i < 8; ++i) {
            pv[240 + i] = d[i];
        }
    }

    function run(bytes32 digest, uint256 segment, bytes calldata ctx, bytes calldata data)
        external
        view
        returns (bytes memory next)
    {
        if (segment != 0 || ctx.length != 0) revert BadSegment();
        if (data.length != 4 * (2 * NUM_PV + 8)) revert BadData();
        uint256[NUM_PV] memory want = statement(digest);
        for (uint256 i; i < 2 * NUM_PV; ++i) {
            if (uint32(bytes4(data[4 * i:4 * i + 4])) != want[i % NUM_PV]) revert NotStatement(i);
        }

        uint256 t = ZkTranscript.init();
        ZkTranscript.observeHash(t, VK_ROOT_HASH);
        ZkTranscript.observe(t, PC_START);
        ZkTranscript.observe(t, 0);
        for (uint256 i; i < PV_FIRST; ++i) {
            ZkTranscript.observe(t, want[i]);
        }
        for (uint256 i; i < NUM_PV; ++i) {
            ZkTranscript.observe(t, want[i]);
        }
        for (uint256 i; i < 8; ++i) {
            uint256 c = uint32(bytes4(data[4 * (2 * NUM_PV + i):4 * (2 * NUM_PV + i) + 4]));
            if (c >= P) revert BadData();
            ZkTranscript.observe(t, c);
        }
        bytes memory obs = chipObs;
        for (uint256 i; i < obs.length; i += 4) {
            ZkTranscript.observe(t, uint32(_slice4(obs, i)));
        }
        next = ZkTranscript.save(t);
        for (uint256 i; i < 8; ++i) {
            next = bytes.concat(next, bytes4(uint32(want[240 + i])));
        }
        // the main commitment, for the opening's checks (zk_verifier.rs:229-243 main_original_commitment, :341-352 the bundle's
        // commitment): its 8 felts as they came, already checked below p
        next = bytes.concat(next, data[4 * 2 * NUM_PV:4 * 2 * NUM_PV + 32]);
    }

    /// @inheritdoc IZkStage
    function shape() external view returns (bytes32) {
        return SHAPE;
    }
}
