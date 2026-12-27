// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IPoolV2Verifier} from "./ShieldedPoolV2.sol";
import {IZirenProofVerifier, ZirenBlockVerifier} from "./ZirenBlockVerifier.sol";

/// @title DualMode
/// @notice One pool verifier, two ways to prove the same spend, and a third once the first is off. Every note of the pool
///         can be spent through any of them: each proves pool v2's one spend relation (transact.circom) for the same eight
///         public words against the pool's one root history, and the pool keeps the one nullifier set, so a note spent in
///         one mode is spent in all. The spender's device makes two proofs of a spend: a BLS12-381 Groth16 proof and a
///         garnish v2 packet (hash-based).
///
///           proof = 0x00 || fast:  512-byte BLS12-381 Groth16 proof || garnish v2 packet (both checked here)
///           proof = 0x01 || slow:  uint16 count || uint16 index || bottom-up siblings, to a batch published here for
///                                 the calling pool, || the spend's 512-byte BLS12-381 Groth16 proof (checked here)
///                                 until fast mode is off. The batch program (Ziren zk shrink, no curve) verified the
///                                 spend's garnish v2 packet; it is never handed a witness
///           proof = 0x02 || alone: the garnish v2 packet by itself, taken only once fast mode is off
///
///         While the BLS leg works, every spend, through either door, needs the Groth16 proof checked here and the garnish
///         packet checked (here, or by the batch program): a note is taken only by forging both for the same false
///         spend. No failure of the curve alone, of the garnish alone, of Ziren or of the batch program takes a note,
///         and nothing lets anyone drop the Groth16 proof because the curve is weak: a broken curve changes nothing here.
///
///         Fast mode is switched off for good, by anyone, in one case only: the BLS leg has stopped working
///         (`tripDead`). It no longer accepts, within `CANARY_GAS`, the one proof it accepted at construction, as after
///         a fork that removed or repriced its precompiles. Without this the pool's notes could not be spent at all from
///         that day. Slow mode cannot be switched off. Nothing here has an owner, a setter or an upgrade.
///
///         Once fast mode is off no BLS proof can be checked and none is asked for: a slow spend is its branch alone, and
///         the packet the device made is taken alone, so a spender then needs no batch and no prover but its own device.
///         From the switch on, every spend rests on the garnish (directly, or through a batch whose program accepts what
///         the garnish accepts) and a batch also on Ziren. The switch adds no safety: it only keeps the pool spendable
///         where the curve can no longer be checked.
contract DualMode is IPoolV2Verifier {
    /// The first byte of a fast proof.
    uint8 public constant FAST = 0;
    /// The first byte of a slow proof.
    uint8 public constant SLOW = 1;
    /// The first byte of a garnish packet sent alone: taken only once `fastOff` is set.
    uint8 public constant ALONE = 2;

    /// Slow mode's batch profile: the string the fri72 guest commits batch ids under (the id also binds the chain, this
    /// contract's address, the pool, the count and the root, so a batch made for any other verifier never publishes here).
    /// v2 names the program that verifies each spend's garnish v2 packet.
    bytes32 public constant PROFILE = keccak256("Tacit/PoolV2/FRI72/v2");
    /// The code hash of the garnish v2 program (FRI32G23) that checks a packet here, in a fast proof and alone:
    /// keccak256 of smoke/garnish.bin (garnish/pins.json `runtime_keccak`).
    bytes32 public constant GARNISH_RUNTIME = 0xa51445daf63ded3eb032e45644c0256e875f32b0816fa19e9eadf5696677e685;
    /// The runtime code hash of the ceremony's Groth16 verifier (src/TransactVerifier.sol, from the key sealed 2026-12-16).
    /// On Ethereum mainnet the BLS leg must be exactly this code, so no other key's verifier, and no account that
    /// delegates its code, can stand there. On any other chain the leg only has to have code: a test network's
    /// deployment may use the development key's verifier, and this contract then says nothing about which key it has.
    bytes32 public constant BLS_RUNTIME = 0x730bf1fd57bde661f478b176096b47898dc2589f4dfa049224e31886d374ab8f;
    /// 512-byte BLS proof + the largest garnish v2 packet (123,964 bytes: no shared Merkle node below the top seven levels).
    uint256 public constant FAST_MAX_PROOF = 124476;
    /// The largest garnish v2 packet: `FAST_MAX_PROOF` less the BLS proof.
    uint256 public constant MAX_PACKET = 123964;
    /// The longest slow proof after its tag: count, index, eight siblings and the 512-byte BLS proof.
    uint256 public constant SLOW_MAX_PROOF = 772;
    /// What the BLS leg is given to verify the canary, in `tripDead` and at construction: over ten times what one check
    /// costs at deployment.
    uint256 public constant CANARY_GAS = 4_000_000;
    /// What `tripDead` must have left when it calls the leg. A call forwards at most 63/64 of what is left, so the leg
    /// gets the whole `CANARY_GAS` only above 4,063,492 (plus the call's own cost); this is that with room to spare.
    uint256 public constant CANARY_FLOOR = 4_125_000;

    /// The BLS leg: the Groth16 verifier that checks a spend's 512-byte proof, fast or slow, until fast mode is off.
    IPoolV2Verifier public immutable bls;
    /// The garnish v2 program (code hash `GARNISH_RUNTIME`): checks the packet of a fast proof and of a packet sent alone.
    address public immutable garnish;
    /// Slow mode's hash-only leg (made here over the pinned zk shrink stream).
    ZirenBlockVerifier public immutable slow;

    /// Slow-mode batches published here, by id (the id binds PROFILE, the chain, this contract, the pool, the count and the root).
    mapping(bytes32 => bool) public accepted;
    /// One way: once true, for good, a fast proof is refused, a packet alone is taken and a slow proof needs no BLS proof.
    /// Only `tripDead` sets it.
    bool public fastOff;
    /// The canary: one 512-byte Groth16 proof and its eight words that the BLS leg accepted at construction, kept here so
    /// that `tripDead` needs nothing brought to it. Written by the constructor and never again (`canary` reads them).
    bytes internal canaryProof_;
    uint256[8] internal canaryPub_;

    /// The batch of `leaves` (its leaf hashes, in order) was published for `pool` under `id`. A spend of one leaf needs the
    /// others for its branch; they are here whoever sent the call, a contract included.
    event Published(bytes32 indexed id, address indexed pool, bytes32[] leaves);
    /// The BLS leg no longer accepts the canary: `by` called `tripDead`.
    event FastModeOff(address indexed by);

    /// The constructor's BLS leg has no code.
    error BadConfig();
    /// A code hash is not the one required: the BLS leg's on chain id 1, the garnish's or the entry's (constructor), or the
    /// entry's has changed since (`publish`).
    error WrongRuntime();
    /// `publish`: not 1 to 256 leaves, or `pool` has no code.
    error BadBatch();
    /// `publish`: the batch's id is already recorded.
    error AlreadyPublished();
    /// `publish`: the entry has settled no proof that commits the batch's id.
    error Unverified();
    /// The constructor's canary is not 512 bytes, is not accepted by the BLS leg, or (chain id 1) has a zero word.
    error BadCanary();
    /// `tripDead`: less than `CANARY_FLOOR` gas is left for the BLS leg's call.
    error LowGas();
    /// `tripDead`: the BLS leg still accepts the canary.
    error StillWorks();
    /// `tripDead`: two further calls do not fit under this one.
    error TooDeep();

    /// `garnish_` must have the code `GARNISH_RUNTIME` and, on chain id 1, `bls_` the code `BLS_RUNTIME`; `entry` is the zk
    /// shrink stream's entry, whose code hash must be `runtimeHash` (the slow leg is made over it here).
    /// `canaryProof` (512 bytes) and `canaryPub` are one real spend proof of `bls_`'s key and its eight words: the BLS
    /// leg must accept them here, by the same call `tripDead` makes, or the deploy reverts. The verifier only does work
    /// for the words that are not zero, so a canary with all eight words set runs the dearest check any spend runs: on
    /// chain id 1 a canary with a zero word is refused.
    constructor(
        IPoolV2Verifier bls_,
        address garnish_,
        IZirenProofVerifier entry,
        bytes32 runtimeHash,
        bytes memory canaryProof,
        uint256[8] memory canaryPub
    ) {
        if (address(bls_).code.length == 0) revert BadConfig();
        if (block.chainid == 1 && address(bls_).codehash != BLS_RUNTIME) revert WrongRuntime();
        if (garnish_.codehash != GARNISH_RUNTIME) revert WrongRuntime();
        if (runtimeHash == bytes32(0) || address(entry).codehash != runtimeHash) revert WrongRuntime();
        if (block.chainid == 1) {
            for (uint256 i; i < 8; i++) {
                if (canaryPub[i] == 0) revert BadCanary();
            }
        }
        if (
            canaryProof.length != 512
                || !_answers(address(bls_), abi.encodeCall(IPoolV2Verifier.verifyProof, (canaryProof, canaryPub)))
        ) revert BadCanary();
        bls = bls_;
        garnish = garnish_;
        slow = new ZirenBlockVerifier(entry);
        canaryProof_ = canaryProof;
        canaryPub_ = canaryPub;
    }

    /// The canary's proof and its eight words.
    function canary() external view returns (bytes memory proof, uint256[8] memory pub) {
        return (canaryProof_, canaryPub_);
    }

    /// @notice The first byte of `proof` is the mode: `FAST`, `SLOW` or `ALONE`. An empty proof or any other first byte is
    ///         refused; so is a fast proof once `fastOff` is set, and a packet alone until then. The calling pool enforces
    ///         root membership, extHash and nullifier freshness for every mode.
    function verifyProof(bytes calldata proof, uint256[8] calldata pub) external view returns (bool) {
        if (proof.length == 0) return false;
        uint8 mode = uint8(proof[0]);
        if (mode == FAST) return !fastOff && _fast(proof[1:], pub);
        if (mode == SLOW) return _slow(proof[1:], pub);
        if (mode == ALONE) return fastOff && _garnish(proof[1:], pub);
        return false;
    }

    /// BLS on the first 512 bytes, then the garnish on the eight words || the rest (both must accept).
    function _fast(bytes calldata proof, uint256[8] calldata pub) internal view returns (bool) {
        if (proof.length <= 512 || proof.length > FAST_MAX_PROOF || !bls.verifyProof(proof[:512], pub)) return false;
        return _garnish(proof[512:], pub);
    }

    /// The garnish on the eight words || `packet`: its answer counts only as exactly one 32-byte word equal to 1. An
    /// empty packet and one over `MAX_PACKET` are refused here.
    function _garnish(bytes calldata packet, uint256[8] calldata pub) internal view returns (bool valid) {
        if (packet.length == 0 || packet.length > MAX_PACKET) return false;
        address target = garnish;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, pub, 256)
            calldatacopy(add(ptr, 256), packet.offset, packet.length)
            let ok := staticcall(gas(), target, ptr, add(packet.length, 256), 0, 32)
            valid := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
    }

    /// `proof` is uint16 count || uint16 index || the siblings from the leaf up to the root, 32 bytes each (the sibling of an odd
    /// last node is the node itself), then the tail. True when the leaf keccak(0x00 || pub) at `index` of a batch of `count`
    /// leaves with that root was published here for msg.sender, the calling pool, and the tail is right: until fast mode
    /// is off the tail must be the spend's 512-byte BLS proof and the BLS leg must accept it for `pub`; once it is off the
    /// tail is nothing, or 512 bytes that are not looked at (a slow spend sent before the switch still lands after it).
    /// `count` fixes how many siblings there are, so where the tail starts is not the sender's choice.
    function _slow(bytes calldata proof, uint256[8] calldata pub) internal view returns (bool) {
        if (proof.length < 4 || proof.length > SLOW_MAX_PROOF) return false;
        uint256 n = uint16(bytes2(proof[:2]));
        uint256 i = uint16(bytes2(proof[2:4]));
        if (i >= n || n > 256) return false;
        bytes32 h = keccak256(abi.encodePacked(bytes1(0), pub));
        uint256 p = 4;
        for (uint256 w = n; w > 1; w = (w + 1) / 2) {
            if (p + 32 > proof.length) return false;
            bytes32 sibling = bytes32(proof[p:p + 32]);
            if ((i ^ 1) >= w && sibling != h) return false;
            h = i % 2 == 0 ? _node(h, sibling) : _node(sibling, h);
            i >>= 1;
            p += 32;
        }
        uint256 tail = proof.length - p;
        bool off = fastOff;
        if (tail != 512 && !(off && tail == 0)) return false;
        if (!accepted[idFor(msg.sender, n, h)]) return false;
        return off || bls.verifyProof(proof[p:], pub);
    }

    /// The id of the batch of `count` leaves with Merkle root `root` published for `pool`: keccak256(abi.encode(PROFILE,
    /// block.chainid, address(this), pool, count, root)). The slow guest commits this id as the proof's public values.
    function idFor(address pool, uint256 count, bytes32 root) public view returns (bytes32) {
        return keccak256(abi.encode(PROFILE, block.chainid, address(this), pool, count, root));
    }

    function _node(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }

    /// @notice Publishes the batch whose leaf hashes are `original` for `pool`; anyone may call. The guest computes each leaf as
    ///         keccak256(0x00 || the statement's eight public words); the root folds the leaves with keccak256(0x01 || left ||
    ///         right), an odd last node paired with itself. The batch's id (`idFor`) is recorded in `accepted` once the zk shrink
    ///         entry has settled a proof that commits that id; `receipt` goes to the entry unchanged (the pinned stream entry
    ///         ignores it and reads only what its settled run recorded, so any `receipt` works). Reverts: `BadBatch` unless
    ///         there are 1 to 256 leaves and `pool` has code, `AlreadyPublished` if the id is recorded, `WrongRuntime` if the
    ///         entry's code hash is not the one recorded at construction, `Unverified` if the entry does not accept. The leaves
    ///         are carried in `Published`.
    function publish(address pool, bytes32[] calldata original, bytes calldata receipt) external {
        uint256 n = original.length;
        if (n == 0 || n > 256 || pool.code.length == 0) revert BadBatch();
        bytes32[] memory leaves = original;
        for (uint256 w = n; w > 1; w = (w + 1) / 2) {
            for (uint256 i; i < w; i += 2) {
                leaves[i / 2] = _node(leaves[i], leaves[i + 1 < w ? i + 1 : i]);
            }
        }
        bytes32 id = idFor(pool, n, leaves[0]);
        if (accepted[id]) revert AlreadyPublished();
        if (address(slow.SHRINK()).codehash != slow.SHRINK_CODEHASH()) revert WrongRuntime();
        if (!slow.verify(abi.encodePacked(id), receipt)) revert Unverified();
        accepted[id] = true;
        emit Published(id, pool, original);
    }

    /// @notice Turns fast mode off for good when the BLS leg has stopped working: given `CANARY_GAS`, it no longer accepts
    ///         the canary, the proof it accepted at construction. Anyone may call, with nothing but gas. Reverts `LowGas`
    ///         unless `CANARY_FLOOR` gas is left when the leg is called (so no caller can make a working leg fail by starving
    ///         it), and `StillWorks` while the leg answers true. The leg's answer counts only as exactly one 32-byte word
    ///         equal to 1: a revert, a wrong size, any other word and running out of the gas given are all "stopped".
    ///         Reverts `TooDeep` unless two further calls fit under this one (`fits`), so no caller can make a working
    ///         leg fail by standing at the EVM's call-depth limit. Once off, a further valid call changes nothing.
    function tripDead() external {
        bytes memory data = abi.encodeCall(IPoolV2Verifier.verifyProof, (canaryProof_, canaryPub_));
        if (!_fits(1)) revert TooDeep();
        if (gasleft() < CANARY_FLOOR) revert LowGas();
        if (_answers(address(bls), data)) revert StillWorks();
        if (fastOff) return;
        fastOff = true;
        emit FastModeOff(msg.sender);
    }

    /// True when `n` further calls fit under this one (the EVM refuses a call past a depth of 1,024). `tripDead` asks
    /// for one more under its own call here, two in all: the BLS leg is called from `tripDead` and calls its precompiles
    /// from there, so the canary is only run where both of those calls can be made. Without this a caller standing at
    /// the depth limit makes the leg's precompile calls fail, and a leg that works reads as stopped.
    function fits(uint256 n) external view returns (bool) {
        return n == 0 || _fits(n - 1);
    }

    function _fits(uint256 n) private view returns (bool ok) {
        bytes memory data = abi.encodeCall(this.fits, (n));
        assembly ("memory-safe") {
            let s := staticcall(gas(), address(), add(data, 32), mload(data), 0, 32)
            ok := and(s, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
    }

    /// Whether `leg`, given `CANARY_GAS`, answers `data` with exactly one word equal to 1.
    function _answers(address leg, bytes memory data) private view returns (bool works) {
        uint256 give = CANARY_GAS;
        assembly ("memory-safe") {
            let ok := staticcall(give, leg, add(data, 32), mload(data), 0, 32)
            works := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
    }
}
