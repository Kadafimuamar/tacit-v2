// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IGateProofVerifier} from "./GateInterfaces.sol";
import {ZirenBlockVerifier, IZirenProofVerifier} from "./ZirenBlockVerifier.sol";

/// @title BridgeDualVerifier
/// @notice The proof verifier of a BridgeGate, plugged in through the `IGateProofVerifier` interface. A
///         statement is accepted only if both legs accept it, never one or the other (a prover picks the leg, so an OR is only as
///         strong as its weaker leg):
///
///           hash leg  a Ziren proof of the same guest program is one of a published batch. The batch guest
///                     (contracts/ziren/pool-s/batch) checks up to 256 Ziren proofs, each named by its program key and the
///                     SHA-256 of the values it committed, and commits one id for the set; the batch guest's own streaming
///                     shrink verifier (the pool's slow-mode stack, one stream for the batch program) has settled a complete
///                     proof that commits that id. Hash functions only: no curve, no ceremony.
///           BLS leg   the SP1 wrap proof of the same statement, checked by `BridgeSP1Verifier`
///                     (BLS12-381 Groth16 under the phase2-wrap ceremony key), through its `verifyProof` entry.
///
///         The two legs prove the same public values of the same Rust function (`cxfer_core::gate_relay::run_relay` and
///         `gate_mint::run_mint`), one built for SP1 and one for Ziren. The public values already carry the gate's `CHAIN_BINDING`
///         (keccak256(chainid, gate)), so a published proof is good for one gate only, and the gate's own replay guards
///         (`StaleReflectionDigest`, `AlreadyMinted`) stop a statement being used twice.
///
///         Why a batch. One publication on the stream is ten transactions and about 66 million gas. A Bitcoin block made to be
///         heavy takes hundreds of relay steps, and a publication a step would cost its sender little and the relayer billions
///         of gas. With the batch, one publication covers up to 256 statements, of either guest, in any order.
///
///         What travels in `proofBytes`: the statement's place in its batch, then the BLS proof.
///
///           uint16 count || uint16 index || the siblings from the leaf up to the root, 32 bytes each || the 512-byte BLS proof
///
///         The leaf is keccak256(0x00 || the guest's Ziren program key || sha256(publicValues)), a node keccak256(0x01 || left
///         || right) with an odd last node paired with itself, and the batch id keccak256(0x02 || uint256(count) || root):
///         what the batch guest computes and commits. `count` fixes how many siblings there are, so where the BLS proof starts
///         is not the sender's choice. The batch is published beforehand, by anyone, in the stream's own transactions (`begin`,
///         then nine `step` calls), and is a record that stays true: `verifyProof` reads it and never writes (a `view`, as the
///         gate calls it). There is no owner and no setter, and every pin is an argument fixed at construction. The only state
///         is the canary and the one switch below.
///
///         Fixed here, so a deployment cannot be mistaken for another: the BLS verifier's code hash; for each guest its SP1 program
///         key and its Ziren program key; the batch stream entry's address and code hash (`ZirenBlockVerifier` takes the entry
///         only if its code can run nothing but itself). The stream is bound to the batch program, and a leaf names the program
///         that made the statement, so a relay proof can never stand for a mint and no other program's proof for either.
///
///         What the batch adds to what is trusted: the batch guest, and Ziren's check of a proof inside a proof (a deferred
///         proof). That check holds each inner proof to the same recursion key root the stream pins and to being complete. It
///         does not look at the inner run's exit code; the two guests commit their values as their last act, after every check,
///         so a run that failed has committed nothing and matches no statement the gate can ask for.
///
///         Liveness is the price of the AND: a statement the hash leg cannot be given (a stream pinned wrong, a Ziren guest that
///         diverges from the SP1 one on some input, nobody able to prove it) cannot be accepted, and with no owner nothing can swap
///         the leg.
///
///         The one switch (`blsOff`, one way). A BLS leg that has stopped working, as after a fork that removed or repriced the
///         curve precompiles it calls, could accept nothing again, and the gate's escrow would stay where it is for good: the gate
///         has no other way out. So the verifier keeps a canary, one relay statement and its proof that the BLS leg accepted at
///         construction, and anyone may call `tripDead`: if the leg, given `CANARY_GAS`, no longer accepts the canary, `blsOff` is
///         set, and from then on a statement is accepted on the hash leg alone (after the branch `proofBytes` holds nothing, or
///         512 bytes that are not looked at). Nothing else sets it: a curve that is broken but still checked changes nothing here
///         (a forger of BLS proofs still needs the hash leg). The switch adds no safety: after it the gate rests on the Ziren
///         proof system, its stream verifier and the Ziren guests alone.
contract BridgeDualVerifier is IGateProofVerifier {
    /// Gas the BLS leg is given to answer the canary in `tripDead`. A leg that needs more than this reads as stopped.
    uint256 public constant CANARY_GAS = 4_000_000;
    /// What `tripDead` must have left when it calls the leg. A call forwards at most 63/64 of what is left, so the leg
    /// gets the whole `CANARY_GAS` only above 4,063,492 (plus the call's own cost); this is that with room to spare.
    uint256 public constant CANARY_FLOOR = 4_125_000;

    /// @notice The BLS12-381 SP1 wrap verifier every proof is also checked by (`BridgeSP1Verifier`).
    IGateProofVerifier public immutable BLS;
    /// @notice Its code hash, as it was when this verifier was made and stays.
    bytes32 public immutable BLS_CODEHASH;
    /// @notice On chain id 1 the BLS leg must be this code: `BridgeSP1Verifier` with the wrap ceremony's key, the code the
    ///         deploy pins. A leg that could be made to stop would let its maker throw the switch at will.
    bytes32 public constant BLS_RUNTIME = 0xebc5e74e70c3afa8123e969f9cea23a86a32f53939bef2137366cba79b30f2df;
    /// @notice The SP1 program keys the gate passes: the relay guest's (reflection batches) and the mint guest's.
    bytes32 public immutable RELAY_VKEY;
    /// The mint guest's SP1 program key.
    bytes32 public immutable MINT_VKEY;
    /// @notice The same two guests' Ziren program keys: the eight 32-bit words of the key's digest (`zkm_vk_digest`), big-endian,
    ///         first word first. A leaf of a batch names its statement's program by this.
    bytes32 public immutable RELAY_ZIREN_KEY;
    /// The mint guest's Ziren program key.
    bytes32 public immutable MINT_ZIREN_KEY;
    /// @notice The hash leg: the batch guest's Ziren stream behind `ZirenBlockVerifier`, which holds the entry and its code hash.
    ZirenBlockVerifier public immutable HASH_LEG;

    /// One way: once true, the BLS leg is no longer asked and the hash leg decides alone.
    bool public blsOff;
    /// The canary: the call `BLS.verifyProof(RELAY_VKEY, values, proof)` of one statement the leg accepted at construction.
    bytes internal canary_;

    /// The BLS leg has stopped working and is no longer asked (`tripDead`, called by `by`).
    event BlsLegOff(address indexed by);

    /// A zero or repeated program key (SP1 or Ziren), or a zero code hash.
    error BadConfig();
    /// The BLS verifier or the stream entry whose code hash is not the one given (or a BLS verifier with no code), or on
    /// chain id 1 a BLS code hash that is not `BLS_RUNTIME`.
    error WrongCode();
    /// A program key that is neither guest's.
    error WrongProgram();
    /// The hash leg has no settled batch holding this statement where the branch says (its SHA-256 is given), or `proofBytes`
    /// is not a branch followed by the BLS proof.
    error HashLegMissing(bytes32 digest);
    /// The BLS leg does not accept the canary given at construction.
    error BadCanary();
    /// `tripDead` with too little gas left to give the leg the whole `CANARY_GAS`.
    error LowGas();
    /// `tripDead` while the BLS leg still accepts the canary.
    error StillWorks();
    /// `tripDead` so deep in the call stack that the leg's own calls might not fit.
    error TooDeep();

    /// Fixes the BLS verifier, each guest's two keys and the batch stream entry, and holds the verifier and the entry to the
    /// code hash given; makes the `ZirenBlockVerifier` over the entry. `canaryValues` and `canaryProof` are a relay statement's
    /// public values and its BLS proof: kept as the canary only if the BLS verifier accepts them now, by the same bounded call
    /// `tripDead` makes.
    constructor(
        IGateProofVerifier bls,
        bytes32 blsCodehash,
        bytes32 relayVKey,
        bytes32 relayZirenKey,
        bytes32 mintVKey,
        bytes32 mintZirenKey,
        IZirenProofVerifier batchEntry,
        bytes32 batchEntryCodehash,
        bytes memory canaryValues,
        bytes memory canaryProof
    ) {
        if (relayVKey == 0 || mintVKey == 0 || relayVKey == mintVKey) revert BadConfig();
        // One batch holds both guests' statements: the Ziren key in the leaf is all that tells a relay from a mint.
        if (relayZirenKey == 0 || mintZirenKey == 0 || relayZirenKey == mintZirenKey) revert BadConfig();
        if (blsCodehash == 0 || batchEntryCodehash == 0) revert BadConfig();
        if (address(bls).code.length == 0 || address(bls).codehash != blsCodehash) revert WrongCode();
        if (block.chainid == 1 && blsCodehash != BLS_RUNTIME) revert WrongCode();
        if (address(batchEntry).codehash != batchEntryCodehash) revert WrongCode();
        BLS = bls;
        BLS_CODEHASH = blsCodehash;
        RELAY_VKEY = relayVKey;
        MINT_VKEY = mintVKey;
        RELAY_ZIREN_KEY = relayZirenKey;
        MINT_ZIREN_KEY = mintZirenKey;
        // The leg takes the entry only if the entry's code can run nothing but itself (BadEntry otherwise), and records the code hash.
        HASH_LEG = new ZirenBlockVerifier(batchEntry);
        bytes memory data = abi.encodeCall(IGateProofVerifier.verifyProof, (relayVKey, canaryValues, canaryProof));
        if (!_answers(address(bls), data)) revert BadCanary();
        canary_ = data;
    }

    /// @notice Accepts (returns) only if `proofBytes` places `publicValues`, under the guest `programVKey` names, in a batch the
    ///         hash leg has settled AND the BLS leg accepts the 512 bytes after the branch for the same key and values;
    ///         reverts otherwise. The hash leg is read first: hashing and a lookup, so a statement nobody has published costs
    ///         the caller little. Once `blsOff` is set the BLS leg is not asked: after the branch there is nothing, or 512
    ///         bytes that are not looked at (a statement sent before the switch still lands after it).
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view {
        bytes32 digest = sha256(publicValues);
        (bool settled, uint256 at) = _placed(_zirenKey(programVKey), digest, proofBytes);
        uint256 tail = proofBytes.length - at;
        bool off = blsOff;
        if (!settled || (tail != 512 && !(off && tail == 0))) revert HashLegMissing(digest);
        if (!off) BLS.verifyProof(programVKey, publicValues, proofBytes[at:]);
    }

    /// @notice The id of the batch of `count` statements with Merkle root `root`: keccak256(0x02 || uint256(count) || root),
    ///         the 32 bytes the batch guest commits as its public values.
    function batchId(uint256 count, bytes32 root) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x02), count, root));
    }

    /// @notice The leaf of a statement in a batch: keccak256(0x00 || the Ziren program key || sha256 of the public values).
    function leafOf(bytes32 zirenKey, bytes32 valuesDigest) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), zirenKey, valuesDigest));
    }

    /// `proof` starts with uint16 count || uint16 index || the siblings from the leaf up to the root, 32 bytes each (the
    /// sibling of an odd last node is the node itself). `settled` is true when the leaf of (`zirenKey`, `digest`) at `index`
    /// of a batch of `count` leaves gives a root whose batch id the hash leg has a settled proof for; `at` is where the
    /// branch ends (the length of `proof` when it is not a whole branch, so the caller sees no tail).
    function _placed(bytes32 zirenKey, bytes32 digest, bytes calldata proof) internal view returns (bool settled, uint256 at) {
        at = proof.length;
        if (proof.length < 4) return (false, at);
        uint256 n = uint16(bytes2(proof[:2]));
        uint256 i = uint16(bytes2(proof[2:4]));
        if (i >= n || n > 256) return (false, at);
        bytes32 h = leafOf(zirenKey, digest);
        uint256 p = 4;
        for (uint256 w = n; w > 1; w = (w + 1) / 2) {
            if (p + 32 > proof.length) return (false, at);
            bytes32 sibling = bytes32(proof[p:p + 32]);
            if ((i ^ 1) >= w && sibling != h) return (false, at);
            h = i % 2 == 0 ? _node(h, sibling) : _node(sibling, h);
            i >>= 1;
            p += 32;
        }
        return (HASH_LEG.verify(abi.encodePacked(batchId(n, h)), ""), p);
    }

    function _node(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }

    /// @notice Stops asking the BLS leg, for good, when it has stopped working: given `CANARY_GAS`, it no longer accepts the
    ///         canary, the statement it accepted at construction. Anyone may call, with nothing but gas. Reverts `LowGas` unless
    ///         `CANARY_FLOOR` gas is left when the leg is called (so no caller can make a working leg fail by starving it),
    ///         `TooDeep` unless two further calls fit under this one (so none can by standing at the EVM's call-depth limit),
    ///         and `StillWorks` while the leg accepts. The leg accepts as it does for the gate: the call returns (it reverts on
    ///         a proof it refuses) and the leg has code; a revert and running out of the gas given are both "stopped". Once
    ///         off, a further valid call changes nothing.
    function tripDead() external {
        bytes memory data = canary_;
        if (!_fits(1)) revert TooDeep();
        if (gasleft() < CANARY_FLOOR) revert LowGas();
        if (_answers(address(BLS), data)) revert StillWorks();
        if (blsOff) return;
        blsOff = true;
        emit BlsLegOff(msg.sender);
    }

    /// @notice The canary: the call data `tripDead` gives the BLS leg.
    function canary() external view returns (bytes memory) {
        return canary_;
    }

    /// True when `n` further calls fit under this one (the EVM refuses a call past a depth of 1,024). `tripDead` asks
    /// for one more under its own call here, two in all: the BLS leg is called from `tripDead` and calls its precompiles
    /// from there, so the canary is only run where both of those calls can be made.
    function fits(uint256 n) external view returns (bool) {
        return n == 0 || _fits(n - 1);
    }

    /// Whether a call to `fits(n)` on this contract, one frame down, answers true.
    function _fits(uint256 n) private view returns (bool ok) {
        bytes memory data = abi.encodeCall(this.fits, (n));
        assembly ("memory-safe") {
            let s := staticcall(gas(), address(), add(data, 32), mload(data), 0, 32)
            ok := and(s, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
    }

    /// Whether `leg`, given `CANARY_GAS`, takes `data` as the gate's call takes a proof: the call returns and `leg` has code
    /// (a call to an address without code returns having run nothing, and `verifyProof` above refuses to make it).
    function _answers(address leg, bytes memory data) private view returns (bool works) {
        uint256 give = CANARY_GAS;
        assembly ("memory-safe") {
            works := staticcall(give, leg, add(data, 32), mload(data), 0, 0)
        }
        if (leg.code.length == 0) works = false;
    }

    /// @notice Whether `branch` (uint16 count || uint16 index || siblings, nothing after) places `publicValues`, under the guest
    ///         `programVKey` names, in a batch the hash leg has settled. For provers and deploy checks: it is half of what
    ///         `verifyProof` needs.
    function hashLegSettled(bytes32 programVKey, bytes calldata publicValues, bytes calldata branch) external view returns (bool) {
        (bool settled, uint256 at) = _placed(_zirenKey(programVKey), sha256(publicValues), branch);
        return settled && at == branch.length;
    }

    /// The Ziren program key of the guest `programVKey` names; reverts `WrongProgram` for any other key.
    function _zirenKey(bytes32 programVKey) internal view returns (bytes32) {
        if (programVKey == RELAY_VKEY) return RELAY_ZIREN_KEY;
        if (programVKey == MINT_VKEY) return MINT_ZIREN_KEY;
        revert WrongProgram();
    }
}
