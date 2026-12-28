// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// A hash leg: `verify` is true only when `proof` is a complete proof whose committed values are `publicValues`.
interface IBlockVerifier {function verify(bytes calldata publicValues,bytes calldata proof) external view returns(bool);}

/// @notice The entry of a Ziren compact shrink verifier: true only for a complete proof whose committed values hash (SHA-256)
///         to `expectedOutputDigest`, under the program key fixed in it. The streaming build (`ZkStreamBase`), which the
///         pinned Ziren needs under the 16,777,216-gas transaction cap and the public mempool's size limit, settles a proof
///         first over several transactions (`begin`, then `step` k = 0 up to `STEPS() - 1`), and its `verify` ignores
///         `proofPacket` and reads only what they recorded.
interface IZirenProofVerifier {
    function verify(bytes calldata proofPacket, bytes32 expectedOutputDigest) external view returns (bool);
}

/// @title ZirenBlockVerifier
/// @notice The hash leg of a Ziren zk shrink stream (`DualMode`'s slow mode, and `BridgeDualVerifier`'s one hash leg, a batch stream
///         that serves both bridge guests):
///         a proof is Ziren's compact shrink of one program, hashes only and no curve anywhere, checked by the entry that
///         fixes the program's key. The program commits its public values as they are, so the digest is SHA-256 of
///         `publicValues`.
///
///         The entry is fixed for good and anyone can see which it is: this leg records its code hash (`SHRINK_CODEHASH`; the
///         deploy script holds it to the pinned stream's). The constructor refuses an entry that could run someone else's code
///         or remove itself: no code, a first byte 0xef (an EIP-7702 delegation, which its account could point elsewhere), or
///         any reachable DELEGATECALL, CALLCODE or SELFDESTRUCT. What the code hash does not show: that the entry has no owner
///         or setter and that the modules it calls are fixed (review the code the hash names), and its storage (an entry made
///         by init code that wrote "verified" records shows the same code; only its creation shows what it began with). The
///         scan reads the entry's own code only: code it creates, or calls at an address it keeps in storage, is for the
///         review of that code.
contract ZirenBlockVerifier is IBlockVerifier {
    /// @notice The shrink verifier entry every proof is checked by.
    IZirenProofVerifier public immutable SHRINK;
    /// @notice The shrink entry's code hash, as it was when this leg was made and stays.
    bytes32 public immutable SHRINK_CODEHASH;

    /// The entry has no code, starts with 0xef, or can reach a DELEGATECALL, CALLCODE or SELFDESTRUCT.
    error BadEntry();

    /// Fixes `shrink` as the entry and records its code hash; reverts BadEntry for an entry the scan refuses.
    constructor(IZirenProofVerifier shrink) {
        bytes memory code = address(shrink).code;
        if (code.length == 0 || code[0] == 0xef || !_runsOnlyItself(code)) revert BadEntry();
        SHRINK = shrink;
        SHRINK_CODEHASH = address(shrink).codehash;
    }

    /// @notice True when `proof` is a settled, complete proof whose committed values are `publicValues`; false when the entry
    ///         answers false or reverts. A reply that is not an ABI-encoded bool reverts here.
    function verify(bytes calldata publicValues, bytes calldata proof) external view returns (bool) {
        try SHRINK.verify(proof, sha256(publicValues)) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @dev Whether no DELEGATECALL, CALLCODE or SELFDESTRUCT in `code` can run. The code is read as the EVM reads it, instruction by
    ///      instruction from the start, a PUSH's data being no instruction; after a STOP, JUMP, RETURN, REVERT or INVALID nothing runs
    ///      until the next JUMPDEST (no jump lands anywhere else), so data placed there is not read as code. PUSH1 to PUSH32
    ///      are the only instructions followed by data in the code this is run over (the stream entry as compiled for this
    ///      deployment). Code compiled for a fork that has other such instructions (EIP-8024's DUPN, SWAPN and EXCHANGE)
    ///      would need their data skipped too: this scan is not for such code.
    function _runsOnlyItself(bytes memory code) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            ok := 1
            let live := 1
            let end := add(add(code, 32), mload(code))
            for { let p := add(code, 32) } lt(p, end) { p := add(p, 1) } {
                let op := byte(0, mload(p))
                if eq(op, 0x5b) { live := 1 }
                if live {
                    if or(or(eq(op, 0xf4), eq(op, 0xf2)), eq(op, 0xff)) {
                        ok := 0
                        break
                    }
                    if or(or(iszero(op), eq(op, 0x56)), or(eq(op, 0xf3), or(eq(op, 0xfd), eq(op, 0xfe)))) { live := 0 }
                }
                // PUSH1 to PUSH32: their data follows
                if and(gt(op, 0x5f), lt(op, 0x80)) { p := add(p, sub(op, 0x5f)) }
            }
        }
    }
}

