// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// The proof verifier the gate calls: `verifyProof` reverts unless `proofBytes` proves `publicValues` under `programVKey`.
interface IGateProofVerifier {
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view;
}

/// The Bitcoin header relay as the gate reads it.
interface IGateRelay {
    /// The relay's current tip.
    function tip() external view returns (bytes32);
    /// The parent of `blockHash` as the relay stores it; 0 if it stores none.
    function blockParent(bytes32 blockHash) external view returns (bytes32);
    /// The height of `blockHash`; 0 if the relay holds none for it.
    function blockHeight(bytes32 blockHash) external view returns (uint256);
    /// The block at `height` on the chain that ends at `blockHash` (itself at its own height); 0 if the relay holds no height for
    /// `blockHash`, or `height` is above it or below the relay's checkpoint.
    function ancestorAt(bytes32 blockHash, uint256 height) external view returns (bytes32);
    /// The Ethereum block since which `blockHash` has been continuously on the canonical chain; 0 if it is not on it now. May be
    /// a future block: the relay dates blocks it took in after falling behind to the end of a quarantine.
    function canonicalSince(bytes32 blockHash) external view returns (uint256);
}

// How far below the settled anchor a batch tip may sit (about two weeks of Bitcoin blocks); also the most one recovery walk
// takes.
uint256 constant GATE_REFLECTION_MAX_LAG = 2016;

/// The recovery state a lagging lane keeps: `checkpoint`, a block on the parent chain of a settled anchor that a batch tip
/// may anchor to in place of that anchor; `anchor`, the settled anchor it was walked from; and `cursor` with `cursorAnchor`,
/// the walk in progress toward the next checkpoint and the settled anchor that walk started from (both zero when no walk is
/// open). The gate keeps it; `IGateAncestry` only computes on it.
struct Ancestry {
    bytes32 checkpoint;
    bytes32 anchor;
    bytes32 cursor;
    bytes32 cursorAnchor;
}

/// The Bitcoin-ancestry checks and the lagging-lane recovery walk, apart from the gate so the gate fits one transaction on a
/// chain that prices code by the byte. Every function is a view over the relay and the arguments: the gate passes its own
/// state in and keeps what comes back, so nobody calling this contract can change any gate's state, and a different
/// implementation could only break the gate it was deployed with, never another.
interface IGateAncestry {
    /// True iff `tip` may anchor a batch while the gate holds `checkpoint` (reached from `anchor`): within the lag of `settled`,
    /// or within the lag below `checkpoint` with `anchor` itself within the lag of, and an ancestor of, `settled`.
    function anchored(IGateRelay relay, bytes32 tip, bytes32 settled, bytes32 checkpoint, bytes32 anchor)
        external
        view
        returns (bool);

    /// True iff `h` is `matured` or within `limit` parents of it, and has stood buried on the relay's canonical chain since
    /// Ethereum block `notAfter` or earlier. The date read is that of the block that confirms `h`: the canonical block as
    /// far above `h` as the relay's tip is above `matured` (the gate passes the matured anchor of the moment). False for a
    /// block the relay holds no height or no date for.
    function stood(IGateRelay relay, bytes32 h, bytes32 matured, uint256 limit, uint256 notAfter) external view returns (bool);

    /// The relay's tip walked back `confirmations` parents. Reverts if the relay holds no such block.
    function maturedAnchor(IGateRelay relay, uint256 confirmations) external view returns (bytes32);

    /// The recovery state after one more walk of at most `maxSteps` parents from `settled` toward the height
    /// `GATE_REFLECTION_MAX_LAG` above the height of `lastReflected`.
    function advance(IGateRelay relay, bytes32 lastReflected, bytes32 settled, Ancestry calldata a, uint256 maxSteps)
        external
        view
        returns (Ancestry memory);
}
