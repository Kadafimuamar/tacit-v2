// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IZkStage} from "./IZkStage.sol";

/// @title ZkWhirStage (slot S5)
/// @notice The hiding WHIR opening of the c7e7058 zk shrink verifier (`verify_zk_whir_rounds`, crates/pcs/src/whir/zk.rs:1096-1505),
///         in four segments, each its own contract (whir/ZkWhirSeg0..3; their shared schedule and carried layout: whir/ZkWhirBase):
///         segment 0 the batch and stage 0 (the input openings), 1 stage 1 and the aux side of stages 0 and 1, 2 stage 2, 3 the
///         final stage and the final weight. This contract only routes `run` to the segment's contract (STATICCALL, `view`).
contract ZkWhirStage is IZkStage {
    IZkStage public immutable SEG0;
    IZkStage public immutable SEG1;
    IZkStage public immutable SEG2;
    IZkStage public immutable SEG3;
    bytes32 internal immutable SHAPE;

    error BadSegment();
    error SegmentShape();

    /// @dev The four segments must share one Params (one schedule, one carried layout): their shapes must be equal.
    constructor(IZkStage[4] memory s) {
        (SEG0, SEG1, SEG2, SEG3) = (s[0], s[1], s[2], s[3]);
        bytes32 h = s[0].shape();
        if (s[1].shape() != h || s[2].shape() != h || s[3].shape() != h) revert SegmentShape();
        SHAPE = keccak256(abi.encode(bytes32("zk-shape-s5"), h));
    }

    function run(bytes32 digest, uint256 segment, bytes calldata ctx, bytes calldata data) external view returns (bytes memory) {
        IZkStage s = segment == 0 ? SEG0 : segment == 1 ? SEG1 : segment == 2 ? SEG2 : segment == 3 ? SEG3 : IZkStage(address(0));
        if (address(s) == address(0)) revert BadSegment();
        return s.run(digest, segment, ctx, data);
    }

    /// @inheritdoc IZkStage
    function shape() external view returns (bytes32) {
        return SHAPE;
    }
}
