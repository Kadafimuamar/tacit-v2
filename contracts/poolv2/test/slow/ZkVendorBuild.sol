// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

// BUILD ONLY. Names every vendored zk-stages contract so forge compiles them (via-IR, per foundry.toml's compilation_restrictions).
// vendor/zk-stages-4e76d7aa8 is that commit's contracts/starfish/src/zk with three files that are not the commit's: ZkShrinkStream.sol,
// generated here for the pool's guest and plan (tools/pool-v2/gen-pool-stream.sh), and two hardening edits, in ZkZerocheckStage's
// machine check and ZkJagged.offsetEqSum's bounds. Its SHA256SUMS lists the files as they are here. The deploy script (ZkStack.sol) and the slow-mode tests never import
// them: they deploy the compiled artifacts with vm.getCode, so the pool's own contracts stay on the default pipeline.
import {ZkShrinkStream} from "../../vendor/zk-stages-4e76d7aa8/src/zk/ZkShrinkStream.sol";
import {ZkStatementStage} from "../../vendor/zk-stages-4e76d7aa8/src/zk/ZkStatementStage.sol";
import {ZkGkrStage} from "../../vendor/zk-stages-4e76d7aa8/src/zk/ZkGkrStage.sol";
import {ZkZerocheckStage} from "../../vendor/zk-stages-4e76d7aa8/src/zk/ZkZerocheckStage.sol";
import {ZkReductionStage} from "../../vendor/zk-stages-4e76d7aa8/src/zk/ZkReductionStage.sol";
import {ZkJaggedEvalStage} from "../../vendor/zk-stages-4e76d7aa8/src/zk/ZkJaggedEvalStage.sol";
import {ZkWhirStage} from "../../vendor/zk-stages-4e76d7aa8/src/zk/ZkWhirStage.sol";
import {ZkWhirSeg0} from "../../vendor/zk-stages-4e76d7aa8/src/zk/whir/ZkWhirSeg0.sol";
import {ZkWhirSeg1} from "../../vendor/zk-stages-4e76d7aa8/src/zk/whir/ZkWhirSeg1.sol";
import {ZkWhirSeg2} from "../../vendor/zk-stages-4e76d7aa8/src/zk/whir/ZkWhirSeg2.sol";
import {ZkWhirSeg3} from "../../vendor/zk-stages-4e76d7aa8/src/zk/whir/ZkWhirSeg3.sol";
