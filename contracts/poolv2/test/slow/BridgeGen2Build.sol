// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

// BUILD ONLY (as ZkVendorBuild.sol is). Names the generated stream of the bridge's batch guest (vendor/bridge-gen2) so forge compiles
// it; the landing code (script/BridgeGen2Land.sol) deploys the compiled artifact with vm.getCode and never imports it.
import {ZkShrinkStreamBatch} from "../../vendor/bridge-gen2/ZkShrinkStreamBatch.sol";
