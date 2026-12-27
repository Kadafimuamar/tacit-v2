// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {CodePins} from "../script/CodePins.sol";
import {DeployPoolV2} from "../script/DeployPoolV2.s.sol";
import {DeployBridgeGateGen2} from "../script/DeployBridgeGateGen2.s.sol";
import {AttachTxbtc} from "../script/AttachTxbtc.s.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {DualMode} from "../src/DualMode.sol";
import {ZirenBlockVerifier} from "../src/ZirenBlockVerifier.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {Poseidon2H2, Poseidon2H3, Poseidon2Climb} from "../src/Poseidon2Parts.sol";
import {SwapEscrow} from "../src/SwapEscrow.sol";
import {SwapShieldRouter} from "../src/SwapShieldRouter.sol";
import {ShieldBoxes} from "../src/ShieldBox.sol";
import {TaxisV2Adapter} from "../src/TaxisV2Adapter.sol";
import {V2DepositRouter} from "../src/V2DepositRouter.sol";
import {BridgeGate} from "../src/BridgeGate.sol";
import {BridgeDualVerifier} from "../src/BridgeDualVerifier.sol";
import {GateAncestry} from "../src/GateAncestry.sol";

/// CodePins.held is internal to the scripts: this takes it through a call, so a test can expect its refusal.
contract HoldsCode {
    function held(bytes memory creationCode, bytes32 pin, string memory name) external view {
        CodePins.held(creationCode, pin, name);
    }
}

/// script/CodePins.sol is the table of this build: the creation code of each contract the deploy scripts build from the
/// checkout's sources hashes to its pin. A source, compiler or settings change that moves a creation code fails here until the
/// table is made again (tools/pool-v2/code-pins.mjs), which is the point: the table is made at the code lock and not after.
contract ScriptCodePinsTest is Test {
    function _is(bytes memory creationCode, bytes32 pin, string memory name) internal pure {
        assertEq(keccak256(creationCode), pin, string.concat("CodePins.sol is not this build's ", name, ": node tools/pool-v2/code-pins.mjs"));
    }

    function test_theTableIsThisBuild() public pure {
        _is(type(ShieldedPoolV2).creationCode, CodePins.SHIELDED_POOL_V2, "ShieldedPoolV2");
        _is(type(DualMode).creationCode, CodePins.DUAL_MODE, "DualMode");
        _is(type(ZirenBlockVerifier).creationCode, CodePins.ZIREN_BLOCK_VERIFIER, "ZirenBlockVerifier");
        _is(type(Poseidon2Hasher).creationCode, CodePins.POSEIDON2_HASHER, "Poseidon2Hasher");
        _is(type(Poseidon2H2).creationCode, CodePins.POSEIDON2_H2, "Poseidon2H2");
        _is(type(Poseidon2H3).creationCode, CodePins.POSEIDON2_H3, "Poseidon2H3");
        _is(type(Poseidon2Climb).creationCode, CodePins.POSEIDON2_CLIMB, "Poseidon2Climb");
        _is(type(SwapEscrow).creationCode, CodePins.SWAP_ESCROW, "SwapEscrow");
        _is(type(SwapShieldRouter).creationCode, CodePins.SWAP_SHIELD_ROUTER, "SwapShieldRouter");
        _is(type(ShieldBoxes).creationCode, CodePins.SHIELD_BOXES, "ShieldBoxes");
        _is(type(TaxisV2Adapter).creationCode, CodePins.TAXIS_V2_ADAPTER, "TaxisV2Adapter");
        _is(type(V2DepositRouter).creationCode, CodePins.V2_DEPOSIT_ROUTER, "V2DepositRouter");
        _is(type(BridgeGate).creationCode, CodePins.BRIDGE_GATE, "BridgeGate");
        _is(type(BridgeDualVerifier).creationCode, CodePins.BRIDGE_DUAL_VERIFIER, "BridgeDualVerifier");
        _is(type(GateAncestry).creationCode, CodePins.GATE_ANCESTRY, "GateAncestry");
    }

    /// The artifact the generator reads holds the bytes `type(X).creationCode` gives (the scripts deploy the latter).
    function test_theArtifactsTheGeneratorReadsAreTheCreationCodes() public view {
        assertEq(keccak256(vm.getCode("out/BridgeGate.sol/BridgeGate.json")), keccak256(type(BridgeGate).creationCode));
        assertEq(keccak256(vm.getCode("out/ShieldedPoolV2.sol/ShieldedPoolV2.json")), keccak256(type(ShieldedPoolV2).creationCode));
        assertEq(keccak256(vm.getCode("out/Poseidon2Parts.sol/Poseidon2Climb.json")), keccak256(type(Poseidon2Climb).creationCode));
        assertEq(keccak256(vm.getCode("out/ShieldBox.sol/ShieldBoxes.json")), keccak256(type(ShieldBoxes).creationCode));
    }

    /// On Ethereum mainnet a creation code off the table is refused, by name; one byte is enough.
    function test_mainnetRefusesACreationCodeOffTheTable() public {
        HoldsCode h = new HoldsCode();
        bytes memory code = type(BridgeGate).creationCode;
        bytes memory other = abi.encodePacked(code);
        other[other.length - 1] = bytes1(uint8(other[other.length - 1]) ^ 1);

        vm.chainId(1);
        h.held(code, CodePins.BRIDGE_GATE, "BridgeGate");
        vm.expectRevert(bytes("on mainnet the creation code of BridgeGate must be the pinned build's (script/CodePins.sol)"));
        h.held(other, CodePins.BRIDGE_GATE, "BridgeGate");
        // the right code under another contract's pin is refused too
        vm.expectRevert(bytes("on mainnet the creation code of BridgeGate must be the pinned build's (script/CodePins.sol)"));
        h.held(code, CodePins.GATE_ANCESTRY, "BridgeGate");
    }

    /// Off mainnet the table holds nothing: a test chain takes the checkout's build, as the tests do.
    function test_offMainnetTheTableHoldsNothing() public {
        HoldsCode h = new HoldsCode();
        bytes memory other = hex"00";
        uint256[4] memory ids = [uint256(31337), 11155111, 17000, 560048];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            h.held(other, CodePins.BRIDGE_GATE, "BridgeGate");
        }
    }

    /// Each script's own check passes on mainnet with this build (it names every contract the script builds from sources).
    function test_mainnetEveryScriptsBuildIsTheTables() public {
        DeployPoolV2 pool = new DeployPoolV2();
        DeployBridgeGateGen2 gate = new DeployBridgeGateGen2();
        AttachTxbtc attach = new AttachTxbtc();
        vm.chainId(1);
        pool.heldToCodePins();
        gate.heldToCodePins();
        attach.heldToCodePins();
    }
}
