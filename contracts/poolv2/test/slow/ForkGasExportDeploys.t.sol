// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {VmSafe} from "forge-std/Vm.sol";
import {ForkGasExportTest} from "./ForkGasExport.t.sol";
import {BitcoinHeaderRelayBase} from "../../src/BitcoinHeaderRelay.sol";
import {DeployHeaderRelay} from "../../script/DeployHeaderRelay.s.sol";
import {DeployBridgeGateGen2} from "../../script/DeployBridgeGateGen2.s.sol";
import {BridgeGen2Land} from "../../script/BridgeGen2Land.sol";
import {RelayPinned} from "../../script/RelayPinned.sol";
import {Poseidon2H2, Poseidon2H3, Poseidon2Climb} from "../../src/Poseidon2Parts.sol";

/// EXPORT of the deployments ForkGasExport.t.sol does not write, for `tools/fork-gas/fork-gas.py` (the same file format, the same
/// sender, each transaction first sent here in a snapshot and required to succeed). Without FORK_GAS_EXPORT the tests are skipped.
///     FORK_GAS_EXPORT=fg forge test --match-path test/slow/ForkGasExportDeploys.t.sol --match-test 'test_export(Deploys|BatchStack)' \
///         --gas-limit 3000000000 -vv
/// (the --match-test keeps the tests this contract inherits from running a second time).
///
/// Part `dep`: the creations `DeployPoolV2`, `DeployBridgeGateGen2` and `DeployHeaderRelay` send beside DualMode, the pool, the
/// bridge verifier and the gate (which part `pool` and part `bridge` have): the hasher's three parts and the hasher, the ceremony
/// BLS verifier, the garnish runtime, SwapEscrow, SwapShieldRouter, ShieldBoxes, BridgeSP1Verifier, GateAncestry, and
/// BitcoinHeaderRelay from the pinned checkpoint (Bitcoin block 981,000: the 1,225 headers of
/// test/fixtures/relay-epoch-headers-981000.hex and RelayPinned's height and work, as the script's mainnet run takes them). Each is
/// written twice, as `_creations` does: through CreateX `deployCreate3` on chain id 1 under the suite's salt name, and as a plain
/// creation. All start from one state, `d0`: part pool's landing (stream, verifier, garnish, hasher, DualMode, the pool at the
/// fixture's address) plus the hasher's three parts on their own.
/// NOT here: TaxisV2Adapter (it needs the vault and the class token; ForkGasExportTaxis.t.sol builds one and does not write its
/// creation) and V2DepositRouter (it needs a TacitBlocksV2).
///
/// Part `zkb`: the batch guest's own stack, landed after the pool's as on mainnet (the stages the two share are then there): the
/// CREATE2-factory calls `BridgeGen2Land.landBatch` sends, recorded as sent, each to run after the one before it (`prior`).
contract ForkGasExportDeploysTest is ForkGasExportTest {
    function _art(string memory artifact) internal view returns (bytes memory c) {
        c = vm.getCode(artifact);
        require(c.length != 0, artifact);
    }

    function test_exportDeploys() public {
        _begin("dep");
        json = vm.readFile("test/fixtures/fast-real/t1.json");
        assertEq(block.chainid, vm.parseJsonUint(json, ".chainId"), "the fixture's chain id");
        _landPool();
        address h2 = address(new Poseidon2H2());
        address h3 = address(new Poseidon2H3());
        address climb = address(new Poseidon2Climb());
        _dump("d0");

        _creations("create-hasher-h2", "d0", "hasher-h2", _art("Poseidon2Parts.sol:Poseidon2H2"), "Poseidon2H2's deployment (no arguments)");
        _creations("create-hasher-h3", "d0", "hasher-h3", _art("Poseidon2Parts.sol:Poseidon2H3"), "Poseidon2H3's deployment (no arguments)");
        _creations("create-hasher-climb", "d0", "hasher-climb", _art("Poseidon2Parts.sol:Poseidon2Climb"), "Poseidon2Climb's deployment (no arguments)");
        _creations(
            "create-hasher", "d0", "hasher", bytes.concat(_art("Poseidon2Hasher.sol:Poseidon2Hasher"), abi.encode(h2, h3, climb)),
            "Poseidon2Hasher's deployment over its three parts"
        );
        _creations("create-bls", "d0", "bls", _art("TransactVerifier.sol:TransactVerifier"), "TransactVerifier's deployment (the ceremony BLS verifier, no arguments)");
        _creations("create-garnish", "d0", "garnish", script.garnishInit(), "the garnish runtime's deployment (DeployPoolV2.garnishInit)");
        _creations("create-escrow", "d0", "escrow", bytes.concat(_art("SwapEscrow.sol:SwapEscrow"), abi.encode(pool)), "SwapEscrow's deployment over the pool");
        _creations(
            "create-swap-router", "d0", "swap-router", bytes.concat(_art("SwapShieldRouter.sol:SwapShieldRouter"), abi.encode(pool)),
            "SwapShieldRouter's deployment over the pool"
        );
        _creations("create-boxes", "d0", "boxes", bytes.concat(_art("ShieldBox.sol:ShieldBoxes"), abi.encode(pool)), "ShieldBoxes' deployment over the pool");
        _creations("create-sp1-verifier", "d0", "sp1-verifier", _art("BridgeSP1Verifier.sol:BridgeSP1Verifier"), "BridgeSP1Verifier's deployment (no arguments)");
        _creations("create-gate-ancestry", "d0", "gate-ancestry", _art("GateAncestry.sol:GateAncestry"), "GateAncestry's deployment (no arguments)");

        // the header relay from the pinned checkpoint, a minute after the checkpoint block's time
        DeployHeaderRelay rs = new DeployHeaderRelay();
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hs, uint32[] memory ts) =
            rs.checkpointFrom(rs.headersIn("test/fixtures/relay-epoch-headers-981000.hex"), RelayPinned.HEIGHT, RelayPinned.WORK);
        vm.warp(RelayPinned.TIMESTAMP + 60);
        _creations(
            "create-relay", "d0", "header-relay", rs.initCode(c, hs, ts),
            "BitcoinHeaderRelay's deployment from the pinned checkpoint (Bitcoin block 981,000, the hashes and times of the 10 blocks below it)"
        );
    }

    function test_exportBatchStack() public {
        _begin("zkb");
        string memory ref = script.zkFixture();
        uint256[8] memory d = _digest(vm.readFile(string.concat(ref, "/fixture.json")), ".zkm_vk_digest");
        string memory g = vm.readFile(string.concat(GUESTS, "/guests.json"));
        BridgeGen2Land h = new BridgeGen2Land();
        DeployBridgeGateGen2 gen2 = new DeployBridgeGateGen2();
        // the pool's stack first, as on mainnet
        address poolStream = h.landGuest(ref, script.zkSalt(), d, "ZkShrinkStream.sol", "ZkShrinkStream").stream;
        assertEq(poolStream.codehash, script.zkStreamCodehash(), "the pool's stream is not the pinned one");
        _dump("zb0");
        vm.startStateDiffRecording();
        address landed = h.landBatch(ref, script.zkSalt(), g).stream;
        VmSafe.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        assertEq(landed, gen2.batchStreamPin(), "batch stream address");
        assertEq(landed.codehash, gen2.batchStreamCodehashPin(), "batch stream code");
        uint256 n;
        string memory before = "";
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].kind != VmSafe.AccountAccessKind.Call || acc[i].account != FACTORY || acc[i].accessor != address(h)) continue;
            bytes memory data = acc[i].data;
            bytes memory init = _cut(data, 32, data.length - 32);
            address at = h.predict2(init);
            Run memory r;
            r.name = string.concat("zkb-", vm.toString(n));
            r.state = "zb0";
            r.prior = before;
            r.chainId = block.chainid;
            r.to = FACTORY;
            r.data = data;
            r.kind = "create";
            r.expect = "ok";
            r.note = string.concat(
                "the batch guest's stack after the pool's, factory call ", vm.toString(n), at == landed ? " (ZkShrinkStreamBatch)" : " (its own stage)",
                ": init code ", vm.toString(init.length), " bytes, runtime ", vm.toString(at.code.length), " bytes"
            );
            _emit(r);
            before = r.name;
            ++n;
        }
        assertEq(n, 2, "two factory calls: the batch guest's S0 and its stream");
    }
}
