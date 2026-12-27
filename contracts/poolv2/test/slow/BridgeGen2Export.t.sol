// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkStack} from "../../script/ZkStack.sol";
import {BridgeGen2Land} from "../../script/BridgeGen2Land.sol";
import {DeployPoolV2} from "../../script/DeployPoolV2.s.sol";
import {BridgeGen2Streaming} from "./BridgeGen2Streaming.sol";
import {IZkStream} from "./SlowModeReal.t.sol";

/// EXPORT for an independent EVM client, not a check. Foundry's gas numbers for the stream's transactions depend on the Foundry version
/// (the same real proof through the same bytecode costs about 8% more under forge 1.11.0 than under forge 1.5.1), so the number to
/// hold against the EIP-7825 cap (16,777,216) is a real client's. With BRIDGE_GEN2_EXPORT=<name> in
/// the environment this test lands a guest's stack (BRIDGE_GEN2_GUEST: "batch", the default, is the bridge's batch guest; "pool" is the
/// pool's own guest, from the pool's fixture), dumps the state before the run, and writes every transaction's calldata, each as one hex line:
///     slow-mode/<name>-alloc.json   the state (geth `evm t8n --input.alloc` format)
///     slow-mode/<name>-tx0.hex, -tx1.hex ...   begin, then every step in order: the exact calldata
///     slow-mode/<name>-meta.json    the stream's address and the number of transactions
/// `tools/bridge-gen2/geth-gas.py` turns them into a t8n run (Osaka rules, 16,777,216 gas per transaction, so a transaction that does not
/// fit the cap fails there). Without the variable the test is skipped. It writes only under slow-mode/ (the one directory foundry.toml
/// opens for writing); delete the files after use.
contract BridgeGen2ExportTest is BridgeGen2Streaming {
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes constant FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    string constant DIR = "test/fixtures/bridge-gen2";

    function test_exportTheStreamForAnIndependentClient() public {
        string memory name = vm.envOr("BRIDGE_GEN2_EXPORT", string(""));
        if (bytes(name).length == 0) vm.skip(true);
        string memory guest = vm.envOr("BRIDGE_GEN2_GUEST", string("batch"));
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_CODE);
        (ZkStack.Zk memory z, string memory calls) = _land(guest);

        string memory base = string.concat("slow-mode/", name);
        vm.dumpState(string.concat(base, "-alloc.json"));
        uint256 txs = _writeTxs(z.stream, calls, base);
        vm.writeFile(
            string.concat(base, "-meta.json"),
            string.concat('{"stream":"', vm.toString(z.stream), '","txs":', vm.toString(txs), ',"guest":"', guest, '"}')
        );
    }

    /// The guest's stack and the calls file of its real proof. "pool" is the pool's own guest, from the pool's fixture.
    function _land(string memory guest) internal returns (ZkStack.Zk memory z, string memory calls) {
        BridgeGen2Land h = new BridgeGen2Land();
        string memory ref = new DeployPoolV2().zkFixture();
        bytes32 salt = keccak256("BridgeGen2Export");
        if (keccak256(bytes(guest)) == keccak256("pool")) {
            uint256[8] memory d = _digest(vm.readFile(string.concat(ref, "/fixture.json")), ".zkm_vk_digest");
            return (h.landGuest(ref, salt, d, "ZkShrinkStream.sol", "ZkShrinkStream"), string.concat(ref, "/stream/calls"));
        }
        require(keccak256(bytes(guest)) == keccak256("batch"), "BRIDGE_GEN2_GUEST is batch or pool");
        return (h.landBatch(ref, salt, vm.readFile(string.concat(DIR, "/guests.json"))), string.concat(DIR, "/batch/calls"));
    }

    function _digest(string memory json, string memory key) internal pure returns (uint256[8] memory d) {
        uint256[] memory v = vm.parseJsonUintArray(json, key);
        require(v.length == 8, "zkm_vk_digest");
        for (uint256 i; i < 8; ++i) d[i] = v[i];
    }

    /// Runs the proof through the stream (so every step's `state` argument is the stream's own), writing each transaction's calldata.
    function _writeTxs(address stream, string memory calls, string memory base) internal returns (uint256) {
        uint256 steps = IZkStream(stream).STEPS();
        (bytes memory beginData, bytes[] memory chunks) = _calls(calls, steps);
        vm.writeFile(string.concat(base, "-tx0.hex"), vm.toString(beginData));
        bytes memory state = _run(stream, beginData);
        for (uint256 k; k < steps; ++k) {
            bytes memory data = abi.encodeCall(IZkStream.step, (k, state, chunks[k]));
            vm.writeFile(string.concat(base, "-tx", vm.toString(k + 1), ".hex"), vm.toString(data));
            state = _run(stream, data);
        }
        return steps + 1;
    }

    function _run(address stream, bytes memory data) internal returns (bytes memory next) {
        (bool ok, bytes memory out) = stream.call{gas: CAP}(data);
        require(ok, "the exporter's own run of the stream failed");
        next = abi.decode(out, (bytes));
    }
}
