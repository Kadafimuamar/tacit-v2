// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {console} from "forge-std/Test.sol";
import {BridgeGen2Base} from "../BridgeGen2Base.sol";
import {IZkStream} from "./SlowModeReal.t.sol";

/// Streams a real zk shrink proof into a landed stream: the `calls` file zkstream.py writes (begin, then every step), each call sent
/// as one transaction would be, with its calldata and the EIP-7623 floor counted. The numbers are Foundry's own (see `_send`).
abstract contract BridgeGen2Streaming is BridgeGen2Base {
    uint256 constant CAP = 16_777_216;

    struct Sent {
        uint256 txs;
        uint256 billed;
        uint256 maxBilled;
        uint256 calldataBytes;
    }

    function _calls(string memory file, uint256 steps) internal returns (bytes memory beginData, bytes[] memory chunks) {
        beginData = vm.parseJsonBytes(vm.readLine(file), ".data");
        chunks = new bytes[](steps);
        for (uint256 k; k < steps; k++) {
            string memory line = vm.readLine(file);
            assertEq(vm.parseJsonUint(line, ".step"), k, "calls file out of order");
            chunks[k] = vm.parseJsonBytes(line, ".chunk");
        }
        vm.closeFile(file);
    }

    function _billed(bytes memory data, uint256 exec) internal pure returns (uint256 billed, uint256 standardIntrinsic) {
        uint256 zeros;
        for (uint256 i; i < data.length; i++) if (data[i] == 0) zeros++;
        standardIntrinsic = 21_000 + 4 * zeros + 16 * (data.length - zeros);
        uint256 floor = 21_000 + 10 * (zeros + 4 * (data.length - zeros));
        billed = standardIntrinsic + exec > floor ? standardIntrinsic + exec : floor;
    }

    /// One transaction: reverts (with the stream's own data) when it fails.
    function _send(address stream, bytes memory data, string memory label, Sent memory t) internal returns (bytes memory ret) {
        (, uint256 intrinsic) = _billed(data, 0);
        uint256 g = gasleft();
        (bool ok, bytes memory out) = stream.call{gas: CAP - intrinsic}(data);
        uint256 exec = g - gasleft();
        if (!ok) {
            assembly {
                revert(add(out, 32), mload(out))
            }
        }
        (uint256 billed,) = _billed(data, exec);
        console.log(string.concat(label, ": calldata ", vm.toString(data.length), " B, execution ", vm.toString(exec), ", billed ", vm.toString(billed)));
        // Foundry's own count is not a client's: under forge 1.5.1 it is about 3% above an anvil's receipts in total for these
        // transactions, and it grows with the Foundry version and when one test streams several proofs. A client's count is
        // tools/bridge-gen2/geth-gas.py's on go-ethereum (BridgeGen2Export.t.sol writes its input) and tools/bridge-gen2/pin-streams.sh's
        // on an anvil.
        assertLe(billed, CAP, "over the transaction gas cap by Foundry's own count");
        assertLe(data.length, 131_072 - 256, "over the calldata the planner allows a transaction (zkstream.py CALLDATA_CAP)");
        t.txs++;
        t.billed += billed;
        t.calldataBytes += data.length;
        if (billed > t.maxBilled) t.maxBilled = billed;
        ret = abi.decode(out, (bytes));
    }

    /// begin + every step of the calls file at `file` into `stream`.
    function _streamAll(address stream, string memory file) internal returns (Sent memory t) {
        (bytes memory beginData, bytes[] memory chunks) = _calls(file, IZkStream(stream).STEPS());
        bytes memory state = _send(stream, beginData, "begin", t);
        for (uint256 k; k < chunks.length; k++) {
            state = _send(stream, abi.encodeCall(IZkStream.step, (k, state, chunks[k])), string.concat("step ", vm.toString(k)), t);
        }
        console.log("whole stream, billed gas:", t.billed);
    }

    /// The same calls, as a would-be attacker or a mistake would make them: reports whether every transaction succeeded, never reverts.
    function _tryStreamAll(address stream, string memory file) internal returns (bool allOk, uint256 failedAt) {
        (bytes memory beginData, bytes[] memory chunks) = _calls(file, IZkStream(stream).STEPS());
        (bool ok, bytes memory out) = stream.call{gas: CAP}(beginData);
        if (!ok) return (false, 0);
        bytes memory state = abi.decode(out, (bytes));
        for (uint256 k; k < chunks.length; k++) {
            (ok, out) = stream.call{gas: CAP}(abi.encodeCall(IZkStream.step, (k, state, chunks[k])));
            if (!ok) return (false, k + 1);
            state = abi.decode(out, (bytes));
        }
        return (true, 0);
    }
}
