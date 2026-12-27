// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console2} from "forge-std/Script.sol";
import {SlowModePins} from "./DeployPoolV2.s.sol";
import {BridgeGen2Pins} from "./DeployBridgeGateGen2.s.sol";

interface IPublishedStream {
    function STEPS() external view returns (uint256);
    function verified(bytes32 digest) external view returns (bool);
    function begin(bytes calldata chunk, bytes32 digest) external returns (bytes memory next);
    function step(uint256 index, bytes calldata state, bytes calldata chunk) external returns (bytes memory next);
}

/// @notice Publishes one zk shrink proof to a ZkShrinkStream that is already deployed, on any chain: the `calls` file zkstream.py
///         writes (begin, then one line per step), one transaction per line. Anyone who holds the calls file can run it; the
///         key it signs with pays gas and gets no right from the stream.
///
///         What it is of each keeper job. For the bridge's hash leg it is the whole job: BridgeDualVerifier reads the stream's
///         own record of a settled batch. For the pool's slow mode it is the first half: once the stream has settled the
///         proof, the batch's leaves still have to be published to the pool's verifier with `DualMode.publish(pool, leaves,
///         receipt)` (one more transaction, by anyone), and only then does a slow spend of that batch verify. This script
///         does not send that call.
///
///         The script runs every call here first, each one fed the state the call before it returned, and reverts unless the
///         stream then holds `verified[digest]`: a proof the stream would refuse is found before a transaction is sent. Forge then
///         sends the same calls in order. What it requires: the chain id named in CHAIN_ID (there is no default chain); code at
///         STREAM with as many steps as the file; the file's one line of ready-made call data to be a `begin(bytes,bytes32)`
///         call and nothing else (the steps are encoded here from their chunks); on Ethereum mainnet, STREAM to be one of the
///         suite's two pinned streams, by address and by code (the pool's, SlowModePins.ZK_STREAM and ZK_STREAM_CODEHASH, or
///         the bridge batch guest's, BridgeGen2Pins.BATCH_STREAM_PIN and BATCH_STREAM_CODEHASH_PIN: a stream's code holds its
///         six stage addresses, so the hash names the whole verifier, and the address names its creation); and a digest not
///         settled yet (if it is, nothing is sent).
///
///   STREAM=<stream> CALLS=<calls file, under a folder foundry.toml lets scripts read, such as slow-mode/> CHAIN_ID=<id> \
///     forge script script/PublishStream.s.sol --rpc-url <url> --account <keystore name> --broadcast --offline \
///     --skip-simulation --gas-estimate-multiplier 105 --slow
///
///   --slow sends one transaction at a time and waits for it: a step is refused unless the one before it is mined. Without
///   it forge sends every call at once, and the calls behind a refused one stay queued at the node.
///   --skip-simulation --gas-estimate-multiplier 105 has the node estimate each call as it is sent and adds 5 %: a gas limit
///   over the 16,777,216 gas a transaction may use is refused, and the largest step takes about 10.4 million.
///   --offline keeps forge from asking outside services about the addresses in the run. A run that stopped part way
///   goes on with the same command plus --resume (measured: forge stopped part way, the resume sent the calls that were
///   left and the stream settled). A run that was started without these flags is not resumed (its saved gas limits are
///   the ones that were refused): start it again without --resume. The stream's records are set once and never cleared, so
///   sending a call a second time changes nothing but its gas.
contract PublishStream is Script {
    /// `begin(bytes,bytes32)`, the stream's entry call (ZkStreamBase): the one selector the calls file's call data may carry.
    bytes4 public constant BEGIN = 0x855c6b8a;

    function run() external {
        address stream = vm.envAddress("STREAM");
        string memory file = vm.envString("CALLS");
        require(block.chainid == vm.envUint("CHAIN_ID"), "the RPC is not the chain named in CHAIN_ID");
        require(isSuiteStream(stream, block.chainid), "on mainnet STREAM must be one of the suite's two pinned streams (the pool's or the bridge batch guest's)");
        (bytes memory beginData, bytes[] memory chunks) = read(file);
        bytes32 digest = digestOf(beginData);
        if (IPublishedStream(stream).verified(digest)) {
            console2.log("already settled, nothing sent:");
            console2.logBytes32(digest);
            return;
        }
        vm.startBroadcast();
        publish(stream, beginData, chunks);
        vm.stopBroadcast();
        require(IPublishedStream(stream).verified(digest), "every call ran but the stream did not settle the digest");
        console2.log("settles:");
        console2.logBytes32(digest);
    }

    /// The calls file: the begin call's data, and each step's chunk in order.
    function read(string memory file) public returns (bytes memory beginData, bytes[] memory chunks) {
        beginData = vm.parseJsonBytes(vm.readLine(file), ".data");
        uint256 n;
        bytes[] memory all = new bytes[](64);
        for (;;) {
            string memory line = vm.readLine(file);
            if (bytes(line).length == 0) break;
            require(n < 64 && vm.parseJsonUint(line, ".step") == n, "the calls file is out of order");
            all[n++] = vm.parseJsonBytes(line, ".chunk");
        }
        vm.closeFile(file);
        chunks = new bytes[](n);
        for (uint256 k; k < n; ++k) {
            chunks[k] = all[k];
        }
    }

    /// Whether `stream` may be published to on chain `chainId`: on Ethereum mainnet only one of the suite's two pinned
    /// streams, by address and by code (the same code at another address is another creation: a proof published there
    /// settles nothing the suite reads); on any other chain every address (the code and step count are checked by `publish`).
    function isSuiteStream(address stream, uint256 chainId) public view returns (bool) {
        if (chainId != 1) return true;
        bytes32 h = stream.codehash;
        return (stream == SlowModePins.ZK_STREAM && h == SlowModePins.ZK_STREAM_CODEHASH)
            || (stream == BridgeGen2Pins.BATCH_STREAM_PIN && h == BridgeGen2Pins.BATCH_STREAM_CODEHASH_PIN);
    }

    /// The digest a begin call names: `begin(bytes chunk, bytes32 digest)`'s second word. Reverts unless the call data is a
    /// `begin` call: the file's bytes are sent to the stream as they are, so no other call may ride in them.
    function digestOf(bytes memory beginData) public pure returns (bytes32 digest) {
        require(beginData.length >= 68, "not a begin call");
        require(bytes4(beginData) == BEGIN, "the calls file's call data is not a begin(bytes,bytes32) call");
        assembly {
            digest := mload(add(beginData, 68))
        }
    }

    /// begin, then every step with the state the call before it returned. Reverts where the stream does.
    function publish(address stream, bytes memory beginData, bytes[] memory chunks) public {
        require(stream.code.length != 0, "no code at STREAM");
        require(bytes4(beginData) == BEGIN, "the calls file's call data is not a begin(bytes,bytes32) call");
        require(IPublishedStream(stream).STEPS() == chunks.length, "the stream takes another number of steps than the file holds");
        (bool ok, bytes memory ret) = stream.call(beginData);
        require(ok, "the stream refused begin");
        bytes memory state = abi.decode(ret, (bytes));
        for (uint256 k; k < chunks.length; ++k) {
            state = IPublishedStream(stream).step(k, state, chunks[k]);
        }
    }
}
