// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {console2} from "forge-std/Script.sol";
import {ZkStack, IStatement} from "./ZkStack.sol";
import {SlowModePins} from "./DeployPoolV2.s.sol";
import {BridgeGen2Pins} from "./DeployBridgeGateGen2.s.sol";

/// @notice Lands the zk shrink stack of the bridge's batch guest (contracts/ziren/pool-s/batch: one Ziren proof for a set of the
///         relay and mint guests' Ziren proofs) next to the pool's: S0..S5, the four WHIR segments and the batch guest's own generated
///         stream (vendor/bridge-gen2/ZkShrinkStreamBatch.sol), all through the CREATE2 factory with ZkStack's own landing code. It is
///         the landing code of the tests (test/slow/BridgeGen2*.sol) and of the pin run (tools/bridge-gen2/pin-streams.sh), so the
///         pins in DeployBridgeGateGen2.s.sol are made by the code the tests run.
///
///         What is the guest's and what is not: the shrink verifier is one fixed program for every guest, so everything the six stages
///         hold except S0's program digest (`zkm_vk_digest`) is the same, to the byte, as the pool's. The pool's fixture therefore
///         serves as the reference for the shared stages, and only the digest is the guest's. Under the pool's salt (`run`), S1..S5
///         and the segments are the pool's own contracts at the pool's own addresses (`_land2` skips what is there), and the bridge
///         adds two contracts: the batch guest's S0 and its stream (whose SHAPE_HASH binds S0's shape). The stream's constructor
///         refuses (`BadShape`) any stages that do not match the SHAPE_HASH the generator computed from the same fixture with the same
///         digest, so a wrong digest, a wrong stage or a wrong fixture does not land. The relay and mint guests have no stream of
///         their own: the verifier holds their two program keys (`zirenKey`), which the batch guest binds into each leaf.
///
///         Nothing here has an owner, a setter or an upgrade path; `run` is the one thing to send, and a rerun finds what landed.
///         From contracts/poolv2, after the pool suite is deployed (its stages are shared):
///           forge script script/BridgeGen2Land.sol:BridgeGen2Land --rpc-url <rpc> --broadcast --account <keystore name> \
///             --offline --skip-simulation --gas-estimate-multiplier 105 --slow
///         (the flags of the pool's deploy, for its reasons; here two small transactions land, S0 and the stream).
///         The salt and the fixture are the pool's own, read from DeployPoolV2.s.sol's SlowModePins, not from the environment:
///         BRIDGE_GEN2_FIXTURE and BRIDGE_GEN2_SALT may be left out, and when set may only repeat them (`pin-streams.sh` sets
///         both, on a local anvil). On Ethereum mainnet what `run` lands must be what DeployBridgeGateGen2.s.sol pins
///         (BridgeGen2Pins: the stream's address and code hash, the two guests' Ziren keys), or the run stops before a
///         transaction is sent. The contracts are deployed from their artifacts (vm.getCode), as test/slow/DeploySlowMode.sol
///         does, so a full `forge build` must have run (test/slow/ZkVendorBuild.sol and BridgeGen2Build.sol name them for the
///         compiler).
///
///         Side effects beyond the landing: on a local anvil (chain 31337) `run` writes slow-mode/pins-bridge-batch-v1.json in the
///         working tree (byte-identical each time: the salt and the fixture are the pool's); on any other chain it writes no file
///         and prints the four pins only. `_withDigest` edits a copy of the fixture's text in memory, never the file.
contract BridgeGen2Land is ZkStack {
    string internal constant FIXTURES = "test/fixtures/bridge-gen2";

    /// @notice Lands the batch guest's stack under the POOL's own zk salt and fixture, checks every contract, and writes what landed
    ///         to slow-mode/pins-bridge-batch-v1.json. The stream's address and code hash, and the relay and mint guests' Ziren program
    ///         keys, are the four values DeployBridgeGateGen2.s.sol pins, and on Ethereum mainnet the run requires them to be.
    ///         The salt and the fixture are the pool's, read from SlowModePins (the constants DeployPoolV2.zkSalt() and
    ///         zkFixture() return; this script does not make a DeployPoolV2, whose code is far over what a script call may
    ///         deploy). BRIDGE_GEN2_SALT and BRIDGE_GEN2_FIXTURE are optional and may only repeat the two.
    function run() external returns (Zk memory batch) {
        (string memory ref, bytes32 s) = poolsFixtureAndSalt(
            vm.envExists("BRIDGE_GEN2_FIXTURE"),
            vm.envOr("BRIDGE_GEN2_FIXTURE", string("")),
            vm.envExists("BRIDGE_GEN2_SALT"),
            vm.envExists("BRIDGE_GEN2_SALT") ? vm.envBytes32("BRIDGE_GEN2_SALT") : bytes32(0)
        );
        string memory g = vm.readFile(string.concat(FIXTURES, "/guests.json"));
        bytes32 relayKey = zirenKey(g, ".relay");
        bytes32 mintKey = zirenKey(g, ".mint");
        require(relayKey != mintKey, "the two guests have one key");
        vm.startBroadcast();
        batch = landBatch(ref, s, g);
        _write("slow-mode/pins-bridge-batch-v1.json", "batch", ref, guestDigest(g, ".batch"));
        vm.stopBroadcast();
        // forge runs all of `run` before it sends anything: a landing that is not the pinned one stops here, with nothing sent
        if (block.chainid == 1) heldToGen2Pins(batch.stream, relayKey, mintKey);
        console2.log("BATCH_STREAM_PIN         ", batch.stream);
        console2.log("BATCH_STREAM_CODEHASH_PIN", vm.toString(batch.stream.codehash));
        console2.log("RELAY_ZIREN_KEY_PIN      ", vm.toString(relayKey));
        console2.log("MINT_ZIREN_KEY_PIN       ", vm.toString(mintKey));
    }

    /// The fixture and the salt the batch stack lands under: the pool's own (SlowModePins), so the stages the two stacks share
    /// are the pool's contracts and the stream lands at the address DeployBridgeGateGen2 pins. A variable that is set must say
    /// the same: another salt or fixture is another stream, which no gate of this suite would take.
    function poolsFixtureAndSalt(bool fixtureSaid, string memory saidFixture, bool saltSaid, bytes32 saidSalt)
        public
        pure
        returns (string memory ref, bytes32 s)
    {
        ref = SlowModePins.ZK_FIXTURE;
        s = SlowModePins.salt();
        require(
            !fixtureSaid || keccak256(bytes(saidFixture)) == keccak256(bytes(ref)),
            "BRIDGE_GEN2_FIXTURE may only repeat the pool's fixture (DeployPoolV2 zkFixture): leave it out"
        );
        require(!saltSaid || saidSalt == s, "BRIDGE_GEN2_SALT may only repeat the pool's zk salt (DeployPoolV2 zkSalt): leave it out");
    }

    /// What was landed is what DeployBridgeGateGen2.s.sol pins: the stream's address and code hash, and the two guests' Ziren
    /// keys. `run` requires it on Ethereum mainnet, where the gate script takes no other stream and no other key.
    function heldToGen2Pins(address stream, bytes32 relayKey, bytes32 mintKey) public view {
        require(stream == BridgeGen2Pins.BATCH_STREAM_PIN, "the batch stream did not land at the pinned address (BATCH_STREAM_PIN)");
        require(
            stream.codehash == BridgeGen2Pins.BATCH_STREAM_CODEHASH_PIN,
            "the landed batch stream's code is not the pinned code (BATCH_STREAM_CODEHASH_PIN)"
        );
        require(relayKey == BridgeGen2Pins.RELAY_ZIREN_KEY_PIN, "guests.json's relay key is not the pinned one (RELAY_ZIREN_KEY_PIN)");
        require(mintKey == BridgeGen2Pins.MINT_ZIREN_KEY_PIN, "guests.json's mint key is not the pinned one (MINT_ZIREN_KEY_PIN)");
    }

    /// The batch guest's stack: `landGuest` with the batch guest's digest (guests.json text `g`) and its generated stream.
    function landBatch(string memory refDir, bytes32 s, string memory g) public returns (Zk memory z) {
        return landGuest(refDir, s, guestDigest(g, ".batch"), "ZkShrinkStreamBatch.sol", "ZkShrinkStreamBatch");
    }

    /// @param refDir     a fixture dir (fixture.json) of a proof of the SAME shrink verifier: the pool's own fixture
    ///                   (SlowModePins.ZK_FIXTURE, the packets-n3 run)
    /// @param s          the CREATE2 salt (use one salt for all guests so the shared stages are shared)
    /// @param digest     the guest's `zkm_vk_digest` (HashableKey::hash_u32 of its verifying key, on the hardened runtime)
    /// @param streamFile the generated stream's file name (out/<file>/<name>.json is its artifact)
    /// @param streamName the generated stream's contract name
    function landGuest(string memory refDir, bytes32 s, uint256[8] memory digest, string memory streamFile, string memory streamName)
        public
        returns (Zk memory z)
    {
        salt = s;
        delete pins;
        delete costs;
        string memory j = _withDigest(vm.readFile(string.concat(refDir, "/fixture.json")), digest);
        _stages(z, j);
        _whir(z, j);
        z.stream = _land2(streamName, bytes.concat(_code(streamFile, streamName), abi.encode(z.stages)));
        // the program key S0 holds is the guest's (read back from the deployed stage, not assumed)
        require(keccak256(abi.encode(IStatement(z.stages[0]).zkmVkDigest())) == keccak256(abi.encode(digest)), "S0 zkm_vk_digest");
    }

    /// The `zkm_vk_digest` of guest `key` (".batch" / ".relay" / ".mint") in test/fixtures/bridge-gen2/guests.json text `g`.
    function guestDigest(string memory g, string memory key) public pure returns (uint256[8] memory d) {
        uint256[] memory v = vm.parseJsonUintArray(g, string.concat(key, ".zkm_vk_digest"));
        require(v.length == 8, "zkm_vk_digest");
        for (uint256 i; i < 8; ++i) d[i] = v[i];
    }

    /// A guest's Ziren program key as the batch guest binds it into a leaf and as BridgeDualVerifier holds it: the eight words of its
    /// `zkm_vk_digest`, each big-endian, first word first.
    function zirenKey(string memory g, string memory key) public pure returns (bytes32 k) {
        uint256[8] memory d = guestDigest(g, key);
        for (uint256 i; i < 8; ++i) {
            require(d[i] <= type(uint32).max, "zkm_vk_digest word");
            k = bytes32((uint256(k) << 32) | d[i]);
        }
    }

    /// slow-mode/pins-*.json for the guest just landed (what ZkStack.writePins writes, but with the GUEST's digest: writePins reads
    /// the fixture's, which is the pool's).
    function _write(string memory path, string memory guest, string memory ref, uint256[8] memory digest) internal {
        if (block.chainid != 31337) {
            console2.log("pins not written off a local anvil:", path);
            return;
        }
        string memory arr = "[";
        for (uint256 i; i < pins.length; ++i) {
            Pin memory p = pins[i];
            string memory o = string.concat(
                '{"name":"', p.name, '","address":"', vm.toString(p.at), '","initCodeHash":"', vm.toString(p.initHash),
                '","codeHash":"', vm.toString(p.codeHash), '"}'
            );
            arr = string.concat(arr, i == 0 ? "" : ",", o);
        }
        arr = string.concat(arr, "]");
        string memory doc = string.concat(
            '{"vendor":"', vendorTag(), '","guest":"', guest, '","factory":"', vm.toString(FACTORY), '","salt":"', vm.toString(salt),
            '","fixture":"', ref, '","zkmVkDigest":"', vm.toString(abi.encode(digest)), '","count":', vm.toString(pins.length),
            ',"pins":', arr, "}"
        );
        vm.writeFile(path, doc);
        console2.log("pins written:", path);
    }

    /// The fixture text with its `"zkm_vk_digest": [ ... ]` array replaced by `digest`. The key is the fifth field of a fixture, so it is
    /// looked for in the first 2,000 bytes only; the format is the one zkfixture.py writes (`json.dump(indent=1)`).
    function _withDigest(string memory fixtureJson, uint256[8] memory digest) internal pure returns (string memory) {
        bytes memory j = bytes(fixtureJson);
        bytes memory needle = bytes('"zkm_vk_digest": [');
        uint256 from = _find(j, needle, 2_000);
        uint256 to = from + needle.length;
        while (to < j.length && j[to] != "]") to++;
        require(to < j.length, "fixture.json: zkm_vk_digest array not closed");
        bytes memory words;
        for (uint256 i; i < 8; ++i) {
            words = bytes.concat(words, i == 0 ? bytes("") : bytes(","), bytes(vm.toString(digest[i])));
        }
        bytes memory head = new bytes(from + needle.length);
        for (uint256 i; i < head.length; ++i) head[i] = j[i];
        bytes memory tail = new bytes(j.length - to);
        for (uint256 i; i < tail.length; ++i) tail[i] = j[to + i];
        return string(bytes.concat(head, words, tail));
    }

    function _find(bytes memory hay, bytes memory needle, uint256 limit) internal pure returns (uint256) {
        require(hay.length > needle.length, "fixture.json too short");
        uint256 end = hay.length - needle.length;
        if (end > limit) end = limit;
        for (uint256 i; i <= end; ++i) {
            bool hit = true;
            for (uint256 k; k < needle.length; ++k) {
                if (hay[i + k] != needle[k]) {
                    hit = false;
                    break;
                }
            }
            if (hit) return i;
        }
        revert("fixture.json: no zkm_vk_digest key near the top");
    }
}
