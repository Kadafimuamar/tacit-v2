// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, console} from "forge-std/Test.sol";
import {DeploySlowMode} from "./DeploySlowMode.sol";
import {DualMode} from "../../src/DualMode.sol";
import {ShieldedPoolV2} from "../../src/ShieldedPoolV2.sol";
import {IZkStream} from "./SlowModeReal.t.sol";
import {BenchBLS} from "../BenchBLS.sol";
import {Canary} from "../Canary.sol";

/// DualMode's slow leg on the real stack and a real proof: test/slow/DeploySlowMode.sol's `deployDual` (salt "v1", as
/// `run` uses it; the DEV BLS key on 31337) builds the zk stream, the fast legs, DualMode and a pool over it; then a real
/// batch proof of the batch program (ziren-fri72/ziren-proving-run/packets-n3) streams begin + every step.
///
/// That proof is of the program that verifies each spend's garnish packet (profile word "Tacit/PoolV2/FRI72/v2", ELF
/// sha256 6a07b22c..., slow-mode/guest-pin.json), over the three real packets of test/fixtures/garnish (jobs 0, 1 and 2).
/// Its guest committed the batch id for chain 31337, verifier 0xaA21... and pool 0xfc78... (batch.json): the addresses
/// the first run used, not this landing's (`test_reproveContext` prints this landing's). The tests therefore place
/// DualMode's code and storage at the address the proof binds (`vm.cloneAccount`): there the batch publishes and its three
/// spends verify, and at the landing's own address it publishes nothing. No batch has been proved for a landing's own
/// addresses. `slow-mode/pins-dual-v1.json` is this landing's pins file (`test_theShippedPinsAreThisLanding`).
contract DualModeRealTest is Test {
    /// What the rows of the pins file are (written into it as `note`).
    string constant PINS_NOTE = "Rows 0-16 (S0 ZkStatementStage to ZkShrinkStream) are the slow leg's zk stack: CREATE2 through the factory, "
        "the same addresses on every chain. Rows 17-25 are what DualModeRealTest lands around it with the development BLS key: "
        "test addresses, not a deployment's (DeployPoolV2 lands the BLS verifier, the garnish, DualMode, the hasher and the pool "
        "through CreateX's CREATE3).";
    uint256 constant CAP = 16_777_216;
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes constant FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    string constant FIX = "ziren-fri72/ziren-proving-run/packets-n3";
    /// The first batch program's run (it was handed each spend's witness; profile word ".../v1").
    string constant FIRST = "ziren-fri72/ziren-proving-run/hardened72-n3";
    /// What the guest committed for this batch (packets-n3: the 32 bytes after the length word of its public values).
    bytes32 constant COMMITTED = 0xdc57b7a9d93d95016480e666284fa50acca510c8583ce6aed420bddd2757c327;

    DeploySlowMode deployer;
    DeploySlowMode.Stack st;
    IZkStream stream;
    DualMode dual;

    function setUp() public {
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_CODE);
        deployer = new DeploySlowMode();
        st = deployer.deployDual(
            FIX, keccak256(abi.encode("Tacit/PoolV2/SlowMode", "v1")), deployer.dualBlsInit(false), true
        );
        stream = IZkStream(st.stream);
        dual = DualMode(st.dual);
        string memory out = vm.envOr("DUAL_MODE_WRITE_PINS", string(""));
        if (bytes(out).length != 0) deployer.writePins(out, FIX, PINS_NOTE);
    }

    function _streamAll() internal returns (uint256 total) {
        return _streamOf(FIX);
    }

    function streamOf(string memory dir) external returns (uint256) {
        return _streamOf(dir);
    }

    function _streamOf(string memory dir) internal returns (uint256 total) {
        string memory f = string.concat(dir, "/stream/calls");
        bytes memory beginData = vm.parseJsonBytes(vm.readLine(f), ".data");
        (bytes memory state, uint256 b) = _send(beginData);
        total = b;
        uint256 n = stream.STEPS();
        for (uint256 k; k < n; k++) {
            string memory line = vm.readLine(f);
            assertEq(vm.parseJsonUint(line, ".step"), k);
            (state, b) = _send(abi.encodeCall(IZkStream.step, (k, state, vm.parseJsonBytes(line, ".chunk"))));
            total += b;
        }
        vm.closeFile(f);
    }

    function _send(bytes memory data) internal returns (bytes memory ret, uint256 billed) {
        uint256 zeros;
        for (uint256 i; i < data.length; i++) if (data[i] == 0) zeros++;
        uint256 standard = 21_000 + 4 * zeros + 16 * (data.length - zeros);
        uint256 floor = 21_000 + 10 * (zeros + 4 * (data.length - zeros));
        uint256 g = gasleft();
        (bool ok, bytes memory out) = address(stream).call{gas: CAP - standard}(data);
        uint256 exec = g - gasleft();
        if (!ok) {
            assembly {
                revert(add(out, 32), mload(out))
            }
        }
        billed = standard + exec > floor ? standard + exec : floor;
        assertLe(billed, CAP);
        ret = abi.decode(out, (bytes));
    }

    function _batch() internal view returns (bytes32[] memory leaves, address h, address p, uint256 chain) {
        string memory j = vm.readFile(string.concat(FIX, "/batch.json"));
        leaves = vm.parseJsonBytes32Array(j, ".leaves");
        h = vm.parseJsonAddress(j, ".hardened72");
        p = vm.parseJsonAddress(j, ".pool");
        chain = vm.parseJsonUint(j, ".chainId");
    }

    function _pub(uint256 job) internal view returns (uint256[8] memory pub) {
        bytes memory raw =
            vm.parseBytes(vm.trim(vm.readFile(string.concat("test/fixtures/garnish/job-", vm.toString(job), ".pub"))));
        assertEq(raw.length, 256);
        for (uint256 i; i < 8; ++i) {
            uint256 w;
            assembly ("memory-safe") {
                w := mload(add(add(raw, 32), mul(i, 32)))
            }
            pub[i] = w;
        }
    }

    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"01", l, r));
    }

    /// 0x01 || count 3 || index || the two siblings of leaf `i` in a tree of three (the last leaf pairs with itself) || tail
    function _slowProof(bytes32[] memory leaves, uint256 i, bytes memory tail) internal pure returns (bytes memory) {
        bytes32 first = i == 0 ? leaves[1] : i == 1 ? leaves[0] : leaves[2];
        bytes32 second = i == 2 ? _node(leaves[0], leaves[1]) : _node(leaves[2], leaves[2]);
        return abi.encodePacked(hex"01", uint16(3), uint16(i), first, second, tail);
    }

    /// The landing with the proof's batch published at the address the proof binds.
    function _published() internal returns (DualMode there, bytes32[] memory leaves, address p) {
        address h;
        uint256 chain;
        (leaves, h, p, chain) = _batch();
        assertEq(block.chainid, chain);
        assertEq(leaves.length, 3);
        for (uint256 i; i < 3; ++i) {
            assertEq(leaves[i], keccak256(abi.encodePacked(bytes1(0), _pub(i))), "a leaf is a real spend's eight words");
        }
        console.log("whole stream, billed gas:", _streamAll());
        if (p.code.length == 0) vm.etch(p, hex"00");

        // at the landing's own address the id differs (the proof binds another verifier address): refused, nothing recorded
        vm.expectRevert(DualMode.Unverified.selector);
        dual.publish(st.pool, leaves, "");
        vm.expectRevert(DualMode.Unverified.selector);
        dual.publish(p, leaves, "");

        vm.cloneAccount(st.dual, h);
        there = DualMode(h);
        bytes32 root = _node(_node(leaves[0], leaves[1]), _node(leaves[2], leaves[2]));
        bytes32 id = there.idFor(p, 3, root);
        assertEq(id, COMMITTED, "the contract's id for this batch is the 32 bytes the guest committed");
        assertFalse(there.accepted(id));

        // another pool, a leaf changed, a leaf dropped, the leaves in another order: each is another id, none was proved
        vm.expectRevert(DualMode.Unverified.selector);
        there.publish(st.pool, leaves, "");
        bytes32[] memory bad = new bytes32[](3);
        (bad[0], bad[1], bad[2]) = (leaves[0], leaves[1], bytes32(uint256(leaves[2]) ^ 1));
        vm.expectRevert(DualMode.Unverified.selector);
        there.publish(p, bad, "");
        (bad[0], bad[1], bad[2]) = (leaves[1], leaves[0], leaves[2]);
        vm.expectRevert(DualMode.Unverified.selector);
        there.publish(p, bad, "");
        bytes32[] memory two = new bytes32[](2);
        (two[0], two[1]) = (leaves[0], leaves[1]);
        vm.expectRevert(DualMode.Unverified.selector);
        there.publish(p, two, "");

        uint256 g = gasleft();
        there.publish(p, leaves, "");
        console.log("publish gas:", g - gasleft());
        assertTrue(there.accepted(id));
        vm.expectRevert(DualMode.AlreadyPublished.selector);
        there.publish(p, leaves, "");
    }

    /// A real batch of three real spends publishes, and a spend of it verifies with its branch and its own BLS proof. The
    /// one BLS proof the fixtures hold for these words is job 0's, under the benchmark key, so that verifier's code stands
    /// at the BLS leg's address here.
    function test_aRealBatchOfThePacketProgramPublishesAndASpendOfItVerifies() public {
        (DualMode there, bytes32[] memory leaves, address p) = _published();
        vm.etch(address(there.bls()), address(new BenchBLS()).code);
        bytes memory bls0 = Canary.benchProof();
        uint256[8] memory pub0 = _pub(0);
        assertFalse(there.fastOff());

        bytes memory proof = _slowProof(leaves, 0, bls0);
        assertLe(proof.length - 1, there.SLOW_MAX_PROOF());
        vm.prank(p);
        uint256 g = gasleft();
        assertTrue(there.verifyProof(proof, pub0), "job 0: its branch and its BLS proof");
        console.log("slow verifyProof gas (branch of 3 + BLS):", g - gasleft());

        // only the pool the batch names can spend from it
        assertFalse(there.verifyProof(proof, pub0), "another caller");
        vm.prank(st.pool);
        assertFalse(there.verifyProof(proof, pub0), "another pool");
        // the branch alone is not enough while the BLS leg works
        vm.prank(p);
        assertFalse(there.verifyProof(_slowProof(leaves, 0, ""), pub0), "no BLS proof");
        // job 0's BLS proof does not pay job 1 or job 2
        for (uint256 i = 1; i < 3; ++i) {
            vm.prank(p);
            (bool ok, bytes memory out) =
                address(there).staticcall(abi.encodeCall(DualMode.verifyProof, (_slowProof(leaves, i, bls0), _pub(i))));
            assertTrue(!ok || !abi.decode(out, (bool)), "another spend's BLS proof");
        }
        // one word of the spend changed: the leaf is another leaf
        pub0[7] ^= 1;
        vm.prank(p);
        assertFalse(there.verifyProof(proof, pub0), "a changed public word");
        pub0[7] ^= 1;
        // a wrong index, a wrong sibling
        vm.prank(p);
        assertFalse(there.verifyProof(_slowProof(leaves, 1, bls0), pub0), "leaf 0 claimed at index 1");
        proof[5] ^= 0x01;
        vm.prank(p);
        assertFalse(there.verifyProof(proof, pub0), "a changed sibling");
        proof[5] ^= 0x01;
        // the packet alone is not a mode while fast mode is on
        vm.prank(p);
        assertFalse(there.verifyProof(abi.encodePacked(hex"02", vm.readFileBinary("test/fixtures/garnish/job-0.bin")), pub0));
    }

    /// Once the BLS leg has stopped and the switch is thrown, each of the three spends verifies with its branch alone (the
    /// third leaf's first sibling is itself), with or without 512 bytes behind it.
    function test_afterTheSwitchEachSpendOfTheRealBatchVerifiesWithItsBranch() public {
        (DualMode there, bytes32[] memory leaves, address p) = _published();
        vm.etch(address(there.bls()), hex"5f5ffd");
        there.tripDead{gas: 5_000_000}();
        assertTrue(there.fastOff());
        for (uint256 i; i < 3; ++i) {
            uint256[8] memory pub = _pub(i);
            vm.prank(p);
            assertTrue(there.verifyProof(_slowProof(leaves, i, ""), pub), "branch alone");
            vm.prank(p);
            assertTrue(there.verifyProof(_slowProof(leaves, i, new bytes(512)), pub), "512 bytes nobody reads");
            vm.prank(p);
            assertFalse(there.verifyProof(_slowProof(leaves, i, new bytes(511)), pub), "another tail length");
            vm.prank(p);
            assertFalse(there.verifyProof(_slowProof(leaves, (i + 1) % 3, ""), pub), "another index");
            pub[2] ^= 1;
            vm.prank(p);
            assertFalse(there.verifyProof(_slowProof(leaves, i, ""), pub), "a changed public word");
        }
        // the third leaf's first sibling must be the leaf itself
        bytes memory forged =
            abi.encodePacked(hex"01", uint16(3), uint16(2), leaves[1], _node(leaves[0], leaves[1]));
        vm.prank(p);
        assertFalse(there.verifyProof(forged, _pub(2)), "an odd leaf paired with another");
    }

    /// The first program's real proof does not settle in this stack: S0 holds the packet program's key.
    function test_theFirstProgramsRealProofDoesNotSettleHere() public {
        (bool ok, bytes memory why) = address(this).call(abi.encodeCall(this.streamOf, (FIRST)));
        assertFalse(ok, "the first program's stream ran to its end");
        // refused by S0, whose statement names another program (ZkStatementStage.NotStatement), not for a chunk's length
        assertEq(bytes32(bytes4(why)), bytes32(bytes4(keccak256("NotStatement(uint256)"))), "refused by S0's statement check");
        string memory j = vm.readFile(string.concat(FIRST, "/batch.json"));
        bytes32[] memory leaves = vm.parseJsonBytes32Array(j, ".leaves");
        address h = vm.parseJsonAddress(j, ".hardened72");
        address p = vm.parseJsonAddress(j, ".pool");
        if (p.code.length == 0) vm.etch(p, hex"00");
        vm.cloneAccount(st.dual, h);
        vm.expectRevert(DualMode.Unverified.selector);
        DualMode(h).publish(p, leaves, "");
    }

    /// What a proof of a batch for this landing must commit: the guest's context for DualMode.
    function test_reproveContext() public view {
        (, address h, address p,) = _batch();
        console.log("re-prove --ctx: chain", block.chainid);
        console.log("  DualMode", st.dual);
        console.log("  pool", st.pool);
        console.log("  bound by the existing proof: verifier", h);
        console.log("  and pool", p);
        assertTrue(st.dual != h && st.pool != p);
        assertEq(address(ShieldedPoolV2(st.pool).verifier()), st.dual);
        assertEq(address(dual.slow().SHRINK()), st.stream);
    }

    /// The shipped pins file is what this landing gives: write it again with DUAL_MODE_WRITE_PINS=slow-mode/pins-dual-v1.json.
    function test_theShippedPinsAreThisLanding() public view {
        string memory path = "slow-mode/pins-dual-v1.json";
        deployer.checkPins(path);
        string memory j = vm.readFile(path);
        assertEq(vm.parseJsonString(j, ".note"), PINS_NOTE, "note");
        assertEq(vm.parseJsonAddress(j, ".factory"), FACTORY, "factory");
        assertEq(vm.parseJsonBytes32(j, ".salt"), keccak256(abi.encode("Tacit/PoolV2/SlowMode", "v1")), "salt");
        assertEq(vm.parseJsonString(j, ".fixture"), FIX, "fixture");
        assertEq(vm.parseJsonString(j, ".vendor"), deployer.vendorTag(), "vendor");
    }

    function test_dualDeployLimitsAndIdempotent() public {
        for (uint256 i; i < deployer.costCount(); i++) {
            DeploySlowMode.Cost memory c = deployer.costAt(i);
            console.log(string.concat(c.name, ": init ", vm.toString(c.initBytes), " B, tx gas ~", vm.toString(c.txGas)));
            assertLe(c.txGas, CAP, c.name);
            assertLe(c.initBytes, 49_152, c.name);
        }
        DeploySlowMode again = new DeploySlowMode();
        DeploySlowMode.Stack memory s2 =
            again.deployDual(FIX, keccak256(abi.encode("Tacit/PoolV2/SlowMode", "v1")), again.dualBlsInit(false), true);
        assertEq(s2.dual, st.dual);
        assertEq(s2.pool, st.pool);
        assertEq(again.pinCount(), deployer.pinCount());
    }
}
