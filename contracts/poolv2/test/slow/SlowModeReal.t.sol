// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, console} from "forge-std/Test.sol";
import {DeploySlowMode} from "./DeploySlowMode.sol";
import {Hardened72} from "../reference/Hardened72.sol";
import {ZirenBlockVerifier} from "../../src/ZirenBlockVerifier.sol";

interface IZkStream {
    function begin(bytes calldata chunk, bytes32 digest) external returns (bytes memory);
    function step(uint256 index, bytes calldata state, bytes calldata chunk) external returns (bytes memory);
    function verified(bytes32) external view returns (bool);
    function verify(bytes calldata, bytes32 digest) external view returns (bool);
    function STEPS() external view returns (uint256);
}

/// The real slow-mode stack, deployed by test/slow/DeploySlowMode.sol's `deploy` (the vendored zk-stages stages and the
/// pool's generated stream, constructor arguments from the fixture), streaming the real zk shrink proof of a batch of three
/// of the fri72 guest (ziren-fri72/ziren-proving-run/packets-n3, the pinned fixture; SLOW_MODE_FIXTURE names another) begin +
/// every step under the 16,777,216-gas cap, then read through the leg of the reference Hardened72.
///
/// That proof commits one 32-byte DualMode batch id (profile word ".../v2") for the context its batch.json names (chain
/// 31337, verifier 0xaA21... under the key `hardened72`, pool 0xfc78..., three leaves): the 32 committed bytes are rebuilt
/// here from batch.json (no public_values.bin is kept next to it). The reference Hardened72 keeps the first program's word
/// (".../v1"), so it publishes nothing from this proof (`test_theReferenceOfTheFirstWordTakesNothingFromTheRealBatch`);
/// DualModeRealTest publishes the batch into DualMode.
contract SlowModeRealTest is Test {
    uint256 constant CAP = 16_777_216;
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    // the Arachnid deterministic-deployment proxy's runtime code (what anvil and every chain with it hold)
    bytes constant FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    address constant BENCH_H72 = 0x1111111111111111111111111111111111111111;
    address constant BENCH_POOL = 0x2222222222222222222222222222222222222222;

    string fix;
    string proofDir; // the proof streamed (calls, public_values.bin); defaults to the deploy fixture's own
    DeploySlowMode deployer;
    DeploySlowMode.Stack st;
    IZkStream stream;
    Hardened72 h72;
    bytes committed;

    function setUp() public {
        fix = vm.envOr("SLOW_MODE_FIXTURE", string("ziren-fri72/ziren-proving-run/packets-n3"));
        // a different proof of the same program, streamed into the stack built from `fix` (same packet plan expected)
        proofDir = vm.envOr("SLOW_MODE_PROOF", fix);
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_CODE);
        deployer = new DeploySlowMode();
        st = deployer.deploy(fix, keccak256("SlowModeRealTest"), true);
        stream = IZkStream(st.stream);
        h72 = Hardened72(st.hardened72);
        string memory pv = string.concat(proofDir, "/public_values.bin");
        if (vm.exists(pv)) {
            bytes memory framed = vm.readFileBinary(pv);
            committed = new bytes(framed.length - 8);
            for (uint256 i; i < committed.length; i++) committed[i] = framed[i + 8];
        } else {
            committed = abi.encodePacked(_batchId(vm.readFile(string.concat(proofDir, "/batch.json"))));
        }
    }

    /// The id the guest commits for batch.json's batch: DualMode.idFor(pool, n, root) at batch.json's verifier address, with
    /// the packet program's profile word (the reference Hardened72 here keeps the first program's word, ".../v1").
    function _batchId(string memory j) internal pure returns (bytes32) {
        bytes32[] memory leaves = vm.parseJsonBytes32Array(j, ".leaves");
        uint256 n = leaves.length;
        for (uint256 w = n; w > 1; w = (w + 1) / 2) {
            for (uint256 i; i < w; i += 2) {
                leaves[i / 2] = keccak256(abi.encodePacked(bytes1(0x01), leaves[i], leaves[i + 1 < w ? i + 1 : i]));
            }
        }
        return keccak256(
            abi.encode(
                keccak256("Tacit/PoolV2/FRI72/v2"), vm.parseJsonUint(j, ".chainId"),
                vm.parseJsonAddress(j, ".hardened72"), vm.parseJsonAddress(j, ".pool"), n, leaves[0]
            )
        );
    }

    function _calls() internal returns (bytes memory beginData, bytes[] memory chunks) {
        string memory f = string.concat(proofDir, "/stream/calls");
        beginData = vm.parseJsonBytes(vm.readLine(f), ".data");
        uint256 n = stream.STEPS();
        chunks = new bytes[](n);
        for (uint256 k; k < n; k++) {
            string memory line = vm.readLine(f);
            assertEq(vm.parseJsonUint(line, ".step"), k);
            chunks[k] = vm.parseJsonBytes(line, ".chunk");
        }
        vm.closeFile(f);
    }

    /// One transaction's worth: intrinsic + calldata (EIP-7623 floor too) + execution, under the cap and the mempool size.
    function _send(bytes memory data, string memory label) internal returns (bytes memory ret, uint256 billed) {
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
        console.log(string.concat(label, ": calldata ", vm.toString(data.length), " B, execution ", vm.toString(exec), ", billed ", vm.toString(billed)));
        assertLe(billed, CAP, "over the transaction gas cap");
        assertLe(data.length, 131_072 - 256, "over the mempool size");
        ret = abi.decode(out, (bytes));
    }

    function _streamAll() internal returns (uint256 total) {
        (bytes memory beginData, bytes[] memory chunks) = _calls();
        (bytes memory state, uint256 b) = _send(beginData, "begin");
        total = b;
        for (uint256 k; k < chunks.length; k++) {
            (state, b) =
                _send(abi.encodeCall(IZkStream.step, (k, state, chunks[k])), string.concat("step ", vm.toString(k)));
            total += b;
        }
        console.log("whole stream, billed gas:", total);
    }

    function test_streamRealProofThenHardened72LegReadsIt() public {
        bytes32 digest = sha256(committed);
        ZirenBlockVerifier leg = h72.verifier();
        assertFalse(leg.verify(committed, ""), "nothing before the stream");
        _streamAll();
        assertTrue(stream.verified(digest));
        uint256 g = gasleft();
        bool ok = leg.verify(committed, "");
        console.log("final check, Hardened72 leg verify (sha256 + stream read) execution gas:", g - gasleft());
        assertTrue(ok);
        assertEq(committed.length, 32, "the guest commits exactly one 32-byte batch id");
    }

    /// The bench batch's own context, rebuilt: Hardened72 at 0x11..11 on chain 31337 over this stream, a pool at 0x22..22.
    /// The digest it would ask for is SHA-256 of keccak(PROFILE, 31337, 0x11..11, 0x22..22, 1, leaf); without the leaf
    /// nothing publishes, and a guessed leaf is refused cleanly.
    function test_benchContextNeedsTheLeaf() public {
        _streamAll();
        assertEq(block.chainid, 31337);
        vm.cloneAccount(st.hardened72, BENCH_H72);
        vm.etch(BENCH_POOL, hex"00");
        Hardened72 bench = Hardened72(BENCH_H72);
        bytes32[] memory guess = new bytes32[](1);
        guess[0] = keccak256("not the bench leaf");
        vm.expectRevert(Hardened72.Unverified.selector);
        bench.publish(BENCH_POOL, guess, "");
    }

    /// The real proof is the packet program's (word ".../v2"): the slow-only reference, which keeps the first program's
    /// word, takes nothing from it even at the address the proof binds. DualModeRealTest publishes this batch into DualMode.
    function test_theReferenceOfTheFirstWordTakesNothingFromTheRealBatch() public {
        string memory bf = string.concat(proofDir, "/batch.json");
        if (!vm.exists(bf)) {
            console.log("no batch.json next to the fixture: the proof's leaves were not saved, publish not driven");
            vm.skip(true);
        }
        string memory j = vm.readFile(bf);
        bytes32[] memory leaves = vm.parseJsonBytes32Array(j, ".leaves");
        uint256 chain = vm.parseJsonUint(j, ".chainId");
        address hAt = vm.parseJsonAddress(j, ".hardened72");
        address pAt = vm.parseJsonAddress(j, ".pool");
        _streamAll();
        vm.chainId(chain);
        if (hAt != st.hardened72) vm.cloneAccount(st.hardened72, hAt);
        if (pAt.code.length == 0) vm.etch(pAt, hex"00");
        assertTrue(stream.verified(sha256(committed)), "the stream settled the proof's digest");
        vm.expectRevert(Hardened72.Unverified.selector);
        Hardened72(hAt).publish(pAt, leaves, "");
    }

    /// The stream refuses a run whose digest is not the proof's: begin with the right chunk and any other digest fails in S0.
    function test_beginBindsTheDigestToTheProof() public {
        (bytes memory beginData,) = _calls();
        bytes32 real = sha256(committed);
        (bytes memory c, bytes32 d) = abi.decode(_args(beginData), (bytes, bytes32));
        assertEq(d, real, "the leader's begin names the proof's digest");
        (bool ok,) = address(stream).call(abi.encodeCall(IZkStream.begin, (c, real ^ bytes32(uint256(1)))));
        assertFalse(ok, "another digest is refused");
        (ok,) = address(stream).call(abi.encodeCall(IZkStream.begin, (c, real)));
        assertTrue(ok);
    }

    function _args(bytes memory call) internal pure returns (bytes memory a) {
        a = new bytes(call.length - 4);
        for (uint256 i; i < a.length; i++) a[i] = call[i + 4];
    }

    /// Hardened72's publish over the REAL stream contract, its verdict set by writing `verified[digest]` into the stream's
    /// storage. A STORAGE CHEAT, not a proof: it shows the real stream's verdict slot is what publish reads and what publish
    /// costs against it; the proof path is the test above.
    function test_publishReadsRealStreamVerdict_storageCheat() public {
        bytes32[] memory a = new bytes32[](4);
        for (uint256 i; i < 4; i++) a[i] = keccak256(abi.encode("leaf", i));
        bytes32 root = keccak256(
            abi.encodePacked(
                hex"01",
                keccak256(abi.encodePacked(hex"01", a[0], a[1])),
                keccak256(abi.encodePacked(hex"01", a[2], a[3]))
            )
        );
        bytes32 digest = sha256(abi.encodePacked(h72.idFor(st.pool, 4, root)));
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(st.pool, a, "");
        // ZkStreamBase: slot 0 `recorded`, slot 1 `verified` (S0..S5 are immutables)
        vm.store(address(stream), keccak256(abi.encode(digest, uint256(1))), bytes32(uint256(1)));
        assertTrue(stream.verified(digest), "slot layout");
        uint256 g = gasleft();
        h72.publish(st.pool, a, "");
        console.log("publish execution gas, n = 4, real stream (storage cheat):", g - gasleft());
        assertTrue(h72.accepted(h72.idFor(st.pool, 4, root)));
    }

    function test_deployIsIdempotentAndPinned() public {
        DeploySlowMode again = new DeploySlowMode();
        again.setAllowOverLimits(true);
        DeploySlowMode.Stack memory s2 = again.deploy(fix, keccak256("SlowModeRealTest"), true);
        assertEq(s2.stream, st.stream);
        assertEq(s2.hardened72, st.hardened72);
        assertEq(s2.pool, st.pool);
        assertEq(again.pinCount(), deployer.pinCount());
        for (uint256 i; i < again.pinCount(); i++) {
            assertEq(again.pinAt(i).codeHash, deployer.pinAt(i).codeHash);
            assertEq(again.pinAt(i).at, deployer.pinAt(i).at);
        }
        // a different salt lands a different, equally checked stack
        DeploySlowMode third = new DeploySlowMode();
        third.setAllowOverLimits(true);
        DeploySlowMode.Stack memory s3 = third.deploy(fix, keccak256("other"), false);
        assertTrue(s3.stream != st.stream);
        assertEq(s3.pool, address(0));
    }

    /// Every deploy transaction against Osaka's limits (EIP-7825 gas cap, EIP-3860 init code size). S2 (ZkZerocheckStage)'s
    /// AIR programs and machine table land as their own ZkAir data contracts first, so every contract fits, with no
    /// local-only override needed.
    function test_deployLimits() public {
        for (uint256 i; i < deployer.costCount(); i++) {
            DeploySlowMode.Cost memory c = deployer.costAt(i);
            bool bad = c.txGas > CAP || c.initBytes > 49_152;
            console.log(string.concat(c.name, ": init ", vm.toString(c.initBytes), " B, tx gas ~", vm.toString(c.txGas), bad ? "  OVER" : ""));
            assertFalse(bad, c.name);
        }
        // the strict (no override) path now lands the whole stack too
        DeploySlowMode strict = new DeploySlowMode();
        strict.deploy(fix, keccak256("strict"), false);
    }
}
