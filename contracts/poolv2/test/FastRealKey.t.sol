// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, console} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {Poseidon2H2, Poseidon2H3, Poseidon2Climb} from "../src/Poseidon2Parts.sol";
import {DualMode} from "../src/DualMode.sol";
import {Fast} from "./reference/Fast.sol";
import {TransactVerifier} from "../src/TransactVerifier.sol";
import {DeployPoolV2} from "../script/DeployPoolV2.s.sol";
import {FakeStream} from "./slow/SlowModeFake.t.sol";
import {Canary} from "./Canary.sol";

/// Fast mode end to end on the REAL keys: the BLS12-381 Groth16 verifier generated (tools/pool-v2/gen-verifier.mjs) from the sealed
/// phase-2 verifying key (not the DEV key), the pinned garnish v2 runtime, and DualMode (and the test-reference Fast, DualMode's
/// fast leg on its own) in front of ShieldedPoolV2. test/fixtures/fast-real/t1.json was written by
/// tools/pool-v2/make-fast-real-fixture.mjs: a shield, then T1 (1 in, 2 out, exit + fee) proven with the sealed proving key, a garnish
/// packet for the same eight public inputs, and 0x00 || BLS || packet. Only slow mode's stream is a stand-in (FakeStream): slow mode is
/// not exercised here.
contract FastRealKeyTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant UNIT = 1e10;
    /// The init code hash pinned for the ceremony verifier (branch v2-release, DeployPoolV2.CEREMONY_VERIFIER_INITCODE_HASH there).
    bytes32 constant CEREMONY_INITCODE = 0x793fcb16831c83b0758d8fc251bb23d99d836c38b2c18ad509fd7e20dc3485aa;
    /// geth's txpool limit on a whole transaction (txMaxSize, 4 * 32 KiB).
    uint256 constant TXPOOL_MAX = 131072;

    string json;
    TransactVerifier bls;
    address garnish;
    DualMode dual;
    ShieldedPoolV2 pool;
    address alice = makeAddr("alice");
    address recipient;
    address relayer;

    function setUp() public {
        json = vm.readFile("test/fixtures/fast-real/t1.json");
        assertEq(block.chainid, vm.parseJsonUint(json, ".chainId"));
        recipient = vm.parseJsonAddress(json, ".addresses.recipient");
        relayer = vm.parseJsonAddress(json, ".addresses.relayer");

        bls = new TransactVerifier();
        bytes memory init = new DeployPoolV2().garnishInit();
        address g;
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
        garnish = g;
        FakeStream stream = new FakeStream(keccak256("slow mode is not exercised here"));
        dual = new DualMode(IPoolV2Verifier(address(bls)), garnish, stream, address(stream).codehash, Canary.sealedProof(), Canary.sealedPub());
        vm.deal(alice, 10 ether);
    }

    /// The pool on the fixture's address with `v` as its verifier (each test lands one: the address is fixed, so only one per test).
    function _pool(IPoolV2Verifier v) internal {
        Poseidon2Hasher hasher = new Poseidon2Hasher(new Poseidon2H2(), new Poseidon2H3(), new Poseidon2Climb());
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        address to = vm.parseJsonAddress(json, ".addresses.pool");
        deployCodeTo("src/ShieldedPoolV2.sol:ShieldedPoolV2", abi.encode(v, IPoolV2Hasher(address(hasher)), cfg), to);
        pool = ShieldedPoolV2(to);
        assertEq(pool.root(), vm.parseJsonUint(json, ".emptyRoot"));
    }

    function _tx() internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.proof = vm.parseJsonBytes(json, ".proof");
        t.root = vm.parseJsonUint(json, ".tx.root");
        t.asset = vm.parseJsonUint(json, ".tx.asset");
        uint256[] memory nf = vm.parseJsonUintArray(json, ".tx.nf");
        uint256[] memory out = vm.parseJsonUintArray(json, ".tx.out");
        t.nf = [nf[0], nf[1]];
        t.out = [out[0], out[1]];
        t.recipient = vm.parseJsonAddress(json, ".tx.recipient");
        t.exit = uint64(vm.parseJsonUint(json, ".tx.exit"));
        t.relayer = vm.parseJsonAddress(json, ".tx.relayer");
        t.fee = uint64(vm.parseJsonUint(json, ".tx.fee"));
        t.caller = vm.parseJsonAddress(json, ".tx.caller");
        t.memo0 = vm.parseJsonBytes(json, ".tx.memo0");
        t.memo1 = vm.parseJsonBytes(json, ".tx.memo1");
        t.exitData = vm.parseJsonBytes(json, ".tx.exitData");
    }

    function _pub() internal view returns (uint256[8] memory p) {
        uint256[] memory a = vm.parseJsonUintArray(json, ".pub");
        for (uint256 i; i < 8; ++i) p[i] = a[i];
    }

    function _shield() internal {
        vm.prank(alice);
        uint256 index = pool.shield{value: 1 ether}(
            ETH, uint64(vm.parseJsonUint(json, ".shield.units")), vm.parseJsonUint(json, ".shield.inner"), ""
        );
        assertEq(index, vm.parseJsonUint(json, ".shield.index"));
        assertEq(pool.root(), vm.parseJsonUint(json, ".shield.rootAfter"), "root after shield (Solidity tree = JS tree)");
    }

    function _refused(ShieldedPoolV2.Transaction memory t) internal {
        // a broken point makes a precompile fail, which burns the gas it was given: a bounded call keeps that small
        vm.prank(relayer);
        (bool ok, bytes memory ret) = address(pool).call{gas: 20_000_000}(abi.encodeCall(ShieldedPoolV2.transact, (t)));
        assertFalse(ok, "accepted");
        assertEq(bytes4(ret), ShieldedPoolV2.InvalidProof.selector, "refused for another reason");
    }

    // ─────────── the keys ───────────

    /// The BLS verifier is the one pinned for the ceremony: generated from the sealed vk, same init code as v2-release's pin.
    function test_verifierIsTheCeremonyOne() public view {
        assertEq(keccak256(type(TransactVerifier).creationCode), CEREMONY_INITCODE);
        assertEq(bls.N_PUBLIC(), 8);
        assertEq(garnish.codehash, dual.GARNISH_RUNTIME());
        assertEq(vm.parseJsonString(json, ".keys['transact_final.zkey']"), "4a126477b0c8d3d49dd6959738146ea05de0488c8bed21820117cf8815bde9e7");
        assertEq(vm.parseJsonString(json, ".keys['transact_vk.json']"), "80ac2ecd621f1dfd10bd685427a78e77154c826ac2790664c5238e42c7e38618");
    }

    /// Each leg alone, on the exact statement the pool computes.
    function test_legs() public {
        _pool(IPoolV2Verifier(address(dual)));
        _shield();
        ShieldedPoolV2.Transaction memory t = _tx();
        assertEq(pool.extHashOf(t), vm.parseJsonUint(json, ".extHash"), "extHash: Solidity = JS");
        uint256[8] memory pub = _pub();
        assertEq(pub[7], pool.extHashOf(t));
        bytes memory p = t.proof;
        assertEq(uint8(p[0]), 0, "fast tag");
        bytes memory blsPart = new bytes(512);
        for (uint256 i; i < 512; ++i) blsPart[i] = p[1 + i];
        assertTrue(bls.verifyProof(blsPart, pub), "BLS leg on the sealed key");
        bytes memory raw = abi.encodePacked(pub);
        bytes memory packet = new bytes(p.length - 513);
        for (uint256 i; i < packet.length; ++i) packet[i] = p[513 + i];
        (bool ok, bytes memory ret) = garnish.staticcall(bytes.concat(raw, packet));
        assertTrue(ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1, "garnish leg");
        assertTrue(dual.verifyProof(p, pub), "DualMode");
        // the BLS proof alone (no packet), and the packet under the slow tag, are refused
        assertFalse(dual.verifyProof(bytes.concat(hex"00", blsPart), pub));
        p[0] = 0x01;
        assertFalse(dual.verifyProof(p, pub));
    }

    // ─────────── the spend ───────────

    /// Shield, then T1 through the pool with the real proof: accepted, paid, the outputs in the tree, the nullifier spent. Gas and size.
    function test_realFastSpend() public {
        _pool(IPoolV2Verifier(address(dual)));
        _shield();
        ShieldedPoolV2.Transaction memory t = _tx();
        bytes memory data = abi.encodeCall(ShieldedPoolV2.transact, (t));

        vm.prank(relayer);
        pool.transact(t);

        assertEq(pool.root(), vm.parseJsonUint(json, ".rootAfter"), "root after T1");
        assertTrue(pool.spent(t.nf[0]));
        assertEq(recipient.balance, 0.09 ether);
        assertEq(relayer.balance, 0.01 ether);
        assertEq(pool.held(ETH), 100_000_000 - 10_000_000);
        assertEq(pool.nextIndex(), 4);

        // Gas is measured on a real node (test/runs/FastRealKeyRun.s.sol: the receipt): a gasleft() difference here would include this
        // test's own memory, which the parsed fixture has already made large. The calldata alone sets a floor the receipt cannot go under.
        uint256 zeros;
        for (uint256 i; i < data.length; ++i) if (data[i] == 0) ++zeros;
        uint256 tokens = zeros + 4 * (data.length - zeros);
        console.log("proof bytes (0x00 || BLS || packet):", t.proof.length);
        console.log("transact calldata bytes:", data.length);
        console.log("calldata zero bytes:", zeros);
        console.log("intrinsic, 21000 + 4 per token (EIP-2028):", 21000 + 4 * tokens);
        console.log("EIP-7623 floor, 21000 + 10 per token:", 21000 + 10 * tokens);
        assertLe(t.proof.length - 1, dual.FAST_MAX_PROOF());
        // the signed transaction adds its envelope (nonce, fees, gas, to, value, signature, RLP headers): well under 200 bytes
        assertLt(data.length + 200, TXPOOL_MAX, "over the 128 KiB txpool limit");
    }

    /// The same proof through the test-reference Fast (DualMode's fast leg on its own): accepted (Fast takes no tag byte).
    function test_realFastSpendThroughModesFast() public {
        Fast f = new Fast(IPoolV2Verifier(address(bls)), garnish);
        _pool(IPoolV2Verifier(address(f)));
        _shield();
        ShieldedPoolV2.Transaction memory t = _tx();
        bytes memory p = t.proof;
        bytes memory untagged = new bytes(p.length - 1);
        for (uint256 i; i < untagged.length; ++i) untagged[i] = p[1 + i];
        t.proof = untagged;
        vm.prank(relayer);
        pool.transact(t);
        assertEq(pool.root(), vm.parseJsonUint(json, ".rootAfter"));
        assertEq(recipient.balance, 0.09 ether);
    }

    // ─────────── refusals ───────────

    /// One flipped bit in the BLS part (in A, B and C, each on its own): refused, nothing spent.
    function test_flippedBitInBls() public {
        _pool(IPoolV2Verifier(address(dual)));
        _shield();
        uint256[4] memory pos = [uint256(1 + 100), 1 + 200, 1 + 383, 1 + 500];
        for (uint256 k; k < pos.length; ++k) {
            ShieldedPoolV2.Transaction memory t = _tx();
            t.proof[pos[k]] ^= 0x01;
            _refused(t);
        }
        assertFalse(pool.spent(_tx().nf[0]));
    }

    /// One flipped bit in the garnish packet (early in the body, the grind nonce, the last byte): refused.
    function test_flippedBitInGarnish() public {
        _pool(IPoolV2Verifier(address(dual)));
        _shield();
        ShieldedPoolV2.Transaction memory t0 = _tx();
        uint256[3] memory pos = [uint256(513 + 300), 513 + 83 * 32 + 31, t0.proof.length - 1];
        for (uint256 k; k < pos.length; ++k) {
            ShieldedPoolV2.Transaction memory t = _tx();
            t.proof[pos[k]] ^= 0x01;
            _refused(t);
        }
        assertFalse(pool.spent(t0.nf[0]));
    }

    /// A wrong public input: out1, exit + fee, and (through extHash) the recipient and the exit/fee split.
    function test_wrongPublicInput() public {
        _pool(IPoolV2Verifier(address(dual)));
        _shield();
        ShieldedPoolV2.Transaction memory t = _tx();
        t.out[1] += 1;
        _refused(t);
        t = _tx();
        t.exit -= 1;
        _refused(t);
        t = _tx();
        (t.exit, t.fee) = (t.exit - 1, t.fee + 1); // same exit + fee, other extHash
        _refused(t);
        t = _tx();
        t.recipient = address(0xdead);
        _refused(t);
        assertFalse(pool.spent(t.nf[0]));
    }

    /// The accepted transaction sent again: refused on the nullifier.
    function test_replayedNullifier() public {
        _pool(IPoolV2Verifier(address(dual)));
        _shield();
        ShieldedPoolV2.Transaction memory t = _tx();
        vm.prank(relayer);
        pool.transact(t);
        vm.prank(relayer);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(t);
    }
}
