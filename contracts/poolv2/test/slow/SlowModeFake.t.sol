// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Hardened72} from "../reference/Hardened72.sol";
import {IZirenProofVerifier, ZirenBlockVerifier} from "../../src/ZirenBlockVerifier.sol";
import {ShieldedPoolV2, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";

/// TEST ONLY: the smallest stand-in for zk-stages' ZkShrinkStream as Hardened72 sees it. The real stream's only externally
/// visible verdict is `verified[digest]`, set by the last `step` of a begin + steps run, and `verify(bytes, bytes32)`, which
/// ignores its bytes and reads that mapping. `record` stands for a finished run (no proof is checked here). `PROGRAM` only
/// makes two fakes differ in code, as two streams pinned to different programs (S0's zkm_vk_digest) differ.
contract FakeStream is IZirenProofVerifier {
    bytes32 public immutable PROGRAM;
    mapping(bytes32 => bool) public verified;

    constructor(bytes32 program) {
        PROGRAM = program;
    }

    function record(bytes32 digest) external {
        verified[digest] = true;
    }

    function verify(bytes calldata, bytes32 digest) external view returns (bool) {
        return verified[digest];
    }
}

/// Slow mode's wiring with a fake stream: which digest Hardened72 asks the stream about, that only that digest settles a
/// batch, and that a settled batch spends through a real ShieldedPoolV2 (the h72 fixtures' real spends, chain 1, the pool
/// cloned to the fixtures' address so their extHash holds).
contract SlowModeFakeTest is Test {
    bytes32 constant PROFILE = keccak256("Tacit/PoolV2/FRI72/v1");
    uint256 constant UNIT = 1e10;
    uint256 constant ASSET = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    address constant PAYEE = 0x5656565656565656565656565656565656565656;

    FakeStream stream;
    FakeStream other;
    Hardened72 h72;
    ShieldedPoolV2 pool;
    IPoolV2Hasher hasher;

    function setUp() public {
        vm.chainId(1);
        vm.deal(address(this), 1 ether);
        stream = new FakeStream(keccak256("program A"));
        other = new FakeStream(keccak256("program B"));
        assertTrue(address(stream).codehash != address(other).codehash);
        h72 = new Hardened72(stream, address(stream).codehash);
        (,, address p,) = abi.decode(vm.readFileBinary("test/fixtures/h72/1.head"), (uint256, address, address, uint256));
        address a = deployCode("Poseidon2Parts.sol:Poseidon2H2");
        address b = deployCode("Poseidon2Parts.sol:Poseidon2H3");
        address c = deployCode("Poseidon2Parts.sol:Poseidon2Climb");
        hasher = IPoolV2Hasher(deployCode("Poseidon2Hasher.sol:Poseidon2Hasher", abi.encode(a, b, c)));
        ShieldedPoolV2.AssetConfig[] memory assets = new ShieldedPoolV2.AssetConfig[](1);
        assets[0] = ShieldedPoolV2.AssetConfig(ASSET, address(0), UNIT);
        address origin = deployCode("ShieldedPoolV2.sol:ShieldedPoolV2", abi.encode(h72, hasher, assets));
        vm.cloneAccount(origin, p);
        pool = ShieldedPoolV2(p);
        assertEq(address(pool.verifier()), address(h72));
    }

    // ---- helpers -----------------------------------------------------------------------------------------------------

    function pub(uint256 i) internal view returns (uint256[8] memory) {
        return abi.decode(vm.readFileBinary(string.concat("test/fixtures/h72/", vm.toString(i), ".pub")), (uint256[8]));
    }

    function statements(uint256 n) internal view returns (bytes32[] memory h) {
        h = new bytes32[](n);
        for (uint256 i; i < n; i++) h[i] = keccak256(abi.encodePacked(bytes1(0), pub(i)));
    }

    function fold(bytes32[] memory a) internal pure returns (bytes32) {
        bytes32[] memory w = new bytes32[](a.length);
        for (uint256 i; i < a.length; i++) w[i] = a[i];
        for (uint256 n = w.length; n > 1; n = (n + 1) / 2) {
            for (uint256 j; j < n; j += 2) w[j / 2] = keccak256(abi.encodePacked(hex"01", w[j], w[j + 1 < n ? j + 1 : j]));
        }
        return w[0];
    }

    /// The guest's commitment, written as fri72-core's `batch_id` builds it (six 32-byte words, keccak), independently of
    /// Hardened72.idFor.
    function guestId(uint256 chain, address h, address p, uint256 n, bytes32 root) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(PROFILE, bytes32(chain), bytes32(uint256(uint160(h))), bytes32(uint256(uint160(p))), bytes32(n), root)
        );
    }

    /// What the stream must have recorded: SHA-256 of the 32 bytes the guest commits (Ziren's committed-value digest, which
    /// S0 requires in public values 0..32).
    function digestFor(Hardened72 h, address p, bytes32[] memory leaves) internal view returns (bytes32) {
        return sha256(abi.encodePacked(guestId(block.chainid, address(h), p, leaves.length, fold(leaves))));
    }

    function path(bytes32[] memory a, uint256 index) internal pure returns (bytes memory branch) {
        uint256 n = a.length;
        branch = abi.encodePacked(uint16(n), uint16(index));
        while (n > 1) {
            uint256 sibling = index ^ 1;
            branch = bytes.concat(branch, a[sibling < n ? sibling : index]);
            for (uint256 j; j < n; j += 2) a[j / 2] = keccak256(abi.encodePacked(hex"01", a[j], a[j + 1 < n ? j + 1 : j]));
            index /= 2;
            n = (n + 1) / 2;
        }
    }

    function memo() internal pure returns (bytes memory m) {
        m = new bytes(1152);
        for (uint256 j; j < m.length; j++) m[j] = 0xab;
    }

    function txn(uint256 i, bytes memory proof) internal view returns (ShieldedPoolV2.Transaction memory t) {
        uint256[8] memory w = pub(i);
        t.root = w[0];
        t.asset = w[1];
        t.nf = [w[2], w[3]];
        t.out = [w[4], w[5]];
        t.proof = proof;
        if (i == 0) {
            t.memo0 = memo();
        } else {
            t.recipient = PAYEE;
            t.exit = 100;
        }
        require(pool.extHashOf(t) == w[7], "extHash");
    }

    function seed() internal {
        uint256 npk = hasher.h2(1, 220, 0);
        for (uint256 i; i < 16; i++) pool.shield{value: 100 * UNIT}(ASSET, 100, hasher.h2(2, npk, i + 1), "");
        require(pool.root() == pub(0)[0], "deposit tree");
    }

    function noCurves() internal {
        vm.expectCall(address(1), bytes(""), 0);
        for (uint160 i = 6; i <= 8; i++) vm.expectCall(address(i), bytes(""), 0);
        for (uint160 i = 10; i <= 17; i++) vm.expectCall(address(i), bytes(""), 0);
        vm.expectCall(address(256), bytes(""), 0);
    }

    // ---- the digest ----------------------------------------------------------------------------------------------------

    function test_digestHardened72AsksIsSha256OfGuestId() public {
        bytes32[] memory a = statements(3);
        bytes32 id = h72.idFor(address(pool), 3, fold(a));
        assertEq(id, guestId(1, address(h72), address(pool), 3, fold(a)), "idFor == fri72-core batch_id");
        bytes32 d = sha256(abi.encodePacked(id));
        stream.record(d);
        bytes memory receipt = hex"c0ffee";
        vm.expectCall(address(stream), abi.encodeCall(IZirenProofVerifier.verify, (receipt, d)), 1);
        h72.publish(address(pool), a, receipt);
        assertTrue(h72.accepted(id));
    }

    // ---- publish ---------------------------------------------------------------------------------------------------------

    function test_publishBeforeVerificationReverts() public {
        bytes32[] memory a = statements(2);
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), a, "");
        assertFalse(h72.accepted(h72.idFor(address(pool), 2, fold(a))));
        // a run of a different batch does not help
        stream.record(digestFor(h72, address(pool), statements(1)));
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), a, "");
    }

    function test_publishThenSpendThroughPool() public {
        noCurves();
        seed();
        bytes32[] memory a = statements(3);
        stream.record(digestFor(h72, address(pool), a));
        uint256 g = gasleft();
        h72.publish(address(pool), a, "");
        emit log_named_uint("publish execution gas (n = 3, fake stream: one cold SLOAD as the real one)", g - gasleft());
        vm.expectRevert(Hardened72.AlreadyPublished.selector);
        h72.publish(address(pool), a, "");
        for (uint256 i; i < 3; i++) {
            ShieldedPoolV2.Transaction memory t = txn(i, path(statements(3), i));
            pool.transact(t);
            assertTrue(pool.spent(t.nf[0]));
        }
        assertEq(PAYEE.balance, 200 * UNIT);
    }

    function test_publishGasBySize() public {
        uint256[4] memory sizes = [uint256(1), 4, 16, 256];
        for (uint256 k; k < sizes.length; k++) {
            bytes32[] memory a = new bytes32[](sizes[k]);
            for (uint256 i; i < a.length; i++) a[i] = keccak256(abi.encode(k, i));
            stream.record(digestFor(h72, address(pool), a));
            uint256 g = gasleft();
            h72.publish(address(pool), a, "");
            emit log_named_uint(string.concat("publish execution gas, n = ", vm.toString(sizes[k])), g - gasleft());
        }
    }

    function test_receiptBytesAreIgnored() public {
        bytes32[] memory a = statements(1);
        stream.record(digestFor(h72, address(pool), a));
        h72.publish(address(pool), a, hex"deadbeefdeadbeef");
        assertTrue(h72.accepted(h72.idFor(address(pool), 1, fold(a))));
    }

    // ---- replay ----------------------------------------------------------------------------------------------------------

    function test_noReplayIntoAnotherPool() public {
        bytes32[] memory a = statements(2);
        stream.record(digestFor(h72, address(pool), a));
        address otherPool = address(new FakeStream(keccak256("any contract")));
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(otherPool, a, "");
        h72.publish(address(pool), a, "");
    }

    function test_noReplayOnAnotherChain() public {
        bytes32[] memory a = statements(2);
        stream.record(digestFor(h72, address(pool), a)); // chain 1
        vm.chainId(10);
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), a, "");
        vm.chainId(1);
        h72.publish(address(pool), a, "");
    }

    function test_noReplayIntoAnotherHardened72OnTheSameStream() public {
        Hardened72 second = new Hardened72(stream, address(stream).codehash);
        bytes32[] memory a = statements(2);
        stream.record(digestFor(h72, address(pool), a));
        vm.expectRevert(Hardened72.Unverified.selector);
        second.publish(address(pool), a, "");
    }

    function test_orderCountAndLeavesAreBound() public {
        bytes32[] memory a = statements(3);
        stream.record(digestFor(h72, address(pool), a));
        bytes32[] memory swapped = statements(3);
        (swapped[0], swapped[1]) = (swapped[1], swapped[0]);
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), swapped, "");
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), statements(2), "");
        bytes32[] memory four = new bytes32[](4);
        for (uint256 i; i < 3; i++) four[i] = a[i];
        four[3] = a[2]; // the fold's odd-node duplication, made explicit: a different count, a different id
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), four, "");
        h72.publish(address(pool), a, "");
    }

    function test_wrongWrappingOfTheIdIsUnusable() public {
        bytes32[] memory a = statements(1);
        bytes32 id = h72.idFor(address(pool), 1, fold(a));
        stream.record(id); // the raw id, not its SHA-256
        stream.record(keccak256(abi.encodePacked(id)));
        stream.record(sha256(abi.encode(address(pool), id)));
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), a, "");
    }

    // ---- another program -----------------------------------------------------------------------------------------------

    function test_digestVerifiedForAnotherProgramIsUnusable() public {
        bytes32[] memory a = statements(2);
        other.record(digestFor(h72, address(pool), a)); // the very digest, but on another program's stream
        vm.expectRevert(Hardened72.Unverified.selector);
        h72.publish(address(pool), a, "");
        // and Hardened72 cannot be pointed at that stream under this stream's pin
        vm.expectRevert(Hardened72.WrongRuntime.selector);
        new Hardened72(other, address(stream).codehash);
        vm.expectRevert(Hardened72.WrongRuntime.selector);
        new Hardened72(stream, bytes32(0));
    }

    function test_leg() public view {
        ZirenBlockVerifier leg = h72.verifier();
        assertEq(address(leg.SHRINK()), address(stream));
        assertEq(leg.SHRINK_CODEHASH(), address(stream).codehash);
    }
}
