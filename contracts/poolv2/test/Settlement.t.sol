// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {Hardened72} from "./reference/Hardened72.sol";
import {IZirenProofVerifier} from "../src/ZirenBlockVerifier.sol";
import {ShieldedPoolV2, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";

interface Vm {
    function chainId(uint256) external;
    function getCode(string calldata) external returns (bytes memory);
    function readFileBinary(string calldata) external view returns (bytes memory);
    function toString(uint256) external pure returns (string memory);
    function cloneAccount(address, address) external;
    function etch(address, bytes calldata) external;
    function prank(address) external;
    function expectRevert(bytes4) external;
    function deal(address, uint256) external;
    function expectCall(address, bytes calldata, uint64) external;
}

// Test-only substitute for the final streaming entry. Checks each packet with
// the archived 72-query runtime. No Ziren compression or recursion is claimed.
contract Direct72 is IZirenProofVerifier {
    address immutable fri;
    mapping(bytes32 => bool) public checked;

    constructor(address f) {
        fri = f;
    }

    function check(bytes calldata packet) external {
        require(packet.length >= 256 && packet.length <= 300000);
        (bool ok, bytes memory out) = fri.staticcall(packet);
        require(ok && out.length == 32 && abi.decode(out, (uint256)) == 1, "FRI72");
        checked[keccak256(abi.encodePacked(bytes1(0), packet[:256]))] = true;
    }

    function verify(bytes calldata receipt, bytes32 expected) external view returns (bool) {
        (address reg, address pool, bytes32[] memory a) = abi.decode(receipt, (address, address, bytes32[]));
        uint256 n = a.length;
        if (n == 0 || n > 256 || keccak256(receipt) != keccak256(abi.encode(reg, pool, a))) return false;
        for (uint256 i; i < n; i++) {
            if (!checked[a[i]]) return false;
        }
        for (uint256 w = n; w > 1; w = (w + 1) / 2) {
            for (uint256 i; i < w; i += 2) {
                bytes32 r = i + 1 < w ? a[i + 1] : a[i];
                a[i / 2] = keccak256(bytes.concat(hex"01", a[i], r));
            }
        }
        bytes32 profile = keccak256("Tacit/PoolV2/FRI72/v1");
        return
            expected
                == sha256(
                abi.encodePacked(keccak256(bytes.concat(profile, abi.encode(block.chainid, reg, pool, n), a[0])))
            );
    }
}

contract SettlementTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Hardened72 reg;
    ShieldedPoolV2 pool;
    Direct72 entry;
    IPoolV2Hasher hasher;
    uint256 constant UNIT = 1e10;
    uint256 constant ASSET = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    address constant PAYEE = 0x5656565656565656565656565656565656565656;
    event log_named_uint(string key, uint256 value);

    function deploy(string memory artifact, bytes memory args) internal returns (address a) {
        bytes memory init = bytes.concat(vm.getCode(artifact), args);
        assembly ("memory-safe") { a := create(0, add(init, 32), mload(init)) }
        require(a.code.length != 0, artifact);
    }

    function setUp() public {
        vm.chainId(1);
        vm.deal(address(this), 1 ether);
        (, address r, address p,) =
            abi.decode(vm.readFileBinary("test/fixtures/h72/1.head"), (uint256, address, address, uint256));
        address fri = address(10072);
        vm.etch(fri, vm.readFileBinary("test/fixtures/h72/72.bin"));
        entry = new Direct72(fri);
        reg = new Hardened72(entry, address(entry).codehash);
        vm.cloneAccount(address(reg), r);
        reg = Hardened72(r);
        address a = deploy("Poseidon2Parts.sol:Poseidon2H2", "");
        address b = deploy("Poseidon2Parts.sol:Poseidon2H3", "");
        address c = deploy("Poseidon2Parts.sol:Poseidon2Climb", "");
        hasher = IPoolV2Hasher(deploy("Poseidon2Hasher.sol:Poseidon2Hasher", abi.encode(a, b, c)));
        ShieldedPoolV2.AssetConfig[] memory assets = new ShieldedPoolV2.AssetConfig[](1);
        assets[0] = ShieldedPoolV2.AssetConfig(ASSET, address(0), UNIT);
        address origin = deploy("ShieldedPoolV2.sol:ShieldedPoolV2", abi.encode(reg, hasher, assets));
        vm.cloneAccount(origin, p);
        pool = ShieldedPoolV2(p);
        require(address(pool.verifier()) == r && pool.unitOf(ASSET) == UNIT, "clone");
    }

    function packet(uint256 i) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat("test/fixtures/h72/", vm.toString(i), ".dat"));
    }

    function pub(uint256 i) internal view returns (uint256[8] memory) {
        return abi.decode(vm.readFileBinary(string.concat("test/fixtures/h72/", vm.toString(i), ".pub")), (uint256[8]));
    }

    function statement(uint256 i) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0), pub(i)));
    }

    function memo() internal pure returns (bytes memory m) {
        m = new bytes(1152);
        for (uint256 j; j < m.length; j++) {
            m[j] = 0xab;
        }
    }

    function seed() internal {
        uint256 npk = hasher.h2(1, 220, 0);
        for (uint256 i; i < 16; i++) {
            pool.shield{value: 100 * UNIT}(ASSET, 100, hasher.h2(2, npk, i + 1), "");
        }
        require(pool.root() == pub(0)[0], "deposit tree");
    }

    function statements(uint256 n) internal view returns (bytes32[] memory h) {
        h = new bytes32[](n);
        for (uint256 i; i < n; i++) {
            h[i] = statement(i);
        }
    }

    function path(bytes32[] memory a, uint256 index) internal pure returns (bytes memory branch, bytes32 root) {
        uint256 n = a.length;
        branch = abi.encodePacked(uint16(n), uint16(index));
        while (n > 1) {
            uint256 sibling = index ^ 1;
            branch = bytes.concat(branch, a[sibling < n ? sibling : index]);
            for (uint256 j; j < n; j += 2) {
                a[j / 2] = keccak256(abi.encodePacked(hex"01", a[j], a[j + 1 < n ? j + 1 : j]));
            }
            index /= 2;
            n = (n + 1) / 2;
        }
        return (branch, a[0]);
    }

    function txn(uint256 i, bytes memory proof) internal view returns (ShieldedPoolV2.Transaction memory t) {
        uint256[8] memory w = pub(i);
        t.root = w[0];
        t.asset = w[1];
        t.nf = [w[2], w[3]];
        t.out = [w[4], w[5]];
        t.proof = proof;
        if (i == 0) { t.memo0 = memo(); }
        else { t.recipient = PAYEE;
        t.exit = 100; }
        require(pool.extHashOf(t) == w[7], "extHash");
    }

    function checkBatch(uint256 n) internal {
        for (uint256 i; i < n; i++) {
            entry.check(packet(i));
        }
    }

    function publish(uint256 n) internal {
        bytes32[] memory a = statements(n);
        bytes memory receipt = abi.encode(address(reg), address(pool), a);
        uint256 g = gasleft();
        reg.publish(address(pool), a, receipt);
        emit log_named_uint("publish execution gas (direct fixture)", g - gasleft());
        bytes32 id = abi.decode(vm.readFileBinary(string.concat("test/fixtures/h72/", vm.toString(n), ".digest")), (bytes32));
        require(reg.accepted(id), "fixture id");
    }

    function testPaymentAndExit() public {
        seed();
        checkBatch(3);
        publish(3);
        for (uint256 i; i < 3; i++) {
            (bytes memory branch,) = path(statements(3), i);
            ShieldedPoolV2.Transaction memory t = txn(i, branch);
            uint256 g = gasleft();
            pool.transact(t);
            emit log_named_uint(i == 0 ? "payment execution gas" : "exit execution gas", g - gasleft());
            require(pool.spent(t.nf[0]));
            vm.expectRevert(ShieldedPoolV2.Spent.selector);
            pool.transact(t);
        }
        require(PAYEE.balance == 200 * UNIT && pool.held(ASSET) == 1400);
        require(pool.nextIndex() == 34 && pool.knownRoot(pool.root()), "published payment root");
    }

    function noCurves() internal {
        vm.expectCall(address(1), bytes(""), 0);
        for (uint160 i = 6; i <= 8; i++) {
            vm.expectCall(address(i), bytes(""), 0);
        }
        for (uint160 i = 10; i <= 17; i++) {
            vm.expectCall(address(i), bytes(""), 0);
        }
        vm.expectCall(address(256), bytes(""), 0);
    }

    function testAllSixBatchesAndSixteenSpends() public {
        noCurves();
        seed();
        checkBatch(16);
        uint256[6] memory sizes = [uint256(1), 2, 3, 4, 8, 16];
        for (uint256 j; j < sizes.length; j++) {
            uint256 n = sizes[j];
            publish(n);
            bytes32[] memory orig = statements(n);
            for (uint256 i; i < n; i++) {
                bytes32[] memory copy = new bytes32[](n);
                for (uint256 k; k < n; k++) {
                    copy[k] = orig[k];
                }
                (bytes memory branch,) = path(copy, i);
                require(
                    keccak256(branch)
                        == keccak256(
                            vm.readFileBinary(
                                string.concat("test/fixtures/h72/", vm.toString(n), "-", vm.toString(i), ".branch")
                            )
                        ),
                    "wallet"
                );
                uint256[8] memory w = pub(i);
                vm.prank(address(pool));
                require(reg.verifyProof(branch, w), "branch");
                if (n == 16) {
                    ShieldedPoolV2.Transaction memory t = txn(i, branch);
                    pool.transact(t);
                    require(pool.spent(w[2]));
                }
            }
        }
        require(pool.nextIndex() == 34 && PAYEE.balance == 1500 * UNIT && pool.held(ASSET) == 100);
        require(address(pool).balance == 100 * UNIT && pool.knownRoot(pool.root()));
        (bytes memory one,) = path(statements(1), 0);
        ShieldedPoolV2.Transaction memory duplicate = txn(0, one);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(duplicate);
    }

    function testPublicationBinding() public {
        bytes32[] memory a = statements(2);
        bytes memory receipt = abi.encode(address(reg), address(pool), a);
        checkBatch(1);
        vm.expectRevert(Hardened72.Unverified.selector);
        reg.publish(address(pool), a, receipt);
        entry.check(packet(1));
        vm.expectRevert(Hardened72.Unverified.selector);
        reg.publish(address(pool), a, hex"01");
        vm.expectRevert(Hardened72.Unverified.selector);
        reg.publish(address(this), a, receipt);
        (a[0], a[1]) = (a[1], a[0]);
        vm.expectRevert(Hardened72.Unverified.selector);
        reg.publish(address(pool), a, receipt);
        (a[0], a[1]) = (a[1], a[0]);
        reg.publish(address(pool), a, receipt);
        vm.expectRevert(Hardened72.AlreadyPublished.selector);
        reg.publish(address(pool), a, receipt);
        vm.expectRevert(Hardened72.BadBatch.selector);
        reg.publish(address(88888), a, receipt);
        vm.expectRevert(Hardened72.BadBatch.selector);
        reg.publish(address(pool), new bytes32[](0), receipt);
        vm.expectRevert(Hardened72.BadBatch.selector);
        reg.publish(address(pool), new bytes32[](257), receipt);
    }

    function testRuntimePin() public {
        vm.expectRevert(Hardened72.WrongRuntime.selector);
        new Hardened72(entry, bytes32(uint256(1)));
        vm.etch(address(entry), hex"00");
        bytes32[] memory a = statements(1);
        vm.expectRevert(Hardened72.WrongRuntime.selector);
        reg.publish(address(pool), a, "");
    }

    function testDirectPacketRejection() public {
        bytes memory bad = packet(0);
        bad[bad.length - 1] ^= 0x01;
        (bool ok,) = address(entry).call(abi.encodeCall(entry.check, (bad)));
        require(!ok && !entry.checked(statement(0)));
        bad = packet(0);
        bad[127] ^= 0x01;
        (ok,) = address(entry).call(abi.encodeCall(entry.check, (bad)));
        require(!ok && !entry.checked(statement(0)));
    }

    function testWrongPaymentRollsBack() public {
        seed();
        (bytes memory proof,) = path(statements(1), 0);
        ShieldedPoolV2.Transaction memory t = txn(0, proof);
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(t);
        checkBatch(1);
        publish(1);
        t.memo0[0] ^= 0x01;
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(t);
        require(!pool.spent(t.nf[0]) && pool.nextIndex() == 32 && pool.held(ASSET) == 1600);
        t.memo0[0] ^= 0x01;
        pool.transact(t);
        require(pool.nextIndex() == 34);
    }

    function testBranchEncodingAndDomain() public {
        checkBatch(3);
        publish(3);
        (bytes memory branch,) = path(statements(3), 2);
        uint256[8] memory w = pub(2);
        require(!reg.verifyProof(branch, w), "caller");
        vm.chainId(2);
        vm.prank(address(pool));
        require(!reg.verifyProof(branch, w), "chain");
        vm.chainId(1);
        bytes memory old = bytes.concat(new bytes(512), branch);
        vm.prank(address(pool));
        require(!reg.verifyProof(old, w), "old prefix");
        bytes memory plus = bytes.concat(branch, hex"00");
        vm.prank(address(pool));
        require(!reg.verifyProof(plus, w), "trailing");
        vm.prank(address(pool));
        require(!reg.verifyProof(hex"00030002", w), "short");
        vm.prank(address(pool));
        require(!reg.verifyProof(hex"00000000", w), "zero");
        vm.prank(address(pool));
        require(!reg.verifyProof(hex"01010000", w), "count");
        vm.prank(address(pool));
        require(!reg.verifyProof(hex"00030003", w), "index");
        branch[4] ^= 0x01;
        vm.prank(address(pool));
        require(!reg.verifyProof(branch, w), "duplicate");
        branch[4] ^= 0x01;
        for (uint256 i; i < 8; i++) {
            w[i] ^= 1;
            vm.prank(address(pool));
            require(!reg.verifyProof(branch, w), "statement");
            w[i] ^= 1;
        }
        vm.prank(address(pool));
        require(reg.verifyProof(branch, w));
    }

    // Repeated statements are used only to exercise maximum depth. The pool
    // still permits one spend per nullifier regardless of batch membership.
    function testMaxDepthAndReplay() public {
        noCurves();
        seed();
        checkBatch(1);
        bytes32[] memory a = new bytes32[](256);
        bytes32 h = statement(0);
        for (uint256 i; i < 256; i++) {
            a[i] = h;
        }
        reg.publish(address(pool), a, abi.encode(address(reg), address(pool), a));
        (bytes memory branch,) = path(a, 255);
        require(branch.length == 260);
        ShieldedPoolV2.Transaction memory t = txn(0, branch);
        pool.transact(t);
        t.proof[3] = bytes1(0);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(t);
    }

    function testDirectProofCost() public {
        noCurves();
        bytes memory data = packet(0);
        uint256 g = gasleft();
        entry.check(data);
        emit log_named_uint("direct packet check execution gas", g - gasleft());
    }
    function testRecompiledFRI72() public {
        noCurves();
        vm.etch(address(10072), vm.readFileBinary("test/fixtures/h72/rebuilt.bin"));
        checkBatch(16);
        publish(16);
        seed();
        (bytes memory branch,) = path(statements(16),0);
        pool.transact(txn(0,branch));
        require(pool.nextIndex()==34);
    }
}
