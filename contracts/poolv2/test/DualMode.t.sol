// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, console} from "forge-std/Test.sol";
import {DeployPoolV2} from "../script/DeployPoolV2.s.sol";
import {DualMode} from "../src/DualMode.sol";
import {Fast} from "./reference/Fast.sol";
import {IPoolV2Verifier} from "../src/ShieldedPoolV2.sol";
import {IZirenProofVerifier} from "../src/ZirenBlockVerifier.sol";
import {BenchBLS} from "./BenchBLS.sol";
import {FakeStream} from "./slow/SlowModeFake.t.sol";
import {TransactVerifier} from "../src/TransactVerifier.sol";
import {TransactVerifierDEV} from "./TransactVerifierDEV.sol";
import {Canary} from "./Canary.sol";

/// Sends a call on: what it is handed is in no transaction's top-level calldata.
contract Forwarder {
    function forward(address to, bytes calldata data) external {
        (bool ok,) = to.call(data);
        require(ok, "forwarded call failed");
    }
}

/// The verifier on its own: the mode tag, the real fast packet and the switch.
contract DualModeTest is Test {
    address garnish;
    IPoolV2Verifier bench;
    FakeStream stream;
    DualMode dual;
    /// a second DualMode with a BLS leg of its own, so a test can stop that leg and leave `dual`'s working
    DualMode known;
    IPoolV2Verifier benchKnown;

    event FastModeOff(address indexed by);

    function setUp() public {
        bytes memory init = new DeployPoolV2().garnishInit();
        address g;
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
        garnish = g;
        bench = IPoolV2Verifier(address(new BenchBLS()));
        stream = new FakeStream(keccak256("program A"));
        dual = new DualMode(bench, garnish, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
        benchKnown = IPoolV2Verifier(address(new BenchBLS()));
        known = new DualMode(benchKnown, garnish, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
    }

    /// Throws `known`'s switch the only way there is: its BLS leg stops (its code becomes one that reverts) and
    /// `tripDead` is called.
    function _off() internal {
        vm.etch(address(benchKnown), hex"5f5ffd");
        known.tripDead{gas: 5_000_000}();
        assertTrue(known.fastOff());
    }

    /// FastGarnish.t.sol's real packet for job 0: BLS12-381 Groth16 (BenchBLS, a benchmark key) and a real garnish v2 packet.
    function _fastPacket() internal view returns (bytes memory proof, uint256[8] memory pub) {
        pub = [uint256(44419444367716606675646727749292329973655985574079157048144659093259307531315),
            27468190434191089122397859715919305722396035144419626902916412447041940254516,
            21992012142125893024336250946130545950295105228290171652920112912035607007235,
            0,
            250182464776293241861354272492320868946779189002376994183570504210442849727,
            0,
            0,
            48078374307559315153249933356754127384336890482017620318072478542897852527737];
        proof = vm.readFileBinary("test/fixtures/garnish/fast-0.bin");
    }

    function test_constructorChecks() public {
        vm.expectRevert(DualMode.BadConfig.selector);
        new DualMode(IPoolV2Verifier(address(0xbeef)), garnish, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
        vm.expectRevert(DualMode.WrongRuntime.selector);
        new DualMode(bench, address(bench), stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
        vm.expectRevert(DualMode.WrongRuntime.selector);
        new DualMode(bench, garnish, stream, bytes32(0), Canary.benchProof(), Canary.benchPub());
        vm.expectRevert(DualMode.WrongRuntime.selector);
        new DualMode(bench, garnish, stream, keccak256("other"), Canary.benchProof(), Canary.benchPub());
        assertEq(address(dual.slow().SHRINK()), address(stream));
        assertEq(dual.PROFILE(), keccak256("Tacit/PoolV2/FRI72/v2"));
    }

    /// On Ethereum mainnet the BLS leg is the ceremony's verifier and nothing else; elsewhere any code may stand there.
    function test_onMainnetTheBlsLegIsTheCeremonyVerifier() public {
        assertEq(dual.BLS_RUNTIME(), keccak256(vm.getDeployedCode("TransactVerifier.sol:TransactVerifier")));
        IPoolV2Verifier ceremony = IPoolV2Verifier(address(new TransactVerifier()));
        assertEq(address(ceremony).codehash, dual.BLS_RUNTIME());
        IPoolV2Verifier dev = IPoolV2Verifier(address(new TransactVerifierDEV()));
        // an account that delegates its code to the ceremony's verifier (EIP-7702) is not that code
        address delegating = address(0x7702);
        vm.etch(delegating, abi.encodePacked(hex"ef0100", address(ceremony)));

        new DualMode(dev, garnish, stream, address(stream).codehash, Canary.devProof(), Canary.devPub());
        vm.chainId(1);
        vm.expectRevert(DualMode.WrongRuntime.selector);
        new DualMode(bench, garnish, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
        vm.expectRevert(DualMode.WrongRuntime.selector);
        new DualMode(dev, garnish, stream, address(stream).codehash, Canary.devProof(), Canary.devPub());
        vm.expectRevert(DualMode.WrongRuntime.selector);
        new DualMode(IPoolV2Verifier(delegating), garnish, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
        // The ceremony's verifier passes the runtime check. On mainnet the canary must also have all eight words set: a
        // real spend of one note (word 3, its second nullifier, is zero) is refused there and taken elsewhere.
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(ceremony, garnish, stream, address(stream).codehash, Canary.sealedProof(), Canary.sealedPub());
        uint256[8] memory words = Canary.sealedPub();
        assertEq(words[3], 0, "the recorded spend's second nullifier");
        // the deploy's canary (smoke/transact-proof.json): eight words set, taken on mainnet, and kept as given
        uint256[8] memory full = Canary.mainnetPub();
        for (uint256 i; i < 8; i++) assertTrue(full[i] != 0, "a canary word is zero");
        DualMode d = new DualMode(ceremony, garnish, stream, address(stream).codehash, Canary.mainnetProof(), full);
        assertEq(address(d.bls()), address(ceremony));
        (bytes memory held, uint256[8] memory heldPub) = d.canary();
        assertEq(keccak256(abi.encode(held, heldPub)), keccak256(abi.encode(Canary.mainnetProof(), full)));
        // each zeroed word is refused on mainnet before the leg is asked
        for (uint256 i; i < 8; i++) {
            uint256[8] memory z;
            for (uint256 k; k < 8; k++) z[k] = k == i ? 0 : full[k];
            vm.expectRevert(DualMode.BadCanary.selector);
            new DualMode(ceremony, garnish, stream, address(stream).codehash, Canary.mainnetProof(), z);
        }
        // the leg still works on it: the dead-verifier switch cannot be thrown
        vm.expectRevert(DualMode.StillWorks.selector);
        d.tripDead{gas: 6_000_000}();
        assertFalse(d.fastOff());
        vm.chainId(31337);
        d = new DualMode(ceremony, garnish, stream, address(stream).codehash, Canary.sealedProof(), words);
        assertEq(address(d.bls()), address(ceremony));
    }

    /// A batch's leaves are in `Published`, whoever sent the call: sent on by a contract, they are in no transaction's
    /// top-level calldata, and a spend of one leaf still needs the others.
    function test_publishedCarriesTheLeaves() public {
        address pool = address(new FakeStream(keccak256("a pool")));
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = keccak256("a");
        leaves[1] = keccak256("b");
        leaves[2] = keccak256("c");
        bytes32 left = keccak256(abi.encodePacked(bytes1(0x01), leaves[0], leaves[1]));
        bytes32 right = keccak256(abi.encodePacked(bytes1(0x01), leaves[2], leaves[2]));
        bytes32 id = dual.idFor(pool, 3, keccak256(abi.encodePacked(bytes1(0x01), left, right)));
        stream.record(sha256(abi.encodePacked(id)));
        Forwarder f = new Forwarder();
        vm.expectEmit(true, true, false, true, address(dual));
        emit DualMode.Published(id, pool, leaves);
        f.forward(address(dual), abi.encodeCall(DualMode.publish, (pool, leaves, "")));
        assertTrue(dual.accepted(id));
    }

    // ---- the mode tag -------------------------------------------------------------------------------------------------

    function test_realFastPacketThroughTheTag() public {
        (bytes memory proof, uint256[8] memory pub) = _fastPacket();
        Fast fast = new Fast(bench, garnish);
        assertTrue(fast.verifyProof(proof, pub), "Modes.Fast itself");
        assertEq(dual.FAST_MAX_PROOF(), fast.MAX_PROOF(), "one cap");
        assertEq(dual.GARNISH_RUNTIME(), fast.RUNTIME(), "one runtime");
        bytes memory tagged = bytes.concat(hex"00", proof);
        // calls pre-encoded, so the caller's own memory growth is not counted; both warm (Modes.Fast ran first)
        bytes memory cdDual = abi.encodeCall(DualMode.verifyProof, (tagged, pub));
        bytes memory cdFast = abi.encodeCall(Fast.verifyProof, (proof, pub));
        (bool ok, bytes memory ret) = address(dual).staticcall(cdDual); // warm DualMode itself too
        uint256 g = gasleft();
        (ok, ret) = address(dual).staticcall(cdDual);
        console.log("DualMode fast verifyProof execution gas (BLS + garnish v2, real packet, warm):", g - gasleft());
        assertTrue(ok && abi.decode(ret, (bool)));
        g = gasleft();
        (ok, ret) = address(fast).staticcall(cdFast);
        console.log("Modes.Fast alone, same packet (warm):", g - gasleft());
        assertTrue(ok && abi.decode(ret, (bool)));
        bytes memory blsPart = new bytes(512);
        for (uint256 i; i < 512; i++) blsPart[i] = proof[i];
        g = gasleft();
        assertTrue(bench.verifyProof(blsPart, pub));
        console.log("BLS Groth16 leg alone (warm), so the garnish is about the difference:", g - gasleft());
        assertFalse(dual.verifyProof(proof, pub), "untagged: first byte 0x00 eats a byte of the BLS proof");
        assertFalse(dual.verifyProof(bytes.concat(hex"01", proof), pub), "the fast packet is no slow branch");
        assertFalse(dual.verifyProof(bytes.concat(hex"02", proof), pub), "no packet alone while fast mode is on");
        assertFalse(dual.verifyProof(bytes.concat(hex"03", proof), pub), "unknown tag");
        assertFalse(dual.verifyProof(bytes.concat(hex"ff", proof), pub), "unknown tag");
        assertFalse(dual.verifyProof("", pub), "empty");
        assertFalse(dual.verifyProof(hex"00", pub), "tag only");
        assertFalse(dual.verifyProof(bytes.concat(hex"00", proof, hex"00"), pub), "trailing byte");
        pub[7] ^= 1;
        assertFalse(dual.verifyProof(bytes.concat(hex"00", proof), pub), "other statement");
    }

    /// Both legs are needed: a garnish that refuses, or a BLS verifier that refuses, refuses the spend.
    function test_fastNeedsBothLegs() public {
        (bytes memory proof, uint256[8] memory pub) = _fastPacket();
        bytes memory tagged = bytes.concat(hex"00", proof);
        vm.mockCall(garnish, bytes(""), abi.encode(uint256(0)));
        assertFalse(dual.verifyProof(tagged, pub), "garnish says no");
        vm.clearMockedCalls();
        vm.mockCall(address(bench), bytes(""), abi.encode(false));
        assertFalse(dual.verifyProof(tagged, pub), "BLS says no");
        vm.clearMockedCalls();
        assertTrue(dual.verifyProof(tagged, pub));
    }

    /// The length cap is DualMode's own: with both legs mocked to accept, a fast proof of `FAST_MAX_PROOF` bytes passes and
    /// one byte more is refused. The garnish's answer counts only as exactly one 32-byte word equal to 1.
    function test_fastCapAndGarnishAnswer() public {
        (, uint256[8] memory pub) = _fastPacket();
        vm.mockCall(address(bench), bytes(""), abi.encode(true));
        vm.mockCall(garnish, bytes(""), abi.encode(uint256(1)));
        uint256 cap = dual.FAST_MAX_PROOF();
        assertTrue(dual.verifyProof(bytes.concat(hex"00", new bytes(cap)), pub), "at the cap");
        assertFalse(dual.verifyProof(bytes.concat(hex"00", new bytes(cap + 1)), pub), "over the cap");
        assertFalse(dual.verifyProof(bytes.concat(hex"00", new bytes(512)), pub), "no garnish packet");
        bytes memory p = bytes.concat(hex"00", new bytes(600));
        assertTrue(dual.verifyProof(p, pub), "answer 1");
        vm.mockCall(garnish, bytes(""), abi.encode(uint256(2)));
        assertFalse(dual.verifyProof(p, pub), "answer 2");
        vm.mockCall(garnish, bytes(""), abi.encodePacked(uint256(1), uint256(1)));
        assertFalse(dual.verifyProof(p, pub), "two words");
        vm.mockCall(garnish, bytes(""), hex"01");
        assertFalse(dual.verifyProof(p, pub), "one byte");
        vm.mockCallRevert(garnish, bytes(""), abi.encode(uint256(1)));
        assertFalse(dual.verifyProof(p, pub), "garnish reverts");
        vm.clearMockedCalls();
    }

    /// the first 512 bytes of `b`: the BLS proof of a fast proof
    function _bls(bytes memory b) internal pure returns (bytes memory out) {
        out = new bytes(512);
        for (uint256 i; i < 512; i++) out[i] = b[i];
    }

    /// `d` does not take `proof` for `pub`: it answers false, or the BLS leg reverts on bytes that are no curve points.
    function _refused(DualMode d, bytes memory proof, uint256[8] memory pub) internal view returns (bool) {
        // bounded: a failing precompile keeps all the gas it was handed
        (bool ok, bytes memory ret) =
            address(d).staticcall{gas: 3_000_000}(abi.encodeCall(DualMode.verifyProof, (proof, pub)));
        return !ok || !abi.decode(ret, (bool));
    }

    function test_slowBranchThroughTheTag() public {
        (bytes memory fast, uint256[8] memory pub) = _fastPacket();
        bytes memory blsProof = _bls(fast);
        address pool = address(new FakeStream(keccak256("a pool"))); // any contract
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = keccak256(abi.encodePacked(bytes1(0), pub));
        bytes memory branch = abi.encodePacked(uint16(1), uint16(0));
        bytes memory slow = bytes.concat(hex"01", branch, blsProof);
        vm.prank(pool);
        assertFalse(dual.verifyProof(slow, pub), "not published");
        stream.record(sha256(abi.encodePacked(dual.idFor(pool, 1, leaves[0]))));
        dual.publish(pool, leaves, "");
        vm.prank(pool);
        uint256 g = gasleft();
        bool ok = dual.verifyProof(slow, pub);
        console.log("slow verifyProof execution gas (n = 1, with the BLS check):", g - gasleft());
        assertTrue(ok);
        assertFalse(dual.verifyProof(slow, pub), "bound to the pool that it was published for");
        vm.prank(pool);
        assertFalse(dual.verifyProof(bytes.concat(hex"00", branch, blsProof), pub), "a slow proof is no fast proof");
        vm.prank(pool);
        assertFalse(dual.verifyProof(bytes.concat(branch, blsProof), pub), "untagged");
        vm.expectRevert(DualMode.AlreadyPublished.selector);
        dual.publish(pool, leaves, "");
    }

    /// Until fast mode is off a published leaf is a spend only with its own 512-byte BLS proof behind the branch. Once it
    /// is off the branch alone is a spend, and 512 bytes behind it are not looked at (a slow spend in flight still lands).
    function test_slowNeedsItsBlsProofUntilFastIsOff() public {
        (bytes memory fast, uint256[8] memory pub) = _fastPacket();
        bytes memory blsProof = _bls(fast);
        address pool = address(new FakeStream(keccak256("a pool")));
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = keccak256("another spend");
        leaves[1] = keccak256(abi.encodePacked(bytes1(0), pub));
        leaves[2] = keccak256("a third");
        bytes32 left = keccak256(abi.encodePacked(bytes1(0x01), leaves[0], leaves[1]));
        bytes32 right = keccak256(abi.encodePacked(bytes1(0x01), leaves[2], leaves[2]));
        bytes32 root = keccak256(abi.encodePacked(bytes1(0x01), left, right));
        stream.record(sha256(abi.encodePacked(known.idFor(pool, 3, root))));
        known.publish(pool, leaves, "");
        bytes memory branch = abi.encodePacked(hex"01", uint16(3), uint16(1), leaves[0], right);
        assertEq(known.SLOW_MAX_PROOF(), 4 + 8 * 32 + 512);

        vm.startPrank(pool);
        // before the switch: the tail is the spend's BLS proof, exactly
        assertTrue(known.verifyProof(bytes.concat(branch, blsProof), pub), "branch and BLS proof");
        assertFalse(known.verifyProof(branch, pub), "no tail: a published leaf is no spend by itself");
        assertTrue(_refused(known, bytes.concat(branch, new bytes(512)), pub), "512 bytes that are no proof");
        bytes memory other = bytes.concat(blsProof);
        other[40] ^= 0x01;
        assertTrue(_refused(known, bytes.concat(branch, other), pub), "one bit of the BLS proof");
        assertFalse(known.verifyProof(bytes.concat(branch, _tail(blsProof, 1)), pub), "511 bytes");
        assertFalse(known.verifyProof(bytes.concat(branch, blsProof, hex"00"), pub), "513 bytes");
        assertFalse(known.verifyProof(bytes.concat(branch, blsProof, blsProof), pub), "1,024 bytes");
        uint256[8] memory changed; // a copy: `changed = pub` would be the same array
        for (uint256 k; k < 8; k++) changed[k] = pub[k];
        changed[7] ^= 1;
        assertFalse(known.verifyProof(bytes.concat(branch, blsProof), changed), "other words: not that leaf");
        vm.stopPrank();
        // a leaf whose words the BLS proof is not for: in the batch, and still no spend
        bytes32[] memory forged = new bytes32[](1);
        forged[0] = keccak256(abi.encodePacked(bytes1(0), changed));
        stream.record(sha256(abi.encodePacked(known.idFor(pool, 1, forged[0]))));
        known.publish(pool, forged, "");
        bytes memory forgedBranch = abi.encodePacked(hex"01", uint16(1), uint16(0));
        vm.startPrank(pool);
        assertFalse(known.verifyProof(forgedBranch, changed), "a published false leaf, no BLS proof");
        assertTrue(_refused(known, bytes.concat(forgedBranch, blsProof), changed), "a published false leaf, another spend's BLS proof");
        vm.stopPrank();

        _off();

        vm.startPrank(pool);
        // after the switch: the branch alone, or with 512 bytes nobody reads
        assertTrue(known.verifyProof(branch, pub), "branch alone");
        assertTrue(known.verifyProof(bytes.concat(branch, blsProof), pub), "a spend sent before the switch");
        assertTrue(known.verifyProof(bytes.concat(branch, new bytes(512)), pub), "the tail is not looked at");
        assertFalse(known.verifyProof(bytes.concat(branch, _tail(blsProof, 1)), pub), "511 bytes");
        assertFalse(known.verifyProof(bytes.concat(branch, blsProof, hex"00"), pub), "513 bytes");
        assertFalse(known.verifyProof(bytes.concat(branch, blsProof, blsProof), pub), "1,024 bytes");
        assertFalse(known.verifyProof(bytes.concat(branch, blsProof), changed), "other words");
        // what the switch opens: the false leaf published earlier is now a spend (the batch program is all that stood there)
        assertTrue(known.verifyProof(forgedBranch, changed), "after the switch a published leaf is a spend");
        vm.stopPrank();
    }

    // ---- the switch ---------------------------------------------------------------------------------------------------

    /// Nothing but a BLS leg that has stopped throws the switch. The two calls that once took a discrete logarithm are not
    /// in the contract: a broken curve drops no proof.
    function test_nothingButAStoppedLegThrowsTheSwitch() public {
        (bool ok,) = address(dual).call(abi.encodeWithSignature("tripG1(uint256)", uint256(1)));
        assertFalse(ok, "tripG1 is gone");
        (ok,) = address(dual).call(abi.encodeWithSignature("tripG2(uint256)", uint256(1)));
        assertFalse(ok, "tripG2 is gone");
        (ok,) = address(dual).call(abi.encodeWithSignature("trip(uint256)", uint256(1)));
        assertFalse(ok);
        assertEq(_tripDead(dual, 5_000_000), DualMode.StillWorks.selector);
        assertFalse(dual.fastOff());
    }

    function test_tripRefusesFastAndKeepsSlow() public {
        (bytes memory proof, uint256[8] memory pub) = _fastPacket();
        bytes memory tagged = bytes.concat(hex"00", proof);
        assertTrue(known.verifyProof(tagged, pub));
        address pool = address(new FakeStream(keccak256("a pool")));
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = keccak256(abi.encodePacked(bytes1(0), pub));
        stream.record(sha256(abi.encodePacked(known.idFor(pool, 1, leaves[0]))));
        known.publish(pool, leaves, "");

        address anyone = address(0xA11CE);
        vm.etch(address(benchKnown), hex"5f5ffd");
        vm.expectEmit(true, false, false, true, address(known));
        emit FastModeOff(anyone);
        vm.prank(anyone);
        known.tripDead{gas: 5_000_000}();
        assertTrue(known.fastOff());
        assertFalse(known.verifyProof(tagged, pub), "fast refused for good");
        // the other contract, whose leg works, is untouched
        assertFalse(dual.fastOff());
        assertTrue(dual.verifyProof(tagged, pub));

        // a second call changes nothing and does not revert (a copied pending call is harmless)
        vm.recordLogs();
        known.tripDead{gas: 5_000_000}();
        assertEq(vm.getRecordedLogs().length, 0, "no second event");
        assertTrue(known.fastOff());

        // slow mode still settles, publishing too
        vm.prank(pool);
        assertTrue(known.verifyProof(bytes.concat(hex"01", abi.encodePacked(uint16(1), uint16(0))), pub));
        bytes32[] memory more = new bytes32[](2);
        more[0] = keccak256("a");
        more[1] = keccak256("b");
        bytes32 root = keccak256(abi.encodePacked(hex"01", more[0], more[1]));
        stream.record(sha256(abi.encodePacked(known.idFor(pool, 2, root))));
        known.publish(pool, more, "");
        assertTrue(known.accepted(known.idFor(pool, 2, root)));
    }

    /// the bytes of `b` from `from` on
    function _tail(bytes memory b, uint256 from) internal pure returns (bytes memory out) {
        out = new bytes(b.length - from);
        for (uint256 i; i < out.length; i++) out[i] = b[from + i];
    }

    /// The garnish packet alone (tag 0x02) is a spend only once fast mode is off: before the switch a direct spend needs
    /// both proofs, and after it the same device's packet is enough, with no batch and no BLS proof.
    function test_thePacketAloneIsTakenOnlyOnceFastIsOff() public {
        (bytes memory proof, uint256[8] memory pub) = _fastPacket();
        bytes memory packet = _tail(proof, 512);
        bytes memory alone = bytes.concat(hex"02", packet);
        assertEq(known.MAX_PACKET() + 512, known.FAST_MAX_PROOF(), "one cap");
        assertFalse(known.verifyProof(alone, pub), "refused while fast mode is on");
        assertTrue(known.verifyProof(bytes.concat(hex"00", proof), pub), "the same packet with its BLS proof");

        _off();
        uint256 g = gasleft();
        assertTrue(known.verifyProof(alone, pub), "taken once fast mode is off");
        console.log("DualMode verifyProof execution gas, garnish v2 packet alone (real packet, warm):", g - gasleft());
        assertFalse(known.verifyProof(bytes.concat(hex"00", proof), pub), "fast stays refused");
        // the packet with its BLS proof still in front is not a packet
        assertFalse(known.verifyProof(bytes.concat(hex"02", proof), pub), "a fast proof under the tag");
        assertFalse(known.verifyProof(hex"02", pub), "tag only");
        assertFalse(known.verifyProof(bytes.concat(alone, hex"00"), pub), "trailing byte");
        bytes memory flipped = bytes.concat(hex"02", packet);
        flipped[1 + packet.length / 2] ^= 0x01;
        assertFalse(known.verifyProof(flipped, pub), "one bit of the packet");
        pub[7] ^= 1;
        assertFalse(known.verifyProof(alone, pub), "other statement");
        pub[7] ^= 1;

        // the cap and the answer rule are the fast leg's: one byte over is refused whatever the garnish says
        vm.mockCall(garnish, bytes(""), abi.encode(uint256(1)));
        assertTrue(known.verifyProof(bytes.concat(hex"02", new bytes(known.MAX_PACKET())), pub), "at the cap");
        assertFalse(known.verifyProof(bytes.concat(hex"02", new bytes(known.MAX_PACKET() + 1)), pub), "over the cap");
        vm.mockCall(garnish, bytes(""), abi.encode(uint256(2)));
        assertFalse(known.verifyProof(alone, pub), "an answer that is not 1");
        vm.mockCallRevert(garnish, bytes(""), abi.encode(uint256(1)));
        assertFalse(known.verifyProof(alone, pub), "the garnish reverts");
        vm.clearMockedCalls();

        // the contract that was not tripped still refuses it
        assertFalse(dual.verifyProof(alone, pub), "another contract, fast mode on");
    }

    // ---- the BLS leg stops working ------------------------------------------------------------------------------------

    /// What `dual.tripDead` did when called with `gas`: 0 it returned, else the selector it reverted with.
    function _tripDead(DualMode d, uint256 gas_) internal returns (bytes4 why) {
        try d.tripDead{gas: gas_}() {}
        catch (bytes memory err) {
            why = err.length >= 4 ? bytes4(err) : bytes4(0xffffffff);
        }
    }

    function test_theCanaryIsKeptAndCheckedAtConstruction() public {
        (bytes memory fast, uint256[8] memory pub) = _fastPacket();
        (bytes memory proof, uint256[8] memory words) = dual.canary();
        assertEq(proof, _bls(fast));
        for (uint256 i; i < 8; i++) assertEq(words[i], pub[i]);
        assertEq(dual.CANARY_GAS(), 4_000_000);
        assertEq(dual.CANARY_FLOOR(), 4_125_000);
        assertGt(dual.CANARY_FLOOR() - dual.CANARY_FLOOR() / 64, dual.CANARY_GAS() + 2_600, "63/64 of the floor covers the gift");

        // a canary the leg does not accept: other words, a bit of the proof, a proof that is not 512 bytes
        uint256[8] memory wrong = pub;
        wrong[0] ^= 1;
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(bench, garnish, stream, address(stream).codehash, _bls(fast), wrong);
        bytes memory bent = _bls(fast);
        bent[40] ^= 0x01;
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(bench, garnish, stream, address(stream).codehash, bent, pub);
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(bench, garnish, stream, address(stream).codehash, _tail(_bls(fast), 1), pub);
        vm.expectRevert(DualMode.BadCanary.selector);
        new DualMode(bench, garnish, stream, address(stream).codehash, bytes.concat(_bls(fast), hex"00"), pub);
    }

    /// While the BLS leg accepts the canary nobody can throw this switch, with any amount of gas: under the floor the call
    /// stops before the leg is asked, at or over it the leg is given its whole allowance and answers.
    function test_tripDeadCannotBeForcedWhileTheLegWorks() public {
        uint256[10] memory gases =
            [uint256(60_000), 300_000, 1_000_000, 3_900_000, 4_000_000, 4_100_000, 4_200_000, 4_400_000, 6_000_000, 30_000_000];
        for (uint256 k; k < gases.length; k++) {
            bytes4 why = _tripDead(dual, gases[k]);
            assertTrue(why == DualMode.LowGas.selector || why == DualMode.StillWorks.selector || why == bytes4(0xffffffff), "it tripped or failed another way");
            assertFalse(dual.fastOff(), "tripped");
        }
        assertEq(_tripDead(dual, 4_000_000), DualMode.LowGas.selector);
        assertEq(_tripDead(dual, 4_400_000), DualMode.StillWorks.selector);
        uint256 g = gasleft();
        vm.expectRevert(DualMode.StillWorks.selector);
        dual.tripDead();
        console.log("tripDead execution gas while the leg works (reverts):", g - gasleft());
    }

    /// Each way a BLS leg can stop answering true to the canary throws the switch: false, a revert, running out of the
    /// gas it is given, an answer of the wrong size, another word, no code at all.
    function test_tripDeadWhenTheLegStopsAnswering() public {
        (bytes memory fast, uint256[8] memory pub) = _fastPacket();
        bytes[6] memory dead = [
            bytes(hex"5f5f5260205ff3"), // the word 0
            hex"5f5ffd", // reverts
            hex"5b5f56", // loops until its gas is gone
            hex"60015f5260405ff3", // 64 bytes whose first word is 1
            hex"60025f5260205ff3", // the word 2
            hex"" // no code
        ];
        address anyone = address(0xA11CE);
        for (uint256 k; k < dead.length; k++) {
            uint256 snap = vm.snapshotState();
            assertTrue(dual.verifyProof(bytes.concat(hex"00", fast), pub), "fast works before");
            vm.etch(address(bench), dead[k]);
            vm.expectEmit(true, false, false, true, address(dual));
            emit FastModeOff(anyone);
            vm.prank(anyone);
            uint256 g = gasleft();
            dual.tripDead{gas: 4_400_000}();
            uint256 used = g - gasleft();
            assertLt(used, 4_400_000, "more than it was sent");
            if (k == 2) console.log("tripDead execution gas, a leg that burns its whole allowance:", used);
            assertTrue(dual.fastOff());
            assertFalse(dual.verifyProof(bytes.concat(hex"00", fast), pub), "fast refused for good");
            assertTrue(dual.verifyProof(bytes.concat(hex"02", _tail(fast, 512)), pub), "the packet alone is taken");
            // again, already off: nothing happens and nothing is emitted
            vm.recordLogs();
            dual.tripDead{gas: 4_400_000}();
            assertEq(vm.getRecordedLogs().length, 0, "no second event");
            vm.revertToState(snap);
            assertFalse(dual.fastOff());
        }
        // a leg that answers true again after the switch was thrown does not bring fast mode back
        vm.etch(address(bench), dead[0]);
        dual.tripDead{gas: 4_400_000}();
        vm.etch(address(bench), hex"60015f5260205ff3"); // accepts everything
        assertEq(_tripDead(dual, 4_400_000), DualMode.StillWorks.selector);
        assertTrue(dual.fastOff());
        assertFalse(dual.verifyProof(bytes.concat(hex"00", fast), pub));
    }

    /// The leg is given `CANARY_GAS` and no less: a leg that answers true only when it was handed at least that much
    /// keeps answering at the floor, so a caller cannot starve a working leg into looking dead.
    function test_tripDeadGivesTheLegItsWholeAllowance() public {
        // returns 1 if gas() > 3,990,000 at entry, else 0
        vm.etch(address(bench), hex"623ce1705a1160005260206000f3");
        // the least gas that gets past the floor check (stepping 1,000): the leg is asked there, and it answers
        uint256 least;
        for (uint256 gas_ = 4_125_000; gas_ < 4_400_000; gas_ += 1_000) {
            bytes4 why = _tripDead(dual, gas_);
            assertFalse(dual.fastOff(), "starved into tripping");
            if (why != DualMode.LowGas.selector) {
                assertEq(why, DualMode.StillWorks.selector, "starved just over the floor");
                least = gas_;
                break;
            }
        }
        assertGt(least, 0, "never got past the floor");
        console.log("least gas sent to tripDead that passes the floor check:", least);
        assertEq(_tripDead(dual, least + 400_000), DualMode.StillWorks.selector);
        assertFalse(dual.fastOff());
        // and no more: a leg that wants over the allowance is dead
        vm.etch(address(bench), hex"623d09015a1160005260206000f3"); // gas() > 4,000,001
        dual.tripDead{gas: 20_000_000}();
        assertTrue(dual.fastOff(), "a check dearer than the allowance trips, whatever is sent");
    }

    /// `tripDead` runs the canary only where two further calls fit under it. `fits` answers for itself; a probe that fails
    /// reverts `TooDeep` and throws nothing, even with a leg that has stopped.
    function test_tripDeadAsksWhetherTheLegsCallsFit() public {
        assertTrue(dual.fits(0));
        assertTrue(dual.fits(1));
        assertTrue(dual.fits(8));
        vm.etch(address(benchKnown), hex"5f5ffd");
        bytes memory probe = abi.encodeCall(DualMode.fits, (1));
        vm.mockCallRevert(address(known), probe, "");
        assertEq(_tripDead(known, 5_000_000), DualMode.TooDeep.selector, "the probe reverts");
        vm.mockCall(address(known), probe, abi.encode(uint256(0)));
        assertEq(_tripDead(known, 5_000_000), DualMode.TooDeep.selector, "the probe answers false");
        vm.mockCall(address(known), probe, abi.encode(uint256(1), uint256(1)));
        assertEq(_tripDead(known, 5_000_000), DualMode.TooDeep.selector, "an answer of two words");
        assertFalse(known.fastOff());
        vm.clearMockedCalls();
        known.tripDead{gas: 5_000_000}();
        assertTrue(known.fastOff());
        // a number of calls that cannot fit only uses up what the asker sent
        (bool ok, bytes memory ret) = address(dual).staticcall{gas: 2_000_000}(abi.encodeCall(DualMode.fits, (type(uint256).max)));
        assertTrue(!ok || abi.decode(ret, (bool)) == false, "fits(max) is not true");
        assertFalse(dual.fastOff());
    }

    function test_deployGas() public {
        uint256 g = gasleft();
        new DualMode(bench, garnish, stream, address(stream).codehash, Canary.benchProof(), Canary.benchPub());
        console.log("DualMode deploy execution gas (incl. the canary check and the leg):", g - gasleft());
        console.log("DualMode runtime bytes:", address(dual).code.length);
    }
}
