// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test, Vm, console} from "forge-std/Test.sol";
import {DeployPoolV2} from "../../script/DeployPoolV2.s.sol";
import {DualMode} from "../../src/DualMode.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {Poseidon2H2, Poseidon2H3, Poseidon2Climb} from "../../src/Poseidon2Parts.sol";
import {SwapShieldRouter} from "../../src/SwapShieldRouter.sol";
import {MockToken, MockVenue} from "../PoolV2Mocks.sol";
import {TransactVerifierDEV} from "../TransactVerifierDEV.sol";
import {FakeStream} from "./SlowModeFake.t.sol";
import {Canary} from "../Canary.sol";

/// One ShieldedPoolV2 over one DualMode: fast and slow spends of the same notes, in one tree, one nullifier set.
///
/// The spends are transact.json's real ones (tools/pool-v2/make-transact-fixture.mjs: transact.circom, DEV key, not a
/// ceremony), replayed on its fixed addresses so their extHash holds:
///   S1 alice 1 ETH, S2 bob 0.5 ETH, S3 alice txBTC (shields)
///   T1 spends S1            -> b2 (bob), a3 (alice)       exit + fee
///   T2 spends a3 (T1's)     -> a4, and a txBTC note a5 shielded by the router
///   T3 spends S3 + a5       -> nothing                    txBTC exit + fee
///   T4 spends S2 + b2 (T1's)-> one note                   no exit (bob submits)
///
/// Fast proofs: tag 0x00, the fixture's real 512-byte BLS12-381 Groth16 proof (checked by the real DEV verifier), then a
/// garnish v2 packet. The garnish is the real pinned runtime, but its answer is MOCKED to "valid": no garnish packet exists
/// for these statements (the real packets, test/fixtures/garnish/ and test/fixtures/fast-real/, are for other statements;
/// DualMode.t.sol and FastRealKey.t.sol run them).
/// Slow proofs: tag 0x01 and a branch to a batch of keccak(0x00 || pub) statements, published through a FakeStream (no
/// proof checked, as in SlowModeFees.t.sol); DualModeReal.t.sol publishes the real n = 3 stream proof into DualMode.
/// The verifier is DualMode itself. The switch is thrown the only way there is (`_off`): the BLS leg stops and `tripDead` is called.
/// Gas of one call, metered inside this contract's own frame (calldata copied to memory before the meter starts).
contract ExecMeter {
    function run(address to, bytes calldata data) external returns (bool ok, uint256 used) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            let before := gas()
            ok := call(gas(), to, 0, ptr, data.length, 0, 0)
            used := sub(before, gas())
        }
    }
}

contract DualModePoolTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant TXBTC = 5;
    uint256 constant UNIT = 1e10;

    string json;
    ShieldedPoolV2 pool;
    SwapShieldRouter router;
    MockToken txbtc;
    DualMode dual;
    FakeStream stream;
    address garnish;
    address recipient;
    address relayer;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    bytes packet; // a real garnish v2 packet (job 0's, another statement), answered by the mocked garnish

    enum Mode {
        Fast,
        Slow
    }

    function setUp() public {
        json = vm.readFile("test/fixtures/transact.json");
        assertEq(block.chainid, vm.parseJsonUint(json, ".chainId"));
        recipient = _addr("recipient");
        relayer = _addr("relayer");
        deployCodeTo(
            "src/Poseidon2Hasher.sol:Poseidon2Hasher",
            abi.encode(new Poseidon2H2(), new Poseidon2H3(), new Poseidon2Climb()),
            _addr("hasher")
        );
        deployCodeTo("test/PoolV2Mocks.sol:MockToken", _addr("txbtc"));
        txbtc = MockToken(_addr("txbtc"));

        bytes memory init = new DeployPoolV2().garnishInit();
        address g;
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
        garnish = g;
        vm.mockCall(garnish, bytes(""), abi.encode(uint256(1)));
        packet = vm.readFileBinary("test/fixtures/garnish/job-0.bin");

        stream = new FakeStream(keccak256("program A"));
        dual = new DualMode(
            IPoolV2Verifier(address(new TransactVerifierDEV())), garnish, stream, address(stream).codehash, Canary.devProof(), Canary.devPub()
        );

        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(TXBTC, address(txbtc), UNIT);
        deployCodeTo(
            "src/ShieldedPoolV2.sol:ShieldedPoolV2",
            abi.encode(IPoolV2Verifier(address(dual)), IPoolV2Hasher(_addr("hasher")), cfg),
            _addr("pool")
        );
        pool = ShieldedPoolV2(_addr("pool"));
        deployCodeTo("src/SwapShieldRouter.sol:SwapShieldRouter", abi.encode(pool), _addr("router"));
        router = SwapShieldRouter(payable(_addr("router")));
        deployCodeTo("test/PoolV2Mocks.sol:MockVenue", abi.encode(txbtc), _addr("venue"));
        MockVenue(payable(_addr("venue"))).setRate(vm.parseJsonUint(json, ".rate"));

        vm.deal(alice, 10 ether);
        vm.deal(bob, 10 ether);
        txbtc.mint(alice, 1e8 * UNIT);
        vm.prank(alice);
        txbtc.approve(address(pool), type(uint256).max);
    }

    // ---- fixture access ------------------------------------------------------------------------------------------------

    function _addr(string memory k) internal view returns (address) {
        return vm.parseJsonAddress(json, string.concat(".addresses.", k));
    }

    function _s(uint256 i, string memory k) internal pure returns (string memory) {
        return string.concat(".steps[", vm.toString(i), "].", k);
    }

    /// Step i's transaction with the fixture's BLS proof as it is (untagged).
    function _tx(uint256 i) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.proof = vm.parseJsonBytes(json, _s(i, "tx.proof"));
        t.root = vm.parseJsonUint(json, _s(i, "tx.root"));
        t.asset = vm.parseJsonUint(json, _s(i, "tx.asset"));
        uint256[] memory nf = vm.parseJsonUintArray(json, _s(i, "tx.nf"));
        uint256[] memory out = vm.parseJsonUintArray(json, _s(i, "tx.out"));
        t.nf = [nf[0], nf[1]];
        t.out = [out[0], out[1]];
        t.recipient = vm.parseJsonAddress(json, _s(i, "tx.recipient"));
        t.exit = uint64(vm.parseJsonUint(json, _s(i, "tx.exit")));
        t.relayer = vm.parseJsonAddress(json, _s(i, "tx.relayer"));
        t.fee = uint64(vm.parseJsonUint(json, _s(i, "tx.fee")));
        t.caller = vm.parseJsonAddress(json, _s(i, "tx.caller"));
        t.memo0 = vm.parseJsonBytes(json, _s(i, "tx.memo0"));
        t.memo1 = vm.parseJsonBytes(json, _s(i, "tx.memo1"));
        t.exitData = vm.parseJsonBytes(json, _s(i, "tx.exitData"));
    }

    function _shields() internal {
        for (uint256 i; i < 3; ++i) {
            address who = keccak256(bytes(vm.parseJsonString(json, _s(i, "who")))) == keccak256("alice") ? alice : bob;
            uint256 asset = vm.parseJsonUint(json, _s(i, "asset"));
            uint64 units = uint64(vm.parseJsonUint(json, _s(i, "units")));
            uint256 inner = vm.parseJsonUint(json, _s(i, "inner"));
            vm.prank(who);
            if (asset == ETH) pool.shield{value: uint256(units) * UNIT}(asset, units, inner, "");
            else pool.shield(asset, units, inner, "");
            assertEq(pool.root(), vm.parseJsonUint(json, _s(i, "rootAfter")));
        }
    }

    // ---- the two modes -----------------------------------------------------------------------------------------------

    /// The pool's eight public words for t, exactly as `_spend` builds them.
    function _pub(ShieldedPoolV2.Transaction memory t) internal view returns (uint256[8] memory) {
        return [t.root, t.asset, t.nf[0], t.nf[1], t.out[0], t.out[1], uint256(t.exit) + t.fee, pool.extHashOf(t)];
    }

    function _leaf(ShieldedPoolV2.Transaction memory t) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0), _pub(t)));
    }

    function _fold(bytes32[] memory a) internal pure returns (bytes32) {
        bytes32[] memory w = new bytes32[](a.length);
        for (uint256 i; i < a.length; i++) w[i] = a[i];
        for (uint256 n = w.length; n > 1; n = (n + 1) / 2) {
            for (uint256 j; j < n; j += 2) w[j / 2] = keccak256(abi.encodePacked(hex"01", w[j], w[j + 1 < n ? j + 1 : j]));
        }
        return w[0];
    }

    function _branch(bytes32[] memory orig, uint256 index) internal pure returns (bytes memory branch) {
        bytes32[] memory a = new bytes32[](orig.length);
        for (uint256 i; i < a.length; i++) a[i] = orig[i];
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

    /// A batcher's job, minus proving: the finished stream run (FakeStream.record), then publish (anyone may).
    function _publish(bytes32[] memory leaves) internal {
        stream.record(sha256(abi.encodePacked(dual.idFor(address(pool), leaves.length, _fold(leaves)))));
        vm.prank(makeAddr("batcher"));
        dual.publish(address(pool), leaves, "");
    }

    /// Fast: 0x00 || the fixture's BLS proof || a garnish v2 packet.
    function _asFast(ShieldedPoolV2.Transaction memory t) internal view returns (ShieldedPoolV2.Transaction memory) {
        t.proof = bytes.concat(hex"00", t.proof, packet);
        return t;
    }

    /// Slow: publish t alone (n = 1), then 0x01 || its branch || the fixture's BLS proof (asked for until fast mode is off).
    function _asSlow(ShieldedPoolV2.Transaction memory t) internal returns (ShieldedPoolV2.Transaction memory) {
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = _leaf(t);
        _publish(leaves);
        t.proof = bytes.concat(hex"01", _branch(leaves, 0), t.proof);
        return t;
    }

    function _as(Mode m, ShieldedPoolV2.Transaction memory t) internal returns (ShieldedPoolV2.Transaction memory) {
        return m == Mode.Fast ? _asFast(t) : _asSlow(t);
    }

    /// Runs step i (3..6) in mode m and checks the root the fixture's JS tree has after it.
    function _step(uint256 i, Mode m) internal {
        ShieldedPoolV2.Transaction memory t = _as(m, _tx(i));
        if (i == 4) {
            vm.prank(relayer);
            router.run(t);
        } else {
            vm.prank(i == 6 ? bob : relayer);
            pool.transact(t);
        }
        assertEq(pool.root(), vm.parseJsonUint(json, _s(i, "rootAfter")), "same tree whatever the mode");
        assertTrue(pool.spent(t.nf[0]));
        if (t.nf[1] != 0) assertTrue(pool.spent(t.nf[1]));
    }

    function _endState() internal view {
        assertEq(recipient.balance, 0.09 ether);
        assertEq(relayer.balance, 0.02 ether);
        assertEq(pool.held(ETH), 89_000_000);
        assertEq(pool.held(TXBTC), 0);
        assertEq(address(pool).balance, pool.held(ETH) * UNIT);
        assertEq(txbtc.balanceOf(address(pool)), 0);
        assertEq(pool.root(), vm.parseJsonUint(json, _s(6, "rootAfter")));
    }

    // ---- one pool, both modes ----------------------------------------------------------------------------------------

    /// shield -> fast (T1); fast-made notes -> slow (T2 spends a3, T4 spends b2 with the shielded S2); fast T3 spends a
    /// shielded note and the router's shield.
    function test_shieldThenFastThenSlow() public {
        _shields();
        _step(3, Mode.Fast);
        _step(4, Mode.Slow);
        _step(5, Mode.Fast);
        _step(6, Mode.Slow);
        _endState();
    }

    /// shield -> slow (T1); slow-made notes -> fast (T2 spends a3, T4 spends b2).
    function test_shieldThenSlowThenFast() public {
        _shields();
        _step(3, Mode.Slow);
        _step(4, Mode.Fast);
        _step(5, Mode.Slow);
        _step(6, Mode.Fast);
        _endState();
    }

    /// T3 and T4 prove against the same root: one slow batch of both (n = 2), settled by different submitters.
    function test_slowBatchOfTwoAfterFast() public {
        _shields();
        _step(3, Mode.Fast);
        _step(4, Mode.Fast);
        ShieldedPoolV2.Transaction memory t3 = _tx(5);
        ShieldedPoolV2.Transaction memory t4 = _tx(6);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = _leaf(t3);
        leaves[1] = _leaf(t4);
        _publish(leaves);
        t4.proof = bytes.concat(hex"01", _branch(leaves, 1), t4.proof);
        vm.prank(bob);
        pool.transact(t4); // out of order is fine
        t3.proof = bytes.concat(hex"01", _branch(leaves, 0), t3.proof);
        pool.transact(t3);
        _endState();
    }

    // ---- one nullifier set -------------------------------------------------------------------------------------------

    function test_fastSpentNoteCannotBeSpentSlow() public {
        _shields();
        _step(3, Mode.Fast);
        ShieldedPoolV2.Transaction memory again = _asSlow(_tx(3)); // the same statement, published and valid as slow
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(again);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(_asFast(_tx(3)));
    }

    function test_slowSpentNoteCannotBeSpentFast() public {
        _shields();
        _step(3, Mode.Slow);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(_asFast(_tx(3)));
        // a second slow spend of the same statement: its batch is still accepted, the nullifier is not
        ShieldedPoolV2.Transaction memory t = _tx(3);
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = _leaf(t);
        t.proof = bytes.concat(hex"01", _branch(leaves, 0), t.proof);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(t);
    }

    /// A two-input spend of a shielded note (S2) and a slow-made one (b2, from slow T1), made fast: the same pair cannot then
    /// be spent slow.
    function test_twoInputSpendIsSpentForBothModes() public {
        _shields();
        _step(3, Mode.Slow);
        _step(4, Mode.Slow);
        _step(6, Mode.Fast);
        ShieldedPoolV2.Transaction memory t = _asSlow(_tx(6));
        vm.prank(bob);
        vm.expectRevert(ShieldedPoolV2.Spent.selector);
        pool.transact(t);
    }

    // ---- the tag -----------------------------------------------------------------------------------------------------

    function test_unknownModeTagIsRefused() public {
        _shields();
        ShieldedPoolV2.Transaction memory t = _asFast(_tx(3));
        bytes memory body = t.proof;
        bytes1[4] memory bad = [bytes1(0x02), 0x03, 0x80, 0xff];
        for (uint256 k; k < bad.length; k++) {
            t.proof = bytes.concat(bad[k], _slice(body, 1));
            vm.prank(relayer);
            vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
            pool.transact(t);
        }
        t.proof = "";
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(t);
        t.proof = _slice(body, 1); // untagged fast proof (the pool's old format)
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(t);
        // a published slow branch sent under the fast tag
        ShieldedPoolV2.Transaction memory s = _asSlow(_tx(3));
        s.proof[0] = 0x00;
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(s);
        s.proof[0] = 0x01;
        vm.prank(relayer);
        pool.transact(s);
    }

    function _slice(bytes memory b, uint256 from) internal pure returns (bytes memory o) {
        o = new bytes(b.length - from);
        for (uint256 i; i < o.length; i++) o[i] = b[from + i];
    }

    /// Throws the switch the only way there is: the BLS leg stops (its code becomes one that reverts) and anyone calls
    /// `tripDead`. Nothing reads the leg afterwards.
    function _off() internal {
        vm.etch(address(dual.bls()), hex"5f5ffd");
        dual.tripDead{gas: 5_000_000}();
        assertTrue(dual.fastOff());
    }

    // ---- the switch, mid-life ----------------------------------------------------------------------------------------

    function test_tripMidwayFastRefusedSlowSettlesEveryNote() public {
        _shields();
        _step(3, Mode.Fast); // fast-made notes b2, a3
        vm.prank(makeAddr("whoever"));
        vm.expectRevert(DualMode.StillWorks.selector);
        dual.tripDead{gas: 5_000_000}(); // while the leg works nobody throws it
        _off();
        // every remaining spend, fast-made notes included, is refused fast and settles slow
        uint256[3] memory rest = [uint256(4), 5, 6];
        for (uint256 k; k < 3; k++) {
            ShieldedPoolV2.Transaction memory f = _asFast(_tx(rest[k]));
            vm.prank(rest[k] == 6 ? bob : relayer);
            vm.expectRevert(ShieldedPoolV2.InvalidProof.selector); // the router passes the pool's revert through
            if (rest[k] == 4) router.run(f);
            else pool.transact(f);
            _step(rest[k], Mode.Slow);
        }
        _endState();
        dual.tripDead{gas: 5_000_000}(); // twice: harmless
        assertTrue(dual.fastOff());
    }

    /// A slow spend through the pool on both sides of the switch. Before it a published leaf is a spend only with its own
    /// BLS proof behind the branch (the branch alone, the branch with another spend's proof and the packet alone are
    /// refused). After it: a spend built before the switch (branch and proof) still lands, the branch alone is a spend, and
    /// so is the packet alone.
    function test_slowSpendOnBothSidesOfTheSwitch() public {
        _shields();
        ShieldedPoolV2.Transaction memory t = _tx(3);
        bytes memory bls = t.proof;
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = _leaf(t);
        _publish(leaves);
        bytes memory branch = bytes.concat(hex"01", _branch(leaves, 0));
        t.proof = branch;
        _expectInvalid(t);
        t.proof = bytes.concat(branch, _tx(5).proof);
        _expectInvalid(t);
        t.proof = bytes.concat(hex"02", packet);
        _expectInvalid(t);
        assertFalse(pool.spent(t.nf[0]));
        t.proof = bytes.concat(branch, bls);
        vm.prank(relayer);
        pool.transact(t);
        assertEq(pool.root(), vm.parseJsonUint(json, _s(3, "rootAfter")));

        // built and published before the switch, sent after it
        ShieldedPoolV2.Transaction memory t4 = _asSlow(_tx(4));
        ShieldedPoolV2.Transaction memory t5 = _tx(5);
        bytes32[] memory l5 = new bytes32[](1);
        l5[0] = _leaf(t5);
        _publish(l5);

        _off();
        vm.prank(relayer);
        router.run(t4); // branch and BLS proof: the 512 bytes are no longer read
        assertEq(pool.root(), vm.parseJsonUint(json, _s(4, "rootAfter")));
        t5.proof = bytes.concat(hex"01", _branch(l5, 0)); // the branch alone
        vm.prank(relayer);
        pool.transact(t5);
        assertEq(pool.root(), vm.parseJsonUint(json, _s(5, "rootAfter")));
        ShieldedPoolV2.Transaction memory t6 = _tx(6);
        t6.proof = bytes.concat(hex"02", packet); // the packet alone (the garnish's answer is mocked in this file)
        vm.prank(bob);
        pool.transact(t6);
        _endState();
    }

    /// After the switch no BLS verifier range-checks the public words. The pool itself refuses a nullifier or an output at
    /// or above the field order before it asks the verifier, at both hash-only doors: a spent nullifier has no second
    /// form (nf + R) to be spent as, whatever the verifier would say (here the garnish answers "valid" to anything).
    function test_afterTheSwitchAWordAboveTheFieldIsRefusedAtBothDoors() public {
        uint256 r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
        _shields();
        _off();
        ShieldedPoolV2.Transaction memory t = _tx(3);
        t.proof = bytes.concat(hex"02", packet);
        vm.prank(relayer);
        pool.transact(t);
        assertTrue(pool.spent(t.nf[0]));
        assertEq(pool.root(), vm.parseJsonUint(json, _s(3, "rootAfter")));
        for (uint256 door; door < 2; door++) {
            for (uint256 which; which < 4; which++) {
                ShieldedPoolV2.Transaction memory a = _tx(3);
                if (which == 0) a.nf[0] += r;
                else if (which == 1) a.nf[1] += r;
                else if (which == 2) a.out[0] += r;
                else a.out[1] += r;
                if (door == 0) {
                    a.proof = bytes.concat(hex"02", packet);
                } else {
                    bytes32[] memory l = new bytes32[](1);
                    l[0] = _leaf(a);
                    _publish(l);
                    a.proof = bytes.concat(hex"01", _branch(l, 0));
                    assertTrue(dual.accepted(dual.idFor(address(pool), 1, l[0])), "the aliased statement is published");
                }
                vm.prank(relayer);
                vm.expectRevert(ShieldedPoolV2.NotField.selector);
                pool.transact(a);
            }
        }
        assertEq(pool.root(), vm.parseJsonUint(json, _s(3, "rootAfter")), "nothing more went in");
    }

    /// While the BLS leg works the switch stays where it is, whoever asks and whatever they send; fast spends go on.
    function test_whileTheLegWorksFastStaysOn() public {
        _shields();
        vm.expectRevert(DualMode.StillWorks.selector);
        dual.tripDead{gas: 5_000_000}();
        vm.expectRevert(DualMode.LowGas.selector);
        dual.tripDead{gas: 1_000_000}();
        (bool ok,) = address(dual).call(abi.encodeWithSignature("tripG1(uint256)", uint256(0x5eed)));
        assertFalse(ok, "no call takes a discrete logarithm");
        assertFalse(dual.fastOff());
        _step(3, Mode.Fast);
    }

    // ---- what the proof binds (SlowModeFees, both modes) ---------------------------------------------------------------

    function _expectInvalid(ShieldedPoolV2.Transaction memory t) internal {
        vm.prank(relayer);
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(t);
    }

    /// The relayer, fee, recipient, exit, caller and memos are bound in both modes: fast through the BLS proof's extHash,
    /// slow through the published statement (whose last word is the extHash).
    function test_boundFieldsBothModes() public {
        _shields();
        for (uint256 m; m < 2; m++) {
            Mode mode = Mode(m);
            ShieldedPoolV2.Transaction memory base = _as(mode, _tx(3));
            ShieldedPoolV2.Transaction memory t;
            t = _copy(base); t.relayer = makeAddr("thief"); _expectInvalid(t);
            t = _copy(base); t.fee += 1; _expectInvalid(t);
            t = _copy(base); t.exit -= 1; t.fee += 1; _expectInvalid(t); // same total out
            t = _copy(base); t.recipient = makeAddr("thief"); _expectInvalid(t);
            t = _copy(base); t.caller = makeAddr("someone"); vm.prank(t.caller); vm.expectRevert(ShieldedPoolV2.InvalidProof.selector); pool.transact(t);
            t = _copy(base); t.memo0[0] ^= 0x01; _expectInvalid(t);
            t = _copy(base); t.exitData = hex"00"; _expectInvalid(t);
        }
    }

    function _copy(ShieldedPoolV2.Transaction memory a) internal pure returns (ShieldedPoolV2.Transaction memory b) {
        b = abi.decode(abi.encode(a), (ShieldedPoolV2.Transaction)); // a deep copy (memory structs alias on assignment)
        b.proof = bytes.concat(a.proof);
        b.memo0 = bytes.concat(a.memo0);
        b.memo1 = bytes.concat(a.memo1);
        b.exitData = bytes.concat(a.exitData);
    }

    /// The bound relayer is paid its fee whoever submits, in either mode.
    function test_relayerPaidWhoeverSubmitsBothModes() public {
        _shields();
        address stranger = makeAddr("stranger");
        uint256 snap = vm.snapshotState();
        for (uint256 m; m < 2; m++) {
            vm.revertToState(snap);
            ShieldedPoolV2.Transaction memory t = _as(Mode(m), _tx(3));
            vm.prank(stranger);
            pool.transact(t);
            assertEq(relayer.balance, 0.01 ether);
            assertEq(recipient.balance, 0.09 ether);
            assertEq(stranger.balance, 0);
        }
    }

    // ---- no mode marker on notes -------------------------------------------------------------------------------------

    struct Trace {
        bytes32[] logs; // keccak(topics, data) of each log the pool emitted, in order
        bytes logBytes; // and the logs themselves, concatenated
        bytes32[] slots; // pool storage slots written
        bytes32[] values; // and their values after the call
        uint256 root;
    }

    function _trace(uint256 i, Mode m) internal returns (Trace memory tr) {
        ShieldedPoolV2.Transaction memory t = _as(m, _tx(i)); // a slow publish happens here, before recording
        vm.recordLogs();
        vm.record();
        vm.prank(i == 6 ? bob : relayer);
        if (i == 4) router.run(t);
        else pool.transact(t);
        (, bytes32[] memory writes) = vm.accesses(address(pool));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 n;
        for (uint256 k; k < logs.length; k++) if (logs[k].emitter == address(pool)) n++;
        tr.logs = new bytes32[](n);
        n = 0;
        for (uint256 k; k < logs.length; k++) {
            if (logs[k].emitter != address(pool)) continue;
            bytes memory enc = abi.encode(logs[k].topics, logs[k].data);
            tr.logs[n++] = keccak256(enc);
            tr.logBytes = bytes.concat(tr.logBytes, enc);
        }
        tr.slots = writes;
        tr.values = new bytes32[](writes.length);
        for (uint256 k; k < writes.length; k++) tr.values[k] = vm.load(address(pool), writes[k]);
        tr.root = pool.root();
    }

    /// The same spend made fast and made slow, from the same state: the pool emits byte-identical events (Transacted with
    /// the output commitments and memos, Exited) and writes the same storage slots with the same values, so the notes it
    /// creates, their leaves, indices and memos carry no trace of the mode. (The mode is visible elsewhere: the proof bytes
    /// in calldata, and for slow the batch's Published event from DualMode. See notes/dual-mode.md.)
    function test_notesCarryNoModeMarker() public {
        _shields();
        uint256[4] memory steps = [uint256(3), 4, 5, 6];
        for (uint256 k; k < steps.length; k++) {
            uint256 snap = vm.snapshotState();
            Trace memory f = _trace(steps[k], Mode.Fast);
            vm.revertToState(snap);
            Trace memory s = _trace(steps[k], Mode.Slow);
            assertGt(f.logs.length, 0);
            assertEq(f.logBytes, s.logBytes, "pool events byte-identical");
            assertEq(f.logs, s.logs);
            assertEq(f.slots, s.slots, "same storage slots written");
            assertEq(f.values, s.values, "same values");
            assertEq(f.root, s.root);
            // carry on from the fast run's state for the next step (the states are equal anyway)
            vm.revertToState(snap);
            _step(steps[k], k % 2 == 0 ? Mode.Fast : Mode.Slow);
        }
        _endState();
    }

    /// A note's leaf is the pool's to compute (shield) or the proof's public `out` (transact): it is the same field
    /// element, inserted the same way, whichever mode the transaction that made it used; the shield path never sees a
    /// mode at all. Here: the leaf a shield inserts is h3(LEAF; asset, units, inner), as the fixture's JS model says.
    function test_shieldLeafHasOneFormat() public {
        IPoolV2Hasher h = pool.hasher();
        for (uint256 i; i < 3; i++) {
            uint256 leaf = h.h3(
                3,
                vm.parseJsonUint(json, _s(i, "asset")),
                vm.parseJsonUint(json, _s(i, "units")),
                vm.parseJsonUint(json, _s(i, "inner"))
            );
            assertEq(leaf, vm.parseJsonUint(json, _s(i, "leaf")));
        }
    }

    // ---- gas ---------------------------------------------------------------------------------------------------------

    function _logTx(string memory what, bytes memory data, uint256 execution) internal pure {
        uint256 tokens;
        for (uint256 i; i < data.length; ++i) tokens += data[i] == 0 ? 1 : 4;
        uint256 standard = 4 * tokens + execution;
        uint256 floor = 10 * tokens;
        console.log(string.concat(what, ": execution ", vm.toString(execution), ", whole tx ~", vm.toString(21_000 + (standard > floor ? standard : floor)), ", calldata ", vm.toString(data.length), " B"));
    }

    /// geth's txpool refuses a transaction over 128 KiB (txMaxSize, the whole signed RLP). A type-2 envelope around the
    /// calldata takes at most ~180 bytes (chain id, nonce, fees, gas, to, value, length prefixes, empty access list,
    /// signature); 256 are allowed here.
    function _underTxpool(bytes memory data, string memory what) internal pure {
        console.log(string.concat(what, ": calldata ", vm.toString(data.length), " B + 256 envelope vs 131072"));
        require(data.length + 256 <= 131072, string.concat(what, ": over the 128 KiB txpool limit"));
    }

    /// T1 (1 in, 2 out + memos, exit + fee) both ways. Fast's garnish is mocked here: add the real garnish v2 run's execution
    /// gas (DualMode.t.sol logs BLS + garnish on the real packet; BenchBLS has the same 8-input shape as the DEV key).
    function test_gasBothModes() public {
        _shields();
        uint256 snap = vm.snapshotState();
        ShieldedPoolV2.Transaction memory t = _asFast(_tx(3));
        // metered inside a fresh contract: the pool's own execution only (a call made straight from the test is charged the
        // test's memory growth and, by this forge, the calldata floor as if it were a transaction of its own)
        bytes memory data = abi.encodeCall(pool.transact, (t));
        ExecMeter meter = new ExecMeter();
        (bool sent, uint256 used) = meter.run(address(pool), data);
        require(sent, "fast transact");
        _logTx("T1 fast (BLS real, garnish v2 mocked)", data, used);
        uint256 g;
        _underTxpool(abi.encodeCall(pool.transact, (t)), "T1 fast, real packet size");
        // the largest packet the garnish can accept, in the same transaction
        t.proof = bytes.concat(hex"00", new bytes(dual.FAST_MAX_PROOF()));
        _underTxpool(abi.encodeCall(pool.transact, (t)), "T1 fast, largest acceptable packet");

        vm.revertToState(snap);
        t = _tx(3);
        bytes32[] memory one = new bytes32[](1);
        one[0] = _leaf(t);
        _publish(one);
        t.proof = bytes.concat(hex"01", _branch(one, 0), t.proof);
        vm.prank(relayer);
        g = gasleft();
        pool.transact(t);
        _logTx("T1 slow, batch n = 1", abi.encodeCall(pool.transact, (t)), g - gasleft());

        for (uint256 n = 16; n <= 256; n *= 16) {
            vm.revertToState(snap);
            t = _tx(3);
            bytes32[] memory leaves = new bytes32[](n);
            for (uint256 i; i < n; i++) leaves[i] = keccak256(abi.encode("other spend", i));
            leaves[n / 2] = _leaf(t);
            _publish(leaves);
            t.proof = bytes.concat(hex"01", _branch(leaves, n / 2), t.proof);
            vm.prank(relayer);
            g = gasleft();
            pool.transact(t);
            _logTx(string.concat("T1 slow, batch n = ", vm.toString(n)), abi.encodeCall(pool.transact, (t)), g - gasleft());
        }
    }
}
