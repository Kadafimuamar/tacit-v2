// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {DualMode} from "../../src/DualMode.sol";
import {TransactVerifier} from "../../src/TransactVerifier.sol";
import {DeployPoolV2} from "../../script/DeployPoolV2.s.sol";
import {FakeStream} from "../slow/SlowModeFake.t.sol";
import {HasherStack} from "../HasherStack.sol";
import {MockToken, FlagVerifier} from "../PoolV2Mocks.sol";
import {Canary} from "../Canary.sol";

/// AUDIT (pool-micro-audit): the pool's worst cases against the 16,777,216 per-transaction cap (EIP-7825), measured again.
///
/// How a figure is made. Everything a call needs is prepared in setUp, which runs as its own transaction, so the measured call
/// starts with cold storage and cold code, as it would on chain. The call is a low-level call whose frame gas is read with
/// vm.lastCallGas (the callee's gas only: none of this test's own memory). What a transaction is charged is then, by EIP-7623,
///   max(21000 + 4 * tokens + execution, 21000 + 10 * tokens),  tokens = zero bytes + 4 * non-zero bytes of the calldata.
/// Not in a figure: the access-list discount nobody uses, and refunds (none apply: the lock is transient storage).
abstract contract GasBase is Test {
    uint256 constant CAP = 16_777_216;
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant UNIT = 1e10;
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 constant MEMO = 1152;

    function _tokens(bytes memory data) internal pure returns (uint256 t) {
        uint256 zeros;
        for (uint256 i; i < data.length; ++i) {
            if (data[i] == 0) ++zeros;
        }
        t = zeros + 4 * (data.length - zeros);
    }

    function _charged(bytes memory data, uint256 exec) internal pure returns (uint256 used, uint256 floor) {
        uint256 t = _tokens(data);
        floor = 21000 + 10 * t;
        uint256 standard = 21000 + 4 * t + exec;
        used = standard > floor ? standard : floor;
    }

    function _report(string memory what, bytes memory data, uint256 exec) internal returns (uint256 used) {
        uint256 floor;
        (used, floor) = _charged(data, exec);
        emit log_string(what);
        emit log_named_uint("  calldata bytes", data.length);
        emit log_named_uint("  execution gas (frame)", exec);
        emit log_named_uint("  EIP-7623 floor", floor);
        emit log_named_uint("  charged", used);
        emit log_named_uint("  per cent of the cap", used * 100 / CAP);
    }

    /// nextIndex (slot 7) and every frontier level (slots 9..39) set, so each read the tree makes is of a non-zero cold slot.
    function _seed(ShieldedPoolV2 pool, uint256 index) internal {
        vm.store(address(pool), bytes32(uint256(7)), bytes32(index));
        for (uint256 l = 1; l < 32; ++l) {
            vm.store(address(pool), bytes32(8 + l), bytes32(uint256(keccak256(abi.encode("frontier", l))) % R));
        }
    }

    function _memo(bytes1 fill) internal pure returns (bytes memory m) {
        m = new bytes(MEMO);
        if (fill != 0) {
            for (uint256 i; i < MEMO; ++i) m[i] = fill;
        }
    }

    function _word(string memory tag, uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(tag, i))) % (R - 1) + 1;
    }

    function _pool(IPoolV2Verifier v, IPoolV2Hasher h) internal returns (ShieldedPoolV2) {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        return new ShieldedPoolV2(v, h, cfg);
    }

    function _call(address to, uint256 value, bytes memory data) internal returns (uint256 exec) {
        (bool ok, bytes memory ret) = to.call{value: value}(data);
        Vm.Gas memory g = vm.lastCallGas();
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        exec = g.gasTotalUsed;
    }
}

/// Fast mode on the real keys: the sealed verifying key's verifier, the pinned garnish runtime, the fixture's real proof.
contract AuditGasFastTest is GasBase {
    string json;
    DualMode dual;
    ShieldedPoolV2 pool;
    address relayer;

    function setUp() public {
        json = vm.readFile("test/fixtures/fast-real/t1.json");
        relayer = vm.parseJsonAddress(json, ".addresses.relayer");
        TransactVerifier bls = new TransactVerifier();
        bytes memory init = new DeployPoolV2().garnishInit();
        address g;
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
        FakeStream stream = new FakeStream(keccak256("audit gas"));
        dual = new DualMode(IPoolV2Verifier(address(bls)), g, stream, address(stream).codehash, Canary.sealedProof(), Canary.sealedPub());
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        address to = vm.parseJsonAddress(json, ".addresses.pool");
        deployCodeTo(
            "src/ShieldedPoolV2.sol:ShieldedPoolV2",
            abi.encode(IPoolV2Verifier(address(dual)), IPoolV2Hasher(address(HasherStack.make())), cfg),
            to
        );
        pool = ShieldedPoolV2(to);
        address alice = makeAddr("alice");
        vm.deal(alice, 10 ether);
        vm.prank(alice);
        pool.shield{value: 1 ether}(ETH, uint64(vm.parseJsonUint(json, ".shield.units")), vm.parseJsonUint(json, ".shield.inner"), "");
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

    /// One real fast spend (1 note in, 2 out, ETH exit and fee): execution, floor, what is charged.
    function test_gas_fastSpend_realKeys() public {
        ShieldedPoolV2.Transaction memory t = _tx();
        bytes memory data = abi.encodeCall(ShieldedPoolV2.transact, (t));
        vm.prank(relayer);
        uint256 exec = _call(address(pool), 0, data);
        assertTrue(pool.spent(t.nf[0]), "spent");
        uint256 used = _report("fast transact, real keys (1 in, 2 out, ETH exit + fee)", data, exec);
        emit log_named_uint("  proof bytes", t.proof.length);
        assertLt(used, CAP, "one fast spend fits");
    }

    /// The two legs of fast mode on their own (DualMode.verifyProof, cold).
    function test_gas_fastVerify_alone() public {
        ShieldedPoolV2.Transaction memory t = _tx();
        uint256[] memory a = vm.parseJsonUintArray(json, ".pub");
        uint256[8] memory pub;
        for (uint256 i; i < 8; ++i) pub[i] = a[i];
        bytes memory data = abi.encodeCall(DualMode.verifyProof, (t.proof, pub));
        (bool ok, bytes memory ret) = address(dual).staticcall(data);
        Vm.Gas memory g = vm.lastCallGas();
        assertTrue(ok && abi.decode(ret, (bool)), "accepted");
        emit log_named_uint("DualMode.verifyProof, fast, real proof: execution gas", g.gasTotalUsed);
    }

    /// payMany takes "1 to 8" payments. In fast mode the calldata floor alone decides how many fit under the cap, whatever the
    /// execution costs: each payment carries a proof of about 120,000 bytes. Counted here with the fixture's proof in every item
    /// (a pure payment has the same shape: the same proof size and two memos).
    function test_gas_payMany_fastMode_isBoundedByTheCalldataFloor() public {
        ShieldedPoolV2.Transaction memory t = _tx();
        (t.exit, t.fee, t.recipient, t.relayer) = (0, 0, address(0), address(0));
        uint256 fits;
        for (uint256 n = 1; n <= 8; ++n) {
            ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](n);
            for (uint256 i; i < n; ++i) ts[i] = t;
            bytes memory data = abi.encodeCall(ShieldedPoolV2.payMany, (ts));
            (, uint256 floor) = _charged(data, 0);
            emit log_named_uint(string.concat("payMany of ", vm.toString(n), " fast payments: calldata bytes"), data.length);
            emit log_named_uint("  EIP-7623 floor (a lower bound on the gas charged)", floor);
            if (floor <= CAP) fits = n;
        }
        emit log_named_uint("fast payments that fit one transaction under the cap, by the floor alone", fits);
        assertLt(fits, 8, "eight fast payments do not fit one transaction");
        assertEq(fits, 3, "three do, four do not");
    }
}

/// The tree's cost at its edges, the registry, and what filling the tree costs.
contract AuditGasTreeTest is GasBase {
    IPoolV2Hasher hasher;
    ShieldedPoolV2 p0; // empty
    ShieldedPoolV2 pMid; // next pair at index 2^31 - 2: reads 30 frontier levels, writes level 31
    ShieldedPoolV2 pLast; // the tree's last pair, index 2^32 - 2: reads 31 frontier levels
    ShieldedPoolV2 pWorst; // a batch window with the pair of 30 trailing ones (pair 2^30 - 1) in the middle
    ShieldedPoolV2 pWorstB;
    ShieldedPoolV2 pUsual; // an ordinary window
    MockToken token;

    function setUp() public {
        hasher = IPoolV2Hasher(address(HasherStack.make()));
        IPoolV2Verifier v = IPoolV2Verifier(address(new FlagVerifier()));
        p0 = _pool(v, hasher);
        pMid = _pool(v, hasher);
        pLast = _pool(v, hasher);
        pWorst = _pool(v, hasher);
        pWorstB = _pool(v, hasher);
        pUsual = _pool(v, hasher);
        _seed(pMid, (1 << 31) - 2);
        _seed(pLast, (1 << 32) - 2);
        _seed(pWorst, (1 << 31) - 8);
        _seed(pWorstB, (1 << 31) - 8);
        _seed(pUsual, (1 << 31) + 16);
        token = new MockToken();
        vm.deal(address(this), 100 ether);
    }

    function _shield(ShieldedPoolV2 pool, string memory what, bytes memory memo) internal returns (uint256 used) {
        bytes memory data = abi.encodeCall(ShieldedPoolV2.shield, (ETH, 1, _word("inner", 1), memo));
        uint256 exec = _call(address(pool), UNIT, data);
        used = _report(what, data, exec);
        assertLt(used, CAP);
    }

    function test_gas_shield_emptyTree() public {
        _shield(p0, "shield, empty tree, memo of 1152 non-zero bytes", _memo(0xff));
    }

    function test_gas_shield_emptyTree_noMemo() public {
        _shield(p0, "shield, empty tree, no memo", "");
    }

    function test_gas_shield_reads30LevelsWritesOne() public {
        _shield(pMid, "shield at index 2^31 - 2 (30 frontier reads, one new frontier slot), memo of 1152 non-zero bytes", _memo(0xff));
    }

    function test_gas_shield_lastPair() public {
        _shield(pLast, "shield at the tree's last pair (31 frontier reads), memo of 1152 non-zero bytes", _memo(0xff));
        assertEq(pLast.nextIndex(), 1 << 32);
    }

    function _many(ShieldedPoolV2 pool, bytes1 fill, string memory what) internal returns (uint256 used) {
        uint64[] memory units = new uint64[](8);
        uint256[] memory inners = new uint256[](8);
        bytes[] memory memos = new bytes[](8);
        for (uint256 i; i < 8; ++i) (units[i], inners[i], memos[i]) = (1, _word("inner", i), _memo(fill));
        bytes memory data = abi.encodeCall(ShieldedPoolV2.shieldMany, (ETH, units, inners, memos));
        uint256 exec = _call(address(pool), 8 * UNIT, data);
        used = _report(what, data, exec);
        assertLt(used, CAP);
    }

    function test_gas_shieldMany8_worstWindow() public {
        _many(pWorst, 0xff, "shieldMany of 8 across the pair with 30 trailing ones, memos of non-zero bytes");
        assertEq(pWorst.nextIndex(), (1 << 31) + 8);
    }

    /// What one pair of the tree costs its cheapest filler: eight one-unit deposits a call, memos of zero bytes.
    function test_gas_treeFill_cheapestPerPair() public {
        uint256 worst = _many(pWorstB, 0x00, "shieldMany of 8, worst window, memos of zero bytes");
        uint256 usual = _many(pUsual, 0x00, "shieldMany of 8, ordinary window, memos of zero bytes");
        emit log_named_uint("gas per pair, ordinary window", usual / 8);
        emit log_named_uint("gas per pair, worst window", worst / 8);
        // 2^31 pairs fill the tree
        uint256 total = (usual / 8) * (1 << 31);
        emit log_named_uint("gas to fill the tree (2^31 pairs at the ordinary rate)", total);
        emit log_named_uint("  in blocks of 60,000,000 gas, all of each block", total / 60_000_000);
        emit log_named_uint("  in ETH at a 1 gwei gas price", total / 1e9);
        emit log_named_uint("  in ETH at a 0.05 gwei gas price", total / 20e9);
        emit log_named_uint("  deposits tied up, in ETH (one unit a note; they can be spent again)", (uint256(1) << 31) * UNIT / 1 ether);
        assertGt(total / 60_000_000, 1_000_000, "more than a million full blocks");
    }

    function test_gas_hasherCalls() public {
        bytes memory d = abi.encodeCall(IPoolV2Hasher.h2, (0, 1, 2));
        (bool ok,) = address(hasher).staticcall(d);
        Vm.Gas memory g = vm.lastCallGas();
        assertTrue(ok);
        emit log_named_uint("hasher.h2, cold: execution gas", g.gasTotalUsed);
        (ok,) = address(hasher).staticcall(d);
        g = vm.lastCallGas();
        emit log_named_uint("hasher.h2, warm: execution gas", g.gasTotalUsed);
        d = abi.encodeCall(IPoolV2Hasher.h3, (3, 1, 2, 3));
        (ok,) = address(hasher).staticcall(d);
        g = vm.lastCallGas();
        assertTrue(ok);
        emit log_named_uint("hasher.h3, warm: execution gas", g.gasTotalUsed);
        uint256[31] memory f;
        for (uint256 i; i < 31; ++i) f[i] = i + 5;
        d = abi.encodeCall(IPoolV2Hasher.insertPair, (1, 2, (1 << 32) - 2, f));
        (ok,) = address(hasher).staticcall(d);
        g = vm.lastCallGas();
        assertTrue(ok);
        emit log_named_uint("hasher.insertPair (32 levels), warm: execution gas", g.gasTotalUsed);
    }

    /// Listing: what one more entry costs, and that it touches nothing an existing asset's calls read.
    function test_gas_register() public {
        bytes memory data = abi.encodeCall(ShieldedPoolV2.register, (address(token)));
        uint256 exec = _call(address(p0), 0, data);
        _report("register (18-decimal token)", data, exec);
        assertEq(p0.assetCount(), 2);
    }
}

/// Slow mode (a published batch): eight payments in one payMany at the tree's worst window, and the dearest single spend.
/// A BLS leg for gas tests of made-up statements: whatever it is asked, it runs the real verifier on one real proof (kept
/// as the code of a data contract, so reading it costs little) and answers what that says. Each call so costs what a real
/// check of that proof costs.
contract SameWorkBls {
    address immutable real;
    address immutable data;

    constructor(address real_, bytes memory proof, uint256[8] memory pub) {
        real = real_;
        bytes memory call_ = abi.encodeCall(IPoolV2Verifier.verifyProof, (proof, pub));
        // init code: return the bytes after it as the runtime (a zero byte first, so the code does not start with 0xEF)
        bytes memory init = bytes.concat(hex"61", bytes2(uint16(call_.length + 1)), hex"80600c6000396000f3", hex"00", call_);
        address d;
        assembly {
            d := create(0, add(init, 32), mload(init))
        }
        require(d != address(0), "data");
        data = d;
    }

    function verifyProof(bytes calldata, uint256[8] calldata) external view returns (bool ok) {
        address d = data;
        address r = real;
        assembly {
            let n := sub(extcodesize(d), 1)
            let p := mload(0x40)
            extcodecopy(d, p, 1, n)
            let s := staticcall(gas(), r, p, n, 0, 32)
            ok := and(s, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
    }
}

contract AuditGasSlowTest is GasBase {
    DualMode dual;
    bytes tail; // the 512 bytes behind each branch: a real proof's bytes, for the calldata they cost
    FakeStream stream;
    ShieldedPoolV2 poolPay; // payMany
    ShieldedPoolV2 poolTx; // one transact of a token, exit and fee
    ShieldedPoolV2 poolPayShallow;
    MockToken token;
    uint256 tokenAsset;
    bytes dataPay;
    bytes dataPayShallow;
    bytes dataTx;
    bytes dataVerify;
    address recipient = address(0xB0B);
    address relayer = address(0xFEE);

    function setUp() public {
        // the statements here are made up, so no proof of the real key exists for them: the leg does a real check's work
        tail = Canary.sealedProof();
        SameWorkBls bls = new SameWorkBls(address(new TransactVerifier()), tail, Canary.sealedPub());
        bytes memory init = new DeployPoolV2().garnishInit();
        address g;
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
        stream = new FakeStream(keccak256("audit gas slow"));
        dual = new DualMode(IPoolV2Verifier(address(bls)), g, stream, address(stream).codehash, tail, Canary.sealedPub());
        IPoolV2Hasher hasher = IPoolV2Hasher(address(HasherStack.make()));
        poolPay = _pool(IPoolV2Verifier(address(dual)), hasher);
        poolPayShallow = _pool(IPoolV2Verifier(address(dual)), hasher);
        poolTx = _pool(IPoolV2Verifier(address(dual)), hasher);

        // the token spend: the pool holds 100 units of a listed 18-decimal token
        token = new MockToken();
        tokenAsset = poolTx.register(address(token));
        token.mint(address(this), 100 * UNIT);
        token.approve(address(poolTx), 100 * UNIT);
        poolTx.shield(tokenAsset, 100, _word("inner", 0), "");

        dataPay = _preparePay(poolPay, (1 << 31) - 8);
        dataPayShallow = _preparePay(poolPayShallow, 0);
        _prepareTx();
    }

    function _item(ShieldedPoolV2 pool, uint256 asset, uint256 i) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = asset;
        t.nf = [_word("nf0", i), _word("nf1", i)];
        t.out = [_word("out0", i), _word("out1", i)];
        t.memo0 = _memo(0xff);
        t.memo1 = _memo(0xff);
    }

    function _leaf(ShieldedPoolV2 pool, ShieldedPoolV2.Transaction memory t) internal view returns (bytes32) {
        uint256[8] memory pub = [t.root, t.asset, t.nf[0], t.nf[1], t.out[0], t.out[1], uint256(t.exit) + t.fee, pool.extHashOf(t)];
        return keccak256(abi.encodePacked(bytes1(0), pub));
    }

    /// 0x01 || count || index || siblings || the 512-byte tail, and the batch root, for `index` of `leaves`.
    function _branch(bytes32[] memory leaves, uint256 index) internal view returns (bytes memory b, bytes32 root) {
        uint256 n = leaves.length;
        bytes32[] memory w = new bytes32[](n);
        for (uint256 i; i < n; ++i) w[i] = leaves[i];
        b = abi.encodePacked(bytes1(0x01), uint16(n), uint16(index));
        for (uint256 m = n; m > 1; m = (m + 1) / 2) {
            b = bytes.concat(b, (index ^ 1) < m ? w[index ^ 1] : w[index]);
            for (uint256 j; j < m; j += 2) w[j / 2] = keccak256(abi.encodePacked(bytes1(0x01), w[j], w[j + 1 < m ? j + 1 : j]));
            index >>= 1;
        }
        root = w[0];
        b = bytes.concat(b, tail);
    }

    function _publish(ShieldedPoolV2 pool, bytes32[] memory leaves, bytes32 root) internal {
        bytes32 id = dual.idFor(address(pool), leaves.length, root);
        stream.record(sha256(abi.encodePacked(id)));
        dual.publish(address(pool), leaves, "");
    }

    /// Eight payments (two nullifiers, two outputs, two memos of non-zero bytes each), the first eight leaves of a batch of 256
    /// (the longest branch), with the tree's next pair at `index`.
    function _preparePay(ShieldedPoolV2 pool, uint256 index) internal returns (bytes memory) {
        ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](8);
        bytes32[] memory leaves = new bytes32[](256);
        for (uint256 i; i < 8; ++i) {
            ts[i] = _item(pool, ETH, i);
            ts[i].caller = address(this);
            leaves[i] = _leaf(pool, ts[i]);
        }
        for (uint256 i = 8; i < 256; ++i) leaves[i] = keccak256(abi.encode("filler", i));
        bytes32 root;
        for (uint256 i; i < 8; ++i) (ts[i].proof, root) = _branch(leaves, i);
        _publish(pool, leaves, root);
        if (index != 0) _seed(pool, index);
        return abi.encodeCall(ShieldedPoolV2.payMany, (ts));
    }

    function _prepareTx() internal {
        ShieldedPoolV2.Transaction memory t = _item(poolTx, tokenAsset, 99);
        (t.exit, t.fee, t.recipient, t.relayer) = (5, 3, recipient, relayer);
        bytes32[] memory leaves = new bytes32[](256);
        for (uint256 i; i < 255; ++i) leaves[i] = keccak256(abi.encode("filler", i));
        leaves[255] = _leaf(poolTx, t);
        bytes32 root;
        (t.proof, root) = _branch(leaves, 255);
        _publish(poolTx, leaves, root);
        _seed(poolTx, (1 << 31) - 2);
        dataTx = abi.encodeCall(ShieldedPoolV2.transact, (t));
        uint256[8] memory pub = [t.root, t.asset, t.nf[0], t.nf[1], t.out[0], t.out[1], uint256(t.exit) + t.fee, poolTx.extHashOf(t)];
        dataVerify = abi.encodeCall(DualMode.verifyProof, (t.proof, pub));
    }

    function test_gas_payMany8_slow_worstWindow() public {
        bytes memory data = dataPay;
        uint256 exec = _call(address(poolPay), 0, data);
        assertEq(poolPay.nextIndex(), (1 << 31) + 8, "eight pairs went in");
        uint256 used = _report("payMany of 8, slow mode with each BLS check, 2 in + 2 out each, across the pair with 30 trailing ones", data, exec);
        assertLt(used, CAP, "the largest batch fits");
    }

    function test_gas_payMany8_slow_emptyTree() public {
        bytes memory data = dataPayShallow;
        uint256 exec = _call(address(poolPayShallow), 0, data);
        assertEq(poolPayShallow.nextIndex(), 16);
        uint256 used = _report("payMany of 8, slow mode with each BLS check, 2 in + 2 out each, empty tree", data, exec);
        assertLt(used, CAP);
    }

    /// The dearest single spend apart from the proof check: a token, two notes in, two out, exit and fee to two addresses that
    /// never held the token, the insert that reads 30 frontier levels and writes one.
    function test_gas_transact_slow_tokenExitAndFee() public {
        bytes memory data = dataTx;
        uint256 exec = _call(address(poolTx), 0, data);
        assertEq(token.balanceOf(recipient), 5 * UNIT);
        assertEq(token.balanceOf(relayer), 3 * UNIT);
        uint256 used = _report("transact, slow mode with its BLS check, token, 2 in + 2 out, exit + fee, index 2^31 - 2", data, exec);
        assertLt(used, CAP);
    }

    function test_gas_slowVerify_alone() public {
        bytes memory data = dataVerify;
        vm.prank(address(poolTx));
        (bool ok, bytes memory ret) = address(dual).staticcall(data);
        Vm.Gas memory g = vm.lastCallGas();
        assertTrue(ok && abi.decode(ret, (bool)), "accepted");
        emit log_named_uint("DualMode.verifyProof, slow, branch of 8 and the BLS check: execution gas", g.gasTotalUsed);
    }
}
