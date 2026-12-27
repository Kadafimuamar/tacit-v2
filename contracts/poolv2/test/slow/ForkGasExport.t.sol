// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {DualMode} from "../../src/DualMode.sol";
import {TransactVerifier} from "../../src/TransactVerifier.sol";
import {BridgeGate, IGateProofVerifier} from "../../src/BridgeGate.sol";
import {BridgeDualVerifier} from "../../src/BridgeDualVerifier.sol";
import {IZirenProofVerifier} from "../../src/ZirenBlockVerifier.sol";
import {ZkStack} from "../../script/ZkStack.sol";
import {BridgeGen2Land} from "../../script/BridgeGen2Land.sol";
import {DeployBridgeGateGen2} from "../../script/DeployBridgeGateGen2.s.sol";
import {BridgeBatch} from "../BridgeBatch.sol";
import {DeployPoolV2, ICreateX} from "../../script/DeployPoolV2.s.sol";
import {HasherStack} from "../HasherStack.sol";
import {Canary} from "../Canary.sol";
import {MockToken} from "../PoolV2Mocks.sol";
import {MintPool} from "../BridgeGateRealProofs.t.sol";
import {BridgeGen2Streaming} from "./BridgeGen2Streaming.sol";
import {IZkStream} from "./SlowModeReal.t.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../../src/BitcoinHeaderRelay.sol";
import {DeployHeaderRelay} from "../../script/DeployHeaderRelay.s.sol";
import {RelayPinned} from "../../script/RelayPinned.sol";
import {VmSafe} from "forge-std/Vm.sol";

/// EXPORT for an independent EVM client, not a check (the pattern of BridgeGen2Export.t.sol). With FORK_GAS_EXPORT=<name> in the
/// environment the three tests build the pool's and the bridge's contracts, dump the state before each measured transaction and write
/// the transactions, for `tools/fork-gas/fork-gas.py` to run on go-ethereum's `evm t8n` under two forks (Osaka and Amsterdam):
///     slow-mode/<name>-<part>-state-<state>.json   a state (geth `evm t8n --input.alloc` format), part = pool | bridge | zk
///     slow-mode/<name>-<part>-tx-<scenario>.json   one transaction: the state it starts from, chain id, block number and time,
///                                                  to, value, calldata, and what the runner reads back
///     slow-mode/<name>-<part>-meta.json            addresses and error selectors
/// Every transaction is sent by SENDER (anvil's first account, a public test key) and is first run here, from that sender, in a
/// snapshot: the export fails if a transaction does not do here what its `expect` says. Without the variable the tests are skipped.
/// They write only under slow-mode/ (the one directory foundry.toml opens for writing); delete the files after use.
/// Run after a full build (the zk stages are deployed from artifacts), with room above forge's default test gas (each test uses
/// about 1.0e9 of the default 1,073,741,824, most of it this contract's own memory):
///     FORK_GAS_EXPORT=fg forge test --match-path test/slow/ForkGasExport.t.sol --gas-limit 3000000000 -vv
///
/// WHAT IS REAL. Pool: ShieldedPoolV2, DualMode, the ceremony's TransactVerifier, the pinned garnish v2 runtime, the pool's own
/// zk shrink stream (landed under the pool's own salt from the pool's own fixture and held to the pinned code hash), the deploy's
/// canary (smoke/transact-proof.json, eight words set), and the spend of test/fixtures/fast-real/t1.json: a BLS proof under the
/// sealed key and a garnish packet of the same eight words. Bridge: BridgeDualVerifier, BridgeGate, GateAncestry, BridgeSP1Verifier
/// and the two pinned smoke proofs, the batch guest's stream, and the real Ziren proof of the batch of the two smoke statements
/// streamed begin + every step.
/// WHAT IS A STAND-IN. The slow spend's batch is marked accepted by a storage write (no Ziren proof of that batch exists); the
/// stopped BLS leg is code put at the verifier's address (`5f5ffd` reverts at once, `fe` burns all it is given); the gate's header
/// relay (ChainRelay) and pool (MintPool) and its cross-out log are the test scenario's, as in BridgeGen2Base.
/// The third part, zk, is the pool's zk shrink stack itself: the seventeen CREATE2-factory transactions `ZkStack` sends, in order,
/// each to be run after the ones before it (`prior`).
/// RECURRING TRANSACTIONS (parts sbatch, spool, relay, bridgepool, more). sbatch: the bridge's batch stream at its pinned address
/// and code, and the ten transactions that publish the real proof of the smoke batch (begin, step 0 to 8), each exported from the
/// state the one before it left (one dumped state for each), and again as `seq-...` scenarios that the runner sends one after the
/// other from the first state (`prior`), so its client makes every state between them too. spool: the same for the pool's own
/// stream and the real proof of ziren-proving-run/packets-n3, then `DualMode.publish` of that batch of three (DualMode's code and
/// storage stand at the address the proof binds, as in DualModeReal.t.sol; the pool address the batch names holds one byte of
/// code). relay: `BitcoinHeaderRelay` (the pinned runtime) seeded from the first 21 real mainnet headers of
/// test/fixtures/relay-epoch-headers-981000.hex, and `advanceTip` with the real headers that follow, for each count in
/// FORK_GAS_RELAY_COUNTS (comma separated; a default list otherwise). bridgepool: part bridge's gate over the real pool code, for
/// `bridgeMint` (part bridge's stand-in pool records every memo in storage, which the real pool does not). more: `shieldMany` of
/// eight into the real pool, and `payMany` calldata of the size of one, two and three real fast spends (not valid batches).
/// `vm.dumpState` writes the accounts and storage slots the running test call has read or written: everything a scenario needs is
/// made inside the test's own call (this contract has no `setUp`).
contract ForkGasExportTest is BridgeGen2Streaming {
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes constant FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    address constant CREATEX = 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;
    /// anvil's first account: the runner signs with its well-known key
    address constant SENDER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant UNIT = 1e10;
    string constant GUESTS = "test/fixtures/bridge-gen2";

    /// One transaction for the runner.
    struct Run {
        string name;
        string state; // the dumped state it starts from
        string prior; // a scenario whose transaction is sent first in the same run ("" = none)
        uint256 chainId;
        address to; // ignored when `create`
        bool create; // a creation transaction: `data` is the init code
        uint256 value;
        bytes data;
        address flagAt; // the runner reads storage slot `flagSlot` of this account from the post-state (0 = nothing)
        uint256 flagSlot;
        address watch; // the runner lists the calls to this address from the trace (0 = nothing)
        string kind; // call | tripdead | create
        string expect; // ok, or the name of the error it reverts with
        string note;
    }

    string base;
    string json;
    DeployPoolV2 script;

    // pool
    address stream;
    TransactVerifier tv;
    address garnish;
    IPoolV2Hasher hasher;
    address token2; // a plain ERC-20 standing where txBTC's token stands in the mainnet listing
    DualMode dual;
    ShieldedPoolV2 pool;
    bytes cProof;
    uint256[8] cPub;

    // bridge
    address batchStream;
    bytes32 relayZiren;
    bytes32 mintZiren;
    bytes32[] leaves; // the proved batch: the relay smoke statement, then the mint smoke statement
    bytes rWith; // the relay statement's place in the batch, then its BLS proof: what the verifier and the gate are handed
    bytes mWith;
    BridgeDualVerifier bdual;
    BridgeGate gate;
    MintPool mintPool;

    // ───────────────────────── shared ─────────────────────────

    function _begin(string memory part) internal {
        string memory name = vm.envOr("FORK_GAS_EXPORT", string(""));
        if (bytes(name).length == 0) vm.skip(true);
        base = string.concat("slow-mode/", name, "-", part);
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_CODE);
        vm.etch(CREATEX, vm.parseBytes(vm.readFile("test/fixtures/createx.hex")));
        vm.deal(SENDER, 1000 ether);
        script = new DeployPoolV2();
    }

    function _dump(string memory state) internal {
        vm.dumpState(string.concat(base, "-state-", state, ".json"));
    }

    function _emit(Run memory r) internal {
        string memory o = string.concat("run-", r.name);
        vm.serializeString(o, "name", r.name);
        vm.serializeString(o, "state", r.state);
        vm.serializeString(o, "prior", r.prior);
        vm.serializeString(o, "chainId", vm.toString(r.chainId));
        vm.serializeString(o, "number", vm.toString(vm.getBlockNumber()));
        vm.serializeString(o, "timestamp", vm.toString(vm.getBlockTimestamp()));
        vm.serializeAddress(o, "to", r.to);
        vm.serializeBool(o, "create", r.create);
        vm.serializeString(o, "value", vm.toString(r.value));
        vm.serializeBytes(o, "data", r.data);
        vm.serializeAddress(o, "flagAt", r.flagAt);
        vm.serializeString(o, "flagSlot", vm.toString(r.flagSlot));
        vm.serializeAddress(o, "watch", r.watch);
        vm.serializeString(o, "kind", r.kind);
        vm.serializeString(o, "expect", r.expect);
        string memory out = vm.serializeString(o, "note", r.note);
        vm.writeFile(string.concat(base, "-tx-", r.name, ".json"), out);
    }

    /// Sends `r` from SENDER with `gas_` on the chain id it names; the caller snapshots and reverts.
    function _sendRun(Run memory r, uint256 gas_) internal returns (bool ok, bytes memory ret) {
        uint256 was = block.chainid;
        if (r.chainId != was) vm.chainId(r.chainId);
        bytes memory data = r.data;
        if (r.create) {
            address made;
            vm.prank(SENDER);
            assembly {
                made := create(0, add(data, 32), mload(data))
            }
            ok = made != address(0) && made.code.length != 0;
        } else {
            vm.prank(SENDER);
            (ok, ret) = r.to.call{gas: gas_, value: r.value}(data);
        }
        if (r.chainId != was) vm.chainId(was);
    }

    /// Writes `r` after running it here in a snapshot: it must do what `expect` says ("ok", or revert with `why`).
    function _run(Run memory r, bytes4 why) internal {
        uint256 snap = vm.snapshotState();
        (bool ok, bytes memory ret) = _sendRun(r, CAP);
        if (why == bytes4(0)) {
            assertTrue(ok, string.concat(r.name, ": the transaction failed here"));
        } else {
            assertTrue(!ok && ret.length >= 4 && bytes4(ret) == why, string.concat(r.name, ": not the expected revert"));
        }
        vm.revertToState(snap);
        _emit(r);
    }

    function _call(string memory name, string memory state, address to, bytes memory data, string memory note) internal view returns (Run memory r) {
        r.name = name;
        r.state = state;
        r.chainId = block.chainid;
        r.to = to;
        r.data = data;
        r.kind = "call";
        r.expect = "ok";
        r.note = note;
    }

    /// Two runs of one deployment: as the deploy scripts send it (CreateX's `deployCreate3` under the suite's permissioned salt for
    /// `saltName`, here the sender's) and as a plain creation transaction.
    function _creations(string memory name, string memory state, string memory saltName, bytes memory init, string memory note) internal {
        Run memory r = _call(name, state, CREATEX, abi.encodeCall(ICreateX.deployCreate3, (script.saltOf(SENDER, "v1", saltName), init)), note);
        r.chainId = 1;
        r.kind = "create";
        _run(r, bytes4(0));
        r.name = string.concat(name, "-plain");
        r.create = true;
        r.to = address(0);
        r.data = init;
        _run(r, bytes4(0));
    }

    function _digest(string memory j, string memory key) internal pure returns (uint256[8] memory d) {
        uint256[] memory v = vm.parseJsonUintArray(j, key);
        require(v.length == 8, "zkm_vk_digest");
        for (uint256 i; i < 8; ++i) d[i] = v[i];
    }

    function _cut(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) out[i] = b[from + i];
    }

    function _make(bytes memory init) internal returns (address a) {
        assembly {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "create");
    }

    // ───────────────────────── the pool ─────────────────────────

    function test_exportPool() public {
        _begin("pool");
        json = vm.readFile("test/fixtures/fast-real/t1.json");
        assertEq(block.chainid, vm.parseJsonUint(json, ".chainId"), "the fixture's chain id");
        _landPool();
        _dump("s0");
        _poolBefore();
        _poolSpends();
        _poolMeta();
        _poolSwitch();
    }

    function _landPool() internal {
        string memory ref = script.zkFixture();
        uint256[8] memory d = _digest(vm.readFile(string.concat(ref, "/fixture.json")), ".zkm_vk_digest");
        stream = new BridgeGen2Land().landGuest(ref, script.zkSalt(), d, "ZkShrinkStream.sol", "ZkShrinkStream").stream;
        assertEq(stream.codehash, script.zkStreamCodehash(), "the stream is not the pinned one (DeployPoolV2.ZK_STREAM_CODEHASH)");
        tv = new TransactVerifier();
        garnish = _make(script.garnishInit());
        hasher = IPoolV2Hasher(address(HasherStack.make()));
        token2 = address(new MockToken());
        cProof = Canary.mainnetProof();
        cPub = Canary.mainnetPub();
        dual = new DualMode(IPoolV2Verifier(address(tv)), garnish, IZirenProofVerifier(stream), stream.codehash, cProof, cPub);
        assertEq(address(tv).codehash, dual.BLS_RUNTIME(), "the ceremony verifier's runtime");
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        address at = vm.parseJsonAddress(json, ".addresses.pool");
        deployCodeTo("src/ShieldedPoolV2.sol:ShieldedPoolV2", abi.encode(IPoolV2Verifier(address(dual)), hasher, cfg), at);
        pool = ShieldedPoolV2(at);
        assertEq(pool.root(), vm.parseJsonUint(json, ".emptyRoot"));
        assertEq(vm.load(address(dual), bytes32(uint256(1))), bytes32(0), "fastOff is slot 1 and is clear");
    }

    /// From the state before any deposit: a shield, and the two deployments.
    function _poolBefore() internal {
        uint64 units = uint64(vm.parseJsonUint(json, ".shield.units"));
        uint256 inner = vm.parseJsonUint(json, ".shield.inner");
        Run memory r = _call("shield", "s0", address(pool), abi.encodeCall(ShieldedPoolV2.shield, (ETH, units, inner, "")), "shield of 1 ETH, empty tree, no memo");
        r.value = uint256(units) * UNIT;
        _run(r, bytes4(0));
        bytes memory memo = new bytes(1152);
        for (uint256 i; i < 1152; ++i) memo[i] = 0xff;
        r = _call("shield-memo", "s0", address(pool), abi.encodeCall(ShieldedPoolV2.shield, (ETH, units, inner, memo)), "shield of 1 ETH, empty tree, memo of 1152 non-zero bytes");
        r.value = uint256(units) * UNIT;
        _run(r, bytes4(0));

        // DualMode as DeployPoolV2.dualInit builds it: over the BLS verifier, the garnish, the pinned stream, with the deploy's canary
        bytes memory init = bytes.concat(
            vm.getCode("DualMode.sol:DualMode"),
            abi.encode(IPoolV2Verifier(address(tv)), garnish, IZirenProofVerifier(stream), stream.codehash, cProof, cPub)
        );
        _creations("create-dualmode", "s0", "verifier", init, "DualMode's deployment on chain id 1 (the constructor's mainnet pins hold): real BLS verifier, garnish, stream and canary");

        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        init = bytes.concat(vm.getCode("src/ShieldedPoolV2.sol:ShieldedPoolV2"), abi.encode(IPoolV2Verifier(address(dual)), hasher, cfg));
        _creations("create-pool", "s0", "pool", init, "ShieldedPoolV2's deployment listing ETH alone (POOL_V2_NO_TAXIS)");
        cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(5, token2, 1);
        init = bytes.concat(vm.getCode("src/ShieldedPoolV2.sol:ShieldedPoolV2"), abi.encode(IPoolV2Verifier(address(dual)), hasher, cfg));
        _creations("create-pool-2assets", "s0", "pool", init, "ShieldedPoolV2's deployment listing ETH and asset 5 (a stand-in ERC-20 where txBTC's token stands)");
    }

    function _fixtureTx() internal view returns (ShieldedPoolV2.Transaction memory t) {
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

    /// 0x01 || count 256 || index 255 || eight siblings (the longest branch) for `leaf`, and the batch's root.
    function _branch256(bytes32 leaf) internal pure returns (bytes memory b, bytes32 root) {
        bytes32[] memory w = new bytes32[](256);
        for (uint256 i; i < 255; ++i) w[i] = keccak256(abi.encode("filler", i));
        w[255] = leaf;
        uint256 index = 255;
        b = abi.encodePacked(bytes1(0x01), uint16(256), uint16(255));
        for (uint256 m = 256; m > 1; m = (m + 1) / 2) {
            b = bytes.concat(b, (index ^ 1) < m ? w[index ^ 1] : w[index]);
            for (uint256 j; j < m; j += 2) w[j / 2] = keccak256(abi.encodePacked(bytes1(0x01), w[j], w[j + 1 < m ? j + 1 : j]));
            index >>= 1;
        }
        root = w[0];
    }

    /// STAND-IN: marks batch `id` accepted by writing DualMode's `accepted[id]` (slot 0), which only `publish` writes on chain.
    function _accept(bytes32 id) internal {
        vm.store(address(dual), keccak256(abi.encode(id, uint256(0))), bytes32(uint256(1)));
        assertTrue(dual.accepted(id), "accepted is not slot 0");
    }

    bytes blsPart;
    bytes packet;
    bytes branch;

    /// The fixture's deposit, then its one spend three ways (each from the same state), `tripDead` and the canary's own check.
    function _poolSpends() internal {
        address alice = makeAddr("alice");
        vm.deal(alice, 10 ether);
        vm.prank(alice);
        pool.shield{value: 1 ether}(ETH, uint64(vm.parseJsonUint(json, ".shield.units")), vm.parseJsonUint(json, ".shield.inner"), "");
        assertEq(pool.root(), vm.parseJsonUint(json, ".shield.rootAfter"));

        ShieldedPoolV2.Transaction memory t = _fixtureTx();
        uint256[8] memory pub = [t.root, t.asset, t.nf[0], t.nf[1], t.out[0], t.out[1], uint256(t.exit) + t.fee, pool.extHashOf(t)];
        assertEq(pub[7], vm.parseJsonUint(json, ".extHash"));
        blsPart = _cut(t.proof, 1, 512);
        packet = _cut(t.proof, 513, t.proof.length - 513);
        bytes32 leaf = keccak256(abi.encodePacked(bytes1(0), pub));
        bytes32 root;
        (branch, root) = _branch256(leaf);
        _accept(dual.idFor(address(pool), 1, leaf));
        _accept(dual.idFor(address(pool), 256, root));
        _dump("s1");

        _run(_call("fast", "s1", address(pool), abi.encodeCall(ShieldedPoolV2.transact, (t)), "fast spend: 0x00 || BLS proof (sealed key) || garnish packet, 1 note in, 2 out, ETH exit and fee"), bytes4(0));
        t.proof = abi.encodePacked(bytes1(0x01), uint16(1), uint16(0), blsPart);
        _run(_call("slow-n1", "s1", address(pool), abi.encodeCall(ShieldedPoolV2.transact, (t)), "slow spend, batch of 1 (no siblings) + the 512-byte BLS tail; batch marked accepted by a storage write"), bytes4(0));
        t.proof = bytes.concat(branch, blsPart);
        _run(_call("slow-n256", "s1", address(pool), abi.encodeCall(ShieldedPoolV2.transact, (t)), "slow spend, batch of 256 (eight siblings) + the 512-byte BLS tail; batch marked accepted by a storage write"), bytes4(0));

        Run memory r = _call("tripdead-works", "s1", address(dual), abi.encodeCall(DualMode.tripDead, ()), "DualMode.tripDead with the working ceremony verifier and the deploy's canary");
        r.kind = "tripdead";
        r.expect = "StillWorks";
        r.flagAt = address(dual);
        r.flagSlot = 1;
        r.watch = address(tv);
        _run(r, DualMode.StillWorks.selector);
        (bool ok, bytes memory ret) = _sendRun(r, 4_300_000);
        assertTrue(!ok && (bytes4(ret) == DualMode.StillWorks.selector || bytes4(ret) == DualMode.LowGas.selector), "tripDead with 4.3M");
        assertFalse(dual.fastOff());

        r = _call("canary-direct", "s1", address(tv), abi.encodeCall(IPoolV2Verifier.verifyProof, (cProof, cPub)), "the canary's check sent straight to the ceremony verifier");
        r.watch = address(tv);
        _run(r, bytes4(0));
    }

    /// The BLS leg stopped (two stand-ins), `tripDead` on each, and the spends that are open once the switch is thrown.
    function _poolSwitch() internal {
        uint256 snap = vm.snapshotState();
        vm.etch(address(tv), hex"fe");
        _dump("s1-burn");
        Run memory r = _call("tripdead-stopped-burn", "s1-burn", address(dual), abi.encodeCall(DualMode.tripDead, ()), "DualMode.tripDead, BLS leg replaced by code that burns all the gas it is given (0xfe)");
        r.kind = "tripdead";
        r.flagAt = address(dual);
        r.flagSlot = 1;
        r.watch = address(tv);
        _run(r, bytes4(0));
        vm.revertToState(snap);

        vm.etch(address(tv), hex"5f5ffd");
        _dump("s1-revert");
        r.name = "tripdead-stopped-revert";
        r.state = "s1-revert";
        r.note = "DualMode.tripDead, BLS leg replaced by code that reverts at once (0x5f5ffd)";
        _run(r, bytes4(0));

        (bool ok,) = address(dual).call{gas: 5_000_000}(abi.encodeCall(DualMode.tripDead, ()));
        assertTrue(ok && dual.fastOff(), "the switch was not thrown");
        assertEq(vm.load(address(dual), bytes32(uint256(1))), bytes32(uint256(1)), "fastOff is not slot 1");
        _dump("s2-off");
        ShieldedPoolV2.Transaction memory t = _fixtureTx();
        t.proof = bytes.concat(hex"02", packet);
        _run(_call("alone", "s2-off", address(pool), abi.encodeCall(ShieldedPoolV2.transact, (t)), "packet-alone spend (0x02 || garnish packet) after the switch"), bytes4(0));
        t.proof = branch;
        _run(_call("slow-off-n256", "s2-off", address(pool), abi.encodeCall(ShieldedPoolV2.transact, (t)), "slow spend after the switch: the branch of a batch of 256 alone, no BLS tail"), bytes4(0));
    }

    function _poolMeta() internal {
        string memory o = "meta-pool";
        vm.serializeAddress(o, "sender", SENDER);
        vm.serializeAddress(o, "dualMode", address(dual));
        vm.serializeAddress(o, "blsVerifier", address(tv));
        vm.serializeAddress(o, "garnish", garnish);
        vm.serializeAddress(o, "stream", stream);
        vm.serializeAddress(o, "pool", address(pool));
        vm.serializeAddress(o, "hasher", address(hasher));
        vm.serializeBytes32(o, "streamCodehash", stream.codehash);
        vm.serializeBytes32(o, "blsCodehash", address(tv).codehash);
        vm.serializeString(o, "canaryGas", vm.toString(dual.CANARY_GAS()));
        vm.serializeString(o, "canaryFloor", vm.toString(dual.CANARY_FLOOR()));
        vm.serializeBytes(o, "StillWorks", abi.encodePacked(DualMode.StillWorks.selector));
        vm.serializeBytes(o, "LowGas", abi.encodePacked(DualMode.LowGas.selector));
        vm.serializeBytes(o, "TooDeep", abi.encodePacked(DualMode.TooDeep.selector));
        vm.serializeBytes(o, "InvalidProof", abi.encodePacked(ShieldedPoolV2.InvalidProof.selector));
        vm.writeFile(string.concat(base, "-meta.json"), vm.serializeString(o, "part", "pool"));
    }

    /// `shieldMany` of eight deposits into the real pool, and `payMany` calldata of the size of one, two and three real fast spends.
    /// The pool is the one of part pool. The `payMany` transactions are NOT valid batches (the one real spend there is, the
    /// fixture's, has an exit and a fee, which `payMany` refuses at once, and no three real payments exist): they are exported for
    /// what their calldata alone costs under each fork, and whether a fork takes a transaction of that size at all.
    function test_exportMore() public {
        _begin("more");
        json = vm.readFile("test/fixtures/fast-real/t1.json");
        _landPool();
        _dump("m0");
        uint64[] memory units = new uint64[](8);
        uint256[] memory inners = new uint256[](8);
        bytes[] memory memos = new bytes[](8);
        for (uint256 i; i < 8; ++i) {
            units[i] = 1e8;
            inners[i] = 1000 + i;
            memos[i] = new bytes(1152);
            for (uint256 k; k < 1152; ++k) memos[i][k] = 0xff;
        }
        Run memory r = _call("shield-many-8", "m0", address(pool), abi.encodeCall(ShieldedPoolV2.shieldMany, (ETH, units, inners, memos)), "shieldMany of 8 deposits of 1 ETH each, empty tree, eight memos of 1152 non-zero bytes");
        r.value = 8 * 1e8 * UNIT;
        _run(r, bytes4(0));

        ShieldedPoolV2.Transaction memory t = _fixtureTx();
        for (uint256 n = 1; n <= 3; ++n) {
            ShieldedPoolV2.Transaction[] memory ts = new ShieldedPoolV2.Transaction[](n);
            for (uint256 i; i < n; ++i) ts[i] = t;
            r = _call(
                string.concat("paymany-calldata-", vm.toString(n)), "m0", address(pool), abi.encodeCall(ShieldedPoolV2.payMany, (ts)),
                string.concat("payMany carrying ", vm.toString(n), " cop", n == 1 ? "y" : "ies", " of the real fast spend (NOT a valid batch: it reverts at once; sent for its calldata's cost alone)")
            );
            r.expect = "revert";
            uint256 snap = vm.snapshotState();
            (bool ok,) = _sendRun(r, CAP);
            assertFalse(ok, "payMany took a spend that has an exit");
            vm.revertToState(snap);
            _emit(r);
        }
    }

    // ───────────────────────── the bridge ─────────────────────────

    function test_exportBridge() public {
        _begin("bridge");
        _loadSmoke();
        _landBridge(false);
        _dump("b1");
        _bridgeRuns();
        _bridgeMeta();
        _bridgeSwitch();
    }

    /// The same gate over the REAL pool code (ShieldedPoolV2 and its hasher, listing ETH), so that `bridgeMint` pays for two real
    /// shields with their memos: part bridge's stand-in pool records every memo in storage, which the real pool does not.
    /// STAND-IN here: the gate's escrow and the asset's listing are storage writes (`_escrow`, and `poolAssetOf` set to the pool's
    /// ETH id), the header relay is the scenario's, and the pool's own verifier is never called by a mint.
    function test_exportBridgePool() public {
        _begin("bridgepool");
        _loadSmoke();
        _landBridge(true);
        _dump("b1");
        uint256 snap = vm.snapshotState();
        Run memory a = _call("gate-attest", "b1", address(gate), abi.encodeCall(BridgeGate.attestReflection, (rPv, rWith)), "BridgeGate.attestReflection through the dual verifier (stand-in header relay; gate over the real pool code)");
        a.watch = address(bls);
        (bool ok,) = _sendRun(a, CAP);
        assertTrue(ok, "attestReflection");
        Run memory m = _call("gate-mint", "b1", address(gate), abi.encodeCall(BridgeGate.bridgeMint, (mPv, mWith, _memos())), "BridgeGate.bridgeMint of two burns through the dual verifier, after gate-attest: two notes shielded into the REAL pool code, each with a memo of 1,152 bytes");
        m.prior = "gate-attest";
        m.watch = address(bls);
        (ok,) = _sendRun(m, CAP);
        assertTrue(ok, "bridgeMint");
        assertEq(gate.POOL().nextIndex(), 4, "two notes went into the pool");
        vm.revertToState(snap);
        _emit(a);
        _emit(m);
        _bridgeMeta();
    }

    /// The batch guest's stream under the pool's salt (the pinned one), the REAL Ziren proof of the batch of the two smoke statements
    /// streamed through, the verifier over it with the relay smoke statement as its canary, and a gate at 0x5e..5e over the verifier.
    function _landBridge(bool realPool) internal {
        string memory ref = script.zkFixture();
        string memory g = vm.readFile(string.concat(GUESTS, "/guests.json"));
        BridgeGen2Land h = new BridgeGen2Land();
        DeployBridgeGateGen2 gen2 = new DeployBridgeGateGen2();
        batchStream = h.landBatch(ref, script.zkSalt(), g).stream;
        relayZiren = h.zirenKey(g, ".relay");
        mintZiren = h.zirenKey(g, ".mint");
        assertEq(batchStream, gen2.batchStreamPin(), "batch stream address");
        assertEq(batchStream.codehash, gen2.batchStreamCodehashPin(), "batch stream code");
        assertEq(relayZiren, gen2.relayZirenKeyPin(), "the relay guest's Ziren key");
        assertEq(mintZiren, gen2.mintZirenKeyPin(), "the mint guest's Ziren key");
        leaves = BridgeBatch.two(BridgeBatch.leaf(relayZiren, rPv), BridgeBatch.leaf(mintZiren, mPv));
        rWith = bytes.concat(BridgeBatch.branch(leaves, 0), rProof);
        mWith = bytes.concat(BridgeBatch.branch(leaves, 1), mProof);
        _streamAll(batchStream, string.concat(GUESTS, "/batch/calls"));
        assertTrue(IZkStream(batchStream).verified(BridgeBatch.settled(leaves)), "the batch stream has not settled the two smoke statements");
        bdual = new BridgeDualVerifier(
            IGateProofVerifier(address(bls)),
            address(bls).codehash,
            relayKey,
            relayZiren,
            mintKey,
            mintZiren,
            IZirenProofVerifier(batchStream),
            batchStream.codehash,
            rPv,
            rProof
        );
        assertEq(address(bls).codehash, script.sp1VerifierCodehash(), "the pinned BLS verifier code");
        if (realPool) {
            ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
            cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
            address p = address(new ShieldedPoolV2(IPoolV2Verifier(address(new TransactVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg));
            gate = _gate(p, IGateProofVerifier(address(bdual)));
            _escrow(GATE);
            // the smoke statements' bridge asset stands for the pool's ETH (in part bridge it stands for the stand-in pool's asset 7)
            vm.store(GATE, keccak256(abi.encode(ASSET, uint256(4))), bytes32(ETH));
            assertEq(gate.poolAssetOf(ASSET), ETH, "poolAssetOf is not slot 4");
        } else {
            mintPool = new MintPool();
            gate = _gate(address(mintPool), IGateProofVerifier(address(bdual)));
            _escrow(GATE);
        }
        assertEq(vm.load(address(bdual), bytes32(0)), bytes32(0), "blsOff is slot 0 and is clear");
    }

    function _bridgeRuns() internal {
        Run memory r = _call("bridge-verify-relay", "b1", address(bdual), abi.encodeCall(BridgeDualVerifier.verifyProof, (relayKey, rPv, rWith)), "BridgeDualVerifier.verifyProof, relay statement, both legs (its branch in the real batch record, real BLS proof)");
        r.watch = address(bls);
        _run(r, bytes4(0));
        r = _call("bridge-verify-mint", "b1", address(bdual), abi.encodeCall(BridgeDualVerifier.verifyProof, (mintKey, mPv, mWith)), "BridgeDualVerifier.verifyProof, mint statement, both legs (its branch in the real batch record, real BLS proof)");
        r.watch = address(bls);
        _run(r, bytes4(0));

        // through the gate, as it is called: the relay statement, then the mint of both burns (two shields into the stand-in pool)
        uint256 snap = vm.snapshotState();
        Run memory a = _call("gate-attest", "b1", address(gate), abi.encodeCall(BridgeGate.attestReflection, (rPv, rWith)), "BridgeGate.attestReflection through the dual verifier (stand-in header relay)");
        a.watch = address(bls);
        (bool ok,) = _sendRun(a, CAP);
        assertTrue(ok, "attestReflection");
        Run memory m = _call("gate-mint", "b1", address(gate), abi.encodeCall(BridgeGate.bridgeMint, (mPv, mWith, _memos())), "BridgeGate.bridgeMint of two burns through the dual verifier, after gate-attest (stand-in pool)");
        m.prior = "gate-attest";
        m.watch = address(bls);
        (ok,) = _sendRun(m, CAP);
        assertTrue(ok, "bridgeMint");
        vm.revertToState(snap);
        _emit(a);
        _emit(m);

        r = _call("bridge-tripdead-works", "b1", address(bdual), abi.encodeCall(BridgeDualVerifier.tripDead, ()), "BridgeDualVerifier.tripDead with the working BridgeSP1Verifier and the relay smoke statement as canary");
        r.kind = "tripdead";
        r.expect = "StillWorks";
        r.flagAt = address(bdual);
        r.flagSlot = 0;
        r.watch = address(bls);
        _run(r, BridgeDualVerifier.StillWorks.selector);
        bytes memory ret;
        (ok, ret) = _sendRun(r, 4_300_000);
        assertTrue(!ok && (bytes4(ret) == BridgeDualVerifier.StillWorks.selector || bytes4(ret) == BridgeDualVerifier.LowGas.selector), "tripDead with 4.3M");
        assertFalse(bdual.blsOff());

        r = _call("bridge-canary-direct", "b1", address(bls), bdual.canary(), "the canary's call sent straight to BridgeSP1Verifier");
        r.watch = address(bls);
        _run(r, bytes4(0));

        // the two deployments, as DeployBridgeGateGen2 builds their init code
        bytes memory init = bytes.concat(
            vm.getCode("BridgeDualVerifier.sol:BridgeDualVerifier"),
            abi.encode(
                IGateProofVerifier(address(bls)), address(bls).codehash, relayKey, relayZiren, mintKey, mintZiren,
                IZirenProofVerifier(batchStream), batchStream.codehash, rPv, rProof
            )
        );
        _creations("create-bridgedual", "b1", "bridge-verifier-gen2", init, "BridgeDualVerifier's deployment: pinned BLS verifier, the real batch stream, the two guests' keys, the relay smoke canary");
        (, bytes32 priorDigest) = abi.decode(rPv, (bytes32, bytes32));
        init = bytes.concat(
            vm.getCode("BridgeGate.sol:BridgeGate"),
            abi.encode(address(mintPool), address(bdual), relayKey, mintKey, address(relay), uint256(12), ANCHOR, priorDigest, address(gate.ANCESTRY()))
        );
        _creations("create-gate", "b1", "bridge-gate-gen2", init, "BridgeGate's deployment over the dual verifier (stand-in pool and header relay: the constructor reads one height from the relay)");
    }

    function _bridgeSwitch() internal {
        uint256 snap = vm.snapshotState();
        vm.etch(address(bls), hex"fe");
        _dump("b1-burn");
        Run memory r = _call("bridge-tripdead-stopped-burn", "b1-burn", address(bdual), abi.encodeCall(BridgeDualVerifier.tripDead, ()), "BridgeDualVerifier.tripDead, BLS leg replaced by code that burns all the gas it is given (0xfe)");
        r.kind = "tripdead";
        r.flagAt = address(bdual);
        r.flagSlot = 0;
        r.watch = address(bls);
        _run(r, bytes4(0));
        vm.revertToState(snap);

        vm.etch(address(bls), hex"5f5ffd");
        _dump("b1-revert");
        r.name = "bridge-tripdead-stopped-revert";
        r.state = "b1-revert";
        r.note = "BridgeDualVerifier.tripDead, BLS leg replaced by code that reverts at once (0x5f5ffd)";
        _run(r, bytes4(0));

        (bool ok,) = address(bdual).call{gas: 5_000_000}(abi.encodeCall(BridgeDualVerifier.tripDead, ()));
        assertTrue(ok && bdual.blsOff(), "the switch was not thrown");
        assertEq(vm.load(address(bdual), bytes32(0)), bytes32(uint256(1)), "blsOff is not slot 0");
        _dump("b2-off");
        _run(_call("bridge-verify-relay-off", "b2-off", address(bdual), abi.encodeCall(BridgeDualVerifier.verifyProof, (relayKey, rPv, BridgeBatch.branch(leaves, 0))), "BridgeDualVerifier.verifyProof after the switch: the hash leg alone, the branch and no BLS proof"), bytes4(0));
        _run(_call("gate-attest-off", "b2-off", address(gate), abi.encodeCall(BridgeGate.attestReflection, (rPv, BridgeBatch.branch(leaves, 0))), "BridgeGate.attestReflection after the switch, the branch and no BLS proof"), bytes4(0));
    }

    function _bridgeMeta() internal {
        string memory o = "meta-bridge";
        vm.serializeAddress(o, "sender", SENDER);
        vm.serializeAddress(o, "bridgeDualVerifier", address(bdual));
        vm.serializeAddress(o, "blsVerifier", address(bls));
        vm.serializeAddress(o, "batchStream", batchStream);
        vm.serializeAddress(o, "gate", address(gate));
        vm.serializeBytes32(o, "blsCodehash", address(bls).codehash);
        vm.serializeString(o, "canaryGas", vm.toString(bdual.CANARY_GAS()));
        vm.serializeString(o, "canaryFloor", vm.toString(bdual.CANARY_FLOOR()));
        vm.serializeBytes(o, "StillWorks", abi.encodePacked(BridgeDualVerifier.StillWorks.selector));
        vm.serializeBytes(o, "LowGas", abi.encodePacked(BridgeDualVerifier.LowGas.selector));
        vm.serializeBytes(o, "TooDeep", abi.encodePacked(BridgeDualVerifier.TooDeep.selector));
        vm.writeFile(string.concat(base, "-meta.json"), vm.serializeString(o, "part", "bridge"));
    }

    // ───────────────────────── the zk shrink stack's own deployments ─────────────────────────

    /// The calls `landGuest` makes of the CREATE2 factory, recorded as they are sent (salt || init code), one per contract of the
    /// stack, each to run after the ones before it.
    function test_exportZkStack() public {
        _begin("zk");
        string memory ref = script.zkFixture();
        uint256[8] memory d = _digest(vm.readFile(string.concat(ref, "/fixture.json")), ".zkm_vk_digest");
        BridgeGen2Land h = new BridgeGen2Land();
        _dump("z0");
        vm.startStateDiffRecording();
        address landed = h.landGuest(ref, script.zkSalt(), d, "ZkShrinkStream.sol", "ZkShrinkStream").stream;
        VmSafe.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        assertEq(landed.codehash, script.zkStreamCodehash(), "the stream is not the pinned one");
        uint256 n;
        string memory before = "";
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].kind != VmSafe.AccountAccessKind.Call || acc[i].account != FACTORY || acc[i].accessor != address(h)) continue;
            ZkStack.Pin memory pin = h.pinAt(n);
            Run memory r;
            r.name = string.concat("zk-", n < 10 ? "0" : "", vm.toString(n));
            r.state = "z0";
            r.prior = before;
            r.chainId = block.chainid;
            r.to = FACTORY;
            r.data = acc[i].data;
            r.kind = "create";
            r.expect = "ok";
            r.note = string.concat(pin.name, ": CREATE2 factory call, init code ", vm.toString(acc[i].data.length - 32), " bytes, runtime ", vm.toString(pin.at.code.length), " bytes");
            _emit(r);
            before = r.name;
            ++n;
        }
        assertEq(n, h.pinCount(), "one factory call per contract of the stack");
    }

    // ───────────────────────── the two streams' own transactions, and a real publish ─────────────────────────

    string seqFirst; // the first scenario of the sequence being exported: its dumped state is the sequence's
    string seqLast;

    /// Dumps the state under the scenario's own name, writes the transaction and sends it here for good: the next one starts from
    /// what it left. The same transaction is written a second time as `seq-<name>`, to be sent after the ones before it (`prior`)
    /// from the first one's state: there the runner's own client makes every state between them.
    function _stepRun(string memory name, address to, bytes memory data, string memory note) internal returns (bytes memory ret) {
        Run memory r = _call(name, name, to, data, note);
        _dump(name);
        _emit(r);
        if (bytes(seqFirst).length == 0) seqFirst = name;
        Run memory q = _call(string.concat("seq-", name), seqFirst, to, data, string.concat("after the ones before it in one block: ", note));
        q.prior = seqLast;
        _emit(q);
        seqLast = q.name;
        bool ok;
        (ok, ret) = _sendRun(r, CAP);
        assertTrue(ok, string.concat(name, ": the transaction failed here"));
    }

    /// begin + every step of the calls file at `file` into stream `s`, each exported from the state the one before it left.
    function _streamSteps(address s, string memory file, string memory what) internal {
        (bytes memory beginData, bytes[] memory chunks) = _calls(file, IZkStream(s).STEPS());
        bytes memory state = abi.decode(_stepRun("stream-begin", s, beginData, string.concat(what, ": begin")), (bytes));
        for (uint256 k; k < chunks.length; ++k) {
            bytes memory out = _stepRun(
                string.concat("stream-step", vm.toString(k)), s, abi.encodeCall(IZkStream.step, (k, state, chunks[k])),
                string.concat(what, ": step ", vm.toString(k), " (chunk of ", vm.toString(chunks[k].length), " bytes)")
            );
            state = abi.decode(out, (bytes));
        }
    }

    function _streamMeta(address s, string memory part) internal {
        string memory o = string.concat("meta-", part);
        vm.serializeAddress(o, "sender", SENDER);
        vm.serializeAddress(o, "stream", s);
        vm.serializeBytes32(o, "streamCodehash", s.codehash);
        vm.writeFile(string.concat(base, "-meta.json"), vm.serializeString(o, "part", part));
    }

    /// The bridge's batch stream, landed as DeployBridgeGateGen2 pins it, and the ten transactions of the real smoke batch's proof.
    function test_exportStreamBatch() public {
        _begin("sbatch");
        _loadSmoke();
        string memory ref = script.zkFixture();
        string memory g = vm.readFile(string.concat(GUESTS, "/guests.json"));
        BridgeGen2Land h = new BridgeGen2Land();
        DeployBridgeGateGen2 gen2 = new DeployBridgeGateGen2();
        batchStream = h.landBatch(ref, script.zkSalt(), g).stream;
        assertEq(batchStream, gen2.batchStreamPin(), "batch stream address");
        assertEq(batchStream.codehash, gen2.batchStreamCodehashPin(), "batch stream code");
        leaves = BridgeBatch.two(BridgeBatch.leaf(h.zirenKey(g, ".relay"), rPv), BridgeBatch.leaf(h.zirenKey(g, ".mint"), mPv));
        assertFalse(IZkStream(batchStream).verified(BridgeBatch.settled(leaves)), "settled before the stream ran");
        _streamSteps(batchStream, string.concat(GUESTS, "/batch/calls"), "bridge batch stream (pinned address and code), the real proof of the smoke batch of two");
        assertTrue(IZkStream(batchStream).verified(BridgeBatch.settled(leaves)), "the batch stream has not settled the two smoke statements");
        _streamMeta(batchStream, "sbatch");
    }

    /// The pool's own stream (the pinned code), the ten transactions of the real proof of packets-n3, and the publish of its batch.
    function test_exportStreamPool() public {
        _begin("spool");
        string memory ref = script.zkFixture();
        uint256[8] memory d = _digest(vm.readFile(string.concat(ref, "/fixture.json")), ".zkm_vk_digest");
        stream = new BridgeGen2Land().landGuest(ref, script.zkSalt(), d, "ZkShrinkStream.sol", "ZkShrinkStream").stream;
        assertEq(stream.codehash, script.zkStreamCodehash(), "the stream is not the pinned one (DeployPoolV2.ZK_STREAM_CODEHASH)");
        tv = new TransactVerifier();
        garnish = _make(script.garnishInit());
        cProof = Canary.mainnetProof();
        cPub = Canary.mainnetPub();
        dual = new DualMode(IPoolV2Verifier(address(tv)), garnish, IZirenProofVerifier(stream), stream.codehash, cProof, cPub);
        // the proof's batch id names a chain, a verifier address and a pool address (batch.json): DualMode stands there
        string memory j = vm.readFile(string.concat(ref, "/batch.json"));
        bytes32[] memory lv = vm.parseJsonBytes32Array(j, ".leaves");
        address at = vm.parseJsonAddress(j, ".hardened72");
        address p = vm.parseJsonAddress(j, ".pool");
        assertEq(block.chainid, vm.parseJsonUint(j, ".chainId"), "the batch's chain id");
        vm.cloneAccount(address(dual), at);
        if (p.code.length == 0) vm.etch(p, hex"00");
        _streamSteps(stream, string.concat(ref, "/stream/calls"), "pool stream (pinned code), the real proof of the batch of three (packets-n3)");
        _stepRun(
            "stream-publish", at, abi.encodeCall(DualMode.publish, (p, lv, "")),
            "DualMode.publish of the real batch of three after its stream settled it (DualMode placed at the address the proof binds)"
        );
        bytes32 root = keccak256(abi.encodePacked(bytes1(0x01), keccak256(abi.encodePacked(bytes1(0x01), lv[0], lv[1])), keccak256(abi.encodePacked(bytes1(0x01), lv[2], lv[2]))));
        assertEq(lv.length, 3, "a batch of three");
        assertTrue(DualMode(at).accepted(DualMode(at).idFor(p, 3, root)), "the batch was not accepted");
        _streamMeta(stream, "spool");
    }

    // ───────────────────────── the Bitcoin header relay ─────────────────────────

    /// The timestamp of header `i` of `all` (bytes 68..71, little-endian).
    function _hdrTime(bytes memory all, uint256 i) internal pure returns (uint256) {
        uint256 at = i * 80 + 68;
        return uint8(all[at]) | uint256(uint8(all[at + 1])) << 8 | uint256(uint8(all[at + 2])) << 16 | uint256(uint8(all[at + 3])) << 24;
    }

    /// Writes `r` after running it here in a snapshot with room above the cap: it must succeed here (what a fork lets it do is the
    /// runner's to find).
    function _runBig(Run memory r) internal {
        uint256 snap = vm.snapshotState();
        (bool ok,) = _sendRun(r, 600_000_000);
        assertTrue(ok, string.concat(r.name, ": the transaction failed here"));
        vm.revertToState(snap);
        _emit(r);
    }

    /// 1 to 24, and the counts around each edge the first run found: 73 (a block of 60,000,000 under Amsterdam), 84 (the cap
    /// under Osaka), 130 (the cap on execution gas under Amsterdam), and 144.
    function _relayCounts() internal view returns (uint256[] memory c) {
        uint8[27] memory more = [30, 36, 48, 60, 72, 73, 74, 75, 83, 84, 85, 86, 96, 120, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 140, 144];
        uint256[] memory d = new uint256[](24 + more.length);
        for (uint256 i; i < 24; ++i) d[i] = i + 1;
        for (uint256 i; i < more.length; ++i) d[24 + i] = more[i];
        c = vm.envOr("FORK_GAS_RELAY_COUNTS", ",", d);
    }

    BitcoinHeaderRelay hrelay;

    /// The relay over the first 21 real headers of the epoch, made a minute after its checkpoint's time.
    function _landRelay(bytes memory hdrs) internal returns (uint256 first) {
        DeployHeaderRelay rs = new DeployHeaderRelay();
        first = RelayPinned.HEIGHT - RelayPinned.HEIGHT % 2016;
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hs, uint32[] memory ts) = rs.checkpointFrom(_cut(hdrs, 0, 21 * 80), first + 20, 1 << 96);
        vm.warp(_hdrTime(hdrs, 20) + 60);
        hrelay = new BitcoinHeaderRelay(rs.MAINNET_MAX_TARGET(), c, hs, ts);
        assertEq(address(hrelay).codehash, RelayPinned.CODE_HASH, "the relay's runtime is not the pinned one");
    }

    /// `advanceTip` with `n` headers from header `from` on, from state `state`, a minute after the latest of them.
    function _relayRun(bytes memory hdrs, string memory name, string memory state, uint256 from, uint256 n, string memory note) internal {
        uint256 latest;
        for (uint256 k = from; k < from + n; ++k) {
            uint256 t = _hdrTime(hdrs, k);
            if (t > latest) latest = t;
        }
        vm.warp(latest + 60);
        _runBig(_call(name, state, address(hrelay), abi.encodeCall(BitcoinHeaderRelayBase.advanceTip, (_cut(hdrs, from * 80, n * 80))), note));
    }

    /// `BitcoinHeaderRelay` seeded from real headers (the first 21 of its epoch), then `advanceTip` with the real headers that
    /// follow: the first call after deployment (one header), and from the state after it each count of headers, one call each.
    /// Each call's block time is a minute after the latest header it carries.
    function test_exportRelay() public {
        _begin("relay");
        // the fixture's real headers, from the first block of their epoch
        bytes memory hdrs = vm.parseBytes(vm.readFile("test/fixtures/relay-epoch-headers-981000.hex"));
        uint256 first = _landRelay(hdrs);
        vm.roll(block.number + 5);
        _dump("r0");
        _relayRun(hdrs, "relay-first-001", "r0", 21, 1, "advanceTip, 1 real header, the first call after the relay's deployment");
        hrelay.advanceTip(_cut(hdrs, 21 * 80, 80));
        assertEq(hrelay.tipHeight(), first + 21);
        vm.roll(block.number + 5);
        _dump("r1");
        uint256[] memory counts = _relayCounts();
        for (uint256 i; i < counts.length; ++i) {
            string memory num = vm.toString(counts[i]);
            _relayRun(
                hdrs, string.concat("relay-", counts[i] < 10 ? "00" : counts[i] < 100 ? "0" : "", num), "r1", 22, counts[i],
                string.concat("advanceTip, ", num, " real header(s) in one call, on a relay advanced once before")
            );
        }
        string memory o = "meta-relay";
        vm.serializeAddress(o, "sender", SENDER);
        vm.serializeAddress(o, "relay", address(hrelay));
        vm.serializeBytes32(o, "relayCodehash", address(hrelay).codehash);
        vm.serializeString(o, "firstHeaderHeight", vm.toString(first + 21));
        vm.writeFile(string.concat(base, "-meta.json"), vm.serializeString(o, "part", "relay"));
    }
}
