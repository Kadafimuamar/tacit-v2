// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier} from "./PoolV2Mocks.sol";
import {TaxisV2Adapter, ITaxisVaultV2} from "../src/TaxisV2Adapter.sol";
import {TestGate} from "./TaxisV2Adapter.t.sol";
import {TaxisGate} from "taxis-vault/TaxisGate.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {IERC1155} from "oz/token/ERC1155/IERC1155.sol";
import {IERC20} from "oz/token/ERC20/IERC20.sol";

/// A gate that names its kind, with a test-only mint route and, for kind 2, the redeem `TaxisWeGate` has: the same
/// checks as `TaxisGate.redeem`, a hash key in place of a signature. The real gate is exercised against the real adapter in
/// TaxisWeLifecycle.t.sol; what is tested here is which redeem the adapter calls, and what it does with each.
contract KindGate is TaxisGate {
    uint32 public KIND;

    constructor(bytes32 genesis, uint32 kind_) TaxisGate(genesis) {
        KIND = kind_;
    }

    function testIssue(address to, TaxisLock.Record calldata r) external returns (uint256) {
        return lock.issue(to, r);
    }

    function redeemCommit(uint256 id, uint64 expiry, bytes32 key) public virtual {
        address owner = lock.ownerOf(id);
        if (owner != msg.sender || owner == address(vault)) revert NotOwner();
        TaxisLock.Record memory r = lock.record(id);
        if (block.timestamp < r.matureAt || block.timestamp > expiry || key == 0 || redeemKeyOf[r.seed] != 0) {
            revert InvalidOpening();
        }
        uint64 epoch = lock.epoch(id);
        lock.consume(id);
        redeemKeyOf[r.seed] = key;
        emit Released(r.seed, id, owner, key, epoch);
    }
}

/// A kind 2 gate whose redeem burns the receipt and records no key: what the adapter must not take for a redemption.
contract SilentGate is KindGate {
    constructor(bytes32 genesis) KindGate(genesis, 2) {}

    function redeemCommit(uint256 id, uint64, bytes32) public override {
        lock.consume(id);
    }
}

/// TaxisV2Adapter's two redeems: a kind 1 gate (or one with no `KIND()`) is redeemed with `redeem` and a BIP-340
/// signature, a kind 2 gate with `redeemCommit` and a hash key; any other kind is no gate the adapter deploys for.
contract TaxisV2AdapterKindTest is Test {
    uint256 constant CLASS_ID = 1;
    uint256 constant ASSET = 7;
    uint64 constant SATS = 10_000_000;
    uint256 constant INNER = 0x1234;
    uint64 constant EXPIRY = type(uint64).max;
    /// a kind 2 key: any 32 bytes but zero, which here is no hash of anything the test holds
    bytes32 constant KEY = 0x00000000000000000000000000000000000000000000000000000000000000c7;

    /// `_stack`'s name for a gate that redeems without recording the key
    uint32 constant SILENT = 99;

    FlagVerifier verifier;
    address alice = makeAddr("alice");

    function setUp() public {
        verifier = new FlagVerifier();
    }

    struct Stack {
        TaxisGate gate;
        TaxisLock lock;
        TaxisVault vault;
        ShieldedPoolV2 pool;
        TaxisV2Adapter adapter;
        address token;
    }

    function _record(bytes32 seed, uint64 sats) internal pure returns (TaxisLock.Record memory) {
        return TaxisLock.Record({
            txid: seed,
            vout: 0,
            sats: sats,
            matureAt: 0,
            seed: seed,
            outputKey: keccak256(abi.encode("ok", seed)),
            commitment: keccak256(abi.encode("c", seed)),
            classId: CLASS_ID
        });
    }

    /// issues a lock to `to` through a gate with a test mint route, deposits it and wraps its units
    function _fundAndWrap(Stack memory s, address to, bytes32 seed, uint64 sats) internal returns (uint256 id) {
        id = _issue(s.gate, to, _record(seed, sats));
        vm.prank(to);
        s.lock.approve(address(s.vault), id);
        vm.prank(to);
        s.vault.deposit(id);
        address tok = s.vault.wrapper(CLASS_ID);
        vm.prank(to);
        IERC1155(address(s.vault)).safeTransferFrom(to, tok, CLASS_ID, sats, "");
    }

    function _issue(TaxisGate g, address to, TaxisLock.Record memory r) internal returns (uint256) {
        (bool ok, bytes memory ret) = address(g).call(abi.encodeWithSignature(
            "testIssue(address,(bytes32,uint32,uint64,uint64,bytes32,bytes32,bytes32,uint256))", to, r
        ));
        require(ok, "issue");
        return abi.decode(ret, (uint256));
    }

    function _pool(address token) internal returns (ShieldedPoolV2) {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ASSET, token, 1);
        return new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(HasherStack.make())), cfg);
    }

    /// a gate of `kind` (0: one with no `KIND()`), its vault, and a pool and adapter for the class
    function _stack(uint32 kind) internal returns (Stack memory s) {
        if (kind == 0) s.gate = new TestGate(bytes32(uint256(0xbeef)));
        else if (kind == SILENT) s.gate = new SilentGate(bytes32(uint256(0xbeef)));
        else s.gate = new KindGate(bytes32(uint256(0xbeef)), kind);
        s.lock = s.gate.lock();
        s.vault = s.gate.vault();
        // the class token exists once a lock of the class is deposited: a throwaway one
        _fundAndWrap(s, makeAddr("bootstrap"), keccak256("bootstrap"), 1);
        s.token = s.vault.wrapper(CLASS_ID);
        s.pool = _pool(s.token);
        s.adapter = new TaxisV2Adapter(s.pool, ITaxisVaultV2(address(s.vault)), ASSET);
    }

    function _exit(Stack memory s, uint256 id, bytes32 k, bytes32 rx, bytes32 sig)
        internal
        view
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = s.pool.root();
        t.asset = ASSET;
        t.nf = [uint256(1), uint256(0)];
        t.recipient = address(s.adapter);
        t.caller = address(s.adapter);
        t.exit = SATS;
        t.exitData = abi.encode(id, k, EXPIRY, rx, sig);
    }

    function _shield(Stack memory s) internal {
        vm.prank(alice);
        IERC20(s.token).approve(address(s.adapter), SATS);
        vm.prank(alice);
        s.adapter.shieldIn(SATS, INNER, "");
    }

    // ─────────── which redeem the adapter has ───────────

    function test_aGateWithNoKindIsRedeemedLikeKind1() public {
        Stack memory s = _stack(0);
        assertFalse(s.adapter.commits());
    }

    function test_aKind1GateIsRedeemedWithTheSignature() public {
        Stack memory s = _stack(1);
        assertFalse(s.adapter.commits());
        uint256 id = _fundAndWrap(s, alice, keccak256("k1 lock"), SATS);
        _shield(s);
        // `redeem` is what is called: it checks a BIP-340 signature, and a hash key with none is no opening
        // (the transaction is built first: a call between the expectation and its target would take the expectation)
        ShieldedPoolV2.Transaction memory t = _exit(s, id, KEY, bytes32(0), bytes32(0));
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        s.adapter.redeemToBitcoin(t);
        assertTrue(s.vault.escrowed(id), "the NFT never left the vault");
        assertEq(s.gate.redeemKeyOf(keccak256("k1 lock")), bytes32(0));
    }

    /// The adapter does not take the gate's word: a gate call that returns without the lock's key being the one named
    /// reverts the whole exit, so the note is not spent and no unit is destroyed.
    function test_aGateThatRecordsNoKeyRevertsTheExit() public {
        Stack memory s = _stack(SILENT);
        assertTrue(s.adapter.commits());
        uint256 id = _fundAndWrap(s, alice, keccak256("silent"), SATS);
        _shield(s);
        ShieldedPoolV2.Transaction memory t = _exit(s, id, KEY, bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.NotRedeemed.selector);
        s.adapter.redeemToBitcoin(t);
        assertEq(s.pool.held(ASSET), SATS, "the note is still in the pool");
        assertTrue(s.vault.escrowed(id), "the receipt is still in the vault");
        assertEq(s.gate.redeemKeyOf(keccak256("silent")), bytes32(0));
    }

    function test_aKind2GateIsRedeemedWithTheCommit() public {
        Stack memory s = _stack(2);
        assertTrue(s.adapter.commits());
        uint256 id = _fundAndWrap(s, alice, keccak256("k2 lock"), SATS);
        _shield(s);
        assertEq(s.pool.held(ASSET), SATS);
        s.adapter.redeemToBitcoin(_exit(s, id, KEY, bytes32(0), bytes32(0)));
        assertEq(s.gate.redeemKeyOf(keccak256("k2 lock")), KEY, "the key the exit named is recorded");
        vm.expectRevert();
        s.lock.ownerOf(id); // burned
        assertEq(s.pool.held(ASSET), 0, "the note's worth left the pool");
        assertEq(IERC20(s.token).balanceOf(address(s.adapter)), 0, "the adapter keeps nothing");
        assertEq(IERC1155(address(s.vault)).balanceOf(address(s.adapter), CLASS_ID), 0, "no vault units either");
    }

    /// a signature is no part of a kind 2 exit: the two words are in the data and are not read
    function test_aKind2GateReadsNoSignature() public {
        Stack memory s = _stack(2);
        uint256 id = _fundAndWrap(s, alice, keccak256("k2 sig"), SATS);
        _shield(s);
        s.adapter.redeemToBitcoin(_exit(s, id, KEY, bytes32(uint256(1)), bytes32(uint256(2))));
        assertEq(s.gate.redeemKeyOf(keccak256("k2 sig")), KEY);
    }

    /// a refused commit reverts the whole exit: the note is not spent, the NFT is still escrowed
    function test_aKind2ExitWithNoKeyChangesNothing() public {
        Stack memory s = _stack(2);
        uint256 id = _fundAndWrap(s, alice, keccak256("k2 zero"), SATS);
        _shield(s);
        ShieldedPoolV2.Transaction memory t = _exit(s, id, bytes32(0), bytes32(0), bytes32(0));
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        s.adapter.redeemToBitcoin(t);
        assertFalse(s.pool.spent(t.nf[0]), "no nullifier burned");
        assertEq(s.pool.held(ASSET), SATS, "the pool's books are unchanged");
        assertTrue(s.vault.escrowed(id), "the NFT never left the vault");
        assertEq(s.gate.redeemKeyOf(keccak256("k2 zero")), bytes32(0));
    }

    /// the expiry an exit names is the one the gate checks: a commit past it is no opening and moves nothing, and one on
    /// its last second is taken
    function test_aKind2ExitPastItsExpiryChangesNothing() public {
        vm.warp(1_000_000);
        Stack memory s = _stack(2);
        uint256 id = _fundAndWrap(s, alice, keccak256("k2 expiry"), SATS);
        _shield(s);
        ShieldedPoolV2.Transaction memory t = _exit(s, id, KEY, bytes32(0), bytes32(0));
        t.exitData = abi.encode(id, KEY, uint64(block.timestamp - 1), bytes32(0), bytes32(0));
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        s.adapter.redeemToBitcoin(t);
        assertFalse(s.pool.spent(t.nf[0]), "no nullifier burned");
        assertTrue(s.vault.escrowed(id), "the NFT never left the vault");
        assertEq(s.gate.redeemKeyOf(keccak256("k2 expiry")), bytes32(0));

        t.exitData = abi.encode(id, KEY, uint64(block.timestamp), bytes32(0), bytes32(0));
        s.adapter.redeemToBitcoin(t);
        assertEq(s.gate.redeemKeyOf(keccak256("k2 expiry")), KEY, "taken on the last second");
    }

    /// the rules the adapter had before are the same for a kind 2 gate
    function test_aKind2ExitStillChecksTheLockAndTheAmount() public {
        Stack memory s = _stack(2);
        uint256 id = _fundAndWrap(s, alice, keccak256("k2 amount"), SATS);
        _shield(s);
        ShieldedPoolV2.Transaction memory t = _exit(s, id, KEY, bytes32(0), bytes32(0));
        t.exit = SATS - 1;
        vm.expectRevert(TaxisV2Adapter.WrongExit.selector);
        s.adapter.redeemToBitcoin(t);
        t = _exit(s, id, KEY, bytes32(0), bytes32(0));
        t.recipient = alice;
        vm.expectRevert(TaxisV2Adapter.NotForThisAdapter.selector);
        s.adapter.redeemToBitcoin(t);
    }

    function test_aGateOfAnotherKindIsRefused() public {
        uint32[3] memory other = [uint32(0), 3, type(uint32).max];
        for (uint256 i; i < other.length; ++i) {
            KindGate g = new KindGate(bytes32(uint256(0xbeef)), other[i]);
            Stack memory s;
            s.gate = g;
            s.lock = g.lock();
            s.vault = g.vault();
            _fundAndWrap(s, makeAddr("bootstrap"), keccak256("bootstrap"), 1);
            ShieldedPoolV2 p = _pool(s.vault.wrapper(CLASS_ID));
            vm.expectRevert(TaxisV2Adapter.BadConfig.selector);
            new TaxisV2Adapter(p, ITaxisVaultV2(address(s.vault)), ASSET);
        }
    }
}
