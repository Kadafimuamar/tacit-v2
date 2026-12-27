// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier} from "./PoolV2Mocks.sol";
import {TaxisV2Adapter, ITaxisVaultV2} from "../src/TaxisV2Adapter.sol";
import {BalanceReadFailed} from "../src/TokenBalance.sol";
import {TaxisGate} from "taxis-vault/TaxisGate.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {TaxisToken} from "taxis-vault/TaxisToken.sol";
import {IERC1155} from "oz/token/ERC1155/IERC1155.sol";
import {IERC20} from "oz/token/ERC20/IERC20.sol";

/// A TaxisGate with a test-only mint route. A gate's own mint route (a Bitcoin payment shown against the
/// relay) is not exercised here: TaxisV2Adapter's job starts after a lock NFT exists, so its tests only
/// need a way to make one exist.
contract TestGate is TaxisGate {
    constructor(bytes32 genesis) TaxisGate(genesis) {}

    function testIssue(address to, TaxisLock.Record calldata r) external returns (uint256) {
        return lock.issue(to, r);
    }
}

contract TaxisV2AdapterTest is Test {
    uint256 constant CLASS_ID = 1;
    uint256 constant ASSET = 7;
    uint256 constant UNIT = 1; // TaxisToken: one base unit is one satoshi, same as the vault's ERC-1155 units
    uint64 constant SATS = 10_000_000; // 0.1 BTC
    uint256 constant INNER = 0x1234;
    uint64 constant EXPIRY = type(uint64).max;

    // Fixed BIP-340 key for the one real-signature test. Its secret key is sha256("tacit-taxis poolv2 test key 1") mod n,
    // a public label with nothing secret behind it, and `python3 tools/pool-v2/bip340-sign.py key` prints K. The signature in
    // test_redeemBurnsTheRealLockWithAValidSignature is over ownerMessage's actual output for this exact setUp() and test
    // sequence -- the deployment order below is load-bearing: changing it changes the adapter's address (the lock's owner at
    // the redeem) and invalidates the signature. To make it again: `forge test --match-test test_captureOwnerMessage -vv`,
    // then `python3 tools/pool-v2/bip340-sign.py sign <the logged hash>`, and put the printed rx and s into that test.
    bytes32 constant K = 0x39b10564bfd8718736cce380d0984f6252e63ee78383ae7a207e07df8d45377f;

    Poseidon2Hasher hasher;
    FlagVerifier verifier;
    TestGate gate;
    TaxisLock lock;
    TaxisVault vault;
    ShieldedPoolV2 pool;
    TaxisV2Adapter adapter;
    address token;
    address alice = makeAddr("alice");
    address keeper = makeAddr("keeper");

    function _cfg(address t) internal pure returns (ShieldedPoolV2.AssetConfig[] memory cfg) {
        cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ASSET, t, UNIT);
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

    /// Issues a lock to `to`, deposits it into the vault and wraps the resulting units into the
    /// class token -- the public, non-private steps that happen before this adapter is ever
    /// involved.
    function _fundAndWrap(address to, bytes32 seed, uint64 sats) internal returns (uint256 nftId) {
        nftId = gate.testIssue(to, _record(seed, sats));
        vm.prank(to);
        lock.approve(address(vault), nftId);
        vm.prank(to);
        vault.deposit(nftId);
        address tok = vault.wrapper(CLASS_ID);
        vm.prank(to);
        IERC1155(address(vault)).safeTransferFrom(to, tok, CLASS_ID, sats, "");
    }

    function setUp() public {
        hasher = HasherStack.make();
        verifier = new FlagVerifier();
        gate = new TestGate(bytes32(uint256(0xbeef)));
        lock = gate.lock();
        vault = gate.vault();

        // Bootstraps the class token (createWrapper is permissionless but needs lockedSats[id] !=
        // 0, which only a real deposit sets): a throwaway lock, held and left wrapped by nobody
        // this test cares about.
        _fundAndWrap(makeAddr("bootstrap"), keccak256("bootstrap"), 1);
        token = vault.wrapper(CLASS_ID);

        pool = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), _cfg(token));
        adapter = new TaxisV2Adapter(pool, ITaxisVaultV2(address(vault)), ASSET);
    }

    // ─────────── constructor ───────────

    function test_constructorBindsTheRealClassAndGate() public view {
        assertEq(adapter.token(), token);
        assertEq(adapter.classId(), CLASS_ID);
        assertEq(address(adapter.lock()), address(lock));
        assertEq(address(adapter.gate()), address(gate));
    }

    function test_constructorRejectsATokenThatIsNotTheVaultsRealClone() public {
        // A token that answers classId() but was never cloned by this vault for that class.
        TaxisToken impostor = new TaxisToken();
        ShieldedPoolV2 p2 = new ShieldedPoolV2(
            IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), _cfg(address(impostor))
        );
        vm.expectRevert(TaxisV2Adapter.BadConfig.selector);
        new TaxisV2Adapter(p2, ITaxisVaultV2(address(vault)), ASSET);
    }

    /// A pool whose unit for the class is not 1 is refused: the unwrap would burn fewer token units than the exit paid.
    function test_constructorRequiresAUnitOfOne() public {
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ASSET, token, 2);
        ShieldedPoolV2 p2 = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(hasher)), cfg);
        vm.expectRevert(TaxisV2Adapter.BadConfig.selector);
        new TaxisV2Adapter(p2, ITaxisVaultV2(address(vault)), ASSET);
    }

    // ─────────── shieldIn ───────────

    function test_shieldInMovesTheRealTokenAndShields() public {
        uint256 id = _fundAndWrap(alice, keccak256("lock1"), SATS);
        vm.prank(alice);
        IERC20(token).approve(address(adapter), SATS);

        vm.prank(alice);
        uint256 leaf = adapter.shieldIn(SATS, INNER, "");

        assertEq(leaf, 0);
        assertEq(IERC20(token).balanceOf(alice), 0);
        assertEq(IERC20(token).balanceOf(address(adapter)), 0);
        assertEq(pool.held(ASSET), SATS);
        assertTrue(vault.escrowed(id)); // the underlying lock is still escrowed: shielding only moved the wrapper token
    }

    function test_shieldInRevertsAndPullsNothingIfTheShieldFails() public {
        _fundAndWrap(alice, keccak256("lock2"), SATS);
        vm.prank(alice);
        IERC20(token).approve(address(adapter), SATS);
        verifier.set(false); // irrelevant to shield's proof-free path, but flips _spend elsewhere; shield itself never checks it
        // shield has no proof to fail on; exercise the real failure instead: zero sats.
        vm.prank(alice);
        vm.expectRevert(TaxisV2Adapter.ZeroAmount.selector);
        adapter.shieldIn(0, INNER, "");
        assertEq(IERC20(token).balanceOf(alice), SATS);
    }

    /// The dapp (dapp/pool-v2/abi.js) calls the adapter by this selector: the signature it writes, `redeemToBitcoin(TX)` with the
    /// pool's Transaction tuple, is the one this contract has. (The gen-0 adapter's `redeem(TX)` is another function.)
    function test_theDappsRedeemToBitcoinSelectorIsTheAdapters() public pure {
        string memory tx_ = "(bytes,uint256,uint256,uint256[2],uint256[2],address,uint64,address,uint64,address,bytes,bytes,bytes)";
        assertEq(bytes4(keccak256(bytes(string.concat("redeemToBitcoin(", tx_, ")")))), TaxisV2Adapter.redeemToBitcoin.selector);
        assertTrue(bytes4(keccak256(bytes(string.concat("redeem(", tx_, ")")))) != TaxisV2Adapter.redeemToBitcoin.selector);
    }

    // ─────────── redeemToBitcoin: failure paths against the REAL vault/lock/token/gate ───────────

    function _shieldedExitTx(uint256 nftId, uint64 sats, bytes32 k, bytes32 rx, bytes32 s)
        internal
        view
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = pool.root();
        t.asset = ASSET;
        t.nf = [uint256(1), uint256(0)];
        t.recipient = address(adapter);
        t.caller = address(adapter);
        t.exit = sats;
        t.exitData = abi.encode(nftId, k, EXPIRY, rx, s);
    }

    function test_redeemRevertsOnWrongClass() public {
        // A second class, with its own real lock/token, confirms the check is the vault's
        // classId, not just "nonzero".
        bytes32 badOutputKey = keccak256("other-class-output-key");
        TaxisLock.Record memory r = _record(keccak256("other"), SATS);
        r.classId = CLASS_ID + 1;
        uint256 otherId = gate.testIssue(alice, r);
        vm.prank(alice);
        lock.approve(address(vault), otherId);
        vm.prank(alice);
        vault.deposit(otherId);

        ShieldedPoolV2.Transaction memory t = _shieldedExitTx(otherId, SATS, badOutputKey, bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.WrongClass.selector);
        adapter.redeemToBitcoin(t);
    }

    function test_redeemRevertsOnWrongExitAmount() public {
        uint256 id = _fundAndWrap(alice, keccak256("lock3"), SATS);
        ShieldedPoolV2.Transaction memory t = _shieldedExitTx(id, SATS - 1, bytes32(0), bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.WrongExit.selector);
        adapter.redeemToBitcoin(t);
    }

    function test_redeemRevertsIfTheNamedLockIsNotEscrowed() public {
        // Issued, but never deposited: not escrowed.
        uint256 id = gate.testIssue(alice, _record(keccak256("lock4"), SATS));
        ShieldedPoolV2.Transaction memory t = _shieldedExitTx(id, SATS, bytes32(0), bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.NotEscrowed.selector);
        adapter.redeemToBitcoin(t);
    }

    /// The balance reads that bracket the spend revert when the token cannot answer, instead of taking the failure for a
    /// balance of zero (Solady's `balanceOf` does): the spend never starts.
    function test_redeemRefusesATokenThatCannotSayItsBalance() public {
        uint256 id = _fundAndWrap(alice, keccak256("lock6"), SATS);
        ShieldedPoolV2.Transaction memory t = _shieldedExitTx(id, SATS, bytes32(0), bytes32(0), bytes32(0));
        vm.mockCallRevert(token, abi.encodeWithSelector(IERC20.balanceOf.selector, address(adapter)), "");
        vm.expectRevert(BalanceReadFailed.selector);
        adapter.redeemToBitcoin(t);
    }

    /// An NFT the vault does not send, from its holder or minted straight here, is refused: the adapter could never send it on.
    function test_aStrayNftIsRefused() public {
    uint256 id = gate.testIssue(alice, _record(keccak256("stray"), SATS));
    vm.prank(alice);
    vm.expectRevert(TaxisV2Adapter.NotForThisAdapter.selector);
    lock.safeTransferFrom(alice, address(adapter), id);
    vm.expectRevert(TaxisV2Adapter.NotForThisAdapter.selector);
    gate.testIssue(address(adapter), _record(keccak256("stray2"), SATS));
    // the vault's own transfer is taken
    uint256 held = _fundAndWrap(alice, keccak256("held"), SATS);
    vm.prank(address(vault));
    lock.safeTransferFrom(address(vault), address(adapter), held);
    assertEq(lock.ownerOf(held), address(adapter));
    }

    /// Class units that the class token does not send are refused.
    function test_strayUnitsAreRefused() public {
    uint256 id = gate.testIssue(alice, _record(keccak256("units"), SATS));
    vm.startPrank(alice);
    lock.approve(address(vault), id);
    vault.deposit(id);
    vm.expectRevert(TaxisV2Adapter.BadReceipt.selector);
    IERC1155(address(vault)).safeTransferFrom(alice, address(adapter), CLASS_ID, SATS, "");
    vm.stopPrank();
    }

    function test_redeemRevertsIfNotAddressedToThisAdapter() public {
        uint256 id = _fundAndWrap(alice, keccak256("lock5"), SATS);
        ShieldedPoolV2.Transaction memory t = _shieldedExitTx(id, SATS, bytes32(0), bytes32(0), bytes32(0));
        t.recipient = keeper;
        vm.expectRevert(TaxisV2Adapter.NotForThisAdapter.selector);
        adapter.redeemToBitcoin(t);
    }

    // ─────────── redeemToBitcoin: the real happy path, real BIP340 signature ───────────

    /// Logs the real ownerMessage digest that this exact setUp() and test sequence produce for the lock
    /// the next test spends. To make the signature again, run
    /// `forge test --match-test test_captureOwnerMessage -vv`, feed the logged hash to
    /// `python3 tools/pool-v2/bip340-sign.py sign <hash>`, and put the printed rx and s into
    /// test_redeemBurnsTheRealLockWithAValidSignature below. Changing anything in setUp() or the
    /// deployment order before that test invalidates the signature.
    function test_captureOwnerMessage() public {
        uint256 id = _fundAndWrap(alice, keccak256("redeem-happy-path"), SATS);
        // ownerMessage binds the CURRENT owner and epoch. By the time redeemToBitcoin actually
        // calls gate.redeem, vault.withdraw has already transferred the NFT vault -> adapter
        // (one more epoch tick): replicate exactly that transfer before reading the real message.
        vm.prank(address(vault));
        lock.safeTransferFrom(address(vault), address(adapter), id);
        bytes32 msgHash = gate.ownerMessage(id, K, EXPIRY);
        emit log_bytes32(msgHash);
    }

    function test_redeemBurnsTheRealLockWithAValidSignature() public {
        uint256 id = _fundAndWrap(alice, keccak256("redeem-happy-path"), SATS);
        // the signature of the digest test_captureOwnerMessage logs, made as the comment at K says
        bytes32 rx = 0xc2250bf99cbd765e859aa37f52de0bf185495f00eef4c4b50e5a11fe20bc6e7f;
        bytes32 s = 0x36feafe4c9de3d7382f58b3caf4831d44e0c530dfcd503136c5b36a698bb6fb7;

        vm.prank(alice);
        IERC20(token).approve(address(adapter), SATS);
        vm.prank(alice);
        adapter.shieldIn(SATS, INNER, "");

        ShieldedPoolV2.Transaction memory t = _shieldedExitTx(id, SATS, K, rx, s);
        // vault.withdraw and gate.redeem both emit their own events first; RedeemedToBitcoin is
        // this function's last. vm.expectEmit only matches the very next log, so check it was
        // really emitted via the recorded logs instead of asserting on call-order.
        vm.recordLogs();
        adapter.redeemToBitcoin(t);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool sawIt;
        for (uint256 i; i < logs.length; i++) {
            if (
                logs[i].emitter == address(adapter)
                    && logs[i].topics[0] == keccak256("RedeemedToBitcoin(uint256,bytes32,uint256)")
            ) {
                sawIt = true;
            }
        }
        assertTrue(sawIt, "RedeemedToBitcoin was not emitted");

        assertEq(IERC20(token).balanceOf(address(adapter)), 0);
        assertFalse(vault.escrowed(id));
        vm.expectRevert(); // burned: ownerOf reverts
        lock.ownerOf(id);
    }
}
