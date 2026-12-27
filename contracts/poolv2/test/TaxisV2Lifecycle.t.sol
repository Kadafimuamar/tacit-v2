// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../src/Poseidon2Hasher.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier} from "./PoolV2Mocks.sol";
import {TaxisV2Adapter, ITaxisVaultV2} from "../src/TaxisV2Adapter.sol";
import {TaxisGate} from "taxis-vault/TaxisGate.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {IERC1155} from "oz/token/ERC1155/IERC1155.sol";
import {IERC20} from "oz/token/ERC20/IERC20.sol";

/// A TaxisGate with a test-only mint route, as in TaxisV2Adapter.t.sol: what decides that a lock may be issued (the
/// committee's admission proof, or the Taxis witness-encryption class) is not what this file tests.
contract LifeGate is TaxisGate {
    constructor(bytes32 genesis) TaxisGate(genesis) {}

    function testIssue(address to, TaxisLock.Record calldata r) external returns (uint256) {
        return lock.issue(to, r);
    }
}

/// The handoff's V2-preview acceptance walk (Taxis-V2-Handoff, 2026-12-20, section 3, "V2 pool and wallet"): deposit
/// txBTC, transfer it privately, withdraw it to a second wallet, unwrap, claim the NFT and redeem it, and reconcile every
/// satoshi on the way, fees and partial balances included, with a second class beside it and failed attempts retried.
///
/// Real here: the vault, lock NFT, class wrapper token and gate (the vendored Taxis V2 stack), the real ShieldedPoolV2
/// and its real Poseidon2 tree, the real TaxisV2Adapter, the pool's permissionless `register` for the class token, and
/// real BIP-340 signatures made in the test. Stubbed: the pool's proof check (`FlagVerifier`), so a spend proves nothing
/// about the notes it names. The test therefore submits only transactions that conserve value and keeps its own ledger of
/// private notes; what a real transact proof enforces (value conservation, note ownership) is not exercised here.
contract TaxisV2LifecycleTest is Test {
    uint256 constant CLASS = 1;
    uint256 constant CLASS_B = 2;
    uint256 constant ETH_ID = 1;
    uint64 constant EXPIRY = type(uint64).max;
    uint256 constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    bytes32 constant CHALLENGE = sha256("BIP0340/challenge");

    // the locks of class 1: 0.1 BTC, 0.03 BTC and a thousand satoshis (what the relayer's fee will leave behind)
    uint64 constant SATS_A = 10_000_000;
    uint64 constant SATS_B = 3_000_000;
    uint64 constant SATS_C = 1_000;
    uint64 constant SATS_D = 5_000_000; // class 2, beside it

    FlagVerifier verifier;
    LifeGate gate;
    TaxisLock lock;
    TaxisVault vault;
    ShieldedPoolV2 pool;
    TaxisV2Adapter adapter;
    address token;
    address tokenB;
    uint256 asset;

    address alice = makeAddr("alice");
    address bob2 = makeAddr("bob's second wallet");
    address relayer = makeAddr("relayer");

    /// satoshis the test holds in private notes: the ledger a real proof would enforce
    uint64 privateSats;
    uint256 nextNullifier = 100;
    uint256 nextOut = 1000;

    function setUp() public {
        verifier = new FlagVerifier();
        gate = new LifeGate(bytes32(uint256(0xbeef)));
        lock = gate.lock();
        vault = gate.vault();
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH_ID, address(0), 1e10);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(verifier)), IPoolV2Hasher(address(HasherStack.make())), cfg);
    }

    // ───────────────────────── helpers ─────────────────────────

    function _record(bytes32 seed, uint64 sats, uint256 classId) internal pure returns (TaxisLock.Record memory) {
        return TaxisLock.Record({
            txid: seed,
            vout: 0,
            sats: sats,
            matureAt: 0,
            seed: seed,
            outputKey: keccak256(abi.encode("ok", seed)),
            commitment: keccak256(abi.encode("c", seed)),
            classId: classId
        });
    }

    /// issue a lock to `to` and deposit it into the vault: `to` holds `sats` vault units of the class afterwards
    function _fund(address to, bytes32 seed, uint64 sats, uint256 classId) internal returns (uint256 id) {
        id = gate.testIssue(to, _record(seed, sats, classId));
        vm.prank(to);
        lock.approve(address(vault), id);
        vm.prank(to);
        vault.deposit(id);
    }

    /// wrap `sats` of `who`'s vault units into the class's ERC-20
    function _wrap(address who, uint256 classId, uint64 sats) internal {
        address wrapper = vault.wrapper(classId); // read before the prank: the prank covers only the next call
        vm.prank(who);
        IERC1155(address(vault)).safeTransferFrom(who, wrapper, classId, sats, "");
    }

    function _tx(uint64 exit, address recipient, uint64 fee, address relayer_, address caller)
        internal
        returns (ShieldedPoolV2.Transaction memory t)
    {
        t.root = pool.root();
        t.asset = asset;
        t.nf = [nextNullifier++, uint256(0)];
        t.recipient = recipient;
        t.exit = exit;
        t.relayer = relayer_;
        t.fee = fee;
        t.caller = caller;
    }

    function _withOutput(ShieldedPoolV2.Transaction memory t) internal returns (ShieldedPoolV2.Transaction memory) {
        t.out = [nextOut++, uint256(0)];
        t.memo0 = new bytes(pool.MEMO_BYTES());
        return t;
    }

    /// the x-only public key of a secret `d`, the BIP-340 form the gate records
    function _xonly(uint256 d) internal returns (bytes32) {
        return bytes32(vm.createWallet(d).publicKeyX);
    }

    /// BIP-340 over `m` with secret `d` and nonce `k`: each is negated when its point has an odd y, as the standard says
    function _sign(uint256 d, uint256 k, bytes32 m) internal returns (bytes32 rx, bytes32 s) {
        Vm.Wallet memory pk = vm.createWallet(d);
        if (pk.publicKeyY & 1 == 1) d = N - d;
        Vm.Wallet memory nonce = vm.createWallet(k);
        if (nonce.publicKeyY & 1 == 1) k = N - k;
        rx = bytes32(nonce.publicKeyX);
        uint256 e = uint256(sha256(abi.encodePacked(CHALLENGE, CHALLENGE, rx, bytes32(pk.publicKeyX), m))) % N;
        s = bytes32(addmod(k, mulmod(e, d, N), N));
    }

    function _le64(uint64 n) private pure returns (bytes8 v) {
        for (uint64 i = 0; i < 8; i++) {
            v |= bytes8(uint64(uint8(n >> (8 * i))) << (8 * (7 - i)));
        }
    }

    /// TaxisGate.ownerMessage for a given owner and epoch: the adapter's exit signs the owner and epoch the NFT has
    /// AFTER `vault.withdraw` hands it over, not the vault's that a plain read shows beforehand
    function _ownerMessage(uint256 id, address owner, uint64 epoch, bytes32 K) internal view returns (bytes32) {
        TaxisLock.Record memory r = lock.record(id);
        return sha256(
            abi.encodePacked(
                hex"12000000",
                "Taxis/NFT/owner/v1",
                hex"20000000",
                r.classId,
                hex"20000000",
                r.seed,
                hex"14000000",
                owner,
                hex"20000000",
                K,
                hex"08000000",
                _le64(epoch),
                hex"08000000",
                _le64(EXPIRY)
            )
        );
    }

    function _erc20(address tok, address who) internal view returns (uint256) {
        return IERC20(tok).balanceOf(who);
    }

    /// the three identities that hold for a class however its satoshis move:
    /// 1. vault units outstanding equal the satoshis of the NFTs still escrowed;
    /// 2. the class ERC-20's supply is exactly the units its wrapper holds;
    /// 3. the ERC-20's balances add up to its supply.
    function _reconcile(uint256 classId, address tok, uint256 escrowedSats, address[] memory holders) internal view {
        assertEq(vault.lockedSats(classId), escrowedSats, "escrowed satoshis");
        assertEq(vault.totalSupply(classId), escrowedSats, "vault units outstanding");
        assertEq(IERC20(tok).totalSupply(), IERC1155(address(vault)).balanceOf(tok, classId), "wrapper backs supply");
        uint256 sum;
        for (uint256 i; i < holders.length; ++i) {
            sum += IERC20(tok).balanceOf(holders[i]);
        }
        assertEq(sum, IERC20(tok).totalSupply(), "balances add up to supply");
    }

    function _holders() internal view returns (address[] memory h) {
        h = new address[](5);
        h[0] = alice;
        h[1] = bob2;
        h[2] = relayer;
        h[3] = address(pool);
        h[4] = address(adapter);
    }

    // ───────────────────────── the walk ─────────────────────────
    // One test, in steps: each step is its own function and the locks and keys live in storage, so that no single
    // function carries them all on the stack.

    uint256 idA;
    uint256 idB;
    uint256 idC;
    uint256 idD;
    bytes32 keyA; // bob's redeem key for lock A, and alice's for lock B
    bytes32 keyB;
    uint64 constant TOTAL_A = SATS_A + SATS_B + SATS_C;

    function test_aLockIsBoughtMovedPrivatelyWithdrawnClaimedAndRedeemedWithEverySatoshiAccountedFor() public {
        _step1FundAndList();
        _step2Shield();
        _step3PayPrivately();
        _step4WithdrawToASecondWallet();
        _step5UnwrapAndClaim();
        _step6RedeemAtTheGate();
        _step7PrivateExitThroughTheAdapter();
        _step8TheBooks();
        _step9ClassTwoNeverMoved();
    }

    /// alice funds three locks of class 1 and one of class 2, deposits them and wraps the units
    function _step1FundAndList() internal {
        idA = _fund(alice, keccak256("lock A"), SATS_A, CLASS);
        idB = _fund(alice, keccak256("lock B"), SATS_B, CLASS);
        idC = _fund(alice, keccak256("lock C"), SATS_C, CLASS);
        idD = _fund(alice, keccak256("lock D"), SATS_D, CLASS_B);
        token = vault.wrapper(CLASS);
        tokenB = vault.wrapper(CLASS_B);
        assertTrue(token != tokenB && token != address(0) && tokenB != address(0), "one wrapper per class");

        // the pool lists the class token permissionlessly: id and unit come from the token, never from the caller
        asset = pool.register(token);
        assertEq(pool.tokenOf(asset), token);
        assertEq(pool.unitOf(asset), 1, "an 8-decimals token is one note unit per base unit");
        adapter = new TaxisV2Adapter(pool, ITaxisVaultV2(address(vault)), asset);

        _wrap(alice, CLASS, TOTAL_A);
        _wrap(alice, CLASS_B, SATS_D);
        _reconcile(CLASS, token, TOTAL_A, _holders());
        assertEq(_erc20(token, alice), TOTAL_A);
    }

    /// alice shields it all in three notes, through the adapter
    function _step2Shield() internal {
        vm.startPrank(alice);
        IERC20(token).approve(address(adapter), TOTAL_A);
        adapter.shieldIn(SATS_A, 11, "");
        adapter.shieldIn(SATS_B, 12, "");
        adapter.shieldIn(SATS_C, 13, "");
        vm.stopPrank();
        privateSats = TOTAL_A;
        assertEq(pool.held(asset), TOTAL_A, "pool.held is what was shielded");
        assertEq(_erc20(token, address(pool)), TOTAL_A, "and the pool holds exactly that much of the token");
        assertEq(_erc20(token, alice), 0);
        assertEq(_erc20(token, address(adapter)), 0, "the adapter keeps nothing");
        _reconcile(CLASS, token, TOTAL_A, _holders());
    }

    /// alice pays bob privately: her notes of A and C become one note of A + C for bob. No token moves.
    function _step3PayPrivately() internal {
        uint256 rootBefore = pool.root();
        ShieldedPoolV2.Transaction memory pay = _withOutput(_tx(0, address(0), 0, address(0), address(0)));
        pay.nf[1] = nextNullifier++;
        pool.transact(pay);
        assertEq(pool.held(asset), TOTAL_A, "a private payment moves nothing public");
        assertEq(_erc20(token, address(pool)), TOTAL_A);
        assertTrue(pool.root() != rootBefore, "but the tree grew");
        assertTrue(pool.spent(pay.nf[0]) && pool.spent(pay.nf[1]));
    }

    /// bob withdraws to his second wallet: A to the wallet and C to the relayer as its fee. First a failed attempt (the
    /// proof does not verify): it reverts whole, spends nothing, and the same transaction retries.
    function _step4WithdrawToASecondWallet() internal {
        ShieldedPoolV2.Transaction memory out = _tx(SATS_A, bob2, SATS_C, relayer, address(0));
        verifier.set(false);
        vm.expectRevert(ShieldedPoolV2.InvalidProof.selector);
        pool.transact(out);
        assertFalse(pool.spent(out.nf[0]), "a failed spend burns no nullifier");
        assertEq(_erc20(token, bob2), 0);
        verifier.set(true);
        pool.transact(out);
        privateSats -= SATS_A + SATS_C;
        assertEq(pool.held(asset), privateSats, "the pool's books fell by the exit and the fee together");
        assertEq(privateSats, SATS_B, "only alice's note of B is left in private");
        assertEq(_erc20(token, bob2), SATS_A, "bob's wallet got the exit");
        assertEq(_erc20(token, relayer), SATS_C, "the relayer got its fee");
        assertEq(_erc20(token, address(pool)), SATS_B, "and the pool still holds what is private");
        _reconcile(CLASS, token, TOTAL_A, _holders());
    }

    /// bob unwraps and claims lock A. One satoshi short, the claim fails and changes nothing.
    function _step5UnwrapAndClaim() internal {
        vm.startPrank(bob2);
        ITokenUnwrap(token).unwrap(SATS_A - 1);
        vm.expectRevert();
        vault.withdraw(idA);
        assertEq(lock.ownerOf(idA), address(vault), "the NFT is still escrowed");
        ITokenUnwrap(token).unwrap(1);
        vault.withdraw(idA);
        vm.stopPrank();
        assertEq(lock.ownerOf(idA), bob2, "the full lock's worth of units claims the NFT");
        assertFalse(vault.escrowed(idA));
        _reconcile(CLASS, token, uint256(SATS_B) + SATS_C, _holders());
        assertEq(_erc20(token, bob2), 0);
    }

    /// bob redeems it at the gate with a real BIP-340 signature: the NFT burns and the key is recorded
    function _step6RedeemAtTheGate() internal {
        keyA = _xonly(0xB0B);
        (bytes32 rx, bytes32 s) = _sign(0xB0B, 0xB0B1, gate.ownerMessage(idA, keyA, EXPIRY));
        vm.prank(bob2);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        gate.redeem(idA, keyA, EXPIRY, rx, bytes32(uint256(s) ^ 1)); // a signature off by one bit
        vm.prank(bob2);
        gate.redeem(idA, keyA, EXPIRY, rx, s);
        assertEq(gate.redeemKeyOf(lock.record(idA).seed), keyA, "the gate recorded bob's key for lock A");
        vm.expectRevert();
        lock.ownerOf(idA);
    }

    /// alice takes lock B out of the private pool in one call, through the adapter. A wrong signature first: the whole
    /// call reverts, the note stays unspent, the NFT stays escrowed. Then the right one.
    function _step7PrivateExitThroughTheAdapter() internal {
        keyB = _xonly(0xA11CE);
        bytes32 m = _ownerMessage(idB, address(adapter), lock.epoch(idB) + 1, keyB);
        (bytes32 rx, bytes32 s) = _sign(0xA11CE, 0xA11CE1, m);
        ShieldedPoolV2.Transaction memory exitB = _tx(SATS_B, address(adapter), 0, address(0), address(adapter));
        exitB.exitData = abi.encode(idB, keyB, EXPIRY, rx, bytes32(uint256(s) ^ 1));
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        adapter.redeemToBitcoin(exitB);
        assertFalse(pool.spent(exitB.nf[0]), "the failed exit burned no nullifier");
        assertEq(pool.held(asset), SATS_B, "the pool's books are unchanged");
        assertEq(_erc20(token, address(pool)), SATS_B);
        assertTrue(vault.escrowed(idB), "the NFT never left the vault");
        assertEq(_erc20(token, address(adapter)), 0);

        exitB.exitData = abi.encode(idB, keyB, EXPIRY, rx, s);
        adapter.redeemToBitcoin(exitB);
        privateSats -= SATS_B;
        assertEq(privateSats, 0);
        assertEq(pool.held(asset), 0, "nothing is left in the private pool");
        assertEq(_erc20(token, address(pool)), 0);
        assertEq(gate.redeemKeyOf(lock.record(idB).seed), keyB, "the gate recorded alice's key for lock B");
        vm.expectRevert();
        lock.ownerOf(idB);
        assertEq(_erc20(token, address(adapter)), 0, "the adapter ends with nothing");
        assertEq(IERC1155(address(vault)).balanceOf(address(adapter), CLASS), 0, "no vault units either");
    }

    /// 13,001,000 satoshis went in. 10,000,000 left by the public route and 3,000,000 by the private one; the 1,000 that
    /// paid the relayer are still a token, backed by lock C, still escrowed.
    function _step8TheBooks() internal {
        _reconcile(CLASS, token, SATS_C, _holders());
        assertEq(IERC20(token).totalSupply(), SATS_C);
        assertEq(_erc20(token, relayer), SATS_C);
        assertTrue(vault.escrowed(idC), "lock C still backs the relayer's partial balance");
        assertEq(lock.ownerOf(idC), address(vault));
    }

    /// class 2 never moved: its numbers are what they were, and the adapter of class 1 refuses its lock
    function _step9ClassTwoNeverMoved() internal {
        address[] memory only = new address[](1);
        only[0] = alice;
        assertEq(vault.lockedSats(CLASS_B), SATS_D);
        assertEq(vault.totalSupply(CLASS_B), SATS_D);
        assertEq(IERC20(tokenB).totalSupply(), SATS_D);
        assertEq(_erc20(tokenB, alice), SATS_D);
        _reconcile(CLASS_B, tokenB, SATS_D, only);
        assertTrue(vault.escrowed(idD));
        ShieldedPoolV2.Transaction memory wrong = _tx(SATS_D, address(adapter), 0, address(0), address(adapter));
        wrong.exitData = abi.encode(idD, keyB, EXPIRY, bytes32(0), bytes32(0));
        vm.expectRevert(TaxisV2Adapter.WrongClass.selector);
        adapter.redeemToBitcoin(wrong);
    }
}

interface ITokenUnwrap {
    function unwrap(uint256 amount) external;
}
