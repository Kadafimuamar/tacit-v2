// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2} from "../../src/ShieldedPoolV2.sol";
import {TaxisV2Adapter} from "../../src/TaxisV2Adapter.sol";
import {TaxisSeatLifecycleTest, IWeGate, ISeatDrawT} from "../TaxisWeLifecycle.t.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {IERC1155} from "oz/token/ERC1155/IERC1155.sol";
import {IERC20} from "oz/token/ERC20/IERC20.sol";

interface ITaxisTokenUnwrap {
    function unwrap(uint256 amount) external;
}

/// EXPORT for an independent EVM client, not a check (ForkGasExport.t.sol's pattern): txBTC's way through the pool. With
/// FORK_GAS_EXPORT=<name> in the environment `ForkGasExportTaxisTest.test_exportTaxis` makes this contract inside the test's own
/// call and has it walk TaxisSeatLifecycleTest's lock (the compiled TaxisSeatGate,
/// TaxisSeatDraw and TaxisLocks of taxis/sol, the real vault and class token, the real TaxisV2Adapter and ShieldedPoolV2) from its
/// reservation to its private exit, and before each call dumps the state and writes the call, for `tools/fork-gas/fork-gas.py`:
///     slow-mode/<name>-taxis-state-<scenario>.json, slow-mode/<name>-taxis-tx-<scenario>.json
/// Every measured call is sent by SENDER (anvil's first account), which stands where the lifecycle test has alice: the asker of the
/// lock, the payer's account and the owner of the NFT. Build taxis/sol first; without the variable every test here is skipped.
///     (cd taxis/sol && forge build) && FORK_GAS_EXPORT=fg forge test --match-path test/slow/ForkGasExportTaxis.t.sol --match-test test_exportTaxis -vv
/// Why the walk is a contract of its own: `vm.dumpState` writes the accounts and storage slots the running test call has read or
/// written. What a test contract's `setUp` made is not all in it, so the lifecycle's `setUp` runs here inside the test call.
///
/// WHAT IS A STAND-IN, as in the lifecycle test: the header relay (it vouches for the block the test sets), the fee token, the
/// Bitcoin payment (made here), each share's file and proof (the contracts read neither), and the pool's proof check: the pool is
/// built over `FlagVerifier`, which accepts anything, so `redeemToBitcoin` here carries NO spend proof and pays for none. The lock
/// has three members (the house's maker and two drawn).
contract ForkGasTaxisWalk is TaxisSeatLifecycleTest {
    /// anvil's first account: the runner signs with its well-known key
    address constant SENDER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;

    string base;

    function _ready() internal override returns (bool) {
        return bytes(vm.envOr("FORK_GAS_EXPORT", string(""))).length != 0 && super._ready();
    }

    function _before() internal override {
        alice = SENDER;
        vm.deal(SENDER, 1000 ether);
        super._before();
    }

    /// Dumps the state under the scenario's own name, writes the call and sends it here from SENDER for good.
    function _step(string memory name, address to, bytes memory data, string memory note) internal returns (bytes memory ret) {
        vm.dumpState(string.concat(base, "-state-", name, ".json"));
        string memory o = string.concat("run-", name);
        vm.serializeString(o, "name", name);
        vm.serializeString(o, "state", name);
        vm.serializeString(o, "prior", "");
        vm.serializeString(o, "chainId", vm.toString(block.chainid));
        vm.serializeString(o, "number", vm.toString(vm.getBlockNumber()));
        vm.serializeString(o, "timestamp", vm.toString(vm.getBlockTimestamp()));
        vm.serializeAddress(o, "to", to);
        vm.serializeBool(o, "create", false);
        vm.serializeString(o, "value", "0");
        vm.serializeBytes(o, "data", data);
        vm.serializeAddress(o, "flagAt", address(0));
        vm.serializeString(o, "flagSlot", "0");
        vm.serializeAddress(o, "watch", address(0));
        vm.serializeString(o, "kind", "call");
        vm.serializeString(o, "expect", "ok");
        vm.writeFile(string.concat(base, "-tx-", name, ".json"), vm.serializeString(o, "note", note));
        vm.prank(SENDER);
        bool ok;
        (ok, ret) = to.call(data);
        assertTrue(ok, string.concat(name, ": the call failed here"));
    }

    function _reserveShowMint() internal returns (uint256 id) {
        tac.mint(SENDER, gate.fee());
        vm.prank(SENDER);
        tac.approve(address(gate), type(uint256).max);
        _step(
            "seatrun-reserve", address(gate), abi.encodeCall(IWeGate.reserve, (lockKey, SENDER, REF, address(tac), type(uint256).max)),
            "TaxisSeatGate.reserve: the asker reserves its lock of three with a reference (fee split to the draw, the rest burned)"
        );
        bytes memory raw = _raw("a");
        bytes memory proof = _proofOf(raw);
        bytes memory out = _step(
            "seatrun-show", address(gate), abi.encodeCall(IWeGate.deposit, (lockKey, "", _headers(), HEIGHT, raw, proof, 1, 0)),
            "TaxisSeatGate.deposit: a Bitcoin payment to the reserved lock shown (stand-in relay, seven headers, a block of two transactions)"
        );
        vm.warp(block.timestamp + WAIT);
        _step("seatrun-mint", address(gate), abi.encodeCall(IWeGate.finalize, (abi.decode(out, (bytes32)))), "TaxisSeatGate.finalize: the shown payment's NFT issued after the wait (no proof is checked on chain)");
        id = gate.nftOf(lockKey);
        assertEq(lock.ownerOf(id), SENDER, "the NFT is SENDER's");
    }

    function _throughThePool(uint256 id) internal {
        _step("seatrun-nft-approve", address(lock), abi.encodeWithSignature("approve(address,uint256)", address(vault), id), "TaxisLock.approve: the owner lets the vault take its NFT");
        _step("seatrun-vault-deposit-first", address(vault), abi.encodeCall(TaxisVault.deposit, (id)), "TaxisVault.deposit: the class's first deposit (it makes the class token)");
        // the pool with the class token as asset 5 and the adapter over it, as DeployPoolV2 lands them
        _buildPool();
        address tok = vault.wrapper(classId);
        _step("seatrun-wrap", address(vault), abi.encodeCall(IERC1155.safeTransferFrom, (SENDER, tok, classId, SIZE, "")), "TaxisVault.safeTransferFrom to the class token: vault units wrapped into txBTC");
        probe_unwrap(tok);
        _step("seatrun-token-approve", tok, abi.encodeCall(IERC20.approve, (address(adapter), SIZE)), "txBTC.approve: the holder lets the adapter take its txBTC");
        _step("seatrun-shieldin", address(adapter), abi.encodeCall(TaxisV2Adapter.shieldIn, (SIZE, INNER, "")), "TaxisV2Adapter.shieldIn: txBTC shielded into the pool as asset 5 (the pool's first note of it, no memo)");
        assertEq(pool.held(adapter.asset()), SIZE);
        (bytes32 k, bytes32 rx, bytes32 s) = exitProof(id);
        ShieldedPoolV2.Transaction memory t = _exitTx(id, k, rx, s);
        _step(
            "seatrun-redeem", address(adapter), abi.encodeCall(TaxisV2Adapter.redeemToBitcoin, (t)),
            "TaxisV2Adapter.redeemToBitcoin: the private exit that burns the NFT and records the key (STAND-IN pool verifier: no spend proof in the calldata, none checked)"
        );
        assertEq(gate.redeemKeyOf(SEED), k, "the gate recorded the key the exit named");
        _step("seatrun-claim", draw, abi.encodeCall(ISeatDrawT.claim, (SEED, 0)), "TaxisSeatDraw.claim: one member's pay of a reserved lock sent to its seat's holder");
    }

    /// the class token unwrapped back into vault units: measured and undone
    function probe_unwrap(address tok) internal {
        uint256 snap = vm.snapshotState();
        _step("seatrun-unwrap", tok, abi.encodeCall(ITaxisTokenUnwrap.unwrap, (SIZE)), "txBTC.unwrap: txBTC turned back into vault units");
        vm.revertToState(snap);
    }

    /// called after `setUp`, by the test below
    function walk() external {
        base = string.concat("slow-mode/", vm.envOr("FORK_GAS_EXPORT", string("")), "-taxis");
        _throughThePool(_reserveShowMint());
    }
}

contract ForkGasExportTaxisTest is Test {
    function test_exportTaxis() public {
        if (bytes(vm.envOr("FORK_GAS_EXPORT", string(""))).length == 0) vm.skip(true);
        ForkGasTaxisWalk w = new ForkGasTaxisWalk();
        w.setUp();
        w.walk();
    }
}
