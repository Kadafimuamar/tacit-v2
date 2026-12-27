// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console2} from "forge-std/Script.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../../src/ShieldedPoolV2.sol";
import {Poseidon2Hasher} from "../../src/Poseidon2Hasher.sol";
import {Poseidon2H2, Poseidon2H3, Poseidon2Climb} from "../../src/Poseidon2Parts.sol";
import {DualMode} from "../../src/DualMode.sol";
import {TransactVerifier} from "../../src/TransactVerifier.sol";
import {DeployPoolV2} from "../../script/DeployPoolV2.s.sol";
import {FakeStream} from "../slow/SlowModeFake.t.sol";
import {Canary} from "../Canary.sol";

/// test/FastRealKey.t.sol's spend as real transactions on a local node, for the receipt's gas and the signed transaction's size.
/// anvil's dev accounts: 1 lands the verifiers, 0 lands the pool at its nonce 3 (the fixture's pool address, which extHash binds),
/// 2 shields, 3 sends T1. Slow mode's stream is a stand-in (FakeStream): slow mode is not exercised.
///   anvil &  cast rpc anvil_setNonce 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 0x3
///   forge script test/runs/FastRealKeyRun.s.sol --fork-url http://127.0.0.1:8545 --broadcast --slow
/// Measured 2026-12-21 (anvil 1.11.0, hardfork Bpo1): T1 receipt gasUsed 4,904,840, which is the EIP-7623 calldata floor (the
/// verifier took 1,618,553 of it: BLS 234,825, garnish 1,324,725); signed type-2 transaction 123,061 bytes, under geth's 131,072.
contract FastRealKeyRun is Script {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant K0 = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    uint256 constant K1 = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 constant K2 = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;
    uint256 constant K3 = 0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6;

    function run() external {
        string memory json = vm.readFile("test/fixtures/fast-real/t1.json");
        ShieldedPoolV2 pool = _deploy(json);

        vm.broadcast(K2);
        pool.shield{value: 1 ether}(ETH, uint64(vm.parseJsonUint(json, ".shield.units")), vm.parseJsonUint(json, ".shield.inner"), "");
        require(pool.root() == vm.parseJsonUint(json, ".shield.rootAfter"), "root after shield");

        ShieldedPoolV2.Transaction memory t = _tx(json);
        vm.broadcast(K3);
        pool.transact{gas: 12_000_000}(t);
        require(pool.root() == vm.parseJsonUint(json, ".rootAfter"), "root after T1");
        require(pool.spent(t.nf[0]), "nullifier");
        console2.log("T1 accepted; calldata bytes", abi.encodeCall(ShieldedPoolV2.transact, (t)).length);
    }

    function _deploy(string memory json) internal returns (ShieldedPoolV2 pool) {
        address want = vm.parseJsonAddress(json, ".addresses.pool");
        require(vm.getNonce(vm.addr(K0)) == 3, "set account 0's nonce to 3 first (anvil_setNonce)");
        require(vm.computeCreateAddress(vm.addr(K0), 3) == want, "pool address");
        bytes memory gInit = new DeployPoolV2().garnishInit();

        vm.startBroadcast(K1);
        Poseidon2Hasher hasher = new Poseidon2Hasher(new Poseidon2H2(), new Poseidon2H3(), new Poseidon2Climb());
        TransactVerifier bls = new TransactVerifier();
        address g;
        assembly {
            g := create(0, add(gInit, 32), mload(gInit))
        }
        require(g != address(0), "garnish");
        FakeStream stream = new FakeStream(keccak256("slow mode is not exercised here"));
        DualMode dual = new DualMode(IPoolV2Verifier(address(bls)), g, stream, address(stream).codehash, Canary.sealedProof(), Canary.sealedPub());
        vm.stopBroadcast();

        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), 1e10);
        vm.broadcast(K0);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(dual)), IPoolV2Hasher(address(hasher)), cfg);
        require(address(pool) == want, "pool landed elsewhere");
    }

    function _tx(string memory json) internal pure returns (ShieldedPoolV2.Transaction memory t) {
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
}
