// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisSeatLifecycleTest} from "./TaxisWeLifecycle.t.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {HasherStack} from "./HasherStack.sol";
import {TaxisV2Adapter, ITaxisVaultV2} from "../src/TaxisV2Adapter.sol";
import {DualMode} from "../src/DualMode.sol";
import {IZirenProofVerifier} from "../src/ZirenBlockVerifier.sol";
import {CheckHarness, Factory} from "./DeployPoolV2Resume.t.sol";
import {BridgeGate, IGateProofVerifier, IGateRelay} from "../src/BridgeGate.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {IGateAncestry} from "../src/GateInterfaces.sol";
import {MockSP1, MockGateRelay} from "./BridgeGateMocks.sol";
import {Canary} from "./Canary.sol";

/// The state the wallet's fork test starts from (tests/wallet-fork/exits-fork.mjs), built in one run at chain id 1 and written
/// to a file, which that test loads into an anvil fork of Ethereum. Not a test of anything: it skips unless WALLET_FORK_OUT
/// names a directory.
///
/// What it builds, in the order a deployment would:
///   1. the seat gate, its draw and its locks, and one lock listed by three drawn makers: `TaxisSeatLifecycleTest`'s own set-up,
///      unchanged, at chain id 1 and at the block and time the fork is taken at;
///   2. alice reserves the lock, pays it on Bitcoin (shown to the stand-in header relay), the NFT is minted to her and she puts it
///      in the vault: `_buy` and `_escrow` of that test;
///   3. the pool behind the verifier a deployment lands: DualMode over the pinned ceremony TransactVerifier (its init code is held
///      to DeployPoolV2's pin), the pinned garnish runtime and the pinned zk shrink stream, landed as DeployPoolV2 lands them; ETH
///      and the gate's class token (asset 5); the TaxisV2Adapter over it;
///   4. a BridgeGate over the pool (it takes every asset the pool lists; the first cross-out records it), with its lane open: a gate
///      takes no cross-out before its first attestation that ends on a block boundary, so the gate is deployed and its anchor
///      noted DWELL blocks before the fork's block, and at the fork's block the anchor is settled and that first attestation is
///      made (with no cross-out in it), through the gate's own calls.
/// Alice ends holding the vault's units of one lock and nothing is shielded: the wallet does the rest on the fork.
///
/// Stand-ins, as in the tests this is made of: the Bitcoin header relay of the locks, TAC (the fee and stake token), the files and
/// proofs of the makers' shares, the seats contract's holders; BridgeGate's SP1 verifier (a cross-out verifies nothing with
/// it; it accepts the first attestation's proof, which is empty) and header relay (40 made-up blocks: the attestation is anchored
/// to them, and a cross-out reads neither).
///
///   WALLET_FORK_OUT=<dir> WALLET_FORK_TIME=<unix> WALLET_FORK_BLOCK=<n> forge test --match-test test_buildWalletForkState -vv
contract WalletForkState is TaxisSeatLifecycleTest {
    bool immutable on;

    constructor() {
        on = bytes(vm.envOr("WALLET_FORK_OUT", string(""))).length != 0;
        // the gate's class, its statements and the bridge ids all name the chain: Ethereum's, from the first contract on
        if (on) vm.chainId(1);
    }

    function _ready() internal override returns (bool) {
        return on && super._ready();
    }

    /// the set-up's contracts are deployed a mint wait before the fork's block, so the lock is minted by then
    function _before() internal override {
        vm.warp(vm.envUint("WALLET_FORK_TIME") - WAIT - 1 hours);
        vm.roll(vm.envUint("WALLET_FORK_BLOCK") - 4_000);
        super._before();
    }

    // what the run lands, kept here for the file it writes
    address stream;
    address garnish;
    address bls;
    DualMode dual;
    BridgeGate bridge;
    MockGateRelay btc;
    uint256 nftId;

    /// BridgeGate's ANCHOR_DWELL: the Ethereum blocks a gate's anchor stands, after it is first noted, before a batch can be attested.
    uint256 constant DWELL = 100;

    function test_buildWalletForkState() public {
        // the zk stack is more than a test's gas limit, as in DeployPoolV2's own tests
        vm.pauseGasMetering();
        assertEq(block.chainid, 1);

        nftId = _buy();
        _escrow(nftId);
        assertEq(gate.redeemKeyOf(SEED), bytes32(0), "not redeemed");

        // the pool and the bridge gate are deployed DWELL blocks (of 12 seconds) before the fork's own block and time
        uint256 forkTime = vm.envUint("WALLET_FORK_TIME");
        uint256 forkBlock = vm.envUint("WALLET_FORK_BLOCK");
        require(
            block.timestamp <= forkTime - DWELL * 12 && block.number <= forkBlock - DWELL, "the set-up ran past the fork"
        );
        vm.warp(forkTime - DWELL * 12);
        vm.roll(forkBlock - DWELL);

        _landPool();
        _landBridge();

        // the fork's own block and time: the gate's first attestation lands here, so its lane is open on the fork
        vm.warp(forkTime);
        vm.roll(forkBlock);
        _openBridge();

        _write();
    }

    /// the pool behind the verifier stack of a deployment, and the adapter over it
    function _landPool() internal {
        if (Factory.AT.code.length == 0) vm.etch(Factory.AT, Factory.CODE);
        CheckHarness h = new CheckHarness();
        stream = h.landZk();
        garnish = h.create(h.garnishInit());
        bytes memory verifierInit = vm.getCode("TransactVerifier.sol:TransactVerifier");
        h.checkPin(verifierInit);
        bls = h.create(verifierInit);
        dual = new DualMode(
            IPoolV2Verifier(bls), garnish, IZirenProofVerifier(stream), stream.codehash, Canary.mainnetProof(), Canary.mainnetPub()
        );

        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](2);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), 1e10);
        cfg[1] = ShieldedPoolV2.AssetConfig(TXBTC, _txbtc(), TXBTC_UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(dual)), IPoolV2Hasher(address(HasherStack.make())), cfg);
        adapter = new TaxisV2Adapter(pool, ITaxisVaultV2(address(vault)), TXBTC);
        assertTrue(adapter.commits(), "the adapter redeems with redeemCommit");
    }

    /// a BridgeGate over the pool, and the first note of its anchor: the relay's matured anchor (block 27 of 40, 12 confirmations)
    function _landBridge() internal {
        btc = new MockGateRelay(40);
        bridge = new BridgeGate(
            pool,
            IGateProofVerifier(address(new MockSP1())),
            keccak256("relay-vkey"),
            keccak256("mint-vkey"),
            IGateRelay(address(btc)),
            12,
            btc.at(10),
            keccak256("genesis"),
            IGateAncestry(address(new GateAncestry()))
        );
        bridge.noteAnchor();
    }

    /// DWELL blocks later: the anchor is settled and the gate's first attestation is made, from its genesis anchor (block 10) to the
    /// settled one (block 27). It takes in no cross-out (the gate has taken none: its lane was closed until now) and ends on a block
    /// boundary, so it opens the lane. Every step is a call the gate allows anyone; nothing is written to its storage by hand.
    function _openBridge() internal {
        bridge.noteAnchor();
        BridgeGate.ReflectionPV memory r;
        r.chainBinding = bridge.CHAIN_BINDING();
        r.priorDigest = keccak256("genesis");
        r.newDigest = keccak256("the first attestation");
        r.bitcoinPrevHash = btc.at(10);
        r.bitcoinTipHash = btc.at(27);
        r.bitcoinHeight = uint64(btc.blockHeight(btc.at(27)));
        r.bitcoinPoolRoot = keccak256("pool-root");
        r.bitcoinBurnRoot = keccak256("burn-root");
        bridge.attestReflection(abi.encode(r), "");
        assertEq(bridge.lastReflectionBlockHash(), btc.at(27), "the first attestation landed");
        assertEq(bridge.crossOutCount(), 0);
        // the lane's clock (the upper half of slot 18, see the gate's storage notes) is the fork's block
        assertEq(
            uint64(uint256(vm.load(address(bridge), bytes32(uint256(18)))) >> 64), vm.getBlockNumber(), "the lane is open at the fork's block"
        );
    }

    function _write() internal {
        string memory out = vm.envString("WALLET_FORK_OUT");
        string memory j = "walletFork";
        vm.serializeAddress(j, "pool", address(pool));
        vm.serializeAddress(j, "verifier", address(dual));
        vm.serializeAddress(j, "bls", bls);
        vm.serializeAddress(j, "garnish", garnish);
        vm.serializeAddress(j, "stream", stream);
        vm.serializeAddress(j, "adapter", address(adapter));
        vm.serializeAddress(j, "bridgeGate", address(bridge));
        vm.serializeAddress(j, "taxisGate", address(gate));
        vm.serializeAddress(j, "draw", draw);
        vm.serializeAddress(j, "lockNft", address(lock));
        vm.serializeAddress(j, "vault", address(vault));
        vm.serializeAddress(j, "classToken", _txbtc());
        vm.serializeAddress(j, "alice", alice);
        vm.serializeAddress(j, "builder", address(this));
        vm.serializeUint(j, "classId", classId);
        vm.serializeUint(j, "nftId", nftId);
        vm.serializeUint(j, "sats", SIZE);
        vm.serializeBytes32(j, "seed", SEED);
        vm.serializeBytes32(j, "lockKey", lockKey);
        vm.serializeBytes(j, "statement", gate.gateValues(SEED));
        vm.serializeBytes32(j, "ethBridgeId", bridge.bridgeIdFor(address(0)));
        vm.serializeUint(j, "forkTime", vm.envUint("WALLET_FORK_TIME"));
        string memory done = vm.serializeUint(j, "forkBlock", vm.envUint("WALLET_FORK_BLOCK"));
        vm.writeJson(done, string.concat(out, "/addresses.json"));
        vm.dumpState(string.concat(out, "/state.json"));
    }
}
