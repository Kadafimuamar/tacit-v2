// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console2} from "forge-std/Script.sol";
import {ShieldedPoolV2} from "../src/ShieldedPoolV2.sol";
import {TaxisAdapter, ITaxisPool} from "../src/TaxisAdapter.sol";

/// RETIRED. This script is for txBTC's generation zero (a TaxisPool and its TaxisAdapter), which the final suite does not
/// deploy: txBTC is the seat gate, listed by DeployPoolV2.s.sol or attached later by AttachTxbtc.s.sol with a
/// TaxisV2Adapter. It is kept for the generation-zero tests and test-chain previews only. It pins nothing (not the pool,
/// not the TaxisPool, not the adapter's code), so `run` and `attach` refuse every chain that is not a test chain (Sepolia,
/// Holesky, Hoodi, a local anvil: the same list as DeployPoolV2).
///
/// On a test chain it attaches a TaxisPool's txBTC to a ShieldedPoolV2 that is already deployed: lists the TaxisPool's
/// token with the pool's open `register` (skipped if someone already has) and deploys the TaxisAdapter for the id that
/// gives. The pool gains that one listing; no contract's code or settings change. Each run deploys a new adapter (a plain
/// CREATE, so its address follows the sender's nonce), so it is run once per pool.
///   POOL_V2=<pool> TAXIS_POOL=<TaxisPool> forge script script/DeployTaxisAdapter.s.sol --rpc-url ... --broadcast
contract DeployTaxisAdapter is Script {
    /// The chains this retired script still runs on: Sepolia, Holesky, Hoodi and a local anvil (DeployPoolV2.isTestChain).
    function isTestChain(uint256 id) public pure returns (bool) {
        return id == 11155111 || id == 17000 || id == 560048 || id == 31337;
    }

    /// Reads POOL_V2 and TAXIS_POOL from the environment, runs `attach` under a broadcast, and logs the adapter's
    /// address and the txBTC asset id.
    function run() external returns (TaxisAdapter adapter) {
        ShieldedPoolV2 pool = ShieldedPoolV2(vm.envAddress("POOL_V2"));
        ITaxisPool taxis = ITaxisPool(vm.envAddress("TAXIS_POOL"));
        vm.startBroadcast();
        adapter = attach(pool, taxis);
        vm.stopBroadcast();
        console2.log("adapter", address(adapter));
        console2.log("txBTC asset id", adapter.asset());
    }

    /// Lists the TaxisPool's token in `pool` unless it is listed, deploys the adapter for that asset and checks its
    /// wiring. Requires a test chain, code at both addresses and the listed unit to be TaxisPool's UNIT_SCALE; the
    /// adapter's constructor makes the other checks.
    function attach(ShieldedPoolV2 pool, ITaxisPool taxis) public returns (TaxisAdapter adapter) {
        require(isTestChain(block.chainid), "DeployTaxisAdapter is retired (txBTC generation zero): test chains only");
        require(address(pool).code.length != 0, "POOL_V2 has no code");
        require(address(taxis).code.length != 0, "TAXIS_POOL has no code");
        address token = taxis.token();
        uint256 asset = pool.assetOfToken(token);
        if (asset == 0) asset = pool.register(token);
        require(pool.unitOf(asset) == taxis.UNIT_SCALE(), "the listed unit is not the TaxisPool's");
        adapter = new TaxisAdapter(pool, taxis, asset);
        require(address(adapter.pool()) == address(pool) && address(adapter.taxis()) == address(taxis), "wiring");
        require(adapter.token() == token && adapter.asset() == asset, "asset");
    }
}
