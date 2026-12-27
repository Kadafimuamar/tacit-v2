#!/bin/bash
# Writes every state and transaction file the runner reads: the txBTC seat contracts (their deployments and their recurring calls),
# then the pool, the bridge, the pool's zk stack, the two streams' own transactions, the header relay, txBTC's way through the
# pool (which reads taxis/sol's build output, so that project goes first), and the gate's cross-out, the shield boxes and the swap
# escrow. Run from the repository's root, with forge on the PATH.
# The files hold the contracts' bytecode; delete them after use.
set -e
(cd taxis/sol && mkdir -p fork-gas-out && rm -f fork-gas-out/fg-* && FORK_GAS_EXPORT=fg forge test --match-path test/ForkGasExportSeat.t.sol -vv)
(cd contracts/poolv2 && rm -f slow-mode/fg-* && FORK_GAS_EXPORT=fg forge test --match-path test/slow/ForkGasExport.t.sol --gas-limit 3000000000 -vv)
(cd contracts/poolv2 && FORK_GAS_EXPORT=fg forge test --match-path test/slow/ForkGasExportTaxis.t.sol --match-test test_exportTaxis -vv)
(cd contracts/poolv2 && FORK_GAS_EXPORT=fg forge test --match-path test/slow/ForkGasExportMore.t.sol -vv)
