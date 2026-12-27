# taxis-v2-run

The contracts, tests and helper contracts of the Taxis V2 run package, under Taxis names. They build and test with the rest of the pool v2 project: `cd contracts/poolv2 && forge test`.

| File | What it is |
|---|---|
| `Taxis.t.sol` | Lifecycle tests for the Taxis V2 lock, vault, token and gate stack (10). |
| `BIP340.t.sol` | The official BIP-340 vectors for `BIP340.sol` (19). |
| `src/BitcoinFacts.sol` | Bounded SPV over `BitcoinLightRelay`: admits Bitcoin deposits and spends for the pilots. |
| `src/WrappedFacts.sol` | The same deposit and spend checks through an SP1 proof, verified by `BridgeSP1VerifierDEV`. |
| `src/BridgeSP1VerifierDEV.sol` | SP1 verifier for the bridge program, built with a development key. |
| `src/TaxisDev.sol` | Groth16 verifier over BLS12-381 for the pool transact circuit, with a test verifying key. |
| `src/ExitTemplate.sol` | Rebuilds the exit's Bitcoin payment script for off-chain replay. |
| `src/VerifyBatch.sol` | Read-only batch check through `eth_call`. |
| `src/BitcoinLightRelay.sol` | Copy of `contracts/src/lib/BitcoinLightRelay.sol` with the solc 0.8.39 pragma. |
| `Fixture.sol`, `FixedSale.sol`, `BondPilot.sol`, `SepoliaPilot.sol`, `WrappedPilot.sol` | Helper contracts that the run's drivers deploy. |

The stack these use is vendored in `taxis/vault/src` (the repository's `taxis` folder); the pool, bridge gate and ancestry contracts are in `../../src`. The keys here are development keys.
