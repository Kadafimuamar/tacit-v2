# Starfish

Starfish is the second version of TacitBlocks, Tacit's rollup design. It is live on Ethereum mainnet.
Its chain contract is `TacitBlocksV2`, at `0x000000000000001a8f86d612db457d7c0252a282` since block 26,645,808 (2026-12-16).

`TacitBlocksV2` is a chain of notes in four assets: ETH, TAC, DAI and wstETH. It holds every deposited token and pays every exit.
A wallet proves its own spend. A leader proves a block of spends, and `land` takes the block only if every block verifier that has not been dropped accepts it.
[`contracts/starfish/SOUNDNESS.md`](contracts/starfish/SOUNDNESS.md) puts it this way: "A block lands only if every verifier of the set accepts it. At launch the set is two legs, the Ziren leg (hash-based) and the SP1 leg (Groth16 over BN254), each pinned to one block program."
Hash-based proofs do not rest on the problems a quantum computer is known to break.
Anyone can post a spend on chain (`force`), and blocks must reach overdue entries in order. If the queue stays unserved, anyone may `freeze` the chain, and then, in the words of the contract, "every note leaves with no proof system (`commit`, `bind`, `exit`)".

This folder keeps the layout of the public repository `z0r0z/starfish-beta`, so the paths inside its scripts and documents work from here: run them from `starfish/`.
[`../SOURCES.md`](../SOURCES.md) names the commits the files were taken from, and lists the few files of these folders that are not carried here.

## The map

| Path | What it is |
|---|---|
| [`contracts/starfish/src/`](contracts/starfish/src) | The contracts. `TacitBlocksV2.sol`: the chain. `ZirenBlockVerifier.sol` and `SP1BlockVerifier.sol` (with `sp1-praxis/`): the two block verifiers. `TacitSeatsV2.sol`: whose turn it is to land a block; house seats and staked TAC seats. `TacitV2Hasher.sol`: the hashes of the exodus. `TacitV2Boxes.sol`: deposit boxes. `TacitV2Zap.sol`, `TacitV2StableZap.sol`, `TacitV2StableZap2.sol`: deposit helpers. `TacitV2Calls.sol`: the exit-and-call router. `TacitV2Lens.sol`: a read-only check before landing. `ZirenStreamGate.sol`: a helper for sending a proof over several transactions. `StarfishPool.sol`, `StarfishPoolFactory.sol`, `StarfishBoxes.sol`, `FixedTurns.sol` and `zk/` are in the source tree too; none of them is a contract of this deployment (`programs/pins.json` and `script/create3.json` name the deployed set). |
| [`contracts/starfish-swapzap/`](contracts/starfish-swapzap) | `TacitV2SwapZap` and `TacitV2SwapZap2`: deposits of DAI or wstETH paid for in ETH, in one transaction. A Foundry project of its own (solc 0.8.37). |
| [`contracts/starfish/block/`](contracts/starfish/block) | The block program (`tacit-block-v2`). Both guests run this code. |
| [`contracts/starfish/spend/`](contracts/starfish/spend) | The spend relation (`tacit-spend-v2`), which a wallet proves. |
| [`contracts/starfish/ziren-block/`](contracts/starfish/ziren-block), [`contracts/starfish/sp1-block/`](contracts/starfish/sp1-block) | The two guest programs and their hosts: the block program built for Ziren and for SP1. |
| [`contracts/starfish/wallet/`](contracts/starfish/wallet), [`contracts/starfish/node/`](contracts/starfish/node) | The wallet core (`tacit-wallet-v2`) and the node (`tacit-node-v2`): the chain rebuilt from what landed blocks publish, and the HTTP API that wallets and the leader use. |
| [`contracts/starfish/programs/`](contracts/starfish/programs) | The pins (`pins.json`), the toolchain (`toolchain.json`), and the scripts that rebuild a guest and check its pin (`pins.sh`, `ziren-entry.sh`). |
| [`contracts/starfish/script/`](contracts/starfish/script) | The deploy scripts, the address plan `create3.json`, and `verify-pins.sh`. |
| [`contracts/starfish/test/`](contracts/starfish/test), [`contracts/starfish/fv/`](contracts/starfish/fv) | The forge suites, and the formal and tool checks (Lean, Halmos, Kani, fuzzing and others). `fv/OVERVIEW.md` says what each one covers. |
| [`contracts/starfish/e2e/`](contracts/starfish/e2e), [`contracts/starfish/bench/`](contracts/starfish/bench) | End-to-end run scripts and a gas bench. |
| [`contracts/deployments/1.json`](contracts/deployments/1.json) | Two mainnet addresses the deploy scripts read: the governance multisig and the TAC token. |
| [`docs/`](docs) | The documents written for the reviewers before deployment (`SURFACE.md`, `INVARIANTS.md`, `TRUST-AND-LIMITS.md`, `CHECKLIST.md`, `REHEARSAL.md`, `SLITHER.md`, `REPRODUCE.md`), the specification `TACITBLOCKS-V2.md`, and `REPRODUCE-BETA.md`, the guide that rebuilds the Ziren guest and compares the deployed contracts with this source. |
| [`review/jadeward/`](review/jadeward) | JadeWard's review: two PDF reports, the reviewer's tests, patches and scripts, and the comparison made after deployment. |
| [`ziren-review/`](ziren-review) | The notes and files for the review of the Ziren verifier leg, from the proving system to the generated on-chain verifier. |

`docs/TACITBLOCKS-V2.md` links to other documents of `z0r0z/tacit` (`V2-README.md`, `V2-START-HERE.md`). They are in that repository's `docs/` folder, not here.
The leader, the web page and the relay servers are also in `z0r0z/tacit` (`starfish-leader/`, `dapp/starfish/`, `server/`), not here.

## Deployed on Ethereum mainnet

From [`contracts/starfish/script/create3.json`](contracts/starfish/script/create3.json) and [`docs/TACITBLOCKS-V2.md`](docs/TACITBLOCKS-V2.md).

| Contract | Address |
|---|---|
| `TacitBlocksV2` (the chain) | `0x000000000000001a8f86d612db457d7c0252a282` |
| `TacitSeatsV2` (`create3.json` keys this place `FixedTurns`) | `0x000000000001c30175a9c8d3f72cd1b756fcd312` |
| `ZirenBlockVerifier` (verifier 0, the hash-based leg) | `0x0000000000005e0ddc8e5d477bcda62e21b5f1fc` |
| `SP1BlockVerifier` (verifier 1) | `0x000000000000d3a9d3c6ca12d444d32e4e42681b` |
| `SP1VerifierPraxis` (the Groth16 verifier the SP1 leg calls) | `0x000000000000fa120efbce808fb2e21a1fba21f6` |
| `TacitV2Hasher` | `0x000000000000d60948f04bae9eef705346924947` |
| `TacitV2Boxes` | `0x0000000000004a589ba6e2eda4b4f4909bba600c` |
| `TacitV2Zap` | `0x0000000000005d6d505cda49ff6c6b2fa23c3632` |
| `TacitV2Calls` | `0x000000000001d6c63b3b5a3013ab50215c407afb` |
| `TacitV2Lens` | `0x0000000000013d13b17f26ed92c1a145c047ef05` |
| `ZirenStreamGate` | `0x0000000000015049bb296f7709d3994b1ec5cd17` |

The Ziren leg's entry contract, its two parts and its 36 kernel contracts are in `create3.json` too.
Governance is the multisig `0x006CD14F36F65eCbB29b2519cCBe63A0DC8549F2`. The NatSpec of `TacitBlocksV2` lists the few things it may do and says: "It can never add a verifier".

## Build, test and check the pins

From [`docs/REPRODUCE.md`](docs/REPRODUCE.md), run from `starfish/`:

```sh
foundryup --install v1.5.1
rustup toolchain install 1.100.1 --profile minimal
contracts/starfish/programs/install-forge-deps.sh          # forge-std v1.16.1, solady v0.1.26, pinned commits, into contracts/lib

(cd contracts/starfish && forge build)
(cd contracts/starfish && forge test)
(cd contracts/starfish && FOUNDRY_TEST=fv/adversarial forge test)
(cd contracts/starfish/block && cargo +1.100.1 test --locked)
(cd contracts/starfish/spend && cargo +1.100.1 test --locked --release)
contracts/starfish/script/verify-pins.sh                   # compiled code against programs/pins.json; add a mainnet RPC URL to check deployed code
```

`install-forge-deps.sh` puts the two libraries in `starfish/contracts/lib/`, which is not part of this repository.
`verify-pins.sh` compiles this source and compares it with `programs/pins.json`; with a mainnet RPC URL it also compares the code at the addresses of `create3.json`. It only reads.
`docs/REPRODUCE-BETA.md` goes further: it rebuilds the Ziren guest and compares its program key with the pin.

## Review

JadeWard reviewed Starfish before its deployment. [`review/jadeward/README.md`](review/jadeward/README.md) says of the pre-deploy review: "Nothing found that should stop deployment. Two Low and 18 notes."

| File | What it is |
|---|---|
| [`review/jadeward/JadeWard-Tacit-Starfish-Beta-Pre-Deploy-Review.pdf`](review/jadeward/JadeWard-Tacit-Starfish-Beta-Pre-Deploy-Review.pdf) | The report of the pre-deploy review. Version 1.1, December 17, 2026. |
| [`review/jadeward/JadeWard-Tacit-Starfish-Review-Summary.pdf`](review/jadeward/JadeWard-Tacit-Starfish-Review-Summary.pdf) | The summary of JadeWard's five reviews, December 8 to 17, and of what is deployed. Version 1.0, December 19, 2026. |
| [`review/jadeward/REPORT.md`](review/jadeward/REPORT.md) | The pre-deploy report as text. |
| `review/jadeward/tests/`, `patches/`, `mutation/`, `second-pass/`, `executed_checks.md` | The reviewer's tests, patch, mutation run, second-pass scripts and the list of every command run. |
| `review/jadeward/after-deploy/` | Source, pins and mainnet compared after deployment, with the script and its outputs. |
