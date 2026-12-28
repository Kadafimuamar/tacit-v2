# The rehearsal on public test networks: Sepolia and signet

What a txBTC rehearsal needs before its gate is deployed: a test token, the seats contract, a header relay that follows
Bitcoin's signet, and the values the deploy script reads. Everything here is for test networks. The scripts refuse
chain id 1.

The commands need `forge` and `cast` (Foundry 1.5 or later), `curl`, `bash` and, for the seats source, `git`.
Key files hold one hex private key each and are read with `$(cat file)`: no script prints one.

## What is where

| file | what it does |
|---|---|
| `seats/src/RehearsalTac.sol` | the test token "Rehearsal TAC" (rTAC): 18 decimals, a fixed supply to its deployer, no owner |
| `seats/fetch-seats-source.sh` | copies the seats contract's source (`TacitSeatsV2.sol` and what it imports) from a checkout of the main repository; the source is not kept here |
| `seats/foundry.toml` | the compiler settings the seats contract was built with for Ethereum (solc 0.8.39, prague, via-IR, 200 runs, no metadata) |
| `seats/stage1.sh` | deploys the token and two seats contracts, sends gas and tokens to the accounts, takes one seat for each holder in each seats contract |
| `relay/script/DeploySignetRelay.s.sol` | deploys `contracts/poolv2/src/BitcoinHeaderRelay.sol` with signet's proof-of-work limit and a checkpoint built from raw headers |
| `relay/fetch-headers.sh` | prints the raw headers of a range of signet heights from an Esplora API |
| `relay/feed.sh` | keeps the relay at signet's tip (a loop that sends `advanceTip`) |
| `deploy.env` | every value `DeployTaxisSeatGate.s.sol` reads on Sepolia, with the pin beside each value that differs from it |

## 1. The token, the seats and the accounts

Needs: a deployer key with Sepolia ETH (0.3 ETH covers this section and the relay), a folder of key files, and a file
of lines `<name> <address>` for the accounts (`sepolia-house`, `sepolia-house-maker`, `sepolia-holder1..3`,
`sepolia-maker1..3`, `sepolia-asker`, `sepolia-feeder`).

```
cd taxis/ops/sepolia/seats
./fetch-seats-source.sh <checkout of the main repository>     # prints the commit and the source's sha256
forge build
./stage1.sh <keys folder> <addresses file> [state file]
```

`stage1.sh` prints one line for each step with its transaction hash, block and gas, writes them to the state file
(default `./stage1.state`), and skips the steps already there when it is run again. It ends by reading back both seats
contracts: the epoch, the house, and the seats that count from the next epoch.

It deploys the seats contract twice, from the same source, so that a rehearsal can choose how long it waits:

- `seats`: 50 blocks a slot, as on Ethereum: epochs of 800 blocks (about 2 h 40 min);
- `seatsShort`: 17 blocks a slot: epochs of 272 blocks (about 54 min), the shortest the draw takes (`TaxisSeatDraw`
  needs an epoch longer than 256 blocks).

Both take the test token as the stake (1,000 a seat), the `sepolia-house` account as the house with 10 standing seats,
and no chain contract (`CHAIN` is zero, so `stakeToken()` is the test token). A seat taken with `join()` counts from
the next epoch of that seats contract. The house stakes nothing: its seats stand from deployment.

To compare the build with the code on Ethereum: the runtime code of `out/TacitSeatsV2.sol/TacitSeatsV2.json` has five
immutables (`TAC`, `CHAIN`, `SEAT`, `SLOT_BLOCKS`, `HOUSE_SEATS`); with Ethereum's values in their places its keccak256
is `SEATS_CODE_HASH` of `taxis/sol/script/DeployTaxisSeatGate.s.sol`.

## 2. The header relay for signet

The relay is the one the mainnet deploy pins (`contracts/poolv2/script/RelayPinned.sol`), built with the same settings
(`relay/foundry.toml`). Its constructor takes the network's proof-of-work limit, so the code on Sepolia differs from the
pinned code in that one immutable. `contracts/poolv2/script/DeployHeaderRelay.s.sol` holds Bitcoin mainnet's limit as a
constant and cannot deploy for signet; `DeploySignetRelay.s.sol` builds the checkpoint the same way, from raw headers.

Pick a checkpoint about 10 blocks below signet's tip and at least 10 blocks into its 2016-block epoch, then:

```
cd taxis/ops/sepolia/relay
tip=$(curl -s https://mempool.space/signet/api/blocks/tip/height); anchor=$((tip - 10)); start=$((anchor - anchor % 2016))
./fetch-headers.sh $start $anchor > epoch-headers.hex          # every header from the epoch's first to the checkpoint
export RELAY_DEPLOYER=<the deployer's address> RELAY_EPOCH_HEADERS=$(cat epoch-headers.hex) RELAY_ANCHOR_HEIGHT=$anchor
forge script script/DeploySignetRelay.s.sol:DeploySignetRelay --rpc-url $SEPOLIA_RPC          # a dry run: prints the checkpoint
forge script script/DeploySignetRelay.s.sol:DeploySignetRelay --rpc-url $SEPOLIA_RPC \
  --broadcast --skip-simulation --private-key "$(cat <deployer key file>)"
```

The script checks that the headers link, share one difficulty and each meet it, and after the deployment reads the
relay back against the checkpoint. `RELAY_ADDRESS=<a relay>` makes it only check a relay that has landed. Compare the
printed checkpoint hash with a second explorer before using the relay.

`--skip-simulation` matters on Sepolia: it makes forge take each transaction's gas from the node. Sepolia charges
about 1,540 gas for each byte of new contract code, forge's own estimate does not, and a deployment sent with forge's
estimate runs out of gas. A transaction may ask for more than 16,777,216 gas there.

Start the feeder at once: the relay counts as fed for 3 hours from its deployment.

```
nohup ./feed.sh <relay> <feeder key file> >> feed.log 2>&1 &
```

Each look prints one line: the headers it sent with the transaction hash and gas, or that there was nothing to send
and for how many minutes the relay still counts as fed. Each block the tip gains adds 30 minutes, up to 3 hours ahead.
If the relay is left unfed past that, its next tip change starts a quarantine of 7,200 Ethereum blocks (about a day),
and a payment confirmed meanwhile waits until the quarantine ends. Anyone may feed a relay; the feeder's account needs
only gas (about 400,000 gas a header on Sepolia with the relay of commit a70401404: ten headers took 4,016,252).

## 3. The gate's deploy inputs

`deploy.env` holds every `TAXIS_*` value for Sepolia, as the gate of 27 Dec 2026 was deployed with them
(`0xBE738247C42226107a2c5a900219894E2833Ef1b`, from commit 40673e639). One value belongs to that commit and must be
made again for any other:

- `TAXIS_GATE_VKEY`: the key of the gate program built for Sepolia (section 4). A gate deployed with a key that is not
  the key of the program the redeemer proves with can never be opened.

`TAXIS_WORDS`, the nine header words of the encoder, repeats the script's own pin (`wordsPin()`): a maker's tool
(`taxis-ops-maker make`) and a checker's (`taxis check-share`) hold them to the encoding for every lock.

```
cd taxis/sol
set -a; . ../ops/sepolia/deploy.env; set +a
forge script script/DeployTaxisSeatGate.s.sol:DeployTaxisSeatGate --rpc-url $SEPOLIA_RPC       # a dry run
forge script script/DeployTaxisSeatGate.s.sol:DeployTaxisSeatGate --rpc-url $SEPOLIA_RPC \
  --broadcast --skip-simulation --slow --private-key "$(cat <deployer key file>)"
```

The run sends four transactions from four consecutive nonces of the deployer, so nothing else may be sent from that
account while it runs. `--slow` sends each one after the one before has landed: the gate's own gas can only be
estimated once the draw and the locks contract are there.

After the gate is deployed, in one epoch of the seats contract: the house names its maker and each holder names its
maker (`enlist`, after the maker's `serve`), each maker registers commitments (`arm`), and the asker asks (`ask`). All
of these count from the next epoch. The lock is drawn in that next epoch, once the epoch is 65 blocks old (`keep` with
the header of the block 64 after the epoch's first, then `draw`), and before the epoch ends: a lock not drawn in that
epoch lapses, and its asker takes the deposit back (`reclaim`).

## 4. The gate program for Sepolia

The gate program (`taxis/gate/program`) is built for one chain. Its default feature is `sepolia`: the build pins
Sepolia's genesis, its fork schedule with Gloas, and a light-client anchor (slot 11,734,464). Its key is what a gate on
Sepolia must be deployed with, and what every maker's file is encrypted to (a maker's tool reads it in the gate's
`header(seed)`).

1. The program: in a clean copy of the commit to be used,
   `cd taxis/gate/program && cargo prove build --locked --elf-name taxis-gate-sepolia --output-directory <dir>`
   (Succinct's toolchain; no feature arguments). `repro/taxis-guests.sh` and `taxis/gate/build-mainnet.sh` build the
   mainnet program only: both hold the feature arguments as a constant.
2. The key: `taxis-gate-host` built against the BLS12-381 port of SP1 6.2.4 at the commit `bls_port_commit` of
   `taxis/gate/mainnet-pin.json`, as `build-mainnet.sh` does it:
   `cd taxis/gate/host && ./vendor-sp1.sh && ./use-bls-sp1.sh <checkout of the port> && cargo run -q --release -- vkey --elf <dir>/taxis-gate-sepolia`
   prints `VKEY 0x...`. What fixes the key is the ELF and the port's commit (`host/use-bls-sp1.sh`): a host built
   without that step is built against crates.io's SP1. `./use-bls-sp1.sh --off` puts the host's lockfile back.
3. `TAXIS_GATE_VKEY` in `deploy.env` is that key. Keep the ELF: the redeemer proves with the same file.

A redemption proof also needs the Groth16 key of the ceremony in `$HOME/.sp1/circuits/8023db1a697598a2-groth16-dev/`
(`groth16_pk.bin`, 8,781,425,781 bytes, sha256 `e1d73f59bfb73b37983f70e61993b5572ed6bc804a96588b0a48eb43269460e1`;
`groth16_circuit.bin`; and `tools/bridge/ceremony/groth16_vk.bin`), with `SP1_CIRCUIT_MODE=dev` and the host's
`--other-groth16-key`, as `taxis/gate/evidence/mainnet-lc-2026-12-22/prove-lc.sh` ran it.

## 5. The first-generation tools

`tools/taxis-signet.mjs`, `tools/taxis-gate.mjs` and the page under `dapp/praxis/signet/` were written for the earlier
contracts (a `TaxisLocks` used alone, and `TaxisPool`). Against `TaxisSeatGate`, by reading them (none was run here):

- still fit, as library functions of `dapp/praxis/signet/gate.js`: `mintDomain` and `mintScript` (the `TXMINT`
  OP_RETURN a payment must carry), `mintOf`, `claimPlan` (the eight arguments of `deposit`: headers, the payment
  without witness data, its merkle path, the coinbase and its path), `depositData`, `advanceData`, `headerData`,
  `listSeedData`, `esplora`, `stripWitness`, `taprootAddress`;
- `taxis-gate.mjs pool-header` and `pool-list` call functions the gate has (`header`, `list`), with the gate's
  address as `--pool`;
- `taxis-signet.mjs spend` signs for a lock whose point and opened key it is given (for a lock of several makers: a
  file whose first line is the sum of their points, and the rebuilt key), and `broadcast` sends any transaction;
- `taxis-signet.mjs fund` cannot pay a seat-gate lock: it takes 1,000 to 20,000 sats only, its `--pool` checks read
  `size()` (the largest size) and `listClose()` (not there), and `--no-claim` pays without the OP_RETURN, which the gate
  never takes;
- `taxis-gate.mjs advance`, `pool-share`, `pool-deposit`, `pool-redeem` and `pool-state` call functions the current
  contracts do not have (`note`, `advance`, `seenAt`, `share`, `mintedOn`, `redeem`, `token`).

## 6. What the rehearsal of 27 and 28 Dec 2026 did, and what it left on Sepolia

The gate of section 3 (`0xBE738247C42226107a2c5a900219894E2833Ef1b`; draw
`0x323aadf5e2C948320be48037097ffe1fb4947eA6`) is deployed and stays usable: the seats contract, the test token, the
signet relay `0x0201579a86B2c872616D8B065FF192d4507E063b` and the accounts are as sections 1 to 3 made them. The
house's maker and one holder's maker are enlisted, and each has one commitment ready.

One lock was asked for and drawn with those two makers (seed
`0xac8cecb31b96975be5ad3c2a931bb78d9e3d11dd9eb0bab3d3fe768c35f0587f`). Both makers' full-size files and both share
proofs were made on a second machine. No share reached the gate before `SHARE_BLOCKS` ran out (block 12428102): the
session that carried files between the two machines was paused for nine hours. A share sent after that was refused
(`TooLate`), the lock was dropped (`drop`, tx `0xe5c6468c79022fb01ac6d13be3a83490455a43b018fbeaedef289ed923380cba`)
and the asker had its deposit back. Nothing from `shareChecked` on was run there.

Left open: a second asking in epoch 45694, place 0 (tx
`0x0e82ab21f1f3ae5ec417b0cfa3cf7be86accec3218fc554903df92443d17f37b`), for which nothing was drawn. Its deposit of
50 rTAC goes back to the asker with `cast send $DRAW 'reclaim(uint256,uint256)' 45694 0`, from block 12429312 on.

A rerun starts at `ask.sh` (the top-level README, by role). The steps, their times and the two deadlines that matter
(`keep` and `draw` inside the epoch after the ask; both shares within 3,600 blocks of the draw) are in the run's
`RESULTS.md`, section 9.8. The relay must be fed all along (section 2).
