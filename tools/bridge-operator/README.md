# bridge-operator

A command-line program for whoever feeds the bridge gate (`contracts/poolv2/src/BridgeGate.sol`).
It turns Bitcoin blocks and the gate's cross-out log into the input streams of the relay and mint guests.
It also prints block headers in the form the header relay takes.
The program itself does not prove and sends no transaction. The scripts in `pipeline/` do both: they take a step this
program wrote to a transaction the gate accepts (see "From a step to a transaction").

Every stream it writes is read back from disk and run through the function the guests run
(`cxfer_core::gate_relay::run_relay`, `cxfer_core::gate_mint::run_mint`).
A stream keeps its name only if that function commits exactly the bytes the assembler predicted.
So a stream this tool leaves behind is one the guest code accepts, and its `pv.hex` is what the guest commits.

The witness assembly is not written here.
It is `cxfer_core::gate_mirror::GateAssembler` (`contracts/sp1/pool-s/cxfer-core/src/gate_mirror.rs`), used as it is.
This crate adds what that module leaves out: reading blocks, reading the gate's log, the stream files, cutting steps, and keeping state between runs.

## Build and test

```
cd tools/bridge-operator
cargo build --release
cargo test --release
```

The crate depends on `../../contracts/sp1/pool-s/cxfer-core` by path and changes nothing in it.
The tests build their Bitcoin blocks the way the assembler's own tests do, and run stand-in nodes in the test process.

## Commands

`bridge-operator <command> --option value ...`. An error prints `bridge-operator: refused: <reason>` and exits 1.

### headers

```
bridge-operator headers --from-height A --to-height B [--per-call N] (--blocks-dir DIR | --bitcoin-rpc URL)
```

Prints the 80-byte headers of heights A..B, oldest first, as `0x` hex: the argument of `BitcoinHeaderRelay.advanceTip(bytes headers)`.
With `--per-call N` it prints one line per call, N headers each.
It checks that the headers link and that each meets the proof of work of its own difficulty field.
It prints, on standard error, the block the relay must already hold (the one before the first header).

`advanceTip` has no limit on the number of headers, but a transaction has one on gas (16,777,216), and what a header costs
depends on the relay's storage and on the gas rules in force. So the number of headers a call can carry is not a fixed figure,
and this file is not where to read it.

- The relay with a header's record packed into one slot (`BlockRecord`: three new storage slots a header), under the rules in
  force on 2026-12-27 (Prague and Osaka), by the receipts of the fork rehearsal below (relay deployed from commit `4d7a15afb`,
  real headers from 981,001): the first header of a call took 261,464 gas and each further one about 110,000. 80 headers took
  8,943,244 gas and 144 headers 15,993,899, so a day of blocks fits one transaction. 150 headers fit (16,668,210 gas). A call of
  151 ran out of gas at the limit, though `contracts/poolv2/test/ScriptRelayRealRetarget.t.sol` counts 151 as fitting: go by
  receipts and by the estimate of each call, not by a test's count. The relay with the anchoring rule of `a70401404` (fork 3
  below) gave the same four receipts to the unit; there a call of 151 headers from 981,376 was estimated at 16,745,245 gas and
  not sent. Whether a 151st header fits depends on the headers: 150 is the most to count on, and 144 (a day of blocks, 95 % of
  the limit in the mainnet-fork rehearsal of 2026-12-28) the count to send.
- The relay before the packing (seven new slots a header; commit `99ec9d1ae`, the one the fork rehearsal below deployed):
  about 199,000 gas a header. 80 headers took 15.9 million gas (the same test, and the rehearsal's eleven calls); at most 84 fit.
- Under the Amsterdam rules a new storage slot costs 97,920 gas. Before the packing the measured limit was 20 headers a
  transaction (`tools/fork-gas`, the `advanceTip` table of `fork-gas-tables-recurring.py`). For the packed relay the figure is
  derived, not measured: about 39.

Take `--per-call` from the feeder's own setting, `HEADER_RELAY_MAX_BATCH` (`worker-relay/src/lib/config.js`; 16 when this was written,
and `MAX_BATCH` in `tools/advance-header-relay.mjs`). The feeder also estimates every call and halves a batch whose estimate comes
close to the limit (`worker-relay/src/header-relay.js`). A sender built on this command must do the same.

**Send each new header as soon as it exists. Never hold headers back to pay less gas.**

- The relay counts itself as fed only while new blocks arrive (`BitcoinHeaderRelay`): each block its tip gains is worth 30 minutes
  (`BLOCK_CREDIT`), it holds at most 3 hours ahead (`MAX_CREDIT`), and a block earns credit only while it is near Bitcoin's present
  (`FRESH_WINDOW`). A relay whose fed time ran out goes into a quarantine at its next tip change.
- The gate acts on an anchor only 100 Ethereum blocks (`ANCHOR_DWELL`) after `noteAnchor` first saw it. A header that arrives late
  delays every step that needs it by that much again.

### relay

```
bridge-operator relay --gate-chain-id N --gate-address 0x.. --genesis-height H --to-height T
                      --blocks-dir DIR --out DIR
                      [--bitcoin-rpc URL] [--log FILE] [--genesis-anchor 0x..] [--genesis-digest 0x..]
                      [--resume-height S] [--expect-digest 0x..] [--attested-crossouts N]
                      [--max-step-bytes N] [--max-step-inputs N] [--max-step-blocks N]
```

1. Rebuilds the mirror: folds every block from H+1 to S (default S = H) through the assembler. Nothing is written.
2. Cuts blocks S+1..T into proof steps and writes them to `--out`, which must hold no earlier run.
3. After each step, reads the written stream back and replays it through `run_relay`. It stops if the committed bytes differ.

Each block is checked before it is folded: it names the block before it, its header meets its own proof of work,
its transactions hash to the header's merkle root, the coinbase is first, and the witness commitment matches.
A block that fails stops the run with the reason. The blocks before it keep their steps. No step is written for it.
`manifest.json` then says `"complete": false` and why (`"stopped"`).

Without `--log` the gate's cross-out log is taken to be empty. The gate refuses such steps once it has recorded a cross-out.

### mint

```
bridge-operator mint --gate-chain-id N --gate-address 0x.. --genesis-height H --at-height S
                     --blocks-dir DIR --burns FILE --out DIR
                     [--bitcoin-rpc URL] [--log FILE] [--genesis-anchor 0x..] [--genesis-digest 0x..]
                     [--expect-digest 0x..] [--attested-crossouts N]
```

Rebuilds the mirror to height S and writes the mint guest's stream for the burn requests in FILE (`assemble_mints`),
its expected public values, and a manifest. The stream is replayed through `run_mint` the same way.
S must be the last height of a relay step the gate has attested: the gate knows only the roots those steps committed.
Give that step's `newDigest` as `--expect-digest`.

### log

```
bridge-operator log --eth-rpc URL --gate-chain-id N --gate-address 0x.. --from-block N --out FILE
                    [--to-block finalized|N] [--chunk N]
```

Reads the gate's `CrossOutRecorded(bytes32 indexed claimId, bytes32 destCommitment, bytes32 indexed bridgeId, uint64 units)`
events from an Ethereum JSON-RPC node and writes the log file `relay` and `mint` take.
The event does not carry the entry's time. The time is the timestamp of the block that holds the event, which the tool reads per block.
`--from-block` must be at or before the gate's deployment block. `--to-block` defaults to `finalized`.

Before it writes, the tool reads the gate at the to-block: `crossOutCount()` must equal the number of events found,
and `crossOutHashAt(count)` must equal the running hash of the entries, computed with the guest's own
`crossout_log_hash`. A file is written only if both hold, so the entries are the gate's own log, in order, with the times the gate recorded.

The node is checked with `eth_chainId` and `eth_getCode`. A log marked `removed` is refused.

## Block sources

- `--blocks-dir DIR`: raw blocks, one file per height, named `<height>.bin` (the network serialization: header, transaction count, transactions).
- `--bitcoin-rpc URL`, or the environment variable `BITCOIN_RPC_URL`: a bitcoind JSON-RPC endpoint.
  The tool calls `getblockhash <height>` and `getblock <hash> 0` (and `getblockheader <hash> false` for `headers`).
  A `user:password@` part of the URL is sent as HTTP basic authentication and is never printed.

With both, a block missing from the directory is fetched, checked against the hash asked for, and saved there.
`relay` requires the directory: it is the state between runs. No endpoint is built in.

Block files are held to each other (each names the one before it) and to their own proof of work, not to a node's best chain.
After a Bitcoin reorganization the cached files of the replaced blocks are stale, and the first new block fails to connect to them.
Delete those files so the blocks are fetched again.
Steps built on a replaced block are refused by the gate, which follows the header relay.

## Options and the deploy values they name

| Option | Value |
|---|---|
| `--gate-chain-id`, `--gate-address` | `block.chainid` and the gate's address. `CHAIN_BINDING = keccak256(abi.encodePacked(block.chainid, address(gate)))`. |
| `--genesis-height` | The Bitcoin height of `GATE_GENESIS_ANCHOR` (`contracts/poolv2/script/DeployBridgeGate.s.sol`). It is the argument of `GateScan::genesis_at` that gave `GATE_GENESIS_DIGEST`. The first block folded is the next one. |
| `--genesis-anchor` | `GATE_GENESIS_ANCHOR`: the gate's first `lastReflectionBlockHash()`. Optional. When given, block H+1 must name it. |
| `--genesis-digest` | `GATE_GENESIS_DIGEST`: the gate's first `knownReflectionDigest()`. Optional. When given, it is checked against the genesis state at `--genesis-height`. |
| `--resume-height` | The height of the gate's `lastReflectionBlockHash()` now: where the last attested whole-block step ended. |
| `--expect-digest` | The gate's `knownReflectionDigest()` now. The rebuilt state must have this digest, or nothing is written. |
| `--attested-crossouts` | The gate's `attestedCrossOutCount()` now. Needed only if a prover took in more of the log than its blocks required. |
| `--to-height` | The last block to fold. The gate takes a step only if its last block is buried on the header relay (`GATE_CONFIRMATIONS` and the gate's anchor rules). |

Block hashes given or printed with `0x` are in the byte order the header carries and the gate holds.
Block explorers print them reversed. Where it helps, the tool prints both.

`--expect-digest` is the check that ties a run to the gate. Use it on every run after the first.

## Steps

One step is one proof of the relay guest and one call of `BridgeGate.attestReflection`.

| Kind | What it reads | What the gate does with it |
|---|---|---|
| `blocks` | Whole blocks, to a block boundary. If the state stood inside a block, the step first finishes that block. | Checks it against the header relay, records the roots, moves `knownReflectionDigest` and `lastReflectionBlockHash`. |
| `partial` | Part of one block. It stops before input `vin` of transaction `tx`. | Records `partialBase[newDigest] = knownReflectionDigest` and nothing else. |
| `log` | Cross-out log entries only, no block. | The same as `partial`. |

What the gate requires (`attestReflection`), and how the steps meet it:

- A step's `priorDigest` must be `knownReflectionDigest`, or a digest that a partial step recorded against it in `partialBase`.
  The tool emits steps as one chain: each starts from the digest the step before it committed. Send them in manifest order.
- A step with a zero pool root is taken as partial. The guest commits a zero pool root exactly for `partial` and `log` steps.
- A `blocks` step must name the gate's last attested block as `bitcoinPrevHash`. The tool checks this before it writes a step
  (for the first step of a run from the genesis height, only when `--genesis-anchor` is given).
- The lane starts closed: `crossOut` is refused (`LaneStale`) until the first `blocks` step lands, and again when more than
  `MAX_LANE_STALE` (14,400) Ethereum blocks have passed since the last `blocks` step landed. Partial steps neither open the lane
  nor restart its clock. So the first step sent to a new gate is a `blocks` step, and a block cut into parts must be finished by
  a `blocks` step in time.
- A `partialBase` entry counts only while the known digest is the one it was recorded against.
  If someone else lands a `blocks` step first, the remaining steps of the run are stale. Run again from the new state.
- The log part of every step (`_checkLog`) must be a prefix of the gate's own log, complete up to the step's cutoff, and at least 15 minutes old.
  The tool refuses to emit a step whose cutoff the log file cannot vouch for (the file is complete only up to the time of its to-block).

The manifest records, for each step, which of the two the prior digest is (`gate.prior_digest_is`) and the known digest the gate must hold when it lands.

### Limits

- `--max-step-bytes` (default 250,000,000): the most bytes a step may take in the Ziren guest's input region.
  The region holds 268,369,920 bytes. The count is the one `contracts/ziren/pool-s/host/src/main.rs` makes:
  bytes items take 8 + length, rounded up to a multiple of 4; a u64 takes 8; a u32 or u8 takes 4.
  A block with nothing for the pool takes about 1.03 times its own size. About 160 blocks of 1.5 MB fit the default.
  A relay proof's cost grows with the bytes it hashes (about 90 million Ziren cycles and 133 million SP1 cycles for a 1.6 MB block),
  so the prover's capacity, not this limit, usually decides how many blocks go in a step: set `--max-step-blocks`.
- `--max-step-blocks`: the most blocks a step may read.
- `--max-step-inputs`: the most transaction inputs a step may scan. A block with more is cut inside.

Several blocks go into one step when they fit. The tool estimates, then counts the real stream, and takes fewer blocks if the count is over.

**A cut inside a block does not make the step smaller than the block.**
Every proof that reads a block reads all of its transactions, whether it stops inside the block or resumes inside it
(`run_relay` reads `n_tx` transactions before it looks at the cursor).
A cut leaves out only the witnesses of what comes after the stop: the openings and set paths of pool notes spent there, and the envelopes' paths.
So a cut bounds the work of one proof. It cannot make a block fit a byte limit that the block's own transactions exceed.
When `--max-step-bytes` is below that floor the tool refuses and names the smallest value that works.
A Bitcoin block is at most 4,000,000 bytes, far below the region, so the default never meets this.
`--max-step-inputs` is the option that cuts ordinary blocks into parts.

A log backlog that does not fit a step beside the first block is taken in first by `log` steps (2,328 bytes an entry).

## Files

### Stream: `step-NNNN.relay.stream`, `mint.stream`

The tagged item file that `contracts/sp1/pool-s/bls-host`, `contracts/ziren/pool-s/host`, `contracts/ziren/pool-s/sp1-exec`
and `tools/bridge-gen2/exec_dump.rs` read. One item after another:

| Tag byte | Value |
|---|---|
| 0 | bytes: u32 little-endian length, then the bytes |
| 1 | u64, little-endian |
| 2 | u32, little-endian |
| 3 | u8 |

### Public values: `step-NNNN.pv.hex`, `mint.pv.hex`

Lowercase hex without `0x`, and a newline. For a relay step it is the 352 bytes of `BridgeGate.ReflectionPV`
(eleven 32-byte words: chainBinding, priorDigest, newDigest, bitcoinPrevHash, bitcoinTipHash, bitcoinHeight, bitcoinPoolRoot,
bitcoinBurnRoot, crossOutCount, crossOutHash, crossOutCutoff). It is the `publicValues` argument of `attestReflection`.

### `manifest.json` (relay)

Top level: the gate (`gate_chain_id`, `gate_address`, `chain_binding`), `genesis_height`, `genesis_digest`, `genesis_anchor`,
where the run started (`resume_height`, `resume_digest`, `resume_block_hash`, `resume_cross_out_count`), `target_height`, `limits`,
`log`, `rebuild` (blocks and seconds), `complete`, `stopped`, `end` (height, digest, whether it is inside a block, the last whole block's hash), and `steps`.

Each step: `step`, `kind`, `stream`, `pv`, `first_height`, `last_height`, `blocks_read`, `blocks_finished`, `resumed_at` and `stop`
(`[tx, vin]` or null), `transactions_carried`, `inputs_scanned`, `block_bytes`, `items`, `stream_bytes`, `stream_sha256`,
`ziren_input_bytes`, `public_values_sha256`, `public_values` (the eleven words, named), `gate`, `fold_seconds`, `replay_check_seconds`.

The manifest is rewritten after every step, so a run that stops leaves a true record of what it wrote.

### Log file (written by `log`, read by `relay` and `mint`)

JSON. `gate_chain_id`, `gate_address`, `chain_binding`, `from_block`, `to_block`, `to_block_hash`, `complete_through_time`
(the to-block's timestamp), `cross_out_count`, `cross_out_hash`, `gate_at_to_block` (the gate's `attestedCrossOutCount`,
`knownReflectionDigest`, `lastReflectionBlockHash` at that block), and `entries`.
Each entry: `index`, `claim_id`, `dest_commitment`, `bridge_id`, `units`, `time`, and where it was found (`block_number`, `log_index`, `tx_hash`).
On load the entries must be for this gate, in time order, and hash to `cross_out_hash`.

### Burn requests file (read by `mint`)

A JSON list. Each object has the fields of `cxfer_core::gate_mirror::BurnRequest`:
`spent_txid` (32 bytes, in the byte order inside a transaction input), `spent_vout`, `asset`, `cx`, `cy`, `auth_key`,
`bound` (0 or 1), `total_units`, `blinding`, `units_out`, `inner`, `memo` (empty or 1,152 bytes), `fee_to` (20 bytes).
Byte fields are hex.

## State, and what a rebuild costs

The tool keeps no state file. The pinned core has no serialization, and this crate does not add one.
The state is the block directory plus the gate's own values. Every run folds all blocks from the genesis height again.

Measured on a 44-core Linux box, one thread, blocks of about 1.5 MB with nothing for the pool in them:

- Rebuild (check and fold): 170 blocks in 15.7 s. About 0.09 s a block, 13 s for a day of blocks, 80 minutes for a year (52,560 blocks).
- Memory during a rebuild: under 10 MB. It grows with the pool's note set, not with the chain.
- Disk: the raw blocks. About 1.5 MB a block now, 80 GB a year.

The cost is linear in the chain since the gate's genesis and is paid on every run.
A year in, a run starts with more than an hour of replay. A serialized mirror would remove it, and needs a change in the core.

## From a step to a transaction: `pipeline/`

The gate's verifier (`BridgeDualVerifier`) takes a statement only if both legs accept it: the BLS-wrapped SP1 proof of the statement,
and a Ziren proof of it that is a leaf of a batch published on the hash leg's stream.
`pipeline/` holds one script per stage, from a step directory this program wrote to the transaction the gate accepts.
No script holds a fixed path: each takes the step directory and a work directory, and reads its tools from the variables below.
Each checks its own output and stops with `pipeline: refused: <reason>` (exit 1) at the first check that fails.
A statement is `step-NNNN` (a relay step) or `mint`.

| Script | What it does | What it checks before it goes on |
|---|---|---|
| `08-precheck.sh <step dir> <statement>` | Before a proof is spent: asks the gate (`eth_call`, nothing sent). | A relay step: the gate takes it with a proof assumed good (digest chain, log, anchor rules). A mint: every check of `bridgeMint` that needs no proof, and the batch fits one transaction. |
| `05-execute.sh <step dir> <statement> <work dir>` | Executor only, both zkVMs. Cycles, time, peak memory. | Each guest commits exactly the step's `pv.hex`. |
| `10-sp1-leg.sh <step dir> <statement> <work dir>` | BLS leg: SP1 proof, wrapped in the BLS12-381 Groth16 proof, as the 512 bytes `BridgeSP1Verifier` takes. | ELF and program key against `contracts/sp1/pool-s/elf-vkey-pin.json`; the ceremony key is the sealed one; public values equal `pv.hex`; the SDK verified the proof; the five public inputs are the ones the contract recomputes. |
| `20-ziren-guest.sh <step dir> <statement> <work dir>` | Hash leg, part 1: the Ziren compress proof of the statement. | ELF and program key against `contracts/poolv2/test/fixtures/bridge-gen2/guests.json`; the executor commits `pv.hex`; `COMPRESS_OK` with `VERIFY_VK=true`. |
| `30-ziren-batch.sh <work dir> <statement>...` | Hash leg, part 2: one batch over 1 to 256 statements, its zk shrink proof, the stream calls. | The batch guest commits the id the contract's formula gives; the pinned batch program key; the shrink's native verification (and the reference verifier when `ZK_ORACLE` is set); the proof fits the pinned stream shape. |
| `40-proof-bytes.sh <work dir> [statement...]` | `proofBytes` per statement: `uint16 count`, `uint16 index`, the siblings, the 512-byte BLS proof. | Both legs were proved on the same public values. |
| `50-publish.sh <work dir> <forge key options>` | Publishes the batch: `begin`, then the stream's `step` calls, one transaction each (`contracts/poolv2/script/PublishStream.s.sol`, unchanged). | The stream's code hash against `contracts/poolv2/slow-mode/pins-bridge-batch-v1.json`; every transaction succeeded under 16,777,216 gas; the stream holds the batch's digest. |
| `60-attest.sh <work dir> <step-NNNN> <cast key options>` | `BridgeGate.attestReflection(publicValues, proofBytes)`. | The step is for this gate; the hash leg has settled its batch; the exact call passes on the node; after it, the gate's digest and last block are the step's. |
| `70-mint.sh <work dir> <mint dir> <cast key options>` | `BridgeGate.bridgeMint(publicValues, proofBytes, memos)`. | The hash leg has settled its batch; the exact call from the sender passes at the pending block with the gas limit that is sent; after it, one `Minted` event per mint. |

`batch.py` holds the batch arithmetic (leaves, root, id, branches, `proofBytes`). `gate.py` holds the reads and calls of `08` and `70`. `lib.sh` is shared.

### What the scripts need

| Variable | What it names |
|---|---|
| `REPO` | The repo root (default: three folders above `pipeline/`). The pins are read from it. |
| `SP1_HOST` | The built `contracts/sp1/pool-s/bls-host` binary (`pool-s-bls-host`), built against the SP1 port its `Cargo.toml` names. Or `pool-s-gpu-host` (`pipeline/sp1-gpu-host/`): the same arguments, with the SP1 proof made on a GPU (below). |
| `SP1_EXPORT` | The port's gnark `export` tool (`crates/recursion/gnark-ffi/go`, `go build -o export ./export`). |
| `SP1_CIRCUIT_MODE=dev`, `$HOME/.sp1/circuits/<prefix>-groth16-dev/` | The wrap ceremony's `groth16_pk.bin`, `groth16_circuit.bin`, `groth16_vk.bin`, as `contracts/sp1/pool-s/bls-host/prove.sh` places them. |
| `ZIREN_BIN` | A folder with `exec_dump`, `prove_dump`, `zk_shrink`, `batch_stdin`, `vk_print` (`tools/bridge-gen2/build-prove.sh`, `build-vkprint.sh`, `batch_stdin.rs`), built from the pinned Ziren tree. |
| `ZIREN_ELF` | A folder with `pool_s_relay_ziren`, `pool_s_mint_ziren`, `pool_s_batch_ziren`. Their sha256 must be the pinned ones. |
| `ZK_ORACLE` | Optional: the stages' reference verifier (`zk_oracle`). When set, the shrink proof must pass it too. |
| `THREADS` | Threads for the provers (default: every core). |
| `RPC_URL`, `GATE` | The Ethereum node and the gate, for `08`, `50`, `60`, `70`. `STREAM` overrides the pinned stream address for `50`. |
| `FROM` | For `08`: the address that will send. |

`forge` (with `contracts/poolv2` built), `cast` and `python3` must be on `PATH` for the on-chain scripts.

### What a day of blocks costs

Measured on one 128-core machine with 251 GiB, shared with other jobs (2026-12-27). A full-size Bitcoin block is one relay step and
one proof in each leg.

| Stage | Wall time | CPU | Peak memory |
|---|---|---|---|
| SP1 leg (proof and BLS12-381 wrap), one block | 18 to 22 minutes | 14 to 18 core-hours | 100 to 108 GiB |
| Ziren guest proof, one block | 29 to 46 minutes | 14 to 22 core-hours | 136 to 155 GiB |
| Batch proof, one to three statements | 5 to 10 minutes | about 3 core-hours | 42 to 44 GiB |
| Shrink proof, once a batch | 18 to 25 minutes | 32 to 50 core-hours | 9 GiB |

- A day is 144 blocks: 4,000 to 5,900 core-hours, which is 170 to 245 cores busy around the clock. Memory sets the number of
  machines: two SP1 legs fit side by side in 251 GiB, one Ziren guest proof does. On machines of that size two keep up with the SP1
  leg and three to five with the Ziren leg.
- Prove each block's two legs as blocks arrive, then make one batch for the day: one batch proof, one shrink proof, one publication
  (ten transactions, 66.4M gas), then one `attestReflection` a step (about 0.5M gas each, 72M for 144).
- The lane stays open while a step lands within `MAX_LANE_STALE` (14,400 Ethereum blocks, about two days) of the one before.
- A mint statement costs about 3 core-hours a leg. It can be proved before the steps it depends on are attested and rides in the
  same batch.
- Not measured: a batch of more than three statements (the day's batch proof is extrapolated from one to three), a full-size step
  of more than one block, and any of it on a machine with nothing else running.
- With the SP1 leg on a GPU and the Ziren provers side by side (the next two sections), one small GPU machine and two machines
  of that size keep up.

### The SP1 leg on a GPU

`pipeline/sp1-gpu-host/` builds `pool-s-gpu-host`: `pool-s-bls-host` with the long part on a GPU. It takes the same arguments and
writes the same files and log lines, so `10-sp1-leg.sh` runs unchanged with `SP1_HOST` set to it and makes every check it makes
for the CPU host. Its `groth16` mode has three stages, each timed on a `STAGE` line of `prove.log`:

1. On the GPU: the compressed SP1 proof. The port's SDK (feature `cuda`) starts `$HOME/.sp1/bin/sp1-gpu-server`, the prebuilt
   server of upstream SP1 v6.2.4, and sends it the program and the stream. The host stops unless the SDK verifies the proof that
   comes back.
2. On the CPU: shrink and wrap, by the port's own node. The wrap is the port's (BLS12-381 outer field), so the server is asked for
   the compressed proof and for nothing after it.
3. On the CPU: the Groth16 proof with the ceremony's key, verified by gnark and then by the SDK.

What it needs beyond what `bls-host` needs:

- An NVIDIA GPU with 24 GB, and `libcudart.so.12` (the CUDA 12 runtime) on the loader path of the server.
- The server binary. The SDK downloads it when `$HOME/.sp1/bin/sp1-gpu-server` is missing, from
  `https://github.com/succinctlabs/sp1/releases/download/v6.2.4/sp1_gpu_server_v6.2.4_x86_64.tar.gz`
  (sha256 `12a86aee51dcb41c41c6f238d75b0053455f3939502458faf84a07fe8b2d214d`; the binary inside:
  `0af3ff9ab13e3332533fd1619ae4cdde98dc44d775e84f67bbdf7d9d92ebbde7`). Check the file against these before a first run.
- Build it as `bls-host` is built: the port checkout beside this repo, `Cargo.lock` started from the port's, `cargo build --release`
  in `pipeline/sp1-gpu-host/`, Go on `PATH` for the gnark library.

Measured on 2026-12-27 with block 981,795 (1,751,964 bytes, 111,798,613 cycles) on one RTX A5000, the relay ELF `0ddbaec8…9bff`.
The second column is the same command held to 21 logical CPUs with `taskset`, the size of a small one-GPU machine.

| | 128 logical CPUs | 21 logical CPUs | CPU host, same block |
|---|---|---|---|
| `10-sp1-leg.sh`, whole script | 215 s | 470 s | |
| Prove command, wall | 179.6 s | 408.4 s | 1,234.2 s |
| Prove command, CPU | 2.25 core-hours | 1.66 core-hours | 14.9 core-hours |
| Compressed proof on the GPU | 52.7 s | 53.5 s | |
| Shrink and wrap on the CPU | 73.7 s | 261.7 s | |
| Groth16 on the CPU | 22.3 s | 51.0 s | |
| GPU memory, peak | 18,263 MiB | 18,295 MiB | |
| Server and host processes together, peak | 40.7 GiB | 36.5 GiB | 99.7 GiB |

- The proof has the form the CPU host's has, 512 bytes; the bytes differ, as two Groth16 proofs of one statement do. The
  `BridgeSP1Verifier` deployed on the fork where that step had landed accepted it (`verifyProof`, by `eth_call`), and so did
  `BridgeDualVerifier.verifyProof` with the landed branch in front of it. One changed byte in the proof or in the public values
  gave `InvalidProof`.
- The GPU works 53 s a block. The rest is CPU work, so the machine is sized by its CPUs: with 21 of them a full block takes 470 s,
  which is 18.8 hours for 144 blocks. One such machine keeps up with the SP1 leg.

### Ziren guest proofs side by side

The pinned Ziren tree has no GPU prover. The GPU servers that are published (`ghcr.io/projectzkm/ziren-gpu`) are built from upstream
Ziren, whose Poseidon2 has 20 partial rounds; the pinned tree has 30 (`crates/primitives/src/lib.rs`, `POSEIDON2_ROUNDS_P`), so a
published server's keys and proofs are not the pinned tree's. The guest proof, the batch proof and the shrink run on CPUs.

One prover alone does not use a large machine: it keeps about 44 of 128 CPUs busy and holds 144 GiB. Two settings, read from the
environment by `prove_dump` (`20-ziren-guest.sh` passes them through), set how many shards it holds at once and with that its
memory: `SHARD_BATCH_SIZE` (the shards of one batch; 4 by default on a machine of 81 GB or more) and
`RECORDS_AND_TRACES_CHANNEL_CAPACITY` (the records and traces queued for the prover; 8 by default). With them lowered, several
provers share a machine, each held to its own CPUs:

```
SHARD_BATCH_SIZE=2 RECORDS_AND_TRACES_CHANNEL_CAPACITY=1 THREADS=42 \
  taskset -c 0-20,64-84 pipeline/20-ziren-guest.sh <step dir> <statement> <work dir>
```

One such command for each prover, with its own CPU list (the two threads of a core in the same list) and its own work directory.

Measured on 2026-12-28 with block 981,795 (82,633,915 cycles), three provers at once on one machine of 128 logical CPUs and
251 GiB, one setting each (`prove.log.stage` of each work directory):

| `SHARD_BATCH_SIZE` / `RECORDS_AND_TRACES_CHANNEL_CAPACITY` | CPUs | Wall | CPU | Peak memory |
|---|---|---|---|---|
| 1 / 1 | 42 | 3,306 s | 16.3 core-hours | 71.4 GiB |
| 2 / 1 | 42 | 2,801 s | 16.1 core-hours | 88.9 GiB |
| 2 / 2 | 44 | 2,737 s | 16.2 core-hours | 91.6 GiB |
| defaults, one prover alone on the machine (2026-12-27) | 128 | 1,763 s | 21.7 core-hours | 143.7 GiB |

- Every proof ended `COMPRESS_OK` under `VERIFY_VK=true` with the pinned program key, with the same 30 shards and 311,701 bytes as
  the proof made with the defaults.
- The three together held 190.9 GiB at their peak. Three provers at `2 / 1` or `2 / 2` can reach 267 to 275 GiB; two of them and
  one at `1 / 1` fit 251 GiB, as run; three at `1 / 1` reach 214 GiB.
- With each third of the machine starting its next proof when one ends, the machine makes 87 proofs a day, against 48 for one
  prover alone (whole script, executor included, in both figures).
- Each prover kept 18 to 21 of its 42 to 44 CPUs busy on average. More provers on fewer CPUs each were not measured: they need
  more memory than this machine has (71 GiB a prover at the lowest setting).

A day of 144 full blocks with these two changes:

- SP1 leg: one machine with a 24 GB GPU and 21 CPUs. The two processes held 36.5 GiB.
- Ziren leg: two machines of 128 CPUs and 251 GiB, three provers each (174 proofs a day). The spare covers the day's batch proof and
  shrink, which stay on the CPU with the figures above.
- Not measured: a rented 21-CPU machine (the 21-CPU column is the large machine held to 21 CPUs); the SP1 wrap and Ziren provers
  sharing one machine; any block other than 981,795 for these two sections.

### One relay step

```
P=tools/bridge-operator/pipeline
$P/08-precheck.sh    steps step-0001             # the gate would take this step: do not prove one it would refuse
$P/10-sp1-leg.sh     steps step-0001 work        # BLS leg (the two legs can run on two machines)
$P/20-ziren-guest.sh steps step-0001 work        # hash leg: the guest proof
$P/30-ziren-batch.sh work step-0001              # hash leg: the batch, the shrink, the stream calls
$P/40-proof-bytes.sh work
$P/50-publish.sh     work --private-key ...      # anyone may publish; the sender gets no right
$P/60-attest.sh      work step-0001 --private-key ...
```

**A step with no mint carries a batch of one.** The batch guest takes 1 to 256 statements (`contracts/ziren/pool-s/batch/src/main.rs`)
and so does the verifier. A batch of one has no siblings: `proofBytes` is `0x0001`, `0x0000`, then the 512 bytes of the BLS proof (516 bytes).
The hash leg is required on every step: there is no step without a published batch.

**Several statements in one batch.** The batch proof and its shrink cost the same whatever the batch holds, and they are the larger part
of the hash leg for a small batch. A prover that is behind proves each step's two legs, then one batch over all of them
(`30-ziren-batch.sh work step-0001 step-0002 ... mint`, the leaves in that order), publishes once, and attests each step in manifest order.

**Where a count comes from.** No script holds the number of stream transactions. Which stage segments share a transaction (the plan)
belongs to the stream contract: `PLAN_HASH` and `STEPS` are constants of its source (`contracts/poolv2/vendor/bridge-gen2/ZkShrinkStreamBatch.sol`).
`shape.json` does not hold the plan. `30-ziren-batch.sh` cuts the calls each way the tree's planner knows (`zkstream.py calls` with
`--one-segment-per-tx`, then without) and keeps only a cut whose plan hash is the contract's and whose step count is its `STEPS`.
`50-publish.sh` sends as many transactions as the calls file has lines and requires that number to be the deployed stream's own `STEPS()`
plus one; `PublishStream.s.sol` requires `STEPS()` to equal the number of step lines. With the stream as re-cut on 2026-12-27 (one stage
segment a transaction) that is ten transactions: `begin` and nine steps. With the packed stream before it, it was six.
The shrink proof does not depend on the plan: a proof cut for one stream is cut again for another from the same `zk/zk_shrink.bin`.

### Asking the gate before proving

A proof takes hours of machine time. `08-precheck.sh` stops a statement the gate would refuse before any is spent.

- For a relay step it calls `attestReflection` on the node with the proof verifier's code replaced, in that `eth_call` only, by code that accepts.
  The gate's own code then runs every other check. Nothing on chain changes. The node must take state overrides in `eth_call`
  (geth, reth, erigon, nethermind and anvil do).
- For a mint it repeats from reads what `bridgeMint` checks: the version and the chain binding, both roots are ones an attested step
  recorded (`knownBurnRoot`, `knownBitcoinRoot`: internal mappings, read by storage slot, with the layout checked against the gate's getters first),
  the memo count and each memo's hash, no burn minted before or named twice, non-zero units, the asset is listed, the escrow covers the batch,
  the pool's own rules (the note commitment is below its field order, a memo is empty or `MEMO_BYTES` long), and the gate holds what the batch moves.
  With `FROM` it then runs the whole call the same way as for a step, which also runs the token transfers and the pool's insert.
- `bridgeMint` reads neither the lane nor an anchor: burns an attested step recorded mint whatever the lane's state. The pre-check prints the lane's state and does not refuse on it.

Only the real proof shows the verifier's own answer: that the hash leg has settled the batch at the statement's place (`HashLegMissing`),
that the program key is one the verifier knows (`WrongProgram`), and that the BLS proof is valid for these public values (`InvalidProof`).
So `60-attest.sh` and `70-mint.sh` call the exact transaction with the real proof before they send it, and send nothing if it reverts.

### Gas for a mint batch

The gate pays a fee in a token with exactly `FEE_GAS` (500,000) gas for the token's transfer, reverts `LowGas` unless `FEE_FLOOR` (520,000)
gas is left at that point, and pays the sender instead when the token does not pay the recipient (`FeeRedirected`). A sender's gas limit
must therefore leave about 0.52 million gas for every mint that pays a token fee, on top of the mint's own cost.

- `08-precheck.sh` sizes a batch before it is proved: `MINT_GAS_VERIFY` (400,000) for the verifier, `MINT_GAS_TOKEN_FEE` (1,060,000) for each
  mint with a token fee, `MINT_GAS_PLAIN` (545,000) for each other mint. Those are the least gas limits measured for a one-mint transaction
  (1,051,205 with a token fee, about 1,008,000 a mint when every token burns its whole `FEE_GAS`, 541,382 with an ETH fee), rounded up.
  A batch sized over `TX_GAS_CAP` (16,777,216) is refused: about 15 token-fee mints fit one transaction, about 30 without a token fee.
  Set the variables from the gas tables (`tools/fork-gas`) when the gate or the gas rules change.
- `70-mint.sh` takes the node's `eth_estimateGas` for the exact transaction at the pending block, adds `MINT_GAS_MARGIN_PCT` (10) percent,
  never goes under the batch's budget above and never over `TX_GAS_CAP`, and calls the transaction once more with that limit before it sends.
  No limit is a fixed number.

## What was run, and what was not (2026-12-27)

- Unit and integration tests: `cargo test --release`, 16 tests.
- Eight consecutive real mainnet blocks (981,701..981,708): all steps passed the replay check, in one step, one block a step, two blocks a step, and cut inside blocks with `--max-step-inputs 2000` (34 steps).
  Every split ended on the same digest.
- One real-block step (block 981,701, 1,639,744 bytes of the input region), executor only, on the relay guests pinned that morning: the Ziren guest (ELF sha256 `d7b98984…7644`) ran 90,645,636 cycles; the SP1 guest (ELF sha256 `348a769a…ea45`) ran 133,131,365 cycles. Both committed the step's `pv.hex`.
- The same on the guests as re-keyed later that day (SP1 ELF sha256 `0ddbaec8…9bff`, Ziren `e4235b62…6771`): block 981,793 ran 136,229,314 SP1 and 94,008,191 Ziren cycles; block 981,794 (529,297 bytes) ran 26,020,121 and 21,215,323. Both guests committed each step's `pv.hex`.
- One step at the default limit (161 blocks, 249,089,984 bytes of the input region), executor only: Ziren 13,387,426,015 cycles, SP1 19,428,630,228 cycles. Both committed the step's `pv.hex`.
  Its blocks are not a mainnet chain: they carry the transactions of the eight real blocks, repeated, under new headers with an easy difficulty field.
  It shows that a step of that size runs in both guests. It says nothing about what proving it costs.
- `log` was tested against a stand-in node in the test process, with one real cross-out taken from a fork run of the gate
  (`tests/fixtures/fork-crossout.json`: the entries hash to the `crossOutHashAt(1)` that gate returned).
  In the round trip below it read three cross-outs from a gate on an anvil fork, and the entries hashed to that gate's `crossOutHashAt(3)`.
  **It was not run against a live Ethereum node.** No gate is deployed to read.
- The bitcoind source was tested against a stand-in node in the test process, and in the round trip below against Bitcoin Core 28.1
  on a private signet (69 blocks). **It was not run against a mainnet node.**
- Proofs and transactions: see the fork rehearsal below. Nothing was sent to a live chain.

### Fork rehearsal (2026-12-27)

Anvil forks of mainnet (chain id 1, `--hardfork osaka --gas-limit 16777216`). The bridge was deployed by the repo's deploy scripts
(`DeployHeaderRelay`, `DeployPoolV2`, `DeployBridgeGateGen2`) with the pinned verifiers and program keys, and the relay was fed real headers.

- Fork 1, commit `99ec9d1ae` (the relay before the packing, the six-transaction stream; relay guest ELF sha256 `348a769a…ea45` for SP1 and
  `d7b98984…7644` for Ziren). The step for block 981,701 (genesis 981,700) went through `pipeline/` from end to end: SP1 proof and
  BLS12-381 wrap, Ziren guest proof, a batch of one, the shrink proof, the stream published by a key that is not the deployer's
  (six transactions, 65,526,285 gas, the largest 13,953,702), then `attestReflection`, accepted by the unmodified gate (505,154 gas).
  `crossOut` reverted `LaneStale` before the attestation and passed that check after it. A changed byte in the BLS proof, in the branch
  or in the public values was refused, and so was the same step sent again. The step for block 981,702 then chained on it: one batch
  of two statements (both relay steps), published by the same outside key (six transactions, 65,528,794 gas), `attestReflection`
  510,118 gas. Before the batch was published every variant was refused `HashLegMissing`; after the step landed its own bytes were
  refused `StaleReflectionDigest`. The first run of that batch's proof died with signal 11 and no message; the same command run
  again passed.
- Fork 2, commit `4d7a15afb` (packed relay): deployed with the scripts' documented commands. The header figures above are its receipts.
  `DeployBridgeGateGen2` refused a genesis below the first retarget above the relay's checkpoint (981,792). No step was attested on it.
- Fork 3, the tree of `935c48640` with the re-keyed guests (relay guest ELF sha256 `0ddbaec8…9bff` for SP1 and `e4235b62…6771` for
  Ziren), the packed relay with the new anchoring rule and the ten-transaction stream. `crossOut` reverted `LaneStale` before any
  attestation. The step for block 981,794 (genesis 981,793) went through `pipeline/` from end to end: SP1 proof and BLS12-381 wrap,
  Ziren guest proof, a batch of one, the shrink proof, the stream published by a key that is not the deployer's (ten transactions,
  66,400,136 gas, the largest 10,386,948), then `attestReflection`, accepted by the unmodified gate (503,366 gas). `crossOut` passed
  the lane check after it. Before the batch was published every variant was refused `HashLegMissing`; once it was published a
  changed byte in the BLS proof was refused `InvalidProof` and a changed byte in the branch or the public values `HashLegMissing`;
  after the step landed its own bytes were refused `StaleReflectionDigest`.
  The step for block 981,795 (1,751,964 bytes; 111,798,613 SP1 and 82,633,915 Ziren cycles) then chained on it, in a batch of one of
  its own: published by the same outside key (ten transactions, 66,400,076 gas, the largest 10,386,732), `attestReflection` sent by
  the deployer's key (456,905 gas). The refusals were the same at each of the three points.
  What the two steps show, on the guests and the stream as pinned: the gate takes a first step, which opens the lane, and a second
  that starts from the first's digest; a step's hash leg can be a batch of its own; the account that publishes a batch and the
  account that attests need not be the same; and a full-size block is proved in both legs on one machine of 251 GB (peak 99.7 GiB
  for the SP1 leg, 143.7 GiB for the Ziren guest proof).
  What they do not show: both steps ran on real mainnet blocks, which hold nothing addressed to this gate, with the cross-out log
  empty. No cross-out was taken in, no note was created, no burn was read and nothing was minted. The round trip below does those.

### Round trip on a private signet (2026-12-27)

A fourth chain, made so that a person's own transactions could be mined: an anvil fork of mainnet (chain id 1) with the pool deployed
by the unchanged `DeployPoolV2`, and a header relay that follows a private signet (Bitcoin Core 28.1, `-signetchallenge=51`, no peers)
instead of mainnet. The relay and the gate were deployed by copies of `DeployHeaderRelay` and `DeployBridgeGateGen2` in which only
constants were changed: signet's proof-of-work limit (the relay's one immutable) and the pinned checkpoint. The gate's creation code
was the real build's, and its deployed code was byte-identical to fork 3's gate. Those copies are not in this repo. The guests,
the pins, this tool and `pipeline/` were the same bytes as on fork 3.

- Step A: signet blocks 4,041..4,050 in one step, read from Bitcoin Core by the `bitcoind` source, a batch of one.
  `attestReflection` 494,688 gas. `crossOut` reverted `LaneStale` before it and passed that check after.
- A person's wallet (`dapp/pool-v2/wallet.js` and `btc-envelopes.js`, unchanged, called from a Node script) deposited ETH and USDT,
  then crossed out 10,000,000 units of ETH and 100,000,000 of USDT to its own Bitcoin key (`crossOut`, about 4.89M gas each).
  Its block-time check (`crossoutMintReasons`) held a mint back until the rule allowed one. Its mints (commit and `0x6F` reveal) were mined in signet block
  4,108, its burns (commit and `0x2B` reveal) in block 4,109: the ETH note whole, the USDT note with a fee of 1,000,000 units to a
  third address.
- `log` read the cross-outs from the node. `relay` wrote step B (blocks 4,051..4,108, 58 blocks in one step, which takes in the
  cross-outs and reads the mints) and step C (block 4,109, which reads the burns); `mint` wrote the statement for the two burns.
- One batch of three statements (B, C, the mint): published by a key that is not the deployer's (ten transactions, 66,397,376 gas,
  the largest 10,386,948). `attestReflection` for B 482,956 gas (the gate's attested cross-out count went from 0 to 3), for C
  469,704 gas. Then `70-mint.sh`: `bridgeMint` for the two mints, 1,337,715 gas (estimate 1,876,588, limit sent 2,064,246), no fee
  redirected to the sender. The gate's escrow went to the pool, the third address received its USDT fee, and the wallet's own scan
  found both new pool notes.
- Refused, as they should be: `bridgeMint` with the real proof before the batch was published (`HashLegMissing`); before the burns'
  step was attested (`UnknownBurnRoot`, both with nothing attested and with B attested but not C; `70-mint.sh` printed the name and
  sent nothing); the same mint sent again (`AlreadyMinted`); step C before step B (`StaleReflectionDigest`). A third burn asked for
  2,000,000 units from a note of 1,000,000: `mint` refused to write a statement for it, alone and beside the two honest burns, so no
  proof exists and its units stay in the gate. The wallet does not build such a burn; it was made with `rawDest` for this test.
- Cost of the small statements on the shared 128-core box, six leg proofs side by side: SP1 leg 393 to 407 s and 33 to 36 GiB each,
  Ziren guest proof 457 to 841 s and 44 to 46 GiB each, the batch proof of three 379 s, the shrink 1,514 s. The shrink is the fixed
  cost of a batch whatever it carries.

What it does not show: the signet's blocks are a few kilobytes, so a cross-out mint or a burn inside a full-size block was not
proved; the two-hour wait of the block-time rule was skipped by stamping six signet blocks two hours ahead, which Bitcoin's rules
allow; the person's Ethereum transactions were sent from a test key on anvil, and the USDT came from an impersonated holder.

- Still not run: partial and `log` steps on a chain; a publication carried on with `--resume`; a batch of more than three
  statements; a mint batch of more than two mints; a mint that carries a memo; anything on a live chain.
