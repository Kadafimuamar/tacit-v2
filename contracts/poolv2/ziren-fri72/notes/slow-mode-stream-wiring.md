# Slow mode's stream: wiring, deploy and feeding

`notes/dual-mode.md` is the design note for the pool's verifier `DualMode` (`src/DualMode.sol`): the proof forms, the switch,
security, gas per spend. This note covers the contract behind a slow-mode batch: what `DualMode` asks of it, how a batch id
reaches it, its records, its deploy and how a proof is sent to it. Paths are relative to `contracts/poolv2`, except those
under `tools/` and `repro/`.

## Terms

- **Batch program**: the fri72 guest (`ziren-fri72/guest`, logic in `ziren-fri72/core`). It checks each spend's garnish v2
  packet against the spend's eight public words and commits one 32-byte **batch id**. **Digest**: SHA-256 of those bytes.
- **Stream**: `ZkShrinkStream` (`vendor/zk-stages-4e76d7aa8/src/zk/`, on `ZkStreamBase`). It checks one Ziren zk shrink proof of
  the batch program over ten transactions, `begin` and `step` 0 to 8, and then holds `verified[digest]`.
- **Stage**: one of six verifier contracts, S0 to S5, that the stream calls. A stage runs in **segments**: S2 in two, S5 in four
  (a contract each, behind the router `ZkWhirStage`), the others in one. Ten segments, one a transaction.
- **Chunk**: the proof bytes of one transaction. **State**: `digest || ctx`, returned by one transaction and given to the next;
  `ctx` is the stages' carried data. **Leg**: the `ZirenBlockVerifier` (`src/`) `DualMode`'s constructor creates over the stream.

## What DualMode and the stream ask of each other

The slow proof's form and what `DualMode._slow` checks are in `notes/dual-mode.md`. The stream stands in for the on-chain
garnish check of a spend, not for the BLS check: until `fastOff` is set, `_slow` also has the BLS verifier check the proof's
512-byte tail. `test/reference/Hardened72.sol` is a test reference, not deployed: the branch check alone, profile word `v1`.

- `DualMode`'s constructor takes the stream and a code hash, reverts `WrongRuntime` unless the stream's code hash is that
  non-zero value, and creates the leg. It compares with its own argument: `DualMode` holds no pin for the stream.
- The leg's constructor reverts `BadEntry` for a stream with no code, a first byte `0xef`, or code that can reach DELEGATECALL,
  CALLCODE or SELFDESTRUCT, and records the stream's code hash. The scan reads the stream's code, not the stages'.
- The leg's `verify(publicValues, proof)` calls `stream.verify(proof, sha256(publicValues))` and answers false if that reverts.
  The stream's `verify` ignores its first argument and returns `verified[digest]`.
- The stream has no reference to the pool, `DualMode` or batches, and no owner, setter, caller check or payable function.

## The batch id, end to end

1. The guest reads a header (`DualMode` address, pool address, chain id, count) and each spend's eight words and packet, checks
   every packet, and commits 32 bytes: `id = keccak256` of six 32-byte words, `PROFILE`, chain id, `DualMode` address, pool
   address, count, root (`core/src/relation.rs` `batch_id`). `PROFILE` is `keccak256("Tacit/PoolV2/FRI72/v2")`. The root folds
   the leaves with `keccak256(0x01 || left || right)`, an odd last node paired with itself.
2. The proof's public values carry the digest. For the checked-in proof: `sha256(0xdc57b7a9...c327) = 0xe60b9794...91f8`, the
   `digest` of `ziren-fri72/ziren-proving-run/packets-n3/fixture.json` and the digest its `begin` names.
3. `begin(chunk, digest)` runs S0 (`ZkStatementStage`). S0 builds the 248 public values that are the statement for `digest`:
   its 32 bytes, the program key digest (`zkm_vk_digest`) and recursion key root (`vk_root`) S0 holds as immutables, two flags,
   the Poseidon2 root digest over them, zero elsewhere. It reverts `NotStatement` unless both copies in the chunk are exactly
   those, and observes them into the transcript it hands on. Every later segment is given the same `digest`; the last one's
   transaction sets `verified[digest]` (see Records).
4. `DualMode.publish(pool, leaves, receipt)` folds the leaves and forms `id = idFor(pool, count, root)`, which is
   `keccak256(abi.encode(PROFILE, block.chainid, address(this), pool, count, root))`: the same six words. It reverts
   `WrongRuntime` if the stream's code hash is not the recorded one and `Unverified` unless the leg answers true for the 32
   bytes of `id`. Then it sets `accepted[id]`. The stream ignores `receipt`, so it can be empty.

So a batch publishes only at the `DualMode` address, on the chain, for the pool, with the count and the leaf order that a
settled proof of the pinned program committed. Assumed: collision resistance of SHA-256 and Keccak-256, and the soundness of
Ziren and of the stages. That the public values carry SHA-256 of the committed bytes is Ziren's behaviour; the tree shows it for
the one checked-in proof. `DualModeReal.t.sol` publishes that proof's batch: `idFor` equals the committed bytes; another
verifier address or pool, or a changed, swapped or dropped leaf, reverts `Unverified`; S0 refuses another program's real proof.

## Records: why a wrong chunk neither blocks nor forges a run

`ZkStreamBase` has two mappings, `recorded` and `verified`. It writes only `true` into them and never clears an entry.

- `begin(chunk, digest)` runs the first segment on an empty `ctx`, returns the state and records
  `keccak256(abi.encode(digest, 0, keccak256(state)))`.
- `step(k, state, chunk)` reads `digest` from the first 32 bytes of `state`, reverts `BadState` unless the key of `(digest, k,
  keccak256(state))` is recorded, runs the next segment on that `ctx` and records the returned state under `k + 1`. The last
  step reverts `Rejected` unless the segment returned `ZkCtx.ACCEPT`, then sets `verified[digest]`.
- Before a segment runs, the chunk must have the plan's length for that transaction (`BadChunk`) and every field unit in it
  must be below the prime `0x7f000001` (`BadField`). A segment that refuses reverts the transaction, which then writes nothing.

Blocking: a step does not use up the record it starts from, so anyone can step a recorded state, any number of times, in any
later block. Sending the honest chunk first only does the sender's step: the sender's transaction repeats it and returns the
same state. Sending another chunk gives a revert or adds a record of its own. The honest state's record stays, so anyone who
holds the remaining chunks can finish a run that stopped part way: the state a step needs is what the call before it returns.

Forging: `verified[digest]` is written in one place, after the last segment returned `ACCEPT`. That transaction starts from a
recorded state, every recorded state was returned by a transaction whose segment did not revert, and the chain starts at a
`begin` in which S0 found the statement for that `digest`. A key binds the digest, the position and every byte of the state.
That ten accepting segments mean a valid proof is the stages' soundness, assumed above.

`ZkStreamPlan.t.sol` holds this on two real proofs, the pool's and the bridge batch guest's. Each stream is offered the other
proof's chunks: one passes its own transaction (step 2: S2's second segment hands the opened values on as a claim) and is
refused at the next, no mixed run settles, and the honest run settles after each attempt. The batch guest's stream, the same
`ZkStreamBase`, is also sent wrong states, indices and chunk lengths at every step, and every transaction twice.

The plan is generated into `ZkShrinkStream.sol`: `_plan` fixes each transaction's chunk length, its one segment and where its
field units lie. `SHAPE_HASH` is `keccak256(tag, planHash(), S0.shape(), ..., S5.shape())`; `shape()` hashes a stage's
constructor parameters, S0's with the program key digest. The stream's constructor reverts `BadShape` unless its six stages
hash to the `SHAPE_HASH` compiled into it, so the stream's source names the program.

## Deploy

`script/DeployPoolV2.s.sol` is the one deploy path. It lands the stream's stack first (`_land2Zk`, through `script/ZkStack.sol`),
then the hashers, the BLS verifier, the garnish, `DualMode` (given the stream and `stream.codehash`) and the pool.

`ZkStack._landZk` lands the stack, seventeen contracts for the pinned fixture, through the CREATE2 factory
`0x4e59b448...956C`: S0, S1, S2's data contracts (the machine table and each chip program that is not empty), S2, S3, S4, S5's
four segments, S5's router, the stream. The salt is `keccak256(abi.encode("Tacit/PoolV2/SlowMode", "v1"))` and the fixture
`ziren-fri72/ziren-proving-run/packets-n3` (`SlowModePins`). A constructor argument is read from the fixture's `fixture.json`,
or is the address of a contract landed before, or S1's `carryBytes()`, or the literal `GKR_BETA_SEED_DIM = 3`. An address is
taken from `keccak256(0xff, factory, salt, keccak256(init code))`: it names the creation code and the arguments, and so what
the constructor wrote to storage. The stream holds the six stage addresses as immutables and S5 its four segments', so the
stream's code hash fixes every stage.

Checks. They run in the deploy script, off chain, except where a constructor is named:

- `ZkStack._land2`: the factory has code and answers the predicted address, which then has code; a contract it deploys has at
  most 49,152 bytes of init code and 16,777,216 gas by the script's own estimate (chain 31337 can switch these two off).
- `ZkStack._whir` and `_stream`: the router names the four segments just landed; S0's `zkmVkDigest()`, `vkRoot()` and
  `VK_ROOT_HASH()` are the fixture's; `stream/shape.json` has a non-zero `packet_bytes` (nothing else of that file is read).
- Constructors: `ZkWhirStage`, the four segments have one shape; `ZkShrinkStream`, `BadShape`; `DualMode` and the leg, as above.
- `DeployPoolV2.streamIsPinned`: the stream's code hash is `ZK_STREAM_CODEHASH`; on chain id 1 its address is `ZK_STREAM` too,
  because the same code made by other init code could hold `verified` records that no proof made, at another address.
- `DeployPoolV2.heldToGuestPin`: S0's program key digest and recursion key root are those of `slow-mode/guest-pin.json`.
  `heldToCodePins`, chain id 1 only: `DualMode`'s and `ZirenBlockVerifier`'s creation code hash to `script/CodePins.sol`.
- After the broadcast, `_checkDual`: the leg is this build's `ZirenBlockVerifier`, its `SHRINK` is the stream and its
  `SHRINK_CODEHASH` the stream's code hash. `smokeDual`: a slow branch to a batch never published is refused.

`DualMode` lands through CreateX's CREATE3, so its address does not name its arguments: the stream of a deployed `DualMode` is
`DualMode.slow().SHRINK()`. With S2's machine table and chip programs in data contracts, every deploy transaction is within
both limits (`test_deployLimits`, `test_dualDeployLimitsAndIdempotent`).

## Feeding a proof

- Anyone can send `begin`, each `step` and `publish`. Order: `begin`, `step` 0 to 8, each with the state the transaction before
  it returned, then `publish(pool, leaves, "")`.
- Gas, measured 2026-12-27 on a build of this tree: the largest of the ten transactions uses 10,386,828 gas, the ten together
  about 66.4 million; the cap is 16,777,216 a transaction. The tests hold every transaction under the cap by Foundry's count,
  which depends on the Foundry version (`BridgeGen2Export.t.sol`). For `publish` see `notes/dual-mode.md`.
- Nothing on chain pays the sender of these transactions. A spend's `fee` goes to the `relayer` its `extHash` binds when the
  spend is transacted, whoever submits it, in either mode (`DualModePool.t.sol` `test_relayerPaidWhoeverSubmitsBothModes`).

Not exercised: the one checked-in proof of the batch program is a batch of three, and no test streams a batch of another
size. It commits the id for the chain (31337), verifier and pool its `batch.json` names (the verifier under the key
`hardened72`); the tests put `DualMode`'s code and storage at that address (`vm.cloneAccount`) to publish it. No batch has
been proved for the addresses of a landing. One needs the guest's input for that chain id, `DualMode` address and pool address
(`tools/pool-v2/slow-batch/gen_input.py`; `test_reproveContext` prints a landing's addresses), the pinned ELF
(`slow-mode/guest-pin.json`), since S0 refuses a proof of another program, and a zk shrink proof whose packet has the pinned
shape (`zkstream.py check`). The proving recipe is `repro/REPRODUCE.md`, section 5.

## Tools

- `tools/bridge-gen2/e2ezk/zkstream.py` (`plan`, `sol`, `calls`, `check`, `recut`): `--one-segment-per-tx` makes every segment a
  transaction of its own. A calls file must be cut with the flag the stream's source was generated with.
- `tools/pool-v2/gen-pool-stream.sh`: writes `ZkShrinkStream.sol`, the fixture's `stream/calls` and the two `SHA256SUMS`.
- `tools/pool-v2/pin-pool-stream.sh [--write]`: checks, or writes, `ZK_STREAM`, `ZK_STREAM_CODEHASH` and `pins-dual-v1.json`
  against a landing in forge's own EVM. Run it after a change to the stream, the stages, the fixture or the compiler settings.
- `tools/pool-v2/vendor-zk-stages.sh`: moves the vendored folder to another zk-stages commit; an edit made here is not carried.
- `script/PublishStream.s.sol`: sends a calls file to a deployed stream after running every call locally; on chain id 1 only
  to one of the suite's two pinned streams. It does not send `publish`. `slow-mode/stream-local.sh`: the same, chain 31337 only.
- `test/slow/BridgeGen2Export.t.sol` (`BRIDGE_GEN2_EXPORT=<name> BRIDGE_GEN2_GUEST=pool`) writes the ten transactions and the
  state under `slow-mode/`; `tools/bridge-gen2/anvil-gas.py` sends them on a local anvil and prints each receipt's gas.

## Files

- `vendor/zk-stages-4e76d7aa8/`: `contracts/starfish/src/zk` of zk-stages commit `4e76d7aa8`, except three files:
  `ZkShrinkStream.sol` (generated here) and two hardening edits (`ZkZerocheckStage.sol`'s machine check, `lib/ZkJagged.sol`
  `offsetEqSum`'s bounds). `SHA256SUMS` lists the files as they are here. `foundry.toml` builds this folder alone with via-IR.
- `slow-mode/pins-dual-v1.json`: every contract `DualModeRealTest` lands (name, address, init code hash, code hash). Rows 0 to
  16 are the stream's stack, the same on every chain; the rest are test addresses. `slow-mode/pins-bridge-batch-v1.json`: the
  bridge batch stream's stack, which has the same S1 to S5. `slow-mode/guest-pin.json`: the batch program's ELF hash and keys.
- `ziren-fri72/ziren-proving-run/packets-n3/`: the pinned fixture, the checked-in proof's `stream/calls` and its `batch.json`.
- `test/slow/DeploySlowMode.sol`: the tests' landing, not a deploy path. `ZkStageHardening.t.sol`: S2 refuses a malformed
  machine table.
- `test/slow/ZkStreamPlan.t.sol`: one segment a transaction, the planner's bounds, what the stream refuses, `BadShape`.
- `test/slow/DualModeReal.t.sol`: the real proof through `DualMode`; holds `pins-dual-v1.json` to its landing.
- `test/slow/SlowModeReal.t.sol`: the real proof read through the reference's leg; `begin` binds the digest; the deploy limits.
- `test/slow/DualModePool.t.sol`, `test/DualMode.t.sol`: `DualMode` over a stand-in stream. `SlowModeFake.t.sol`,
  `SlowModeFees.t.sol`, `test/Settlement.t.sol`: the reference over one; the fees test takes the stream's gas as a typed constant.
- `test/DeployPoolV2.t.sol`: the stream pins, a look-alike stream, S0's guest pin. `test/audit/AuditEntryScan.t.sol`: the scan.
