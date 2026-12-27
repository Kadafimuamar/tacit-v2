# The gate program: opening a Taxis lock for its redeemer

This document is the design of the gate program that opens a Taxis lock for its redeemer (kind 1 by a signature, kind 2 by a hash key): `taxis/gate` holds the program, with the handoffs walked inline, in a Sepolia build (the default) and a mainnet build (`--no-default-features --features mainnet`, pinned in `gate/mainnet-pin.json`), `TaxisPool` and `TaxisWeGate` record the burn it reads, and no code in this repository implements the recursive `eth-chain` program of §4. It follows `DESIGN-open-listing.md`, whose pool fixes every lock's statement.

## 1. What is fixed, and what the gate must prove

Every share of a lock is encrypted to: a valid SP1 Groth16 proof, under the ceremony's key, exists for the public
inputs `[gateVkey, gateDigest(seed), 0, VK_ROOT, proofNonce(seed)]` (`DESIGN-open-listing.md` §2, from
`STATEMENT-v2.md`, the BLS12-381 key; `ceremony-phase2/STATEMENT.md` is its BN254 predecessor, v1). So the gate program commits exactly the statement bytes

    S = "tacit-taxis-statement-v2" ‖ u32 1 ‖ u32 60 ‖ u64 chainid ‖ pool (20 bytes) ‖ seed (32 bytes)

and nothing else. Whoever holds an accepting proof for those values can decrypt every share and take the lock's
coins. The gate must therefore accept only when, from its private inputs:

1. **Ethereum, finalized:** a light client reaches a finalized execution state root of the chain `chainid` names,
   starting from an anchor pinned in the program (§3).
2. **The burn:** in that state, the pool's storage slot `redeemKeyOf[seed]` holds a nonzero key `K` (account proof
   of `pool`, then storage proof of the slot).
3. **The redeemer:** a BIP-340 signature by `K` over `sha256("tacit-taxis/open/v1" ‖ S)`.

STATEMENT.md makes `taxis-gate` one program for every kind, so this is its kind 1: it reads `S`, and for kind 1
runs these checks.

Without (3) anyone could build the proof from public data once the burn is final, and race the redeemer for the
coins. With (3) only the holder of `K` can.

### Kind 2: a versioned lock and a hash key

Kind 2 (`taxis_gate_core::check_burn_v2`) is for locks that carry a version and a horizon:

- `S = tag ‖ u32 kind = 2 ‖ u32 len = 70 ‖ u64 chainid ‖ pool ‖ seed ‖ u16 lockVersion ‖ u64 horizon`. The version
  names what the lock rests on and the horizon the date from which it is at risk. The gate enforces neither: a late
  redeemer must still be able to open, and refusing would strand coins and protect no one. They sit in `S` so that a
  lock describes itself, and so that a maker's tool can refuse to share into a lock whose version or horizon it does not
  accept.
- Checks 1 and 2 are kind 1's.
- Check 3 is a hash: the slot holds `K = sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)` and the redeemer shows `r`. `K` is
  public from `redeem` until the lock is open, and as a hash it tells an observer nothing about `r`, whatever the
  observer can compute. `S` is inside the hash, so a key made for one lock is no key for another, and `r` can be derived
  per lock from the wallet's seed.
- A slot written for one kind never opens a lock of the other: both directions are tested.
- The contract that records `redeemKeyOf[seed]` stores `K` as 32 opaque bytes for this kind (a hash has no curve check).

The program is one for every kind: its input names the kind, and the statement `S` it commits names it again. A new kind
is a new program version and a new vkey.
In code: the checks and their tests (`gate/core/tests/burn_v2.rs`, against a real proof from anvil whose statement and key
an independent script encodes), the dispatch between the kinds (`Burn::check`, `gate/core/tests/burn_dispatch.rs`), the
program, the host (`gate/burn` reads the pool's kind and its burn from the node and checks it natively;
`gate/burn/tests/read_burn.rs` runs that against real node proofs) and the recording contract (`TaxisWeGate.redeemCommit`).
The mainnet build of the program and its vkey are pinned in `gate/mainnet-pin.json` (`GATE_VKEY_PIN` in the deploy scripts), and
`gate/build-mainnet.sh` rebuilds both from source. Both are set there, and the deploy scripts hold the same key. After a
change to the program or to `gate/core` the pins are set to null and the scripts' to zero, and the deploy scripts refuse a
real chain until the new build's key is written. A proof over a live mainnet pool is not in this repository.

**The witness is as secret as the lock's key.** Anyone holding the signature can run the gate and open the lock.
The redeemer proves the gate on its own machine, to the end: core, compress, and the Groth16 wrap with the
ceremony's key and the lock's nonce (`with_proof_nonce`). The signature never goes to a prover network. A network
could not finish the proof anyway: it wraps with Succinct's key, which no lock accepts. §4 keeps the gate small.

## 2. Where the pool records the burn

`TaxisLocks.burn` stores a burn's key in `locks(outputKey).redeemKey`, but a pool does not call it (a pool's `redeem` does
not touch that record), and `TaxisLocks`' address sits in the pool's code as an immutable, not in storage. Reading it
would mean proving the pool's code. So the pool records the key itself, by seed:

- `seedOf[outputKey]`, written by `list`;
- `redeemKeyOf[seed]`, written by `redeem` (once: a lock burns once). `redeem` refuses a key that is not the
  x-coordinate of a point: no BIP-340 signature can be by it, so the gate could never open that lock, and about half
  of all 32-byte values are such keys.

The gate then reads one slot of one account: `pool`, the account named in its public values, at
`keccak256(seed ‖ uint256(7))` (mapping slot 7, pinned by `test_the_gate_slot`). The slot is a program constant.

This trusts the pool's code to write the slot only on a real burn. The makers checked that code before sharing:
the pool's address is in every lock's statement.

## 3. Trusting an Ethereum state

**Choice: the sync-committee light client**, `helios-consensus-core` 0.12.1 (the code `contracts/sp1/eth-reflection`
runs, one release on: 0.11.1 reads light-client data only up to Fulu, and Sepolia has run Gloas since epoch 353,024;
`sp1-helios` upstream moved to 0.12 too). The program (`taxis/gate/program`) pins, as constants, never inputs:

- the chain id, `genesis_validators_root` and the whole fork schedule (one build per chain: a Sepolia gate and a
  mainnet gate have different vkeys);
- a weak-subjectivity anchor: one finalized checkpoint's block root and slot. The program checks the prover's
  light-client bootstrap against it with `verify_bootstrap` (the header hashes to the root, and the sync committee
  is proven in that header's state), so the starting committee comes from the anchor, not from the prover.

From the anchor, every sync-committee handoff (one per ~27 hours, ~320 a year) leads to the committee that signed
the finalized header at or after the burn.

**Trust this adds.** 2/3 of a 512-validator committee signing a false header could open every lock. Sync-committee
signatures are not slashable today, so that is a bribe, not a stake, and it is the same assumption eth-reflection
and the Bitcoin side already make for Mode B. The value it can reach is the whole pool.

## 4. Two programs, so the redeemer's part stays small

- **`eth-chain`** (public, any prover): walks committee handoffs from the anchor and verifies a finality update.
  It commits `(anchor, finalizedSlot, executionStateRoot, committeeRoot)`. Each proof verifies the previous one
  (recursion with its own vkey passed in and committed), so a proof for today costs one step, not every step since
  the anchor. Its inputs are all public, so anyone may produce and publish its proofs: a keeper, Tacit's prover box,
  the Succinct network.
- **`gate`** (the redeemer, locally): verifies one `eth-chain` proof whose vkey is pinned and whose anchor is the
  pinned anchor, then the account and storage proofs against its `executionStateRoot`, then the signature. A few
  hashes, two MPT proofs, one BIP-340 verify, one recursive verify.

`gateVkey` therefore pins `eth-chain`'s vkey too. Both freeze with the first lock.

The program in `taxis/gate/program` (Sepolia) has no recursion: it walks the handoffs inline from its anchor.
Its host (`taxis/gate/host`) fetches the bootstrap, the handoffs, the finality update, the execution header and the
burn's proofs, checks all of it natively with the same code, then runs the program. With `--save` it also writes
those inputs to a file, without the burn's secret, and with `--load` it proves from such a file with no node (§5).
An `lc-check` build of the program stops after the light client and commits the finalized slot and state root
instead of `S`: it tests the light-client path on live Sepolia before any pool is deployed there, and its vkey opens
nothing.

**Where the handoffs come from.** Beacon nodes serve light-client updates for a limited window, not from genesis.
A gate anchored long ago needs every handoff since its anchor, so someone must keep them: they are public and signed,
so any archive will do, and a wrong one is refused. `eth-chain`'s recursion removes the need: its latest proof
stands for every handoff before it.

## 5. The hard problem: a frozen program against a changing Ethereum

A lock's statement cannot change, so its gate cannot be upgraded. Ethereum's consensus formats do change:

- fork versions enter every signing domain;
- the light-client header and the positions of `finalized_checkpoint` and `next_sync_committee` in `BeaconState`
  move when the state or the block body is restructured.

A fork has changed these formats once, on a testnet. **ePBS (EIP-7732) is live on Sepolia as Gloas** (epoch 353,024,
fork version `0x90000076`) and has a planned date on mainnet (epoch 505,600 in `eth-clients/mainnet` at its commit
3a84741ff9 of 2026-12-18), which the mainnet build does not pin (below). In Gloas the light-client header no longer carries the execution payload: it
commits to an `execution_block_hash`, and the state root comes from an execution header (RLP) that must hash to it.
The gate takes that header as a witness and checks the hash. A gate built on helios 0.12.1 therefore already reads
Gloas, so mainnet's Gloas does not end it, provided the mainnet fork ships the format Sepolia runs.

**What the program follows.** Three kinds of change do not end a gate:

- *Gloas itself, whenever it comes.* Gloas changes the formats the light client reads, so the walk has to know the
  epoch it began at. A build for a chain where Gloas is history pins it (Sepolia: `chain::GLOAS` in
  `gate/program/src/shared.rs`). The mainnet build pins neither the epoch nor the version, because a planned date can
  move and a build that carried the wrong one would open nothing from that epoch on. It works in two ways and needs
  no date for either:
  - *Until Gloas, with no witness.* Every update and the finality update must be signed, by two thirds of its
    committee, under the last version before Gloas (`chain::BEFORE_GLOAS`, Fulu's). A committee signs under the
    version of the slot it signs at, and never under the old one once Gloas has begun, so a header signed this way,
    and the finalized header older than it, are from before Gloas and are read in the earlier format.
  - *From Gloas on, with a fork witness* (`ForkWitness`, the host's `--fork-witness <file>`). The chain's own state
    says when Gloas began. The witness is one header signed by two thirds of a committee the walk holds (its current
    one or the next) and the Merkle branch of `fork` in that header's state, at the place a Gloas state keeps it
    (`taxis_gate_core::FORK_INDEX`): `{ previous version: Fulu's, current version, epoch }`. The upgrade to Gloas
    writes exactly that into the state. From there on the walk holds the epoch and the version as a build that pins
    them does. Nothing vouches for a witness and nothing needs to: a header two thirds of the committee signed is the
    chain's, and its state says what it says. The witness is the same for every lock and every proof: it is made
    once, by anyone, from public data (`gate/fork-witness.mjs`), and a saved input carries it.
- *A fork after Gloas that changes only the version.* The redeemer names each such fork, oldest first, by its epoch
  and version (`GateInputs.later_forks`; the host reads them from its consensus node's
  `/eth/v1/config/fork_schedule`). The program checks every update and the finality update under the version in force
  at that signature's slot (`schedule`). Nothing vouches for the list and nothing needs to: the fork version is inside
  what a sync committee signs, so under any other version the tracked committee's signature does not verify, and a
  wrong list opens nothing. The list has no length limit; a longer one costs only the redeemer's own proof. A walk
  that knows no Gloas takes no such list: later forks follow Gloas.
- *A fork that adds fields to the execution header.* From Gloas on the finalized header commits to an execution block
  hash. The program takes that block's header as bytes, checks that they hash to it, and reads one thing: the fourth
  item of the list, the state root, which every header has had (`taxis_gate_core::execution_state_root`). Fields a
  later fork appends are hashed with the rest and never read.

**What it assumes.** Every header after Gloas is read in the Gloas format. So the program assumes that a later fork
keeps the light-client header as Gloas has it, keeps the positions in `BeaconState` and in the block body that the
finality, next-committee and execution proofs are checked at, and keeps the sync committee and its signature scheme.

It assumes the format of the execution state too. The slot check (`check_slot` in `gate/core/src/lib.rs`) verifies
two Merkle-Patricia proofs, whose nodes are hashed with keccak-256: the pool's account under the header's state root,
at the path `keccak256(pool)`, as the RLP of its nonce, balance, storage root and code hash; then the slot under that
account's storage root, at the path `keccak256` of the slot's key (`redeem_key_slot`). The execution header's hash is
keccak-256 over one RLP list, and the state root is that list's fourth item (`execution_state_root`). A fork that
changes the state tree (a verkle tree, a binary tree), or the way a block's hash is made, ends the gate from that
fork on, even if every consensus format stays: the program checks no proof of another tree.

These are assumptions about forks that do not exist yet, not something the program proves. A fork that breaks one is
not followed. The program still proves any state from before that fork, forever. But the host builds a proof from
what its nodes serve at the time: the latest finality update, and the proofs at that block. After the fork those are
in the new formats, and the program refuses them. So a lock **burned before that fork** stays openable only if its
holder saved the program's inputs before the fork:

    taxis-gate-host inputs --consensus-rpc <url> --execution-rpc <url> --pool <pool> --seed <seed> --key <file> --save <file>

The file holds everything the program reads except the burn's secret (kind 1's signature, kind 2's `r`), in the
program's own input format (`gate/core/src/saved.rs`). Nothing is written unless the program would accept the inputs
at that moment, so the proofs in the file show the burn in a finalized state. Later, `--load <file> --key <file>` in
place of the two nodes puts the secret back, replays the same checks natively and proves, with no node and at any
time: nothing in the inputs is compared with the clock. Holders should save right after their burn is finalized, and
keep the file private: it opens nothing without the key, but it names the pool and the lock. A holder who did not
save needs the light-client data and the state proofs from before the fork, from an archive, and tooling this
repository does not have. A lock burned after the fork does not open. Such a fork is announced months ahead; holders
redeem or save before it, and a new gate takes the locks made after.

**A sync period in which nothing is finalized.** helios moves the walk's committees only on an update whose
finalized header is in the right sync period: the walk's own period to learn the next committee, the period after it
to hand off. If the chain finalizes nothing in a whole period (256 epochs, about 27 hours), there is no such update,
and every later input is signed by a committee the walk does not hold: helios alone stops there for good. Ethereum
goes on after such a period, so the program does too (`Walker::update` and `Walker::cross` in
`gate/program/src/shared.rs`).

The update of such a period still shows the step, and helios still checks all of it: two thirds of a committee the
walk holds signed its attested header, and that header's state names the next committee. The walk keeps the last such
update as a pending step and changes nothing yet:

- *Learn.* The walk knows no next committee (as at the anchor) and the update's attested header is of the walk's own
  period. The step: the update's next committee becomes the walk's.
- *Hand off.* The walk knows its next committee, helios did not hand off, and the update's attested header is of the
  period after the walk's. The step: the known next committee becomes the current one, the update's becomes the next,
  and the attested header marks the walk's new period.

The step is taken only when an input needs it. That is an update, a fork witness or the finality update, signed by
two thirds, whose signature is of the first sync period helios refuses for the walk as it stands: the period after
the walk's when it knows no next committee, two periods after when it knows one. Every other input is checked by
helios alone, as before. So on a chain helios alone can follow, the walk's light-client store is helios's own after
every input, and so is the head. This holds in the first minutes of every sync period too, when the node's update of
the new period has no finalized header of that period yet: the update is taken, the step it shows is kept, and no
input needs it. A pending step is for the walk it was checked against. It is dropped once helios itself has handed
off, or has learned the next committee. Of several updates that show a step, the last is kept.

What is not asked for is a finalized header inside the update's own period. Such an update carries an older finalized
header with its proof, or none: nodes serve both, and the program takes both.

**What the step rests on.** The prover chooses when to take the step: at any handoff, not only after a period that
finalized nothing. The program cannot tell such a period from an update with its finalized header left out, and the
real update of a period's first epochs has none of its own period either, only one of the period before. So from this
version on a committee is handed on by 342 signatures over a header that names it, with or without a finalized header
in that period; before, the header's state also had to hold a finalized checkpoint of the same period.

- With fewer than 342 keys of every committee the walk can come to hold, nothing is gained: no head is reached that
  an accepted input did not prove final.
- With 342 keys of one held committee, nothing is gained either: one forged finality update already gave any head.
- What is wider: a header that two thirds signed on a branch that split off before the signed header's own period
  began (the next committee is drawn at that boundary, from randomness about one epoch older) and never finalized can
  carry the walk onto that branch's committee, which is not the chain's. Its members are still validators drawn at
  random, and the walk still returns only a header proved final under them, so a loss needs 342 of that committee to
  sign falsely.

**The head after such a handoff.** A header taken by a handoff is not finalized. It marks the walk's period and is
not a head on that ground. The head a burn is read from is always a header whose finality branch helios checked in a
header two thirds of a held committee signed (`walk_from`):

- While the walk still holds the header a handoff took, because nothing newer has been finalized, the head is the
  finalized header the finality update itself names. It may be older than the handoff's header. It may be that very
  header, once the finality update proves it final. A finality update that names no finalized header gives no head.
- Otherwise the head is the newest finalized header helios took, as before.

Either way the head must be past the anchor. A finality update or a witness that follows a handoff must be attested
after the header the handoff took. On one chain it is, as soon as a block follows that header.

**The limits that remain.**

- *Two thirds, always.* The walk moves only on an update, a finality update or a witness that two thirds of the
  committee signed, and refuses anything less. Before Gloas is known this is what shows a header to be from before
  Gloas, so it is a rule of the program and not a setting. If under two thirds of a committee sign every header of a
  whole sync period, the walk stops at that period for good, with or without finality, and a lock not redeemed by
  then opens only from an input saved before. A redeemer whose node serves an update with fewer signatures asks
  another node for a better one of the same period; an outage with well over a third of all validators offline
  leaves none, because a committee is 512 of them drawn at random.
- *No pinned date for Gloas.* Until it learns Gloas, the mainnet build takes a signature under Fulu's version at any
  slot. If two thirds of the tracked committees signed and finalized a chain that kept Fulu's rules after the real
  activation, a burn on that chain would open a lock. A build that pinned the date would refuse it. The owner chose
  no pinned date, because a planned date can move.
- *The first version change after Fulu must be Gloas.* The witness names the version after Fulu's as Gloas's, and
  from there the walk reads every header in the Gloas format. A fork that brings a new version before Gloas ends the
  build from that fork on.
- *The first epochs of Gloas.* Until the first block of the Gloas era is finalized (a few epochs, longer if finality
  stalls) a finality update carries, in the Gloas container, a finalized header from before Gloas. The program reads a
  head only in the format its slot has and refuses that one, and the host says so before it proves. Burns wait until
  a block of the Gloas era is finalized. Inputs saved before the fork still prove.
- *Where the witness is from.* A walk takes the witness at the point it first meets Gloas, and its signature must be
  by a committee the walk holds there. So for a walk from an anchor before Gloas the witness's header is of the sync
  period Gloas began in, or of the one after the walk's last update before it. When Gloas begins with a sync period
  (mainnet's planned epoch 505,600 and Sepolia's 353,024 are each the first epoch of one), only that period will do.
  A beacon node that keeps the best light-client update of that period can make the witness later
  (`fork-witness.mjs --update-period <period>`), with no old state, but nodes do not all keep old periods: make the
  file right after Gloas and archive it. It must be a header of the Gloas era: the next fork overwrites `fork` in the
  state. The file is public and the same for everyone.
- *The format Gloas ships.* The program reads Gloas as helios 0.12.1 does and as Sepolia runs it. If mainnet's Gloas
  shipped another light-client format, a lock burned before it stays openable from a saved input or from light-client
  data of before the fork (those headers are read in the earlier format), and locks burned after it need a new gate. The pinned mainnet key (`gate/mainnet-pin.json`)
  is of the program that reads this format.
- *A split.* Two chains that share a genesis root and the tracked committee are told apart only by fork version. The
  program follows whichever one two thirds of the tracked committee sign under the version the redeemer names, so a
  burn on either opens the lock.

**What the redeemer's node must serve.** While the build knows every field of the execution header, any execution
RPC will do: the host encodes the header again from the block. After a fork that adds a field it needs the header's
own bytes, `debug_getRawHeader`, which the public endpoints tried on 2026-12-26 (publicnode, drpc's free tier,
flashbots) do not serve: a redeemer then needs a node of its own or a paid one.

**Gate generations.** A pool takes locks of one gate. A new gate, with a new pool beside it, is needed only for a
fork that breaks the assumption above.

**The alternative not taken:** prove the redemption on Bitcoin instead, whose header and merkle formats have not
changed since 2009. The burn happens on Ethereum, so this needs the burn carried to Bitcoin first. It is the more
durable design and a much larger one.

## 6. Fixed with the gate

- The SP1 release: any of v6.1.0 to v6.10.0 ends with the ceremony's circuit and `VK_ROOT` (STATEMENT.md).
  Checked for 6.2.3: four Groth16 proofs it made on the network carry `VK_ROOT` (and nonce 0, the network default).
- `gateVkey`, and with it `eth-chain`'s vkey and the anchor.
- The storage slot of `redeemKeyOf`.

## 7. Quantum

The redeem key `K` and the lock's taproot output are secp256k1, and the Groth16 key and the lock group are BLS12-381 (`STATEMENT-v2.md`): Shor breaks all three.
Nothing here makes the path quantum-resistant.

## 8. Measurements and open design points

1. Pool: `seedOf`, `redeemKeyOf` and a storage-layout test (`test_the_gate_slot`) are in `TaxisPool` and `TaxisWeGate`.
2. Measurements:
   - **Light client, from eth-reflection's CI** (run 40340478253, 2026-10-26, `EXECUTE_OK` lines): a real mainnet
     request with 1 sync-committee update, its finality update and storage proofs (`eth-request-9e732826.json`,
     update count read from its stdin) ran 48.9M cycles; a build with 35 updates ran 794.5M. So about **21.9M cycles
     per handoff** and about **27M fixed** (finality, storage proofs, and eth-reflection's own accumulator work, which
     the gate does not have). A gate walking handoffs inline grows ~7 billion cycles a year: `eth-chain`'s recursion
     (§4) is needed for anything that lives longer than a few weeks.
   - **The statement's SP1 release:** four Groth16 proofs SP1 6.2.3 made on the network carry `VK_ROOT`.
   - **Local Groth16 wrap (MacBook Air M2, 8 GB, SP1 6.2.3 CPU, native gnark, a 165k-cycle
     program):** 41 min stock with a 27 GB footprint; 23.1 min with the lean Groth16 loaders and the `p3-bn254-fr`
     patch; 13.3 min with the Metal leaf-hash kernel. The ceremony's key is for the same circuit, so the wrap costs
     the same; only the key files differ. Not measured with the ceremony's key.
   - **Local CPU proof of a 1-update light-client step** (2026-12-06, rented Intel Core Ultra 9 285K, 24 cores,
     188 GB; stock SP1 6.2.3 CPU prover, native gnark, no tuning). Input: the recorded mainnet request above
     (`eth-request-9e732826.json`, stdin checked against its sha256), the committed `eth_reflection` ELF. Execution
     ran 48,936,159 cycles and gave the fixture's public values byte for byte. Each stage from scratch:
     core **5.6 min**; compressed **8.2 min**; Groth16 **16.1 min** in all, of which the wrap after compress is about
     2 min including a one-time 7.9 GB circuit download (gnark proof itself 19 s, 16.0M constraints). The proof
     verified. **Peak memory 118 GB**, during compress (recursion); core stayed under ~96 GB. This is the shape of
     the Sepolia program (`taxis/gate/program`): one handoff, finality, storage proofs, about the gate's size with inline
     handoffs. It says a redeemer needs a workstation-class machine for ~16 min, or a rented one, with the stock
     prover.
   - **The same proof with fewer workers** (same box, circuit fetched before the runs, `SP1_WORKER_*` settings of
     SP1 6.2.4's `worker/config.rs`; defaults are 4 core and 8 recursion-prover workers):

     | setting | core / recursion-prover / recursion-executor workers (buffers alike) | peak memory | Groth16, end to end |
     |---|---|---|---|
     | default | 4 / 8 / 4 | 118 GB | 16.1 min (with the circuit download) |
     | half | 2 / 4 / 2 | **63.4 GB** | **12.1 min** |
     | low | 1 / 2 / 1, and setup, deferred, prepare-reduce, splicing at 1 | **47.0 GB** | 15.4 min |

     Peak is the box's used memory (about 4.5 GB of it idle). Both proofs verified. So a 64 GB machine proves a
     one-handoff gate in about 12–15 minutes with stock SP1; a 32 GB one needs settings not tried here.
   - **The gate's own light-client path, on live Sepolia** (2026-12-06, same box, `lc-check` build, half workers):
     the host fetched the anchor's bootstrap (lodestar-sepolia; publicnode serves none for that root), one handoff
     and the finality update, checked them natively, and ran the program. It verified the anchor with
     `verify_bootstrap`, walked the handoff, and read the Gloas execution header for finalized slot 11,734,560:
     execution block 12,281,396, state root `0x497b12e6…fb56`, equal to that block's `stateRoot` from a separate
     RPC. **51.7M cycles; compressed proof in 9.8 min at 62.5 GB peak, verified.** Groth16 adds about 2 min (above).
   - Not measured: the full gate on a real burn (needs the pool on Sepolia); the gate with recursion (§4) instead
     of inline handoffs; the wrap with the ceremony's key; a save and a proof from the saved file (§5: the file's
     write, read and replay are tested natively in `gate/core/tests/saved.rs`, with stand-ins for the light client's
     inputs, which only the host can replay).
3. The Sepolia program walks inline handoffs from a recent anchor. Open design points: `eth-chain` with recursion (§4) has
   no code; the middle way for the fork schedule (§5, rule 3) needs its own review before a mainnet gate relies on it.
