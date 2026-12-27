# One pool, three doors, one switch (DualMode)

Code: `src/DualMode.sol`; tests: `test/DualMode.t.sol`, `test/slow/DualModePool.t.sol`, `test/slow/DualModeReal.t.sol`,
`test/audit/AuditDual.t.sol`, `test/audit/AuditGas.t.sol`; deploy: `script/DeployPoolV2.s.sol` (the one deploy path; test harness
`test/slow/DeploySlowMode.sol` `deployDual`); batch program: `ziren-fri72/`; pins: `slow-mode/pins-dual-v1.json`.

## What it is

`DualMode` is the pool's one `IPoolV2Verifier`. A `ShieldedPoolV2` built over it has one note tree, one root history, one
nullifier set and one `held` per asset, and every note in it can be spent through any door.

For every spend the spender's device makes two proofs of pool v2's one spend relation (transact.circom) for the same eight
public words `[root, asset, nf0, nf1, out0, out1, publicOut, extHash]`: a BLS12-381 Groth16 proof (512 bytes, the ceremony
key) and a garnish v2 packet (hash-based: FRI32G23, up to 123,964 bytes). No ceremony stands behind the packet.

| first proof byte | rest of the proof | checked by |
|---|---|---|
| `0x00` fast | the 512-byte BLS proof, then the garnish v2 packet | the BLS verifier AND the garnish v2 program, both here |
| `0x01` slow | `uint16 n, uint16 i`, the bottom-up siblings (an odd last node is its own sibling), then the 512-byte BLS proof | the branch leads to a batch published here for the calling pool; the batch program (Ziren zk shrink, streamed on chain, no curve) verified this spend's garnish packet; AND the BLS verifier, here, on the tail |
| `0x02` alone | the garnish v2 packet | taken only once `fastOff` is set: the garnish v2 program, here |
| anything else, or empty | | refused |

Once `fastOff` is set, `0x00` is refused, and a slow proof's tail is nothing, or 512 bytes that are not read (a slow spend sent
before the switch still lands after it).

The slow door's batch program (`ziren-fri72`) is given, for each spend, the eight public words and the packet the device made,
the same bytes a fast transaction publishes, and checks each packet with a Rust port of the on-chain garnish program
(`ziren-fri72/core/src/garnish.rs`, same accepts, same reject codes). It is never handed a note secret, so whoever proves a
batch can spend nothing and learns nothing a fast transaction would not publish. `PROFILE` (`Tacit/PoolV2/FRI72/v2`) is the
string that program commits batch ids under; `v1` named the earlier program, which ran the spend rule on witnesses, and a
batch of one program never has the id of a batch of the other.

Nothing has an owner, a setter or an upgrade. The only state change besides publishing is the one-way `fastOff` flag.

## Why a spend is checked this way here, and differently in Starfish

Both systems start from the same thing: the user's device makes a hash-based proof of its own spend. That proof is small work
(one fixed statement of about 8,000 rows: 7 s on four browser threads, about 0.5 GB, `notes/garnish-v2-soundness.md` section 5)
and needs no setup. In both, the soundness of a spend rests on that device proof: nothing downstream knows the user's notes, so
nothing downstream can replace it. What differs is who checks it.

- **Here, Ethereum checks it.** A pool is one fixed statement and state a contract can keep itself (a tree, a nullifier set,
  `held`). So the device proof is written for a verifier that fits in a contract (`garnish/garnish.yul`), and a spend needs
  nobody but the spender: no leader, no batch, no server, at any time. The price is gas: a fast spend is charged about 4.9M
  (the packet is 124 KB of calldata). The slow door is the cheaper lane for the same proofs: the packet goes to a batch, the
  transaction carries a branch and the BLS proof, and the charge is about 1.0M, after a wait for the batch.
- **Starfish checks it inside a block.** Starfish is a chain of blocks with far more than spends in each: yield-bearing pools
  that migrate, swaps, a queue, fees. Ethereum keeps only what a block commits and checks one proof per block. Making that proof
  means proving a whole general program ran correctly, which is what a zkVM (Ziren) is for and why a leader with a large machine
  is needed; the device proof there (`contracts/starfish/spend`, Plonky3 over KoalaBear) is built to be checked by that program,
  not by a contract. The gain is low gas per action and logic too rich to run on Ethereum per call; the price is the leader
  (liveness is covered there by forced spends and the exodus) and a verifier of a general proof, streamed over six transactions.
- **The slow door is Starfish's way applied to this pool**: device proofs checked in a Ziren batch, one check on chain per
  batch. Ziren adds no soundness to a spend in either system. It proves that the batch program checked the device proofs.

Both keep a second, independent kind of proof beside the hash-based one, so that no single proof system is trusted with
funds: here the BLS12-381 Groth16 proof of every spend; in Starfish the SP1 leg (Groth16 over BN254) of every block; in the
bridge (`BridgeDualVerifier`) an SP1 proof wrapped over BLS12-381 beside a Ziren proof of the same program.

The two device proofs are of one class and about one strength: 32 queries each, 23 and 20 bits of grinding; about 2^101 oracle
calls for even odds here by this tree's calculator (`garnish/bounds.py`), 113 bits there by its own (96.6 under the older
bound, `docs/QUANTUM-STATUS.md`). Neither is a proven post-quantum level.

## The switch

There is one, `tripDead`, and it exists for liveness only. `DualMode` keeps a canary: one real 512-byte proof and its eight
words that the BLS leg accepted at construction (the deploy reverts otherwise; on chain id 1 every word must be non-zero, so
the canary runs the dearest check a spend runs). `tripDead()` takes no argument. It gives the leg `CANARY_GAS` (4,000,000,
about 16 times what the check costs today) and sets `fastOff` for good if the leg no longer answers the canary with exactly
the word 1: a revert, a wrong size, another word, no code, running out of that gas. Anyone may call it. It reverts
`StillWorks` while the leg answers, `LowGas` unless `CANARY_FLOOR` (4,125,000) gas is left when the leg is called, so no caller
can starve a working leg, and `TooDeep` unless two further calls fit under it (`fits`), so no caller can make the leg's
precompile calls fail by standing at the EVM's call-depth limit. Once off, a further call changes nothing.

Why it is there: if a fork removed the BLS12-381 precompiles or priced them out of reach, no BLS proof could be checked and no
note could be spent. With the switch the pool goes on with the garnish alone.

**What is not there, and why.** Earlier versions also let anyone switch fast mode off by publishing the discrete logarithm of
a pinned hash-to-curve point (`tripG1`, `tripG2`): public evidence that the curve is broken. That made sense when the slow door
ran the spend rule on witnesses and so did not rest on the garnish. It does not now: every door rests on the garnish, so those
calls did one thing only, drop the BLS proof, and a thief without a discrete-log solver of their own would have been let off
needing one. They are gone, with their points and the hash-to-curve library. A broken curve changes nothing here: every spend
still needs both proofs, and the garnish is what stands.

## Security

- While the BLS leg works, taking a note needs a BLS12-381 Groth16 forgery AND a garnish v2 forgery for the same eight
  words (through the slow door, a failure of Ziren or of the port can stand in for the garnish forgery, never for the BLS one).
  No single failure takes a note: not the curve, not the ceremony, not the garnish, not Ziren, not the batch program.
- Once `fastOff` is set, a note is taken by a garnish forgery (either door), or through a batch by a failure of Ziren or of
  the port. The switch adds no safety. Nobody can set it while the leg works; `test/DualMode.t.sol` and the caps review's
  `CanaryTrip` runs hold that over gas and call depth.
- What `tripDead` rests on: a call forwards 63/64 of the gas left (the floor is computed from it); a check that came to cost
  more than `CANARY_GAS` (about 16 times today's) would read as stopped although a spender paying for it could still verify;
  a per-transaction gas cap under about 4.2M would make it uncallable.
- Garnish v2 (32 queries, 224-bit Merkle digests, 23-bit grind) needs about 2^101 oracle calls for even odds, standalone,
  under the conditional model of `notes/garnish-v2-soundness.md`, which also lists the open items (knowledge, zero knowledge,
  code correspondence of the runtime).
- The switch does not undo the past, and neither proof does: a note forged while a flaw was open stays in the tree. The damage
  is bounded per asset by `held`, but honest late exiters of that asset would be short.
- The proving key is not replaceable: `transact_final.zkey` (sha256 `4a126477…e9e7`) is what makes a BLS proof. If every copy
  were lost while the leg still works, nothing here sets the switch and no note could be spent.

## Anonymity: what is the same, what an observer learns

Same in both modes (`test_notesCarryNoModeMarker`: each of T1..T4 run fast and slow from the same state): the pool's events
(`Transacted` with the output commitments, indices and memos, `Exited`) are byte-identical, and the pool writes the same
storage slots with the same values (`spent`, `root`, `knownRoot`, frontier, `held`). Leaves are the proof's public `out`
words (or the pool's own shield leaf), one format. Both modes prove membership against the same `knownRoot` history, so a
spend's input can be any note in the tree, whichever mode made it.

What an observer learns, exactly:
1. Each spend's door: the first proof byte and its size (fast about 120 KB, slow 516 to 772 bytes), and its gas.
2. Therefore the door of the transaction that created each note (its creating transaction is public). The note itself
   carries no mark, and a later spend of it hides which leaf it was, so this does not shrink any spend's anonymity set.
3. For a slow spend: its batch (the branch leads to the root, the root to `Published`, which carries the batch's leaves), the
   batch size n, the leaf index, who published and when, and the other spends of that batch once they land.
4. Behaviour: a wallet that picks doors in a recognisable way (always slow, slow only for large exits, a fixed delay between
   publish and spend) is a fingerprint, as with any optional feature.
5. Off chain: a batch's prover is handed each spend's eight public words and its packet before the spend lands, and sees who
   sent them and when. It is handed no witness: it cannot spend the notes and cannot recognise the wallet's later spends.

App-side mitigations: make one door the default for everyone and the other the fallback, not a per-user preference; submit
every spend through a relayer; hand packets to a batcher over the private route; publish a batch well before its spends land
and settle them in random order over time; keep fees per spend uniform across doors.

## What an app needs to know

- Proof encoding: `0x00 || BLS (512 bytes) || packet` fast; `0x01 || n || i || siblings || BLS (512 bytes)` slow (the BLS
  tail may be left out once `fastOff` reads true); `0x02 || packet` once `fastOff` reads true. The rest of the transaction,
  the extHash, the nullifiers and the outputs are built the same way through every door.
- A batcher is handed, per spend, `the eight words || packet length (4 bytes, big-endian) || packet`, behind a header
  `DualMode address (20) || pool address (20) || chain id (8) || count (4)` (`ziren-fri72/core/src/codec.rs`).
- Read `fastOff()` (or watch `FastModeOff(by)`) before building a spend. After the switch a pending fast spend is resent as
  its packet alone: the same statement words, so the same nullifiers, recipient, fee and memos.
- Slow spends need their batch published first (`publish(pool, leaves, receipt)` after the stream run); `accepted(id)`
  tells whether it is. Index `Published(id, pool, leaves)` from DualMode next to the pool's own events: it carries the batch's
  leaf hashes, so a branch for any leaf can be rebuilt from the chain alone.
- Notes, memos, scanning and balances are unchanged: a wallet does not need to know which door made a note.

## Pool changes

None. `ShieldedPoolV2` passes `t.proof` and the eight words to its one immutable verifier; DualMode reads the tag.

## Fixtures and what they are bound to

- Fast: real garnish v2 packets are `test/fixtures/garnish/job-{0,1,2}.bin` (synthetic jobs; `fast-0.bin` =
  job 0's BenchBLS proof, a benchmark key, || its packet; statements not tied
  to a reproducible pool tree): it verifies through DualMode's tag (`test_realFastPacketThroughTheTag`). The pool-level
  fast tests in `test/slow/DualModePool.t.sol` use transact.json's Groth16 proofs under a DEV key and mock the garnish's
  answer. `test/FastRealKey.t.sol` runs a fast spend with the real keys end to end: its fixture
  `test/fixtures/fast-real/t1.json` (written by `tools/pool-v2/make-fast-real-fixture.mjs`) holds a shield and a spend
  proven with the sealed proving key, plus a garnish packet for the same eight public inputs; the ceremony verifier and the
  pinned garnish runtime check it through DualMode, with a stand-in for the slow leg.
- Slow: the checked-in real stream proof (`ziren-fri72/ziren-proving-run/packets-n3`) is of the batch program that verifies
  packets (profile `v2`), over the three real packets of `test/fixtures/garnish`. `test/slow/DualModeReal.t.sol` streams it,
  publishes the batch into `DualMode` placed at the address the proof binds, and verifies its spends (job 0 with its branch and
  its BLS proof under the benchmark key; all three with the branch alone once the switch is thrown). The first program's run
  (`hardened72-n3`, profile `v1`, which took witnesses) no longer settles in this stack
  (`test_theFirstProgramsRealProofDoesNotSettleHere`). No batch has been proved for a landing's own addresses; the other slow
  tests publish through a stand-in stream.
  - CREATE2 addresses (factory 0x4e59b448..., salt keccak(abi.encode("Tacit/PoolV2/SlowMode", "v1")), the n = 3 fixture
  `packets-n3`, DEV BLS key, chain 31337), from `slow-mode/pins-dual-v1.json` (`test_theShippedPinsAreThisLanding` holds the
  file to the landing):
  DualMode `0xb3e57fA5baC3fb4cbE428d4d30d83Cb10389537f`, pool `0xA2f51fE68906B456991078E377BfA9652E8529ab` (garnish v2,
  23-bit grind: garnish `0xbC7318C6DC1f1Ef0DB14Daf0AED9639Ad9081C7e`), stream `0x65998CCC2CB2127c9c0f8644DC796d2D5e9229AE`.
  A real batch for it needs a proof of the batch program that verifies packets, made for that stack (chain id, DualMode,
  pool); none exists yet. On a live chain the BLS verifier is the ceremony one (`DUAL_MODE_BLS_ARTIFACT` +
  `DUAL_MODE_BLS_INITCODE_HASH`), which moves DualMode's and the pool's addresses: a batch for those needs its own proof.
  On chain id 1 DualMode itself refuses any other BLS verifier: its constructor requires the verifier's runtime code hash to be
  `BLS_RUNTIME` (`0x730bf1fd...ab8f`, the ceremony verifier's) and reverts `WrongRuntime` otherwise. Other chains are not held to
  it, so test networks can run the DEV key.

## Gas (forge 1.5.1; "charged" = what the transaction pays, calldata floor included)

| path | gas |
|---|---|
| fast `verifyProof`, real packet, warm (BLS about 220k + garnish about 1.35M) | 1,570,850 (benchmark key); 1,576,236 (ceremony key) |
| slow `verifyProof`, n = 1, with the BLS check | 226,252; a branch of 8: 259,219 |
| the packet alone (`0x02`), real packet, warm | 1,352,169 |
| fast transact, real proofs | 2,219,276 execution; 4,904,840 charged (the calldata floor binds) |
| slow transact (token, exit and fee), with the BLS check | 921,098 execution; 995,010 charged |
| `payMany` of 8 slow spends, each with its BLS check | 4,094,963 charged (empty tree: 3,748,775) |
| `tripDead` while the leg works (reverts `StillWorks`) | 281,388; least gas that passes the floor: about 4,182,000 |
| `tripDead` with a leg that burns its whole allowance | 4,078,824 |
| DualMode deploy (canary check and the slow leg included); runtime | 2,402,607; 5,350 bytes |
| DualMode publish, n = 2 | 34,590, plus the stream (ten transactions, the largest about 10.4M) |
