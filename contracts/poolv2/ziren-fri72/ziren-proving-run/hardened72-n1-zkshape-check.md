# hardened72-n1's own zk shrink proof vs the pinned zk-stages SHAPE_HASH (test only): the shapes differ

The c7e7058 zk_shrink (hiding) example runs on hardened72-n1's own compressed proof, the zk-stages `e2e/zk` tools build its
shape unchanged, and its SHAPE_HASH is compared against the pinned one
(`0x63a5a74ccfd5b6ba06e5c5d15b83a4df7e4d2b7211a6cb69e062834a1b83575c`). The shapes do **not** hash equal, so nothing is
deployed and no stream/reject tests are run here; `hardened72-n1-zkshrink-stream-results.md` streams this proof's packet and
runs the reject checks.

SHAPE_HASH here is `keccak256(template + layout)`, which hashes the proof file's skeleton. The SHAPE_HASH of the vendored
stream is defined differently, as `keccak(tag, planHash, S0.shape() .. S5.shape())` (`shapeOf` in `ZkStreamBase.sol`), and
does not depend on the proof file's byte offsets.

## What ran

- `z0r0z/Ziren` `c7e7058`: `zk_shrink` (release build, `cargo
  run --release -p zkm-prover --features zk --example zk_shrink`, `ZK_SHRINK_SKIP_PLAIN=1`) on
  `ziren-proving-run/hardened72-n1/{proof.bin,program.elf,public_values.bin}` (the pool's own n1 compressed
  proof). It took 1758.5s (~29 min) (vs. 5774.4s/~96 min for the real-proof run (`run1`) of a different
  hardened72-n1 block/shard). Output: `zk_shrink.bin`
  (328,825 bytes), `application_vk.bin`, `public_values.bin` in
  `ziren-proving-run/hardened72-n1-c7e7058-zkshrink/`. Native zk verification passed in 67.6ms; strict decode +
  reverify passed; **zk shrink key id `82d297cfb5eb7d3dbef4c1cb8c1495760657b1adc3e4423db5e62fd37b16ea3b` -- identical to
  run1's key id.**
- The `zkstages` files it needs are copied into a `zkstages-tools/` working copy (unchanged
  `src/zk/**`, `e2e/zk/**`, `test/ZkShrinkStream.t.sol`, `test/ZkStubConfig.sol`, `test/fixtures/zk/c7e7058/**`, `foundry.toml`,
  `lib/forge-std`, `lib/solady`, plus the small transitive deps `ZirenBlockVerifier.sol` needs: `TacitBlocksV2.sol`,
  `TacitV2Hasher.sol`). Nothing in those files or in any zk-stages contract source is edited.
- Foundry 1.11.0. `forge build` on the copied tree succeeds unchanged (only pre-existing lint
  warnings, unrelated). Baseline check: `forge test --match-contract ZkShrinkStreamTest` -- all 4 existing tests pass against
  the pinned run1 proof (the toolchain and the unchanged contracts work before hardened72-n1's own proof is used):
  `test_streamsRealPacket` (begin 12.19M, step0 6.90M, step1 13.57M, step2 14.42M, step3 15.07M, step4 6.31M gas, all under the
  16,777,216 cap), `test_refusesFieldNotBelowP`, `test_refusesMutatedFinalPolynomial`, `test_refusesUnrecordedState`.
- `zk_oracle` (`ZK_TLOG=1`, a binary built from the same c7e7058 commit) + `zk_export_air` +
  `zktlog.py` + `zkair.py` + `zkjagged.py` + `zkfixture.py` + `zkstream.py calls` run on hardened72-n1's own `zk_shrink.bin`,
  exactly the same tools, unchanged, that built the pinned `c7e7058` fixture.

## The shape comparison

`zkstream.py calls` computes, for hardened72-n1's own proof:

```
SHAPE_HASH 0x13770cbe3a6752aaa3c1ac278abea8e6089f4e0cae0d44e7e74794f12b7622e1
```

vs. the pinned `0x63a5a74ccfd5b6ba06e5c5d15b83a4df7e4d2b7211a6cb69e062834a1b83575c` -- **they differ.**

Every field `shape_of()` produces (`proof_bytes`, `packet_bytes`, `layout`, `sections`, `bundle`), compared between the pinned
`c7e7058` shape.json and hardened72-n1's own:

| field | pinned (c7e7058) | hardened72-n1 | |
|---|---|---|---|
| `packet_bytes` | 227,332 | 227,332 | **equal** |
| `layout` (per-unit bF/mF/mH string) | (227,332 chars) | (227,332 chars) | **equal, byte for byte** |
| `bundle` (the jagged geometry: packing, commit dims/area, chip heights/table) | -- | -- | **equal, byte for byte** |
| every section's **packet** range (`[a,z]` into the packet) | -- | -- | **equal for every one of the ~30 named sections** |
| `proof_bytes` (raw file length) | 328,873 | 328,825 | differ by exactly 48 bytes |
| every section's **file** range from `evaluation_proof` onward | -- | -- | each shifted by exactly -48 bytes, in lockstep |

So: every number and byte that the stage contracts actually read out of the **packet** (field positions, counts, the jagged
geometry, the layout classification of every unit) is identical between the two proofs. The only difference is that the raw
proof file is 48 bytes shorter from the `evaluation_proof` section onward -- i.e. 48 bytes of non-packet, non-field bytes
(inside `evaluation_proof`'s own span, which is where the WHIR opening's Merkle-path/PoW-witness bytes that are *not* part of
the canonical field packet live) are missing in hardened72-n1's proof relative to the pinned one. Every later section
(`fold_orientation`, `row_counts`, `padding_column_counts`, `main_original_commitment`,
`preprocessed_original_commitment`, `preprocessed_row_counts`, `padding_row_heights`, `preceding_rounds`,
`global_pow_witness`, `global_chain_lane`) shows the identical -48-byte shift in its file range and an **unchanged** packet
range, confirming it's one localized 48-byte gap inside `evaluation_proof`, not a structural change anywhere else.

`SHAPE_HASH = keccak256(template + layout)` hashes the literal **template** bytes (the file skeleton with packet fields
zeroed, i.e. it is sensitive to raw byte length/position, not just to parsed structure), so this one incidental 48-byte gap is
enough to change the hash even though `layout`, `packet_bytes` and `bundle` -- the things that actually drive what the stage
contracts check and compute -- are byte-identical.

Cause: 11,620 `mF` field encodings inside `evaluation_proof` occupy a different number of raw file bytes in the two proofs,
while their packet representation has a fixed width. It is not a change to the circuit's dimensions, chip table, or packing
geometry; see section (1) of `hardened72-n1-zkshrink-stream-results.md`.

## Not done in this note

- No stage/stream contract is deployed for hardened72-n1's own proof here.
- No gas-per-transaction numbers or reject checks are produced for hardened72-n1's own proof here.
- Nothing in the zk-stages Solidity/Python sources is edited.

The note stops at the shape comparison, since the shapes do not hash equal; `hardened72-n1-zkshrink-stream-results.md`
continues from there.
