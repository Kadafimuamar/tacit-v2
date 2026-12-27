# hardened72-n1's own zk shrink proof, streamed through the PINNED zk-stages contracts (test only)

This note continues `hardened72-n1-zkshape-check.md`. The SHAPE_HASH of that note is an off-chain planning hash over the file
skeleton: it is not checked on chain and is stricter than the verifier needs. The note (1) gives the cause
of the 48-byte gap and confirms it never reaches the packet, (2) deploys the zk-stages stream/stage contracts exactly as
the pinned fixture's tests do (same constructor args from the pinned `c7e7058/fixture.json`, nothing changed) and streams
hardened72-n1's own packet through that pinned deployment, (3) runs the reject checks. This is effectively the second real
proof through the verifier.

## (1) Cause of the 48-byte gap, confirmed off the packet

A direct diff of `zkpacket.units_of()` (unchanged `e2e/zk/zkpacket.py`) between the pinned `c7e7058/zk_shrink.bin` and
hardened72-n1's own: both have exactly 36,260 units, in the identical kind sequence (confirms `layout` is byte-identical,
matching the shape check), and the identical total gap-byte count (12,696 bytes each). What differs: 11,620 of the
units classified `mF` (field elements decoded out of the WHIR opening bundle's own compact tree encoding, inside
`evaluation_proof`'s span) occupy a **different number of raw file bytes** between the two proofs -- 5 to 8 bytes per field,
varying per value, because that inner encoding is a variable-width scheme (short values take fewer raw bytes). Summed over
all 36,260 units, hardened72-n1's own proof happens to need 48 fewer raw bytes than the pinned proof for the exact same
count and kind of fields. The **packet** representation of every one of those units is always a canonical fixed width (4
bytes for `mF`/`bF`, 32 for `mH`) by construction (`zkpacket.encode`: `packet += v.to_bytes(4,"big") if kind != "mH" else v`),
so this variable native width is normalized away before anything reaches the packet -- confirmed directly, not inferred:
`packet_bytes` and `layout` are byte-identical between the two proofs (already shown in the shape check), and this unit-level
diff is exactly where that normalization happens. No unit's *kind* or *position relative to other units* differs, only the
raw byte-width of some individual field encodings -- i.e., exactly the "Vec length / PoW / Merkle encoding" kind of
variable-length framing, confirmed to live entirely in the file skeleton (`template`) that SHAPE_HASH
hashes, and never in the packet the stage contracts actually read.

## (2) Streamed through the pinned deployment, unchanged

hardened72-n1's own `begin`/`step` calldata is built with `zkstream.py --gas e2e/zk/c7e7058-gas.json calls <hardened72-n1's
zk_shrink.bin> <committed hex> <out>` -- the same `--gas` estimates used to build the pinned `ZkShrinkStream.sol`, which is
required: without it the planner falls back to stub gas defaults and packs a *different* number of transactions (3,
mismatching the pinned deployment's hardcoded `_plan()`, which expects 6). With the matching `--gas` file the
plan comes out as 6 transactions (begin + 5 steps), the same count and the same chunk byte lengths as the pinned proof's
own plan, confirming the transaction segmentation is purely shape-derived, not proof-value-derived.

The stage contracts (`ZkStatementStage`, `ZkGkrStage`, `ZkZerocheckStage`, `ZkReductionStage`,
`ZkJaggedEvalStage`, `ZkWhirStage`/`ZkWhirSeg0..3`) and `ZkShrinkStream` are deployed **exactly as `test/ZkShrinkStream.t.sol`'s
`setUp()` does**, reading the same, unchanged `test/fixtures/zk/c7e7058/fixture.json` (same `zkm_vk_digest`, `vk_root`,
`pc_start`, chip tables, WHIR params -- nothing from hardened72-n1's own fixture is used for deployment). Only the `CALLS`
path and the `committed` bytes are hardened72-n1's own (`test/ZkShrinkStreamHardened72N1Pinned.t.sol`, a separate test file;
no existing zk-stages file is edited).

`forge test --match-contract ZkShrinkStreamHardened72N1PinnedTest -vv`: **all 7 tests pass.**

`test_streamsRealPacket` (hardened72-n1's own real proof, streamed through the pinned contracts):

| transaction | calldata bytes | execution gas | billed tx gas (intrinsic + calldata + execution, EIP-7623 floor applied) |
|---|---|---|---|
| begin | 55,716 | 11,308,577 | 12,196,265 |
| step 0 | 22,852 | 6,523,501 | 6,904,373 |
| step 1 | 34,500 | 13,042,140 | 13,569,048 |
| step 2 | 87,588 | 12,999,662 | 14,414,294 |
| step 3 | 58,372 | 14,116,236 | 15,066,232 |
| step 4 | 23,780 | 5,909,311 | 6,307,131 |

All 6 transactions billed under the 16,777,216 cap (closest: step 3 at 15,066,232, ~1.71M margin). Numbers are within a few
thousand gas of the pinned proof's own run (expected: identical layout/segmentation, only field values differ). Final
`v.verify("", sha256(committed))` is `true`; `ZirenBlockVerifier(IZirenProofVerifier(address(v))).verify(committed, "")` is
also `true` -- the full legacy-ABI leg accepts too.

This is the **second real proof** (hardened72-n1's own, distinct from run1's) streamed end to end through the unchanged
pinned zk-stages contracts and accepted.

## (3) Reject checks

Three more tests in the same file, with the same `_send`/gas-accounting pattern as the existing pinned suite:

- `test_refusesTamperedProofChunk` -- flip one bit well inside `begin`'s real chunk (not landing on a leading field by
  construction): `begin` reverts, `verified[digest]` stays false. **PASS.**
- `test_refusesTamperedCommittedDigest` -- keep the real, untampered chunk, but derive the externally supplied `digest` from
  a bit-flipped copy of `committed` (so it no longer equals `sha256(committed)` of the real public values): `begin`
  reverts; neither the real digest nor the wrong one end up verified. **PASS.**
- `test_refusesWrongDigestToBegin` -- the real, untampered chunk, but an arbitrary digest unrelated to the proof at all
  (`keccak256("not the real statement digest")`, the "wrong batch id" case): `begin` reverts; neither digest ends up
  verified. **PASS.**

All three reject inside `begin` itself (the statement stage's own digest-vs-committed-value check), before any `step` is
sent, the same way Lane A's native streamed verifier rejects the tamper, wrong-digest and wrong-batch-id cases
(`lane-a-upstream-results.md`).

## What was and wasn't touched

- Read-only from the other track's `zkstages` files (nothing there edited). Copied, unchanged: `src/zk/**`, `e2e/zk/**`,
  `test/ZkShrinkStream.t.sol`, `test/ZkStubConfig.sol`, `test/fixtures/zk/c7e7058/**`, `foundry.toml`, `lib/forge-std`,
  `lib/solady` into a `zkstages-tools/` working copy on box 1.
- One new test file added (not an edit of any existing one): `test/ZkShrinkStreamHardened72N1Pinned.t.sol`.
- One new fixture directory added under the copied tree: `test/fixtures/zk/hardened72-n1/` (hardened72-n1's own
  `zk_shrink.bin`-derived `packet.bin`, `shape.json`, `stream/calls`, `public_values.bin`) -- box 1 only, not committed here
  (large/binary).
