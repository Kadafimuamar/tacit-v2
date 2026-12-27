# OPSuccinct Poseidon2 round-count patch for z0r0z/Ziren c7e7058

Test only. These patches make OPSuccinct's plain (non-zero-knowledge)
shrink-verifier generator (`export_fixture` / `compile-machine.py` /
`native/compile.py`) build against the hardened fork `z0r0z/Ziren` commit
`c7e7058a9eb9c2dafcb6025eabe46275bc021d77` instead of only upstream Ziren
main. The resulting verifier is **not zero-knowledge** (the compact shrink it
checks is the plain `CompactShrink`, not `ZkCompactShrink`) and fri72 takes
private spend witnesses, so a verifier built from this route must never hold
real funds. The route is only there to exercise the generator end to end
against a real c7e7058 proof. The Solidity verifier of the zero-knowledge route is a separate
piece, the zk shrink stream (`ZkShrinkStream` in
the vendored zk-stages under `contracts/poolv2/vendor/`), which these patches do not touch.

## Why

c7e7058's Poseidon2 has 8 external and 30 internal rounds (38 rows in all);
the scheme OPSuccinct's generator is written for has 8 external and 20 internal
rounds (28 rows in all). See
`crates/core/machine/src/operations/poseidon2/mod.rs:15,23` in that commit
(`NUM_EXTERNAL_ROUNDS=8`, `NUM_INTERNAL_ROUNDS` 20->30). OPSuccinct's
generator hardcodes the 28-round shape in three places:

- `crates/ziren-shrink-export/src/machine.rs:299`: imports the symbol
  `zkm_primitives::RC_16_30`, which c7e7058 does not have: a hard compile-time
  blocker, not a silent bug.
- `contracts/ziren-shrink-verifier/compile-machine.py:460`: slices
  `meta['poseidon_constants'][:28]`.
- `contracts/ziren-shrink-verifier/native/compile.py:100-101,127`: asserts
  exactly `28*16*4` bytes of constants, loops `range(28)`, and emits a
  literal `lt(step,20)` bound into generated EVM Yul for the
  `--loop-partial-rounds` optimizer.

## What each patch does

- `machine-rounds.diff`: fixes the compile blocker (`RC_16_30`->`RC_16_38`,
  the real c7e7058 symbol) and adds `poseidon2_rounds_f`/`poseidon2_rounds_p`
  to the exported fixture, sourced from the canonical
  `zkm_primitives::POSEIDON2_ROUNDS_F`/`_P` (also pinned into
  `crates/pcs/src/profile.rs`'s `transcript_profile()` and asserted against
  in `poseidon2/mod.rs`) — not invented values.
- `compile-machine-rounds.diff`: reads `rounds_f`/`rounds_p` from the fixture
  (falling back to the 8/20 split, derived from the actual
  `poseidon_constants` row count, for a fixture exported without these fields)
  instead of slicing to a fixed 28 rows.
- `compile-native-rounds.diff`: `specialized_poseidon` takes `rounds_f`,
  `rounds_p` and uses them for the byte-length assert, the constants slice,
  and the external/internal round boundary — instead of `28`/`24`.
- `compile-native-rounds-callsite-fix.diff`: the two other `op==18` call sites
  in the same file, which `compile-native-rounds.diff` does not cover.
  `Compiler.__init__`'s decode loop advances `pc` by a hardcoded `+1792`
  (28*64 bytes) for every op-18 instruction, without accounting for the
  `rounds_f+rounds_p` byte count or the 8-byte `rounds_f`/`rounds_p` prefix
  `compile-machine-rounds.diff`'s `binary_program()` writes; and the
  codegen call-site for op-18 unconditionally unpacks `args` as exactly 2
  elements (`indices,_ = args`), which breaks for any round count once the
  op tuple has 4 elements. A function-level check of `specialized_poseidon`
  does not reach these two sites; the full `export_fixture` ->
  `compile-machine.py` -> `native/compile.py` pipeline run end to end against
  a real c7e7058 fixture does.
- `compile-native-looprounds.diff`: generalizes `--loop-partial-rounds`/
  `--tracked-partial-sum` from the hardcoded `rounds_p==20` case to any
  `rounds_p` that fits the fixed 1792-byte scratch span (see below).

## Generalizing `--loop-partial-rounds`/`--tracked-partial-sum`

The only thing tying that path to `rounds_p==20` is the scratch buffer it
packs partial-round keys into: a fixed 96-byte region (20 keys * 4 bytes,
rounded up to 32-byte stores) inside the 1792-byte span `specialized_poseidon`
reserves between the Poseidon state workspace and the Poseidon
diagonal (`0xa400`..`0xab00`, sized for the 28-row literal constants
table that the loop path never needs in full). The loop bound
(`for{step:=0}lt(step,{rounds_p})`) and the per-step key read are
parametrized on `rounds_p`, not hardcoded. For `rounds_p=30`: 30*4=120 bytes,
rounded up to 128 — still far inside the 1792-byte span. The patch's guard
asserts the table fits that span instead of asserting `rounds_p==20`, and sizes
the key-fill loop from `table_bytes=((rounds_p*4+31)//32)*32` instead of a
literal `96`.

## Checks run

- `cargo check --locked -p ziren-shrink-export --features machine` against
  c7e7058 with `machine-rounds.diff` applied: compiles clean.
- `specialized_poseidon` with the old parameters (`rounds_f=8, rounds_p=20`),
  compared directly against a copy of the unpatched function, for
  bare, `loop_partial_rounds`-only and `loop_partial_rounds+tracked_partial_sum`
  (both without and with `compile-native-looprounds.diff`), on all-zero data
  and on random in-field data: **byte-identical** in every case.
- `specialized_poseidon` with the new parameters (`rounds_f=8, rounds_p=30`):
  all three flag combinations run without error. Sizes: plain/fully-unrolled
  72,020 bytes, loop 18,264 bytes, loop+tracked 19,178 bytes — the loop path
  cuts the kernel to about 1/4 the unrolled size.
- The pipeline problem this patch set addresses: with
  `fast_poseidon` plus the rest of the real production flag set but
  *without* `loop_partial_rounds`/`tracked_partial_sum`, the isolated
  `--isolate-public-hash` Poseidon kernel grows from 22,906 bytes (bare)
  to 88,062 bytes, and solc's full optimizer gets killed compiling it
  (`SIGKILL`, surfaced as `rc=247` through the `solc-select` Python shim) —
  reproduced deterministically, standalone, with no concurrency involved.
  Enabling the generalized `loop_partial_rounds`/`tracked_partial_sum`
  for the 38-round case is expected to resolve this by keeping that kernel
  in the 18-19KB range instead.

## Not checked

- A passing `build-native.py` run with the full default flags, then local anvil
  accept/tamper/wrong-id, is not part of this directory: the full end-to-end
  confirmation of the pipeline problem above is not recorded here.
- The full pipeline byte-identity check — regenerating Starfish's actual
  committed `ZirenBlockVerifier` (`programs/pins.json`'s `code.ZirenBlockVerifier`
  codehash) through the real `export_fixture` -> `compile-machine.py` ->
  `build-native.py --plan` route and diffing the resulting bytecode — is
  **not exercised**. The frozen build plan
  (`contracts/starfish/ziren-build/native.json` in the Starfish source tree)
  shows that the real pinned build uses `fast_poseidon`, `loop_partial_rounds`
  and `tracked_partial_sum` all `true`, but the original exported
  fixture/`compiled/program.json` it was built from is not available, and
  regenerating it means a fresh Ziren-main prove+shrink+export cycle, which is
  not run for this test-only verifier. This patch set is not validated for
  Starfish's own pinned route on that basis alone.

Separately: `compile-machine-rounds.diff`'s `binary_program()` writes 8
more bytes for every op-18 instruction (the `rounds_f`/`rounds_p` prefix)
than the original encoding does, even for the unchanged 28-round case.
That means regenerating Starfish's *own* pinned `program.bin` through this
patched generator does not byte-match its original `source_program_hash`
unless `compile-machine.py`/`native/compile.py` are also regenerated with
these patches applied consistently on both sides (which is exactly what this
patch set does for a *fresh* c7e7058 build — the mismatch only bites if
someone mixes a patched and an unpatched build of the same old-route
program). It does not matter for this test-only exercise; it matters for any
change to Starfish's own generator pin.
