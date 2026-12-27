# Lane B results (test only): hardened fork, 38-round Poseidon2

`z0r0z/Ziren` `c7e7058a9eb9c2dafcb6025eabe46275bc021d77`
(8-external/30-internal Poseidon2, 38 rounds total). This is the hardened round count
for fri72/Hardened72's slow mode.

## Poseidon-kernel-size/solc-OOM crash: root cause and fix

Without the fix, the full default-flags build crashes with an empty `RuntimeError`/`rc=247` compiling
`Kernel_00051_00052`. This is NOT a race (identical under `--jobs 8` and serial `--jobs 1`)
and NOT contention from another build on the same box (reproduced
standalone, alone, with the exact real flag-attribute set). Root cause: with the hardened
38-round, `--isolate-public-hash` Poseidon kernel, `specialized_poseidon`'s
`--loop-partial-rounds`/`--tracked-partial-sum` path is hardcoded to `rounds_p==20`, so with
the real flag set the kernel renders unlooped at 88,062 bytes (89,399 encoded) and solc's full
optimizer is genuinely SIGKILLed compiling it.

Fix: the guard and the key-fill loop in `native/compile.py` accept any `rounds_p` that
fits the existing 1792-byte scratch span, instead of the fixed round count 20. Verified both by
isolated unit test (old params byte-identical to a pristine copy across all flag combos; new
params `rounds_p=30` run cleanly) and by the real pipeline: the kernel that was fatal
compiles at 6,773 runtime bytes, and **all 30,433 ops/kernels in the full default-flags build
compile successfully**. Patch and README in
`contracts/poolv2/ziren-fri72/opsuccinct-c7e7058-patches/`.

## `fused_base_whir` asserts a first fold of 1

The full default-flags build (all kernels compile, see above) then fails at the WHIR-tail
stage: `fused_base_whir(source, config)` asserts `config['rounds'][0]['fold']==1`. Lane B's
actual WHIR schedule has `rounds[0]['fold']==3` (5 rounds, folds `[3,4,4,3,3]`, decoded via
`wire.parse`).

Dropping only `--fused-base` cascades immediately into `--closing-module`'s own assertion
("closing module requires packed native WHIR"), since `closing_module` depends on `fused_base`.

### Dependency-honoring minimal flag set: the build fails, not just a gas number

Built with the full set of flags the dependency chain permits without `--fused-base` or anything
transitively requiring it (dropped: `fused-base, closing-module, calldata-tail,
fast-whir-transcript, offload-queries, matrix-query-folds, stream-query-folds,
tensor-query-folds, assembly-initial, transpose-initial-fold, assembly-closing,
validated-leaf-fields, canonical-query-inputs, fixed-whir-profile, derived-query-inputs,
base-power-window, shared-power-table, offload-proof-cache, calldata-closing,
native-closing-driver, vector-proof-cache`; kept everything else, including the Poseidon
loop-rounds fix).

Result: **all 30,433 kernels compile fine again**, but the build then fails outright at the
WHIR tail:

```
AssertionError: CompiledWhirVerifier runtime exceeds EIP-170: 26339 bytes
```

26,339 bytes is over the 24,576-byte EIP-170 contract-size cap -- this flag set cannot even be
*deployed*, let alone measured for gas. There is no number (total gas / per-step gas) to
report for Lane B's two-step path from this configuration: it is not viable as built. Lane B's
`--two-step` build is not made, since there is no working non-two-step Lane B build
to build it from.

### Is generalizing `fused_base_whir` to `fold==3` a contained change (like the loop-rounds fix)?

No -- `fused_base_whir`'s full body and the `firstDot`/`firstWeights` functions it relies
on in `NativeWhirMath.sol` show it. The loop-rounds fix is a pure Python buffer-size/loop-bound change
with no cryptographic content. `fused_base_whir`'s first-round leaf check
(`checkMerkle(leaf,roots[ri],index,w.domainLog,stripes[ri],2)`) hardcodes the packed leaf width
as `2`, matching `fold==1` (`1<<fold==2`); for `fold==3` it would need `1<<fold==8`. But
`firstDot`'s own hand-rolled `assembly("memory-safe")` dot-product (in `NativeWhirMath.sol`) is
written with its SIMD-style byte-unpacking and lane layout specifically sized for exactly 2
packed field elements per leaf row (`n=weights.length/2` and the unrolled per-row shift/mask
sequence assume that width). Supporting `fold==3` means rewriting that hand-optimized
field-arithmetic routine for a different packed width, not just changing a size guard -- a
cryptographically sensitive change to code that computes the actual WHIR first-fold dot
product, needing the same kind of byte-identity verification the loop-rounds fix got, plus
review of the new packing/masking logic itself. This is NOT a small change on the order of the
Poseidon fix. Open design point: `fold==3` support is a patch of its own, to be scoped and reviewed separately.

No `NativeWhirMath.sol` or `compile.py` WHIR-related code is changed for this; the
above is read-only analysis.
