# Pool S bridge guests, Ziren build (the hash-only second proof leg)

`BridgeGate`'s relay and mint programs (`contracts/sp1/pool-s/{relay,mint}`), built for Ziren so that each bridge proof can also be
checked by the same hash-only Ziren verification the pool's slow mode uses, and the batch program (`batch/`), which checks 1 to 256
of those Ziren proofs and commits one id for the set: the batch's proof is the one published on chain, as one stream. This is the second leg of the second-generation gate
(`contracts/poolv2/notes/bridge-gen2.md`).

The guests run the SAME logic as the SP1 ones. Both call `cxfer_core::gate_relay::run_relay` / `cxfer_core::gate_mint::run_mint`
from `contracts/sp1/pool-s/cxfer-core`, reused by path and unchanged. Only the zkVM entry layer (Ziren's `io::read::<T>()` and
`io::commit_slice` in place of SP1's) and the patched crates differ. The SP1 ELFs and keys (`contracts/sp1/pool-s/elf-vkey-pin.json`)
are not touched.

## Build

The ELFs behind the second-generation gate's program keys come from `repro/ziren-guests-e4e7f03c.sh` (steps and checks in
`repro/REPRODUCE.md`): runtime z0r0z/Ziren `e4e7f03c` (the public base `9dad0989` plus
`repro/patches/ziren-9dad0989-production-e4e7f03c.patch`), the zkm-lib patch below, toolchain zkmup 20260917, every dependency by
`Cargo.lock`, built at fixed paths in a chroot. The ELF hashes the absolute path of every path package, including the patched
crates at `/root/k256fix/...` that the two `Cargo.toml` files name, and a program key belongs to the runtime it was built for.
ELF hashes, program keys, cycle counts and proof times are in `contracts/poolv2/notes/bridge-gen2.md`; how they were measured is in
`tools/bridge-gen2/README.md`.

## Layout

- `relay/`, `mint/`: the two guests, thin adapters over `cxfer-core`.
- `batch/`: the batch program. It reads 1 to 256 pairs (program key, SHA-256 of the values a proof committed) with their Ziren
  proofs, verifies each, and commits one id for the set (`batch/src/main.rs` gives the layout). `BridgeDualVerifier` takes a
  statement when a Merkle branch places it in a set whose id was published.
- `streams/`: the six witness streams below, each with the public values the native guest logic computes for it (`*.pv.hex`; the two `*-refused`
  streams have no values).
- `tools/emit-streams.sh`, `tools/emit_streams_test.rs`: write `streams/`. The script appends one test to a SCRATCH COPY of
  cxfer-core's `gate_mirror` test module (the only place the block and transaction builders live) and runs it; the committed
  `cxfer-core` is never edited. The stream format (a tag byte, then the value) is described at the top of the test file.
- `host/`: runs one guest on one stream with a development build of the Ziren fork (`c7e7058`; the production runtime is `e4e7f03c`). It prints the cycles and the
  public values, `--expect <pv.hex>` requires them byte-identical to a file, and `--prove <dir>` proves (compressed) and
  verifies. It builds its own copy of the guests through `build.rs`; the production ELFs do not come from it.
- `sp1-exec/`: the same for the pinned SP1 ELFs, whose sha256 it checks against `elf-vkey-pin.json` before running.
- `tools/compare.sh`: runs every stream through `host/` and `sp1-exec/`, requires each accepted stream's public values to equal
  `*.pv.hex` and both builds to refuse the two `*-refused` streams. It writes one log per run to `./results`.

## Witnesses

| stream | what it is |
|---|---|
| `relay-noop-refused` | resume state only, n_entries = 0, num_headers = 0: refused by the guest (no proof exists for it) |
| `mint-noop-refused` | n = 0 burns: refused by the guest |
| `relay-trivial` | the smallest relay witness the guest accepts: resume state, ONE log entry, num_headers = 0 (LogOnly) |
| `mint-trivial` | the smallest mint witness it accepts, n = 1: one cross-out minted on Bitcoin (block 101), that note burned (block 102), and the mint of that one burn against those roots |
| `relay-rich` | one proof over two blocks taking in two log entries: two `0x6F` cross-out mints (units 1000 and 2000) and the real `conserving_m2` `0x39` bound transfer (`contracts/sp1/pool-s/fixtures/cxfer_conservation_diff.json`: kernel and BP+ range) in block 101, both minted notes burned in block 102, each by an owner-signed `0x2B` envelope on a carrier input in front of the note's key-path input |
| `mint-rich` | n = 2: both burns of `relay-rich`, against the roots it committed |

Both `*-refused` witnesses are refused by the guest logic itself, in both builds and natively (`gate_relay.rs`: "a proof with no
blocks takes in at least one log entry"; `gate_mint.rs`: "mint: empty batch"). A proof of either guest needs at least the matching
`*-trivial` stream.

## Patched crates

The guests build against patched crates, each a patch in `repro/patches/` that `repro/ziren-guests-e4e7f03c.sh` applies and
checks by tree hash:

- **zkm-lib** (`ziren-9dad0989-zkm-lib-identity.patch`): every `ProjectivePoint` add and sub calls `complete_add_assign` in place of
  the raw precompile add. The raw secp256k1 add refuses two points with the same x: the chip cannot prove such an add, and the
  executor would write a wrong point for P + (-P).
- **k256 0.13.4** (`elliptic-curves-5eb7ea2e-k256-identity.patch`, on ziren-patches/elliptic-curves `5eb7ea2e`): the field and
  scalar `sqrt` and `invert` hints are checked (length, canonical value, status exactly 0 or 1, then the algebraic check), `zkm-lib`
  is pinned to `d991994c` and `ecdsa-core` to a rev.
- **tiny-keccak 2.0.2** (`tiny-keccak-2.0.2-ziren-keccak.patch`): `Keccak::v256` finalized into 32 bytes buffers its input and
  hashes it once with Ziren's keccak sponge precompile; every other mode and output length runs the published code.
- **sha2** comes from ziren-patches/RustCrypto-hashes `62d9223b` by the `[patch.crates-io]` entry of each guest.

The runtime crates `zkm-zkvm`, `zkm-lib` and `zkm-primitives` come from one tree, so each guest has exactly one of each.
