# fri72: pool v2's slow-mode guest

Slow mode (`DualMode`'s mode byte `0x01`) takes a batch of spends on one condition: a Ziren STARK, shrunk to a zk shrink proof and
streamed on chain, says that this Rust program checked every spend. This directory holds the program, the native tests of its
logic, and the proof made of it.

What the program is given and what it checks: for every spend of the batch it is given the spend's eight public words
(`root, asset, nf0, nf1, out0, out1, publicOut, extHash`) and the garnish v2 packet the wallet made for them on the user's
device, the same packet a fast-mode transaction carries. It checks each packet against its public words with a Rust port of the
on-chain garnish program (`garnish/garnish.yul`), which accepts and refuses the same inputs as that program, and then commits
the batch id. It is given no note secret: whoever proves a batch sees only what a fast-mode transaction would publish. The spend
relation itself is what the garnish proves; the program runs it on no witness. One packet that does not verify, and
there is no proof for the batch.

The pin in `slow-mode/guest-pin.json`, the proof in `ziren-proving-run/packets-n3/` and `DualMode`'s `PROFILE`
(`Tacit/PoolV2/FRI72/v2`) are this program's: a real batch of three spends was proved, streamed and published in
`test/slow/DualModeReal.t.sol`. `ziren-proving-run/hardened72-n3/` is the first program's run (profile `.../v1`, the program
given every spend's witness); `test/slow/DualModeReal.t.sol` reads it to show that its proof does not settle in this stack
(`test_theFirstProgramsRealProofDoesNotSettleHere`).

| path | what |
|---|---|
| `core/` | `fri72-core`, the program's logic as a native crate with no zkVM dependency: the garnish v2 verifier (`garnish.rs`, the port of `garnish/garnish.yul`, with the program's reject codes), the leaf, fold and batch-id scheme of `DualMode` (`publish` / `idFor`), and the guest's stdin wire format (`codec.rs`: for each spend the eight public words, then the packet with its length in front). `fields/` and `poseidon2/` are vendored from HorizenLabs/poseidon2 at `055bde3f4782731ba5f5ce5888a440a94327eaf3` (see the header of `poseidon2/poseidon2.rs` for the one trim); the program uses only the field type. The cargo feature `testing` adds `witness.rs`, the spend relation of `dapp/circuits/pool-v2/transact.circom` (`PoolV2Transact`, depth 32, two inputs, two outputs) over a witness, which the tests use as an oracle for a spend's public words; `count` adds operation counters to the verifier. The guest enables neither. |
| `guest/` | the zkVM program: read the batch, `decode_batch`, `prove_batch`, commit the 32-byte batch id. Built reproducibly by `repro/fri72-guest.sh`; its ELF hash and program key are in `slow-mode/guest-pin.json`. |
| `host/` | a command-line host on the c7e7058 SDK: runs a batch of real garnish packets (read from a folder, by default `test/fixtures/garnish`) natively and in Ziren's executor and compares the two ids; `--prove <dir>` also writes a compressed proof. It is not what made the pinned proof (see `repro/REPRODUCE.md` section 5). |
| `ziren-proving-run/packets-n3/` | the pinned proof: a batch of three under the pinned guest, its zk shrink fixture (`fixture.json`, `stream/shape.json`), the batch (`batch.json`) and the stream calls (`stream/calls`). `hardened72-n3/` is the first program's run (profile `.../v1`, two leaves), which `test/slow/DualModeReal.t.sol` reads to show that it does not settle. No test reads `hardened72-n2/` or `hardened72-n2-c7e7058/`. The `.md` files there are results notes of proving runs. |
| `notes/slow-mode-stream-wiring.md` | how the stream is deployed and fed. |
| `zshrink-c7e7058/`, `opsuccinct-c7e7058-patches/` | tooling of the c7e7058 line (a plain shrink for tests, and a Poseidon2 round-count patch set). The pinned proof does not use it. |

## The batch id

The guest commits `keccak256(abi.encode(PROFILE, chainid, verifier, pool, count, root))`, where `PROFILE` is
`keccak256("Tacit/PoolV2/FRI72/v2")` (`v1` was the program that took witnesses; the string differs so that a batch of one
program never has the id of a batch of the other, and `DualMode`'s `PROFILE` has to name the same string), `verifier` is the
`DualMode` that will publish the batch, `pool` is the pool that will spend it, and `root` folds the spends' leaf hashes
`keccak256(0x00 || the eight public words)`. `ZirenBlockVerifier` then asks the stream for `sha256` of the committed
bytes. This is the formula of `DualMode.idFor` (`src/DualMode.sol`). The test reference `Hardened72`
(`test/reference/Hardened72.sol`) has the same formula under the `v1` string, so it takes no batch of this program; the pinned
proof binds an address at which the tests place `DualMode`. The stream and `ZirenBlockVerifier` call no curve precompile, but
a slow spend through `DualMode` also carries a 512-byte BLS12-381 proof, checked on chain until `fastOff` is set. `noCurves()`
(`test/Settlement.t.sol`, `test/slow/SlowModeFake.t.sol`) asserts zero calls to a curve precompile for the reference over a
stand-in stream, not for `DualMode`.

## What is tested natively

`cargo test --locked` in `core/` runs 43 tests:

- `core/tests/garnish_packets.rs`: every real packet of `test/fixtures/garnish` verifies with its public words and with no
  others; a wrong nonce and the flips of `test/FastGarnish.t.sol` are refused; three packets of a cheating prover are refused;
  and the spend relation, run on the witnesses the packets were proved from, derives exactly those public words.
- `core/tests/garnish_differential.rs`: the port against the real on-chain program. `core/tests/garnish_differential.py` starts
  a local anvil, puts the pinned runtime `smoke/garnish.bin` there, and records what it answers (the word 1, or which reject
  code) on 3,533 inputs. Most are made from the real packets: bit flips in every region of the packet and of the public words,
  truncations, extensions, words at and around the field modulus, wrong nonces, swapped and zeroed siblings and leaves, and
  every pair of 21 kinds of damage. The rest are made from three packets that only a prover can make
  (`core/tests/garnish_variants.sh`: the honest prover with one line changed, giving a wrong tail, or a root word that is
  wrong only in its low four bytes). The test replays `core/tests/fixtures/garnish-differential.txt`: the port must give the
  same answer, with the same reject code, on every entry. The corpus reaches the reject codes 1, 5, 7, 8, 10, 11, 12 and 13.
  Codes 2 and 6 need a challenge that hits a value fixed beforehand, and 3 and 4 a failing precompile: nothing reaches them.
- `core/tests/batch.rs`: a batch of the real packets gets the id `DualMode.idFor` computes (known answers made with `cast`);
  the id depends on the order, the count, the chain, the verifier and the pool; one refused packet anywhere fails the batch;
  the same spend may fill a batch.
- `core/tests/codec.rs`: round trips through the bytes the guest reads, and refusal of input that ends early, of bytes after
  the last spend, of an empty batch, of more than 256 spends and of a public word at or above the field modulus.
- `core/src/garnish.rs`: the port's numbers are the literals of `garnish/garnish.yul` and what `garnish/render.py` computes; a
  challenge in the trace domain and an inverse of zero are refused (codes 6 and 2).
- The test oracle: `h2`, `h3` and the empty-subtree climb are checked against the deployed `Poseidon2Hasher` /
  `Poseidon2Parts` contracts on a local anvil (`forge create`, `cast call`); the known answers are in
  `core/tests/live_contract_cross_check.rs`, which also checks `profile()`, the leaf and node hashes and the batch id against
  `cast keccak` and `cast abi-encode`. `core/tests/spend_relation.rs`: every input/output emptiness combination that conserves
  value, a filled input of value 0 (membership skipped, nullifier still taken), duplicate nullifiers, a value mismatch, a
  `publicOut` overflow, a tampered path, a wrong declared root, `extHash` carried and not recomputed.

`cargo test --locked --features count --test garnish_cost -- --nocapture` prints what one verification costs (about 2,670
Keccak-256 calls, 44 SHA-256 calls, 6,600 field multiplications and 9 inversions for a real packet) and the size of the
guest's input (about 120 KB per spend).

## Solidity side

`ZirenBlockVerifier.sol` wraps the zk shrink stream: it pins the stream's code hash (`SHRINK_CODEHASH`), forwards
`sha256(publicValues)` and holds no mutable state. `DualMode` makes one over the pinned stream. The program key is bound by the
stream's own code (S0 holds the guest's `zkm_vk_digest` and `vk_root`), which a reviewer confirms against the vendored sources and
the fixture; it cannot be recovered from the chain alone (see the doc comment of `ZirenBlockVerifier.sol`).
