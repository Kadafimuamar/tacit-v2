# Taxis statement v2: the BLS12-381 key

Version 1 (`ceremony-phase2/STATEMENT.md`) fixes what a lock encrypts to under an earlier ceremony's Groth16 key on BN254.
Version 2 puts both the lock group and the Groth16 statement on BLS12-381, for its wider margin. Version 2 is version 1 with the
changes below; everything not named here (the five public inputs and their order, the kinds, the gate program's role, the
decryptor stack to pin) is as in version 1.

## What changes

| | v1 | v2 |
|---|---|---|
| lock group (`taxis/src/lock.rs`) | BN254 | BLS12-381 |
| Groth16 key | BN254 ceremony key for SP1 v6.1.0's wrap circuit | the sealed key of the BLS12-381 ceremony `tacit-bls-phase2-wrap`, for SP1's wrap circuit on BLS12-381 (our port of SP1 v6.2.4, branch `bls12-port`); see [The key](#the-key) |
| statement tag | `tacit-taxis-statement-v1` | `tacit-taxis-statement-v2` |
| nonce tag | `tacit-taxis-nonce-v1` | `tacit-taxis-nonce-v2` |
| encoder words (`TABLE4`) | n = 4608 | n = 4864, K = 75, K1 = 152, K2 = 16, c0 = 7 (n must divide q - 1 on BLS12-381; `tests/params.rs` recomputes the paper's conditions) |

`S = "tacit-taxis-statement-v2" ‖ u32 kind ‖ u32 len ‖ params`; the nonce is the first 16 bytes of
`SHA-256("tacit-taxis-nonce-v2" ‖ ciphertext id)`. The public-values digest stays `sha256(S) & (2^253 - 1)` and the
vk root stays SP1 v6.1.0's `0x002f850e…` (`TaxisPool.VK_ROOT`; `tools/bridge/verifier.py` derives the same root from the ceremony's recursion artifact `verifier_vks.bin`): the port changes the wrap's outer curve, not the recursion keys. A v1 proof
never opens a v2 lock and the reverse, both by the tags and by the key.

## The key

Locks are made for the verifying key of the BLS12-381 ceremony `tacit-bls-phase2-wrap` (phase 1 at 2^24 from scratch, then
phase 2 on the frozen wrap circuit), which sealed at head index 31. The key is `tools/bridge/ceremony/groth16_vk.bin`: 732
bytes, gnark's compressed `VerifyingKey`, sha256 `bee8798789a88ad622117d9732f976b22cb4518ca2effcbbdc3a447648c0d850`. Its
seal record (`groth16_vk.bin.seal.json`: the chain's head, the beacon, the hash of the proving key) and `SHA256SUMS` are
beside it. The proving key (`groth16_pk.bin`, about 8.7 GB, sha256 `e1d73f59…60e1` in the seal record) is not in the
repository: making a lock needs only the verifying key, and proving, which is what opens a lock, needs the proving key.

- `taxis share` and `taxis seed` take the key with `--vk-bin <groth16_vk.bin>` and refuse any file whose sha256 is not the
  one above (`sp1::SEALED_VK_SHA256`). `taxis open` and `taxis open-seed` check the proof under it and refuse an export
  file that carries another key. A command with no key flag does nothing.
- `tests/sealed_key.rs` pins the file's hash (to the crate, to `SHA256SUMS` and to the seal record); decodes the file and
  compares the key with a decimal export that `tools/bridge/verifier.py`, which shares no code with the Rust decoder, made
  from the same bytes (`tests/data/gen-sealed-key-fixtures.py`); and verifies the four Taxis mainnet proofs of
  `contracts/poolv2/test/taxis-v2-run/BridgeSP1VerifierProofs.t.sol`, which the on-chain `BridgeSP1Verifier` (generated from
  the same file by the same script) accepts, under the key built here, and one of them through the encoded verifier.
- The Groth16 key is the one thing the pool does not pin: its header fixes the statement (the five public inputs and the
  encoder's words), not the key a maker's file was encrypted to. A maker uses `--vk-bin`, and a file made for another key
  opens only for a proof under that key.

**Test keys.** `--dev-key` takes the key from an `export` text instead (gnark's decimal printing of a key, which is also how
a proof is given to `open`): a key that one party made alone, for tests, with a warning on stderr every time. Whoever made
such a key can open every lock made for it, so a lock made for one never holds coins, and it is not a lock of this key.

## Size

A gate pins one size for every lock: the first header word, the count of unknowns (946,275 for the seat gate). Almost all of
the encoding depends on the sealed key alone. Its last equations fold the lock's five public inputs, and the count of quotient
and carry bits of an equation follows the size of its terms (`enc::Builder::enforce`), so a seed's statement could encode to
another size. Such a seed is refused before a maker writes anything (`lock::check_pool_header`, which names the word that
differs): no share is sent for it, anyone drops the lock after `SHARE_BLOCKS` and the asker's deposit comes back
(`TaxisSeatDraw.drop`). Another seed is the remedy. Over 40 seeds measured the count was 946,275 each time.

## Kinds

Every statement is `tag ‖ u32 kind ‖ u32 len ‖ params`, integers little-endian. The kinds of this version:

| kind | params | the slot `redeemKeyOf[seed]` holds | the gate checks |
|---|---|---|---|
| 1 | `u64 chainid ‖ pool (20) ‖ seed (32)`, len 60 | an x-only BIP-340 key `K` | a signature by `K` over `sha256("tacit-taxis/open/v1" ‖ S)` |
| 2 | `u64 chainid ‖ pool (20) ‖ seed (32) ‖ u16 lockVersion ‖ u64 horizon`, len 70 | `K = sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)` | the redeemer's `r` |

Kinds are never reused. `lockVersion` says what the lock rests on, `horizon` (unix seconds, UTC) the date from which it is
at risk; the gate does not enforce either (see `DESIGN-gate.md`, kind 2). `gate/core/tests/burn_v2.rs` pins kind 2's layout
and key against an independent encoding made by `gate/core/tests/fixtures/make2.sh`.
