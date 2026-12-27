# Garnish v2 (FRI32G23) · conditional soundness accounting for reviewers

Profile `Tacit/PoolV2/FRI32G23/v1`. Runtime keccak
`0xa51445daf63ded3eb032e45644c0256e875f32b0816fa19e9eadf5696677e685` (`smoke/garnish.bin`, pinned in `DualMode.GARNISH_RUNTIME`
and in the test reference `Fast.RUNTIME`). Fixed-table root `0x4f733bf9f23d716571f939ed1434bd930ad66b3a0eaf7466515250cc00000000`.
Sources: `garnish/` (prover, kernels, the verifier template `verify.yul` and the program rendered from it, `garnish.yul`, the
render tool, pins). Two calculators in `garnish/` recompute the figures below: `python3 -I garnish/bounds.py '[[262144,32,224,23]]'`
prints the soundness bits of section 2 (`trial_bits` 102.17, `half_bits` 101.17), and `python3 -I garnish/sizes.py '[[32,28,18]]'`
prints the worst-case packet size (`worst` 123,932 bytes, plus the 32-byte grind nonce word: 123,964).

This note states the conditional soundness calculation for the garnish v2 encoding: a 2^18-point evaluation domain at
rate 33/1024, fold widths 8/8/4, a 33-coefficient tail, 32 queries, 224-bit Merkle digests, and a 23-bit proof-of-work grind
before the query seed. The calculation is conditional on the assumptions of §3.

## 1. The protocol

Transcript (SHA-256, each absorption `s := SHA256(s || data || tag)`), words of the raw verifier input = 8 public words, then
the packet:

| step | packet words | tag | output |
|---|---|---|---|
| statement | `fixed root || word(32) || pub[0..8)` | 1 | s |
| witness root | 0 | 2 | beta, gamma (`SHA(s || word(1|2) || 10|11)`) |
| permutation root | 1 | 3 | alpha |
| quotient root | 2 | 4 | z |
| 36 evaluations | 3..38 | 5 | rho (batching) |
| FRI roots | 39, 40, 41 | 6, 7, 8 | fold challenges |
| tail (33 coefficients) | 42..74 (calldata 50..82) | 9 | s₉ |
| **grind nonce** | **75 (calldata word 83), < 2^64** | **13** | **s* = SHA(s₉ ‖ nonce ‖ 0x0d); require s* < 2^(256−23)** |
| query indices | | 12 | idx_j = SHA(s* ‖ word(j) ‖ 0x0c) mod 2^18, j < 32 |
| openings and paths | from calldata word 84 | | |

So **the grind goes after every commitment and the tail and immediately before the query seed**: the nonce is the last
thing absorbed, and the indices come from the state after it. Tag 13 is distinct from tags 1–12. The verifier
refuses a nonce ≥ 2^64 (one encoding per nonce) and any s* with a nonzero top-23-bit prefix (`reject(13)`). Merkle
digests are the top 28 bytes of Keccak-256. A parent hashes two 32-byte slots, each holding a 28-byte digest followed by
4 zero bytes, so a parent input is 64 bytes. No leaf is 64 bytes: leaves are 19, 5, 1 and 6 words, and fold leaves are 8, 8
and 4 words. Paths are 28-byte siblings, and the top seven levels of each of the seven trees are shared.

## 2. The envelope

Under the assumptions of §3:

    Pr[false trace accepted after B oracle calls] <= B · (a^q · 2^-g + rest) + 128 B² / 2^d
    a = 0.18, q = 32, g = 23, d = 224, rest = the non-query round errors

| term | expression | bits (−log2 per call) |
|---|---|---:|
| query term | a^q = 0.18^32 | 79.17 |
| grind | × 2^-23 | +23 → **102.17** |
| batch MCA (67 words, domain 2^18) | correlated-agreement bound below | 180.78 |
| fold 1 / 2 / 3 MCA | domains 32768 / 4096 / 1024 | 187.02 / 190.02 / 193.24 |
| copy permutation | L·4n·μ, L = 5580, μ = 3/2^256 | 226.97 |
| constraint combination | 6L²·μ | 226.94 |
| evaluation at z | (L³M + M + n + 1)·μ | 199.08 |
| non-query subtotal (`rest`) | | 180.76 |
| one-trial total | a^q·2^-g + rest | 102.17 |
| Merkle (quadratic) | 128 B²/2^224 | ceiling ≈ 107 bits |

**Half-success budget: log2 B = 101.17.** At that B the linear term is 0.49996 and the Merkle term 3.8·10⁻⁵. The limit is
the query term with the grind, not the hash width: 224-bit digests put the quadratic ceiling about 6 bits above.
`bounds.py` gives these figures. The field terms come from the BLS scalar field (~2^255) and are about 80 bits clear of the limit.

**Why the grind adds g bits.** Under the random-oracle model, each tag-13 call is a fresh 256-bit output s*. The verifier
accepts it as a seed only if its top 23 bits are zero (probability 2^-23). The query indices are separate tag-12 outputs on
s*, so they stay uniform and independent of that prefix condition. Charging the whole index vector at the first exposure
of its seed, each oracle call contributes at most 2^-23 · a^32. The grind calls are
part of B, as are all other calls.

**The MCA terms.** Each is the correlated-agreement error, in the proven list-decoding regime, for a batch of m words over a
domain of n points: (m − 1) · μ · ((2c⁵ + 3c) · n / (3ρ√ρ) + c / √ρ), with ρ = 33/1024, μ = 3/2^256 (the mod-p point mass) and
c = 1/2 + max(3, ⌈√ρ / (a − √ρ)⌉), √ρ taken as a 5-digit rational bracket (`mca` in `bounds.py`). The batch has m = 67 over
2^18 points, and the folds m = 8, 8, 4 over 2^15, 2^12, 2^10.

**Encoding checks the 128 allowance rests on.** The factor 128 in the Merkle term covers at most two child targets per
parent and one root per tagged commitment, plus SHA predecessor tracking. The garnish v2 encoding keeps:
- 64-byte parents (distinct from every leaf width);
- the same seven trees and roots;
- one more tagged SHA state (tag 13), whose parent state s₉ is tracked.

The allowance is not derived here for this encoding; deriving it is an open item (§4).

## 3. Assumptions

- SHA-256 and Keccak-256 are independent classical random oracles. All calls count in B: preprocessing, the grind,
  verifier completion and auxiliary proofs. There is no oracle advice outside that accounting.
- The statement is the existence of a satisfying arithmetic trace for the fixed table. The agreement threshold a = 0.18
  sits just above the Johnson bound √(33/1024) ≈ 0.1795: the proven list-decoding regime, list size 5580, with the MCA
  bound of §2. The conjectured capacity regime is not used.
- The fixed table is correct, and the verifier implements the checks exactly: field-element canonicity, Merkle
  authentication with the shared-top cache, folds, tail and the grind check.
- No independence between the BLS leg and the garnish is assumed. The bits are the garnish's alone, for the case where BLS
  is broken in secret.

## 4. Open items

- **Knowledge, not just existence.** Nothing here extracts note secrets. 100 bits against accepting a false
  trace is not an anti-theft guarantee if BLS fails. A knowledge extractor and the trace-to-note mapping are open.
- **Zero knowledge and multi-proof accounting.** A privacy argument through the field view and the correction polynomial does
  not depend on q, g or d. What does: unsalted trees (224-bit here), random-oracle programming, repeated statements, and
  masks across retries and workers. The grind adds one: the honest nonce search reveals nothing beyond s*, but a wallet
  that retries a proof must draw fresh masks.
- **Code correspondence for the garnish v2 runtime.** The compiled runtime `0xa51445da…` is not machine-checked against an
  enumeration of its accepted packets (frames, cursor paths, the acceptance interval). The largest acceptable packet,
  123,964 bytes, is derived in `garnish/sizes.py` (`worst(32, 28) + 32`). The cap is 512 + that = 124,476. DualMode enforces
  it (`DualModeTest.test_fastCapAndGarnishAnswer`: at the cap and one byte over), but the derivation is not checked against
  the runtime.
- **The 128 factor** for the garnish v2 encoding (see §2).
- **Device cost is random.** The grind is a geometric search: expected 2^23 SHA-256 calls (about 6.0 s on one WASM thread
  at the measured 1.40M SHA-256/s, about 1.7 s on 4 workers at the measured ~4.9M/s). Its tail is unbounded: about 1 run
  in 20 takes 3× the mean. A wallet should show progress and must not time out.
- **The 128 KiB margin assumes the T1 transaction shape of `DualModePoolTest`.** It puts the largest acceptable packet into a
  T1 transact (two 1,152-byte memos, a 32-byte exitData): 127,428 bytes of calldata, plus a 256-byte envelope allowance,
  under 131,072. That leaves about 3.4 KB for longer exitData, access lists or a wrapper.
- **Kernel provenance.** The pinned WASM kernels come from one Zig 0.14.1 build. A rebuild in another directory gave other
  bytes, so a release has to build and pin in one documented place.
- **What the transcript binds.** Its first step hashes the fixed-table root, the query count and the eight public words
  (`garnish/verify.yul`). The profile name, the digest width and the grind bits are not hashed in: the last two are
  constants of the rendered runtime, and the runtime's code hash (`DualMode.GARNISH_RUNTIME`) fixes them, not the transcript.
- **One verifier design.** The check is written once, in `garnish/verify.yul`, and ported to Rust for the slow batch program
  (`ziren-fri72/core/src/garnish.rs`). The two agreed on two differential runs, 3,533 and 3,360 inputs: a sample, not a
  proof of equivalence. No verifier written independently of that design exists.

## 5. Measured, on real proofs (Node 24 V8 WASM, synthetic jobs 0-5 at 1 and at 4 threads)

| | garnish v2 |
|---|---:|
| standalone bits (half-success, this model) | 101.17 |
| packet (mean of 12 real) / largest acceptable | 119.9 KB / 123,964 B |
| whole fast-transact calldata, largest packet | 127,428 B (+256 ≤ 131,072) |
| garnish execution gas, cold (Prague / Osaka), 6 real packets | 1.274M–1.293M / 1.318M–1.336M |
| DualMode fast verify, BLS + garnish, warm, job 0 (`DualModeTest.test_realFastPacketThroughTheTag`, Prague) | 1,569,533 |
| whole fast transact (the calldata floor binds) | ~4.93M |
| prover, 1 WASM thread: FRI without / with grind (mean of 6) | 6.6 s / 15.7 s (grind measured 0.8–23.7 s, mean 9.1 s; expected 6.0 s) |
| prover, 4 workers: without / with grind (mean of 6) | 3.2 s / 7.0 s (grind measured 1.0–9.6 s, mean 3.8 s; expected ~1.7 s) |
| prover peak RSS (1 / 4 threads) | ~446 / ~498 MiB |

Every real packet verifies. Flips are refused in the packet body, its last byte, a public word, the grind nonce's last byte
and its high bytes (nonce ≥ 2^64), and so is a trailing byte (`FastGarnishTest`, on 3 of the packets).

**Settings considered and not taken.** All of these are measured on real proofs:
- q31 with 256-bit digests and a 25-bit grind: about 126 KB mean, but the largest acceptable packet is 130,400 bytes, over
  the limit (about 1% of honest proofs too, by the size model), and an expected 2^25 grind is about 24 s on one thread.
- q33 with 256-bit digests and a 20-bit grind: about 133 KB, over the limit.
- q30 with 256-bit digests and a 27-bit grind: it fits, but the grind is about 96 s expected on one thread.
- q33 with 224-bit digests and a 20-bit grind: 100.64 bits and the cheapest grind (about 0.75 s on one thread). Its largest
  acceptable packet leaves only about 30 bytes under the limit in the T1 shape, so no room for exitData, access lists or a
  wrapper.
- q32 with 224-bit digests and a 22-bit grind: the same size, 100.17 bits, about 3 s less
  expected grind on one thread. The 23-bit grind is chosen for the margin.
