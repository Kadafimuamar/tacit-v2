# Taxis

An implementation of the witness-encryption scheme from ["Praxis: Practical Witness Encryption for NP"](https://eprint.iacr.org/2026/2971) (Tse, Vanjani, Vesely), built in layers that follow the paper section by section, each with its own tests.

It encrypts to a Groth16 verifier on BLS12-381 and opens with a proof of it. A lock's statement has 946,275 Boolean unknowns, and one maker's file for it is 31,440,932,032 bytes.

- `enc` — equations modulo the verifier's base field as exact Boolean constraints
- `g16_bls` — a Groth16 verifier on BLS12-381 written with them: 946,275 Boolean unknowns for a lock's statement
- `system` — Boolean quadratic systems (the statements Taxis encrypts to), Section 2.1 / Definition 4.1
- `template` — the rank template (one table, a test mask, a key in the corner, the search), Section 2.2
- `opening` — the factored table over a QAP and pairings, Section 2.3
- `weights` / `weights2` — the weights and ties that shorten the search, Section 2.4
- `grid` — shared factors across tied copies, Section 2.5
- `lock` / `file` — shares of a Bitcoin key, each encrypted to the statement, and a lock as a file
- `coset`, `ext`, `poly`, `fastpoly`, `pairing`, `search`, `forms`, `sp1` — supporting field, polynomial, pairing, search and input code
- [`sol/`](sol/) — claims on locks, on Ethereum

The paper's parameters were chosen for its own encoding. For the BLS12-381 encoding that locks use, `tests/params.rs` recomputes the paper's admissibility conditions for the parameter sets `lock::TABLE4` and `lock::TABLE4_G112`. The gate program, the piece that turns a lock into a lock on an actual condition, is in [`gate/`](gate/) (design: [`DESIGN-gate.md`](DESIGN-gate.md)).

Locks are made for the verifying key of Tacit's BLS12-381 ceremony `tacit-bls-phase2-wrap`: phase 1 at 2^24 from scratch, then phase 2 on SP1's wrap circuit as ported to BLS12-381. [`STATEMENT-v2.md`](STATEMENT-v2.md) gives the key and what is checked about it.

```
cargo test --release

# encode a verifier and check a proof against it (about 5 minutes, one core)
cargo run --release --example sp1proof -- Groth16Verifier.sol sample-proof.json

# encrypt and open at full size (needs a large machine)
cargo run --release --features parallel --example fullsize -- Groth16Verifier.sol sample-proof.json
```

`taxis share` and `taxis open` (`src/bin/taxis.rs`) make and open a share of a lock, for the verifying key of the BLS12-381 ceremony `tacit-bls-phase2-wrap` (`../tools/bridge/ceremony/groth16_vk.bin`, given with `--vk-bin`; [`STATEMENT-v2.md`](STATEMENT-v2.md) says what is checked about it).

The gate program a version-2 lock opens with (`gate/program`) is built for one chain: Sepolia by default, Ethereum mainnet with `--no-default-features --features mainnet`. Its pinned genesis, fork schedule up to Fulu and light-client anchor are checked against `eth-clients/mainnet` and two beacon nodes by `gate/check-chain.py`. The mainnet build pins no date for Gloas: until Gloas it walks under Fulu's version, and from Gloas on it reads the epoch and the version from the chain's own state (a fork witness, made once from public data by `gate/fork-witness.mjs`; [`DESIGN-gate.md`](DESIGN-gate.md) §5). `gate/build-mainnet.sh <port checkout>` rebuilds the ELF with `repro/taxis-guests.sh` (no docker: a chroot holding the toolchain it pins by sha256 and the committed sources at fixed paths) and its vkey with the BLS12-381 port of SP1 v6.2.4, and compares the two source trees, the ELF and the vkey with `gate/mainnet-pin.json`: the vkey there is `GATE_VKEY_PIN` in the deploy scripts. A change to the program unsets them (null in the file, zero in the scripts, which then refuse a real chain) until it is built again with `--write`.

**Keeping what a redemption needs.** Beacon nodes prune old light-client bootstraps and updates, and a fork witness for a Gloas that starts with a sync period must be signed inside that one period (about 27 hours). Without them no lock under the gate can be opened. `gate/lc-archive.mjs collect --beacon-url <node> --dir <folder>`, run from cron (after `npm ci` in `gate`), stores the anchor's bootstrap, one update a sync period and, when Gloas begins, the witness; it exits 1 and names what is missing. `gate/lc-archive.mjs serve --dir <folder> --upstream <node>` answers the redeemer's host from the folder: pass it as `--consensus-rpc http://127.0.0.1:5062`. The program checks the signatures and branches itself, so the archive is trusted only to have kept the data.

A redeemer runs the program with its host (`gate/host`, usage at the top of `gate/host/src/main.rs`). Right after the burn is finalized, save the program's inputs:

```
taxis-gate-host inputs --consensus-rpc <url> --execution-rpc <url> --pool <pool> --seed <seed> --key <file> --save <file>
```

The file holds everything the program reads except the burn's secret. `taxis-gate-host groth16 --elf <ELF> --load <file> --key <file> --nonce <w0,w1,w2,w3>` then proves from it with no node, at any later time. After a fork whose formats the program cannot read, a lock burned before the fork opens only from such a file (`DESIGN-gate.md` section 5). Keep the file private: it opens nothing without the key, but it names the pool and the lock.

[Taxis on signet](https://tacit.finance/praxis/signet/) records each lock's run: the signet end is `tools/taxis-signet.mjs` and the Sepolia end `tools/taxis-gate.mjs`.

Paper: Tse, Vanjani, Vesely, "Praxis: Practical Witness Encryption for NP", ePrint 2026/2971. The paper's own formal proofs (Lean 4) are at [psivesely/praxis-lean](https://github.com/psivesely/praxis-lean); this is a separate, from-scratch implementation.
