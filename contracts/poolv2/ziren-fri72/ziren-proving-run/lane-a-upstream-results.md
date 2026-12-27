# Lane A results (test only): upstream recursion with the 28-round Poseidon2, plumbing only

Upstream `ProjectZKM/Ziren` main `d991994cb289fa335270f2b8f214132ddc1bc5f8`
(8-external/20-internal Poseidon2, 28 rounds total). Used only to exercise OPSuccinct's
generator and the real STARK verifier's anvil behavior end to end; this round count is NOT the
hardened one and must never be read as a soundness result for Hardened72/fri72.

anvil/forge/cast: Foundry 1.11.0, via `foundryup`. `--hardfork osaka` throughout.
`measure.py` run with `--zero-runs --skip-checkpoints` (no Rust-reference `whir.json` is produced
anywhere in this pipeline; `--skip-checkpoints` only drops that extra native-vs-Rust cross-check,
not the deploy+verify path itself); `--capped-osaka` is not usable because anvil 1.11.0 does not
itself enforce the EIP-7825 16,777,216 per-tx cap at the RPC layer, so `--verification-gas-limit`
is passed explicitly instead everywhere a cap-relative number is reported below.

`source_program_hash: 0x62126dc54824bdbaf0a32397a8a7bb28b2b015c0579305f6d085aa158cd1233e`, 37 kernels.

## Single-shot verify (`scripts/build-native.py`, no `--two-step`)

- `full_verification_execution_gas: 14,485,956`
- `full_verification_transaction_gas: 17,983,780` -- **1.07x over the 16,777,216 per-tx cap**,
  so single-shot is not deployable as the settlement path; this is why the two-step path below
  exists.
- `total_deployment_gas: 132,315,053`
- `entry_address: 0x998abeb3e57409262ae5b751f60747921b33613e`

Accept/reject checks against this deployment (`anvil_tamper_tests.py`, raw `eth_call` against
`verify(bytes,bytes32)`, same ABI pattern as OPSuccinct's own `two-step-check.py`):
- valid proof + correct digest: **accept**
- tampered proof (1 bit flipped at byte 1000): **revert**, selector `0x7ad2804b` = `AssertionFailed(uint256,uint256,uint256)`
- wrong digest (1 bit flipped in the correct digest): **revert**, same selector
- all-zero "wrong batch id" digest: **revert**, same selector

## Two-step streaming settlement (`scripts/build-native.py --two-step`)

Same `source_program_hash` as the single-shot build (consistency check passes). `native.json`:
`"abi":"begin-steps-v3"`, `context_bytes: 280314`, `statement_offset: 24160`, 2 steps,
1 WHIR segment, `step_bytes: 115000`.

`measure.py --zero-runs --skip-checkpoints --verification-gas-limit 16777216`:

| transaction | calldata_bytes | transaction_gas | cap_margin | receipt_gas_below_cap |
|---|---|---|---|---|
| begin | 61,124 | 10,887,978 | 5,889,238 | true |
| step0 | 75,780 | 3,018,600 (EIP-7623 floor applied) | 13,758,616 | true |
| step1 | 92,932 | 5,563,026 | 11,214,190 | true |

- `total_gas` (sum of the 3 transactions): 19,469,604
- `total_gas_under_eip7976`: 21,727,546
- `max_calldata_bytes`: 92,932
- `fits_mainnet_transaction` (aggregate, one-tx sense): false, as expected
- `fits_under_eip7976`: true; `receipt_gas_below_cap`: true for every transaction individually

This confirms the per-transaction fit even though the aggregate exceeds one transaction's cap --
exactly streaming settlement's point.

`entry_address` for this deployment: `0x172076e0166d1f9cc711c77adf8488051744980c`
(`whir_address: 0x202cce504e04bed6fc0521238ddf04bc9e8e15ab`).

Accept/reject checks on the two-step path (`lanea_twostep_tamper.py`, calling `begin(bytes,bytes32)`
directly against the live `entry_address` above; the valid case uses the same gas measure.py itself
uses for `begin`, 10,887,978, confirmed by the matching `gasUsed`):

| case | begin tx status | gasUsed | result |
|---|---|---|---|
| valid proof + correct digest | 1 | 10,887,978 | **accepted** (matches measure.py's own number exactly) |
| tampered proof (1 bit flipped at byte 1000) | 0 | 2,524,015 | **rejected**, reverted inside `begin` |
| wrong digest (1 bit flipped) | 0 | 2,308,133 | **rejected**, reverted inside `begin` |
| all-zero "wrong batch id" digest | 0 | 2,307,749 | **rejected**, reverted inside `begin` |

All three reject cases fail inside `begin()` itself -- before any `step` is sent -- because
`begin` checks the proof's own committed output digest against the caller-supplied
`outputDigest` and reverts on mismatch; a tampered proof either fails to decode or produces a
different committed digest than the untampered one, so it is caught the same way.
