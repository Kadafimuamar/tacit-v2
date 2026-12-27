# Fast mode through the real deploy path (local anvil)

`test/runs/fast-deploy-smoke.sh` lands the suite with `script/DeployPoolV2.s.sol` on a fresh local anvil, proves two real fast
statements for the pool that deploy landed (the sealed phase-2 key and the garnish v2 prover), and runs `FastDeploySmoke.s.sol`
against it: shield, every refusal, one real spend, replay, the `fastOff` switch. Everything below is output of that script,
run on a machine with 32 vCPUs and 187 GB RAM with forge/anvil/cast 1.5.1 and node 24.12.0 at commit 8582a23ce. The script
reproduces all of it. Runs 2 to 6 passed end to end (run 2 with forge's default deploy flags on an
anvil that did not refuse gas limits over the cap, runs 3 to 6 on the cap-enforcing anvil described below, run 3 with `--skip-simulation`
at 105 and runs 4 to 6 with the script's defaults).

The figures are for the zk stack of that commit (stream code hash 0xcd8484fd…66e4), not the pinned one
(`DeployPoolV2.ZK_STREAM_CODEHASH`, 0xbd80ef94…529e), which has not been run through this smoke. For the pinned stack,
`DualModeRealTest.test_dualDeployLimitsAndIdempotent` logs each deploy's billed-gas estimate as `ZkStack._land2` computes it:
S2 `ZkZerocheckStage` 15,363,088 (15,324,434 below), so the cap margins below carry over to within about 40k gas. Sent to a
local node, the pinned S2 used 15,375,297 gas (`script/DeployPoolV2.s.sol`), against 15,336,667 in this run.

The garnish runtime of that commit (code hash 0x85ea4df8…5083 below) is not the pinned one either. `DualMode.GARNISH_RUNTIME`
is now 0xa51445da…e685: the same program with a test of the returned size after each modexp and SHA-256 call (21 gas a call,
1,113 gas a verification). It has not been run through this smoke; `FastRealKeyTest`, `FastGarnishTest` and
`GarnishFailClosedTest` replay real packets on it.

```
KEYS=<dir with transact_final.zkey transact_vk.json transact.wasm seal.json> contracts/poolv2/test/runs/fast-deploy-smoke.sh
```

`KEYS` holds the four public files of `test/fixtures/fast-real/README.md` (CIDs and sha256 there; the fixture tool checks each
sha256 against the seal's, and all four matched). About three minutes end to end. Needs network once, for CreateX's code
(anvil has the CREATE2 factory built in but not CreateX, which the deploy lands most of the suite through).

## What was deployed

`DeployPoolV2.s.sol` with `POOL_V2_DEPLOYER` = anvil account 0, `POOL_V2_NO_TAXIS=true`, no `POOL_V2_DEV_VERIFIER`: the BLS verifier is
the ceremony `TransactVerifier`, pinned by `CEREMONY_VERIFIER_INITCODE_HASH` (0x793fcb16…85aa); the script's own checks passed.
29 transactions, all status 0x1, 63,658,897 gas in total (the same in every run: it is deterministic). On chain 31337, tag `v1`:

| contract | address |
|---|---|
| pool | 0x086461B8C97A5a3736fAd31B7687a2F0f8518950 |
| DualMode (the pool's only verifier) | 0x0c3D44cD2AE3BB44c7DD20BFd87c352B1fC1A29e |
| BLS12-381 verifier (fast leg), ceremony | 0xeb68d4a3F92Dab8CDfb1059Eb7B40e31B8DC51BB |
| garnish v2 (fast leg) | 0xfDDB8ed606252702ED083b79E7cD699939F63100 |
| zk shrink stream (slow leg) | 0x9Cc8b4dd666f83154D763362A4275D40D628892e |
| BridgeGate's sp1Verifier | 0x6B818a2ca31c822258E488E6c813c7EDA5837981 |

Read back from the chain after the spend: the pool's verifier is DualMode; DualMode's BLS verifier and garnish are the suite's; the
garnish runtime is `GARNISH_RUNTIME` (codehash 0x85ea4df8…5083); the BLS verifier's code equals this build's `TransactVerifier`
(codehash 0x730bf1fd…ab8f); the slow leg's stream is a contract (codehash 0xcd8484fd…66e4).

## Deploy gas limits and EIP-7825

Forge's default 130 % gas multiplier gives the zk stack's largest deploy transaction (S2 `ZkZerocheckStage`, 15,336,667 gas used)
a gas limit of 22,429,875, over the per-transaction cap of 16,777,216 that EIP-7825 sets from Osaka on. anvil 1.5.1 does not
enforce the cap (a `cast send --gas-limit 20000000` was mined on it, and the first full run, with forge's defaults, passed), so the
script starts anvil with `--gas-limit 16777216`: this anvil then refuses a transaction whose limit is above the block gas limit,
which is what a node that enforces 7825 would do. `ZkStack._land2` has its own `TX_CAP` check, but it checks the billed-gas
estimate it prints (15,324,434 for S2), not the limit forge puts on the transaction.

Sweep of forge's flags, deploy only (`DEPLOY_ONLY=1`), fresh cap-enforcing anvil each time:

| forge flags | result |
|---|---|
| defaults (130 %, simulation on) | stops after 8 blocks at S2: `intrinsic gas too high -- tx.gas_limit > env.block.gas_limit` |
| `--gas-estimate-multiplier 100` / `98` | the same stop at S2 |
| `--gas-estimate-multiplier 97` | 29/29 land; largest limit 16,736,137 (41,079 under the cap); smallest limit/gas used 1.031 |
| `--gas-estimate-multiplier 96` | stops after 20 blocks: `Transaction Failure` (a mined deploy transaction failed; its revert reason was not read) |
| `--gas-estimate-multiplier 95` / `90` | stops after 1 block: `Transaction Failure` |
| `--skip-simulation --gas-estimate-multiplier 100` | 29/29 land; largest limit 15,573,539; smallest limit/gas used 1.002 |
| `--skip-simulation --gas-estimate-multiplier 105` | 29/29 land; largest limit 16,352,215 (425,001 under the cap); smallest 1.053 |
| `--skip-simulation --gas-estimate-multiplier 110` / `130` | stops after 8 blocks at S2, over the cap |

With the simulation on, only 97 works: the limit forge set for S2 at 130 % is 22,429,875, which is 130 % of 17,253,750, 12.5 % above the
15,336,667 gas the transaction is billed, so S2 is under the cap only at 97 % or less, and at 96 % a deploy transaction failed (cause not
read). With the simulation skipped, forge asks the node for `eth_estimateGas` and the window is wider (100 and 105 measured; the estimate
for S2 is 15,573,539 on this anvil, so the cap is crossed between 105 and 110).

The script defaults to `--skip-simulation --gas-estimate-multiplier 105`; `GAS_MULT= DEPLOY_ARGS= DEPLOY_ONLY=1` reproduces the first row.
Another client's `eth_estimateGas` for S2 may differ from this anvil's, so a real deploy should first be tried with these flags on a chain
that enforces 7825 (or on a fork of one through an anvil started with `--gas-limit 16777216`). `ZkStack.sol` sets no gas limit on S2's factory call;
an explicit one would make the deploy independent of forge's flags.

All 29 deploy transactions with the default flags of the script (limits as mined, read back with `cast tx <hash> gas`):

```
  #  gasUsed    gasLimit   limit/used  tx
  0    1506863    1604521  1.065       CREATE2 -> 0x4e59b448
  1    1864535    1985707  1.065       CREATE2 -> 0x4e59b448
  2    1045523    1113672  1.065       CREATE2 -> 0x4e59b448
  3     146005     154703  1.060       CREATE2 -> 0x4e59b448
  4     821881     874944  1.065       CREATE2 -> 0x4e59b448
  5    5145295    5481685  1.065       CREATE2 -> 0x4e59b448
  6      76097      80205  1.054       CREATE2 -> 0x4e59b448
  7      67989      71565  1.053       CREATE2 -> 0x4e59b448
  8   15336667   16352215  1.066       CREATE2 -> 0x4e59b448          (S2 ZkZerocheckStage)
  9    1459379    1553815  1.065       CREATE2 -> 0x4e59b448
 10    2886297    3074694  1.065       CREATE2 -> 0x4e59b448
 11    2810655    2993432  1.065       CREATE2 -> 0x4e59b448
 12    4581121    4879532  1.065       CREATE2 -> 0x4e59b448
 13    2294682    2443497  1.065       CREATE2 -> 0x4e59b448
 14    2613660    2783307  1.065       CREATE2 -> 0x4e59b448
 15     330485     351055  1.062       CREATE2 -> 0x4e59b448
 16    1321543    1406591  1.064       CREATE2 -> 0x4e59b448
 17    1399769    1508901  1.078       deployCreate3(bytes32,bytes) -> 0xba5ed099
 18    1881187    2029185  1.079       deployCreate3(bytes32,bytes) -> 0xba5ed099
 19    2100976    2266729  1.079       deployCreate3(bytes32,bytes) -> 0xba5ed099
 20     448154     480350  1.072       deployCreate3(bytes32,bytes) -> 0xba5ed099
 21     812448     874161  1.076       deployCreate3(bytes32,bytes) -> 0xba5ed099
 22    2496197    2693908  1.079       deployCreate3(bytes32,bytes) -> 0xba5ed099
 23    2517674    2718234  1.080       deployCreate3(bytes32,bytes) -> 0xba5ed099
 24    2481124    2676419  1.079       deployCreate3(bytes32,bytes) -> 0xba5ed099
 25    2004072    2162039  1.079       deployCreate3(bytes32,bytes) -> 0xba5ed099
 26    1445755    1558693  1.078       deployCreate3(bytes32,bytes) -> 0xba5ed099
 27    1092374    1176691  1.077       deployCreate3(bytes32,bytes) -> 0xba5ed099
 28     670490     720737  1.075       deployCreate3(bytes32,bytes) -> 0xba5ed099
total gas used 63658897, 29 transactions
```

## The fast statements

Both are made for the deployed pool on chain 31337 (`extHash` binds both, so a fixture is good for one pool address only).
`a` is the spend; `b` has another exit/fee split (another `extHash`) and checks that the two legs are bound to one statement.
Proof = 0x00 (mode) || 512 B BLS || garnish packet. The fixture tool's timings in runs 4 to 6, on that machine with 8 garnish threads:

| run | proof bytes (a / b) | BLS prove | garnish setup | garnish prove (grind) | grind nonce (a / b) |
|---|---|---|---|---|---|
| 4 | 120,417 / 119,997 | 2.2 s / 2.5 s | 1.1 s | 1.8 s (0.22 s) / 1.9 s (0.42 s) | 1,922,740 / 4,062,617 |
| 5 | 120,473 / 120,557 | 2.5 s / 2.3 s | 1.1 s | 3.6 s (2.0 s) / 3.6 s (2.1 s) | 28,404,135 / 22,122,598 |
| 6 | 120,165 / 120,781 | 2.3 s / 2.2 s | 1.1 s | 2.2 s (0.95 s) / 2.5 s (1.1 s) | 13,329,037 / 10,989,396 |

The packet size varies with the run (shared Merkle siblings between queries); the grind is a search for a nonce below 2^(256−23),
about 8.4 M tries on average, so its time varies most. This is a server, not a device: nothing here times proving on a phone or laptop.

## Refusals (read-only, from account 4, 20M gas each)

Each case must revert with the named error and leave the root and the nullifiers as they were. Output of run 6:

```
  --- the legs on the deployed contracts (read-only calls) ---
  PASS  BLS12-381 leg accepts (the ceremony verifier at the deployed address)
  PASS  garnish v2 leg accepts (raw runtime at the deployed address)
  PASS  DualMode accepts (both legs)
  --- one flipped bit in the BLS part: a data byte of A, B and C, and two padding bytes ---
  PASS  refused: BLS bit flipped at byte 101 (A data)
  PASS  refused: BLS bit flipped at byte 151 (B data)
  PASS  refused: BLS bit flipped at byte 384 (B last byte)
  PASS  refused: BLS bit flipped at byte 501 (C data)
  PASS  refused: BLS bit flipped at byte 6 (A padding)
  PASS  refused: BLS bit flipped at byte 201 (B padding)
  --- one flipped bit in the garnish packet: early body, last byte, the grind nonce (low byte, high byte) ---
  PASS  refused: garnish bit flipped at byte 813 (body)
  PASS  refused: garnish bit flipped at byte 2944 (grind nonce, low byte)
  PASS  refused: garnish bit flipped at byte 2913 (grind nonce, high byte: nonce >= 2^64)
  PASS  refused: garnish bit flipped at byte 120164 (last byte)
  --- the two legs bound to one statement: each leg valid for ITS statement, mixed ---
  PASS  refused: BLS valid for A + garnish packet valid for B (garnish leg must refuse)
  PASS  refused: BLS valid for B + garnish packet valid for A (BLS leg must refuse)
  --- a wrong public input (each of these changes the statement the pool computes) ---
  PASS  refused: out[1] + 1
  PASS  refused: exit - 1 (publicOut changes)
  PASS  refused: exit - 1, fee + 1 (same publicOut, other extHash)
  PASS  refused: recipient changed (extHash)
  PASS  refused: relayer changed (extHash)
  PASS  refused: memo0 byte flipped (extHash)
  PASS  refused: nullifier 0 + 1
  PASS  refused: asset 5 (not listed in this pool)
  PASS  refused: root not in the pool's history
  PASS  refused: A's proof under B's exit/fee split
  --- the proof's shape ---
  PASS  refused: BLS proof alone (no garnish packet)
  PASS  refused: garnish packet alone (no BLS proof)
  PASS  refused: mode byte 0x02
  PASS  refused: mode byte 0xff
  PASS  refused: fast bytes under the slow tag 0x01
  PASS  refused: empty proof
  PASS  refused: proof one byte short
  PASS  refused: proof one byte over FAST_MAX_PROOF
  --- a valid proof with trailing bytes (information, not a pass/fail) ---
  INFO  refused with one trailing zero byte, error selector:
  0x09bde339
  PASS  pool state unchanged by all of the above (root, nullifiers)
  refusals: ALL PASS
```

Every case is refused with `InvalidProof()` (0x09bde339) except the two that the pool refuses before it asks the verifier:
`UnknownAsset` (asset 5) and `UnknownRoot`. A flipped BLS bit is refused whether it lands in a data byte or in the zero padding that
EIP-2537's encoding requires (the 512 bytes are A (G1, 128 B) || B (G2, 256 B) || C (G1, 128 B), each 64-byte field element starting
with 16 zero bytes). The two mixed rows are the check that a valid BLS proof of the other statement, and a valid packet of the other
statement, are each refused on their own while the other leg accepts. Byte offsets are counted from the mode byte at 0; the garnish
nonce is packet word 75 (calldata word 83 of the garnish call, which starts with the 8 public words); the sample proof's nonce word
was read to confirm it.

## The real spend

`transact` from account 3 with a 12,000,000 gas limit, after a shield of 1 ETH from account 2 (544,011 gas). Output of run 6:

```
  spend: proof bytes 120165
  spend: transact calldata bytes 123140
  spend: zero bytes in it 1144
  spend: EIP-7623 floor gas 4912280
  PASS  root after the spend = the fixture's
  PASS  nullifier 0 spent
  PASS  recipient paid exit * unit
  PASS  relayer paid fee * unit
  PASS  held fell by exit + fee
  PASS  two outputs added to the tree
  spend: ALL PASS
```

| | run 3 | run 4 | run 5 | run 6 |
|---|---|---|---|---|
| T1 gasUsed | 4,928,360 | 4,923,030 | 4,922,900 | 4,912,280 |
| signed type-2 transaction | 123,637 B | 123,509 B | 123,541 B | 123,253 B |

(T1 is the spend. Signed size from `cast tx <hash> --raw`, against geth's 131,072-byte txpool limit.) The gas used is the EIP-7623 calldata
floor, 21,000 + 10 per token (a zero byte is one token, any other byte four): in run 6 the script computes it from the calldata (123,140 B,
1,144 of them zero: 21,000 + 10 × (1,144 + 4 × 121,996) = 4,912,280) and prints `calldata floor 4912280: gas used equals it` against the
receipt. The floor binds because the execution itself (about 2.2M with the real garnish, per `dual-mode.md`) costs less; the differences
between runs are the zero bytes of the random proof. At `FAST_MAX_PROOF` (124,476 B) the same transaction would be about 127.5 KB
signed (run 5's 123,541 B plus the 4,003 bytes the proof would have over its 120,473), so about 3.5 KB are left under the limit for `exitData`.

## Replay and the `fastOff` switch

This output was recorded before `tripG1` and `tripG2` were removed from `DualMode`. The script now checks instead that
`tripDead` reverts `StillWorks` with 5,000,000 gas and `LowGas` with 1,000,000, and that `fastOff` stays false.

```
  --- replay ---
  PASS  refused: the same transaction again (nullifier spent)
  --- the fastOff switch does not misfire ---
  PASS  fastOff is false after honest traffic
  PASS  reverts NotTheLog: tripG1(0)
  PASS  reverts NotTheLog: tripG2(0)
  PASS  reverts NotTheLog: tripG1(1)
  PASS  reverts NotTheLog: tripG2(1)
  PASS  reverts NotTheLog: tripG1(2)
  PASS  reverts NotTheLog: tripG2(2)
  PASS  reverts NotTheLog: tripG1(1311768467294899695)
  PASS  reverts NotTheLog: tripG2(1311768467294899695)
  PASS  reverts NotTheLog: tripG1(52435875175126190479447740508185965837690552500527637822603658699938581184512)
  PASS  reverts NotTheLog: tripG2(52435875175126190479447740508185965837690552500527637822603658699938581184512)
  PASS  reverts NotTheLog: tripG1(52435875175126190479447740508185965837690552500527637822603658699938581184513)
  PASS  reverts NotTheLog: tripG2(52435875175126190479447740508185965837690552500527637822603658699938581184513)
  PASS  reverts NotTheLog: tripG1(52435875175126190479447740508185965837690552500527637822603658699938581184514)
  PASS  reverts NotTheLog: tripG2(52435875175126190479447740508185965837690552500527637822603658699938581184514)
  PASS  fastOff is still false after the wrong scalars
  --- wiring and code (read back from the chain) ---
  PASS  pool's verifier is DualMode
  PASS  DualMode's BLS verifier is the suite's
  PASS  DualMode's garnish is the suite's, runtime = GARNISH_RUNTIME
  PASS  BLS verifier code = the build's TransactVerifier
  PASS  slow leg's stream is a contract
  BLS verifier codehash 0x730bf1fd57bde661f478b176096b47898dc2589f4dfa049224e31886d374ab8f
  garnish codehash 0x85ea4df8c6850ba084baed365525a10fe59b77d90cc12710b62d8abaae6d5083
  slow stream address 0x9Cc8b4dd666f83154D763362A4275D40D628892e
  slow stream codehash 0xcd8484fd45f3946708c890adb28d0e88bfb6fd0a9a9769c3fbbd9549e0a966e4
  afterSpend: ALL PASS
```

(`…512`, `…513`, `…514` are R−1, R and R+1, R being the BLS12-381 scalar field order 0x73eda753…00000001: the 14 wrong scalars that
run gave `tripG1` and `tripG2`, which `DualMode` does not have.) Reading `src/DualMode.sol` as it stands: `fastOff` is written in one
place, `tripDead`, which anyone may call and which sets it only when the BLS leg, given `CANARY_GAS`, does not accept the canary proof
the constructor kept. It reverts `StillWorks` while the leg accepts, `LowGas` unless `CANARY_FLOOR` gas is left for the leg's call and
`TooDeep` unless two further calls fit under it. `verifyProof` is a `view`: it reads `fastOff` (`!fastOff && _fast(...)` for mode 0x00)
and cannot write it, so no accepted, refused or malformed proof can set it. The smoke exercises what is safe: honest traffic leaves it
false, and `tripDead` over the working leg reverts `StillWorks` with 5,000,000 gas and `LowGas` with 1,000,000.

## Not exercised

- Slow mode. The deploy lands the real zk stack (17 contracts through the CREATE2 factory: the stages, their data contracts and the shrink
  stream) and the smoke reads the stream's address and codehash back, but no batch was published and no slow proof was verified here.
- txBTC / Taxis adapters (`POOL_V2_NO_TAXIS=true`) and BridgeGate (its `sp1Verifier` is landed, nothing calls it).
- A real chain that enforces EIP-7825 (the cap is modelled by the block gas limit, see above), another client's `eth_estimateGas`, and the
  mainnet deploy path (chain 1 needs `POOL_V2_TACITBLOCKS`).
- A real txpool: the signed size is computed from the raw transaction, nothing was submitted to geth.
- `tripDead` over a BLS leg that has stopped: the deploy's leg works, so the switch is not thrown here (the unit tests in
  `test/DualMode.t.sol` and `test/audit/AuditDualSwitch.t.sol` replace the leg's code).
- ETH only: no ERC-20 asset, no `exitData`, no contract recipient or relayer, no non-zero `caller`.
- Proving on a device; the DEV verifier path (`POOL_V2_DEV_VERIFIER`); redeploying over an existing suite on the same chain.
