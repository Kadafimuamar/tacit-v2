# G9C — Wallet retry can double-pay: `slice(0, 2)` leaves a third disjoint spend alive

**Reporter:** daffy.wei
**Date:** 2026-12-28
**Repository:** `src-company/tacit-v2` at commit `c5d544c26b929e6e03f08a18af1d6e9af726274d`
**Component:** `dapp/pool-v2/wallet.js`, `spend()` (line 360)
**Severity:** **Medium (conditional, pre-launch)** — see rationale below
**Status:** Draft report with runnable PoC. This PR changes no wallet code.

## Executive summary

When a user retries a payment to the same payee, the wallet is supposed to build the
retry so that it spends a note from every earlier, still-live spend to that payee.
That is what makes the old spends and the retry mutually exclusive: whichever lands
first, the others can never land, because a nullifier can be spent only once.

The code caps that obligation at two earlier spends:

```js
// dapp/pool-v2/wallet.js:360
const redo = same.filter((g) => g === reverted || g.unsure || [...g.nfs].some((nf) => !pending.has(nf))).slice(0, 2);
const must = redo.map((g) => g.nfs), inFlight = same.some((g) => !redo.includes(g));
```

A spend has at most two inputs, so it can touch at most two earlier groups. But a
user can legitimately create **three pairwise-disjoint** spends to the same payee
(each new one while the previous is in flight, approving the `inFlight` warning).
If all three are then refused, a retry is only forced to touch the first two
groups. The third old spend — whose bytes the relayer already holds, which has no
deadline, whose root stays known, and which anyone may submit (`caller = 0` for
send/withdraw) — remains fully valid and can land after the retry.

Result: **the payee is paid twice for one intended payment.** In the PoC example
(pay 150 units, relayer fee 10, notes 6×100) the payee receives 300 units instead
of 150; the user loses an extra **150 units to the payee + 10 units fee to the
relayer = 160 units** in total. The per-incident ceiling is one full payment plus
its fee.

## Severity rationale (honest bounds)

- **Not a pure stranger attack.** It needs (1) a history of three disjoint spends
  to the same payee, which requires the user to approve the `inFlight` warning
  twice, (2) all three to end refused/unsure, and (3) someone holding the old
  spend bytes (the relayer, or anyone they leak to) to submit the third spend
  after the retry lands.
- **Pre-launch.** Pool v2 is alpha and not yet on mainnet with user funds, so live
  exposure today is zero. The bug would become live with the wallet as shipped.
- **Loss is bounded** by one payment + fee per incident, and the gain goes to the
  payee (plus one extra fee to the relayer), not to an arbitrary attacker.
- The retry confirmation also shows `inFlight: true` for the third group with
  "still on its way" wording even though that spend was already refused, which
  understates the risk at exactly the decision point.

Medium conditional reflects a real, proven double-pay in shipped wallet logic
whose preconditions and current exposure are limited.

## Root cause

`spend()` collects `same` = earlier tied groups paying the same payee
(`wallet.js:358`), filters to the eligible ones (`redo`: reverted, unsure, or with
a note free again), then truncates with `.slice(0, 2)` before turning them into
the `must` constraint for `pickInputs` (`spend.js:42-61`). The comment says "two
at most, what a spend can" — true for what one spend can *touch*, but the safety
invariant is stronger: **every** live earlier group must be excluded, and when
that is impossible with two inputs the retry must fail closed, not silently drop
the third group. `pickInputs` already fails closed (`null`) when `must` cannot be
satisfied; the slice is what prevents it from ever seeing the unsatisfiable case.

Groups beyond the slice are instead reported as `inFlight`, which only warns.

## Attack / failure scenario

Example: pay 150 units + 10 fee, wallet holds six 100-unit notes
(`nf1`…`nf6`). Each spend needs two notes.

1. **Spend 1** to payee P picks `nf2+nf1`, goes in flight (notes pending).
2. **Spend 2** to P while spend 1 is in flight: group 1 is not eligible for
   `redo`, `inFlight=true`, pending notes are excluded, so it picks the disjoint
   `nf4+nf3`. The user approves the in-flight warning.
3. **Spend 3** to P while spends 1–2 are in flight: picks disjoint `nf6+nf5`.
   Three pairwise-disjoint groups now exist, all created through the normal UI.
4. All three spends are **refused**. Pending notes are freed
   (`wallet.js:428`), the tied groups remain, and the old spend bytes stay valid:
   no deadline, root still known, `caller = 0`.
5. The user **retries** the payment. `same = 3`, but `redo` is sliced to 2, so
   `must` covers only groups 1–2. `pickInputs(need=160)` returns `[nf3, nf1]` —
   touching groups 1 and 2, **not group 3**.
6. The retry lands: payee receives 150, relayer 10.
7. Anyone holding spend 3's bytes submits it. Its nullifiers `nf6, nf5` were
   never spent, so it lands too: payee receives another 150, relayer another 10.

The user intended to pay 150 + 10 once and paid it twice.

## Proof of concept

Runnable PoC included in this PR: `dapp/pool-v2/poc-g9c-double-pay.mjs`.
It extracts the real `pickInputs` mechanically from `dapp/pool-v2/spend.js`
(not a hand copy), asserts the `.slice(0, 2)` is present at `wallet.js:360`, and
models wallet state (`pending`, tied groups, refusal freeing pending but keeping
tied) following `wallet.js:356-363,417-443`.

### Reproduction

```sh
node dapp/pool-v2/poc-g9c-double-pay.mjs
```

### Expected output

```text
wallet.js:360 = const redo = same.filter((g) => g === reverted || g.unsure || [...g.nfs].some((nf) => !pending.has(nf))).slice(0, 2);

== CANDIDATE: 3 disjoint groups, all refused, then retry ==
spend1 (in-flight) same= 0 redo= 0 inFlight= false pick= [ 'nf2', 'nf1' ]
spend2 while s1 in-flight, user approves inFlight same= 1 redo= 0 inFlight= true pick= [ 'nf4', 'nf3' ]
spend3 while s1+s2 in-flight, user approves inFlight same= 2 redo= 0 inFlight= true pick= [ 'nf6', 'nf5' ]
groups: nf2+nf1 | nf4+nf3 | nf6+nf5
3 groups pairwise disjoint: true
retry after 3 refused same= 3 redo= 2 inFlight= true pick= [ 'nf3', 'nf1' ]
retry touches old groups [1,2,3]: [ true, true, false ]
group3 can still land after retry: true
RESULT: payee receives retry 150 + spend3 old 150 = 300 units; user intended 150; extra user loss 150 units to payee + extra fee 10 units to relayer = 160 units total extra out (change returns the rest).

== REVERSE CONTROL A: only 2 groups ==
spend1 same= 0 redo= 0 inFlight= false pick= [ 'nf2', 'nf1' ]
spend2 in-flight same= 1 redo= 0 inFlight= true pick= [ 'nf4', 'nf3' ]
retry same= 2 redo= 2 inFlight= false pick= [ 'nf3', 'nf1' ]
retry touches both groups: [ true, true ] => both old spends die, double-pay impossible

== REVERSE CONTROL B: fix must=all eligible groups (no slice) ==
spend1 same= 0 redo= 0 inFlight= false pick= [ 'nf2', 'nf1' ]
spend2 same= 1 redo= 0 inFlight= true pick= [ 'nf4', 'nf3' ]
spend3 same= 2 redo= 0 inFlight= true pick= [ 'nf6', 'nf5' ]
retry mustAll same= 3 redo= 3 inFlight= false pick= null
retry mustAll pick: null => fail-closed (2 inputs cannot touch 3 disjoint groups)

== CONTROL C: need fits 1 note (small PAY) ==
spend1 same= 0 redo= 0 inFlight= false pick= [ 'nf2', 'nf1' ]
spend2 same= 1 redo= 0 inFlight= true pick= [ 'nf4', 'nf3' ]
spend3 same= 2 redo= 0 inFlight= true pick= [ 'nf6', 'nf5' ]
pick need=90: [ { nf: 'nf3', v: 100n }, { nf: 'nf1', v: 100n } ]

VERDICT: PROVEN at wallet-logic level with the real pickInputs
```

The decisive lines are `retry touches old groups [1,2,3]: [ true, true, false ]`
and `group3 can still land after retry: true`.

## Reverse controls

- **A — only two groups:** the retry touches both groups, both old spends die,
  double-pay is impossible. This is the case the current code handles.
- **B — proposed fix (`must` = all eligible groups, no slice):**
  `pickInputs` returns `null`; the retry fails closed because two inputs cannot
  touch three disjoint groups. Overlapping groups can still pass, correctly.
- **C — small payment (need fits one note):** the two-group `must` still forces
  a pair pick `[nf3, nf1]`; group 3 remains alive. The bug is not specific to
  the payment size.

## Impact

- **Victim:** the wallet user, who pays one extra full payment plus fee.
- **Gain:** the payee receives a duplicate payment; the relayer collects a
  second fee. A malicious or compromised relayer is the natural party to submit
  the refused spend; the bytes are also sufficient for anyone else who obtains
  them.
- **Ceiling:** one payment + fee per incident. Repeatable only if the user
  recreates the three-group history.
- **Live exposure today:** none — pool v2 is alpha, pre-mainnet. This is a
  pre-launch wallet-logic bug.

## Recommended fix

Fail closed: require the retry to touch **every** eligible earlier group, and
refuse the relayed retry when two inputs cannot do that.

```diff
-    const redo = same.filter((g) => g === reverted || g.unsure || [...g.nfs].some((nf) => !pending.has(nf))).slice(0, 2);
+    const redo = same.filter((g) => g === reverted || g.unsure || [...g.nfs].some((nf) => !pending.has(nf)));
```

`pickInputs` then returns `null` for three disjoint groups, which the existing
error path can surface as e.g. "earlier payments to this payee are still live;
wait for them to settle or self-send". The self-send path uses the same `must`,
so it becomes safe by the same change. Additionally:

- Only mark groups that are genuinely in flight as `inFlight` in the
  confirmation; a refused group must not be described as "still on its way".
- Consider also refusing to create a third disjoint spend to the same payee
  while two groups are live, so the unsatisfiable state cannot arise.
- Regression test: three disjoint refused groups + retry must yield no pick
  (control B in the PoC), and two groups + retry must still succeed (control A).

This PR is the report only; it does not change wallet code.

## Limitations

- The PoC proves the bug at wallet-logic level: real `pickInputs` extracted from
  source, wallet state modelled exactly from `wallet.js`. It does not run the
  full wallet end-to-end (the vendor bundle `dapp/vendor/tacit-deps.min.js` is
  not in this snapshot), and group formation is read from code then modelled.
- Core binding was checked separately and is not the issue: recipient, fee,
  relayer, caller, memos and exit data are all bound in `extHash` and recomputed
  by the contract, so a relayer cannot redirect a spend — only resubmit it.
- Concurrent parallel `spend()` calls and the relay worker server side were
  reviewed separately and are out of scope for this finding.

— daffy.wei
