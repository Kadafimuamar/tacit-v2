#!/usr/bin/env python3
"""Print the tables of results.md from the summary files fork-gas.py wrote (one record per t8n run).

Usage:  python3 -I fork-gas-tables.py <dir with summary-*.json, sweep-*.json, least-*.json>

Every figure printed is read from a summary record, which fork-gas.py filled from a t8n output (result.json's receipt and block
figure, the tracer's call list, the post-state's flag slot). The one figure computed here is a margin: 4,000,000 less the gas the
leg used. The script stops if the two evm releases differ anywhere, so one table stands for both.
"""
import json, sys

CAP = 16_777_216
BIG = 200_000_000
A, B = "v1.17.12", "v1.17.11"
WHY = {"0xc05cee7a": "CreateX `FailedContractCreation`"}   # CreateX's error when the inner creation fails


def n(x):
    return "-" if x is None else format(x, ",")


def load(d, name):
    return json.load(open(f"{d}/{name}.json"))


def main():
    d = sys.argv[1]
    base = [load(d, x) for x in ("summary-base", "summary-zk", "summary-seat")]
    recs = [r for j in base for r in j["records"]]
    versions = base[0]["versions"]
    by = {}
    for r in recs:
        by.setdefault((r["part"], r["scenario"], r["fork"], r["gasLimit"]), {})[r["evm"]] = r
    for k, v in by.items():
        a, b = v[A], v[B]
        same = all(a[f] == b[f] for f in ("status", "gasUsed", "blockGasUsed", "revert", "error", "flag", "rejected"))
        same = same and [(c["gas"], c["gasUsed"], c["error"]) for c in a["legCalls"]] == [(c["gas"], c["gasUsed"], c["error"]) for c in b["legCalls"]]
        assert same, f"the two evm releases differ at {k}"

    def strip(x):
        x = dict(x)
        x.pop("evm")
        return json.dumps(x, sort_keys=True)

    sweeps = {}
    for name in ("sweep-tripdead-works", "least-tripdead-stopped", "least-create", "least-seat"):
        s = load(d, name)["sweeps"]
        assert sorted(strip(x) for x in s if x["evm"] == A) == sorted(strip(x) for x in s if x["evm"] == B), f"{name}: the releases differ"
        sweeps[name] = {(x["scenario"], x["fork"]): x for x in s if x["evm"] == A}
    z12, z11 = load(d, "least-zk-12")["sweeps"], load(d, "least-zk-11")["sweeps"]
    assert sorted(strip(x) for x in z12) == sorted(strip(x) for x in z11), "least-zk: the releases differ"
    sweeps["least-zk"] = {(x["scenario"], x["fork"]): x for x in z12}
    runs = sum(len(j["records"]) for j in base)
    print(f"evm releases: {versions[A]} and {versions[B]}; {len(by)} (scenario, fork, gas limit) combinations run on each "
          f"({runs} runs), every figure below identical on both; the sweeps and searches are identical on both too.\n")

    def rec(part, scen, fork, gas=CAP):
        return by[(part, scen, fork, gas)][A]

    def why(r):
        if r["rejected"]:
            return "rejected: " + r["rejected"].split(" (")[0]
        w = r["revert"] or r["error"]
        return WHY.get(w, w) if w else ""

    def st(r):
        if r["rejected"]:
            return "rejected"
        return "ok" if r["status"] == 1 else "failed"

    def calls(title, part, rows, leg):
        print(f"### {title}\n")
        head = "| scenario | what | calldata bytes | Osaka gas | Amsterdam gas | Amsterdam, larger counter | status Osaka / Amsterdam | within 16,777,216 |"
        print(head + (" BLS leg used, Osaka / Amsterdam |" if leg else ""))
        print("|---|---|---:|---:|---:|---:|---|---|" + ("---|" if leg else ""))
        for scen in rows:
            o, a = rec(part, scen, "Osaka"), rec(part, scen, "Amsterdam")
            single = a["txsInRun"] == 1
            fits = "yes" if o["status"] == 1 and a["status"] == 1 else "NO"
            line = (f"| `{scen}` | {o['note']} | {n(o['calldataBytes'])} | {n(o['gasUsed'])} | {n(a['gasUsed'])} | "
                    f"{n(a['blockGasUsed']) if single else 'n/a (run has a prior)'} | {st(o)} / {st(a)} | {fits} |")
            if leg:
                lo = ", ".join(n(c["gasUsed"]) for c in o["legCalls"]) or "not called"
                la = ", ".join(n(c["gasUsed"]) for c in a["legCalls"]) or "not called"
                line += f" {lo} / {la} |"
            print(line)
        print()

    calls("A. Pool transactions (gas limit 16,777,216)", "pool",
          ["shield", "shield-memo", "fast", "slow-n1", "slow-n256", "alone", "slow-off-n256"], False)

    print("### B1. `tripDead()` with the WORKING verifier\n")
    print("| contract | fork | gas limit | status | reverts with | gas used | flag after | gas given to the leg | gas the leg used | 4,000,000 less used |")
    print("|---|---|---:|---|---|---:|---|---:|---:|---:|")
    for part, scen, name, flag in (("pool", "tripdead-works", "`DualMode`", "`fastOff`"), ("bridge", "bridge-tripdead-works", "`BridgeDualVerifier`", "`blsOff`")):
        for fork in ("Osaka", "Amsterdam"):
            for gas in (CAP, 4_300_000):
                r = rec(part, scen, fork, gas)
                (c,) = r["legCalls"]
                print(f"| {name} | {fork} | {n(gas)} | {st(r)} | `{r['revert']}` | {n(r['gasUsed'])} | {flag} = {r['flag']} | {n(c['gas'])} | {n(c['gasUsed'])} | {n(4_000_000 - c['gasUsed'])} |")
    print()

    print("### B2. `tripDead()` with the WORKING verifier, over gas limits\n")
    print("| contract | fork | least limit that gets past the gas floor | every limit below it | every limit from it up | 129 limits around it (64 below to 64 above) | limits above 16,777,216 | flag values seen in every post-state |")
    print("|---|---|---:|---|---|---|---|---|")
    for scen, name in (("pool-tripdead-works", "`DualMode`"), ("bridge-bridge-tripdead-works", "`BridgeDualVerifier`")):
        for fork in ("Osaka", "Amsterdam"):
            x = sweeps["sweep-tripdead-works"][(scen, fork)]
            least = x["leastLimitPastTheFloor"]
            lo = sorted({e["revert"] or e["error"] for e in x["grid"] if e["gasLimit"] < least and not e["rejected"]})
            hi = sorted({e["revert"] or e["error"] for e in x["grid"] if e["gasLimit"] >= least and not e["rejected"]})
            given = sorted({tuple(e["legGiven"]) for e in x["grid"] if e["gasLimit"] >= least and not e["rejected"]})
            assert given == [(4_000_000,)], given
            above = [e for e in x["grid"] if e["gasLimit"] > CAP]
            if all(e["rejected"] for e in above):
                ab = f"{len(above)} tried, all rejected (`transaction gas limit too high`)"
            else:
                ab = f"{len(above)} tried (up to {n(max(e['gasLimit'] for e in above))}), all accepted, all `{'`, `'.join(sorted({e['revert'] for e in above}))}`"
            print(f"| {name} | {fork} | {n(least)} | {', '.join('`' + w + '`' for w in lo)} ({len([e for e in x['grid'] if e['gasLimit'] < least])} limits from {n(x['grid'][0]['gasLimit'])}) | "
                  f"{', '.join('`' + w + '`' for w in hi)}, leg given 4,000,000 | {len(x['window'])} limits, {len(x['windowUnexpected'])} unexpected | {ab} | {', '.join(x['flagValuesSeen'])} ({len(x['grid']) + 1} post-states) |")
    print()

    print("### B3. What the canary costs the working verifier\n")
    print("| verifier | fork | gas the leg used inside `tripDead` (given 4,000,000) | 4,000,000 less used | the same call as a transaction of its own: gas used (with the transaction's own cost) |")
    print("|---|---|---:|---:|---:|")
    for part, scen, direct, name in (("pool", "tripdead-works", "canary-direct", "`TransactVerifier` (pool, ceremony key)"),
                                     ("bridge", "bridge-tripdead-works", "bridge-canary-direct", "`BridgeSP1Verifier` (bridge)")):
        for fork in ("Osaka", "Amsterdam"):
            (c,) = rec(part, scen, fork)["legCalls"]
            dr = rec(part, direct, fork)
            assert dr["status"] == 1
            print(f"| {name} | {fork} | {n(c['gasUsed'])} | {n(4_000_000 - c['gasUsed'])} | {n(dr['gasUsed'])} |")
    print()

    print("### B4. `tripDead()` with a STOPPED verifier\n")
    print("| contract | the leg's code | fork | gas limit | status | gas used | flag after | gas given to the leg | gas the leg used | least gas limit that sets the flag | one below it |")
    print("|---|---|---|---:|---|---:|---|---:|---:|---:|---|")
    for part, pre, name, flag in (("pool", "", "`DualMode`", "`fastOff`"), ("bridge", "bridge-", "`BridgeDualVerifier`", "`blsOff`")):
        for kind, code in (("revert", "reverts at once (`5f5ffd`)"), ("burn", "burns all it is given (`fe`)")):
            scen = f"{pre}tripdead-stopped-{kind}"
            for fork in ("Osaka", "Amsterdam"):
                x = sweeps["least-tripdead-stopped"][(f"{part}-{scen}", fork)]
                assert x["windowUnexpected"] == [] and x["flagAtLeast"] == 1 and x["justBelow"]["flag"] == 0
                for gas in (CAP, 4_300_000):
                    r = rec(part, scen, fork, gas)
                    (c,) = r["legCalls"]
                    print(f"| {name} | {code} | {fork} | {n(gas)} | {st(r)} | {n(r['gasUsed'])} | {flag} = {r['flag']} | {n(c['gas'])} | {n(c['gasUsed'])} | "
                          f"{n(x['leastLimitThatSucceeds'])} | `{x['justBelow']['why']}`, flag {x['justBelow']['flag']} |")
    print()

    calls("C. Bridge transactions (gas limit 16,777,216)", "bridge",
          ["bridge-verify-relay", "bridge-verify-mint", "bridge-verify-relay-off", "gate-attest", "gate-mint", "gate-attest-off"], True)

    def creates(title, part, rows, sweepname, counter):
        print(f"### {title}\n")
        print("| scenario | what | calldata bytes | Osaka at 16,777,216 | least limit, Osaka | Amsterdam at 16,777,216 | Amsterdam at 200,000,000 |"
              + (" Amsterdam, larger counter |" if counter else "") + " least limit, Amsterdam | within 16,777,216 under Amsterdam |")
        print("|---|---|---:|---|---:|---|---|" + ("---:|" if counter else "") + "---:|---|")
        for scen in rows:
            o, a, big, ob = rec(part, scen, "Osaka"), rec(part, scen, "Amsterdam"), rec(part, scen, "Amsterdam", BIG), rec(part, scen, "Osaka", BIG)
            assert ob["rejected"] and "too high" in ob["rejected"]
            lo, la = sweeps[sweepname][(f"{part}-{scen}", "Osaka")], sweeps[sweepname][(f"{part}-{scen}", "Amsterdam")]

            def cell(r):
                return f"{st(r)}, {n(r['gasUsed'])}" + (f" ({why(r)})" if r["status"] != 1 else "")
            line = f"| `{scen}` | {o['note']} | {n(o['calldataBytes'])} | {cell(o)} | {n(lo['leastLimitThatSucceeds'])} | {cell(a)} | {cell(big)} |"
            if counter:
                assert big["txsInRun"] == 1
                line += f" {n(big['blockGasUsed'])} |"
            line += f" {n(la['leastLimitThatSucceeds'])} | {'yes' if a['status'] == 1 else 'NO'} |"
            print(line)
        print()

    creates("D1. Deployments: pool and bridge", "pool",
            ["create-dualmode", "create-dualmode-plain", "create-pool", "create-pool-plain", "create-pool-2assets", "create-pool-2assets-plain"], "least-create", True)
    creates("D1 (continued): bridge", "bridge", ["create-bridgedual", "create-bridgedual-plain", "create-gate", "create-gate-plain"], "least-create", True)
    creates("D2. Deployments: txBTC seat gate (taxis/sol)", "seat", ["create-seat-gate", "create-seat-draw", "create-seat-locks", "create-seat-art"], "least-seat", True)
    creates("D3. Deployments: the pool's zk stack, 17 CREATE2-factory transactions in order", "zk", [f"zk-{i:02d}" for i in range(17)], "least-zk", False)

    tot = {f: sum(rec("zk", f"zk-{i:02d}", f, BIG if f == "Amsterdam" else CAP)["gasUsed"] for i in range(17)) for f in ("Osaka", "Amsterdam")}
    last = rec("zk", "zk-16", "Amsterdam", BIG)
    print(f"zk stack, all 17: sum of the receipts' gas {n(tot['Osaka'])} under Osaka, {n(tot['Amsterdam'])} under Amsterdam (each at 200,000,000 there); "
          f"the block's figure after all 17 in one Amsterdam block (the larger counter) {n(last['blockGasUsed'])}.")


if __name__ == "__main__":
    main()
