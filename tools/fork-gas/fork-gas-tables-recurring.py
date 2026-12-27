#!/usr/bin/env python3
"""Print the tables of the recurring-transaction measurement from the summary files run-recurring.sh's jobs wrote.

Usage:  python3 -I fork-gas-tables-recurring.py <results dir>      (the one that holds rec/, rec-60m/ and rec-state/)

Every figure printed is read from a summary record, which fork-gas.py filled from a t8n output (result.json's receipt and block
figure, the tracer's output, the post-state). Computed here, and marked so in the headings: the headroom (16,777,216 less a figure,
over 16,777,216) and, for the header relay, "receipt less state gas". The script stops if the two evm releases differ anywhere, so
one table stands for both.
"state gas (opcodes)" is what the state-gas tracer summed over the opcodes of frames that did not fail (EIP-8037: a new storage slot,
a new account). The code deposit of a creation is charged when its frame ends, not at an opcode, and is not in it. The block figure
is the client's own: the larger of the block's execution-gas and state-gas counters.
A least limit marked * is one where the transaction succeeds but uses another amount of gas than it does at 16,777,216: it took
another path there (a call inside it ran out of gas and the contract went on), so it is not the limit the transaction needs.
"""
import glob, json, os, re, sys

CAP = 16_777_216
BIG = 200_000_000
BLOCK = 60_000_000
A, B = "v1.17.12", "v1.17.11"
SAME = ("status", "gasUsed", "blockGasUsed", "revert", "error", "flag", "rejected", "slotsChanged", "toCodeBytes", "calldataBytes")


def n(x):
    return "-" if x is None else format(x, ",")


def load(d, pat):
    out = []
    for f in sorted(glob.glob(f"{d}/{pat}")):
        out.append((os.path.basename(f), json.load(open(f))))
    return out


def both(files, what):
    """records by (part, scenario, fork, gas limit), and sweeps by (tag, fork): each must be the same on the two releases."""
    recs, sweeps, versions = {}, {}, {}
    for name, j in files:
        versions.update(j["versions"])
        for r in j["records"]:
            recs.setdefault((r["part"], r["scenario"], r["fork"], r["gasLimit"]), {})[r["evm"]] = r
        for s in j["sweeps"]:
            sweeps.setdefault((s["scenario"], s["fork"]), {})[s["evm"]] = s
    for k, v in recs.items():
        assert set(v) == {A, B}, f"{what}: {k} was not run on both releases: {sorted(v)}"
        for f in SAME:
            assert v[A].get(f) == v[B].get(f), f"{what}: the two evm releases differ at {k}, {f}: {v[A].get(f)} / {v[B].get(f)}"
    for k, v in sweeps.items():
        assert set(v) == {A, B}, f"{what}: the search {k} was not run on both releases: {sorted(v)}"
        x, y = dict(v[A]), dict(v[B])
        x.pop("evm"), y.pop("evm")
        assert json.dumps(x, sort_keys=True) == json.dumps(y, sort_keys=True), f"{what}: the searches differ at {k}"
    return {k: v[A] for k, v in recs.items()}, {k: v[A] for k, v in sweeps.items()}, versions


def ok(r):
    if r is None:
        return "-"
    if r["rejected"]:
        return "REJECTED"
    return "yes" if r["status"] == 1 else "NO (" + str(r["revert"] or r["error"]) + ")"


def pct(x):
    return "-" if x is None else f"{100 * (CAP - x) / CAP:.1f}%"


def main():
    d = sys.argv[1]
    recs, least, versions = both(load(f"{d}/rec", "rec-*.json") + load(f"{d}/rec", "least-*.json"), "rec")
    recs60, least60, _ = both(load(f"{d}/rec-60m", "rec60-*.json") + load(f"{d}/rec-60m", "least60-*.json"), "rec-60m")
    state = {}
    for name, j in load(f"{d}/rec-state", "state-*.json"):
        for r in j["records"]:
            state[(r["part"], r["scenario"], r["gasLimit"])] = r
    print(f"evm releases: {versions[A]} and {versions[B]}. {len(recs)} (transaction, fork, gas limit) combinations and {len(least)} "
          f"least-limit searches in a block of 4,294,967,296, {len(recs60)} combinations and {len(least60)} searches in a block of "
          f"60,000,000: each run on both releases, every figure identical on both.\n")

    def rec(part, scen, fork, gas=CAP):
        return recs.get((part, scen, fork, gas))

    # ── the first measurement's figures, reproduced
    print("## Reproduction of the first measurement (results.md)\n")
    print("| scenario | Osaka gas | Amsterdam gas | Amsterdam block figure | results.md | same |")
    print("|---|---|---|---|---|---|")
    want = {"fast": (4_904_840, 7_883_672), "shield": (544_011, 904_291)}
    for scen in ("fast", "shield", "alone", "slow-n256"):
        o, a = rec("pool", scen, "Osaka"), rec("pool", scen, "Amsterdam")
        if not o:
            continue
        w = want.get(scen)
        same = "-" if not w else ("yes" if (o["gasUsed"], a["gasUsed"]) == w else "NO")
        print(f"| pool-{scen} | {n(o['gasUsed'])} | {n(a['gasUsed'])} | {n(a['blockGasUsed'])} | {(n(w[0]) + ' / ' + n(w[1])) if w else '-'} | {same} |")
    print()

    def table(title, part, scens, note=""):
        print(f"## {title}\n")
        if note:
            print(note + "\n")
        print("| transaction | calldata bytes | Osaka gas | fits 16,777,216, Osaka | Amsterdam gas (receipt) | Amsterdam block figure | "
              "fits 16,777,216, Amsterdam | least limit, Osaka | least limit, Amsterdam | headroom under Amsterdam (computed) | "
              "state gas (opcodes) | slots changed |")
        print("|---|---|---|---|---|---|---|---|---|---|---|---|")
        worst = None
        for scen in scens:
            o, a = rec(part, scen, "Osaka"), rec(part, scen, "Amsterdam")
            if not o or not a:
                continue
            ab = rec(part, scen, "Amsterdam", BIG)
            shown = a if a["status"] == 1 or not ab else ab
            so, sa = least.get((f"{part}-{scen}", "Osaka")), least.get((f"{part}-{scen}", "Amsterdam"))
            lo = so and so["leastLimitThatSucceeds"]
            la = sa and sa["leastLimitThatSucceeds"]
            # the same path at the least limit as at the cap?
            oo = "*" if lo and so["gasUsedAtLeast"] != o["gasUsed"] else ""
            aa = "*" if la and sa["gasUsedAtLeast"] != shown["gasUsed"] else ""
            st = state.get((part, scen, shown["gasLimit"]))
            sg = st and st.get("stateGasSteps")
            if st:
                assert st["gasUsed"] == shown["gasUsed"] and st["status"] == shown["status"], f"the state-gas pass differs at {part}-{scen}"
            mark = "" if shown is a else f" (at {n(BIG)})"
            # what the transaction needs under Amsterdam: its least limit, or the gas it uses where the least limit is another path's
            need = max(la or 0, shown["gasUsed"] or 0) if aa or not la else la
            if o["expect"] == "ok" and need and (worst is None or need > worst[1]):
                worst = (scen, need)
            print(f"| {scen} | {n(o['calldataBytes'])} | {n(o['gasUsed'])} | {ok(o)} | {n(shown['gasUsed'])}{mark} | {n(shown['blockGasUsed'])} | {ok(a)} | "
                  f"{n(lo)}{oo} | {n(la)}{aa} | {pct(need) if o['expect'] == 'ok' and need else '-'} | {n(sg)} | {n(a['slotsChanged'])} |")
        if worst:
            print(f"\nLargest under Amsterdam: {worst[0]}, {n(worst[1])}: headroom {pct(worst[1])} of 16,777,216.")
        print()
        return worst

    def steps(part):
        """begin, then every step the export wrote for this stream (as many as the stream's STEPS)"""
        ks = {int(m.group(1)) for k in recs if k[0] == part for m in [re.fullmatch(r"stream-step(\d+)", k[1])] if m}
        return ["stream-begin"] + [f"stream-step{k}" for k in sorted(ks)]

    table("1. The bridge's batch stream (part sbatch)", "sbatch", steps("sbatch"))
    table("2. The pool's stream and the publish (part spool)", "spool", steps("spool") + ["stream-publish"])

    # the same transactions sent one after the other from the first state
    print("## The streams again, one block each, every state made by the client itself\n")
    print("| part | transaction | Osaka: status, gas | Amsterdam: status, gas | same gas as alone |")
    print("|---|---|---|---|---|")
    for part, scens in (("sbatch", steps("sbatch")), ("spool", steps("spool") + ["stream-publish"])):
        for scen in scens:
            o, a = rec(part, "seq-" + scen, "Osaka"), rec(part, "seq-" + scen, "Amsterdam")
            if not o:
                continue
            o1, a1 = rec(part, scen, "Osaka"), rec(part, scen, "Amsterdam")
            same = "yes" if (o["gasUsed"], a["gasUsed"]) == (o1["gasUsed"], a1["gasUsed"]) else f"NO ({n(o1['gasUsed'])} / {n(a1['gasUsed'])})"
            print(f"| {part} | {scen} | {ok(o)}, {n(o['gasUsed'])} | {ok(a)}, {n(a['gasUsed'])} | {same} |")
    print()

    table("3. BridgeDualVerifier.verifyProof and the gate (part bridge)", "bridge",
          ["bridge-verify-relay", "bridge-verify-mint", "gate-attest", "gate-mint", "bridge-verify-relay-off", "gate-attest-off"])
    table("3a. The gate over the real pool code (part bridgepool)", "bridgepool", ["gate-attest", "gate-mint"])
    table("3b. BridgeGate.crossOut over a stand-in pool verifier (part gateout)", "gateout",
          ["crossout-eth-first", "crossout-eth", "crossout-token-first", "crossout-token"])

    # ── the header relay
    print("## 4. BitcoinHeaderRelay.advanceTip (part relay)\n")
    print("| headers | calldata bytes | Osaka at 16,777,216 | Osaka gas | Amsterdam at 16,777,216 | Amsterdam gas there | Amsterdam at 200,000,000 | "
          "gas there (receipt) | block figure there | least limit, Osaka | least limit, Amsterdam | state gas (opcodes) | receipt less state gas (computed) | "
          "block of 60,000,000: at 60,000,000 | gas there | least limit in that block | at 60,000,001 there | at 61,000,000 there |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    names = sorted({k[1] for k in recs if k[0] == "relay"}, key=lambda s: (s != "relay-first-001", s))
    for scen in names:
        o, a, ab = rec("relay", scen, "Osaka"), rec("relay", scen, "Amsterdam"), rec("relay", scen, "Amsterdam", BIG)
        lo, la = least.get((f"relay-{scen}", "Osaka")), least.get((f"relay-{scen}", "Amsterdam"))
        st = state.get(("relay", scen, BIG))
        sg = st and st.get("stateGasSteps")
        less = None
        if st:
            assert st["gasUsed"] == ab["gasUsed"], f"the state-gas pass differs at relay-{scen}"
            if ab["status"] == 1:
                # no refund and no creation in advanceTip: the receipt is execution gas plus state gas, and the state gas is the block figure
                assert st["refundCounter"] == 0 and (sg == ab["blockGasUsed"] or ab["gasUsed"] - sg == ab["blockGasUsed"]), f"relay-{scen}: the split does not add up"
                less = ab["gasUsed"] - sg
        b = recs60.get(("relay", scen, "Amsterdam", BLOCK))
        b1, b2 = recs60.get(("relay", scen, "Amsterdam", BLOCK + 1)), recs60.get(("relay", scen, "Amsterdam", 61_000_000))
        l60 = least60.get((f"relay-{scen}", "Amsterdam"))
        for x in (lo, la, l60):
            assert not x or not x["leastLimitThatSucceeds"] or x["gasUsedAtLeast"] == (o if x is lo else ab)["gasUsed"], f"relay-{scen}: another path at the least limit"
        label = scen.replace("relay-", "").replace("first-001", "1 (first call after deployment)").lstrip("0")
        print(f"| {label} | {n(o['calldataBytes'])} | {ok(o)} | {n(o['gasUsed'])} | {ok(a)} | {n(a['gasUsed'])} | {ok(ab)} | {n(ab['gasUsed'])} | "
              f"{n(ab['blockGasUsed'])} | {n(lo and lo['leastLimitThatSucceeds'])} | {n(la and la['leastLimitThatSucceeds'])} | {n(sg)} | {n(less)} | "
              f"{ok(b) if b else '-'} | {n(b and b['gasUsed'])} | {n(l60 and l60['leastLimitThatSucceeds'])} | {ok(b1) if b1 else '-'} | {ok(b2) if b2 else '-'} |")
    rej = sorted({(k[3], str(v["rejected"])[:200]) for k, v in recs60.items() if v["rejected"]})
    if rej:
        print("\nRejections in the block of 60,000,000, by gas limit (the client's own words; the same for every count of headers):")
        for gas, why in rej:
            print(f"- {n(gas)}: {why}")
    print()

    def all_of(part):
        return sorted({k[1] for k in recs if k[0] == part})

    order = ["seatrun-enlist", "seatrun-serve", "seatrun-arm", "seatrun-ask", "seatrun-ask-second", "seatrun-keepnow", "seatrun-keep",
             "seatrun-draw16", "seatrun-draw16-second", "seatrun-share", "seatrun-vouch", "seatrun-vouch-last", "seatrun-list16",
             "seatrun-reserve16", "seatrun-show", "seatrun-mint", "seatrun-nft-approve", "seatrun-vault-deposit-first",
             "seatrun-vault-withdraw", "seatrun-vault-deposit", "seatrun-redeem-commit", "seatrun-claim", "seatrun-drop16"]
    assert sorted(order) == all_of("seatrun"), f"seatrun scenarios: {all_of('seatrun')}"
    table("5a. txBTC's seat gate, a lock of sixteen (taxis/sol, part seatrun)", "seatrun", order)
    table("5b. A draw that looks at 480 seats and finds nobody (part seatlook)", "seatlook", all_of("seatlook"))
    table("5b2. A draw of sixteen after many looks (part seatmany)", "seatmany", all_of("seatmany"))
    order = ["seatrun-reserve", "seatrun-show", "seatrun-mint", "seatrun-nft-approve", "seatrun-vault-deposit-first", "seatrun-wrap",
             "seatrun-unwrap", "seatrun-token-approve", "seatrun-shieldin", "seatrun-redeem", "seatrun-claim"]
    assert sorted(order) == all_of("taxis"), f"taxis scenarios: {all_of('taxis')}"
    table("5c. txBTC through the pool, a lock of three (contracts/poolv2, part taxis)", "taxis", order)

    table("6a. ShieldBoxes (part box)", "box", ["complete-eth-first", "complete-eth", "complete-token-first", "refund-eth-first"])
    table("6b. SwapEscrow over a stand-in pool verifier (part escrow)", "escrow", ["lock", "claim", "refund"])
    table("6c. shieldMany of eight, and payMany calldata (part more)", "more", ["shield-many-8"] + [f"paymany-calldata-{k}" for k in (1, 2, 3)])
    rej = sorted({(k[1], k[2], k[3], str(v["rejected"])[:220]) for k, v in recs.items() if v["rejected"] and k[0] == "more"})
    if rej:
        print("Rejected (the client's own words):")
        for scen, fork, gas, why in rej:
            print(f"- {scen}, {fork}, gas limit {n(gas)}: {why}")
        print()

    # every transaction that was meant to succeed and did not at the cap under Amsterdam
    bad = sorted((k[0], k[1]) for k, v in recs.items() if k[2] == "Amsterdam" and k[3] == CAP and v["expect"] == "ok" and v["status"] != 1 and not k[1].startswith("seq-"))
    print("## Transactions that do not succeed with 16,777,216 under Amsterdam\n")
    for part, scen in bad:
        print(f"- {part}-{scen}")
    if not bad:
        print("none")
    # a transaction sent to an address without code, or one that changed nothing, was not the one meant
    odd = sorted((k[0], k[1], k[2], "no code at the address" if v.get("toCodeBytes") == 0 else "no slot changed") for k, v in recs.items()
                 if k[3] == CAP and v["expect"] == "ok" and v["status"] == 1 and (v.get("toCodeBytes") == 0 or v.get("slotsChanged") == 0))
    print("\n## Succeeded but changed no storage slot, or was sent to an address without code\n")
    for x in odd:
        print("- " + " ".join(x))
    if not odd:
        print("none")
    # every transaction the releases reject above the cap under Osaka, in the client's own words
    words = sorted({str(v["rejected"])[:120] for k, v in recs.items() if k[2] == "Osaka" and k[3] == BIG and v["rejected"]})
    print("\n## Osaka at 200,000,000 (every transaction)\n")
    for w in words:
        print("- " + w)


if __name__ == "__main__":
    main()
