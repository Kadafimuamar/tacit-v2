#!/usr/bin/env python3
"""Run the transactions test/slow/ForkGasExport.t.sol (and taxis/sol's ForkGasExportSeat.t.sol) wrote on go-ethereum's `evm t8n`,
each from its own dumped state, under Osaka and under Amsterdam, and record what each one did.

Why: the figures that decide whether a transaction fits a fork's rules are a real client's. t8n applies the fork's own rules to the
exact pre-state and calldata: under Osaka a gas limit above 16,777,216 is rejected; under Amsterdam (go-ethereum's EIP-8037) the limit
may be higher, the execution gas stays capped at 16,777,216 and what is above it pays for new state only.

Input (written with FORK_GAS_EXPORT=<name>):   <export dir>/<name>-<part>-state-<state>.json, <name>-<part>-tx-<scenario>.json
Usage:  python3 -I fork-gas.py <export dir> <name> <out dir> --system <file> [--system <file>] --evm <label>=<path to evm> [--evm ...]
                               [--only <regex on part-scenario>] [--sweep] [--forks Osaka,Amsterdam] [--tracer <calls.js>]
                               [--big-calls] [--least-calls] [--block-gas <n>] [--also-gas <n>]
<system file> is a geth alloc or genesis file holding the system contracts t8n calls at the end of a block and refuses to run
without: the two Prague request contracts (EIP-7002 at 0x00000961Ef48...7002, EIP-7251 at 0x0000BBdDc7CE...7251), in go-ethereum's
cmd/evm/testdata/34/alloc.json, and from go-ethereum 1.17.12 on, under Amsterdam, the two EIP-8282 builder contracts
(0x0000BFF4...8282 and 0x000064D6...8282), in its cmd/devp2p/internal/ethtest/testdata/genesis.json. Only those four accounts are
taken, each from the first file that has it.

One t8n run per (scenario, evm, fork, gas limit), traced with the small JavaScript tracer fork-gas-calls.js (every inner call: who,
gas given, gas used, error). go-ethereum's own callTracer cannot be used in t8n from Cancun on: the block's system call counts as a
second top-level call and it writes nothing. Gas limits by kind:
    call      16,777,216
    tripdead  16,777,216 and 4,300,000
    create    16,777,216 and 200,000,000 (rejected under Osaka; allowed under Amsterdam; the block gas limit of every run's
              env is 4,294,967,296)
A scenario with a `prior` is sent after its prior transactions in the same run; those get 16,777,216 under Osaka and 100,000,000
under Amsterdam, so that a prior that needs more than the cap there does not fail the one measured.
--sweep adds, for every `tripdead` scenario that expects StillWorks: a grid of gas limits, a binary search for the least limit that
gets past the gas floor, and every limit from 64 below it to 64 above it; after each the flag slot is read from the post-state.
For a `tripdead` scenario that expects to succeed, and for every `create`, it adds a binary search for the least gas limit at which
the transaction succeeds (up to 16,777,216 under Osaka, up to 200,000,000 under Amsterdam), and for the `tripdead` ones every
limit from 16 below it to 16 above it, one run each. In --sweep mode the plain runs above are not repeated.
--big-calls runs every `call` at 200,000,000 too (rejected under Osaka), as a `create` is. --least-calls makes --sweep search the
least gas limit for every `call` that expects to succeed as well. A scenario may carry `blockHashes` (block number to hash): they
go into the run's env, for a contract that reads BLOCKHASH. With --tracer fork-gas-state.js (a tracer with a step hook: slow) each
record also gets `stateGasSteps`, the EIP-8037 state gas the transaction's opcodes charged (frames that failed left out), and
`refundCounter`, the refund counter at the last opcode. --block-gas <n> sets the run's block gas limit (default 4,294,967,296) and
lowers the 200,000,000 above to it: with 60000000 a run shows what a block of mainnet's size today takes (a scenario with a `prior`
is not for this mode). --also-gas <n> (repeatable) runs every scenario at that gas limit too, for instance one above the block's.
Each record also has `toCodeBytes` (the size of the code the transaction is sent to, in the state it starts
from) and `slotsChanged` (storage slots whose value differs between that state and the post-state, the sender's aside): a
transaction that was meant to write and changed nothing was not the one meant.

Written under <out dir>/<evm label>/<fork>/<part>-<scenario>-g<gas>/ : result.json (t8n's own) and trace.json (the tracer's
output: the transaction and the flat list of its inner calls, calldata cut to its first 36 bytes and return data to its first 68);
and <out dir>/<summary>.json, one record per run (`blockGasUsed` is the block's figure from result.json: under Amsterdam the larger
of the execution-gas and state-gas counters over the run's transactions). The post-state itself is read (the flag slot) and not
kept. Nothing here needs a network or a key of value: the sender's key is the well-known
test key of anvil's first account, funded only in this throwaway state.
"""
import glob, json, os, re, shutil, subprocess, sys

SECRET = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil account 0 (public test key)
SENDER = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
CAP = 16_777_216
BLOCK_GAS = 1 << 32          # the env's block gas limit: room for a chain of priors at PRIOR_BIG each
BIG = 200_000_000
PRIOR_BIG = 100_000_000
SYSTEM = ("0x00000961ef480eb55e80d19ad83579a64c007002", "0x0000bbddc7ce488642fb579f8b00f3a590007251",
          "0x0000bff46984e3725691fa540a8c7589300d8282", "0x000064d678505ad48f8ccb093bc65613800e8282")
GRID = [30_000, 100_000, 500_000, 1_000_000, 2_000_000, 3_000_000, 4_000_000, 4_050_000, 4_100_000, 4_125_000, 4_150_000,
        4_200_000, 4_250_000, 4_300_000, 4_500_000, 5_000_000, 6_000_000, 8_000_000, 10_000_000, 12_000_000, 14_000_000,
        16_000_000, CAP, CAP + 1, 20_000_000, 30_000_000, 100_000_000, 1 << 30]   # above CAP: rejected under Osaka

_states = {}
TRACER = ""


def state(d, name, part, st, system):
    key = (part, st)
    if key not in _states:
        alloc = json.load(open(f"{d}/{name}-{part}-state-{st}.json"))
        clean = {}
        for a, acc in alloc.items():
            acc = dict(acc)
            acc.setdefault("balance", "0x0")
            clean[a.lower()] = acc
        clean[SENDER] = {"balance": hex(10**24), "nonce": "0x0", "code": "0x", "storage": {}}
        for a in SYSTEM:
            if a in system:
                clean[a] = system[a]
        _states[key] = clean
    return _states[key]


def tx_of(s, nonce, gas):
    t = {"gas": hex(gas), "gasPrice": "0x10", "input": s["data"], "nonce": hex(nonce), "value": hex(int(s["value"])),
         "v": "0x0", "r": "0x0", "s": "0x0", "secretKey": SECRET}
    if not s["create"]:
        t["to"] = s["to"]
    return t


def load_system(files):
    """The system contracts found in `files` (alloc files, or genesis files with an "alloc" key), by lower-case 0x address."""
    found = {}
    for f in files:
        j = json.load(open(f))
        j = j.get("alloc", j)
        for a, v in j.items():
            a = a.lower()
            a = a if a.startswith("0x") else "0x" + a
            if a in SYSTEM and a not in found:
                acc = {"balance": v.get("balance", "0x0"), "code": v.get("code", "0x"), "nonce": v.get("nonce", "0x1"), "storage": v.get("storage", {})}
                found[a] = acc
    return found


def slots_changed(alloc, post):
    """How many storage slots differ between two states (an absent slot is zero); the sender's and the system contracts' aside."""
    def flat(st):
        out = {}
        for a, acc in st.items():
            a = a.lower()
            if a == SENDER or a in SYSTEM:
                continue
            for k, v in (acc.get("storage") or {}).items():
                if int(v, 16):
                    out[(a, int(k, 16))] = int(v, 16)
        return out
    x, y = flat(alloc), flat(post)
    return sum(1 for k in set(x) | set(y) if x.get(k) != y.get(k))


def t8n(evm, fork, alloc, txs, s, out, keep=True):
    """One t8n run. Returns (result, traces by tx index, post alloc)."""
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)
    json.dump(alloc, open(f"{out}/alloc.json", "w"))
    json.dump(txs, open(f"{out}/txs.json", "w"))
    ts = int(s["timestamp"])
    env = {"currentCoinbase": "0x0000000000000000000000000000000000000c01", "currentDifficulty": "0x0",
           "currentRandom": "0x" + "00" * 32, "currentGasLimit": hex(BLOCK_GAS), "currentNumber": hex(int(s["number"])),
           "currentTimestamp": hex(ts), "parentTimestamp": hex(ts - 1), "currentBaseFee": "0x7",
           "parentUncleHash": "0x" + "00" * 32, "withdrawals": [], "parentBeaconBlockRoot": "0x" + "00" * 32,
           "currentExcessBlobGas": "0x0", "parentExcessBlobGas": "0x0", "parentBlobGasUsed": "0x0", "parentBaseFee": "0x7",
           "parentGasUsed": "0x0", "parentGasLimit": hex(BLOCK_GAS)}
    if s.get("blockHashes"):
        env["blockHashes"] = s["blockHashes"]
    json.dump(env, open(f"{out}/env.json", "w"))
    cmd = [evm, "t8n", "--input.alloc", f"{out}/alloc.json", "--input.txs", f"{out}/txs.json", "--input.env", f"{out}/env.json",
           "--state.fork", fork, "--state.chainid", s["chainId"], "--output.basedir", out, "--output.result", "result.json",
           "--output.alloc", "post.json", "--trace.tracer", TRACER]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        return {"t8nError": (p.stderr or p.stdout)[-1500:]}, {}, {}
    res = json.load(open(f"{out}/result.json"))
    post = json.load(open(f"{out}/post.json"))
    traces = {}
    for f in glob.glob(f"{out}/trace-*.json"):
        i = int(os.path.basename(f).split("-")[1])
        traces[i] = json.load(open(f))
        os.remove(f)
    for f in ("alloc.json", "txs.json", "post.json"):
        os.remove(f"{out}/{f}")
    if not keep:
        shutil.rmtree(out)
    return res, traces, post


def flag_of(post, s):
    at = s["flagAt"].lower()
    if int(at, 16) == 0:
        return None
    slot = int(s["flagSlot"])
    for k, v in (post.get(at, {}).get("storage") or {}).items():
        if int(k, 16) == slot:
            return int(v, 16)
    return 0


def record(res, traces, post, s, index, selectors):
    """What transaction `index` of the run did."""
    r = {"status": None, "gasUsed": None, "blockGasUsed": None, "txsInRun": None, "rejected": None, "error": None, "revert": None,
         "flag": flag_of(post, s) if post else None, "logs": None, "legCalls": [], "frames": None}
    if "t8nError" in res:
        r["rejected"] = "t8n failed: " + res["t8nError"]
        return r
    for rej in res.get("rejected") or []:
        if rej.get("index") == index:
            r["rejected"] = rej.get("error")
    receipts = res.get("receipts") or []
    done = [x for x in receipts if int(x.get("transactionIndex", "0x0"), 16) == index]
    if r["rejected"] is None and done:
        x = done[0]
        r["status"] = int(x["status"], 16)
        r["gasUsed"] = int(x["gasUsed"], 16)
        # the block's own figure, over every transaction of the run: under Amsterdam the larger of its two gas counters
        r["blockGasUsed"] = int(res["gasUsed"], 16) if res.get("gasUsed") else None
        r["txsInRun"] = len(receipts) + len(res.get("rejected") or [])
        r["logs"] = len(x.get("logs") or [])
        for k, v in x.items():   # anything a fork adds to a receipt
            if k not in ("root", "status", "cumulativeGasUsed", "logsBloom", "logs", "transactionHash", "contractAddress", "gasUsed",
                         "effectiveGasPrice", "blockHash", "transactionIndex", "type", "blobGasUsed", "blobGasPrice", "blockNumber"):
                r["receipt_" + k] = v
    t = traces.get(index)
    if t:
        r["error"] = t.get("error")
        out = t.get("output") or ""
        if t.get("error") == "execution reverted" and len(out) >= 10:
            r["revert"] = selectors.get(out[:10].lower(), out[:10])
        r["frames"] = 1 + len(t.get("calls") or [])
        r["intrinsicGas"] = t.get("intrinsicGas")
        for k in ("stateGasSteps", "refundCounter", "steps", "failedFrames"):
            if k in t:
                r[k] = t[k]
        w = s["watch"].lower()
        if int(w, 16) != 0:
            for c in t.get("calls") or []:
                if (c.get("to") or "").lower() == w:
                    r["legCalls"].append({"gas": c["gas"], "gasUsed": c.get("gasUsed"), "error": c.get("error"), "output": (c.get("output") or "")[:74]})
            if (t.get("to") or "").lower() == w and t.get("intrinsicGas") is not None:
                # sent straight to the leg: what the call itself used is the receipt less the intrinsic cost
                r["legCalls"].append({"gas": t["gas"] - t["intrinsicGas"], "gasUsed": t["gasUsed"] - t["intrinsicGas"], "error": t.get("error"),
                                      "output": out[:74], "topLevel": True})
    return r


def main():
    argv = sys.argv[1:]
    global TRACER, BLOCK_GAS, BIG
    evms, only, sweep, system, forks, summary = [], None, False, [], ["Osaka", "Amsterdam"], None
    big_calls = least_calls = False
    also = []
    tracer = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fork-gas-calls.js")
    pos = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--evm":
            label, path = argv[i + 1].split("=", 1)
            evms.append((label, path))
            i += 2
        elif a == "--only":
            only = re.compile(argv[i + 1])
            i += 2
        elif a == "--system":
            system.append(argv[i + 1])
            i += 2
        elif a == "--tracer":
            tracer = argv[i + 1]
            i += 2
        elif a == "--summary":
            summary = argv[i + 1]
            i += 2
        elif a == "--forks":
            forks = argv[i + 1].split(",")
            i += 2
        elif a == "--sweep":
            sweep = True
            i += 1
        elif a == "--block-gas":
            BLOCK_GAS = int(argv[i + 1])
            BIG = min(BIG, BLOCK_GAS)
            i += 2
        elif a == "--also-gas":
            also.append(int(argv[i + 1]))
            i += 2
        elif a == "--big-calls":
            big_calls = True
            i += 1
        elif a == "--least-calls":
            least_calls = True
            i += 1
        else:
            pos.append(a)
            i += 1
    d, name, outdir = pos
    os.makedirs(outdir, exist_ok=True)
    TRACER = open(tracer).read()
    system = load_system(system)
    print("system contracts added to every state:", sorted(system))
    versions = {}
    for label, path in evms:
        versions[label] = subprocess.run([path, "--version"], capture_output=True, text=True).stdout.strip()

    scen = {}
    for f in sorted(glob.glob(f"{d}/{name}-*-tx-*.json")):
        m = re.match(rf"{re.escape(name)}-(.+?)-tx-(.+)\.json$", os.path.basename(f))
        s = json.load(open(f))
        s["part"] = m.group(1)
        scen[(s["part"], s["name"])] = s
    selectors = {}
    for f in glob.glob(f"{d}/{name}-*-meta.json"):
        for k, v in json.load(open(f)).items():
            if isinstance(v, str) and re.fullmatch(r"0x[0-9a-fA-F]{8}", v):
                selectors[v.lower()] = k

    records, sweeps = [], []
    for (part, sname), s in scen.items():
        tag = f"{part}-{sname}"
        if only and not only.search(tag):
            continue
        alloc = state(d, name, part, s["state"], system)
        prior = []
        p = s
        while p.get("prior"):
            p = scen[(part, p["prior"])]
            prior.insert(0, p)
        gases = {"call": [CAP, BIG] if big_calls else [CAP], "tripdead": [CAP, 4_300_000], "create": [CAP, BIG]}[s["kind"]]
        gases = gases + [g for g in also if g not in gases]
        for label, evm in evms:
            for fork in forks:
                pgas = PRIOR_BIG if fork == "Amsterdam" else CAP
                for gas in ([] if sweep else gases):
                    txs = [tx_of(q, n, pgas) for n, q in enumerate(prior)] + [tx_of(s, len(prior), gas)]
                    out = f"{outdir}/{label}/{fork}/{tag}-g{gas}"
                    res, traces, post = t8n(evm, fork, alloc, txs, s, out)
                    r = record(res, traces, post, s, len(prior), selectors)
                    if traces.get(len(prior)):
                        json.dump(traces[len(prior)], open(f"{out}/trace.json", "w"))
                    r["toCodeBytes"] = None if s["create"] else (len(alloc.get(s["to"].lower(), {}).get("code", "0x")) - 2) // 2
                    r["slotsChanged"] = slots_changed(alloc, post) if post and not prior else None
                    r.update({"part": part, "scenario": sname, "kind": s["kind"], "expect": s["expect"], "note": s["note"], "evm": label,
                              "fork": fork, "gasLimit": gas, "chainId": s["chainId"], "calldataBytes": (len(s["data"]) - 2) // 2,
                              "state": s["state"], "prior": s.get("prior") or None})
                    records.append(r)
                    leg = "".join(f" leg[given {c['gas']:,} used {c['gasUsed']:,}{' ERR ' + c['error'] if c['error'] else ''}]" for c in r["legCalls"] if c["gasUsed"] is not None)
                    used = "-" if r["gasUsed"] is None else format(r["gasUsed"], ",")
                    print(f"{label:8s} {fork:10s} {tag:36s} limit {gas:>13,} status {r['status']} gasUsed {used:>12}"
                          f" {('revert ' + str(r['revert'])) if r['revert'] else (r['error'] or '')}{' flag ' + str(r['flag']) if r['flag'] is not None else ''}"
                          f"{' REJECTED ' + str(r['rejected'])[:160] if r['rejected'] else ''}{leg}", flush=True)

                if sweep and s["kind"] == "tripdead" and s["expect"] == "StillWorks":
                    sweeps.append(sweep_one(evm, label, fork, alloc, s, tag, outdir, selectors))
                elif sweep and s["expect"] == "ok" and (s["kind"] in ("tripdead", "create") or (least_calls and s["kind"] == "call")):
                    sweeps.append(least_one(evm, label, fork, alloc, s, prior, pgas, tag, outdir, selectors))

    summary = summary or f"summary{'-sweep' if sweep else ''}{'-' + re.sub(r'[^A-Za-z0-9]+', '_', only.pattern) if only else ''}"
    json.dump({"versions": versions, "cap": CAP, "blockGasLimit": BLOCK_GAS, "records": records, "sweeps": sweeps},
              open(f"{outdir}/{summary}.json", "w"), indent=1)
    print("versions:", versions)


def least_one(evm, label, fork, alloc, s, prior, pgas, tag, outdir, selectors):
    """The least gas limit at which the transaction succeeds (by bisection: every limit tried is listed)."""
    tmp = f"{outdir}/{label}/{fork}/{tag}-least-tmp"
    tried = []

    def one(gas):
        txs = [tx_of(q, n, pgas) for n, q in enumerate(prior)] + [tx_of(s, len(prior), gas)]
        res, traces, post = t8n(evm, fork, alloc, txs, s, tmp, keep=False)
        r = record(res, traces, post, s, len(prior), selectors)
        tried.append([gas, r["status"], r["gasUsed"], r["revert"] or r["error"] or (r["rejected"] or "")[:80] or None, r["flag"]])
        return r

    top = BIG if fork == "Amsterdam" else CAP
    hi_r = one(top)
    out = {"scenario": tag, "evm": label, "fork": fork, "kind": "least", "top": top, "leastLimitThatSucceeds": None, "gasUsedAtLeast": None,
           "justBelow": None, "flagAtLeast": None, "tried": tried,
           "atTop": {"status": hi_r["status"], "gasUsed": hi_r["gasUsed"], "blockGasUsed": hi_r["blockGasUsed"],
                     "why": hi_r["revert"] or hi_r["error"] or hi_r["rejected"]}}
    if hi_r["status"] == 1:
        lo, hi = 21_000, top
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if one(mid)["status"] == 1:
                hi = mid
            else:
                lo = mid
        at, under = one(hi), one(hi - 1)
        out.update({"leastLimitThatSucceeds": hi, "gasUsedAtLeast": at["gasUsed"], "blockGasUsedAtLeast": at["blockGasUsed"], "flagAtLeast": at["flag"],
                    "justBelow": {"status": under["status"], "gasUsed": under["gasUsed"], "why": under["revert"] or under["error"] or under["rejected"], "flag": under["flag"]}})
        if s["kind"] == "tripdead":
            # every limit around the least one, one run each (a success changes the state): [limit, status, why, gas used, flag]
            window, bad = [], []
            for g in range(hi - 16, hi + 17):
                r = one(g)
                window.append([g, r["status"], r["revert"] or r["error"], r["gasUsed"], r["flag"]])
                if (g >= hi) != (r["status"] == 1) or (r["flag"] == 1) != (r["status"] == 1):
                    bad.append(g)
            out.update({"window": window, "windowUnexpected": bad})
            print(f"           window of 33 limits around it: unexpected {bad}; under the least: {sorted({str(w[2]) for w in window if w[0] < hi})}", flush=True)
    print(f"{label:8s} {fork:10s} {tag:36s} LEAST limit that succeeds {out['leastLimitThatSucceeds']} (gas used there {out['gasUsedAtLeast']}, flag {out['flagAtLeast']}); "
          f"one under it: {out['justBelow']}; at {top:,}: status {hi_r['status']} gasUsed {hi_r['gasUsed']}", flush=True)
    return out


def sweep_one(evm, label, fork, alloc, s, tag, outdir, selectors):
    """No gas limit may set the flag while the leg works: a grid, the least limit past the floor, and every limit around it."""
    tmp = f"{outdir}/{label}/{fork}/{tag}-sweep-tmp"

    def one(gas):
        res, traces, post = t8n(evm, fork, alloc, [tx_of(s, 0, gas)], s, tmp, keep=False)
        return record(res, traces, post, s, 0, selectors)

    grid = []
    for gas in GRID:
        r = one(gas)
        grid.append({"gasLimit": gas, "status": r["status"], "gasUsed": r["gasUsed"], "revert": r["revert"], "error": r["error"],
                     "rejected": (r["rejected"] or "")[:120] or None, "flag": r["flag"],
                     "legGiven": [c["gas"] for c in r["legCalls"]], "legUsed": [c["gasUsed"] for c in r["legCalls"]]})
    lo, hi = 4_000_000, 4_300_000
    assert one(lo)["revert"] != "StillWorks" and one(hi)["revert"] == "StillWorks", "the search bounds do not hold"
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if one(mid)["revert"] == "StillWorks":
            hi = mid
        else:
            lo = mid
    # every limit from 64 under the least to 64 over it, one transaction each, in one run (none changes the state)
    gases = list(range(hi - 64, hi + 65))
    res, traces, post = t8n(evm, fork, alloc, [tx_of(s, n, g) for n, g in enumerate(gases)], s, tmp, keep=False)
    window, bad = [], []
    for n, g in enumerate(gases):
        r = record(res, traces, post, s, n, selectors)
        given = [c["gas"] for c in r["legCalls"]]
        window.append([g, r["status"], r["revert"], r["gasUsed"], given])
        want = "StillWorks" if g >= hi else "LowGas"
        if r["status"] != 0 or r["revert"] != want or (g >= hi and given != [4_000_000]) or (g < hi and given):
            bad.append(g)
    flags = sorted({str(x["flag"]) for x in grid} | {str(flag_of(post, s))})
    out = {"scenario": tag, "evm": label, "fork": fork, "leastLimitPastTheFloor": hi, "grid": grid, "window": window,
           "windowUnexpected": bad, "flagValuesSeen": flags}
    print(f"{label:8s} {fork:10s} {tag:36s} SWEEP least limit past the floor {hi:,}; window of 129 limits unexpected: {bad}; "
          f"flag values seen over {len(grid) + 1} post-states: {flags}", flush=True)
    for x in grid:
        print(f"           limit {x['gasLimit']:>13,} status {x['status']} gasUsed {x['gasUsed']} {x['revert'] or x['error'] or ''} "
              f"{'REJECTED ' + x['rejected'] if x['rejected'] else ''} flag {x['flag']} leg given {x['legGiven']} used {x['legUsed']}", flush=True)
    return out


if __name__ == "__main__":
    main()
