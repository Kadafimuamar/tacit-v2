#!/usr/bin/env python3
"""Run the stream transactions of a real zk shrink proof on go-ethereum's `evm t8n` and print the gas each one uses.

Why: Foundry's gas for these transactions depends on the Foundry version (about 8% apart between forge 1.5.1 and 1.11.0 for the same
bytecode and proof). A real client's number is the one to hold against the EIP-7825 cap of 16,777,216 gas. t8n applies the fork's
own rules: with --fork Osaka a transaction whose gas limit is above the cap is rejected and one that needs more than its limit fails.

Input: the files test/slow/BridgeGen2Export.t.sol writes (run it with BRIDGE_GEN2_EXPORT=<name>, from contracts/poolv2):
    slow-mode/<name>-alloc.json, <name>-tx0.hex, <name>-tx1.hex ... (one a transaction), <name>-meta.json
Usage:  python3 -I geth-gas.py <export dir> <name> <path to evm> <system alloc> [--fork Osaka|Prague]
<system alloc> is a geth alloc file that holds the two Prague request contracts (EIP-7002 at 0x00000961Ef48...7002 and EIP-7251 at
0x0000BBdDc7CE...7251), which t8n needs in the state from Prague on: the file go-ethereum ships for its own t8n tests,
<go mod cache>/github.com/ethereum/go-ethereum@<version>/cmd/evm/testdata/34/alloc.json (only those two accounts are taken from it).
`evm` is built with `go install github.com/ethereum/go-ethereum/cmd/evm@<version>` (the version used is printed by `evm --version`).
Everything is written under <export dir>/t8n-<name>/ ; the run needs no network and no key of value (the sender's key is the well-known
test key of anvil's first account, funded only in this throwaway state).
"""
import json, os, subprocess, sys

SECRET = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil account 0 (public test key)
SENDER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
CAP = 16_777_216


def main():
    argv = sys.argv[1:]
    fork = "Osaka"
    if "--fork" in argv:
        i = argv.index("--fork")
        fork = argv[i + 1]
        del argv[i:i + 2]
    d, name, evm, system = argv[0], argv[1], argv[2], argv[3]
    meta = json.load(open(f"{d}/{name}-meta.json"))
    alloc = json.load(open(f"{d}/{name}-alloc.json"))
    out = f"{d}/t8n-{name}"
    os.makedirs(out, exist_ok=True)

    # the state before the run, plus the sender
    clean = {}
    for a, acc in alloc.items():
        acc = dict(acc)
        acc.setdefault("balance", "0x0")
        clean[a.lower()] = acc
    clean[SENDER.lower()] = {"balance": hex(10**24), "nonce": "0x0", "code": "0x", "storage": {}}
    sysalloc = {a.lower(): v for a, v in json.load(open(system)).items()}
    for a in ("0x00000961ef480eb55e80d19ad83579a64c007002", "0x0000bbddc7ce488642fb579f8b00f3a590007251"):
        clean[a] = sysalloc[a]
    json.dump(clean, open(f"{out}/alloc.json", "w"))

    txs = []
    for k in range(meta["txs"]):
        data = open(f"{d}/{name}-tx{k}.hex").read().strip()
        txs.append({"gas": hex(CAP), "gasPrice": "0x10", "input": data, "nonce": hex(k), "to": meta["stream"], "value": "0x0",
                    "v": "0x0", "r": "0x0", "s": "0x0", "secretKey": SECRET})
    json.dump(txs, open(f"{out}/txs.json", "w"))

    env = {"currentCoinbase": "0x0000000000000000000000000000000000000c01", "currentDifficulty": "0x0",
           "currentRandom": "0x" + "00" * 32, "currentGasLimit": hex(1 << 30), "currentNumber": "0x1", "currentTimestamp": "0x1000",
           "parentTimestamp": "0xfff", "currentBaseFee": "0x7", "parentUncleHash": "0x" + "00" * 32, "withdrawals": [],
           "parentBeaconBlockRoot": "0x" + "00" * 32, "currentExcessBlobGas": "0x0", "parentExcessBlobGas": "0x0",
           "parentBlobGasUsed": "0x0", "parentBaseFee": "0x7", "parentGasUsed": "0x0", "parentGasLimit": hex(1 << 30)}
    json.dump(env, open(f"{out}/env.json", "w"))

    cmd = [evm, "t8n", "--input.alloc", f"{out}/alloc.json", "--input.txs", f"{out}/txs.json", "--input.env", f"{out}/env.json",
           "--state.fork", fork, "--state.chainid", "1", "--output.result", f"{out}/result.json", "--output.alloc", f"{out}/post.json"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        print("evm t8n failed:", p.returncode)
        print(p.stdout[-2000:])
        print(p.stderr[-4000:])
        sys.exit(1)
    res = json.load(open(f"{out}/result.json"))
    rej = res.get("rejected") or []
    if rej:
        print("REJECTED:", json.dumps(rej, indent=1))
    names = ["begin"] + [f"step {k}" for k in range(meta["txs"] - 1)]
    total = 0
    worst = 0
    for i, r in enumerate(res.get("receipts", [])):
        g = int(r["gasUsed"], 16)
        total += g
        worst = max(worst, g)
        print(f"{names[i]:7s} status {int(r['status'], 16)}  gasUsed {g:>12,}  ({100 * g / CAP:5.1f}% of the cap)")
    print(f"fork {fork}: {len(res.get('receipts', []))} receipts, total gasUsed {total:,}, largest {worst:,} of the cap {CAP:,} "
          f"(margin {CAP - worst:,} = {100 * (CAP - worst) / CAP:.1f}%)")
    # the stream's own verdict: the Verified event is the last transaction's log
    last = res["receipts"][-1] if res.get("receipts") else None
    if last is not None:
        print("last transaction logs:", len(last.get("logs", [])), "(a `Verified(digest)` event when the proof was accepted)")


if __name__ == "__main__":
    main()
