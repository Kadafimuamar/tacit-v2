#!/usr/bin/env python3
"""Run the stream transactions of a real zk shrink proof on a local anvil and print the gas each receipt reports.

LOCAL ONLY: it refuses a chain that is not 31337. It loads the state test/slow/BridgeGen2Export.t.sol dumped into the anvil
(code, storage and nonces, with anvil's own setters), sends every exported transaction from anvil's account 0 (unlocked there,
a public test key) with a gas limit of 16,777,216, and checks that the stream then holds `verified[digest]`.

Input: the files test/slow/BridgeGen2Export.t.sol writes (run it with BRIDGE_GEN2_EXPORT=<name>, from contracts/poolv2):
    slow-mode/<name>-alloc.json, <name>-tx0.hex, <name>-tx1.hex ... (one a transaction), <name>-meta.json
Usage:  python3 -I anvil-gas.py <rpc url> <export dir> <name>
The anvil is the caller's, started with the EIP-7825 cap in force as tools/bridge-gen2/pin-streams.sh starts its own:
    anvil --port <port> --hardfork prague --gas-limit 16777216      (or --enable-tx-gas-limit on an anvil that has it)
"""
import json, sys, time, urllib.request

FROM = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"   # anvil account 0
CAP = 16_777_216


def main():
    rpc, d, name = sys.argv[1:]
    n = [0]

    def call(method, params):
        n[0] += 1
        body = json.dumps({"jsonrpc": "2.0", "id": n[0], "method": method, "params": params}).encode()
        req = urllib.request.Request(rpc, data=body, headers={"Content-Type": "application/json"})
        r = json.load(urllib.request.urlopen(req, timeout=600))
        if "error" in r:
            raise SystemExit(f"{method}: {r['error']}")
        return r["result"]

    if int(call("eth_chainId", []), 16) != 31337:
        raise SystemExit("refused: the chain is not 31337")
    meta = json.load(open(f"{d}/{name}-meta.json"))
    word = lambda x: "0x" + x.removeprefix("0x").rjust(64, "0")
    for a, acc in json.load(open(f"{d}/{name}-alloc.json")).items():
        if a.lower() == FROM.lower():
            continue
        if acc.get("code", "0x") not in ("0x", ""):
            call("anvil_setCode", [a, acc["code"]])
        for k, v in (acc.get("storage") or {}).items():
            call("anvil_setStorageAt", [a, word(k), word(v)])
        if int(str(acc.get("nonce", "0x0")), 0):
            call("anvil_setNonce", [a, hex(int(str(acc["nonce"]), 0))])
    stream = meta["stream"]
    if call("eth_getCode", [stream, "latest"]) in ("0x", ""):
        raise SystemExit("the stream has no code in the loaded state")

    names = ["begin"] + [f"step {k}" for k in range(meta["txs"] - 1)]
    total = worst = 0
    digest = None
    for k in range(meta["txs"]):
        data = open(f"{d}/{name}-tx{k}.hex").read().strip()
        if k == 0:
            digest = data[2 + 8 + 64:2 + 8 + 128]   # begin(bytes chunk, bytes32 digest): the second word
        h = call("eth_sendTransaction", [{"from": FROM, "to": stream, "gas": hex(CAP), "data": data}])
        r = None
        for _ in range(1200):   # the anvil mines at once, but the receipt may come a moment after the hash
            r = call("eth_getTransactionReceipt", [h])
            if r:
                break
            time.sleep(0.1)
        if not r:
            raise SystemExit(f"{names[k]}: no receipt")
        g, ok = int(r["gasUsed"], 16), int(r["status"], 16)
        total += g
        worst = max(worst, g)
        print(f"{names[k]:7s} status {ok}  calldata {(len(data) - 2) // 2:>7,} B  gasUsed {g:>12,}  ({100 * g / CAP:5.1f}% of the cap)")
        if ok != 1:
            raise SystemExit(f"{names[k]} failed")
    sel = call("web3_sha3", ["0x" + b"verified(bytes32)".hex()])[:10]
    settled = int(call("eth_call", [{"to": stream, "data": sel + digest}, "latest"]), 16)
    print(f"guest {meta.get('guest')}: {meta['txs']} transactions, total gasUsed {total:,}, largest {worst:,} of the cap {CAP:,} "
          f"(margin {CAP - worst:,} = {100 * (CAP - worst) / CAP:.1f}%), verified[0x{digest}] = {settled}")
    if settled != 1:
        raise SystemExit("the stream did not settle the proof")


if __name__ == "__main__":
    main()
