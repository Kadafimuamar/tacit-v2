#!/usr/bin/env python3
"""What the gate would answer, asked before a proof is spent and again before a transaction is sent.

    gate.py step-check <pv.hex> --rpc URL --gate 0x.. [--from 0x..]
        A relay step, before it is proved. Calls attestReflection on the node (eth_call, nothing is sent) with the proof
        verifier's code replaced, in that call only, by code that accepts: the gate's own code then runs every other check
        (the digest chain, the log, the anchor rules). Exit 1 with the gate's error name when it would refuse.

    gate.py mint-check <mint dir> --rpc URL --gate 0x.. [--from 0x..] [--out FILE]
        A mint batch (the folder `bridge-operator mint` wrote), before it is proved. Reads the gate and the pool and repeats
        every check of BridgeGate.bridgeMint that needs no proof, sizes the batch against the gas one transaction may use,
        and, given --from, runs the whole call on the node with the verifier replaced as above. Exit 1 with the reason.

    gate.py mint-sim <mint dir> <proofBytes.hex> --rpc URL --gate 0x.. --from 0x.. --data FILE [--out FILE]
        The same batch with its real proof, before it is sent: eth_estimateGas, then eth_call of the exact transaction from the
        sender at the pending block with the gas limit that will be sent. Writes the call data to FILE and prints
        `GAS_LIMIT <n>`. Exit 1 with the revert's name when the call reverts.

    gate.py mint-receipt <mint dir> <receipt.json> --rpc URL --gate 0x..
        After the transaction: the receipt succeeded, one Minted event per mint, every burn now marked minted.

The gate's numbers this file holds (BridgeGate.sol; they are internal constants and storage without getters):
    FEE_GAS 500,000 and FEE_FLOOR 520,000 (`_pay`), the storage slots of knownBitcoinRoot (6), knownBurnRoot (14) and the lane
    word (18). The slots are checked against the gate's getters (slots 2, 7, 8, 15) before they are trusted.
Gas figures a batch is sized with (environment variables, see README): MINT_GAS_PLAIN, MINT_GAS_TOKEN_FEE, MINT_GAS_VERIFY,
MINT_GAS_MARGIN_PCT. The limit of one transaction: TX_GAS_CAP (16,777,216).

Pure Python; keccak256 is tools/bridge-gen2/e2ezk/keccak.py (--e2ezk names its folder; default: beside this repo's tools)."""
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TX_GAS_CAP = int(os.environ.get("TX_GAS_CAP", 16_777_216))
FEE_GAS = int(os.environ.get("GATE_FEE_GAS", 500_000))  # BridgeGate.FEE_GAS
FEE_FLOOR = int(os.environ.get("GATE_FEE_FLOOR", 520_000))  # BridgeGate.FEE_FLOOR
# The least gas limit of a transaction that mints one burn, measured on a fork with a proof verifier that costs nothing
# (a reviewer's figures, 2026-12-27: 541,382 with an ETH fee; 1,051,205 with a token fee the token pays; about 1,008,000 a
# mint when every token burns its whole FEE_GAS and the fee goes to the caller). Rounded up. A batch is sized as if every
# token-fee mint took the larger figure, so it fits whatever the tokens do when it lands.
GAS_PLAIN = int(os.environ.get("MINT_GAS_PLAIN", 545_000))
GAS_TOKEN_FEE = int(os.environ.get("MINT_GAS_TOKEN_FEE", 1_060_000))
# What the real verifier costs over one that costs nothing (both legs: the batch lookup and the BLS12-381 pairing check).
GAS_VERIFY = int(os.environ.get("MINT_GAS_VERIFY", 400_000))
MARGIN_PCT = int(os.environ.get("MINT_GAS_MARGIN_PCT", 10))
MINT_BYTES = 224
GATE_ERRORS = [
    "Locked()", "ZeroAddress()", "BadConfig()", "NotListed()", "NotForThisGate()", "BadDestination()", "ZeroUnits()",
    "ShortArrival()", "OnlyPool()", "ChainMismatch()", "StaleReflectionDigest()", "StaleRelayProof()", "ZeroRoot()",
    "CrossOutCountMismatch()", "UnanchoredReflection()", "BadVersion()", "UnknownBurnRoot()", "UnknownPoolRoot()",
    "AlreadyMinted()", "InsufficientEscrow()", "MemoCountMismatch()", "BadPublicValues()", "MemoHashMismatch()", "ZeroSteps()",
    "EmptyBatch()", "HeightMismatch()", "LaneStale()", "CutoffTooRecent()", "LowGas()",
    # the pool
    "UnknownAsset()", "BadToken()", "NotField()", "WrongValue()", "BadMemo()", "NotCaller()", "UnknownRoot()", "NoInput()",
    "DuplicateNullifier()", "Spent()", "DeadEnd()", "InvalidProof()", "TreeFull()",
    # the proof verifier
    "WrongCode()", "WrongProgram()", "HashLegMissing(bytes32)", "BadCanary()", "StillWorks()", "TooDeep()",
    # token and ETH moves (Solady SafeTransferLib)
    "TransferFailed()", "TransferFromFailed()", "ApproveFailed()", "ETHTransferFailed()",
]


class Refused(Exception):
    pass


def die(msg):
    print("pipeline: refused: " + msg, file=sys.stderr)
    sys.exit(1)


def read_hex(path):
    h = "".join(open(path).read().split())
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def unhex(s):
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def word(n):
    return int(n).to_bytes(32, "big")


def addr_word(a):
    return unhex(a).rjust(32, b"\0")


class Node:
    def __init__(self, url, keccak256):
        self.url, self.k, self.n = url, keccak256, 0

    def rpc(self, method, params):
        self.n += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json", "User-Agent": "curl/8"})
        with urllib.request.urlopen(req, timeout=120) as r:
            out = json.load(r)
        if "error" in out:
            raise Refused(json.dumps(out["error"]))
        return out["result"]

    def sel(self, sig):
        return self.k(sig.encode())[:4]

    def call(self, to, sig, *args, block="latest"):
        return unhex(self.rpc("eth_call", [{"to": to, "data": "0x" + (self.sel(sig) + b"".join(args)).hex()}, block]))

    def slot(self, a, n):
        return unhex(self.rpc("eth_getStorageAt", [a, hex(n), "latest"])).rjust(32, b"\0")

    def map_slot(self, a, key, n):
        return self.slot(a, int.from_bytes(self.k(key + word(n)), "big"))

    def error_name(self, text):
        """The name of the error in a node's refusal (its JSON), from the four selector bytes of the revert data."""
        try:
            e = json.loads(text)
        except ValueError:
            return text[:200]
        data = e.get("data")
        if isinstance(data, dict):
            data = data.get("data") or data.get("result")
        if isinstance(data, str) and data.startswith("0x") and len(data) >= 10:
            for s in GATE_ERRORS:
                if self.sel(s).hex() == data[2:10]:
                    return s + (" " + data[10:74] if len(data) > 10 else "")
            if data[2:10] == "08c379a0":
                return "Error: " + unhex(data)[68:].rstrip(b"\0").decode("utf-8", "replace")
            return "an error this script does not name (" + data[:74] + ")"
        return "no revert data (out of gas, or the node refused the call): " + str(e.get("message"))[:160]


def keccak_from(e2ezk):
    sys.path.insert(0, e2ezk)
    from keccak import keccak256
    return keccak256


def enc_bytes(b):
    return word(len(b)) + b + b"\0" * (-len(b) % 32)


def enc_bytes_array(xs):
    heads, tails, off = [], [], 32 * len(xs)
    for x in xs:
        t = enc_bytes(x)
        heads.append(word(off))
        tails.append(t)
        off += len(t)
    return word(len(xs)) + b"".join(heads) + b"".join(tails)


def mint_calldata(node, pv, proof, memos):
    a, b, c = enc_bytes(pv), enc_bytes(proof), enc_bytes_array(memos)
    return node.sel("bridgeMint(bytes,bytes,bytes[])") + word(96) + word(96 + len(a)) + word(96 + len(a) + len(b)) + a + b + c


def attest_calldata(node, pv, proof):
    a, b = enc_bytes(pv), enc_bytes(proof)
    return node.sel("attestReflection(bytes,bytes)") + word(64) + word(64 + len(a)) + a + b


def decode_mint_pv(pv):
    """The mint public values, read as BridgeGate._mintPV reads them, and held to the guest's own encoding."""
    n_bytes = len(pv)
    if n_bytes < 192:
        raise Refused("BadPublicValues(): shorter than the offset word and the five head words")
    off = int.from_bytes(pv[0:32], "big")
    if off > n_bytes - 160:
        raise Refused("BadPublicValues(): the head words do not fit after the offset")
    arr = int.from_bytes(pv[off + 128:off + 160], "big")
    if arr > n_bytes - off - 32:
        raise Refused("BadPublicValues(): the array's length word does not fit")
    n = int.from_bytes(pv[off + arr:off + arr + 32], "big")
    if n > (n_bytes - off - arr - 32) // MINT_BYTES:
        raise Refused("BadPublicValues(): the array's elements do not fit")
    if off != 32 or arr != 160 or n_bytes != 224 + MINT_BYTES * n:
        raise Refused("the public values are not in the mint guest's encoding (offset 32, array at 160, 224 + 224 n bytes)")
    w = lambda i: pv[off + 32 * i:off + 32 * i + 32]
    out = {"version": int.from_bytes(w(0), "big"), "chainBinding": w(1), "burnRoot": w(2), "poolRoot": w(3), "mints": []}
    base = off + arr + 32
    for i in range(n):
        m = [pv[base + MINT_BYTES * i + 32 * j:base + MINT_BYTES * i + 32 * j + 32] for j in range(7)]
        out["mints"].append({"bridgeId": m[0], "burnId": m[1], "unitsOut": int.from_bytes(m[2], "big"), "fee": int.from_bytes(m[3], "big"),
                             "inner": int.from_bytes(m[4], "big"), "memoHash": m[5], "feeTo": "0x" + m[6][12:].hex()})
    return out


def load_mint(node, mint_dir):
    """The batch: the public values, decoded, and the memos from the manifest, checked against each other off chain."""
    pv = read_hex(os.path.join(mint_dir, "mint.pv.hex"))
    man = json.load(open(os.path.join(mint_dir, "manifest.json")))
    p = decode_mint_pv(pv)
    if p["version"] != 1:
        raise Refused("BadVersion(): the public values carry version %d, the gate takes 1" % p["version"])
    rows = man["mints"]
    if len(rows) != len(p["mints"]):
        raise Refused("MemoCountMismatch(): the manifest lists %d mints, the public values %d" % (len(rows), len(p["mints"])))
    memos = []
    for i, (m, r) in enumerate(zip(p["mints"], rows)):
        memo = unhex(r["memo"])
        if node.k(memo) != m["memoHash"]:
            raise Refused("MemoHashMismatch(): mint %d's memo does not hash to the memoHash its burn committed" % i)
        if unhex(r["burnId"]) != m["burnId"] or unhex(r["bridgeId"]) != m["bridgeId"]:
            raise Refused("mint %d of the manifest is not mint %d of the public values" % (i, i))
        memos.append(memo)
    return pv, p, memos


def gate_views(node, gate):
    """The gate's fixed values, and its storage layout held against its getters."""
    if node.rpc("eth_getCode", [gate, "latest"]) in ("0x", "0x0"):
        raise Refused("no code at the gate " + gate)
    v = {
        "chainBinding": node.call(gate, "CHAIN_BINDING()"),
        "pool": "0x" + node.call(gate, "POOL()")[12:].hex(),
        "verifier": "0x" + node.call(gate, "PROOF_VERIFIER()")[12:].hex(),
        "mintVKey": node.call(gate, "MINT_VKEY()"),
        "known": node.call(gate, "knownReflectionDigest()"),
        "lastBlock": node.call(gate, "lastReflectionBlockHash()"),
    }
    same = (node.slot(gate, 7) == v["known"] and node.slot(gate, 8) == v["lastBlock"]
            and node.slot(gate, 2)[24:] == node.call(gate, "crossOutCount()")[24:]
            and node.slot(gate, 15)[24:] == node.call(gate, "attestedCrossOutCount()")[24:])
    if not same:
        raise Refused("the gate's storage is not laid out as this script reads it (slots 2, 7, 8, 15 against the getters): "
                      "the root checks cannot be made; see the storage section of BridgeGate.sol")
    lane = int.from_bytes(node.slot(gate, 18), "big")
    v["lastAttestBlock"] = (lane >> 64) & (2 ** 64 - 1)
    v["laneOff"] = bool((lane >> 128) & 0xFF)
    v["block"] = int(node.rpc("eth_blockNumber", []), 16)
    return v


def simulate(node, tx, block, override=None):
    """eth_call. Returns None when the call returns, the revert's name otherwise."""
    params = [tx, block] + ([override] if override else [])
    try:
        node.rpc("eth_call", params)
        return None
    except Refused as e:
        return node.error_name(str(e))


def accepts(verifier):
    # one STOP: a call of verifyProof returns, as it does for a proof the verifier accepts. In this eth_call only.
    return {verifier: {"code": "0x00"}}


def step_check(node, a):
    pv = read_hex(a["pv"])
    if len(pv) != 352:
        raise Refused("a relay step's public values are 352 bytes")
    v = gate_views(node, a["gate"])
    if pv[0:32] != v["chainBinding"]:
        raise Refused("ChainMismatch(): the step was made for another gate or chain")
    tx = {"to": a["gate"], "data": "0x" + attest_calldata(node, pv, b"\xff" * 772).hex()}
    if a.get("from"):
        tx["from"] = a["from"]
    err = simulate(node, tx, "pending", accepts(v["verifier"]))
    if err:
        raise Refused("the gate would refuse this step whatever its proof: " + err)
    print("step-check ok: with a proof the verifier accepts, the gate takes this step now (block %d); known digest 0x%s"
          % (v["block"], v["known"].hex()))


def budget(kinds):
    """The gas a batch is sized with: the verifier, and each mint as if alone in a transaction, token fees at their worst."""
    return GAS_VERIFY + sum(GAS_TOKEN_FEE if k == "token-fee" else GAS_PLAIN for k in kinds)


def mint_check(node, a):
    gate = a["gate"]
    pv, p, memos = load_mint(node, a["dir"])
    v = gate_views(node, gate)
    out = {"gate": gate, "block": v["block"], "mints": len(p["mints"])}
    if p["chainBinding"] != v["chainBinding"]:
        raise Refused("ChainMismatch(): the batch was made for another gate or chain")
    if int.from_bytes(node.map_slot(gate, p["burnRoot"], 14), "big") == 0:
        raise Refused("UnknownBurnRoot(): no attested step recorded burn root 0x%s; the mint must be built at the last height of a "
                      "relay step the gate has taken" % p["burnRoot"].hex())
    if int.from_bytes(node.map_slot(gate, p["poolRoot"], 6), "big") == 0:
        raise Refused("UnknownPoolRoot(): no attested step recorded pool root 0x%s" % p["poolRoot"].hex())
    pool = v["pool"]
    memo_bytes = int.from_bytes(node.call(pool, "MEMO_BYTES()"), "big")
    field = int.from_bytes(node.call(pool, "R()"), "big")
    seen, used, moved, kinds = set(), {}, {}, []
    for i, (m, memo) in enumerate(zip(p["mints"], memos)):
        at = "mint %d (burn 0x%s)" % (i, m["burnId"].hex())
        if m["burnId"] in seen or int.from_bytes(node.call(gate, "minted(bytes32)", m["burnId"]), "big"):
            raise Refused("AlreadyMinted(): %s is %s" % (at, "twice in the batch" if m["burnId"] in seen else "already minted on the gate"))
        seen.add(m["burnId"])
        if m["unitsOut"] == 0:
            raise Refused("ZeroUnits(): %s shields nothing" % at)
        asset = int.from_bytes(node.call(gate, "poolAssetOf(bytes32)", m["bridgeId"]), "big")
        if asset == 0:
            raise Refused("NotListed(): %s names bridge id 0x%s, which no cross-out of this gate has used" % (at, m["bridgeId"].hex()))
        used[m["bridgeId"]] = used.get(m["bridgeId"], 0) + m["unitsOut"] + m["fee"]
        escrow = int.from_bytes(node.call(gate, "escrowUnits(bytes32)", m["bridgeId"]), "big")
        if used[m["bridgeId"]] > escrow:
            raise Refused("InsufficientEscrow(): through %s the batch takes %d units of bridge id 0x%s, the gate holds %d"
                          % (at, used[m["bridgeId"]], m["bridgeId"].hex(), escrow))
        if m["inner"] >= field:
            raise Refused("NotField() (the pool): %s's note commitment is not below the pool's field order" % at)
        if len(memo) not in (0, memo_bytes):
            raise Refused("BadMemo() (the pool): %s's memo is %d bytes, the pool takes none or %d" % (at, len(memo), memo_bytes))
        token = "0x" + node.call(pool, "tokenOf(uint256)", word(asset))[12:].hex()
        unit = int.from_bytes(node.call(pool, "unitOf(uint256)", word(asset)), "big")
        moved[token] = moved.get(token, 0) + (m["unitsOut"] + m["fee"]) * unit
        kinds.append("token-fee" if m["fee"] and int(token, 16) else "plain")
    for token, amount in moved.items():
        if int(token, 16) == 0:
            has = int(node.rpc("eth_getBalance", [gate, "latest"]), 16)
        else:
            has = int.from_bytes(node.call(token, "balanceOf(address)", addr_word(gate)), "big")
        if has < amount:
            raise Refused("the gate holds %d of %s and the batch moves %d: the mint would fail in the transfer"
                          % (has, "ETH" if int(token, 16) == 0 else token, amount))
    n_fee = kinds.count("token-fee")
    need = budget(kinds)
    out.update({"token_fee_mints": n_fee, "plain_mints": len(kinds) - n_fee, "gas_budget": need, "gas_cap": TX_GAS_CAP})
    print("mint-check: %d mints (%d pay a fee in a token), roots known, none minted, escrow and balances cover them" % (len(kinds), n_fee))
    print("mint-check: bridgeMint reads neither the lane nor an anchor. For the record: last whole-block attestation at Ethereum "
          "block %d (now %d), lane switched off: %s" % (v["lastAttestBlock"], v["block"], "yes" if v["laneOff"] else "no"))
    print("mint-check: gas budget %d = %d (verifier) + %d x %d + %d x %d (a token fee needs %d gas left when it is paid and may burn %d)"
          % (need, GAS_VERIFY, len(kinds) - n_fee, GAS_PLAIN, n_fee, GAS_TOKEN_FEE, FEE_FLOOR, FEE_GAS))
    if need > TX_GAS_CAP:
        fit_fee = (TX_GAS_CAP - GAS_VERIFY) // GAS_TOKEN_FEE
        fit_plain = (TX_GAS_CAP - GAS_VERIFY) // GAS_PLAIN
        raise Refused("the batch is sized at %d gas, over the %d one transaction may use: cut the burns file (at most %d token-fee "
                      "mints, or %d without a token fee, in one batch) before proving" % (need, TX_GAS_CAP, fit_fee, fit_plain))
    if a.get("from"):
        tx = {"from": a["from"], "to": gate, "data": "0x" + mint_calldata(node, pv, b"\xff" * 772, memos).hex()}
        over = accepts(v["verifier"])
        err = simulate(node, dict(tx, gas=hex(TX_GAS_CAP)), "pending", over)
        if err:
            raise Refused("the gate would refuse this batch whatever its proof: " + err)
        est = None
        try:
            est = int(node.rpc("eth_estimateGas", [tx, "pending", over]), 16)
        except Refused as e:
            print("mint-check: this node gave no gas estimate with a replaced verifier (%s); the budget above stands" % str(e)[:120])
        if est is not None:
            out["gas_estimate_without_verifier"] = est
            print("mint-check: the whole call runs on the node with a proof taken as accepted; it needs a limit of %d gas "
                  "without the verifier's own cost" % est)
            if est + GAS_VERIFY > TX_GAS_CAP:
                raise Refused("the node's estimate plus the verifier (%d) is over the %d one transaction may use: cut the burns file"
                              % (est + GAS_VERIFY, TX_GAS_CAP))
    else:
        print("mint-check: no --from given, so the call itself was not run on the node (the checks above were made from reads)")
    if a.get("out"):
        json.dump(out, open(a["out"], "w"), indent=1)
    print("mint-check ok")


def mint_sim(node, a):
    gate, sender = a["gate"], a["from"]
    pv, p, memos = load_mint(node, a["dir"])
    proof = read_hex(a["proof"])
    v = gate_views(node, gate)
    data = mint_calldata(node, pv, proof, memos)
    open(a["data"], "w").write("0x" + data.hex() + "\n")
    tx = {"from": sender, "to": gate, "data": "0x" + data.hex()}
    # First with the most a transaction may use: a revert here is the gate's answer, not a shortage of gas.
    err = simulate(node, dict(tx, gas=hex(TX_GAS_CAP)), "pending")
    if err:
        raise Refused("the gate refuses this mint: " + err)
    est = int(node.rpc("eth_estimateGas", [tx, "pending"]), 16)
    kinds = []
    pool = v["pool"]
    for m in p["mints"]:
        asset = int.from_bytes(node.call(gate, "poolAssetOf(bytes32)", m["bridgeId"]), "big")
        token = int.from_bytes(node.call(pool, "tokenOf(uint256)", word(asset)), "big")
        kinds.append("token-fee" if m["fee"] and token else "plain")
    if est > TX_GAS_CAP:
        raise Refused("the node estimates %d gas, over the %d one transaction may use" % (est, TX_GAS_CAP))
    # The estimate with a margin, and never under the batch's budget (every token fee at its worst); clamped to the cap.
    limit = min(TX_GAS_CAP, max(est * (100 + MARGIN_PCT) // 100, budget(kinds)))
    err = simulate(node, dict(tx, gas=hex(limit)), "pending")
    if err:
        raise Refused("with the gas limit %d that would be sent, the call reverts: %s" % (limit, err))
    print("mint-sim: estimate %d gas, budget %d, limit %d of %d (%d token-fee mints of %d)"
          % (est, budget(kinds), limit, TX_GAS_CAP, kinds.count("token-fee"), len(kinds)), file=sys.stderr)
    if a.get("out"):
        json.dump({"estimate": est, "budget": budget(kinds), "limit": limit, "cap": TX_GAS_CAP, "sender": sender, "block": v["block"]},
                  open(a["out"], "w"), indent=1)
    print("GAS_LIMIT %d" % limit)


def mint_receipt(node, a):
    _, p, _ = load_mint(node, a["dir"])
    r = json.load(open(a["receipt"]))
    if int(r["status"], 16) != 1:
        raise Refused("bridgeMint reverted on chain (see the receipt)")
    minted_topic = "0x" + node.k(b"Minted(bytes32,bytes32,uint64,uint64,uint256)").hex()
    redirect_topic = "0x" + node.k(b"FeeRedirected(bytes32,address,address,address,uint256)").hex()
    ours = [l for l in r["logs"] if int(l["address"], 16) == int(a["gate"], 16)]
    n_minted = sum(1 for l in ours if l["topics"][0] == minted_topic)
    redirected = [l["topics"][1] for l in ours if l["topics"][0] == redirect_topic]
    if n_minted != len(p["mints"]):
        raise Refused("the receipt has %d Minted events for %d mints" % (n_minted, len(p["mints"])))
    for m in p["mints"]:
        if not int.from_bytes(node.call(a["gate"], "minted(bytes32)", m["burnId"]), "big"):
            raise Refused("burn 0x%s is not marked minted after the transaction" % m["burnId"].hex())
    print("bridgeMint gasUsed %d block %d tx %s mints %d fees redirected to the sender %d%s"
          % (int(r["gasUsed"], 16), int(r["blockNumber"], 16), r["transactionHash"], n_minted, len(redirected),
             (" (burns " + ", ".join(redirected) + ")") if redirected else ""))


def main(argv):
    if len(argv) < 2 or argv[0] not in ("step-check", "mint-check", "mint-sim", "mint-receipt"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    cmd, rest = argv[0], argv[1:]
    a, pos = {}, []
    i = 0
    while i < len(rest):
        if rest[i].startswith("--"):
            a[rest[i][2:]] = rest[i + 1]
            i += 2
        else:
            pos.append(rest[i])
            i += 1
    for need in ("rpc", "gate"):
        if need not in a:
            die("give --" + need)
    node = Node(a["rpc"], keccak_from(a.get("e2ezk") or os.path.join(HERE, "..", "..", "bridge-gen2", "e2ezk")))
    try:
        if cmd == "step-check":
            a["pv"] = pos[0]
            step_check(node, a)
        elif cmd == "mint-check":
            a["dir"] = pos[0]
            mint_check(node, a)
        elif cmd == "mint-sim":
            a["dir"], a["proof"] = pos[0], pos[1]
            if "from" not in a or "data" not in a:
                die("mint-sim needs --from and --data")
            mint_sim(node, a)
        else:
            a["dir"], a["receipt"] = pos[0], pos[1]
            mint_receipt(node, a)
    except Refused as e:
        die(str(e))


if __name__ == "__main__":
    main(sys.argv[1:])
