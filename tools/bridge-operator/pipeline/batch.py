#!/usr/bin/env python3
"""The batch arithmetic of the bridge's hash leg, as `BridgeDualVerifier` and the batch guest (contracts/ziren/pool-s/batch) do it:

    leaf  = keccak256(0x00 || the guest's Ziren program key || sha256(public values))
    node  = keccak256(0x01 || left || right), an odd last node paired with itself
    id    = keccak256(0x02 || uint256(count) || root)          the 32 bytes the batch guest commits
    the stream settles sha256(id)

    batch.py plan  <e2ezk dir> <guests.json> <out batch.json> (<name> <guest: relay|mint> <pv.hex>)...
        writes the leaves, the root, the id, the digest the stream settles, and each statement's branch
    batch.py proof <batch.json> <name> <pv.hex> <bls proof.hex> <out proofBytes.hex>
        writes uint16 count || uint16 index || siblings || the 512-byte BLS proof: the `proof` argument of
        BridgeGate.attestReflection / bridgeMint. Refuses if the public values are not the ones the batch was planned with.

Pure Python; keccak256 is tools/bridge-gen2/e2ezk/keccak.py (the first argument of `plan` names its folder)."""
import hashlib
import json
import sys


def read_hex(path):
    h = "".join(open(path).read().split())
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def plan(argv):
    e2ezk, guests_path, out = argv[:3]
    rest = argv[3:]
    assert rest and len(rest) % 3 == 0, "plan: (<name> <guest> <pv.hex>)..."
    sys.path.insert(0, e2ezk)
    from keccak import keccak256
    guests = json.load(open(guests_path))
    n = len(rest) // 3
    assert 1 <= n <= 256, "a batch holds 1 to 256 statements"
    st = []
    for i in range(n):
        name, guest, pv_path = rest[3 * i:3 * i + 3]
        assert guest in ("relay", "mint"), guest
        words = guests[guest]["zkm_vk_digest"]
        assert len(words) == 8 and all(0 <= w < 2 ** 32 for w in words)
        key = b"".join(w.to_bytes(4, "big") for w in words)
        pv = read_hex(pv_path)
        digest = hashlib.sha256(pv).digest()
        st.append({"name": name, "guest": guest, "index": i, "ziren_key": "0x" + key.hex(), "public_values_sha256": "0x" + digest.hex(),
                   "leaf": keccak256(b"\x00" + key + digest)})
    assert len({s["name"] for s in st}) == n, "a statement is named twice"
    level = [s["leaf"] for s in st]
    branches = [[] for _ in range(n)]
    pos = list(range(n))
    while len(level) > 1:
        w = len(level)
        for i in range(n):
            sib = pos[i] ^ 1
            branches[i].append(level[sib] if sib < w else level[pos[i]])
            pos[i] >>= 1
        level = [keccak256(b"\x01" + level[k] + (level[k + 1] if k + 1 < w else level[k])) for k in range(0, w, 2)]
    root = level[0]
    bid = keccak256(b"\x02" + n.to_bytes(32, "big") + root)
    for s, b in zip(st, branches):
        s["leaf"] = "0x" + s["leaf"].hex()
        s["siblings"] = ["0x" + x.hex() for x in b]
        s["branch"] = "0x" + (n.to_bytes(2, "big") + s["index"].to_bytes(2, "big") + b"".join(b)).hex()
    doc = {"count": n, "root": "0x" + root.hex(), "batch_id": "0x" + bid.hex(),
           "stream_digest": "0x" + hashlib.sha256(bid).hexdigest(), "statements": st}
    json.dump(doc, open(out, "w"), indent=1)
    print(bid.hex())


def proof(argv):
    batch_path, name, pv_path, bls_path, out = argv
    b = json.load(open(batch_path))
    s = [x for x in b["statements"] if x["name"] == name]
    assert len(s) == 1, "no statement %s in %s" % (name, batch_path)
    s = s[0]
    pv = read_hex(pv_path)
    assert "0x" + hashlib.sha256(pv).hexdigest() == s["public_values_sha256"], "these are not the public values the batch holds for " + name
    bls = read_hex(bls_path)
    assert len(bls) == 512, "the BLS proof must be 512 bytes"
    branch = bytes.fromhex(s["branch"][2:])
    assert len(branch) == 4 + 32 * len(s["siblings"])
    open(out, "w").write((branch + bls).hex() + "\n")
    print("%s: proofBytes %d bytes (count %d, index %d, %d siblings, 512-byte BLS proof)" % (name, len(branch) + 512, b["count"], s["index"], len(s["siblings"])))


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("plan", "proof"):
        sys.exit(__doc__)
    {"plan": plan, "proof": proof}[sys.argv[1]](sys.argv[2:])
