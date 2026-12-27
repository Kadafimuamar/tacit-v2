#!/usr/bin/env python3
"""Independent computation of the slow-mode batch id (DualMode.idFor) for a batch of real garnish spends.

  idfor.py <fixtures dir> <n> <verifier 0x..> <pool 0x..> [chain id, default 31337] [profile string]

Reads job-0.pub .. job-(n-1).pub (eight public words, 512 hex characters each). Formula, read from
contracts/poolv2/src/DualMode.sol (publish / idFor / _node / _slow):
  leaf_i = keccak256(0x00 || pub words)                       (_slow: keccak256(abi.encodePacked(bytes1(0), pub)))
  fold   = pairwise keccak256(0x01 || left || right), an odd last node paired with itself   (publish, _node)
  id     = keccak256(abi.encode(PROFILE, chainid, address(this), pool, count, root))        (idFor)
with PROFILE = keccak256(profile string). The Keccak below is written here from the specification (no library, not
the repository's keccak.py and not the Rust core), so it shares no code with the guest or the host.
"""
import sys

RC = []
r = 1
for _ in range(24):
    c = 0
    for j in range(7):
        r = ((r << 1) ^ ((r >> 7) * 0x71)) & 0xFF
        if r & 2:
            c ^= 1 << ((1 << j) - 1)
    RC.append(c)
MASK = (1 << 64) - 1


def rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def keccak_f(s):
    for rnd in range(24):
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        s = [s[i] ^ d[i % 5] for i in range(25)]
        x, y = 1, 0
        cur = s[1]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            cur, s[x + 5 * y] = s[x + 5 * y], rol(cur, (t + 1) * (t + 2) // 2)
        for y in range(0, 25, 5):
            row = s[y:y + 5]
            for x in range(5):
                s[y + x] = row[x] ^ ((~row[(x + 1) % 5]) & MASK & row[(x + 2) % 5])
        s[0] ^= RC[rnd]
    return s


def keccak256(data: bytes) -> bytes:
    rate = 136
    p = bytearray(data)
    p.append(0x01)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    s = [0] * 25
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
        s = keccak_f(s)
    return b"".join(w.to_bytes(8, "little") for w in s[:4])


def word(x: int) -> bytes:
    return x.to_bytes(32, "big")


def batch_id(d, n, verifier, pool, chain=31337, profile="Tacit/PoolV2/FRI72/v2"):
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "keccak self-test"
    leaves = []
    for i in range(n):
        h = open(f"{d}/job-{i}.pub").read().strip()
        assert len(h) == 512
        leaves.append(keccak256(b"\x00" + bytes.fromhex(h)))
    level = list(leaves)
    while len(level) > 1:
        level = [keccak256(b"\x01" + level[j] + (level[j + 1] if j + 1 < len(level) else level[j])) for j in range(0, len(level), 2)]
    root = level[0]
    v, p = int(verifier, 16), int(pool, 16)
    assert v < 1 << 160 and p < 1 << 160
    pid = keccak256(profile.encode())
    enc = pid + word(chain) + word(v) + word(p) + word(n) + root
    return leaves, root, pid, enc, keccak256(enc)


def main():
    d, n, verifier, pool = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    chain = int(sys.argv[5]) if len(sys.argv) > 5 else 31337
    profile = sys.argv[6] if len(sys.argv) > 6 else "Tacit/PoolV2/FRI72/v2"
    v, p = int(verifier, 16), int(pool, 16)
    leaves, root, pid, enc, ident = batch_id(d, n, verifier, pool, chain, profile)
    print(f"profile {profile!r} keccak 0x{pid.hex()}")
    print(f"chain {chain} verifier 0x{v:040x} pool 0x{p:040x} count {n}")
    for i, l in enumerate(leaves):
        print(f"leaf[{i}] 0x{l.hex()}")
    print(f"root 0x{root.hex()}")
    print(f"abi 0x{enc.hex()}")
    print(f"id 0x{ident.hex()}")


if __name__ == "__main__":
    main()
