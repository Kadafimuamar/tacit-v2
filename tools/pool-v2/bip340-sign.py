#!/usr/bin/env python3
"""BIP-340 Schnorr signing with the poolv2 test key, in plain Python. Signatures are deterministic: aux is 32 zero bytes.

  python3 tools/pool-v2/bip340-sign.py selftest          checks the official BIP-340 test vectors 0 and 1
  python3 tools/pool-v2/bip340-sign.py key               prints the test secret key and its x-only public key K
  python3 tools/pool-v2/bip340-sign.py sign <msg hex>    prints K, rx and s for a 32-byte message

The test key comes from a public label, so no secret is kept anywhere: sk = sha256(LABEL) mod n. It signs the owner
message of the real-lock redeem test in contracts/poolv2/test/TaxisV2Adapter.t.sol, which names the steps that make it.
"""
import hashlib, sys

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
LABEL = b"tacit-taxis poolv2 test key 1"


def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b:
        l = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)


def mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt)
        k >>= 1
    return r


def tagged(tag, *m):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + b"".join(m)).digest()


def b32(n): return n.to_bytes(32, "big")


def sign(sk, msg, aux=bytes(32)):
    assert 0 < sk < N and len(msg) == 32
    pt = mul(sk)
    d = sk if pt[1] % 2 == 0 else N - sk
    t = b32(d ^ int.from_bytes(tagged("BIP0340/aux", aux), "big"))
    k = int.from_bytes(tagged("BIP0340/nonce", t, b32(pt[0]), msg), "big") % N
    assert k != 0
    r = mul(k)
    kk = k if r[1] % 2 == 0 else N - k
    e = int.from_bytes(tagged("BIP0340/challenge", b32(r[0]), b32(pt[0]), msg), "big") % N
    return b32(r[0]) + b32((kk + e * d) % N), b32(pt[0])


def verify(pub, msg, sig):
    x = int.from_bytes(pub, "big")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    assert y * y % P == y2
    pt = (x, y if y % 2 == 0 else P - y)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= P or s >= N: return False
    e = int.from_bytes(tagged("BIP0340/challenge", sig[:32], pub, msg), "big") % N
    rr = add(mul(s), mul(N - e, pt))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r


def selftest():
    # BIP-340 test vectors 0 and 1 (bips/bip-0340/test-vectors.csv)
    v0 = (3, bytes(32), bytes(32),
          "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")
    v1 = (0xB7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF,
          bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000001"),
          bytes.fromhex("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"),
          "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a")
    for sk, aux, msg, want in (v0, v1):
        sig, pub = sign(sk, msg, aux)
        assert sig.hex() == want, (sig.hex(), want)
        assert verify(pub, msg, sig)
    print("BIP-340 vectors 0 and 1: signatures reproduced and verified")


def label_key():
    sk = int.from_bytes(hashlib.sha256(LABEL).digest(), "big") % N
    assert sk
    return sk


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "selftest":
        selftest()
    elif cmd == "key":
        sk = label_key()
        _, pub = sign(sk, bytes(32))
        print("label:", LABEL.decode())
        print("sk   : 0x%064x" % sk)
        print("K    : 0x" + pub.hex())
    elif cmd == "sign" and len(sys.argv) == 3:
        msg = bytes.fromhex(sys.argv[2].removeprefix("0x"))
        sig, pub = sign(label_key(), msg)
        assert verify(pub, msg, sig)
        print("K  = 0x" + pub.hex())
        print("rx = 0x" + sig[:32].hex())
        print("s  = 0x" + sig[32:].hex())
    else:
        sys.exit(__doc__)
