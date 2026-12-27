#!/usr/bin/env python3
"""Check that the verifying key inside a lock's proof file is the ceremony's. No dependencies.

usage:  check_vk.py <export-proof.txt> <groth16_vk.bin>

The export file lists the verifying key (alpha, beta, gamma, delta and the six ic points) as decimal coordinates, next
to the proof. groth16_vk.bin is the ceremony's key (7-DOWNLOADS.md pins its sha256) in gnark's compressed encoding: each
point is its x coordinate, big endian, with three flag bits in the top of the first byte (compressed, infinity, and
whether y is the larger of the two roots), a G2 point as x.c1 then x.c0. The script re-encodes each point from the
export and looks for it in the file at the place the encoding puts it: alpha, beta, gamma, delta, then the ic points."""
import sys

P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
HALF = (P - 1) // 2


def parse(path):
    d = {"ic": []}
    for line in open(path):
        t = line.split()
        if not t or t[0] == "#":
            continue
        v = [int(x) for x in t[1:]]
        if t[0] == "ic":
            d["ic"].append(v)
        else:
            d[t[0]] = v
    return d


def g1(pt):
    x, y = pt
    b = bytearray(x.to_bytes(48, "big"))
    b[0] |= 0x80 | (0x20 if y > HALF else 0)
    return bytes(b)


def g2(v):
    x0, x1, y0, y1 = v
    b = bytearray(x1.to_bytes(48, "big") + x0.to_bytes(48, "big"))
    b[0] |= 0x80 | (0x20 if (y1 > HALF if y1 else y0 > HALF) else 0)
    return bytes(b)


def main(export, vkbin):
    d = parse(export)
    vk = open(vkbin, "rb").read()
    want = [("alpha", g1(d["alpha"]))] + [(n, g2(d[n])) for n in ("beta", "gamma", "delta")] + \
           [("ic%d" % i, g1(p)) for i, p in enumerate(d["ic"])]
    bad = 0
    for name, enc in want:
        at = vk.find(enc)
        print(("ok  " if at >= 0 else "BAD ") + "%-5s %d bytes, found in %s at byte %s" % (name, len(enc), vkbin, at if at >= 0 else "-"))
        bad += at < 0
    print("%d bytes in the key file" % len(vk))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
