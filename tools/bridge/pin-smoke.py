#!/usr/bin/env python3
"""Writes the four bridge smoke files and the four smoke constants of DeployBridgeGate.s.sol from the files a proving run left
(contracts/sp1/pool-s/bls-host/prove.sh). The bytes come from the files; nothing is typed by hand.

usage: pin-smoke.py <results dir> <poolv2 dir>
  <results dir> holds relay/pv.hex, relay.proof.hex, mint/pv.hex, mint.proof.hex (hex, no 0x): prove.sh's $W/out
  <poolv2 dir>  is contracts/poolv2

The public values must be 352 bytes (relay) and 672 bytes (mint), the proofs 512 bytes. Constants that exist already are replaced;
the smoke files are written as 0x-hex with no trailing newline (vm.parseBytes reads them whole). tools/bridge/check-guest-pins.sh then
checks that the files, the constants and the program keys agree."""
import os, re, sys

res, pool = sys.argv[1], sys.argv[2]
rd = lambda p: open(os.path.join(res, p)).read().strip()
parts = {
    "RELAY_SMOKE_PUBLIC_VALUES": ("bridge-relay.pv.hex", rd("relay/pv.hex"), 352),
    "RELAY_SMOKE_PROOF": ("bridge-relay.proof.hex", rd("relay.proof.hex"), 512),
    "MINT_SMOKE_PUBLIC_VALUES": ("bridge-mint.pv.hex", rd("mint/pv.hex"), 672),
    "MINT_SMOKE_PROOF": ("bridge-mint.proof.hex", rd("mint.proof.hex"), 512),
}
src_path = os.path.join(pool, "script/DeployBridgeGate.s.sol")
src = open(src_path).read()
for name, (fname, h, n) in parts.items():
    assert re.fullmatch(r"[0-9a-f]+", h) and len(h) == 2 * n, (name, len(h) // 2, n)
    pat = re.compile(r'    bytes internal constant %s =(?:\n\s+hex"[0-9a-f]*")+;|    bytes internal constant %s = hex"";' % (name, name))
    assert len(pat.findall(src)) == 1, name
    chunks = [h[i : i + 128] for i in range(0, len(h), 128)]
    lit = "\n".join('        hex"' + c + '"' for c in chunks) + ";"
    src = pat.sub(lambda m: "    bytes internal constant %s =\n%s" % (name, lit), src)
    with open(os.path.join(pool, "smoke", fname), "w") as f:
        f.write("0x" + h)
open(src_path, "w").write(src)
print("wrote", len(parts), "smoke files and set", len(parts), "constants")
