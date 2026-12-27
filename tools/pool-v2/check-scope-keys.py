#!/usr/bin/env python3
"""Holds the Ziren guest keys AUDIT-SCOPE.md states (zkm_vk_digest) to the repo's pin files, and the pool guest's pin to the
fixture the slow-mode stack is landed from. Exit 0 only if every comparison holds.

usage: python3 -I tools/pool-v2/check-scope-keys.py [REPO_ROOT]
"""
import json, re, sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
POOL = root / "contracts/poolv2"


def load(p):
    return json.loads((POOL / p).read_text())


pool_key = load("slow-mode/guest-pin.json")["zkm_vk_digest"]
bridge = load("test/fixtures/bridge-gen2/guests.json")
# the fixture DeployPoolV2 builds S0 from
deploy = (POOL / "script/DeployPoolV2.s.sol").read_text()
fixtures = sorted(set(re.findall(r'"\.?/?(ziren-fri72/ziren-proving-run/[\w.-]+)', deploy)))

fail = []


def check(name, good):
    print(("ok   " if good else "FAIL ") + name)
    if not good:
        fail.append(name)


check("DeployPoolV2.s.sol names one fixture", len(fixtures) == 1)
for f in fixtures:
    check(f"{f}/fixture.json key = slow-mode/guest-pin.json", load(f + "/fixture.json")["zkm_vk_digest"] == pool_key)

rows = {
    "| fri72 guest ": pool_key,
    "| Ziren build of the BridgeGate relay guest ": bridge["relay"]["zkm_vk_digest"],
    "| Ziren build of the BridgeGate mint guest ": bridge["mint"]["zkm_vk_digest"],
    "| Bridge batch guest ": bridge["batch"]["zkm_vk_digest"],
}
stated = re.compile(r"zkm_vk_digest = \[([^\]]*)\]")
lines = (root / "AUDIT-SCOPE.md").read_text().splitlines()
for start, want in rows.items():
    found = [stated.findall(l) for l in lines if l.startswith(start)]
    good = len(found) == 1 and len(found[0]) == 1
    if good:
        good = [int(w.strip(), 0) for w in found[0][0].split(",")] == want
    check(f"AUDIT-SCOPE.md row '{start.strip('| ')}' states the pinned key", good)

# a key stated anywhere else in the document would go unchecked
total = sum(len(stated.findall(l)) for l in lines)
check("AUDIT-SCOPE.md states no key outside those rows", total == len(rows))

print("MISMATCH" if fail else "ALL OK")
sys.exit(1 if fail else 0)
