#!/usr/bin/env python3
"""Check the mainnet gate's pinned chain constants (program/src/shared.rs, `mod chain` under `feature = "mainnet"`)
against sources outside this repo. Run with `python3 -I check-chain.py`; it only reads public endpoints.

1. genesis time and genesis validators root: every beacon node agrees and equals the pin;
2. fork schedule: the pinned forks (genesis to Fulu, which are history) equal `eth-clients/mainnet` metadata/config.yaml
   and what every beacon node lists. Gloas is NOT pinned: the build names no epoch and no version for it (it learns both
   from the chain's own state), so the script requires that the source pins none, and that Gloas is not live at the anchor;
3. anchor: every node names the same block at the anchor root and serves the same light-client bootstrap; the header
   hashes to the root; the bootstrap's current sync committee is in the header's state at gindex 86 (Electra and later).

Exit 0 when every check holds. Nodes and the config URL can be overridden with --node URL (repeat) and --config URL.
"""
import hashlib
import json
import pathlib
import re
import sys
import urllib.request

NODES = ['https://ethereum-beacon-api.publicnode.com', 'https://lodestar-mainnet.chainsafe.io']
CONFIG = 'https://raw.githubusercontent.com/eth-clients/mainnet/main/metadata/config.yaml'
FORKS = ['genesis', 'altair', 'bellatrix', 'capella', 'deneb', 'electra', 'fulu']  # what the build pins
SHARED = pathlib.Path(__file__).resolve().parent / 'program' / 'src' / 'shared.rs'


def get(url, accept='application/json'):
    req = urllib.request.Request(url, headers={'Accept': accept, 'User-Agent': 'check-chain'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode()


def pins():
    src = SHARED.read_text()
    m = re.search(r'#\[cfg\(feature = "mainnet"\)\]\s*pub mod chain \{(.*?)\n\}\n', src, re.S)
    if not m:
        sys.exit('no mainnet chain module in ' + str(SHARED))
    body = m.group(1)
    num = lambda name: int(re.search(name + r': u64 = ([0-9_]+);', body).group(1).replace('_', ''))
    hexv = lambda name: re.search(name + r': B256 = b256!\("([0-9a-f]{64})"\);', body).group(1)
    forks = {k: (int(e), v) for k, e, v in re.findall(r'(\w+): f\((\d+), fixed_bytes!\("([0-9a-f]{8})"\)\)', body)}
    # Fulu's version is the named constant the walk signs under until Gloas
    m = re.search(r'BEFORE_GLOAS: \[u8; 4\] = \[(\d+), (\d+), (\d+), (\d+)\];', body)
    f = re.search(r'fulu: f\((\d+), BEFORE_GLOAS\.into\(\)\)', body)
    if not m or not f:
        sys.exit('no BEFORE_GLOAS constant, or Fulu is not pinned under it')
    forks['fulu'] = (int(f.group(1)), bytes(int(x) for x in m.groups()).hex())
    if sorted(forks) != sorted(FORKS):
        sys.exit(f'the pinned schedule names {sorted(forks)}')
    # no epoch and no version of Gloas may be in the mainnet build
    if not re.search(r'pub const GLOAS: Option<Gloas> = None;', body) or not re.search(r'gloas: f\(u64::MAX, ', body):
        sys.exit('the mainnet build pins a Gloas epoch or version: it must name none (GLOAS = None, gloas at u64::MAX)')
    return dict(chain_id=num('CHAIN_ID'), genesis_time=num('GENESIS_TIME'), genesis_root=hexv('GENESIS_ROOT'),
                anchor=hexv('ANCHOR'), anchor_slot=num('ANCHOR_SLOT'), forks=forks)


H = lambda b: hashlib.sha256(b).digest()
X = lambda s: bytes.fromhex(s[2:] if s.startswith('0x') else s)
U64 = lambda n: int(n).to_bytes(8, 'little') + b'\0' * 24


def merkle(leaves):
    n = 1
    while n < len(leaves):
        n *= 2
    layer = leaves + [b'\0' * 32] * (n - len(leaves))
    while len(layer) > 1:
        layer = [H(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def pubkey_root(pk):
    return H(pk[:32] + pk[32:] + b'\0' * 16)


def main(argv):
    nodes, config = [], CONFIG
    it = iter(argv)
    for a in it:
        if a == '--node':
            nodes.append(next(it).rstrip('/'))
        elif a == '--config':
            config = next(it)
        else:
            sys.exit(f'unknown argument {a}')
    nodes = nodes or NODES
    if len(nodes) < 2:
        sys.exit('name at least two beacon nodes')
    p = pins()
    bad = []
    check = lambda ok, what: print(('ok   ' if ok else 'FAIL ') + what) or (ok or bad.append(what))

    check(p['chain_id'] == 1, 'chain id is 1')
    # 2. the official config
    cfg = dict(re.findall(r'^([A-Z_]+):\s*(\S+)', get(config, 'text/plain'), re.M))
    for k, (epoch, version) in p['forks'].items():
        v = cfg.get(f'{k.upper()}_FORK_VERSION')
        e = '0' if k == 'genesis' else cfg.get(f'{k.upper()}_FORK_EPOCH')
        check(v == '0x' + version and e == str(epoch), f'{k}: pinned {epoch} 0x{version}, config {e} {v}')
    NEVER = '18446744073709551615'
    later = sorted({m for m in re.findall(r'^([A-Z]+)_FORK_EPOCH', '\n'.join(f'{k}: x' for k in cfg), re.M)}
                   - {k.upper() for k in FORKS} - {'GLOAS'})
    check(all(cfg[f'{k}_FORK_EPOCH'] == NEVER for k in later),
          f'every fork after Gloas in the config is unscheduled ({", ".join(later) or "none"})')
    # Gloas: whatever the config plans is not held to a pin; it only has to be after the anchor
    planned = cfg.get('GLOAS_FORK_EPOCH', NEVER)
    print(f'note the config plans Gloas at epoch {"none" if planned == NEVER else planned} (not pinned: the build reads it from the chain)')
    check(planned == NEVER or int(planned) * 32 > p['anchor_slot'], 'Gloas is not live at the anchor')
    known = {v for _, v in p['forks'].values()}

    boots, heads = [], []
    for n in nodes:
        g = json.loads(get(n + '/eth/v1/beacon/genesis'))['data']
        check(int(g['genesis_time']) == p['genesis_time'] and g['genesis_validators_root'] == '0x' + p['genesis_root'],
              f'{n}: genesis')
        listed = {f['current_version'][2:]: int(f['epoch']) for f in json.loads(get(n + '/eth/v1/config/fork_schedule'))['data']}
        for k, (epoch, version) in p['forks'].items():
            if version in listed:
                check(listed[version] == epoch, f'{n}: lists {k} at {listed[version]}')
            else:
                print(f'note {n}: its release does not list {k} yet')
        # a fork the build does not pin (Gloas, when the node's release schedules it) must start after the anchor
        for version, epoch in listed.items():
            if version not in known:
                check(epoch * 32 > p['anchor_slot'], f'{n}: lists unpinned fork 0x{version} at {epoch}, after the anchor')
        a = '0x' + p['anchor']
        heads.append(json.loads(get(f'{n}/eth/v1/beacon/headers/{a}'))['data']['header']['message'])
        boots.append(json.loads(get(f'{n}/eth/v1/beacon/light_client/bootstrap/{a}').lower())['data'])

    # 3. the anchor
    check(all(b == boots[0] for b in boots), 'every node serves the same bootstrap (hex case aside)')
    check(all(h == heads[0] for h in heads), 'every node serves the same anchor header')
    m = boots[0]['header']['beacon']
    check(m == heads[0], 'the bootstrap header is the anchor header')
    root = merkle([U64(m['slot']), U64(m['proposer_index']), X(m['parent_root']), X(m['state_root']), X(m['body_root'])])
    check(root.hex() == p['anchor'], 'the anchor header hashes to ANCHOR')
    check(int(m['slot']) == p['anchor_slot'], f'the anchor header is at ANCHOR_SLOT ({m["slot"]})')
    sc = boots[0]['current_sync_committee']
    node = H(merkle([pubkey_root(X(k)) for k in sc['pubkeys']]) + pubkey_root(X(sc['aggregate_pubkey'])))
    branch, idx = [X(s) for s in boots[0]['current_sync_committee_branch']], 86
    for s in branch:
        node = H(s + node) if idx & 1 else H(node + s)
        idx >>= 1
    check(len(sc['pubkeys']) == 512 and len(branch) == 6 and idx == 1 and node == X(m['state_root']),
          'the current sync committee is in the anchor state at gindex 86')
    check(p['forks']['fulu'][0] * 32 <= p['anchor_slot'], 'the anchor is a Fulu block')
    print('all checks hold' if not bad else f'{len(bad)} check(s) failed')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
