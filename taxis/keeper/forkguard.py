#!/usr/bin/env python3
"""ForkGuard proofs (taxis/sol/src/ForkGuard.sol): prove `state.fork.current_version` against a beacon block root.

  python3 -I forkguard.py proof --node URL [--slot N | --slot finalized]

prints the arguments of `checkFork(timestamp, slot, siblings)` and its calldata (send it to each guarded contract
in the epoch it proves: a pass lasts until that epoch ends, so a minter or redeemer can send it just before its own
call, and nothing has to run every epoch). Without --slot it proves the newest block that has a child, the one a
live `checkFork` takes; a given or finalized slot makes a test vector. `slot` is a block's slot, `timestamp` the time of the
next block, whose EIP-4788 entry (its parent beacon block root) is that block's root, and `siblings` the path from
`current_version` up to the block root, bottom-up: 11 for Fulu (state gindex 269 below header gindex 11, 2829 in all),
10 for Gloas (169, 1449 in all). The node must serve Lodestar's state proof route (`/eth/v0/beacon/proof/state`); the
tool rebuilds the tree from the compact multiproof it returns, recomputes the block root from the header and the path,
and refuses unless every step agrees. It uses only the standard library.
"""
import hashlib
import json
import sys
import urllib.request

H = lambda b: hashlib.sha256(b).digest()
X = lambda s: bytes.fromhex(s[2:] if s.startswith('0x') else s)
U64 = lambda n: int(n).to_bytes(8, 'little') + b'\0' * 24
# state gindex of fork.current_version, by the fork's merkleization
STATE_GINDEX = {'fulu': 269, 'gloas': 169}
HEADER_STATE_ROOT = 11  # BeaconBlockHeader: slot, proposer_index, parent_root, state_root, body_root


def get(url, accept='application/json'):
    req = urllib.request.Request(url, headers={'Accept': accept, 'User-Agent': 'taxis-forkguard'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def descriptor(gindex):
    """the compact multiproof descriptor of a single-node proof: preorder, 0 a branch, 1 a node, MSB first, 0-padded"""
    bits = _single(bin(gindex)[3:])
    bits += '0' * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def _single(path):
    if not path:
        return '1'
    if path[0] == '0':  # the path goes left: its subtree, then the right sibling
        return '0' + _single(path[1:]) + '1'
    return '0' + '1' + _single(path[1:])  # the left sibling, then the path's subtree


def tree_from_compact(desc, leaves):
    """{gindex: node} for every node of the proof, branches hashed from their children"""
    bits = ''.join(f'{b:08b}' for b in desc).rstrip('0')
    nodes, it, li = {}, iter(bits), iter(leaves)

    def walk(g):
        if next(it) == '1':
            nodes[g] = next(li)
        else:
            walk(2 * g)
            walk(2 * g + 1)
            nodes[g] = H(nodes[2 * g] + nodes[2 * g + 1])
        return nodes[g]

    walk(1)
    for rest in (it, li):
        if next(rest, None) is not None:
            raise ValueError('the proof has more descriptor bits or nodes than its tree uses')
    return nodes


def siblings_of(nodes, g):
    out = []
    while g > 1:
        out.append(nodes[g ^ 1])
        g //= 2
    return out


def climb(leaf, g, sibs):
    node = leaf
    for s in sibs:
        node = H(s + node) if g & 1 else H(node + s)
        g //= 2
    assert g == 1
    return node


def full_gindex(g):
    """the state's gindex `g` seen from the block root, below the header's state_root"""
    depth = g.bit_length() - 1
    return (HEADER_STATE_ROOT << depth) | (g - (1 << depth))


def proof(node, slot=None):
    """`slot` None: the head's parent, the newest block that already has a child, so its EIP-4788 entry exists"""
    if slot is None:
        head = get(f'{node}/eth/v1/beacon/headers/head')['data']['header']['message']
        hdr = get(f"{node}/eth/v1/beacon/headers/{head['parent_root']}")['data']
        if int(hdr['header']['message']['slot']) // 32 != int(head['slot']) // 32:
            raise ValueError('the head opens a new epoch: retry in a slot, so the proven block is in the current epoch')
    else:
        hdr = get(f'{node}/eth/v1/beacon/headers/{slot}')['data']
    root, m = X(hdr['root']), hdr['header']['message']
    s = int(m['slot'])
    # the header's eight leaves: slot, proposer_index, parent_root, state_root, body_root and three zero chunks
    z = b'\0' * 32
    head_sibs = [X(m['parent_root']), H(U64(m['slot']) + U64(m['proposer_index'])), H(H(X(m['body_root']) + z) + H(z + z))]
    if climb(X(m['state_root']), HEADER_STATE_ROOT, head_sibs) != root:
        raise ValueError('the header does not hash to its root')
    spec = get(f'{node}/eth/v1/config/spec')['data']
    fork = 'gloas' if s // 32 >= int(spec.get('GLOAS_FORK_EPOCH', 2 ** 64 - 1)) else 'fulu'
    g = STATE_GINDEX[fork]
    p = get(f'{node}/eth/v0/beacon/proof/state/{s}?format=0x{descriptor(g).hex()}')
    if p.get('version') != fork:
        raise ValueError(f'the node proved a {p.get("version")} state where the schedule says {fork}')
    snodes = tree_from_compact(X(p['data']['descriptor']), [X(l) for l in p['data']['leaves']])
    if snodes[1] != X(m['state_root']):
        raise ValueError("the state proof is not of this block's state")
    version = snodes[g]
    sibs = siblings_of(snodes, g) + head_sibs
    if climb(version, full_gindex(g), sibs) != root:
        raise ValueError('the path does not reach the block root')
    # the next block names this one as its parent: its timestamp is the EIP-4788 key for this root
    kids = get(f'{node}/eth/v1/beacon/headers?parent_root=0x{root.hex()}')['data']
    if not kids:
        raise ValueError('no block names this one as its parent yet')
    nxt = min(int(k['header']['message']['slot']) for k in kids)
    genesis = int(get(f'{node}/eth/v1/beacon/genesis')['data']['genesis_time'])
    return dict(fork=fork, slot=s, block_root='0x' + root.hex(), version='0x' + version[:4].hex(),
                gindex=full_gindex(g), timestamp=genesis + nxt * 12, next_slot=nxt,
                siblings=['0x' + x.hex() for x in sibs])


CHECK_FORK = bytes.fromhex('fc43582d')  # checkFork(uint256,uint64,bytes32[])


def calldata(timestamp, slot, siblings):
    """ABI calldata of `checkFork(timestamp, slot, siblings)`"""
    w = lambda n: int(n).to_bytes(32, 'big')
    sibs = [X(x) for x in siblings]
    return CHECK_FORK + w(timestamp) + w(slot) + w(96) + w(len(sibs)) + b''.join(sibs)


def main(argv):
    if not argv or argv[0] != 'proof':
        sys.exit(__doc__)
    args = dict(zip(argv[1::2], argv[2::2]))
    if '--node' not in args:
        sys.exit('--node URL is required')
    out = proof(args['--node'].rstrip('/'), args.get('--slot'))
    out['calldata'] = '0x' + calldata(out['timestamp'], out['slot'], out['siblings']).hex()
    print(json.dumps(out, indent=1))


if __name__ == '__main__':
    main(sys.argv[1:])
