#!/usr/bin/env python3
"""Compiles one Solidity file the way contracts/poolv2/foundry.toml does and prints the keccak-256 of its runtime code.

    python3 -I tools/bridge/codehash.py contracts/poolv2/src/BridgeSP1Verifier.sol BridgeSP1Verifier [--solc PATH]

solc 0.8.39, evm prague, optimizer on with 200 runs, no metadata hash, no CBOR: the settings of contracts/poolv2/foundry.toml,
passed to solc's standard-json interface. The solc binary is --solc, else $SOLC, else `solc` on PATH, else the binary
Foundry's svm installed for 0.8.39. The keccak-256 here is a small pure-Python implementation (hashlib has SHA-3, which pads
differently), checked against the Keccak-256 test vectors below on every run.
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys

M = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]  # [x][y]


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & M if n else v


def _keccak_f(a):
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data):
    rate = 136
    data = bytearray(data) + b'\x01'
    data += b'\x00' * (-len(data) % rate)
    data[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(data), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(data[off + 8 * i:off + 8 * i + 8], 'little')
        a = _keccak_f(a)
    return b''.join(a[i % 5][i // 5].to_bytes(8, 'little') for i in range(4))


assert keccak256(b'').hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
assert keccak256(b'abc').hex() == '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'


def find_solc(given):
    if given:
        return given
    for cand in (os.environ.get('SOLC'), shutil.which('solc')):
        if cand:
            return cand
    for pat in ('~/.svm/0.8.39/solc-0.8.39', '~/Library/Application Support/svm/0.8.39/solc-0.8.39',
                '~/.local/share/svm/0.8.39/solc-0.8.39'):
        hit = glob.glob(os.path.expanduser(pat))
        if hit:
            return hit[0]
    sys.exit('no solc: pass --solc, set $SOLC, or install solc 0.8.39')


def runtime_code(path, contract, solc):
    ver = subprocess.run([solc, '--version'], capture_output=True, text=True).stdout
    if '0.8.39' not in ver:
        sys.exit(f'{solc} is not solc 0.8.39:\n{ver}')
    src = open(path).read()
    name = os.path.basename(path)
    req = {'language': 'Solidity', 'sources': {name: {'content': src}},
           'settings': {'evmVersion': 'prague', 'optimizer': {'enabled': True, 'runs': 200},
                        'metadata': {'bytecodeHash': 'none', 'appendCBOR': False},
                        'outputSelection': {'*': {'*': ['evm.deployedBytecode.object']}}}}
    out = json.loads(subprocess.run([solc, '--standard-json'], input=json.dumps(req), capture_output=True, text=True).stdout)
    errs = [e['formattedMessage'] for e in out.get('errors', []) if e['severity'] == 'error']
    if errs:
        sys.exit('\n'.join(errs))
    return bytes.fromhex(out['contracts'][name][contract]['evm']['deployedBytecode']['object'])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('sol')
    ap.add_argument('contract')
    ap.add_argument('--solc')
    a = ap.parse_args()
    code = runtime_code(a.sol, a.contract, find_solc(a.solc))
    print(f'0x{keccak256(code).hex()}')
    print(f'{len(code)} bytes of runtime code', file=sys.stderr)


if __name__ == '__main__':
    main()
