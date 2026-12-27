#!/usr/bin/env python3
"""Writes the two fixtures of `taxis/tests/sealed_key.rs`, from files that are in the repository already:

  sealed_vk.export.txt   the sealed verifying key as decimal text in the layout of gnark's `export` (`alpha`, `beta`,
                         `gamma`, `delta`, six `ic` lines; a G2 point is x.c0 x.c1 y.c0 y.c1), decoded from
                         tools/bridge/ceremony/groth16_vk.bin by `tools/bridge/verifier.py`, which shares no code with the
                         Rust decoder (`sp1::vk_from_gnark_bin`) the test compares it with
  sealed_proofs.txt      the four Taxis mainnet proofs that `contracts/poolv2/test/taxis-v2-run/BridgeSP1VerifierProofs.t.sol`
                         shows the on-chain verifier accepting under that key, as plain `name value` lines

The two files are derived data: run `python3 taxis/tests/data/gen-sealed-key-fixtures.py` and `git diff` shows nothing.
Nothing is read but the verifying key (never the proving key) and the test's constants, and nothing is sent anywhere.
"""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'tools', 'bridge'))
import verifier as V  # noqa: E402  (stdlib only; its main() is behind __main__)

VK_BIN = os.path.join(ROOT, 'tools', 'bridge', 'ceremony', 'groth16_vk.bin')
SEALED_SHA256 = 'bee8798789a88ad622117d9732f976b22cb4518ca2effcbbdc3a447648c0d850'
PROOFS_SOL = os.path.join(ROOT, 'contracts', 'poolv2', 'test', 'taxis-v2-run', 'BridgeSP1VerifierProofs.t.sol')


def export_text():
    raw = open(VK_BIN, 'rb').read()
    assert hashlib.sha256(raw).hexdigest() == SEALED_SHA256, 'not the sealed key'
    vk = V.parse_vk(raw)
    g1 = lambda p: f'{p[0]} {p[1]}'
    g2 = lambda p: f'{p[0][0]} {p[0][1]} {p[1][0]} {p[1][1]}'
    lines = [
        '# the sealed verifying key (tacit-bls-phase2-wrap), decimal, as gnark `export` prints a key. Made by gen-sealed-key-fixtures.py',
        f'alpha {g1(vk["alpha1"])}',
        f'beta {g2(vk["beta2"])}',
        f'gamma {g2(vk["gamma2"])}',
        f'delta {g2(vk["delta2"])}',
    ] + [f'ic {g1(k)}' for k in vk['K']]
    return '\n'.join(lines) + '\n'


def proofs_text():
    src = open(PROOFS_SOL).read()
    out = [
        '# Four Taxis mainnet proofs made under the sealed key, from contracts/poolv2/test/taxis-v2-run/BridgeSP1VerifierProofs.t.sol,',
        '# where the on-chain verifier accepts them. Made by gen-sealed-key-fixtures.py. public_values is the raw statement S; its',
        '# sha256 with the top three bits cleared is public input 2. proof_bytes is the EIP-2537 encoding: A (128), B (256), C (128).',
    ]
    for name in ('TESTLANE', 'CANARY', 'VENDING', 'TRIPWIRE'):
        key = re.search(rf'bytes32 constant {name}_KEY = bytes32\(uint256\((\d+)\)\);', src).group(1)
        nonce = re.search(rf'uint256 constant {name}_NONCE = (\d+);', src).group(1)
        pv = re.search(rf'bytes constant {name}_PV = hex"([0-9a-f]+)";', src).group(1)
        proof = re.search(rf'bytes constant {name}_PROOF = hex"([0-9a-f]+)";', src).group(1)
        assert len(proof) == 1024 and len(pv) % 2 == 0
        out += [f'proof {name.lower()}', f'program_vkey {int(key):064x}', f'nonce {nonce}', f'public_values {pv}', f'proof_bytes {proof}']
    return '\n'.join(out) + '\n'


if __name__ == '__main__':
    open(os.path.join(HERE, 'sealed_vk.export.txt'), 'w').write(export_text())
    open(os.path.join(HERE, 'sealed_proofs.txt'), 'w').write(proofs_text())
    print('wrote sealed_vk.export.txt and sealed_proofs.txt')
