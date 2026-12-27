#!/usr/bin/env python3
"""Reports which constants of a ceremony verifying key a Solidity file embeds, in the EIP-2537 encoding.

    python3 -I tools/bridge/constants_in.py tools/bridge/ceremony/groth16_vk.bin FILE.sol [FILE.sol ...]

For the gnark vk it derives alpha1 and IC[0..5] (G1, 128 bytes each) and -beta2, -gamma2, -delta2 (G2, 256 bytes, negated
the way the pairing check uses them), and prints yes / NO for each constant and file (the lowercase hex a contract embeds as a
literal). It also prints the SHA-256 of the unnegated alpha || beta || gamma || delta || IC[0..5] in that encoding, the digest
the independently generated SP1Verifier.sol of gist 609d1b7c8afe479b5fda6ef7149ff6d9 states in its header.

IC[3] belongs to the exit-code public input, which is always 0 here, so BridgeSP1Verifier.sol leaves it out on purpose: the
report shows NO for it there. A report, not a gate: it exits 0 unless the key does not parse.
"""
import hashlib
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('bridge_verifier', os.path.join(HERE, 'verifier.py'))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


def main(argv):
    if len(argv) < 3:
        print(__doc__.split('\n\n')[0], file=sys.stderr)
        return 2
    try:
        vk = V.parse_vk(open(argv[1], 'rb').read())
    except (ValueError, OSError, KeyError) as e:
        print(f'error: {e}', file=sys.stderr)
        return 2
    items = [('alpha1', V.g1_b(vk['alpha1']))]
    items += [(f'IC[{i}]', V.g1_b(k)) for i, k in enumerate(vk['K'])]
    items += [('-beta2', V.g2_b(V.g2_neg(vk['beta2']))), ('-gamma2', V.g2_b(V.g2_neg(vk['gamma2']))),
              ('-delta2', V.g2_b(V.g2_neg(vk['delta2'])))]
    texts = {}
    for path in argv[2:]:
        try:
            texts[path] = open(path).read().lower()
        except OSError as e:
            print(f'error: {e}', file=sys.stderr)
            return 2
    print(f"{'constant':9} " + ' '.join(os.path.basename(p) for p in texts))
    for name, b in items:
        print(f'{name:9} ' + ' '.join(('yes' if b.hex() in t else 'NO').ljust(len(os.path.basename(p))) for p, t in texts.items()))
    digest = hashlib.sha256(V.g1_b(vk['alpha1']) + V.g2_b(vk['beta2']) + V.g2_b(vk['gamma2']) + V.g2_b(vk['delta2'])
                            + b''.join(V.g1_b(k) for k in vk['K'])).hexdigest()
    print('sha256(alpha || beta || gamma || delta || IC[0..5], EIP-2537, unnegated) =', digest)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
