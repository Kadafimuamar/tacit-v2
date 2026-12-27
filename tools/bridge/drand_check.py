#!/usr/bin/env python3
"""Checks the drand quicknet randomness a ceremony seal names, and the seal's beacon, without the Go ceremony tools.

    anvil --hardfork prague --port 8599 --silent &          # any node with the EIP-2537 precompiles (Prague) will do
    python3 -I tools/bridge/drand_check.py tools/bridge/ceremony/groth16_vk.bin.seal.json --rpc http://127.0.0.1:8599

What it proves, from the seal's own fields and the pinned drand quicknet key:
  1. The quicknet signature of the seal's round is valid under the pinned public key. Message, hash to the field and the
     expand_message_xmd step are computed here (RFC 9380, SHA-256, DST BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_); the
     curve map, the point addition and the pairing run on the chain's own EIP-2537 precompiles (MAP_FP_TO_G1, G1ADD,
     PAIRING_CHECK), a different implementation from the Go tool's. Three negative controls must fail: the next round's
     message, the negated signature and a wrong key.
  2. The seal's quicknet_randomness is sha256 of that signature.
  3. The seal's beacon is SHA-256("tacit-praxis-bls12-381-phase2-beacon-v1" || Bitcoin block hash (display order) ||
     quicknet randomness), the formula of ceremony-bls-phase2 (drand.go `Beacon`). The BN254 ceremony's formula
     (ceremony-phase2, domain "tacit-praxis-beacon-v1") does not give the seal's beacon: the two ceremonies have
     different domains.

It does NOT check that the Bitcoin block hash is the block at the sealed height (ask a node: bitcoin-cli getblockhash 980451),
nor that the drand key is the one the League of Entropy published (the chain hash is a hash of the chain's info, which holds the
key: `curl https://api.drand.sh/<chain hash>/info`).

Standard library only. Exit 0 only if every check, positive and negative, came out as it should.
"""
import hashlib
import importlib.util
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('bridge_verifier', os.path.join(HERE, 'verifier.py'))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

# Pinned in ceremony-bls-phase2/drand.go (QuicknetChainHash, QuicknetPublicKey, dstG1)
CHAIN_HASH = '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971'
PUBLIC_KEY = ('83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0'
              'e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a')
DST = b'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_'
BEACON_DOMAIN = b'tacit-praxis-bls12-381-phase2-beacon-v1'

# The BLS12-381 G2 generator (zcash / IETF BLS draft). Checked below to be on E' and of prime order.
G2_GEN = ((0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
           0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E),
          (0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
           0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE))

G1ADD, PAIRING, MAP_FP_TO_G1 = '0x' + '0b'.rjust(40, '0'), '0x' + '0f'.rjust(40, '0'), '0x' + '10'.rjust(40, '0')


def expand_message_xmd(msg, dst, n):
    """RFC 9380 section 5.3.1 with SHA-256."""
    ell = -(-n // 32)
    if ell > 255 or n > 65535 or len(dst) > 255:
        raise ValueError('expand_message_xmd: parameters out of range')
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha256(bytes(64) + msg + n.to_bytes(2, 'big') + b'\x00' + dst_prime).digest()
    b = [hashlib.sha256(b0 + b'\x01' + dst_prime).digest()]
    for i in range(2, ell + 1):
        b.append(hashlib.sha256(bytes(x ^ y for x, y in zip(b0, b[-1])) + bytes([i]) + dst_prime).digest())
    return b''.join(b)[:n]


def hash_to_field_fp(msg, dst, count=2):
    """RFC 9380 section 5.2 for Fp of BLS12-381: L = 64."""
    u = expand_message_xmd(msg, dst, 64 * count)
    return [int.from_bytes(u[64 * i:64 * (i + 1)], 'big') % V.P for i in range(count)]


def rpc_call(url, to, data):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'eth_call',
                       'params': [{'to': to, 'data': '0x' + data.hex()}, 'latest']}).encode()
    req = urllib.request.Request(url, body, {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.load(r)
    if 'error' in out:
        raise RuntimeError(f"eth_call to {to}: {out['error']}")
    return bytes.fromhex(out['result'][2:])


def hash_to_g1(url, msg):
    u0, u1 = hash_to_field_fp(msg, DST)
    q0 = rpc_call(url, MAP_FP_TO_G1, V.fp_b(u0))
    q1 = rpc_call(url, MAP_FP_TO_G1, V.fp_b(u1))
    h = rpc_call(url, G1ADD, q0 + q1)
    if len(h) != 128:
        raise RuntimeError('G1ADD returned an unexpected length')
    return h


def pairing_ok(url, sig_b, h_b, pk_b):
    """e(sig, -g2) * e(h, pk) == 1, that is e(sig, g2) == e(h, pk)."""
    data = sig_b + V.g2_b(V.g2_neg(G2_GEN)) + h_b + pk_b
    out = rpc_call(url, PAIRING, data)
    if len(out) != 32 or out[:31] != bytes(31) or out[31] not in (0, 1):
        raise RuntimeError(f'unexpected pairing output {out.hex()}')
    return out[31] == 1


def main(argv):
    if len(argv) != 4 or argv[2] != '--rpc':
        print(__doc__.split('\n\n')[0], file=sys.stderr)
        return 2
    seal = json.load(open(argv[1]))
    url = argv[3]
    ok = True

    def report(name, good, expect_good=True):
        nonlocal ok
        status = 'ok  ' if good == expect_good else 'FAIL'
        ok &= (good == expect_good)
        print(f'{status} {name}')

    rnd = seal['quicknet_round']
    sig = bytes.fromhex(seal['quicknet_signature'])
    randomness = bytes.fromhex(seal['quicknet_randomness'])
    block = bytes.fromhex(seal['bitcoin_block_hash'])
    report('seal fields are the right lengths', len(sig) == 48 and len(randomness) == 32 and len(block) == 32 and block[:4] == bytes(4))

    pk = V.g2_decompress(bytes.fromhex(PUBLIC_KEY))
    s = V.g1_decompress(sig)
    for name, F, pt in (('quicknet public key', V.FP2, pk), ('round signature', V.FP, s), ('G2 generator', V.FP2, G2_GEN)):
        try:
            V.check_point(F, pt, name)
            report(f'{name} is on its curve and in the prime-order subgroup', True)
        except ValueError as e:
            report(str(e), False)
    sig_b, pk_b = V.g1_b(s), V.g2_b(pk)

    msg = hashlib.sha256(rnd.to_bytes(8, 'big')).digest()
    h = hash_to_g1(url, msg)
    report(f'quicknet round {rnd}: e(signature, g2) == e(H(sha256(round)), public key)', pairing_ok(url, sig_b, h, pk_b))
    h_next = hash_to_g1(url, hashlib.sha256((rnd + 1).to_bytes(8, 'big')).digest())
    report('negative: the next round\'s message with this signature is rejected', pairing_ok(url, sig_b, h_next, pk_b), False)
    neg_sig = V.g1_b((s[0], (-s[1]) % V.P))
    report('negative: the negated signature is rejected', pairing_ok(url, neg_sig, h, pk_b), False)
    report('negative: the G2 generator in place of the key is rejected', pairing_ok(url, sig_b, h, V.g2_b(G2_GEN)), False)

    report('quicknet_randomness == sha256(signature)', hashlib.sha256(sig).digest() == randomness)
    beacon = hashlib.sha256(BEACON_DOMAIN + block + randomness).hexdigest()
    report(f"beacon == SHA-256('{BEACON_DOMAIN.decode()}' || block hash || randomness)", beacon == seal['beacon'])
    print('ALL OK' if ok else 'MISMATCH')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
