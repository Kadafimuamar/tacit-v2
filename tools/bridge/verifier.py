#!/usr/bin/env python3
"""Writes BridgeSP1Verifier.sol: the Groth16 verifier of the SP1 wrap circuit over BLS12-381 on the EIP-2537
precompiles, for one fixed verifying key, from the gnark verifying key file of a finished ceremony.

    python3 -I tools/bridge/verifier.py VK_BIN SEAL_JSON VK_ROOT --out contracts/poolv2/src/BridgeSP1Verifier.sol
    python3 -I tools/bridge/verifier.py VK_BIN SEAL_JSON VK_ROOT --check contracts/poolv2/src/BridgeSP1Verifier.sol

VK_BIN     groth16_vk.bin, gnark's compressed encoding (what the ceremony coordinator writes).
SEAL_JSON  groth16_vk.bin.seal.json from the same ceremony: its vk_sha256 must equal the sha256 of VK_BIN.
VK_ROOT    the recursion verifying-key Merkle root SP1 commits as public input 4: either 0x-prefixed hex, or the path of
           verifier_vks.bin (the SP1 port's crates/verifier/vk-artifacts file), from which it is derived the way the
           port's `koalabears_to_bn254` does: 8 canonical KoalaBear words, each shifted in by 31 bits.

Standard library only. Everything the contract embeds is derived here from the key bytes: every point is decompressed from
the file, checked to be on its curve and in the prime-order subgroup, and written in the EIP-2537 encoding (a 64-byte
big-endian field element, 16 zero bytes then 48, a G2 coordinate as c0 then c1). The three G2 points the pairing needs
negated (-beta, -gamma, -delta) are negated here. Nothing is copied from another tool's output.
"""
import argparse
import hashlib
import json
import sys

# BLS12-381
P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
B1 = 4            # E : y^2 = x^3 + 4
B2 = (4, 4)       # E': y^2 = x^3 + 4 (1 + u),  Fp2 = Fp[u] / (u^2 + 1)
HALF = (P - 1) // 2


# ---------------------------------------------------------------------------------------------------------------- Fp
def fp_inv(a):
    return pow(a, -1, P)


def fp_sqrt(a):
    """Square root in Fp (P = 3 mod 4), or None."""
    s = pow(a, (P + 1) // 4, P)
    return s if s * s % P == a % P else None


# --------------------------------------------------------------------------------------------------------------- Fp2
def f2_add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def f2_sub(a, b):
    return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)


def f2_mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def f2_neg(a):
    return ((-a[0]) % P, (-a[1]) % P)


def f2_inv(a):
    n = fp_inv((a[0] * a[0] + a[1] * a[1]) % P)
    return (a[0] * n % P, (-a[1]) * n % P)


def f2_sqrt(a):
    """Square root in Fp2, or None."""
    a0, a1 = a
    if a1 == 0:
        s = fp_sqrt(a0)
        if s is not None:
            return (s, 0)
        s = fp_sqrt((-a0) % P)
        return (0, s) if s is not None else None
    alpha = fp_sqrt((a0 * a0 + a1 * a1) % P)
    if alpha is None:
        return None
    inv2 = fp_inv(2)
    delta = (a0 + alpha) * inv2 % P
    x0 = fp_sqrt(delta)
    if x0 is None:
        delta = (a0 - alpha) * inv2 % P
        x0 = fp_sqrt(delta)
        if x0 is None:
            return None
    x1 = a1 * fp_inv(2 * x0 % P) % P
    r = (x0, x1)
    return r if f2_mul(r, r) == (a0 % P, a1 % P) else None


# ------------------------------------------------------------------------------- the group law, over either field
class Field:
    def __init__(self, add, sub, mul, neg, inv, zero, b):
        self.add, self.sub, self.mul, self.neg, self.inv, self.zero, self.b = add, sub, mul, neg, inv, zero, b


FP = Field(lambda a, b: (a + b) % P, lambda a, b: (a - b) % P, lambda a, b: a * b % P, lambda a: (-a) % P, fp_inv, 0, B1)
FP2 = Field(f2_add, f2_sub, f2_mul, f2_neg, f2_inv, (0, 0), B2)


def on_curve(F, pt):
    x, y = pt
    return F.mul(y, y) == F.add(F.mul(F.mul(x, x), x), F.b)


def ec_add(F, p, q):
    """Affine addition; None is the point at infinity."""
    if p is None:
        return q
    if q is None:
        return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2:
        if y1 != y2 or y1 == F.zero:
            return None
        x1_sq = F.mul(x1, x1)
        lam = F.mul(F.add(F.add(x1_sq, x1_sq), x1_sq), F.inv(F.add(y1, y1)))   # a = 0: (3 x^2) / (2 y)
    else:
        lam = F.mul(F.sub(y2, y1), F.inv(F.sub(x2, x1)))
    x3 = F.sub(F.sub(F.mul(lam, lam), x1), x2)
    y3 = F.sub(F.mul(lam, F.sub(x1, x3)), y1)
    return (x3, y3)


def ec_mul(F, pt, k):
    acc = None
    while k:
        if k & 1:
            acc = ec_add(F, acc, pt)
        pt = ec_add(F, pt, pt)
        k >>= 1
    return acc


# ------------------------------------------------------------------------------- gnark's compressed point encoding
M_COMPRESSED, M_INFINITY, M_LARGEST = 0x80, 0x40, 0x20


def _flags(first):
    if not first & M_COMPRESSED:
        raise ValueError('point is not in the compressed encoding')
    if first & M_INFINITY:
        raise ValueError('point at infinity')
    return bool(first & M_LARGEST)


def g1_decompress(b):
    assert len(b) == 48
    largest = _flags(b[0])
    x = int.from_bytes(bytes([b[0] & 0x1F]) + b[1:], 'big')
    if x >= P:
        raise ValueError('x not canonical')
    y = fp_sqrt((x * x * x + B1) % P)
    if y is None:
        raise ValueError('x is not on the curve')
    if (y > HALF) != largest:
        y = P - y
    return (x, y)


def g2_decompress(b):
    assert len(b) == 96
    largest = _flags(b[0])
    x1 = int.from_bytes(bytes([b[0] & 0x1F]) + b[1:48], 'big')   # gnark and zcash: the c1 limb first
    x0 = int.from_bytes(b[48:], 'big')
    if x0 >= P or x1 >= P:
        raise ValueError('x not canonical')
    x = (x0, x1)
    y = f2_sqrt(f2_add(f2_mul(f2_mul(x, x), x), B2))
    if y is None:
        raise ValueError('x is not on the curve')
    big = (y[1] > HALF) if y[1] != 0 else (y[0] > HALF)
    if big != largest:
        y = f2_neg(y)
    return (x, y)


def check_point(F, pt, name):
    if pt is None or not on_curve(F, pt):
        raise ValueError(f'{name}: not on the curve')
    if ec_mul(F, pt, R) is not None:
        raise ValueError(f'{name}: not in the prime-order subgroup')


# ----------------------------------------------------------------------------------- gnark's verifying key encoding
def parse_vk(raw):
    """gnark groth16 VerifyingKey.WriteTo (compressed): alpha1, beta1, beta2, gamma2, delta1, delta2, then
    uint32 len(K) and K, then the (empty) lists of committed public inputs and of commitment keys, uint32 each."""
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(raw):
            raise ValueError('verifying key is too short')
        out = raw[pos:pos + n]
        pos += n
        return out

    vk = {}
    vk['alpha1'] = g1_decompress(take(48))
    vk['beta1'] = g1_decompress(take(48))
    vk['beta2'] = g2_decompress(take(96))
    vk['gamma2'] = g2_decompress(take(96))
    vk['delta1'] = g1_decompress(take(48))
    vk['delta2'] = g2_decompress(take(96))
    n = int.from_bytes(take(4), 'big')
    if n != 6:
        raise ValueError(f'{n} points in K, the five-input SP1 wrap circuit has 6')
    vk['K'] = [g1_decompress(take(48)) for _ in range(n)]
    for what in ('committed public inputs', 'commitment keys'):
        if int.from_bytes(take(4), 'big') != 0:
            raise ValueError(f'the key lists {what}: not a plain Groth16 key')
    if pos != len(raw):
        raise ValueError(f'{len(raw) - pos} trailing bytes')
    for name in ('alpha1', 'beta1', 'delta1'):
        check_point(FP, vk[name], name)
    for name in ('beta2', 'gamma2', 'delta2'):
        check_point(FP2, vk[name], name)
    for i, k in enumerate(vk['K']):
        check_point(FP, k, f'K[{i}]')
    # gnark's gamma is the G2 generator. A key whose delta is still gamma (or beta is) has had no phase 2 contribution.
    if vk['delta2'] == vk['gamma2'] or vk['beta2'] == vk['gamma2']:
        raise ValueError('not a finished ceremony key (delta or beta is still the generator)')
    return vk


# ------------------------------------------------------------------------------------------------ EIP-2537 encoding
def fp_b(x):
    return b'\x00' * 16 + x.to_bytes(48, 'big')


def g1_b(pt):
    return fp_b(pt[0]) + fp_b(pt[1])


def g2_b(pt):
    (x0, x1), (y0, y1) = pt
    return fp_b(x0) + fp_b(x1) + fp_b(y0) + fp_b(y1)


def g2_neg(pt):
    return (pt[0], f2_neg(pt[1]))


# ------------------------------------------------------------------------------------------------------ the contract
HEADER_NOTE = 'Accepts the four Taxis mainnet proofs made under this key (BridgeSP1VerifierProofs.t.sol).'

TEMPLATE = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

// Generated by tools/bridge/verifier.py. REAL KEY: {ceremony} ceremony, head_index {head_index}, vk_sha256 {vk_sha256}. {note}
// Ordered inputs are the program key, masked SHA-256, zero exit code, VK root and nonce. `verifyProof` (the IGateProofVerifier entry BridgeGate calls) fixes the nonce at 0, as standard SP1 proofs have it.
contract BridgeSP1Verifier {{
    error InvalidProof();
    uint256 internal constant R = 0x{r:064x};
    uint256 internal constant VK_ROOT = 0x{vk_root:064x};

    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view {{
        _verify(programVKey, publicValues, 0, proofBytes);
    }}

    function _verify(bytes32 programVKey, bytes calldata publicValues, uint256 nonce, bytes calldata proofBytes) internal view {{
        if (uint256(programVKey) >= R || nonce >= R || proofBytes.length != 512) revert InvalidProof();
        uint256 digest = uint256(sha256(publicValues)) & ((1 << 253) - 1);
        // IC[3] has scalar zero (exit code). G1MSM validates the other five points.
        bytes memory terms = abi.encodePacked(
            hex"{ic0}", uint256(1),
            hex"{ic1}", programVKey,
            hex"{ic2}", digest,
            hex"{ic4}", VK_ROOT,
            hex"{ic5}", nonce
        );
        (bool ok, bytes memory vkX) = address(0x0c).staticcall(terms);
        if (!ok || vkX.length != 128) revert InvalidProof();
        // e(A,B) e(alpha,-beta) e(vkX,-gamma) e(C,-delta) == 1.
        bytes memory pairs = abi.encodePacked(
            proofBytes[:384], hex"{alpha}{nbeta}",
            vkX, hex"{ngamma}",
            proofBytes[384:], hex"{ndelta}"
        );
        bytes memory answer;
        (ok, answer) = address(0x0f).staticcall(pairs);
        if (!ok || answer.length != 32 || abi.decode(answer, (uint256)) != 1) revert InvalidProof();
    }}
}}
'''


KOALABEAR_P = 2**31 - 2**24 + 1


def vk_root_from_artifact(path):
    """verifier_vks.bin is bincode: [KoalaBear; 8] (u32 little endian each), vk_verification (u8), num_keys (u64)."""
    d = open(path, 'rb').read()
    if len(d) != 41 or d[32] != 1:
        raise ValueError(f'{path}: not a 41-byte recursion vk artifact with vk_verification set')
    words = [int.from_bytes(d[4 * i:4 * i + 4], 'little') for i in range(8)]
    if any(w >= KOALABEAR_P for w in words):
        raise ValueError(f'{path}: a root word is not a canonical KoalaBear element')
    root = 0
    for w in words:
        root = (root << 31) + w
    return root, int.from_bytes(d[33:], 'little')


def load_inputs(vk_path, seal_path):
    raw = open(vk_path, 'rb').read()
    seal = json.load(open(seal_path))
    digest = hashlib.sha256(raw).hexdigest()
    if digest != seal['vk_sha256']:
        raise ValueError(f"vk sha256 {digest} is not the seal's vk_sha256 {seal['vk_sha256']}")
    return raw, seal, digest, parse_vk(raw)


def render(vk, seal, vk_sha256, vk_root, ceremony='tacit-bls-phase2-wrap', note=HEADER_NOTE):
    if not 0 < vk_root < R or vk_root >> 248:
        raise ValueError('VK_ROOT must fit 31 bytes (8 words of 31 bits, below the scalar field)')
    k = vk['K']
    return TEMPLATE.format(
        ceremony=ceremony, head_index=seal['head_index'], vk_sha256=vk_sha256, note=note, r=R, vk_root=vk_root,
        ic0=g1_b(k[0]).hex(), ic1=g1_b(k[1]).hex(), ic2=g1_b(k[2]).hex(), ic4=g1_b(k[4]).hex(), ic5=g1_b(k[5]).hex(),
        alpha=g1_b(vk['alpha1']).hex(), nbeta=g2_b(g2_neg(vk['beta2'])).hex(),
        ngamma=g2_b(g2_neg(vk['gamma2'])).hex(), ndelta=g2_b(g2_neg(vk['delta2'])).hex())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('vk_bin')
    ap.add_argument('seal_json')
    ap.add_argument('vk_root', help='0x-prefixed hex, or the path of verifier_vks.bin')
    ap.add_argument('--ceremony', default='tacit-bls-phase2-wrap')
    ap.add_argument('--note', default=HEADER_NOTE)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--out', help='write the contract here')
    g.add_argument('--check', help='regenerate and compare byte for byte with this contract (exit 1 on any difference)')
    a = ap.parse_args()
    try:
        raw, seal, digest, vk = load_inputs(a.vk_bin, a.seal_json)
        if a.vk_root.startswith('0x'):
            vk_root = int(a.vk_root, 16)
        else:
            vk_root, num_keys = vk_root_from_artifact(a.vk_root)
            print(f'VK_ROOT 0x{vk_root:064x} from {a.vk_root} ({num_keys} recursion keys)')
        text = render(vk, seal, digest, vk_root, a.ceremony, a.note)
    except (ValueError, OSError, KeyError) as e:
        print(f'error: {e}', file=sys.stderr)
        return 2
    print(f'vk sha256 {digest} = seal vk_sha256 (head_index {seal["head_index"]}); 6 IC points, alpha, beta, gamma, delta: on the curve, in the subgroup')
    if a.out:
        open(a.out, 'w').write(text)
        print(f'wrote {a.out} ({len(text)} bytes)')
        return 0
    have = open(a.check).read()
    if have == text:
        print(f'{a.check}: identical to the contract derived from the key ({len(text)} bytes)')
        return 0
    want_lines, have_lines = text.splitlines(), have.splitlines()
    for i, (w, h) in enumerate(zip(want_lines, have_lines), 1):
        if w != h:
            print(f'{a.check}: first difference at line {i}\n  derived:   {w[:200]}\n  committed: {h[:200]}')
            break
    else:
        print(f'{a.check}: differs only in length ({len(have_lines)} lines against {len(want_lines)})')
    return 1


if __name__ == '__main__':
    sys.exit(main())
