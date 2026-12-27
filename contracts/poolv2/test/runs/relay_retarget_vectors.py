#!/usr/bin/env python3
"""Checks every expected value held in test/BitcoinHeaderRelayRetarget.t.sol against Bitcoin Core's rules.

Nothing here reads or copies the relay's logic. The functions below follow Bitcoin Core: `arith_uint256::SetCompact` and
`GetCompact` (src/arith_uint256.cpp), `CalculateNextWorkRequired` (src/pow.cpp) and the target checks of `CheckProofOfWork`
(src/pow.cpp), with Python integers for the 256-bit arithmetic. They are first run against Bitcoin Core's own unit-test
values (src/test/pow_tests.cpp, src/test/arith_uint256_tests.cpp); only then is the test file read.

    python3 -I test/runs/relay_retarget_vectors.py [path to BitcoinHeaderRelayRetarget.t.sol]

It re-derives each row of the vector helpers `_retarget`, `_cross`, `_encode`, `_decode`, `_refuse` and `_alias` in the test
file from its inputs, checks the real mainnet headers in the file (hash, proof of work, links, the nBits at the epoch
boundary) and exits 1 on the first disagreement.
"""
import hashlib
import os
import re
import sys

sys.dont_write_bytecode = True

U256 = (1 << 256) - 1
TIMESPAN = 14 * 24 * 60 * 60  # nPowTargetTimespan; 2016 blocks of 600 seconds
CORE_POW_LIMIT = (1 << 224) - 1  # mainnet powLimit, 00000000ffffffff...ffff
RELAY_MAINNET_LIMIT = 0x00000000FFFF0000000000000000000000000000000000000000000000000000  # the largest target nBits 0x1d00ffff holds
RELAY_WIDE_LIMIT = 0x7FFFFF << 232  # regtest's powLimit, nBits 0x207fffff
TEST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'BitcoinHeaderRelayRetarget.t.sol')


# ---------- Bitcoin Core ----------
def set_compact(n_compact):
    """arith_uint256::SetCompact: (value, negative, overflow)."""
    n_size = n_compact >> 24
    n_word = n_compact & 0x007FFFFF
    if n_size <= 3:
        n_word >>= 8 * (3 - n_size)
        value = n_word
    else:
        value = (n_word << (8 * (n_size - 3))) & U256  # arith_uint256 keeps 256 bits
    negative = n_word != 0 and (n_compact & 0x00800000) != 0
    overflow = n_word != 0 and (n_size > 34 or (n_word > 0xFF and n_size > 33) or (n_word > 0xFFFF and n_size > 32))
    return value, negative, overflow


def get_compact(value, negative=False):
    """arith_uint256::GetCompact."""
    n_size = (value.bit_length() + 7) // 8
    if n_size <= 3:
        n_compact = (value & 0xFFFFFFFFFFFFFFFF) << (8 * (3 - n_size))
    else:
        n_compact = (value >> (8 * (n_size - 3))) & 0xFFFFFFFFFFFFFFFF
    if n_compact & 0x00800000:
        n_compact >>= 8
        n_size += 1
    assert n_compact & ~0x007FFFFF == 0 and n_size < 256
    n_compact |= n_size << 24
    if negative and n_compact & 0x007FFFFF:
        n_compact |= 0x00800000
    return n_compact


def check_proof_of_work_target(n_bits, limit):
    """CheckProofOfWork's target test: the target, or None when Core refuses the nBits."""
    value, negative, overflow = set_compact(n_bits)
    if negative or value == 0 or overflow or value > limit:
        return None
    return value


def next_work_required(last_bits, last_time, first_time, limit=CORE_POW_LIMIT):
    """CalculateNextWorkRequired: the nBits after an epoch whose last block has `last_bits` and `last_time`."""
    span = last_time - first_time  # signed, as Core's int64
    span = max(span, TIMESPAN // 4)
    span = min(span, TIMESPAN * 4)
    new, _, _ = set_compact(last_bits)
    new = (new * span) & U256
    new //= TIMESPAN
    if new > limit:
        new = limit
    return get_compact(new)


# ---------- Bitcoin Core's own unit-test values ----------
CORE_POW_TESTS = [  # src/test/pow_tests.cpp, mainnet: (name, last nBits, last time, first time, expected nBits)
    ('get_next_work', 0x1D00FFFF, 1262152739, 1261130161, 0x1D00D86A),
    ('get_next_work_pow_limit', 0x1D00FFFF, 1233061996, 1231006505, 0x1D00FFFF),
    ('get_next_work_lower_limit_actual', 0x1C05A3F4, 1279297671, 1279008237, 0x1C0168FD),
    ('get_next_work_upper_limit_actual', 0x1C387F6F, 1269211443, 1263163443, 0x1D00E1FD),
]
CORE_COMPACT_TESTS = [  # src/test/arith_uint256_tests.cpp (the SetCompact and GetCompact cases): (nCompact, value, negative, overflow, GetCompact)
    (0x00000000, 0, False, False, 0x00000000),
    (0x00123456, 0, False, False, 0x00000000),
    (0x01003456, 0, False, False, 0x00000000),
    (0x02000056, 0, False, False, 0x00000000),
    (0x03000000, 0, False, False, 0x00000000),
    (0x04000000, 0, False, False, 0x00000000),
    (0x00923456, 0, False, False, 0x00000000),
    (0x01803456, 0, False, False, 0x00000000),
    (0x02800056, 0, False, False, 0x00000000),
    (0x03800000, 0, False, False, 0x00000000),
    (0x04800000, 0, False, False, 0x00000000),
    (0x01123456, 0x12, False, False, 0x01120000),
    (0x02123456, 0x1234, False, False, 0x02123400),
    (0x03123456, 0x123456, False, False, 0x03123456),
    (0x04123456, 0x12345600, False, False, 0x04123456),
    (0x05009234, 0x92340000, False, False, 0x05009234),
    (0x20123456, 0x123456 << 232, False, False, 0x20123456),
]


def self_check():
    for name, bits, last, first, want in CORE_POW_TESTS:
        got = next_work_required(bits, last, first)
        fail_unless(got == want, f'pow_tests {name}: port gives {got:#010x}, Bitcoin Core expects {want:#010x}')
    for n_compact, value, negative, overflow, compact in CORE_COMPACT_TESTS:
        v, neg, ovf = set_compact(n_compact)
        fail_unless((v, neg, ovf) == (value, negative, overflow), f'SetCompact({n_compact:#x}) gives {(hex(v), neg, ovf)}')
        fail_unless(get_compact(v) == compact, f'GetCompact of {v:#x} gives {get_compact(v):#x}, expected {compact:#x}')
    # the cases of arith_uint256_tests.cpp that carry a sign or an overflow flag
    v, neg, ovf = set_compact(0x01FEDCBA)
    fail_unless(v == 0x7E and neg and not ovf and get_compact(v, True) == 0x01FE0000, 'SetCompact(0x01fedcba)')
    v, neg, ovf = set_compact(0x04923456)
    fail_unless(v == 0x12345600 and neg and not ovf and get_compact(v, True) == 0x04923456, 'SetCompact(0x04923456)')
    v, neg, ovf = set_compact(0xFF123456)
    fail_unless(not neg and ovf, 'SetCompact(0xff123456) overflows')
    fail_unless(get_compact(0x80) == 0x02008000, 'GetCompact(0x80) avoids the sign bit')


# ---------- the test file ----------
def fail_unless(cond, msg):
    if not cond:
        print('FAIL:', msg)
        sys.exit(1)


def split_args(text):
    out, depth, cur = [], 0, ''
    for ch in text:
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
            continue
        depth += ch in '(['
        depth -= ch in ')]'
        cur += ch
    out.append(cur.strip())
    return out


def ev(expr):
    """The integer value of a literal expression of the test file (`uint256(0x00ffff) << 208`, `TIMESPAN / 4`, 1_262_152_739)."""
    e = expr.replace('type(uint256).max', str(U256)).replace('days', '* 86400')
    e = re.sub(r'uint(?:256|64|32)\(', '(', e)
    e = re.sub(r'(?<=[0-9a-fA-F])_(?=[0-9a-fA-F])', '', e) if not re.search(r'[G-Zg-wyz]', e) else e
    fail_unless(re.fullmatch(r'[0-9a-fA-FxX\s()<>*/+\-]*|[A-Z_ ()*/+\-0-9]*', e) is not None, f'cannot read {expr!r}')
    return int(eval(e, {'__builtins__': {}}, {'TIMESPAN': TIMESPAN, 'MAINNET_LIMIT': RELAY_MAINNET_LIMIT, 'WIDE_LIMIT': RELAY_WIDE_LIMIT}))


def rows(src, name):
    found = []
    for m in re.finditer(r'^[ \t]*' + name + r'\((.*)\);[ \t]*(?://.*)?$', src, re.M):
        found.append(split_args(m.group(1)))
    return found


def relay_error(bits, limit):
    """The nBits rule the relay documents for `_bitsToTarget`: the target, or the name of the error."""
    exponent, mantissa = bits >> 24, bits & 0x7FFFFF
    if bits & 0x00800000 or mantissa == 0:
        return 'InvalidTarget'
    if exponent > 32:
        return 'InvalidPoW'
    target = mantissa >> (8 * (3 - exponent)) if exponent <= 3 else mantissa << (8 * (exponent - 3))
    if target == 0 or target > limit:
        return 'InvalidTarget'
    return target


def check_rows(src):
    counts = {}
    for a in rows(src, '_retarget'):
        old_bits, old_target, first, last, new_bits, new_target = (ev(x) for x in a)
        fail_unless(set_compact(old_bits)[0] == old_target, f'_retarget {a}: old nBits decode to {set_compact(old_bits)[0]:#x}')
        fail_unless(next_work_required(old_bits, last, first) == new_bits, f'_retarget {a}: Core gives {next_work_required(old_bits, last, first):#010x}')
        fail_unless(set_compact(new_bits)[0] == new_target, f'_retarget {a}: new nBits decode to {set_compact(new_bits)[0]:#x}')
        counts['_retarget'] = counts.get('_retarget', 0) + 1
    for a in rows(src, '_cross'):
        old_bits, old_target, first, last, new_bits, new_target = (ev(x) for x in a)
        fail_unless(set_compact(old_bits)[0] == old_target, f'_cross {a}: old nBits decode to {set_compact(old_bits)[0]:#x}')
        fail_unless(next_work_required(old_bits, last, first) == new_bits, f'_cross {a}: Core gives {next_work_required(old_bits, last, first):#010x}')
        fail_unless(set_compact(new_bits)[0] == new_target, f'_cross {a}: new nBits decode to {set_compact(new_bits)[0]:#x}')
        counts['_cross'] = counts.get('_cross', 0) + 1
    for a in rows(src, '_encode'):
        target, bits = ev(a[0]), ev(a[1])
        fail_unless(get_compact(target) == bits, f'_encode {a}: Core gives {get_compact(target):#010x}')
        counts['_encode'] = counts.get('_encode', 0) + 1
    for a in rows(src, '_decode'):
        limit, bits, target = ev(a[0]), ev(a[1]), ev(a[2])
        fail_unless(check_proof_of_work_target(bits, limit) == target, f'_decode {a}: Core takes {check_proof_of_work_target(bits, limit)}')
        counts['_decode'] = counts.get('_decode', 0) + 1
    for a in rows(src, '_refuse'):
        limit, bits = ev(a[0]), ev(a[1])
        why = re.fullmatch(r'BitcoinHeaderRelayBase\.(\w+)\.selector', a[2]).group(1)
        # a refused nBits is one Core refuses too, except an exponent above 32 under a limit that would hold it (see `relay_error`)
        if why == 'InvalidTarget':
            fail_unless(check_proof_of_work_target(bits, limit) is None or bits & 0x00800000, f'_refuse {a}: Core accepts it')
        fail_unless(relay_error(bits, limit) == why, f'_refuse {a}: the documented rule gives {relay_error(bits, limit)}')
        counts['_refuse'] = counts.get('_refuse', 0) + 1
    for a in rows(src, '_alias'):
        alias_bits, canonical_bits, target = ev(a[0]), ev(a[1]), ev(a[2])
        value = check_proof_of_work_target(alias_bits, RELAY_WIDE_LIMIT)
        fail_unless(value == target and set_compact(canonical_bits)[0] == target, f'_alias {a}: the two nBits do not name one target')
        fail_unless(get_compact(target) == canonical_bits and canonical_bits != alias_bits, f'_alias {a}: {canonical_bits:#x} is not the canonical nBits')
        counts['_alias'] = counts.get('_alias', 0) + 1
    return counts


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def check_real_headers(src):
    """The eight mainnet headers 951548..951555 in the test file, and the retarget they cross (epoch 471 to 472)."""
    hexes = re.findall(r'hex"([0-9a-f]{160})"', src)
    fail_unless(len(hexes) == 8, f'expected 8 header literals, found {len(hexes)}')
    first_epoch_time = int(re.search(r'REAL_EPOCH_START_TIME = (\d[\d_]*);', src).group(1).replace('_', ''))
    anchor = re.search(r'REAL_ANCHOR = (0x[0-9a-f]{64});', src).group(1)
    prev = bytes.fromhex(anchor[2:])
    times, bits_seen = [], []
    for i, h in enumerate(hexes):
        raw = bytes.fromhex(h)
        height = 951548 + i
        fail_unless(raw[4:36] == prev, f'header {height} does not link to the one before')
        n_bits = int.from_bytes(raw[72:76], 'little')
        target = check_proof_of_work_target(n_bits, CORE_POW_LIMIT)
        fail_unless(target is not None and get_compact(target) == n_bits, f'header {height} nBits {n_bits:#x}')
        block_hash = dsha(raw)
        fail_unless(int.from_bytes(block_hash, 'little') <= target, f'header {height} does not meet its own proof of work')
        times.append(int.from_bytes(raw[68:72], 'little'))
        bits_seen.append(n_bits)
        prev = block_hash
    fail_unless(bits_seen[:4] == [0x17020F79] * 4 and bits_seen[4:] == [0x1702068F] * 4, f'nBits across the boundary: {[hex(b) for b in bits_seen]}')
    # the retarget the network computed for block 951552 from the epoch's first block (949536) and last block (951551)
    fail_unless(next_work_required(bits_seen[3], times[3], first_epoch_time) == bits_seen[4], 'the epoch 471 retarget')
    last_time = int(re.search(r'REAL_EPOCH_END_TIME = (\d[\d_]*);', src).group(1).replace('_', ''))
    fail_unless(last_time == times[3], f'REAL_EPOCH_END_TIME is {last_time}, header 951551 carries {times[3]}')
    return times


def main():
    self_check()
    path = sys.argv[1] if len(sys.argv) > 1 else TEST_FILE
    src = open(path).read()
    counts = check_rows(src)
    times = check_real_headers(src)
    print('Core self-check: ok (pow_tests 4 cases, arith_uint256 compact cases)')
    print('rows checked:', ', '.join(f'{k} {v}' for k, v in sorted(counts.items())))
    print(f'real headers 951548..951555: linked, proof of work met, nBits 0x17020f79 then 0x1702068f; times {times[0]}..{times[-1]}')
    print('ok')


if __name__ == '__main__':
    main()
