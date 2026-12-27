#!/usr/bin/env python3
"""Records what the real garnish v2 runtime answers on a corpus of inputs made from the real packets.

usage: python3 -I tests/garnish_differential.py [OUT [COUNT SEED]]    (from contracts/poolv2/ziren-fri72/core; needs anvil and cast)
OUT defaults to tests/fixtures/garnish-differential.txt, which tests/garnish_differential.rs replays against the Rust port.
With COUNT and SEED it writes to OUT, in place of the fixed corpus, COUNT entries of one to three random edits each, drawn
from SEED: a further check to run when wanted, replayed with GARNISH_DIFFERENTIAL=OUT cargo test --test garnish_differential.

It starts a local anvil on a free port, puts the pinned runtime (contracts/poolv2/smoke/garnish.bin, whose keccak must be
`runtime_keccak` of garnish/pins.json) at an address with `cast rpc anvil_setCode`, sends every corpus entry as the calldata
of an eth_call and writes down the answer: `ok` when the program returns the word 1, else the reject code it reverts with.
Any other answer stops the run. Anvil is stopped by its pid at the end. The corpus is built from a fixed seed, so a rerun
writes the same file.

An entry is a packet with a list of edits to the calldata, which is the eight public words (bytes 0 to 255) followed by
the packet. Packets 0 to 2 are the real ones (job N of contracts/poolv2/test/fixtures/garnish). Packets 3 to 5 are the three
of tests/fixtures/garnish-job0-*.bin, made for job 0's public words by a prover that cheats in one place
(tests/garnish_variants.sh): a wrong tail, and a witness root and a FRI root that differ from the true ones in their low
bytes. The edits:
  -              no edit
  x<at>:<hex>    xor the bytes at offset <at> with <hex>
  s<at>:<hex>    overwrite the bytes at offset <at> with <hex>
  z<at>:<len>    zero <len> bytes at offset <at>
  w<a>:<b>:<n>   swap the <n> bytes at <a> with the <n> bytes at <b>
  t<len>         cut the calldata to <len> bytes (never below 256: the public words are always whole)
  a<hex>         append <hex>
  p<n>           replace the packet by packet <n>'s
Edits are joined by commas and applied in order. A line of the output is
  <packet> <edits> <first 8 bytes of the SHA-256 of the edited calldata> <ok or reject code> # <what the entry is>
"""
import hashlib, json, random, socket, subprocess, sys, time, urllib.request
from pathlib import Path

here = Path(__file__).resolve().parent
poolv2 = here.parents[2]
out = Path(sys.argv[1]) if len(sys.argv) > 1 else here / 'fixtures' / 'garnish-differential.txt'
RANDOM = (int(sys.argv[2]), int(sys.argv[3])) if len(sys.argv) > 3 else None
ADDRESS = '0x00000000000000000000000000000000c0dec0de'
P = 52435875175126190479447740508185965837690552500527637822603658699938581184513
JOBS = 3
# Calldata layout (words of 32 bytes), from the header of garnish/garnish.yul.
W_ROOTS, W_OPENINGS, W_FRI_ROOTS, W_TAIL, W_NONCE, W_QUERIES = 8, 11, 47, 50, 83, 84
QUERIES, BLOCK = 32, 48
REGIONS = [('fixed', 0, 19), ('witness', 19, 5), ('permutation', 24, 1), ('quotient', 25, 6), ('fri0', 31, 7), ('fri1', 38, 7), ('fri2', 45, 3)]
SIBLINGS = 32 * (W_QUERIES + QUERIES * BLOCK)  # byte offset of the first Merkle sibling
SIB = 28
FIRST_QUERY_SIBLINGS = 4 * 18 + 15 + 12 + 10  # the first query opens every tree up to its root


def load(job):
    pub = bytes.fromhex((poolv2 / f'test/fixtures/garnish/job-{job}.pub').read_text().strip())
    assert len(pub) == 256
    return pub + (poolv2 / f'test/fixtures/garnish/job-{job}.bin').read_bytes()


VARIANTS = ['bad-tail', 'root-low-byte', 'fri-root-low-byte']
base = [load(j) for j in range(JOBS)]
base += [base[0][:256] + (here / 'fixtures' / f'garnish-job0-{v}.bin').read_bytes() for v in VARIANTS]


def apply(job, edits):
    d = bytearray(base[job])
    for e in edits.split(','):
        op, arg = e[0], e[1:].split(':')
        if op == '-':
            pass
        elif op == 'x':
            at, m = int(arg[0]), bytes.fromhex(arg[1])
            assert at + len(m) <= len(d)
            for i, b in enumerate(m):
                d[at + i] ^= b
        elif op == 's':
            at, m = int(arg[0]), bytes.fromhex(arg[1])
            assert at + len(m) <= len(d)
            d[at:at + len(m)] = m
        elif op == 'z':
            at, n = int(arg[0]), int(arg[1])
            assert at + n <= len(d)
            d[at:at + n] = bytes(n)
        elif op == 'w':
            a, b, n = int(arg[0]), int(arg[1]), int(arg[2])
            assert a + n <= b and b + n <= len(d)
            d[a:a + n], d[b:b + n] = d[b:b + n], d[a:a + n]
        elif op == 't':
            n = int(arg[0])
            assert 256 <= n <= len(d)
            del d[n:]
        elif op == 'a':
            d += bytes.fromhex(arg[0])
        elif op == 'p':
            d[256:] = base[int(arg[0])][256:]
        else:
            raise SystemExit(f'unknown edit {e}')
    return bytes(d)


def word(x):
    return x.to_bytes(32, 'big').hex()


def corpus(job, rng):
    """(edits, label) for one job."""
    d = base[job]
    size = len(d)
    siblings = (size - SIBLINGS) // SIB
    assert (size - SIBLINGS) % SIB == 0 and siblings > FIRST_QUERY_SIBLINGS
    c = [('-', 'the real packet')]
    add = lambda edits, label: c.append((edits, label))
    w = lambda i: 32 * i

    # Public words: low bit, a middle byte, the top bit (makes the word non-canonical).
    for i in range(8):
        add(f'x{w(i) + 31}:01', f'public word {i}, low bit')
        add(f'x{w(i) + rng.randrange(1, 31)}:{1 << rng.randrange(8):02x}', f'public word {i}, one bit')
        add(f'x{w(i)}:80', f'public word {i}, top bit')
    # Every word of the packet head: the three roots, 36 openings, three FRI roots, 33 tail coefficients, the nonce.
    names = {8: 'witness root', 9: 'permutation root', 10: 'quotient root', 47: 'FRI root 0', 48: 'FRI root 1', 49: 'FRI root 2', 83: 'nonce'}
    for i in range(W_ROOTS, W_QUERIES):
        name = names.get(i) or (f'opening {i - W_OPENINGS}' if i < W_FRI_ROOTS else f'tail coefficient {i - W_TAIL}')
        add(f'x{w(i) + 31}:01', f'{name}, low bit')
        if i % 3 == job:
            add(f'x{w(i)}:80', f'{name}, top bit')
        if i % 4 == job:
            add(f'x{w(i) + rng.randrange(4, 28)}:{rng.randrange(1, 256):02x}', f'{name}, one byte')
    # Words at or just around the modulus.
    spots = [(0, 'public word 0'), (3, 'public word 3'), (7, 'public word 7'), (11, 'opening 0'), (35, 'opening 24'), (46, 'opening 35'),
             (50, 'tail coefficient 0'), (82, 'tail coefficient 32'), (8, 'witness root'), (47, 'FRI root 0')]
    for q in (0, 1, 17, 31):
        for name, at, n in REGIONS:
            spots.append((W_QUERIES + BLOCK * q + at + rng.randrange(n), f'query {q} {name} leaf value'))
    for i, name in spots:
        add(f's{w(i)}:{word(P)}', f'{name} = the modulus')
        add(f's{w(i)}:{word(P - 1)}', f'{name} = the modulus minus one')
        if i % 2 == 0:
            add(f's{w(i)}:{word(P + 1)}', f'{name} = the modulus plus one')
            add(f's{w(i)}:{"ff" * 32}', f'{name} = 2^256 - 1')
            add(f's{w(i)}:{word(0)}', f'{name} = 0')
    # The grind nonce.
    nonce = int.from_bytes(d[w(W_NONCE):w(W_NONCE) + 32], 'big')
    assert 1 < nonce < 2 ** 64 - 1
    for value, name in [(nonce + 1, 'plus one'), (nonce - 1, 'minus one'), (0, '= 0'), (1, '= 1'), (2 ** 64 - 1, '= 2^64 - 1'), (2 ** 64, '= 2^64'),
                        (2 ** 64 + nonce, 'plus 2^64'), (2 ** 255 + nonce, 'plus 2^255'), (2 ** 256 - 1, '= 2^256 - 1'), (nonce ^ (1 << 40), 'bit 40')]:
        add(f's{w(W_NONCE)}:{word(value)}', f'nonce {name}')
    for byte in range(32):
        add(f'x{w(W_NONCE) + byte}:{1 << (byte % 8):02x}', f'nonce, byte {byte}')
    # Query blocks: in some queries, each kind of leaf, first and last word.
    for q in (0, 1, 2, 7, 15, 16, 30, 31):
        block = W_QUERIES + BLOCK * q
        for name, at, n in REGIONS:
            add(f'x{w(block + at) + 31}:01', f'query {q} {name} leaf, first word, low bit')
            add(f'x{w(block + at + n - 1) + rng.randrange(1, 32)}:{1 << rng.randrange(8):02x}', f'query {q} {name} leaf, last word, one bit')
            add(f'x{w(block + at + rng.randrange(n))}:80', f'query {q} {name} leaf, a word, top bit')
    for q in rng.sample(range(QUERIES), 6):
        block = W_QUERIES + BLOCK * q
        add(f'z{w(block)}:{w(BLOCK)}', f'query {q} block zeroed')
        name, at, n = REGIONS[rng.randrange(len(REGIONS))]
        add(f'z{w(block + at)}:{w(n)}', f'query {q} {name} leaf zeroed')
        if n > 1:
            add(f'w{w(block + at)}:{w(block + at + 1)}:32', f'query {q} {name} leaf, first two words swapped')
    add(f'w{w(W_QUERIES)}:{w(W_QUERIES + BLOCK)}:{w(BLOCK)}', 'query blocks 0 and 1 swapped')
    add(f'w{w(W_QUERIES + BLOCK * 30)}:{w(W_QUERIES + BLOCK * 31)}:{w(BLOCK)}', 'query blocks 30 and 31 swapped')
    add(f'w{w(W_QUERIES + 31)}:{w(W_QUERIES + 38)}:{w(7)}', 'query 0, FRI leaves 0 and 1 swapped')
    # Siblings. The first query's 109 are those of seven full climbs: 11, 8, 5 or 3 levels near the leaf, then seven through the cache.
    for k in range(FIRST_QUERY_SIBLINGS):
        at = SIBLINGS + SIB * k
        if job == 0 or k % 3 == job:
            add(f'z{at}:{SIB}', f'sibling {k} (first query) zeroed')
        if job == 0 or k % 5 == job:
            add(f'x{at + rng.randrange(SIB)}:{1 << rng.randrange(8):02x}', f'sibling {k} (first query), one bit')
    for k in sorted(rng.sample(range(FIRST_QUERY_SIBLINGS, siblings), 90)):
        at = SIBLINGS + SIB * k
        add(f'x{at + rng.randrange(SIB)}:{1 << rng.randrange(8):02x}', f'sibling {k}, one bit')
        if k % 3 == 0:
            add(f'z{at}:{SIB}', f'sibling {k} zeroed')
    for k in sorted(rng.sample(range(siblings - 1), 40) + [0, 10, 11, 17, 18, siblings - 2]):
        at = SIBLINGS + SIB * k
        add(f'w{at}:{at + SIB}:{SIB}', f'siblings {k} and {k + 1} swapped')
    for _ in range(10):
        a, b = sorted(rng.sample(range(siblings), 2))
        add(f'w{SIBLINGS + SIB * a}:{SIBLINGS + SIB * b}:{SIB}', f'siblings {a} and {b} swapped')
    add(f'x{SIBLINGS}:01', 'first sibling, first byte')
    add(f'x{size - 1}:01', 'last sibling, last byte')
    add(f'x{size - SIB}:80', 'last sibling, first byte')
    # Zeroed regions.
    for at, n, name in [(SIBLINGS, size - SIBLINGS, 'all siblings'), (SIBLINGS, SIB * FIRST_QUERY_SIBLINGS, "the first query's siblings"),
                        (size - SIB * 40, SIB * 40, 'the last 40 siblings'), (w(W_TAIL), w(33), 'the tail'), (w(W_OPENINGS), w(36), 'the openings'),
                        (w(W_ROOTS), w(3), 'the three roots'), (w(W_FRI_ROOTS), w(3), 'the FRI roots'), (w(W_QUERIES), w(QUERIES * BLOCK), 'all query blocks'),
                        (256, size - 256, 'the whole packet'), (0, 256, 'the public words'), (0, size, 'everything'), (w(W_NONCE), 32, 'the nonce'),
                        (w(W_ROOTS), w(W_QUERIES - W_ROOTS), 'the packet head')]:
        add(f'z{at}:{n}', f'{name} zeroed')
    # Truncations and extensions.
    cuts = [256, 257, 288, w(W_OPENINGS), w(W_FRI_ROOTS), w(W_TAIL), w(W_NONCE), w(W_NONCE) + 24, w(W_QUERIES), w(W_QUERIES) + 1, w(W_QUERIES + 19),
            w(W_QUERIES + BLOCK), w(W_QUERIES + BLOCK * 16) + 7, SIBLINGS - 32, SIBLINGS - 1, SIBLINGS, SIBLINGS + 1, SIBLINGS + SIB, SIBLINGS + SIB * 11,
            SIBLINGS + SIB * 18, SIBLINGS + SIB * FIRST_QUERY_SIBLINGS, SIBLINGS + SIB * FIRST_QUERY_SIBLINGS + 5]
    cuts += [size - n for n in (1, 2, 3, 4, 5, 27, 28, 29, 32, 55, 56, 57, 84, 280, 2800)]
    cuts += [rng.randrange(SIBLINGS, size) for _ in range(12)] + [rng.randrange(256, SIBLINGS) for _ in range(6)]
    for n in sorted(set(cuts)):
        add(f't{n}', f'cut to {n} bytes ({size - n} short)')
    for tail, name in [('00', 'a zero byte'), ('01', 'a byte'), ('00' * 4, 'four zero bytes'), ('00' * SIB, 'a zero sibling'), ('00' * 32, 'a zero word'),
                       (rng.randbytes(SIB).hex(), 'a random sibling'), (d[-SIB:].hex(), 'the last sibling again'), (rng.randbytes(1000).hex(), '1000 random bytes')]:
        add(f'a{tail}', f'{name} appended')
    add(f't{size - 1},a{d[-1]:02x}', 'last byte cut and put back')
    add(f't{size - SIB},a{d[-SIB:-1].hex()}{d[-1] ^ 1:02x}', 'last sibling cut and put back with one bit flipped')
    add(f't{size - 1},a{d[-1]:02x}00', 'last byte cut and put back, then a zero byte')
    # Two kinds of damage at once, every pair: which check answers first.
    q0, q5 = W_QUERIES, W_QUERIES + BLOCK * 5
    singles = [
        (f'x{w(1) + 31}:01', 'a public word changed'),
        (f's{w(2)}:{word(P)}', 'a public word = the modulus'),
        (f'x{w(W_OPENINGS + 4) + 31}:01', 'an opening changed'),
        (f's{w(W_OPENINGS + 20)}:{word(P)}', 'an opening = the modulus'),
        (f'x{w(W_FRI_ROOTS + 1) + 9}:04', 'a FRI root changed'),
        (f'x{w(W_TAIL + 7) + 31}:01', 'a tail coefficient changed'),
        (f's{w(W_TAIL + 30)}:{"ff" * 32}', 'a tail coefficient = 2^256 - 1'),
        (f's{w(W_NONCE)}:{word(nonce + 2)}', 'nonce plus two'),
        (f's{w(W_NONCE)}:{word(2 ** 64 + nonce)}', 'nonce plus 2^64'),
        (f'x{w(q0 + 3) + 31}:01', 'query 0 fixed leaf changed'),
        (f's{w(q0 + 20)}:{word(P)}', 'query 0 witness leaf value = the modulus'),
        (f'x{w(q0 + 33) + 31}:01', 'query 0 FRI leaf 0 changed'),
        (f's{w(q0 + 46)}:{word(P + 5)}', 'query 0 FRI leaf 2 value above the modulus'),
        (f'x{w(q5 + 26) + 31}:01', 'query 5 quotient leaf changed'),
        (f's{w(q5 + 40)}:{word(P)}', 'query 5 FRI leaf 1 value = the modulus'),
        (f'x{SIBLINGS + 3}:01', 'sibling 0 changed'),
        (f'z{SIBLINGS + SIB * 12}:{SIB}', 'sibling 12 (a cached level) zeroed'),
        (f'x{SIBLINGS + SIB * (FIRST_QUERY_SIBLINGS + 40) + 3}:01', 'a sibling of a later query changed'),
        (f'x{size - 2}:01', 'the last sibling changed'),
        (f't{size - 1}', 'one byte short'),
        ('a00', 'one byte long'),
    ]
    for i, (a, what_a) in enumerate(singles):
        for b, what_b in singles[i + 1:]:
            add(f'{a},{b}', f'{what_a} and {what_b}')
    # Another job's packet under these public words, and random damage.
    for other in range(JOBS):
        if other != job:
            add(f'p{other}', f"job {other}'s packet")
    for _ in range(24):
        at = rng.randrange(256, size - 32)
        add(f's{at}:{rng.randbytes(32).hex()}', f'32 random bytes at {at}')
    for _ in range(40):
        at = rng.randrange(size)
        add(f'x{at}:{1 << rng.randrange(8):02x}', f'one bit at {at}')
    return c


def variant_corpus(index, name):
    """(edits, label) for one of the prover-made packets: as made, and with damage before and after the place it cheats."""
    d = base[index]
    size = len(d)
    w = lambda i: 32 * i
    nonce = int.from_bytes(d[w(W_NONCE):w(W_NONCE) + 32], 'big')
    q0, q5 = W_QUERIES, W_QUERIES + BLOCK * 5
    c = [('-', f'the {name} packet as made')]
    for edits, what in [
        ('a00', 'one byte long'),
        (f't{size - 1}', 'one byte short'),
        (f'x{w(0) + 31}:01', 'a public word changed'),
        (f's{w(W_OPENINGS + 9)}:{word(P)}', 'an opening = the modulus'),
        (f'x{w(W_ROOTS) + 31}:01', 'witness root, low bit'),
        (f'z{w(W_ROOTS) + 28}:4', "witness root's low four bytes zeroed"),
        (f'z{w(W_FRI_ROOTS + 1) + 28}:4', "second FRI root's low four bytes zeroed"),
        (f's{w(W_TAIL)}:{word((int.from_bytes(d[w(W_TAIL):w(W_TAIL) + 32], "big") - 1) % P)}', 'first tail coefficient lowered by one'),
        (f's{w(W_NONCE)}:{word(nonce + 1)}', 'nonce plus one'),
        (f's{w(W_NONCE)}:{word(2 ** 64)}', 'nonce = 2^64'),
        (f'x{w(q0 + 2) + 31}:01', 'query 0 fixed leaf changed'),
        (f'x{w(q0 + 21) + 31}:01', 'query 0 witness leaf changed'),
        (f'x{w(q0 + 33) + 31}:01', 'query 0 FRI leaf 0 changed'),
        (f'x{w(q0 + 40) + 31}:01', 'query 0 FRI leaf 1 changed'),
        (f'x{w(q0 + 46) + 31}:01', 'query 0 FRI leaf 2 changed'),
        (f's{w(q0 + 47)}:{word(P)}', 'query 0 FRI leaf 2 value = the modulus'),
        (f'x{w(q5 + 26) + 31}:01', 'query 5 quotient leaf changed'),
        (f'x{SIBLINGS + 3}:01', 'sibling 0 changed'),
        (f'z{SIBLINGS + SIB * 12}:{SIB}', 'sibling 12 (a cached level) zeroed'),
        (f'x{SIBLINGS + SIB * (FIRST_QUERY_SIBLINGS - 1) + 3}:01', "the first query's last sibling changed"),
        (f'x{SIBLINGS + SIB * FIRST_QUERY_SIBLINGS + 3}:01', "the second query's first sibling changed"),
        (f'x{size - 2}:01', 'the last sibling changed'),
        (f't{SIBLINGS + SIB * FIRST_QUERY_SIBLINGS}', "cut after the first query's siblings"),
        ('p1', "job 1's packet"),
    ]:
        c.append((edits, f'{name} packet: {what}'))
    return c


def random_corpus(count, rng):
    """(packet, (edits, label)): one to three random edits of a random packet."""
    entries = []
    for _ in range(count):
        job = rng.randrange(len(base))
        size = len(base[job])
        edits = []
        for _ in range(rng.choice([1, 1, 2, 3])):
            kind = rng.choice('xxxsszzwwta')
            # mostly anywhere in the calldata, sometimes in the packet head or in the first query's siblings
            where = rng.choice([(0, size), (0, size), (0, 32 * W_QUERIES), (SIBLINGS, SIBLINGS + SIB * FIRST_QUERY_SIBLINGS)])
            where = (where[0], min(where[1], size)) if where[0] < size else (0, size)
            at = rng.randrange(*where)
            if kind == 'x':
                edits.append(f'x{at}:{rng.choice([1 << rng.randrange(8), rng.randrange(1, 256)]):02x}')
            elif kind == 's' and size >= 32:
                at = min(at - at % 32, size - 32)
                edits.append(f's{at}:{rng.choice([word(0), word(P - 1), word(P), "ff" * 32, rng.randbytes(32).hex()])}')
            elif kind == 'z':
                n = min(rng.choice([1, 4, SIB, 32, 2 * SIB, 320, 2000]), size - at)
                edits.append(f'z{at}:{n}')
            elif kind == 'w' and size > SIBLINGS + 2 * SIB:
                n = rng.choice([SIB, 32])
                a, b = sorted(rng.sample(range((size - SIBLINGS) // SIB), 2)) if n == SIB else sorted(rng.sample(range(size // 32), 2))
                edits.append(f'w{SIBLINGS + SIB * a}:{SIBLINGS + SIB * b}:{SIB}' if n == SIB else f'w{32 * a}:{32 * b}:32')
            elif kind == 't':
                size = rng.choice([rng.randrange(256, size + 1), max(256, size - rng.randrange(1, 60))])
                edits.append(f't{size}')
            elif kind == 'a':
                more = rng.randbytes(rng.choice([1, 1, 4, SIB, 32, 64]))
                size += len(more)
                edits.append(f'a{more.hex()}')
        if edits:
            entries.append((job, (','.join(edits), 'random edits')))
    return entries


def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode(), {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


def ask(url, data):
    """'ok' or the reject code, as the runtime answers this calldata."""
    r = rpc(url, 'eth_call', [{'to': ADDRESS, 'data': '0x' + data.hex()}, 'latest'])
    if 'result' in r:
        assert r['result'] == '0x' + word(1), r['result']
        return 'ok'
    code = r['error'].get('data')
    assert isinstance(code, str) and len(code) == 66, r['error']
    code = int(code, 16)
    assert 1 <= code <= 13, code
    return str(code)


def main():
    runtime = (poolv2 / 'smoke/garnish.bin').read_bytes()
    pinned = json.loads((poolv2 / 'garnish/pins.json').read_text())['runtime_keccak']
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    url = f'http://127.0.0.1:{port}'
    anvil = subprocess.Popen(['anvil', '--port', str(port), '--silent'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                rpc(url, 'eth_chainId', [])
                break
            except OSError:
                time.sleep(0.1)
        subprocess.run(['cast', 'rpc', '--rpc-url', url, 'anvil_setCode', ADDRESS, '0x' + runtime.hex()], check=True, stdout=subprocess.DEVNULL)
        code = subprocess.run(['cast', 'code', '--rpc-url', url, ADDRESS], check=True, capture_output=True, text=True).stdout.strip()
        assert code == '0x' + runtime.hex()
        keccak = subprocess.run(['cast', 'keccak', code], check=True, capture_output=True, text=True).stdout.strip()
        assert keccak == pinned, (keccak, pinned)
        version = subprocess.run(['anvil', '--version'], check=True, capture_output=True, text=True).stdout.split('\n')[0].strip()
        lines, tally, seen = [], {}, set()
        if RANDOM:
            entries = random_corpus(RANDOM[0], random.Random(RANDOM[1]))
        else:
            entries = [(job, e) for job in range(JOBS) for e in corpus(job, random.Random(0x6761726e697368 * 16 + job))]
            entries += [(JOBS + k, e) for k, name in enumerate(VARIANTS) for e in variant_corpus(JOBS + k, name)]
        for job, (edits, label) in entries:
            if (job, edits) in seen:
                continue
            seen.add((job, edits))
            data = apply(job, edits)
            answer = ask(url, data)
            tally[answer] = tally.get(answer, 0) + 1
            lines.append(f'{job} {edits} {hashlib.sha256(data).digest()[:8].hex()} {answer} # {label}')
        order = sorted(tally, key=lambda k: (k != 'ok', int(k) if k != 'ok' else 0))
        head = [
            '# What the garnish v2 runtime answers on inputs made from the real packets: written by tests/garnish_differential.py,',
            '# replayed against the Rust port by tests/garnish_differential.rs. Do not edit: rerun the script.',
            f'# runtime keccak {pinned} (smoke/garnish.bin), run on {version}',
            '# line: <packet> <edits> <first 8 bytes of sha256(calldata)> <ok | reject code> # <what>   (packets and edits: see the script)',
            f'# {len(lines)} entries: ' + ', '.join(f'{k} x {tally[k]}' for k in order),
        ]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text('\n'.join(head + lines) + '\n')
        print(head[-1][2:])
    finally:
        anvil.terminate()
        anvil.wait(timeout=20)


main()
