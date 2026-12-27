#!/usr/bin/env python3
"""Builds test/fixtures/real-claim.json: real Bitcoin mainnet data for TaxisRelayRealHeaders.t.sol.

What it collects, all public, from the mempool.space API (every number is checked here before it is written):
  - the header chain: a checkpoint block, the 10 blocks below it (the relay's median-time-past window), the first block
    of the checkpoint's difficulty epoch, and the headers from the checkpoint up to the chain's tip;
  - two payments in the same block, each without witness data, with the merkle path from its txid and the block's
    coinbase (no witness data) with its own path: a taproot payment (the claimant-bound lock test funded on
    Bitcoin, block 981,052) and the first P2WSH payment in that block (an output a taproot lock must not take).

    python3 -I test/runs/gen_real_claim_fixture.py            # writes test/fixtures/real-claim.json

Checks: every header links to the one before and meets its own proof of work; the 10 ancestors link to the checkpoint;
the checkpoint's epoch start is a multiple of 2016; every merkle path climbs to the header's merkle root; every
non-witness serialization hashes to its txid; the outputs paid are the ones the test names.
"""
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.dont_write_bytecode = True

API = 'https://mempool.space/api'
FUNDING_TXID = '6a540eca197dac790b8429453c209a54db8c20b5b4301d34ba447ba8819a913d'
PAYMENT_HEIGHT = 981052
CHECKPOINT_HEIGHT = 981040  # 12 blocks below the payment's block, 1,264 blocks into its epoch
CONFIRMATIONS = 6
LAST_HEIGHT = 981064  # the tip the test relay is advanced to: the payment's block plus 12
MAINNET_MAX_TARGET = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'fixtures', 'real-claim.json')


def get(path, raw=False):
    last = None
    for attempt in range(6):
        try:
            req = urllib.request.Request(API + path, headers={'User-Agent': 'taxis-fixture/1'})
            with urllib.request.urlopen(req, timeout=40) as r:
                data = r.read()
            time.sleep(0.12)
            return data.decode().strip() if raw else json.loads(data)
        except (urllib.error.URLError, TimeoutError) as e:  # 429 and 5xx are URLErrors
            last = e
            time.sleep(1.5 * (attempt + 1))
    raise SystemExit('mempool.space did not answer %s: %s' % (path, last))


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(b, p):
    v = b[p]
    if v < 0xFD:
        return v, p + 1
    if v == 0xFD:
        return int.from_bytes(b[p + 1:p + 3], 'little'), p + 3
    if v == 0xFE:
        return int.from_bytes(b[p + 1:p + 5], 'little'), p + 5
    return int.from_bytes(b[p + 1:p + 9], 'little'), p + 9


def strip_witness(raw):
    """version | inputs | outputs | locktime: a segwit serialization without its marker, flag and witness stacks."""
    if raw[4] != 0 or raw[5] != 1:
        return raw  # no witness data to strip
    p = 6
    n_in, p = varint(raw, p)
    for _ in range(n_in):
        p += 36
        n, p = varint(raw, p)
        p += n + 4
    n_out, p = varint(raw, p)
    for _ in range(n_out):
        p += 8
        n, p = varint(raw, p)
        p += n
    end_outs = p
    for _ in range(n_in):  # the witness stacks, one per input
        items, p = varint(raw, p)
        for _ in range(items):
            n, p = varint(raw, p)
            p += n
    assert len(raw) - p == 4, 'locktime is the last four bytes'
    return raw[:4] + raw[6:end_outs] + raw[-4:]


def merkle_path(txids_internal, index):
    """Siblings from the leaf at `index` up to the root, Bitcoin's way (an odd level repeats its last node)."""
    level = list(txids_internal)
    path = []
    i = index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        path.append(level[i ^ 1])
        level = [dsha(level[k] + level[k + 1]) for k in range(0, len(level), 2)]
        i >>= 1
    return path, level[0]


def climb(node, path, index):
    for sib in path:
        node = dsha(node + sib) if index & 1 == 0 else dsha(sib + node)
        index >>= 1
    return node


def bits_to_target(bits):
    exp, mant = bits >> 24, bits & 0xFFFFFF
    return mant << (8 * (exp - 3)) if exp > 3 else mant >> (8 * (3 - exp))


def target_to_compact(t):
    size = (t.bit_length() + 7) // 8
    c = t >> (8 * (size - 3)) if size > 3 else t << (8 * (3 - size))
    if c & 0x800000:
        c >>= 8
        size += 1
    return c | (size << 24)


def hx(b):
    return '0x' + b.hex()


def header_of(height, cache={}):
    if height not in cache:
        h = get('/block-height/%d' % height, raw=True)
        cache[height] = bytes.fromhex(get('/block/%s/header' % h, raw=True))
        assert len(cache[height]) == 80
    return cache[height]


def parse_header(h):
    return dict(prev=h[4:36], root=h[36:68], ts=int.from_bytes(h[68:72], 'little'), bits=int.from_bytes(h[72:76], 'little'))


def main():
    tip = int(get('/blocks/tip/height', raw=True))
    assert tip >= LAST_HEIGHT, 'the chain has not reached %d' % LAST_HEIGHT

    # --- the header chain
    epoch_start = CHECKPOINT_HEIGHT - CHECKPOINT_HEIGHT % 2016
    assert epoch_start % 2016 == 0 and epoch_start < CHECKPOINT_HEIGHT < epoch_start + 2015
    heights = list(range(CHECKPOINT_HEIGHT - 10, LAST_HEIGHT + 1))
    hdr = {h: header_of(h) for h in heights}
    first_of_epoch = header_of(epoch_start)
    for h in heights[1:]:
        assert parse_header(hdr[h])['prev'] == dsha(hdr[h - 1]), 'header %d does not link' % h
        bits = parse_header(hdr[h])['bits']
        target = bits_to_target(bits)
        assert target_to_compact(target) == bits, 'header %d: nBits is not canonical' % h
        assert int.from_bytes(dsha(hdr[h]), 'little') <= target, 'header %d misses its proof of work' % h
    cp = hdr[CHECKPOINT_HEIGHT]
    cp_bits = parse_header(cp)['bits']
    cp_target = bits_to_target(cp_bits)
    assert cp_target <= MAINNET_MAX_TARGET
    assert all(parse_header(hdr[h])['bits'] == cp_bits for h in heights), 'one difficulty epoch'
    ancestors = [CHECKPOINT_HEIGHT - 1 - k for k in range(10)]

    # --- the block with the payments
    block_hash = get('/block-height/%d' % PAYMENT_HEIGHT, raw=True)
    payment_header = hdr[PAYMENT_HEIGHT]
    root = parse_header(payment_header)['root']
    txids_display = get('/block/%s/txids' % block_hash)
    leaves = [bytes.fromhex(t)[::-1] for t in txids_display]
    depth_root = merkle_path(leaves, 0)[1]
    assert depth_root == root, 'the block\'s txids do not make the header\'s merkle root'

    def payment(txid_display):
        index = txids_display.index(txid_display)
        raw = bytes.fromhex(get('/tx/%s/hex' % txid_display, raw=True))
        plain = strip_witness(raw)
        assert dsha(plain)[::-1].hex() == txid_display, 'the stripped serialization is not the txid\'s transaction'
        path, r = merkle_path(leaves, index)
        assert r == root and climb(dsha(plain), path, index) == root
        return index, plain, path, raw

    # the taproot payment: our own funding transaction
    f_tx = get('/tx/%s' % FUNDING_TXID)
    assert f_tx['status']['block_height'] == PAYMENT_HEIGHT
    f_vout = next(n for n, o in enumerate(f_tx['vout']) if o['scriptpubkey_type'] == 'v1_p2tr')
    f_script = bytes.fromhex(f_tx['vout'][f_vout]['scriptpubkey'])
    assert f_script[:2] == bytes([0x51, 0x20]) and len(f_script) == 34
    f_index, f_plain, f_path, f_raw = payment(FUNDING_TXID)

    # the P2WSH payment: the first transaction of the block with a P2WSH output, taken from the first pages
    w = None
    for start in range(0, 250, 25):
        for t in get('/block/%s/txs/%d' % (block_hash, start)):
            for n, o in enumerate(t['vout']):
                if o['scriptpubkey_type'] == 'v0_p2wsh' and w is None:
                    w = (t['txid'], n, bytes.fromhex(o['scriptpubkey']), o['value'])
        if w:
            break
    assert w, 'no P2WSH payment in the first 250 transactions of the block'
    w_index, w_plain, w_path, _ = payment(w[0])
    assert w[2][:2] == bytes([0x00, 0x20]) and len(w[2]) == 34

    # the block's coinbase, without witness data, and its path
    cb_raw = bytes.fromhex(get('/tx/%s/hex' % txids_display[0], raw=True))
    cb_plain = strip_witness(cb_raw)
    assert dsha(cb_plain)[::-1].hex() == txids_display[0]
    cb_path, cb_root = merkle_path(leaves, 0)
    assert cb_root == root and len(cb_path) == len(f_path) == len(w_path)

    fixture = {
        'about': 'real Bitcoin mainnet data for TaxisRelayRealHeaders.t.sol; made by test/runs/gen_real_claim_fixture.py from the mempool.space API; every value is checked in the script before it is written',
        'confirmations': CONFIRMATIONS,
        'paymentHeight': PAYMENT_HEIGHT,
        'paymentBlockHash': hx(bytes.fromhex(block_hash)[::-1]),
        'coinbase': hx(cb_plain),
        'coinbasePath': [hx(p) for p in cb_path],
        'checkpoint': {
            'epochStart': epoch_start,
            'target': '0x%064x' % cp_target,
            'epochStartTimestamp': parse_header(first_of_epoch)['ts'],
            'hash': hx(dsha(cp)),
            'height': CHECKPOINT_HEIGHT,
            'timestamp': parse_header(cp)['ts'],
        },
        'ancestorHashes': [hx(dsha(hdr[h])) for h in ancestors],
        'ancestorTimestamps': [parse_header(hdr[h])['ts'] for h in ancestors],
        'headers': hx(b''.join(hdr[h] for h in range(CHECKPOINT_HEIGHT + 1, LAST_HEIGHT + 1))),
        'taproot': {
            'txid': FUNDING_TXID,
            'index': f_index,
            'vout': f_vout,
            'sats': f_tx['vout'][f_vout]['value'],
            'outputKey': hx(f_script[2:]),
            'rawTx': hx(f_plain),
            'rawTxWitness': hx(f_raw),
            'path': [hx(p) for p in f_path],
            'otherVout': 1 - f_vout if len(f_tx['vout']) == 2 else 0,
        },
        'p2wsh': {
            'txid': w[0],
            'index': w_index,
            'vout': w[1],
            'sats': w[3],
            'program': hx(w[2][2:]),
            'rawTx': hx(w_plain),
            'path': [hx(p) for p in w_path],
        },
    }
    with open(OUT, 'w') as f:
        json.dump(fixture, f, indent=1, sort_keys=True)
        f.write('\n')
    print('wrote', os.path.normpath(OUT), os.path.getsize(OUT), 'bytes')
    print('headers %d..%d (%d), payment block %d, taproot tx index %d vout %d, p2wsh tx %s index %d vout %d, depth %d' % (
        CHECKPOINT_HEIGHT + 1, LAST_HEIGHT, LAST_HEIGHT - CHECKPOINT_HEIGHT, PAYMENT_HEIGHT, f_index, f_vout, w[0][:12], w_index, w[1], len(f_path)))


if __name__ == '__main__':
    main()
