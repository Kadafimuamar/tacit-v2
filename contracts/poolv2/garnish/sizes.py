"""FRI17-family packet size: exact worst case (the cap DualMode needs) and the encoder's mean over random indices.

Mirrors garnish/opening.mjs encode(): 75 transcript words, then per query 31 opened words + 17 fold-sibling words,
then Merkle siblings of WIDTH bytes, with the top 7 levels (keys < 256) shared per tree.
log2 M = domain bits (18); trees: 4 at depth m, folds at m-3, m-6, m-8.
usage: python3 -I sizes.py '[[q, w, m], ...]'   for FRI32G23: '[[32,28,18]]'. The packet is `worst` plus the 32-byte grind nonce
word: 123,932 + 32 = 123,964 bytes, and DualMode's cap is 512 + that. In the output `worst` is without the nonce word;
`packet`, `mean` and `max_seen` are whole packets, the nonce word included; `cap` is the fast proof (512 + packet).
"""
import random, json, sys
def depths(m): return [m] * 4 + [m - 3, m - 6, m - 8]
def worst(q, w=12, m=18):
    paths = sum((d - 7) * q + sum(min(q, 1 << j) for j in range(7)) for d in depths(m))
    return 32 * (75 + 48 * q) + w * paths
def sample(q, w=12, m=18, rng=random):
    seen = [set() for _ in range(7)]; nodes = 0
    for _ in range(q):
        idx = rng.getrandbits(m)
        for t, d in enumerate(depths(m)):
            key = (1 << d) | (idx & ((1 << d) - 1))
            for _l in range(d):
                if key < 256:
                    if key in seen[t]: break
                    seen[t].add(key); seen[t].add(key ^ 1)
                nodes += 1; key >>= 1
    return 32 * (75 + 48 * q) + w * nodes
NONCE = 32  # the grind nonce word that follows the packet
assert worst(32, 28, 18) == 123932 and 512 + worst(32, 28, 18) + NONCE == 124476   # FRI32G23: DualMode.FAST_MAX_PROOF
if __name__ == '__main__':
    rng = random.Random(1)
    out = []
    for q, w, m in json.loads(sys.argv[1]):
        s = [sample(q, w, m, rng) + NONCE for _ in range(400)]
        out.append(dict(q=q, w=w, m=m, worst=worst(q, w, m), packet=worst(q, w, m) + NONCE, cap=512 + worst(q, w, m) + NONCE, mean=sum(s) / len(s), max_seen=max(s)))
    print(json.dumps(out))
