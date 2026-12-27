"""Standalone FRI17-family forging cost, the way Tacit-FRI17-review's check.py derives it, generalised.

Pr[false trace accepted after B oracle calls] <= B * (a^q * 2^-g + rest) + 128 B^2 / 2^d
  a     agreement threshold just above the Johnson bound sqrt(rate)   (proven regime; review: 0.18 at rate 33/1024)
  rest  non-query round errors (MCA for batch + 3 folds, copy, constraint, evaluation), mod-p point mass 3/2^256
  g     proof-of-work bits ground before the query seed (0 for FRI17, 23 for FRI32G23)
  d     Merkle digest bits (96 for FRI17, 224 for FRI32G23)
'bits' = log2 of the budget B at which the bound reaches 1/2 (the review's 'log2 half threshold').
usage: python3 -I bounds.py '[[M, q, d, g], ...]'   for FRI32G23: '[[262144,32,224,23]]'
The limiting term is whichever of the two B-terms is larger at that B.
Also printed: the one-trial interactive bits and the conjectured capacity-regime query bits (a ~ rate), NOT proven.
"""
from fractions import Fraction as F
from math import ceil, log2, isqrt
import json, sys
P = 52435875175126190479447740508185965837690552500527637822603658699938581184513
N, D = 8192, 8448

def sqrt_bracket(r):
    # rational lo < sqrt(r) < hi with 5 decimal digits, like check.py's 0.17951 / 0.17952
    s = F(isqrt(int(r * 10**10)), 10**5)
    lo, hi = s, s + F(1, 10**5)
    while lo * lo >= r: lo -= F(1, 10**5)
    while hi * hi <= r: hi += F(1, 10**5)
    return lo, hi

def setting(M=262144, q=17, d=96, g=0, A=None):
    rho = F(D, M)
    lo, hi = sqrt_bracket(rho)
    if A is None:  # review's margin: 0.18 vs sqrt 0.179518 (+0.27%); keep it relative, 4 decimals, above hi
        A = F(ceil(float(hi) * 1.0027 * 10**4), 10**4)
        if M == 262144: A = F(18, 100)
    assert lo * lo < rho < hi * hi and hi < A
    c = F(1, 2) + max(3, ceil(hi / (A - hi)))
    mass = F(3, 2**256)
    mca = lambda n, m: (m - 1) * mass * ((2 * c**5 + 3 * c) * n / (3 * rho * lo) + c / lo)
    L = ceil((1 - rho) / (A * A - rho))
    rest = sum(mca(n, m) for n, m in [(M, 67), (M // 8, 8), (M // 64, 8), (M // 256, 4)])
    rest += mass * (L * 4 * N + 6 * L**2 + L**3 * M + M + N + 1)
    err = A**q * F(1, 2**g) + rest
    bound = lambda B: B * err + F(128 * B * B, 2**d)
    lo_b, hi_b = 0, 2**300
    while hi_b - lo_b > 1:
        mid = (lo_b + hi_b) // 2
        if bound(mid) < F(1, 2): lo_b = mid
        else: hi_b = mid
    B = hi_b
    lin, quad = B * err, F(128 * B * B, 2**d)
    limit = 'hash truncation (128 B^2/2^d)' if quad > lin else ('query term a^q' if A**q * F(1, 2**g) > rest else 'non-query rounds')
    return dict(M=M, rate=float(rho), a=float(A), list=L, q=q, d=d, g=g, per_query_bits=-log2(float(A)),
                trial_bits=-log2(float(err)), nonquery_bits=-log2(float(rest)), half_bits=log2(B),
                trunc_ceiling_bits=(d - 8) / 2 - 1, limit=limit,
                capacity_query_bits_conjectured=q * -log2(float(rho)) + g)

if __name__ == '__main__':
    assert abs(setting(q=17)['half_bits'] - 41.033036559071974) < 1e-9  # the review's results.txt value
    assert abs(setting(q=16)['half_bits'] - 38.582109429522106) < 1e-9
    assert abs(setting(q=18)['half_bits'] - 43.0676495617303) < 1e-9
    rows = []
    for M, q, d, g in json.loads(sys.argv[1]) if len(sys.argv) > 1 else []:
        rows.append(setting(M, q, d, g))
    print(json.dumps(rows, indent=1))
