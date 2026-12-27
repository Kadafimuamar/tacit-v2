// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice The hot loops of S5 (ZkWhirSeg*) in Yul: the same arithmetic as ZkField (`em` is ZkField.emul, `ea` ZkField.eadd; packed
///         extension elements, coefficient i at bits 32i), over memory arrays, without the per-element call and bounds-check cost
///         of the Solidity versions. Each function checks its own index ranges.
library ZkWhirMath {
    error MathRange();

    /// @dev a[from + i] += c·w_i for i < n, w_0 = w, w_{i+1} = w_i·mult (c extension; w, mult base).
    function axpyPow(uint256[] memory a, uint256 from, uint256 n, uint256 c, uint256 w, uint256 mult) internal pure {
        if (from + n > a.length) revert MathRange();
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let c0 := and(c, m)
            let c1 := and(shr(32, c), m)
            let c2 := and(shr(64, c), m)
            let c3 := and(shr(96, c), m)
            let c4 := shr(128, c)
            let ptr := add(add(a, 32), shl(5, from))
            for { let end := add(ptr, shl(5, n)) } lt(ptr, end) { ptr := add(ptr, 32) } {
                let v := mload(ptr)
                v := or(
                    or(addmod(and(v, m), mulmod(c0, w, p), p), shl(32, addmod(and(shr(32, v), m), mulmod(c1, w, p), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, v), m), mulmod(c2, w, p), p)), shl(96, addmod(and(shr(96, v), m), mulmod(c3, w, p), p))),
                        shl(128, addmod(shr(128, v), mulmod(c4, w, p), p))
                    )
                )
                mstore(ptr, v)
                w := mulmod(w, mult, p)
            }
        }
    }

    /// @dev a[i] += c·e[i] for i < n.
    function axpy(uint256[] memory a, uint256[] memory e, uint256 n, uint256 c) internal pure {
        if (n > a.length || n > e.length) revert MathRange();
        assembly ("memory-safe") {
            function em(a_, b) -> r {
                let a0 := and(a_, 0xffffffff)
                let a1 := and(shr(32, a_), 0xffffffff)
                let a2 := and(shr(64, a_), 0xffffffff)
                let a3 := and(shr(96, a_), 0xffffffff)
                a_ := shr(128, a_)
                let b4 := shr(128, b)
                let b3 := and(shr(96, b), 0xffffffff)
                let c8 := mul(a_, b4)
                let c7 := add(mul(a3, b4), mul(a_, b3))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a_, and(shr(64, b), 0xffffffff)))
                let c5 := sub(add(add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, and(shr(64, b), 0xffffffff)), mul(a_, and(shr(32, b), 0xffffffff)))), 0x1f8080007f0000008), c8)
                r := shl(128, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, and(shr(64, b), 0xffffffff)), mul(a3, and(shr(32, b), 0xffffffff)))), add(mul(a_, and(b, 0xffffffff)), 0x1f8080007f0000008)), c7), 0x7f000001))
                r := or(r, shl(96, mod(sub(add(add(add(mul(a0, b3), mul(a1, and(shr(64, b), 0xffffffff))), add(mul(a2, and(shr(32, b), 0xffffffff)), mul(a3, and(b, 0xffffffff)))), add(c8, 0x1f8080007f0000008)), c6), 0x7f000001)))
                b4 := and(shr(64, b), 0xffffffff)
                b3 := and(shr(32, b), 0xffffffff)
                b := and(b, 0xffffffff)
                r := or(r, shl(64, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b)), add(c7, 0x3f010000fe0000010)), c5), 0x7f000001)))
                r := or(r, or(mod(add(mul(a0, b), c5), 0x7f000001), shl(32, mod(add(add(mul(a0, b3), mul(a1, b)), c6), 0x7f000001))))
            }
            function ea(x, y) -> r {
                let p := 0x7f000001
                let m := 0xffffffff
                r := or(
                    or(addmod(and(x, m), and(y, m), p), shl(32, addmod(and(shr(32, x), m), and(shr(32, y), m), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, x), m), and(shr(64, y), m), p)), shl(96, addmod(and(shr(96, x), m), and(shr(96, y), m), p))),
                        shl(128, addmod(shr(128, x), shr(128, y), p))
                    )
                )
            }
            let pa := add(a, 32)
            let pe := add(e, 32)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let o := shl(5, i)
                mstore(add(pa, o), ea(mload(add(pa, o)), em(c, mload(add(pe, o)))))
            }
        }
    }

    /// @dev Σ_{i<n} e[i]·a[at + i].
    function dot(uint256[] memory e, uint256[] memory a, uint256 at, uint256 n) internal pure returns (uint256 s) {
        if (n > e.length || at + n > a.length) revert MathRange();
        assembly ("memory-safe") {
            function em(a_, b) -> r {
                let a0 := and(a_, 0xffffffff)
                let a1 := and(shr(32, a_), 0xffffffff)
                let a2 := and(shr(64, a_), 0xffffffff)
                let a3 := and(shr(96, a_), 0xffffffff)
                a_ := shr(128, a_)
                let b4 := shr(128, b)
                let b3 := and(shr(96, b), 0xffffffff)
                let c8 := mul(a_, b4)
                let c7 := add(mul(a3, b4), mul(a_, b3))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a_, and(shr(64, b), 0xffffffff)))
                let c5 := sub(add(add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, and(shr(64, b), 0xffffffff)), mul(a_, and(shr(32, b), 0xffffffff)))), 0x1f8080007f0000008), c8)
                r := shl(128, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, and(shr(64, b), 0xffffffff)), mul(a3, and(shr(32, b), 0xffffffff)))), add(mul(a_, and(b, 0xffffffff)), 0x1f8080007f0000008)), c7), 0x7f000001))
                r := or(r, shl(96, mod(sub(add(add(add(mul(a0, b3), mul(a1, and(shr(64, b), 0xffffffff))), add(mul(a2, and(shr(32, b), 0xffffffff)), mul(a3, and(b, 0xffffffff)))), add(c8, 0x1f8080007f0000008)), c6), 0x7f000001)))
                b4 := and(shr(64, b), 0xffffffff)
                b3 := and(shr(32, b), 0xffffffff)
                b := and(b, 0xffffffff)
                r := or(r, shl(64, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b)), add(c7, 0x3f010000fe0000010)), c5), 0x7f000001)))
                r := or(r, or(mod(add(mul(a0, b), c5), 0x7f000001), shl(32, mod(add(add(mul(a0, b3), mul(a1, b)), c6), 0x7f000001))))
            }
            function ea(x, y) -> r {
                let p := 0x7f000001
                let m := 0xffffffff
                r := or(
                    or(addmod(and(x, m), and(y, m), p), shl(32, addmod(and(shr(32, x), m), and(shr(32, y), m), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, x), m), and(shr(64, y), m), p)), shl(96, addmod(and(shr(96, x), m), and(shr(96, y), m), p))),
                        shl(128, addmod(shr(128, x), shr(128, y), p))
                    )
                )
            }
            let pe := add(e, 32)
            let pa := add(add(a, 32), shl(5, at))
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                s := ea(s, em(mload(add(pe, shl(5, i))), mload(add(pa, shl(5, i)))))
            }
        }
    }

    /// @dev Σ_{b<n} e[b]·E_b, E_b the packet-form extension element at d[at + 20 b:] (5 big-endian felts, the coefficient of 1
    ///      first).
    function dotCalldata(uint256[] memory e, bytes calldata d, uint256 at, uint256 n) internal pure returns (uint256 s) {
        if (n > e.length || at + 20 * n > d.length) revert MathRange();
        assembly ("memory-safe") {
            function em(a_, b) -> r {
                let a0 := and(a_, 0xffffffff)
                let a1 := and(shr(32, a_), 0xffffffff)
                let a2 := and(shr(64, a_), 0xffffffff)
                let a3 := and(shr(96, a_), 0xffffffff)
                a_ := shr(128, a_)
                let b4 := shr(128, b)
                let b3 := and(shr(96, b), 0xffffffff)
                let c8 := mul(a_, b4)
                let c7 := add(mul(a3, b4), mul(a_, b3))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a_, and(shr(64, b), 0xffffffff)))
                let c5 := sub(add(add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, and(shr(64, b), 0xffffffff)), mul(a_, and(shr(32, b), 0xffffffff)))), 0x1f8080007f0000008), c8)
                r := shl(128, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, and(shr(64, b), 0xffffffff)), mul(a3, and(shr(32, b), 0xffffffff)))), add(mul(a_, and(b, 0xffffffff)), 0x1f8080007f0000008)), c7), 0x7f000001))
                r := or(r, shl(96, mod(sub(add(add(add(mul(a0, b3), mul(a1, and(shr(64, b), 0xffffffff))), add(mul(a2, and(shr(32, b), 0xffffffff)), mul(a3, and(b, 0xffffffff)))), add(c8, 0x1f8080007f0000008)), c6), 0x7f000001)))
                b4 := and(shr(64, b), 0xffffffff)
                b3 := and(shr(32, b), 0xffffffff)
                b := and(b, 0xffffffff)
                r := or(r, shl(64, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b)), add(c7, 0x3f010000fe0000010)), c5), 0x7f000001)))
                r := or(r, or(mod(add(mul(a0, b), c5), 0x7f000001), shl(32, mod(add(add(mul(a0, b3), mul(a1, b)), c6), 0x7f000001))))
            }
            function ea(x, y) -> r {
                let p := 0x7f000001
                let m := 0xffffffff
                r := or(
                    or(addmod(and(x, m), and(y, m), p), shl(32, addmod(and(shr(32, x), m), and(shr(32, y), m), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, x), m), and(shr(64, y), m), p)), shl(96, addmod(and(shr(96, x), m), and(shr(96, y), m), p))),
                        shl(128, addmod(shr(128, x), shr(128, y), p))
                    )
                )
            }
            let pe := add(e, 32)
            let src := add(d.offset, at)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let w := calldataload(add(src, mul(20, i)))
                let v := or(
                    or(shr(224, w), shl(32, and(shr(192, w), 0xffffffff))),
                    or(or(shl(64, and(shr(160, w), 0xffffffff)), shl(96, and(shr(128, w), 0xffffffff))), shl(128, and(shr(96, w), 0xffffffff)))
                )
                s := ea(s, em(mload(add(pe, shl(5, i))), v))
            }
        }
    }

    /// @dev eq_lsb(r) (entry i = Π_k (bit k of i ? r_k : 1 - r_k)), the first n entries.
    function eqTable(uint256[] memory r, uint256 n) internal pure returns (uint256[] memory t) {
        return eqTableFrom(r, n, 1);
    }

    /// @dev c·eq_lsb(r), the first n entries: the doubling of `eqTable` started from c instead of 1 (each entry is c times the
    ///      product of its factors, the products taken in the same order), so a scaled table costs no product per entry.
    function eqTableFrom(uint256[] memory r, uint256 n, uint256 c) internal pure returns (uint256[] memory t) {
        uint256 full = 1 << r.length;
        if (n > full) revert MathRange();
        t = new uint256[](full);
        assembly ("memory-safe") {
            function em(a_, b) -> rr {
                let a0 := and(a_, 0xffffffff)
                let a1 := and(shr(32, a_), 0xffffffff)
                let a2 := and(shr(64, a_), 0xffffffff)
                let a3 := and(shr(96, a_), 0xffffffff)
                a_ := shr(128, a_)
                let b4 := shr(128, b)
                let b3 := and(shr(96, b), 0xffffffff)
                let c8 := mul(a_, b4)
                let c7 := add(mul(a3, b4), mul(a_, b3))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a_, and(shr(64, b), 0xffffffff)))
                let c5 := sub(add(add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, and(shr(64, b), 0xffffffff)), mul(a_, and(shr(32, b), 0xffffffff)))), 0x1f8080007f0000008), c8)
                rr := shl(128, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, and(shr(64, b), 0xffffffff)), mul(a3, and(shr(32, b), 0xffffffff)))), add(mul(a_, and(b, 0xffffffff)), 0x1f8080007f0000008)), c7), 0x7f000001))
                rr := or(rr, shl(96, mod(sub(add(add(add(mul(a0, b3), mul(a1, and(shr(64, b), 0xffffffff))), add(mul(a2, and(shr(32, b), 0xffffffff)), mul(a3, and(b, 0xffffffff)))), add(c8, 0x1f8080007f0000008)), c6), 0x7f000001)))
                b4 := and(shr(64, b), 0xffffffff)
                b3 := and(shr(32, b), 0xffffffff)
                b := and(b, 0xffffffff)
                rr := or(rr, shl(64, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b)), add(c7, 0x3f010000fe0000010)), c5), 0x7f000001)))
                rr := or(rr, or(mod(add(mul(a0, b), c5), 0x7f000001), shl(32, mod(add(add(mul(a0, b3), mul(a1, b)), c6), 0x7f000001))))
            }
            function es(x, y) -> rr {
                let p := 0x7f000001
                let m := 0xffffffff
                rr := or(
                    or(addmod(and(x, m), sub(p, and(y, m)), p), shl(32, addmod(and(shr(32, x), m), sub(p, and(shr(32, y), m)), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, x), m), sub(p, and(shr(64, y), m)), p)), shl(96, addmod(and(shr(96, x), m), sub(p, and(shr(96, y), m)), p))),
                        shl(128, addmod(shr(128, x), sub(p, shr(128, y)), p))
                    )
                )
            }
            let pt := add(t, 32)
            mstore(pt, c)
            let nr := mload(r)
            for { let i := 0 } lt(i, nr) { i := add(i, 1) } {
                let h := shl(i, 1)
                let ri := mload(add(add(r, 32), shl(5, i)))
                for { let x := 0 } lt(x, h) { x := add(x, 1) } {
                    let at := add(pt, shl(5, x))
                    let v := mload(at)
                    let hi := em(v, ri)
                    mstore(add(at, shl(5, h)), hi)
                    mstore(at, es(v, hi))
                }
            }
            mstore(t, n)
        }
    }

    /// @dev Σ_{j=1..d} x^j·q[t0 + 5(j - 1)] - 1/2·Σ_j q[t0 + 5(j - 1)] (Horner in x).
    function maskHorner(uint256[] memory q, uint256 t0, uint256 d, uint256 x) internal pure returns (uint256 r) {
        if (d == 0 || t0 + 5 * (d - 1) >= q.length) revert MathRange();
        assembly ("memory-safe") {
            function em(a_, b) -> rr {
                let a0 := and(a_, 0xffffffff)
                let a1 := and(shr(32, a_), 0xffffffff)
                let a2 := and(shr(64, a_), 0xffffffff)
                let a3 := and(shr(96, a_), 0xffffffff)
                a_ := shr(128, a_)
                let b4 := shr(128, b)
                let b3 := and(shr(96, b), 0xffffffff)
                let c8 := mul(a_, b4)
                let c7 := add(mul(a3, b4), mul(a_, b3))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a_, and(shr(64, b), 0xffffffff)))
                let c5 := sub(add(add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, and(shr(64, b), 0xffffffff)), mul(a_, and(shr(32, b), 0xffffffff)))), 0x1f8080007f0000008), c8)
                rr := shl(128, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, and(shr(64, b), 0xffffffff)), mul(a3, and(shr(32, b), 0xffffffff)))), add(mul(a_, and(b, 0xffffffff)), 0x1f8080007f0000008)), c7), 0x7f000001))
                rr := or(rr, shl(96, mod(sub(add(add(add(mul(a0, b3), mul(a1, and(shr(64, b), 0xffffffff))), add(mul(a2, and(shr(32, b), 0xffffffff)), mul(a3, and(b, 0xffffffff)))), add(c8, 0x1f8080007f0000008)), c6), 0x7f000001)))
                b4 := and(shr(64, b), 0xffffffff)
                b3 := and(shr(32, b), 0xffffffff)
                b := and(b, 0xffffffff)
                rr := or(rr, shl(64, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b)), add(c7, 0x3f010000fe0000010)), c5), 0x7f000001)))
                rr := or(rr, or(mod(add(mul(a0, b), c5), 0x7f000001), shl(32, mod(add(add(mul(a0, b3), mul(a1, b)), c6), 0x7f000001))))
            }
            let p := 0x7f000001
            let m := 0xffffffff
            let pq := add(add(q, 32), shl(5, t0))
            let hx := 0
            // the plain coefficient sums of the q's (at most 5 · 2^31 each, reduced once)
            let s0 := 0
            let s1 := 0
            let s2 := 0
            let s3 := 0
            let s4 := 0
            for { let j := d } gt(j, 0) { j := sub(j, 1) } {
                let v := mload(add(pq, mul(160, sub(j, 1))))
                s0 := add(s0, and(v, m))
                s1 := add(s1, and(shr(32, v), m))
                s2 := add(s2, and(shr(64, v), m))
                s3 := add(s3, and(shr(96, v), m))
                s4 := add(s4, shr(128, v))
                // hx = (hx + v)·x
                let w := or(
                    or(addmod(and(hx, m), and(v, m), p), shl(32, addmod(and(shr(32, hx), m), and(shr(32, v), m), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, hx), m), and(shr(64, v), m), p)), shl(96, addmod(and(shr(96, hx), m), and(shr(96, v), m), p))),
                        shl(128, addmod(shr(128, hx), shr(128, v), p))
                    )
                )
                hx := em(w, x)
            }
            // r = hx - s/2, coefficient by coefficient
            let h := 0x3f800001
            r := or(
                or(addmod(and(hx, m), sub(p, mulmod(s0, h, p)), p), shl(32, addmod(and(shr(32, hx), m), sub(p, mulmod(s1, h, p)), p))),
                or(
                    or(shl(64, addmod(and(shr(64, hx), m), sub(p, mulmod(s2, h, p)), p)), shl(96, addmod(and(shr(96, hx), m), sub(p, mulmod(s3, h, p)), p))),
                    shl(128, addmod(shr(128, hx), sub(p, mulmod(s4, h, p)), p))
                )
            )
        }
    }

    /// @dev Σ_{i<n} Σ_{j=1..d} (x_i^j - 1/2)·q[t0 + 5(d·i + j - 1)], x_i the 20-byte packed element in slot xslot + i of xs (as
    ///      ZkGkrClaims.at reads it): n `maskHorner`s in one pass. Per variable Horner in x_i, where (hx + v) goes into the product
    ///      without its reduction: both are reduced (lanes < p), so each lane of the sum is < 2p < 2^32 and stays in its 32 bits, and
    ///      the product (em) takes a first factor with lanes < 2p: its partial sums stay below the multiples of p^2 it adds before
    ///      each subtraction (c8 < 2p^2, c7 < 4p^2, c6 < 6p^2 under 8p^2; c5' = c5 + 8p^2 - c8 < 16p^2), and it reduces every lane
    ///      at the end, so the result equals the reduced product (docs/zk-stages-spec.md, "Segment 1 gas", (I6)). The 1/2 part is
    ///      1/2·Σ_u q[t0 + 5u], u < n·d (the cells are t0 + 5u in order), summed lane by lane once.
    function maskRun(uint256[] memory q, uint256 t0, uint256 n, uint256 d, bytes memory xs, uint256 xslot)
        internal
        pure
        returns (uint256 r)
    {
        if (n == 0 || d == 0 || t0 + 5 * (n * d - 1) >= q.length || 20 * (xslot + n) > xs.length) revert MathRange();
        assembly ("memory-safe") {
            function em(a_, b) -> rr {
                let a0 := and(a_, 0xffffffff)
                let a1 := and(shr(32, a_), 0xffffffff)
                let a2 := and(shr(64, a_), 0xffffffff)
                let a3 := and(shr(96, a_), 0xffffffff)
                a_ := shr(128, a_)
                let b4 := shr(128, b)
                let b3 := and(shr(96, b), 0xffffffff)
                let c8 := mul(a_, b4)
                let c7 := add(mul(a3, b4), mul(a_, b3))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a_, and(shr(64, b), 0xffffffff)))
                let c5 := sub(add(add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, and(shr(64, b), 0xffffffff)), mul(a_, and(shr(32, b), 0xffffffff)))), 0x1f8080007f0000008), c8)
                rr := shl(128, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, and(shr(64, b), 0xffffffff)), mul(a3, and(shr(32, b), 0xffffffff)))), add(mul(a_, and(b, 0xffffffff)), 0x1f8080007f0000008)), c7), 0x7f000001))
                rr := or(rr, shl(96, mod(sub(add(add(add(mul(a0, b3), mul(a1, and(shr(64, b), 0xffffffff))), add(mul(a2, and(shr(32, b), 0xffffffff)), mul(a3, and(b, 0xffffffff)))), add(c8, 0x1f8080007f0000008)), c6), 0x7f000001)))
                b4 := and(shr(64, b), 0xffffffff)
                b3 := and(shr(32, b), 0xffffffff)
                b := and(b, 0xffffffff)
                rr := or(rr, shl(64, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b)), add(c7, 0x3f010000fe0000010)), c5), 0x7f000001)))
                rr := or(rr, or(mod(add(mul(a0, b), c5), 0x7f000001), shl(32, mod(add(add(mul(a0, b3), mul(a1, b)), c6), 0x7f000001))))
            }
            let p := 0x7f000001
            let m := 0xffffffff
            let pq := add(add(q, 32), shl(5, t0))
            // the plain lane sums of the n·d cells (each lane below n·d·2^31)
            let s0 := 0
            let s1 := 0
            let s2 := 0
            let s3 := 0
            let s4 := 0
            for { let u := 0 } lt(u, mul(n, d)) { u := add(u, 1) } {
                let v := mload(add(pq, mul(160, u)))
                s0 := add(s0, and(v, m))
                s1 := add(s1, and(shr(32, v), m))
                s2 := add(s2, and(shr(64, v), m))
                s3 := add(s3, and(shr(96, v), m))
                s4 := add(s4, shr(128, v))
            }
            let h := 0x3f800001
            r := or(
                or(sub(p, mulmod(s0, h, p)), shl(32, sub(p, mulmod(s1, h, p)))),
                or(or(shl(64, sub(p, mulmod(s2, h, p))), shl(96, sub(p, mulmod(s3, h, p)))), shl(128, sub(p, mulmod(s4, h, p))))
            )
            // r lanes in [1, p]: the first ea below reduces them (p + x < 2p)
            let px := add(add(xs, 32), mul(20, xslot))
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let x := shr(96, mload(add(px, mul(20, i))))
                let pv := add(pq, mul(mul(160, d), i))
                let hx := 0
                for { let j := d } gt(j, 0) { j := sub(j, 1) } {
                    hx := em(add(hx, mload(add(pv, mul(160, sub(j, 1))))), x)
                }
                r := or(
                    or(addmod(and(r, m), and(hx, m), p), shl(32, addmod(and(shr(32, r), m), and(shr(32, hx), m), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, r), m), and(shr(64, hx), m), p)), shl(96, addmod(and(shr(96, r), m), and(shr(96, hx), m), p))),
                        shl(128, addmod(shr(128, r), shr(128, hx), p))
                    )
                )
            }
        }
    }
}
