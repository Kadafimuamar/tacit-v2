// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkField as K} from "./ZkField.sol";

/// @notice The jagged opening's arithmetic of the c7e7058 fork, for S3 (`ZkReductionStage`) and S4 (`ZkJaggedEvalStage`):
///         the partial Lagrange table (crates/pcs/src/jagged_branching_program.rs:346-360), the skip domain's Lagrange weights
///         (shard_level/univariate_skip.rs:66-80), the jagged branching program's evaluation at a field point (`BranchingProgram::eval`,
///         jagged_branching_program.rs:183-268) and eq of an integer's big-endian bits with a point (`bits_big_endian` :365-367, the
///         product in jagged_eval_sumcheck.rs:928-936). Spec: docs/zk-stages-spec/opening.md 4.3, 4.4.
library ZkJagged {
    uint256 internal constant SKIP_BITS = 4;
    /// @dev TWO_ADIC_GENERATORS[4] of KoalaBear (Plonky3 koala-bear/src/koala_bear.rs:73-74), as ZkZerocheckStage.OMEGA
    uint256 internal constant OMEGA = 0x08dbd69c;

    error SkipPointInDomain();

    /// @dev partial_lagrange(point): entry i = Π_j (bit j of i ? point[j] : 1 - point[j]), the first `n` entries.
    function eqTable(uint256[] memory r, uint256 n) internal pure returns (uint256[] memory t) {
        uint256 full = 1 << r.length;
        t = new uint256[](full);
        t[0] = 1;
        for (uint256 i; i < r.length; ++i) {
            uint256 half = 1 << i;
            uint256 ri = r[i];
            for (uint256 x; x < half; ++x) {
                uint256 v = t[x];
                uint256 hi = K.emul(v, ri);
                t[x + half] = hi;
                t[x] = K.esub(v, hi);
            }
        }
        if (n < full) {
            assembly ("memory-safe") {
                mstore(t, n)
            }
        }
    }

    /// @dev L_b(z) = w^b (z^16 - 1) / (16 (z - w^b)), the 16 inverses batched. The one-hot case (z^16 = 1) never reaches here:
    ///      S2 refuses a skip point in the domain (ZkZerocheckStage `_weights`), so this reverts on it.
    function lagrange16(uint256 z) internal pure returns (uint256[] memory lag) {
        uint256 z16 = z;
        for (uint256 i; i < SKIP_BITS; ++i) {
            z16 = K.emul(z16, z16);
        }
        if (z16 == 1) revert SkipPointInDomain();
        uint256 vanish = K.esub(z16, 1);
        uint256[] memory diff = new uint256[](16);
        uint256[] memory pre = new uint256[](16);
        uint256[] memory wp = new uint256[](16);
        uint256 wb = 1;
        uint256 acc = 1;
        for (uint256 b; b < 16; ++b) {
            wp[b] = wb;
            diff[b] = K.esub(z, wb);
            pre[b] = acc;
            acc = K.emul(acc, diff[b]);
            wb = K.mul(wb, OMEGA);
        }
        uint256 inv = K.einv(acc);
        uint256 inv16 = K.inv(16);
        lag = new uint256[](16);
        for (uint256 b = 16; b != 0; --b) {
            uint256 i = b - 1;
            uint256 di = K.emul(inv, pre[i]);
            inv = K.emul(inv, diff[i]);
            lag[i] = K.emul(K.emulBase(vanish, K.mul(wp[i], inv16)), di);
        }
    }

    /// @dev get_ith_lsb_ef (jagged_branching_program.rs:190-197): point[len - 1 - i], or 0 past the point.
    function lsb(uint256[] memory point, uint256 i) internal pure returns (uint256) {
        return i < point.length ? point[point.length - 1 - i] : 0;
    }

    /// @dev partial_lagrange_4 of (row, index, curr, next) (:98-114): entry i = e(i & 1, row)·e(i >> 1 & 1, index)·e(i >> 2 & 1,
    ///      curr)·e(i >> 3 & 1, next), as the product of the (row, index) and (curr, next) tables (the same field values).
    function eq4(uint256 a, uint256 b, uint256 c, uint256 d) internal pure returns (uint256[16] memory o) {
        uint256[4] memory x = _eq2(a, b);
        uint256[4] memory y = _eq2(c, d);
        for (uint256 i; i < 16; ++i) {
            o[i] = K.emul(x[i & 3], y[i >> 2]);
        }
    }

    /// @dev [(1-a)(1-b), a(1-b), (1-a)b, ab]
    function _eq2(uint256 a, uint256 b) private pure returns (uint256[4] memory o) {
        uint256 ab = a == 0 || b == 0 ? 0 : (a == 1 ? b : (b == 1 ? a : K.emul(a, b)));
        o[3] = ab;
        o[1] = K.esub(a, ab);
        o[2] = K.esub(b, ab);
        o[0] = K.eadd(K.esub(K.esub(1, a), b), ab);
    }

    /// @dev layer_step (:199-221) with the eq table e: new[s] = Σ_i e[i] · R[δ(bits(i), s)], failing transitions (:120-137)
    ///      dropped. A memory state is carry | comparison << 1; bits(i) = (row = i & 1, index = i >> 1 & 1, curr = i >> 2 & 1,
    ///      next = i >> 3 & 1).
    function stepWith(uint256[16] memory e, uint256[4] memory r) internal pure returns (uint256[4] memory out) {
        for (uint256 s; s < 4; ++s) {
            uint256 carry = s & 1;
            uint256 cmp = s >> 1;
            uint256[4] memory acc;
            for (uint256 i; i < 16; ++i) {
                uint256 sum = (i & 1) + carry + ((i >> 2) & 1);
                uint256 idx = (i >> 1) & 1;
                if (sum & 1 != idx) continue;
                uint256 nxt = (i >> 3) & 1;
                uint256 o = (sum >> 1) | ((idx == nxt ? cmp : nxt) << 1);
                acc[o] = K.eadd(acc[o], e[i]);
            }
            uint256 v;
            for (uint256 o; o < 4; ++o) {
                if (acc[o] != 0 && r[o] != 0) v = K.eadd(v, K.emul(acc[o], r[o]));
            }
            out[s] = v;
        }
    }

    function layerStep(uint256[4] memory r, uint256 a, uint256 b, uint256 c, uint256 d)
        internal
        pure
        returns (uint256[4] memory)
    {
        return stepWith(eq4(a, b, c, d), r);
    }

    /// @dev BranchingProgram::new(z_row, z_index).eval(prefix, next) (:183-188, :232-268): layers num_vars .. 4 on the row point,
    ///      then the low 4 layers branching on the row bit (0 first), weighed by L_a(r0), r0 = z_row[last], at the initial state.
    ///      A low layer's two eq tables (row 0, row 1) are the same for every branch.
    function bpEval(uint256[] memory zRow, uint256[] memory zIndex, uint256[] memory prefix, uint256[] memory next)
        internal
        pure
        returns (uint256 acc)
    {
        require(zRow.length > SKIP_BITS);
        uint256 nv = zRow.length > zIndex.length ? zRow.length : zIndex.length;
        uint256[4] memory r;
        r[2] = 1; // MemoryState::success (carry 0, comparison 1)
        for (uint256 layer = nv + 1; layer != SKIP_BITS; --layer) {
            uint256 l = layer - 1;
            r = layerStep(r, lsb(zRow, l), lsb(zIndex, l), lsb(prefix, l), lsb(next, l));
        }
        uint256[4][] memory br = new uint256[4][](1);
        br[0] = r;
        for (uint256 layer = SKIP_BITS; layer != 0; --layer) {
            uint256 l = layer - 1;
            uint256[16] memory e0 = eq4(0, lsb(zIndex, l), lsb(prefix, l), lsb(next, l));
            uint256[16] memory e1 = eq4(1, lsb(zIndex, l), lsb(prefix, l), lsb(next, l));
            uint256[4][] memory grown = new uint256[4][](2 * br.length);
            for (uint256 k; k < br.length; ++k) {
                grown[2 * k] = stepWith(e0, br[k]);
                grown[2 * k + 1] = stepWith(e1, br[k]);
            }
            br = grown;
        }
        uint256[] memory lag = lagrange16(zRow[zRow.length - 1]);
        for (uint256 a; a < 16; ++a) {
            acc = K.eadd(acc, K.emul(lag[a], br[a][0])); // MemoryState::initial
        }
    }

    /// @dev Σ_{k<C} eq(z_col, k) · Π_{i<half} e(bitBE_i(offsets[k]), lo[i]) · Π_{i<half} e(bitBE_i(offsets[k+1]), hi[i])
    ///      (jagged_eval_sumcheck.rs:924-936), bitBE_i(v) = bit half-1-i of v, the offsets the prefix sums of the column groups
    ///      (`groups[g]` = row count << 32 | column count). Every offset is below 2^bits (bits <= half): the bits at or above
    ///      `bits` are 0 and give the constant Π (1 - q); the others are looked up in 6-bit chunk tables (entry x of chunk c: the
    ///      product over the chunk's bits b of e(bit b of x, q[half-1-(6c+b)])). eq(z_col, k) = eqLow[k mod 32]·eqHigh[k >> 5].
    function offsetEqSum(uint256[] memory zCol, uint256[] memory lo, uint256[] memory hi, uint256 bits, uint256[] memory groups)
        internal
        pure
        returns (uint256 sum)
    {
        uint256 nch = (bits + 5) / 6;
        uint256[] memory tl = _chunkTables(lo, bits, nch);
        uint256[] memory th = _chunkTables(hi, bits, nch);
        uint256 nL = zCol.length < 5 ? zCol.length : 5;
        uint256[] memory zl = new uint256[](nL);
        uint256[] memory zh = new uint256[](zCol.length - nL);
        for (uint256 i; i < zCol.length; ++i) {
            if (i < nL) zl[i] = zCol[i];
            else zh[i - nL] = zCol[i];
        }
        uint256[] memory eqL = eqTable(zl, 1 << nL);
        uint256[] memory eqH = eqTable(zh, 1 << zh.length);
        uint256[] memory part = new uint256[](eqH.length);
        assembly ("memory-safe") {
            // ZkField.emul
            function em(a, b) -> r {
                    let a0 := and(a, 0xffffffff)
                    let a1 := and(shr(32, a), 0xffffffff)
                    let a2 := and(shr(64, a), 0xffffffff)
                    let a3 := and(shr(96, a), 0xffffffff)
                    a := shr(128, a)
                    let b4 := shr(128, b)
                    let b3 := and(shr(96, b), 0xffffffff)
                    // a now holds a4; c8, c7, c6 and c5' = c5 + q - c8 (q = 8 p^2 > 5 p^2, a multiple of p)
                    let c8 := mul(a, b4)
                    let c7 := add(mul(a3, b4), mul(a, b3))
                    let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a, and(shr(64, b), 0xffffffff)))
                    let c5 := sub(add(add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, and(shr(64, b), 0xffffffff)), mul(a, and(shr(32, b), 0xffffffff)))), 0x1f8080007f0000008), c8)
                    // r4 = c4 - c7
                    r := shl(128, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, and(shr(64, b), 0xffffffff)), mul(a3, and(shr(32, b), 0xffffffff)))), add(mul(a, and(b, 0xffffffff)), 0x1f8080007f0000008)), c7), 0x7f000001))
                    // r3 = c3 + c8 - c6
                    r := or(r, shl(96, mod(sub(add(add(add(mul(a0, b3), mul(a1, and(shr(64, b), 0xffffffff))), add(mul(a2, and(shr(32, b), 0xffffffff)), mul(a3, and(b, 0xffffffff)))), add(c8, 0x1f8080007f0000008)), c6), 0x7f000001)))
                    // r0..r2 read a0..a2 and b0..b2 only: reuse b4, b3, b for b2, b1, b0
                    b4 := and(shr(64, b), 0xffffffff)
                    b3 := and(shr(32, b), 0xffffffff)
                    b := and(b, 0xffffffff)
                    // r2 = c2 + c7 - c5'
                    r := or(r, shl(64, mod(sub(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b)), add(c7, 0x3f010000fe0000010)), c5), 0x7f000001)))
                    // r1 = c1 + c6, r0 = c0 + c5'
                    r := or(r, or(mod(add(mul(a0, b), c5), 0x7f000001), shl(32, mod(add(add(mul(a0, b3), mul(a1, b)), c6), 0x7f000001))))
            }
            function ea(a, b) -> r {
                let p := 0x7f000001
                let m := 0xffffffff
                r := or(
                    or(addmod(and(a, m), and(b, m), p), shl(32, addmod(and(shr(32, a), m), and(shr(32, b), m), p))),
                    or(
                        or(shl(64, addmod(and(shr(64, a), m), and(shr(64, b), m), p)), shl(96, addmod(and(shr(96, a), m), and(shr(96, b), m), p))),
                        shl(128, addmod(shr(128, a), shr(128, b), p))
                    )
                )
            }
            function be(t, n, v) -> e {
                e := mload(add(t, shl(5, and(v, 63))))
                for { let c := 1 } lt(c, n) { c := add(c, 1) } {
                    e := em(e, mload(add(t, shl(5, add(shl(6, c), and(shr(mul(6, c), v), 63))))))
                }
            }
            let tlp := add(tl, 32)
            let thp := add(th, 32)
            let eqLp := add(eqL, 32)
            let partp := add(part, 32)
            let mask := sub(shl(nL, 1), 1)
            let k := 0
            let off := 0
            let acc := 0
            let ng := mload(groups)
            for { let g := 0 } lt(g, ng) { g := add(g, 1) } {
                let gw := mload(add(add(groups, 32), shl(5, g)))
                let rows := shr(32, gw)
                let w := and(gw, 0xffffffff)
                for { let j := 0 } lt(j, w) { j := add(j, 1) } {
                    let nx := add(off, rows)
                    acc := ea(acc, em(mload(add(eqLp, shl(5, and(k, mask)))), em(be(tlp, nch, off), be(thp, nch, nx))))
                    if eq(and(k, mask), mask) {
                        if iszero(lt(shr(nL, k), mload(part))) { revert(0, 0) }
                        mstore(add(partp, shl(5, shr(nL, k))), acc)
                        acc := 0
                    }
                    off := nx
                    k := add(k, 1)
                }
            }
            if and(k, mask) {
                if iszero(lt(shr(nL, k), mload(part))) { revert(0, 0) }
                mstore(add(partp, shl(5, shr(nL, k))), acc)
            }
            // every column's block fits the eq table (the caller checks C <= 2^|z_col|), and there is at least one column
            if or(iszero(k), gt(shr(nL, sub(k, 1)), sub(mload(part), 1))) { revert(0, 0) }
        }
        for (uint256 h; h < part.length; ++h) {
            if (part[h] != 0) sum = K.eadd(sum, K.emul(eqH[h], part[h]));
        }
        // the bits every offset has 0, both sides
        for (uint256 i = bits; i < lo.length; ++i) {
            sum = K.emul(sum, K.emul(K.esub(1, lo[lo.length - 1 - i]), K.esub(1, hi[hi.length - 1 - i])));
        }
    }

    /// @dev nch tables of 64 words (entries past 2^width unused): chunk c over the bits 6c .. min(6c+6, bits) of v.
    function _chunkTables(uint256[] memory q, uint256 bits, uint256 nch) private pure returns (uint256[] memory t) {
        uint256 half = q.length;
        t = new uint256[](64 * nch);
        for (uint256 c; c < nch; ++c) {
            uint256 nb = bits - 6 * c < 6 ? bits - 6 * c : 6;
            uint256[] memory r = new uint256[](nb);
            for (uint256 b; b < nb; ++b) {
                r[b] = q[half - 1 - (6 * c + b)];
            }
            uint256[] memory e = eqTable(r, 1 << nb);
            for (uint256 x; x < e.length; ++x) {
                t[64 * c + x] = e[x];
            }
        }
    }
}
