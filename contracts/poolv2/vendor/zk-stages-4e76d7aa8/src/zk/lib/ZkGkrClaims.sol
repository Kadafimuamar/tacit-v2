// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkField as K} from "./ZkField.sol";

/// @notice The mask-cell claims the masked LogUp-GKR leaves (docs/zk-stages-spec/gkr.md 3.3-3.5), rebuilt from S1's carry
///         (`ZkGkrStage`): claim k < R is round k's `round_claim_function(..).claim(residue)` (crates/pcs/src/shard_level/
///         row_gkr/zk.rs:388-408), claims R and R+1 the leaf links of :780-781 (their values need the leaves, S2's).
///
///         Weights are listed in the native order: 2^-m·lambda·(offset_n weights), 2^-m·(offset_d weights), then the Libra mask
///         rho·(r'_i^j - 1/2) at cell sumcheck + 25i + 5(j-1) (zk_mask.rs:300-330). Offsets come from the previous round's
///         `layer_offsets` (:154-167) and, after round I, `virtual_leaves` scaled by its line (:171-191, :761-767). Each weight
///         here is the l = 0 one of `ef_cell_weights`: cell o + l carries w·X^l (zk_mask.rs:206-211).
library ZkGkrClaims {
    uint256 internal constant HALF = 0x3f800001; // 1/2 mod p
    uint256 internal constant VIRTUAL = 1260; // ZkCellLayout.virtual_leaves for DIM 5 (zk_mask.rs:132-154)
    uint256 internal constant FIRST = 1275; // gkr[0].sumcheck

    struct Shape {
        uint256 i;
        uint256 l;
        uint256 bsd;
    }

    function vars(Shape memory s, uint256 k) internal pure returns (uint256) {
        return k <= s.i ? k + 1 : k;
    }

    /// @dev The packed extension element in 20-byte slot `idx` of `c`.
    function at(bytes memory c, uint256 idx) internal pure returns (uint256 e) {
        assembly ("memory-safe") {
            e := shr(96, mload(add(add(c, 32), mul(20, idx))))
        }
    }

    /// @dev Slot of round k's first entry (lambda), and its sumcheck mask cell.
    function round(Shape memory s, uint256 k) internal pure returns (uint256 slot, uint256 cell) {
        slot = 1 + s.bsd + 2 + s.i + s.l;
        cell = FIRST;
        for (uint256 j; j < k; ++j) {
            slot += 4 + vars(s, j);
            cell += 25 * vars(s, j) + 20;
        }
    }

    /// @dev Round k + 1's slot and cell from round k's (the step of `round`'s loop): the walk S5 takes over the rounds instead of
    ///      calling `round` for each (the same sums, one term at a time).
    function next(Shape memory s, uint256 k, uint256 slot, uint256 cell) internal pure returns (uint256, uint256) {
        uint256 m = vars(s, k);
        return (slot + 4 + m, cell + 25 * m + 20);
    }

    /// @dev 2^-m = (1/2)^m mod p (m < 256), for the K.inv(2^m) of the native weights: (1/2)^m·2^m = 1.
    function halfPow(uint256 m) internal pure returns (uint256 r) {
        r = 1;
        uint256 h = HALF;
        while (m != 0) {
            if (m & 1 == 1) r = mulmod(r, h, K.P);
            h = mulmod(h, h, K.P);
            m >>= 1;
        }
    }

    /// @dev At most 7 weights (2 + 1 for offset_n, 2 + 2 for offset_d at round I), reused across claims: `n` is reset per claim.
    struct Off {
        uint256[8] o;
        uint256[8] w;
        uint256 n;
    }

    function _push(Off memory a, uint256 o, uint256 w) private pure {
        a.o[a.n] = o;
        a.w[a.n] = w;
        a.n++;
    }

    /// @dev offset_n (which = 0) or offset_d (which = 1) as left by round `k` (k < R) at `slot`, `cell`, scaled.
    function _offsets(Shape memory s, bytes memory c, uint256 k, uint256 slot, uint256 cell, uint256 which, Off memory out, uint256 scale)
        private
        pure
    {
        uint256 m = vars(s, k);
        uint256 line = at(c, slot + 2);
        uint256 r0 = at(c, slot + 4);
        uint256 z = K.emul(r0, K.esub(1, r0));
        uint256 layer = cell + 25 * m;
        _push(out, layer + 10 * which, K.emul(scale, z));
        _push(out, layer + 10 * which + 5, K.emul(scale, K.emul(z, line)));
        if (k == s.i) {
            uint256 rest = 1;
            for (uint256 i = 2; i < m; ++i) {
                rest = K.emul(rest, K.esub(1, at(c, slot + 4 + i)));
            }
            uint256 zc0 = at(c, slot + 5);
            uint256 sl = K.emul(scale, line);
            if (which == 0) {
                uint256 eq0 = K.emul(K.esub(1, zc0), rest);
                _push(out, VIRTUAL, K.emul(sl, K.emul(eq0, K.esub(1, K.eadd(r0, r0)))));
            } else {
                uint256 eq1 = K.emul(zc0, rest);
                _push(out, VIRTUAL + 5, K.emul(sl, K.emul(eq1, K.esub(1, r0))));
                _push(out, VIRTUAL + 10, K.emul(sl, K.emul(eq1, r0)));
            }
        }
    }

    /// @notice Claim k's weights without its Libra mask part into `out` (out.n reset): for 0 < k < R the previous round's
    ///         offset_n weights scaled by lambda_k·2^-m_k and offset_d weights scaled by 2^-m_k, none for k = 0; for k = R, R + 1
    ///         the leaf link's (offset_n, offset_d of round R - 1, unscaled). `slot` is round k's slot (k < R), `pslot`, `pcell`
    ///         round k - 1's (round R - 1's for k >= R), as `round` gives them.
    function offsetsInto(Shape memory s, bytes memory c, uint256 k, uint256 slot, uint256 pslot, uint256 pcell, Off memory out)
        internal
        pure
    {
        out.n = 0;
        uint256 r = s.i + s.l;
        if (k < r) {
            if (k != 0) {
                uint256 inv = halfPow(vars(s, k));
                _offsets(s, c, k - 1, pslot, pcell, 0, out, K.emulBase(at(c, slot), inv));
                _offsets(s, c, k - 1, pslot, pcell, 1, out, inv);
            }
        } else {
            require(k < r + 2);
            _offsets(s, c, r - 1, pslot, pcell, k - r, out, 1);
        }
    }

    function _prev(Shape memory s, uint256 k) private pure returns (uint256 pslot, uint256 pcell) {
        uint256 r = s.i + s.l;
        if (k == 0) return (0, 0);
        (pslot, pcell) = round(s, k < r ? k - 1 : r - 1);
    }

    /// @notice Claim k's weights without its Libra mask part (for k < R the previous round's offset_n and offset_d weights, none
    ///         for k = 0; for k = R, R + 1 the leaf link's): `claim` is this followed by rho·(r'_i^j - 1/2) on the round's mask cells.
    function offsetWeights(Shape memory s, bytes memory c, uint256 k)
        internal
        pure
        returns (uint256[] memory offsets, uint256[] memory weights)
    {
        Off memory out;
        (uint256 pslot, uint256 pcell) = _prev(s, k);
        (uint256 slot,) = k < s.i + s.l ? round(s, k) : (0, 0);
        offsetsInto(s, c, k, slot, pslot, pcell, out);
        offsets = new uint256[](out.n);
        weights = new uint256[](out.n);
        for (uint256 i; i < out.n; ++i) {
            offsets[i] = out.o[i];
            weights[i] = out.w[i];
        }
    }

    /// @notice Claim k's value (k < R; the leaf claims' values are S2's) and its l = 0 weights, in native order.
    function claim(Shape memory s, bytes memory c, uint256 k)
        internal
        pure
        returns (uint256 value, uint256[] memory offsets, uint256[] memory weights)
    {
        uint256 r = s.i + s.l;
        (uint256[] memory oo, uint256[] memory ow) = offsetWeights(s, c, k);
        uint256 n = oo.length;
        offsets = new uint256[](n + 5 * 32);
        weights = new uint256[](n + 5 * 32);
        for (uint256 i; i < n; ++i) {
            offsets[i] = oo[i];
            weights[i] = ow[i];
        }
        if (k < r) {
            (uint256 slot, uint256 cell) = round(s, k);
            uint256 m = vars(s, k);
            uint256 rho = at(c, slot + 1);
            value = at(c, slot + 3);
            for (uint256 i; i < m; ++i) {
                uint256 x = at(c, slot + 4 + i);
                uint256 pw = 1;
                for (uint256 j = 1; j <= 5; ++j) {
                    pw = K.emul(pw, x);
                    uint256 w = K.emul(rho, K.esub(pw, HALF));
                    if (w != 0) {
                        offsets[n] = cell + 25 * i + 5 * (j - 1);
                        weights[n] = w;
                        n++;
                    }
                }
            }
        }
        assembly ("memory-safe") {
            mstore(offsets, n)
            mstore(weights, n)
        }
    }
}
