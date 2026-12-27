// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkField as K} from "./ZkField.sol";

/// @notice The polynomial helpers the c7e7058 verifier uses, over packed quintic elements (`ZkField`):
///         * `horner`: Σ c_j x^j, low degree first (crates/pcs/src/shard_level/verifier.rs:1828-1834);
///         * `eq`: Π ((1 - a_i)(1 - b_i) + a_i b_i) (verifier.rs:1793-1797);
///         * `mle`: `evaluate_mle_host`, LSB first: r[i] pairs with bit i of the index, len(v) = 2^len(r) (verifier.rs:1803-1824);
///         * `fullGeq`: `full_geq(th, pe)` (verifier.rs:1389-1400): acc = 1, then for i from the last pair down to the first,
///           acc = ((1 - y)(1 - x) + y x) acc + y (1 - x) with x = th_i, y = pe_i.
library ZkPoly {
    error PolyLength();

    function horner(uint256[] memory c, uint256 x) internal pure returns (uint256 acc) {
        for (uint256 i = c.length; i != 0; --i) {
            acc = K.eadd(K.emul(acc, x), c[i - 1]);
        }
    }

    /// @dev p(0) + p(1) = 2 c_0 + c_1 + .. + c_d.
    function sumAtZeroOne(uint256[] memory c) internal pure returns (uint256 s) {
        if (c.length == 0) return 0;
        s = c[0];
        for (uint256 i; i < c.length; ++i) {
            s = K.eadd(s, c[i]);
        }
    }

    function eq(uint256[] memory a, uint256[] memory b) internal pure returns (uint256 acc) {
        if (a.length != b.length) revert PolyLength();
        acc = 1;
        for (uint256 i; i < a.length; ++i) {
            uint256 ab = K.emul(a[i], b[i]);
            // (1 - a)(1 - b) + ab = 1 - a - b + 2ab
            uint256 t = K.eadd(K.esub(K.esub(1, a[i]), b[i]), K.eadd(ab, ab));
            acc = K.emul(acc, t);
        }
    }

    /// @dev In place over a copy: fold the lowest variable first.
    function mle(uint256[] memory v, uint256[] memory r) internal pure returns (uint256) {
        if (v.length != (1 << r.length)) revert PolyLength();
        uint256[] memory w = new uint256[](v.length);
        for (uint256 i; i < v.length; ++i) {
            w[i] = v[i];
        }
        uint256 n = v.length;
        for (uint256 k; k < r.length; ++k) {
            n >>= 1;
            for (uint256 i; i < n; ++i) {
                uint256 lo = w[2 * i];
                w[i] = K.eadd(lo, K.emul(r[k], K.esub(w[2 * i + 1], lo)));
            }
        }
        return w[0];
    }

    function fullGeq(uint256[] memory th, uint256[] memory pe) internal pure returns (uint256 acc) {
        if (th.length != pe.length) revert PolyLength();
        acc = 1;
        for (uint256 i = th.length; i != 0; --i) {
            uint256 x = th[i - 1];
            uint256 y = pe[i - 1];
            uint256 xy = K.emul(x, y);
            uint256 e = K.eadd(K.esub(K.esub(1, x), y), K.eadd(xy, xy));
            acc = K.eadd(K.emul(e, acc), K.esub(y, xy));
        }
    }
}
