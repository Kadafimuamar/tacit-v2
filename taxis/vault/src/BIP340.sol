// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// BIP-340 Schnorr verification over secp256k1 for x-only keys. It handles public data only:
/// nothing here is secret or constant-time. Points are Jacobian (X,Y,Z), meaning the affine
/// point (X/Z^2, Y/Z^3); Z = 0 is the point at infinity.
library BIP340 {
    /// The modexp precompile (address 5) failed or did not return 32 bytes. `verify` reverts
    /// instead of returning a verdict it could not compute.
    error ModexpUnavailable();

    // secp256k1: field prime P, group order N, generator (GX, GY).
    uint256 constant P =
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f;
    uint256 constant N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 constant GX =
        0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;
    uint256 constant GY =
        0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8;
    // The tag of BIP-340's challenge hash: sha256("BIP0340/challenge").
    bytes32 constant TAG = sha256("BIP0340/challenge");

    // A point in Jacobian coordinates.
    struct J {
        uint256 x;
        uint256 y;
        uint256 z;
    }

    /// `a^power mod P` through the modexp precompile.
    function expP(uint256 a, uint256 power) private view returns (uint256 out) {
        (bool ok, bytes memory ret) = address(5).staticcall(
            abi.encode(uint256(32), uint256(32), uint256(32), a, power, P)
        );
        if (!ok || ret.length != 32) revert ModexpUnavailable();
        return abi.decode(ret, (uint256));
    }

    /// BIP-340 `lift_x`: the y-coordinate (the even one) of the curve point with x-coordinate
    /// `x`, or (false, 0) when `x >= P` or `x^3 + 7` has no square root. The root is
    /// `c^((P+1)/4)`, which is a root whenever one exists because `P % 4 == 3`; it is squared
    /// back to confirm it.
    function lift(uint256 x) internal view returns (bool, uint256) {
        if (x >= P) return (false, 0);
        uint256 c = addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
        uint256 y = expP(c, (P + 1) / 4);
        if (mulmod(y, y, P) != c) return (false, 0);
        return (true, y & 1 == 0 ? y : P - y);
    }

    /// `a - b mod P` for `b` below `P`, so `P - b` cannot underflow.
    function sub(uint256 a, uint256 b) private pure returns (uint256) {
        unchecked {
            return addmod(a, P - b, P);
        }
    }

    /// Doubles `t` in place. The point at infinity stays the point at infinity.
    function twice(J memory t) internal pure {
        if (t.z == 0) return;
        uint256 yy = mulmod(t.y, t.y, P);
        uint256 b = mulmod(4, mulmod(t.x, yy, P), P);
        uint256 a = mulmod(3, mulmod(t.x, t.x, P), P);
        t.z = mulmod(2, mulmod(t.y, t.z, P), P);
        t.x = sub(mulmod(a, a, P), addmod(b, b, P));
        t.y = sub(mulmod(a, sub(b, t.x), P), mulmod(8, mulmod(yy, yy, P), P));
    }

    /// Adds the finite affine point (x, y) to the Jacobian point `t` in place. The addition
    /// formula is undefined when both points are equal or opposite, so those cases are
    /// resolved first: an equal point is doubled, and an opposite one leaves the point at
    /// infinity (Z = 0).
    function plus(J memory t, uint256 x, uint256 y) internal pure {
        if (t.z == 0) {
            t.x = x;
            t.y = y;
            t.z = 1;
            return;
        }
        uint256 zz = mulmod(t.z, t.z, P);
        uint256 h = sub(mulmod(x, zz, P), t.x);
        uint256 d = sub(mulmod(y, mulmod(zz, t.z, P), P), t.y);
        if (h == 0) {
            if (d == 0) twice(t);
            else t.z = 0;
            return;
        }
        uint256 hh = mulmod(h, h, P);
        uint256 hhh = mulmod(hh, h, P);
        uint256 v = mulmod(t.x, hh, P);
        t.z = mulmod(t.z, h, P);
        t.x = sub(sub(mulmod(d, d, P), hhh), addmod(v, v, P));
        t.y = sub(mulmod(d, sub(v, t.x), P), mulmod(t.y, hhh, P));
    }

    /// Whether (`rx`, `s`) is a BIP-340 signature of `message`, of any length, by the x-only
    /// key `k`. It is false for `rx >= P`, `s >= N`, a `k` that is not the x-coordinate of a
    /// curve point, and unless R = s*G - e*K has an even y and the x-coordinate `rx`, where
    /// K = lift_x(k) and e = sha256(TAG || TAG || rx || k || message) mod N. The only revert
    /// is `ModexpUnavailable`.
    function verify(
        bytes32 k,
        bytes memory message,
        bytes32 rx,
        bytes32 s
    ) internal view returns (bool) {
        // Both are reduced, so a signature has one encoding.
        if (uint256(rx) >= P || uint256(s) >= N) return false;
        (bool ok, uint256 y) = lift(uint256(k));
        if (!ok) return false;
        uint256 e = uint256(
            sha256(abi.encodePacked(TAG, TAG, rx, k, message))
        ) % N;
        J memory t;
        // R = s*G + e*(-K) in one pass over the bits of `s` and `e`, highest first: double,
        // then add G for a set bit of `s` and -K = (k, P - y) for a set bit of `e`. Either
        // scalar may be zero.
        for (uint256 mask = 1 << 255; mask != 0; mask >>= 1) {
            twice(t);
            if ((uint256(s) & mask) != 0) plus(t, GX, GY);
            if ((e & mask) != 0) plus(t, uint256(k), P - y);
        }
        // R must not be the point at infinity, and its x-coordinate X/Z^2 must equal `rx`,
        // compared without inverting Z.
        if (t.z == 0) return false;
        uint256 zz = mulmod(t.z, t.z, P);
        if (t.x != mulmod(uint256(rx), zz, P)) return false;
        // The affine y is Y/Z^3, inverted by Fermat's little theorem; it must be even.
        uint256 affineY = mulmod(t.y, expP(mulmod(zz, t.z, P), P - 2), P);
        return (affineY & 1) == 0;
    }
}
