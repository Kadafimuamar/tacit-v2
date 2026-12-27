// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title Secp256k1
/// @notice The few secp256k1 checks a gate or a pool needs to take a Taxis share and list a lock: a BIP-340 proof of
/// possession, the sum of the shares' points and its BIP-341 tweak. Scalar multiplication is never done here: a product
/// is checked through `ecrecover`, either as an address (the proof of possession, whose challenge ties the point to the
/// signature) or as the point at infinity (the tweak, where an address would compare only 160 bits). Square roots and
/// inverses go through the modexp precompile.
library Secp256k1 {
    /// the prime of the field the curve is over
    uint256 internal constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    /// the order of the group
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    /// the generator G
    uint256 internal constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 internal constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;

    /// no point has this x, or it is not below P
    error NotOnCurve();
    /// a sum of two points with the same x, or a precompile call that failed
    error BadPoint();

    /// b ** e mod m, by the modexp precompile
    function expmod(uint256 b, uint256 e, uint256 m) internal view returns (uint256 r) {
        (bool ok, bytes memory out) = address(5).staticcall(abi.encode(32, 32, 32, b, e, m));
        if (!ok || out.length != 32) revert BadPoint();
        r = abi.decode(out, (uint256));
    }

    /// the point with x-coordinate `x` and the given parity of y; reverts if there is none
    function lift(uint256 x, bool odd) internal view returns (uint256 y) {
        if (x >= P) revert NotOnCurve();
        uint256 c = addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
        y = expmod(c, (P + 1) / 4, P);
        if (mulmod(y, y, P) != c) revert NotOnCurve();
        if ((y & 1 == 1) != odd) y = P - y;
    }

    /// the sum of two points with different x; equal x (a doubling or a point and its negation) is refused
    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2) internal view returns (uint256 x3, uint256 y3) {
        if (x1 == x2) revert BadPoint();
        uint256 l = mulmod(addmod(y2, P - y1, P), expmod(addmod(x2, P - x1, P), P - 2, P), P);
        x3 = addmod(mulmod(l, l, P), P - addmod(x1, x2, P), P);
        y3 = addmod(mulmod(l, addmod(x1, P - x3, P), P), P - y1, P);
    }

    /// the sum of two points where the first may be the point at infinity (`inf1`) and the result may be too (`inf3`): a point added to
    /// itself is doubled and a point added to its negation is infinity, which `add` refuses
    function addAny(uint256 x1, uint256 y1, bool inf1, uint256 x2, uint256 y2)
        internal
        view
        returns (uint256 x3, uint256 y3, bool inf3)
    {
        if (inf1) return (x2, y2, false);
        if (x1 != x2) {
            (x3, y3) = add(x1, y1, x2, y2);
            return (x3, y3, false);
        }
        if (y1 != y2) return (0, 0, true);
        // no secp256k1 point has y = 0, so the tangent exists
        uint256 l = mulmod(mulmod(3, mulmod(x1, x1, P), P), expmod(mulmod(2, y1, P), P - 2, P), P);
        x3 = addmod(mulmod(l, l, P), P - mulmod(2, x1, P), P);
        y3 = addmod(mulmod(l, addmod(x1, P - x3, P), P), P - y1, P);
    }

    /// the address `ecrecover` gives for a point
    function addr(uint256 x, uint256 y) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(x, y)))));
    }

    /// BIP-340's tagged hash: sha256(sha256(tag) ‖ sha256(tag) ‖ m)
    function tagged(string memory tag, bytes memory m) internal pure returns (bytes32) {
        bytes32 t = sha256(bytes(tag));
        return sha256(abi.encodePacked(t, t, m));
    }

    /// BIP-340: `sig` (r ‖ s) by the x-only key `px` over the 32-byte `m`. With R = P (even y) in ecrecover and
    /// z = −s·px, s' = −e·px, it returns s·G − e·P, which must be the even-y point at x = r.
    function verify(uint256 px, bytes32 m, bytes memory sig) internal view returns (bool) {
        if (sig.length != 64) return false;
        uint256 r;
        uint256 s;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
        // ecrecover takes the key's x as its r, so x must be below N; a key at or above it (odds ~2⁻¹²⁸) is refused
        if (px == 0 || px >= N || r >= P || s >= N) return false;
        lift(px, false);
        uint256 ry;
        uint256 c = addmod(mulmod(mulmod(r, r, P), r, P), 7, P);
        ry = expmod(c, (P + 1) / 4, P);
        if (mulmod(ry, ry, P) != c) return false;
        if (ry & 1 == 1) ry = P - ry;
        uint256 e = uint256(tagged("BIP0340/challenge", abi.encodePacked(r, px, m))) % N;
        uint256 sp = (N - mulmod(e, px, N)) % N;
        if (sp == 0) return false;
        uint256 z = (N - mulmod(s, px, N)) % N;
        address got = ecrecover(bytes32(z), 27, bytes32(px), bytes32(sp));
        return got != address(0) && got == addr(r, ry);
    }

    /// Whether (qx, qy) = e·(cx, cy), through ecrecover: with R = c, z = 0 and s = e·x(c), ecrecover gives e·c, whose address
    /// must be the address of q (160 bits of a hash: matching it with another point is a second preimage of keccak256).
    /// False if c.x is not below N, which ecrecover cannot take.
    function isMul(uint256 cx, uint256 cy, uint256 e, uint256 qx, uint256 qy) internal pure returns (bool) {
        if (!onCurve(cx, cy) || !onCurve(qx, qy)) return false;
        if (e == 1) return qx == cx && qy == cy;
        if (cx >= N) return false;
        uint256 sv = mulmod(e, cx, N);
        if (sv == 0) return false;
        address got = ecrecover(bytes32(0), uint8(27 + (cy & 1)), bytes32(cx), bytes32(sv));
        return got != address(0) && got == addr(qx, qy);
    }

    function onCurve(uint256 x, uint256 y) internal pure returns (bool) {
        return x != 0 && x < P && y < P && mulmod(y, y, P) == addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
    }

    /// S and a proof that it is q·R, for the q of a key Q = q·G, without q: z·G - e·Q = A, z·R - e·S = B, and e is the hash
    /// of what the proof is for, Q, R, S, A and B. The products z·R and e·S are given and checked, and B is their difference.
    struct SameLog {
        uint256 sx;
        uint256 sy;
        uint256 ax;
        uint256 ay;
        uint256 zrx;
        uint256 zry;
        uint256 esx;
        uint256 esy;
        uint256 e;
        uint256 z;
    }

    /// Whether `p` shows log_G(Q) = log_R(S), Q and R being the points with an even y at `qx` and `rx`, for `context`
    function sameLog(bytes memory context, uint256 qx, uint256 rx, SameLog calldata p) internal view returns (bool) {
        if (qx == 0 || qx >= N || p.e == 0 || p.e >= N || p.z == 0 || p.z >= N) return false;
        if (!isMul(rx, lift(rx, false), p.z, p.zrx, p.zry) || !isMul(p.sx, p.sy, p.e, p.esx, p.esy)) return false;
        // ecrecover(-z·x(Q), Q, -e·x(Q)) is z·G - e·Q
        address got = ecrecover(bytes32(N - mulmod(p.z, qx, N)), 27, bytes32(qx), bytes32(N - mulmod(p.e, qx, N)));
        if (got == address(0) || got != addr(p.ax, p.ay)) return false;
        (uint256 bx, uint256 by, bool inf) = addAny(p.zrx, p.zry, false, p.esx, P - p.esy);
        if (inf) return false;
        return p.e == uint256(tagged("tacit-taxis/dleq/v1", abi.encodePacked(context, qx, rx, p.sx, p.sy, p.ax, p.ay, bx, by))) % N;
    }

    /// Whether the point (x, y) is exactly t·G. ecrecover(z, v, r, s) is r⁻¹(s·R − z·G) for the point R at x = r with y of
    /// parity v; with R = (x, y), s = 1 and z = t that is r⁻¹(R − t·G), the point at infinity, which ecrecover reports
    /// as an empty result, exactly when R = t·G. Every other way ecrecover has to give no result is excluded here (r and
    /// s in 1..N−1, v 27 or 28, R on the curve), so an empty result can only mean equality. This compares the whole
    /// point, where comparing the addresses ecrecover gives for two points would compare 160 bits of a hash.
    function isMulG(uint256 x, uint256 y, uint256 t) internal view returns (bool) {
        // y is a field element: y + P satisfies the curve equation as well, and reads as the other parity
        if (x == 0 || x >= N || y >= P || t == 0 || t >= N) return false;
        if (mulmod(y, y, P) != addmod(mulmod(mulmod(x, x, P), x, P), 7, P)) return false;
        (bool ok, bytes memory out) = address(1).staticcall(abi.encode(bytes32(t), 27 + (y & 1), bytes32(x), bytes32(uint256(1))));
        // a call that failed (out of gas) is not an answer
        if (!ok) revert BadPoint();
        return out.length == 0;
    }

    /// BIP-341 output key of an internal point with no script tree: x(lift_x(x(P)) + H_TapTweak(x(P))·G). For each
    /// point Q at x = outputKey, Q − P must be exactly t·G (`isMulG`): the whole point, not an address of it.
    function isTweak(uint256 px, uint256 outputKey) internal view returns (bool) {
        uint256 py = lift(px, false);
        uint256 t = uint256(tagged("TapTweak", abi.encodePacked(px)));
        if (t >= N) return false;
        uint256 qy = lift(outputKey, false);
        if (outputKey == px) return false;
        for (uint256 odd; odd < 2; ++odd) {
            (uint256 dx, uint256 dy) = add(outputKey, odd == 0 ? qy : P - qy, px, P - py);
            if (isMulG(dx, dy, t)) return true;
        }
        return false;
    }
}
