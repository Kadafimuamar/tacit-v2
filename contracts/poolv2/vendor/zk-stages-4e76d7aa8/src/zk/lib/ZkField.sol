// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice KoalaBear (p = 2^31 - 2^24 + 1) and its quintic challenge field, as the c7e7058 fork uses them:
///         `InnerChallenge = QuinticTrinomialExtensionField<KoalaBear>` (crates/pcs/src/kb31_poseidon2.rs:13), the extension
///         X^5 + X^2 - 1 (Plonky3 5ccd557 field/src/extension/quintic_extension.rs:1-6, reduction X^5 = 1 - X^2).
///
///         An extension element is packed in one word: coefficient i (canonical, < p) in bits [32 i, 32 i + 32), the basis
///         1, X, .., X^4 (`as_basis_coefficients_slice` order). Every function here takes canonical inputs and returns canonical
///         outputs; callers check canonicity of untrusted data (the stream base checks every packet field unit < p).
library ZkField {
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant M32 = 0xffffffff;

    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        return addmod(a, b, P);
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        return addmod(a, P - b, P);
    }

    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return mulmod(a, b, P);
    }

    /// @dev a^(p-2) (a = 0 gives 0; callers that divide check a != 0 first).
    function inv(uint256 a) internal pure returns (uint256 r) {
        r = 1;
        uint256 e = P - 2;
        uint256 x = a;
        while (e != 0) {
            if (e & 1 == 1) r = mulmod(r, x, P);
            x = mulmod(x, x, P);
            e >>= 1;
        }
    }

    // ---------------------------------------------------------------- extension

    function ext(uint256 c0, uint256 c1, uint256 c2, uint256 c3, uint256 c4) internal pure returns (uint256) {
        return c0 | (c1 << 32) | (c2 << 64) | (c3 << 96) | (c4 << 128);
    }

    function coeff(uint256 a, uint256 i) internal pure returns (uint256) {
        return (a >> (32 * i)) & M32;
    }

    function eadd(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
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
    }

    function esub(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            r := or(
            or(addmod(and(a, m), sub(p, and(b, m)), p), shl(32, addmod(and(shr(32, a), m), sub(p, and(shr(32, b), m)), p))),
            or(
                or(
                    shl(64, addmod(and(shr(64, a), m), sub(p, and(shr(64, b), m)), p)),
                    shl(96, addmod(and(shr(96, a), m), sub(p, and(shr(96, b), m)), p))
                ),
                shl(128, addmod(shr(128, a), sub(p, shr(128, b)), p))
            )
            )
        }
    }

    /// @dev The base element s times the extension element a.
    function emulBase(uint256 a, uint256 s) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            r := or(
            or(mulmod(and(a, m), s, p), shl(32, mulmod(and(shr(32, a), m), s, p))),
            or(or(shl(64, mulmod(and(shr(64, a), m), s, p)), shl(96, mulmod(and(shr(96, a), m), s, p))), shl(128, mulmod(shr(128, a), s, p)))
            )
        }
    }

    /// @dev Schoolbook product in integers (each partial sum below 5p^2 < 2^65), the top coefficients folded down by
    ///      X^8 = X^3 - X^5, X^7 = X^2 - X^4, X^6 = X - X^3, X^5 = 1 - X^2 with multiples of p^2 added before each subtraction
    ///      (so nothing goes negative and everything stays below 2^70), then one reduction per coefficient. Written with few live
    ///      variables (b's coefficients read from the packed word where used): with more, via-IR spills them to memory and the
    ///      product costs about three times as much.
    function emul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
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
    }

    /// @dev a^e in the extension.
    function epow(uint256 a, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        while (e != 0) {
            if (e & 1 == 1) r = emul(r, a);
            a = emul(a, a);
            e >>= 1;
        }
    }

    /// @dev a^(p^5 - 2): the inverse of a nonzero element (0 maps to 0).
    function einv(uint256 a) internal pure returns (uint256) {
        // p^5 - 2, computed rather than written out
        return epow(a, P * P * P * P * P - 2);
    }

    function isZero(uint256 a) internal pure returns (bool) {
        return a == 0;
    }
}
