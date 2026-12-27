// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice The zk compact shrink's Fiat-Shamir transcript: `CompactChallenger<Keccak256Suite>` of the c7e7058 fork
///         (crates/pcs/src/shrink/compact.rs:66-250, suite constants crates/pcs/src/shrink/suites.rs:17-27).
///
///         * start: state = keccak256("ziren-koalabear-keccak-terminal-v1") (compact.rs:88-95, TRANSCRIPT_DOMAIN suites.rs:21),
///           empty buffer, no squeezed words;
///         * absorb (compact.rs:97-108): every observation drops the unread squeeze words; bytes go to the buffer, and each time it
///           holds ABSORB_CAP_BYTES = 100 bytes (suites.rs:12) it folds: state = keccak256(state || buffer), buffer cleared
///           (compact.rs:110-123);
///         * a felt is observed as its 4 canonical bytes little-endian (compact.rs:172-176), a 32-byte hash or Merkle root as its
///           raw bytes (compact.rs:178-191);
///         * next word (compact.rs:130-147): with no word left, squeeze = fold (even with an empty buffer) and 8 words become
///           available; word i is state[4i..4i+4] little-endian;
///         * base sample (compact.rs:199-208): repeat word & 0x7fffffff until below p; extension sample: five base samples, the
///           coefficient of 1 first (compact.rs:210-214); bits (compact.rs:216-222): one word masked, bits <= 32;
///         * proof-of-work check (compact.rs:241-247): bits = 0 passes; else observe the witness, then sample_bits(bits) == 0.
///
///         Since every observation is 4 or 32 bytes and the cap is 100, the buffer length is always a multiple of 4.
///
///         In memory a transcript is 256 bytes at `t`: [t, t+32) the state, [t+32, t+164) the buffer (100 bytes and slack for
///         word writes), t+192 the buffer length, t+224 the words left.
library ZkTranscript {
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant CAP = 100;

    error TranscriptCtx();
    error TranscriptBits();

    function init() internal pure returns (uint256 t) {
        t = _alloc();
        bytes32 d = keccak256("ziren-koalabear-keccak-terminal-v1");
        assembly ("memory-safe") {
            mstore(t, d)
        }
    }

    function _alloc() private pure returns (uint256 t) {
        assembly ("memory-safe") {
            t := mload(0x40)
            mstore(0x40, add(t, 256))
            mstore(add(t, 192), 0)
            mstore(add(t, 224), 0)
        }
    }

    function _bswap32(uint256 x) private pure returns (uint256) {
        return ((x & 0xff) << 24) | (((x >> 8) & 0xff) << 16) | (((x >> 16) & 0xff) << 8) | ((x >> 24) & 0xff);
    }

    function _fold(uint256 t) private pure {
        assembly ("memory-safe") {
            mstore(t, keccak256(t, add(32, mload(add(t, 192)))))
            mstore(add(t, 192), 0)
        }
    }

    /// @notice Observe one base field element (canonical, < p; callers guarantee it).
    function observe(uint256 t, uint256 v) internal pure {
        uint256 le = _bswap32(v);
        assembly ("memory-safe") {
            let n := mload(add(t, 192))
            mstore(add(add(t, 32), n), shl(224, le))
            n := add(n, 4)
            mstore(add(t, 224), 0)
            switch eq(n, 100)
            case 1 {
                mstore(t, keccak256(t, 132))
                mstore(add(t, 192), 0)
            }
            default { mstore(add(t, 192), n) }
        }
    }

    /// @notice Observe `n` felts stored 4 bytes big-endian each at `d[at:]` (the packet's form), in order: the same as `observe`
    ///         on each, eight at a time (one word, its 4-byte lanes byte-swapped to little-endian). Canonical felts only (the
    ///         stream checks every packet field below p).
    function observeCalldata(uint256 t, bytes calldata d, uint256 at, uint256 n) internal pure {
        if (at + 4 * n > d.length) revert TranscriptCtx();
        if (n == 0) return; // no observation: the squeeze words stay
        assembly ("memory-safe") {
            let p := add(d.offset, at)
            let len := mload(add(t, 192))
            mstore(add(t, 224), 0)
            let m8 := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let m16 := 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
            for {} gt(n, 0) {} {
                let take := div(sub(100, len), 4)
                if gt(take, 8) { take := 8 }
                if gt(take, n) { take := n }
                let x := calldataload(p)
                x := or(shl(8, and(x, m8)), and(shr(8, x), m8))
                x := or(shl(16, and(x, m16)), and(shr(16, x), m16))
                // the bytes past `take` felts land beyond the buffer length (inside its slack) and are overwritten later
                mstore(add(add(t, 32), len), x)
                len := add(len, mul(4, take))
                p := add(p, mul(4, take))
                n := sub(n, take)
                if eq(len, 100) {
                    mstore(t, keccak256(t, 132))
                    len := 0
                }
            }
            mstore(add(t, 192), len)
        }
    }

    /// @notice Observe an extension element: its five coefficients as felts, the coefficient of 1 first.
    function observeExt(uint256 t, uint256 e) internal pure {
        for (uint256 i; i < 5; ++i) {
            observe(t, (e >> (32 * i)) & 0xffffffff);
        }
    }

    /// @notice Observe 32 raw bytes (a hash or a Merkle root).
    function observeHash(uint256 t, bytes32 h) internal pure {
        assembly ("memory-safe") {
            let n := mload(add(t, 192))
            mstore(add(add(t, 32), n), h)
            n := add(n, 32)
            mstore(add(t, 224), 0)
            switch lt(n, 100)
            case 1 { mstore(add(t, 192), n) }
            default {
                mstore(t, keccak256(t, 132))
                // the bytes past the cap start the next buffer
                mstore(add(t, 32), mload(add(t, 132)))
                mstore(add(t, 192), sub(n, 100))
            }
        }
    }

    function nextWord(uint256 t) internal pure returns (uint256 w) {
        uint256 left;
        assembly ("memory-safe") {
            left := mload(add(t, 224))
        }
        if (left == 0) {
            _fold(t);
            left = 8;
        }
        uint256 raw;
        assembly ("memory-safe") {
            raw := shr(224, mload(add(t, mul(4, sub(8, left)))))
            mstore(add(t, 224), sub(left, 1))
        }
        w = _bswap32(raw);
    }

    function sample(uint256 t) internal pure returns (uint256 v) {
        while (true) {
            v = nextWord(t) & 0x7fffffff;
            if (v < P) return v;
        }
    }

    function sampleExt(uint256 t) internal pure returns (uint256 e) {
        for (uint256 i; i < 5; ++i) {
            e |= sample(t) << (32 * i);
        }
    }

    function sampleBits(uint256 t, uint256 bits) internal pure returns (uint256) {
        if (bits > 32) revert TranscriptBits();
        return nextWord(t) & ((1 << bits) - 1);
    }

    function checkWitness(uint256 t, uint256 bits, uint256 witness) internal pure returns (bool) {
        if (bits == 0) return true;
        observe(t, witness);
        return sampleBits(t, bits) == 0;
    }

    /// @notice `check_witness_canonical` (crates/pcs/src/whir/grind.rs:174-188), the form every zk proof-of-work check uses:
    ///         at zero bits only the witness 0 passes (and nothing is observed), so a proof keeps one encoding.
    function checkWitnessCanonical(uint256 t, uint256 bits, uint256 witness) internal pure returns (bool) {
        if (bits == 0) return witness == 0;
        return checkWitness(t, bits, witness);
    }

    // ---------------------------------------------------------------- carried state

    /// @notice The transcript as carried between stages: state (32) || buffer length (1) || words left (1) || buffer.
    function save(uint256 t) internal pure returns (bytes memory out) {
        uint256 n;
        uint256 left;
        bytes32 d;
        assembly ("memory-safe") {
            n := mload(add(t, 192))
            left := mload(add(t, 224))
            d := mload(t)
        }
        // one spare word so the word-wide copy below stays inside the allocation
        out = new bytes(66 + n);
        assembly ("memory-safe") {
            mstore(out, add(34, n))
            let o := add(out, 32)
            mstore(o, d)
            mstore8(add(o, 32), n)
            mstore8(add(o, 33), left)
            for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                mstore(add(add(o, 34), i), mload(add(add(t, 32), i)))
            }
        }
    }

    /// @notice A transcript from `save`'s bytes at the start of `ctx`; returns it and the bytes it took.
    function load(bytes calldata ctx) internal pure returns (uint256 t, uint256 used) {
        if (ctx.length < 34) revert TranscriptCtx();
        uint256 n = uint8(ctx[32]);
        uint256 left = uint8(ctx[33]);
        if (n >= CAP || n % 4 != 0 || left > 8 || ctx.length < 34 + n) revert TranscriptCtx();
        t = _alloc();
        assembly ("memory-safe") {
            mstore(t, calldataload(ctx.offset))
            calldatacopy(add(t, 32), add(ctx.offset, 34), n)
            mstore(add(t, 192), n)
            mstore(add(t, 224), left)
        }
        used = 34 + n;
    }

    /// @notice An independent copy (the Rust challenger's `clone`).
    function copy(uint256 t) internal pure returns (uint256 c) {
        c = _alloc();
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 256) { i := add(i, 32) } { mstore(add(c, i), mload(add(t, i))) }
        }
    }

    function digest(uint256 t) internal pure returns (bytes32 d) {
        assembly ("memory-safe") {
            d := mload(t)
        }
    }

    function buffered(uint256 t) internal pure returns (bytes memory b) {
        uint256 n;
        assembly ("memory-safe") {
            n := mload(add(t, 192))
        }
        b = new bytes(n + 32);
        assembly ("memory-safe") {
            mstore(b, n)
            for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                mstore(add(add(b, 32), i), mload(add(add(t, 32), i)))
            }
        }
    }

    function wordsLeft(uint256 t) internal pure returns (uint256 w) {
        assembly ("memory-safe") {
            w := mload(add(t, 224))
        }
    }
}
