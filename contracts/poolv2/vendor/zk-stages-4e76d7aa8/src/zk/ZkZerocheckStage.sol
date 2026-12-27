// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IZkStage} from "./IZkStage.sol";
import {ZkField as K} from "./lib/ZkField.sol";
import {ZkTranscript as T} from "./lib/ZkTranscript.sol";
import {ZkSumcheck as S} from "./lib/ZkSumcheck.sol";
import {ZkPoly} from "./lib/ZkPoly.sol";
import {ZkAir} from "./lib/ZkAir.sol";
import {ZkGkrClaims} from "./lib/ZkGkrClaims.sol";

/// @title ZkZerocheckStage (slot S2)
/// @notice The rest of the masked LogUp-GKR and the masked zerocheck of the c7e7058 zk shrink verifier:
///         1. the leaves (`reconstruct_zk_leaves`, crates/pcs/src/shard_level/row_gkr/zk.rs:800-902) and the two leaf-link claims
///            (:770-782), with the opened degree bits and zero cumulative sums the shard checks (zk_verifier.rs:143-148,
///            :265-274);
///         2. the GKR opening observations (prover.rs:627-646);
///         3. `verify_zerocheck_zk_host` (zk_zerocheck.rs:519-682): alpha, the opening batch beta, lambda, rho (nonzero), the
///            claimed sum against the GKR openings, the univariate-skip sumcheck (verifier.rs:1712-1785), per chip the random
///            rows' rank test (zk.rs:194-243), the constraints at z* (the fork's AIR, exported and re-encoded by e2e/zk/zkair.py,
///            run by `ZkAir.eval`), the opening batch and the cut weight (zk.rs:292-374), then the zerocheck openings'
///            observations (prover.rs:671-675) and the zerocheck's cell claim value.
///         Spec: docs/zk-stages-spec/gkr.md 3.6, docs/zk-stages-spec/zerocheck.md.
///
///         The random-row test runs before the constraints here and the skip point is refused on the subgroup (r0^16 = 1) up
///         front: there every skip weight of a block is one-hot, so the 10 x 10 matrix has rank at most 6 and the native test
///         refuses it too (zerocheck.md 3.6). Rejection order does not change the accept set.
///
///         Two segments (one transaction each, for gas). Segment 0's `data` (packet order): logup_evaluations.point (L), per chip
///         its GKR openings main_full (w) then prep_full (p); the zerocheck proof (61 + 16·5 coefficients, claimed_sum, point
///         (L), eval). It runs 1, 2 and the zerocheck up to the skip weights, and hands segment 1 the transcript, S1's 64 bytes
///         and carry, and its intermediate values (`_midBytes`). Segment 1's `data`: per chip its opened values: preprocessed
///         local (p), main local (w), quotient[0] (L + 1), local_cumulative_sum; it runs the per-chip part and the observations.
///
///         `ctx` in: S1's output. Out of segment 1: the transcript, the main commitment (32 bytes), S1's GKR carry as it came, then (20-byte
///         packed extension elements) the leaf claims' values (numerator, denominator), the zerocheck's rho and claim value and
///         the zerocheck point z* (L), then the opened values at z* as they came in the data (per chip prep local then main local,
///         4 bytes per coefficient big-endian), which the opening binds.
contract ZkZerocheckStage is IZkStage {
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant NUM_PV = 248;
    uint256 internal constant SKIP_BITS = 4;
    uint256 internal constant RANDOM_ROWS = 10;
    /// @dev TWO_ADIC_GENERATORS[4] of KoalaBear (Plonky3 koala-bear/src/koala_bear.rs:73-74), the skip domain's generator; the
    ///      export's `skip_domain` is checked against its powers in the test
    uint256 public constant OMEGA = 0x08dbd69c;

    uint256 public immutable I;
    uint256 public immutable L;
    uint256 public immutable BSD;
    uint256 public immutable CHIPS;
    uint256 public immutable SUM_W;
    uint256 public immutable SUM_P;
    uint256 public immutable MAX_WP;
    uint256 internal immutable GKR_CARRY;
    address internal immutable machineData;
    bytes32 internal immutable SHAPE;

    struct Chip {
        uint256 w;
        uint256 p;
        uint256 h;
        uint256 hc;
        address program;
    }

    Chip[] internal chips;

    error BadSegment();
    error BadData();
    error Degenerate();
    error LeafPoint();
    error DegreeBits(uint256 chip);
    error CumulativeSum(uint256 chip);
    error ClaimedSum();
    error Zerocheck(uint256 round);
    error ZerocheckPoint(uint256 i);
    error ZerocheckEval();
    error RandomRows(uint256 chip);

    /// @dev The machine and the programs come as ZkAir data contracts (code = 0x00 || data, ZkAir.deploy), deployed beforehand, not
    ///      as constructor arguments: the c7e7058 programs total about 28 KB, and with them as arguments the creation code (57,812
    ///      bytes) was over EIP-3860's 49,152-byte initcode limit. The bytes are read back and checked here exactly as before.
    /// @param machineAddr a data contract holding e2e/zk/zkair.py `machine`: the chip table and the lookups
    /// @param programAddrs data contracts holding e2e/zk/zkair.py `programs`, one per chip in name order (address(0) for a chip
    ///        without constraints)
    constructor(uint256 iVars, uint256 maxLogRows, uint256 betaSeedDim, address machineAddr, address[] memory programAddrs) {
        bytes memory machine = ZkAir.readData(machineAddr);
        require(maxLogRows > SKIP_BITS && maxLogRows <= 24 && iVars != 0);
        I = iVars;
        L = maxLogRows;
        BSD = betaSeedDim;
        uint256 n = uint8(machine[0]);
        require(n == programAddrs.length && n != 0);
        bytes memory progHashes = new bytes(32 * n);
        uint256 at = 1;
        uint256 sw;
        uint256 sp;
        uint256 mx;
        uint256 interactions;
        for (uint256 c; c < n; ++c) {
            Chip memory ch;
            ch.w = _u(machine, at, 2);
            ch.p = _u(machine, at + 2, 2);
            ch.h = _u(machine, at + 4, 4);
            uint256 prepH = _u(machine, at + 8, 4);
            uint256 nl = uint8(machine[at + 12]);
            at += 13;
            for (uint256 k; k < nl; ++k) {
                require(uint8(machine[at]) <= 1); // send
                at += 3; // u8 send, u16 kind
                at = _checkAffine(machine, at, ch.w, ch.p);
                uint256 nv = uint8(machine[at]);
                // the beta table has 2^BSD entries, the kind's then one per value (zk_verifier.rs:177-183, row_gkr/zk.rs:875-877)
                require(nv + 1 <= (1 << betaSeedDim));
                at += 1;
                for (uint256 j; j < nv; ++j) {
                    at = _checkAffine(machine, at, ch.w, ch.p);
                }
            }
            interactions += nl;
            // zk_verifier.rs:135-175: the height fits the cube; main > 0 chips hold the 10 random rows; a chip with a
            // preprocessed trace is constrained exactly to the key's height
            require(ch.h <= 1 << maxLogRows && ch.w > 0 && ch.h >= RANDOM_ROWS);
            ch.hc = ch.h - RANDOM_ROWS;
            require(ch.p == 0 || prepH == ch.hc);
            require(ch.hc + RANDOM_ROWS <= 1 << maxLogRows);
            if (programAddrs[c] != address(0)) {
                bytes memory prog = ZkAir.readData(programAddrs[c]);
                ZkAir.check(prog);
                require(prog.length != 0 && _u(prog, 0, 2) == ch.w + ch.p + NUM_PV);
                ch.program = programAddrs[c];
                bytes32 ph = keccak256(prog);
                assembly ("memory-safe") { mstore(add(add(progHashes, 32), mul(c, 32)), ph) }
            }
            chips.push(ch);
            sw += ch.w;
            sp += ch.p;
            if (ch.w + ch.p > mx) mx = ch.w + ch.p;
        }
        require(at == machine.length);
        // num_interaction_variables (shard_level/zk.rs:82-85)
        require(interactions <= 1 << iVars && interactions > 1 << (iVars - 1));
        CHIPS = n;
        SUM_W = sw;
        SUM_P = sp;
        MAX_WP = mx;
        machineData = machineAddr;
        // the bytes read, not the addresses: a redeploy of the same data gives the same shape (an empty program's hash is 0)
        SHAPE = keccak256(abi.encode(bytes32("zk-shape-s2"), iVars, maxLogRows, betaSeedDim, keccak256(machine), keccak256(progHashes)));
        uint256 carry = 20 * (1 + betaSeedDim + 2 + iVars + maxLogRows);
        for (uint256 k; k < iVars + maxLogRows; ++k) {
            carry += 20 * (4 + (k <= iVars ? k + 1 : k));
        }
        GKR_CARRY = carry;
    }

    function _u(bytes memory b, uint256 at, uint256 n) internal pure returns (uint256 v) {
        for (uint256 i; i < n; ++i) {
            v = (v << 8) | uint8(b[at + i]);
        }
    }

    /// @dev The offset after the affine form at `at`, which holds only values the runtime reads as such: a constant and each weight
    ///      below the field prime, each column kind 0 (main) or 1 (preprocessed), each column inside its chip's `w` or `p` width.
    function _checkAffine(bytes memory b, uint256 at, uint256 w, uint256 p) internal pure returns (uint256 next) {
        // in assembly: this constructor is within 1.5M gas of a transaction's cap, and byte-by-byte reads cost 1M of it.
        // A read past the end of `b` cannot pass: the caller requires the final offset to equal the length.
        bool ok;
        assembly ("memory-safe") {
            let q := add(add(b, 32), at)
            let head := mload(q)
            ok := lt(shr(224, head), 0x7f000001)
            let nt := byte(4, head)
            q := add(q, 5)
            for { let i := 0 } lt(i, nt) { i := add(i, 1) } {
                let term := mload(q)
                let kind := shr(248, term)
                let width := p
                if iszero(kind) { width := w }
                ok := and(ok, and(lt(kind, 2), and(lt(and(shr(232, term), 0xffff), width), lt(and(shr(200, term), 0xffffffff), 0x7f000001))))
                q := add(q, 7)
            }
            next := add(at, add(5, mul(nt, 7)))
        }
        require(ok);
    }

    /// @notice Segment 0 reads the GKR openings and the zerocheck proof, segment 1 the opened values.
    function dataBytes(uint256 segment) public view returns (uint256) {
        if (segment == 0) return 20 * (L + SUM_W + SUM_P) + 20 * (61 + 5 * (L - SKIP_BITS) + 1 + L + 1);
        return 20 * (SUM_W + SUM_P + CHIPS * (L + 2));
    }

    /// @dev What segment 0 hands segment 1 after the GKR carry: v27, v28, alpha, beta, lambda, rho, the sumcheck's final value,
    ///      eq#(zeta_lo, r0), the openings' eq, z* (L), L_b(r0) (16), eq(zeta_lo, b) (16).
    function _midBytes() internal view returns (uint256) {
        return 20 * (9 + L + 32);
    }

    // ------------------------------------------------------------------------------------------------ run

    struct Ctx {
        uint256 t;
        uint256 used; // transcript bytes in ctx
        uint256 alpha; // GKR alpha
        uint256[] betas; // GKR beta table
        uint256 mn;
        uint256 md;
        uint256[] point; // GKR final point (I + L)
        uint256[] digest; // the 8 root-digest felts
        uint256 zcAt; // data offsets
        uint256 openAt;
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data)
        external
        view
        returns (bytes memory next)
    {
        if (segment > 1) revert BadSegment();
        if (data.length != dataBytes(segment)) revert BadData();
        Chip[] memory ch = chips;
        if (segment == 0) return _run0(ch, ctx, data);
        return _run1(ch, ctx, data);
    }

    function _run0(Chip[] memory ch, bytes calldata ctx, bytes calldata data) internal view returns (bytes memory) {
        Ctx memory c = _load(ctx, 0);
        c.zcAt = 20 * (L + SUM_W + SUM_P);
        // 1. leaves and the leaf-link claim values
        (uint256 leafN, uint256 leafD) = _leaves(c, ch, data);
        // 2. T12-T13: the chip count, then per chip prep_full and main_full, each length-prefixed
        T.observe(c.t, ch.length);
        {
            uint256 at = 20 * L;
            for (uint256 i; i < ch.length; ++i) {
                T.observe(c.t, ch[i].p);
                T.observeCalldata(c.t, data, at + 20 * ch[i].w, 5 * ch[i].p);
                T.observe(c.t, ch[i].w);
                T.observeCalldata(c.t, data, at, 5 * ch[i].w);
                at += 20 * (ch[i].w + ch[i].p);
            }
        }
        // 3a. the zerocheck up to the per-chip values
        Z memory z;
        uint256 fin = _zerocheckSumcheck(c, z, ch, data);
        bytes memory mid = new bytes(_midBytes());
        uint256 o;
        assembly ("memory-safe") {
            o := add(mid, 32)
        }
        o = _put(o, K.esub(c.mn, leafN));
        o = _put(o, K.esub(c.md, leafD));
        o = _put(o, z.alpha);
        o = _put(o, z.beta);
        o = _put(o, z.lambda);
        o = _put(o, z.rho);
        o = _put(o, fin);
        o = _put(o, z.eqSharp);
        o = _put(o, z.openingsEq);
        for (uint256 i; i < L; ++i) {
            o = _put(o, z.zstar[i]);
        }
        for (uint256 b; b < 16; ++b) {
            o = _put(o, z.lag[b]);
        }
        for (uint256 b; b < 16; ++b) {
            o = _put(o, z.eqLo[b]);
        }
        return bytes.concat(T.save(c.t), ctx[c.used:c.used + 64 + GKR_CARRY], mid);
    }

    function _run1(Chip[] memory ch, bytes calldata ctx, bytes calldata data) internal view returns (bytes memory) {
        uint256 midLen = _midBytes();
        Ctx memory c = _load(ctx, midLen);
        c.openAt = 0;
        uint256 g = c.used + 64 + GKR_CARRY;
        Z memory z;
        z.alpha = _ef(ctx, g + 40);
        z.beta = _ef(ctx, g + 60);
        z.lambda = _ef(ctx, g + 80);
        z.rho = _ef(ctx, g + 100);
        uint256 fin = _ef(ctx, g + 120);
        z.eqSharp = _ef(ctx, g + 140);
        z.openingsEq = _ef(ctx, g + 160);
        z.zstar = new uint256[](L);
        for (uint256 i; i < L; ++i) {
            z.zstar[i] = _ef(ctx, g + 180 + 20 * i);
        }
        z.lag = new uint256[](16);
        z.eqLo = new uint256[](16);
        for (uint256 b; b < 16; ++b) {
            z.lag[b] = _ef(ctx, g + 180 + 20 * (L + b));
            z.eqLo[b] = _ef(ctx, g + 180 + 20 * (L + 16 + b));
        }
        z.betaPow = _powers(z.beta, MAX_WP);
        _degreeBits(c, ch, data);
        // 3b. per chip: random rows, constraints, opening batch, cut weight; then Z8-Z9
        _perChip(c, z, ch, data);
        bytes memory tail = new bytes(20 * (4 + L));
        uint256 o;
        assembly ("memory-safe") {
            o := add(tail, 32)
        }
        o = _put(o, _ef(ctx, g));
        o = _put(o, _ef(ctx, g + 20));
        o = _put(o, z.rho);
        o = _put(o, K.esub(fin, z.rlc));
        for (uint256 i; i < L; ++i) {
            o = _put(o, z.zstar[i]);
        }
        bytes memory opened = new bytes(20 * (SUM_W + SUM_P));
        {
            uint256 at;
            uint256 w;
            for (uint256 i; i < ch.length; ++i) {
                uint256 n = 20 * (ch[i].p + ch[i].w);
                assembly ("memory-safe") {
                    calldatacopy(add(add(opened, 32), w), add(data.offset, at), n)
                }
                w += n;
                at += n + 20 * (L + 2);
            }
        }
        return bytes.concat(T.save(c.t), ctx[c.used + 32:c.used + 64 + GKR_CARRY], tail, opened);
    }

    function _powers(uint256 x, uint256 n) internal pure returns (uint256[] memory pw) {
        pw = new uint256[](n);
        uint256 acc = 1;
        for (uint256 j; j < n; ++j) {
            acc = K.emul(acc, x);
            pw[j] = acc;
        }
    }

    /// @dev The opened degree bits are the observed height's (zk_verifier.rs:143-148) and the cumulative sums zero (:265-274).
    function _degreeBits(Ctx memory c, Chip[] memory ch, bytes calldata data) internal view {
        uint256 qAt = c.openAt;
        for (uint256 i; i < ch.length; ++i) {
            uint256[] memory hb = _heightBits(ch[i].h, L + 1);
            qAt += 20 * (ch[i].p + ch[i].w);
            for (uint256 j; j <= L; ++j) {
                if (S.ef(data, qAt + 20 * j) != hb[j]) revert DegreeBits(i);
            }
            if (S.ef(data, qAt + 20 * (L + 1)) != 0) revert CumulativeSum(i);
            qAt += 20 * (L + 2);
        }
    }
    function _put(uint256 o, uint256 e) internal pure returns (uint256) {
        assembly ("memory-safe") {
            let w := mload(o)
            mstore(o, or(shl(96, e), and(w, 0xffffffffffffffffffffffff)))
        }
        return o + 20;
    }

    function _load(bytes calldata ctx, uint256 extra) internal view returns (Ctx memory c) {
        (c.t, c.used) = T.load(ctx);
        if (ctx.length != c.used + 64 + GKR_CARRY + extra) revert BadSegment();
        c.digest = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            c.digest[i] = uint32(bytes4(ctx[c.used + 4 * i:c.used + 4 * i + 4]));
        }
        uint256 g = c.used + 64;
        c.alpha = _ef(ctx, g);
        uint256[] memory seeds = new uint256[](BSD);
        for (uint256 i; i < BSD; ++i) {
            seeds[i] = _ef(ctx, g + 20 * (1 + i));
        }
        c.betas = _eqTable(seeds);
        c.mn = _ef(ctx, g + 20 * (1 + BSD));
        c.md = _ef(ctx, g + 20 * (2 + BSD));
        c.point = new uint256[](I + L);
        for (uint256 i; i < I + L; ++i) {
            c.point[i] = _ef(ctx, g + 20 * (3 + BSD + i));
        }
    }

    function _ef(bytes calldata b, uint256 at) internal pure returns (uint256 e) {
        assembly ("memory-safe") {
            e := shr(96, calldataload(add(b.offset, at)))
        }
    }

    /// @dev eq_mle_table (zerocheck_prover.rs): entry x = Π_i (bit i of x ? r_i : 1 - r_i); [1] for no variables.
    function _eqTable(uint256[] memory r) internal pure returns (uint256[] memory t) {
        t = new uint256[](1 << r.length);
        t[0] = 1;
        for (uint256 i; i < r.length; ++i) {
            uint256 half = 1 << i;
            for (uint256 x; x < half; ++x) {
                uint256 v = t[x];
                uint256 hi = K.emul(v, r[i]);
                t[x + half] = hi;
                t[x] = K.esub(v, hi);
            }
        }
    }

    function _heightBits(uint256 h, uint256 n) internal pure returns (uint256[] memory b) {
        b = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            uint256 s = n - 1 - i;
            b[i] = s < 256 ? (h >> s) & 1 : 0;
        }
    }

    // ------------------------------------------------------------------------------------------------ 1. leaves

    struct Leaf {
        uint256[] nums;
        uint256[] dens;
        uint256 count;
        uint256 gc;
        uint256 gk;
        uint256 mainAt; // data offset of the chip's main_full
        uint256 prepAt;
    }

    function _leaves(Ctx memory c, Chip[] memory ch, bytes calldata data) internal view returns (uint256, uint256) {
        // C21: logup_evaluations.point == final point[I..I+L]
        for (uint256 i; i < L; ++i) {
            if (S.ef(data, 20 * i) != c.point[I + i]) revert LeafPoint();
        }
        uint256[] memory pe = new uint256[](L + 1);
        for (uint256 i; i < L; ++i) {
            pe[i + 1] = c.point[I + L - 1 - i];
        }
        Leaf memory lf;
        lf.nums = new uint256[](1 << I);
        lf.dens = new uint256[](1 << I);
        bytes memory m = ZkAir.read(machineData);
        uint256 at = 1;
        lf.mainAt = 20 * L;
        for (uint256 i; i < ch.length; ++i) {
            lf.prepAt = lf.mainAt + 20 * ch[i].w;
            // quotient[0] is checked to be these bits in segment 1 (zk_verifier.rs:143-148), so the leaves use the bits
            uint256[] memory hb = _heightBits(ch[i].h, L + 1);
            lf.gc = ZkPoly.fullGeq(hb, pe);
            lf.gk = ZkPoly.fullGeq(_heightBits(ch[i].hc, L + 1), pe);
            at = _chipLookups(c, lf, m, at + 12, data);
            lf.mainAt = lf.prepAt + 20 * ch[i].p;
        }
        for (uint256 k = lf.count; k < lf.dens.length; ++k) {
            lf.dens[k] = 1;
        }
        uint256[] memory ip = new uint256[](I);
        for (uint256 i; i < I; ++i) {
            ip[i] = c.point[i];
        }
        return (ZkPoly.mle(lf.nums, ip), ZkPoly.mle(lf.dens, ip));
    }

    /// @dev One chip's lookups (sends then receives, as exported), pushed onto the leaf vectors. `at` points at its lookup count.
    function _chipLookups(Ctx memory c, Leaf memory lf, bytes memory m, uint256 at, bytes calldata data)
        internal
        pure
        returns (uint256)
    {
        uint256 nl = uint8(m[at]);
        at += 1;
        for (uint256 k; k < nl; ++k) {
            bool send = m[at] != 0;
            // the lookup's first denominator term, `LookupKind::argument_index` = kind + (num_values << 8) (lookup.rs, fix
            // 31387521), as the fork's exporter writes it (u16, zkair.py checks the value count in its high byte)
            uint256 kind = _u(m, at + 1, 2);
            at += 3;
            (uint256 num, uint256 padN, uint256 at2) = _affine(m, at, lf, data);
            at = at2;
            uint256 nv = uint8(m[at]);
            at += 1;
            uint256 base = K.eadd(c.alpha, K.emulBase(c.betas[0], kind));
            uint256 den = base;
            uint256 padD = base;
            for (uint256 j; j < nv; ++j) {
                (uint256 v, uint256 vc, uint256 at3) = _affine(m, at, lf, data);
                at = at3;
                den = K.eadd(den, K.emul(v, c.betas[j + 1]));
                padD = K.eadd(padD, K.emul(vc, c.betas[j + 1]));
            }
            uint256 n = K.esub(num, K.emul(padN, lf.gk));
            uint256 d = K.eadd(den, K.emul(K.esub(1, padD), lf.gc));
            lf.nums[lf.count] = send ? n : K.esub(0, n);
            lf.dens[lf.count] = d;
            lf.count++;
        }
        return at;
    }

    /// @dev An affine form on the chip's GKR openings: (value, constant, next offset).
    function _affine(bytes memory m, uint256 at, Leaf memory lf, bytes calldata data)
        internal
        pure
        returns (uint256 v, uint256 cst, uint256)
    {
        cst = _u(m, at, 4);
        v = cst;
        uint256 nt = uint8(m[at + 4]);
        at += 5;
        for (uint256 i; i < nt; ++i) {
            uint256 kind = uint8(m[at]);
            uint256 idx = _u(m, at + 1, 2);
            uint256 w = _u(m, at + 3, 4);
            at += 7;
            uint256 col = S.ef(data, (kind == 0 ? lf.mainAt : lf.prepAt) + 20 * idx);
            v = K.eadd(v, K.emulBase(col, w));
        }
        return (v, cst, at);
    }

    // ------------------------------------------------------------------------------------------------ 3. zerocheck

    struct Z {
        uint256 alpha;
        uint256 beta;
        uint256 lambda;
        uint256 rho;
        uint256[] betaPow;
        uint256 r0;
        uint256[] zstar;
        uint256[] lag; // L_b(r0)
        uint256[] eqLo; // eq(zeta_lo, b)
        uint256 eqSharp;
        uint256 openingsEq;
        uint256 rlc;
    }

    /// @dev Z1-Z7: the four challenges, the claimed sum, the skip sumcheck, the skip weights; returns point_and_eval.1.
    function _zerocheckSumcheck(Ctx memory c, Z memory z, Chip[] memory ch, bytes calldata data)
        internal
        view
        returns (uint256 fin)
    {
        z.alpha = T.sampleExt(c.t);
        z.beta = T.sampleExt(c.t);
        z.lambda = T.sampleExt(c.t);
        z.rho = T.sampleExt(c.t);
        if (z.rho == 0) revert Degenerate();
        z.betaPow = _powers(z.beta, MAX_WP);
        // the claimed sum: lambda-Horner over chips of the GKR openings (main_full || prep_full) batched by beta^(j+1)
        uint256 claimed;
        {
            uint256 at = 20 * L;
            for (uint256 i; i < ch.length; ++i) {
                uint256 s;
                for (uint256 j; j < ch[i].w + ch[i].p; ++j) {
                    s = K.eadd(s, K.emul(S.ef(data, at + 20 * j), z.betaPow[j]));
                }
                claimed = K.eadd(K.emul(claimed, z.lambda), s);
                at += 20 * (ch[i].w + ch[i].p);
            }
        }
        fin = _skipSumcheck(c, z, data, claimed);
        _weights(c, z);
    }

    /// @dev Per chip the random rows, constraints, opening batch and cut weight into z.rlc; then Z8-Z9.
    function _perChip(Ctx memory c, Z memory z, Chip[] memory ch, bytes calldata data) internal view {
        uint256 at = c.openAt;
        uint256[] memory digest = c.digest;
        for (uint256 i; i < ch.length; ++i) {
            if (!_randomRowsHide(c, z, ch[i].hc)) revert RandomRows(i);
            uint256 ce = _constraints(ch[i], z.alpha, data, at, digest);
            uint256 batch;
            // opened main local then prep local, batched by beta^(j+1)
            for (uint256 j; j < ch[i].w; ++j) {
                batch = K.eadd(batch, K.emul(S.ef(data, at + 20 * (ch[i].p + j)), z.betaPow[j]));
            }
            for (uint256 j; j < ch[i].p; ++j) {
                batch = K.eadd(batch, K.emul(S.ef(data, at + 20 * j), z.betaPow[ch[i].w + j]));
            }
            uint256 cut = _cutWeight(c, z, ch[i].hc);
            z.rlc = K.eadd(K.eadd(K.emul(z.rlc, z.lambda), K.emul(cut, ce)), K.emul(z.openingsEq, batch));
            at += 20 * (ch[i].p + ch[i].w + L + 2);
        }
        // Z8-Z9: the chip count, per chip prep local and main local, each length-prefixed
        T.observe(c.t, ch.length);
        at = c.openAt;
        for (uint256 i; i < ch.length; ++i) {
            T.observe(c.t, ch[i].p);
            T.observeCalldata(c.t, data, at, 5 * ch[i].p);
            T.observe(c.t, ch[i].w);
            T.observeCalldata(c.t, data, at + 20 * ch[i].p, 5 * ch[i].w);
            at += 20 * (ch[i].p + ch[i].w + L + 2);
        }
    }

    /// @dev verify_zerocheck_skip_sumcheck_host (verifier.rs:1712-1785); returns point_and_eval.1.
    function _skipSumcheck(Ctx memory c, Z memory z, bytes calldata data, uint256 claimed) internal view returns (uint256) {
        uint256 at = c.zcAt;
        uint256 m = L - SKIP_BITS;
        uint256 claimAt = at + 20 * (61 + 5 * m);
        if (S.ef(data, claimAt) != claimed) revert ClaimedSum();
        // 16·(s0 + s16 + s32 + s48) = claimed_sum
        uint256 s = K.eadd(K.eadd(S.ef(data, at), S.ef(data, at + 320)), K.eadd(S.ef(data, at + 640), S.ef(data, at + 960)));
        if (K.emulBase(s, 16) != claimed) revert Zerocheck(0);
        T.observeCalldata(c.t, data, at, 5 * 61);
        z.r0 = T.sampleExt(c.t);
        uint256 claim = S.evalAt(data, at, 61, z.r0);
        z.zstar = new uint256[](L);
        at += 20 * 61;
        for (uint256 i = 1; i <= m; ++i) {
            if (S.sumZeroOne(data, at, 5) != claim) revert Zerocheck(i);
            T.observeCalldata(c.t, data, at, 25);
            uint256 ci = T.sampleExt(c.t);
            z.zstar[m - i] = ci;
            claim = S.evalAt(data, at, 5, ci);
            at += 100;
        }
        for (uint256 i = m; i < L; ++i) {
            z.zstar[i] = z.r0;
        }
        at = claimAt + 20;
        for (uint256 i; i < L; ++i) {
            if (S.ef(data, at + 20 * i) != z.zstar[i]) revert ZerocheckPoint(i);
        }
        if (S.ef(data, at + 20 * L) != claim) revert ZerocheckEval();
        return claim;
    }

    /// @dev Lagrange weights of the skip domain at r0, eq(zeta_lo, ·), eq#(zeta_lo, r0) and the openings' eq.
    function _weights(Ctx memory c, Z memory z) internal view {
        uint256 r16 = z.r0;
        for (uint256 i; i < SKIP_BITS; ++i) {
            r16 = K.emul(r16, r16);
        }
        // r0 in the subgroup: the random rows' matrix has rank < 10 for every chip (all have main columns): refused
        if (r16 == 1) revert Degenerate();
        uint256 vanish = K.esub(r16, 1);
        // L_b = vanish · w^b/16 · (r0 - w^b)^-1, the 16 inverses batched
        uint256[] memory diff = new uint256[](16);
        uint256[] memory pre = new uint256[](16);
        uint256 wb = 1;
        uint256 acc = 1;
        for (uint256 b; b < 16; ++b) {
            diff[b] = K.esub(z.r0, wb);
            pre[b] = acc;
            acc = K.emul(acc, diff[b]);
            wb = K.mul(wb, OMEGA);
        }
        uint256 inv = K.einv(acc);
        uint256 inv16 = K.inv(16);
        z.lag = new uint256[](16);
        for (uint256 b = 16; b != 0; --b) {
            uint256 i = b - 1;
            uint256 di = K.emul(inv, pre[i]); // (r0 - w^i)^-1
            inv = K.emul(inv, diff[i]);
            z.lag[i] = K.emul(K.emulBase(vanish, K.mul(_wpow(i), inv16)), di);
        }
        uint256[] memory zeta = new uint256[](L);
        for (uint256 i; i < L; ++i) {
            zeta[i] = c.point[I + i];
        }
        z.eqLo = new uint256[](16);
        for (uint256 b; b < 16; ++b) {
            uint256 e = 1;
            for (uint256 i; i < SKIP_BITS; ++i) {
                e = K.emul(e, (b >> i) & 1 == 1 ? zeta[i] : K.esub(1, zeta[i]));
            }
            z.eqLo[b] = e;
            z.eqSharp = K.eadd(z.eqSharp, K.emul(e, z.lag[b]));
        }
        uint256 m = L - SKIP_BITS;
        uint256 oe = z.eqSharp;
        for (uint256 k; k < m; ++k) {
            uint256 x = zeta[L - 1 - k];
            uint256 y = z.zstar[k];
            uint256 xy = K.emul(x, y);
            oe = K.emul(oe, K.eadd(K.esub(K.esub(1, x), y), K.eadd(xy, xy)));
        }
        z.openingsEq = oe;
    }

    function _wpow(uint256 b) internal pure returns (uint256 w) {
        w = 1;
        for (uint256 i; i < b; ++i) {
            w = K.mul(w, OMEGA);
        }
    }

    /// @dev eq over the block bits: Π_{j=4..L-1} (bit (j-4) of x ? zeta[j] : 1 - zeta[j]) (= eq_be_at(zeta_hi_be, x)).
    function _eqZetaHi(Ctx memory c, uint256 x) internal view returns (uint256 e) {
        e = 1;
        for (uint256 j = SKIP_BITS; j < L; ++j) {
            uint256 zj = c.point[I + j];
            e = K.emul(e, (x >> (j - SKIP_BITS)) & 1 == 1 ? zj : K.esub(1, zj));
        }
    }

    /// @dev eq_be_at(z_hi, x): Π_k (bit (m-1-k) of x ? z_hi[k] : 1 - z_hi[k]).
    function _eqZHi(Z memory z, uint256 x, uint256 m) internal pure returns (uint256 e) {
        e = 1;
        for (uint256 k; k < m; ++k) {
            uint256 zk = z.zstar[k];
            e = K.emul(e, (x >> (m - 1 - k)) & 1 == 1 ? zk : K.esub(1, zk));
        }
    }

    /// @dev random_rows_hide (zk.rs:194-243): the 10 x 10 base matrix of the rows h..h+9 has full rank.
    function _randomRowsHide(Ctx memory c, Z memory z, uint256 h) internal view returns (bool) {
        uint256 m = L - SKIP_BITS;
        uint256[10][10] memory a;
        uint256 lastX = type(uint256).max;
        uint256 ez;
        uint256 ezh;
        for (uint256 j; j < RANDOM_ROWS; ++j) {
            uint256 r = h + j;
            uint256 x = r >> SKIP_BITS;
            if (x != lastX) {
                ez = _eqZetaHi(c, x);
                ezh = _eqZHi(z, x, m);
                lastX = x;
            }
            uint256 ea = K.emul(z.eqLo[r & 15], ez); // eq_lsb_at(zeta, r)
            uint256 sb = K.emul(ezh, z.lag[r & 15]); // skip_row_weight(z*, r)
            for (uint256 k; k < 5; ++k) {
                a[k][j] = K.coeff(ea, k);
                a[5 + k][j] = K.coeff(sb, k);
            }
        }
        return _fullRank(a);
    }

    function _fullRank(uint256[10][10] memory a) internal pure returns (bool) {
        for (uint256 col; col < 10; ++col) {
            uint256 piv = 10;
            for (uint256 r = col; r < 10; ++r) {
                if (a[r][col] != 0) {
                    piv = r;
                    break;
                }
            }
            if (piv == 10) return false;
            if (piv != col) (a[piv], a[col]) = (a[col], a[piv]);
            uint256 inv = K.inv(a[col][col]);
            for (uint256 r = col + 1; r < 10; ++r) {
                uint256 f = a[r][col];
                if (f == 0) continue;
                f = mulmod(f, inv, P);
                for (uint256 k = col; k < 10; ++k) {
                    a[r][k] = addmod(a[r][k], P - mulmod(f, a[col][k], P), P);
                }
            }
        }
        return true;
    }

    /// @dev The chip's constraints at z*: its program over (main local, prep local, the public values; only the root digest,
    ///      slots 240..247, is read, which zkair.py asserts) folded by alpha.
    function _constraints(Chip memory ch, uint256 alpha, bytes calldata data, uint256 at, uint256[] memory digest)
        internal
        view
        returns (uint256)
    {
        if (ch.program == address(0)) return 0;
        uint256[] memory inputs = new uint256[](ch.w + ch.p + NUM_PV);
        for (uint256 j; j < ch.w; ++j) {
            inputs[j] = S.ef(data, at + 20 * (ch.p + j));
        }
        for (uint256 j; j < ch.p; ++j) {
            inputs[ch.w + j] = S.ef(data, at + 20 * j);
        }
        for (uint256 j; j < 8; ++j) {
            inputs[ch.w + ch.p + 240 + j] = digest[j];
        }
        return ZkAir.eval(ZkAir.read(ch.program), inputs, alpha);
    }

    /// @dev CutWeight::eval_at (zk.rs:358-373) for the constrained height h.
    function _cutWeight(Ctx memory c, Z memory z, uint256 h) internal view returns (uint256 v) {
        uint256 m = L - SKIP_BITS;
        uint256 q = h >> SKIP_BITS;
        v = K.emul(z.eqSharp, _maskedEq(c, z, q, m));
        uint256 t = h & 15;
        if (t != 0) {
            uint256 cutB;
            for (uint256 b; b < t; ++b) {
                cutB = K.eadd(cutB, K.emul(z.eqLo[b], z.lag[b]));
            }
            v = K.eadd(v, K.emul(K.emul(cutB, _eqZetaHi(c, q)), _eqZHi(z, q, m)));
        }
    }

    /// @dev masked_eq_eval(zeta_hi_be, z_hi, rows) (zk.rs:247-277).
    function _maskedEq(Ctx memory c, Z memory z, uint256 rows, uint256 m) internal view returns (uint256 acc) {
        uint256[] memory lo = new uint256[](m);
        uint256[] memory hi = new uint256[](m);
        for (uint256 k; k < m; ++k) {
            uint256 a = c.point[I + L - 1 - k]; // zeta_hi_be[k]
            uint256 b = z.zstar[k];
            hi[k] = K.emul(a, b);
            lo[k] = K.emul(K.esub(1, a), K.esub(1, b));
        }
        uint256[] memory suffix = new uint256[](m + 1);
        suffix[m] = 1;
        for (uint256 k = m; k != 0; --k) {
            suffix[k - 1] = K.emul(suffix[k], K.eadd(lo[k - 1], hi[k - 1]));
        }
        if (rows == 1 << m) return suffix[0];
        uint256 prefix = 1;
        uint256 remaining = rows;
        for (uint256 k; k < m && remaining != 0; ++k) {
            uint256 half = 1 << (m - 1 - k);
            if (remaining >= half) {
                acc = K.eadd(acc, K.emul(K.emul(prefix, lo[k]), suffix[k + 1]));
                prefix = K.emul(prefix, hi[k]);
                remaining -= half;
            } else {
                prefix = K.emul(prefix, lo[k]);
            }
        }
    }

    /// @inheritdoc IZkStage
    function shape() external view returns (bytes32) {
        return SHAPE;
    }
}
