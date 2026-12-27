// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IZkStage} from "../IZkStage.sol";
import {ZkField as K} from "../lib/ZkField.sol";
import {ZkTranscript as T} from "../lib/ZkTranscript.sol";
import {ZkSumcheck as S} from "../lib/ZkSumcheck.sol";
import {ZkWhirMath as M} from "../lib/ZkWhirMath.sol";
import {ZkGkrClaims as C} from "../lib/ZkGkrClaims.sol";

/// @title ZkWhirBase
/// @notice What the four segments of S5 (the hiding WHIR opening, `verify_zk_whir_rounds`, crates/pcs/src/whir/zk.rs:1096-1505)
///         share: the schedule (`zk_stages`, whir/zk.rs:262-330), the carried-state layout, and the stage pieces every segment runs
///         (a WHIR sumcheck round with its proof of work, the out-of-domain samples, the query indices). Spec: docs/zk-stages-spec.md
///         "S5"; the Python model it is built against: e2e/zk/zkwhir.py.
///
///         The schedule is computed here from the configuration as `zk_stages` does (no stage size is written in): four stages of
///         folding factor 4 (width 16), stage s with `seeds = queries + 1`, `main = 2^rem / 16`, and
///           stage 0: aux = INPUT_MASK_ROWS + region / 16, carried = 0, domain = rem - 4 + starting_log_inv_rate,
///           stage s: carried = aux(s-1) + seeds(s-1), aux = 2 + ceil((carried + max(ood, 1)) / 16), plus one row when aux·16 is a
///                    power of two (the F1 pad row, e4e7f03c whir/zk.rs:262-270), domain = rem - 4 + rate(s-1),
///         with region = min(2^14, 2^(lsh - 1)), rem = lsh - 4s. The code below assumes the shape it checks in the constructor
///         (four stages, every fold 4, the carried offset 32 a whole number of blocks).
///
///         Carried state after segment k (after the transcript `save`):
///           seg 0: HEAD || COMMON || R0          (HEAD: S4's GKR carry, S2 tail, rho_J, z*, w(z*); only segment 1 reads it)
///           seg 1: COMMON || R0 || R1 || A2
///           seg 2: COMMON || R0 || R1 || R2 || A3
///         COMMON = final sumcheck and every PoW witness (packet form, 324 B) || masks 1..4 || the three round roots || the OOD
///         answers of stages 1, 2 || z*[..lsh] || lambda || mu, and R_s (stage s's record) = target_{s+1} || eps_s || gamma_s[4] ||
///         OOD x (coefficient || point[main_vars(s+1)] || aux point[aux_vars(s+1)]) || queries x (x as 4 bytes || coefficient).
///         A2, A3: the next stage's full aux block (144 and 80 elements at the 9dad schedule), built in segments 1 and 2. Extension elements in the carry
///         are packed (20 bytes, `shl(96, e)`), in the data packet form (`S.ef`).
abstract contract ZkWhirBase is IZkStage {
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant N = 4; // stages
    uint256 internal constant FOLD = 4;
    uint256 internal constant WIDTH = 16;
    uint256 internal constant EF_DIM = 5;
    uint256 internal constant ZK_MASK_COORDS = 2;
    uint256 internal constant INPUT_MASK_ROWS = ZK_MASK_COORDS * EF_DIM;
    uint256 internal constant CO = ZK_MASK_COORDS * WIDTH; // carried_offset = 32
    /// @dev TWO_ADIC_GENERATORS[24] of KoalaBear (Plonky3 5ccd557 koala-bear/src/koala_bear.rs:73-77); the generator of 2^k is
    ///      its 2^(24-k)-th power (each table entry is the square of the next; checked in e2e/zk/zkwhir.py and the tests)
    uint256 internal constant G24 = 0x6ac49f88;
    uint256 internal constant HALF = 0x3f800001;
    /// @dev KoalaBear's two-adicity: the largest domain a generator exists for (TWO_ADIC_GENERATORS has 25 entries, 2^0..2^24)
    uint256 internal constant TWO_ADICITY = 24;
    /// @dev Every grind of the zk compact shrink schedule: query, folding and batching grinding 27 bits (`zk_compact_parameters`,
    ///      crates/pcs/src/whir/zk.rs:1536-1547), the final PoW the query grind (the resolved `zk_compact_whir_config(21)`,
    ///      machine.json whir_config). Pinned: a lower value would still accept every honest proof and weaken the grinding silently.
    uint256 internal constant POW_BITS = 27;
    /// @dev The gamma* grind's bits, a pin of its own: e4e7f03c `final_mix_pow_bits` = min(final_pow_bits, ZK_FINAL_MIX_POW_BITS)
    ///      (crates/pcs/src/whir/zk.rs:1607, 1616-1618), 14 at the shipped schedule. A line with another gamma* grind changes
    ///      these constants and the fixture's s5_params.pows[4], nothing else (524385d3 had 27: the last folding grind).
    uint256 internal constant ZK_FINAL_MIX_POW_BITS = 14;
    uint256 internal constant GAMMA_STAR_POW_BITS = POW_BITS < ZK_FINAL_MIX_POW_BITS ? POW_BITS : ZK_FINAL_MIX_POW_BITS;
    /// @dev The c7e7058 mask constants: SKIP_MASK_DEGREE = SKIP_POLY_LEN - 1 = 4·(SKIP_SIZE - 1) (zk_mask.rs:49,
    ///      univariate_skip.rs:45-47), ZEROCHECK_MASK_DEGREE (zk_mask.rs:46), JAGGED_MASK_DEGREE (:52), GKR_MASK_DEGREE (:57),
    ///      ZK_MASK_MAX_VARS (:61), LAYER_MASK_CELLS (:74), VIRTUAL_LEAF_CELLS (:77); ZkCellLayout::new (zk_mask.rs:132-153):
    ///      zerocheck_skip = 0, zerocheck = SKIP_MASK_DEGREE·DIM, jagged = zerocheck + ZEROCHECK_MASK_DEGREE·ZK_MASK_MAX_VARS·DIM,
    ///      virtual_leaves = jagged + JAGGED_MASK_DEGREE·ZK_MASK_MAX_VARS·DIM, then the GKR rounds, then the blinds (`end`).
    uint256 internal constant SKIP_BITS = 4;
    uint256 internal constant SKIP_SIZE = 1 << SKIP_BITS;
    uint256 internal constant SKIP_MASK_DEGREE = 4 * (SKIP_SIZE - 1);
    uint256 internal constant ZEROCHECK_MASK_DEGREE = 4;
    uint256 internal constant JAGGED_MASK_DEGREE = 2;
    uint256 internal constant GKR_MASK_DEGREE = 5;
    uint256 internal constant ZK_MASK_MAX_VARS = 32;
    uint256 internal constant LAYER_MASK_CELLS = 4;
    uint256 internal constant VIRTUAL_LEAF_CELLS = 3;
    uint256 internal constant ZC_OFFSET = SKIP_MASK_DEGREE * EF_DIM;
    uint256 internal constant LAYOUT_JAGGED = ZC_OFFSET + ZEROCHECK_MASK_DEGREE * ZK_MASK_MAX_VARS * EF_DIM;
    uint256 internal constant LAYOUT_VIRTUAL = LAYOUT_JAGGED + JAGGED_MASK_DEGREE * ZK_MASK_MAX_VARS * EF_DIM;

    struct Params {
        uint256 maxLogRows; // L of the GKR (S1)
        uint256 gkrCarry; // S1's carry bytes
        uint256 gkrI; // I of the GKR shape (ZkGkrClaims.Shape)
        uint256 gkrBsd;
        uint256 logDense; // D: z* length
        uint256 lsh; // log of the stacked height (21)
        bytes32 prepRoot; // the key's preprocessed commitment (S3 checks the proof's against the same)
        uint256 prepRows; // rows of the preprocessed commitment (area >> lsh)
        uint256 mainRows;
        uint256 jaggedOffset; // ZkCellLayout jagged and blind offsets (whir/zk.rs:699-706)
        uint256 blindOffset;
        uint256 startRate; // starting_log_inv_rate
        uint256[3] rates; // round_parameters[s].log_inv_rate, s < 3
        uint256[3] queries; // round_parameters[s].num_queries, s < 3
        uint256 finalQueries;
        uint256 ood; // ood_samples of the three rounds
        uint256 batchPow;
        uint256 foldPow; // every folding PoW (starting, round and final)
        uint256 queryPow;
        uint256 finalPow;
        uint256 gammaStarPow; // the gamma* grind (final_mix_pow_bits, folding_pow's last entry)
    }

    uint256 public immutable L;
    uint256 public immutable GKR_CARRY;
    uint256 public immutable GKR_I;
    uint256 public immutable GKR_BSD;
    uint256 public immutable D;
    uint256 public immutable LSH;
    bytes32 public immutable PREP_ROOT;
    uint256 public immutable PREP_ROWS;
    uint256 public immutable MAIN_ROWS;
    uint256 public immutable JAGGED_OFFSET;
    uint256 public immutable BLIND_OFFSET;
    uint256 public immutable REGION;
    uint256 public immutable OOD;
    uint256 public immutable BATCH_POW;
    uint256 public immutable FOLD_POW;
    uint256 public immutable QUERY_POW;
    uint256 public immutable FINAL_POW;
    uint256 public immutable GAMMA_STAR_POW;
    // per stage, 32 bits each: domain_log | queries << 32 | seeds << 64 | main << 96 | aux << 128 | carried << 160
    //   | main_vars << 192 | aux_vars << 224
    uint256 internal immutable G0;
    uint256 internal immutable G1;
    uint256 internal immutable G2;
    uint256 internal immutable G3;

    error BadSegment();
    error BadData();
    error BadCtx();
    error Pow(uint256 index);
    error Sumcheck(uint256 stage, uint256 v);
    error Merkle(uint256 stage, uint256 q);
    error LambdaZero();
    error Terminal(uint256 q);
    error FinalWeight();
    error PowBits();
    error Domain(uint256 log);
    error Layout();

    struct Geo {
        uint256 domain;
        uint256 queries;
        uint256 seeds;
        uint256 main;
        uint256 aux;
        uint256 carried;
        uint256 mainVars;
        uint256 auxVars;
    }

    bytes32 internal immutable SHAPE;

    constructor(Params memory p) {
        SHAPE = keccak256(abi.encode(bytes32("zk-shape-whir"), p));
        L = p.maxLogRows;
        GKR_CARRY = p.gkrCarry;
        GKR_I = p.gkrI;
        GKR_BSD = p.gkrBsd;
        D = p.logDense;
        LSH = p.lsh;
        PREP_ROOT = p.prepRoot;
        PREP_ROWS = p.prepRows;
        MAIN_ROWS = p.mainRows;
        JAGGED_OFFSET = p.jaggedOffset;
        BLIND_OFFSET = p.blindOffset;
        OOD = p.ood;
        BATCH_POW = p.batchPow;
        FOLD_POW = p.foldPow;
        QUERY_POW = p.queryPow;
        FINAL_POW = p.finalPow;
        GAMMA_STAR_POW = p.gammaStarPow;
        // D = |z*| is at most ZK_MASK_MAX_VARS: the jagged mask covers the cells [jaggedOffset, jaggedOffset + 2·EF_DIM·D), which end
        // at the virtual leaves (LAYOUT_VIRTUAL) only for D <= 32; the native verifier refuses a longer point (e4e7f03c whir/zk.rs:1286-1288)
        require(p.lsh >= 4 * N + 1 && p.lsh <= D && D <= ZK_MASK_MAX_VARS && p.ood >= 1 && p.prepRows + p.mainRows <= 64);
        if (p.batchPow != POW_BITS || p.foldPow != POW_BITS || p.queryPow != POW_BITS || p.finalPow != POW_BITS) revert PowBits();
        if (p.gammaStarPow != GAMMA_STAR_POW_BITS) revert PowBits();
        _checkLayout(p);
        uint256 region = 1 << 14;
        if (region > 1 << (p.lsh - 1)) region = 1 << (p.lsh - 1);
        REGION = region;
        // W3, W4 (whir/zk.rs:1135-1141): the blinds fit eq(z*[lsh..]) and the region; the jagged mask fits the region
        uint256 rows = p.prepRows + p.mainRows;
        require(rows >= 1 && rows <= 1 << (p.logDense - p.lsh) && p.blindOffset + EF_DIM * rows <= region);
        require(p.jaggedOffset + EF_DIM * 2 * p.logDense <= region);
        uint256[4] memory packed;
        uint256 rem = p.lsh;
        uint256 prevAux;
        uint256 prevSeeds;
        for (uint256 s; s < N; ++s) {
            uint256 q = s + 1 < N ? p.queries[s] : p.finalQueries;
            uint256 aux;
            uint256 carried;
            uint256 rate;
            if (s == 0) {
                aux = INPUT_MASK_ROWS + region / WIDTH;
                rate = p.startRate;
            } else {
                carried = prevAux + prevSeeds;
                aux = ZK_MASK_COORDS + (carried + p.ood + WIDTH - 1) / WIDTH;
                // the F1 pad row (e4e7f03c whir/zk.rs:262-270): an aux block of 2^v entries sums to one under eq like the main
                // block, so the OOD answer could not tell (main + c, aux - c) from (main, aux); one more row breaks the power of two
                uint256 len = aux * WIDTH;
                if (len & (len - 1) == 0) ++aux;
                rate = p.rates[s - 1];
            }
            uint256 domain = rem - FOLD + rate;
            uint256 seeds = q + 1;
            uint256 main = (1 << rem) / WIDTH;
            uint256 auxLen = aux * WIDTH;
            // aux_vars = ceil_log2(aux_len) (ZkStage::aux_vars, e4e7f03c whir/zk.rs:187-189); the pad row above keeps aux_len
            // off a power of two for s >= 1 (stage 0's 16,544 is not one either)
            uint256 av;
            while ((1 << av) < auxLen) ++av;
            require(seeds + main + aux <= 1 << domain && q < 1 << 16);
            if (domain > TWO_ADICITY) revert Domain(domain);
            packed[s] = domain | (q << 32) | (seeds << 64) | (main << 96) | (aux << 128) | (carried << 160) | (rem << 192)
                | (av << 224);
            prevAux = aux;
            prevSeeds = seeds;
            rem -= FOLD;
        }
        (G0, G1, G2, G3) = (packed[0], packed[1], packed[2], packed[3]);
    }

    /// @dev The claim layout the segments read (ZkCellLayout, zk_mask.rs:132-153) is the one ZkGkrClaims rebuilds the GKR claims
    ///      in: the jagged mask at 940, the virtual leaves after it (ZkGkrClaims.VIRTUAL), the first GKR round after those
    ///      (ZkGkrClaims.FIRST), and the blinds at the cell after the last GKR round (`end`).
    function _checkLayout(Params memory p) private pure {
        if (p.jaggedOffset != LAYOUT_JAGGED || C.VIRTUAL != LAYOUT_VIRTUAL) revert Layout();
        if (C.FIRST != LAYOUT_VIRTUAL + VIRTUAL_LEAF_CELLS * EF_DIM) revert Layout();
        if (EF_DIM * GKR_MASK_DEGREE != 25 || LAYER_MASK_CELLS * EF_DIM != 20) revert Layout(); // ZkGkrClaims.round's strides
        (, uint256 end) = C.round(C.Shape(p.gkrI, p.maxLogRows, p.gkrBsd), p.gkrI + p.maxLogRows);
        if (p.blindOffset != end) revert Layout();
    }

    function geo(uint256 s) public view returns (Geo memory g) {
        uint256 w = s == 0 ? G0 : s == 1 ? G1 : s == 2 ? G2 : G3;
        g.domain = w & 0xffffffff;
        g.queries = (w >> 32) & 0xffffffff;
        g.seeds = (w >> 64) & 0xffffffff;
        g.main = (w >> 96) & 0xffffffff;
        g.aux = (w >> 128) & 0xffffffff;
        g.carried = (w >> 160) & 0xffffffff;
        g.mainVars = (w >> 192) & 0xffffffff;
        g.auxVars = w >> 224;
    }

    // ---------------------------------------------------------------- the carried layout

    /// @dev final sumcheck (FOLD x 3 EF), then the PoW witnesses: `folding_pow` (5 per round stage, the final stage's 4, the
    ///      gamma* grind, the last of 20: e4e7f03c whir/zk.rs:1236, 1528) and `final_pow`
    uint256 internal constant RAW = 0;
    uint256 internal constant POW_WITNESSES = 5 * (N - 1) + FOLD + 1 + 1;
    uint256 internal constant RAW_BYTES = FOLD * 60 + 4 * POW_WITNESSES;

    function _masksAt() internal pure returns (uint256) {
        return RAW_BYTES;
    }

    function _comAt() internal pure returns (uint256) {
        return RAW_BYTES + 20 * N;
    }

    function _oodAnsAt() internal pure returns (uint256) {
        return _comAt() + 32 * (N - 1);
    }

    function _spAt() internal view returns (uint256) {
        return _oodAnsAt() + 20 * OOD * (N - 2);
    }

    function _lmAt() internal view returns (uint256) {
        return _spAt() + 20 * LSH;
    }

    function _commonBytes() internal view returns (uint256) {
        return _lmAt() + 40;
    }

    /// @dev Stage s's record size and, inside it, its parts.
    function _recBytes(uint256 s) internal view returns (uint256) {
        Geo memory nx = geo(s + 1);
        return 40 + 20 * FOLD + OOD * 20 * (1 + nx.mainVars + nx.auxVars) + geo(s).queries * 24;
    }

    function _recAt(uint256 s) internal view returns (uint256 at) {
        at = _commonBytes();
        for (uint256 u; u < s; ++u) {
            at += _recBytes(u);
        }
    }

    function _headBytes() internal view returns (uint256) {
        return GKR_CARRY + 20 * (4 + L) + 20 + 20 * D + 20;
    }

    // ---------------------------------------------------------------- reading and writing

    /// @dev The packed element at byte `at` of a carry.
    function _c(bytes calldata c, uint256 at) internal pure returns (uint256 e) {
        assembly ("memory-safe") {
            e := shr(96, calldataload(add(c.offset, at)))
        }
    }

    /// @dev The 4-byte big-endian unit at `at`.
    function _f(bytes calldata c, uint256 at) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := shr(224, calldataload(add(c.offset, at)))
        }
    }

    function _h(bytes calldata c, uint256 at) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            h := calldataload(add(c.offset, at))
        }
    }

    /// @dev A writer over `out` (allocated with 32 bytes of slack): each call stores at the cursor and returns the next cursor.
    function _alloc(uint256 n) internal pure returns (bytes memory out, uint256 cur) {
        out = new bytes(n + 32);
        assembly ("memory-safe") {
            mstore(out, n)
            cur := add(out, 32)
        }
    }

    function _put(uint256 cur, uint256 e) internal pure returns (uint256) {
        assembly ("memory-safe") {
            mstore(cur, shl(96, e))
        }
        return cur + 20;
    }

    function _put4(uint256 cur, uint256 v) internal pure returns (uint256) {
        assembly ("memory-safe") {
            mstore(cur, shl(224, v))
        }
        return cur + 4;
    }

    function _copy(uint256 cur, bytes calldata c, uint256 at, uint256 n) internal pure returns (uint256) {
        assembly ("memory-safe") {
            calldatacopy(cur, add(c.offset, at), n)
        }
        return cur + n;
    }

    function _end(bytes memory out, uint256 cur) internal pure {
        uint256 want;
        assembly ("memory-safe") {
            want := add(add(out, 32), mload(out))
        }
        if (cur != want) revert BadCtx();
    }

    // ---------------------------------------------------------------- the pieces of a stage

    /// @dev The generator of the 2^k domain (k <= 24).
    function _gen(uint256 k) internal pure returns (uint256 g) {
        if (k > TWO_ADICITY) revert Domain(k);
        g = G24;
        for (uint256 i = k; i < 24; ++i) {
            g = mulmod(g, g, P);
        }
    }

    function _bpow(uint256 x, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        while (e != 0) {
            if (e & 1 == 1) r = mulmod(r, x, P);
            x = mulmod(x, x, P);
            e >>= 1;
        }
    }

    /// @dev The FOLD rounds of a WHIR sumcheck (whir/zk.rs:1180-1215): per round, c0 + (c0 + c1 + c2) == claim, observe the three
    ///      coefficients, the folding PoW, sample r, claim = c0 + c1 r + c2 r^2. Polynomials in packet form at d[at:], the PoW
    ///      witnesses (4-byte units) at pw[powAt:]. Returns the new claim; the challenges go to `gamma`.
    function _sumcheck(
        uint256 t,
        uint256 stage,
        bytes calldata d,
        uint256 at,
        uint256 claim,
        bytes calldata pw,
        uint256 powAt,
        uint256[] memory gamma
    ) internal view returns (uint256) {
        for (uint256 v; v < FOLD; ++v) {
            uint256 o = at + 60 * v;
            uint256 c0 = S.ef(d, o);
            uint256 c1 = S.ef(d, o + 20);
            uint256 c2 = S.ef(d, o + 40);
            if (K.eadd(K.eadd(c0, c0), K.eadd(c1, c2)) != claim) revert Sumcheck(stage, v);
            T.observeCalldata(t, d, o, 15);
            if (!T.checkWitnessCanonical(t, FOLD_POW, _f(pw, powAt + 4 * v))) revert Pow(5 * stage + v);
            uint256 r = T.sampleExt(t);
            gamma[v] = r;
            claim = K.eadd(c0, K.emul(r, K.eadd(c1, K.emul(c2, r))));
        }
        return claim;
    }

    /// @dev eq_lsb(gamma) for FOLD = 4 challenges: entry r = Π_k (bit k of r ? gamma_k : 1 - gamma_k).
    function _eq16(uint256[] memory g) internal pure returns (uint256[] memory e) {
        e = new uint256[](WIDTH);
        e[0] = 1;
        for (uint256 k; k < FOLD; ++k) {
            uint256 h = 1 << k;
            uint256 gk = g[k];
            for (uint256 x; x < h; ++x) {
                uint256 v = e[x];
                uint256 hi = K.emul(v, gk);
                e[x + h] = hi;
                e[x] = K.esub(v, hi);
            }
        }
    }

    /// @dev Σ_b e[b]·row[b], row b being the packet-form element at d[at + 20 b:] (a folded leaf: 16 x 5 felts, element b at
    ///      felts 5b..5b+4, the coefficient of 1 first).
    function _foldLeaf(bytes calldata d, uint256 at, uint256[] memory e) internal pure returns (uint256) {
        return M.dotCalldata(e, d, at, WIDTH);
    }

    /// @dev 1 - a - b + 2ab: eq of two points in one variable.
    function _eq1(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 ab = K.emul(a, b);
        return K.eadd(K.esub(K.esub(1, a), b), K.eadd(ab, ab));
    }

    /// @dev X·e in the extension (X^5 = 1 - X^2): (c4, c0, c1 - c4, c2, c3).
    function _xmul(uint256 e) internal pure returns (uint256 r) {
        uint256 c4 = e >> 128;
        uint256 c1 = (e >> 32) & 0xffffffff;
        r = c4 | ((e & 0xffffffff) << 32) | (addmod(c1, P - c4, P) << 64) | (((e >> 64) & 0xffffffff) << 96)
            | (((e >> 96) & 0xffffffff) << 128);
    }

    /// @dev The mask weights U_s (`add_mask_weights`, whir/zk.rs:221-241) folded by e = eq_lsb(gamma_s): coordinate 0 has weight
    ///      1 on every row, coordinate 1 the row's popcount. Returns (Σ_b e[b], Σ_b e[b]·popcount(b)).
    function _maskFold(uint256[] memory e) internal pure returns (uint256 s0, uint256 s1) {
        for (uint256 b; b < WIDTH; ++b) {
            s0 = K.eadd(s0, e[b]);
            uint256 pc = (b & 1) + ((b >> 1) & 1) + ((b >> 2) & 1) + ((b >> 3) & 1);
            s1 = K.eadd(s1, K.emulBase(e[b], pc));
        }
    }

    /// @inheritdoc IZkStage
    function shape() external view returns (bytes32) {
        return SHAPE;
    }
}
