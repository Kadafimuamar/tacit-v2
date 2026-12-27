// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IZkStage} from "./IZkStage.sol";
import {ZkField as K} from "./lib/ZkField.sol";
import {ZkTranscript as T} from "./lib/ZkTranscript.sol";
import {ZkSumcheck as S} from "./lib/ZkSumcheck.sol";
import {ZkJagged as J} from "./lib/ZkJagged.sol";

/// @title ZkReductionStage (slot S3)
/// @notice The opening's commitment bindings and the masked jagged reduction of the c7e7058 zk shrink verifier:
///         1. `main_original_commitment == main_commitment` and `preprocessed_original_commitment == 0` (zk_verifier.rs:276-277);
///         2. C6: root_felts(bundle.commit root) == main_commitment, root_felts(r) the eight LE words of
///            keccak("ziren-keccak-root-felts-v1" || r), each reduced mod p (zk_verifier.rs:341-351, shrink/compact.rs:256-260,
///            shrink/suites.rs:22);
///         3. C13: the preceding (preprocessed) commitment is the key's root (zk_verifier.rs:435-439, shrink/zk.rs:146-151);
///         4. T1 z_col (ncv extension samples, jagged_zk.rs:383-384); C17 the cross-bind Σ eq(z_col, k)·open_k == Σ eq(z_col, k)·y_k
///            (jagged_pcs.rs:1250-1292); T2 rho_J, C18 rho_J != 0 (jagged_zk.rs:387-392);
///         5. `verify_jagged_reduction_zk` (jagged_sumcheck.rs:186-349): C21 q_at_z == 0; t = Σ eq(z_col, k)·open_k; per round
///            observe the coefficients interpolated from p(0), p(1), p(2) (:84-99), C24 p0 + p1 == claim, sample r_i, claim = p(r_i)
///            (:101-111); C25 eval_point == the r_i. Spec: docs/zk-stages-spec/opening.md 2 (T1-T3), 3 (C6-C26), 4.2.
///
///         The geometry checks (C5, C7-C12, C14-C16, C19, C20, C22, C23, C26, C31) read only shape numbers and run when the
///         verifier is generated (e2e/zk/zkjagged.py); the constructor takes their outcome. `w(z*)` is not computed here: S4 binds
///         it through the jagged-eval sumcheck (see ZkJaggedEvalStage).
///
///         `data` (packet order): reduction rounds (D x 3 extension elements), eval_point (D), q_at_z; y_per_chip (C); the bundle's
///         commitment root (32 bytes); the preceding commitment root (32); main_original_commitment (8 felts);
///         preprocessed_original_commitment (8 felts).
///
///         `ctx` in: S2's output (transcript, main commitment felts (32 bytes), GKR carry, S2 tail, opened values per chip prep
///         then main). Out: the transcript, the main commitment root (32 bytes), the GKR carry and S2 tail as they came, then
///         z_col (ncv), rho_J, z* (D) and the reduction's final claim (20-byte packed extension elements).
contract ZkReductionStage is IZkStage {
    uint256 internal constant HALF = 0x3f800001; // 1/2 mod p
    bytes internal constant ROOT_DOMAIN = "ziren-keccak-root-felts-v1";

    uint256 public immutable L;
    uint256 public immutable GKR_CARRY;
    bytes32 public immutable PREP_ROOT;
    uint256 public immutable CHIPS;
    /// @dev chip c's (prep width, main width) at bits [32c, 32c + 32): prep << 16 | main
    uint256 internal immutable WIDTHS;
    uint256 public immutable PADS0;
    uint256 public immutable PADS1;
    uint256 public immutable SUM_P;
    uint256 public immutable SUM_W;
    uint256 public immutable COLUMNS;
    uint256 public immutable COL_VARS;
    uint256 public immutable D;
    bytes32 internal immutable SHAPE;

    error BadSegment();
    error BadData();
    error MainOriginal();
    error PrepOriginal();
    error Commitment();
    error Preceding();
    error CrossBind();
    error Degenerate();
    error QAtZ();
    error Round(uint256 i);
    error Point(uint256 i);

    /// @param prep, main the machine's chips (name order) preprocessed and main widths; every chip has both (zkjagged.py)
    /// @param pads the padding column counts of the preprocessed and the main round
    constructor(
        uint256 maxLogRows,
        uint256 gkrCarry,
        bytes32 prepRoot,
        uint256[] memory prep,
        uint256[] memory main,
        uint256[2] memory pads,
        uint256 colVars,
        uint256 logDense
    ) {
        require(prep.length == main.length && prep.length != 0 && prep.length <= 8);
        uint256 w;
        uint256 sp;
        uint256 sw;
        for (uint256 c; c < prep.length; ++c) {
            require(prep[c] != 0 && main[c] != 0 && prep[c] < 1 << 16 && main[c] < 1 << 16);
            w |= ((prep[c] << 16) | main[c]) << (32 * c);
            sp += prep[c];
            sw += main[c];
        }
        uint256 cols = sp + pads[0] + sw + pads[1];
        // ncv = log2(np2(C)) (jagged_zk.rs:378-379)
        require(cols <= 1 << colVars && (colVars == 0 || cols > 1 << (colVars - 1)));
        require(logDense != 0 && logDense <= 32);
        L = maxLogRows;
        GKR_CARRY = gkrCarry;
        PREP_ROOT = prepRoot;
        CHIPS = prep.length;
        WIDTHS = w;
        PADS0 = pads[0];
        PADS1 = pads[1];
        SUM_P = sp;
        SUM_W = sw;
        COLUMNS = cols;
        COL_VARS = colVars;
        SHAPE = keccak256(abi.encode(bytes32("zk-shape-s3"), maxLogRows, gkrCarry, prepRoot, keccak256(abi.encodePacked(prep)),
            keccak256(abi.encodePacked(main)), pads, colVars, logDense));
        D = logDense;
    }

    function dataBytes(uint256) public view returns (uint256) {
        return 20 * (4 * D + 1) + 20 * COLUMNS + 128;
    }

    function ctxBytes(uint256 transcriptBytes) public view returns (uint256) {
        return transcriptBytes + 32 + GKR_CARRY + 20 * (4 + L) + 20 * (SUM_P + SUM_W);
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data)
        external
        view
        returns (bytes memory next)
    {
        if (segment != 0) revert BadSegment();
        if (data.length != dataBytes(0)) revert BadData();
        (uint256 t, uint256 used) = T.load(ctx);
        if (ctx.length != ctxBytes(used)) revert BadSegment();
        uint256 y = 20 * (4 * D + 1);
        uint256 tail = y + 20 * COLUMNS;
        bytes32 root = bytes32(data[tail:tail + 32]);
        _bindings(ctx[used:used + 32], data[tail:tail + 128]);
        // T1, C17, T2, C18
        uint256[] memory zc = new uint256[](COL_VARS);
        for (uint256 i; i < COL_VARS; ++i) {
            zc[i] = T.sampleExt(t);
        }
        uint256 claim = _crossBind(zc, ctx[used + 32 + GKR_CARRY + 20 * (4 + L):], data[y:tail]);
        uint256 rho = T.sampleExt(t);
        if (rho == 0) revert Degenerate();
        // C21, T3, C24, C25
        if (S.ef(data, 20 * (4 * D)) != 0) revert QAtZ();
        bytes memory out = new bytes(20 * (COL_VARS + 2 + D));
        uint256 o;
        assembly ("memory-safe") {
            o := add(out, 32)
        }
        for (uint256 i; i < COL_VARS; ++i) {
            o = _put(o, zc[i]);
        }
        o = _put(o, rho);
        for (uint256 i; i < D; ++i) {
            uint256 p0 = S.ef(data, 60 * i);
            uint256 p1 = S.ef(data, 60 * i + 20);
            uint256 p2 = S.ef(data, 60 * i + 40);
            // c0 = p0, c1 = -3/2 p0 + 2 p1 - 1/2 p2, c2 = 1/2 p0 - p1 + 1/2 p2 (observe_round_poly_evals)
            uint256 hp0 = K.emulBase(p0, HALF);
            uint256 hp2 = K.emulBase(p2, HALF);
            T.observeExt(t, p0);
            T.observeExt(t, K.esub(K.eadd(p1, p1), K.eadd(K.eadd(p0, hp0), hp2)));
            T.observeExt(t, K.esub(K.eadd(hp0, hp2), p1));
            if (K.eadd(p0, p1) != claim) revert Round(i);
            uint256 r = T.sampleExt(t);
            if (S.ef(data, 60 * D + 20 * i) != r) revert Point(i);
            o = _put(o, r);
            // jagged_eval_round_poly: p0 (r-1)(r-2)/2 - p1 r (r-2) + p2 r (r-1)/2
            uint256 rm1 = K.esub(r, 1);
            uint256 rm2 = K.esub(r, 2);
            claim = K.eadd(
                K.esub(K.emulBase(K.emul(K.emul(p0, rm1), rm2), HALF), K.emul(K.emul(p1, r), rm2)),
                K.emulBase(K.emul(K.emul(p2, r), rm1), HALF)
            );
        }
        _put(o, claim);
        return bytes.concat(T.save(t), root, ctx[used + 32:used + 32 + GKR_CARRY + 20 * (4 + L)], out);
    }

    /// @dev 1-3: the original commitments, C6 and C13. `com` is the main commitment's 8 felts as S0 carried them, `b` the data's
    ///      commitment root, preceding root, main_original_commitment, preprocessed_original_commitment.
    function _bindings(bytes calldata com, bytes calldata b) internal view {
        if (keccak256(b[64:96]) != keccak256(com)) revert MainOriginal();
        if (bytes32(b[96:128]) != 0) revert PrepOriginal();
        bytes32 h = keccak256(bytes.concat(ROOT_DOMAIN, b[0:32]));
        for (uint256 i; i < 8; ++i) {
            uint256 le = uint256(uint8(h[4 * i])) | (uint256(uint8(h[4 * i + 1])) << 8) | (uint256(uint8(h[4 * i + 2])) << 16)
                | (uint256(uint8(h[4 * i + 3])) << 24);
            if (le % K.P != uint32(bytes4(com[4 * i:4 * i + 4]))) revert Commitment();
        }
        if (bytes32(b[32:64]) != PREP_ROOT) revert Preceding();
    }

    /// @dev C17 over the opened values (per chip prep p_c then main w_c, in packet form as S2 hands them on) and the bundle's y (packet form): the
    ///      columns are the preprocessed round (chips in order), its pads, the main round, its pads; a pad's opened value is 0.
    ///      Returns t = Σ eq(z_col, k)·open_k, the reduction's claimed sum.
    function _crossBind(uint256[] memory zc, bytes calldata opened, bytes calldata ys) internal view returns (uint256 sumOpen) {
        uint256[] memory eq = J.eqTable(zc, COLUMNS);
        uint256 sumY;
        for (uint256 k; k < COLUMNS; ++k) {
            sumY = K.eadd(sumY, K.emul(eq[k], S.ef(ys, 20 * k)));
        }
        uint256 kp;
        uint256 km = SUM_P + PADS0;
        uint256 at;
        for (uint256 c; c < CHIPS; ++c) {
            uint256 pw = (WIDTHS >> (32 * c)) & 0xffffffff;
            uint256 p = pw >> 16;
            uint256 w = pw & 0xffff;
            for (uint256 j; j < p; ++j) {
                sumOpen = K.eadd(sumOpen, K.emul(eq[kp++], S.ef(opened, at)));
                at += 20;
            }
            for (uint256 j; j < w; ++j) {
                sumOpen = K.eadd(sumOpen, K.emul(eq[km++], S.ef(opened, at)));
                at += 20;
            }
        }
        if (sumOpen != sumY) revert CrossBind();
    }

    function _put(uint256 o, uint256 e) internal pure returns (uint256) {
        assembly ("memory-safe") {
            let w := mload(o)
            mstore(o, or(shl(96, e), and(w, 0xffffffffffffffffffffffff)))
        }
        return o + 20;
    }

    /// @inheritdoc IZkStage
    function shape() external view returns (bytes32) {
        return SHAPE;
    }
}
