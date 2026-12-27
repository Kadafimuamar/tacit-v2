// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IZkStage} from "./IZkStage.sol";
import {ZkField as K} from "./lib/ZkField.sol";
import {ZkTranscript as T} from "./lib/ZkTranscript.sol";
import {ZkSumcheck as S} from "./lib/ZkSumcheck.sol";
import {ZkPoly} from "./lib/ZkPoly.sol";

/// @title ZkGkrStage (slot S1)
/// @notice The rounds of the masked LogUp-GKR of the c7e7058 zk shrink verifier: `verify_logup_gkr_zk_host`
///         (crates/pcs/src/shard_level/row_gkr/zk.rs:607-769) up to, not including, the leaf reconstruction and the opening
///         observations (:770-788), which need the chip openings and run in S2. Spec: docs/zk-stages-spec/gkr.md sections 1-3.
///
///         In order: the grinding witness (`check_witness_canonical`, GKR_GRINDING_BITS = 22, crates/pcs/src/logup_gkr.rs:30;
///         whir/grind.rs:174-188), alpha and the beta seeds, the circuit output (two nonzero denominators, n0/d0 + n1/d1 = 0: the
///         shrink machine has no public-value buses, gkr.md 3.8; checked as n0·d1 + n1·d0 = 0, the same set since d0·d1 != 0),
///         z0, then R = I + L rounds of a degree-5 masked sumcheck (ZkSumcheck) with the per-round lambda, rho (nonzero), the
///         claimed sum lambda·masked_n + masked_d, r'[0] not in {0, 1}, the round's four values and its line challenge.
///
///         Each round leaves a claim on the mask cells (round_claim_function, zk.rs:388-408) that the hiding WHIR opening binds;
///         its value (residue minus the claim function's constant) is computed here and carried, with what its weights are made
///         of (lambda, rho, line, r'), to the later stages.
///
///         `data` (packet order, see e2e/zk/zkwire.py `jagged`): circuit output numerator[2], denominator[2]; per round
///         numerator_0, numerator_1, denominator_0, denominator_1, the sumcheck (m_k polynomials of 6 coefficients, claimed_sum,
///         point[m_k], eval); then the grinding witness (one field). The logup evaluations, between the rounds and the witness
///         in the file, belong to S2. Fields are canonical (the stream checks every field unit below p before any stage runs).
///
///         `ctx` in: S0's output, the transcript then 64 bytes (the root-digest and main-commitment felts). Out: the transcript,
///         the same 64 bytes,
///         then the carry, every extension element as 20 bytes (the packed `ZkField` form, coefficient i at bits 32i):
///         alpha, seeds[BSD], masked_n, masked_d, point[I + L] (the final point: interaction coordinates then row coordinates),
///         then per round k: lambda, rho, line, value, r'[m_k] (newest challenge first, the native `point_and_eval.0` order).
contract ZkGkrStage is IZkStage {
    uint256 internal constant P = 0x7f000001;
    uint256 public constant GRINDING_BITS = 22;
    uint256 public constant DEGREE = 5;

    uint256 public immutable I;
    uint256 public immutable L;
    uint256 public immutable BSD;
    bytes32 internal immutable SHAPE;

    error BadSegment();
    error BadData();
    error Grinding();
    error OutputDenominator();
    error OutputBalance();
    error Degenerate(uint256 round);

    /// @param iVars `num_interaction_variables` of the shard's chips (shard_level/zk.rs:82-85)
    /// @param maxLogRows the machine's max_log_row_count (RECURSION_MAX_LOG_ROW_COUNT)
    /// @param betaSeedDim zk_verifier.rs:177-183
    constructor(uint256 iVars, uint256 maxLogRows, uint256 betaSeedDim) {
        // zk.rs:630-632 (I != 0); L >= 2 keeps the virtual leaves out of the leaf link, gkr.md 3.4; the mask layout must fit
        // the 2^14-cell region (zk_mask.rs:147-152), which the layout end below checks.
        require(iVars != 0 && maxLogRows >= 2 && iVars + maxLogRows <= 32 && betaSeedDim <= 8);
        I = iVars;
        L = maxLogRows;
        BSD = betaSeedDim;
        require(layoutEnd() <= 16384);
        SHAPE = keccak256(abi.encode(bytes32("zk-shape-s1"), iVars, maxLogRows, betaSeedDim));
    }

    function rounds() public view returns (uint256) {
        return I + L;
    }

    /// @notice gkr_round_variables (zk_mask.rs:122-128): 1..I+1, then I+1..I+L-1.
    function variables(uint256 k) public view returns (uint256) {
        return k <= I ? k + 1 : k;
    }

    /// @notice ZkCellLayout::new (zk_mask.rs:132-154) with DIM 5: the first GKR sumcheck mask is at 1275.
    function layoutEnd() public view returns (uint256 at) {
        at = 1275;
        for (uint256 k; k < I + L; ++k) {
            at += 25 * variables(k) + 20;
        }
    }

    function dataBytes() public view returns (uint256 n) {
        n = 4 * 20 + 4;
        for (uint256 k; k < I + L; ++k) {
            n += 20 * (4 + 7 * variables(k) + 2);
        }
    }

    function carryBytes() public view returns (uint256 n) {
        n = 20 * (1 + BSD + 2 + I + L);
        for (uint256 k; k < I + L; ++k) {
            n += 20 * (4 + variables(k));
        }
    }

    struct St {
        uint256 t;
        uint256 mn;
        uint256 md;
        uint256 cd; // the constant of offset_d; offset_n's constant is always zero
        uint256 scale;
        uint256 out; // write pointer into the carry
        uint256[] point;
    }

    function run(bytes32, uint256 segment, bytes calldata ctx, bytes calldata data)
        external
        view
        returns (bytes memory next)
    {
        if (segment != 0) revert BadSegment();
        if (data.length != dataBytes()) revert BadData();
        (uint256 t, uint256 used) = T.load(ctx);
        if (ctx.length != used + 64) revert BadSegment();

        bytes memory saved;
        uint256 carry = carryBytes();
        St memory st;
        st.t = t;

        // T1-T2: the grinding witness, the last field of the data
        uint256 witness = S.f(data, data.length - 4);
        if (witness >= P || !T.checkWitnessCanonical(t, GRINDING_BITS, witness)) revert Grinding();

        bytes memory c = new bytes(carry);
        st.out = _ptr(c);
        // T3-T4
        _put(st, T.sampleExt(t));
        for (uint256 i; i < BSD; ++i) {
            _put(st, T.sampleExt(t));
        }
        // C3-C7, T5-T6
        {
            uint256 n0 = S.ef(data, 0);
            uint256 n1 = S.ef(data, 20);
            uint256 d0 = S.ef(data, 40);
            uint256 d1 = S.ef(data, 60);
            if (d0 == 0 || d1 == 0) revert OutputDenominator();
            if (K.eadd(K.emul(n0, d1), K.emul(n1, d0)) != 0) revert OutputBalance();
            T.observeCalldata(t, data, 0, 20);
            uint256 z0 = T.sampleExt(t);
            st.point = new uint256[](1);
            st.point[0] = z0;
            st.mn = K.eadd(n0, K.emul(K.esub(n1, n0), z0));
            st.md = K.eadd(d0, K.emul(K.esub(d1, d0), z0));
        }
        st.scale = 1;
        // the final point and masked values go before the rounds in the carry: leave their room
        uint256 head = st.out;
        st.out += 20 * (2 + I + L);

        uint256 pos = 80;
        for (uint256 k; k < I + L; ++k) {
            pos = _round(st, data, pos, k);
        }
        require(pos == data.length - 4);

        // the head: masked_n, masked_d, the final point
        uint256 tail = st.out;
        st.out = head;
        _put(st, st.mn);
        _put(st, st.md);
        for (uint256 i; i < I + L; ++i) {
            _put(st, st.point[i]);
        }
        require(tail == _ptr(c) + carry);

        saved = T.save(t);
        next = bytes.concat(saved, ctx[used:used + 64], c);
    }

    function _round(St memory st, bytes calldata data, uint256 pos, uint256 k) private view returns (uint256) {
        uint256 t = st.t;
        uint256 m = variables(k);
        uint256 lambda = T.sampleExt(t);
        uint256 rho = T.sampleExt(t);
        if (rho == 0) revert Degenerate(k);
        (uint256[] memory r, uint256 fin, uint256 nextAt) =
            S.verify(t, data, pos + 80, m, DEGREE, K.eadd(K.emul(lambda, st.mn), st.md));
        if (r[0] == 0 || r[0] == 1) revert Degenerate(k);

        uint256 n0 = S.ef(data, pos);
        uint256 n1 = S.ef(data, pos + 20);
        uint256 d0 = S.ef(data, pos + 40);
        uint256 d1 = S.ef(data, pos + 60);
        uint256 value;
        {
            // residue = final - scale·eq(r', point)·(lambda(n0 d1 + n1 d0) + d0 d1)   (zk.rs:734-736, 383-386)
            uint256 comb = K.eadd(K.emul(lambda, K.eadd(K.emul(n0, d1), K.emul(n1, d0))), K.emul(d0, d1));
            uint256 residue = K.esub(fin, K.emul(K.emul(st.scale, ZkPoly.eq(r, st.point)), comb));
            // the claim function's constant: 2^-m (lambda·0 + offset_d.constant)   (zk.rs:394-401)
            value = K.esub(residue, K.emulBase(st.cd, K.inv(1 << m)));
        }
        T.observeCalldata(t, data, pos, 20);
        uint256 line = T.sampleExt(t);
        _put(st, lambda);
        _put(st, rho);
        _put(st, line);
        _put(st, value);
        for (uint256 i; i < m; ++i) {
            _put(st, r[i]);
        }

        st.mn = K.eadd(n0, K.emul(K.esub(n1, n0), line));
        st.md = K.eadd(d0, K.emul(K.esub(d1, d0), line));
        st.scale = 1;
        st.cd = 0;
        st.point = _nextPoint(r, line, k);
        if (k == I) {
            // virtual_leaves (zk.rs:171-191) scaled by z_s = line: offset_d gains the constant z_s·(1 - eq(z_c, 1))
            uint256 rest = 1;
            for (uint256 i = 2; i < r.length; ++i) {
                rest = K.emul(rest, K.esub(1, r[i]));
            }
            uint256 eq1 = K.emul(r[1], rest);
            st.cd = K.emul(line, K.esub(1, eq1));
            st.scale = K.esub(1, line);
        }
        return nextAt;
    }

    /// @dev next_point (zk.rs:414-429).
    function _nextPoint(uint256[] memory r, uint256 line, uint256 k) private view returns (uint256[] memory p) {
        uint256 m = r.length;
        if (k < I) {
            p = new uint256[](m + 1);
            for (uint256 i; i < m; ++i) {
                p[i] = r[i];
            }
            p[m] = line;
        } else if (k == I) {
            // (r' || line)[1..=I] || r'[0]
            p = new uint256[](I + 1);
            for (uint256 i; i < I; ++i) {
                p[i] = r[i + 1];
            }
            p[I] = r[0];
        } else {
            p = new uint256[](m + 1);
            for (uint256 i; i < I; ++i) {
                p[i] = r[i];
            }
            p[I] = line;
            for (uint256 i = I; i < m; ++i) {
                p[i + 1] = r[i];
            }
        }
    }

    function _ptr(bytes memory b) private pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := add(b, 32)
        }
    }

    /// @dev Write a packed extension element as 20 bytes (its low 160 bits).
    function _put(St memory st, uint256 e) private pure {
        uint256 o = st.out;
        assembly ("memory-safe") {
            // keep the 12 bytes after the slot: read-modify-write the word
            let w := mload(o)
            mstore(o, or(shl(96, e), and(w, 0xffffffffffffffffffffffff)))
        }
        st.out = o + 20;
    }

    /// @inheritdoc IZkStage
    function shape() external view returns (bytes32) {
        return SHAPE;
    }
}
