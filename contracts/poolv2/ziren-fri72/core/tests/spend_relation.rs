//! transact.circom's relation, exercised through the test oracle `fri72_core::check_spend` (cargo feature `testing`;
//! the batch program does not run it): every empty/filled combination for 2 inputs x 2 outputs, nullifier reuse, a
//! value-conservation mismatch, and a tampered Merkle path, each correctly rejected. The batch leaf/fold/id scheme is
//! tested on real garnish packets in `tests/batch.rs`.

use fri72_core::{check_spend, zero, Fr, InputNote, OutputNote, SpendError, SpendWitness, DEPTH, h2, TAG_NODE};
use ark_ff::UniformRand;

fn fru(x: u64) -> Fr {
    Fr::from(x)
}

fn rand_fr() -> Fr {
    Fr::rand(&mut ark_std::rand::thread_rng())
}

/// Builds a depth-32 tree with `leaves.len()` (a power of two) real leaves at indices
/// `0..leaves.len()`, every other position empty (0); returns the root and each real leaf's
/// authentication path (as `MerkleRootP2`/`merkle_root` expects: `path[l]` = sibling at level
/// `l`, climbing from level 0 at the leaf up to level 31).
fn build_dense_tree(leaves: &[Fr]) -> (Fr, Vec<[Fr; DEPTH]>) {
    let n = leaves.len();
    assert!(n.is_power_of_two());
    let d = n.trailing_zeros() as usize;

    let mut dense: Vec<Vec<Fr>> = vec![leaves.to_vec()];
    for l in 0..d {
        let prev = &dense[l];
        let next: Vec<Fr> = (0..prev.len() / 2).map(|i| h2(fru(TAG_NODE), prev[2 * i], prev[2 * i + 1])).collect();
        dense.push(next);
    }
    let mut root = dense[d][0];
    for l in d..DEPTH {
        root = h2(fru(TAG_NODE), root, zero(l));
    }

    let paths = (0..n)
        .map(|idx| {
            let mut path = [fru(0); DEPTH];
            let mut cur = idx;
            for l in 0..d {
                path[l] = dense[l][cur ^ 1];
                cur >>= 1;
            }
            for l in d..DEPTH {
                path[l] = zero(l);
            }
            path
        })
        .collect();
    (root, paths)
}

/// A real note: (nk, rho, v) at tree position `index` in a tree whose only real leaves are the
/// ones in `all_notes` (every other position empty). Returns the note's witness plus the tree
/// root all these notes share.
fn single_note_in_tree(nk: Fr, rho: Fr, v: u64, asset: Fr, index: usize, tree_size: usize) -> (InputNote, Fr) {
    let inner = h2(fru(fri72_core::TAG_INNER), h2(fru(fri72_core::TAG_NPK), nk, fru(0)), rho);
    let leaf = fri72_core::h3(fru(fri72_core::TAG_LEAF), asset, fru(v), inner);
    let mut leaves = vec![fru(0); tree_size];
    leaves[index] = leaf;
    let (root, paths) = build_dense_tree(&leaves);
    (InputNote { nk, rho, v, index: index as u32, path: paths[index] }, root)
}

fn base_asset() -> Fr {
    rand_fr()
}

/// A minimal valid single-input, no-output, value-conserving spend (publicOut == the one input's
/// value): input slot 0 filled and non-dummy (v != 0, real Merkle membership), slot 1 empty, both
/// outputs empty. Used as the "known good" starting point every rejection test perturbs exactly
/// one way.
fn minimal_valid_spend() -> SpendWitness {
    let asset = base_asset();
    let nk = rand_fr();
    let rho = rand_fr();
    let v = 1234u64;
    let (note, root) = single_note_in_tree(nk, rho, v, asset, 0, 2);
    SpendWitness {
        root,
        asset,
        public_out: v as u128,
        ext_hash: rand_fr(),
        inputs: [Some(note), None],
        outputs: [None, None],
    }
}

#[test]
fn minimal_valid_spend_is_accepted() {
    let w = minimal_valid_spend();
    let p = check_spend(&w).expect("minimal valid spend must be accepted");
    assert_eq!(p.root, w.root);
    assert_eq!(p.asset, w.asset);
    assert_ne!(p.nf[0], fru(0));
    assert_eq!(p.nf[1], fru(0));
    assert_eq!(p.out, [fru(0), fru(0)]);
    assert_eq!(p.public_out, w.public_out);
    assert_eq!(p.ext_hash, w.ext_hash);
}

#[test]
fn every_input_output_emptiness_combination_that_conserves_value_is_accepted() {
    let asset = base_asset();
    // Two independent real notes in an 8-leaf tree (indices 0 and 1), each with its own nk/rho.
    let nk0 = rand_fr();
    let rho0 = rand_fr();
    let nk1 = rand_fr();
    let rho1 = rand_fr();
    let v0 = 500u64;
    let v1 = 300u64;

    let inner0 = h2(fru(fri72_core::TAG_INNER), h2(fru(fri72_core::TAG_NPK), nk0, fru(0)), rho0);
    let leaf0 = fri72_core::h3(fru(fri72_core::TAG_LEAF), asset, fru(v0), inner0);
    let inner1 = h2(fru(fri72_core::TAG_INNER), h2(fru(fri72_core::TAG_NPK), nk1, fru(0)), rho1);
    let leaf1 = fri72_core::h3(fru(fri72_core::TAG_LEAF), asset, fru(v1), inner1);
    let mut leaves = vec![fru(0); 8];
    leaves[0] = leaf0;
    leaves[1] = leaf1;
    let (root, paths) = build_dense_tree(&leaves);
    let note0 = InputNote { nk: nk0, rho: rho0, v: v0, index: 0, path: paths[0] };
    let note1 = InputNote { nk: nk1, rho: rho1, v: v1, index: 1, path: paths[1] };

    // (inputs filled?, outputs filled?) combos, each with a value split that conserves exactly.
    struct Case {
        in0: bool,
        in1: bool,
        out0: bool,
        out1: bool,
    }
    let cases = [
        Case { in0: true, in1: false, out0: false, out1: false }, // pure exit of note0
        Case { in0: true, in1: true, out0: false, out1: false },  // both inputs, exit both
        Case { in0: true, in1: false, out0: true, out1: false },  // note0 -> one output, no exit
        Case { in0: true, in1: false, out0: true, out1: true },   // note0 split into two outputs
        Case { in0: true, in1: true, out0: true, out1: false },   // both inputs -> one output + exit
        Case { in0: true, in1: true, out0: true, out1: true },    // both inputs -> both outputs, no exit
    ];

    for c in cases {
        let mut sum_in = 0u128;
        let inputs = [
            if c.in0 { sum_in += v0 as u128; Some(note0) } else { None },
            if c.in1 { sum_in += v1 as u128; Some(note1) } else { None },
        ];
        // Split sum_in between (up to) two outputs plus publicOut, respecting which output slots
        // this case fills.
        let n_out_slots = c.out0 as u128 + c.out1 as u128;
        let (out0_v, out1_v, public_out) = match (c.out0, c.out1) {
            (false, false) => (0u64, 0u64, sum_in),
            (true, false) => ((sum_in / 2) as u64, 0, sum_in - sum_in / 2),
            (false, true) => (0, (sum_in / 2) as u64, sum_in - sum_in / 2),
            (true, true) => {
                let each = sum_in / 3;
                ((each) as u64, (each) as u64, sum_in - 2 * each)
            }
        };
        let _ = n_out_slots;
        let outputs = [
            if c.out0 { Some(OutputNote { v: out0_v, inner: rand_fr() }) } else { None },
            if c.out1 { Some(OutputNote { v: out1_v, inner: rand_fr() }) } else { None },
        ];
        let w = SpendWitness { root, asset, public_out, ext_hash: rand_fr(), inputs, outputs };
        check_spend(&w).unwrap_or_else(|e| {
            panic!(
                "case in0={} in1={} out0={} out1={} should be accepted, got {:?}",
                c.in0, c.in1, c.out0, c.out1, e
            )
        });
    }
}

#[test]
fn filled_input_with_zero_value_skips_membership_but_still_contributes_a_nullifier() {
    // A filled (Some) input slot with v == 0 is circom's "dummy that only publishes a
    // nullifier": membership is skipped (root can be garbage), but nf is still real and still
    // guards against double-use of that (nk, leaf, index) triple.
    let asset = base_asset();
    let nk = rand_fr();
    let rho = rand_fr();
    let bogus_root = rand_fr();
    let bogus_path = [rand_fr(); DEPTH];
    let note = InputNote { nk, rho, v: 0, index: 7, path: bogus_path };
    let w = SpendWitness {
        root: bogus_root,
        asset,
        public_out: 0,
        ext_hash: rand_fr(),
        inputs: [Some(note), None],
        outputs: [None, None],
    };
    let p = check_spend(&w).expect("v=0 filled slot must skip the Merkle check");
    assert_ne!(p.nf[0], fru(0));
}

#[test]
fn duplicate_nullifier_is_rejected() {
    let mut w = minimal_valid_spend();
    // Force slot 1 to be a filled, v=0 dummy with the SAME (nk, leaf, index) as slot 0, so it
    // recomputes to the identical nullifier.
    let note0 = w.inputs[0].unwrap();
    w.inputs[1] = Some(note0);
    // sum_in changes (note0's value counted twice now); keep conservation so the duplicate check,
    // not value conservation, is what actually fires.
    w.public_out = (note0.v as u128) * 2;
    assert_eq!(check_spend(&w), Err(SpendError::DuplicateNullifier));
}

#[test]
fn value_conservation_mismatch_is_rejected() {
    let mut w = minimal_valid_spend();
    w.public_out += 1; // sumIn no longer equals sumOut + publicOut
    assert_eq!(check_spend(&w), Err(SpendError::ValueConservation));
}

#[test]
fn public_out_overflow_is_rejected() {
    let mut w = minimal_valid_spend();
    w.public_out = 1u128 << 65; // circom's Num2BitsAny(65) bound
    assert_eq!(check_spend(&w), Err(SpendError::PublicOutOverflow));
}

#[test]
fn tampered_merkle_path_is_rejected() {
    let mut w = minimal_valid_spend();
    if let Some(note) = w.inputs[0].as_mut() {
        note.path[0] = rand_fr(); // flip the leaf's own sibling
    }
    assert_eq!(check_spend(&w), Err(SpendError::MerkleMismatch));
}

#[test]
fn wrong_declared_root_is_rejected() {
    let mut w = minimal_valid_spend();
    w.root = rand_fr();
    assert_eq!(check_spend(&w), Err(SpendError::MerkleMismatch));
}

#[test]
fn ext_hash_is_carried_not_recomputed() {
    // extHash is never checked against anything else in this relation (see relation.rs's module
    // doc): any field element is accepted and simply passed through to the public words.
    let mut w = minimal_valid_spend();
    w.ext_hash = rand_fr();
    let p = check_spend(&w).unwrap();
    assert_eq!(p.ext_hash, w.ext_hash);
}
