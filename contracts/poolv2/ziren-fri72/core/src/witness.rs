//! TEST ORACLE (cargo feature `testing`), not part of the batch program: transact.circom's
//! `PoolV2Transact(depth=32, nIn=2, nOut=2)` relation re-implemented natively (imperative checks instead of
//! circuit constraints). The batch program no longer takes a witness: it checks each spend's garnish packet
//! (`crate::garnish`). This module stays so the tests can derive a spend's eight public words from its witness
//! (`tests/spend_relation.rs`, and `tests/garnish_packets.rs`, which holds the public words of the real packets to
//! it); `h2`/`h3` are checked against vectors from the deployed Poseidon2 contracts
//! (`tests/live_contract_cross_check.rs`).
//!
//! Gating rules ported exactly from `dapp/circuits/pool-v2/transact.circom`:
//! - An input slot is **empty** iff its public `nf` is 0 (`None` here): contributes `v = 0`, no
//!   nullifier, no leaf, no Merkle check.
//! - A **filled** input slot (`Some`) always recomputes `nf` from a real note witness, but the
//!   Merkle-inclusion check only applies when `v != 0` — a filled slot with `v == 0` is circom's
//!   "dummy that only publishes a nullifier" (comment in transact.circom), and skips membership.
//!   This is gated on `v`, not on emptiness: two *different* conditions, not one.
//! - Two non-empty inputs must have different nullifiers — circom's actual gate (for the one
//!   `(i, j) = (0, 1)` pair nIn=2 has) is "if slot 0 is non-empty, nf[0] != nf[1]", not a
//!   symmetric "if both non-empty"; ports that exact asymmetric gate, not a cleaner-looking
//!   restatement that happens to coincide for nIn=2 but isn't what the circuit (and so Fast
//!   mode's BLS proof) actually constrains.
//! - An output slot is empty iff its public `out` is 0 (`None`); filled recomputes its leaf from
//!   (asset, v, inner).
//! - `extHash` is never independently recomputed from recipient/relayer/memo/etc — this circuit
//!   never even sees those fields (`ShieldedPoolV2.extHashOf` binds them on-chain); it is only
//!   carried as an opaque field element.
//!
//! `nf[i]` and `out[k]` are computed here and returned in `SpendPublic`; the circuit declares them as public
//! inputs and constrains them equal to the same computation.
//!
//! Field-range checks (every word < R): an `Fr` cannot hold an out-of-range value; `fr_from_bytes_be` refuses
//! (does not reduce) a word at or above R, as `Poseidon2Hasher.sol`'s `NotField()` does.

use crate::poseidon2::poseidon2::Poseidon2;
use crate::poseidon2::poseidon2_instance_bls12::{POSEIDON2_BLS_3_PARAMS, POSEIDON2_BLS_4_PARAMS};
use ark_ff::{BigInteger, Field, PrimeField};

pub use crate::Fr;

pub const DEPTH: usize = 32;

pub const TAG_NODE: u64 = 0;
pub const TAG_NPK: u64 = 1;
pub const TAG_INNER: u64 = 2;
pub const TAG_LEAF: u64 = 3;
pub const TAG_NF: u64 = 4;

fn fru(x: u64) -> Fr {
    Fr::from(x)
}

pub fn fr_to_bytes_be(x: &Fr) -> [u8; 32] {
    let v = x.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(&v);
    out
}

/// Error returned by `fr_from_bytes_be` for any of the 32 bytes representing a value >= R.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAField;

/// Parses a big-endian 32-byte word as a field element, rejecting (not silently reducing)
/// anything >= R — the boundary check for raw bytes coming from an untrusted source (the guest's
/// host-supplied witness bytes). `ark_ff::from_be_bytes_mod_order` always reduces; comparing its
/// round-tripped bytes back to the input is the standard canonical-encoding check.
pub fn fr_from_bytes_be(b: &[u8; 32]) -> Result<Fr, NotAField> {
    let x = Fr::from_be_bytes_mod_order(b);
    if fr_to_bytes_be(&x) == *b {
        Ok(x)
    } else {
        Err(NotAField)
    }
}

/// h2(tag, a, b) = Poseidon2_t3([a, b, tag])[0] — checked against the live `Poseidon2Hasher.sol`
/// / `Poseidon2Parts.sol` contracts; see `tests/live_contract_cross_check.rs`.
pub fn h2(tag: Fr, a: Fr, b: Fr) -> Fr {
    Poseidon2::new(&POSEIDON2_BLS_3_PARAMS).permutation(&[a, b, tag])[0]
}

/// h3(tag, a, b, c) = Poseidon2_t4([a, b, c, tag])[0] — checked against the live contracts, same
/// as `h2`.
pub fn h3(tag: Fr, a: Fr, b: Fr, c: Fr) -> Fr {
    Poseidon2::new(&POSEIDON2_BLS_4_PARAMS).permutation(&[a, b, c, tag])[0]
}

/// Root of the empty subtree of height `level` (leaf 0), 0 <= level <= 32. Matches
/// `Poseidon2Climb.zero`/`Poseidon2BLS.zeros()[level]` — checked against the live contract.
pub fn zero(level: usize) -> Fr {
    let mut z = fru(0);
    for _ in 0..level {
        z = h2(fru(TAG_NODE), z, z);
    }
    z
}

/// `MerkleRootP2(32)`: climbs from `leaf` at `index` through `path`, using circom's bit
/// convention — bit 0 of `index` at level 0 is the *leaf's* left/right position, so `path[0]` is
/// the leaf's immediate sibling; bit `l` selects left/right at level `l`.
pub fn merkle_root(leaf: Fr, index: u32, path: &[Fr; DEPTH]) -> Fr {
    let mut cur = leaf;
    for (l, sibling) in path.iter().enumerate() {
        let bit = (index >> l) & 1;
        let (left, right) = if bit == 0 { (cur, *sibling) } else { (*sibling, cur) };
        cur = h2(fru(TAG_NODE), left, right);
    }
    cur
}

fn npk(nk: Fr) -> Fr {
    h2(fru(TAG_NPK), nk, fru(0))
}

fn inner_of(npk: Fr, rho: Fr) -> Fr {
    h2(fru(TAG_INNER), npk, rho)
}

fn leaf_of(asset: Fr, v: u64, inner: Fr) -> Fr {
    h3(fru(TAG_LEAF), asset, fru(v), inner)
}

fn nf_of(nk: Fr, leaf: Fr, index: u32) -> Fr {
    h3(fru(TAG_NF), nk, leaf, fru(index as u64))
}

/// A filled input slot's note witness. `index` is the leaf's position (< 2^32, automatic for a
/// `u32`); `path[l]` is the sibling at level `l`, `path[0]` the leaf's own sibling.
#[derive(Debug, Clone, Copy)]
pub struct InputNote {
    pub nk: Fr,
    pub rho: Fr,
    pub v: u64,
    pub index: u32,
    pub path: [Fr; DEPTH],
}

/// `None` = empty slot (nf forced to 0, no note witness). `Some` = filled: always recomputes a
/// real note's npk/inner/leaf/nf; the Merkle check inside additionally requires `v != 0`.
pub type InputSlot = Option<InputNote>;

/// A filled output slot's note witness: `inner` is the sender's private choice (computed off-circuit
/// from the recipient's npk); a wrong one only burns the sender's own value.
#[derive(Debug, Clone, Copy)]
pub struct OutputNote {
    pub v: u64,
    pub inner: Fr,
}

/// `None` = empty slot (out forced to 0).
pub type OutputSlot = Option<OutputNote>;

/// The private-plus-declared witness for one spend (one `transact.circom` instance).
#[derive(Debug, Clone, Copy)]
pub struct SpendWitness {
    pub root: Fr,
    pub asset: Fr,
    /// `exit + fee` on the real contract path; < 2^65 (circom's `Num2BitsAny(65)`).
    pub public_out: u128,
    /// Carried, never recomputed from recipient/relayer/memo/etc (see module doc).
    pub ext_hash: Fr,
    pub inputs: [InputSlot; 2],
    pub outputs: [OutputSlot; 2],
}

/// The circuit's eight public words, in `ShieldedPoolV2._spend`'s exact order:
/// `[root, asset, nf0, nf1, out0, out1, publicOut, extHash]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendPublic {
    pub root: Fr,
    pub asset: Fr,
    pub nf: [Fr; 2],
    pub out: [Fr; 2],
    pub public_out: u128,
    pub ext_hash: Fr,
}

impl SpendPublic {
    pub fn to_words(&self) -> [Fr; 8] {
        [
            self.root,
            self.asset,
            self.nf[0],
            self.nf[1],
            self.out[0],
            self.out[1],
            fr_from_u128(self.public_out),
            self.ext_hash,
        ]
    }
}

fn fr_from_u128(x: u128) -> Fr {
    let hi = fru((x >> 64) as u64);
    let lo = fru(x as u64);
    let two_pow_64 = fru(2).pow([64u64]);
    hi * two_pow_64 + lo
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendError {
    /// `public_out >= 2^65` (circom's `Num2BitsAny(65)` on `publicOut`).
    PublicOutOverflow,
    /// Slot 0 is filled and `nf[0] == nf[1]`.
    DuplicateNullifier,
    /// A filled input slot has `v != 0` and its recomputed Merkle root != the declared `root`.
    MerkleMismatch,
    /// `sumIn != sumOut + publicOut`.
    ValueConservation,
}

/// Checks one spend's witness against transact.circom's relation and returns its public words.
/// `v` for every filled note is a `u64`, so the circuit's `< 2^64` range checks are enforced by
/// the type itself; likewise every `Fr` field is already < R by construction (see module doc).
pub fn check_spend(w: &SpendWitness) -> Result<SpendPublic, SpendError> {
    if w.public_out >= (1u128 << 65) {
        return Err(SpendError::PublicOutOverflow);
    }

    let mut nf = [fru(0); 2];
    let mut sum_in: u128 = 0;
    for i in 0..2 {
        if let Some(note) = &w.inputs[i] {
            let leaf = leaf_of(w.asset, note.v, inner_of(npk(note.nk), note.rho));
            nf[i] = nf_of(note.nk, leaf, note.index);
            if note.v != 0 && merkle_root(leaf, note.index, &note.path) != w.root {
                return Err(SpendError::MerkleMismatch);
            }
            sum_in += note.v as u128;
        }
    }

    // circom's actual gate for the (i=0, j=1) pair: if slot 0 is non-empty, nf[0] != nf[1].
    if w.inputs[0].is_some() && nf[0] == nf[1] {
        return Err(SpendError::DuplicateNullifier);
    }

    let mut out = [fru(0); 2];
    let mut sum_out: u128 = 0;
    for k in 0..2 {
        if let Some(o) = &w.outputs[k] {
            out[k] = leaf_of(w.asset, o.v, o.inner);
            sum_out += o.v as u128;
        }
    }

    if sum_in != sum_out + w.public_out {
        return Err(SpendError::ValueConservation);
    }

    Ok(SpendPublic { root: w.root, asset: w.asset, nf, out, public_out: w.public_out, ext_hash: w.ext_hash })
}

