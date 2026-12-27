//! Native, non-zkVM core of pool v2's slow-mode guest.
//!
//! The batch program (`relation::prove_batch`) is given, for every spend, the eight public words and the garnish v2
//! packet the wallet made for them. It checks each packet with `garnish::verify`, a Rust port of the on-chain garnish
//! program, then commits the batch id: the leaf, fold and id scheme of `DualMode.sol`'s `publish`/`idFor`. It is never
//! given a note secret. `codec` is the byte layout of the guest's input.
//!
//! `fields` and `poseidon2` (see `poseidon2::poseidon2`'s own header) are vendored verbatim from
//! HorizenLabs/poseidon2 @ 055bde3f4782731ba5f5ce5888a440a94327eaf3, the exact commit
//! `tools/pool-v2/p2ref/fetch.sh` pins and `contracts/poolv2/src/Poseidon2BLS.sol`'s own header
//! says it was generated from. The batch program uses only the field type of `fields`.
//!
//! Cargo feature `testing` (the tests turn it on; the guest does not): `witness`, a native re-implementation of
//! transact.circom's `PoolV2Transact(32, 2, 2)` that the tests use as an oracle for a spend's public words, and the
//! `poseidon2` it hashes with. `h2`/`h3` there were checked against vectors taken from the
//! `Poseidon2Hasher.sol`/`Poseidon2Parts.sol` contracts; see `tests/live_contract_cross_check.rs`.
//! Cargo feature `count` adds operation counters to `garnish` for cost estimates.

pub mod fields;

/// The BLS12-381 scalar field.
pub type Fr = fields::bls12::FpBLS12;

pub mod codec;
pub mod garnish;
pub mod relation;

pub use relation::*;

#[cfg(feature = "testing")]
pub mod merkle_tree;
#[cfg(feature = "testing")]
pub mod poseidon2;
#[cfg(feature = "testing")]
pub mod utils;
#[cfg(feature = "testing")]
pub mod witness;
#[cfg(feature = "testing")]
pub use witness::*;
