//! The gate program's light-client walk, as the program and the redeemer's host run it: `program/src/shared.rs`,
//! included as is. This crate only builds it natively, without the zkVM or a prover, so its tests run anywhere.
#[path = "../../program/src/shared.rs"]
pub mod shared;

/// the handoff without finality, over a chain the tests sign themselves
#[cfg(test)]
mod handoff;
#[cfg(test)]
mod synth;
