//! Pool v2's slow-mode guest. It reads one batch of spends, each the eight public words and the garnish v2 packet the
//! wallet made for them, checks every packet with the garnish verifier, folds the batch into its id and commits that
//! 32-byte id (`fri72_core::codec::decode_batch`, `fri72_core::prove_batch`). It is given no note secret. The garnish
//! verifier (a port of the on-chain program) and the id scheme live in `fri72-core`, which runs natively under
//! `cargo test` against the real packets, a corpus recorded from the on-chain program and vectors taken from the
//! Solidity contracts; this crate is only the zkVM wrapper: `entrypoint!`, `io::read_vec`, `io::commit_slice`.
//!
//! A malformed batch, or one with a packet the garnish verifier refuses, makes the guest panic: a zkVM guest has no
//! "accept but mark invalid", so no proof exists for such an input.
#![no_main]
zkm_zkvm::entrypoint!(main);

pub fn main() {
    let input = zkm_zkvm::io::read_vec();
    let (ctx, spends) = fri72_core::codec::decode_batch(&input).expect("well-formed batch");
    let result = fri72_core::prove_batch(&ctx, &spends).expect("every spend's garnish packet must verify");
    zkm_zkvm::io::commit_slice(&result.id);
}
