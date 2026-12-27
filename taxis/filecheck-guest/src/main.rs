//! The Taxis file-check program: what a maker proves about its share's file.
//!
//! It reads one job (`taxis_filecheck_core::Job`: the public values, the maker's secret and its five sums), runs the
//! statement on it, and makes public the digest of the public values and what the statement gave out. It stops without
//! a proof if the job is not one or the statement does not hold. The statement, and what a checker does with what this
//! makes public, is in `taxis_filecheck_core` and `tacit_taxis::filecheck`.
#![no_main]
sp1_zkvm::entrypoint!(main);

use taxis_filecheck_core::{bls, run, Job};

pub fn main() {
    let bytes = sp1_zkvm::io::read_vec();
    let job = Job::<ark_bls12_381::Fr>::from_bytes(&bytes).expect("a job");
    let out = run(&job, bls::key).expect("the statement holds");
    sp1_zkvm::io::commit_slice(&out);
}
