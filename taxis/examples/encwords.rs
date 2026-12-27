//! The two header words a seed's statement sets (the unknown count and the remainder's chunking), without encrypting
//! anything: a gate pins its words once, and a seed whose statement encodes to another size gets a share the gate refuses.
//!
//! cargo run --release --example encwords -- <groth16_vk.bin> <statement.json>
use ark_bls12_381::Fr;
use tacit_taxis::enc::Builder;
use tacit_taxis::g16_bls::{encode, p_big};
use tacit_taxis::sp1::{try_public_from_json, vk_from_gnark_bin};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let vk = vk_from_gnark_bin(&std::fs::read(&a[1]).expect("the vk file")).expect("the sealed key");
    let public = try_public_from_json(&std::fs::read_to_string(&a[2]).expect("the statement")).expect("five public inputs");
    let mut b = Builder::<Fr>::new(p_big(), 8);
    encode(&mut b, &vk, &public, None);
    let (system, _) = b.finish();
    let core = system.core().len();
    let jr = (1..=12).rev().find(|j| core % j == 0).unwrap();
    println!("unknowns {} core {} jr {}", system.n, core, jr);
}
