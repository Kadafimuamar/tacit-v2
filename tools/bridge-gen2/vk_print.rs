//! Prints a guest's program key on this runtime: vk_print <vk.bin>   (vk.bin = prove_dump's bincode ZKMVerifyingKey)
use zkm_prover::{HashableKey, ZKMVerifyingKey};

fn main() {
    let path = std::env::args().nth(1).expect("vk_print <vk.bin>");
    let vk: ZKMVerifyingKey = bincode::deserialize(&std::fs::read(path).unwrap()).unwrap();
    println!("bytes32 {}", vk.bytes32());
    println!("hash_u32 {:?}", vk.hash_u32());
}
