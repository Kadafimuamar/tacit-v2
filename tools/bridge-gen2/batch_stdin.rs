//! Writes the input of the bridge's batch guest (contracts/ziren/pool-s/batch): the bincode `ZKMStdin` that `prove_dump` takes.
//!
//!   batch_stdin <out stdin.bin> (<vk.bin> <compressed.bin> <public values, hex file>)...     1 to 256 statements
//!
//! Each statement is one compressed Ziren proof as `prove_dump <elf> <stdin> <dir>` leaves it (`vk.bin`, `compressed.bin`) and the
//! values that program committed. The guest reads the count, then for each statement the program key (eight u32) and the SHA-256
//! of the committed values, and checks each proof as a deferred proof; this writes exactly those items, in the order given, and
//! prints what the guest will fold: each statement's key and value hash. An example of the `zkm-prover` crate, like `exec_dump.rs`:
//! copy it into `crates/prover/examples/`.
use zkm_core_executor::ZKMReduceProof;
use zkm_core_machine::io::ZKMStdin;
use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress;
use zkm_primitives::io::ZKMPublicValues;
use zkm_prover::{HashableKey, ZKMVerifyingKey};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert!(a.len() >= 5 && (a.len() - 2) % 3 == 0, "batch_stdin <out> (<vk.bin> <compressed.bin> <pv.hex>)...");
    let n = (a.len() - 2) / 3;
    assert!(n <= 256, "a batch holds 1 to 256 statements");
    let mut stdin = ZKMStdin::new();
    stdin.write(&(n as u32));
    let mut proofs = Vec::new();
    for i in 0..n {
        let vk: ZKMVerifyingKey = bincode::deserialize(&std::fs::read(&a[2 + 3 * i]).expect("read vk.bin")).expect("decode vk.bin");
        let proof: ZKMReduceProof<KoalaBearPoseidon2Compress> =
            bincode::deserialize(&std::fs::read(&a[3 + 3 * i]).expect("read compressed.bin")).expect("decode compressed.bin");
        let text = std::fs::read_to_string(&a[4 + 3 * i]).expect("read public values");
        let values = hex::decode(text.trim().trim_start_matches("0x")).expect("public values are hex");
        let key = vk.hash_u32();
        let digest: [u8; 32] = ZKMPublicValues::from(&values).hash().as_slice().try_into().expect("a 32-byte hash");
        stdin.write(&key);
        stdin.write(&digest);
        let key_bytes: Vec<u8> = key.iter().flat_map(|w| w.to_be_bytes()).collect();
        println!("STATEMENT {i} key 0x{} values_sha256 0x{}", hex(&key_bytes), hex(&digest));
        proofs.push((proof, vk.vk));
    }
    for (proof, vk) in proofs {
        stdin.write_proof(proof, vk);
    }
    std::fs::write(&a[1], bincode::serialize(&stdin).expect("encode stdin")).expect("write stdin");
    println!("BATCH_STDIN statements={n} out={}", a[1]);
}
