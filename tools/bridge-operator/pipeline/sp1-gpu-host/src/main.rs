//! `pool-s-bls-host` (contracts/sp1/pool-s/bls-host) with the long part on a GPU. Same arguments, same output files, same log
//! lines, so `10-sp1-leg.sh` runs unchanged with SP1_HOST set to this binary:
//!
//!   pool-s-gpu-host vkey     <elf> <sha256>
//!   pool-s-gpu-host execute  <elf> <sha256> <file.stream> [--expect <pv.hex>]
//!   pool-s-gpu-host groth16  <elf> <sha256> <file.stream> <out dir> [--expect <pv.hex>]
//!
//! `vkey` and `execute` are bls-host's, on the CPU. `groth16` has three stages:
//!   1. the compressed SP1 proof, by the SDK's `cuda` client: it starts `$HOME/.sp1/bin/sp1-gpu-server` (upstream SP1 v6.2.4's
//!      prebuilt server; the SDK downloads it from the upstream release page when the file is missing) and sends it the program
//!      and the stream. The SDK verifies the proof it gets back before anything else is done with it.
//!   2. shrink and wrap, on the CPU, by the port's own node (`SP1LocalNode::shrink_wrap`): the wrap is where the port differs
//!      from upstream (BLS12-381 outer field), so the server is never asked for more than the compressed proof.
//!   3. the gnark Groth16 proof over BLS12-381 with the ceremony's key, on the CPU: the steps of the port's `run_groth16`
//!      (crates/prover/src/worker/prover/recursion.rs), which also verifies the proof against the ceremony's verifying key.
//! The result is checked by the SDK like bls-host's ("VERIFIED by the SDK").
//!
//! Needs what bls-host needs (SP1_CIRCUIT_MODE=dev, the ceremony's files in ~/.sp1/circuits/<wrap vk prefix>-groth16-dev), an
//! NVIDIA GPU with 24 GB, and libcudart.so.12 on the loader path for the server. The proof nonce stays zero.

use sha2::{Digest, Sha256};
use slop_algebra::{AbstractField, PrimeField, PrimeField32};
use slop_bls12_381::Bls12381Fr;
use sp1_hypercube::{koalabears_to_bn254, SP1WrapProof};
use sp1_primitives::SP1Field;
use sp1_prover::build::try_build_groth16_artifacts_dir;
use sp1_prover::worker::{cpu_worker_builder_with_machine, SP1LocalNodeBuilder};
use sp1_recursion_circuit::{
    machine::SP1ShapedWitnessValues,
    utils::{koalabear_bytes_to_bn254, koalabears_proof_nonce_to_bn254, words_to_bytes},
    witness::{OuterWitness, Witnessable},
};
use sp1_recursion_executor::RecursionPublicValues;
use sp1_recursion_gnark_ffi::Groth16Bn254Prover;
use sp1_sdk::{Elf, HashableKey, ProvingKey, RiscvAir, SP1Proof, SP1ProofWithPublicValues, SP1Stdin, SP1_CIRCUIT_VERSION};
use std::borrow::Borrow;
use std::path::PathBuf;
use std::time::Instant;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn stdin_of(stream: &[u8]) -> (SP1Stdin, usize) {
    let mut s = SP1Stdin::new();
    let (mut i, mut n) = (0usize, 0usize);
    let take = |i: &mut usize, k: usize| {
        let b = &stream[*i..*i + k];
        *i += k;
        b
    };
    while i < stream.len() {
        let tag = take(&mut i, 1)[0];
        match tag {
            0 => {
                let len = u32::from_le_bytes(take(&mut i, 4).try_into().unwrap()) as usize;
                s.write(&take(&mut i, len).to_vec());
            }
            1 => s.write(&u64::from_le_bytes(take(&mut i, 8).try_into().unwrap())),
            2 => s.write(&u32::from_le_bytes(take(&mut i, 4).try_into().unwrap())),
            3 => s.write(&take(&mut i, 1)[0]),
            t => panic!("bad stream tag {t} at byte {}", i - 1),
        }
        n += 1;
    }
    (s, n)
}

/// `vkey` and `execute`: bls-host's code, on the CPU client.
fn on_cpu(mode: &str, elf: &'static [u8], args: &[String], expect: Option<String>) {
    use sp1_sdk::blocking::{Prover, ProverClient};
    let c = ProverClient::builder().cpu().build();
    let pk = c.setup(Elf::Static(elf)).expect("setup");
    println!("VKEY {}", pk.verifying_key().bytes32());
    if mode == "vkey" {
        return;
    }
    let stream = std::fs::read(&args[3]).expect("stream file");
    let (stdin, items) = stdin_of(&stream);
    let t = Instant::now();
    let (pv, report) = c.execute(Elf::Static(elf), stdin).run().expect("execute");
    println!("EXECUTE {items} items, {} cycles, exit code {}, {:.1} s", report.total_instruction_count(), report.exit_code, t.elapsed().as_secs_f64());
    assert_eq!(report.exit_code, 0, "the guest aborted");
    println!("PV {}", hex(pv.as_slice()));
    if let Some(want) = expect {
        assert_eq!(hex(pv.as_slice()), want, "public values differ from --expect");
        println!("public values == --expect");
    }
}

/// `groth16`: GPU compressed proof, then the port's shrink, wrap and Groth16 on the CPU.
async fn on_gpu(elf: &'static [u8], stdin: SP1Stdin, items: usize, out: PathBuf, expect: Option<String>) {
    use sp1_sdk::{ProveRequest, Prover, ProverClient};
    let t = Instant::now();
    let c = ProverClient::builder().cuda().build().await;
    let pk = c.setup(Elf::Static(elf)).await.expect("setup");
    let vk = pk.verifying_key().clone();
    let vkey = vk.bytes32();
    println!("VKEY {vkey}");
    let setup_s = t.elapsed().as_secs_f64();

    // 1. compressed proof on the GPU
    let t1 = Instant::now();
    let compressed = c.prove(&pk, stdin).compressed().await.expect("prove (GPU)");
    let gpu_s = t1.elapsed().as_secs_f64();
    let pv = hex(compressed.public_values.as_slice());
    if let Some(want) = &expect {
        assert_eq!(&pv, want, "public values differ from --expect");
    }
    c.verify(&compressed, &vk, None).expect("the SDK refused the GPU's compressed proof");
    println!("STAGE setup {setup_s:.1} s; compressed proof on the GPU {gpu_s:.1} s ({items} items), verified by the SDK");

    // 2. shrink and wrap on the CPU (the port's BLS12-381 wrap)
    let t2 = Instant::now();
    let node = SP1LocalNodeBuilder::from_worker_client_builder(cpu_worker_builder_with_machine(RiscvAir::machine()))
        .build()
        .await
        .expect("local node");
    let node_s = t2.elapsed().as_secs_f64();
    let t2 = Instant::now();
    let wrap = node.shrink_wrap(&compressed.proof).await.expect("shrink and wrap");
    let wrap_s = t2.elapsed().as_secs_f64();
    println!("STAGE local node {node_s:.1} s; shrink and wrap on the CPU {wrap_s:.1} s");

    // 3. Groth16 over BLS12-381 on the CPU: the port's run_groth16
    let t3 = Instant::now();
    let build_dir = try_build_groth16_artifacts_dir(&wrap.vk, &wrap.proof).await.expect("the Groth16 artifacts");
    let g = tokio::task::spawn_blocking(move || {
        let SP1WrapProof { vk, proof } = wrap;
        let input = SP1ShapedWitnessValues { vks_and_proofs: vec![(vk, proof.clone())], is_complete: true };
        let pv: &RecursionPublicValues<SP1Field> = proof.public_values.as_slice().borrow();
        let vkey_hash = koalabears_to_bn254(&pv.sp1_vk_digest);
        let digest_bytes: [SP1Field; 32] = words_to_bytes(&pv.committed_value_digest).try_into().expect("32 digest bytes");
        let committed_values_digest = koalabear_bytes_to_bn254(&digest_bytes);
        let exit_code = Bls12381Fr::from_canonical_u32(pv.exit_code.as_canonical_u32());
        let proof_nonce = koalabears_proof_nonce_to_bn254(&pv.proof_nonce);
        let vk_root = koalabears_to_bn254(&pv.vk_root);
        let mut witness = OuterWitness::default();
        input.write(&mut witness);
        witness.write_committed_values_digest(committed_values_digest);
        witness.write_vkey_hash(vkey_hash);
        witness.write_exit_code(exit_code);
        witness.write_vk_root(vk_root);
        witness.write_proof_nonce(proof_nonce);
        let prover = Groth16Bn254Prover::new();
        let proof = prover.prove(witness, &build_dir);
        prover
            .verify(
                &proof,
                &vkey_hash.as_canonical_biguint(),
                &committed_values_digest.as_canonical_biguint(),
                &exit_code.as_canonical_biguint(),
                &vk_root.as_canonical_biguint(),
                &proof_nonce.as_canonical_biguint(),
                &build_dir,
            )
            .expect("gnark refused its own Groth16 proof");
        proof
    })
    .await
    .expect("the Groth16 task");
    let g16_s = t3.elapsed().as_secs_f64();
    println!("STAGE groth16 on the CPU {g16_s:.1} s");

    let secs = t.elapsed().as_secs_f64();
    let p = SP1ProofWithPublicValues::new(SP1Proof::Groth16(g.clone()), compressed.public_values.clone(), SP1_CIRCUIT_VERSION.to_string());
    println!("PROVED groth16 in {secs:.1} s; PV {pv}");
    if expect.is_some() {
        println!("public values == --expect");
    }
    std::fs::write(out.join("proof.json"), serde_json::to_vec(&p).unwrap()).unwrap();
    std::fs::write(out.join("pv.hex"), format!("{pv}\n")).unwrap();
    std::fs::write(out.join("raw_proof.hex"), format!("{}\n", g.raw_proof)).unwrap();
    let inputs = g.public_inputs.iter().map(|x| format!("\"{x}\"")).collect::<Vec<_>>().join(",");
    std::fs::write(
        out.join("public_inputs.json"),
        format!(
            "{{\"vkey\":\"{vkey}\",\"public_inputs\":[{inputs}],\"groth16_vkey_hash\":\"{}\",\"prove_seconds\":{secs:.1},\"gpu_compressed_seconds\":{gpu_s:.1},\"shrink_wrap_seconds\":{wrap_s:.1},\"groth16_seconds\":{g16_s:.1}}}\n",
            hex(&g.groth16_vkey_hash)
        ),
    )
    .unwrap();
    println!("PUBLIC_INPUTS [{inputs}]");
    match c.verify(&p, &vk, None) {
        Ok(()) => println!("VERIFIED by the SDK"),
        Err(e) => println!("not checked by the SDK: {e}"),
    }
    // the GPU client and its key close their connections from inside the runtime (their destructors spawn tasks)
    drop(pk);
    drop(c);
    drop(node);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args[0].as_str();
    let elf_bytes = std::fs::read(&args[1]).expect("elf");
    assert_eq!(hex(&Sha256::digest(&elf_bytes)), args[2], "the ELF is not the pinned one");
    let elf: &'static [u8] = Box::leak(elf_bytes.into_boxed_slice());
    let expect = args.iter().position(|a| a == "--expect").map(|i| std::fs::read_to_string(&args[i + 1]).unwrap().trim().to_string());
    if mode == "vkey" || mode == "execute" {
        return on_cpu(mode, elf, &args, expect);
    }
    assert_eq!(mode, "groth16", "mode: vkey | execute | groth16");
    let stream = std::fs::read(&args[3]).expect("stream file");
    let (stdin, items) = stdin_of(&stream);
    let out = PathBuf::from(&args[4]);
    std::fs::create_dir_all(&out).unwrap();
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime").block_on(on_gpu(elf, stdin, items, out, expect));
}
