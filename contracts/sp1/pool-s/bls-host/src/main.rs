//! Proves a frozen pool S guest ELF (BridgeGate's relay or mint program) on a witness stream, through our BLS12-381 port of
//! SP1's Groth16 wrap, and writes what BridgeGate's verifier (`BridgeSP1Verifier`) takes: the public values and the
//! gnark proof, plus the five public inputs.
//!
//!   pool-s-bls-host vkey     <elf> <sha256>
//!   pool-s-bls-host execute  <elf> <sha256> <file.stream> [--expect <pv.hex>]
//!   pool-s-bls-host groth16  <elf> <sha256> <file.stream> <out dir> [--expect <pv.hex>]
//!
//! The ELF's sha256 must be the one given (contracts/sp1/pool-s/elf-vkey-pin.json). Stream format: per item a tag byte then
//! the value: 0 = Vec<u8> (u32 LE length, bytes), 1 = u64 LE, 2 = u32 LE, 3 = u8; each item is one `stdin.write` of that
//! type, as the guests' `io::read::<T>()` calls consume it (the same decoder as contracts/ziren/pool-s/sp1-exec).
//!
//! Proving needs SP1_CIRCUIT_MODE=dev and the phase2-wrap ceremony's five files in ~/.sp1/circuits/<wrap vk prefix>-groth16-dev.
//! The proof nonce is left at its default, zero: `BridgeSP1Verifier.verifyProof` fixes public input 4 at 0.

use sha2::{Digest, Sha256};
use sp1_sdk::blocking::{ProveRequest, Prover, ProverClient};
use sp1_sdk::{Elf, HashableKey, ProvingKey, SP1Stdin};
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args[0].as_str();
    let elf_bytes = std::fs::read(&args[1]).expect("elf");
    assert_eq!(hex(&Sha256::digest(&elf_bytes)), args[2], "the ELF is not the pinned one");
    let elf: &'static [u8] = Box::leak(elf_bytes.into_boxed_slice());
    let expect = args.iter().position(|a| a == "--expect").map(|i| std::fs::read_to_string(&args[i + 1]).unwrap().trim().to_string());
    let c = ProverClient::builder().cpu().build();
    let pk = c.setup(Elf::Static(elf)).expect("setup");
    let vkey = pk.verifying_key().bytes32();
    println!("VKEY {vkey}");
    if mode == "vkey" {
        return;
    }
    let stream = std::fs::read(&args[3]).expect("stream file");
    let (stdin, items) = stdin_of(&stream);
    let t = Instant::now();
    if mode == "execute" {
        let (pv, report) = c.execute(Elf::Static(elf), stdin).run().expect("execute");
        println!("EXECUTE {items} items, {} cycles, exit code {}, {:.1} s", report.total_instruction_count(), report.exit_code, t.elapsed().as_secs_f64());
        assert_eq!(report.exit_code, 0, "the guest aborted");
        println!("PV {}", hex(pv.as_slice()));
        if let Some(want) = expect {
            assert_eq!(hex(pv.as_slice()), want, "public values differ from --expect");
            println!("public values == --expect");
        }
        return;
    }
    assert_eq!(mode, "groth16", "mode: vkey | execute | groth16");
    let out = std::path::PathBuf::from(&args[4]);
    std::fs::create_dir_all(&out).unwrap();
    let p = c.prove(&pk, stdin).groth16().run().expect("prove");
    let secs = t.elapsed().as_secs_f64();
    let pv = hex(p.public_values.as_slice());
    println!("PROVED groth16 in {secs:.1} s; PV {pv}");
    if let Some(want) = &expect {
        assert_eq!(&pv, want, "public values differ from --expect");
        println!("public values == --expect");
    }
    std::fs::write(out.join("proof.json"), serde_json::to_vec(&p).unwrap()).unwrap();
    std::fs::write(out.join("pv.hex"), format!("{pv}\n")).unwrap();
    let g = p.proof.clone().try_as_groth_16().expect("a Groth16 proof");
    std::fs::write(out.join("raw_proof.hex"), format!("{}\n", g.raw_proof)).unwrap();
    let inputs = g.public_inputs.iter().map(|x| format!("\"{x}\"")).collect::<Vec<_>>().join(",");
    std::fs::write(
        out.join("public_inputs.json"),
        format!("{{\"vkey\":\"{vkey}\",\"public_inputs\":[{inputs}],\"groth16_vkey_hash\":\"{}\",\"prove_seconds\":{secs:.1}}}\n", hex(&g.groth16_vkey_hash)),
    )
    .unwrap();
    println!("PUBLIC_INPUTS [{inputs}]");
    match c.verify(&p, pk.verifying_key(), None) {
        Ok(()) => println!("VERIFIED by the SDK"),
        Err(e) => println!("not checked by the SDK: {e}"),
    }
}
