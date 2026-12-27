//! Proves `taxis-filecheck` (`../filecheck-guest`).
//!
//! Build it with the lock file beside it, and in no other way: `cargo build --release --locked` (it needs Go: the
//! Groth16 prover is gnark, built in). The manifest names the SDK of our BLS12-381 port of SP1 6.2.4 at one commit, the
//! one the gate's program key is pinned under (`../gate/mainnet-pin.json`), and `Cargo.lock` holds every other crate.
//! It sets no proof nonce, so the proof's nonce is 0.
//! It gives every thread of the prover a stack of 256 MiB (`THREAD_STACK`): SP1's own 2 MiB is too little at a lock's
//! real size.
//!
//! `vkey <program.elf>` prints the program's key, the value a `CHECK_VKEY` pin names.
//! `prove <program.elf> <job.bin> <proof.bin>` makes the one kind of proof a maker gives out: SP1's Groth16 proof on
//! BLS12-381, under the ceremony's sealed key, as the 512 bytes `tacit_taxis::checked::check_proof` and the on-chain
//! verifier of that key take (A, B and C, each coordinate a 64-byte word). It prints the program's key after `VKEY`.
//! It needs `SP1_CIRCUIT_MODE=dev` and the ceremony's three files (`groth16_circuit.bin`, `groth16_pk.bin`,
//! `groth16_vk.bin`) in `~/.sp1/circuits/<wrap vk prefix>-groth16-dev`: with that folder missing SP1 builds a key of its
//! own there, and a proof under any key but the sealed one is refused here and not written.
//!
//! Why that kind and no other. The statement is proved about the maker's coins and its share's scalar, and the other
//! makers must learn nothing of them from the proof (`tacit_taxis::filecheck`). A Groth16 proof is zero-knowledge:
//! gnark draws two fresh scalars for every proof and blinds A and B with them, so the three points say nothing of the
//! witness, which here is the SP1 proof underneath. The SP1 proofs (core, compressed, shrink, wrap) are not: SP1 6.2.4
//! masks nothing, a core proof carries evaluations of the run's trace, and each proof above carries evaluations of the
//! trace of a verifier of the one below. So this tool writes no SP1 proof to a file of the maker's choosing, and
//! `job.bin` (the maker's secret) and everything the prover writes while it runs (the inner proofs, gnark's witness in
//! the temporary folder) stay on a machine the maker controls and destroys.
//!
//! The maker keeps `proof.bin` where it keeps its file, and gives the gate its SHA-256 with the checked share
//! (`TaxisSeatGate.shareChecked`). Nothing here verifies a proof for a checker: `taxis check-share` does (the proof
//! under the draw's `CHECK_VKEY` for exactly the checked share's public values, then the whole file), natively,
//! without this tool or SP1. A maker runs it on its own share before it sends it.
use anyhow::{anyhow, bail, ensure, Result};
use sp1_sdk::{
    blocking::{ProveRequest, Prover, ProverClient},
    Elf, HashableKey, ProvingKey, SP1Stdin,
};

/// The stack every thread the prover starts gets, in bytes. SP1 6.2.4 names no stack size for its threads (rayon's and
/// tokio's), so each takes std's default of 2 MiB, and at a lock's real size the core prover overruns that: in its
/// LogUp-GKR trace generation a rayon worker that waits for half of a join takes another such job and runs it on top
/// of its own stack, and these nest. The process then dies with SIGSEGV and no message, at a minute that differs from
/// run to run (after 42 minutes and after 7 in the two runs that showed it, on 128 threads). std reads
/// `RUST_MIN_STACK` once, when the first thread is started, so `main` sets it before anything else and every thread
/// started after that gets this much. It is address space and not memory: a stack is committed only as deep as its
/// thread goes. A larger value already in the environment is kept.
const THREAD_STACK: usize = 256 << 20;

/// sha256 of the ceremony's sealed verifying key, `tools/bridge/ceremony/groth16_vk.bin` (`tacit_taxis::sp1::SEALED_VK_SHA256`)
const SEALED_VK_SHA256: &str = "bee8798789a88ad622117d9732f976b22cb4518ca2effcbbdc3a447648c0d850";

fn program(path: &str) -> Result<Elf> {
    Ok(Elf::Static(Box::leak(std::fs::read(path)?.into_boxed_slice())))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The 512 bytes of a proof from gnark's raw encoding of it (`Proof.WriteRawTo` on BLS12-381, 484 bytes): A (x, y), B
/// (x.c1, x.c0, y.c1, y.c0) and C (x, y) uncompressed, 48 bytes a coordinate, then no commitments (a zero count) and
/// the point at infinity in the place of their proof of knowledge. Each coordinate becomes a 64-byte word, and B's
/// are put in the order c0, c1. No point is decoded here: the checker's reader does that (`sp1::proof_from_eip2537`).
fn eip2537(raw: &[u8]) -> Result<Vec<u8>> {
    ensure!(raw.len() == 484, "gnark's raw BLS12-381 Groth16 proof is 484 bytes, this one has {}", raw.len());
    ensure!(raw[384..388] == [0; 4] && raw[388] == 0x40 && raw[389..].iter().all(|b| *b == 0), "the proof carries commitments: not a plain Groth16 proof");
    ensure!([0usize, 96, 288].iter().all(|at| raw[*at] >> 5 == 0), "a point of the proof is not in gnark's uncompressed form");
    let mut out = Vec::with_capacity(512);
    for at in [0usize, 48, 144, 96, 240, 192, 288, 336] {
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&raw[at..at + 48]);
    }
    Ok(out)
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    ensure!(s.len() % 2 == 0 && s.is_ascii(), "not hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| anyhow!("not hex"))).collect()
}

fn main() -> Result<()> {
    // first of all, while this is the only thread (see THREAD_STACK)
    if std::env::var("RUST_MIN_STACK").ok().and_then(|v| v.parse::<usize>().ok()).map_or(true, |v| v < THREAD_STACK) {
        std::env::set_var("RUST_MIN_STACK", THREAD_STACK.to_string());
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let client = ProverClient::builder().cpu().build();
    match args[..] {
        ["vkey", elf] => {
            let pk = client.setup(program(elf)?).map_err(|e| anyhow!("setup: {e}"))?;
            println!("{}", pk.verifying_key().bytes32());
        }
        ["prove", elf, job, out] => {
            ensure!(std::env::var("SP1_CIRCUIT_MODE").as_deref() == Ok("dev"), "set SP1_CIRCUIT_MODE=dev, with the ceremony's files in ~/.sp1/circuits/<wrap vk prefix>-groth16-dev");
            let pk = client.setup(program(elf)?).map_err(|e| anyhow!("setup: {e}"))?;
            let mut stdin = SP1Stdin::new();
            stdin.write_vec(std::fs::read(job)?);
            let proof = client.prove(&pk, stdin).groth16().run().map_err(|e| anyhow!("prove: {e}"))?;
            client.verify(&proof, pk.verifying_key(), None).map_err(|e| anyhow!("the proof made does not verify: {e}"))?;
            let g = proof.proof.try_as_groth_16_ref().ok_or_else(|| anyhow!("the prover gave another kind of proof than Groth16"))?;
            ensure!(hex(&g.groth16_vkey_hash) == SEALED_VK_SHA256, "the Groth16 key in the circuit folder is not the ceremony's sealed key (its sha256 is {}): nothing is written", hex(&g.groth16_vkey_hash));
            std::fs::write(out, eip2537(&unhex(&g.raw_proof)?)?)?;
            println!("VKEY {}", pk.verifying_key().bytes32());
        }
        _ => bail!("vkey <elf> | prove <elf> <job.bin> <proof.bin>"),
    }
    Ok(())
}
