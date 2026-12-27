//! Runs the slow-mode guest natively and in Ziren's executor on a batch of `n` real spends, checks both commit the
//! same `id`, and prints cycles. A spend is eight public words and the garnish v2 packet made for them; they are read
//! from a folder of `job-N.pub` (the words, 512 hex characters) and `job-N.bin` (the packet) files, N from 0 up, by
//! default the real packets of `contracts/poolv2/test/fixtures/garnish`. The batch takes them in order and starts
//! again from job 0 when `n` is larger than the folder (the batch program accepts a repeated spend). This host makes
//! no packet: the wallet's prover does (`contracts/poolv2/garnish`).
//!
//! `--prove <dir>` also proves the batch (compressed) and writes what OPSuccinct's `export_fixture shrink` takes:
//! `proof.bin`, `program.elf`, `public_values.bin`, plus `batch.json` ({chainId, hardened72, pool, leaves};
//! `hardened72` is the verifier address, the key name the slow-mode tests read) so `DualModeRealTest`
//! (`test/slow/DualModeReal.t.sol`) can drive `publish` from such a run. `--ctx <verifier hex> <pool hex>` replaces the
//! fake 0x11..11/0x22..22 addresses (chain id stays 31337) with real ones, e.g. a deployment's CREATE2 predictions.
//!
//! Usage: `cargo run --release -- [n, default 1] [--packets <dir>] [--prove <dir>] [--shard-batch n --shard-log l]
//! [--ctx <verifier hex> <pool hex>]`.

use std::path::PathBuf;
use std::time::Instant;
use zkm_sdk::{include_elf, HashableKey, ProverClient, ZKMStdin};

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a String> {
    args.iter().position(|a| a == name).map(|i| &args[i + 1])
}

fn addr20(hex_str: &str) -> [u8; 20] {
    let h = hex_str.trim_start_matches("0x");
    assert_eq!(h.len(), 40, "address must be 20 bytes");
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

const ELF: &[u8] = include_elf!("fri72-guest");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = args.iter().position(|a| a == "--prove").map(|i| PathBuf::from(&args[i + 1]));
    let n: usize = args.first().filter(|a| a.chars().all(|c| c.is_ascii_digit())).map(|s| s.parse().unwrap()).unwrap_or(1);
    let ctx_at = args.iter().position(|a| a == "--ctx");

    let packets = arg(&args, "--packets")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/fixtures/garnish")));
    let jobs = load_jobs(&packets);
    assert!(!jobs.is_empty(), "no job-0.pub / job-0.bin in {}", packets.display());

    let ctx = match ctx_at {
        Some(i) => fri72_core::BatchContext { chain_id: 31337, verifier_addr: addr20(&args[i + 1]), pool_addr: addr20(&args[i + 2]) },
        None => fri72_core::BatchContext { chain_id: 31337, verifier_addr: [0x11; 20], pool_addr: [0x22; 20] },
    };
    let spends: Vec<fri72_core::Spend> = (0..n)
        .map(|i| {
            let (pub_words, packet) = &jobs[i % jobs.len()];
            fri72_core::Spend { pub_words: *pub_words, packet }
        })
        .collect();
    let bytes = fri72_core::codec::encode_batch(&ctx, &spends);
    let native = fri72_core::prove_batch(&ctx, &spends).expect("every packet of the folder verifies with its public words");

    let mut stdin = ZKMStdin::new();
    stdin.write_vec(bytes.clone());

    let client = ProverClient::new();
    let t = Instant::now();
    let (out, report) = client.execute(ELF, &stdin).run().unwrap();
    assert_eq!(out.as_slice(), &native.id[..], "Ziren's guest commits the same id as the native core");
    let total = report.total_instruction_count();
    println!(
        "n = {n}: input {} bytes, {total} cycles ({:.1}M per spend), executed in {:.1} s, id = 0x{}",
        bytes.len(),
        total as f64 / n as f64 / 1e6,
        t.elapsed().as_secs_f64(),
        hex(&native.id)
    );

    if let Some(dir) = &dir {
        std::fs::create_dir_all(dir).unwrap();
        let (pk, vk) = client.setup(ELF);
        let mut stdin = ZKMStdin::new();
        stdin.write_vec(bytes);
        let t = Instant::now();
        let mut request = client.prove(&pk, stdin).compressed();
        if let Some(b) = arg(&args, "--shard-batch") {
            request = request.shard_batch_size(b.parse().unwrap());
        }
        if let Some(l) = arg(&args, "--shard-log") {
            request = request.shard_size(1 << l.parse::<usize>().unwrap());
        }
        let proof = request.run().unwrap();
        let secs = t.elapsed().as_secs_f64();
        client.verify(&proof, &vk).unwrap();
        proof.save(dir.join("proof.bin")).unwrap();
        std::fs::write(dir.join("public_values.bin"), proof.public_values.as_slice()).unwrap();
        std::fs::write(dir.join("program.elf"), ELF).unwrap();
        std::fs::write(dir.join("id.hex"), format!("0x{}\n", hex(&native.id))).unwrap();
        let leaves_json: Vec<String> = native.leaves.iter().map(|l| format!("\"0x{}\"", hex(l))).collect();
        let batch_json = format!(
            "{{\"chainId\":{},\"hardened72\":\"0x{}\",\"pool\":\"0x{}\",\"leaves\":[{}]}}\n",
            ctx.chain_id,
            hex(&ctx.verifier_addr),
            hex(&ctx.pool_addr),
            leaves_json.join(",")
        );
        std::fs::write(dir.join("batch.json"), batch_json).unwrap();
        println!("  proved the batch of {n} (compressed) in {secs:.0} s; program key {}", vk.bytes32());
    }
}

/// The spends of a folder: `job-N.pub` (eight public words as 512 hex characters) and `job-N.bin` (the packet), N from 0
/// up to the first missing pair.
fn load_jobs(dir: &std::path::Path) -> Vec<([[u8; 32]; 8], Vec<u8>)> {
    let mut jobs = Vec::new();
    loop {
        let n = jobs.len();
        let (Ok(text), Ok(packet)) =
            (std::fs::read_to_string(dir.join(format!("job-{n}.pub"))), std::fs::read(dir.join(format!("job-{n}.bin"))))
        else {
            return jobs;
        };
        let text = text.trim();
        assert_eq!(text.len(), 512, "job-{n}.pub must be eight 32-byte words in hex");
        let mut pub_words = [[0u8; 32]; 8];
        for (i, word) in pub_words.iter_mut().enumerate() {
            for (k, byte) in word.iter_mut().enumerate() {
                let at = 2 * (32 * i + k);
                *byte = u8::from_str_radix(&text[at..at + 2], 16).unwrap();
            }
        }
        jobs.push((pub_words, packet));
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
