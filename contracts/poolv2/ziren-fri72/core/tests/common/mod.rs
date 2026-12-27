//! The real garnish v2 packets of `contracts/poolv2/test/fixtures/garnish/`, as `test/FastGarnish.t.sol` reads them:
//! `job-N.pub` is the eight public words as 512 hex characters, `job-N.bin` the packet, and `fast-N.bin` a 512-byte
//! BLS proof followed by job N's packet.
#![allow(dead_code)]

use std::path::PathBuf;

pub struct Job {
    pub name: String,
    pub pub_words: [[u8; 32]; 8],
    pub packet: Vec<u8>,
}

pub fn fixtures() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/fixtures/garnish"))
}

fn pub_words(n: usize) -> [[u8; 32]; 8] {
    let text = std::fs::read_to_string(fixtures().join(format!("job-{n}.pub"))).expect("job-N.pub");
    let bytes = hex::decode(text.trim()).expect("hex");
    assert_eq!(bytes.len(), 256, "job-{n}.pub is eight words");
    let mut words = [[0u8; 32]; 8];
    for (i, w) in words.iter_mut().enumerate() {
        w.copy_from_slice(&bytes[32 * i..32 * i + 32]);
    }
    words
}

/// Job N of the folder (`job-N.pub` + `job-N.bin`).
pub fn job(n: usize) -> Job {
    let packet = std::fs::read(fixtures().join(format!("job-{n}.bin"))).expect("job-N.bin");
    Job { name: format!("job-{n}"), pub_words: pub_words(n), packet }
}

/// Every packet of the folder with its public words: the jobs in order, then the packets inside the `fast-N.bin`
/// files. Panics on a file it cannot place, so a packet added to the folder is never skipped silently.
pub fn all_packets() -> Vec<Job> {
    let mut jobs = Vec::new();
    let mut fast = Vec::new();
    let mut names: Vec<String> =
        std::fs::read_dir(fixtures()).expect("fixtures folder").map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    for name in &names {
        if let Some(n) = name.strip_prefix("job-").and_then(|s| s.strip_suffix(".bin")) {
            jobs.push(job(n.parse().expect("job number")));
        } else if let Some(n) = name.strip_prefix("fast-").and_then(|s| s.strip_suffix(".bin")) {
            let n: usize = n.parse().expect("job number");
            let proof = std::fs::read(fixtures().join(name)).unwrap();
            assert!(proof.len() > 512, "{name} is a BLS proof and a packet");
            fast.push(Job { name: format!("fast-{n}"), pub_words: pub_words(n), packet: proof[512..].to_vec() });
        } else {
            assert!(name.starts_with("job-") && name.ends_with(".pub"), "unknown fixture file {name}");
        }
    }
    assert!(jobs.len() >= 3, "the folder holds at least jobs 0 to 2");
    jobs.extend(fast);
    jobs
}

/// The three packets of `tests/fixtures/garnish-job0-*.bin`, made for job 0's public words by a prover that cheats in
/// one place (`tests/garnish_variants.sh`), in the order `tests/garnish_differential.py` numbers them (3, 4, 5).
pub const VARIANTS: [&str; 3] = ["bad-tail", "root-low-byte", "fri-root-low-byte"];

pub fn variant(name: &str) -> Job {
    let path = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")).join(format!("garnish-job0-{name}.bin"));
    Job { name: name.to_string(), pub_words: pub_words(0), packet: std::fs::read(path).expect("tests/fixtures/garnish-job0-*.bin") }
}

/// The calldata of the packets the recorded corpus edits: jobs 0 to 2, then the three variants.
pub fn corpus_packets() -> Vec<Vec<u8>> {
    (0..3).map(job).chain(VARIANTS.iter().map(|v| variant(v))).map(|j| calldata(&j)).collect()
}

/// The calldata the on-chain program is given: the public words, then the packet.
pub fn calldata(job: &Job) -> Vec<u8> {
    let mut out = job.pub_words.concat();
    out.extend_from_slice(&job.packet);
    out
}

/// Splits calldata of at least 256 bytes back into the public words and the packet.
pub fn split(calldata: &[u8]) -> ([[u8; 32]; 8], &[u8]) {
    let mut words = [[0u8; 32]; 8];
    for (i, w) in words.iter_mut().enumerate() {
        w.copy_from_slice(&calldata[32 * i..32 * i + 32]);
    }
    (words, &calldata[256..])
}
