//! Differential test of `fri72_core::garnish::verify` against the real on-chain garnish program.
//!
//! `tests/fixtures/garnish-differential.txt` holds a corpus of inputs made from the real packets (bit flips in every
//! region of the calldata, truncations, extensions, non-canonical words, wrong nonces, swapped and zeroed siblings and
//! leaves, pairs of those) and from three packets a cheating prover made (`tests/garnish_variants.sh`: a wrong tail,
//! root words that differ from the true root in their low bytes), and, for each, what the pinned runtime
//! `smoke/garnish.bin` answered when it was called with that calldata on a local chain: `ok` (it returned the word 1)
//! or the reject code it reverted with. `tests/garnish_differential.py`
//! writes the file (it starts anvil, sets the runtime's code and asks with `eth_call`) and documents the edit syntax.
//! Here every entry is rebuilt and given to the Rust port, which must answer the same: accept where the program
//! accepts, and refuse with the same code where it refuses. A disagreement means the port is wrong; the file is never
//! edited by hand.
//!
//! The script can also record entries of random edits into another file; `GARNISH_DIFFERENTIAL=<that file> cargo test
//! --test garnish_differential` replays it in place of the committed corpus.

mod common;

use fri72_core::garnish::verify;
use sha2::{Digest, Sha256};

fn number(s: &str) -> usize {
    s.parse().unwrap_or_else(|_| panic!("number: {s}"))
}

/// Applies the edits of one entry (see the script) to the calldata of packet `job` of the corpus.
fn apply(base: &[Vec<u8>], job: usize, edits: &str) -> Vec<u8> {
    let mut d = base[job].clone();
    for e in edits.split(',') {
        let (op, rest) = e.split_at(1);
        let arg: Vec<&str> = rest.split(':').collect();
        match op {
            "-" => {}
            "x" => {
                let (at, m) = (number(arg[0]), hex::decode(arg[1]).unwrap());
                for (i, b) in m.iter().enumerate() {
                    d[at + i] ^= b;
                }
            }
            "s" => {
                let (at, m) = (number(arg[0]), hex::decode(arg[1]).unwrap());
                d[at..at + m.len()].copy_from_slice(&m);
            }
            "z" => {
                let (at, n) = (number(arg[0]), number(arg[1]));
                d[at..at + n].fill(0);
            }
            "w" => {
                let (a, b, n) = (number(arg[0]), number(arg[1]), number(arg[2]));
                assert!(a + n <= b && b + n <= d.len());
                let (left, right) = d.split_at_mut(b);
                left[a..a + n].swap_with_slice(&mut right[..n]);
            }
            "t" => {
                let n = number(arg[0]);
                assert!(256 <= n && n <= d.len());
                d.truncate(n);
            }
            "a" => d.extend_from_slice(&hex::decode(arg[0]).unwrap()),
            "p" => {
                d.truncate(256);
                d.extend_from_slice(&base[number(arg[0])][256..]);
            }
            _ => panic!("unknown edit {e}"),
        }
    }
    d
}

struct Entry {
    line: usize,
    job: usize,
    edits: String,
    digest: String,
    expected: String,
    what: String,
}

/// The entries, and whether they are the committed corpus (not a file named by `GARNISH_DIFFERENTIAL`).
fn corpus() -> (Vec<Entry>, bool) {
    let other = std::env::var("GARNISH_DIFFERENTIAL").ok();
    let path = other.clone().unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/garnish-differential.txt").to_string());
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{path} (written by tests/garnish_differential.py)"));
    let mut entries = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (fields, what) = line.split_once(" # ").expect("a line ends with its description");
        let f: Vec<&str> = fields.split(' ').collect();
        assert_eq!(f.len(), 4, "line {}", i + 1);
        entries.push(Entry {
            line: i + 1,
            job: number(f[0]),
            edits: f[1].to_string(),
            digest: f[2].to_string(),
            expected: f[3].to_string(),
            what: what.to_string(),
        });
    }
    (entries, other.is_none())
}

/// What the Rust port answers, in the file's words.
fn answer(calldata: &[u8]) -> String {
    let (words, packet) = common::split(calldata);
    match verify(&words, packet) {
        Ok(()) => "ok".to_string(),
        Err(reject) => reject.code().to_string(),
    }
}

#[test]
fn the_port_answers_as_the_on_chain_program_on_the_recorded_corpus() {
    let base = common::corpus_packets();
    let (entries, committed) = corpus();
    assert!(entries.len() >= 500, "the corpus holds at least 500 inputs, found {}", entries.len());

    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    let chunk = entries.len().div_ceil(workers);
    let mut disagreements = Vec::new();
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = entries
            .chunks(chunk)
            .map(|part| {
                let base = &base;
                scope.spawn(move || {
                    let mut out = Vec::new();
                    for e in part {
                        let calldata = apply(base, e.job, &e.edits);
                        let digest = hex::encode(&Sha256::digest(&calldata)[..8]);
                        assert_eq!(digest, e.digest, "line {}: the entry was not rebuilt as the script built it", e.line);
                        out.push((e, answer(&calldata)));
                    }
                    out
                })
            })
            .collect();
        for h in handles {
            for (e, got) in h.join().expect("worker") {
                *tally.entry(e.expected.clone()).or_default() += 1;
                if got != e.expected {
                    disagreements.push(format!("line {}: packet {} {} ({}): chain {}, port {}", e.line, e.job, e.edits, e.what, e.expected, got));
                }
            }
        }
    });
    assert!(disagreements.is_empty(), "{} of {} entries disagree:\n{}", disagreements.len(), entries.len(), disagreements.join("\n"));

    // The corpus reaches both answers and every reject code but 2 and 6 (a query point or z that hits a value fixed
    // beforehand: out of reach of any prover) and 3 and 4 (a failing precompile).
    for answer in ["ok", "1", "5", "7", "8", "10", "11", "12", "13"] {
        assert!(!committed || tally.get(answer).copied().unwrap_or(0) > 0, "no entry of the corpus answers {answer}");
    }
    println!("{} entries agree: {:?}", entries.len(), tally);
}
