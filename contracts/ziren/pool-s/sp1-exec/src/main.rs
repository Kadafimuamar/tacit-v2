//! Executes a frozen SP1 pool S guest ELF on a witness stream written by ../tools/emit-streams.sh. The ELF's sha256 must be
//! the one contracts/sp1/pool-s/elf-vkey-pin.json pins (checked here before running). Prints cycles and the committed public
//! values (hex); with `--expect <pv.hex>`, refuses unless they are byte-identical to that file.
//!
//! Usage: pool-s-sp1-exec <elf> <sha256> <file.stream> [--expect <pv.hex> | --expect-refused]

use sha2::{Digest, Sha256};
use sp1_sdk::blocking::{ProverClient, Prover};
use sp1_sdk::SP1Stdin;
use std::time::Instant;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One `stdin.write` per stream item, of the type the guest reads it as (the same decoder as the Ziren host).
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
    let elf = std::fs::read(&args[0]).expect("elf");
    let got = hex(&Sha256::digest(&elf));
    assert_eq!(got, args[1], "the ELF is not the pinned one");
    let stream = std::fs::read(&args[2]).expect("stream file");
    let (stdin, items) = stdin_of(&stream);
    let client = ProverClient::builder().light().build();
    let t = Instant::now();
    let (pv, report) = client.execute(elf.into(), stdin).run().expect("guest executes");
    // SP1 6.2.3's execute returns Ok for a guest that panics: the panic is only the report's exit code.
    println!(
        "{}: {items} items, {} cycles, exit code {}, executed in {:.1} s",
        args[2],
        report.total_instruction_count(),
        report.exit_code,
        t.elapsed().as_secs_f64()
    );
    if args.iter().any(|a| a == "--expect-refused") {
        assert_ne!(report.exit_code, 0, "the guest accepted a witness it must refuse");
        println!("refused (exit code {})", report.exit_code);
        return;
    }
    assert_eq!(report.exit_code, 0, "the guest aborted");
    println!("public values ({} bytes): {}", pv.as_slice().len(), hex(pv.as_slice()));
    if let Some(p) = args.iter().position(|a| a == "--expect").map(|i| &args[i + 1]) {
        let want = std::fs::read_to_string(p).unwrap();
        assert_eq!(hex(pv.as_slice()), want.trim(), "SP1 public values differ from {p}");
        println!("public values == {p}");
    }
}
