//! Runs a pool S Ziren guest on a witness stream written by ../tools/emit-streams.sh, prints its cycles and committed public
//! values (hex) and, given `--expect <pv.hex>`, refuses unless they are byte-identical to that file. `--prove <dir>` also proves
//! it (compressed) on the hardened host, verifies the proof and writes proof.bin, public_values.bin, program.elf, vkey.txt.
//! A witness that does not fit the guest's input region (`ZIREN_INPUT_REGION_BYTES`) is refused first, with exit status 2 and
//! nothing executed; the execution always comes before the proof, and a guest that aborts ends the run there.
//!
//! Usage: pool-s-ziren-host <relay|mint> <file.stream> [--expect <pv.hex>] [--prove <dir>] [--write-elf <path>]

use std::path::PathBuf;
use std::time::Instant;
use zkm_sdk::{include_elf, utils, HashableKey, ProverClient, ZKMStdin};

const RELAY_ELF: &[u8] = include_elf!("pool_s_relay_ziren");
const MINT_ELF: &[u8] = include_elf!("pool_s_mint_ziren");

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a String> {
    args.iter().position(|a| a == name).map(|i| &args[i + 1])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The guest's input region, in bytes: `INPUT_REGION_SIZE = 0x1000_0000 - STACK_GUARD_SIZE` (`0x1_0000`) of the runtime the
/// guests are built on, z0r0z/Ziren e4e7f03c (crates/zkvm/entrypoint/src/syscalls/memory.rs; the executor's copy is
/// crates/core/executor/src/program.rs). That runtime is compiled into the guest, so the limit is the ELF's, whichever executor
/// runs it. The guest's `read_vec_raw` (crates/zkvm/entrypoint/src/lib.rs) copies every input item into that region, one after
/// the other, each rounded up to a multiple of 4 bytes, and frees none: it aborts on one item over this size ("input of N bytes
/// is over the 268369920-byte limit") and when the items together pass the region's end ("Input region overflowed."). So the
/// guest can read a witness exactly when the sum `stdin_of` keeps is at most this. The limit is this runtime's: a witness
/// another build of the same guest logic reads can still be over it, which is why it is checked before anything runs.
const ZIREN_INPUT_REGION_BYTES: usize = 0x1000_0000 - 0x1_0000; // 268,369,920 bytes = 255.9375 MiB

/// One `stdin.write` per stream item, of the type the guest reads it as (the item format is in emit_streams_test.rs).
/// Returns the input, the item count and the bytes the items take in the guest's input region (each item as it was written,
/// which is its bincode form, rounded up to 4 bytes); refuses a witness that takes more than `limit`.
fn stdin_of(stream: &[u8], limit: usize) -> Result<(ZKMStdin, usize, usize), String> {
    let mut s = ZKMStdin::new();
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
    let region: usize = s.buffer.iter().map(|item| item.len().next_multiple_of(4)).sum();
    if region > limit {
        return Err(format!(
            "the witness takes {region} bytes ({:.2} MiB) of the guest's input region ({n} items, each rounded up to 4 bytes), \
             over the Ziren limit of {limit} bytes ({:.2} MiB): the Ziren build of the guest cannot read it",
            region as f64 / 1048576.0,
            limit as f64 / 1048576.0
        ));
    }
    Ok((s, n, region))
}

fn main() {
    // the guest's stderr (its panic message, if it aborts) arrives as `stderr:` lines in this log (RUST_LOG=info)
    utils::setup_logger();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let elf = match args.first().map(String::as_str) {
        Some("relay") => RELAY_ELF,
        Some("mint") => MINT_ELF,
        _ => panic!("usage: pool-s-ziren-host <relay|mint> <file.stream> [--expect <pv.hex>] [--prove <dir>] [--write-elf <path>]"),
    };
    if let Some(p) = arg(&args, "--write-elf") {
        std::fs::write(p, elf).unwrap();
    }
    let stream = std::fs::read(&args[1]).expect("stream file");
    // before anything runs: an input the Ziren guest cannot read is refused here, not after an execution or inside a proof
    let (stdin, items, region) = stdin_of(&stream, ZIREN_INPUT_REGION_BYTES).unwrap_or_else(|why| {
        eprintln!("{}: REFUSED, nothing was executed or proved: {why}", args[1]);
        std::process::exit(2);
    });
    println!("{}: {items} items take {region} of the {ZIREN_INPUT_REGION_BYTES} bytes of the guest's input region", args[1]);

    let client = ProverClient::new();
    let t = Instant::now();
    let (out, report) = client.execute(elf, &stdin).run().expect("guest executes");
    let cycles = report.total_instruction_count();
    println!("{}: {items} items, {cycles} cycles, executed in {:.1} s", args[1], t.elapsed().as_secs_f64());
    println!("public values ({} bytes): {}", out.as_slice().len(), hex(out.as_slice()));
    if let Some(p) = arg(&args, "--expect") {
        let want = std::fs::read_to_string(p).unwrap();
        assert_eq!(hex(out.as_slice()), want.trim(), "Ziren public values differ from {p}");
        println!("public values == {p}");
    }

    if let Some(dir) = arg(&args, "--prove").map(PathBuf::from) {
        std::fs::create_dir_all(&dir).unwrap();
        let t = Instant::now();
        let (pk, vk) = client.setup(elf);
        let setup = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let proof = client.prove(&pk, stdin).compressed().run().expect("prove");
        let secs = t.elapsed().as_secs_f64();
        client.verify(&proof, &vk).expect("the compressed proof verifies");
        assert_eq!(proof.public_values.as_slice(), out.as_slice(), "proved public values == executed public values");
        proof.save(dir.join("proof.bin")).unwrap();
        std::fs::write(dir.join("public_values.bin"), proof.public_values.as_slice()).unwrap();
        std::fs::write(dir.join("program.elf"), elf).unwrap();
        std::fs::write(dir.join("vkey.txt"), format!("{}\n", vk.bytes32())).unwrap();
        println!("proved (compressed) in {secs:.0} s (setup {setup:.0} s), verified; program key {}", vk.bytes32());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One item of each type: 5 bytes (bincode: u64 length + 5 = 13, takes 16), a u64 (8), a u32 (4), a u8 (1, takes 4).
    fn four_items() -> Vec<u8> {
        let mut s = vec![0u8, 5, 0, 0, 0, 1, 2, 3, 4, 5];
        s.push(1);
        s.extend_from_slice(&7u64.to_le_bytes());
        s.push(2);
        s.extend_from_slice(&7u32.to_le_bytes());
        s.extend_from_slice(&[3, 7]);
        s
    }

    #[test]
    fn the_region_use_is_the_items_as_written_each_rounded_up_to_four() {
        let (stdin, items, region) = stdin_of(&four_items(), 32).expect("32 bytes fit a limit of 32");
        assert_eq!((items, region), (4, 32));
        assert_eq!(stdin.buffer.iter().map(Vec::len).collect::<Vec<_>>(), [13, 8, 4, 1]);
    }

    #[test]
    fn a_witness_one_byte_over_the_limit_is_refused_and_the_message_names_both() {
        let why = stdin_of(&four_items(), 31).err().expect("32 bytes do not fit a limit of 31");
        assert!(why.contains("takes 32 bytes") && why.contains("limit of 31 bytes"), "{why}");
    }

    #[test]
    fn the_limit_is_the_runtimes_input_region() {
        assert_eq!(ZIREN_INPUT_REGION_BYTES, 268_369_920);
    }
}
