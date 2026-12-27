//! Executes a guest on a captured input (executor only, no proving) and prints its cycle count, the syscall counts and the
//! public values it commits (hex).
//!
//!   exec_dump <program.elf> <input> [--write-stdin <out.bin>] [--expect <pv.hex>]
//!
//! <input> is either a `.stream` file (the item format contracts/ziren/pool-s/host/src/main.rs reads: tag 0 = bytes with a
//! u32 length, tag 1 = u64, tag 2 = u32, tag 3 = u8) or a bincode `ZKMStdin` (as prove_dump takes). `--write-stdin` saves the
//! bincode `ZKMStdin` the guest was run on, so the same input can be handed to prove_dump.
use zkm_core_executor::ZKMContext;
use zkm_core_machine::io::ZKMStdin;
use zkm_prover::{components::DefaultProverComponents, ZKMProver};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn arg(a: &[String], flag: &str) -> Option<String> {
    a.iter().position(|x| x == flag).map(|i| a[i + 1].clone())
}

/// The same conversion as the pool-s host: one `write` per stream item.
fn stdin_of(stream: &[u8]) -> (ZKMStdin, usize) {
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
    (s, n)
}

fn main() {
    zkm_core_machine::utils::setup_logger();
    let a: Vec<String> = std::env::args().collect();
    let elf = std::fs::read(&a[1]).expect("read elf");
    let raw = std::fs::read(&a[2]).expect("read input");
    let stdin: ZKMStdin = if a[2].ends_with(".stream") {
        let (s, items) = stdin_of(&raw);
        println!("STREAM items={items} bytes={}", raw.len());
        s
    } else {
        bincode::deserialize(&raw).expect("decode stdin")
    };
    if let Some(p) = arg(&a, "--write-stdin") {
        std::fs::write(&p, bincode::serialize(&stdin).expect("encode stdin")).expect("write stdin");
        println!("STDIN_WRITTEN {p}");
    }
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let t = std::time::Instant::now();
    match prover.execute(&elf, &stdin, ZKMContext::default()) {
        Ok((pv, report)) => {
            println!(
                "EXEC_OK cycles={} syscalls={} touched_memory_addresses={} secs={:.1}",
                report.total_instruction_count(),
                report.total_syscall_count(),
                report.touched_memory_addresses,
                t.elapsed().as_secs_f64()
            );
            println!("PV_LEN {}", pv.as_slice().len());
            println!("PV_HEX {}", hex(pv.as_slice()));
            if let Some(p) = arg(&a, "--expect") {
                let want = std::fs::read_to_string(&p).expect("read expected pv");
                if hex(pv.as_slice()) == want.trim() {
                    println!("PV_MATCH {p}");
                } else {
                    println!("PV_MISMATCH {p}");
                    std::process::exit(4);
                }
            }
            println!("{report}");
        }
        Err(e) => {
            println!("EXEC_ERR {e:?}");
            std::process::exit(3);
        }
    }
}
