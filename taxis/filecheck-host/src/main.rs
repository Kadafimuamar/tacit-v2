//! Runs the Taxis file-check program without proving it.
//!
//! `make-job <dir> [unknowns]` writes `job.bin`, a job at a lock's real sizes (the full-size statement's: `tests/params.rs`
//! of the library), and `public.bin`, what the statement gives for it when run here. The job is made up: its coins and
//! sums are drawn, there is no file behind it. The statement does the same work for it as for a real one, which is what
//! this is for: it never reads the file.
//!
//! `exec <program.elf> <dir>` runs the program on `job.bin` in SP1's executor, prints how many steps it took, and checks
//! that what it made public is `public.bin`.
//!
//! `report <program.elf> <dir> [entries]` runs it again under SP1's own cost estimate and prints its gas figure and how
//! many of each instruction and precompile call it made. The trace is cut in chunks of `entries` memory entries (16 bytes
//! each, 2^24 by default: a quarter gigabyte): SP1's figure is defined with chunks of 2^27, which this machine has no
//! room for, and it says the figure moves a little with the chunk size. The counts do not.
use ark_bls12_381::Fr;
use ark_ff::{One, UniformRand, Zero};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sp1_core_executor::{ExecutionReport, GasEstimatingVM, MinimalExecutor, Program, SP1CoreOpts, SupervisorMode};
use std::sync::Arc;
use taxis_filecheck_core::{bls, commit_r, commit_secret, point_of, run, Aux, Dims, Job, Secret, Small};

/// the full-size statement's shape under Table 4 at the range of 112 (`lock::TABLE4_G112`, `tests/params.rs`)
fn full_size(unknowns: usize) -> Dims<Fr> {
    let (nu, nc, jq, jr) = (2048usize, 4408usize, 11usize, 8usize);
    let d = nu * nc + unknowns + 2;
    let mut rng = StdRng::seed_from_u64(1);
    Dims {
        unknowns, n: 4864, c0: Fr::from(7u64), omega: Fr::rand(&mut rng), k1: 152, k2: 16, jq, jr,
        dq: d.div_ceil(jq), dr: nu * nc / jr, nu, rho: Fr::rand(&mut rng), lead: Fr::rand(&mut rng), g: 111_128_001_578_143_158,
    }
}

fn make_job(dir: &str, unknowns: usize) {
    let mut rng = StdRng::seed_from_u64(2);
    let d = full_size(unknowns);
    let nz = |rng: &mut StdRng| loop { let v = Fr::rand(rng); if !v.is_zero() { break v; } };
    let mut list = [Fr::zero(); 16];
    for x in list.iter_mut() { *x = nz(&mut rng); }
    let small = Small::from_list(list);
    let scalar = loop { let x: [u8; 32] = rng.gen(); if point_of(&x).is_some() { break x; } };
    let s = Secret { small, rseed: rng.gen(), salt: rng.gen(), blind: rng.gen(), scalar };
    let x = Aux { ys: Fr::rand(&mut rng), as_: Fr::rand(&mut rng), bs: Fr::rand(&mut rng), zt: nz(&mut rng), z0t: nz(&mut rng) };
    // the key cell's factors at row 0 and leg 0: pi (1 + epsilon) and s_E; kappa is theirs times L_rho(tau)
    let c = &s.small;
    let kappa = c.pi * (Fr::one() + c.eps) * c.s[0] * x.zt * d.lead;
    let mut masked = s.scalar;
    for (m, k) in masked.iter_mut().zip(bls::key(kappa)) { *m ^= k; }
    let job = Job {
        ctx: rng.gen(), base: rng.gen(), seed: rng.gen(), beacon: rng.gen(), rseed: commit_r(&s.rseed), secret: commit_secret(&s), masked,
        point: point_of(&s.scalar).expect("a scalar in range"), zs: (0..d.n).map(|_| Fr::rand(&mut rng)).collect(), d, s, x,
    };
    let t = std::time::Instant::now();
    let public = run(&job, bls::key).expect("the made-up job's statement holds");
    println!("the statement here: {:.2} s", t.elapsed().as_secs_f64());
    let bytes = job.to_bytes();
    std::fs::create_dir_all(dir).expect("the directory");
    std::fs::write(format!("{dir}/job.bin"), &bytes).expect("job.bin");
    std::fs::write(format!("{dir}/public.bin"), &public).expect("public.bin");
    println!("unknowns {unknowns}: job.bin {} bytes, public.bin {} bytes", bytes.len(), public.len());
    println!("in the statement: {} SHA-256 blocks for r, {} multiplications by sigma", (unknowns + 2) / 2, unknowns + 1);
}

fn exec(elf: &str, dir: &str) {
    let program = Arc::new(Program::from(&std::fs::read(elf).expect("the program")).expect("an SP1 program"));
    let mut vm = MinimalExecutor::<SupervisorMode>::simple(program);
    vm.with_input(&std::fs::read(format!("{dir}/job.bin")).expect("job.bin"));
    let t = std::time::Instant::now();
    while !vm.is_done() { vm.execute_chunk(); }
    println!("steps {}  (exit code {}, {:.1} s here)", vm.global_clk(), vm.exit_code(), t.elapsed().as_secs_f64());
    let expected = std::fs::read(format!("{dir}/public.bin")).expect("public.bin");
    let got = vm.public_values_stream();
    println!("public values: {} bytes, {}", got.len(), if *got == expected { "as the statement gave here" } else { "NOT what the statement gave here" });
    if *got != expected { std::process::exit(1); }
}

fn report(elf: &str, dir: &str, entries: u64) {
    let program = Arc::new(Program::from(&std::fs::read(elf).expect("the program")).expect("an SP1 program"));
    let mut vm = MinimalExecutor::<SupervisorMode>::tracing(program.clone(), entries);
    vm.with_input(&std::fs::read(format!("{dir}/job.bin")).expect("job.bin"));
    let opts = SP1CoreOpts::default();
    let (mut all, mut chunks, t) = (ExecutionReport::default(), 0u32, std::time::Instant::now());
    while let Some(chunk) = vm.execute_chunk() {
        let mut cost = GasEstimatingVM::<SupervisorMode>::new(&chunk, program.clone(), Default::default(), opts.clone());
        all += cost.execute().expect("the chunk runs again under the estimate");
        chunks += 1;
    }
    println!("steps {} in {chunks} chunks of {entries} entries ({:.1} s here)", vm.global_clk(), t.elapsed().as_secs_f64());
    print!("{all}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("make-job") if args.len() >= 3 => make_job(&args[2], args.get(3).map_or(946_275, |n| n.parse().expect("a count of unknowns"))),
        Some("exec") if args.len() == 4 => exec(&args[2], &args[3]),
        Some("report") if args.len() >= 4 => report(&args[2], &args[3], args.get(4).map_or(1 << 24, |n| n.parse().expect("a count of entries"))),
        _ => { eprintln!("make-job <dir> [unknowns] | exec <program.elf> <dir> | report <program.elf> <dir> [entries]"); std::process::exit(2); }
    }
}
