//! Makes a checked share on the lock's own path, at toy sizes, and writes what its maker and a checker work with:
//! `job.bin`, what the maker's prover is run on (`taxis-filecheck-prove prove`), `public.bin`, what the statement gives
//! for it here, and the three files a maker publishes less the proof: `share.lock`, the file, and `checked.bin`, the
//! checked share. It prints the header, the maker, the beacon and the commitment a lock's contracts would give a
//! checker, and the `taxis check-share --toy` call that checker makes once `proof.bin` is beside the files.
//! `taxis-filecheck-host exec <program.elf> <dir>` runs the proof's program on the same job without proving it: a real
//! job (a share that was made, written and checked), not a made-up one.
//!
//!     cargo run --release --example checked_share_job -- <dir> [tiny]
//!
//! `tiny` makes the smallest lock the code takes in the place of the toy one (`tests/data/checked_proof.txt` is one):
//! its file is eleven kilobytes. `taxis check-share` knows no such statement: `checked::vouch` is its check.
use ark_bls12_381::{Fq, Fr};
use ark_ff::{BigInteger, PrimeField};
use k256::SecretKey;
use num_bigint::BigUint;
use rand::{rngs::StdRng, SeedableRng};
use std::io::Cursor;
use tacit_taxis::checked::{check_share, make_checked, stream_seed};
use tacit_taxis::enc::{Builder, Lin};
use tacit_taxis::file::{proof_nonce, proof_nonce_input, write_header};
use tacit_taxis::filecheck::{bls, public_values, run, Job, Stated};
use tacit_taxis::lock::{check_statement, header, Params, TOY, VK_ROOT};
use tacit_taxis::system::{Constraint, System};

/// the small statement of `tests/lock.rs`, as a maker has it (no solution known)
fn statement() -> System<Fr> {
    let p = BigUint::from_bytes_le(&Fq::MODULUS.to_bytes_le());
    let (x, y) = (Fq::from(2u64), Fq::from(3u64));
    let big = |v: Fq| BigUint::from_bytes_le(&v.into_bigint().to_bytes_le());
    let mut b = Builder::<Fr>::new(p.clone(), 8);
    let (xw, yw) = (b.alloc(&big(x)), b.alloc(&big(y)));
    b.enforce(&[(Lin::word(xw), Lin::word(yw))], &Lin::constant(&p - 12345u32));
    b.finish().0
}

/// the smallest lock: one test, that two unknowns multiply to 1, under the least parameters there are (K1 K2 = n/2 = 1)
fn tiny() -> (System<Fr>, Params) {
    let unit = |i: usize| (0..3).map(|j| Fr::from((i == j) as u64)).collect::<Vec<Fr>>();
    (System::with_booleanity(2, vec![Constraint::dense(vec![(unit(1), unit(2))], unit(0))]), Params { n: 2, k1: 1, k2: 1, k: 1, d_r: 1, g: 64, jq: 1 })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let dir = std::env::args().nth(1).expect("a directory to write the files to");
    let is_tiny = match std::env::args().nth(2).as_deref() { None => false, Some("tiny") => true, Some(other) => panic!("{other}: the one option is `tiny`") };
    let (system, params) = if is_tiny { tiny() } else { (statement(), TOY) };
    // public inputs a gate's header would carry (`lock::check_statement`): exit code 0, SP1's vk root, the header's nonce
    let mut h = header(&system, &params, [7u8; 32], [Fr::from(1u64), Fr::from(2u64), Fr::from(0u64), Fr::from_be_bytes_mod_order(&VK_ROOT), Fr::from(0u64)]);
    h.public[4] = proof_nonce_input(proof_nonce(&h));
    check_statement(&h).expect("a header a gate would build");
    let (maker, beacon) = ([0xa0u8; 20], [0x5au8; 32]);
    let (rseed, registered) = stream_seed();
    let secret = SecretKey::random(&mut StdRng::from_entropy());
    let mut file = Cursor::new(Vec::new());
    let t = std::time::Instant::now();
    let made = make_checked(&system, &h, &maker, &secret, &rseed, &beacon, &mut file).expect("a vector takes every write").expect("the maker's own file passes");
    let made_in = t.elapsed().as_secs_f64();
    let bytes = file.into_inner();
    let t = std::time::Instant::now();
    assert!(check_share(&system, &h, &maker, &beacon, &registered, &made.checked, &made.checked.proved(), &mut &bytes[..]).expect("a slice reads"), "a checker takes it");
    let checked_in = t.elapsed().as_secs_f64();
    let job = Job::<Fr>::from_bytes(&made.job).expect("a job's bytes");
    let public = run(&job, bls::key).expect("the statement holds");
    let c = &made.checked.claim;
    assert_eq!(public, public_values(&c.inputs, &Stated { aux: c.aux, sums: c.sums }), "what a proof makes public is the claim's");
    let mut head = Vec::new();
    write_header(&mut head, &h).expect("a vector takes every write");
    std::fs::create_dir_all(&dir).expect("the directory");
    std::fs::write(format!("{dir}/job.bin"), &made.job[..]).expect("job.bin");
    std::fs::write(format!("{dir}/public.bin"), &public).expect("public.bin");
    std::fs::write(format!("{dir}/checked.bin"), made.checked.to_bytes()).expect("checked.bin");
    std::fs::write(format!("{dir}/share.lock"), &bytes).expect("share.lock");
    println!("unknowns {}, file {} bytes, made and self-checked in {made_in:.1} s, checked in {checked_in:.1} s", h.unknowns, bytes.len());
    println!("job.bin {} bytes (it holds the maker's secret: a toy one here), public.bin {} bytes, checked.bin {} bytes", made.job.len(), public.len(), made.checked.to_bytes().len());
    println!("pool_header {}\nmaker {}\nbeacon {}\ncommitment {}", hex(&head), hex(&maker), hex(&beacon), hex(&registered));
    if !is_tiny {
        println!(
            "check: taxis check-share --vk-bin <groth16_vk.bin> --toy --check-vkey <CHECK_VKEY> --pool-header {} --slot 1 --maker {} --beacon {} --commitment {} {dir}/checked.bin {dir}/proof.bin {dir}/share.lock",
            hex(&head), hex(&maker), hex(&beacon), hex(&registered)
        );
    }
}
