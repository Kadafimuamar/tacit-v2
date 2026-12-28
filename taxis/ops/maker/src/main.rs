//! What a maker of a seat-gate lock (`TaxisSeatGate`, `TaxisSeatDraw`) runs off chain to make its share. It adds no
//! logic of its own: each command reads its inputs, calls the library (`tacit_taxis::checked`, `tacit_taxis::lock`) and
//! writes what comes back. The `taxis` tool has no command that makes a checked share; this is one. Checking a share
//! (another maker's, or one's own before it is sent) is `taxis check-share`; `check` here is that check for the one
//! kind of test lock `taxis check-share` does not take (--test-params, below).
//!
//!   taxis-ops-maker commit <out-file>
//!       draws the seed of a file's integers, writes it to <out-file> (mode 0600, never overwritten) and prints its
//!       commitment: the 32 bytes a maker registers with `TaxisSeatDraw.arm`, one for each lock it may be drawn for.
//!       The seed is as secret as a share's scalar: with the file `make` publishes, the seed alone is enough to work
//!       the scalar out. `make` deletes it. Keep it on a disk you control and out of every backup until then.
//!   taxis-ops-maker make (--vk-bin <groth16_vk.bin> [--test-params] | --toy) --header <hex> --maker <40 hex> --rseed <file> --beacon <64 hex> --out <dir>
//!       makes the maker's share of one lock. --header is `TaxisSeatGate.header(seed)` as the chain returns it; --maker is
//!       the account that sends `shareChecked`; --rseed is the seed file of the commitment the draw used for this lock
//!       (`membersOf(seed)`); --beacon is the lock's (`lockOf(seed)`). Writes into <dir>:
//!         share.lock    the file (public: every other maker reads all of it, and a redeemer opens it)
//!         checked.bin   the 1041 bytes sent to `shareChecked` (public)
//!         job.bin       what the check proof's prover is run on (mode 0600: it holds the share's scalar and the
//!                       seed; delete it once `taxis-filecheck-prove prove` has made `proof.bin`, the 512-byte proof
//!                       makers exchange)
//!       The share's scalar is drawn here and written nowhere else. Nothing is written if the statement the header
//!       names does not encode to exactly that header, or if the file as written fails the maker's own check.
//!       Once the three files are on disk the --rseed file is overwritten with zeros and removed: `job.bin` carries
//!       the seed to the prover and goes with it. If the seed file cannot be removed the command ends with exit 1
//!       after writing the files: remove it by hand before going on.
//!   taxis-ops-maker output-key <point: 66 hex> [<point> ...]
//!       the BIP-341 output key (no script tree) of the sum of the shares' points: the `outputKey` of `list`, and the
//!       32 bytes after `OP_1 PUSH32` in the lock's Bitcoin output.
//!   taxis-ops-maker check --vk-bin <groth16_vk.bin> --test-params --check-vkey <64 hex> --header <hex> --slot <n> --maker <40 hex>
//!                         --beacon <64 hex> --commitment <64 hex> --checked <checked.bin> --proof <proof.bin> --file <share.lock>
//!       `taxis check-share` for a --test-params lock, with the same values from the chain and the same library call
//!       (`checked::vouch`): the proof is verified under the sealed key for the draw's check key, the statement encoded
//!       here must give the gate's header, and the whole file is read and held to the claim. Prints the three
//!       arguments of `vouch(bytes32,uint256,bytes32)` only when all of it passed; anything else is exit 1.
//!   taxis-ops-maker words --toy
//!       the nine header words of the toy statement, comma separated (`TAXIS_WORDS` of a test deploy that takes toy locks).
//!
//! --vk-bin is the verifying key the BLS12-381 ceremony sealed (`tools/bridge/ceremony/groth16_vk.bin`, refused unless
//! its sha256 is the sealed key's): the statement is then the gate program's verifier, and the header must carry the
//! parameters of a level (`lock::params_of`: 112, which is `lock::TABLE4_G112`, or 100, the earlier `lock::TABLE4`),
//! the same two `taxis check-share` takes. --toy is a two-word statement under `lock::TOY`, for a test chain whose gate
//! was deployed with the toy words: such a file hides nothing and no proof of the gate program opens it.
//! --test-params (with --vk-bin) is the gate program's verifier under `lock::TOY`'s parameters, for a test chain whose
//! gate was deployed with the level's `unknowns` and `jr` and `lock::TOY`'s seven other words: the file is small, and
//! a proof of the gate program opens it with `taxis open`, which reads the parameters from the file. Such a file hides
//! nothing: its parameters are far below any level's. `taxis check-share` refuses its header, hence `check` here.
use ark_bls12_381::{Fq, Fr};
use ark_ff::{BigInteger, PrimeField};
use k256::{elliptic_curve::sec1::ToEncodedPoint, ProjectivePoint, PublicKey, SecretKey};
use num_bigint::BigUint;
use rand::{rngs::StdRng, SeedableRng};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::time::Instant;
use tacit_taxis::checked::{make_checked, stream_seed, vouch};
use tacit_taxis::enc::{Builder, Lin};
use tacit_taxis::file::{read_header, Header};
use tacit_taxis::g16_bls::{encode, p_big};
use tacit_taxis::lock::{check_pool_header, check_statement, header, output_key, params_of, Params, TOY};
use tacit_taxis::sp1::sealed_vk;
use tacit_taxis::system::System;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex_vec(s: &str) -> Result<Vec<u8>> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) { return Err("not hex".into()); }
    Ok((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits")).collect())
}
fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    unhex_vec(s)?.try_into().map_err(|_| format!("expected {} hex characters", 2 * N).into())
}

/// `--name value` pairs and flags; a bare word is refused
struct Args { named: Vec<(String, String)>, flags: Vec<String> }
impl Args {
    fn parse(args: &[String], flags: &[&str]) -> Result<Args> {
        let (mut named, mut got) = (vec![], vec![]);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if flags.contains(&a.as_str()) { got.push(a.clone()); }
            else if let Some(name) = a.strip_prefix("--") { named.push((name.to_string(), it.next().ok_or(format!("{a} takes a value"))?.clone())); }
            else { return Err(format!("{a}: every value here is named (--name value)").into()); }
        }
        Ok(Args { named, flags: got })
    }
    fn get(&self, name: &str) -> Result<&str> {
        self.named.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str()).ok_or_else(|| format!("--{name} is required").into())
    }
    fn has(&self, name: &str) -> bool { self.named.iter().any(|(n, _)| n == name) }
    fn flag(&self, name: &str) -> bool { self.flags.iter().any(|f| f == name) }
}

/// the small statement of `examples/checked_share_job.rs` and `tests/lock.rs`: two words whose product is fixed
fn toy_statement() -> System<Fr> {
    let p = BigUint::from_bytes_le(&Fq::MODULUS.to_bytes_le());
    let big = |v: Fq| BigUint::from_bytes_le(&v.into_bigint().to_bytes_le());
    let mut b = Builder::<Fr>::new(p.clone(), 8);
    let (xw, yw) = (b.alloc(&big(Fq::from(2u64))), b.alloc(&big(Fq::from(3u64))));
    b.enforce(&[(Lin::word(xw), Lin::word(yw))], &Lin::constant(&p - 12345u32));
    b.finish().0
}

fn same(a: &Params, b: &Params) -> bool {
    (a.n, a.k1, a.k2, a.k, a.d_r, a.g, a.jq) == (b.n, b.k1, b.k2, b.k, b.d_r, b.g, b.jq)
}

/// The lock's system and header, from the gate's `header(seed)`. The statement is encoded here from the public inputs
/// the header carries, and the header built from that encoding must be the gate's, word for word (`check_pool_header`),
/// with the nonce the header derives (`check_statement`): a gate that pins other words, or a seed whose statement
/// encodes to another size, is refused before anything is written.
fn lock_of(a: &Args) -> Result<(System<Fr>, Header)> {
    let bytes = unhex_vec(a.get("header")?)?;
    let theirs = read_header(&mut &bytes[..]).map_err(|e| format!("--header does not read as a lock header: {e}"))?;
    let params = Params { n: theirs.n, k1: theirs.k1, k2: theirs.k2, k: theirs.k, d_r: theirs.d_r, g: theirs.g, jq: theirs.jq };
    let t = Instant::now();
    let system = match (a.flag("--toy"), a.has("vk-bin")) {
        (true, false) => {
            if !same(&params, &TOY) { return Err("--toy: the header's parameters are not lock::TOY's".into()); }
            eprintln!("WARNING: --toy is a two-word statement under toy parameters, for a test chain. Such a file hides nothing.");
            toy_statement()
        }
        (false, true) => {
            if a.flag("--test-params") {
                if !same(&params, &TOY) { return Err("--test-params: the header's parameters are not lock::TOY's".into()); }
                eprintln!("WARNING: --test-params is the gate program's verifier under toy parameters, for a test chain. Such a file hides nothing.");
            // the levels `taxis check-share` takes, and no others: a share made under any other could not be vouched for
            } else if ![112, 100].into_iter().filter_map(params_of).any(|level| same(&params, &level)) {
                return Err("the header's parameters are not a lock's (lock::TABLE4_G112 or lock::TABLE4): this tool makes no share under others".into());
            }
            let vk = sealed_vk(&std::fs::read(a.get("vk-bin")?)?)?;
            let mut b = Builder::<Fr>::new(p_big(), 8);
            encode(&mut b, &vk, &theirs.public, None);
            b.finish().0
        }
        (true, true) => return Err("--toy takes no key: it is a statement of its own".into()),
        _ => return Err("name the statement: --vk-bin <groth16_vk.bin>, or --toy".into()),
    };
    eprintln!("encoded the statement: {} unknowns, {:.1} s", system.n, t.elapsed().as_secs_f64());
    let h = header(&system, &params, theirs.seed, theirs.public);
    check_pool_header(&h, &bytes)?;
    check_statement(&h)?;
    Ok((system, h))
}

/// a file read and written in large pieces: the library writes a point at a time
struct Buffered { f: File, w: Vec<u8>, r: Vec<u8>, at: usize }
const PIECE: usize = 1 << 22;
impl Write for Buffered {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.w.len() + b.len() > PIECE { self.f.write_all(&self.w)?; self.w.clear(); }
        if b.len() >= PIECE { self.f.write_all(b)?; } else { self.w.extend_from_slice(b); }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.write_all(&self.w)?;
        self.w.clear();
        self.f.flush()
    }
}
impl Seek for Buffered {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.flush()?;
        self.r.clear();
        self.at = 0;
        self.f.seek(to)
    }
}
impl Read for Buffered {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at == self.r.len() {
            if out.len() >= PIECE { return self.f.read(out); }
            self.r.resize(PIECE, 0);
            let n = self.f.read(&mut self.r)?;
            self.r.truncate(n);
            self.at = 0;
            if n == 0 { return Ok(0); }
        }
        let n = out.len().min(self.r.len() - self.at);
        out[..n].copy_from_slice(&self.r[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Zeros that the compiler may not drop as a dead store. Copies the value passed through on its way here are not
/// reached: this narrows what a later read of this process's memory finds, it does not prove it empty.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: `x` is a valid, exclusive reference to one byte
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// A seed that has served: its file is overwritten with zeros, synced and removed. On a disk that keeps old blocks
/// (snapshots, copy-on-write, flash wear levelling) the overwrite reaches only the newest copy: the README's rule is
/// that seeds never sit on such a disk unencrypted, and never in a backup.
fn spend_seed_file(path: &str) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    let len = f.metadata()?.len() as usize;
    f.write_all(&vec![0u8; len])?;
    f.sync_all()?;
    drop(f);
    std::fs::remove_file(path)
}

fn private(path: &str) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

fn commit(args: &[String]) -> Result<()> {
    let [out] = args else { return Err("commit takes the file to write the seed to".into()) };
    let (seed, commitment) = stream_seed();
    private(out)?.write_all(format!("{}\n", hex(&seed[..])).as_bytes())?;
    println!("0x{}", hex(&commitment));
    Ok(())
}

fn make(args: &[String]) -> Result<()> {
    let a = Args::parse(args, &["--toy", "--test-params"])?;
    let maker = unhex::<20>(a.get("maker")?)?;
    let beacon = unhex::<32>(a.get("beacon")?)?;
    let seed_path = a.get("rseed")?;
    let mut text = std::fs::read(seed_path)?;
    let parsed: Result<[u8; 32]> = match std::str::from_utf8(&text) {
        Ok(s) => unhex::<32>(s),
        Err(_) => Err("the seed file is not text".into()),
    };
    wipe(&mut text);
    let mut rseed = parsed?;
    let dir = a.get("out")?;
    let (system, h) = lock_of(&a)?;
    std::fs::create_dir_all(dir)?;
    let path = format!("{dir}/share.lock");
    let file = OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
    let mut file = Buffered { f: file, w: Vec::with_capacity(PIECE), r: Vec::new(), at: 0 };
    // drawn here from the operating system, and dropped (and wiped) with this function: nothing writes it out but job.bin
    let secret = SecretKey::random(&mut StdRng::from_entropy());
    let t = Instant::now();
    let made = make_checked(&system, &h, &maker, &secret, &rseed, &beacon, &mut file);
    wipe(&mut rseed);
    let made = made?;
    file.flush()?;
    let Some(made) = made else {
        drop(file);
        std::fs::remove_file(&path)?;
        return Err("the file as written did not pass the maker's own check: nothing is kept (is --rseed the seed of the commitment the draw used, and --beacon the lock's?)".into());
    };
    let size = file.f.metadata()?.len();
    let checked = made.checked.to_bytes();
    // all three on disk before the seed goes: after that nothing can make them again
    file.f.sync_all()?;
    let mut out = File::create(format!("{dir}/checked.bin"))?;
    out.write_all(&checked)?;
    out.sync_all()?;
    let mut job = private(&format!("{dir}/job.bin"))?;
    job.write_all(&made.job[..])?;
    job.sync_all()?;
    println!("made and self-checked in {:.1} s", t.elapsed().as_secs_f64());
    println!("point 0x{}", hex(&made.checked.share.point));
    println!("file {path} {size} bytes sha256 {}", hex(&made.checked.file));
    println!("checked {dir}/checked.bin {} bytes", checked.len());
    println!("job {dir}/job.bin {} bytes (secret: prove on a machine you control, then delete it)", made.job.len());
    // the seed has served: with the file just written it is enough to work the scalar out, and job.bin carries it to the prover
    spend_seed_file(seed_path).map_err(|e| format!("the share is made, but the seed file {seed_path} could not be removed ({e}): remove it by hand now, it opens this share's file"))?;
    println!("seed {seed_path} overwritten and removed");
    Ok(())
}

/// `taxis check-share` for a --test-params lock: the same values, the same library call, the same line printed
fn check(args: &[String]) -> Result<()> {
    let a = Args::parse(args, &["--test-params"])?;
    if !a.flag("--test-params") {
        return Err("check is for a test gate's --test-params lock: a share of any other lock is checked with `taxis check-share`".into());
    }
    let vk = sealed_vk(&std::fs::read(a.get("vk-bin")?)?)?;
    let check_vkey = unhex::<32>(a.get("check-vkey")?)?;
    let slot: u64 = a.get("slot")?.parse().map_err(|_| "--slot is a number")?;
    let maker = unhex::<20>(a.get("maker")?)?;
    let beacon = unhex::<32>(a.get("beacon")?)?;
    let commitment = unhex::<32>(a.get("commitment")?)?;
    let (checked, proof) = (std::fs::read(a.get("checked")?)?, std::fs::read(a.get("proof")?)?);
    let (system, h) = lock_of(&a)?;
    let t = Instant::now();
    let mut file = io::BufReader::with_capacity(PIECE, File::open(a.get("file")?)?);
    let note = vouch(&vk, &check_vkey, &system, &h, &maker, &beacon, &commitment, &checked, &proof, &mut file)?;
    eprintln!("the proof verifies and the file passes: {:.1} s", t.elapsed().as_secs_f64());
    println!("0x{} {slot} 0x{}", hex(&h.seed), hex(&note));
    Ok(())
}

fn output_key_cmd(args: &[String]) -> Result<()> {
    if args.is_empty() { return Err("output-key takes the shares' points".into()); }
    let mut sum = ProjectivePoint::IDENTITY;
    for p in args {
        sum += PublicKey::from_sec1_bytes(&unhex::<33>(p)?).map_err(|_| format!("{p} is not a point"))?.to_projective();
    }
    if sum == ProjectivePoint::IDENTITY { return Err("the points add up to no key".into()); }
    let point: [u8; 33] = sum.to_affine().to_encoded_point(true).as_bytes().try_into().expect("a compressed point");
    println!("0x{}", hex(&output_key(&point).ok_or("the tweak is not a scalar")?));
    Ok(())
}

fn words(args: &[String]) -> Result<()> {
    if args.len() != 1 || args[0] != "--toy" { return Err("words --toy (a real gate's words: examples/v2statement and examples/encwords)".into()); }
    let h = header(&toy_statement(), &TOY, [0u8; 32], [0u64; 5].map(Fr::from));
    println!("{},{},{},{},{},{},{},{},{}", h.unknowns, h.n, h.k1, h.k2, h.jq, h.jr, h.k, h.d_r, h.g);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("commit") => commit(&args[1..]),
        Some("make") => make(&args[1..]),
        Some("check") => check(&args[1..]),
        Some("output-key") => output_key_cmd(&args[1..]),
        Some("words") => words(&args[1..]),
        _ => Err("usage: taxis-ops-maker commit|make|check|output-key|words (see the top of src/main.rs)".into()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
