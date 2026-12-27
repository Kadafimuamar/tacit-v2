//! Make a share of a lock, or open a lock. Both need a large machine at full size (hundreds of GB of memory).
//!
//! Every command that makes or opens a lock takes a key flag (without one it refuses to run): `--vk-bin <groth16_vk.bin>`
//! is the verifying key the BLS12-381 ceremony `tacit-bls-phase2-wrap` sealed (`tools/bridge/ceremony/groth16_vk.bin`; the
//! file is refused unless its sha256 is the sealed key's, `tacit_taxis::sp1::SEALED_VK_SHA256`), which is the key every
//! lock that is to hold coins is made for. `--dev-key` takes the key from the `export` text instead (gnark's export of a
//! key and proof, as sp1's `export` tool prints it): a single-party key, for tests only, which says so on stderr every
//! time; whoever made such a key can open every lock made for it.
//!
//!   taxis share [--level 112|100] [--pool-header <hex>] (--vk-bin <groth16_vk.bin> | --dev-key <export.txt>) <statement.json> <seed: 64 hex> <maker: 40 hex> <out.lock>
//!       writes out.lock (the encrypted share) and out.lock.share (its point, signature and maker); the maker is the
//!       Ethereum account that will send the share to the pool, which the signature names. --pool-header is what
//!       `taxis-gate.mjs pool-header` prints (0x and hex, or a file holding it): the share is refused before any
//!       encrypting if the seed's statement does not encode to that header, which the pool would refuse after it.
//!       With --dev-key the export file comes first, before <statement.json>; with --vk-bin there is none.
//!   taxis open --output-key <64 hex> [--wait | --wait-proof] (--vk-bin <groth16_vk.bin> | --dev-key) <export.txt> <proof.json> <a.lock> [<b.lock> ...]
//!       opens every share with one proof and writes the lock's private key to a.lock.key, only if the shares add up to
//!       --output-key, the lock's Bitcoin output key as the pool lists it (`outputKey(seed)`); --wait-proof reads the
//!       locks first and then waits for the proof files. The export file carries the proof (and its key: with --vk-bin
//!       that key has to be the sealed one, and the proof is checked under it; with --dev-key it is the key used)
//!   taxis pay-script (--domain <32 hex> | --chain-id <n> --reserver <40 hex>) <account: 40 hex> [<reference: 64 hex>]
//!       prints the OP_RETURN script (hex) a deposit into a TaxisPool or a TaxisWeGate carries, naming the account that is
//!       minted to; the payment's other output pays the lock (`OP_1 PUSH32 <output key>`), see src/pay.rs. The script
//!       carries the pool's mint domain, and a payment without the exact domain mints nothing: --domain is what
//!       `mintDomain()` of the pool's locks contract returns, or --chain-id and --reserver (the pool's address, or the
//!       gate's) derive it the way the contract does, and print it on stderr to be compared with that call before paying
//!   taxis seed [--level 112|100] [--write-seed] [--pool-header <hex>] (--vk-bin <groth16_vk.bin> | --dev-key <export.txt>) <statement.json> <seed: 64 hex> <out.lock>
//!       a lock that holds a 32-byte seed (an earlier design's: no gate in this tree takes one): writes out.lock and out.lock.commit
//!       (the seed's hash commitment, public). The seed itself is written to out.lock.maker.seed (mode 0600: derive the
//!       output from it, then delete it) only with --write-seed; without it the seed is not kept anywhere.
//!   taxis open-seed [--wait] (--vk-bin <groth16_vk.bin> | --dev-key) <export.txt> <proof.json> <a.lock>
//!       opens a seed lock and writes its seed to a.lock.seed (mode 0600)
//!   taxis check-share --vk-bin <groth16_vk.bin> [--toy] --check-vkey <64 hex> --pool-header <hex> --slot <n> --maker <40 hex>
//!                     --beacon <64 hex> --commitment <64 hex> <checked.bin> <proof.bin> <share.lock>
//!       what a maker of a seat-gate lock runs on another maker's share before it vouches (`TaxisSeatDraw.vouch`), and
//!       on its own before it sends it. The three files are the ones the share's maker published: the 1041 bytes it
//!       gave `shareChecked`, the 512 bytes of its claim's proof, and its file. The rest is read from the chain:
//!       --check-vkey is the draw's `CHECK_VKEY()`, --pool-header the gate's `header(seed)`, --slot, --maker and
//!       --commitment that share's slot, maker and commitment (`membersOf(seed)`), --beacon the lock's (`lockOf(seed)`).
//!       It verifies the proof under the sealed key for exactly that check key and that checked share's public values
//!       (a Groth16 proof and no other kind: `checked::check_proof`), reads the whole file and holds it to the claim
//!       (`checked::check_share`), and only then prints one line, the three arguments of `vouch(bytes32,uint256,bytes32)`:
//!       the seed, the slot and the note, which is made of the bytes checked here, so the draw refuses the vouch if
//!       they are not the ones that maker put in. Anything else is a reason on stderr and exit 1: do not vouch then.
//!       --dev-key is refused: the proof is checked under the sealed key alone. --toy is for a test gate deployed with
//!       the toy words (a two-word statement under `lock::TOY` in place of the gate program's verifier): such a lock
//!       hides nothing. Without it the header's parameters must be a level's (`lock::params_of`), and the statement is
//!       encoded as `taxis share` encodes it, which at a lock's full size takes its time and memory before the file is read.
//!
//! --level picks the parameters a new lock is made under: 112 (the default, `lock::TABLE4_G112`) or
//! 100 (`lock::TABLE4`, for a pool pinned before it). Opening reads them from the lock's own header.
//!
//! statement.json needs only "public_inputs"; every maker of a lock uses the same statement and seed.
use ark_bls12_381::Fr;
use std::io::{BufReader, BufWriter, Write};
use std::time::Instant;
use zeroize::Zeroize;
use tacit_taxis::enc::{Builder, Lin};
use tacit_taxis::file::{read, read_header};
use tacit_taxis::g16_bls::{encode, p_big};
use tacit_taxis::lock::{check_output_key, check_pool_header, check_statement, header, lock_point, lock_secret, make_seed_to, make_to, open, open_seed, params_of, Params, Share, TOY};
use tacit_taxis::sp1::{proof_from_export, split_key_flag, try_public_from_json, KeyChoice};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// a statement has five public inputs; checked before anything encodes it (the encoder asserts on the count)
fn five_inputs(public: &[Fr]) -> Result<[Fr; 5]> {
    public.try_into().map_err(|_| format!("a statement has five public inputs, this one has {}", public.len()).into())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    let s = s.trim();
    if s.len() != 2 * N || !s.is_ascii() { return Err(format!("expected {} hex characters", 2 * N).into()); }
    let mut out = [0u8; N];
    for (i, v) in out.iter_mut().enumerate() { *v = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?; }
    Ok(out)
}
/// a lock made for a key that one party made alone can be opened by that party: said every time, on stderr
fn warn_dev(key: &KeyChoice) {
    if key.is_dev() {
        eprintln!("WARNING: --dev-key is a single-party key, for tests. Whoever made it can open every lock made for it: never make a lock that is to hold coins with it (use --vk-bin <groth16_vk.bin>)");
    }
}
fn stage<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let out = f();
    println!("{name}: {:.1} s", t.elapsed().as_secs_f64());
    out
}

fn share(args: &[String]) -> Result<()> {
    let (key, args) = split_key_flag(args)?;
    warn_dev(&key);
    let (pool_header, args) = split_pool_header(&args)?;
    let (params, args) = split_level(&args)?;
    // the export file is the key of --dev-key, and does not exist with --vk-bin
    let (export, [statement, seed, maker, out]) = (match (&key, &args[..]) {
        (KeyChoice::Dev, [export, rest @ ..]) => (Some(export), rest),
        (KeyChoice::Sealed(_), rest) => (None, rest),
        (KeyChoice::Dev, []) => return Err("share --dev-key takes <export.txt> <statement.json> <seed> <maker> <out.lock>".into()),
    }) else {
        return Err("share takes (--vk-bin <groth16_vk.bin> | --dev-key <export.txt>) <statement.json> <seed: 64 hex> <maker: 40 hex> <out.lock>".into());
    };
    let vk = key.vk(export.map(std::fs::read_to_string).transpose()?.as_deref())?;
    let public = try_public_from_json(&std::fs::read_to_string(statement)?)?;
    let five = five_inputs(&public)?;
    let mut b = Builder::<Fr>::new(p_big(), 8);
    stage("encode the statement", || encode(&mut b, &vk, &public, None));
    let (system, _) = b.finish();
    let public = five;
    let h = header(&system, &params, unhex::<32>(seed)?, public);
    check_statement(&h)?;
    if let Some(pool) = &pool_header { check_pool_header(&h, pool)?; }
    let maker = unhex::<20>(maker)?;
    // encrypted and written a row at a time (`lock::make_to`): the lock's points are never all in memory
    let share = stage("encrypt and write the share", || {
        let mut w = BufWriter::new(std::fs::File::create(out)?);
        make_to(&system, &h, &maker, &mut w)
    })?;
    std::fs::write(format!("{out}.share"), format!("{}\n{}\n{}\n", hex(&share.point), hex(&share.proof), hex(&maker)))?;
    println!("share {}", hex(&share.point));
    Ok(())
}

/// a file only its owner reads, never overwritten
fn write_private(path: &str, text: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())?;
    Ok(())
}

/// a lock file opens only with a proof of its own statement, on a system of its own size: a file that says otherwise
/// is refused here, not left to fail (or panic) in the decryption
fn check_opens(h: &tacit_taxis::file::Header, public: &[Fr], unknowns: usize) -> Result<()> {
    if h.public.as_slice() != public { return Err("the proof's public inputs are not the lock's".into()); }
    if h.unknowns != unknowns { return Err("the lock was made for another statement: its unknowns differ".into()); }
    Ok(())
}

/// `--pool-header <hex or a file of it>`: the header the pool builds for the seed, and the other arguments
fn split_pool_header(args: &[String]) -> Result<(Option<Vec<u8>>, Vec<String>)> {
    let Some(at) = args.iter().position(|a| a == "--pool-header") else { return Ok((None, args.to_vec())) };
    let value = args.get(at + 1).ok_or("--pool-header takes the header, in hex or as a file")?;
    let text = if std::path::Path::new(value).is_file() { std::fs::read_to_string(value)? } else { value.clone() };
    let text = text.trim().trim_start_matches("0x");
    if text.len() % 2 != 0 || !text.bytes().all(|c| c.is_ascii_hexdigit()) { return Err("--pool-header is not hex".into()); }
    let bytes = (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16)).collect::<std::result::Result<Vec<u8>, _>>()?;
    let rest = args.iter().enumerate().filter(|(i, _)| *i != at && *i != at + 1).map(|(_, a)| a.clone()).collect();
    Ok((Some(bytes), rest))
}

/// `--level 112|100`: the parameters a new lock is made under (`lock::params_of`). 112, the default, is txBTC generation
/// one's range (`lock::TABLE4_G112`); 100 is the earlier TABLE4, for a pool pinned with it. A pool's header pins the
/// range too (its ninth word), so `--pool-header` refuses a share made at the other level before any encrypting.
fn split_level(args: &[String]) -> Result<(Params, Vec<String>)> {
    let Some(at) = args.iter().position(|a| a == "--level") else { return Ok((params_of(112).expect("a level"), args.to_vec())) };
    let value = args.get(at + 1).ok_or("--level takes 112 or 100")?;
    let params = value.parse::<u32>().ok().and_then(params_of).ok_or("--level is 112 (TABLE4_G112) or 100 (TABLE4)")?;
    let rest = args.iter().enumerate().filter(|(i, _)| *i != at && *i != at + 1).map(|(_, a)| a.clone()).collect();
    Ok((params, rest))
}

/// `--write-seed` is the one switch of `seed`: returns it and the other arguments
fn split_write_seed(args: &[String]) -> (bool, Vec<String>) {
    (args.iter().any(|a| a == "--write-seed"), args.iter().filter(|a| *a != "--write-seed").cloned().collect())
}

fn seed_lock(args: &[String]) -> Result<()> {
    let (key, args) = split_key_flag(args)?;
    warn_dev(&key);
    let (pool_header, args) = split_pool_header(&args)?;
    let (params, args) = split_level(&args)?;
    let (write_seed, args) = split_write_seed(&args);
    let (export, [statement, seed, out]) = (match (&key, &args[..]) {
        (KeyChoice::Dev, [export, rest @ ..]) => (Some(export), rest),
        (KeyChoice::Sealed(_), rest) => (None, rest),
        (KeyChoice::Dev, []) => return Err("seed --dev-key takes <export.txt> <statement.json> <seed> <out.lock>".into()),
    }) else {
        return Err("seed takes (--vk-bin <groth16_vk.bin> | --dev-key <export.txt>) <statement.json> <seed: 64 hex> <out.lock>".into());
    };
    let vk = key.vk(export.map(std::fs::read_to_string).transpose()?.as_deref())?;
    let public = try_public_from_json(&std::fs::read_to_string(statement)?)?;
    let five = five_inputs(&public)?;
    let mut b = Builder::<Fr>::new(p_big(), 8);
    stage("encode the statement", || encode(&mut b, &vk, &public, None));
    let (system, _) = b.finish();
    let public = five;
    let h = header(&system, &params, unhex::<32>(seed)?, public);
    check_statement(&h)?;
    if let Some(pool) = &pool_header { check_pool_header(&h, pool)?; }
    let (mut secret, commitment) = stage("encrypt and write the seed", || make_seed_to(&system, &h, &mut BufWriter::new(std::fs::File::create(out)?)))?;
    if write_seed {
        write_private(&format!("{out}.maker.seed"), &format!("{}\n", hex(&secret)))?;
    } else {
        eprintln!("the seed was not written anywhere (pass --write-seed to keep it in {out}.maker.seed)");
    }
    secret.zeroize();
    // last: its presence says the lock file is whole (`open-seed --wait`)
    std::fs::write(format!("{out}.commit"), format!("{}\n", hex(&commitment)))?;
    println!("commitment {}", hex(&commitment));
    Ok(())
}

fn open_seed_cmd(args: &[String]) -> Result<()> {
    let (key, args) = split_key_flag(args)?;
    warn_dev(&key);
    let wait = args.iter().any(|a| a == "--wait");
    let args: Vec<String> = args.iter().filter(|a| *a != "--wait").cloned().collect();
    let [export, proof_json, lock] = &args[..] else { return Err("open-seed takes an export file, a proof file and a lock file".into()) };
    let text = std::fs::read_to_string(export)?;
    let (vk, proof) = (key.vk(Some(&text))?, proof_from_export(&text));
    let public = try_public_from_json(&std::fs::read_to_string(proof_json)?)?;
    five_inputs(&public)?;
    if !vk.verify(&public, &proof) { return Err("the proof does not verify".into()); }
    let mut b = Builder::<Fr>::new(p_big(), 8);
    stage("encode the proof", || encode(&mut b, &vk, &public, Some(&proof)));
    let (system, values) = b.finish();
    while wait && !std::path::Path::new(&format!("{lock}.commit")).exists() {
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
    if wait { std::thread::sleep(std::time::Duration::from_secs(5)); }
    let commitment = unhex::<32>(&std::fs::read_to_string(format!("{lock}.commit"))?)?;
    let (h, ct) = stage("read", || read(&mut BufReader::new(std::fs::File::open(lock)?)))?;
    check_opens(&h, &public, system.n)?;
    let mut seed = stage("open", || open_seed(&system, &values, &h, &commitment, &ct)).map_err(|e| format!("{lock}: {e}"))?;
    write_private(&format!("{lock}.seed"), &format!("{}\n", hex(&seed)))?;
    seed.zeroize();
    println!("opened the seed lock {}: seed written to {lock}.seed", hex(&commitment));
    Ok(())
}

fn open_all(args: &[String]) -> Result<()> {
    // --wait: encode the proof first and wait for the lock files (each is complete once its .share exists), so an opener
    // can start while the lock is still being made
    // --wait-proof: read the lock files first, then wait for the proof files (the export last, put in place whole by a
    // rename), so the read overlaps the proving
    let (key, args) = split_key_flag(args)?;
    warn_dev(&key);
    let wait = args.iter().any(|a| a == "--wait");
    let wait_proof = args.iter().any(|a| a == "--wait-proof");
    // the lock's output key, from the pool (`outputKeyOf(seed)`) and never from the files: what the shares must add up to
    let at = args.iter().position(|a| a == "--output-key").ok_or("open needs --output-key <64 hex>: the lock's output key as the pool lists it")?;
    let output_key = unhex::<32>(args.get(at + 1).ok_or("--output-key takes 64 hex characters")?)?;
    let args: Vec<String> = args.iter().enumerate().filter(|(i, a)| *a != "--wait" && *a != "--wait-proof" && *i != at && *i != at + 1).map(|(_, a)| a.clone()).collect();
    let [export, proof_json, locks @ ..] = &args[..] else { return Err("open takes an export file, a proof file and lock files".into()) };
    if locks.is_empty() { return Err("no lock files".into()); }
    let mut read_first = Vec::new();
    if wait_proof {
        for path in locks {
            read_first.push(Some(stage("read", || read(&mut BufReader::new(std::fs::File::open(path)?)))?));
        }
        while !std::path::Path::new(export).exists() || !std::path::Path::new(proof_json).exists() {
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    let text = std::fs::read_to_string(export)?;
    let (vk, proof) = (key.vk(Some(&text))?, proof_from_export(&text));
    let public = try_public_from_json(&std::fs::read_to_string(proof_json)?)?;
    five_inputs(&public)?;
    if !vk.verify(&public, &proof) { return Err("the proof does not verify".into()); }
    let mut b = Builder::<Fr>::new(p_big(), 8);
    stage("encode the proof", || encode(&mut b, &vk, &public, Some(&proof)));
    let (system, values) = b.finish();
    let (mut first, mut shares, mut scalars) = (None, vec![], vec![]);
    for (i, path) in locks.iter().enumerate() {
        while wait && !std::path::Path::new(&format!("{path}.share")).exists() {
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
        // the .share file is three short lines written in one call: give it a moment to land whole
        if wait { std::thread::sleep(std::time::Duration::from_secs(5)); }
        let (h, ct) = match read_first.get_mut(i).and_then(Option::take) {
            Some(done) => done,
            None => stage("read", || read(&mut BufReader::new(std::fs::File::open(path)?)))?,
        };
        check_opens(&h, &public, system.n)?;
        if *first.get_or_insert_with(|| h.clone()) != h { return Err(format!("{path} belongs to another lock").into()); }
        let text = std::fs::read_to_string(format!("{path}.share"))?;
        let mut lines = text.lines();
        let share = Share { point: unhex(lines.next().unwrap_or(""))?, proof: unhex(lines.next().unwrap_or(""))? };
        let maker = unhex::<20>(lines.next().unwrap_or(""))?;
        scalars.push(stage("open", || open(&system, &values, &h, &maker, &share, &ct)).map_err(|e| format!("{path}: {e}"))?);
        shares.push((maker, share));
    }
    let point = lock_point(&first.expect("at least one lock"), &shares).ok_or("a share does not verify")?;
    check_output_key(&point, &output_key)?;
    let out = format!("{}.key", locks[0]);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut key = lock_secret(&scalars);
    writeln!(options.open(&out)?, "{}", hex(&key))?;
    key.zeroize();
    println!("opened the lock {}: its INTERNAL private key is written to {out} (spend with the BIP-341 tweak applied: negate it if the point's y is odd, then add H_TapTweak(x))", hex(&point));
    Ok(())
}

const PAY_SCRIPT_USAGE: &str = "pay-script (--domain <32 hex> | --chain-id <n> --reserver <40 hex>) <account: 40 hex> [<reference: 64 hex>]";

/// the script `pay-script` prints, and the note for stderr when the domain was derived here
fn pay_script_hex(args: &[String]) -> Result<(String, Option<String>)> {
    let (mut domain, mut chain_id, mut reserver, mut rest) = (None, None, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or(PAY_SCRIPT_USAGE);
        match a.as_str() {
            "--domain" => domain = Some(unhex::<16>(value()?)?),
            "--chain-id" => chain_id = Some(value()?.parse::<u64>().map_err(|_| "--chain-id is a number")?),
            "--reserver" => reserver = Some(unhex::<20>(value()?)?),
            _ => rest.push(a.clone()),
        }
    }
    let (domain, note) = match (domain, chain_id, reserver) {
        (Some(d), None, None) => (d, None),
        (None, Some(c), Some(r)) => {
            let d = tacit_taxis::pay::mint_domain(c, &r);
            (d, Some(format!("mint domain {} (chain id {c}, reserver {}): compare it with `mintDomain()` of the locks contract before paying", hex(&d), hex(&r))))
        }
        _ => return Err(format!("the pool's mint domain is required: --domain, or --chain-id with --reserver\nusage: taxis {PAY_SCRIPT_USAGE}").into()),
    };
    let to: [u8; 20] = unhex(rest.first().ok_or(PAY_SCRIPT_USAGE)?)?;
    if to == [0u8; 20] {
        return Err("the account to mint to is not zero".into());
    }
    if rest.len() > 2 {
        return Err(format!("usage: taxis {PAY_SCRIPT_USAGE}").into());
    }
    let reference: Option<[u8; 32]> = rest.get(1).map(|r| unhex(r)).transpose()?;
    Ok((hex(&tacit_taxis::pay::mint_script(&domain, &to, reference.as_ref())), note))
}

fn pay_script(args: &[String]) -> Result<()> {
    let (script, note) = pay_script_hex(args)?;
    if let Some(note) = note {
        eprintln!("{note}");
    }
    println!("{script}");
    Ok(())
}

const CHECK_SHARE_USAGE: &str = "check-share --vk-bin <groth16_vk.bin> [--toy] --check-vkey <64 hex> --pool-header <hex> --slot <n> --maker <40 hex> --beacon <64 hex> --commitment <64 hex> <checked.bin> <proof.bin> <share.lock>";

/// the two-word statement of `tests/lock.rs` and `examples/checked_share_job.rs`: what a test gate with toy words locks to
fn toy_statement() -> tacit_taxis::system::System<Fr> {
    let mut b = Builder::<Fr>::new(p_big(), 8);
    let (x, y) = (b.alloc(&2u32.into()), b.alloc(&3u32.into()));
    b.enforce(&[(Lin::word(x), Lin::word(y))], &Lin::constant(p_big() - 12345u32));
    b.finish().0
}

/// 32 or 20 bytes of hex as the chain's tools print them, with or without `0x`
fn unhex0x<const N: usize>(name: &str, s: &str) -> Result<[u8; N]> {
    unhex(s.strip_prefix("0x").unwrap_or(s)).map_err(|e| format!("{name}: {e}").into())
}

/// The line `check-share` prints: the arguments of `TaxisSeatDraw.vouch` for a share whose proof verified and whose
/// file passed (`checked::vouch`). An error for anything else, and nothing to vouch with.
fn vouch_args(args: &[String]) -> Result<String> {
    let (key, args) = split_key_flag(args)?;
    let KeyChoice::Sealed(vk) = key else { return Err("check-share takes --vk-bin <groth16_vk.bin> alone: a share's proof is checked under the sealed key".into()) };
    let (pool, args) = split_pool_header(&args)?;
    let pool = pool.ok_or("check-share needs --pool-header: the gate's `header(seed)`, in hex or as a file")?;
    let (mut toy, mut check_vkey, mut slot, mut maker, mut beacon, mut commitment, mut rest) = (false, None, None, None, None, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} takes a value\nusage: taxis {CHECK_SHARE_USAGE}"));
        match a.as_str() {
            "--toy" => toy = true,
            "--check-vkey" => check_vkey = Some(unhex0x::<32>(a, value()?)?),
            "--slot" => slot = Some(value()?.parse::<u64>().map_err(|_| "--slot is a number")?),
            "--maker" => maker = Some(unhex0x::<20>(a, value()?)?),
            "--beacon" => beacon = Some(unhex0x::<32>(a, value()?)?),
            "--commitment" => commitment = Some(unhex0x::<32>(a, value()?)?),
            _ => rest.push(a.clone()),
        }
    }
    let (Some(check_vkey), Some(slot), Some(maker), Some(beacon), Some(commitment), [checked, proof, lock]) = (check_vkey, slot, maker, beacon, commitment, &rest[..]) else {
        return Err(format!("usage: taxis {CHECK_SHARE_USAGE}").into());
    };
    let (checked, proof) = (std::fs::read(checked).map_err(|e| format!("{checked}: {e}"))?, std::fs::read(proof).map_err(|e| format!("{proof}: {e}"))?);
    // the lock: the statement encoded here must give the gate's own header, word for word, with the nonce it derives
    let theirs = read_header(&mut &pool[..]).map_err(|e| format!("--pool-header does not read as a lock's header: {e}"))?;
    let params = Params { n: theirs.n, k1: theirs.k1, k2: theirs.k2, k: theirs.k, d_r: theirs.d_r, g: theirs.g, jq: theirs.jq };
    // a real lock's parameters are a level's (`lock::params_of`): a header with others is a test gate's, and wants --toy
    let words = |p: &Params| (p.n, p.k1, p.k2, p.k, p.d_r, p.g, p.jq);
    let levels = if toy { vec![TOY] } else { [112, 100].into_iter().filter_map(params_of).collect() };
    if !levels.iter().any(|p| words(p) == words(&params)) {
        return Err(if toy { "--toy: the header's parameters are not lock::TOY's" } else { "the header's parameters are not a lock's (lock::TABLE4_G112 or lock::TABLE4): a test gate's toy lock takes --toy" }.into());
    }
    let t = Instant::now();
    let system = if toy {
        eprintln!("WARNING: --toy is a two-word statement, for a test gate deployed with the toy words. Such a lock hides nothing: never vouch for a lock that is to hold coins with it");
        toy_statement()
    } else {
        let mut b = Builder::<Fr>::new(p_big(), 8);
        encode(&mut b, &vk, &theirs.public, None);
        b.finish().0
    };
    let h = header(&system, &params, theirs.seed, theirs.public);
    check_pool_header(&h, &pool)?;
    check_statement(&h)?;
    eprintln!("the lock's statement: {} unknowns, {:.1} s", system.n, t.elapsed().as_secs_f64());
    let t = Instant::now();
    let mut file = BufReader::with_capacity(1 << 22, std::fs::File::open(lock).map_err(|e| format!("{lock}: {e}"))?);
    let note = tacit_taxis::checked::vouch(&vk, &check_vkey, &system, &h, &maker, &beacon, &commitment, &checked, &proof, &mut file)?;
    eprintln!("the proof verifies and the file passes: {:.1} s", t.elapsed().as_secs_f64());
    Ok(format!("0x{} {slot} 0x{}", hex(&h.seed), hex(&note)))
}

fn check_share(args: &[String]) -> Result<()> {
    println!("{}", vouch_args(args)?);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("share") => share(&args[1..]),
        Some("open") => open_all(&args[1..]),
        Some("pay-script") => pay_script(&args[1..]),
        Some("seed") => seed_lock(&args[1..]),
        Some("open-seed") => open_seed_cmd(&args[1..]),
        Some("check-share") => check_share(&args[1..]),
        _ => Err("usage: taxis share|open|pay-script|seed|open-seed|check-share (see the top of src/bin/taxis.rs)".into()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{open_all, open_seed_cmd, pay_script_hex, seed_lock, share, split_write_seed};
    use ark_bls12_381::Fr;

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|x| x.to_string()).collect()
    }

    // the known answer of tests/pay.rs, tests/taxis-tools.test.mjs and sol/test/MintDomain.t.sol: chain id 1, the reserver
    // 0x0102..14
    const DOMAIN: &str = "d880913e2d3d0c5354e906016d3d51cd";
    const RESERVER: &str = "0102030405060708090a0b0c0d0e0f1011121314";
    const ACCOUNT: &str = "00000000000000000000000000000000000a11ce";
    const SCRIPT: &str = "6a2a54584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce";

    #[test]
    fn pay_script_takes_the_domain_or_derives_it() {
        assert_eq!(pay_script_hex(&argv(&["--domain", DOMAIN, ACCOUNT])).unwrap(), (SCRIPT.to_string(), None));
        let (script, note) = pay_script_hex(&argv(&["--chain-id", "1", "--reserver", RESERVER, ACCOUNT])).unwrap();
        assert_eq!(script, SCRIPT);
        assert!(note.expect("a derived domain is shown").contains(DOMAIN), "to be compared with the chain's");
        // the options may follow the arguments, and a reference makes the longer script
        let reference = "11".repeat(32);
        let (with, _) = pay_script_hex(&argv(&[ACCOUNT, &reference, "--domain", DOMAIN])).unwrap();
        assert_eq!(with, format!("6a4a{}{}", &SCRIPT[4..], reference));
    }

    #[test]
    fn pay_script_refuses_what_would_make_a_payment_that_mints_nothing() {
        // the call of before the domain: just the account
        assert!(pay_script_hex(&argv(&[ACCOUNT])).is_err());
        // half of a derivation, two sources, a domain of the wrong size, a chain id that is no number
        assert!(pay_script_hex(&argv(&["--chain-id", "1", ACCOUNT])).is_err());
        assert!(pay_script_hex(&argv(&["--reserver", RESERVER, ACCOUNT])).is_err());
        assert!(pay_script_hex(&argv(&["--domain", DOMAIN, "--chain-id", "1", "--reserver", RESERVER, ACCOUNT])).is_err());
        assert!(pay_script_hex(&argv(&["--domain", &DOMAIN[2..], ACCOUNT])).is_err());
        assert!(pay_script_hex(&argv(&["--chain-id", "one", "--reserver", RESERVER, ACCOUNT])).is_err());
        // no account, the zero account, a reference of the wrong size, a third argument
        assert!(pay_script_hex(&argv(&["--domain", DOMAIN])).is_err());
        assert!(pay_script_hex(&argv(&["--domain", DOMAIN, &"00".repeat(20)])).is_err());
        assert!(pay_script_hex(&argv(&["--domain", DOMAIN, ACCOUNT, "11"])).is_err());
        assert!(pay_script_hex(&argv(&["--domain", DOMAIN, ACCOUNT, &"11".repeat(32), "extra"])).is_err());
    }

    const SEALED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tools/bridge/ceremony/groth16_vk.bin");
    const NOT_THE_KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/sealed_vk.export.txt");

    fn message(r: super::Result<()>) -> String {
        r.expect_err("an error").to_string()
    }

    /// the four commands that make or open a lock do nothing until they are told which key: no default is a dev key
    #[test]
    fn a_command_that_makes_or_opens_a_lock_names_its_key() {
        let old_call = argv(&["export.txt", "statement.json", "ff", "00", "out.lock"]);
        for run in [share, seed_lock, open_seed_cmd, open_all] {
            let e = message(run(&old_call));
            assert!(e.contains("--vk-bin") && e.contains("--dev-key"), "{e}");
        }
        // a file that is not the sealed key is refused by its hash, whatever it holds
        let e = message(share(&argv(&["--vk-bin", NOT_THE_KEY, "statement.json", "ff", "00", "out.lock"])));
        assert!(e.contains("not the sealed verifying key"), "{e}");
        let e = message(open_all(&argv(&["--output-key", &"00".repeat(32), "--vk-bin", NOT_THE_KEY, "export.txt", "proof.json", "a.lock"])));
        assert!(e.contains("not the sealed verifying key"), "{e}");
        // two keys
        let e = message(seed_lock(&argv(&["--vk-bin", SEALED, "--dev-key", "export.txt", "statement.json", "ff", "out.lock"])));
        assert!(e.contains("two keys"), "{e}");
    }

    /// SC14-05: a statement without five public inputs is refused with a message, before the encoder sees it
    #[test]
    fn a_statement_without_five_inputs_is_refused_before_it_is_encoded() {
        let dir = std::env::temp_dir().join(format!("taxis-five-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let st = dir.join("statement.json");
        std::fs::write(&st, r#"{"public_inputs": ["1", "2", "3", "4"]}"#).unwrap();
        let st = st.to_str().unwrap();
        let out = dir.join("out.lock");
        let out = out.to_str().unwrap();
        let e = message(seed_lock(&argv(&["--vk-bin", SEALED, st, &"11".repeat(32), out])));
        assert!(e.contains("five public inputs, this statement has 4"), "{e}");
        let e = message(share(&argv(&["--vk-bin", SEALED, st, &"11".repeat(32), &"22".repeat(20), out])));
        assert!(e.contains("five public inputs, this statement has 4"), "{e}");
        assert!(!std::path::Path::new(out).exists(), "nothing was written");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// with the sealed key there is no export file to give: the call of before it (an export file first) is one argument too many
    #[test]
    fn the_sealed_key_takes_no_export_file_and_the_dev_key_needs_one() {
        let e = message(share(&argv(&["--vk-bin", SEALED, "export.txt", "statement.json", "ff", "00", "out.lock"])));
        assert!(e.contains("share takes"), "{e}");
        let e = message(seed_lock(&argv(&["--vk-bin", SEALED, "export.txt", "statement.json", "ff", "out.lock"])));
        assert!(e.contains("seed takes"), "{e}");
        let e = message(share(&argv(&["--dev-key"])));
        assert!(e.contains("--dev-key takes"), "{e}");
        // the key passes, and the next thing read is the statement (or, with --dev-key, the export file): neither is here
        let e = message(share(&argv(&["--vk-bin", SEALED, "/nonexistent/statement.json", "ff", "00", "out.lock"])));
        assert!(e.contains("No such file"), "{e}");
        let e = message(share(&argv(&["--dev-key", "/nonexistent/export.txt", "statement.json", "ff", "00", "out.lock"])));
        assert!(e.contains("No such file"), "{e}");
    }

    const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/checked_proof.txt");

    fn unhex_all(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// `check-share`'s call for the toy lock's share of `tests/data/checked_proof.txt`, whose proof is a real one of the
    /// pinned check program: the checked share and the proof are written to `dir`. The share's file is not kept
    /// (8.6 MB): `dir/share.lock` is named, and is not there
    fn toy_call(dir: &std::path::Path) -> Vec<String> {
        let text = std::fs::read_to_string(FIXTURE).unwrap();
        let lines: Vec<&str> = text.lines().skip_while(|l| *l != "share toy").skip(1).take_while(|l| !l.starts_with("share ")).collect();
        let field = |name: &str| lines.iter().find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')).unwrap_or_else(|| panic!("{name}")).to_string();
        let bytes = |name: &str| unhex_all(&field(name));
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(path("checked.bin"), bytes("checked")).unwrap();
        std::fs::write(path("proof.bin"), bytes("proof")).unwrap();
        argv(&[
            "--vk-bin", SEALED, "--toy", "--check-vkey", &field("check_vkey"), "--pool-header", &field("pool_header"), "--slot", "1",
            "--maker", &field("maker"), "--beacon", &field("beacon"), "--commitment", &field("commitment"),
            &path("checked.bin"), &path("proof.bin"), &path("share.lock"),
        ])
    }

    /// F-01: `check-share` gives a line to vouch with for a share it checked whole, and a reason for anything short of
    /// that. The whole check passing is `tests/checked_proof.rs` (the library's `vouch`, with a file)
    #[test]
    fn check_share_gives_nothing_to_vouch_with_short_of_a_whole_check() {
        use super::{hex, vouch_args};
        use tacit_taxis::file::{read_header, write_header, Header};
        let dir = std::env::temp_dir().join(format!("taxis-check-share-{}", std::process::id()));
        let good = toy_call(&dir);
        let message = |a: &[String]| vouch_args(a).expect_err("an error").to_string();
        let at = |name: &str| good.iter().position(|x| x == name).unwrap_or_else(|| panic!("{name}"));
        let with = |name: &str, value: &str| { let mut a = good.clone(); a[at(name) + 1] = value.to_string(); a };
        let without = |name: &str, n: usize| { let mut a = good.clone(); a.drain(at(name)..at(name) + n); a };

        // the real proof verifies under the sealed key and the check key, and the toy statement encodes to the header
        // given: what is left is the file, which is not there, and then is not the share's
        let e = message(&good);
        assert!(e.contains("share.lock") && e.contains("No such file"), "{e}");
        std::fs::write(dir.join("share.lock"), b"not a lock").unwrap();
        let not_the_file = "the proof verifies, and the share or its file does not pass";
        assert!(message(&good).contains(not_the_file));
        // with or without 0x, as the chain's tools print a word
        let key = good[at("--check-vkey") + 1].clone();
        assert!(message(&with("--check-vkey", &format!("0x{key}"))).contains(not_the_file));

        // the key the proof is checked under: none, a dev key, a file that is not the sealed key
        assert!(message(&without("--vk-bin", 2)).contains("which key?"));
        let mut dev = good.clone();
        (dev[0], dev[1]) = ("--dev-key".into(), NOT_THE_KEY.into());
        assert!(message(&dev).contains("a share's proof is checked under the sealed key"));
        assert!(message(&with("--vk-bin", NOT_THE_KEY)).contains("not the sealed verifying key"));
        // the check key: of another program, and one that is no field element
        let other = format!("{}{}", &key[..63], if key.ends_with('0') { '1' } else { '0' });
        assert!(message(&with("--check-vkey", &other)).contains("the proof does not verify under the sealed key for this check key"));
        assert!(message(&with("--check-vkey", &"ff".repeat(32))).contains("the check key is not a field element"));

        // every value is named: the lock's header, the check key, the slot, the maker, the beacon, the commitment, three files
        assert!(message(&without("--pool-header", 2)).contains("check-share needs --pool-header"));
        for name in ["--check-vkey", "--slot", "--maker", "--beacon", "--commitment"] {
            assert!(message(&without(name, 2)).starts_with("usage: taxis check-share"), "{name}");
            let mut last = without(name, 2);
            last.push(name.into());
            assert!(message(&last).contains(&format!("{name} takes a value")), "{name}");
        }
        assert!(message(&good[..good.len() - 1]).starts_with("usage: taxis check-share"));
        assert!(message(&[good.clone(), argv(&["one-more"])].concat()).starts_with("usage: taxis check-share"));
        assert!(message(&with("--check-vkey", "00")).contains("--check-vkey: expected 64 hex characters"));
        assert!(message(&with("--maker", &"a0".repeat(32))).contains("--maker: expected 40 hex characters"));
        assert!(message(&with("--beacon", &"zz".repeat(32))).contains("--beacon"));
        assert!(message(&with("--slot", "one")).contains("--slot is a number"));

        // the header is the one the statement encodes to, with a lock's public inputs and a lock's parameters
        let theirs = read_header(&mut &unhex_all(&good[at("--pool-header") + 1])[..]).unwrap();
        let header_of = |change: &dyn Fn(&mut Header)| {
            let (mut h, mut bytes) = (theirs.clone(), Vec::new());
            change(&mut h);
            write_header(&mut bytes, &h).unwrap();
            with("--pool-header", &hex(&bytes))
        };
        assert!(message(&header_of(&|_| ())).contains(not_the_file), "the header as it was");
        assert!(message(&with("--pool-header", "00")).contains("--pool-header does not read as a lock's header"));
        assert!(message(&header_of(&|h| h.unknowns += 1)).contains("encodes to unknowns = 804, and the pool pins unknowns = 805"));
        assert!(message(&header_of(&|h| h.public[2] = 1u64.into())).contains("public input 2, the exit code, is not 0"));
        assert!(message(&header_of(&|h| h.public[3] += Fr::from(1u64))).contains("public input 3 is not SP1's vk root"));
        assert!(message(&header_of(&|h| h.seed[0] ^= 1)).contains("public input 4 is not this header's proof nonce"));
        assert!(message(&header_of(&|h| h.g += 1)).contains("--toy: the header's parameters are not lock::TOY's"));
        // without --toy a toy lock's header is no lock's, said before any statement is encoded
        assert!(message(&without("--toy", 1)).contains("the header's parameters are not a lock's"));

        // what the maker published: a checked share a byte short, a proof of another kind (megabytes of JSON), neither there
        let checked = std::fs::read(dir.join("checked.bin")).unwrap();
        std::fs::write(dir.join("short.bin"), &checked[1..]).unwrap();
        assert!(message(&good.iter().map(|a| a.replace("checked.bin", "short.bin")).collect::<Vec<_>>()).contains("the checked share is not one"));
        std::fs::write(dir.join("compressed.json"), vec![b'{'; 1 << 21]).unwrap();
        assert!(message(&good.iter().map(|a| a.replace("proof.bin", "compressed.json")).collect::<Vec<_>>()).contains("a proof is 512 bytes"));
        assert!(message(&good.iter().map(|a| a.replace("proof.bin", "none.bin")).collect::<Vec<_>>()).contains("No such file"));
        assert!(message(&good.iter().map(|a| a.replace("checked.bin", "none.bin")).collect::<Vec<_>>()).contains("No such file"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_level_picks_the_range() {
        use super::split_level;
        use tacit_taxis::lock::{TABLE4, TABLE4_G112};
        let args: Vec<String> = ["a", "b"].iter().map(|x| x.to_string()).collect();
        let (p, rest) = split_level(&args).unwrap();
        assert_eq!((p.g, rest), (TABLE4_G112.g, args.clone()), "112 is the default");
        let with: Vec<String> = ["a", "--level", "100", "b"].iter().map(|x| x.to_string()).collect();
        let (p, rest) = split_level(&with).unwrap();
        assert_eq!((p.g, rest), (TABLE4.g, args.clone()));
        for bad in ["99", "128", "x"] {
            let with: Vec<String> = ["a", "--level", bad].iter().map(|x| x.to_string()).collect();
            assert!(split_level(&with).is_err(), "{bad}");
        }
        assert!(split_level(&["--level".to_string()]).is_err());
    }

    #[test]
    fn the_seed_is_kept_only_when_asked() {
        let args: Vec<String> = ["a", "b", "c", "d"].iter().map(|x| x.to_string()).collect();
        assert_eq!(split_write_seed(&args), (false, args.clone()));
        let mut with = args.clone();
        with.insert(2, "--write-seed".into());
        assert_eq!(split_write_seed(&with), (true, args));
    }
}
