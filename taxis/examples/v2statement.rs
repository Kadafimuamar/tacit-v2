//! The five public inputs a v2 lock (`taxis/STATEMENT-v2.md`) fixes for a gate or a pool, a seed and a gate program, as
//! the contract's `header(seed)` builds them, for a lock made off chain (`taxis share` takes the JSON this prints).
//!
//! cargo run --release --example v2statement -- [--versioned <lock version> <horizon>] [--level 112|100] (--vk-bin <groth16_vk.bin> | --dev-key <export.txt>) <gate vkey, 0x + 64 hex> <chain id> <pool> <seed> <out.json> [<pool header, hex>]
//!
//! --versioned makes a kind 2 statement, the seat gate's (`TaxisSeatGate`): it names the lock's version and the time
//! from which it is at risk, the gate's `LOCK_VERSION()` and `HORIZON()` (unix seconds). Without it the statement is
//! kind 1's. <pool> is the contract that holds the burn: the gate's address, or the pool's.
//! --level is the one the lock's shares are made under, as `taxis share --level`: 112 (the default, `lock::TABLE4_G112`,
//! the seat gate's) or 100 (`lock::TABLE4`, for a pool pinned with it). The nonce depends on it.
//!
//! --vk-bin is the key the BLS12-381 ceremony sealed (taxis/STATEMENT-v2.md, `tools/bridge/ceremony/groth16_vk.bin`), refused unless its
//! sha256 is the sealed key's; --dev-key takes a single-party test key from an `export` text, and with it the statement is for a test.
//!
//! With the pool's header for the seed (`taxis-gate.mjs pool-header`), the run fails, and writes nothing, unless the statement
//! encodes to exactly that header: a pool pins the encoder's words for every lock, and a seed whose statement encodes to
//! another size cannot be shared into it. Try another seed then.
//!
//! The ciphertext id hashes the encoder's words, one of which is the unknown count of the statement's encoding, and the
//! nonce is one of the encoded inputs: the inputs are encoded until the words stop changing.
use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use std::collections::HashSet;
use sha2::{Digest, Sha256};
use tacit_taxis::enc::Builder;
use tacit_taxis::file::{ciphertext_id, proof_nonce, proof_nonce_input};
use tacit_taxis::g16_bls::{encode, p_big};
use tacit_taxis::lock::{check_pool_header, header, params_of};
use tacit_taxis::sp1::{split_key_flag, KeyChoice};

const VK_ROOT: &str = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352";

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim().trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn dec(x: &Fr) -> String {
    num_bigint::BigUint::from_bytes_be(&x.into_bigint().to_bytes_be()).to_string()
}

fn main() {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    // --level and --versioned stand anywhere before the positional arguments are read
    let mut params = params_of(112).expect("112 is a level");
    let mut versioned: Option<(u16, u64)> = None;
    let mut i = 0;
    while i < a.len() {
        match a[i].as_str() {
            "--level" => {
                let level = a.get(i + 1).and_then(|v| v.parse::<u32>().ok()).and_then(params_of);
                params = level.unwrap_or_else(|| panic!("--level is 112 (TABLE4_G112) or 100 (TABLE4)"));
                a.drain(i..i + 2);
            }
            "--versioned" => {
                let version = a.get(i + 1).and_then(|v| v.parse::<u16>().ok());
                let horizon = a.get(i + 2).and_then(|v| v.parse::<u64>().ok());
                versioned = match (version, horizon) {
                    (Some(v), Some(h)) => Some((v, h)),
                    _ => panic!("--versioned takes the gate's LOCK_VERSION() and HORIZON(), two decimal numbers"),
                };
                a.drain(i..i + 3);
            }
            _ => i += 1,
        }
    }
    let (key, a) = split_key_flag(&a).unwrap_or_else(|e| panic!("{e}"));
    if key.is_dev() {
        eprintln!("WARNING: --dev-key is a single-party key, for tests: a statement made for it is for a test");
    }
    // the export file is the key of --dev-key, and there is none with --vk-bin
    let (export, rest) = match (&key, &a[..]) {
        (KeyChoice::Dev, [e, rest @ ..]) => (Some(e), rest),
        (KeyChoice::Sealed(_), rest) => (None, rest),
        (KeyChoice::Dev, []) => panic!("--dev-key takes an export file, see the top of the file"),
    };
    let (gate, chain, pool, seed, out, pool_header) = match rest {
        [g, c, p, s, o] => (g, c, p, s, o, None),
        [g, c, p, s, o, h] => (g, c, p, s, o, Some(unhex(h))),
        _ => panic!("five or six arguments after the key, see the top of the file"),
    };
    let vk = key.vk(export.map(|e| std::fs::read_to_string(e).unwrap()).as_deref()).unwrap_or_else(|e| panic!("{e}"));
    let chain: u64 = chain.parse().unwrap();
    let (pool, seed): (Vec<u8>, [u8; 32]) = (unhex(pool), unhex(seed).try_into().unwrap());
    assert_eq!(pool.len(), 20);

    // S as the contract's `gateValues(seed)` and `taxis_gate_core::statement` / `statement_v2` build it: kind 1 is
    // `tag, 1, 60, chain id, pool, seed`; kind 2 is `tag, 2, 70, chain id, pool, seed, lock version, horizon`
    let mut s = b"tacit-taxis-statement-v2".to_vec();
    s.extend_from_slice(&(if versioned.is_some() { 2u32 } else { 1u32 }).to_le_bytes());
    s.extend_from_slice(&(if versioned.is_some() { 70u32 } else { 60u32 }).to_le_bytes());
    s.extend_from_slice(&chain.to_le_bytes());
    s.extend_from_slice(&pool);
    s.extend_from_slice(&seed);
    if let Some((version, horizon)) = versioned {
        s.extend_from_slice(&version.to_le_bytes());
        s.extend_from_slice(&horizon.to_le_bytes());
    }
    let mut d: [u8; 32] = Sha256::digest(&s).into();
    d[0] &= 0x1f;

    let mut public = [
        Fr::from_be_bytes_mod_order(&unhex(gate)),
        Fr::from_be_bytes_mod_order(&d),
        Fr::from(0u64),
        Fr::from_be_bytes_mod_order(&unhex(VK_ROOT)),
        Fr::from(0u64),
    ];
    let mut last = None;
    // The nonce depends on the ciphertext id, which hashes the unknown count, which depends on the nonce: the loop looks
    // for the fixed point. A word sequence that comes back to an id it left, without settling, has none: stop there.
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    #[allow(unused_assignments)]
    let mut header_of = None;
    loop {
        let mut b = Builder::<Fr>::new(p_big(), 8);
        encode(&mut b, &vk, &public, None);
        let (system, _) = b.finish();
        let h = header(&system, &params, seed, public);
        let id = ciphertext_id(&h);
        if last != Some(id) && !seen.insert(id) {
            panic!("the encoder's words cycle without settling (id {} came back): no nonce is a fixed point for this seed", id.iter().map(|x| format!("{x:02x}")).collect::<String>());
        }
        assert!(seen.len() <= 32, "the encoder's words did not settle in 32 rounds");
        println!("unknowns {} id {}", system.n, id.iter().map(|x| format!("{x:02x}")).collect::<String>());
        let words = proof_nonce(&h);
        public[4] = proof_nonce_input(words);
        if last == Some(id) {
            header_of = Some(h);
            println!("NONCE {},{},{},{}", words[0], words[1], words[2], words[3]);
            break;
        }
        last = Some(id);
    }
    if let Some(pool) = pool_header {
        let h = header_of.expect("the loop ends with a header");
        if let Err(why) = check_pool_header(&h, &pool) {
            eprintln!("{why}");
            std::process::exit(1);
        }
        println!("the statement encodes to the pool's header");
    }
    let json = format!("{{\"public_inputs\":[{}]}}\n", public.iter().map(|x| format!("\"{}\"", dec(x))).collect::<Vec<_>>().join(","));
    std::fs::write(out, &json).unwrap();
    print!("{json}");
}
