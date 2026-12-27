//! The key a lock is made for: the verifying key the BLS12-381 ceremony `tacit-bls-phase2-wrap` sealed
//! (`tools/bridge/ceremony/groth16_vk.bin`, head index 31).
//!
//! What is pinned here: the file is the one whose sha256 the crate (`sp1::SEALED_VK_SHA256`), `SHA256SUMS` and the seal
//! record give; the key `sp1::sealed_vk` builds from it is the key the file encodes, which is decided against a decimal
//! export made by `tools/bridge/verifier.py` (`data/sealed_vk.export.txt`, `data/gen-sealed-key-fixtures.py`), a decoder
//! that shares no code with this crate's; any other file is refused; and the four Taxis mainnet proofs that the on-chain
//! verifier accepts under that key verify under the key built here, and under no other input. What is not here: the
//! proving key, which is 8.7 GB and not in the repository, and a full-size encryption to this key.
use ark_bls12_381::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use tacit_taxis::enc::Builder;
use tacit_taxis::g16_bls::{encode, p_big, Proof, Vk};
use tacit_taxis::lock::VK_ROOT;
use tacit_taxis::sp1::{proof_from_export, sealed_vk, split_key_flag, vk_from_export, vk_from_gnark_bin, KeyChoice, SEALED_VK_SHA256};

const CEREMONY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tools/bridge/ceremony/");
const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/");

fn ceremony(name: &str) -> Vec<u8> {
    std::fs::read(format!("{CEREMONY}{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}
fn vk_bin() -> Vec<u8> {
    ceremony("groth16_vk.bin")
}
fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|x| x.to_string()).collect()
}
fn golden() -> String {
    std::fs::read_to_string(format!("{DATA}sealed_vk.export.txt")).unwrap()
}

// ---- the file

#[test]
fn the_file_is_the_one_the_ceremony_sealed() {
    let bytes = vk_bin();
    assert_eq!(bytes.len(), 732);
    assert_eq!(sha(&bytes), SEALED_VK_SHA256);
    // the sums that sit beside it, for every file they list, and the seal record that names the same key
    let sums = String::from_utf8(ceremony("SHA256SUMS")).unwrap();
    let mut listed = 0;
    for line in sums.lines() {
        let (hash, name) = line.split_once("  ").expect("hash, two spaces, name");
        assert_eq!(sha(&ceremony(name)), hash, "{name}");
        listed += 1;
    }
    assert_eq!(listed, 3);
    assert!(sums.contains(&format!("{SEALED_VK_SHA256}  groth16_vk.bin")));
    let seal = String::from_utf8(ceremony("groth16_vk.bin.seal.json")).unwrap();
    assert!(seal.contains(&format!("\"vk_sha256\": \"{SEALED_VK_SHA256}\"")), "the seal record names this key");
    assert!(seal.contains("\"head_index\": 31"));
}

#[test]
fn the_key_built_from_the_file_is_the_key_the_file_encodes() {
    let built = sealed_vk(&vk_bin()).unwrap();
    // an independent decoding of the same 732 bytes (python, big integers, no shared code) as decimal text
    let independent = vk_from_export(&golden());
    assert_eq!(built, independent);
    assert_eq!(built.ic.len(), 6);
    // the unchecked decoder reads the same key: the hash check is the only thing `sealed_vk` adds
    assert_eq!(vk_from_gnark_bin(&vk_bin()).unwrap(), built);
}

#[test]
fn any_other_file_is_not_the_sealed_key() {
    let good = vk_bin();
    // every single bit of it matters to the hash
    for i in 0..good.len() {
        for bit in [0u8, 7] {
            let mut bad = good.clone();
            bad[i] ^= 1 << bit;
            let e = sealed_vk(&bad).unwrap_err();
            assert!(e.contains("not the sealed verifying key") && e.contains(SEALED_VK_SHA256), "byte {i}: {e}");
        }
    }
    assert!(sealed_vk(&[]).is_err());
    assert!(sealed_vk(&good[..good.len() - 1]).is_err());
    let mut longer = good.clone();
    longer.push(0);
    assert!(sealed_vk(&longer).is_err());
}

// ---- the decoder, on files that are not a finished plain Groth16 key (it is the hash, not the decoder, that makes a file the
// sealed one; but a file the hash would take must also be a key, and these are the ways one is not)

const POINT_LEN: [usize; 6] = [48, 48, 96, 96, 48, 96];

/// where a field starts in the 732 bytes: alpha1, beta1, beta2, gamma2, delta1, delta2, then the K count and the rest
fn at(field: usize) -> usize {
    POINT_LEN[..field].iter().sum()
}

#[test]
fn the_decoder_refuses_what_is_not_a_finished_plain_key() {
    let good = vk_bin();
    let n_at = at(6);
    assert_eq!(n_at, 432);
    let refused = |bytes: &[u8], what: &str| {
        let e = vk_from_gnark_bin(bytes).unwrap_err();
        assert!(e.contains(what), "wanted {what:?}, got {e:?}");
    };
    // a prefix of it, at every length
    for len in 0..good.len() {
        assert!(vk_from_gnark_bin(&good[..len]).is_err(), "prefix of {len} bytes");
    }
    // a byte too many
    let mut more = good.clone();
    more.push(0);
    refused(&more, "after the key");
    // a point that is not compressed, one at infinity, one off the curve (x one more), one with the other sign (a valid point:
    // another key, so the sign flag is read)
    let mut bad = good.clone();
    bad[0] &= !0x80;
    assert!(vk_from_gnark_bin(&bad).is_err());
    let mut inf = good.clone();
    inf[at(2)..at(3)].iter_mut().for_each(|b| *b = 0);
    inf[at(2)] = 0xc0;
    refused(&inf, "beta2");
    let mut flipped = good.clone();
    flipped[0] ^= 0x20;
    let other = vk_from_gnark_bin(&flipped).unwrap();
    assert_eq!(other.alpha, -sealed_vk(&good).unwrap().alpha);
    let mut off = good.clone();
    off[47] ^= 1;
    assert!(vk_from_gnark_bin(&off).is_err() || vk_from_gnark_bin(&off).unwrap() != sealed_vk(&good).unwrap());
    // the number of K points, and the two lists after them
    for n in [0u32, 5, 7, 6 + (1 << 24)] {
        let mut m = good.clone();
        m[n_at..n_at + 4].copy_from_slice(&n.to_be_bytes());
        assert!(vk_from_gnark_bin(&m).is_err(), "{n} points");
    }
    let tail = good.len() - 8;
    for list in [tail, tail + 4] {
        let mut m = good.clone();
        m[list + 3] = 1;
        refused(&m, "not a plain Groth16 key");
    }
    // a key whose delta (or beta) is still gamma has had no phase-2 contribution
    let mut delta = good.clone();
    let gamma = good[at(3)..at(4)].to_vec();
    delta[at(5)..at(6)].copy_from_slice(&gamma);
    refused(&delta, "not a finished ceremony key");
    let mut beta = good.clone();
    beta[at(2)..at(3)].copy_from_slice(&gamma);
    refused(&beta, "not a finished ceremony key");
}

// ---- the flags that choose a key

#[test]
fn a_command_names_its_key_or_is_refused() {
    let real = format!("{CEREMONY}groth16_vk.bin");
    let sealed = sealed_vk(&vk_bin()).unwrap();
    // none: refused, and the message says what to pass
    let e = split_key_flag(&argv(&["a", "b"])).unwrap_err();
    assert!(e.contains("--vk-bin") && e.contains("--dev-key"), "{e}");
    // the sealed key, wherever the flag stands, with the other arguments kept in order
    let (key, rest) = split_key_flag(&argv(&["x", "--vk-bin", &real, "y", "z"])).unwrap();
    assert_eq!((key.clone(), rest), (KeyChoice::Sealed(sealed.clone()), argv(&["x", "y", "z"])));
    assert!(!key.is_dev());
    let (key, rest) = split_key_flag(&argv(&["x", "y", "--vk-bin", &real])).unwrap();
    assert_eq!((key, rest), (KeyChoice::Sealed(sealed.clone()), argv(&["x", "y"])));
    // the key of the export file: only by asking
    let (key, rest) = split_key_flag(&argv(&["--dev-key", "export.txt", "s.json"])).unwrap();
    assert_eq!((key.clone(), rest), (KeyChoice::Dev, argv(&["export.txt", "s.json"])));
    assert!(key.is_dev());
    // two keys, a flag with no file, a file that is not the key, a file that is not there
    assert!(split_key_flag(&argv(&["--vk-bin", &real, "--dev-key"])).unwrap_err().contains("two keys"));
    assert!(split_key_flag(&argv(&["--vk-bin"])).unwrap_err().contains("takes the path"));
    let other = format!("{DATA}sealed_vk.export.txt");
    let e = split_key_flag(&argv(&["--vk-bin", &other])).unwrap_err();
    assert!(e.contains("not the sealed verifying key"), "{e}");
    assert!(split_key_flag(&argv(&["--vk-bin", "/nonexistent/groth16_vk.bin"])).is_err());
}

#[test]
fn the_sealed_key_takes_an_export_that_carries_it_and_no_other() {
    let sealed = sealed_vk(&vk_bin()).unwrap();
    let key = KeyChoice::Sealed(sealed.clone());
    // no export: the key itself; the export of the same key: the key
    assert_eq!(key.vk(None).unwrap(), sealed);
    assert_eq!(key.vk(Some(&golden())).unwrap(), sealed);
    // the export of another key (here alpha is the generator): its proof was made under something else, and is refused
    let alpha = golden().lines().find(|l| l.starts_with("alpha ")).unwrap().to_string();
    let g = G1Affine::generator();
    let other = golden().replace(&alpha, &format!("alpha {} {}", g.x, g.y));
    assert_ne!(other, golden());
    let e = key.vk(Some(&other)).unwrap_err();
    assert!(e.contains("another key than the sealed one"), "{e}");
    // a dev key is the export's, and needs one
    assert_eq!(KeyChoice::Dev.vk(Some(&other)).unwrap(), vk_from_export(&other));
    assert_ne!(KeyChoice::Dev.vk(Some(&other)).unwrap(), sealed);
    assert!(KeyChoice::Dev.vk(None).is_err());
}

// ---- real proofs

struct RealProof {
    name: String,
    program_vkey: Vec<u8>,
    nonce: String,
    public_values: Vec<u8>,
    proof: Proof,
}

fn fq(word: &[u8]) -> Fq {
    assert_eq!(word.len(), 64);
    assert!(word[..16].iter().all(|b| *b == 0), "a 48-byte field element, padded");
    let x = Fq::from_be_bytes_mod_order(&word[16..]);
    assert_eq!(x.into_bigint().to_bytes_be(), word[16..], "canonical");
    x
}

/// A (128 bytes), B (256: x.c0, x.c1, y.c0, y.c1) and C (128), as EIP-2537 writes them
fn proof_from_eip2537(b: &[u8]) -> Proof {
    assert_eq!(b.len(), 512);
    Proof {
        a: G1Affine::new(fq(&b[0..64]), fq(&b[64..128])),
        b: G2Affine::new(Fq2::new(fq(&b[128..192]), fq(&b[192..256])), Fq2::new(fq(&b[256..320]), fq(&b[320..384]))),
        c: G1Affine::new(fq(&b[384..448]), fq(&b[448..512])),
    }
}

fn real_proofs() -> Vec<RealProof> {
    let text = std::fs::read_to_string(format!("{DATA}sealed_proofs.txt")).unwrap();
    let mut out: Vec<RealProof> = Vec::new();
    let (mut name, mut vkey, mut nonce, mut pv) = (String::new(), vec![], String::new(), vec![]);
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let (k, v) = line.split_once(' ').unwrap();
        match k {
            "proof" => name = v.to_string(),
            "program_vkey" => vkey = unhex(v),
            "nonce" => nonce = v.to_string(),
            "public_values" => pv = unhex(v),
            "proof_bytes" => out.push(RealProof { name: name.clone(), program_vkey: vkey.clone(), nonce: nonce.clone(), public_values: pv.clone(), proof: proof_from_eip2537(&unhex(v)) }),
            other => panic!("unknown line {other}"),
        }
    }
    out
}

/// the five public inputs, as `BridgeSP1Verifier._verify` takes them: the program's key, sha256 of the public values with
/// the top three bits cleared, the exit code (zero), SP1's vk root and the nonce
fn public_of(p: &RealProof) -> Vec<Fr> {
    let mut digest: [u8; 32] = Sha256::digest(&p.public_values).into();
    digest[0] &= 0x1f;
    vec![
        Fr::from_be_bytes_mod_order(&p.program_vkey),
        Fr::from_be_bytes_mod_order(&digest),
        Fr::from(0u64),
        Fr::from_be_bytes_mod_order(&VK_ROOT),
        Fr::from_str(&p.nonce).ok().expect("a field element"),
    ]
}

#[test]
fn the_four_mainnet_proofs_verify_under_the_sealed_key_and_nothing_else() {
    let vk: Vk = sealed_vk(&vk_bin()).unwrap();
    let proofs = real_proofs();
    assert_eq!(proofs.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["testlane", "canary", "vending", "tripwire"]);
    for (i, p) in proofs.iter().enumerate() {
        let public = public_of(p);
        assert!(vk.verify(&public, &p.proof), "{} verifies under the sealed key", p.name);
        // not under another statement: the public values, the program, the nonce
        let mut changed = p.public_values.clone();
        *changed.last_mut().unwrap() ^= 1;
        let wrong_values = public_of(&RealProof { public_values: changed, program_vkey: p.program_vkey.clone(), nonce: p.nonce.clone(), name: p.name.clone(), proof: p.proof });
        assert!(!vk.verify(&wrong_values, &p.proof), "{}: other public values", p.name);
        for slot in [0usize, 1, 3, 4] {
            let mut wrong = public.clone();
            wrong[slot] += Fr::from(1u64);
            assert!(!vk.verify(&wrong, &p.proof), "{}: public input {slot} changed", p.name);
        }
        let mut exit = public.clone();
        exit[2] = Fr::from(1u64);
        assert!(!vk.verify(&exit, &p.proof), "{}: a failed exit code", p.name);
        // not another proof's inputs
        let other = &proofs[(i + 1) % proofs.len()];
        assert!(!vk.verify(&public_of(other), &p.proof), "{} under {}'s inputs", p.name, other.name);
        // not another key: the sealed key with its alpha replaced by the generator
        let mut forged = vk.clone();
        forged.alpha = G1Affine::generator();
        assert!(!forged.verify(&public, &p.proof), "{} under a changed alpha", p.name);
        // not a proof with its C replaced by its A
        assert!(!vk.verify(&public, &Proof { c: p.proof.a, ..p.proof }), "{}: a changed proof", p.name);
    }
    // the vk root of those proofs is the pool's: `lock::VK_ROOT` is `TaxisPool.VK_ROOT`, which `pool_header.rs` pins
    assert_eq!(VK_ROOT.to_vec(), unhex("002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352"));
}

/// what `taxis open` does with a proof once the key has passed: the verifier's equations are encoded with the proof as the
/// witness, and every one is satisfied (`tests/g16_bls.rs` shows that a wrong input fails some, so zero is no vacuous count)
#[test]
fn a_real_proof_satisfies_every_equation_of_the_encoded_verifier() {
    let vk = sealed_vk(&vk_bin()).unwrap();
    let proofs = real_proofs();
    let p = &proofs[0];
    let mut b = Builder::<Fr>::new(p_big(), 8);
    b.keep = false;
    encode(&mut b, &vk, &public_of(p), Some(&p.proof));
    assert_eq!(b.stats.unsatisfied, 0, "the real proof satisfies the encoding");
    assert!(b.stats.constraints > 0);
}

/// the `export` text that carries a proof is read the same by `proof_from_export` as the EIP-2537 bytes are here
#[test]
fn an_export_proof_reads_as_its_numbers() {
    let p = &real_proofs()[0].proof;
    let dec = |x: &Fq| x.to_string();
    let text = format!(
        "a {} {}\nb {} {} {} {}\nc {} {}\n",
        dec(&p.a.x), dec(&p.a.y), dec(&p.b.x.c0), dec(&p.b.x.c1), dec(&p.b.y.c0), dec(&p.b.y.c1), dec(&p.c.x), dec(&p.c.y)
    );
    assert_eq!(proof_from_export(&text), *p);
}
