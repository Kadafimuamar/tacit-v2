//! The proof of a checked share, as a checker takes it before it vouches (`checked::check_proof`, `checked::vouch`), on
//! two real proofs (`data/checked_proof.txt`). Each was made by `taxis-filecheck-prove prove` with the pinned build of
//! the file check's program (`repro/taxis-guests.sh`) and the ceremony's proving key, for a share that
//! `examples/checked_share_job.rs` made. `toy` is a share of the toy lock (`lock::TOY`, the two-word statement): its file
//! is 8.6 MB and is not kept. `tiny` is a share of the smallest lock there is, kept with its file.
//!
//! What is pinned here: the key those proofs are of is the one the draw is deployed with and the reproducible build
//! gives; each proof verifies under the sealed key for its own checked share's public values, and for no other share,
//! program key, exit code, vk root or nonce; bytes that are not a Groth16 proof (512 bytes, three points of their
//! groups) are refused, so an SP1 proof of another kind is; the note is the one the chain's tools give; and `vouch`
//! gives it only for a proof that verifies and a file that passes, the proof first. What is not here: a share of a
//! full-size lock, and the prover (`taxis/filecheck-prove`, a crate of its own with SP1 under it).
use ark_bls12_381::{Fq, Fr, G1Affine};
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use tacit_taxis::checked::{check_proof, note, proof_inputs, vouch, Checked};
use tacit_taxis::file::{read_header, write_header, Header};
use tacit_taxis::g16_bls::Vk;
use tacit_taxis::lock::{check_statement, header, Params, VK_ROOT};
use tacit_taxis::sp1::{proof_from_eip2537, sealed_vk};
use tacit_taxis::system::{Constraint, System};

const TAXIS: &str = env!("CARGO_MANIFEST_DIR");

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn vk() -> Vk {
    sealed_vk(&std::fs::read(format!("{TAXIS}/../tools/bridge/ceremony/groth16_vk.bin")).unwrap()).unwrap()
}

/// one share of the fixture: what the lock's contracts give its checker, and what its maker published
struct Fixture {
    check_vkey: [u8; 32],
    pool_header: Vec<u8>,
    maker: [u8; 20],
    beacon: [u8; 32],
    commitment: [u8; 32],
    checked: Vec<u8>,
    proof: Vec<u8>,
    /// SHA-256 of the proof and the note, as `sha256sum` and `cast keccak` gave them
    proof_hash: [u8; 32],
    note: [u8; 32],
    /// empty for the toy share
    file: Vec<u8>,
}

fn fixture(name: &str) -> Fixture {
    let text = std::fs::read_to_string(format!("{TAXIS}/tests/data/checked_proof.txt")).unwrap();
    let lines: Vec<&str> = text.lines().skip_while(|l| *l != format!("share {name}")).skip(1).take_while(|l| !l.starts_with("share ")).collect();
    let field = |key: &str| unhex(lines.iter().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')).unwrap_or(""));
    let word = |key: &str| <[u8; 32]>::try_from(field(key)).unwrap_or_else(|_| panic!("{name}: {key}"));
    Fixture {
        check_vkey: word("check_vkey"),
        pool_header: field("pool_header"),
        maker: field("maker").try_into().expect("a maker"),
        beacon: word("beacon"),
        commitment: word("commitment"),
        checked: field("checked"),
        proof: field("proof"),
        proof_hash: word("proof_hash"),
        note: word("note"),
        file: field("file"),
    }
}

/// the smallest lock, as `examples/checked_share_job.rs` makes it with `tiny`
fn tiny() -> (System<Fr>, Params) {
    let unit = |i: usize| (0..3).map(|j| Fr::from((i == j) as u64)).collect::<Vec<Fr>>();
    (System::with_booleanity(2, vec![Constraint::dense(vec![(unit(1), unit(2))], unit(0))]), Params { n: 2, k1: 1, k2: 1, k: 1, d_r: 1, g: 64, jq: 1 })
}

/// the tiny lock's header, built here from its statement: the bytes the fixture gives for the lock's contract
fn tiny_header(f: &Fixture) -> Header {
    let theirs = read_header(&mut &f.pool_header[..]).unwrap();
    let (system, params) = tiny();
    let h = header(&system, &params, theirs.seed, theirs.public);
    let mut bytes = Vec::new();
    write_header(&mut bytes, &h).unwrap();
    assert_eq!(bytes, f.pool_header);
    check_statement(&h).expect("a header a gate would build");
    h
}

/// a checker's whole check of the tiny share, with these in the place of what its maker published
fn tiny_vouch(f: &Fixture, checked: &[u8], proof: &[u8], mut file: impl Read) -> Result<[u8; 32], String> {
    vouch(&vk(), &f.check_vkey, &tiny().0, &tiny_header(f), &f.maker, &f.beacon, &f.commitment, checked, proof, &mut file)
}

/// a file that is not to be read
struct Unread;
impl Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("the file was read for a share whose proof did not verify")
    }
}
/// a file that does not read
struct Broken;
impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("a disk error"))
    }
}

#[test]
fn the_proofs_are_of_the_program_the_draw_is_deployed_with() {
    let key = hex(&fixture("toy").check_vkey);
    assert_eq!(key, hex(&fixture("tiny").check_vkey));
    let deploy = std::fs::read_to_string(format!("{TAXIS}/sol/script/DeployTaxisSeatGate.s.sol")).unwrap();
    assert!(deploy.contains(&format!("CHECK_VKEY_PIN = 0x{key};")), "the deploy script's pin");
    let build = std::fs::read_to_string(format!("{TAXIS}/../repro/taxis-guests.sh")).unwrap();
    assert!(build.lines().any(|l| l == format!("FILECHECK_KEY=0x{key}")), "the key the reproducible build gives");
}

#[test]
fn a_real_proof_verifies_for_its_checked_share_and_with_its_file_gives_the_note() {
    let vk = vk();
    for name in ["toy", "tiny"] {
        let f = fixture(name);
        let c = Checked::from_bytes(&f.checked).expect("a checked share");
        check_proof(&vk, &f.check_vkey, &c, &f.proof).unwrap_or_else(|e| panic!("{name}: {e}"));
        // the note is the gate's: keccak256 of the checked share and the SHA-256 of the proof, by tools that share no code with this
        assert_eq!(<[u8; 32]>::from(Sha256::digest(&f.proof)), f.proof_hash, "{name}");
        assert_eq!(note(&f.checked, &f.proof), f.note, "{name}");
    }
    // the whole check: the proof, then the file
    let f = fixture("tiny");
    assert_eq!(tiny_vouch(&f, &f.checked, &f.proof, &f.file[..]), Ok(f.note));
}

#[test]
fn a_proof_is_for_the_public_values_of_one_checked_share() {
    let vk = vk();
    let (toy, tiny) = (fixture("toy"), fixture("tiny"));
    // two proofs of one program under one key: neither is a proof of the other's share
    for (f, other) in [(&toy, &tiny), (&tiny, &toy)] {
        let c = Checked::from_bytes(&f.checked).unwrap();
        let e = check_proof(&vk, &f.check_vkey, &c, &other.proof).unwrap_err();
        assert!(e.contains("does not verify"), "{e}");
    }
    // each of the five values a proof makes public: the commitment to the sums, the three sums, the digest of the inputs
    for at in [881, 913, 945, 977, 1009, 1040] {
        let mut bytes = tiny.checked.clone();
        bytes[at] ^= 1;
        let c = Checked::from_bytes(&bytes).expect("a checked share still");
        let e = check_proof(&vk, &tiny.check_vkey, &c, &tiny.proof).unwrap_err();
        assert!(e.contains("does not verify"), "byte {at}: {e}");
        assert!(tiny_vouch(&tiny, &bytes, &tiny.proof, Unread).is_err(), "byte {at}");
    }
    // what a proof does not make public it does not hold, and the file's check does: the point, the signature, the
    // file's hash, the commitment to the secret
    for at in [0, 40, 97, 129] {
        let mut bytes = tiny.checked.clone();
        bytes[at] ^= 1;
        let c = Checked::from_bytes(&bytes).expect("a checked share still");
        check_proof(&vk, &tiny.check_vkey, &c, &tiny.proof).expect("the same public values");
        let e = tiny_vouch(&tiny, &bytes, &tiny.proof, &tiny.file[..]).unwrap_err();
        assert!(e.contains("the proof verifies, and the share or its file does not pass"), "byte {at}: {e}");
    }
}

#[test]
fn a_proof_is_for_one_program_key_exit_code_vk_root_and_nonce() {
    let vk = vk();
    let f = fixture("tiny");
    let c = Checked::from_bytes(&f.checked).unwrap();
    let p = proof_from_eip2537(&f.proof).unwrap();
    // the five inputs, spelled out: what the on-chain verifier of this key is given (`BridgeSP1Verifier`)
    let mut digest: [u8; 32] = Sha256::digest(c.proved()).into();
    digest[0] &= 0x1f;
    let good = proof_inputs(&f.check_vkey, &c.proved()).unwrap();
    assert_eq!(good, [Fr::from_be_bytes_mod_order(&f.check_vkey), Fr::from_be_bytes_mod_order(&digest), Fr::from(0u64), Fr::from_be_bytes_mod_order(&VK_ROOT), Fr::from(0u64)]);
    assert!(vk.verify(&good, &p));
    for i in 0..5 {
        let mut bad = good;
        bad[i] += Fr::from(1u64);
        assert!(!vk.verify(&bad, &p), "public input {i}");
    }
    // another program's key: the gate program's (`gate/mainnet-pin.json`), a neighbour of the right one, zero
    let pin = std::fs::read_to_string(format!("{TAXIS}/gate/mainnet-pin.json")).unwrap();
    let gate = pin.split("\"vkey\": \"0x").nth(1).expect("the gate program's key").split('"').next().unwrap();
    let mut near = f.check_vkey;
    near[31] ^= 1;
    for key in [unhex(gate).try_into().unwrap(), near, [0u8; 32]] {
        let e = check_proof(&vk, &key, &c, &f.proof).unwrap_err();
        assert!(e.contains("does not verify"), "{e}");
    }
    // a key that is no field element is not reduced to one: the right key plus the modulus is not the right key
    let plus_r = (BigUint::from_bytes_be(&f.check_vkey) + BigUint::from_bytes_be(&Fr::MODULUS.to_bytes_be())).to_bytes_be();
    let plus_r: [u8; 32] = plus_r.try_into().expect("32 bytes");
    assert_eq!(Fr::from_be_bytes_mod_order(&plus_r), good[0]);
    assert!(proof_inputs(&plus_r, &c.proved()).is_none());
    let e = check_proof(&vk, &plus_r, &c, &f.proof).unwrap_err();
    assert!(e.contains("not a field element"), "{e}");
}

#[test]
fn only_a_groth16_proof_under_the_sealed_key_is_taken() {
    let vk = vk();
    let f = fixture("tiny");
    let c = Checked::from_bytes(&f.checked).unwrap();
    let refused = |proof: &[u8]| check_proof(&vk, &f.check_vkey, &c, proof).unwrap_err();
    let with = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = f.proof.clone();
        change(&mut bytes);
        refused(&bytes)
    };
    // not 512 bytes: nothing, gnark's own 484, a byte less or more, and megabytes, which is what an SP1 proof of
    // another kind is (a compressed proof, which does not hide the maker's coins)
    for n in [0, 484, 511, 513, 1 << 21] {
        let e = refused(&vec![0x7b; n]);
        assert!(e.contains("512 bytes"), "{n}: {e}");
    }
    // words that are not field elements as EIP-2537 writes them: padding that is not zero, a coordinate with the modulus added
    let e = with(&|b| b[0] = 1);
    assert!(e.contains("word 0 of the proof is not a field element"), "{e}");
    let e = with(&|b| {
        let x = BigUint::from_bytes_be(&b[16..64]) + BigUint::from_bytes_be(&Fq::MODULUS.to_bytes_be());
        b[16..64].copy_from_slice(&x.to_bytes_be());
    });
    assert!(e.contains("word 0 of the proof is not a field element"), "{e}");
    // not points of their curves: one bit of A, of B, of C; and all zeros, which is how EIP-2537 writes the identity
    for (at, what) in [(63, "A is not a point of G1"), (128 + 63, "B is not a point of G2"), (384 + 63, "C is not a point of G1")] {
        let e = with(&|b| b[at] ^= 1);
        assert!(e.contains(what), "{e}");
    }
    let e = refused(&[0u8; 512]);
    assert!(e.contains("A is not a point of G1"), "{e}");
    // a point of the curve outside the group of order r, in the place of A
    let stray = (1u64..).find_map(|x| G1Affine::get_point_from_x_unchecked(Fq::from(x), false).filter(|p| !p.is_in_correct_subgroup_assuming_on_curve())).unwrap();
    assert!(stray.is_on_curve());
    let e = with(&|b| {
        b[16..64].copy_from_slice(&stray.x.into_bigint().to_bytes_be());
        b[80..128].copy_from_slice(&stray.y.into_bigint().to_bytes_be());
    });
    assert!(e.contains("A is not a point of G1"), "{e}");
    // three points of their groups that are another proof: A and C exchanged
    let e = with(&|b| {
        let a = b[..128].to_vec();
        b.copy_within(384.., 0);
        b[384..].copy_from_slice(&a);
    });
    assert!(e.contains("does not verify"), "{e}");
    // Groth16 proofs under this very key that the on-chain verifier takes, of another program: the gate's four
    let gate = std::fs::read_to_string(format!("{TAXIS}/tests/data/sealed_proofs.txt")).unwrap();
    let proofs: Vec<Vec<u8>> = gate.lines().filter_map(|l| l.strip_prefix("proof_bytes ")).map(unhex).collect();
    assert_eq!(proofs.len(), 4);
    for proof in proofs {
        proof_from_eip2537(&proof).expect("a proof");
        let e = refused(&proof);
        assert!(e.contains("does not verify"), "{e}");
    }
}

#[test]
fn vouch_gives_a_note_only_for_a_proof_that_verifies_and_a_file_that_passes() {
    let (toy, f) = (fixture("toy"), fixture("tiny"));
    // not a checked share
    let e = tiny_vouch(&f, &f.checked[1..], &f.proof, Unread).unwrap_err();
    assert!(e.contains("the checked share is not one"), "{e}");
    // the proof first: a file is not read for a proof that fails, whether another share's or no proof at all
    let e = tiny_vouch(&f, &f.checked, &toy.proof, Unread).unwrap_err();
    assert!(e.contains("does not verify"), "{e}");
    let e = tiny_vouch(&f, &f.checked, &f.file, Unread).unwrap_err();
    assert!(e.contains("512 bytes"), "{e}");
    // the proof verifies and the file is not the one: a byte changed, a byte less, a byte more, nothing, another file
    let changed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = f.file.clone();
        change(&mut bytes);
        tiny_vouch(&f, &f.checked, &f.proof, &bytes[..]).unwrap_err()
    };
    let n = f.file.len();
    let cases: [(&str, &dyn Fn(&mut Vec<u8>)); 6] = [
        ("a byte of the header", &|b| b[9] ^= 1),
        ("a byte in the middle", &|b| b[n / 2] ^= 1),
        ("the last byte", &|b| b[n - 1] ^= 1),
        ("a byte less", &|b| b.truncate(n - 1)),
        ("a byte more", &|b| b.push(0)),
        ("nothing", &|b| b.clear()),
    ];
    for (what, change) in cases {
        let e = changed(change);
        assert!(e.contains("the proof verifies, and the share or its file does not pass"), "{what}: {e}");
    }
    // and a file that fails to read is an error, not a pass
    let e = tiny_vouch(&f, &f.checked, &f.proof, Broken).unwrap_err();
    assert!(e.contains("the file could not be read: a disk error"), "{e}");
    // the lock's own values: another maker, beacon, commitment, another lock's header
    let (vk, system, h) = (vk(), tiny().0, tiny_header(&f));
    let run = |h: &Header, maker: &[u8; 20], beacon: &[u8; 32], commitment: &[u8; 32]| {
        vouch(&vk, &f.check_vkey, &system, h, maker, beacon, commitment, &f.checked, &f.proof, &mut &f.file[..])
    };
    assert_eq!(run(&h, &f.maker, &f.beacon, &f.commitment), Ok(f.note));
    assert!(run(&h, &[0xa1; 20], &f.beacon, &f.commitment).is_err(), "another maker");
    assert!(run(&h, &f.maker, &[0x5b; 32], &f.commitment).is_err(), "another beacon");
    assert!(run(&h, &f.maker, &f.beacon, &[0; 32]).is_err(), "another commitment");
    let mut other = tiny_header(&f);
    other.seed[0] ^= 1;
    assert!(run(&other, &f.maker, &f.beacon, &f.commitment).is_err(), "another lock's header");
}
