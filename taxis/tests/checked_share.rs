//! A checked share on the lock's own path: `lock::header`, the seeded ring forms, the streamed writer. Made by a maker,
//! checked by one read of its file, opened by the statement's witness; and what a proof of its claim would make public
//! is what the statement gives for the maker's job.
use ark_bls12_381::{Fq, Fr};
use ark_ff::{BigInteger, Field, PrimeField};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use num_bigint::BigUint;
use rand::{rngs::StdRng, SeedableRng};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use tacit_taxis::checked::{check_share, make_checked, stream_seed, Checked, CHECKED_BYTES};
use tacit_taxis::enc::{Builder, Lin};
use tacit_taxis::file::read;
use tacit_taxis::filecheck::{bls, commit_r, public_values, run, Job, Stated};
use tacit_taxis::lock::{header, lock_point, lock_secret, open, TOY};
use tacit_taxis::system::System;

/// the same system for makers (no solution known) and the opener, as `tests/lock.rs` has it
fn statement(solution: bool) -> (System<Fr>, Vec<Fr>) {
    let p = BigUint::from_bytes_le(&Fq::MODULUS.to_bytes_le());
    let x = if solution { Fq::from(987654321u64) } else { Fq::from(2u64) };
    let y = if solution { Fq::from(12345u64) * x.inverse().unwrap() } else { Fq::from(3u64) };
    let big = |v: Fq| BigUint::from_bytes_le(&v.into_bigint().to_bytes_le());
    let mut b = Builder::<Fr>::new(p.clone(), 8);
    let (xw, yw) = (b.alloc(&big(x)), b.alloc(&big(y)));
    b.enforce(&[(Lin::word(xw), Lin::word(yw))], &Lin::constant(&p - 12345u32));
    b.finish()
}

#[test]
fn a_checked_share_passes_its_check_and_opens() {
    let (blank, _) = statement(false);
    let h = header(&blank, &TOY, [7u8; 32], [1u64, 2, 3, 4, 5].map(Fr::from));
    let maker = [0xa0u8; 20];
    let beacon = [0x5au8; 32];
    // before the beacon: the seed, and the commitment the lock's contract keeps
    let (rseed, registered) = stream_seed();
    assert_eq!(registered, commit_r(&rseed));
    let secret = SecretKey::random(&mut StdRng::seed_from_u64(1));
    let mut file = Cursor::new(Vec::new());
    let made = make_checked(&blank, &h, &maker, &secret, &rseed, &beacon, &mut file).expect("a vector takes every write").expect("the maker's own file passes");
    let bytes = file.into_inner();
    // what the maker publishes is its bytes
    let sent = made.checked.to_bytes();
    assert_eq!(sent.len(), CHECKED_BYTES);
    let published = Checked::from_bytes(&sent).expect("what the maker publishes");
    assert_eq!(published.to_bytes(), sent);
    assert_eq!(published.file, <[u8; 32]>::from(Sha256::digest(&bytes)), "the hash is the file's as written");
    assert_eq!(published.share.point[..], secret.public_key().to_encoded_point(true).as_bytes()[..]);

    // a checker: the header, the maker, the beacon and the registered commitment are the lock's contract's
    let check = |h: &tacit_taxis::file::Header, maker: &[u8; 20], beacon: &[u8; 32], registered: &[u8; 32], c: &Checked, bytes: &[u8]| {
        check_share(&blank, h, maker, beacon, registered, c, &c.proved(), &mut &bytes[..]).expect("a slice reads")
    };
    assert!(check(&h, &maker, &beacon, &registered, &published, &bytes), "the share passes");
    // not under another beacon, another registered commitment, another maker's name, another lock's header
    assert!(!check(&h, &maker, &[0x5bu8; 32], &registered, &published, &bytes), "another beacon");
    assert!(!check(&h, &maker, &beacon, &commit_r(&[1u8; 32]), &published, &bytes), "another registered seed");
    assert!(!check(&h, &[0xa1u8; 20], &beacon, &registered, &published, &bytes), "another maker");
    let mut h2 = h.clone(); h2.seed[0] ^= 1;
    assert!(!check(&h2, &maker, &beacon, &registered, &published, &bytes), "another lock");
    // not a file a byte off, a byte short or a byte long
    for at in [100usize, bytes.len() / 2, bytes.len() - 20] {
        let mut b = bytes.clone(); b[at] ^= 1;
        assert!(!check(&h, &maker, &beacon, &registered, &published, &b), "byte {at}");
    }
    assert!(!check(&h, &maker, &beacon, &registered, &published, &bytes[..bytes.len() - 1]), "a byte short");
    let mut long = bytes.clone(); long.push(0);
    assert!(!check(&h, &maker, &beacon, &registered, &published, &long), "a byte long");
    // not with a claim a bit off, anywhere in it; bytes that are not a claim's are not read as one
    for at in [33 + 64 + 3, 33 + 64 + 32 + 5, CHECKED_BYTES - 40, CHECKED_BYTES - 1] {
        let mut s = sent.clone(); s[at] ^= 1;
        if let Some(c) = Checked::from_bytes(&s) { assert!(!check(&h, &maker, &beacon, &registered, &c, &bytes), "what is published, byte {at}"); }
    }
    assert!(Checked::from_bytes(&sent[..CHECKED_BYTES - 1]).is_none());
    let mut high = sent.clone();
    for b in high[CHECKED_BYTES - 64..CHECKED_BYTES - 32].iter_mut() { *b = 0xff; }
    assert!(Checked::from_bytes(&high).is_none(), "a sum not below the modulus");

    // the opener: the witness opens the file to the share's scalar
    let (system, values) = statement(true);
    let (h3, ct) = read(&mut &bytes[..]).expect("a lock file");
    assert_eq!(h3, h);
    let scalar = open(&system, &values, &h3, &maker, &published.share, &ct).expect("opens");
    assert_eq!(scalar.to_bytes(), secret.to_bytes(), "to the maker's scalar");

    // the maker's job: the statement run on it, with the program's own key function, gives what the claim says a proof
    // makes public
    let job = Job::<Fr>::from_bytes(&made.job).expect("a job's bytes");
    let out = run(&job, bls::key).expect("the statement holds");
    assert_eq!(out, public_values(&published.claim.inputs, &Stated { aux: published.claim.aux, sums: published.claim.sums }));
    assert_eq!(out, published.proved(), "a checker makes them from the checked share");
    // the same bytes, cut from the checked share as it is sent: the digest of the inputs is its last 32 bytes
    assert_eq!(out, [&sent[CHECKED_BYTES - 32..], &sent[CHECKED_BYTES - 160..CHECKED_BYTES - 32]].concat());

    // a checker takes a share only with the public values of its claim's proof, all 160 bytes of them
    let with = |c: &Checked, proved: &[u8]| check_share(&blank, &h, &maker, &beacon, &registered, c, proved, &mut &bytes[..]).expect("a slice reads");
    assert!(with(&published, &out[..]));
    for at in [0usize, 31, 32, 63, 64, 159] {
        let mut other = out.clone(); other[at] ^= 1;
        assert!(!with(&published, &other[..]), "a proof of other public values, byte {at}");
    }
    assert!(!with(&published, &out[..32]), "a proof held to the digest of the public inputs alone");
    assert!(!with(&published, &out[..0]), "no proof");
    let mut long = out.clone(); long.push(0);
    assert!(!with(&published, &long[..]), "a byte long");

    // Each of the five sums a maker hands its prover, changed in the job (a prover takes whatever job it is given). A
    // Z(tau) that is not the key's stops the program; the other four it works into what it makes public, under the same
    // public inputs. The file passes neither with the honest claim (the proof is not that claim's) nor with a claim
    // that carries what the changed run made public (the equations hold the sum to the file).
    let one = Fr::from(1u64);
    for i in 0..5 {
        let mut j = Job::<Fr>::from_bytes(&made.job).expect("a job's bytes");
        match i { 0 => j.x.ys += one, 1 => j.x.as_ += one, 2 => j.x.bs += one, 3 => j.x.zt += one, _ => j.x.z0t += one }
        let Some(out2) = run(&j, bls::key) else { assert_eq!(i, 3, "the program refuses a changed Z(tau) alone"); continue };
        assert_ne!(i, 3, "a Z(tau) that is not the key's");
        assert!(out2[..32] == out[..32] && out2[32..64] != out[32..64] && out2[64..] != out[64..], "sum {i}: the same public inputs, another commitment, other sums");
        assert!(!with(&published, &out2[..]), "sum {i}: the proof is not the claim's");
        let mut s = sent.clone();
        s[CHECKED_BYTES - 160..CHECKED_BYTES - 32].copy_from_slice(&out2[32..]);
        let c = Checked::from_bytes(&s).expect("sums below the modulus");
        assert_eq!(c.proved(), out2, "the claim that is this proof's");
        assert!(!with(&c, &out2[..]), "sum {i} is pinned by the file");
        assert!(!with(&c, &out[..]), "sum {i}: nor with the honest proof");
    }
}

/// two makers of one lock under one beacon: each share passes under its own name, the files open, and the scalars add
/// up to the lock's key
#[test]
fn two_checked_shares_make_one_lock() {
    let (blank, _) = statement(false);
    let h = header(&blank, &TOY, [9u8; 32], [1u64, 2, 3, 4, 5].map(Fr::from));
    let beacon = [0x77u8; 32];
    let makers = [[0xb0u8; 20], [0xb1u8; 20]];
    let made: Vec<_> = makers.iter().enumerate().map(|(i, maker)| {
        let (rseed, registered) = stream_seed();
        let secret = SecretKey::random(&mut StdRng::seed_from_u64(10 + i as u64));
        let mut file = Cursor::new(Vec::new());
        let m = make_checked(&blank, &h, maker, &secret, &rseed, &beacon, &mut file).unwrap().expect("passes");
        (m.checked, registered, file.into_inner())
    }).collect();
    for (i, (c, registered, bytes)) in made.iter().enumerate() {
        assert!(check_share(&blank, &h, &makers[i], &beacon, registered, c, &c.proved(), &mut &bytes[..]).unwrap());
        // one maker's share and file under the other's name or the other's registered seed do not pass
        assert!(!check_share(&blank, &h, &makers[1 - i], &beacon, registered, c, &c.proved(), &mut &bytes[..]).unwrap());
        assert!(!check_share(&blank, &h, &makers[i], &beacon, &made[1 - i].1, c, &c.proved(), &mut &bytes[..]).unwrap());
        // nor one maker's claim with the other's file
        assert!(!check_share(&blank, &h, &makers[i], &beacon, registered, c, &c.proved(), &mut &made[1 - i].2[..]).unwrap());
        // nor one maker's share with the other's proof
        assert!(!check_share(&blank, &h, &makers[i], &beacon, registered, c, &made[1 - i].0.proved(), &mut &bytes[..]).unwrap());
    }
    let signed: Vec<_> = makers.iter().copied().zip(made.iter().map(|m| m.0.share.clone())).collect();
    let point = lock_point(&h, &signed).expect("both shares verify");
    let (system, values) = statement(true);
    let scalars: Vec<_> = made.iter().zip(&makers).map(|((c, _, bytes), maker)| {
        let (h2, ct) = read(&mut &bytes[..]).unwrap();
        open(&system, &values, &h2, maker, &c.share, &ct).expect("opens")
    }).collect();
    let key = SecretKey::from_slice(&lock_secret(&scalars)).unwrap();
    assert_eq!(key.public_key().to_encoded_point(true).as_bytes(), point);
}
