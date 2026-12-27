//! Making and opening one share of a lock. Each maker draws a secp256k1 scalar, publishes its point with a signature by
//! it, encrypts the scalar to the lock's statement and forgets it. The Bitcoin key of the lock is the sum of the points,
//! so no maker holds its private key while any one of them has forgotten their share. Opening every share's file with one
//! accepting proof gives the scalars, and their sum is the private key.
use crate::ext::Ext;
use crate::file::{proof_nonce, proof_nonce_input, read_header, write_header, Header};
use crate::forms::RingForms;
use crate::grid::{decrypt, encrypt, encrypt_split, fits, sample, Ciphertext};
use crate::opening::Qap;
use crate::pairing::Bls12;
use crate::system::System;
use ark_bls12_381::Fr;
use ark_ff::{Field, PrimeField};
use k256::elliptic_curve::{sec1::ToEncodedPoint, PrimeField as _};
use k256::schnorr::{signature::hazmat::PrehashVerifier, Signature, SigningKey, VerifyingKey};
use k256::{ProjectivePoint, PublicKey, Scalar, SecretKey};
use zeroize::Zeroize;
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha2::{Digest, Sha256};

/// everything a lock fixes besides the seed and the statement
#[derive(Clone, Copy)]
pub struct Params {
    pub n: usize,
    pub k1: usize,
    pub k2: usize,
    pub k: usize,
    pub d_r: usize,
    pub g: u64,
    pub jq: usize,
}

/// T^n - EXT_C0 is irreducible over BLS12-381's scalar field (7 generates its multiplicative group)
pub const EXT_C0: u64 = 7;
/// The paper's Table 4 on BLS12-381, re-derived (tests/params.rs recomputes (P1)-(P5) and (I1)-(I6)):
/// - n must divide q - 1 (Section 5.1), and 4608 = 2^9 3^2 does not: q - 1 has one factor of 3. The nearest admissible
///   degree of the form (K + 1) d_R with d_R = 64 that does not shrink the MSIS instance is n = 4864 = 2^8 19, K = 75
///   (no admissible n lies between 4224 and 4864). The earlier 4224 (K = 65) put MSIS near 2^95, under the paper's 100 bits;
///   K = 75 puts it near 2^110 (lattice estimate, the paper's methodology), above the 2^101 generic search that binds.
/// - K1 K2 = n/2 = 2432: (152, 16), the fewest bytes on BLS12-381, whose G2 points are twice G1's (about 29.3 GiB a lock).
/// - g and theta are the paper's (they depend only on lambda = 100); beta from Lemma B.7 at q = BLS12-381's r is about
///   2^187.62 (b = 50), with about 0.58 bits of slack in (I5)'s Lambda_1 Gamma_1 < mu q. (I5) caps the unknowns near
///   1.23 million: an encoder past that leaves the theorem.
pub const TABLE4: Params = Params { n: 4864, k1: 152, k2: 16, k: 75, d_r: 64, g: 1_736_375_024_658_487, jq: 11 };
/// Table 4 with the range of lambda = 112: g the least integer with g^8 >= 2^(4*112 + 5) = 2^453 (about 2^56.625), every
/// other value as in TABLE4, and the threshold theta of the proof kept at (2^20 - 1)/2^221 (tests/params.rs):
/// - the generic search for the four secret integers of a rank-four cheat, the best known attack of the kind the
///   extraction theorem's first term bounds, takes about g^2 = 2^113.25 group operations, against 2^101.25 at TABLE4;
/// - the inverse theorem's norm bound beta falls from about 2^187.62 to 2^181.14 (b = 42), so the MSIS instance, at the
///   same k d_R = 4800 rows, gets harder: block size about 294 against 264 (about 2^118 against 2^110, same estimate);
/// - BLS12-381's target-group discrete log (about 2^117 to 2^120) and the Groth16 key are unchanged;
/// - what the theorem certifies stays lambda = 100: a theta near 2^-225, which a proof at 112 needs, leaves (I5) about 23
///   bits short on a 255-bit q at these unknowns. The raise lifts the best known attacks, not the proof;
/// - the ciphertext keeps its size (n, K1, K2 unchanged: about 29.3 GiB a share) and encryption its cost; decryption's
///   search spans 64 times the spread, so about 8 times the steps (2^31.9 baby steps, a table about 8 times as large).
pub const TABLE4_G112: Params = Params { g: 111_128_001_578_143_158, ..TABLE4 };
/// the parameters a new lock is made under: TABLE4_G112 (the seat gate's, and the default), or TABLE4 for a pool pinned before it
pub fn params_of(level: u32) -> Option<Params> {
    match level { 100 => Some(TABLE4), 112 => Some(TABLE4_G112), _ => None }
}
/// small values for tests; they hide nothing
pub const TOY: Params = Params { n: 128, k1: 8, k2: 8, k: 1, d_r: 64, g: 64, jq: 3 };

/// SP1 v6.1.0's vk root, the fourth public input of every lock's statement (`TaxisPool.VK_ROOT`)
pub const VK_ROOT: [u8; 32] = [
    0x00, 0x2f, 0x85, 0x0e, 0xe9, 0x98, 0x97, 0x4d, 0x6c, 0xc0, 0x0e, 0x50, 0xcd, 0x08, 0x14, 0xb0, 0x98, 0xc0, 0x5b, 0xfa, 0xde, 0x46,
    0x6d, 0x28, 0x57, 0x32, 0x40, 0xd0, 0x57, 0xf2, 0x53, 0x52,
];

/// what a statement's five public inputs must be for a lock (`taxis/STATEMENT-v2.md`): the exit code is 0, the vk root
/// is SP1's, and the proof nonce is the one this header derives. The first two inputs, the gate program and the
/// digest of its public values, name the program and the statement, and are the maker's to choose.
pub fn check_statement(h: &Header) -> Result<(), &'static str> {
    if h.public[2] != Fr::from(0u64) { return Err("public input 2, the exit code, is not 0"); }
    if h.public[3] != Fr::from_be_bytes_mod_order(&VK_ROOT) { return Err("public input 3 is not SP1's vk root"); }
    if h.public[4] != proof_nonce_input(proof_nonce(h)) { return Err("public input 4 is not this header's proof nonce"); }
    Ok(())
}

/// every maker of one lock derives the same header
pub fn header(system: &System<Fr>, p: &Params, seed: [u8; 32], public: [Fr; 5]) -> Header {
    // the largest divisor of the constraint count up to 12 keeps the remainder in chunks
    let jr = (1..=12).rev().find(|j| system.core().len() % j == 0).unwrap();
    Header { unknowns: system.n, n: p.n, k1: p.k1, k2: p.k2, jq: p.jq, jr, k: p.k, d_r: p.d_r, g: p.g, seed, public }
}

/// Whether the header this seed's statement encodes to is the one a pool builds for it (`TaxisPool.header(seed)`, as the
/// bytes `taxis-gate.mjs pool-header` prints). A pool pins the encoder's words once, among them the unknown count and the
/// chunking of the remainder, for every lock; but the system's size follows from its public inputs, which carry the seed's
/// gate digest and proof nonce, so a seed can encode to a different size than the pinned one. A share for such a lock
/// would be signed over a header the pool does not build and refused when it is sent, after the hours of encrypting and
/// the tens of gigabytes written: this refuses it before either, naming the word that differs. Another seed is the remedy.
pub fn check_pool_header(h: &Header, pool_header: &[u8]) -> Result<(), String> {
    let theirs = read_header(&mut &pool_header[..]).map_err(|e| format!("the pool's header does not read: {e}"))?;
    let words = |h: &Header| [h.unknowns as u64, h.n as u64, h.k1 as u64, h.k2 as u64, h.jq as u64, h.jr as u64, h.k as u64, h.d_r as u64, h.g];
    let names = ["unknowns", "n", "k1", "k2", "jq", "jr", "k", "d_r", "g"];
    for ((name, ours), pinned) in names.iter().zip(words(h)).zip(words(&theirs)) {
        if ours != pinned && *name == "g" {
            return Err(format!(
                "this share is made with the range g = {ours}, and the pool pins g = {pinned}: a share would be refused by the pool. \
                 The range is a parameter of the level, not of the seed (`taxis share --level 112|100`)"
            ));
        }
        if ours != pinned {
            return Err(format!(
                "this seed's statement encodes to {name} = {ours}, and the pool pins {name} = {pinned}: a share would be refused by the pool. \
                 The encoding's size depends on the seed (through its gate digest and proof nonce), so pick another seed"
            ));
        }
    }
    if h.seed != theirs.seed { return Err("the pool's header is for another seed".into()); }
    if h.public != theirs.public { return Err("the statement's public inputs are not the ones the pool builds for this seed".into()); }
    Ok(())
}

/// the Ethereum account of the maker who puts a share into a pool (`TaxisPool.share` is sent by it)
pub type Maker = [u8; 20];

/// what a maker publishes beside the encrypted share
#[derive(Clone, Debug, PartialEq)]
pub struct Share {
    /// the share's point, compressed
    pub point: [u8; 33],
    /// BIP340 signature by the share over the header, the maker and the point
    pub proof: [u8; 64],
}

/// sha256("tacit-taxis/share/v2" ‖ header ‖ maker (20 bytes) ‖ point): the maker is in it, so a proof made for one
/// maker's share is not a proof for another's (`TaxisPool.share` builds the same bytes)
fn challenge(h: &Header, maker: &Maker, point: &[u8; 33]) -> [u8; 32] {
    let mut bytes = b"tacit-taxis/share/v2".to_vec();
    write_header(&mut bytes, h).expect("a vector takes every write");
    bytes.extend_from_slice(maker);
    bytes.extend_from_slice(point);
    Sha256::digest(&bytes).into()
}

impl Share {
    /// whoever published the point for this maker knows its scalar (so no maker can cancel another's point, or
    /// publish another's share as its own)
    pub fn verify(&self, h: &Header, maker: &Maker) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.point[1..]) else { return false };
        let Ok(sig) = Signature::try_from(&self.proof[..]) else { return false };
        PublicKey::from_sec1_bytes(&self.point).is_ok() && key.verify_prehash(&challenge(h, maker, &self.point), &sig).is_ok()
    }
}

/// the share's point and its proof of possession over the header and the maker, as a pool checks it before taking the share
pub fn sign_share(h: &Header, maker: &Maker, secret: &SecretKey, aux: &[u8; 32]) -> Share {
    let mut point = [0u8; 33];
    point.copy_from_slice(secret.public_key().to_encoded_point(true).as_bytes());
    let mut scalar: [u8; 32] = secret.to_bytes().into();
    let signer = SigningKey::from_bytes(&scalar).expect("a nonzero scalar");
    scalar.zeroize();
    let sig = signer.sign_prehash_with_aux_rand(&challenge(h, maker, &point), aux).expect("signing");
    Share { point, proof: sig.to_bytes() }
}

/// draw a share and encrypt it; the scalar and the encryption coins do not leave this function
pub fn make(system: &System<Fr>, h: &Header, maker: &Maker) -> (Share, Ciphertext<Fr, Bls12>) {
    make_secret(system, h, maker, &SecretKey::random(&mut StdRng::from_entropy()))
}

/// `make` for a scalar that is given, not drawn (a checked share's: `checked.rs`). The share's point
/// and proof of possession are the given scalar's.
pub fn make_secret(system: &System<Fr>, h: &Header, maker: &Maker, secret: &SecretKey) -> (Share, Ciphertext<Fr, Bls12>) {
    // from the operating system: whoever can guess these can open the lock
    let mut rng = StdRng::from_entropy();
    let mut scalar: [u8; 32] = secret.to_bytes().into();
    let share = sign_share(h, maker, secret, &rng.gen());

    let q = Qap::setup_cosets(system);
    let ext = Ext::new(h.n, Fr::from(EXT_C0));
    let grid = h.grid();
    let phi = RingForms::<Fr>::from_seed(&h.seed, q.n, h.k, h.d_r);
    let coins = sample(&mut rng, &q, &ext, &grid, h.g);
    let ct = encrypt(&q, &ext, &grid, &phi, h.g, &coins, scalar);
    scalar.zeroize();
    (share, ct)
}

/// `make`, written straight to `w` as `file::write` would write it, without the lock's points ever all in memory
pub fn make_to(system: &System<Fr>, h: &Header, maker: &Maker, w: &mut impl std::io::Write) -> std::io::Result<Share> {
    make_secret_to(system, h, maker, &SecretKey::random(&mut StdRng::from_entropy()), w)
}

/// `make_to` for a scalar that is given, not drawn (see `make_secret`)
pub fn make_secret_to(system: &System<Fr>, h: &Header, maker: &Maker, secret: &SecretKey, w: &mut impl std::io::Write) -> std::io::Result<Share> {
    let mut rng = StdRng::from_entropy();
    let mut scalar: [u8; 32] = secret.to_bytes().into();
    let share = sign_share(h, maker, secret, &rng.gen());

    let q = Qap::setup_cosets(system);
    let ext = Ext::new(h.n, Fr::from(EXT_C0));
    let grid = h.grid();
    let phi = RingForms::<Fr>::from_seed(&h.seed, q.n, h.k, h.d_r);
    let coins = sample(&mut rng, &q, &ext, &grid, h.g);
    let (ct, big) = encrypt_split(&q, &ext, &grid, &phi, h.g, &coins, scalar);
    scalar.zeroize();
    // both overwrite themselves as they drop
    drop(coins);
    crate::file::write_streamed(w, h, &ct, &big)?;
    w.flush()?;
    Ok(share)
}

/// `make_seed`, written straight to `w`: the seed and its commitment
pub fn make_seed_to(system: &System<Fr>, h: &Header, w: &mut impl std::io::Write) -> std::io::Result<([u8; 32], [u8; 32])> {
    let mut rng = StdRng::from_entropy();
    let seed: [u8; 32] = rng.gen();
    let q = Qap::setup_cosets(system);
    let ext = Ext::new(h.n, Fr::from(EXT_C0));
    let grid = h.grid();
    let phi = RingForms::<Fr>::from_seed(&h.seed, q.n, h.k, h.d_r);
    let coins = sample(&mut rng, &q, &ext, &grid, h.g);
    let (ct, big) = encrypt_split(&q, &ext, &grid, &phi, h.g, &coins, seed);
    drop(coins);
    crate::file::write_streamed(w, h, &ct, &big)?;
    w.flush()?;
    Ok((seed, seed_commitment(h, &seed)))
}

/// the share's scalar, if the witness opens the file and the result matches the published point
pub fn open(system: &System<Fr>, values: &[Fr], h: &Header, maker: &Maker, share: &Share, ct: &Ciphertext<Fr, Bls12>) -> Result<Scalar, &'static str> {
    if !share.verify(h, maker) { return Err("the share's signature is wrong"); }
    let witness: Vec<bool> = values.iter().map(|v| *v == Fr::ONE).collect();
    let q = Qap::setup_cosets(system);
    let ext = Ext::new(h.n, Fr::from(EXT_C0));
    let phi = RingForms::<Fr>::from_seed(&h.seed, q.n, h.k, h.d_r);
    if !fits(&q, &h.grid(), ct) { return Err("the file's quotient or remainder lists do not fit this lock"); }
    let (mut bytes, _) = decrypt(&q, &ext, &h.grid(), &phi, ct, &witness)
        .ok_or("this proof does not open the share: the file was not encrypted to this statement")?;
    let scalar = Option::<Scalar>::from(Scalar::from_repr(bytes.into()));
    bytes.zeroize();
    let scalar = scalar.ok_or("the share holds no scalar")?;
    if (ProjectivePoint::GENERATOR * scalar).to_affine().to_encoded_point(true).as_bytes() != share.point {
        return Err("the share was encrypted wrongly: its scalar does not match its point");
    }
    Ok(scalar)
}

/// A lock that holds a 32-byte seed instead of a secp256k1 scalar. It was made for an earlier txBTC design (a maker's
/// seed derived its keys of a hash-based script), whose contracts and scripts are no longer in this tree: no gate takes
/// such a lock. This commitment binds the file to the seed.
pub fn seed_commitment(h: &Header, seed: &[u8; 32]) -> [u8; 32] {
    let mut bytes = b"tacit-taxis/pqsb-seed/v1".to_vec();
    write_header(&mut bytes, h).expect("a vector takes every write");
    bytes.extend_from_slice(seed);
    Sha256::digest(&bytes).into()
}

/// draw a seed and encrypt it; returns the seed (the maker derives the output from it, then forgets it), its
/// commitment and the ciphertext
pub fn make_seed(system: &System<Fr>, h: &Header) -> ([u8; 32], [u8; 32], Ciphertext<Fr, Bls12>) {
    let mut rng = StdRng::from_entropy();
    let seed: [u8; 32] = rng.gen();
    let q = Qap::setup_cosets(system);
    let ext = Ext::new(h.n, Fr::from(EXT_C0));
    let grid = h.grid();
    let phi = RingForms::<Fr>::from_seed(&h.seed, q.n, h.k, h.d_r);
    let coins = sample(&mut rng, &q, &ext, &grid, h.g);
    (seed, seed_commitment(h, &seed), encrypt(&q, &ext, &grid, &phi, h.g, &coins, seed))
}

/// the seed, if the witness opens the file and the result matches the commitment
pub fn open_seed(system: &System<Fr>, values: &[Fr], h: &Header, commitment: &[u8; 32], ct: &Ciphertext<Fr, Bls12>) -> Result<[u8; 32], &'static str> {
    let witness: Vec<bool> = values.iter().map(|v| *v == Fr::ONE).collect();
    let q = Qap::setup_cosets(system);
    let ext = Ext::new(h.n, Fr::from(EXT_C0));
    let phi = RingForms::<Fr>::from_seed(&h.seed, q.n, h.k, h.d_r);
    if !fits(&q, &h.grid(), ct) { return Err("the file's quotient or remainder lists do not fit this lock"); }
    let (seed, _) = decrypt(&q, &ext, &h.grid(), &phi, ct, &witness)
        .ok_or("this proof does not open the seed: the file was not encrypted to this statement")?;
    if &seed_commitment(h, &seed) != commitment { return Err("the seed was encrypted wrongly: it does not match its commitment"); }
    Ok(seed)
}

/// the lock's public point: the sum of the shares' points, each with the maker that made it (None if a share does not
/// verify for its maker, or two shares have the same x, which a pool refuses and which the sum cannot take)
pub fn lock_point(h: &Header, shares: &[(Maker, Share)]) -> Option<[u8; 33]> {
    let mut sum = ProjectivePoint::IDENTITY;
    for (i, (maker, s)) in shares.iter().enumerate() {
        if !s.verify(h, maker) { return None; }
        if shares[..i].iter().any(|(_, t)| t.point[1..] == s.point[1..]) { return None; }
        sum += PublicKey::from_sec1_bytes(&s.point).ok()?.to_projective();
    }
    sum.to_affine().to_encoded_point(true).as_bytes().try_into().ok()
}

/// The BIP-341 output key (x-only, no script tree) of the lock whose internal point is `point`: the key its Bitcoin output
/// pays (`OP_1 PUSH32 <key>`) and `TaxisPool` lists (`outputKeyOf`). None if the tweak is not a scalar.
pub fn output_key(point: &[u8; 33]) -> Option<[u8; 32]> {
    let pk = PublicKey::from_sec1_bytes(point).ok()?;
    // the key signs for the point with an even y: negate an odd one
    let even = if point[0] == 3 { -pk.to_projective() } else { pk.to_projective() };
    let tweak = Sha256::digest(b"TapTweak");
    let t: [u8; 32] = Sha256::new().chain_update(tweak).chain_update(tweak).chain_update(&point[1..]).finalize().into();
    let t = Option::<Scalar>::from(Scalar::from_repr(t.into()))?;
    let q = (even + ProjectivePoint::GENERATOR * t).to_affine().to_encoded_point(true);
    q.as_bytes()[1..33].try_into().ok()
}

/// Whether the shares that were opened add up to the lock the pool listed: their points' output key must be `expected`
/// (`TaxisPool.outputKeyOf(seed)`, which is what the lock's Bitcoin output pays). Every proof of a lock opens every file of
/// its statement, a substituted one included, and a share's own signature is by its own scalar, so nothing in a file or its
/// `.share` record binds it to the maker's share the pool lists; this is the check that does.
pub fn check_output_key(point: &[u8; 33], expected: &[u8; 32]) -> Result<(), String> {
    if output_key(point).as_ref() == Some(expected) { return Ok(()); }
    Err("the opened shares do not add up to the lock's output key: a lock file or its .share record is not the one the pool lists. The key is not written".into())
}

/// The lock's INTERNAL private key, the sum of the shares' scalars: the caller writes it out and then `zeroize`s it.
/// It is the key of `lock_point`, not of the lock's address. The lock pays a taproot output whose key is the BIP-341
/// tweak of that point with no script tree, so to spend it a redeemer applies BIP-341 first: if the point's y is odd,
/// negate this scalar (the key signs for the even-y point); then add `H_TapTweak(x(point))` modulo the group order. The
/// result signs for the output key, and the unmodified scalar signs for nothing on Bitcoin.
pub fn lock_secret(scalars: &[Scalar]) -> [u8; 32] {
    scalars.iter().fold(Scalar::ZERO, |a, s| a + s).to_bytes().into()
}
