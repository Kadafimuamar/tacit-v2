//! A share of a lock whose file its checkers can hold to the encryption: `lock`'s share, made with the file check
//! (`filecheck`, `filepass`).
//!
//! A lock whose key is the sum of its makers' shares is stuck if one share's file does not open, and nothing in a file's
//! own bytes shows that it opens. Here a maker gives, with its share and its file, a claim that any other maker checks
//! with one read of the file. A maker's steps:
//! 1. before the lock's beacon is drawn it draws a seed for the integers r of its file and registers the seed's
//!    commitment (`stream_seed`). The beacon is a value nobody knew then; the lock's contract keeps the commitment and
//!    the order of the two;
//! 2. once the beacon is known, `make_checked` draws the coins, takes r from the seed, the beacon and the share's
//!    context, writes the file and hashes it as it is written, makes the claim, and runs a checker's own pass over what
//!    it wrote. It gives the share, the file's hash and the claim only if that pass holds;
//! 3. it runs its prover on the job (`Made::job`; the tool is `filecheck-prove`), publishes the share, the file's hash
//!    and the claim with the file and the proof, and forgets the scalar, the seed and the coins (wiped here as far as a
//!    program reaches: what a maker destroys is the machine it made them on).
//! A checker has the lock's header, the maker's account, the beacon and the registered commitment from the lock's
//! contract, and the key of the proof's program from the draw (`TaxisSeatDraw.CHECK_VKEY`). `vouch` is its whole check:
//! the claim's proof verifies under that key for exactly the public values of the checked share (`check_proof`,
//! `Checked::proved`), and the file's bytes pass `check_share` with those public values. It returns the note the
//! maker's vouch names (`note`). The command is `taxis check-share`. That the header is the lock's
//! (`lock::check_pool_header`, `lock::check_statement`) is the caller's to see to, as for any share.
//!
//! The proof. This crate makes none: `Made::job` is what the maker's prover is run on. It verifies one kind
//! (`check_proof`): SP1's Groth16 proof on BLS12-381 under the ceremony's sealed key, the key every lock is made for
//! (`sp1::sealed_vk`), given as the 512 bytes the on-chain verifier of that key takes. That kind is zero-knowledge and
//! the SP1 proofs under it are not (`filecheck`, "The maker proves"), so it is the one kind `filecheck-prove` writes.
//! `check_share` by itself still takes the public values of a proof on its caller's word.
use crate::ext::Ext;
use crate::file::{write_header, write_streamed, Header};
use crate::filecheck::*;
use crate::filepass::{check_file, claim_file};
use crate::forms::{Forms, RingForms};
use crate::g16_bls::Vk;
use crate::grid::{encrypt_split, sample, Coins, Grid};
use crate::group::Encoding;
use crate::lock::{sign_share, Maker, Share, EXT_C0, VK_ROOT};
use crate::opening::Qap;
use crate::pairing::{Bls12, G1, G2, GT};
use crate::sp1::proof_from_eip2537;
use crate::system::System;
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_ec::pairing::PairingOutput;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use k256::SecretKey;
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::io::{self, Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

/// The seed of a maker's stream of r and its commitment (`filecheck::commit_r`). The maker registers the commitment
/// before the lock's beacon is drawn and keeps the seed until its file is made. The seed is as secret as the share's
/// scalar: r is all that hides the scalar from someone who holds the published file and no witness, and the seed,
/// the beacon and the share's context give r. A maker deletes the seed when the file is made and never backs it up.
pub fn stream_seed() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(StdRng::from_entropy().gen());
    let commitment = commit_r(&seed);
    (seed, commitment)
}

/// What names a share to its claim: the lock's header, the maker and the share's point (what the share's own
/// signature is over, under a tag of its own).
pub fn context(h: &Header, maker: &Maker, point: &[u8; 33]) -> Vec<u8> {
    let mut bytes = b"tacit-taxis/checked-share/v1".to_vec();
    write_header(&mut bytes, h).expect("a vector takes every write");
    bytes.extend_from_slice(maker);
    bytes.extend_from_slice(point);
    bytes
}

/// the bytes of a claim: the commitment to the secret, the three blinds' elements, the commitment to the five sums, the
/// three sums, the digest of the public values
pub const CLAIM_BYTES: usize = 32 + 48 + 96 + 576 + 32 + 3 * 32 + 32;
/// the bytes of what a maker publishes beside its file: its share's point and signature, the file's hash, the claim
pub const CHECKED_BYTES: usize = 33 + 64 + 32 + CLAIM_BYTES;

/// what a maker publishes beside its file
pub struct Checked {
    pub share: Share,
    /// SHA-256 of the file as written
    pub file: [u8; 32],
    pub claim: Claim<Fr, Bls12>,
}

impl Checked {
    /// The 160 bytes a proof of this claim's statement makes public (`filecheck::public_values`, what the program
    /// `filecheck-guest` commits): the digest of the public inputs (`claim.inputs`), then the statement's commitment to
    /// the five sums it was handed (`claim.aux`) and its three blinded sums (`claim.sums`). A checker makes these bytes
    /// here, from the checked share the lock's contract keeps the hash of (`noteOf`), and never takes them from the
    /// maker. The proof it verified has to carry exactly these. The last 128 are what ties the program's run to the
    /// equations of `check_share`: the program does not test the five sums (it never sees the file), it commits to
    /// them, and the equations hold them to the file under weights drawn from that commitment. A proof held to
    /// `claim.inputs` alone leaves the sums the equations were given the maker's to choose, and any file passes.
    pub fn proved(&self) -> Vec<u8> {
        public_values(&self.claim.inputs, &Stated { aux: self.claim.aux, sums: self.claim.sums })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let c = &self.claim;
        let mut v = Vec::with_capacity(CHECKED_BYTES);
        v.extend_from_slice(&self.share.point);
        v.extend_from_slice(&self.share.proof);
        v.extend_from_slice(&self.file);
        v.extend_from_slice(&c.secret);
        v.extend(c.blinds.0.bytes());
        v.extend(c.blinds.1.bytes());
        v.extend(c.blinds.2.bytes());
        v.extend_from_slice(&c.aux);
        for u in &c.sums { u.serialize_compressed(&mut v).expect("a vector takes every write"); }
        v.extend_from_slice(&c.inputs);
        debug_assert_eq!(v.len(), CHECKED_BYTES);
        v
    }

    /// `None` for bytes that are not these: another length, a blind's element that is not of its group, or a sum that is
    /// not below the modulus
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CHECKED_BYTES { return None; }
        let mut at = 0;
        let mut take = |n: usize| { let part = &bytes[at..at + n]; at += n; part };
        let share = Share { point: take(33).try_into().ok()?, proof: take(64).try_into().ok()? };
        let file: [u8; 32] = take(32).try_into().ok()?;
        let secret: [u8; 32] = take(32).try_into().ok()?;
        let b1 = G1Affine::deserialize_compressed(take(48)).ok()?;
        let b2 = G2Affine::deserialize_compressed(take(96)).ok()?;
        let bt = PairingOutput::<Bls12_381>::deserialize_compressed(take(576)).ok()?;
        let aux: [u8; 32] = take(32).try_into().ok()?;
        let mut sums = [Fr::from(0u64); 3];
        for u in sums.iter_mut() { *u = Fr::deserialize_compressed(take(32)).ok()?; }
        let inputs: [u8; 32] = take(32).try_into().ok()?;
        Some(Checked { share, file, claim: Claim { secret, blinds: (G1(b1.into()), G2(b2.into()), GT(bt)), aux, sums, inputs } })
    }
}

/// What `make_checked` gives: what the maker publishes, and the job its prover is run on to make the claim's proof. The
/// job holds the maker's secret: it is wiped when dropped, and the prover that runs it is the maker's own machine.
pub struct Made {
    pub checked: Checked,
    pub job: Zeroizing<Vec<u8>>,
}

/// the public side of a lock: its system as the encryption has it, the extension, the grid and the seeded forms
struct Side { q: Qap<Fr>, ext: Ext<Fr>, grid: Grid, phi: RingForms<Fr> }

fn side(system: &System<Fr>, h: &Header) -> Side {
    let q = Qap::setup_cosets(system);
    let phi = RingForms::<Fr>::from_seed(&h.seed, q.n, h.k, h.d_r);
    Side { q, ext: Ext::new(h.n, Fr::from(EXT_C0)), grid: h.grid(), phi }
}

/// a writer that hashes what is written through it
struct Hashed<'a, W> { inner: &'a mut W, hash: Sha256 }
impl<W: Write> Write for Hashed<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}

/// The job of a claim: the public values as a checker derives them, the maker's secret and its five sums, in the bytes
/// the proof's program reads (`Job`). `None` as `statement`.
#[allow(clippy::too_many_arguments)]
fn job_of(
    lock: &Side, h: &Header, context: &[u8], beacon: &[u8; 32], file: &[u8; 32], masked: &[u8; 32], point: &[u8; 33],
    coins: &Coins<Fr>, s: &Secret<Fr>, claim: &Claim<Fr, Bls12>,
) -> Option<Zeroizing<Vec<u8>>> {
    let d = dims_of(&lock.q, &lock.ext, &lock.grid, h.g);
    let ctx = context_of(context);
    let (rseed, secret) = (commit_r(&s.rseed), commit_secret(s));
    let base = claim_base(&d, &ctx, file, beacon, &rseed, &secret);
    let seed = weights_seed::<Fr, Bls12>(&base, &claim.blinds);
    let w = Weights::derive(&seed, &d);
    let zs = lock.phi.apply(&geometric(w.sigma, d.unknowns + 1));
    let x = aux(&lock.q, coins, &w)?;
    let job = Job {
        d, ctx, base, seed, beacon: *beacon, rseed, secret, masked: *masked, point: *point, zs, x,
        s: Secret { small: s.small.clone(), rseed: s.rseed, salt: s.salt, blind: s.blind, scalar: s.scalar },
    };
    Some(Zeroizing::new(job.to_bytes()))
}

/// A maker's share of a lock with its file's claim: `lock::make_secret_to` for a file that can be checked. `rseed` is
/// the seed whose commitment the maker registered before `beacon` was drawn. The file is written to `file` from its
/// start, hashed as it is written, and read back once for the maker's own check; `file` is left at its end. `Ok(None)`
/// when the file as written does not pass that check (a fault of the machine, or a seed and a beacon that are not the
/// registered ones): nothing is given out then, and the file is not one to publish.
pub fn make_checked<F: Read + Write + Seek>(
    system: &System<Fr>, h: &Header, maker: &Maker, secret: &SecretKey, rseed: &[u8; 32], beacon: &[u8; 32], file: &mut F,
) -> io::Result<Option<Made>> {
    // from the operating system: whoever can guess these can open the lock
    let mut rng = StdRng::from_entropy();
    let share = sign_share(h, maker, secret, &rng.gen());
    let lock = side(system, h);
    let context = context(h, maker, &share.point);
    let mut coins = sample(&mut rng, &lock.q, &lock.ext, &lock.grid, h.g);
    coins.r = beacon_r(rseed, beacon, &context_of(&context), h.g, lock.q.n).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the lock's range is zero"))?;
    // (`Secret`, the coins and the split's exponents overwrite themselves as they drop)
    let s = Secret { small: small_of(&coins), rseed: *rseed, salt: rng.gen(), blind: rng.gen(), scalar: secret.to_bytes().into() };
    let (ct, big) = encrypt_split(&lock.q, &lock.ext, &lock.grid, &lock.phi, h.g, &coins, s.scalar);
    let mut hashed = Hashed { inner: &mut *file, hash: Sha256::new() };
    write_streamed(&mut hashed, h, &ct, &big)?;
    let hash: [u8; 32] = hashed.hash.finalize().into();
    drop(big);
    file.flush()?;
    file.seek(SeekFrom::Start(0))?;
    let Some(claim) = claim_file(&lock.q, &lock.ext, &lock.grid, &lock.phi, h, &context, beacon, &hash, &ct.masked, file, &share.point, &coins, &s, &mut rng)? else { return Ok(None) };
    let Some(job) = job_of(&lock, h, &context, beacon, &hash, &ct.masked, &share.point, &coins, &s, &claim) else { return Ok(None) };
    Ok(Some(Made { checked: Checked { share, file: hash, claim }, job }))
}

/// A checker's side: whether the share is one this maker signed for, and its file, read once from `bytes`, is the
/// encryption of the share's scalar to the lock's statement, with r from the registered seed, the beacon and the
/// share's context. `rseed` is the maker's commitment as the lock's contract kept it from before the beacon: not a
/// value the maker gives now. `proved` is the public values of the claim's proof, as the proof carries them, once the
/// caller has verified that proof against the pinned key of `filecheck-guest` (`TaxisSeatDraw.CHECK_VKEY`:
/// `check_proof` does it, and `vouch` runs both): this function verifies no proof. `Ok(false)` for a share or a file
/// that does not pass, or for a proof of other public values than this claim's (`Checked::proved`, all 160 bytes); an
/// error only where the reading itself failed.
///
/// What a pass shows. The equations hold the file to the claim's sums, and the claim to the public values the file gives.
/// That the sums are the ones the maker's committed coins give is what the claim's proof says (`filecheck`, the program
/// `filecheck-guest`), and NO PROOF IS VERIFIED HERE: `proved` is taken on the caller's word that it verified one. With
/// bytes that are not a verified proof's, a pass does not show that the file opens: a maker that writes any file whose
/// elements it knows the scalars of (the identity everywhere, say) and gives the sums that fit passes. And a proof
/// alone shows nothing of the file: the program takes the five sums as it is handed them. Only the two together, the
/// proof verified for exactly `Checked::proved()` and this pass, show that the file opens to the share's scalar for
/// every witness of the statement. Do not vouch on either alone: `vouch` is the two together.
#[allow(clippy::too_many_arguments)]
pub fn check_share(
    system: &System<Fr>, h: &Header, maker: &Maker, beacon: &[u8; 32], rseed: &[u8; 32], checked: &Checked, proved: &[u8], bytes: &mut impl Read,
) -> io::Result<bool> {
    if !checked.share.verify(h, maker) || proved != checked.proved().as_slice() { return Ok(false); }
    let lock = side(system, h);
    let context = context(h, maker, &checked.share.point);
    // the checker's own coins, for the test of the points' groups: a maker cannot make a file to fit them
    let mut rng = StdRng::from_entropy();
    check_file(&lock.q, &lock.ext, &lock.grid, &lock.phi, h, &context, beacon, rseed, &checked.file, bytes, &checked.share.point, &checked.claim, &mut rng)
}

/// The five public inputs of the Groth16 proof of a claim's statement, as SP1's wrap circuit has them and as a checker
/// makes them, none taken from the maker: the key of the proof's program (`check_vkey`: `TaxisSeatDraw.CHECK_VKEY`),
/// SHA-256 of what the program made public with its top three bits cleared (`proved`: `Checked::proved`), the exit
/// code 0, SP1's vk root (`lock::VK_ROOT`: without it the proof could be of other recursion programs than SP1's) and
/// the proof nonce 0 (`filecheck-prove` sets none). `None` for a key that is not below the field's modulus.
pub fn proof_inputs(check_vkey: &[u8; 32], proved: &[u8]) -> Option<[Fr; 5]> {
    let key = Fr::from_be_bytes_mod_order(check_vkey);
    if key.into_bigint().to_bytes_be() != check_vkey { return None; }
    let mut digest: [u8; 32] = Sha256::digest(proved).into();
    digest[0] &= 0x1f;
    Some([key, Fr::from_be_bytes_mod_order(&digest), Fr::from(0u64), Fr::from_be_bytes_mod_order(&VK_ROOT), Fr::from(0u64)])
}

/// Whether `proof` shows that the program whose key is `check_vkey` ran to its end and made public exactly the 160
/// bytes of this checked share (`Checked::proved`). `proof` is the 512 bytes of a Groth16 proof on BLS12-381
/// (`sp1::proof_from_eip2537`), verified here under `vk`, the ceremony's sealed key (`sp1::sealed_vk`): the one kind
/// of proof this takes. Bytes of another kind (an SP1 compressed proof, which does not hide the maker's coins, is
/// megabytes of another encoding), a proof under another program's key, or one of other public values is an error
/// that says which. A pass says nothing of the file: see `check_share`.
pub fn check_proof(vk: &Vk, check_vkey: &[u8; 32], checked: &Checked, proof: &[u8]) -> Result<(), String> {
    let p = proof_from_eip2537(proof)?;
    let public = proof_inputs(check_vkey, &checked.proved()).ok_or("the check key is not a field element")?;
    if !vk.verify(&public, &p) {
        return Err("the proof does not verify under the sealed key for this check key and this checked share's public values".into());
    }
    Ok(())
}

/// The note of a share (`TaxisSeatDraw.noteOf`, as `TaxisSeatGate.shareChecked` makes it): keccak256 of the checked
/// share's bytes followed by the SHA-256 of the proof's bytes.
pub fn note(checked: &[u8], proof: &[u8]) -> [u8; 32] {
    Keccak256::new().chain_update(checked).chain_update(Sha256::digest(proof)).finalize().into()
}

/// A checker's whole check of another maker's share, and the note to vouch with (`TaxisSeatDraw.vouch`): `checked` is a
/// checked share (`Checked::from_bytes`), `proof` verifies for it under the sealed key and the draw's check key
/// (`check_proof`), and the file, read once from `bytes`, passes `check_share` with the public values that proof was
/// verified for. `system`, `h`, `maker`, `beacon` and `rseed` are `check_share`'s, all from the lock's contracts. The
/// note is made of the very bytes checked here, so the draw takes the vouch only if they are the ones the maker put in
/// (`BadVouch` otherwise). An error says what failed; nothing is returned to vouch with then.
#[allow(clippy::too_many_arguments)]
pub fn vouch(
    vk: &Vk, check_vkey: &[u8; 32], system: &System<Fr>, h: &Header, maker: &Maker, beacon: &[u8; 32], rseed: &[u8; 32],
    checked: &[u8], proof: &[u8], bytes: &mut impl Read,
) -> Result<[u8; 32], String> {
    let c = Checked::from_bytes(checked).ok_or("the checked share is not one: 1041 bytes, its blinds' elements of their groups, its sums below the modulus")?;
    check_proof(vk, check_vkey, &c, proof)?;
    match check_share(system, h, maker, beacon, rseed, &c, &c.proved(), bytes) {
        Ok(true) => Ok(note(checked, proof)),
        Ok(false) => Err("the proof verifies, and the share or its file does not pass the check against the claim, the lock's header, the maker, the beacon and the commitment".into()),
        Err(e) => Err(format!("the file could not be read: {e}")),
    }
}
